// file_server.go —— 平台内置简易文件下载服务器（HTTP + FTP）。
//
// 用于目标机与本机同网段、或云服务器可被目标访问时，把 frp/fscan 等文件放到
// 共享目录后供目标用 wget/curl/ftp/PowerShell/certutil 等方式下载。
// 默认监听 0.0.0.0，可在本机局域网或云端服务器使用；advertise_host 可填公网
// IP/域名用于生成对外下载地址，bind_host 可限制监听网卡。
//
// Pojun 适配：共享目录放在 workspace 根（data/）之外（默认 <data 同级>/pojun-fileserver，
// 可用 POJUN_FILESERVER_ROOT 覆盖），与文件管理器的隔离根不相交；访问密码只落
// 加盐哈希，设置接口永不回显明文；监听在 Server.Close 时关闭。
package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	settingFileServerBindHost      = "fileserver_bind_host"
	settingFileServerAdvertiseHost = "fileserver_advertise_host"
	settingFileServerHTTPEnabled   = "fileserver_http_enabled"
	settingFileServerHTTPPort      = "fileserver_http_port"
	settingFileServerFTPEnabled    = "fileserver_ftp_enabled"
	settingFileServerFTPPort       = "fileserver_ftp_port"
	settingFileServerUsername      = "fileserver_username"
	settingFileServerPasswordHash  = "fileserver_password_hash"
	settingFileServerPasswordSalt  = "fileserver_password_salt"

	defaultFileServerHTTPPort = 18080
	defaultFileServerFTPPort  = 2121
	maxFileServerUploadBytes  = 512 << 20
)

type fileServerConfig struct {
	BindHost      string
	AdvertiseHost string
	HTTPEnabled   bool
	HTTPPort      int
	FTPEnabled    bool
	FTPPort       int
	Username      string
	PasswordHash  string
	PasswordSalt  string
}

func defaultFileServerConfig() fileServerConfig {
	return fileServerConfig{
		BindHost:    "0.0.0.0",
		HTTPEnabled: true,
		HTTPPort:    defaultFileServerHTTPPort,
		FTPEnabled:  true,
		FTPPort:     defaultFileServerFTPPort,
	}
}

type fileServerConfigView struct {
	BindHost      string `json:"bind_host"`
	AdvertiseHost string `json:"advertise_host"`
	HTTPEnabled   bool   `json:"http_enabled"`
	HTTPPort      int    `json:"http_port"`
	FTPEnabled    bool   `json:"ftp_enabled"`
	FTPPort       int    `json:"ftp_port"`
	Username      string `json:"username"`
	PasswordSet   bool   `json:"password_set"`
}

type fileServerProtoStatus struct {
	Enabled    bool     `json:"enabled"`
	Running    bool     `json:"running"`
	ListenAddr string   `json:"listen_addr,omitempty"`
	Port       int      `json:"port"`
	URLs       []string `json:"urls"`
	Error      string   `json:"error,omitempty"`
}

type fileServerStatus struct {
	Running           bool                  `json:"running"`
	Config            fileServerConfigView  `json:"config"`
	HTTP              fileServerProtoStatus `json:"http"`
	FTP               fileServerProtoStatus `json:"ftp"`
	Addresses         []string              `json:"addresses"`
	DetectedAddresses []string              `json:"detected_addresses"`
	Root              string                `json:"root"`
}

type fileServerFile struct {
	Name     string   `json:"name"`
	Size     int64    `json:"size"`
	MTime    int64    `json:"mtime"`
	HTTPURLs []string `json:"http_urls"`
	FTPURLs  []string `json:"ftp_urls"`
}

type fileServerFilesResponse struct {
	Files []fileServerFile `json:"files"`
	Total int              `json:"total"`
}

type fileServerSettingsRequest struct {
	BindHost      *string `json:"bind_host"`
	AdvertiseHost *string `json:"advertise_host"`
	HTTPEnabled   *bool   `json:"http_enabled"`
	HTTPPort      *int    `json:"http_port"`
	FTPEnabled    *bool   `json:"ftp_enabled"`
	FTPPort       *int    `json:"ftp_port"`
	Username      *string `json:"username"`
	Password      *string `json:"password"`
	ClearPassword bool    `json:"clear_password"`
}

type fileServerService struct {
	s    *Server
	root string

	mu      sync.Mutex
	httpSrv *http.Server
	httpLn  net.Listener
	ftpLn   net.Listener
	httpErr string
	ftpErr  string

	connMu   sync.Mutex
	ftpConns map[net.Conn]struct{}
}

// fileServerRootDir resolves the share directory. It deliberately lives OUTSIDE
// the workspace root (s.m.dir / s.dataDir) so the workspace file manager can
// never browse, overwrite, or delete files staged for download, and vice versa.
func fileServerRootDir(dataDir string) string {
	if env := strings.TrimSpace(os.Getenv("POJUN_FILESERVER_ROOT")); env != "" {
		if abs, err := filepath.Abs(env); err == nil {
			return filepath.Clean(abs)
		}
		return filepath.Clean(env)
	}
	if abs, err := filepath.Abs(strings.TrimSpace(dataDir)); err == nil && strings.TrimSpace(dataDir) != "" {
		// dataDir/../pojun-fileserver — sibling of the workspace root, never inside it.
		return filepath.Join(filepath.Dir(abs), "pojun-fileserver")
	}
	return filepath.Join(os.TempDir(), "pojun-fileserver")
}

// Server fields for the file server are defined in server.go (fileServerMu /
// fileServerSvc). This getter lazily creates the service with a stable root.
func (s *Server) fileServer() *fileServerService {
	s.fileServerMu.Lock()
	defer s.fileServerMu.Unlock()
	if s.fileServerSvc == nil {
		dataDir := ""
		if s != nil {
			dataDir = s.dataDir
			if strings.TrimSpace(dataDir) == "" && s.m != nil {
				dataDir = s.m.dir
			}
		}
		s.fileServerSvc = &fileServerService{
			s: s, root: fileServerRootDir(dataDir), ftpConns: map[net.Conn]struct{}{},
		}
	}
	return s.fileServerSvc
}

func (s *Server) fileServerRoot() string { return s.fileServer().root }

// stopFileServer closes any listeners opened by the file server (idempotent).
func (s *Server) stopFileServer() {
	if s == nil {
		return
	}
	s.fileServerMu.Lock()
	svc := s.fileServerSvc
	s.fileServerMu.Unlock()
	if svc != nil {
		svc.stop()
	}
}

func fileServerHashPassword(saltHex, pass string) string {
	sum := sha256.Sum256([]byte(saltHex + "\x00" + pass))
	return hex.EncodeToString(sum[:])
}

func fileServerNewSalt() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// verifyPassword checks a candidate against the stored salted hash.
func (c fileServerConfig) verifyPassword(pass string) bool {
	if c.PasswordHash == "" {
		return true
	}
	got := fileServerHashPassword(c.PasswordSalt, pass)
	return subtle.ConstantTimeCompare([]byte(got), []byte(c.PasswordHash)) == 1
}

func (s *Server) fileServerConfigFromDB() fileServerConfig {
	cfg := defaultFileServerConfig()
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg
	}
	get := func(key string) (string, bool) {
		v, ok, err := s.m.pg.GetSetting(key)
		if err != nil || !ok {
			return "", false
		}
		return strings.TrimSpace(v), true
	}
	if v, ok := get(settingFileServerBindHost); ok && v != "" {
		cfg.BindHost = v
	}
	if v, ok := get(settingFileServerAdvertiseHost); ok {
		cfg.AdvertiseHost = v
	}
	if v, ok := get(settingFileServerHTTPEnabled); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.HTTPEnabled = b
		}
	}
	if v, ok := get(settingFileServerHTTPPort); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			cfg.HTTPPort = n
		}
	}
	if v, ok := get(settingFileServerFTPEnabled); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.FTPEnabled = b
		}
	}
	if v, ok := get(settingFileServerFTPPort); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			cfg.FTPPort = n
		}
	}
	if v, ok := get(settingFileServerUsername); ok {
		cfg.Username = v
	}
	if v, ok := get(settingFileServerPasswordHash); ok {
		cfg.PasswordHash = v
	}
	if v, ok := get(settingFileServerPasswordSalt); ok {
		cfg.PasswordSalt = v
	}
	return cfg
}

func (cfg fileServerConfig) view() fileServerConfigView {
	return fileServerConfigView{
		BindHost: cfg.BindHost, AdvertiseHost: cfg.AdvertiseHost,
		HTTPEnabled: cfg.HTTPEnabled, HTTPPort: cfg.HTTPPort,
		FTPEnabled: cfg.FTPEnabled, FTPPort: cfg.FTPPort,
		Username: cfg.Username, PasswordSet: cfg.PasswordHash != "",
	}
}

// fileServerDetectedAddresses lists non-loopback IPv4 addresses of active
// interfaces (LAN addresses locally, NIC addresses on a cloud server).
func fileServerDetectedAddresses() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || seen[ip4.String()] {
				continue
			}
			seen[ip4.String()] = true
			out = append(out, ip4.String())
		}
	}
	sort.Strings(out)
	return out
}

// fileServerHosts returns the hostnames/IPs used for generated download URLs.
// advertise_host wins; a specific bind_host is used next; otherwise all local
// IPv4 addresses (LAN IP locally, server NIC IP in the cloud).
func fileServerHosts(cfg fileServerConfig) []string {
	if adv := strings.TrimSpace(cfg.AdvertiseHost); adv != "" {
		return []string{adv}
	}
	bind := strings.TrimSpace(cfg.BindHost)
	if bind != "" && bind != "0.0.0.0" && bind != "::" && bind != "[::]" {
		return []string{bind}
	}
	if ips := fileServerDetectedAddresses(); len(ips) > 0 {
		return ips
	}
	return []string{"127.0.0.1"}
}

func validateFileServerBindHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "0.0.0.0", nil
	}
	if strings.ContainsAny(raw, " \t\r\n/?#") || strings.Contains(raw, "://") {
		return "", errors.New("监听地址不能包含空格、路径或协议前缀")
	}
	if net.ParseIP(raw) == nil {
		for _, r := range raw {
			valid := r == '.' || r == '-' || r == '_' ||
				(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !valid {
				return "", errors.New("监听地址格式不正确")
			}
		}
	}
	return raw, nil
}

func normalizeFileServerAdvertiseHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "", errors.New("对外地址格式不正确")
		}
		raw = u.Host
	}
	if strings.ContainsAny(raw, " \t\r\n/?#") {
		return "", errors.New("对外地址不能包含空格或路径")
	}
	if h, _, err := net.SplitHostPort(raw); err == nil && h != "" {
		raw = h
	}
	raw = strings.Trim(raw, "[]")
	if raw == "" {
		return "", errors.New("对外地址格式不正确")
	}
	return raw, nil
}

func fileServerJoinURL(scheme, host string, port int, file string) string {
	u := url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/" + strings.TrimPrefix(file, "/"),
	}
	return u.String()
}

func (svc *fileServerService) status() fileServerStatus {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	cfg := svc.s.fileServerConfigFromDB()
	return svc.statusLocked(cfg)
}

func (svc *fileServerService) statusLocked(cfg fileServerConfig) fileServerStatus {
	hosts := fileServerHosts(cfg)
	httpRunning := svc.httpLn != nil
	ftpRunning := svc.ftpLn != nil
	httpPort := cfg.HTTPPort
	if httpRunning {
		if a, ok := svc.httpLn.Addr().(*net.TCPAddr); ok {
			httpPort = a.Port
		}
	}
	ftpPort := cfg.FTPPort
	if ftpRunning {
		if a, ok := svc.ftpLn.Addr().(*net.TCPAddr); ok {
			ftpPort = a.Port
		}
	}
	httpStatus := fileServerProtoStatus{
		Enabled: cfg.HTTPEnabled, Running: httpRunning, Port: httpPort,
		URLs: []string{}, Error: svc.httpErr,
	}
	if httpRunning {
		httpStatus.ListenAddr = svc.httpLn.Addr().String()
		for _, h := range hosts {
			httpStatus.URLs = append(httpStatus.URLs, fileServerJoinURL("http", h, httpPort, ""))
		}
	}
	ftpStatus := fileServerProtoStatus{
		Enabled: cfg.FTPEnabled, Running: ftpRunning, Port: ftpPort,
		URLs: []string{}, Error: svc.ftpErr,
	}
	if ftpRunning {
		ftpStatus.ListenAddr = svc.ftpLn.Addr().String()
		for _, h := range hosts {
			ftpStatus.URLs = append(ftpStatus.URLs, fileServerJoinURL("ftp", h, ftpPort, ""))
		}
	}
	return fileServerStatus{
		Running:           httpRunning || ftpRunning,
		Config:            cfg.view(),
		HTTP:              httpStatus,
		FTP:               ftpStatus,
		Addresses:         hosts,
		DetectedAddresses: fileServerDetectedAddresses(),
		Root:              svc.root,
	}
}

// start (re)starts the configured listeners. Per-protocol bind failures are
// recorded in the returned status instead of aborting the other protocol.
func (svc *fileServerService) start() fileServerStatus {
	svc.mu.Lock()
	svc.stopLocked()
	cfg := svc.s.fileServerConfigFromDB()
	if err := os.MkdirAll(svc.root, 0o755); err != nil {
		svc.httpErr = "创建共享目录失败: " + err.Error()
		svc.ftpErr = svc.httpErr
		svc.mu.Unlock()
		return svc.status()
	}
	if cfg.HTTPEnabled {
		addr := net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.HTTPPort))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			svc.httpErr = "HTTP 启动失败: " + err.Error()
		} else {
			svc.httpLn = ln
			srv := &http.Server{Handler: svc.httpHandler(cfg), ReadHeaderTimeout: 10 * time.Second}
			svc.httpSrv = srv
			go func() { _ = srv.Serve(ln) }()
		}
	}
	if cfg.FTPEnabled {
		addr := net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.FTPPort))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			svc.ftpErr = "FTP 启动失败: " + err.Error()
		} else {
			svc.ftpLn = ln
			go svc.serveFTP(ln, cfg)
		}
	}
	svc.mu.Unlock()
	return svc.status()
}

func (svc *fileServerService) stop() {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	svc.stopLocked()
}

func (svc *fileServerService) stopLocked() {
	if svc.httpSrv != nil {
		_ = svc.httpSrv.Close()
		svc.httpSrv = nil
		svc.httpLn = nil
	} else if svc.httpLn != nil {
		_ = svc.httpLn.Close()
		svc.httpLn = nil
	}
	if svc.ftpLn != nil {
		_ = svc.ftpLn.Close()
		svc.ftpLn = nil
	}
	svc.connMu.Lock()
	conns := make([]net.Conn, 0, len(svc.ftpConns))
	for c := range svc.ftpConns {
		conns = append(conns, c)
	}
	svc.connMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	svc.httpErr = ""
	svc.ftpErr = ""
}

func (svc *fileServerService) isRunning() bool {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	return svc.httpLn != nil || svc.ftpLn != nil
}

func (svc *fileServerService) httpHandler(cfg fileServerConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.Username != "" {
			user, pass, ok := r.BasicAuth()
			userOK := subtle.ConstantTimeCompare([]byte(user), []byte(cfg.Username)) == 1
			passOK := cfg.verifyPassword(pass)
			if !ok || !userOK || !passOK {
				w.Header().Set("WWW-Authenticate", `Basic realm="Pojun File Server"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "" {
			if r.Method == http.MethodHead {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				return
			}
			svc.serveHTTPIndex(w)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" || strings.ContainsAny(name, `/\`) {
			http.NotFound(w, r)
			return
		}
		abs, ok := svc.resolveFile(name)
		if !ok {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(abs)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(name, `"`, `\"`)))
		http.ServeContent(w, r, name, info.ModTime(), f)
	})
}

func (svc *fileServerService) serveHTTPIndex(w http.ResponseWriter) {
	files := svc.listFiles()
	var sb strings.Builder
	sb.WriteString(`<!doctype html><html><head><meta charset="utf-8"><title>Pojun File Server</title>`)
	sb.WriteString(`<style>body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:24px;color:#1e293b}table{border-collapse:collapse;width:100%;max-width:900px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e2e8f0}code{background:#f1f5f9;padding:2px 5px;border-radius:4px}</style></head><body>`)
	sb.WriteString(`<h1>Pojun File Server</h1><p>支持 HTTP / FTP 下载，共 `)
	sb.WriteString(strconv.Itoa(len(files)))
	sb.WriteString(` 个文件</p><table><thead><tr><th>文件</th><th>大小</th><th>修改时间</th></tr></thead><tbody>`)
	for _, f := range files {
		escaped := html.EscapeString(f.Name)
		href := "/" + url.PathEscape(f.Name)
		sb.WriteString(`<tr><td><a href="`)
		sb.WriteString(html.EscapeString(href))
		sb.WriteString(`">`)
		sb.WriteString(escaped)
		sb.WriteString(`</a></td><td>`)
		sb.WriteString(strconv.FormatInt(f.Size, 10))
		sb.WriteString(` B</td><td>`)
		sb.WriteString(time.UnixMilli(f.MTime).Format("2006-01-02 15:04:05"))
		sb.WriteString(`</td></tr>`)
	}
	if len(files) == 0 {
		sb.WriteString(`<tr><td colspan="3">暂无共享文件</td></tr>`)
	}
	sb.WriteString(`</tbody></table></body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, sb.String())
}

func (svc *fileServerService) resolveFile(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", false
	}
	base := filepath.Clean(svc.root)
	abs := filepath.Clean(filepath.Join(base, name))
	if filepath.Dir(abs) != base {
		return "", false
	}
	return abs, true
}

func (svc *fileServerService) listFiles() []fileServerFile {
	out := []fileServerFile{}
	entries, err := os.ReadDir(svc.root)
	if err != nil {
		return out
	}
	cfg := svc.s.fileServerConfigFromDB()
	hosts := fileServerHosts(cfg)
	svc.mu.Lock()
	httpRunning := svc.httpLn != nil
	ftpRunning := svc.ftpLn != nil
	httpPort, ftpPort := cfg.HTTPPort, cfg.FTPPort
	if httpRunning {
		if a, ok := svc.httpLn.Addr().(*net.TCPAddr); ok {
			httpPort = a.Port
		}
	}
	if ftpRunning {
		if a, ok := svc.ftpLn.Addr().(*net.TCPAddr); ok {
			ftpPort = a.Port
		}
	}
	svc.mu.Unlock()
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		f := fileServerFile{
			Name: e.Name(), Size: info.Size(), MTime: info.ModTime().UnixMilli(),
			HTTPURLs: []string{}, FTPURLs: []string{},
		}
		if httpRunning {
			for _, h := range hosts {
				f.HTTPURLs = append(f.HTTPURLs, fileServerJoinURL("http", h, httpPort, f.Name))
			}
		}
		if ftpRunning {
			for _, h := range hosts {
				f.FTPURLs = append(f.FTPURLs, fileServerJoinURL("ftp", h, ftpPort, f.Name))
			}
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func sanitizeFileServerUploadName(raw string) string {
	raw = strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	name := path.Base(raw)
	if name == "." || name == ".." || name == "/" || name == "" || strings.ContainsRune(name, 0) {
		return ""
	}
	if strings.ContainsAny(name, `/\`) {
		return ""
	}
	return name
}

// ---------------------------------------------------------------------------
// REST handlers
// ---------------------------------------------------------------------------

func (s *Server) fileServerStatusHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.fileServer().status())
}

func (s *Server) fileServerSettingsHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req fileServerSettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体无效: "+err.Error())
		return
	}
	updates := map[string]string{}
	if req.BindHost != nil {
		host, err := validateFileServerBindHost(*req.BindHost)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		updates[settingFileServerBindHost] = host
	}
	if req.AdvertiseHost != nil {
		host, err := normalizeFileServerAdvertiseHost(*req.AdvertiseHost)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		updates[settingFileServerAdvertiseHost] = host
	}
	if req.HTTPEnabled != nil {
		updates[settingFileServerHTTPEnabled] = strconv.FormatBool(*req.HTTPEnabled)
	}
	if req.HTTPPort != nil {
		if *req.HTTPPort <= 0 || *req.HTTPPort > 65535 {
			writeErr(w, http.StatusBadRequest, "HTTP 端口必须在 1-65535 之间")
			return
		}
		updates[settingFileServerHTTPPort] = strconv.Itoa(*req.HTTPPort)
	}
	if req.FTPEnabled != nil {
		updates[settingFileServerFTPEnabled] = strconv.FormatBool(*req.FTPEnabled)
	}
	if req.FTPPort != nil {
		if *req.FTPPort <= 0 || *req.FTPPort > 65535 {
			writeErr(w, http.StatusBadRequest, "FTP 端口必须在 1-65535 之间")
			return
		}
		updates[settingFileServerFTPPort] = strconv.Itoa(*req.FTPPort)
	}
	if req.Username != nil {
		u := strings.TrimSpace(*req.Username)
		if strings.ContainsAny(u, " \t\r\n") {
			writeErr(w, http.StatusBadRequest, "用户名不能包含空白字符")
			return
		}
		updates[settingFileServerUsername] = u
	}
	newPasswordSet := false
	if req.ClearPassword {
		updates[settingFileServerPasswordHash] = ""
		updates[settingFileServerPasswordSalt] = ""
	} else if req.Password != nil && *req.Password != "" {
		salt := fileServerNewSalt()
		updates[settingFileServerPasswordSalt] = salt
		updates[settingFileServerPasswordHash] = fileServerHashPassword(salt, *req.Password)
		newPasswordSet = true
	}
	// Validate resulting auth combination before persisting.
	cur := s.fileServerConfigFromDB()
	if v, ok := updates[settingFileServerUsername]; ok {
		cur.Username = v
	}
	if newPasswordSet {
		cur.PasswordHash = "pending"
	}
	if v, ok := updates[settingFileServerPasswordHash]; ok && !newPasswordSet {
		cur.PasswordHash = v
	}
	if cur.PasswordHash != "" && cur.Username == "" {
		writeErr(w, http.StatusBadRequest, "设置访问密码前请先填写用户名")
		return
	}
	svc := s.fileServer()
	wasRunning := svc.isRunning()
	for key, val := range updates {
		if err := s.m.pg.SetSetting(key, val); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if wasRunning {
		svc.start()
	}
	writeJSON(w, http.StatusOK, svc.status())
}

func (s *Server) fileServerStartHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.fileServer().start())
}

func (s *Server) fileServerStopHandler(w http.ResponseWriter, r *http.Request) {
	svc := s.fileServer()
	svc.stop()
	writeJSON(w, http.StatusOK, svc.status())
}

func (s *Server) fileServerFilesHandler(w http.ResponseWriter, r *http.Request) {
	svc := s.fileServer()
	files := svc.listFiles()
	writeJSON(w, http.StatusOK, fileServerFilesResponse{Files: files, Total: len(files)})
}

func (s *Server) fileServerUploadHandler(w http.ResponseWriter, r *http.Request) {
	svc := s.fileServer()
	if err := os.MkdirAll(svc.root, 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFileServerUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "解析上传失败: "+err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	var parts []*multipart.FileHeader
	for _, list := range r.MultipartForm.File {
		parts = append(parts, list...)
	}
	if len(parts) == 0 {
		writeErr(w, http.StatusBadRequest, "未找到上传文件（字段名 file）")
		return
	}
	uploaded := make([]string, 0, len(parts))
	for _, fh := range parts {
		name := sanitizeFileServerUploadName(fh.Filename)
		if name == "" {
			continue
		}
		src, err := fh.Open()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "读取上传文件失败: "+err.Error())
			return
		}
		tmp, err := os.CreateTemp(svc.root, ".upload-*")
		if err != nil {
			_ = src.Close()
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, copyErr := io.Copy(tmp, src)
		_ = src.Close()
		closeErr := tmp.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmp.Name())
			msg := "保存上传文件失败"
			if copyErr != nil {
				msg += ": " + copyErr.Error()
			} else {
				msg += ": " + closeErr.Error()
			}
			writeErr(w, http.StatusInternalServerError, msg)
			return
		}
		_ = os.Chmod(tmp.Name(), 0o644)
		if err := os.Rename(tmp.Name(), filepath.Join(svc.root, name)); err != nil {
			_ = os.Remove(tmp.Name())
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		uploaded = append(uploaded, name)
	}
	if len(uploaded) == 0 {
		writeErr(w, http.StatusBadRequest, "没有有效文件名")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "uploaded": uploaded, "files": svc.listFiles()})
}

func (s *Server) fileServerDeleteHandler(w http.ResponseWriter, r *http.Request) {
	svc := s.fileServer()
	name := r.PathValue("name")
	abs, ok := svc.resolveFile(name)
	if !ok {
		writeErr(w, http.StatusBadRequest, "非法文件名")
		return
	}
	info, err := os.Stat(abs)
	if err != nil || info.IsDir() {
		writeErr(w, http.StatusNotFound, "文件不存在")
		return
	}
	if err := os.Remove(abs); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name})
}
