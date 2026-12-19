package server

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

type stowawayStatus struct {
	Running     bool               `json:"running"`
	PID         int                `json:"pid,omitempty"`
	StartedAt   string             `json:"started_at,omitempty"`
	Config      stowawayConfigView `json:"config"`
	ListenAddr  string             `json:"listen_addr"`
	Addresses   []string           `json:"addresses"`
	ConnectHost string             `json:"connect_host"`
	Nodes       []stowawayNode     `json:"nodes"`
	Console     []string           `json:"console"`
	Ready       bool               `json:"ready"`
	Message     string             `json:"message,omitempty"`
	Error       string             `json:"error,omitempty"`
}

type stowawayActionResult struct {
	OK     bool   `json:"ok"`
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
}

type stowawayUploadResult struct {
	OK         bool   `json:"ok"`
	Output     string `json:"output"`
	Error      string `json:"error,omitempty"`
	RemotePath string `json:"remote_path,omitempty"`
	Size       int64  `json:"size,omitempty"`
}

type stowawayManager struct {
	s       *Server
	dataDir string
	spawn   func(argv []string, cwd string) (stowawayProcess, error)
	opMu    sync.Mutex
	mu      sync.Mutex
	session *stowawaySession
}

func newStowawayManager(s *Server, dataDir string) *stowawayManager {
	return &stowawayManager{s: s, dataDir: dataDir}
}

func (m *stowawayManager) configFromDB() stowawayConfig {
	cfg := defaultStowawayConfig()
	if m == nil || m.s == nil || m.s.m == nil || m.s.m.pg == nil {
		return cfg
	}
	get := func(key string) (string, bool) {
		v, ok, err := m.s.m.pg.GetSetting(key)
		if err != nil || !ok {
			return "", false
		}
		return strings.TrimSpace(v), true
	}
	if v, ok := get(settingStowawayListenHost); ok && v != "" {
		cfg.ListenHost = v
	}
	if v, ok := get(settingStowawayListenPort); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			cfg.ListenPort = n
		}
	}
	if v, ok := get(settingStowawaySecret); ok {
		cfg.Secret = v
	}
	if v, ok := get(settingStowawayProtocol); ok && v != "" {
		cfg.Protocol = v
	}
	if v, ok := get(settingStowawayTLS); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.TLS = b
		}
	}
	if v, ok := get(settingStowawayDomain); ok {
		cfg.Domain = v
	}
	if v, ok := get(settingStowawayHeartbeat); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Heartbeat = b
		}
	}
	if v, ok := get(settingStowawayAdvertiseHost); ok {
		cfg.AdvertiseHost = v
	}
	if v, ok := get(settingStowawayAdminPath); ok {
		cfg.AdminPath = v
	}
	return normalizeStowawayConfig(cfg)
}

func (m *stowawayManager) SaveConfig(cfg stowawayConfig) (stowawayConfig, error) {
	if m == nil || m.s == nil || m.s.m == nil || m.s.m.pg == nil {
		return cfg, fmt.Errorf("数据库不可用")
	}
	cfg = normalizeStowawayConfig(cfg)
	if err := validateStowawayConfig(cfg); err != nil {
		return cfg, err
	}
	if m.Running() {
		return cfg, fmt.Errorf("Stowaway Admin 正在运行，请先停止后再修改配置")
	}
	values := map[string]string{
		settingStowawayListenHost:    cfg.ListenHost,
		settingStowawayListenPort:    strconv.Itoa(cfg.ListenPort),
		settingStowawaySecret:        cfg.Secret,
		settingStowawayProtocol:      cfg.Protocol,
		settingStowawayTLS:           strconv.FormatBool(cfg.TLS),
		settingStowawayDomain:        cfg.Domain,
		settingStowawayHeartbeat:     strconv.FormatBool(cfg.Heartbeat),
		settingStowawayAdvertiseHost: cfg.AdvertiseHost,
		settingStowawayAdminPath:     cfg.AdminPath,
	}
	for k, v := range values {
		if err := m.s.m.pg.SetSetting(k, v); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func (m *stowawayManager) sessionPtr() *stowawaySession {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

func (m *stowawayManager) Running() bool {
	sess := m.sessionPtr()
	return sess != nil && !sess.Exited()
}

func (m *stowawayManager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session != nil {
		if !m.session.Exited() {
			return fmt.Errorf("Stowaway Admin 已在运行")
		}
		_ = m.session.Close()
		m.session = nil
	}
	cfg := m.configFromDB()
	if err := validateStowawayConfig(cfg); err != nil {
		return err
	}
	cfg = normalizeStowawayConfig(cfg)
	adminBin, err := stowawayExtractAdminBinary(m.dataDir, cfg.AdminPath)
	if err != nil {
		return err
	}
	argv := append([]string{adminBin}, cfg.AdminArgs()...)
	spawn := m.spawn
	if spawn == nil {
		spawn = startStowawayProcess
	}
	proc, err := spawn(argv, filepath.Dir(adminBin))
	if err != nil {
		return fmt.Errorf("启动 Stowaway Admin 失败: %w", err)
	}
	sess := newStowawaySession(proc, cfg)
	// 等待 admin 打印监听提示或直接收到 Agent 连接；若进程立刻退出则回传控制台信息。
	deadline := time.Now().Add(4 * time.Second)
	for {
		if sess.Exited() {
			tail := sess.tailText(8)
			_ = sess.Close()
			return fmt.Errorf("Stowaway Admin 启动后退出: %s", tail)
		}
		text := sess.AllScreenText()
		if strings.Contains(text, "Waiting for new connection") || strings.Contains(text, "Connection from node") || sess.ConsoleReady() {
			break
		}
		if time.Now().After(deadline) {
			tail := sess.tailText(8)
			_ = sess.Close()
			return fmt.Errorf("Stowaway Admin 启动超时: %s", tail)
		}
		time.Sleep(20 * time.Millisecond)
	}
	m.session = sess
	return nil
}

func (m *stowawayManager) Stop() error {
	m.mu.Lock()
	sess := m.session
	m.session = nil
	m.mu.Unlock()
	if sess != nil {
		return sess.Close()
	}
	return nil
}

func (m *stowawayManager) Status(force bool) stowawayStatus {
	cfg := normalizeStowawayConfig(m.configFromDB())
	addresses := fileServerDetectedAddresses()
	if addresses == nil {
		addresses = []string{}
	}
	st := stowawayStatus{
		Config:      cfg.view(),
		ListenAddr:  cfg.ListenArg(),
		Addresses:   addresses,
		ConnectHost: stowawayConnectHost(cfg, addresses),
		Nodes:       []stowawayNode{},
		Console:     []string{},
	}
	sess := m.sessionPtr()
	if sess == nil {
		st.Message = "Admin 未启动"
		return st
	}
	if sess.Exited() {
		st.Error = "Stowaway Admin 进程已退出（所有 Agent 断开后 Admin 会自动退出），请右键 Admin 重新启动"
		st.Message = "Admin 进程已退出"
		st.Console = sess.ConsoleLines(200)
		return st
	}
	st.Running = true
	st.PID = sess.PID()
	st.StartedAt = sess.StartedAt().Format(time.RFC3339)
	sess.ScanEvents()
	if force {
		_ = sess.RefreshTopology(true)
	} else if sess.TopologyDirty() {
		_ = sess.RefreshTopology(false)
	}
	st.Nodes = sess.Nodes()
	st.Console = sess.ConsoleLines(200)
	st.Ready = sess.ConsoleReady()
	switch {
	case !st.Ready:
		st.Message = "等待第一层 Agent 主动连接 Admin；连接成功后自动进入控制台并显示节点图"
	case len(st.Nodes) == 0:
		st.Message = "控制台已就绪，正在同步节点拓扑"
	}
	return st
}

func (m *stowawayManager) Refresh() stowawayStatus {
	sess := m.sessionPtr()
	if sess != nil && !sess.Exited() {
		_ = sess.RefreshTopology(true)
	}
	return m.Status(false)
}

func (m *stowawayManager) Hint(req stowawayHintRequest) (stowawayHint, error) {
	cfg := normalizeStowawayConfig(m.configFromDB())
	addresses := fileServerDetectedAddresses()
	connectHost := stowawayConnectHost(cfg, addresses)
	var nodes []stowawayNode
	if sess := m.sessionPtr(); sess != nil && !sess.Exited() {
		sess.ScanEvents()
		if req.NodeID != nil && sess.TopologyDirty() {
			_ = sess.RefreshTopology(false)
		}
		nodes = sess.Nodes()
	}
	return stowawayBuildHint(cfg, connectHost, nodes, req)
}

func (m *stowawayManager) activeSession() (*stowawaySession, error) {
	sess := m.sessionPtr()
	if sess == nil || sess.Exited() {
		return nil, errStowawayNotRunning
	}
	return sess, nil
}

func (m *stowawayManager) requireNode(id int) (*stowawaySession, error) {
	sess, err := m.activeSession()
	if err != nil {
		return nil, err
	}
	nodes := sess.Nodes()
	if len(nodes) == 0 {
		return nil, fmt.Errorf("当前没有在线节点，请刷新节点图后重试")
	}
	for _, n := range nodes {
		if n.ID == id {
			return sess, nil
		}
	}
	return nil, fmt.Errorf("节点 %d 不存在或已离线", id)
}

func (m *stowawayManager) NodeExec(id int, command string) (string, error) {
	return m.NodeExecTimeout(id, command, 0)
}

// NodeExecTimeout 执行节点 shell 命令；timeout<=0 使用默认超时（30 分钟）。
func (m *stowawayManager) NodeExecTimeout(id int, command string, timeout time.Duration) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	if timeout <= 0 {
		timeout = stowawayExecDefaultTimeout
	}
	return sess.NodeExecTimeout(id, command, timeout)
}

func (m *stowawayManager) NodeMemo(id int, memo string) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeMemo(id, memo)
}

func (m *stowawayManager) NodeListen(id int, mode int, addr string) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeListen(id, mode, addr)
}

func (m *stowawayManager) NodeConnect(id int, addr string) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeConnect(id, addr)
}

func (m *stowawayManager) NodeSocks(id int, listenAddr, username, password string) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeSocks(id, listenAddr, username, password)
}

func (m *stowawayManager) NodeStopSocks(id int) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeStopSocks(id)
}

func (m *stowawayManager) NodeForward(id int, lport int, remoteAddr string) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeForward(id, lport, remoteAddr)
}

func (m *stowawayManager) NodeStopForward(id int) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeStopForward(id)
}

func (m *stowawayManager) NodeBackward(id int, rport, lport int) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeBackward(id, rport, lport)
}

func (m *stowawayManager) NodeStopBackward(id int) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeStopBackward(id)
}

func (m *stowawayManager) NodeShutdown(id int) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeShutdown(id)
}

func (m *stowawayManager) NodeStatus(id int) (stowawayNodeStatus, string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return stowawayNodeStatus{Forwards: []stowawayForwardEntry{}, Backwards: []stowawayBackwardEntry{}}, "", err
	}
	return sess.NodeStatus(id)
}

func (m *stowawayManager) NodeUpload(id int, localPath, remotePath string) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeUpload(id, localPath, remotePath)
}

// stowawayJoinRemotePath 把上传文件名拼接到远程目录路径，尽量保留目录原有的分隔符风格。
func stowawayJoinRemotePath(dir, filename string) string {
	dir = strings.TrimSpace(dir)
	filename = strings.TrimSpace(filename)
	if dir == "" {
		return filename
	}
	if filename == "" {
		return dir
	}
	if strings.HasSuffix(dir, "/") || strings.HasSuffix(dir, "\\") {
		return dir + filename
	}
	if strings.Contains(dir, "\\") && !strings.Contains(dir, "/") {
		return dir + "\\" + filename
	}
	return dir + "/" + filename
}

// resolveStowawayUploadPath 解析上传远程路径：
//   - 以 / 或 \ 结尾的路径按目录处理，直接拼接文件名；
//   - 其余路径原样使用（后续由 NodeUploadFile 在实际为目录时自动重试拼接）。
func resolveStowawayUploadPath(remotePath, filename string) string {
	if strings.HasSuffix(remotePath, "/") || strings.HasSuffix(remotePath, "\\") {
		return stowawayJoinRemotePath(remotePath, filename)
	}
	return remotePath
}

func stowawayUploadCreateFailed(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unable to create file")
}

func stowawayUploadErrorWithHint(err error) error {
	if err == nil {
		return nil
	}
	if stowawayUploadCreateFailed(err) {
		return fmt.Errorf("%s（目标机无法创建该文件：请确认远程路径是可写的完整文件路径或目标机上已存在且可写的目录；填写目录会自动拼接文件名，路径不能包含空格）", err.Error())
	}
	return err
}

// NodeUploadFile 上传文件到节点，并根据上传文件名处理“远程保存路径为目录”的场景：
//   - remotePath 以 / 或 \ 结尾：视为目录，直接拼接 filename 后上传；
//   - remotePath 不带结尾分隔符：先原样上传；若 Stowaway 报 Unable to create file
//     （常见于 remotePath 实际是已存在目录），自动拼接 filename 重试一次。
//
// 返回最终使用的远程路径 resolvedRemote。
func (m *stowawayManager) NodeUploadFile(id int, localPath, remotePath, filename string) (out string, resolvedRemote string, err error) {
	resolvedRemote = resolveStowawayUploadPath(remotePath, filename)
	var verr error
	resolvedRemote, verr = validateStowawayRemotePath("远程路径", resolvedRemote)
	if verr != nil {
		return "", resolvedRemote, verr
	}
	out, err = m.NodeUpload(id, localPath, resolvedRemote)
	if err == nil {
		return out, resolvedRemote, nil
	}
	if resolvedRemote == remotePath && filename != "" && stowawayUploadCreateFailed(err) {
		if candidate := stowawayJoinRemotePath(remotePath, filename); candidate != resolvedRemote {
			if out2, err2 := m.NodeUpload(id, localPath, candidate); err2 == nil {
				return out2, candidate, nil
			}
		}
	}
	return out, resolvedRemote, stowawayUploadErrorWithHint(err)
}

func (m *stowawayManager) NodeDownload(id int, remotePath, localPath string) (string, error) {
	sess, err := m.requireNode(id)
	if err != nil {
		return "", err
	}
	return sess.NodeDownload(id, remotePath, localPath)
}

func (m *stowawayManager) transferDir() (string, error) {
	base := strings.TrimSpace(m.dataDir)
	if base == "" {
		base = filepath.Join(os.TempDir(), "pojun-stowaway")
	}
	dir := filepath.Join(base, "stowaway", "transfer")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建文件传输临时目录失败: %w", err)
	}
	return dir, nil
}

// ---------------------------------------------------------------------------
// 参数校验
// ---------------------------------------------------------------------------

func validateStowawayHostPort(field, raw string, allowPortOnly bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%s 不能为空", field)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%s 不能包含空白或控制字符", field)
		}
	}
	if allowPortOnly {
		if n, err := strconv.Atoi(raw); err == nil {
			if n < 1 || n > 65535 {
				return "", fmt.Errorf("%s 端口必须在 1-65535 之间", field)
			}
			return strconv.Itoa(n), nil
		}
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("%s 格式应为 主机:端口", field)
	}
	if host == "" {
		return "", fmt.Errorf("%s 必须包含主机地址", field)
	}
	if err := validateStowawayHostToken(field+"主机", host); err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("%s 端口必须在 1-65535 之间", field)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func validateStowawaySocksAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "0.0.0.0:1080", nil
	}
	if _, err := strconv.Atoi(raw); err == nil {
		n, _ := strconv.Atoi(raw)
		if n < 1 || n > 65535 {
			return "", fmt.Errorf("SOCKS 监听端口必须在 1-65535 之间")
		}
		return raw, nil
	}
	// 允许 host:port（主机可为空，表示 0.0.0.0）。
	addr, err := validateStowawayHostPort("SOCKS 监听地址", raw, false)
	if err == nil {
		return addr, nil
	}
	if strings.HasPrefix(raw, ":") {
		port, perr := strconv.Atoi(raw[1:])
		if perr == nil && port >= 1 && port <= 65535 {
			return "0.0.0.0:" + strconv.Itoa(port), nil
		}
	}
	return "", err
}

func validateStowawayToken(field, raw string, required bool) (string, error) {
	if raw == "" {
		if required {
			return "", fmt.Errorf("%s 不能为空", field)
		}
		return "", nil
	}
	if len(raw) > 128 {
		return "", fmt.Errorf("%s 过长", field)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%s 不能包含空白或控制字符", field)
		}
	}
	return raw, nil
}

func validateStowawayRemotePath(field, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%s 不能为空", field)
	}
	if len(raw) > 512 {
		return "", fmt.Errorf("%s 过长", field)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%s 不能包含空白或控制字符", field)
		}
	}
	return raw, nil
}

func isStowawayNotRunning(err error) bool {
	return errors.Is(err, errStowawayNotRunning) || errors.Is(err, errStowawayNotConnected)
}
