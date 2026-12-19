package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (s *Server) stowawayDataDir() string {
	if strings.TrimSpace(s.dataDir) != "" {
		return s.dataDir
	}
	if s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		return s.m.dir
	}
	return filepath.Join(os.TempDir(), "pojun-stowaway")
}

// stowawayMgr getter（Server 字段见 server.go：stowawayMu / stowawayMgr）。
func (s *Server) stowaway() *stowawayManager {
	s.stowawayMu.Lock()
	defer s.stowawayMu.Unlock()
	if s.stowawayMgr == nil {
		s.stowawayMgr = newStowawayManager(s, s.stowawayDataDir())
	}
	return s.stowawayMgr
}

func parseStowawayNodeID(r *http.Request) (int, error) {
	id, err := strconv.Atoi(strings.TrimSpace(r.PathValue("id")))
	if err != nil || id < 0 {
		return 0, fmt.Errorf("无效的节点 ID")
	}
	return id, nil
}

func stowawaySessionErrorStatus(err error) (int, bool) {
	if err == nil {
		return 0, false
	}
	switch {
	case errors.Is(err, errStowawayNotRunning):
		return http.StatusConflict, true
	case errors.Is(err, errStowawayNotConnected):
		return http.StatusConflict, true
	}
	msg := err.Error()
	if strings.Contains(msg, "不存在或已离线") || strings.Contains(msg, "没有在线节点") {
		return http.StatusNotFound, true
	}
	return 0, false
}

func writeStowawayAction(w http.ResponseWriter, out string, err error) {
	if err == nil {
		writeJSON(w, http.StatusOK, stowawayActionResult{OK: true, Output: out})
		return
	}
	if code, ok := stowawaySessionErrorStatus(err); ok {
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stowawayActionResult{OK: false, Output: out, Error: err.Error()})
}

func decodeStowawayJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		return fmt.Errorf("请求体无效: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Admin 生命周期与配置
// ---------------------------------------------------------------------------

func (s *Server) stowawayStatusHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.stowaway().Status(false))
}

func (s *Server) stowawaySettingsHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	mgr := s.stowaway()
	if mgr.Running() {
		writeErr(w, http.StatusConflict, "Stowaway Admin 正在运行，请先停止后再修改配置")
		return
	}
	var patch stowawayConfigPatch
	if err := decodeStowawayJSON(w, r, &patch); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	next := mgr.configFromDB().applyPatch(patch)
	saved, err := mgr.SaveConfig(next)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	st := mgr.Status(false)
	st.Config = saved.view()
	st.ListenAddr = saved.ListenArg()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) stowawayStartHandler(w http.ResponseWriter, r *http.Request) {
	mgr := s.stowaway()
	if err := mgr.Start(); err != nil {
		if strings.Contains(err.Error(), "已在运行") {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, mgr.Status(false))
}

func (s *Server) stowawayStopHandler(w http.ResponseWriter, r *http.Request) {
	mgr := s.stowaway()
	if err := mgr.Stop(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, mgr.Status(false))
}

func (s *Server) stowawayRefreshHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.stowaway().Refresh())
}

// ---------------------------------------------------------------------------
// 资产与命令提示
// ---------------------------------------------------------------------------

func (s *Server) stowawayAssetsHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": stowawayAssets()})
}

func (s *Server) stowawayAssetDownloadHandler(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	asset, data, err := stowawayAssetByName(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, asset.Name))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) stowawayHintsHandler(w http.ResponseWriter, r *http.Request) {
	var req stowawayHintRequest
	if err := decodeStowawayJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NodeID != nil && *req.NodeID < 0 {
		writeErr(w, http.StatusBadRequest, "无效的节点 ID")
		return
	}
	hint, err := s.stowaway().Hint(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, hint)
}

// ---------------------------------------------------------------------------
// 节点管理
// ---------------------------------------------------------------------------

const stowawayExecMaxTimeoutSec = 7200

type stowawayExecRequest struct {
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeout_sec"`
}

func (s *Server) stowawayNodeExecHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req stowawayExecRequest
	if err := decodeStowawayJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cmd := strings.TrimSpace(req.Command)
	if cmd == "" {
		writeErr(w, http.StatusBadRequest, "命令不能为空")
		return
	}
	if strings.ContainsAny(cmd, "\r\n\x00") {
		writeErr(w, http.StatusBadRequest, "命令仅支持单行文本")
		return
	}
	if lower := strings.ToLower(cmd); lower == "exit" || lower == "logout" || lower == "quit" {
		writeErr(w, http.StatusBadRequest, "请勿直接执行 exit/logout/quit，该命令会关闭当前 shell 会话")
		return
	}
	if req.TimeoutSec < 0 || req.TimeoutSec > stowawayExecMaxTimeoutSec {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("timeout_sec 必须在 1-%d 之间（留空使用默认 30 分钟）", stowawayExecMaxTimeoutSec))
		return
	}
	var timeout time.Duration
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	out, err := s.stowaway().NodeExecTimeout(id, cmd, timeout)
	writeStowawayAction(w, out, err)
}

type stowawayMemoRequest struct {
	Memo string `json:"memo"`
}

func (s *Server) stowawayNodeMemoHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.Method == http.MethodDelete {
		out, err := s.stowaway().NodeMemo(id, "")
		writeStowawayAction(w, out, err)
		return
	}
	var req stowawayMemoRequest
	if err := decodeStowawayJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	memo := strings.TrimSpace(req.Memo)
	if memo == "" {
		writeErr(w, http.StatusBadRequest, "备注内容不能为空")
		return
	}
	if len(memo) > 256 || strings.ContainsAny(memo, "\r\n\x00") {
		writeErr(w, http.StatusBadRequest, "备注不能超过 256 字符且不能包含换行")
		return
	}
	out, err := s.stowaway().NodeMemo(id, memo)
	writeStowawayAction(w, out, err)
}

type stowawayListenRequest struct {
	Mode int    `json:"mode"`
	Addr string `json:"addr"`
}

func (s *Server) stowawayNodeListenHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req stowawayListenRequest
	if err := decodeStowawayJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := req.Mode
	if mode == 0 {
		mode = 1
	}
	if mode < 1 || mode > 3 {
		writeErr(w, http.StatusBadRequest, "监听模式仅支持 1（Normal passive）、2（IPTables Reuse）、3（SOReuse）")
		return
	}
	addr := ""
	if mode == 1 {
		addr, err = validateStowawayHostPort("监听地址", req.Addr, true)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	out, err := s.stowaway().NodeListen(id, mode, addr)
	writeStowawayAction(w, out, err)
}

type stowawayConnectRequest struct {
	Addr string `json:"addr"`
}

func (s *Server) stowawayNodeConnectHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req stowawayConnectRequest
	if err := decodeStowawayJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	addr, err := validateStowawayHostPort("目标地址", req.Addr, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.stowaway().NodeConnect(id, addr)
	writeStowawayAction(w, out, err)
}

type stowawaySocksRequest struct {
	ListenAddr string `json:"listen_addr"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

func (s *Server) stowawayNodeSocksHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req stowawaySocksRequest
	if err := decodeStowawayJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	addr, err := validateStowawaySocksAddr(req.ListenAddr)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := validateStowawayToken("SOCKS 用户名", req.Username, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pass, err := validateStowawayToken("SOCKS 密码", req.Password, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if pass != "" && user == "" {
		writeErr(w, http.StatusBadRequest, "设置 SOCKS 密码前请先填写用户名")
		return
	}
	out, err := s.stowaway().NodeSocks(id, addr, user, pass)
	writeStowawayAction(w, out, err)
}

func (s *Server) stowawayNodeSocksStopHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.stowaway().NodeStopSocks(id)
	writeStowawayAction(w, out, err)
}

type stowawayForwardRequest struct {
	LPort      int    `json:"lport"`
	RemoteAddr string `json:"remote_addr"`
}

func (s *Server) stowawayNodeForwardHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req stowawayForwardRequest
	if err := decodeStowawayJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.LPort < 1 || req.LPort > 65535 {
		writeErr(w, http.StatusBadRequest, "本地监听端口必须在 1-65535 之间")
		return
	}
	remote, err := validateStowawayHostPort("远程地址", req.RemoteAddr, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.stowaway().NodeForward(id, req.LPort, remote)
	writeStowawayAction(w, out, err)
}

func (s *Server) stowawayNodeForwardStopHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.stowaway().NodeStopForward(id)
	writeStowawayAction(w, out, err)
}

type stowawayBackwardRequest struct {
	RPort int `json:"rport"`
	LPort int `json:"lport"`
}

func (s *Server) stowawayNodeBackwardHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req stowawayBackwardRequest
	if err := decodeStowawayJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.RPort < 1 || req.RPort > 65535 {
		writeErr(w, http.StatusBadRequest, "远程监听端口必须在 1-65535 之间")
		return
	}
	if req.LPort < 1 || req.LPort > 65535 {
		writeErr(w, http.StatusBadRequest, "本地目标端口必须在 1-65535 之间")
		return
	}
	out, err := s.stowaway().NodeBackward(id, req.RPort, req.LPort)
	writeStowawayAction(w, out, err)
}

func (s *Server) stowawayNodeBackwardStopHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.stowaway().NodeStopBackward(id)
	writeStowawayAction(w, out, err)
}

func (s *Server) stowawayNodeShutdownHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.stowaway().NodeShutdown(id)
	writeStowawayAction(w, out, err)
}

func (s *Server) stowawayNodeStatusHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	st, _, err := s.stowaway().NodeStatus(id)
	if err != nil {
		if code, ok := stowawaySessionErrorStatus(err); ok {
			writeErr(w, code, err.Error())
			return
		}
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// ---------------------------------------------------------------------------
// 文件上传 / 下载
// ---------------------------------------------------------------------------

const stowawayMaxUploadBytes = 512 << 20

func (s *Server) stowawayNodeUploadHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.stowaway().requireNode(id); err != nil {
		if code, ok := stowawaySessionErrorStatus(err); ok {
			writeErr(w, code, err.Error())
			return
		}
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, stowawayMaxUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "解析上传请求失败: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "缺少上传文件字段 file")
		return
	}
	defer file.Close()
	remotePath, err := validateStowawayRemotePath("远程路径", r.FormValue("remote_path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	dir, err := s.stowaway().transferDir()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := sanitizeFileServerUploadName(header.Filename)
	if name == "" {
		name = "upload.bin"
	}
	if strings.HasSuffix(remotePath, "/") || strings.HasSuffix(remotePath, "\\") {
		joined := stowawayJoinRemotePath(remotePath, name)
		if _, verr := validateStowawayRemotePath("远程路径", joined); verr != nil {
			writeErr(w, http.StatusBadRequest, "远程路径为目录时无法拼接文件名: "+verr.Error())
			return
		}
	}
	localPath := filepath.Join(dir, "up_"+stowawayRandomHex(6)+"_"+name)
	out, err := saveStowawayUpload(file, localPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.Remove(localPath)
	safeLocal, err := stowawayCLISafePath(localPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	result := stowawayUploadResult{RemotePath: remotePath, Size: out}
	msg, resolvedRemote, execErr := s.stowaway().NodeUploadFile(id, safeLocal, remotePath, name)
	if resolvedRemote != "" {
		result.RemotePath = resolvedRemote
	}
	result.Output = msg
	if execErr != nil {
		if code, ok := stowawaySessionErrorStatus(execErr); ok {
			writeErr(w, code, execErr.Error())
			return
		}
		result.OK = false
		result.Error = execErr.Error()
		writeJSON(w, http.StatusOK, result)
		return
	}
	result.OK = true
	writeJSON(w, http.StatusOK, result)
}

func saveStowawayUpload(src multipart.File, dst string) (int64, error) {
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("创建临时上传文件失败: %w", err)
	}
	defer out.Close()
	n, err := io.Copy(out, io.LimitReader(src, stowawayMaxUploadBytes+1))
	if err != nil {
		return 0, fmt.Errorf("写入临时上传文件失败: %w", err)
	}
	if n > stowawayMaxUploadBytes {
		return 0, fmt.Errorf("文件超过 512MB 限制")
	}
	return n, nil
}

func (s *Server) stowawayNodeDownloadHandler(w http.ResponseWriter, r *http.Request) {
	id, err := parseStowawayNodeID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.stowaway().requireNode(id); err != nil {
		if code, ok := stowawaySessionErrorStatus(err); ok {
			writeErr(w, code, err.Error())
			return
		}
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	remotePath, err := validateStowawayRemotePath("远程路径", r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	dir, err := s.stowaway().transferDir()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	localPath := filepath.Join(dir, "dl_"+stowawayRandomHex(8)+".bin")
	defer os.Remove(localPath)
	safeLocal, err := stowawayCLISafePath(localPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, execErr := s.stowaway().NodeDownload(id, remotePath, safeLocal)
	if execErr != nil {
		if code, ok := stowawaySessionErrorStatus(execErr); ok {
			writeErr(w, code, execErr.Error())
			return
		}
		writeErr(w, http.StatusBadGateway, execErr.Error())
		return
	}
	f, err := os.Open(localPath)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "下载失败：未在本地生成文件（请检查远程路径是否存在）")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := path.Base(strings.ReplaceAll(remotePath, "\\", "/"))
	if name == "" || name == "." || name == "/" {
		name = "download.bin"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, escapeStowawayDisposition(name), url.PathEscape(name)))
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func escapeStowawayDisposition(name string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "").Replace(name)
}
