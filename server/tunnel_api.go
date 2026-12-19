package server

import (
	"net/http"
	"strconv"
	"strings"
)

// 10：隧道 / 正向代理 / 反向代理 REST 接口。

func tunnelPathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的隧道 id")
		return 0, false
	}
	return id, true
}

func (s *Server) tunnelListHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	q := r.URL.Query()
	var taskID, sessionID int64
	if v := strings.TrimSpace(q.Get("task_id")); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			taskID = id
		}
	}
	if v := strings.TrimSpace(q.Get("session_id")); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			sessionID = id
		}
	}
	includeGlobal := q.Get("include_global") != "0" && q.Get("include_global") != "false"
	rows, err := s.listTunnelsFiltered(taskID, includeGlobal, sessionID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	items := make([]tunnelFullDTO, 0, len(rows))
	for _, row := range rows {
		items = append(items, s.tunnelDTO(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (s *Server) tunnelCreateHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	var req struct {
		SessionID  int64  `json:"session_id"`
		TaskID     int64  `json:"task_id"`
		Name       string `json:"name"`
		ListenPort int    `json:"listen_port"`
		Adapter    string `json:"adapter"`
		Mode       string `json:"mode"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.SessionID <= 0 {
		writeErr(w, http.StatusBadRequest, "session_id 必填")
		return
	}
	sess, _, err := s.webshellByID(req.SessionID)
	if err != nil || sess == nil {
		writeErr(w, http.StatusNotFound, "会话不存在")
		return
	}
	if _, aerr := resolveForwardTunnelAdapter(sess, req.Adapter); aerr != nil {
		writeErr(w, http.StatusBadRequest, aerr.Error())
		return
	}
	taskID := req.TaskID
	if taskID <= 0 {
		taskID = sess.TaskID
	}
	if sess.TaskID > 0 && taskID != sess.TaskID {
		writeErr(w, http.StatusBadRequest, "会话属于其他任务，不能在该任务下启动正向代理")
		return
	}
	if taskID > 0 {
		if t, terr := s.m.pg.GetTask(taskID); terr != nil || t == nil {
			writeErr(w, http.StatusBadRequest, "任务不存在")
			return
		}
	}
	row, err := s.startForwardTunnelAdapter(r.Context(), taskID, sess, req.Name, req.ListenPort, req.Adapter, req.Mode, "ui")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"tunnel": s.tunnelDTO(row)})
}

func (s *Server) reverseProxyCreateHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	var req struct {
		SessionID    int64  `json:"session_id"`
		TaskID       int64  `json:"task_id"`
		Name         string `json:"name"`
		ProxyType    string `json:"proxy_type"`
		LocalIP      string `json:"local_ip"`
		LocalPort    int    `json:"local_port"`
		RemotePort   int    `json:"remote_port"`
		CustomDomain string `json:"custom_domain"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.SessionID <= 0 {
		writeErr(w, http.StatusBadRequest, "session_id 必填")
		return
	}
	sess, _, err := s.webshellByID(req.SessionID)
	if err != nil || sess == nil {
		writeErr(w, http.StatusNotFound, "会话不存在")
		return
	}
	taskID := req.TaskID
	if taskID <= 0 {
		taskID = sess.TaskID
	}
	if sess.TaskID > 0 && taskID != sess.TaskID {
		writeErr(w, http.StatusBadRequest, "会话属于其他任务，不能在该任务下启动反向代理")
		return
	}
	if taskID > 0 {
		if t, terr := s.m.pg.GetTask(taskID); terr != nil || t == nil {
			writeErr(w, http.StatusBadRequest, "任务不存在")
			return
		}
	}
	row, err := s.startReverseProxy(r.Context(), taskID, sess, reverseProxyRequest{
		Name: req.Name, ProxyType: req.ProxyType, LocalIP: req.LocalIP, LocalPort: req.LocalPort,
		RemotePort: req.RemotePort, CustomDomain: req.CustomDomain,
	}, "ui")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"tunnel": s.tunnelDTO(row)})
}

func (s *Server) tunnelGetHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := tunnelPathID(w, r)
	if !ok {
		return
	}
	row, err := s.getTunnel(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if row == nil {
		writeErr(w, http.StatusNotFound, "隧道不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tunnel": s.tunnelDTO(row)})
}

func (s *Server) tunnelDeleteHandler(w http.ResponseWriter, r *http.Request) {
	_, _ = strconv.ParseInt(r.PathValue("id"), 10, 64)
	s.tunnelStopCommon(w, r)
}

func (s *Server) tunnelStopHandler(w http.ResponseWriter, r *http.Request) {
	s.tunnelStopCommon(w, r)
}

func (s *Server) tunnelStopCommon(w http.ResponseWriter, r *http.Request) {
	id, ok := tunnelPathID(w, r)
	if !ok {
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	row, err := s.stopTunnelByID(r.Context(), id, "user stop")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if row == nil {
		writeErr(w, http.StatusNotFound, "隧道不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tunnel": s.tunnelDTO(row)})
}
