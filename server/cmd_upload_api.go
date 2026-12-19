package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// 命令执行上传文件 REST API 与异步任务管理。

const (
	cmdUploadMaxFileBytes = 128 << 20
	cmdUploadMaxLogLines  = 400
	cmdUploadMaxJobs      = 40
)

type cmdUploadJob struct {
	ID         string
	Status     string // running | success | failed | cancelled
	Phase      string
	Current    int
	Total      int
	Message    string
	Logs       []string
	Result     *cmdUploadResult
	Error      string
	StartedAt  time.Time
	FinishedAt time.Time
	Cancel     context.CancelFunc
}

type cmdUploadJobView struct {
	ID         string           `json:"id"`
	Status     string           `json:"status"`
	Phase      string           `json:"phase"`
	Current    int              `json:"current"`
	Total      int              `json:"total"`
	Message    string           `json:"message"`
	Logs       []string         `json:"logs"`
	Result     *cmdUploadResult `json:"result,omitempty"`
	Error      string           `json:"error,omitempty"`
	StartedAt  string           `json:"started_at"`
	FinishedAt string           `json:"finished_at,omitempty"`
}

// registerCmdUpload mounts the cmd-upload REST routes. Auth is applied by the
// outer handler chain like every other /api route.
func (s *Server) registerCmdUpload(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/cmd-upload/info", s.cmdUploadInfoHandler)
	mux.HandleFunc("POST /api/cmd-upload/run", s.cmdUploadRunHandler)
	mux.HandleFunc("GET /api/cmd-upload/jobs/{id}", s.cmdUploadJobHandler)
	mux.HandleFunc("POST /api/cmd-upload/jobs/{id}/cancel", s.cmdUploadJobCancelHandler)
}

func (s *Server) cmdUploadInfoHandler(w http.ResponseWriter, _ *http.Request) {
	addresses := fileServerDetectedAddresses()
	if addresses == nil {
		addresses = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"marker":        cmdUploadDefaultMarker,
		"addresses":     addresses,
		"methods":       cmdUploadMethodSpecs,
		"max_file_size": cmdUploadMaxFileBytes,
		"requires_task": true,
		"default_options": map[string]any{
			"scheme":               "http",
			"encoding":             "auto",
			"os":                   "auto",
			"method":               "auto",
			"timeout_ms":           cmdUploadDefaultTimeoutMs,
			"chunk_size":           cmdUploadDefaultChunkSize,
			"verify":               cmdUploadDefaultVerify,
			"cleanup":              cmdUploadDefaultCleanup,
			"insecure_skip_verify": cmdUploadDefaultInsecure,
			"use_proxy":            cmdUploadDefaultUseProxy,
		},
		"notes": []string{
			"必须填写任务 ID：平台会校验请求包目标主机与远程下载地址都在该任务的授权 scope 内",
			"在原始 HTTP 请求包中用标记（默认 {{cmd}}）框住命令执行位置，例如 cmd={{cmd}}",
			"远程下载方案需要提供目标可访问的下载地址 download_url（平台文件下载服务地址或任务 scope 内主机）；执行下载前会先在目标侧探测连通性，不可达则跳过",
			"内联写入方案不需要目标出网，支持 echo/printf + base64、printf 八进制、certutil/PowerShell base64 等",
		},
	})
}

func cmdUploadFormBool(r *http.Request, name string, def bool) bool {
	if r.MultipartForm != nil {
		if _, ok := r.MultipartForm.Value[name]; !ok {
			return def
		}
	}
	v := strings.TrimSpace(strings.ToLower(r.FormValue(name)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	default:
		return def
	}
}

func (s *Server) cmdUploadRunHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, cmdUploadMaxFileBytes+(8<<20))
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("上传文件超过大小限制（最大 %d MB）", cmdUploadMaxFileBytes>>20))
			return
		}
		writeErr(w, http.StatusBadRequest, "解析上传请求失败: "+err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "缺少待上传文件字段 file")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, cmdUploadMaxFileBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取上传文件失败: "+err.Error())
		return
	}
	if len(data) > cmdUploadMaxFileBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("上传文件超过大小限制（最大 %d MB）", cmdUploadMaxFileBytes>>20))
		return
	}
	opts := cmdUploadDefaultOptions()
	opts.TaskID, _ = strconv.ParseInt(strings.TrimSpace(r.FormValue("task_id")), 10, 64)
	opts.RawRequest = r.FormValue("raw_request")
	opts.RemotePath = r.FormValue("remote_path")
	opts.FileName = header.Filename
	opts.Data = data
	if v := strings.TrimSpace(r.FormValue("marker")); v != "" {
		opts.Marker = v
	}
	if v := strings.TrimSpace(r.FormValue("scheme")); v != "" {
		opts.Scheme = v
	}
	if v := strings.TrimSpace(r.FormValue("encoding")); v != "" {
		opts.Encoding = v
	}
	opts.DownloadURL = r.FormValue("download_url")
	if v := strings.TrimSpace(r.FormValue("os")); v != "" {
		opts.OS = v
	}
	if v := strings.TrimSpace(r.FormValue("method")); v != "" {
		opts.Method = v
	}
	if v := strings.TrimSpace(r.FormValue("timeout_ms")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			opts.TimeoutMs = n
		}
	}
	if v := strings.TrimSpace(r.FormValue("chunk_size")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			opts.ChunkSize = n
		}
	}
	opts.Verify = cmdUploadFormBool(r, "verify", true)
	opts.Cleanup = cmdUploadFormBool(r, "cleanup", true)
	opts.InsecureSkipVerify = cmdUploadFormBool(r, "insecure_skip_verify", true)
	opts.UseProxy = cmdUploadFormBool(r, "use_proxy", true)

	// 同步校验参数 + 任务上下文 + scope（越界/404/终态直接 400，不创建任务）。
	if err := s.cmdUploadPrecheck(opts); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	jobID := "cmdupload-" + cmdUploadRandHex(8)
	job := &cmdUploadJob{
		ID: jobID, Status: "running", Phase: "init", Message: "任务已创建，等待执行",
		Logs: []string{}, StartedAt: time.Now(), Cancel: cancel,
	}
	s.cmdUploadMu.Lock()
	if s.cmdUploadJobs == nil {
		s.cmdUploadJobs = map[string]*cmdUploadJob{}
	}
	s.cmdUploadJobs[jobID] = job
	s.evictCmdUploadJobsLocked()
	s.cmdUploadMu.Unlock()

	s.goBackground(func() {
		defer cancel()
		progress := func(phase string, current, total int, line string) {
			s.updateCmdUploadJob(jobID, phase, current, total, line)
		}
		result := s.cmdUploadRun(ctx, opts, progress)
		s.finishCmdUploadJob(jobID, result, ctx.Err() != nil)
	})
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

// stopCmdUploadJobs cancels every still-running upload job (called on Close).
func (s *Server) stopCmdUploadJobs() {
	if s == nil {
		return
	}
	s.cmdUploadMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(s.cmdUploadJobs))
	for _, j := range s.cmdUploadJobs {
		if j.Status == "running" && j.Cancel != nil {
			cancels = append(cancels, j.Cancel)
		}
	}
	s.cmdUploadMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (s *Server) evictCmdUploadJobsLocked() {
	if len(s.cmdUploadJobs) <= cmdUploadMaxJobs {
		return
	}
	var oldestID string
	var oldest time.Time
	for id, j := range s.cmdUploadJobs {
		if j.Status == "running" {
			continue
		}
		if oldestID == "" || j.StartedAt.Before(oldest) {
			oldestID = id
			oldest = j.StartedAt
		}
	}
	if oldestID != "" {
		delete(s.cmdUploadJobs, oldestID)
	}
}

func (s *Server) updateCmdUploadJob(id, phase string, current, total int, line string) {
	line = strings.TrimSpace(line)
	if len(line) > 500 {
		line = line[:500] + "…"
	}
	s.cmdUploadMu.Lock()
	defer s.cmdUploadMu.Unlock()
	job := s.cmdUploadJobs[id]
	if job == nil || job.Status != "running" {
		return
	}
	if phase != "" {
		job.Phase = phase
		job.Current = current
		job.Total = total
		if line != "" {
			job.Message = line
		}
	}
	if line == "" {
		return
	}
	appendLine := phase == "" || current <= 1 || current == total || total <= 20 || current%25 == 0
	if appendLine {
		job.Logs = append(job.Logs, line)
		if len(job.Logs) > cmdUploadMaxLogLines {
			job.Logs = job.Logs[len(job.Logs)-cmdUploadMaxLogLines:]
		}
	}
}

func (s *Server) finishCmdUploadJob(id string, result cmdUploadResult, cancelled bool) {
	s.cmdUploadMu.Lock()
	defer s.cmdUploadMu.Unlock()
	job := s.cmdUploadJobs[id]
	if job == nil {
		return
	}
	resCopy := result
	job.Result = &resCopy
	job.FinishedAt = time.Now()
	job.Cancel = nil
	if result.Success {
		job.Status = "success"
		job.Error = ""
		job.Phase = "done"
		job.Message = result.Message
	} else if cancelled || result.Error == "已取消上传" {
		job.Status = "cancelled"
		job.Error = "已取消上传"
		job.Phase = "cancelled"
		job.Message = "任务已取消"
	} else {
		job.Status = "failed"
		job.Error = result.Error
		job.Phase = "failed"
		job.Message = result.Error
	}
	if len(result.Steps) > 0 {
		last := result.Steps[len(result.Steps)-1]
		line := fmt.Sprintf("[%s] %s", last.Status, last.Title)
		if last.Detail != "" {
			line += "：" + last.Detail
		}
		job.Logs = append(job.Logs, line)
		if len(job.Logs) > cmdUploadMaxLogLines {
			job.Logs = job.Logs[len(job.Logs)-cmdUploadMaxLogLines:]
		}
	}
}

func (s *Server) cmdUploadJobHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	s.cmdUploadMu.Lock()
	job := s.cmdUploadJobs[id]
	var view cmdUploadJobView
	if job != nil {
		view = cmdUploadJobView{
			ID: job.ID, Status: job.Status, Phase: job.Phase,
			Current: job.Current, Total: job.Total, Message: job.Message,
			Logs: append([]string(nil), job.Logs...), Result: job.Result,
			Error: job.Error, StartedAt: job.StartedAt.Format(time.RFC3339),
		}
		if !job.FinishedAt.IsZero() {
			view.FinishedAt = job.FinishedAt.Format(time.RFC3339)
		}
	}
	s.cmdUploadMu.Unlock()
	if job == nil {
		writeErr(w, http.StatusNotFound, "任务不存在或已过期")
		return
	}
	if view.Logs == nil {
		view.Logs = []string{}
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) cmdUploadJobCancelHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	s.cmdUploadMu.Lock()
	job := s.cmdUploadJobs[id]
	var cancel context.CancelFunc
	status := ""
	if job != nil {
		status = job.Status
	}
	if job != nil && job.Status == "running" {
		cancel = job.Cancel
		job.Message = "正在取消…"
	}
	s.cmdUploadMu.Unlock()
	if job == nil {
		writeErr(w, http.StatusNotFound, "任务不存在或已过期")
		return
	}
	if cancel == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status})
		return
	}
	cancel()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
