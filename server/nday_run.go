package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
	ndaylib "github.com/chu0119/pojun/nday"
)

// validateNdayTarget accepts exactly one http(s) URL. Lists, ports-only values,
// whitespace and bare hosts are rejected before scope checks.
func validateNdayTarget(target string) error {
	t := strings.TrimSpace(target)
	if t == "" || t != target {
		return fmt.Errorf("target 必须是一个不含首尾空白的单个 URL")
	}
	if strings.ContainsAny(t, " \t\r\n,") {
		return fmt.Errorf("target 只能是一个 URL，不能是列表/多个目标")
	}
	u, err := url.Parse(t)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("target 必须是 http(s) URL")
	}
	return nil
}

// ndayScopeCheck enforces the task's approved scope against the target host
// before any POC executes. Fail-closed on lookup errors and records
// scope_violations; legacy tasks with no explicit scope rows stay compatible
// (hasScope=false → allow), matching Pojun's scope invariants.
func (s *Server) ndayScopeCheck(taskID int64, target string) error {
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("target 无法解析主机名")
	}
	host := u.Hostname()
	if s == nil || s.m == nil || s.m.Assets() == nil {
		return fmt.Errorf("资产库未初始化，无法校验目标是否在授权范围内")
	}
	as := s.m.Assets()
	allowed, hasScope, err := as.ScopeAllowsHost(taskID, host)
	if err != nil {
		as.RecordScopeViolationBestEffort(taskID, db.ScopeViolationHTTP, host, 0, "nday_run_poc scope 读取失败，运行已拒绝")
		return fmt.Errorf("无法校验目标 %s 是否在授权范围内（%v）", host, err)
	}
	if !hasScope || allowed {
		return nil
	}
	as.RecordScopeViolationBestEffort(taskID, db.ScopeViolationHTTP, host, 0, "nday_run_poc 目标不在本任务已批准范围，运行已拒绝")
	return fmt.Errorf("目标 %s 不在本任务 scope 内（POC 运行要求目标在任务 scope 内）", host)
}

// runNdayPoc performs all hard pre-flight checks before executing a ready POC:
// task exists and is not terminal, single URL, task scope, and per-task
// concurrency. Approval for agent-invoked runs is enforced by the builtin ask
// rule "[内置] Nday POC 运行审批" (intercept seed v8) on nday_run_poc; GUI runs
// are human-initiated.
func (s *Server) runNdayPoc(ctx context.Context, pocID, taskID int64, target string, timeout time.Duration) (*ndaylib.RunResult, error) {
	st := s.ndayStore()
	if st == nil {
		return nil, fmt.Errorf("Nday 索引库未初始化")
	}
	poc, err := st.GetPoc(pocID)
	if err != nil {
		return nil, fmt.Errorf("POC 不存在")
	}
	switch poc.Status {
	case ndaylib.PocReady:
	case ndaylib.PocDisabled:
		return nil, fmt.Errorf("POC 已禁用")
	default:
		return nil, fmt.Errorf("POC 状态为 %q，只有 ready 的 POC 才能运行", poc.Status)
	}
	if taskID <= 0 {
		return nil, fmt.Errorf("需要任务上下文才能运行 POC")
	}
	pt, err := s.m.pg.GetTask(taskID)
	if err != nil || pt == nil {
		return nil, fmt.Errorf("任务 %d 不存在", taskID)
	}
	if db.IsTerminal(pt.Status) {
		return nil, fmt.Errorf("任务 %d 已结束，不能运行 POC", taskID)
	}
	if err := validateNdayTarget(target); err != nil {
		return nil, err
	}
	if err := s.ndayScopeCheck(taskID, target); err != nil {
		return nil, err
	}
	language := poc.Language
	if language == "" {
		language = ndaylib.PocLanguagePython
	}
	python := ""
	nucleiPath := ""
	switch language {
	case ndaylib.PocLanguagePython:
		python = s.pythonInterpreter()
		if python == "" {
			return nil, fmt.Errorf("未检测到 Python 解释器，无法运行 POC")
		}
	case ndaylib.PocLanguageNuclei:
		nucleiPath, _ = s.nucleiInfo()
		if nucleiPath == "" {
			return nil, fmt.Errorf("未检测到 nuclei，可在 Nday 设置中指定 nuclei 可执行文件路径")
		}
	default:
		return nil, fmt.Errorf("不支持的 POC 语言 %q", language)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if timeout > 120*time.Second {
		timeout = 120 * time.Second
	}

	s.ndayRunMu.Lock()
	if s.ndayRunning == nil {
		s.ndayRunning = map[int64]bool{}
	}
	if s.ndayRunning[taskID] {
		s.ndayRunMu.Unlock()
		return nil, fmt.Errorf("该任务已有 POC 在运行，请等待结束")
	}
	s.ndayRunning[taskID] = true
	s.ndayRunMu.Unlock()
	defer func() {
		s.ndayRunMu.Lock()
		delete(s.ndayRunning, taskID)
		s.ndayRunMu.Unlock()
	}()

	runID, err := st.StartPocRun(poc.ID, taskID, target)
	if err != nil {
		return nil, err
	}
	pocPath, err := ndaylib.SafePocPath(st.PocsDir(), poc.CodePath)
	if err != nil {
		_ = st.FinishPocRun(runID, ndaylib.RunError, -1, "", err.Error(), "", "")
		return nil, err
	}
	var res ndaylib.RunResult
	proxyAddr, caCert := "", ""
	if s.m != nil {
		proxyAddr, caCert = s.m.ProxyAddr(), s.m.ProxyCACert()
	}
	if language == ndaylib.PocLanguageNuclei {
		res, err = ndaylib.RunNuclei(ctx, ndaylib.NucleiRunRequest{
			PocPath: pocPath, Target: target, NucleiPath: nucleiPath, Timeout: timeout,
			ProxyAddr: proxyAddr, CACert: caCert,
		})
	} else {
		res, err = ndaylib.RunPoc(ctx, ndaylib.RunRequest{
			PocID: poc.ID, PocPath: pocPath, TaskID: taskID, Target: target, Timeout: timeout,
			PythonPath: python, ProxyAddr: proxyAddr, CACert: caCert,
		})
	}
	if err != nil {
		_ = st.FinishPocRun(runID, ndaylib.RunError, -1, "", err.Error(), "", "")
		return &ndaylib.RunResult{RunID: runID, Status: ndaylib.RunError, Stderr: err.Error()}, nil
	}
	if err := st.FinishPocRun(runID, res.Status, res.ExitCode, res.Stdout, res.Stderr, res.Evidence, res.TrafficHint); err != nil {
		return nil, err
	}
	res.RunID = runID
	return &res, nil
}

func (s *Server) ndayRunPoc(w http.ResponseWriter, r *http.Request) {
	st := s.ndayStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "Nday 索引库未初始化")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的 POC id")
		return
	}
	var req struct {
		TaskID    int64  `json:"task_id"`
		Target    string `json:"target"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效的请求体")
		return
	}
	res, err := s.runNdayPoc(r.Context(), id, req.TaskID, req.Target, time.Duration(req.TimeoutMS)*time.Millisecond)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) ndayListRuns(w http.ResponseWriter, r *http.Request) {
	st := s.ndayStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "Nday 索引库未初始化")
		return
	}
	q := r.URL.Query()
	pocID, _ := strconv.ParseInt(q.Get("poc_id"), 10, 64)
	taskID, _ := strconv.ParseInt(q.Get("task_id"), 10, 64)
	runs, err := st.ListPocRuns(ndaylib.PocRunFilter{
		PocID: pocID, TaskID: taskID,
		Page: atoiDefault(q.Get("page"), 1), PageSize: atoiDefault(q.Get("page_size"), 20),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": runs})
}
