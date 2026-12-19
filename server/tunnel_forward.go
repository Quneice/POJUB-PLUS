package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/tunnel"
	"github.com/chu0119/pojun/webshell"
)

// 10：Webshell 正向代理（Neo-reGeorg 风格 PHP Eval 隧道 / SUO5 HTTP 隧道）。
// 所有本地监听只绑 127.0.0.1；每个被代理目标在建立连接前经 tunnelScopeChecker
// 做任务 scope 硬检查（fail-closed + scope_violations 记账）。

const (
	reverseProxyKind  = "reverse_proxy"
	tunnelKindForward = "forward_proxy"
	neoregAdapter     = "neoreg-php"
)

type activeForwardTunnel struct {
	TunnelID  int64
	SessionID int64
	TaskID    int64
	Adapter   string
	Proxy     *tunnel.ForwardProxy
	Backend   tunnel.Backend
	// Cleanup runs after the local listener stops (e.g. kill the SUO5 CLI child
	// process and remove its uploaded server script from the target).
	Cleanup   func(context.Context) error
	StartedAt time.Time
}

// tunnelScopeChecker enforces the task's approved scope per proxied target
// (host:port). Fail-closed on lookup errors and records scope_violations.
type tunnelScopeChecker struct {
	s      *Server
	taskID int64
}

func (c tunnelScopeChecker) Check(target string) (bool, string) {
	host := strings.TrimSpace(target)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false, "目标为空"
	}
	if c.s == nil || c.s.m == nil || c.s.m.Assets() == nil {
		return false, "资产库未初始化，无法校验目标是否在授权范围内"
	}
	as := c.s.m.Assets()
	allowed, hasScope, err := as.ScopeAllowsHost(c.taskID, host)
	if err != nil {
		as.RecordScopeViolationBestEffort(c.taskID, db.ScopeViolationHTTP, host, 0, "隧道代理 scope 读取失败，连接已拒绝")
		return false, fmt.Sprintf("无法校验目标 %s 是否在授权范围内（%v）", host, err)
	}
	if !hasScope || allowed {
		return true, ""
	}
	as.RecordScopeViolationBestEffort(c.taskID, db.ScopeViolationHTTP, host, 0, "隧道代理目标不在本任务已批准范围，连接已拒绝")
	return false, fmt.Sprintf("目标 %s 不在本任务 scope 内", host)
}

func (s *Server) tunnelChecker(taskID int64) tunnel.TargetChecker {
	if taskID <= 0 || s == nil || s.m == nil || s.m.Assets() == nil {
		return nil
	}
	return tunnelScopeChecker{s: s, taskID: taskID}
}

func webshellSupportsPHPTunnel(shellType string) bool {
	switch webshell.NormalizeType(shellType) {
	case webshell.KindPHP, webshell.KindPHPXor, webshell.KindBehinderPHP, webshell.KindPHPEnc:
		return true
	}
	return false
}

func webshellTunnelUnsupportedReason(sess *webshellRow) string {
	if sess == nil {
		return "会话不存在"
	}
	if webshellSupportsPHPTunnel(sess.ShellType) {
		return ""
	}
	return fmt.Sprintf("该会话类型 %s（%s）暂不支持 neoreg 正向代理；Neo-reGeorg 隧道支持 PHP Eval 类会话（php / behinder_php / phpxor / phpenc），SUO5 HTTP 隧道支持 PHP/JSP/ASPX Eval 类会话（php / behinder_php / phpxor / phpenc / aspx / jspjs / jspenc），phpcmd 仅命令执行请先在目标落地 Eval 类 Webshell",
		sess.ShellType, sess.Lang)
}

// newTunnelHTTPClient builds an HTTP client with a cookie jar so PHP sessions
// (PHPSESSID) persist across the tunnel's CONNECT/READ/WRITE/DISCONNECT Eval
// requests. No client Timeout is set because the CONNECT request is long-lived.
func (s *Server) newTunnelHTTPClient() (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	tr := proxyTransport(s.m.ProxyAddr(), s.m.ProxyCACert())
	if tr == nil {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{}
		}
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.InsecureSkipVerify = true
	return &http.Client{Jar: jar, Transport: tr}, nil
}

// buildTunnelBackend constructs and validates a PHP WebShell tunnel backend.
func (s *Server) buildTunnelBackend(ctx context.Context, sess *webshellRow) (*tunnel.PHPWebshellBackend, error) {
	if reason := webshellTunnelUnsupportedReason(sess); reason != "" {
		return nil, errors.New(reason)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	secret, err := s.webshellSecretForRow(ctx, sess)
	if err != nil {
		return nil, err
	}
	hc, err := s.newTunnelHTTPClient()
	if err != nil {
		return nil, err
	}
	cfg := webshellParseAuth(sess)
	if strings.TrimSpace(cfg.Platform) == "" {
		cfg.Platform = strings.TrimSpace(sess.Platform)
	}
	client, err := webshell.NewClientConfig(sess.ShellType, sess.URL, cfg, secret, hc)
	if err != nil {
		return nil, err
	}
	backend := tunnel.NewPHPWebshellBackend(client)
	pctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := backend.Ping(pctx); err != nil {
		_ = backend.Close()
		return nil, fmt.Errorf("无法通过该会话建立 PHP 隧道: %w", err)
	}
	return backend, nil
}

// startForwardTunnel starts a loopback SOCKS5+HTTP forward proxy backed by the
// given webshell session, records it in the tunnels ledger, and tracks it in memory.
func (s *Server) startForwardTunnel(ctx context.Context, taskID int64, sess *webshellRow, name string, listenPort int, createdBy string) (*tunnelRow, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("数据库不可用")
	}
	if sess == nil {
		return nil, errors.New("会话不存在")
	}
	if listenPort < 0 || listenPort > 65535 {
		return nil, fmt.Errorf("无效的监听端口: %d", listenPort)
	}
	if err := s.webshellScopeCheck(taskID, sess.URL); err != nil {
		return nil, err
	}
	backend, err := s.buildTunnelBackend(ctx, sess)
	if err != nil {
		return nil, err
	}
	listenAddr := "127.0.0.1:0"
	if listenPort > 0 {
		listenAddr = "127.0.0.1:" + strconv.Itoa(listenPort)
	}
	rootCtx := s.ctx
	if rootCtx == nil {
		rootCtx = context.Background()
	}
	proxy, err := tunnel.StartForwardProxy(rootCtx, backend, tunnel.ProxyOptions{
		ListenAddr:     listenAddr,
		Checker:        s.tunnelChecker(taskID),
		ReadInterval:   50 * time.Millisecond,
		DialTimeout:    12 * time.Second,
		MaxConnections: 64,
	})
	if err != nil {
		_ = backend.Close()
		return nil, err
	}
	addr := proxy.Addr()
	if strings.TrimSpace(name) == "" {
		name = "正向代理 · " + sess.Name
	}
	if strings.TrimSpace(createdBy) == "" {
		createdBy = "ui"
	}
	meta, _ := json.Marshal(map[string]any{
		"proxy_addr": addr, "shell_type": sess.ShellType, "lang": sess.Lang,
		"session_url": sess.URL, "session_task_id": sess.TaskID, "engine": "neoreg-php",
		"created_by": createdBy,
	})
	row, err := s.createTunnel(tunnelInput{
		TaskID: taskID, SessionID: sess.ID, Adapter: neoregAdapter, Kind: tunnelKindForward,
		Name: name, Status: "running", EntryPort: proxy.Port(), Target: sess.URL,
		SocksAddr: "socks5://" + addr, HTTPAddr: "http://" + addr, MetadataJSON: string(meta),
	})
	if err != nil {
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = proxy.Stop(sctx)
		cancel()
		return nil, err
	}
	s.forwardTunnelMu.Lock()
	if s.forwardTunnels == nil {
		s.forwardTunnels = map[int64]*activeForwardTunnel{}
	}
	s.forwardTunnels[row.ID] = &activeForwardTunnel{
		TunnelID: row.ID, SessionID: sess.ID, TaskID: taskID, Adapter: neoregAdapter,
		Proxy: proxy, Backend: backend, StartedAt: time.Now(),
	}
	s.forwardTunnelMu.Unlock()
	s.recordWebshellAudit(sess.ID, sess.TaskID, "tunnel", "tunnel_deploy neoreg -> "+addr, "正向代理已启动（PHP Eval 隧道）", true, 0, 200)
	return row, nil
}

// stopTunnelByID dispatches teardown by tunnel kind: forward proxies stop
// their local listener, reverse proxies kill the remote frpc and clean files.
func (s *Server) stopTunnelByID(ctx context.Context, id int64, reason string) (*tunnelRow, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("数据库不可用")
	}
	row, err := s.getTunnel(id)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, nil
	}
	if row.Kind == reverseProxyKind {
		return s.stopReverseProxyTunnel(ctx, id, reason)
	}
	return s.stopForwardTunnel(ctx, id, reason)
}

func (s *Server) activeForwardTunnelSnapshot() map[int64]*activeForwardTunnel {
	s.forwardTunnelMu.Lock()
	defer s.forwardTunnelMu.Unlock()
	out := make(map[int64]*activeForwardTunnel, len(s.forwardTunnels))
	for id, a := range s.forwardTunnels {
		out[id] = a
	}
	return out
}

// stopForwardTunnel stops a running proxy (if active) and marks the ledger row stopped.
func (s *Server) stopForwardTunnel(ctx context.Context, id int64, reason string) (*tunnelRow, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("数据库不可用")
	}
	s.forwardTunnelMu.Lock()
	active := s.forwardTunnels[id]
	if active != nil {
		delete(s.forwardTunnels, id)
	}
	s.forwardTunnelMu.Unlock()
	row, err := s.getTunnel(id)
	if err != nil {
		return nil, err
	}
	if row == nil && active == nil {
		return nil, nil
	}
	if active != nil {
		sctx := ctx
		if sctx == nil {
			sctx = context.Background()
		}
		if _, ok := sctx.Deadline(); !ok {
			var cancel context.CancelFunc
			sctx, cancel = context.WithTimeout(sctx, 5*time.Second)
			defer cancel()
		}
		if stopErr := active.Proxy.Stop(sctx); stopErr != nil && reason == "" {
			reason = "停止时等待连接收尾超时: " + stopErr.Error()
		}
		if active.Cleanup != nil {
			cctx, ccancel := context.WithTimeout(context.Background(), 8*time.Second)
			if cleanErr := active.Cleanup(cctx); cleanErr != nil && reason == "" {
				reason = "停止后清理失败: " + cleanErr.Error()
			}
			ccancel()
		}
	}
	if row == nil {
		return nil, nil
	}
	if row.Status == "running" || active != nil {
		return s.stopTunnelRow(id, reason)
	}
	return row, nil
}

// stopAllForwardTunnels stops every active proxy on server shutdown and closes
// stale ledger rows. Best-effort, bounded wait.
func (s *Server) stopAllForwardTunnels() {
	if s == nil {
		return
	}
	s.forwardTunnelMu.Lock()
	active := s.forwardTunnels
	s.forwardTunnels = map[int64]*activeForwardTunnel{}
	s.forwardTunnelMu.Unlock()
	var wg sync.WaitGroup
	for _, a := range active {
		wg.Add(1)
		go func(a *activeForwardTunnel) {
			defer wg.Done()
			c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = a.Proxy.Stop(c)
			cancel()
			if a.Cleanup != nil {
				cc, ccancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = a.Cleanup(cc)
				ccancel()
			}
			_, _ = s.stopTunnelRow(a.TunnelID, "服务关闭")
		}(a)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
	}
	_, _ = s.markRunningTunnelsStoppedExceptKind(reverseProxyKind, "服务关闭")
}

// cleanupStaleForwardTunnels closes ledger rows left running by a previous
// process (listeners do not survive restarts).
func (s *Server) cleanupStaleForwardTunnels() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if n, err := s.markRunningTunnelsStoppedExceptKind(reverseProxyKind, "服务重启前隧道监听已失效"); err == nil && n > 0 {
		log.Printf("[tunnel] 启动清理 %d 条残留 running 正向代理台账", n)
	}
}

// sessionTunnelContext resolves the task/context used for a tunnel started by an
// AI tool call or REST request and enforces session ownership.
func (s *Server) sessionTunnelContext(ctx context.Context, sess *webshellRow) (int64, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID > 0 {
		if err := webshellTaskOwnsSession(ri.TaskID, sess); err != nil {
			return 0, err
		}
		return ri.TaskID, nil
	}
	if ri.SessionID != "" {
		if sess.TaskID != 0 {
			return 0, fmt.Errorf("会话 #%d 属于任务 %d，需要任务上下文", sess.ID, sess.TaskID)
		}
		return 0, nil
	}
	if sess.TaskID > 0 {
		return sess.TaskID, nil
	}
	return 0, nil
}

// tunnelFullDTO augments a ledger row with live runtime stats when active.
type tunnelFullDTO struct {
	*TunnelRow
	Active            bool   `json:"active"`
	ProxyAddr         string `json:"proxy_addr,omitempty"`
	ActiveConnections int64  `json:"active_connections"`
	TotalConnections  int64  `json:"total_connections"`
}

func (s *Server) tunnelDTO(row *tunnelRow) tunnelFullDTO {
	dto := tunnelFullDTO{TunnelRow: row}
	if row == nil {
		return dto
	}
	if row.Kind == reverseProxyKind {
		meta := reverseProxyMetaOf(row)
		dto.ProxyAddr = meta.PublicAddr
		if row.Status == "running" {
			dto.Active = true
		}
		return dto
	}
	s.forwardTunnelMu.Lock()
	active := s.forwardTunnels[row.ID]
	s.forwardTunnelMu.Unlock()
	if active != nil {
		dto.Active = true
		dto.ProxyAddr = active.Proxy.Addr()
		dto.ActiveConnections = active.Proxy.ActiveConnections()
		dto.TotalConnections = active.Proxy.TotalConnections()
	}
	return dto
}
