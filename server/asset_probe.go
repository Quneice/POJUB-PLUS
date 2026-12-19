package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 资产探活（15b）。探活刻意做得很浅：只回答「这个资产现在通不通」——
// Web 类资产走 HTTP(S)（任何响应，含 401/403/500，都算 alive），
// host:port 服务与 IP 资产走 TCP，域名资产走 DNS 解析。结果写回
// assets.asset_status + extra.probe，并刷新存活资产的 last_seen。
//
// 网络纪律：HTTP 经 Manager.ProxyAddr() 的当前出口（抓包开 → 录制代理，
// 关 → 全局代理/代理池，未配置 → 直连）；TCP 同样经该代理（SOCKS5 或 HTTP
// CONNECT）；本地回环目标一律直连。带 task_id 的探活额外执行任务已批准范围
// 校验；所有探活先过资产拦截规则（拦截命中的资产跳过，不发起连接）。
const (
	probeHTTPTimeout      = 10 * time.Second
	probeHTTPDialTimeout  = 5 * time.Second
	probeTCPTimeout       = 5 * time.Second
	probeDNSTimeout       = 3 * time.Second
	probePortTimeout      = 3 * time.Second
	probeDNSConcurrency   = 64
	probeDNSCacheTTL      = 5 * time.Minute
	assetProbeConcurrency = 512
	assetProbePageSize    = 1000
)

type probeDNSCacheEntry struct {
	ips     []string
	expires time.Time
}

var (
	probeDNSSem     = make(chan struct{}, probeDNSConcurrency)
	probeDNSCacheMu sync.RWMutex
	probeDNSCache   = map[string]probeDNSCacheEntry{}
)

func probeIsLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) probeProxyURL() (*url.URL, error) {
	if s == nil || s.m == nil {
		return nil, nil
	}
	raw := strings.TrimSpace(s.m.ProxyAddr())
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("出口代理地址无效")
	}
	return u, nil
}

// resolveProbeHost resolves host with bounded concurrency and a short positive
// cache. IPv4 results are preferred to avoid black-holed IPv6 routes.
func resolveProbeHost(ctx context.Context, host string, timeout time.Duration) ([]string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("empty host")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	key := strings.ToLower(host)
	now := time.Now()
	probeDNSCacheMu.RLock()
	if e, ok := probeDNSCache[key]; ok && now.Before(e.expires) {
		ips := append([]string(nil), e.ips...)
		probeDNSCacheMu.RUnlock()
		return ips, nil
	}
	probeDNSCacheMu.RUnlock()

	select {
	case probeDNSSem <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("lookup %s: %w", host, ctx.Err())
	}
	defer func() { <-probeDNSSem }()

	probeDNSCacheMu.RLock()
	if e, ok := probeDNSCache[key]; ok && time.Now().Before(e.expires) {
		ips := append([]string(nil), e.ips...)
		probeDNSCacheMu.RUnlock()
		return ips, nil
	}
	probeDNSCacheMu.RUnlock()

	lctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(lctx, "ip", host)
	if err != nil {
		return nil, err
	}
	v4 := make([]string, 0, len(ips))
	v6 := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	out := append(v4, v6...)
	if len(out) == 0 {
		return nil, fmt.Errorf("lookup %s: no addresses", host)
	}
	probeDNSCacheMu.Lock()
	if len(probeDNSCache) > 50000 {
		probeDNSCache = map[string]probeDNSCacheEntry{}
	}
	probeDNSCache[key] = probeDNSCacheEntry{ips: append([]string(nil), out...), expires: time.Now().Add(probeDNSCacheTTL)}
	probeDNSCacheMu.Unlock()
	return out, nil
}

// dialProbeTarget resolves (cached/limited DNS) and dials directly.
func dialProbeTarget(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := resolveProbeHost(dctx, host, probeDNSTimeout)
	if err != nil {
		if strings.Contains(err.Error(), "lookup ") {
			return nil, fmt.Errorf("dial tcp: %w", err)
		}
		return nil, fmt.Errorf("dial tcp: lookup %s: %w", host, err)
	}
	var lastErr error
	for _, ip := range ips {
		d := net.Dialer{KeepAlive: 30 * time.Second}
		conn, derr := d.DialContext(dctx, "tcp", net.JoinHostPort(ip, port))
		if derr == nil {
			return conn, nil
		}
		lastErr = fmt.Errorf("dial tcp %s: %w", net.JoinHostPort(ip, port), derr)
		if dctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("dial tcp: lookup %s: no addresses", host)
	}
	return nil, lastErr
}

// dialProbeThroughProxy opens a TCP tunnel to addr through an HTTP CONNECT or
// SOCKS5 upstream proxy.
func dialProbeThroughProxy(ctx context.Context, pu *url.URL, addr string, timeout time.Duration) (net.Conn, error) {
	switch strings.ToLower(pu.Scheme) {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if pu.User != nil {
			pw, _ := pu.User.Password()
			auth = &proxy.Auth{User: pu.User.Username(), Password: pw}
		}
		d, err := proxy.SOCKS5("tcp", pu.Host, auth, proxy.Direct)
		if err != nil {
			return nil, err
		}
		dctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if cd, ok := d.(proxy.ContextDialer); ok {
			return cd.DialContext(dctx, "tcp", addr)
		}
		return d.Dial("tcp", addr)
	case "http", "https":
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", pu.Host)
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		var b strings.Builder
		fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
		if pu.User != nil {
			pw, _ := pu.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(pu.User.Username() + ":" + pw))
			fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
		}
		b.WriteString("\r\n")
		if _, err := conn.Write([]byte(b.String())); err != nil {
			conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			conn.Close()
			return nil, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			return nil, fmt.Errorf("代理 CONNECT 返回 %d", resp.StatusCode)
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	default:
		return nil, fmt.Errorf("不支持的代理协议: %s", pu.Scheme)
	}
}

func (s *Server) probeHTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if req == nil || req.URL == nil {
				return nil, nil
			}
			if probeIsLoopbackHost(req.URL.Hostname()) {
				return nil, nil
			}
			return s.probeProxyURL()
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // pentest targets often use self-signed certs
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			if !probeIsLoopbackHost(host) {
				if pu, err := s.probeProxyURL(); err != nil {
					return nil, err
				} else if pu != nil {
					// HTTP proxy: http.Transport dials the proxy itself and
					// sends CONNECT; socks5 is handled by the transport too.
					d := net.Dialer{Timeout: probeHTTPDialTimeout}
					return d.DialContext(ctx, "tcp", pu.Host)
				}
			}
			conn, err := dialProbeTarget(ctx, addr, probeHTTPDialTimeout)
			if err != nil {
				return nil, err
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			return conn, nil
		},
		MaxIdleConns:        1024,
		MaxIdleConnsPerHost: 512,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 4 * time.Second,
	}
}

// dialProbe resolves the egress proxy for one TCP target and dials through it.
func (s *Server) dialProbe(ctx context.Context, addr string, timeout time.Duration) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	var pu *url.URL
	if !probeIsLoopbackHost(host) {
		pu, err = s.probeProxyURL()
		if err != nil {
			return err
		}
	}
	var conn net.Conn
	if pu != nil {
		conn, err = dialProbeThroughProxy(ctx, pu, addr, timeout)
	} else {
		conn, err = dialProbeTarget(ctx, addr, timeout)
	}
	if err != nil {
		return err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	return conn.Close()
}

type assetProbeTarget struct {
	Method string // http|tcp|dns
	Target string
	Ports  []int
}

func assetProbePlan(a *db.Asset) assetProbeTarget {
	if a == nil {
		return assetProbeTarget{}
	}
	switch a.Type {
	case "service":
		if strings.TrimSpace(a.URL) != "" {
			return assetProbeTarget{Method: "http", Target: normalizeProbeURL(a.URL, a.Port)}
		}
		if host := probeFirstNonEmpty(a.Domain, a.IP); host != "" && a.Port != nil {
			return assetProbeTarget{Method: "tcp", Target: net.JoinHostPort(host, strconv.Itoa(*a.Port))}
		}
	case "endpoint":
		if strings.TrimSpace(a.URL) != "" {
			return assetProbeTarget{Method: "http", Target: normalizeProbeURL(a.URL, a.Port)}
		}
	case "root_domain", "subdomain":
		if host := probeFirstNonEmpty(a.Domain, a.RootDomain); host != "" {
			return assetProbeTarget{Method: "dns", Target: host}
		}
	case "app":
		if strings.TrimSpace(a.URL) != "" {
			return assetProbeTarget{Method: "http", Target: normalizeProbeURL(a.URL, a.Port)}
		}
		if host := strings.TrimSpace(a.AppName); looksLikeHost(host) {
			return assetProbeTarget{Method: "dns", Target: host}
		}
	case "ip":
		if a.IP != "" {
			return assetProbeTarget{Method: "tcp", Target: a.IP, Ports: assetProbePorts(a)}
		}
	}
	return assetProbeTarget{}
}

func normalizeProbeURL(raw string, port *int) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		scheme := "http"
		if (port != nil && *port == 443) || strings.HasPrefix(raw, "https.") {
			scheme = "https"
		}
		raw = scheme + "://" + raw
	}
	return raw
}

func assetProbePorts(a *db.Asset) []int {
	var out []int
	for _, p := range a.OpenPorts {
		if len(out) >= 16 {
			break
		}
		switch v := p["port"].(type) {
		case float64:
			out = append(out, int(v))
		case int:
			out = append(out, v)
		case int64:
			out = append(out, int(v))
		case string:
			if n, err := strconv.Atoi(v); err == nil {
				out = append(out, n)
			}
		}
	}
	if len(out) == 0 {
		out = []int{80, 443, 22}
	}
	return out
}

func looksLikeHost(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t\r\n/") {
		return false
	}
	return strings.Contains(s, ".") || net.ParseIP(s) != nil
}

func probeFirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

type probeMemoEntry struct {
	done chan struct{}
	info db.AssetProbeInfo
}

type probeMemo struct {
	mu      sync.Mutex
	entries map[string]*probeMemoEntry
}

func newProbeMemo() *probeMemo { return &probeMemo{entries: map[string]*probeMemoEntry{}} }

func probePanicInfo(r any) db.AssetProbeInfo {
	return db.AssetProbeInfo{Status: "offline", Error: fmt.Sprintf("探活 panic: %v", r), At: time.Now().UTC().Format(time.RFC3339)}
}

func (m *probeMemo) do(key string, fn func() db.AssetProbeInfo) db.AssetProbeInfo {
	if m == nil || key == "" {
		return fn()
	}
	m.mu.Lock()
	if e, ok := m.entries[key]; ok {
		m.mu.Unlock()
		<-e.done
		return e.info
	}
	e := &probeMemoEntry{done: make(chan struct{})}
	m.entries[key] = e
	m.mu.Unlock()
	info := func() (out db.AssetProbeInfo) {
		defer func() {
			if r := recover(); r != nil {
				out = probePanicInfo(r)
			}
		}()
		return fn()
	}()
	m.mu.Lock()
	e.info = info
	close(e.done)
	m.mu.Unlock()
	return info
}

func probeHTTPMemoKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return "http|" + scheme + "|" + strings.ToLower(u.Hostname()) + "|" + port
}

func probeTCPMemoKey(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "tcp|" + strings.ToLower(strings.TrimSpace(addr))
	}
	return "tcp|" + strings.ToLower(host) + ":" + port
}

func (s *Server) probeAssetMemo(ctx context.Context, a *db.Asset, memo *probeMemo) db.AssetProbeInfo {
	if memo == nil {
		return s.probeAssetCore(ctx, a, nil)
	}
	plan := assetProbePlan(a)
	switch plan.Method {
	case "http":
		if key := probeHTTPMemoKey(plan.Target); key != "" {
			return memo.do(key, func() db.AssetProbeInfo { return s.probeAssetCore(ctx, a, nil) })
		}
	case "tcp":
		if len(plan.Ports) == 0 && plan.Target != "" {
			return memo.do(probeTCPMemoKey(plan.Target), func() db.AssetProbeInfo { return s.probeAssetCore(ctx, a, nil) })
		}
	case "dns":
		if host := strings.ToLower(strings.TrimSpace(plan.Target)); host != "" {
			return memo.do("dns|"+host, func() db.AssetProbeInfo { return s.probeAssetCore(ctx, a, nil) })
		}
	}
	return s.probeAssetCore(ctx, a, memo)
}

func (s *Server) probeAssetCore(ctx context.Context, a *db.Asset, memo *probeMemo) db.AssetProbeInfo {
	start := time.Now()
	plan := assetProbePlan(a)
	info := db.AssetProbeInfo{Target: plan.Target, At: time.Now().UTC().Format(time.RFC3339)}
	finish := func(status string) db.AssetProbeInfo {
		info.Status = status
		info.LatencyMS = time.Since(start).Milliseconds()
		return info
	}
	if plan.Method == "" || plan.Target == "" {
		info.Error = "没有可探测的地址（缺少 URL/域名/IP+端口）"
		return finish("offline")
	}
	switch plan.Method {
	case "http":
		return s.probeHTTP(ctx, plan.Target, &info, finish)
	case "tcp":
		info.Method = "tcp"
		ports := plan.Ports
		if len(ports) == 0 {
			if _, _, err := net.SplitHostPort(plan.Target); err == nil {
				if err := s.dialProbe(ctx, plan.Target, probeTCPTimeout); err != nil {
					info.Error = trimProbeError(err.Error())
					return finish("offline")
				}
				return finish("alive")
			}
			ports = []int{80, 443, 22}
		}
		addr, err := s.dialProbeAnyMemo(ctx, plan.Target, ports, memo)
		if err != nil {
			info.Error = trimProbeError(err.Error())
			return finish("offline")
		}
		info.Target = addr
		return finish("alive")
	case "dns":
		info.Method = "dns"
		dctx, cancel := context.WithTimeout(ctx, probeDNSTimeout)
		defer cancel()
		addrs, err := resolveProbeHost(dctx, plan.Target, probeDNSTimeout)
		if err != nil || len(addrs) == 0 {
			if err != nil {
				info.Error = trimProbeError(err.Error())
			} else {
				info.Error = "DNS 无解析结果"
			}
			return finish("offline")
		}
		return finish("alive")
	}
	info.Error = "未知探测方式"
	return finish("offline")
}

func (s *Server) probeHTTP(ctx context.Context, rawURL string, info *db.AssetProbeInfo, finish func(string) db.AssetProbeInfo) db.AssetProbeInfo {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		info.Error = "URL 无效"
		info.Method = "http"
		return finish("offline")
	}
	info.Method = u.Scheme
	client := &http.Client{Timeout: probeHTTPTimeout, Transport: s.probeHTTPTransport()}
	defer client.CloseIdleConnections()
	var resp *http.Response
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*80) * time.Millisecond)
		}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if rerr != nil {
			info.Error = trimProbeError(rerr.Error())
			return finish("offline")
		}
		req.Header.Set("Range", "bytes=0-0")
		req.Header.Set("User-Agent", agent.DefaultTargetUserAgent)
		resp, err = client.Do(req)
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			info.Error = trimProbeError(err.Error())
			return finish("offline")
		}
		// Second opinion over TCP: a TLS/proxy stall can fail HTTP even when
		// the target port is plainly reachable.
		if isProbeDialFailure(err.Error()) {
			info.Error = trimProbeError(err.Error())
			return finish("offline")
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		addr := net.JoinHostPort(u.Hostname(), port)
		if derr := s.dialProbe(ctx, addr, probePortTimeout); derr == nil {
			info.Method = "tcp"
			info.Target = addr
			info.Error = "HTTP 探测失败，但 TCP 可达：" + trimProbeError(err.Error())
			return finish("alive")
		}
		info.Error = trimProbeError(err.Error())
		return finish("offline")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	info.StatusCode = resp.StatusCode
	return finish("alive")
}

func isProbeDialFailure(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "proxyconnect tcp") || strings.Contains(lower, "dial tcp") ||
		strings.Contains(lower, "no such host") || strings.Contains(lower, "lookup ")
}

func isUncertainProbeError(msg string) bool {
	lower := strings.ToLower(msg)
	if isLocalProbeResourceError(lower) {
		return true
	}
	return strings.Contains(lower, "lookup ") && strings.Contains(lower, "i/o timeout")
}

func isLocalProbeResourceError(msg string) bool {
	lower := strings.ToLower(msg)
	for _, needle := range []string{
		"only one usage of each socket address",
		"forbidden by its access permissions",
		"cannot assign requested address",
		"address already in use",
		"too many open files",
		"no buffer space available",
		"wsaenobufs",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func (s *Server) dialProbeAnyMemo(ctx context.Context, host string, ports []int, memo *probeMemo) (string, error) {
	if memo == nil {
		return s.dialProbeAny(ctx, host, ports)
	}
	if len(ports) == 0 {
		return "", fmt.Errorf("没有可探测的端口")
	}
	type result struct {
		addr string
		info db.AssetProbeInfo
	}
	ch := make(chan result, len(ports))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	valid := 0
	for _, port := range ports {
		if port <= 0 || port > 65535 {
			continue
		}
		valid++
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			addr := net.JoinHostPort(host, strconv.Itoa(port))
			info := memo.do(probeTCPMemoKey(addr), func() db.AssetProbeInfo {
				ri := db.AssetProbeInfo{Target: addr, Method: "tcp", At: time.Now().UTC().Format(time.RFC3339)}
				if err := s.dialProbe(ctx, addr, probePortTimeout); err != nil {
					ri.Error = trimProbeError(err.Error())
					ri.Status = "offline"
				} else {
					ri.Status = "alive"
				}
				return ri
			})
			ch <- result{addr: addr, info: info}
		}(port)
	}
	if valid == 0 {
		return "", fmt.Errorf("没有可探测的端口")
	}
	go func() {
		wg.Wait()
		close(ch)
	}()
	var lastErr error
	for r := range ch {
		if r.info.Status == "alive" {
			return r.addr, nil
		}
		if r.info.Error != "" {
			lastErr = fmt.Errorf("%s", r.info.Error)
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("没有可探测的端口")
	}
	return "", lastErr
}

func (s *Server) dialProbeAny(ctx context.Context, host string, ports []int) (string, error) {
	if len(ports) == 0 {
		return "", fmt.Errorf("没有可探测的端口")
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		addr string
		err  error
	}
	ch := make(chan result, len(ports))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	valid := 0
	for _, port := range ports {
		if port <= 0 || port > 65535 {
			continue
		}
		valid++
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-dctx.Done():
				ch <- result{err: dctx.Err()}
				return
			}
			defer func() { <-sem }()
			addr := net.JoinHostPort(host, strconv.Itoa(port))
			ch <- result{addr: addr, err: s.dialProbe(dctx, addr, probePortTimeout)}
		}(port)
	}
	if valid == 0 {
		return "", fmt.Errorf("没有可探测的端口")
	}
	go func() {
		wg.Wait()
		close(ch)
	}()
	var lastErr error
	for r := range ch {
		if r.err == nil {
			return r.addr, nil
		}
		lastErr = r.err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("没有可探测的端口")
	}
	return "", lastErr
}

func trimProbeError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// ---- batch probe job ----

type assetProbeRequest struct {
	IDs    []int64 `json:"ids"`
	Type   string  `json:"type"`
	DSL    string  `json:"dsl"`
	All    bool    `json:"all"`
	TaskID int64   `json:"task_id"`
}

type assetProbeSnapshot struct {
	ID         string `json:"id"`
	State      string `json:"state"` // running|done|error
	Total      int    `json:"total"`
	Done       int    `json:"done"`
	Alive      int    `json:"alive"`
	Offline    int    `json:"offline"`
	Errors     int    `json:"errors"`
	Skipped    int    `json:"skipped"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
	LastError  string `json:"last_error,omitempty"`
}

type assetProbeJob struct {
	mu         sync.Mutex
	id         string
	state      string
	total      int
	done       int
	alive      int
	offline    int
	errors     int
	skipped    int
	startedAt  string
	finishedAt string
	lastError  string
}

func (j *assetProbeJob) snapshot() assetProbeSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	return assetProbeSnapshot{
		ID: j.id, State: j.state, Total: j.total, Done: j.done,
		Alive: j.alive, Offline: j.offline, Errors: j.errors, Skipped: j.skipped,
		StartedAt: j.startedAt, FinishedAt: j.finishedAt, LastError: j.lastError,
	}
}

func (j *assetProbeJob) recordResult(info db.AssetProbeInfo, writeErr error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.done++
	if info.Status == "alive" {
		j.alive++
	} else {
		j.offline++
	}
	if writeErr != nil {
		j.errors++
		j.lastError = trimProbeError(writeErr.Error())
	}
}

func (j *assetProbeJob) recordSkip(reason string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.done++
	j.skipped++
	if reason != "" {
		j.lastError = trimProbeError(reason)
	}
}

func (j *assetProbeJob) recordSkipped(err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.done++
	j.errors++
	if err != nil {
		j.lastError = trimProbeError(err.Error())
	}
}

func (j *assetProbeJob) setTotal(total int) {
	j.mu.Lock()
	j.total = total
	j.mu.Unlock()
}

func (j *assetProbeJob) finish(err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.finishedAt = time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		j.state = "error"
		j.lastError = trimProbeError(err.Error())
		return
	}
	if j.done != j.total {
		j.total = j.done
	}
	j.state = "done"
}

type assetProbeSource struct {
	as       *db.AssetStore
	ids      []int64
	dsl      string
	typ      string
	pageSize int
}

func newProbeSource(as *db.AssetStore, req assetProbeRequest) (*assetProbeSource, int, error) {
	src := &assetProbeSource{as: as, dsl: req.DSL, typ: req.Type, pageSize: assetProbePageSize}
	if len(req.IDs) > 0 {
		src.ids = req.IDs
		return src, len(req.IDs), nil
	}
	total, err := as.CountDSL(req.DSL, req.Type, 0)
	if err != nil {
		return nil, 0, err
	}
	return src, total, nil
}

func (src *assetProbeSource) nextOffset(offset, n int) (int, bool) {
	if len(src.ids) > 0 {
		next := offset + src.pageSize
		return next, next >= len(src.ids)
	}
	return offset + n, n < src.pageSize
}

func (src *assetProbeSource) page(offset int) ([]*db.Asset, error) {
	limit := src.pageSize
	if len(src.ids) > 0 {
		if offset >= len(src.ids) {
			return nil, nil
		}
		end := offset + limit
		if end > len(src.ids) {
			end = len(src.ids)
		}
		return src.as.GetByIDs(src.ids[offset:end])
	}
	return src.as.QueryDSL(src.dsl, src.typ, 0, limit, offset)
}

// probeAssetAllowed 在发起任何连接前做拦截规则与（带 task_id 时的）已批准范围
// 校验。返回 allowed=false 时调用方跳过该资产（不发起网络请求）。
func probeAssetAllowed(as *db.AssetStore, taskID int64, a *db.Asset) (bool, string) {
	if a == nil {
		return false, ""
	}
	domains, ips, urls := db.AssetInterceptCandidates(a)
	// Global (+ task-level) asset intercept rules: blocked coordinates never get probed.
	ok, reason, err := as.CheckAssetCandidatesIntercept(taskID, domains, ips, urls)
	if err != nil {
		return false, "拦截规则校验失败: " + err.Error()
	}
	if !ok {
		return false, "拦截规则命中: " + reason
	}
	if taskID > 0 {
		var companyID int64
		if a.CompanyID != nil {
			companyID = *a.CompanyID
		}
		allowed, hasScope, why, err := as.CandidatesInApprovedScope(taskID, domains, ips, urls, companyID)
		if err != nil {
			return false, "范围校验失败: " + err.Error()
		}
		if hasScope && !allowed {
			return false, "不在任务已批准范围内: " + why
		}
	}
	return true, ""
}

// startAssetProbe POST /api/assets/probe. The request names explicit asset ids
// or a type/DSL/all scope; one job runs at a time per server.
func (s *Server) startAssetProbe(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var req assetProbeRequest
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体无效: "+err.Error())
		return
	}
	if len(req.IDs) == 0 && !req.All && strings.TrimSpace(req.Type) == "" && strings.TrimSpace(req.DSL) == "" {
		writeErr(w, http.StatusBadRequest, "请选中资产，或指定 type/dsl/all 范围")
		return
	}
	if strings.TrimSpace(req.DSL) != "" {
		if err := db.ValidateDSL(req.DSL); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	src, total, err := newProbeSource(as, req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	job := &assetProbeJob{
		id:        fmt.Sprintf("probe-%d", time.Now().UnixNano()),
		state:     "running",
		total:     total,
		startedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.probeMu.Lock()
	if s.probeJob != nil {
		if prev := s.probeJob.snapshot(); prev.State == "running" {
			s.probeMu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{"error": "探活任务进行中", "job": prev})
			return
		}
	}
	s.probeJob = job
	s.probeMu.Unlock()

	go s.runAssetProbe(job, as, src, req.TaskID)
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job.snapshot()})
}

// getAssetProbe GET /api/assets/probe returns the current/last job snapshot.
func (s *Server) getAssetProbe(w http.ResponseWriter, r *http.Request) {
	s.probeMu.Lock()
	job := s.probeJob
	s.probeMu.Unlock()
	if job == nil {
		writeJSON(w, http.StatusOK, map[string]any{"job": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job.snapshot()})
}

type probeOutcome struct {
	id   int64
	info db.AssetProbeInfo
}

func (s *Server) safeProbeAssetMemo(ctx context.Context, a *db.Asset, memo *probeMemo) (info db.AssetProbeInfo) {
	defer func() {
		if r := recover(); r != nil {
			info = probePanicInfo(r)
		}
	}()
	return s.probeAssetMemo(ctx, a, memo)
}

func (s *Server) runAssetProbe(job *assetProbeJob, as *db.AssetStore, src *assetProbeSource, taskID int64) {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	work := make(chan *db.Asset, assetProbeConcurrency*2)
	results := make(chan probeOutcome, assetProbeConcurrency*2)

	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		const batchSize = 512
		batch := make([]db.AssetProbeResult, 0, batchSize)
		flush := func() {
			if len(batch) == 0 {
				return
			}
			if err := as.RecordAssetProbes(batch); err != nil {
				// Isolate a bad row instead of losing the whole batch.
				for _, it := range batch {
					job.recordResult(it.Info, as.RecordAssetProbe(it.ID, it.Info))
				}
			} else {
				for _, it := range batch {
					job.recordResult(it.Info, nil)
				}
			}
			batch = batch[:0]
		}
		for o := range results {
			batch = append(batch, db.AssetProbeResult{ID: o.id, Info: o.info})
			if len(batch) >= batchSize {
				flush()
			}
		}
		flush()
	}()

	memo := newProbeMemo()
	var workers sync.WaitGroup
	for i := 0; i < assetProbeConcurrency; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for a := range work {
				info := s.safeProbeAssetMemo(ctx, a, memo)
				if info.Status == "offline" && isUncertainProbeError(info.Error) {
					// Local socket exhaustion / resolver timeout is not evidence
					// the target itself is offline.
					job.recordSkipped(fmt.Errorf("%s", info.Error))
					continue
				}
				results <- probeOutcome{id: a.ID, info: info}
			}
		}()
	}

	var runErr error
	offset := 0
produce:
	for {
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}
		page, err := src.page(offset)
		if err != nil {
			runErr = err
			break
		}
		for _, a := range page {
			if allowed, reason := probeAssetAllowed(as, taskID, a); !allowed {
				job.recordSkip(reason)
				continue
			}
			select {
			case work <- a:
			case <-ctx.Done():
				runErr = ctx.Err()
				break produce
			}
		}
		next, done := src.nextOffset(offset, len(page))
		offset = next
		if done {
			break
		}
	}

	close(work)
	workers.Wait()
	close(results)
	writerWG.Wait()
	job.finish(runErr)
}
