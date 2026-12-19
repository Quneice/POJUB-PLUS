// Package tunnel implements a Neo-reGeorg-style forward proxy that tunnels
// TCP connections through an already registered webshell session.
//
// The local listener speaks both SOCKS5 (CONNECT, IPv4/domain/IPv6) and HTTP
// proxy (CONNECT + plain HTTP absolute-URI requests) on the same loopback
// address. Each local connection gets a random mark; a Backend (e.g. PHP
// webshell Eval) maintains the remote TCP socket and read/write buffers keyed
// by that mark.
package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrBackendClosed indicates the remote tunnel connection is closed.
var ErrBackendClosed = errors.New("tunnel connection closed")

// Backend abstracts the remote tunnel transport.
type Backend interface {
	Ping(ctx context.Context) error
	// Connect opens a remote TCP connection to host:port under mark and returns
	// once the remote connection is established (the long-lived request may keep
	// running in the background until Disconnect/Close).
	Connect(ctx context.Context, mark, host string, port int) error
	// Read retrieves buffered remote->local data. When no data is currently
	// available it returns (nil, false, nil); closed is true once the remote side
	// closed.
	Read(ctx context.Context, mark string) (data []byte, closed bool, err error)
	// Write sends local->remote bytes.
	Write(ctx context.Context, mark string, data []byte) error
	// Disconnect closes the remote connection and releases server-side state.
	Disconnect(ctx context.Context, mark string) error
	// Close releases all backend resources.
	Close() error
}

// TargetChecker reports whether a target host:port is within the allowed
// scope. It matches *db.TaskScopeChecker (Check(string) (bool, string)).
type TargetChecker interface {
	Check(target string) (bool, string)
}

// ProxyOptions configures a ForwardProxy.
type ProxyOptions struct {
	// ListenAddr must be a loopback host:port. Empty defaults to 127.0.0.1:0.
	ListenAddr string
	// Checker enforces task scope for each SOCKS/CONNECT target.
	Checker TargetChecker
	// ReadInterval is the polling interval when the backend has no data yet.
	ReadInterval time.Duration
	// DialTimeout bounds waiting for a backend Connect result.
	DialTimeout time.Duration
	// MaxConnections bounds concurrent proxy connections (default 64).
	MaxConnections int
}

// ForwardProxy is a running local forward proxy.
type ForwardProxy struct {
	ln      net.Listener
	backend Backend
	opts    ProxyOptions

	ctx    context.Context
	cancel context.CancelFunc

	wg     sync.WaitGroup
	sem    chan struct{}
	conns  sync.Map // net.Conn -> struct{}
	active atomic.Int64
	total  atomic.Int64

	closed    atomic.Bool
	closeOnce sync.Once
}

// StartForwardProxy binds the local proxy listener and starts serving.
func StartForwardProxy(ctx context.Context, backend Backend, opts ProxyOptions) (*ForwardProxy, error) {
	if backend == nil {
		return nil, errors.New("缺少隧道后端")
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	host, port, err := net.SplitHostPort(opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("无效的监听地址: %w", err)
	}
	switch host {
	case "":
		host = "127.0.0.1"
	case "127.0.0.1", "localhost", "::1":
	default:
		return nil, errors.New("正向代理仅允许监听本机回环地址（127.0.0.1 / ::1）")
	}
	listenAddr := net.JoinHostPort(host, port)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("监听正向代理失败: %w", err)
	}
	if opts.ReadInterval <= 0 {
		opts.ReadInterval = 25 * time.Millisecond
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 10 * time.Second
	}
	if opts.MaxConnections <= 0 {
		opts.MaxConnections = 64
	}
	pctx, cancel := context.WithCancel(ctx)
	p := &ForwardProxy{
		ln:      ln,
		backend: backend,
		opts:    opts,
		ctx:     pctx,
		cancel:  cancel,
		sem:     make(chan struct{}, opts.MaxConnections),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Addr returns the actual listening address (host:port).
func (p *ForwardProxy) Addr() string {
	if p == nil || p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// Port returns the listening port.
func (p *ForwardProxy) Port() int {
	addr := p.Addr()
	if addr == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(portStr)
	return n
}

// ActiveConnections returns the number of currently open proxied connections.
func (p *ForwardProxy) ActiveConnections() int64 { return p.active.Load() }

// TotalConnections returns the number of accepted connections since start.
func (p *ForwardProxy) TotalConnections() int64 { return p.total.Load() }

func (p *ForwardProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if p.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if strings.Contains(strings.ToLower(err.Error()), "use of closed network connection") {
				return
			}
			// transient accept error: brief backoff instead of tight spin
			select {
			case <-p.ctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}
		select {
		case p.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		p.conns.Store(conn, struct{}{})
		p.active.Add(1)
		p.total.Add(1)
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer func() {
				p.conns.Delete(c)
				p.active.Add(-1)
				<-p.sem
				_ = c.Close()
			}()
			p.handleClient(c)
		}(conn)
	}
}

// Stop closes the listener and all active proxy connections, closes the
// backend, and waits for handlers to finish or ctx to expire.
func (p *ForwardProxy) Stop(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		p.cancel()
		if p.ln != nil {
			_ = p.ln.Close()
		}
		p.conns.Range(func(k, _ any) bool {
			if c, ok := k.(net.Conn); ok {
				_ = c.Close()
			}
			return true
		})
		if p.backend != nil {
			_ = p.backend.Close()
		}
	})
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *ForwardProxy) handleClient(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 32*1024)
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		p.handleSOCKS5(conn, br)
		return
	}
	p.handleHTTPProxy(conn, br)
}

func newMark() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func (p *ForwardProxy) checkTarget(host string, port int) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("目标主机为空")
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("目标端口无效: %d", port)
	}
	if p.opts.Checker != nil {
		target := net.JoinHostPort(host, strconv.Itoa(port))
		if ok, reason := p.opts.Checker.Check(target); !ok {
			if reason == "" {
				reason = "目标不在任务 scope 内"
			}
			return errors.New(reason)
		}
	}
	return nil
}

func (p *ForwardProxy) openStream(host string, port int) (*backendStream, error) {
	if err := p.checkTarget(host, port); err != nil {
		return nil, err
	}
	mark := newMark()
	ctx, cancel := context.WithTimeout(p.ctx, p.opts.DialTimeout)
	err := p.backend.Connect(ctx, mark, host, port)
	cancel()
	if err != nil {
		return nil, err
	}
	sctx, scancel := context.WithCancel(p.ctx)
	return &backendStream{
		backend:      p.backend,
		mark:         mark,
		ctx:          sctx,
		cancel:       scancel,
		readInterval: p.opts.ReadInterval,
	}, nil
}

// --- SOCKS5 -----------------------------------------------------------------

func (p *ForwardProxy) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	nmethods := int(hdr[1])
	if nmethods <= 0 || nmethods > 255 {
		return
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply: no authentication required.
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 {
		return
	}
	cmd, atyp := req[1], req[3]
	var host string
	var port int
	switch atyp {
	case 0x01: // IPv4
		buf := make([]byte, 6)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
		port = int(buf[4])<<8 | int(buf[5])
	case 0x03: // domain
		l, err := br.ReadByte()
		if err != nil || l == 0 {
			return
		}
		buf := make([]byte, int(l)+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = string(buf[:int(l)])
		port = int(buf[int(l)])<<8 | int(buf[int(l)+1])
	case 0x04: // IPv6
		buf := make([]byte, 18)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
		port = int(buf[16])<<8 | int(buf[17])
	default:
		writeSOCKSReply(conn, 0x08) // address type not supported
		return
	}
	if cmd != 0x01 { // only CONNECT
		writeSOCKSReply(conn, 0x07) // command not supported
		return
	}
	if err := p.checkTarget(host, port); err != nil {
		writeSOCKSReply(conn, 0x02) // connection not allowed by ruleset
		return
	}
	stream, err := p.openStream(host, port)
	if err != nil {
		writeSOCKSReply(conn, 0x05) // connection refused
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = stream.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	pipeStream(conn, br, stream)
}

func writeSOCKSReply(conn net.Conn, rep byte) {
	_, _ = conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

// --- HTTP proxy -------------------------------------------------------------

func (p *ForwardProxy) handleHTTPProxy(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		rawTarget := strings.TrimSpace(req.Host)
		if rawTarget == "" && req.URL != nil {
			rawTarget = req.URL.Host
		}
		host, port, perr := parseHostPort(rawTarget, 443)
		if perr != nil {
			writeSimpleHTTPError(conn, http.StatusBadRequest, perr.Error())
			return
		}
		if err := p.checkTarget(host, port); err != nil {
			writeSimpleHTTPError(conn, http.StatusForbidden, err.Error())
			return
		}
		stream, err := p.openStream(host, port)
		if err != nil {
			writeSimpleHTTPError(conn, http.StatusBadGateway, err.Error())
			return
		}
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\nProxy-Agent: CTF-PENTEST\r\n\r\n")); err != nil {
			_ = stream.Close()
			return
		}
		_ = conn.SetReadDeadline(time.Time{})
		pipeStream(conn, br, stream)
		return
	}

	// Plain HTTP proxy request: forward one request/response over the tunnel.
	rawTarget := req.Host
	if req.URL != nil && req.URL.Host != "" {
		rawTarget = req.URL.Host
	}
	host, port, perr := parseHostPort(rawTarget, 80)
	if perr != nil {
		writeSimpleHTTPError(conn, http.StatusBadRequest, perr.Error())
		return
	}
	if err := p.checkTarget(host, port); err != nil {
		writeSimpleHTTPError(conn, http.StatusForbidden, err.Error())
		return
	}
	stream, err := p.openStream(host, port)
	if err != nil {
		writeSimpleHTTPError(conn, http.StatusBadGateway, err.Error())
		return
	}
	defer func() { _ = stream.Close() }()
	_ = conn.SetReadDeadline(time.Time{})

	// Rewrite absolute-form request target to origin-form for the target server.
	req.RequestURI = ""
	if req.URL != nil && req.URL.IsAbs() {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Close = true
	if req.Header.Get("Connection") == "" {
		req.Header.Set("Connection", "close")
	}
	if err := req.Write(stream); err != nil {
		writeSimpleHTTPError(conn, http.StatusBadGateway, err.Error())
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(stream), req)
	if err != nil {
		writeSimpleHTTPError(conn, http.StatusBadGateway, err.Error())
		return
	}
	resp.Close = true
	resp.Header.Set("Connection", "close")
	_ = resp.Write(conn)
}

func parseHostPort(raw string, defPort int) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, errors.New("目标地址为空")
	}
	if host, portStr, err := net.SplitHostPort(raw); err == nil {
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port <= 0 || port > 65535 {
			return "", 0, fmt.Errorf("无效端口: %s", raw)
		}
		return host, port, nil
	}
	trimmed := strings.Trim(raw, "[]")
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.String(), defPort, nil
	}
	if strings.Contains(raw, ":") {
		return "", 0, fmt.Errorf("无效地址: %s", raw)
	}
	return raw, defPort, nil
}

func writeSimpleHTTPError(conn net.Conn, status int, msg string) {
	body := msg
	if body == "" {
		body = http.StatusText(status)
	}
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	_, _ = conn.Write([]byte(resp))
}

// --- stream adapter ---------------------------------------------------------

func pipeStream(conn net.Conn, clientReader io.Reader, stream *backendStream) {
	var wg sync.WaitGroup
	wg.Add(2)
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = stream.Close()
			_ = conn.Close()
		})
	}
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, clientReader)
		stop()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, stream)
		stop()
	}()
	wg.Wait()
}

type backendStream struct {
	backend      Backend
	mark         string
	ctx          context.Context
	cancel       context.CancelFunc
	readInterval time.Duration

	mu        sync.Mutex
	buf       []byte
	closed    atomic.Bool
	closeOnce sync.Once
}

func (s *backendStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	errCount := 0
	for {
		s.mu.Lock()
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			s.buf = s.buf[n:]
			s.mu.Unlock()
			return n, nil
		}
		s.mu.Unlock()
		if s.closed.Load() {
			return 0, io.EOF
		}
		if err := s.ctx.Err(); err != nil {
			return 0, err
		}
		data, closed, err := s.backend.Read(s.ctx, s.mark)
		if err != nil {
			if s.ctx.Err() != nil {
				return 0, s.ctx.Err()
			}
			errCount++
			if errCount >= 3 {
				return 0, err
			}
			select {
			case <-time.After(30 * time.Millisecond):
				continue
			case <-s.ctx.Done():
				return 0, s.ctx.Err()
			}
		}
		errCount = 0
		if len(data) > 0 {
			s.mu.Lock()
			s.buf = append(s.buf, data...)
			s.mu.Unlock()
			continue
		}
		if closed {
			s.closed.Store(true)
			return 0, io.EOF
		}
		select {
		case <-time.After(s.readInterval):
		case <-s.ctx.Done():
			return 0, s.ctx.Err()
		}
	}
}

func (s *backendStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 16*1024 {
			chunk = chunk[:16*1024]
		}
		if err := s.backend.Write(s.ctx, s.mark, chunk); err != nil {
			if errors.Is(err, ErrBackendClosed) {
				return total, io.EOF
			}
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (s *backendStream) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.cancel != nil {
			s.cancel()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = s.backend.Disconnect(ctx, s.mark)
	})
	return err
}
