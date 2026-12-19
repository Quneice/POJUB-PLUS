package tunnel

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// dialBackend is an in-memory Backend that dials real local TCP servers; used
// to test SOCKS5/HTTP proxy machinery independently of the PHP transport.
type dialBackend struct {
	mu     sync.Mutex
	conns  map[string]*dialConn
	closed bool
}

type dialConn struct {
	conn net.Conn
	mu   sync.Mutex
	rb   []byte
	done bool
}

func newDialBackend() *dialBackend { return &dialBackend{conns: map[string]*dialConn{}} }

func (b *dialBackend) Ping(context.Context) error { return nil }

func (b *dialBackend) Connect(ctx context.Context, mark, host string, port int) error {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return err
	}
	dc := &dialConn{conn: c}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = c.Close()
		return ErrBackendClosed
	}
	b.conns[mark] = dc
	b.mu.Unlock()
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				dc.mu.Lock()
				dc.rb = append(dc.rb, buf[:n]...)
				dc.mu.Unlock()
			}
			if err != nil {
				dc.mu.Lock()
				dc.done = true
				dc.mu.Unlock()
				return
			}
		}
	}()
	return nil
}

func (b *dialBackend) Read(ctx context.Context, mark string) ([]byte, bool, error) {
	b.mu.Lock()
	dc := b.conns[mark]
	b.mu.Unlock()
	if dc == nil {
		return nil, true, nil
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()
	if len(dc.rb) > 0 {
		out := append([]byte(nil), dc.rb...)
		dc.rb = nil
		return out, false, nil
	}
	if dc.done {
		return nil, true, nil
	}
	return nil, false, ctx.Err()
}

func (b *dialBackend) Write(ctx context.Context, mark string, data []byte) error {
	b.mu.Lock()
	dc := b.conns[mark]
	b.mu.Unlock()
	if dc == nil {
		return ErrBackendClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := dc.conn.Write(data)
	if err != nil {
		return ErrBackendClosed
	}
	return nil
}

func (b *dialBackend) Disconnect(ctx context.Context, mark string) error {
	b.mu.Lock()
	dc := b.conns[mark]
	delete(b.conns, mark)
	b.mu.Unlock()
	if dc != nil {
		_ = dc.conn.Close()
	}
	return nil
}

func (b *dialBackend) Close() error {
	b.mu.Lock()
	b.closed = true
	conns := b.conns
	b.conns = map[string]*dialConn{}
	b.mu.Unlock()
	for _, dc := range conns {
		_ = dc.conn.Close()
	}
	return nil
}

type scopeFunc func(target string) (bool, string)

func (f scopeFunc) Check(target string) (bool, string) { return f(target) }

func startEchoServer(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	return host, port
}

func socks5Connect(t *testing.T, proxyAddr, host string, port int) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("unexpected socks greeting reply %v", reply)
	}
	req := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host).To4()
	if ip != nil {
		req = append(req, 0x01)
		req = append(req, ip...)
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	return c, resp[1]
}

func TestForwardProxySOCKS5HTTPConnectAndPlainHTTP(t *testing.T) {
	echoHost, echoPort := startEchoServer(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain-http-ok:"+r.URL.Path)
	}))
	defer origin.Close()
	originURL, _ := url.Parse(origin.URL)
	originHost, originPortStr, _ := net.SplitHostPort(originURL.Host)
	originPort := 0
	fmt.Sscanf(originPortStr, "%d", &originPort)

	backend := newDialBackend()
	checker := scopeFunc(func(target string) (bool, string) {
		if target == fmt.Sprintf("%s:%d", echoHost, echoPort) || target == fmt.Sprintf("%s:%d", originHost, originPort) {
			return true, ""
		}
		return false, "目标 " + target + " 不在任务 scope 内"
	})
	proxy, err := StartForwardProxy(context.Background(), backend, ProxyOptions{
		ListenAddr: "127.0.0.1:0", Checker: checker, ReadInterval: 5 * time.Millisecond, DialTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := proxy.Stop(ctx); err != nil {
			t.Errorf("stop: %v", err)
		}
	}()
	if proxy.Port() <= 0 || !strings.HasPrefix(proxy.Addr(), "127.0.0.1:") {
		t.Fatalf("unexpected addr %q", proxy.Addr())
	}

	// SOCKS5 CONNECT -> echo
	sc, rep := socks5Connect(t, proxy.Addr(), echoHost, echoPort)
	if rep != 0x00 {
		t.Fatalf("socks connect reply=%d", rep)
	}
	_, _ = sc.Write([]byte("hello-socks5"))
	buf := make([]byte, len("hello-socks5"))
	if _, err := io.ReadFull(sc, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello-socks5" {
		t.Fatalf("socks echo=%q", buf)
	}
	_ = sc.Close()

	// SOCKS5 out-of-scope target denied with reply 0x02
	denied, rep := socks5Connect(t, proxy.Addr(), echoHost, 1)
	_ = denied.Close()
	if rep != 0x02 {
		t.Fatalf("expected scope denial reply 0x02, got %d", rep)
	}

	// HTTP CONNECT -> echo
	hc, err := net.DialTimeout("tcp", proxy.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(hc, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", echoHost, echoPort, echoHost, echoPort)
	br := bufio.NewReader(hc)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("HTTP CONNECT failed: resp=%v err=%v", resp, err)
	}
	_, _ = hc.Write([]byte("hello-connect"))
	cbuf := make([]byte, len("hello-connect"))
	if _, err := io.ReadFull(br, cbuf); err != nil {
		t.Fatal(err)
	}
	if string(cbuf) != "hello-connect" {
		t.Fatalf("connect echo=%q", cbuf)
	}
	_ = hc.Close()

	// Plain HTTP proxy request (absolute-URI) via Go http.Transport
	pu, _ := url.Parse("http://" + proxy.Addr())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(pu),
		},
	}
	getResp, err := client.Get(origin.URL + "/hello")
	if err != nil {
		t.Fatalf("plain HTTP proxy GET failed: %v", err)
	}
	body, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != 200 || string(body) != "plain-http-ok:/hello" {
		t.Fatalf("plain HTTP proxy result status=%d body=%q", getResp.StatusCode, body)
	}

	// HTTP CONNECT denied target -> 403
	hc2, _ := net.DialTimeout("tcp", proxy.Addr(), 3*time.Second)
	defer hc2.Close()
	fmt.Fprintf(hc2, "CONNECT %s:1 HTTP/1.1\r\nHost: %s:1\r\n\r\n", echoHost, echoHost)
	resp2, err := http.ReadResponse(bufio.NewReader(hc2), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope CONNECT, got %d", resp2.StatusCode)
	}
}

func TestForwardProxyRejectsNonLoopbackListen(t *testing.T) {
	_, err := StartForwardProxy(context.Background(), newDialBackend(), ProxyOptions{ListenAddr: "0.0.0.0:0"})
	if err == nil || !strings.Contains(err.Error(), "回环") {
		t.Fatalf("expected loopback-only rejection, got %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected error: %v", err)
	}
}
