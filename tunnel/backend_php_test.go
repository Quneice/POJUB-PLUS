package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chu0119/pojun/webshell"
)

// fakeTunnelShell simulates a PHP webshell implementing the ctfp-tun session
// protocol used by PHPWebshellBackend: PHP sessions are tracked by the
// PHPSESSID cookie, CONNECT keeps the HTTP request open while bouncing bytes
// between a real local TCP socket and session read buffers, and READ/WRITE/
// DISCONNECT mutate that session state.
type fakeTunnelShell struct {
	mu       sync.Mutex
	sessions map[string]*fakeTunnelSession
	seq      atomic.Int64
	connects atomic.Int64
}

type fakeTunnelSession struct {
	mu    sync.Mutex
	ping  bool
	conns map[string]*fakeTunnelConn
}

type fakeTunnelConn struct {
	mu         sync.Mutex
	st         string
	run        bool
	rb         []byte
	conn       net.Conn
	finish     chan struct{}
	finishOnce sync.Once
}

func (s *fakeTunnelConn) closeFinish() {
	s.finishOnce.Do(func() { close(s.finish) })
}

func newFakeTunnelShell() *fakeTunnelShell {
	return &fakeTunnelShell{sessions: map[string]*fakeTunnelSession{}}
}

func decodeFakeAntSword(r *http.Request, param string) (string, bool) {
	if err := r.ParseForm(); err != nil {
		return "", false
	}
	val := r.FormValue(param)
	if val == "" {
		return "", false
	}
	if strings.Contains(val, "@base64_decode($_POST['") {
		start := strings.Index(val, "['") + 2
		end := strings.Index(val[start:], "']")
		if start < 2 || end < 0 {
			return "", false
		}
		name := val[start : start+end]
		b, err := base64.StdEncoding.DecodeString(r.FormValue(name))
		if err != nil {
			return "", false
		}
		return string(b), true
	}
	return val, true
}

var (
	reConnectMark = regexp.MustCompile(`ctfp-tun:connect:([A-Za-z0-9]+)`)
	reStatusMark  = regexp.MustCompile(`ctfp-tun:status:([A-Za-z0-9]+)`)
	reReadMark    = regexp.MustCompile(`ctfp-tun:read:([A-Za-z0-9]+)`)
	reWriteMark   = regexp.MustCompile(`ctfp-tun:write:([A-Za-z0-9]+)`)
	reDisconnMark = regexp.MustCompile(`ctfp-tun:disconnect:([A-Za-z0-9]+)`)
	reHost        = regexp.MustCompile(`\$host=base64_decode\('([^']*)'\)`)
	rePort        = regexp.MustCompile(`\$port=(\d+)`)
	reData        = regexp.MustCompile(`\$d=base64_decode\('([^']*)'\)`)
)

func (f *fakeTunnelShell) stateFor(sess *fakeTunnelSession, mark string, create bool) *fakeTunnelConn {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.conns == nil {
		sess.conns = map[string]*fakeTunnelConn{}
	}
	cs := sess.conns[mark]
	if cs == nil && create {
		cs = &fakeTunnelConn{finish: make(chan struct{})}
		sess.conns[mark] = cs
	}
	return cs
}

func (f *fakeTunnelShell) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	code, ok := decodeFakeAntSword(r, "pass")
	if !ok {
		http.Error(w, "bad shell request", http.StatusBadRequest)
		return
	}
	var sess *fakeTunnelSession
	if c, err := r.Cookie("PHPSESSID"); err == nil {
		f.mu.Lock()
		sess = f.sessions[c.Value]
		f.mu.Unlock()
	}
	if sess == nil {
		id := fmt.Sprintf("phpsess%d", f.seq.Add(1))
		sess = &fakeTunnelSession{conns: map[string]*fakeTunnelConn{}}
		f.mu.Lock()
		f.sessions[id] = sess
		f.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: id, Path: "/"})
	}

	switch {
	case strings.Contains(code, "ctfp-tun:init"):
		sess.mu.Lock()
		sess.ping = true
		sess.mu.Unlock()
		_, _ = io.WriteString(w, "TUNOK:")

	case strings.Contains(code, "ctfp-tun:verify"):
		sess.mu.Lock()
		ok := sess.ping
		sess.mu.Unlock()
		if ok {
			_, _ = io.WriteString(w, "TUNVERIFY:ok")
		} else {
			_, _ = io.WriteString(w, "TUNVERIFY:")
		}

	case reConnectMark.MatchString(code):
		mark := reConnectMark.FindStringSubmatch(code)[1]
		hostM := reHost.FindStringSubmatch(code)
		portM := rePort.FindStringSubmatch(code)
		if len(hostM) != 2 || len(portM) != 2 {
			http.Error(w, "bad connect code", http.StatusBadRequest)
			return
		}
		hostBytes, _ := base64.StdEncoding.DecodeString(hostM[1])
		host := string(hostBytes)
		var port int
		fmt.Sscanf(portM[1], "%d", &port)
		f.connects.Add(1)
		cs := f.stateFor(sess, mark, true)
		cs.mu.Lock()
		cs.st = "connecting"
		cs.run = false
		cs.rb = nil
		cs.mu.Unlock()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), 3*time.Second)
		if err != nil {
			cs.mu.Lock()
			cs.st = "fail"
			cs.run = false
			cs.mu.Unlock()
			_, _ = io.WriteString(w, "TUNERR:connect")
			return
		}
		cs.mu.Lock()
		cs.st = "ok"
		cs.run = true
		cs.conn = conn
		cs.mu.Unlock()
		go func() {
			buf := make([]byte, 8192)
			for {
				n, rerr := conn.Read(buf)
				if n > 0 {
					cs.mu.Lock()
					cs.rb = append(cs.rb, append([]byte(nil), buf[:n]...)...)
					cs.mu.Unlock()
				}
				if rerr != nil {
					cs.mu.Lock()
					cs.run = false
					cs.st = "closed"
					cs.mu.Unlock()
					cs.closeFinish()
					return
				}
			}
		}()
		// Hold this HTTP request open like the blocking PHP CONNECT loop.
		<-cs.finish
		_ = conn.Close()
		_, _ = io.WriteString(w, "TUNOK:closed")

	case reStatusMark.MatchString(code):
		mark := reStatusMark.FindStringSubmatch(code)[1]
		cs := f.stateFor(sess, mark, false)
		st, run := "", false
		if cs != nil {
			cs.mu.Lock()
			st, run = cs.st, cs.run
			cs.mu.Unlock()
		}
		if st == "" {
			st = "connecting"
		}
		runStr := "0"
		if run {
			runStr = "1"
		}
		_, _ = io.WriteString(w, "TUNST:"+st+":"+runStr)

	case reReadMark.MatchString(code):
		mark := reReadMark.FindStringSubmatch(code)[1]
		cs := f.stateFor(sess, mark, false)
		if cs == nil {
			_, _ = io.WriteString(w, "TUNCLOSED:")
			return
		}
		cs.mu.Lock()
		st, run := cs.st, cs.run
		if st == "fail" {
			cs.mu.Unlock()
			_, _ = io.WriteString(w, "TUNERR:connect")
			return
		}
		var data []byte
		if len(cs.rb) > 0 {
			n := len(cs.rb)
			if n > 65536 {
				n = 65536
			}
			data = append([]byte(nil), cs.rb[:n]...)
			cs.rb = cs.rb[n:]
		}
		cs.mu.Unlock()
		if len(data) > 0 {
			_, _ = io.WriteString(w, "TUNOK:"+base64.StdEncoding.EncodeToString(data))
		} else if run {
			_, _ = io.WriteString(w, "TUNOK:")
		} else {
			_, _ = io.WriteString(w, "TUNCLOSED:")
		}

	case reWriteMark.MatchString(code):
		mark := reWriteMark.FindStringSubmatch(code)[1]
		dataM := reData.FindStringSubmatch(code)
		if len(dataM) != 2 {
			http.Error(w, "bad write code", http.StatusBadRequest)
			return
		}
		data, _ := base64.StdEncoding.DecodeString(dataM[1])
		cs := f.stateFor(sess, mark, false)
		if cs == nil {
			_, _ = io.WriteString(w, "TUNCLOSED:")
			return
		}
		cs.mu.Lock()
		run, conn := cs.run, cs.conn
		cs.mu.Unlock()
		if !run || conn == nil {
			_, _ = io.WriteString(w, "TUNCLOSED:")
			return
		}
		if _, err := conn.Write(data); err != nil {
			cs.mu.Lock()
			cs.run = false
			cs.st = "closed"
			cs.mu.Unlock()
			cs.closeFinish()
			_, _ = io.WriteString(w, "TUNCLOSED:")
			return
		}
		_, _ = io.WriteString(w, "TUNOK:")

	case reDisconnMark.MatchString(code):
		mark := reDisconnMark.FindStringSubmatch(code)[1]
		cs := f.stateFor(sess, mark, false)
		if cs != nil {
			cs.mu.Lock()
			cs.run = false
			cs.st = "closed"
			cs.rb = nil
			conn := cs.conn
			cs.mu.Unlock()
			if conn != nil {
				_ = conn.Close()
			}
			cs.closeFinish()
		}
		_, _ = io.WriteString(w, "TUNOK:")

	default:
		_, _ = io.WriteString(w, "TUNERR:unknown-snippet")
	}
}

func newCookieHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	base := webshell.DefaultHTTPClient()
	return &http.Client{Jar: jar, Transport: base.Transport}
}

func TestPHPWebshellBackendForwardProxyEndToEnd(t *testing.T) {
	shell := newFakeTunnelShell()
	shellSrv := httptest.NewServer(shell)
	defer shellSrv.Close()

	client, err := webshell.NewClientConfig(webshell.KindPHP, shellSrv.URL+"/shell.php",
		webshell.AuthConfig{Encoder: "base64"}, "pass", newCookieHTTPClient(t))
	if err != nil {
		t.Fatal(err)
	}
	backend := NewPHPWebshellBackend(client)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := backend.Ping(ctx); err != nil {
		cancel()
		t.Fatalf("PHP tunnel ping failed: %v", err)
	}
	cancel()
	if len(shell.sessions) == 0 {
		t.Fatal("fake PHP session was not created (cookie handling broken)")
	}

	echoHost, echoPort := startEchoServer(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "php-tunnel-http:"+r.URL.Path)
	}))
	defer origin.Close()
	originURL, _ := url.Parse(origin.URL)
	originHost, originPortStr, _ := net.SplitHostPort(originURL.Host)
	var originPort int
	fmt.Sscanf(originPortStr, "%d", &originPort)

	checker := scopeFunc(func(target string) (bool, string) {
		if target == fmt.Sprintf("%s:%d", echoHost, echoPort) || target == fmt.Sprintf("%s:%d", originHost, originPort) {
			return true, ""
		}
		return false, "scope denied: " + target
	})
	proxy, err := StartForwardProxy(context.Background(), backend, ProxyOptions{
		ListenAddr: "127.0.0.1:0", Checker: checker, ReadInterval: 5 * time.Millisecond, DialTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = proxy.Stop(sctx)
	}()

	// SOCKS5 through the PHP webshell tunnel -> echo server
	sc, rep := socks5Connect(t, proxy.Addr(), echoHost, echoPort)
	if rep != 0x00 {
		t.Fatalf("socks connect via PHP tunnel reply=%d", rep)
	}
	msg := "hello-through-php-webshell"
	if _, err := sc.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	_ = sc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(sc, buf); err != nil {
		t.Fatalf("read echo via PHP tunnel: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: %q", buf)
	}
	_ = sc.Close()

	// SOCKS5 out-of-scope target denied before any backend connect
	before := shell.connects.Load()
	denied, rep := socks5Connect(t, proxy.Addr(), echoHost, 1)
	_ = denied.Close()
	if rep != 0x02 {
		t.Fatalf("expected scope denial, got reply %d", rep)
	}
	if shell.connects.Load() != before {
		t.Fatal("out-of-scope target reached backend.Connect")
	}

	// HTTP CONNECT through the PHP tunnel -> echo server
	hc, err := net.DialTimeout("tcp", proxy.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(hc, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", echoHost, echoPort, echoHost, echoPort)
	hbr := bufio.NewReader(hc)
	hresp, err := http.ReadResponse(hbr, &http.Request{Method: http.MethodConnect})
	if err != nil || hresp.StatusCode != 200 {
		t.Fatalf("HTTP CONNECT via PHP tunnel failed: %v %v", hresp, err)
	}
	_, _ = hc.Write([]byte("connect-echo"))
	_ = hc.SetReadDeadline(time.Now().Add(5 * time.Second))
	cbuf := make([]byte, len("connect-echo"))
	if _, err := io.ReadFull(hbr, cbuf); err != nil {
		t.Fatalf("read CONNECT echo: %v", err)
	}
	if string(cbuf) != "connect-echo" {
		t.Fatalf("CONNECT echo mismatch: %q", cbuf)
	}
	_ = hc.Close()

	// Plain HTTP proxy request through the PHP tunnel
	pu, _ := url.Parse("http://" + proxy.Addr())
	httpClient := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	getResp, err := httpClient.Get(origin.URL + "/via-webshell")
	if err != nil {
		t.Fatalf("plain HTTP proxy request failed: %v", err)
	}
	body, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != 200 || string(body) != "php-tunnel-http:/via-webshell" {
		t.Fatalf("plain HTTP proxy body status=%d body=%q", getResp.StatusCode, body)
	}

	// Stop cleans up; listener no longer accepts.
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := proxy.Stop(sctx); err != nil {
		scancel()
		t.Fatalf("stop proxy: %v", err)
	}
	scancel()
	if c, err := net.DialTimeout("tcp", proxy.Addr(), 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("listener still accepting after Stop")
	}
}

func TestPHPWebshellBackendRejectsUnsupportedShell(t *testing.T) {
	// phpcmd shell does not implement Eval: Ping must return a readable error.
	shell := newFakeTunnelShell()
	shellSrv := httptest.NewServer(shell)
	defer shellSrv.Close()
	client, err := webshell.NewClientConfig(webshell.KindPHPCmd, shellSrv.URL, webshell.AuthConfig{}, "pass", newCookieHTTPClient(t))
	if err != nil {
		t.Fatal(err)
	}
	backend := NewPHPWebshellBackend(client)
	if err := backend.Ping(context.Background()); err == nil {
		t.Fatal("phpcmd backend Ping should fail")
	}
	_ = backend.Close()
}

func TestPHPTunnelCodeMarkersAndSafety(t *testing.T) {
	for _, mark := range []string{"abcd1234", "../evil", "a b", "short"} {
		err := validateTunnelMark(mark)
		if mark == "abcd1234" && err != nil {
			t.Fatalf("valid mark rejected: %v", err)
		}
		if mark != "abcd1234" && err == nil {
			t.Fatalf("invalid mark accepted: %q", mark)
		}
	}
	code := phpTunnelConnectCode("abcd1234", "10.0.0.5", 8080)
	if !strings.Contains(code, "fsockopen") || !strings.Contains(code, "base64_decode('MTAuMC4wLjU=')") ||
		!strings.Contains(code, "ignore_user_abort(true)") {
		t.Fatalf("connect code missing expected pieces: %s", code)
	}
	if strings.Contains(code, "10.0.0.5") {
		t.Fatal("connect host should be base64-encoded, not embedded verbatim")
	}
	writeCode := phpTunnelWriteCode("abcd1234", []byte("secret-data"))
	if !strings.Contains(writeCode, base64.StdEncoding.EncodeToString([]byte("secret-data"))) {
		t.Fatalf("write code missing encoded data: %s", writeCode)
	}
}
