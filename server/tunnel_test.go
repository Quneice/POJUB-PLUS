package server

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/suo5"
	"github.com/chu0119/pojun/tunnel"
)

func fakePHPCmdResponse(cmd string) (string, bool) {
	switch {
	case cmd == "uname -s; uname -m":
		return "Linux\nx86_64\n", true
	case strings.Contains(cmd, "%PROCESSOR_ARCHITECTURE%"):
		return "AMD64", true
	case strings.HasPrefix(cmd, "mkdir -p "):
		return "", true
	case strings.Contains(cmd, "chmod 755"):
		return "", true
	case strings.Contains(cmd, "nohup ./frpc"):
		return "4242\n", true
	case strings.Contains(cmd, "FRPALIVE"):
		return "FRPALIVE", true
	case strings.Contains(cmd, "kill ") || strings.Contains(cmd, "rm -rf "):
		return "", true
	}
	return "", false
}

// --- minimal fake SOCKS5 upstream (RFC1928 + optional RFC1929) ---------------

func startFakeSocks5(t *testing.T, addr, user, pass string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen fake socks5 on %s: %v", addr, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeSocks5(c, user, pass)
		}
	}()
	return ln
}

func handleFakeSocks5(c net.Conn, user, pass string) {
	defer c.Close()
	br := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	want := byte(0x00)
	if user != "" {
		want = 0x02
	}
	_, _ = c.Write([]byte{0x05, want})
	if want == 0x02 {
		ver := make([]byte, 1)
		if _, err := io.ReadFull(br, ver); err != nil {
			return
		}
		ulen := make([]byte, 1)
		if _, err := io.ReadFull(br, ulen); err != nil {
			return
		}
		u := make([]byte, int(ulen[0]))
		if _, err := io.ReadFull(br, u); err != nil {
			return
		}
		plen := make([]byte, 1)
		if _, err := io.ReadFull(br, plen); err != nil {
			return
		}
		p := make([]byte, int(plen[0]))
		if _, err := io.ReadFull(br, p); err != nil {
			return
		}
		if string(u) != user || string(p) != pass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		buf := make([]byte, 6)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
		port := int(buf[4])<<8 | int(buf[5])
		host = net.JoinHostPort(host, strconv.Itoa(port))
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		buf := make([]byte, int(l)+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		port := int(buf[int(l)])<<8 | int(buf[int(l)+1])
		host = net.JoinHostPort(string(buf[:int(l)]), strconv.Itoa(port))
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	target, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, target); done <- struct{}{} }()
	<-done
}

// --- fake suo5 process -------------------------------------------------------

type fakeSuo5Proc struct {
	ln   net.Listener
	done chan struct{}
	once sync.Once
	pid  int
	args []string
}

func (p *fakeSuo5Proc) Done() <-chan struct{} { return p.done }
func (p *fakeSuo5Proc) Err() error            { return nil }
func (p *fakeSuo5Proc) PID() int              { return p.pid }
func (p *fakeSuo5Proc) Stop() error {
	p.once.Do(func() {
		if p.ln != nil {
			_ = p.ln.Close()
		}
		close(p.done)
	})
	return nil
}

func installFakeSuo5(t *testing.T, s *Server) *[]string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fake-suo5")
	if err := os.WriteFile(bin, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.suo5Binary = bin
	var mu sync.Mutex
	var calls []string
	s.suo5Launch = func(_ context.Context, binPath string, args []string, _ []string, _ io.Writer) (suo5Process, error) {
		upstream, auth := "", ""
		for i := 0; i+1 < len(args); i++ {
			switch args[i] {
			case "-l":
				upstream = args[i+1]
			case "--auth":
				auth = args[i+1]
			}
		}
		user, pass := "", ""
		if i := strings.Index(auth, ":"); i > 0 {
			user, pass = auth[:i], auth[i+1:]
		}
		if upstream == "" {
			return nil, fmt.Errorf("missing -l upstream in args %v", args)
		}
		ln := startFakeSocks5(t, upstream, user, pass)
		mu.Lock()
		calls = append(calls, strings.Join(args, " "))
		mu.Unlock()
		return &fakeSuo5Proc{ln: ln, done: make(chan struct{}), pid: os.Getpid(), args: args}, nil
	}
	return &calls
}

func socksDialProxy(t *testing.T, proxyAddr, targetAddr string) (net.Conn, byte, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, 0, err
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, 0, err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0x00 {
		c.Close()
		return nil, 0, fmt.Errorf("socks greeting failed: %v %v", rep, err)
	}
	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)
	req := []byte{0x05, 0x01, 0x00, 0x01}
	if ip4 := net.ParseIP(host).To4(); ip4 != nil {
		req = append(req, ip4...)
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, 0, err
	}
	head := make([]byte, 10)
	if _, err := io.ReadFull(c, head); err != nil {
		c.Close()
		return nil, 0, err
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	return c, head[1], nil
}

func TestSuo5ForwardTunnelProxyScopeAndTeardown(t *testing.T) {
	s, m, taskID := wsSessionTestEnv(t)
	s.dataDir = t.TempDir()
	calls := installFakeSuo5(t, s)

	// Register a pre-existing SUO5 endpoint session (proxy-only, no script upload).
	sess, _, err := s.webshellRegister(context.Background(), webshellCreateReq{
		TaskID: taskID, URL: "http://127.0.0.1:9/suo5-endpoint", ShellType: "suo5", Name: "suo5-ep", SkipProbe: true,
	}, true)
	if err != nil {
		t.Fatalf("register suo5 session: %v", err)
	}

	// Local echo target reached through the platform forward proxy.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _, _ = io.Copy(c, c); _ = c.Close() }(c)
		}
	}()

	// Deploy via REST.
	rec := wsPostJSON(t, s.tunnelCreateHandler, "", "POST", fmt.Sprintf(`{"session_id":%d,"adapter":"suo5"}`, sess.ID))
	if rec.Code != http.StatusCreated {
		t.Fatalf("tunnel create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		Tunnel struct {
			ID        int64  `json:"id"`
			Adapter   string `json:"adapter"`
			Kind      string `json:"kind"`
			Status    string `json:"status"`
			Active    bool   `json:"active"`
			ProxyAddr string `json:"proxy_addr"`
			SocksAddr string `json:"socks_addr"`
			HTTPAddr  string `json:"http_addr"`
		} `json:"tunnel"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v body=%s", err, rec.Body.String())
	}
	tr := created.Tunnel
	if tr.ID == 0 || tr.Adapter != "suo5" || tr.Kind != "forward_proxy" || !tr.Active || tr.ProxyAddr == "" || tr.SocksAddr == "" {
		t.Fatalf("unexpected tunnel dto: %+v", tr)
	}
	if len(*calls) == 0 || !strings.Contains((*calls)[0], "--auth") || !strings.Contains((*calls)[0], "-t http://127.0.0.1:9/suo5-endpoint") {
		t.Fatalf("suo5 CLI args unexpected: %v", *calls)
	}

	// 1) Proxy traffic via platform SOCKS5 listener (no explicit scope rows → allowed).
	target := echoLn.Addr().String()
	c, rep, err := socksDialProxy(t, tr.ProxyAddr, target)
	if err != nil || rep != 0x00 {
		t.Fatalf("proxy connect failed: err=%v rep=0x%02x", err, rep)
	}
	if _, err := c.Write([]byte("ping-through-suo5\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("ping-through-suo5\n"))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping-through-suo5\n" {
		t.Fatalf("proxy echo got %q err=%v", string(buf), err)
	}
	_ = c.Close()

	// 2) Add explicit scope that excludes 127.0.0.1 → per-target scope check blocks and records violation.
	as := m.Assets()
	if _, err := as.RegisterTaskAssetScopes(taskID, []db.ScopeInput{{Kind: "domain", Value: "in-scope.example"}}); err != nil {
		t.Fatal(err)
	}
	c2, rep2, err := socksDialProxy(t, tr.ProxyAddr, target)
	if err == nil {
		_ = c2.Close()
	}
	if rep2 == 0x00 {
		t.Fatalf("out-of-scope target must be rejected by proxy (rep=0x%02x err=%v)", rep2, err)
	}
	violations, err := as.ListScopeViolations(taskID, 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range violations {
		if v.Kind == db.ScopeViolationHTTP && v.Target == "127.0.0.1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected scope violation for 127.0.0.1, got %+v", violations)
	}

	// 3) List + stop via REST; ledger row stopped, in-memory active removed.
	rec = wsPostJSON(t, s.tunnelStopHandler, strconv.FormatInt(tr.ID, 10), "POST", `{}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"stopped"`) {
		t.Fatalf("stop status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(s.activeForwardTunnelSnapshot()) != 0 {
		t.Fatalf("active tunnel not removed: %+v", s.activeForwardTunnelSnapshot())
	}
	row, _, _ := s.webshellByID(sess.ID)
	if row == nil {
		t.Fatal("session unexpectedly missing")
	}
	listRec := httptest.NewRecorder()
	s.tunnelListHandler(listRec, httptest.NewRequest("GET", fmt.Sprintf("/api/tunnels?task_id=%d", taskID), nil))
	if listRec.Code != 200 || !strings.Contains(listRec.Body.String(), `"adapter":"suo5"`) {
		t.Fatalf("list tunnels: %d %s", listRec.Code, listRec.Body.String())
	}
}

func TestTunnelAdapterResolutionAndScopeChecker(t *testing.T) {
	s, m, taskID := wsSessionTestEnv(t)
	cases := []struct {
		shellType string
		want      string
		wantErr   bool
	}{
		{"php", "neoreg", false},
		{"phpenc", "neoreg", false},
		{"aspx", "suo5", false},
		{"jspjs", "suo5", false},
		{"suo5", "suo5", false},
		{"phpcmd", "", true},
		{"", "", true},
	}
	for _, tc := range cases {
		got, err := resolveForwardTunnelAdapter(&webshellRow{ShellType: tc.shellType, Lang: tc.shellType}, "auto")
		if tc.wantErr {
			if err == nil {
				t.Errorf("shell_type=%q: expected error, got adapter=%q", tc.shellType, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("shell_type=%q: adapter=%q err=%v want %q", tc.shellType, got, err, tc.want)
		}
	}
	if _, err := resolveForwardTunnelAdapter(&webshellRow{ShellType: "aspx"}, "neoreg"); err == nil {
		t.Error("explicit neoreg on aspx should fail")
	}

	checker := s.tunnelChecker(taskID)
	// No explicit scope rows → legacy compat allow.
	if ok, reason := checker.Check("10.0.0.5:80"); !ok {
		t.Fatalf("no-scope task should allow target, got %q", reason)
	}
	as := m.Assets()
	if _, err := as.RegisterTaskAssetScopes(taskID, []db.ScopeInput{{Kind: "domain", Value: "corp.example"}}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := checker.Check("api.corp.example:443"); !ok {
		t.Fatal("in-scope subdomain should be allowed")
	}
	if ok, _ := checker.Check("10.0.0.5:80"); ok {
		t.Fatal("out-of-scope IP should be denied")
	}
	if ok, _ := checker.Check("evil.example:443"); ok {
		t.Fatal("out-of-scope host should be denied")
	}
	vs, err := as.ListScopeViolations(taskID, 10)
	if err != nil || len(vs) < 2 {
		t.Fatalf("expected recorded scope violations, got %+v err=%v", vs, err)
	}
}

func TestTunnelToolsSeedAndOwnership(t *testing.T) {
	s, m, taskID := wsSessionTestEnv(t)
	names := map[string]bool{}
	for _, tl := range s.tunnelHostTools() {
		names[tl.Name()] = true
	}
	for _, want := range tunnelToolNames() {
		if !names[want] {
			t.Errorf("tunnelHostTools missing %q", want)
		}
	}
	s.seedTunnelTools()
	rows, err := m.pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	seeded := map[string]bool{}
	for _, r := range rows {
		seeded[r.Key] = true
	}
	for _, name := range tunnelToolNames() {
		if !seeded[name] {
			t.Errorf("seedTunnelTools did not seed %q", name)
		}
	}

	// Ownership: a tunnel belonging to taskID cannot be torn down from another task context.
	row, err := s.createTunnel(tunnelInput{TaskID: taskID, SessionID: 1, Adapter: neoregAdapter, Kind: tunnelKindForward, Name: "t", Status: "stopped"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.CreateTaskWithOptions("tunnel other task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(other.ID, DeleteTaskOptions{}) })
	otherID := mustTaskID(t, other.ID)
	ctxOther := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: otherID, Kind: agent.KindWorker})
	res, err := s.toolTunnelTeardown().Call(ctxOther, json.RawMessage(fmt.Sprintf(`{"tunnel_id":%d}`, row.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Flatten(); !strings.Contains(got, "无权回收") {
		t.Fatalf("teardown ownership not enforced: %s", got)
	}
}

// --- FRP reverse proxy tests -------------------------------------------------

func TestFRPSettingsVaultAndValidation(t *testing.T) {
	s, m, _ := wsSessionTestEnv(t)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key LIKE 'frp.%'`)
		_, _ = m.pg.Exec(`DELETE FROM credentials WHERE username LIKE 'frp_%'`)
	})
	rec := wsPostJSON(t, s.putFrpSettings, "", "PUT", `{"ssh_host":"203.0.113.10","ssh_port":2222,"ssh_user":"ops","ssh_password":"S3cret-Pass","bind_port":7000,"vhost_http_port":8080,"vhost_https_port":8443,"custom_domain":"t.example.com","version":"0.69.1"}`)
	if rec.Code != 200 {
		t.Fatalf("put frp settings: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "S3cret-Pass") {
		t.Fatal("response leaked ssh password")
	}
	getRec := httptest.NewRecorder()
	s.getFrpSettings(getRec, httptest.NewRequest("GET", "/api/settings/frp", nil))
	var out struct {
		Settings frpSettings `json:"settings"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	st := out.Settings
	if st.SSHHost != "203.0.113.10" || st.SSHPort != 2222 || st.SSHUser != "ops" || !st.HasSSHPassword || st.HasToken || st.CustomDomain != "t.example.com" {
		t.Fatalf("unexpected settings: %+v", st)
	}
	if strings.Contains(getRec.Body.String(), "S3cret-Pass") {
		t.Fatal("GET leaked ssh password")
	}
	// Plaintext secret must not exist in settings table.
	var leaked int
	if err := m.pg.QueryRow(`SELECT count(*) FROM settings WHERE key LIKE 'frp.%' AND value LIKE '%S3cret-Pass%'`).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("ssh password leaked into settings: n=%d err=%v", leaked, err)
	}
	// Resolved config reads the secret from the vault.
	cfg, err := s.frpResolvedConfig(context.Background())
	if err != nil || cfg.SSHPassword != "S3cret-Pass" || !s.frpConfigured(cfg) {
		t.Fatalf("frpResolvedConfig: %+v err=%v", cfg, err)
	}
	// Token is generated once and persisted in vault.
	tok1, err := s.frpEnsureToken(context.Background(), &cfg)
	if err != nil || len(tok1) < 32 {
		t.Fatalf("frpEnsureToken: %q err=%v", tok1, err)
	}
	cfg2, _ := s.frpResolvedConfig(context.Background())
	tok2, err := s.frpEnsureToken(context.Background(), &cfg2)
	if err != nil || tok2 != tok1 || !cfg2.HasToken {
		t.Fatalf("token not persisted: tok1=%q tok2=%q err=%v", tok1, tok2, err)
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM settings WHERE key LIKE 'frp.%' AND value LIKE $1`, "%"+tok1+"%").Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("frp token leaked into settings: n=%d err=%v", leaked, err)
	}
	// Validation: bad port rejected.
	bad := wsPostJSON(t, s.putFrpSettings, "", "PUT", `{"bind_port":70000}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad port should 400, got %d", bad.Code)
	}
}

func TestBuildFRPCTOMLAndPublicEndpoint(t *testing.T) {
	toml := string(buildFRPCTOML("203.0.113.10", 7000, "tok-123", "pojun-rp-abc", "tcp", "127.0.0.1", 8080, 16000, ""))
	for _, want := range []string{`serverAddr = "203.0.113.10"`, `serverPort = 7000`, `auth.token = "tok-123"`, `type = "tcp"`, `localPort = 8080`, `remotePort = 16000`} {
		if !strings.Contains(toml, want) {
			t.Errorf("frpc toml missing %q:\n%s", want, toml)
		}
	}
	if port := parseFRPRemotePort([]byte(toml)); port != 16000 {
		t.Errorf("parseFRPRemotePort=%d want 16000", port)
	}
	httpToml := string(buildFRPCTOML("203.0.113.10", 7000, "tok", "n", "http", "127.0.0.1", 80, 0, "app.example.com"))
	if !strings.Contains(httpToml, `customDomains = ["app.example.com"]`) || strings.Contains(httpToml, "remotePort") {
		t.Errorf("http frpc toml wrong:\n%s", httpToml)
	}
	ep, pub, socks, httpAddr, err := reverseProxyPublicEndpoint("tcp", "203.0.113.10", "", 8080, 8443, 16000)
	if err != nil || ep != 16000 || pub != "203.0.113.10:16000" || socks != "" || httpAddr != "" {
		t.Errorf("tcp endpoint: %d %q %q %q %v", ep, pub, socks, httpAddr, err)
	}
	_, pub, socks, _, err = reverseProxyPublicEndpoint("socks5", "203.0.113.10", "", 8080, 8443, 16001)
	if err != nil || pub != "203.0.113.10:16001" || socks != "socks5://203.0.113.10:16001" {
		t.Errorf("socks5 endpoint: %q %q %v", pub, socks, err)
	}
	_, pub, _, httpAddr, err = reverseProxyPublicEndpoint("http", "203.0.113.10", "app.example.com", 8080, 8443, 0)
	if err != nil || httpAddr != "http://app.example.com:8080" || pub != httpAddr {
		t.Errorf("http endpoint: %q %q %v", pub, httpAddr, err)
	}
	if _, _, _, _, err := reverseProxyPublicEndpoint("tcp", "203.0.113.10", "", 8080, 8443, 0); err == nil {
		t.Error("tcp without remotePort should error")
	}
}

func makeFRPArchive(t *testing.T, version, goos, goarch string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	prefix := fmt.Sprintf("frp_%s_%s_%s/", version, goos, goarch)
	for name, content := range files {
		hdr := &tar.Header{Name: prefix + name, Mode: 0o755, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestEnsureFRPBinaryDownloadAndCache(t *testing.T) {
	archive := makeFRPArchive(t, "0.69.1", "linux", "amd64", map[string]string{"frps": "FAKE-FRPS", "frpc": "FAKE-FRPC"})
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write(archive)
	}))
	defer srv.Close()
	t.Setenv("POJUN_FRP_DIR", "")
	s := &Server{dataDir: t.TempDir()}
	tmpl := srv.URL + "/{version}/{os}/{arch}.{ext}"
	bin, err := s.ensureFRPBinary(context.Background(), "0.69.1", "linux", "amd64", "frpc", tmpl)
	if err != nil || string(bin) != "FAKE-FRPC" {
		t.Fatalf("ensure frpc: %q err=%v", string(bin), err)
	}
	bin2, err := s.ensureFRPBinary(context.Background(), "0.69.1", "linux", "amd64", "frpc", tmpl)
	if err != nil || string(bin2) != "FAKE-FRPC" || hits != 1 {
		t.Fatalf("cache reuse failed: %q err=%v hits=%d", string(bin2), err, hits)
	}
	bin3, err := s.ensureFRPBinary(context.Background(), "0.69.1", "linux", "amd64", "frps", tmpl)
	if err != nil || string(bin3) != "FAKE-FRPS" || hits != 2 {
		t.Fatalf("ensure frps: %q err=%v hits=%d", string(bin3), err, hits)
	}
}

// fake SSH server used to test the frps deployment leg without a real host.
type fakeSSHServer struct {
	mu       sync.Mutex
	bindPort int
	listener net.Listener
	files    map[string][]byte
	cmds     []string
	ln       net.Listener
}

func (f *fakeSSHServer) runCommand(cmd string, ch ssh.Channel) string {
	f.mu.Lock()
	f.cmds = append(f.cmds, cmd)
	f.mu.Unlock()
	switch {
	case strings.TrimSpace(cmd) == "uname -s; uname -m":
		return "Linux\nx86_64\n"
	case strings.TrimSpace(cmd) == "echo $HOME":
		return "/home/tester\n"
	case strings.HasPrefix(cmd, "cat > "):
		in, _ := io.ReadAll(ch)
		// record the first single-quoted path in the command
		path := ""
		if i := strings.Index(cmd, "'"); i >= 0 {
			if j := strings.Index(cmd[i+1:], "'"); j >= 0 {
				path = cmd[i+1 : i+1+j]
			}
		}
		f.mu.Lock()
		f.files[path] = in
		if strings.Contains(cmd, "frps.tmp") {
			f.files["/home/tester/.pojun-frp/frps"] = in
		}
		f.mu.Unlock()
		return ""
	case strings.HasPrefix(cmd, "mkdir -p "):
		return ""
	case strings.Contains(cmd, "nohup ./frps"):
		f.mu.Lock()
		if f.listener != nil {
			_ = f.listener.Close()
		}
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.bindPort)))
		if err == nil {
			f.listener = ln
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					_ = c.Close()
				}
			}()
		}
		f.mu.Unlock()
		return "555\n"
	case strings.Contains(cmd, "kill "):
		return ""
	}
	return ""
}

func startFakeSSH(t *testing.T, user, pass string, bindPort int) (host string, port int, state *fakeSSHServer, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == user && string(p) == pass {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	cfg.AddHostKey(signer)
	state = &fakeSSHServer{bindPort: bindPort, files: map[string][]byte{}}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				sconn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					_ = nc.Close()
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "only session")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func(ch ssh.Channel, chReqs <-chan *ssh.Request) {
						defer ch.Close()
						for req := range chReqs {
							if req.Type != "exec" {
								_ = req.Reply(false, nil)
								continue
							}
							var payload struct{ Command string }
							_ = ssh.Unmarshal(req.Payload, &payload)
							_ = req.Reply(true, nil)
							out := state.runCommand(payload.Command, ch)
							_, _ = io.WriteString(ch, out)
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}(ch, chReqs)
				}
			}(nc)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, state, func() {
		_ = ln.Close()
		state.mu.Lock()
		if state.listener != nil {
			_ = state.listener.Close()
		}
		state.mu.Unlock()
	}
}

func TestFRPReverseProxyEndToEndWithFakeSSH(t *testing.T) {
	s, m, taskID := wsSessionTestEnv(t)
	s.dataDir = t.TempDir()
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key LIKE 'frp.%'`)
		_, _ = m.pg.Exec(`DELETE FROM credentials WHERE username LIKE 'frp_%'`)
	})

	// Pick a free port for frps bindPort.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bindPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	sshHost, sshPort, sshState, closeSSH := startFakeSSH(t, "tester", "testpass", bindPort)
	t.Cleanup(closeSSH)

	// Fake frp release archive + download server.
	archive := makeFRPArchive(t, "0.69.1", "linux", "amd64", map[string]string{"frps": "FAKE-FRPS", "frpc": "FAKE-FRPC"})
	frpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive)
	}))
	defer frpSrv.Close()

	// Configure FRP settings (password goes to vault).
	rec := wsPostJSON(t, s.putFrpSettings, "", "PUT", fmt.Sprintf(
		`{"ssh_host":%q,"ssh_port":%d,"ssh_user":"tester","ssh_password":"testpass","bind_port":%d,"vhost_http_port":18080,"vhost_https_port":18443,"custom_domain":"t.example.com","version":"0.69.1","download_url":%q}`,
		sshHost, sshPort, bindPort, frpSrv.URL+"/{version}/{os}/{arch}.{ext}"))
	if rec.Code != 200 {
		t.Fatalf("put frp settings: %d %s", rec.Code, rec.Body.String())
	}

	// Fake PHP webshell target with stateful command/file recorder.
	phpRec := &fakePHPRecorder{}
	target := fakeAntSwordPHPRec(t, phpRec)
	defer target.Close()
	createRec := wsPostJSON(t, s.createWebshell, "", "POST", fmt.Sprintf(
		`{"task_id":%d,"name":"php-tunnel","url":"%s","shell_type":"php","secret":"pass","authorized":true}`, taskID, target.URL))
	if createRec.Code != 200 {
		t.Fatalf("create session status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil || created.ID == 0 {
		t.Fatalf("decode session: %v %s", err, createRec.Body.String())
	}

	// Deploy reverse proxy via REST.
	rpRec := wsPostJSON(t, s.reverseProxyCreateHandler, "", "POST", fmt.Sprintf(
		`{"session_id":%d,"proxy_type":"tcp","local_port":8080,"remote_port":16000}`, created.ID))
	if rpRec.Code != http.StatusCreated {
		t.Fatalf("reverse proxy create status=%d body=%s", rpRec.Code, rpRec.Body.String())
	}
	var rpOut struct {
		Tunnel struct {
			ID        int64  `json:"id"`
			Adapter   string `json:"adapter"`
			Kind      string `json:"kind"`
			Status    string `json:"status"`
			Active    bool   `json:"active"`
			ProxyAddr string `json:"proxy_addr"`
			Target    string `json:"target"`
			PidRemote int    `json:"pid_remote"`
		} `json:"tunnel"`
	}
	if err := json.Unmarshal(rpRec.Body.Bytes(), &rpOut); err != nil {
		t.Fatalf("decode reverse proxy: %v body=%s", err, rpRec.Body.String())
	}
	tr := rpOut.Tunnel
	if tr.ID == 0 || tr.Adapter != "frp" || tr.Kind != "reverse_proxy" || tr.Status != "running" || !tr.Active ||
		tr.ProxyAddr != "127.0.0.1:16000" || tr.Target != "127.0.0.1:8080" || tr.PidRemote != 4242 {
		t.Fatalf("unexpected reverse proxy dto: %+v", tr)
	}
	// token lives only in vault; ledger metadata must not contain token or ssh password.
	var metaJSON string
	if err := m.pg.QueryRow(`SELECT metadata_json FROM tunnels WHERE id=$1`, tr.ID).Scan(&metaJSON); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(metaJSON, "testpass") || strings.Contains(metaJSON, "auth.token") {
		t.Fatalf("metadata leaked secret: %s", metaJSON)
	}
	cfg, err := s.frpResolvedConfig(context.Background())
	if err != nil || cfg.Token == "" {
		t.Fatalf("token not persisted in vault: %+v err=%v", cfg, err)
	}
	if strings.Contains(metaJSON, cfg.Token) {
		t.Fatal("metadata leaked frp token")
	}
	if !strings.Contains(string(rpRec.Body.Bytes()), "127.0.0.1:16000") || strings.Contains(string(rpRec.Body.Bytes()), cfg.Token) {
		t.Fatalf("response leaked token or missing addr: %s", rpRec.Body.String())
	}

	// Verify artifacts written to the target and parsed frpc.toml.
	phpRec.mu.Lock()
	var frpcToml, frpcBin []byte
	for p, data := range phpRec.files {
		if strings.HasSuffix(p, "frpc.toml") {
			frpcToml = data
		}
		if strings.HasSuffix(p, "/frpc") {
			frpcBin = data
		}
	}
	phpRec.mu.Unlock()
	if !strings.Contains(string(frpcToml), "remotePort = 16000") || !strings.Contains(string(frpcToml), cfg.Token) {
		t.Fatalf("frpc.toml on target wrong:\n%s", string(frpcToml))
	}
	if string(frpcBin) != "FAKE-FRPC" {
		t.Fatalf("frpc binary on target = %q", string(frpcBin))
	}

	// Verify frps config written via SSH.
	sshState.mu.Lock()
	var frpsToml, frpsBin []byte
	for p, data := range sshState.files {
		if strings.HasSuffix(p, "frps.toml") {
			frpsToml = data
		}
		if strings.HasSuffix(p, "/frps") {
			frpsBin = data
		}
	}
	sshState.mu.Unlock()
	if !strings.Contains(string(frpsToml), "bindPort = "+strconv.Itoa(bindPort)) || !strings.Contains(string(frpsToml), cfg.Token) {
		t.Fatalf("frps.toml wrong:\n%s", string(frpsToml))
	}
	if string(frpsBin) != "FAKE-FRPS" {
		t.Fatalf("frps binary = %q", string(frpsBin))
	}
	// frps listener started by fake SSH must be reachable (shared relay stays running).
	if c, derr := net.DialTimeout("tcp", net.JoinHostPort(sshHost, strconv.Itoa(bindPort)), time.Second); derr != nil {
		t.Fatalf("frps listener not reachable: %v", derr)
	} else {
		_ = c.Close()
	}

	// Teardown: kills remote frpc + cleans files, marks ledger stopped, frps stays.
	stopRec := wsPostJSON(t, s.tunnelStopHandler, strconv.FormatInt(tr.ID, 10), "POST", `{}`)
	if stopRec.Code != 200 || !strings.Contains(stopRec.Body.String(), `"status":"stopped"`) {
		t.Fatalf("stop reverse proxy: %d %s", stopRec.Code, stopRec.Body.String())
	}
	phpRec.mu.Lock()
	joinedCmds := strings.Join(phpRec.cmds, "\n")
	phpRec.mu.Unlock()
	if !strings.Contains(joinedCmds, "rm -rf") || !strings.Contains(joinedCmds, "kill") {
		t.Fatalf("remote cleanup command not sent; cmds:\n%s", joinedCmds)
	}
	if c, derr := net.DialTimeout("tcp", net.JoinHostPort(sshHost, strconv.Itoa(bindPort)), time.Second); derr != nil {
		t.Fatalf("shared frps should stay running after teardown: %v", derr)
	} else {
		_ = c.Close()
	}
}

func TestReverseProxyDeployRequiresFRPSettings(t *testing.T) {
	s, m, taskID := wsSessionTestEnv(t)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key LIKE 'frp.%'`)
		_, _ = m.pg.Exec(`DELETE FROM credentials WHERE username LIKE 'frp_%'`)
	})
	target := fakeAntSwordPHP(t)
	defer target.Close()
	sess, _, err := s.webshellRegister(context.Background(), webshellCreateReq{
		TaskID: taskID, URL: target.URL, ShellType: "php", Secret: "pass", Name: "php-no-frp",
	}, true)
	if err != nil {
		t.Fatalf("register session: %v", err)
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, Kind: agent.KindWorker})
	res, err := s.toolReverseProxyDeploy().Call(ctx, json.RawMessage(fmt.Sprintf(`{"session_id":%d,"local_port":80,"remote_port":16000}`, sess.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Flatten(); !strings.Contains(got, "尚未配置公网服务器") {
		t.Fatalf("expected unconfigured error, got: %s", got)
	}
	// TCP without remote_port rejected early.
	res, err = s.toolReverseProxyDeploy().Call(ctx, json.RawMessage(fmt.Sprintf(`{"session_id":%d,"local_port":80}`, sess.ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Flatten(); !strings.Contains(got, "remote_port") {
		t.Fatalf("expected remote_port error, got: %s", got)
	}
	// sanity: tunnel package + suo5 package referenced
	_ = tunnel.ErrBackendClosed
	_ = suo5.Version
	_ = base64.StdEncoding
}
