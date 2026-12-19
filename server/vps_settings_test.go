package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// vpsTestEnv starts a real server on the shared test PG with clean VPS-related
// settings. It skips when PostgreSQL is unavailable.
func vpsTestEnv(t *testing.T) (*Server, *Manager, http.Handler, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	clean := func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key LIKE 'vps.%' OR key LIKE 'frp.%' OR key LIKE 'c2_relay_%'`)
		_, _ = m.pg.Exec(`DELETE FROM credentials WHERE username LIKE 'vps_%' OR username LIKE 'frp_%'`)
	}
	clean()
	t.Cleanup(clean)
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := newTestServer(t, ctx, m, t.TempDir(), td, t.TempDir())
	t.Cleanup(cancel)
	h := s.Handler()
	tok, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return s, m, h, tok
}

func vpsDo(t *testing.T, h http.Handler, tok, method, path, rawBody string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if rawBody != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(rawBody))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func decodeVPSSettingsResp(t *testing.T, rec *httptest.ResponseRecorder) (map[string]any, vpsSettings) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode body: %v (%s)", err, rec.Body.String())
	}
	var out struct {
		Settings vpsSettings `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	return raw, out.Settings
}

func TestVPSSettingsRoundTripAndVault(t *testing.T) {
	s, m, h, tok := vpsTestEnv(t)

	// Save a complete VPS config: host is normalized, secrets never echoed.
	rec := vpsDo(t, h, tok, http.MethodPut, "/api/settings/vps",
		`{"host":"https://203.0.113.9/","ssh_port":2222,"ssh_user":"root","ssh_password":"s3cret-pw","domain":"frp.example.com","label":"edge"}`)
	raw, st := decodeVPSSettingsResp(t, rec)
	if st.Host != "203.0.113.9" || st.SSHPort != 2222 || st.SSHUser != "root" ||
		st.Domain != "frp.example.com" || st.Label != "edge" ||
		!st.SSHPasswordSet || st.SSHKeySet || !st.Configured {
		t.Fatalf("settings = %+v", st)
	}
	if strings.Contains(rec.Body.String(), "s3cret-pw") {
		t.Fatalf("password leaked in response: %s", rec.Body.String())
	}
	if _, leaked := raw["ssh_password"]; leaked {
		t.Fatal("ssh_password must not appear in payload")
	}
	// Plaintext must not be stored in the settings table.
	var cnt int
	if err := m.PG().QueryRow(`SELECT count(*) FROM settings WHERE value LIKE '%s3cret-pw%'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("password stored in settings table (%d rows)", cnt)
	}

	// Omitted password keeps the saved one; updating user persists.
	rec = vpsDo(t, h, tok, http.MethodPut, "/api/settings/vps", `{"ssh_user":"ubuntu"}`)
	_, st = decodeVPSSettingsResp(t, rec)
	if st.SSHUser != "ubuntu" || !st.SSHPasswordSet || !st.Configured {
		t.Fatalf("settings after partial update = %+v", st)
	}
	cfg, err := s.vpsResolvedConfig(context.Background())
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if cfg.SSHPassword != "s3cret-pw" || cfg.SSHUser != "ubuntu" || cfg.Host != "203.0.113.9" {
		t.Fatalf("resolved cfg = %+v", cfg)
	}

	// GET returns the same non-secret view.
	rec = vpsDo(t, h, tok, http.MethodGet, "/api/settings/vps", "")
	_, got := decodeVPSSettingsResp(t, rec)
	if got.Host != "203.0.113.9" || !got.SSHPasswordSet || strings.Contains(rec.Body.String(), "s3cret-pw") {
		t.Fatalf("GET settings = %+v body=%s", got, rec.Body.String())
	}

	// Private key round-trip + clear flags.
	const sampleKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
	rec = vpsDo(t, h, tok, http.MethodPut, "/api/settings/vps", `{"ssh_key":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"}`)
	_, st = decodeVPSSettingsResp(t, rec)
	if !st.SSHKeySet || !st.SSHPasswordSet {
		t.Fatalf("key not saved: %+v", st)
	}
	if cfg, err = s.vpsResolvedConfig(context.Background()); err != nil || cfg.SSHKey != sampleKey {
		t.Fatalf("resolved key mismatch err=%v", err)
	}
	rec = vpsDo(t, h, tok, http.MethodPut, "/api/settings/vps", `{"clear_password":true}`)
	_, st = decodeVPSSettingsResp(t, rec)
	if st.SSHPasswordSet || !st.SSHKeySet || !st.Configured {
		t.Fatalf("after clear_password = %+v", st)
	}
	rec = vpsDo(t, h, tok, http.MethodPut, "/api/settings/vps", `{"clear_key":true}`)
	_, st = decodeVPSSettingsResp(t, rec)
	if st.SSHKeySet || st.Configured {
		t.Fatalf("after clear_key = %+v", st)
	}
}

func TestVPSSettingsLegacyFRPFallbackAndServiceWiring(t *testing.T) {
	s, m, h, tok := vpsTestEnv(t)
	pg := m.PG()
	ctx := context.Background()

	// Seed a legacy FRP-only public-server configuration.
	for k, v := range map[string]string{
		frpKeySSHHost:      "198.51.100.7",
		frpKeySSHUser:      "legacy",
		frpKeySSHPort:      "2200",
		frpKeyCustomDomain: "legacy.example.com",
		frpKeyServerAddr:   "198.51.100.7",
	} {
		if err := pg.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.saveFRPSecretSetting(ctx, frpKeySSHPasswordCred, frpVaultUserSSHPass, "legacy-pw", 0); err != nil {
		t.Fatalf("save legacy secret: %v", err)
	}

	st := s.loadVPSSettings()
	if st.Host != "198.51.100.7" || st.SSHUser != "legacy" || st.SSHPort != 2200 ||
		st.Domain != "legacy.example.com" || !st.SSHPasswordSet || !st.Configured || !st.InheritedFRP {
		t.Fatalf("legacy fallback settings = %+v", st)
	}
	fcfg, err := s.frpResolvedConfig(ctx)
	if err != nil {
		t.Fatalf("frpResolvedConfig: %v", err)
	}
	if fcfg.SSHHost != "198.51.100.7" || fcfg.SSHPassword != "legacy-pw" || fcfg.ServerAddr != "198.51.100.7" ||
		fcfg.CustomDomain != "legacy.example.com" || !s.frpConfigured(fcfg) {
		t.Fatalf("frp legacy cfg = %+v", fcfg)
	}

	// Saving the unified VPS overrides the legacy SSH endpoint/credentials.
	rec := vpsDo(t, h, tok, http.MethodPut, "/api/settings/vps",
		`{"host":"203.0.113.9","ssh_port":2222,"ssh_user":"vpsuser","ssh_password":"vps-pw","domain":"frp.example.com"}`)
	_, st = decodeVPSSettingsResp(t, rec)
	if st.Host != "203.0.113.9" || st.InheritedFRP {
		t.Fatalf("unified settings = %+v", st)
	}
	fcfg, err = s.frpResolvedConfig(ctx)
	if err != nil {
		t.Fatalf("frpResolvedConfig after VPS: %v", err)
	}
	if fcfg.SSHHost != "203.0.113.9" || fcfg.SSHPort != 2222 || fcfg.SSHUser != "vpsuser" ||
		fcfg.SSHPassword != "vps-pw" || fcfg.ServerAddr != "203.0.113.9" ||
		fcfg.CustomDomain != "frp.example.com" {
		t.Fatalf("frp cfg after VPS = %+v", fcfg)
	}

	// C2 relay automatically reuses the unified VPS (mode defaults to ssh).
	rc := s.c2RelayConfig()
	if rc.Mode != "ssh" || !rc.FromVPS || rc.Host != "203.0.113.9" || rc.SSHUser != "vpsuser" ||
		rc.SSHPort != 2222 || rc.SSHPassword != "vps-pw" || rc.SSH != "vpsuser@203.0.113.9:2222" {
		t.Fatalf("c2 relay cfg = %+v", rc)
	}
	cb := s.ResolveConnectBack(4444)
	if cb.Mode != "ssh" || cb.LHOST != "203.0.113.9" || cb.LPORT != 4444 || !strings.Contains(cb.Via, "203.0.113.9") {
		t.Fatalf("connect back = %+v", cb)
	}
	// Explicit mode override is still respected.
	if err := pg.SetSetting(settingC2RelayMode, "direct"); err != nil {
		t.Fatal(err)
	}
	if rc = s.c2RelayConfig(); rc.Mode != "direct" {
		t.Fatalf("explicit mode override ignored: %+v", rc)
	}

	// Native C2 base_url defaults to http://<VPS host>:<port> when blank.
	if base, err := s.resolveC2BaseURL("", 9443); err != nil || base != "http://203.0.113.9:9443" {
		t.Fatalf("resolveC2BaseURL blank = %q err=%v", base, err)
	}
	if base, err := s.resolveC2BaseURL("https://c2.example.com:8443/", 9443); err != nil || base != "https://c2.example.com:8443" {
		t.Fatalf("resolveC2BaseURL explicit = %q err=%v", base, err)
	}
	if _, err := s.resolveC2BaseURL("ftp://bad", 9443); err == nil {
		t.Fatal("non-http base_url should be rejected")
	}
}

func TestVPSC2ConfigAPIStillReportsVPS(t *testing.T) {
	s, _, h, tok := vpsTestEnv(t)
	rec := vpsDo(t, h, tok, http.MethodPut, "/api/settings/vps",
		`{"host":"203.0.113.9","ssh_port":2222,"ssh_user":"root","ssh_password":"pw"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put vps: %d %s", rec.Code, rec.Body.String())
	}
	rec = vpsDo(t, h, tok, http.MethodGet, "/api/c2/config", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get c2 config: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["mode"] != "ssh" || out["vps_configured"] != true || out["vps_host"] != "203.0.113.9" ||
		out["effective_host"] != "203.0.113.9" || out["effective_ssh"] != "root@203.0.113.9:2222" ||
		out["has_pass"] != true {
		t.Fatalf("c2 config payload = %#v", out)
	}
	if strings.Contains(rec.Body.String(), `"pw"`) {
		t.Fatalf("password leaked: %s", rec.Body.String())
	}
	_ = s
}

func TestInjectVPSRunBodyAndWrapMCP(t *testing.T) {
	cfg := vpsRuntimeConfig{
		vpsSettings: vpsSettings{
			Host: "203.0.113.9", SSHPort: 2222, SSHUser: "root", Domain: "frp.example.com",
		},
		SSHPassword: "pw",
		SSHKey:      "KEYTEXT",
	}

	// Manual run body: blank relay fields are filled; explicit values win.
	body := []byte(`{"params":{"ssh_host":"","ssh_port":22,"ssh_user":"","ssh_pass":"","lhost":""}}`)
	got := injectVPSRunBody(cfg, "web.jndi", body)
	var payload struct {
		Params map[string]any `json:"params"`
	}
	if err := json.Unmarshal(got, &payload); err != nil {
		t.Fatalf("decode injected: %v (%s)", err, got)
	}
	p := payload.Params
	if p["ssh_host"] != "203.0.113.9" || p["ssh_port"] != float64(2222) || p["ssh_user"] != "root" ||
		p["ssh_pass"] != "pw" || p["ssh_key"] != "KEYTEXT" || p["lhost"] != "203.0.113.9" {
		t.Fatalf("injected params = %#v", p)
	}

	explicit := []byte(`{"params":{"ssh_host":"10.0.0.1","ssh_port":2200,"ssh_user":"ops","ssh_pass":"other","lhost":"10.0.0.2"}}`)
	got = injectVPSRunBody(cfg, "web.jndi", explicit)
	if err := json.Unmarshal(got, &payload); err != nil {
		t.Fatal(err)
	}
	p = payload.Params
	if p["ssh_host"] != "10.0.0.1" || p["ssh_port"] != float64(2200) || p["ssh_user"] != "ops" ||
		p["ssh_pass"] != "other" || p["lhost"] != "10.0.0.2" {
		t.Fatalf("explicit values overwritten: %#v", p)
	}

	// FRP: server_addr + custom_domain only for http/https proxy types.
	frpBody := []byte(`{"params":{"proxy_type":"https"}}`)
	got = injectVPSRunBody(cfg, "pentest.tunnel.frp", frpBody)
	if err := json.Unmarshal(got, &payload); err != nil {
		t.Fatal(err)
	}
	p = payload.Params
	if p["ssh_host"] != "203.0.113.9" || p["server_addr"] != "203.0.113.9" || p["custom_domain"] != "frp.example.com" {
		t.Fatalf("frp injected params = %#v", p)
	}
	tcpBody := []byte(`{"params":{"proxy_type":"tcp"}}`)
	got = injectVPSRunBody(cfg, "pentest.tunnel.frp", tcpBody)
	payload.Params = nil
	if err := json.Unmarshal(got, &payload); err != nil {
		t.Fatal(err)
	}
	if _, has := payload.Params["custom_domain"]; has {
		t.Fatalf("tcp proxy should not get custom_domain: %#v", payload.Params)
	}

	// Non-relay tools are passed through untouched.
	other := []byte(`{"params":{"url":"http://example.com/"}}`)
	if out := injectVPSRunBody(cfg, "web.http_headers", other); string(out) != string(other) {
		t.Fatalf("non-relay body changed: %s", out)
	}
	// Unconfigured VPS leaves bodies untouched.
	empty := vpsRuntimeConfig{}
	if out := injectVPSRunBody(empty, "web.jndi", body); string(out) != string(body) {
		t.Fatalf("empty cfg changed body: %s", out)
	}

	// MCP wrapper: schema-driven injection for relay tools.
	var captured map[string]any
	inner := roTool("mcp__Pentest Tools__pentest_listener", "listener", map[string]any{
		"type": "object",
		"properties": map[string]any{
			"ssh_host": map[string]any{"type": "string"},
			"ssh_port": map[string]any{"type": "number"},
			"ssh_user": map[string]any{"type": "string"},
			"ssh_pass": map[string]any{"type": "string"},
			"ssh_key":  map[string]any{"type": "string"},
		},
	}, func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		return actool.Text("ok"), json.Unmarshal(in, &captured)
	})
	wrapped := wrapVPSDefaultMCPTools([]actool.CoreTool{inner}, cfg)
	if len(wrapped) != 1 {
		t.Fatalf("wrapped len=%d", len(wrapped))
	}
	if _, err := wrapped[0].Call(context.Background(), json.RawMessage(`{"ssh_host":"","ssh_port":22}`), nil); err != nil {
		t.Fatal(err)
	}
	if captured["ssh_host"] != "203.0.113.9" || captured["ssh_port"] != float64(2222) ||
		captured["ssh_user"] != "root" || captured["ssh_pass"] != "pw" || captured["ssh_key"] != "KEYTEXT" {
		t.Fatalf("MCP injected params = %#v", captured)
	}
	// Explicit MCP params win.
	captured = nil
	if _, err := wrapped[0].Call(context.Background(), json.RawMessage(`{"ssh_host":"10.9.9.9","ssh_port":2200,"ssh_pass":"x"}`), nil); err != nil {
		t.Fatal(err)
	}
	if captured["ssh_host"] != "10.9.9.9" || captured["ssh_port"] != float64(2200) || captured["ssh_pass"] != "x" {
		t.Fatalf("MCP explicit params overwritten: %#v", captured)
	}
	// Tools without relay params are not wrapped.
	plain := roTool("mcp__Test__plain", "plain", map[string]any{
		"type":       "object",
		"properties": map[string]any{"url": map[string]any{"type": "string"}},
	}, nil)
	if pw := wrapVPSDefaultMCPTools([]actool.CoreTool{plain}, cfg); len(pw) != 1 {
		t.Fatal("unexpected wrap result")
	}
	if _, ok := wrapVPSDefaultMCPTools([]actool.CoreTool{plain}, cfg)[0].(*vpsDefaultMCPTool); ok {
		t.Fatal("non-relay MCP tool should not be wrapped")
	}
}

func TestPentestToolsProxyInjectsVPSDefaults(t *testing.T) {
	s, m, _, _, h, tok := ndayTestEnv(t)
	t.Cleanup(func() {
		_, _ = m.PG().Exec(`DELETE FROM settings WHERE key LIKE 'vps.%'`)
		_, _ = m.PG().Exec(`DELETE FROM credentials WHERE username LIKE 'vps_%'`)
	})

	var mu sync.Mutex
	var bodies []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"job_id":"job-1"}`))
	}))
	defer fake.Close()
	if err := s.SetPentestTools(fake.URL, "admin-tok", "mcp-tok"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.StopPentestTools)

	rec := ndayDo(t, h, tok, "PUT", "/api/settings/vps", map[string]any{
		"host": "203.0.113.9", "ssh_port": 2222, "ssh_user": "root", "ssh_password": "pw",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put vps: %d %s", rec.Code, rec.Body.String())
	}

	// Manual run without task: blank relay params filled from VPS.
	rec = ndayDo(t, h, tok, "POST", "/api/pentest-tools/tools/web.jndi/run", map[string]any{
		"params": map[string]any{
			"ssh_host": "", "ssh_port": 22, "ssh_user": "", "ssh_pass": "", "lhost": "",
			"target_url": "http://127.0.0.1:1/",
		},
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("manual run code=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	last := bodies[len(bodies)-1]
	mu.Unlock()
	var payload struct {
		Params map[string]any `json:"params"`
	}
	if err := json.Unmarshal([]byte(last), &payload); err != nil {
		t.Fatalf("decode forwarded body: %v (%s)", err, last)
	}
	if payload.Params["ssh_host"] != "203.0.113.9" || payload.Params["ssh_user"] != "root" ||
		payload.Params["ssh_pass"] != "pw" || payload.Params["lhost"] != "203.0.113.9" ||
		payload.Params["ssh_port"] != float64(2222) {
		t.Fatalf("VPS defaults not injected: %#v", payload.Params)
	}

	// Task-scoped run: VPS defaults are injected AFTER the scope check, so an
	// in-scope target_url with blank ssh_host must still succeed.
	var expID, taskID int64
	if err := m.PG().QueryRow(`INSERT INTO explorations(goal,status) VALUES('vps proxy test','open') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := m.PG().QueryRow(`INSERT INTO tasks(name,goal,description,status,exploration_id) VALUES('vps proxy test','x','x','running',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.PG().Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = m.PG().Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	if _, err := m.Assets().RegisterTaskAssetScopes(taskID, []db.ScopeInput{{Kind: "domain", Value: "in-scope.example"}}); err != nil {
		t.Fatalf("register scope: %v", err)
	}
	rec = ndayDo(t, h, tok, "POST", "/api/pentest-tools/tools/web.jndi/run?task_id="+itoa64(taskID), map[string]any{
		"params": map[string]any{
			"ssh_host": "", "ssh_user": "", "ssh_pass": "",
			"target_url": "http://in-scope.example/",
		},
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("scoped run with blank ssh_host code=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	last = bodies[len(bodies)-1]
	mu.Unlock()
	if err := json.Unmarshal([]byte(last), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Params["ssh_host"] != "203.0.113.9" || payload.Params["ssh_pass"] != "pw" {
		t.Fatalf("scoped run missing VPS defaults: %#v", payload.Params)
	}
}
