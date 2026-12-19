package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// 终端模拟器
// ---------------------------------------------------------------------------

func TestStowawayTerminalRedraw(t *testing.T) {
	term := newStowawayTerminal(200)
	// go-prompt 输入重绘 + 响应；ConPTY 私有模式序列应忽略。
	raw := "\x1b[?9001h\x1b[?1004h[*] Starting admin node\r\n" +
		"\r\x1b[K(admin) >> h\r\x1b[K(admin) >> he\r\x1b[K(admin) >> help\r\n" +
		"\thelp   Show help\r\n(admin) >> "
	term.Feed([]byte(raw))
	lines := term.ScreenLines(0)
	if len(lines) < 4 {
		t.Fatalf("lines=%q", lines)
	}
	if lines[0] != "[*] Starting admin node" {
		t.Fatalf("line0=%q", lines[0])
	}
	if lines[1] != "(admin) >> help" {
		t.Fatalf("line1=%q (go-prompt redraw should collapse)", lines[1])
	}
	if lines[2] != "    help   Show help" {
		t.Fatalf("line2=%q", lines[2])
	}
	if term.CurrentLine() != "(admin) >> " {
		t.Fatalf("current=%q", term.CurrentLine())
	}
	if term.HistoryLen() != 3 {
		t.Fatalf("history=%d", term.HistoryLen())
	}
}

func TestStowawayTerminalBackspaceAndCSI(t *testing.T) {
	term := newStowawayTerminal(80)
	// shell 字符回显：每个字符回退并擦除重绘。
	term.Feed([]byte("\x1b[Kw\b\x1b[Kwh\b\b\x1b[Kwhoami\r\nHP\r\n"))
	term.Feed([]byte("abc\r\x1b[2Kfinal\r\n"))
	lines := term.ScreenLines(0)
	if len(lines) != 3 || lines[0] != "whoami" || lines[1] != "HP" || lines[2] != "final" {
		t.Fatalf("lines=%q", lines)
	}
	// 光标移动 + 行内覆盖。
	term.Feed([]byte("12345\x1b[3G\x1b[K9\r\n"))
	if got := term.ScreenLines(0)[3]; got != "129" {
		t.Fatalf("overwrite line=%q", got)
	}
}

func TestStowawayTerminalWrapAndOSC(t *testing.T) {
	term := newStowawayTerminal(10)
	term.Feed([]byte("\x1b]0;title\x07abcdefghijklmno\r\n"))
	lines := term.ScreenLines(0)
	if len(lines) != 2 || lines[0] != "abcdefghij" || lines[1] != "klmno" {
		t.Fatalf("wrap lines=%q", lines)
	}
}

// ---------------------------------------------------------------------------
// detail / topo / status 解析
// ---------------------------------------------------------------------------

func TestParseStowawayDetailAndMemo(t *testing.T) {
	lines := []string{
		"(admin) >> detail",
		"Node[0] -> IP: 127.0.0.1:61902  Hostname: host-a  User: root",
		"Memo: ",
		"",
		"Node[1] -> IP: 10.0.0.5:41000  Hostname: win-box  User: admin",
		"Memo:  edge node",
		"",
	}
	got := parseStowawayDetail(lines)
	if len(got) != 2 {
		t.Fatalf("details=%+v", got)
	}
	if got[0].ID != 0 || got[0].IP != "127.0.0.1:61902" || got[0].Hostname != "host-a" || got[0].User != "root" || got[0].Memo != "" {
		t.Fatalf("detail0=%+v", got[0])
	}
	if got[1].ID != 1 || got[1].Memo != "edge node" || got[1].Hostname != "win-box" {
		t.Fatalf("detail1=%+v", got[1])
	}
}

func TestParseStowawayTopoAndBuildNodes(t *testing.T) {
	topo := []string{
		"(admin) >> topo",
		"Node[0]'s children ->",
		"Node[1]",
		"Node[2]",
		"",
		"Node[1]'s children ->",
		"Node[3]",
		"",
		"Node[2]'s children ->",
		"",
		"Node[3]'s children ->",
		"",
	}
	children := parseStowawayTopo(topo)
	details := []stowawayDetailEntry{
		{ID: 0, IP: "127.0.0.1:1000", Hostname: "admin-side", User: "u0"},
		{ID: 1, IP: "10.0.0.1:2000", Hostname: "n1", User: "u1", Memo: "m1"},
		{ID: 2, IP: "10.0.0.2:2000", Hostname: "n2", User: "u2"},
		{ID: 3, IP: "10.0.0.3:2000", Hostname: "n3", User: "u3"},
	}
	nodes := buildStowawayNodes(details, children)
	if len(nodes) != 4 {
		t.Fatalf("nodes=%+v", nodes)
	}
	byID := map[int]stowawayNode{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	if byID[0].ParentID != -1 || byID[0].Layer != 1 || byID[0].Host != "127.0.0.1" {
		t.Fatalf("node0=%+v", byID[0])
	}
	if byID[1].ParentID != 0 || byID[1].Layer != 2 || byID[1].LayerLabel != "第 2 层内网" || byID[1].Memo != "m1" {
		t.Fatalf("node1=%+v", byID[1])
	}
	if byID[2].ParentID != 0 || byID[2].Layer != 2 {
		t.Fatalf("node2=%+v", byID[2])
	}
	if byID[3].ParentID != 1 || byID[3].Layer != 3 {
		t.Fatalf("node3=%+v", byID[3])
	}
	if len(byID[0].Children) != 2 || byID[0].Children[0] != 1 || byID[0].Children[1] != 2 {
		t.Fatalf("children0=%v", byID[0].Children)
	}
	if len(byID[1].Children) != 1 || byID[1].Children[0] != 3 {
		t.Fatalf("children1=%v", byID[1].Children)
	}
}

func TestParseStowawayNodeStatus(t *testing.T) {
	lines := strings.Split(strings.Join([]string{
		"(node 0) >> status",
		"Socks status:",
		"      ListenAddr: 127.0.0.1:17777    Username: u1    Password: p1",
		"-------------------------------------------------------------------------------------------",
		"Forward status:",
		"      [1] Listening Addr: [::]:19000 , Remote Addr: 127.0.0.1:19022 , Active Connnections: 2",
		"-------------------------------------------------------------------------------------------",
		"Backward status:",
		"      [1] Remote Port: 19001 , Local Port: 22 , Active Connnections: 0",
	}, "\n"), "\n")
	st := parseStowawayNodeStatus(lines)
	if !st.Socks.Running || st.Socks.ListenAddr != "127.0.0.1:17777" || st.Socks.Username != "u1" || st.Socks.Password != "p1" {
		t.Fatalf("socks=%+v", st.Socks)
	}
	if len(st.Forwards) != 1 || st.Forwards[0].ListenAddr != "[::]:19000" || st.Forwards[0].RemoteAddr != "127.0.0.1:19022" || st.Forwards[0].ActiveConns != 2 {
		t.Fatalf("forwards=%+v", st.Forwards)
	}
	if len(st.Backwards) != 1 || st.Backwards[0].RemotePort != 19001 || st.Backwards[0].LocalPort != 22 {
		t.Fatalf("backwards=%+v", st.Backwards)
	}
	empty := parseStowawayNodeStatus([]string{"(node 0) >> status", "Socks status:", "Forward status:", "Backward status:"})
	if empty.Socks.Running || len(empty.Forwards) != 0 || len(empty.Backwards) != 0 {
		t.Fatalf("empty=%+v", empty)
	}
}

// ---------------------------------------------------------------------------
// 配置与命令提示
// ---------------------------------------------------------------------------

func TestStowawayConfigValidateAndArgs(t *testing.T) {
	cfg := defaultStowawayConfig()
	if cfg.ListenArg() != "0.0.0.0:10000" || len(cfg.AdminArgs()) != 2 {
		t.Fatalf("default listen=%q args=%v", cfg.ListenArg(), cfg.AdminArgs())
	}
	cfg = stowawayConfig{
		ListenHost: "127.0.0.1", ListenPort: 10001, Secret: "abc-123_x.y",
		Protocol: "ws", TLS: true, Domain: "cdn.example.com", Heartbeat: true,
		AdvertiseHost: "203.0.113.5",
	}
	if err := validateStowawayConfig(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	args := strings.Join(cfg.AdminArgs(), " ")
	for _, want := range []string{"-l 127.0.0.1:10001", "-s abc-123_x.y", "--down ws", "--tls-enable", "--domain cdn.example.com", "--heartbeat"} {
		if !strings.Contains(args, want) {
			t.Fatalf("args=%q missing %q", args, want)
		}
	}
	badPort := cfg
	badPort.ListenPort = 70000
	if err := validateStowawayConfig(badPort); err == nil {
		t.Fatal("port 70000 must fail")
	}
	badSecret := cfg
	badSecret.Secret = "has space"
	if err := validateStowawayConfig(badSecret); err == nil {
		t.Fatal("secret with space must fail")
	}
	badProto := cfg
	badProto.Protocol = "udp"
	if err := validateStowawayConfig(badProto); err == nil {
		t.Fatal("protocol udp must fail")
	}
	badDomain := cfg
	badDomain.Domain = "bad domain"
	if err := validateStowawayConfig(badDomain); err == nil {
		t.Fatal("domain with space must fail")
	}
	if got := stowawayConnectHost(cfg, []string{"10.0.0.9"}); got != "203.0.113.5" {
		t.Fatalf("connect host=%q", got)
	}
	cfg.AdvertiseHost = ""
	if got := stowawayConnectHost(cfg, []string{"10.0.0.9"}); got != "127.0.0.1" {
		t.Fatalf("connect host listen wins=%q", got)
	}
	cfg.ListenHost = "0.0.0.0"
	if got := stowawayConnectHost(cfg, []string{"10.0.0.9"}); got != "10.0.0.9" {
		t.Fatalf("connect host detected=%q", got)
	}
}

func TestStowawayBuildHintLayers(t *testing.T) {
	cfg := stowawayConfig{
		ListenHost: "0.0.0.0", ListenPort: 10000, Secret: "s3cret",
		Protocol: "ws", TLS: true, Domain: "cdn.example.com", AdvertiseHost: "198.51.100.7",
	}
	if err := validateStowawayConfig(cfg); err != nil {
		t.Fatal(err)
	}
	hint, err := stowawayBuildHint(cfg, "198.51.100.7", nil, stowawayHintRequest{Asset: "linux_x64_agent"})
	if err != nil {
		t.Fatalf("layer1 hint: %v", err)
	}
	if hint.Layer != 1 || hint.LayerLabel != "第 1 层内网" || len(hint.AdminSteps) != 0 {
		t.Fatalf("hint=%+v", hint)
	}
	for _, want := range []string{"./linux_x64_agent", "-c 198.51.100.7:10000", "-s s3cret", "--up ws", "--tls-enable", "--domain cdn.example.com"} {
		if !strings.Contains(hint.AgentCommand, want) {
			t.Fatalf("agent command=%q missing %q", hint.AgentCommand, want)
		}
	}
	if hint.DownloadURL != "/api/stowaway/assets/linux_x64_agent" {
		t.Fatalf("download url=%q", hint.DownloadURL)
	}
	if !strings.HasPrefix(hint.BackgroundCommand, "nohup ./linux_x64_agent ") || !strings.HasSuffix(hint.BackgroundCommand, " >/tmp/stowaway-agent.log 2>&1 </dev/null &") {
		t.Fatalf("linux background command=%q", hint.BackgroundCommand)
	}
	if !strings.Contains(hint.BackgroundCommand, "-c 198.51.100.7:10000") {
		t.Fatalf("linux background command missing target: %q", hint.BackgroundCommand)
	}
	if len(hint.Notes) == 0 {
		t.Fatal("hints should include notes")
	}

	nodes := []stowawayNode{{ID: 0, Layer: 1, Host: "10.0.0.5", LayerLabel: "第 1 层内网"}}
	nodeID := 0
	hint2, err := stowawayBuildHint(cfg, "198.51.100.7", nodes, stowawayHintRequest{
		Asset: "windows_x64_agent.exe", NodeID: &nodeID, ListenPort: 10002,
	})
	if err != nil {
		t.Fatalf("child hint: %v", err)
	}
	if hint2.Layer != 2 || len(hint2.AdminSteps) != 4 {
		t.Fatalf("hint2=%+v", hint2)
	}
	if hint2.AdminSteps[0].Command != "use 0" || hint2.AdminSteps[1].Command != "listen" || hint2.AdminSteps[3].Command != "10002" {
		t.Fatalf("steps=%+v", hint2.AdminSteps)
	}
	if !strings.HasPrefix(hint2.AgentCommand, `.\windows_x64_agent.exe`) || !strings.Contains(hint2.AgentCommand, "-c 10.0.0.5:10002") {
		t.Fatalf("agent cmd=%q", hint2.AgentCommand)
	}
	if !strings.HasPrefix(hint2.BackgroundCommand, `cmd /c start "" /b .\windows_x64_agent.exe`) || !strings.HasSuffix(hint2.BackgroundCommand, " >nul 2>&1") {
		t.Fatalf("windows background cmd=%q", hint2.BackgroundCommand)
	}
	if strings.Contains(hint.BackgroundCommand, "background_command") || !strings.Contains(strings.Join(hint.Notes, "|"), "background_command") {
		t.Fatalf("hint notes should mention background_command: %v", hint.Notes)
	}
	// 未填端口/主机时给出占位符。
	emptyHostNode := []stowawayNode{{ID: 0, Layer: 1}}
	hint3, err := stowawayBuildHint(cfg, "198.51.100.7", emptyHostNode, stowawayHintRequest{Asset: "linux_x64_agent", NodeID: &nodeID})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hint3.AgentCommand, "-c <节点可达IP>:<监听端口>") || hint3.AdminSteps[3].Command != "<监听端口>" {
		t.Fatalf("placeholder hint=%+v", hint3)
	}
	if _, err := stowawayBuildHint(cfg, "198.51.100.7", nodes, stowawayHintRequest{Asset: "linux_x64_admin"}); err == nil {
		t.Fatal("admin asset must be rejected")
	}
	if _, err := stowawayBuildHint(cfg, "198.51.100.7", nodes, stowawayHintRequest{Asset: "linux_x64_agent", NodeID: &nodeID, ListenPort: 70000}); err == nil {
		t.Fatal("invalid listen port must fail")
	}
	missing := 9
	if _, err := stowawayBuildHint(cfg, "198.51.100.7", nodes, stowawayHintRequest{Asset: "linux_x64_agent", NodeID: &missing}); err == nil {
		t.Fatal("missing node must fail")
	}
	if _, err := stowawayBuildHint(cfg, "198.51.100.7", nodes, stowawayHintRequest{Asset: "linux_x64_agent", NodeID: &nodeID, NodeHost: "bad host"}); err == nil {
		t.Fatal("host with space must fail")
	}
	// 自定义 Agent 路径：已提前下载/上传 Agent 时，命令必须与目标上的实际路径对应。
	custom, err := stowawayBuildHint(cfg, "198.51.100.7", nil, stowawayHintRequest{Asset: "linux_x64_agent", AgentPath: "/tmp/ctfp_agent"})
	if err != nil {
		t.Fatalf("custom agent path hint: %v", err)
	}
	if custom.AgentPath != "/tmp/ctfp_agent" {
		t.Fatalf("agent_path=%q", custom.AgentPath)
	}
	if !strings.HasPrefix(custom.AgentCommand, "/tmp/ctfp_agent -c 198.51.100.7:10000") {
		t.Fatalf("agent command should use custom path: %q", custom.AgentCommand)
	}
	if !strings.HasPrefix(custom.BackgroundCommand, "nohup /tmp/ctfp_agent ") {
		t.Fatalf("background command should use custom path: %q", custom.BackgroundCommand)
	}
	customWin, err := stowawayBuildHint(cfg, "198.51.100.7", nil, stowawayHintRequest{Asset: "windows_x64_agent.exe", AgentPath: `C:\Temp\agent.exe`})
	if err != nil {
		t.Fatalf("custom windows agent path hint: %v", err)
	}
	if !strings.HasPrefix(customWin.BackgroundCommand, `cmd /c start "" /b C:\Temp\agent.exe `) {
		t.Fatalf("windows background command should use custom path: %q", customWin.BackgroundCommand)
	}
	if hint.AgentPath != "./linux_x64_agent" || hint2.AgentPath != `.\windows_x64_agent.exe` {
		t.Fatalf("default agent_path: layer1=%q layer2=%q", hint.AgentPath, hint2.AgentPath)
	}
	if _, err := stowawayBuildHint(cfg, "198.51.100.7", nil, stowawayHintRequest{Asset: "linux_x64_agent", AgentPath: "/tmp/bad path"}); err == nil {
		t.Fatal("agent path with space must fail")
	}
}

// ---------------------------------------------------------------------------
// 内嵌资产
// ---------------------------------------------------------------------------

func TestStowawayAssetsEmbedded(t *testing.T) {
	assets := stowawayAssets()
	if len(assets) != 14 {
		t.Fatalf("assets=%d, want 14", len(assets))
	}
	roles := map[string]int{}
	for _, a := range assets {
		roles[a.Role]++
		if a.Size <= 0 || a.Label == "" {
			t.Fatalf("bad asset %+v", a)
		}
	}
	if roles["admin"] != 7 || roles["agent"] != 7 {
		t.Fatalf("roles=%v", roles)
	}
	for _, name := range []string{"linux_x64_admin", "linux_x64_agent", "windows_x64_admin.exe", "freebsd_x86_agent"} {
		asset, data, err := stowawayAssetByName(name)
		if err != nil {
			t.Fatalf("asset %s: %v", name, err)
		}
		if int64(len(data)) != asset.Size {
			t.Fatalf("asset %s size mismatch", name)
		}
		switch asset.OS {
		case "linux", "freebsd":
			if !bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}) {
				t.Fatalf("asset %s not ELF", name)
			}
		case "windows":
			if !bytes.HasPrefix(data, []byte{'M', 'Z'}) {
				t.Fatalf("asset %s not PE", name)
			}
		}
	}
	if _, _, err := stowawayAssetByName("../stowaway_config.go"); err == nil {
		t.Fatal("traversal must fail")
	}
	if _, ok := stowawayHostAdminAsset(); !ok && (runtime.GOOS == "windows" || runtime.GOOS == "linux") {
		t.Fatal("host admin asset missing")
	}
	dir := t.TempDir()
	bin, err := stowawayExtractAdminBinary(dir, "")
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		if err != nil {
			t.Fatalf("extract admin: %v", err)
		}
		info, statErr := os.Stat(bin)
		if statErr != nil || info.Size() <= 0 {
			t.Fatalf("extracted admin stat=%v err=%v", info, statErr)
		}
	}
	custom := filepath.Join(dir, "custom-admin.exe")
	if err := os.WriteFile(custom, []byte("custom"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := stowawayExtractAdminBinary(dir, custom)
	if err != nil || got != custom {
		t.Fatalf("override path=%q err=%v", got, err)
	}
	if _, err := stowawayExtractAdminBinary(dir, filepath.Join(dir, "missing.exe")); err == nil {
		t.Fatal("missing override must fail")
	}
}

// ---------------------------------------------------------------------------
// 参数校验与 API
// ---------------------------------------------------------------------------

func TestStowawayValidationHelpers(t *testing.T) {
	if got, err := validateStowawayHostPort("addr", "10001", true); err != nil || got != "10001" {
		t.Fatalf("port only=%q err=%v", got, err)
	}
	if got, err := validateStowawayHostPort("addr", "127.0.0.1:8080", true); err != nil || got != "127.0.0.1:8080" {
		t.Fatalf("hostport=%q err=%v", got, err)
	}
	if got, err := validateStowawayHostPort("addr", "[::1]:8080", false); err != nil || got != "[::1]:8080" {
		t.Fatalf("ipv6=%q err=%v", got, err)
	}
	for _, bad := range []string{"", "0", "70000", "host:0", "host:abc", "a b:80", "http://x:80"} {
		if _, err := validateStowawayHostPort("addr", bad, true); err == nil {
			t.Fatalf("addr %q should fail", bad)
		}
	}
	if _, err := validateStowawayHostPort("addr", "10001", false); err == nil {
		t.Fatal("port-only must fail when allowPortOnly=false")
	}
	if got, err := validateStowawaySocksAddr(""); err != nil || got != "0.0.0.0:1080" {
		t.Fatalf("socks default=%q err=%v", got, err)
	}
	if got, err := validateStowawaySocksAddr(":1080"); err != nil || got != "0.0.0.0:1080" {
		t.Fatalf("socks :port=%q err=%v", got, err)
	}
	if _, err := validateStowawayToken("token", "a b", false); err == nil {
		t.Fatal("token with space must fail")
	}
	if _, err := validateStowawayRemotePath("path", "C:/a b/c"); err == nil {
		t.Fatal("remote path with space must fail")
	}
	if got, err := validateStowawayRemotePath("path", " C:/tmp/x "); err != nil || got != "C:/tmp/x" {
		t.Fatalf("remote path=%q err=%v", got, err)
	}
}

func TestStowawayUploadPathResolution(t *testing.T) {
	if got := resolveStowawayUploadPath("/usr/local/mysql/data/", "Fscan-linux-amd64"); got != "/usr/local/mysql/data/Fscan-linux-amd64" {
		t.Fatalf("linux trailing slash=%q", got)
	}
	if got := resolveStowawayUploadPath(`C:\Temp\`, "tool.exe"); got != `C:\Temp\tool.exe` {
		t.Fatalf("windows trailing backslash=%q", got)
	}
	if got := resolveStowawayUploadPath("C:/Temp/", "tool.exe"); got != "C:/Temp/tool.exe" {
		t.Fatalf("windows trailing slash=%q", got)
	}
	if got := resolveStowawayUploadPath("/tmp/tool", "tool.exe"); got != "/tmp/tool" {
		t.Fatalf("file path should stay unchanged=%q", got)
	}
	if got := stowawayJoinRemotePath("/usr/local/mysql/data", "tool"); got != "/usr/local/mysql/data/tool" {
		t.Fatalf("join linux no slash=%q", got)
	}
	if got := stowawayJoinRemotePath(`C:\Temp`, "tool.exe"); got != `C:\Temp\tool.exe` {
		t.Fatalf("join windows no slash=%q", got)
	}

	createErr := errors.New("传输失败: [*] Unable to create file, check /usr/local/mysql/data/ status!")
	if !stowawayUploadCreateFailed(createErr) {
		t.Fatal("create error should be detected")
	}
	hinted := stowawayUploadErrorWithHint(createErr)
	if hinted == nil || !strings.Contains(hinted.Error(), "Unable to create file") || !strings.Contains(hinted.Error(), "自动拼接文件名") {
		t.Fatalf("hinted error=%v", hinted)
	}
	other := errors.New("等待文件传输完成超时")
	if got := stowawayUploadErrorWithHint(other); got != other {
		t.Fatalf("non-create error should be returned as-is: %v", got)
	}
}

func stowawayTestServer(t *testing.T) *Server {
	t.Helper()
	s := newFileServerTestServer(t)
	clean := func() {
		_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key LIKE 'stowaway_%'`)
	}
	clean()
	t.Cleanup(clean)
	return s
}

func stowawayDecode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode body: %v (%s)", err, rec.Body.String())
	}
	return out
}

func TestStowawayAPIStatusSettingsAndAssets(t *testing.T) {
	s := stowawayTestServer(t)
	if s.Handler() == nil {
		t.Fatal("Handler() returned nil")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/stowaway/status", nil)
	rec := httptest.NewRecorder()
	s.stowawayStatusHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status code=%d body=%s", rec.Code, rec.Body.String())
	}
	st := stowawayDecode[stowawayStatus](t, rec)
	if st.Running || st.Config.ListenPort != 10000 || st.Config.ListenHost != "0.0.0.0" || st.Nodes == nil || st.Console == nil {
		t.Fatalf("initial status=%+v", st)
	}

	body := `{"listen_host":"127.0.0.1","listen_port":10010,"secret":"k1","protocol":"ws","tls_enable":true,"domain":"","heartbeat":false,"advertise_host":"","admin_path":""}`
	req = httptest.NewRequest(http.MethodPut, "/api/stowaway/settings", strings.NewReader(body))
	rec = httptest.NewRecorder()
	s.stowawaySettingsHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings code=%d body=%s", rec.Code, rec.Body.String())
	}
	st = stowawayDecode[stowawayStatus](t, rec)
	if st.Config.ListenPort != 10010 || st.Config.Secret != "k1" || st.Config.Protocol != "ws" || !st.Config.TLS || st.ListenAddr != "127.0.0.1:10010" {
		t.Fatalf("saved status=%+v", st)
	}

	bad := `{"listen_port":70000}`
	req = httptest.NewRequest(http.MethodPut, "/api/stowaway/settings", strings.NewReader(bad))
	rec = httptest.NewRecorder()
	s.stowawaySettingsHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad settings code=%d", rec.Code)
	}

	// 运行中禁止修改配置。
	proc := newTestStowawayProc("")
	mgr := s.stowaway()
	mgr.session = newStowawaySession(proc, defaultStowawayConfig())
	defer func() {
		_ = mgr.Stop()
	}()
	req = httptest.NewRequest(http.MethodPut, "/api/stowaway/settings", strings.NewReader(`{"listen_port":10011}`))
	rec = httptest.NewRecorder()
	s.stowawaySettingsHandler(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("settings while running code=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/stowaway/assets", nil)
	rec = httptest.NewRecorder()
	s.stowawayAssetsHandler(rec, req)
	assets := stowawayDecode[stowawayAssetsResponse](t, rec)
	if len(assets.Items) != 14 {
		t.Fatalf("assets items=%d", len(assets.Items))
	}
	if assets.Items[0].Role != "agent" {
		t.Fatalf("first asset should be agent: %+v", assets.Items[0])
	}

	req = httptest.NewRequest(http.MethodGet, "/api/stowaway/assets/linux_x64_agent", nil)
	req.SetPathValue("name", "linux_x64_agent")
	rec = httptest.NewRecorder()
	s.stowawayAssetDownloadHandler(rec, req)
	if rec.Code != http.StatusOK || !bytes.HasPrefix(rec.Body.Bytes(), []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatalf("asset download code=%d len=%d", rec.Code, rec.Body.Len())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "linux_x64_agent") {
		t.Fatalf("content-disposition=%q", cd)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/stowaway/assets/nope", nil)
	req.SetPathValue("name", "nope")
	rec = httptest.NewRecorder()
	s.stowawayAssetDownloadHandler(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown asset code=%d", rec.Code)
	}
}

type stowawayAssetsResponse struct {
	Items []stowawayAsset `json:"items"`
}

func stowawayNodeReq(method, path, body, id string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if id != "" {
		req.SetPathValue("id", id)
	}
	return req
}

func TestStowawayAPIHintsAndValidation(t *testing.T) {
	s := stowawayTestServer(t)
	cfg := defaultStowawayConfig()
	cfg.ListenHost = "0.0.0.0"
	cfg.ListenPort = 10020
	cfg.Secret = "hintkey"
	cfg.AdvertiseHost = "192.0.2.10"
	if _, err := s.stowaway().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/stowaway/hints", strings.NewReader(`{"asset":"linux_x64_agent"}`))
	rec := httptest.NewRecorder()
	s.stowawayHintsHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("hint code=%d body=%s", rec.Code, rec.Body.String())
	}
	hint := stowawayDecode[stowawayHint](t, rec)
	if hint.Layer != 1 || !strings.Contains(hint.AgentCommand, "-c 192.0.2.10:10020") || !strings.Contains(hint.AgentCommand, "-s hintkey") {
		t.Fatalf("hint=%+v", hint)
	}
	if strings.Contains(hint.AgentCommand, "--up") {
		t.Fatalf("tcp protocol should not add --up: %q", hint.AgentCommand)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/stowaway/hints", strings.NewReader(`{"asset":"linux_x64_agent","node_id":0}`))
	rec = httptest.NewRecorder()
	s.stowawayHintsHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing node hint code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 节点动作：未运行时返回 409；参数非法返回 400。
	req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/0/exec", `{"command":"whoami"}`, "0")
	rec = httptest.NewRecorder()
	s.stowawayNodeExecHandler(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("exec not running code=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, body := range []string{`{"command":""}`, `{"command":"a\nb"}`, `{"command":"exit"}`, `{"command":"id","timeout_sec":-1}`, `{"command":"id","timeout_sec":7201}`} {
		req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/0/exec", body, "0")
		rec = httptest.NewRecorder()
		s.stowawayNodeExecHandler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("exec body %q code=%d", body, rec.Code)
		}
	}
	req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/x/exec", `{"command":"id"}`, "x")
	rec = httptest.NewRecorder()
	s.stowawayNodeExecHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad id code=%d", rec.Code)
	}
	req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/0/listen", `{"mode":9,"addr":"10001"}`, "0")
	rec = httptest.NewRecorder()
	s.stowawayNodeListenHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad listen mode code=%d", rec.Code)
	}
	req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/0/listen", `{"mode":1,"addr":"bad addr"}`, "0")
	rec = httptest.NewRecorder()
	s.stowawayNodeListenHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad listen addr code=%d", rec.Code)
	}
	req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/0/forward", `{"lport":0,"remote_addr":"127.0.0.1:22"}`, "0")
	rec = httptest.NewRecorder()
	s.stowawayNodeForwardHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad forward code=%d", rec.Code)
	}
	req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/0/socks", `{"listen_addr":"1080","password":"p"}`, "0")
	rec = httptest.NewRecorder()
	s.stowawayNodeSocksHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("socks password without user code=%d", rec.Code)
	}
	req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/0/memo", `{"memo":""}`, "0")
	rec = httptest.NewRecorder()
	s.stowawayNodeMemoHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty memo code=%d", rec.Code)
	}
	req = stowawayNodeReq(http.MethodGet, "/api/stowaway/nodes/0/download?path="+`C:/tmp/x`, "", "0")
	rec = httptest.NewRecorder()
	s.stowawayNodeDownloadHandler(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("download not running code=%d body=%s", rec.Code, rec.Body.String())
	}
	req = stowawayNodeReq(http.MethodPost, "/api/stowaway/nodes/0/upload", "", "0")
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	rec = httptest.NewRecorder()
	s.stowawayNodeUploadHandler(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("upload not running code=%d body=%s", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------------------
// 进程生命周期（假进程）
// ---------------------------------------------------------------------------

type testStowawayProc struct {
	mu       sync.Mutex
	r        io.Reader
	closed   chan struct{}
	exited   chan struct{}
	closeOne sync.Once
	written  []byte
}

func newTestStowawayProc(initial string) *testStowawayProc {
	p := &testStowawayProc{closed: make(chan struct{}), exited: make(chan struct{})}
	if initial != "" {
		p.r = strings.NewReader(initial)
	}
	return p
}

func (p *testStowawayProc) Read(b []byte) (int, error) {
	p.mu.Lock()
	r := p.r
	p.mu.Unlock()
	if r != nil {
		n, err := r.Read(b)
		if n > 0 {
			return n, nil
		}
		if err == io.EOF {
			p.mu.Lock()
			p.r = nil
			p.mu.Unlock()
		}
	}
	<-p.closed
	return 0, io.EOF
}

func (p *testStowawayProc) Write(b []byte) (int, error) {
	p.mu.Lock()
	p.written = append(p.written, b...)
	p.mu.Unlock()
	return len(b), nil
}

func (p *testStowawayProc) Close() error {
	p.closeOne.Do(func() {
		close(p.closed)
		close(p.exited)
	})
	return nil
}

func (p *testStowawayProc) Exited() <-chan struct{} { return p.exited }
func (p *testStowawayProc) PID() int                { return 4242 }

func TestStowawayManagerStartStopWithFakeProc(t *testing.T) {
	s := stowawayTestServer(t)
	mgr := s.stowaway()
	cfg := stowawayConfig{
		ListenHost: "127.0.0.1", ListenPort: 10030, Secret: "k2",
		Protocol: "http", TLS: true, Domain: "d.example.com", Heartbeat: true,
	}
	if _, err := mgr.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	var gotArgv []string
	var gotCwd string
	proc := newTestStowawayProc("[*] Starting admin node on port 10030\r\n[*] Waiting for new connection...\r\n")
	mgr.spawn = func(argv []string, cwd string) (stowawayProcess, error) {
		gotArgv = append([]string(nil), argv...)
		gotCwd = cwd
		return proc, nil
	}
	if err := mgr.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if len(gotArgv) < 2 || !strings.HasSuffix(strings.ToLower(gotArgv[0]), ".exe") && runtime.GOOS == "windows" {
		t.Fatalf("argv=%v", gotArgv)
	}
	joined := strings.Join(gotArgv[1:], " ")
	for _, want := range []string{"-l 127.0.0.1:10030", "-s k2", "--down http", "--tls-enable", "--domain d.example.com", "--heartbeat"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv=%q missing %q", joined, want)
		}
	}
	if gotCwd == "" {
		t.Fatal("cwd should be set to admin binary dir")
	}
	if !mgr.Running() {
		t.Fatal("manager should be running")
	}
	if err := mgr.Start(); err == nil || !strings.Contains(err.Error(), "已在运行") {
		t.Fatalf("second start err=%v", err)
	}
	st := mgr.Status(false)
	if !st.Running || st.PID != 4242 || st.Ready || len(st.Nodes) != 0 {
		t.Fatalf("status=%+v", st)
	}
	if st.Message == "" || len(st.Console) == 0 || !strings.Contains(strings.Join(st.Console, "\n"), "Waiting for new connection") {
		t.Fatalf("status console/message=%+v", st)
	}
	if err := mgr.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if mgr.Running() {
		t.Fatal("manager should be stopped")
	}
	select {
	case <-proc.Exited():
	default:
		t.Fatal("fake process should be closed")
	}
}

// ---------------------------------------------------------------------------
// Linux 多级节子点 shell 提示符为已提交行的回归测试
// ---------------------------------------------------------------------------

type scriptedStowawayProc struct {
	pending []byte
	outCh   chan []byte
	buf     []byte
	exited  chan struct{}
	closed  chan struct{}
	once    sync.Once
	handler func(line string)
}

func newScriptedStowawayProc(initial string, handler func(line string)) *scriptedStowawayProc {
	p := &scriptedStowawayProc{
		pending: []byte(initial),
		outCh:   make(chan []byte, 256),
		exited:  make(chan struct{}),
		closed:  make(chan struct{}),
		handler: handler,
	}
	return p
}

func (p *scriptedStowawayProc) emit(s string) {
	if s == "" {
		return
	}
	p.outCh <- []byte(s)
}

func (p *scriptedStowawayProc) Read(b []byte) (int, error) {
	for {
		if len(p.pending) > 0 {
			n := copy(b, p.pending)
			p.pending = p.pending[n:]
			return n, nil
		}
		select {
		case data := <-p.outCh:
			p.pending = data
		case <-p.closed:
			return 0, io.EOF
		}
	}
}

func (p *scriptedStowawayProc) Write(b []byte) (int, error) {
	for _, c := range b {
		if c == 0x03 {
			continue
		}
		if c != '\r' {
			p.buf = append(p.buf, c)
			continue
		}
		line := string(p.buf)
		p.buf = nil
		if line != "" && p.handler != nil {
			p.handler(line)
		}
	}
	return len(b), nil
}

func (p *scriptedStowawayProc) Close() error {
	p.once.Do(func() {
		close(p.closed)
		close(p.exited)
	})
	return nil
}

func (p *scriptedStowawayProc) Exited() <-chan struct{} { return p.exited }
func (p *scriptedStowawayProc) PID() int                { return 7777 }

// TestStowawayRefreshTopologyAfterAsyncEventOverwritesPrompt 复现真实 admin 行为：
// 首次刷新之前，异步事件（Node X is reonline! / Peer node seems offline!）用 \r\n
// 覆盖了当前提示符行且不重新绘制 prompt；此时 current line 为事件文本，但 go-prompt
// 仍处于 admin 面板，发送 detail/topo 后会自动重绘并正常返回结果。
func TestStowawayRefreshTopologyAfterAsyncEventOverwritesPrompt(t *testing.T) {
	var mu sync.Mutex
	var received []string
	proc := newScriptedStowawayProc(
		"[*] Waiting for new connection...\r\n"+
			"[*] Connection from node 10.7.10.145:40958 is set up successfully! Node id is 0\r\n"+
			"(admin) >> \r\n"+
			"[*] Node 1 is reonline!",
		nil,
	)
	proc.handler = func(line string) {
		mu.Lock()
		received = append(received, line)
		mu.Unlock()
		switch line {
		case "detail":
			proc.emit("\r\x1b[K(admin) >> detail\r\nNode[0] -> IP: 10.7.10.145:40958  Hostname: target  User: root\r\nMemo:\r\n\r\n(admin) >> ")
		case "topo":
			proc.emit("\r\x1b[K(admin) >> topo\r\nNode[0]'s children ->\r\n\r\n(admin) >> ")
		}
	}
	sess := newStowawaySession(proc, defaultStowawayConfig())
	defer sess.Close()
	if err := sess.RefreshTopology(true); err != nil {
		mu.Lock()
		t.Fatalf("RefreshTopology after async event overwrote prompt: %v (received=%v, cur=%q)", err, received, sess.term.CurrentLine())
		mu.Unlock()
	}
	nodes := sess.Nodes()
	if len(nodes) != 1 || nodes[0].ID != 0 || nodes[0].IP != "10.7.10.145:40958" || nodes[0].Hostname != "target" {
		t.Fatalf("unexpected nodes after refresh: %+v", nodes)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 || received[0] != "detail" || received[1] != "topo" {
		t.Fatalf("expected detail then topo commands, got %v", received)
	}
}

// TestStowawayNodeExecTimeoutDoesNotCorruptShellAndRecovers 复现长耗时命令超时：
// Stowaway 的 shell 是非交互 bash（无 job control），写入 \x03 不会中断前台命令，
// 超时后若立即发送 exit/back 会排队到远程 shell 输入里，等命令结束后把控制台状态
// 彻底打乱。正确行为：超时后不向 shell 写任何清理命令，标记 pending；后续调用在
// 命令仍在运行时快速返回“命令仍在运行”错误且不写控制台；等命令标记出现后再自动
// 退出 shell 并恢复正常执行。
func TestStowawayNodeExecTimeoutDoesNotCorruptShellAndRecovers(t *testing.T) {
	var mu sync.Mutex
	var received []string
	inShell := false
	pendingMarker := ""
	proc := newScriptedStowawayProc("(admin) >> ", nil)
	proc.handler = func(line string) {
		mu.Lock()
		received = append(received, line)
		mu.Unlock()
		switch {
		case line == "use 0":
			proc.emit("(admin) >> use 0\n(node 0) >> ")
		case line == "shell":
			inShell = true
			proc.emit("(node 0) >> shell\nroot@target:~#\n")
		case inShell && strings.HasPrefix(line, "sleep 100 "):
			idx := strings.Index(line, "echo __POJUN_STOW_")
			pendingMarker = strings.TrimSpace(line[idx+len("echo "):])
			// 模拟仍在运行的耗时命令：只输出部分内容，暂不输出标记。
			proc.emit("partial-output-line\n")
		case inShell && strings.HasPrefix(line, "echo recovered"):
			idx := strings.Index(line, "echo __POJUN_STOW_")
			marker := strings.TrimSpace(line[idx+len("echo "):])
			proc.emit("recovered\n" + marker + "\n")
		case inShell && line == "exit":
			inShell = false
			proc.emit("exit\n(node 0) >> ")
		case !inShell && line == "back":
			proc.emit("(node 0) >> back\n(admin) >> ")
		}
	}
	sess := newStowawaySession(proc, defaultStowawayConfig())
	defer sess.Close()

	out, err := sess.NodeExecTimeout(0, "sleep 100", 250*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("expected timeout error, got err=%v out=%q", err, out)
	}
	if !strings.Contains(out, "partial-output-line") {
		t.Fatalf("partial output lost on timeout: %q", out)
	}
	mu.Lock()
	snapshot := append([]string(nil), received...)
	mu.Unlock()
	for _, l := range snapshot {
		if l == "exit" || l == "back" {
			t.Fatalf("timeout must not queue exit/back into busy shell, got %v", snapshot)
		}
	}

	// 命令仍在运行时再次执行：必须快速报错且不向控制台写入任何内容。
	_, err = sess.NodeExecTimeout(0, "echo next", 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "仍有上一条命令在运行") {
		t.Fatalf("expected busy-shell error, got %v", err)
	}
	mu.Lock()
	if len(received) != len(snapshot) {
		t.Fatalf("busy-shell rejection must not write console, before=%v after=%v", snapshot, received)
	}
	mu.Unlock()
	if pendingMarker == "" {
		t.Fatal("pending marker not captured")
	}

	// 原命令结束：标记行出现。下一次执行应自动恢复控制台并执行新命令。
	proc.emit(pendingMarker + "\nroot@target:~#\n")
	deadline := time.Now().Add(time.Second)
	for {
		found := false
		for _, l := range sess.term.LinesFrom(0) {
			if strings.TrimSpace(l) == pendingMarker {
				found = true
				break
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("marker emitted but not seen in terminal")
		}
		time.Sleep(10 * time.Millisecond)
	}
	out, err = sess.NodeExecTimeout(0, "echo recovered", 3*time.Second)
	if err != nil {
		t.Fatalf("recovered NodeExec: %v out=%q received=%v", err, out, received)
	}
	if strings.TrimSpace(out) != "recovered" {
		t.Fatalf("recovered output=%q, want recovered (received=%v)", out, received)
	}
	mu.Lock()
	defer mu.Unlock()
	// pending 阶段之后的第一条写入必须是 exit（退出旧 shell），不能先 back。
	idxTimeoutCmd := -1
	for i, l := range received {
		if strings.HasPrefix(l, "sleep 100 ") {
			idxTimeoutCmd = i
		}
	}
	if idxTimeoutCmd < 0 {
		t.Fatalf("timeout command not found in %v", received)
	}
	after := received[idxTimeoutCmd+1:]
	if len(after) == 0 || after[0] != "exit" || after[1] != "back" {
		t.Fatalf("after pending command finishes expected exit then back, got %v", after)
	}
}

func TestStowawayExtractShellOutputDropsMarkerEchoFragments(t *testing.T) {
	cmd := "./Fscan-linux-amd64 -np -h 172.16.166.0/24"
	marker := "__POJUN_STOW_abc123__"
	fullLine := cmd + " ; echo " + marker
	lines := []string{
		"<inux-amd64 -np -h 172.16.166.0/24 ; echo " + marker,
		"(node 0) >> " + cmd,
		"scan-banner",
		"[+] http://172.16.166.1 code:200",
		marker,
	}
	got := stowawayExtractShellOutput(lines, cmd, fullLine, marker, "root@target:~#")
	if strings.Contains(got, marker) {
		t.Fatalf("marker echo fragment leaked into output: %q", got)
	}
	want := "scan-banner\n[+] http://172.16.166.1 code:200"
	if got != want {
		t.Fatalf("extracted output=%q, want %q", got, want)
	}
}

func TestStowawayNodeExecLinuxCommittedPrompt(t *testing.T) {
	var mu sync.Mutex
	var received []string
	inShell := false
	proc := newScriptedStowawayProc("(admin) >> ", nil)
	proc.handler = func(line string) {
		mu.Lock()
		received = append(received, line)
		mu.Unlock()
		switch {
		case line == "use 2":
			proc.emit("(admin) >> use 2\n(node 2) >> ")
		case line == "shell":
			inShell = true
			// 复现用户环境：节点 2 为多级跳转的 Linux 容器，shell 提示符作为已提交行输出。
			proc.emit("(node 2) >> shell\n[*] Waiting for response.....bash: cannot set terminal process group (1): Inappropriate ioctl for device\nbash: no job control in this shell\nroot@40b287299d4c:~#\n")
		case inShell && strings.Contains(line, "echo __POJUN_STOW_"):
			idx := strings.Index(line, "__POJUN_STOW_")
			marker := strings.TrimSpace(line[idx:])
			proc.emit("root@40b287299d4c:~# " + line + "\nhello-from-linux\n" + marker + "\n")
		case inShell && line == "exit":
			inShell = false
			proc.emit("exit\n")
		case !inShell && line == "back":
			proc.emit("(node 2) >> back\n(admin) >> ")
		}
	}
	sess := newStowawaySession(proc, defaultStowawayConfig())
	defer sess.Close()
	sess.MarkTopologyDirty()
	// 让 Status 能认为有节点：直接注入节点快照，模拟 stowaway_status 已刷新过。
	sess.setNodes([]stowawayNode{{ID: 2, ParentID: -1, Layer: 1, Host: "40b287299d4c", Online: true, Children: []int{}}})

	out, err := sess.NodeExec(2, "whoami")
	if err != nil {
		t.Fatalf("NodeExec: %v (out=%q, received=%v)", err, out, received)
	}
	if strings.TrimSpace(out) != "hello-from-linux" {
		t.Fatalf("exec output = %q, want hello-from-linux (received=%v)", out, received)
	}
	mu.Lock()
	defer mu.Unlock()
	backs, exits := 0, 0
	for _, line := range received {
		if line == "back" {
			backs++
		}
		if line == "exit" {
			exits++
		}
		if strings.Contains(line, "echo __POJUN_STOW_") && !strings.Contains(line, " ; echo __POJUN_STOW_") {
			t.Fatalf("expected unix separator ' ; ' in exec line, got %q", line)
		}
	}
	if exits != 1 || backs != 1 {
		t.Fatalf("expected exactly 1 exit + 1 back, got exits=%d backs=%d lines=%v", exits, backs, received)
	}
}

func TestStowawayLeaveShellDoesNotInjectBackSpam(t *testing.T) {
	var mu sync.Mutex
	var received []string
	inShell := true
	proc := newScriptedStowawayProc("root@40b287299d4c:~# ", nil)
	proc.handler = func(line string) {
		mu.Lock()
		received = append(received, line)
		mu.Unlock()
		switch {
		case line == "exit":
			inShell = false
			proc.emit("exit\n")
		case line == "back" && !inShell:
			proc.emit("(node 2) >> back\n(admin) >> ")
		case line == "back" && inShell:
			proc.emit("back\nbash: back: command not found\nroot@40b287299d4c:~#\n")
		}
	}
	sess := newStowawaySession(proc, defaultStowawayConfig())
	defer sess.Close()
	sess.term.Feed([]byte("")) // no-op，保持初始当前行为 shell 提示符
	// 当前行是 shell 提示符时，ensure/leave 应先发 exit，再发 back。
	sess.panelKind = stowawayPromptNode
	sess.shellActive = true
	sess.opMu.Lock()
	err := sess.leaveNodeToAdminLocked()
	sess.opMu.Unlock()
	if err != nil {
		t.Fatalf("leaveNodeToAdminLocked: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	var seq []string
	for _, l := range received {
		if l == "exit" || l == "back" {
			seq = append(seq, l)
		}
	}
	if len(seq) < 2 || seq[0] != "exit" || seq[1] != "back" {
		t.Fatalf("expected exit before back (no back spam), got %v", seq)
	}
	backs := 0
	for _, l := range seq {
		if l == "back" {
			backs++
		}
	}
	if backs > 1 {
		t.Fatalf("back was sent repeatedly: %v", seq)
	}
}
