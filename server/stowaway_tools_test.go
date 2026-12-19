package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

func TestStowawayToolsRegisteredAndSeeded(t *testing.T) {
	s := stowawayTestServer(t)
	tools := names(s.stowawayHostTools())
	for _, name := range []string{
		"stowaway_deploy", "stowaway_status", "stowaway_hint",
		"stowaway_node", "stowaway_stage_agent", "stowaway_teardown",
	} {
		tool, ok := tools[name]
		if !ok {
			t.Fatalf("missing stowaway tool %s", name)
		}
		if tool.Description() == "" || tool.InputSchema() == nil {
			t.Fatalf("tool %s has empty description/schema", name)
		}
	}
	// Read/write classification used by the harness.
	if !tools["stowaway_status"].IsReadOnly(nil) || !tools["stowaway_hint"].IsReadOnly(nil) {
		t.Fatal("stowaway_status/stowaway_hint must be read-only")
	}
	if tools["stowaway_deploy"].IsReadOnly(nil) || tools["stowaway_node"].IsReadOnly(nil) {
		t.Fatal("stowaway_deploy/stowaway_node must be write tools")
	}
	allHost, _ := s.hostTools()
	hostNames := names(allHost)
	for name := range tools {
		if _, ok := hostNames[name]; !ok {
			t.Fatalf("hostTools() missing %s", name)
		}
	}
	// Node tool schema exposes the key action parameters.
	nodeProps, _ := tools["stowaway_node"].InputSchema()["properties"].(map[string]any)
	for _, k := range []string{"action", "node_id", "command", "listen_port", "local_port", "remote_port", "remote_addr", "asset", "remote_path"} {
		if nodeProps[k] == nil {
			t.Fatalf("stowaway_node schema missing %s", k)
		}
	}

	// Seed is idempotent and binds the tools to proxy-capable agents.
	s.seedStowawayTools()
	row, err := s.m.pg.GetTool("stowaway_deploy")
	if err != nil || row == nil {
		t.Fatalf("stowaway_deploy not seeded: %v", err)
	}
	for _, a := range []string{"worker", "pentest", "auto", "mainagent"} {
		if !toolAgentsContain(row.Agents, a) {
			t.Fatalf("stowaway_deploy missing agent binding %s: %v", a, row.Agents)
		}
	}
	for _, name := range []string{"stowaway_status", "stowaway_hint", "stowaway_node", "stowaway_stage_agent", "stowaway_teardown"} {
		r, err := s.m.pg.GetTool(name)
		if err != nil || r == nil {
			t.Fatalf("%s not seeded: %v", name, err)
		}
	}

	// Runtime agent tool list contains the seeded Stowaway tools.
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1})
	list, def, cleanup := agent.AugmentTools(ctx, "pentest", nil)
	cleanup()
	got := wsToolNameSet(list)
	for name := range tools {
		if !got[name] {
			t.Fatalf("pentest agent missing %s after seeding; got %v", name, got)
		}
	}
	for _, want := range []string{"搭建代理第一优先级：Stowaway", "stowaway_deploy", "stowaway_node", "stowaway_stage_agent", "回退"} {
		if !strings.Contains(def.FindingGuidance, want) {
			t.Fatalf("guidance missing %q", want)
		}
	}

	// Default approval rule for stowaway_deploy (built-in intercept seed v9).
	rules, err := s.m.pg.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rules {
		if r.MatchTarget == "tool_name" && strings.Contains(r.Pattern, "stowaway_deploy") && r.Action == "ask" {
			found = true
		}
	}
	if !found {
		t.Fatalf("stowaway_deploy ask rule not seeded: %+v", rules)
	}
}

func toolAgentsContain(agents []string, want string) bool {
	for _, a := range agents {
		if a == want {
			return true
		}
	}
	return false
}

func wsToolNameSet(tools []actool.CoreTool) map[string]bool {
	out := map[string]bool{}
	for _, tool := range tools {
		out[tool.Name()] = true
	}
	return out
}

func stowawayWSItoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

func stowawayToolResultMap(t *testing.T, flat string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(flat), &m); err != nil {
		t.Fatalf("tool result is not JSON: %v (%s)", err, flat)
	}
	return m
}

func TestStowawayDeployStatusHintTeardownTools(t *testing.T) {
	s := stowawayTestServer(t)
	mgr := s.stowaway()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7})

	// Requires run context.
	if res, _ := s.toolStowawayDeploy().Call(context.Background(), json.RawMessage(`{}`), nil); !res.IsError || !strings.Contains(res.Flatten(), "任务上下文") {
		t.Fatalf("deploy without context should error: %s", res.Flatten())
	}

	var spawnCount int
	var gotArgv []string
	mgr.spawn = func(argv []string, cwd string) (stowawayProcess, error) {
		spawnCount++
		gotArgv = append([]string(nil), argv...)
		return newTestStowawayProc("[*] Starting admin node on port 10050\r\n[*] Waiting for new connection...\r\n"), nil
	}
	res, err := s.toolStowawayDeploy().Call(ctx, json.RawMessage(`{"listen_host":"127.0.0.1","listen_port":10050,"secret":"toolkey","protocol":"ws","advertise_host":"198.51.100.9","asset":"linux_x64_agent"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("deploy failed: %s err=%v", res.Flatten(), err)
	}
	out := stowawayToolResultMap(t, res.Flatten())
	if out["reused_running_admin"] != false {
		t.Fatalf("first deploy should not reuse: %+v", out)
	}
	joined := strings.Join(gotArgv, " ")
	for _, want := range []string{"-l 127.0.0.1:10050", "-s toolkey", "--down ws"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("admin argv=%q missing %q", joined, want)
		}
	}
	flat := res.Flatten()
	for _, want := range []string{"198.51.100.9:10050", "./linux_x64_agent", "-s toolkey", "--up ws", "agent_assets", "stowaway_stage_agent", "background_command", "nohup ./linux_x64_agent"} {
		if !strings.Contains(flat, want) {
			t.Fatalf("deploy result missing %q: %s", want, flat)
		}
	}
	if !mgr.Running() {
		t.Fatal("admin should be running after deploy tool")
	}

	// Second call reuses running admin and supports another platform asset.
	res, err = s.toolStowawayDeploy().Call(ctx, json.RawMessage(`{"asset":"windows_x64_agent.exe"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("deploy reuse failed: %s err=%v", res.Flatten(), err)
	}
	out = stowawayToolResultMap(t, res.Flatten())
	if out["reused_running_admin"] != true || spawnCount != 1 {
		t.Fatalf("expected reuse without respawn: reused=%v spawnCount=%d", out["reused_running_admin"], spawnCount)
	}
	if !strings.Contains(res.Flatten(), `.\\windows_x64_agent.exe`) {
		t.Fatalf("windows hint missing: %s", res.Flatten())
	}

	// Status tool.
	res, err = s.toolStowawayStatus().Call(ctx, json.RawMessage(`{"asset":"linux_x64_agent"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("status failed: %s err=%v", res.Flatten(), err)
	}
	statusMap := stowawayToolResultMap(t, res.Flatten())
	data, _ := statusMap["data"].(map[string]any)
	if data["running"] != true || data["listen_addr"] != "127.0.0.1:10050" {
		t.Fatalf("status data unexpected: %+v", data)
	}
	if _, ok := statusMap["layer1_hint"]; !ok {
		t.Fatalf("status missing layer1_hint: %s", res.Flatten())
	}
	if _, ok := statusMap["agent_assets"]; !ok {
		t.Fatalf("status missing agent_assets: %s", res.Flatten())
	}

	// Hint tool: layer 1 and validation.
	res, err = s.toolStowawayHint().Call(ctx, json.RawMessage(`{"asset":"linux_x64_agent"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "198.51.100.9:10050") {
		t.Fatalf("hint layer1 failed: %s err=%v", res.Flatten(), err)
	}
	res, _ = s.toolStowawayHint().Call(ctx, json.RawMessage(`{"node_id":0,"listen_port":10002,"node_host":"10.0.0.9"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "不存在或已离线") {
		t.Fatalf("hint missing node should error: %s", res.Flatten())
	}
	res, _ = s.toolStowawayHint().Call(ctx, json.RawMessage(`{"asset":"linux_x64_admin"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "不是 Agent") {
		t.Fatalf("hint admin asset should error: %s", res.Flatten())
	}

	// Teardown tool.
	res, err = s.toolStowawayTeardown().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("teardown failed: %s err=%v", res.Flatten(), err)
	}
	tOut := stowawayToolResultMap(t, res.Flatten())
	if tOut["was_running"] != true || mgr.Running() {
		t.Fatalf("teardown unexpected: %v running=%v", tOut["was_running"], mgr.Running())
	}
	if res, _ := s.toolStowawayTeardown().Call(context.Background(), json.RawMessage(`{}`), nil); !res.IsError {
		t.Fatalf("teardown without context should error: %s", res.Flatten())
	}

	// Spawn failure returns fallback hint.
	mgr.spawn = func(argv []string, cwd string) (stowawayProcess, error) {
		return nil, errors.New("spawn boom")
	}
	res, err = s.toolStowawayDeploy().Call(ctx, json.RawMessage(`{"listen_port":10051}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected deploy failure result: %s err=%v", res.Flatten(), err)
	}
	if !strings.Contains(res.Flatten(), "spawn boom") || !strings.Contains(res.Flatten(), "tunnel_deploy") {
		t.Fatalf("deploy failure should include error + fallback guidance: %s", res.Flatten())
	}
}

func TestStowawayNodeToolValidation(t *testing.T) {
	s := stowawayTestServer(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1})
	tool := s.toolStowawayNode()
	cases := []struct {
		name string
		args string
		want string
	}{
		{"missing action", `{"node_id":0}`, "action 必填"},
		{"missing node", `{"action":"status"}`, "node_id 必填"},
		{"unknown action", `{"action":"nope","node_id":0}`, "不支持的 action"},
		{"exec empty", `{"action":"exec","node_id":0}`, "command 必填"},
		{"exec multiline", `{"action":"exec","node_id":0,"command":"a\nb"}`, "单行"},
		{"exec exit", `{"action":"exec","node_id":0,"command":"exit"}`, "exit"},
		{"memo multiline", `{"action":"memo","node_id":0,"memo":"a\nb"}`, "换行"},
		{"listen bad mode", `{"action":"listen","node_id":0,"mode":9,"listen_port":10001}`, "mode"},
		{"listen missing port", `{"action":"listen","node_id":0}`, "listen_port"},
		{"listen bad port", `{"action":"listen","node_id":0,"listen_port":70000}`, "1-65535"},
		{"connect bad addr", `{"action":"connect","node_id":0,"connect_addr":"no-port"}`, "格式"},
		{"socks bad pass", `{"action":"socks_start","node_id":0,"password":"p"}`, "username"},
		{"forward bad port", `{"action":"forward_start","node_id":0,"local_port":0,"remote_addr":"127.0.0.1:22"}`, "local_port"},
		{"forward bad remote", `{"action":"forward_start","node_id":0,"local_port":9000,"remote_addr":"bad"}`, "格式"},
		{"backward bad remote", `{"action":"backward_start","node_id":0,"remote_port":0,"local_port":22}`, "remote_port"},
		{"backward bad local", `{"action":"backward_start","node_id":0,"remote_port":9001,"local_port":0}`, "local_port"},
		{"upload missing source", `{"action":"upload","node_id":0,"remote_path":"/tmp/a"}`, "asset"},
		{"upload bad remote", `{"action":"upload","node_id":0,"asset":"linux_x64_agent","remote_path":"/tmp/a b"}`, "空白"},
		{"upload local missing", `{"action":"upload","node_id":0,"local_path":"/definitely/not/here","remote_path":"/tmp/a"}`, "不存在"},
	}
	for _, tc := range cases {
		res, err := tool.Call(ctx, json.RawMessage(tc.args), nil)
		if err != nil {
			t.Fatalf("%s: call error %v", tc.name, err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), tc.want) {
			t.Fatalf("%s: got %q, want error containing %q", tc.name, res.Flatten(), tc.want)
		}
	}
	// Without any run context the tool rejects before doing anything.
	res, _ := tool.Call(context.Background(), json.RawMessage(`{"action":"status","node_id":0}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "任务上下文") {
		t.Fatalf("node tool without context should error: %s", res.Flatten())
	}
	// Not-running manager returns a helpful error for a valid action.
	res, _ = tool.Call(ctx, json.RawMessage(`{"action":"status","node_id":0}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "未运行") {
		t.Fatalf("node status without admin should error: %s", res.Flatten())
	}
}

func TestStowawayStageAgentToolValidationAndWrite(t *testing.T) {
	s, m := newFileServerTestServer(t), (*Manager)(nil)
	m = s.m
	rec := &fakePHPRecorder{}
	srv := fakeAntSwordPHPRec(t, rec)
	defer srv.Close()
	task, err := m.CreateTaskWithOptions("stowaway stage test", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})

	// Missing remote_path.
	res, _ := s.toolStowawayStageAgent().Call(ctx, json.RawMessage(`{"session_id":1}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "remote_path") {
		t.Fatalf("missing remote_path should error: %s", res.Flatten())
	}
	// Admin asset rejected.
	res, _ = s.toolStowawayStageAgent().Call(ctx, json.RawMessage(`{"session_id":1,"asset":"linux_x64_admin","remote_path":"/tmp/a"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "不是 Agent 资产") {
		t.Fatalf("admin asset should error: %s", res.Flatten())
	}
	// No run context.
	res, _ = s.toolStowawayStageAgent().Call(context.Background(), json.RawMessage(`{"session_id":1,"remote_path":"/tmp/a"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "任务上下文") {
		t.Fatalf("stage without context should error: %s", res.Flatten())
	}

	sess, _, err := s.webshellRegister(ctx, webshellCreateReq{
		TaskID: taskID, URL: srv.URL, ShellType: "php", Secret: "pass", Name: "stage",
	}, true)
	if err != nil {
		t.Fatalf("register session: %v", err)
	}
	sessID := sess.ID
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM webshells WHERE id=$1`, sessID)
		_, _ = m.pg.Exec(`DELETE FROM webshell_audit WHERE webshell_id=$1`, sessID)
	})
	args, _ := json.Marshal(map[string]any{
		"session_id": sessID, "asset": "linux_x64_agent", "remote_path": "/tmp/linux_x64_agent",
	})
	res, err = s.toolStowawayStageAgent().Call(ctx, args, nil)
	if err != nil || res.IsError {
		t.Fatalf("stage agent failed: %s err=%v", res.Flatten(), err)
	}
	out := stowawayToolResultMap(t, res.Flatten())
	if out["asset"] != "linux_x64_agent" || out["remote_path"] != "/tmp/linux_x64_agent" {
		t.Fatalf("stage result unexpected: %+v", out)
	}
	_, wantData, err := stowawayAssetByName("linux_x64_agent")
	if err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	got := rec.files["/tmp/linux_x64_agent"]
	rec.mu.Unlock()
	if len(got) != len(wantData) || string(got) != string(wantData) {
		t.Fatalf("staged binary mismatch: got %d bytes want %d", len(got), len(wantData))
	}
	if strings.TrimSpace(valString(out, "next_step")) == "" || !strings.Contains(valString(out, "notice"), "session_exec") {
		t.Fatalf("stage result missing next_step/notice: %+v", out)
	}
	// Unknown asset.
	res, _ = s.toolStowawayStageAgent().Call(ctx, json.RawMessage(`{"session_id":`+stowawayWSItoa(sessID)+`,"asset":"plan9_mips_agent","remote_path":"/tmp/x"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "未找到") {
		t.Fatalf("unknown asset should error: %s", res.Flatten())
	}
}

func valString(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

var _ = actool.Result{}
