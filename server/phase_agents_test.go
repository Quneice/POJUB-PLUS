package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

func newPhaseTestServer(t *testing.T) (*Server, *Manager) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	// Reset one-shot phase seed flags so seeding is exercised deterministically
	// even on a reused test DB.
	for _, flag := range []string{
		"phase_agents_tool_bindings_v1", "phase_agent_budgets_v1",
		"phase_cleanup_approval_tool_v1", "phase_agents_mcp_visibility_v1",
	} {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, flag)
	}
	_, _ = m.pg.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name IN ('port-scan','sqli-sql-injection','phase-recon-kb','phase-vuln-test-kb')`)
	skillDir := t.TempDir()
	for _, name := range []string{"port-scan", "sqli-sql-injection"} {
		if err := os.MkdirAll(filepath.Join(skillDir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillDir, name, "SKILL.md"),
			[]byte("---\nname: "+name+"\ndescription: phase test skill\n---\nbody\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := newTestServer(t, ctx, m, skillDir, t.TempDir(), t.TempDir())
	t.Cleanup(cancel)
	return s, m
}

func toolAgentsHave(t *testing.T, m *Manager, toolName, want string) bool {
	t.Helper()
	row, err := m.pg.GetTool(toolName)
	if err != nil || row == nil {
		t.Fatalf("tool %s not found: %v", toolName, err)
	}
	for _, a := range row.Agents {
		if a == want {
			return true
		}
	}
	return false
}

func TestPhaseAgentsSeededAndCoexistWithClassicFlow(t *testing.T) {
	s, m := newPhaseTestServer(t)

	// Six phase agent rows exist + enabled with capped budgets.
	for _, phase := range agent.PhaseAgentKeys {
		a, err := m.pg.GetAgentByKey(phase)
		if err != nil || a == nil {
			t.Fatalf("phase agent %s missing: %v", phase, err)
		}
		if !a.Enabled {
			t.Fatalf("phase agent %s disabled by default", phase)
		}
		if a.MaxTurns <= 0 {
			t.Errorf("phase agent %s max_turns not seeded: %d", phase, a.MaxTurns)
		}
	}

	// Built-in tool bindings are phase-scoped.
	if !toolAgentsHave(t, m, "record_fact", "recon") {
		t.Error("record_fact not bound to recon")
	}
	if toolAgentsHave(t, m, "report_finding", "recon") {
		t.Error("recon should not be bound to report_finding")
	}
	if !toolAgentsHave(t, m, "report_finding", "vuln_test") {
		t.Error("report_finding not bound to vuln_test")
	}
	if !toolAgentsHave(t, m, "report_finding", "exploit") {
		t.Error("report_finding not bound to exploit")
	}
	if !toolAgentsHave(t, m, "close_pivot", "cleanup") {
		t.Error("close_pivot not bound to cleanup")
	}
	if toolAgentsHave(t, m, "register_pivot", "cleanup") {
		t.Error("cleanup should not create pivots")
	}
	// Host tool bindings.
	if !toolAgentsHave(t, m, "session_exec", "exploit") {
		t.Error("session_exec not bound to exploit")
	}
	if !toolAgentsHave(t, m, "session_exec", "cleanup") {
		t.Error("session_exec not bound to cleanup")
	}
	if !toolAgentsHave(t, m, "tunnel_deploy", "exploit") {
		t.Error("tunnel_deploy not bound to exploit")
	}
	if toolAgentsHave(t, m, "tunnel_deploy", "recon") {
		t.Error("recon should not get tunnel_deploy")
	}
	if !toolAgentsHave(t, m, "approve_cleanup", "mainagent") {
		t.Error("approve_cleanup not bound to mainagent")
	}

	// Skill visibility: phase agents get their curated bucket; existing agents
	// do NOT get the new hack-skills library by default.
	reconRow, _ := m.pg.GetAgentByKey("recon")
	reconSkills, _ := m.pg.AgentSkillNames(reconRow.ID)
	has := func(list []string, want string) bool {
		for _, s := range list {
			if s == want {
				return true
			}
		}
		return false
	}
	if !has(reconSkills, "port-scan") || !has(reconSkills, "phase-recon-kb") {
		t.Errorf("recon skills missing seeded entries: %v", reconSkills)
	}
	if has(reconSkills, "sqli-sql-injection") {
		t.Error("recon should not receive vuln_test skill sqli-sql-injection")
	}
	workerRow, _ := m.pg.GetAgentByKey("worker")
	workerSkills, _ := m.pg.AgentSkillNames(workerRow.ID)
	if has(workerSkills, "port-scan") || has(workerSkills, "phase-recon-kb") {
		t.Errorf("worker must not get hack-skills by default: %v", workerSkills)
	}
	if _, err := os.Stat(filepath.Join(s.skillDir, "phase-recon-kb", "SKILL.md")); err != nil {
		t.Errorf("phase KB index not generated: %v", err)
	}

	// Flow mode: classic default, phase opt-in, invalid rejected.
	classic, err := m.CreateTaskWithOptions("classic task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create classic task: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(classic.ID, DeleteTaskOptions{}) })
	if classic.FlowMode != db.TaskFlowClassic {
		t.Fatalf("default flow mode = %q, want classic", classic.FlowMode)
	}
	phased, err := m.CreateTaskWithOptions("phase task", "goal", db.TaskCreateOptions{FlowMode: "phase"})
	if err != nil {
		t.Fatalf("create phase task: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(phased.ID, DeleteTaskOptions{}) })
	if phased.FlowMode != db.TaskFlowPhase || !phased.PhaseFlow() {
		t.Fatalf("phase task flow mode = %q", phased.FlowMode)
	}
	if _, err := m.CreateTaskWithOptions("bad", "goal", db.TaskCreateOptions{FlowMode: "weird"}); err == nil {
		t.Fatal("invalid flow_mode should be rejected")
	}

	// Workers: phase task assembles 6 phase workers; classic task none.
	phaseBundle := s.agentsForTask(phased)
	if len(phaseBundle.phaseWorkers) != len(agent.PhaseAgentKeys) {
		t.Fatalf("phase workers = %d, want %d", len(phaseBundle.phaseWorkers), len(agent.PhaseAgentKeys))
	}
	for _, phase := range agent.PhaseAgentKeys {
		pw, err := s.phaseWorkerFor(phased, phase)
		if err != nil || pw == nil {
			t.Fatalf("phaseWorkerFor(%s): %v", phase, err)
		}
		if pw == phaseBundle.wk {
			t.Errorf("phase worker %s must differ from generic worker", phase)
		}
	}
	classicBundle := s.agentsForTask(classic)
	if len(classicBundle.phaseWorkers) != 0 {
		t.Fatalf("classic task should not build phase workers: %d", len(classicBundle.phaseWorkers))
	}
	if _, err := s.phaseWorkerFor(classic, "recon"); err == nil {
		t.Fatal("classic task phaseWorkerFor must fail")
	}
	// Workers remain seeded to their own agent binding after seeding.
	_ = s
}

func TestPhaseGatePreconditions(t *testing.T) {
	s, m := newPhaseTestServer(t)
	e := s.engine
	phased, err := m.CreateTaskWithOptions("phase gate task", "goal", db.TaskCreateOptions{FlowMode: "phase"})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	tid := taskIDOf(phased)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, fmt.Sprintf("task_cleanup_approved:%d", tid))
		_, _ = m.DeleteTask(phased.ID, DeleteTaskOptions{})
	})
	store := phased.Store
	newIntent := func(payload map[string]any, origin string) *db.Node {
		id, err := store.AddIntent(payload, 5, nil, origin)
		if err != nil {
			t.Fatalf("AddIntent: %v", err)
		}
		n, err := store.GetNode(id)
		if err != nil || n == nil {
			t.Fatalf("GetNode: %v", err)
		}
		return n
	}
	linkParent := func(parentID, intentID int64) {
		if err := store.Link(parentID, db.RelDerivedFrom, intentID); err != nil {
			t.Fatal(err)
		}
	}

	// recon / vuln_test have no precondition.
	for _, phase := range []string{"recon", "vuln_test"} {
		n := newIntent(map[string]any{"summary": "p", "phase": phase}, "planner")
		if err := e.checkPhasePreconditions(phased, n); err != nil {
			t.Errorf("%s should pass gate: %v", phase, err)
		}
	}

	// exploit: requires confirmed finding or observed fact parent.
	ex := newIntent(map[string]any{"summary": "exploit it", "phase": "exploit"}, "planner")
	if err := e.checkPhasePreconditions(phased, ex); err == nil || !strings.Contains(err.Error(), "exploit 需要锚定") {
		t.Fatalf("exploit without parent should be blocked: %v", err)
	}
	inferredID, nerr := store.AddNode(db.KindFact, map[string]any{"summary": "maybe", "confidence": "inferred"}, 5, "confirmed", "planner", nil)
	if nerr != nil {
		t.Fatalf("AddNode fact: %v", nerr)
	}
	linkParent(inferredID, ex.ID)
	if err := e.checkPhasePreconditions(phased, ex); err == nil {
		t.Fatal("exploit anchored only on inferred fact should be blocked")
	}
	observedID, nerr2 := store.AddNode(db.KindFact, map[string]any{"summary": "seen", "confidence": "observed"}, 5, "confirmed", "planner", nil)
	if nerr2 != nil {
		t.Fatalf("AddNode observed fact: %v", nerr2)
	}
	linkParent(observedID, ex.ID)
	if err := e.checkPhasePreconditions(phased, ex); err != nil {
		t.Fatalf("exploit anchored on observed fact should pass: %v", err)
	}
	findingID, nerr3 := store.AddNode(db.KindFinding, map[string]any{"summary": "sqli confirmed"}, 5, "confirmed", "planner", nil)
	if nerr3 != nil {
		t.Fatalf("AddNode finding: %v", nerr3)
	}
	exFinding := newIntent(map[string]any{"summary": "exploit via finding", "phase": "exploit"}, "planner")
	linkParent(findingID, exFinding.ID)
	if err := e.checkPhasePreconditions(phased, exFinding); err != nil {
		t.Fatalf("exploit anchored on finding should pass: %v", err)
	}

	// privesc: requires active host_access (or completed exploit prerequisite).
	var assetID int64
	if err := m.pg.QueryRow(`INSERT INTO assets(type, domain) VALUES ('root_domain', $1) RETURNING id`, "phase-gate.example").Scan(&assetID); err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	pr := newIntent(map[string]any{"summary": "privesc", "phase": "privesc", "asset_ids": []int64{assetID}}, "planner")
	if err := e.checkPhasePreconditions(phased, pr); err == nil || !strings.Contains(err.Error(), "active host_access") {
		t.Fatalf("privesc without access should be blocked: %v", err)
	}
	la := newIntent(map[string]any{"summary": "lateral", "phase": "lateral"}, "planner")
	if err := e.checkPhasePreconditions(phased, la); err == nil || !strings.Contains(err.Error(), "active pivot") {
		t.Fatalf("lateral without pivot/access should be blocked: %v", err)
	}
	if _, err := m.Assets().Network().UpsertHostAccess(db.HostAccessReq{
		TaskID: tid, AssetID: assetID, Kind: "shell", Privilege: "user", Status: "active",
	}); err != nil {
		t.Fatalf("upsert host access: %v", err)
	}
	if err := e.checkPhasePreconditions(phased, pr); err != nil {
		t.Fatalf("privesc with active host_access should pass: %v", err)
	}
	if err := e.checkPhasePreconditions(phased, la); err != nil {
		t.Fatalf("lateral with active host_access should pass: %v", err)
	}
	// privesc via completed prerequisite exploit intent.
	pr2 := newIntent(map[string]any{"summary": "privesc2", "phase": "privesc"}, "planner")
	exDone := newIntent(map[string]any{"summary": "done exploit", "phase": "exploit"}, "planner")
	if err := store.SetNodeState(exDone.ID, "done"); err != nil {
		t.Fatal(err)
	}
	pr2.Payload, _ = json.Marshal(map[string]any{"summary": "privesc2", "phase": "privesc", "requires_intents": []int64{exDone.ID}})
	if err := e.checkPhasePreconditions(phased, pr2); err != nil {
		t.Fatalf("privesc with completed exploit prerequisite should pass: %v", err)
	}

	// cleanup: human origin + one-shot approval consumed atomically.
	cuPlanner := newIntent(map[string]any{"summary": "cleanup by planner", "phase": "cleanup"}, "planner")
	if err := e.checkPhasePreconditions(phased, cuPlanner); err == nil || !strings.Contains(err.Error(), "只能由人") {
		t.Fatalf("planner cleanup should be blocked: %v", err)
	}
	cu := newIntent(map[string]any{"summary": "cleanup by human", "phase": "cleanup"}, "human")
	if err := e.checkPhasePreconditions(phased, cu); err == nil || !strings.Contains(err.Error(), "一次性人工审批") {
		t.Fatalf("cleanup without approval should be blocked: %v", err)
	}
	if err := m.pg.SetTaskCleanupApproved(tid, true); err != nil {
		t.Fatal(err)
	}
	if err := e.checkPhasePreconditions(phased, cu); err != nil {
		t.Fatalf("approved cleanup should pass: %v", err)
	}
	if err := e.checkPhasePreconditions(phased, cu); err == nil {
		t.Fatal("cleanup approval must be single-use")
	}

	// Classic tasks are never gated/routed by phase.
	classic, err := m.CreateTaskWithOptions("classic gate task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(classic.ID, DeleteTaskOptions{}) })
	if err := e.checkPhasePreconditions(classic, ex); err != nil {
		t.Fatalf("classic task should not be gated: %v", err)
	}
	fallback := classicBundleWorker(t, s, classic)
	w, phase, fallbackUsed, err := e.resolveIntentWorker(classic, ex, fallback)
	if err != nil || w != fallback || phase != "" || fallbackUsed {
		t.Fatalf("classic resolve = %v/%q/%v/%v", w == fallback, phase, fallbackUsed, err)
	}
}

func classicBundleWorker(t *testing.T, s *Server, task *Task) *agent.Worker {
	t.Helper()
	b := s.agentsForTask(task)
	if b == nil || b.wk == nil {
		t.Fatal("classic bundle worker missing")
	}
	return b.wk
}

func TestAddIntentPhaseGatingAndOrigin(t *testing.T) {
	s, m := newPhaseTestServer(t)
	_ = s
	phased, err := m.CreateTaskWithOptions("phase add_intent", "goal", db.TaskCreateOptions{FlowMode: "phase"})
	if err != nil {
		t.Fatal(err)
	}
	tid := taskIDOf(phased)
	t.Cleanup(func() { _, _ = m.DeleteTask(phased.ID, DeleteTaskOptions{}) })
	store := phased.Store

	callAddIntent := func(ts *agent.ToolSet, args map[string]any) actool.Result {
		t.Helper()
		for _, tl := range append(ts.PlannerTools(), ts.MainAgentTools()...) {
			if tl.Name() != "add_intent" {
				continue
			}
			b, _ := json.Marshal(args)
			res, callErr := tl.Call(context.Background(), b, nil)
			if callErr != nil {
				t.Fatalf("add_intent call error: %v", callErr)
			}
			return res
		}
		t.Fatal("add_intent tool not found")
		return actool.Result{}
	}

	// Classic planner toolset rejects phase.
	classicPlanner := agent.NewToolSet(store, "planner")
	classicPlanner.SetTaskID(tid)
	res := callAddIntent(classicPlanner, map[string]any{"summary": "classic planner no phase", "phase": "recon"})
	if !res.IsError || !strings.Contains(res.Flatten(), "未启用六阶段") {
		t.Fatalf("classic planner phase intent should be rejected: %s", res.Flatten())
	}

	// Phased planner accepts recon/vuln_test/exploit, rejects cleanup.
	phasePlanner := agent.NewToolSet(store, "planner")
	phasePlanner.SetTaskID(tid)
	phasePlanner.SetAllowPhase(true)
	res = callAddIntent(phasePlanner, map[string]any{"summary": "enum subdomains phase", "phase": "recon"})
	if res.IsError {
		t.Fatalf("phase planner recon intent rejected: %s", res.Flatten())
	}
	res = callAddIntent(phasePlanner, map[string]any{"summary": "validate sqli phase", "phase": "vuln_test"})
	if res.IsError {
		t.Fatalf("phase planner vuln_test intent rejected: %s", res.Flatten())
	}
	res = callAddIntent(phasePlanner, map[string]any{"summary": "cleanup attempt by planner", "phase": "cleanup"})
	if !res.IsError || !strings.Contains(res.Flatten(), "只能由人/主 agent") {
		t.Fatalf("planner cleanup intent should be rejected: %s", res.Flatten())
	}
	res = callAddIntent(phasePlanner, map[string]any{"summary": "bad phase intent", "phase": "admin"})
	if !res.IsError {
		t.Fatalf("invalid phase should be rejected: %s", res.Flatten())
	}

	// Human/mainagent toolset can create cleanup intent and Origin is human.
	human := agent.NewToolSet(store, "human")
	human.SetTaskID(tid)
	human.SetAllowPhase(true)
	human.SetAllowCleanupPhase(true)
	res = callAddIntent(human, map[string]any{"summary": "cleanup task artifacts human", "phase": "cleanup"})
	if res.IsError {
		t.Fatalf("human cleanup intent rejected: %s", res.Flatten())
	}
	var cleanupID int64
	if _, err := fmt.Sscanf(strings.TrimSpace(res.Flatten()), "intent created: %d", &cleanupID); err != nil || cleanupID <= 0 {
		t.Fatalf("parse intent id from %q: %v", res.Flatten(), err)
	}
	n, err := store.GetNode(cleanupID)
	if err != nil || n == nil {
		t.Fatal(err)
	}
	var p struct {
		Phase string `json:"phase"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	if p.Phase != "cleanup" || n.Origin != "human" {
		t.Fatalf("cleanup intent payload=%s origin=%q", n.Payload, n.Origin)
	}
	// Verify planner-created phase intent persisted payload.phase + planner origin.
	frontier, _ := store.Frontier(50)
	var sawPhase, sawOrigin bool
	for _, in := range frontier {
		var ip struct {
			Phase string `json:"phase"`
		}
		_ = json.Unmarshal(in.Payload, &ip)
		if ip.Phase == "recon" && in.Origin == "planner" {
			sawPhase = true
		}
		if ip.Phase == "cleanup" && in.Origin == "human" {
			sawOrigin = true
		}
	}
	if !sawPhase || !sawOrigin {
		t.Fatalf("phase/origin not persisted: %v", frontier)
	}
}
