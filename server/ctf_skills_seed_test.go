package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/chu0119/pojun/db"
)

func agentSkillSet(t *testing.T, pg *db.DB, key string) map[string]bool {
	t.Helper()
	a, err := pg.GetAgentByKey(key)
	if err != nil || a == nil {
		t.Fatalf("agent %s: %v", key, err)
	}
	names, err := pg.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatalf("agent %s skills: %v", key, err)
	}
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

func writeTempSkill(t *testing.T, skillDir, name string) {
	t.Helper()
	dir := filepath.Join(skillDir, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"),
		[]byte("---\nname: "+name+"\ndescription: visibility test skill\n---\nbody\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestCTFVisibilityPlan verifies the CTF-PENTEST-style visibility matrix:
//   - ctf-* entry skills are seeded once to classic working agents (auto/worker/
//     pentest/mainagent); planner does NOT get shared CTF skills;
//   - the six phase agents get their phase bucket + shared bucket minus the
//     per-phase exclusions (cleanup excludes ctf-web; vuln_test excludes cipher/
//     reverse skills);
//   - planner gets planner-orchestration;
//   - user toggle-off tombstones survive repeated seeding.
func TestCTFVisibilityPlan(t *testing.T) {
	s, m := newPhaseTestServer(t)
	pg := m.pg

	// Reset shared-test-DB state for the agents/skills under test.
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCtfSkillsSeed)
	allAgents := append([]string{"planner"}, append(append([]string{}, ctfSkillAgentKeys...), "recon", "vuln_test", "exploit", "privesc", "lateral", "cleanup")...)
	testSkills := append(append([]string{}, ctfSkillNames...),
		"planner-orchestration", "playwright-cli", "port-scan", "sqli-sql-injection",
		"phase-recon-kb", "phase-vuln-test-kb", "phase-exploit-kb", "phase-privesc-kb", "phase-lateral-kb", "phase-cleanup-kb")
	for _, key := range allAgents {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		for _, sk := range testSkills {
			_, _ = pg.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, a.ID, sk)
		}
	}

	// Add the shared/planner skill dirs the temp skillDir lacks so the seeder's
	// filesystem existence filter keeps them.
	for _, name := range []string{"ctf-web", "ctf-crypto", "playwright-cli", "planner-orchestration"} {
		writeTempSkill(t, s.skillDir, name)
	}

	// 1) CTF entry skills seeded once for classic working agents.
	s.seedCtfSkills()
	for _, key := range ctfSkillAgentKeys {
		set := agentSkillSet(t, pg, key)
		if !set["ctf-web"] || !set["solve-challenge"] {
			t.Errorf("%s should receive seeded ctf skills: %v", key, set)
		}
	}
	if plannerSet := agentSkillSet(t, pg, "planner"); plannerSet["ctf-web"] || plannerSet["solve-challenge"] {
		t.Errorf("planner must not receive shared CTF skills: %v", plannerSet)
	}
	// User opt-out survives because the seed is one-shot.
	auto, _ := pg.GetAgentByKey("auto")
	if err := pg.ToggleSkillVisibility(auto.ID, "ctf-web", false); err != nil {
		t.Fatal(err)
	}
	s.seedCtfSkills()
	if agentSkillSet(t, pg, "auto")["ctf-web"] {
		t.Error("ctf seed resurrected a disabled skill")
	}

	// 2) Phase bucket + shared exclusions.
	if err := s.seedPhaseAgentSkills(); err != nil {
		t.Fatalf("seedPhaseAgentSkills: %v", err)
	}
	recon := agentSkillSet(t, pg, "recon")
	for _, want := range []string{"port-scan", "ctf-web", "ctf-crypto", "playwright-cli", "phase-recon-kb"} {
		if !recon[want] {
			t.Errorf("recon missing %q: %v", want, recon)
		}
	}
	vuln := agentSkillSet(t, pg, "vuln_test")
	for _, want := range []string{"sqli-sql-injection", "ctf-web", "playwright-cli"} {
		if !vuln[want] {
			t.Errorf("vuln_test missing %q", want)
		}
	}
	if vuln["ctf-crypto"] {
		t.Error("vuln_test should exclude shared cipher/reverse skills (ctf-crypto)")
	}
	cleanupSet := agentSkillSet(t, pg, "cleanup")
	if !cleanupSet["playwright-cli"] {
		t.Error("cleanup should keep playwright-cli")
	}
	if cleanupSet["ctf-web"] {
		t.Error("cleanup should exclude ctf-web")
	}
	if !agentSkillSet(t, pg, "planner")["planner-orchestration"] {
		t.Error("planner should receive planner-orchestration")
	}

	// 3) Toggle-off tombstones survive periodic phase seeding (insert-if-absent).
	if err := pg.ToggleSkillVisibility(auto.ID, "ctf-web", false); err != nil {
		t.Fatal(err)
	}
	reconAgent, _ := pg.GetAgentByKey("recon")
	if err := pg.ToggleSkillVisibility(reconAgent.ID, "ctf-web", false); err != nil {
		t.Fatal(err)
	}
	plannerAgent, _ := pg.GetAgentByKey("planner")
	if err := pg.ToggleSkillVisibility(plannerAgent.ID, "planner-orchestration", false); err != nil {
		t.Fatal(err)
	}
	if err := s.seedPhaseAgentSkills(); err != nil {
		t.Fatal(err)
	}
	if agentSkillSet(t, pg, "recon")["ctf-web"] {
		t.Error("phase seeder resurrected disabled recon skill")
	}
	if agentSkillSet(t, pg, "planner")["planner-orchestration"] {
		t.Error("phase seeder resurrected disabled planner skill")
	}
}
