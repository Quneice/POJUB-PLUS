package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhaseToolWhitelistsExistInWorkerTools(t *testing.T) {
	all := map[string]bool{}
	for _, tl := range NewToolSet(nil, "").WorkerTools() {
		all[tl.Name()] = true
	}
	for _, phase := range PhaseAgentKeys {
		names := PhaseToolNames(phase)
		if len(names) == 0 {
			t.Fatalf("phase %s has empty tool whitelist", phase)
		}
		seen := map[string]bool{}
		for _, n := range names {
			if !all[n] {
				t.Errorf("phase %s whitelist references unknown worker tool %q", phase, n)
			}
			if seen[n] {
				t.Errorf("phase %s whitelist duplicates %q", phase, n)
			}
			seen[n] = true
		}
		// BuiltinToolsByAgent must expose the filtered subset for each phase.
		byAgent := builtinToolsByAgent()
		got := map[string]bool{}
		for _, tl := range byAgent[phase] {
			got[tl.Name()] = true
		}
		if len(got) != len(seen) {
			t.Errorf("phase %s built tools=%d whitelist=%d", phase, len(got), len(seen))
		}
	}
	// Phase boundaries are reflected in the tool sets.
	hasTool := func(phase, name string) bool {
		for _, n := range PhaseToolNames(phase) {
			if n == name {
				return true
			}
		}
		return false
	}
	if hasTool(PhaseRecon, "report_finding") {
		t.Error("recon must not own report_finding")
	}
	if !hasTool(PhaseVulnTest, "report_finding") || !hasTool(PhaseVulnTest, "validate_finding") {
		t.Error("vuln_test must own report_finding and validate_finding")
	}
	if !hasTool(PhaseExploit, "register_pivot") || !hasTool(PhaseExploit, "upsert_host_access") {
		t.Error("exploit must own network access tools")
	}
	if hasTool(PhaseCleanup, "register_pivot") || !hasTool(PhaseCleanup, "close_pivot") || !hasTool(PhaseCleanup, "upsert_host_access") {
		t.Error("cleanup tool boundary wrong")
	}
}

func TestPhasePromptsAndRuntimeSystem(t *testing.T) {
	seeds := BuiltinPromptSeeds()
	for _, phase := range PhaseAgentKeys {
		if strings.TrimSpace(seeds[phase]) == "" {
			t.Fatalf("BuiltinPromptSeeds missing phase prompt %q", phase)
		}
		if DefaultPromptFor(phase) != seeds[phase] {
			t.Errorf("DefaultPromptFor(%s) not using phase seed", phase)
		}
		if phaseDefaultTmpl(phase) != seeds[phase] {
			t.Errorf("phaseDefaultTmpl(%s) mismatch", phase)
		}
		if PhaseBoundaryGuidance(phase) == "" {
			t.Errorf("PhaseBoundaryGuidance(%s) empty", phase)
		}
		out := workerSystemWithAgent(phase, "http://127.0.0.1:8080", "", t.TempDir(), t.TempDir(), ProfilePrompt{})
		if !strings.Contains(out, PhaseBoundaryGuidance(phase)) {
			t.Errorf("worker system for %s missing phase boundary guidance", phase)
		}
		if !strings.Contains(out, "技能") {
			t.Errorf("worker system for %s missing skill guidance/routing", phase)
		}
		segs := StaticTailSegments(phase, WorkerTailOptions("http://127.0.0.1:8080", "", t.TempDir()))
		found := false
		for _, s := range segs {
			if s.Key == "skill_routing" {
				found = true
			}
		}
		if !found {
			t.Errorf("phase %s static tails missing worker skill_routing segment", phase)
		}
	}
	if !strings.Contains(seeds["recon"], "只做信息收集") {
		t.Error("recon prompt missing boundary")
	}
	if !strings.Contains(phaseRoutingGuidance, "flow_mode=phase") || !strings.Contains(phaseRoutingGuidance, "cleanup") {
		t.Error("phaseRoutingGuidance incomplete")
	}
}

func TestNormalizeIntentPhase(t *testing.T) {
	cases := map[string]string{
		"":          "",
		"recon":     "recon",
		"vuln_test": "vuln_test",
		"vuln-test": "vuln_test",
		"EXPLOIT":   "exploit",
		"privesc":   "privesc",
		"lateral":   "lateral",
		"cleanup":   "cleanup",
	}
	for in, want := range cases {
		got, err := NormalizeIntentPhase(in)
		if err != nil || got != want {
			t.Errorf("NormalizeIntentPhase(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"shared", "admin", "unknown"} {
		if _, err := NormalizeIntentPhase(bad); err == nil {
			t.Errorf("NormalizeIntentPhase(%q) should fail", bad)
		}
	}
}

func TestPhaseSkillCatalogDirsExist(t *testing.T) {
	root := filepath.Join("..", "skills")
	for phase, names := range PhaseSkillCatalog {
		for _, name := range names {
			if strings.HasPrefix(name, "phase-") && strings.HasSuffix(name, "-kb") {
				continue // generated at runtime by seedPhaseKnowledgeBases
			}
			if st, err := os.Stat(filepath.Join(root, name)); err != nil || !st.IsDir() {
				t.Errorf("phase %s catalog references missing skill dir %q", phase, name)
			}
		}
		if bs := PhaseBoundaryGuidance(phase); phase != PhaseShared && bs == "" {
			t.Errorf("phase %s missing boundary guidance", phase)
		}
	}
	if md := PhaseKBMarkdown(PhaseRecon); !strings.Contains(md, "phase-recon-kb") || !strings.Contains(md, "port-scan") {
		t.Errorf("recon KB markdown incomplete: %s", md)
	}
	if shared := PhaseSharedSkillsFor(PhaseCleanup); len(shared) == 0 {
		t.Error("cleanup shared skills empty")
	}
}
