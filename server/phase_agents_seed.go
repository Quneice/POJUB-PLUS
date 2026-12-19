package server

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/chu0119/pojun/agent"
)

// 六阶段阶段智能体的播种（轻量版）：6 个内置 agent 由 db.Open 的 builtinAgents
// 自动插入，提示词由 seedPrompts 按 BuiltinPromptSeeds 播种；本文件负责工具绑定、
// 技能可见性（仅阶段 agent，existing agents 不动）、阶段知识库索引、预算与
// approve_cleanup 工具。所有播种遵循「一次/幂等 + 用户后续修改不被复活」。
//
// 六阶段与经典流程并存：只有 flow_mode=phase 的任务才使用 phase 路由/硬闸门；
// 默认 classic 任务行为零变化。平台级开关 phase_agents_enabled（默认 true）可整体
// 关闭阶段调度；phase_preconditions_enabled（默认 true）可关闭硬闸门。

const (
	settingPhaseAgentsEnabled        = "phase_agents_enabled"
	settingPhaseAgentsStrict         = "phase_agents_strict"
	settingPhasePreconditionsEnabled = "phase_preconditions_enabled"
)

var phaseAgentDefaultMaxTurns = map[string]int{
	"recon":     100,
	"vuln_test": 80,
	"exploit":   100,
	"privesc":   80,
	"lateral":   100,
	"cleanup":   40,
}

func (s *Server) seedPhaseAgents() error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	if err := s.seedPhaseAgentToolBindings(); err != nil {
		return err
	}
	if err := s.seedPhaseAgentBudgets(); err != nil {
		return err
	}
	if err := s.seedCleanupApprovalTool(); err != nil {
		return err
	}
	if err := s.seedPhaseKnowledgeBases(); err != nil {
		return err
	}
	if err := s.seedPhaseAgentSkills(); err != nil {
		return err
	}
	if err := s.seedPhaseAgentMCPVisibility(); err != nil {
		return err
	}
	return nil
}

func filterNameList(all []string, allow ...string) []string {
	set := make(map[string]bool, len(allow))
	for _, a := range allow {
		set[a] = true
	}
	var out []string
	for _, n := range all {
		if set[n] {
			out = append(out, n)
		}
	}
	return out
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// seedPhaseAgentToolBindings backfills tools.agents bindings for the six phase
// agents: built-in whitelist from agent.PhaseToolNames plus phase-appropriate
// host tools (foothold/tunnel/stowaway/cmd_upload/nday). One-shot flag; newly
// created DBs already get the built-in bindings from BuiltinToolSeeds.
func (s *Server) seedPhaseAgentToolBindings() error {
	const flag = "phase_agents_tool_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return nil
	}
	hostByPhase := map[string][]string{}
	addHost := func(phase string, names ...string) {
		hostByPhase[phase] = append(hostByPhase[phase], names...)
	}
	foothold := footholdToolNames()
	tunnel := tunnelToolNames()
	stowaway := make([]string, 0, 6)
	for _, t := range s.stowawayHostTools() {
		stowaway = append(stowaway, t.Name())
	}
	cmdUpload := make([]string, 0, 1)
	for _, t := range s.cmdUploadHostTools() {
		cmdUpload = append(cmdUpload, t.Name())
	}
	nday := make([]string, 0, 5)
	for _, t := range s.ndayHostTools() {
		nday = append(nday, t.Name())
	}

	addHost("recon", cmdUpload...)
	addHost("recon", nday...)

	addHost("vuln_test", foothold...)
	addHost("vuln_test", cmdUpload...)
	addHost("vuln_test", nday...)

	addHost("exploit", foothold...)
	addHost("exploit", tunnel...)
	addHost("exploit", stowaway...)
	addHost("exploit", cmdUpload...)
	addHost("exploit", nday...)

	addHost("privesc", foothold...)
	addHost("privesc", tunnel...)
	addHost("privesc", stowaway...)
	addHost("privesc", cmdUpload...)

	addHost("lateral", foothold...)
	addHost("lateral", tunnel...)
	addHost("lateral", stowaway...)
	addHost("lateral", cmdUpload...)

	addHost("cleanup", filterNameList(foothold, "list_sessions", "delete_session", "session_exec", "session_read", "session_write", "session_recon", "update_session")...)
	addHost("cleanup", filterNameList(tunnel, "tunnel_list", "tunnel_teardown", "reverse_proxy_list", "reverse_proxy_teardown")...)
	addHost("cleanup", filterNameList(stowaway, "stowaway_status", "stowaway_teardown", "stowaway_node")...)

	for _, phase := range agent.PhaseAgentKeys {
		a, err := s.m.pg.GetAgentByKey(phase)
		if err != nil {
			return err
		}
		if a == nil {
			continue
		}
		keys := append(append([]string(nil), agent.PhaseToolNames(phase)...), hostByPhase[phase]...)
		keys = dedupeStrings(keys)
		if err := s.m.pg.AddAgentToToolBinding(phase, keys); err != nil {
			return fmt.Errorf("phase %s tool bindings: %w", phase, err)
		}
	}
	return s.m.pg.SetSetting(flag, "true")
}

// seedPhaseAgentBudgets sets one-shot max_turns defaults for phase agents whose
// max_turns is still 0 (explicit user values are preserved).
func (s *Server) seedPhaseAgentBudgets() error {
	const flag = "phase_agent_budgets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return nil
	}
	for phase, limit := range phaseAgentDefaultMaxTurns {
		if limit <= 0 {
			continue
		}
		if _, err := s.m.pg.Exec(`UPDATE agents SET max_turns=$1 WHERE key=$2 AND max_turns=0`, limit, phase); err != nil {
			return err
		}
	}
	return s.m.pg.SetSetting(flag, "true")
}

// seedCleanupApprovalTool seeds approve_cleanup (host tool) and binds it to the
// human-facing mainagent only.
func (s *Server) seedCleanupApprovalTool() error {
	const flag = "phase_cleanup_approval_tool_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return nil
	}
	tool := s.toolApproveCleanup()
	schema, _ := json.Marshal(tool.InputSchema())
	if err := s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, json.RawMessage(`["mainagent"]`)); err != nil {
		return err
	}
	if err := s.m.pg.AddAgentToToolBinding("mainagent", []string{tool.Name()}); err != nil {
		return err
	}
	return s.m.pg.SetSetting(flag, "true")
}

// seedPhaseKnowledgeBases writes one generated index skill per phase when the
// file is missing (user edits are never overwritten; a deleted generated KB is
// repaired on startup).
func (s *Server) seedPhaseKnowledgeBases() error {
	if strings.TrimSpace(s.skillDir) == "" {
		return nil
	}
	for _, phase := range agent.PhaseOrder {
		kb := agent.PhaseKBName(phase)
		if kb == "" {
			continue
		}
		path := filepath.Join(s.skillDir, kb, "SKILL.md")
		if _, err := os.Stat(path); err == nil {
			continue
		}
		md := agent.PhaseKBMarkdown(phase)
		if md == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			log.Printf("[phase] 创建阶段知识库目录失败 %s: %v", kb, err)
			continue
		}
		if err := os.WriteFile(path, []byte(md), 0o644); err != nil {
			log.Printf("[phase] 写入阶段知识库失败 %s: %v", kb, err)
		}
	}
	return nil
}

// seedPhaseAgentSkills grants each phase agent its curated skill bucket
// (insert-if-absent so user toggle-off survives) plus shared skills minus
// per-phase exclusions, and grants planner-orchestration to planner. Existing
// classic agents (worker/pentest/auto/mainagent) are NOT given the hack-skills
// library here; they only receive the general CTF entry skills via seedCtfSkills.
func (s *Server) seedPhaseAgentSkills() error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	exists := func(name string) bool {
		if strings.TrimSpace(s.skillDir) == "" {
			return true
		}
		info, err := os.Stat(filepath.Join(s.skillDir, name))
		return err == nil && info.IsDir()
	}
	grant := func(phase string, names []string) error {
		a, err := s.m.pg.GetAgentByKey(phase)
		if err != nil || a == nil {
			return err
		}
		for _, skill := range names {
			if !exists(skill) {
				continue
			}
			if err := s.m.pg.SeedAgentSkillVisibilityIfAbsent(a.ID, skill); err != nil {
				return fmt.Errorf("phase %s skill %s: %w", phase, skill, err)
			}
		}
		return nil
	}
	for phase, skills := range agent.PhaseSkillCatalog {
		if phase == agent.PhaseShared {
			continue
		}
		if err := grant(phase, skills); err != nil {
			return err
		}
	}
	for _, phase := range agent.PhaseAgentKeys {
		if err := grant(phase, agent.PhaseSharedSkillsFor(phase)); err != nil {
			return err
		}
	}
	// Planner-only orchestration skill (not an intent phase bucket): mirrors
	// CTF-PENTEST's planner visibility. Insert-if-absent; classic planner keeps
	// its own built-in Pojun skills untouched.
	if planner, err := s.m.pg.GetAgentByKey("planner"); err != nil {
		return err
	} else if planner != nil {
		for _, skill := range agent.PlannerSkills {
			if !exists(skill) {
				continue
			}
			if err := s.m.pg.SeedAgentSkillVisibilityIfAbsent(planner.ID, skill); err != nil {
				return fmt.Errorf("planner skill %s: %w", skill, err)
			}
		}
	}
	return nil
}

// seedPhaseAgentMCPVisibility makes the local Pentest Tools MCP sidecar visible
// to the five offensive/analysis phase agents (cleanup does not need pentest
// tools). One-shot flag so a later user toggle-off sticks.
func (s *Server) seedPhaseAgentMCPVisibility() error {
	const flag = "phase_agents_mcp_visibility_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return nil
	}
	var mcpID int64
	if err := s.m.pg.QueryRow(`SELECT id FROM mcp_servers WHERE name=$1 LIMIT 1`, pentestToolsMCPName).Scan(&mcpID); err != nil || mcpID <= 0 {
		return nil // Pentest Tools MCP row not registered yet; retry on next startup
	}
	for _, phase := range []string{agent.PhaseRecon, agent.PhaseVulnTest, agent.PhaseExploit, agent.PhasePrivesc, agent.PhaseLateral} {
		a, err := s.m.pg.GetAgentByKey(phase)
		if err != nil {
			return err
		}
		if a == nil {
			continue
		}
		if _, err := s.m.pg.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, enabled)
VALUES ($1, 'mcp', $2, true)
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO NOTHING`, a.ID, mcpID); err != nil {
			return err
		}
	}
	return s.m.pg.SetSetting(flag, "true")
}
