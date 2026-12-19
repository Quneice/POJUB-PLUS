package server

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 六阶段阶段闸门与 worker 路由（轻量版，只对 flow_mode=phase 的任务生效）。
//
//	exploit  : 意图必须锚定 confirmed finding 或 observed fact
//	privesc  : 需要 active host_access（或前置 exploit 意图已完成）
//	lateral  : 需要 active pivot 或 active host_access
//	cleanup  : 必须由人/主 agent 显式发起（origin=human）且消费一次性人工审批 approve_cleanup
//
// 经典流程任务（flow_mode=classic）从不进入这些分支；phase_agents_enabled=false 或
// phase_preconditions_enabled=false 也可关闭路由/闸门。

// SetPhaseWorkerResolver installs the per-task phase worker resolver (wired by
// the server). Called once at startup before any task loop runs.
func (e *Engine) SetPhaseWorkerResolver(fn func(t *Task, phase string) (*agent.Worker, error)) {
	e.phaseWorkerResolve = fn
}

func phaseGateAgentsEnabled() bool {
	return agent.PhaseAgentsEnabled == nil || agent.PhaseAgentsEnabled()
}

func (e *Engine) phaseGateEnabled() bool {
	if e == nil || e.m == nil || e.m.pg == nil {
		return true
	}
	return e.m.pg.GetBool(settingPhasePreconditionsEnabled, true)
}

func (e *Engine) phaseStrictEnabled() bool {
	if e == nil || e.m == nil || e.m.pg == nil {
		return false
	}
	return e.m.pg.GetBool(settingPhaseAgentsStrict, false)
}

func taskIDOf(t *Task) int64 {
	if t == nil {
		return 0
	}
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	return id
}

// phaseOfIntent reads the optional phase label from an intent payload. Missing
// or malformed payloads mean "legacy/classic intent" (generic worker).
func phaseOfIntent(n *db.Node) string {
	if n == nil || len(n.Payload) == 0 {
		return ""
	}
	var p struct {
		Phase string `json:"phase"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return ""
	}
	return p.Phase
}

func intentAssetIDsFromPayload(n *db.Node) []int64 {
	if n == nil || len(n.Payload) == 0 {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func nodeConfidence(n *db.Node) string {
	if n == nil || len(n.Payload) == 0 {
		return ""
	}
	var p struct {
		Confidence string `json:"confidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Confidence
}

// dependsOnExploitDone reports whether a required predecessor intent is a
// completed exploit-phase intent (privesc handoff fallback).
func (e *Engine) dependsOnExploitDone(t *Task, intent *db.Node) bool {
	if t == nil || intent == nil || len(intent.Payload) == 0 {
		return false
	}
	var p struct {
		Requires []int64 `json:"requires_intents"`
		Depends  []int64 `json:"depends_on"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return false
	}
	ids := append(append([]int64(nil), p.Requires...), p.Depends...)
	for _, id := range ids {
		n, err := t.Store.GetNode(id)
		if err == nil && n != nil && n.State == "done" && phaseOfIntent(n) == agent.PhaseExploit {
			return true
		}
	}
	return false
}

// checkPhasePreconditions enforces the phase handoff contract before an intent
// runs. It returns a human-readable reason when the intent must be blocked.
func (e *Engine) checkPhasePreconditions(t *Task, intent *db.Node) error {
	if intent == nil || t == nil || !t.PhaseFlow() || !phaseGateAgentsEnabled() || !e.phaseGateEnabled() {
		return nil
	}
	phase := phaseOfIntent(intent)
	switch phase {
	case "", agent.PhaseRecon, agent.PhaseVulnTest:
		return nil
	case agent.PhaseExploit:
		parents, err := t.Store.ParentKnowledge(intent.ID)
		if err != nil {
			return fmt.Errorf("读取意图前置失败: %w", err)
		}
		for _, p := range parents {
			if p.Kind == db.KindFinding {
				return nil
			}
			if p.Kind == db.KindFact && nodeConfidence(p) == "observed" {
				return nil
			}
		}
		return fmt.Errorf("exploit 需要锚定 confirmed finding 或 observed fact（parent_ids 传 finding/fact 节点 id）；当前意图没有满足的前置")
	case agent.PhasePrivesc:
		if e.m == nil || e.m.assets == nil {
			return fmt.Errorf("privesc 需要资产存储，当前不可用")
		}
		ok, err := e.m.assets.Network().ActiveAccessExists(taskIDOf(t), intentAssetIDsFromPayload(intent))
		if err != nil {
			return fmt.Errorf("读取主机访问状态失败: %w", err)
		}
		if ok || e.dependsOnExploitDone(t, intent) {
			return nil
		}
		return fmt.Errorf("privesc 需要 active host_access（或已完成的前置 exploit 意图）")
	case agent.PhaseLateral:
		if e.m == nil || e.m.assets == nil {
			return fmt.Errorf("lateral 需要资产存储，当前不可用")
		}
		taskID := taskIDOf(t)
		pivot, err := e.m.assets.Network().ActivePivotExists(taskID)
		if err != nil {
			return fmt.Errorf("读取跳板状态失败: %w", err)
		}
		if pivot {
			return nil
		}
		access, err := e.m.assets.Network().ActiveAccessExists(taskID, nil)
		if err != nil {
			return fmt.Errorf("读取主机访问状态失败: %w", err)
		}
		if access {
			return nil
		}
		return fmt.Errorf("lateral 需要 active pivot 或 active host_access")
	case agent.PhaseCleanup:
		if intent.Origin != "human" {
			return fmt.Errorf("cleanup 只能由人/主 agent 显式发起（origin=human）")
		}
		if e.m == nil || e.m.pg == nil {
			return fmt.Errorf("cleanup 审批不可用：数据库未就绪")
		}
		ok, err := e.m.pg.ConsumeTaskCleanupApproved(taskIDOf(t))
		if err != nil {
			return fmt.Errorf("读取清理审批失败: %w", err)
		}
		if !ok {
			return fmt.Errorf("cleanup 需要一次性人工审批（主 agent 调用 approve_cleanup）")
		}
		return nil
	default:
		return fmt.Errorf("非法 phase %q（只接受 recon/vuln_test/exploit/privesc/lateral/cleanup）", phase)
	}
}

// resolveIntentWorker routes one claimed intent to its phase worker. It returns
// the worker to run, the phase label, whether the generic fallback was used, and
// an error when strict mode blocks the intent.
func (e *Engine) resolveIntentWorker(t *Task, intent *db.Node, fallback *agent.Worker) (*agent.Worker, string, bool, error) {
	if t == nil || !t.PhaseFlow() || !phaseGateAgentsEnabled() {
		return fallback, "", false, nil
	}
	phase := phaseOfIntent(intent)
	if phase == "" {
		return fallback, "", false, nil
	}
	if !agent.IsPhaseAgent(phase) {
		return nil, phase, false, fmt.Errorf("非法 phase %q", phase)
	}
	if e.phaseWorkerResolve == nil {
		if e.phaseStrictEnabled() {
			return nil, phase, false, fmt.Errorf("阶段 agent %s 不可用：resolver 未接线", phase)
		}
		return fallback, phase, true, nil
	}
	w, err := e.phaseWorkerResolve(t, phase)
	if err == nil && w != nil {
		return w, phase, false, nil
	}
	if e.phaseStrictEnabled() {
		if err == nil {
			err = fmt.Errorf("阶段 agent %s 未启用", phase)
		}
		return nil, phase, false, err
	}
	return fallback, phase, true, nil
}

// blockIntentForPhase marks a running intent blocked with a human-readable
// reason and emits an activity so the UI/planner can see why it was stopped.
func (e *Engine) blockIntentForPhase(t *Task, intent *db.Node, reason string) {
	if t == nil || intent == nil {
		return
	}
	if err := transitionIntentState(t.Store, intent.ID, "running", "blocked"); err != nil {
		// Fall back to best-effort state write if CAS lost a race.
		_ = t.Store.SetNodeState(intent.ID, "blocked")
	}
	_ = t.Store.SetIntentBlockedReason(intent.ID, reason)
	uid := intent.ID
	e.emitActivity(t, db.Activity{
		NodeID: &uid, Worker: "system", Kind: "error", IsError: true,
		Summary: fmt.Sprintf("意图 #%d 被阶段闸门阻断: %s", intent.ID, reason),
		Detail:  reason,
	})
	t.NotifyDone(intent.ID)
	e.touch(t.ID)
}
