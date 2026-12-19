package server

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/agent"
)

// toolApproveCleanup lets the human-facing main agent approve the next cleanup
// intent of a task (six-phase flow). Approval is one-shot: the engine consumes
// it atomically when the cleanup intent passes the phase gate.
func (s *Server) toolApproveCleanup() actool.CoreTool {
	return wrTool("approve_cleanup",
		"六阶段流程专用：批准本任务的下一次「痕迹清理」意图（一次性）。cleanup 阶段只能由人/主 agent 显式发起，且引擎硬闸门要求先调用本工具审批（批准后由下一次 cleanup 意图消费；false 可撤销尚未消费的审批）。清理只回收本平台/本次测试自己产生的文件、账号、服务与隧道，不碰目标日志/审计/取证数据。",
		objSchema(map[string]any{
			"approved": map[string]any{"type": "boolean", "description": "true=批准下一次清理；false=撤销审批，默认 true"},
			"reason":   strParam("审批原因/备注（可选）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库未就绪"), nil
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("approve_cleanup 需要任务上下文"), nil
			}
			var a struct {
				Approved *bool  `json:"approved"`
				Reason   string `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			approved := true
			if a.Approved != nil {
				approved = *a.Approved
			}
			if err := s.m.pg.SetTaskCleanupApproved(taskID, approved); err != nil {
				return actool.Errorf("保存清理审批失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"task_id": taskID, "cleanup_approved": approved, "reason": a.Reason,
				"notice": "一次性清理审批已保存；请由主 agent 通过 add_intent(phase=\"cleanup\", ...) 发起清理意图，引擎消费审批后才会执行。",
			})
		})
}
