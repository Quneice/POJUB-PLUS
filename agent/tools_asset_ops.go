package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// assetOpsArgs is the shared input shape for the read-only asset-ops tools.
type assetOpsArgs struct {
	ID           int64  `json:"id"`
	AssetID      int64  `json:"asset_id"`
	TaskID       int64  `json:"task_id"`
	CompanyID    int64  `json:"company_id"`
	AccessPathID int64  `json:"access_path_id"`
	Status       string `json:"status"`
	IntelType    string `json:"intel_type"`
	Query        string `json:"query"`
	Limit        int    `json:"limit"`
	Offset       int    `json:"offset"`
}

func (a assetOpsArgs) assetID() int64 {
	if a.ID > 0 {
		return a.ID
	}
	return a.AssetID
}

// assetOpsReadTaskID pins reads to the current task when running inside one;
// outside a task (server-level registry) an explicit task_id is honored.
func (t *ToolSet) assetOpsReadTaskID(a assetOpsArgs) int64 {
	if t.taskID > 0 {
		return t.taskID
	}
	return a.TaskID
}

// assetOpsWriteTaskID resolves the task a write belongs to. Inside a task the
// context value always wins so a model cannot write into another task.
func (t *ToolSet) assetOpsWriteTaskID(a assetOpsWriteArgs) (int64, error) {
	if t.taskID > 0 {
		return t.taskID, nil
	}
	if a.TaskID > 0 {
		return a.TaskID, nil
	}
	return 0, fmt.Errorf("需要 task_id（当前任务上下文不可用）")
}

func (t *ToolSet) assetOpsNotify() {
	if t.notify != nil {
		t.notify()
	}
}

func assetOpsJSONText(raw json.RawMessage, fallback string) string {
	if len(raw) == 0 {
		return fallback
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return fallback
		}
		return s
	}
	if strings.TrimSpace(string(raw)) == "" || string(raw) == "null" {
		return fallback
	}
	return string(raw)
}

func assetOpsJSONMap(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func assetOpsLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 200 {
		return 200
	}
	return limit
}

// ── 读工具 ──────────────────────────────────────────────────────────────────

func (t *ToolSet) listAccessPathsTool() actool.CoreTool {
	return readTool(
		"list_access_paths",
		"列出访问路径（跨域/横向），可按涉及资产、状态过滤。返回路径状态、可用性、入口/目标资产、成功/失败计数。只读本任务的路径。",
		obj(map[string]any{
			"asset_id": intp("只返回涉及该资产的路径（可选）"),
			"status":   str("状态过滤：planned|testing|available|in_use|unstable|failed|expired|closed（可选）"),
			"limit":    intp("返回条数，默认 50，上限 200（可选）"),
			"offset":   intp("分页偏移（可选）"),
		}),
		t.needNetwork("list_access_paths", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsArgs
			_ = json.Unmarshal(in, &a)
			rows, err := t.as.ListAssetOpsRows("access_paths", db.AssetOpsFilter{
				TaskID: t.assetOpsReadTaskID(a), AssetID: a.AssetID, Status: a.Status,
				Limit: assetOpsLimit(a.Limit), Offset: a.Offset,
			})
			if err != nil {
				return actool.Errorf("读取访问路径失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"access_paths": rows, "count": len(rows)})
		}),
	)
}

func (t *ToolSet) listAccessPathEventsTool() actool.CoreTool {
	return readTool(
		"list_access_path_events",
		"读取指定访问路径的状态变更历史（最新在前）。",
		obj(map[string]any{
			"access_path_id": idp("访问路径 id（必填）"),
			"limit":          intp("返回条数，默认 50，上限 200（可选）"),
		}, "access_path_id"),
		t.needNetwork("list_access_path_events", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsArgs
			_ = json.Unmarshal(in, &a)
			if a.AccessPathID <= 0 {
				return actool.Errorf("access_path_id 必填"), nil
			}
			rows, err := t.as.ListAssetOpsRows("access_path_events", db.AssetOpsFilter{
				AccessPathID: a.AccessPathID, TaskID: t.assetOpsReadTaskID(a),
				Limit: assetOpsLimit(a.Limit), Offset: a.Offset,
			})
			if err != nil {
				return actool.Errorf("读取路径历史失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"events": rows, "count": len(rows)})
		}),
	)
}

func (t *ToolSet) listAssetCredentialsTool() actool.CoreTool {
	return readTool(
		"list_asset_credentials",
		"列出凭据中心中的凭据元数据（账号、域名、类型、状态、有效期、目标数等）；密钥已加密存 vault，本工具只返回掩码 secret_hint 与 has_* 状态，不返回明文。可按公司、目标资产、状态过滤。禁止把凭据明文写入报告/对话正文。",
		obj(map[string]any{
			"company_id": intp("公司 id（可选）"),
			"asset_id":   intp("目标资产 id（可选）"),
			"status":     str("凭据状态：unknown|valid|invalid|expired|locked（可选）"),
			"limit":      intp("返回条数，默认 50，上限 200（可选）"),
			"offset":     intp("分页偏移（可选）"),
		}),
		t.needNetwork("list_asset_credentials", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsArgs
			_ = json.Unmarshal(in, &a)
			rows, err := t.as.ListAssetOpsRows("credentials", db.AssetOpsFilter{
				CompanyID: a.CompanyID, AssetID: a.AssetID, Status: a.Status,
				Limit: assetOpsLimit(a.Limit), Offset: a.Offset,
			})
			if err != nil {
				return actool.Errorf("读取凭据失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"credentials": rows, "count": len(rows)})
		}),
	)
}

func (t *ToolSet) listAssetPrivilegesTool() actool.CoreTool {
	return readTool(
		"list_asset_privileges",
		"列出已获取的权限（账号、权限级别、获取方式、状态）。可按资产、状态过滤，只读本任务。",
		obj(map[string]any{
			"asset_id": intp("资产 id（可选）"),
			"status":   str("状态过滤：active|expired|revoked 等（可选）"),
			"limit":    intp("返回条数，默认 50，上限 200（可选）"),
			"offset":   intp("分页偏移（可选）"),
		}),
		t.needNetwork("list_asset_privileges", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsArgs
			_ = json.Unmarshal(in, &a)
			rows, err := t.as.ListAssetOpsRows("privileges", db.AssetOpsFilter{
				TaskID: t.assetOpsReadTaskID(a), AssetID: a.AssetID, Status: a.Status,
				Limit: assetOpsLimit(a.Limit), Offset: a.Offset,
			})
			if err != nil {
				return actool.Errorf("读取权限失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"privileges": rows, "count": len(rows)})
		}),
	)
}

func (t *ToolSet) listAssetFootholdsTool() actool.CoreTool {
	return readTool(
		"list_asset_footholds",
		"列出权限维持据点（定时任务、反弹 shell、木马等）及其状态与清理步骤。可按资产、状态过滤，只读本任务。",
		obj(map[string]any{
			"asset_id": intp("资产 id（可选）"),
			"status":   str("状态过滤：active|removed|unknown 等（可选）"),
			"limit":    intp("返回条数，默认 50，上限 200（可选）"),
			"offset":   intp("分页偏移（可选）"),
		}),
		t.needNetwork("list_asset_footholds", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsArgs
			_ = json.Unmarshal(in, &a)
			rows, err := t.as.ListAssetOpsRows("footholds", db.AssetOpsFilter{
				TaskID: t.assetOpsReadTaskID(a), AssetID: a.AssetID, Status: a.Status,
				Limit: assetOpsLimit(a.Limit), Offset: a.Offset,
			})
			if err != nil {
				return actool.Errorf("读取据点失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"footholds": rows, "count": len(rows)})
		}),
	)
}

func (t *ToolSet) listAttackStepsTool() actool.CoreTool {
	return readTool(
		"list_attack_steps",
		"读取攻击时间线（侦察、初始访问、跨域、横向、提权、维持、清理等步骤）。可按涉及资产过滤，只读本任务。",
		obj(map[string]any{
			"asset_id": intp("只返回起点或终点涉及该资产的步骤（可选）"),
			"limit":    intp("返回条数，默认 50，上限 200（可选）"),
			"offset":   intp("分页偏移（可选）"),
		}),
		t.needNetwork("list_attack_steps", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsArgs
			_ = json.Unmarshal(in, &a)
			rows, err := t.as.ListAssetOpsRows("attack_steps", db.AssetOpsFilter{
				TaskID: t.assetOpsReadTaskID(a), AssetID: a.AssetID,
				Limit: assetOpsLimit(a.Limit), Offset: a.Offset,
			})
			if err != nil {
				return actool.Errorf("读取攻击时间线失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"steps": rows, "count": len(rows)})
		}),
	)
}

func (t *ToolSet) listAssetIntelTool() actool.CoreTool {
	return readTool(
		"list_asset_intel",
		"列出结构化情报（API Key、云凭据、手机号、邮箱、公司、SQL 注入用户数据等）。可按任务、关联资产、类型、状态、关键字过滤。",
		obj(map[string]any{
			"company_id": intp("公司 id（可选）"),
			"asset_id":   intp("关联资产 id（可选）"),
			"intel_type": map[string]any{"type": "string", "enum": db.AssetIntelTypes, "description": "按类型过滤（可选）"},
			"status":     str("状态过滤：new|suspected|confirmed|dismissed 等（可选）"),
			"query":      str("按标题/值/来源模糊搜索（可选）"),
			"limit":      intp("返回条数，默认 50，上限 200（可选）"),
			"offset":     intp("分页偏移（可选）"),
		}),
		t.needNetwork("list_asset_intel", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsArgs
			_ = json.Unmarshal(in, &a)
			typ := ""
			if a.IntelType != "" {
				typ = db.NormalizeIntelType(a.IntelType)
			}
			rows, err := t.as.ListAssetOpsRows("intel_items", db.AssetOpsFilter{
				CompanyID: a.CompanyID, TaskID: t.assetOpsReadTaskID(a), AssetID: a.AssetID,
				Status: a.Status, IntelType: typ, Query: a.Query,
				Limit: assetOpsLimit(a.Limit), Offset: a.Offset,
			})
			if err != nil {
				return actool.Errorf("读取情报失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"intel": rows, "count": len(rows)})
		}),
	)
}

// ── 写工具 ──────────────────────────────────────────────────────────────────

// assetOpsWriteArgs is the shared input shape for the asset-ops write tools.
type assetOpsWriteArgs struct {
	ID           int64 `json:"id"`
	AssetID      int64 `json:"asset_id"`
	TaskID       int64 `json:"task_id"`
	CompanyID    int64 `json:"company_id"`
	AccessPathID int64 `json:"access_path_id"`

	Status       string `json:"status"`
	Availability string `json:"availability"`
	Reason       string `json:"reason"`
	Source       string `json:"source"`
	Notes        string `json:"notes"`

	Name                  string `json:"name"`
	PathType              string `json:"path_type"`
	Direction             string `json:"direction"`
	EntryAssetID          int64  `json:"entry_asset_id"`
	EntryZoneID           int64  `json:"entry_zone_id"`
	TargetAssetID         int64  `json:"target_asset_id"`
	TargetZoneID          int64  `json:"target_zone_id"`
	SourceNetworkPosition string `json:"source_network_position"`
	TargetNetworkPosition string `json:"target_network_position"`
	FirstUsedAt           string `json:"first_used_at"`
	LastUsedAt            string `json:"last_used_at"`
	PivotID               int64  `json:"pivot_id"`

	CredentialID     int64           `json:"credential_id"`
	CredentialType   string          `json:"credential_type"`
	Account          string          `json:"account"`
	Domain           string          `json:"domain"`
	SecretValue      string          `json:"secret_value"`
	SecretExtra      json.RawMessage `json:"secret_extra"`
	ServiceAssetID   int64           `json:"service_asset_id"`
	UseMethod        string          `json:"use_method"`
	Result           string          `json:"result"`
	UsedAt           string          `json:"used_at"`
	ExpiresAt        string          `json:"expires_at"`
	LockoutThreshold int             `json:"lockout_threshold"`
	CooldownSeconds  int             `json:"cooldown_seconds"`
	MFARequired      bool            `json:"mfa_required"`
	CaptchaRequired  bool            `json:"captcha_required"`

	PrivilegeLevel          string `json:"privilege_level"`
	AccessMethod            string `json:"access_method"`
	DomainName              string `json:"domain_name"`
	TargetScope             string `json:"target_scope"`
	ObtainedViaAccessPathID int64  `json:"obtained_via_access_path_id"`

	PrivilegeID   int64           `json:"privilege_id"`
	Mechanism     string          `json:"mechanism"`
	Location      string          `json:"location"`
	PayloadRef    string          `json:"payload_ref"`
	PayloadSHA256 string          `json:"payload_sha256"`
	Details       json.RawMessage `json:"details"`
	InstalledAt   string          `json:"installed_at"`
	LastCheckinAt string          `json:"last_checkin_at"`
	CleanupSteps  string          `json:"cleanup_steps"`

	StepNo        int             `json:"step_no"`
	StepType      string          `json:"step_type"`
	Title         string          `json:"title"`
	Description   string          `json:"description"`
	OccurredAt    string          `json:"occurred_at"`
	Evidence      json.RawMessage `json:"evidence"`
	FootholdID    int64           `json:"foothold_id"`
	SourceAssetID int64           `json:"source_asset_id"`

	IntelType      string          `json:"intel_type"`
	Value          string          `json:"value"`
	SourceURL      string          `json:"source_url"`
	Confidence     float64         `json:"confidence"`
	Sensitivity    string          `json:"sensitivity"`
	RelatedAssetID int64           `json:"related_asset_id"`
	CollectedAt    string          `json:"collected_at"`
	Attributes     json.RawMessage `json:"attributes"`
}

func (a assetOpsWriteArgs) assetID() int64 {
	if a.AssetID > 0 {
		return a.AssetID
	}
	return a.ID
}

func (t *ToolSet) recordAccessPathTool() actool.CoreTool {
	return writeTool(
		"record_access_path",
		"登记一条跨域/横向访问路径（VPN、暴露服务、webshell、隧道、代理、凭据复用等）。同一任务+名称+类型+方向或同一 pivot 会合并。引用的资产必须属于本任务自有授权范围。",
		obj(map[string]any{
			"name":                    str("路径名称（必填）"),
			"path_type":               str("vpn|exposed_service|web_shell|reverse_shell|tunnel|proxy|credential_reuse|phishing|supply_chain|physical|other"),
			"direction":               str("external_to_internal|internal_to_internal|internal_to_external|other"),
			"entry_asset_id":          idp("入口资产 id（可选）"),
			"entry_zone_id":           idp("入口网络域 id（可选）"),
			"target_asset_id":         idp("目标资产 id（可选）"),
			"target_zone_id":          idp("目标网络域 id（可选）"),
			"source_network_position": str("入口网络位置（可选）"),
			"target_network_position": str("目标网络位置（可选）"),
			"status":                  str("planned|testing|available|in_use|unstable|failed|expired|closed"),
			"availability":            str("available|unavailable|unknown"),
			"credential_id":           idp("使用的凭据 id（可选）"),
			"pivot_id":                idp("关联跳板 id（可选）"),
			"first_used_at":           str("首次使用时间（可选，RFC3339）"),
			"last_used_at":            str("最近使用时间（可选，RFC3339）"),
			"notes":                   str("备注（可选）"),
		}, "name"),
		t.needNetwork("record_access_path", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsWriteArgs
			_ = json.Unmarshal(in, &a)
			taskID, err := t.assetOpsWriteTaskID(a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Name) == "" {
				return actool.Errorf("name 必填"), nil
			}
			if msg := t.networkScopeGuard(a.EntryAssetID, a.TargetAssetID); msg != "" {
				return actool.Errorf(msg), nil
			}
			id, err := t.as.UpsertAssetAccessPath(db.AssetAccessPathInput{
				TaskID: taskID, Name: a.Name, PathType: a.PathType, Direction: a.Direction,
				EntryAssetID: a.EntryAssetID, EntryZoneID: a.EntryZoneID,
				TargetAssetID: a.TargetAssetID, TargetZoneID: a.TargetZoneID,
				SourceNetworkPosition: a.SourceNetworkPosition, TargetNetworkPosition: a.TargetNetworkPosition,
				Status: a.Status, Availability: a.Availability, CredentialID: a.CredentialID,
				PivotID: a.PivotID, FirstUsedAt: a.FirstUsedAt, LastUsedAt: a.LastUsedAt,
				Notes: a.Notes,
			})
			if err != nil {
				return actool.Errorf("写回访问路径失败: " + err.Error()), nil
			}
			t.assetOpsNotify()
			return jsonResult(map[string]any{"ok": true, "id": id})
		}),
	)
}

func (t *ToolSet) updateAccessPathStatusTool() actool.CoreTool {
	return writeTool(
		"update_access_path_status",
		"更新访问路径的状态/可用性并写一条状态变更事件（成功/失败计数自动维护）。只能更新本任务的访问路径。",
		obj(map[string]any{
			"access_path_id": idp("访问路径 id（必填）"),
			"status":         str("planned|testing|available|in_use|unstable|failed|expired|closed"),
			"availability":   str("available|unavailable|unknown"),
			"reason":         str("失败/不稳定原因（可选）"),
			"source":         str("来源，如 agent/probe/manual（可选）"),
		}, "access_path_id"),
		t.needNetwork("update_access_path_status", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsWriteArgs
			_ = json.Unmarshal(in, &a)
			if a.AccessPathID <= 0 {
				return actool.Errorf("access_path_id 必填"), nil
			}
			taskID, err := t.assetOpsWriteTaskID(a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.as.UpdateAssetAccessPathStatus(taskID, a.AccessPathID, a.Status, a.Availability, a.Reason, a.Source); err != nil {
				return actool.Errorf("更新访问路径状态失败: " + err.Error()), nil
			}
			t.assetOpsNotify()
			return jsonResult(map[string]any{"ok": true, "id": a.AccessPathID})
		}),
	)
}

func (t *ToolSet) recordAssetCredentialTool() actool.CoreTool {
	return writeTool(
		"record_asset_credential",
		"登记一条可复用凭据到凭据中心（供后续授权测试复用）。secret_value 与 secret_extra 中的敏感字段（totp_secret/refresh_token/client_secret）加密存入 vault，接口/列表只返回掩码，不回显明文；自动同步到情报中心 credential 分类（值脱敏）。按账号+域名+密钥指纹去重；TOTP 密钥、OAuth refresh_token/token_url 等放 secret_extra。目标资产必须属于本任务自有授权范围。",
		obj(map[string]any{
			"company_id":        intp("公司 id（可选）"),
			"credential_type":   str("password|hash|token|key|cookie|totp|oauth|session 等"),
			"account":           str("账号（可选，令牌类可为空）"),
			"domain":            str("适用域名/IP（可选）"),
			"secret_value":      str("真实密钥/密码/令牌（必填，加密存 vault）"),
			"secret_extra":      map[string]any{"type": "object", "description": "附加字段：totp_secret / refresh_token / token_url / client_id / client_secret 等（可选；敏感字段加密存 vault）"},
			"target_asset_id":   idp("目标资产 id（可选）"),
			"source":            str("来源，如 agent/manual（可选）"),
			"status":            str("unknown|valid|invalid|expired|locked（可选）"),
			"expires_at":        str("过期时间（可选，RFC3339 或 YYYY-MM-DD；JWT 自动推断）"),
			"lockout_threshold": intp("连续失败几次后锁定目标（可选，默认 3）"),
			"cooldown_seconds":  intp("锁定/验证码后的冷却秒数（可选，默认 900）"),
			"mfa_required":      map[string]any{"type": "boolean", "description": "是否需要 MFA/动态码（可选）"},
			"captcha_required":  map[string]any{"type": "boolean", "description": "是否触发验证码（可选）"},
			"notes":             str("备注（可选）"),
		}, "secret_value"),
		t.needNetwork("record_asset_credential", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsWriteArgs
			_ = json.Unmarshal(in, &a)
			taskID, err := t.assetOpsWriteTaskID(a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.SecretValue) == "" {
				return actool.Errorf("secret_value 必填"), nil
			}
			if msg := t.networkScopeGuard(a.TargetAssetID); msg != "" {
				return actool.Errorf(msg), nil
			}
			id, err := t.as.UpsertAssetCredential(db.AssetCredentialInput{
				CompanyID: a.CompanyID, FirstTaskID: taskID, CredentialType: a.CredentialType,
				Account: a.Account, Domain: a.Domain, SecretValue: a.SecretValue,
				SecretExtra:   assetOpsJSONText(a.SecretExtra, "{}"),
				TargetAssetID: a.TargetAssetID, Source: a.Source, Status: a.Status, Notes: a.Notes,
				ExpiresAt: a.ExpiresAt, LockoutThreshold: a.LockoutThreshold,
				CooldownSeconds: a.CooldownSeconds, MFARequired: a.MFARequired, CaptchaRequired: a.CaptchaRequired,
			})
			if err != nil {
				return actool.Errorf("写回凭据失败: " + err.Error()), nil
			}
			t.assetOpsNotify()
			return jsonResult(map[string]any{"ok": true, "id": id})
		}),
	)
}

func (t *ToolSet) recordCredentialUsageTool() actool.CoreTool {
	return writeTool(
		"record_credential_usage",
		"记录一次凭据使用（登录/复用）及其结果，用于评估凭据有效性与横向能力。系统按凭据/目标的锁定阈值与冷却策略更新状态并阻止冷却期内的高频重试；遇到 locked/captcha/mfa_required 必须如实上报，禁止继续爆破。",
		obj(map[string]any{
			"credential_id":    idp("凭据 id（必填）"),
			"asset_id":         idp("使用凭据的资产 id（可选）"),
			"service_asset_id": idp("具体服务资产 id（可选）"),
			"use_method":       str("使用方式：login/web_login/ssh/rdp/token_replay 等（可选）"),
			"result":           str("结果：success/failure/unknown/locked/captcha/mfa_required/expired/blocked（可选）"),
			"used_at":          str("使用时间（可选，RFC3339）"),
			"notes":            str("备注（可选）"),
		}, "credential_id"),
		t.needNetwork("record_credential_usage", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsWriteArgs
			_ = json.Unmarshal(in, &a)
			if a.CredentialID <= 0 {
				return actool.Errorf("credential_id 必填"), nil
			}
			taskID, err := t.assetOpsWriteTaskID(a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if msg := t.networkScopeGuard(a.AssetID, a.ServiceAssetID); msg != "" {
				return actool.Errorf(msg), nil
			}
			res, err := t.as.RecordAssetCredentialUsage(db.AssetCredentialUsageInput{
				CompanyID: a.CompanyID, TaskID: taskID, CredentialID: a.CredentialID,
				AssetID: a.AssetID, ServiceAssetID: a.ServiceAssetID,
				UseMethod: a.UseMethod, Result: a.Result, UsedAt: a.UsedAt, Notes: a.Notes,
			})
			if err != nil {
				var cool *db.CredentialCooldownTargetError
				if errors.As(err, &cool) {
					return jsonResult(map[string]any{
						"ok": false, "cooldown": true, "target_id": cool.TargetID,
						"status": cool.Status, "cooldown_until": cool.Until, "error": cool.Message,
					})
				}
				return actool.Errorf("记录凭据使用失败: " + err.Error()), nil
			}
			t.assetOpsNotify()
			return jsonResult(map[string]any{"ok": true, "result": res})
		}),
	)
}

func (t *ToolSet) upsertAssetPrivilegeTool() actool.CoreTool {
	return writeTool(
		"upsert_asset_privilege",
		"登记/更新已获取的权限（账号、权限级别、获取方式、证据）。同一任务+资产+账号+级别会合并。引用的资产必须属于本任务自有授权范围。",
		obj(map[string]any{
			"asset_id":                    idp("资产 id（可选，域权限可只填 domain_name）"),
			"credential_id":               idp("关联凭据 id（可选）"),
			"target_scope":                str("host|domain|network（可选）"),
			"domain_name":                 str("域名称（可选）"),
			"account":                     str("账号（必填）"),
			"privilege_level":             str("user|admin|root|system 等（必填）"),
			"access_method":               str("获取方式，如 ssh/web/rce（可选）"),
			"obtained_via_access_path_id": idp("通过哪条访问路径获取（可选）"),
			"status":                      str("active|expired|revoked（可选）"),
			"notes":                       str("备注（可选）"),
		}, "account", "privilege_level"),
		t.needNetwork("upsert_asset_privilege", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsWriteArgs
			_ = json.Unmarshal(in, &a)
			taskID, err := t.assetOpsWriteTaskID(a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Account) == "" || strings.TrimSpace(a.PrivilegeLevel) == "" {
				return actool.Errorf("account、privilege_level 必填"), nil
			}
			if msg := t.networkScopeGuard(a.AssetID); msg != "" {
				return actool.Errorf(msg), nil
			}
			id, err := t.as.UpsertAssetPrivilege(db.AssetPrivilegeInput{
				TaskID: taskID, CredentialID: a.CredentialID, AssetID: a.AssetID,
				TargetScope: a.TargetScope, DomainName: a.DomainName, Account: a.Account,
				PrivilegeLevel: a.PrivilegeLevel, AccessMethod: a.AccessMethod,
				ObtainedViaAccessPathID: a.ObtainedViaAccessPathID, Status: a.Status, Notes: a.Notes,
			})
			if err != nil {
				return actool.Errorf("写回权限失败: " + err.Error()), nil
			}
			t.assetOpsNotify()
			return jsonResult(map[string]any{"ok": true, "id": id})
		}),
	)
}

func (t *ToolSet) upsertAssetFootholdTool() actool.CoreTool {
	return writeTool(
		"upsert_asset_foothold",
		"登记/更新权限维持据点（定时任务、反弹 shell、木马、服务等）及其状态与清理步骤。引用的资产必须属于本任务自有授权范围。",
		obj(map[string]any{
			"asset_id":        idp("资产 id（可选）"),
			"privilege_id":    idp("关联权限 id（可选）"),
			"mechanism":       str("cron|systemd|webshell|reverse_shell|trojan|service|other"),
			"name":            str("据点名称（可选）"),
			"location":        str("路径/注册表/服务名（可选）"),
			"payload_ref":     str("载荷引用（可选）"),
			"payload_sha256":  str("载荷哈希（可选）"),
			"details":         map[string]any{"type": "object", "description": "附加详情（可选）"},
			"status":          str("active|removed|unknown（可选）"),
			"installed_at":    str("安装时间（可选，RFC3339）"),
			"last_checkin_at": str("最近回连时间（可选，RFC3339）"),
			"cleanup_steps":   str("清理步骤（可选）"),
			"notes":           str("备注（可选）"),
		}, "mechanism"),
		t.needNetwork("upsert_asset_foothold", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsWriteArgs
			_ = json.Unmarshal(in, &a)
			taskID, err := t.assetOpsWriteTaskID(a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if msg := t.networkScopeGuard(a.AssetID); msg != "" {
				return actool.Errorf(msg), nil
			}
			id, err := t.as.UpsertAssetFoothold(db.AssetFootholdInput{
				TaskID: taskID, PrivilegeID: a.PrivilegeID, AssetID: a.AssetID,
				Mechanism: a.Mechanism, Name: a.Name, Location: a.Location,
				PayloadRef: a.PayloadRef, PayloadSHA256: a.PayloadSHA256,
				Details: assetOpsJSONText(a.Details, "{}"), Status: a.Status,
				InstalledAt: a.InstalledAt, LastCheckinAt: a.LastCheckinAt,
				CleanupSteps: a.CleanupSteps, Notes: a.Notes,
			})
			if err != nil {
				return actool.Errorf("写回据点失败: " + err.Error()), nil
			}
			t.assetOpsNotify()
			return jsonResult(map[string]any{"ok": true, "id": id})
		}),
	)
}

func (t *ToolSet) recordAttackStepTool() actool.CoreTool {
	return writeTool(
		"record_attack_step",
		"追加一条攻击时间线步骤（侦察、初始访问、跨域、横向、提权、维持、清理）。引用的资产必须属于本任务自有授权范围。",
		obj(map[string]any{
			"step_no":         intp("步骤序号（可选）"),
			"step_type":       map[string]any{"type": "string", "enum": []string{"recon", "initial_access", "cross_domain", "lateral_move", "privilege_escalation", "persistence", "collection", "cleanup", "other"}, "description": "步骤类型（可选，默认 other）"},
			"title":           str("步骤标题（必填）"),
			"description":     str("步骤描述（可选）"),
			"source_asset_id": idp("起点资产 id（可选）"),
			"target_asset_id": idp("目标资产 id（可选）"),
			"access_path_id":  idp("关联访问路径 id（可选）"),
			"credential_id":   idp("关联凭据 id（可选）"),
			"privilege_id":    idp("关联权限 id（可选）"),
			"foothold_id":     idp("关联据点 id（可选）"),
			"occurred_at":     str("发生时间（可选，RFC3339，默认当前时间）"),
			"evidence":        map[string]any{"type": "object", "description": "证据（可选）"},
		}, "title"),
		t.needNetwork("record_attack_step", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsWriteArgs
			_ = json.Unmarshal(in, &a)
			taskID, err := t.assetOpsWriteTaskID(a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Title) == "" {
				return actool.Errorf("title 必填"), nil
			}
			if msg := t.networkScopeGuard(a.SourceAssetID, a.TargetAssetID); msg != "" {
				return actool.Errorf(msg), nil
			}
			id, err := t.as.RecordAssetAttackStep(db.AssetAttackStepInput{
				TaskID: taskID, StepNo: a.StepNo, StepType: a.StepType, Title: a.Title,
				Description: a.Description, SourceAssetID: a.SourceAssetID,
				TargetAssetID: a.TargetAssetID, AccessPathID: a.AccessPathID,
				CredentialID: a.CredentialID, PrivilegeID: a.PrivilegeID,
				FootholdID: a.FootholdID, OccurredAt: a.OccurredAt,
				Evidence: assetOpsJSONText(a.Evidence, "{}"),
			})
			if err != nil {
				return actool.Errorf("写回攻击时间线失败: " + err.Error()), nil
			}
			t.assetOpsNotify()
			return jsonResult(map[string]any{"ok": true, "id": id})
		}),
	)
}

func (t *ToolSet) recordAssetIntelTool() actool.CoreTool {
	return writeTool(
		"record_asset_intel",
		"记录一条结构化情报（API Key、云凭据、手机号、邮箱、公司、SQL 注入用户数据、可复用凭据等），可关联资产。重复值自动去重。intel_type=credential 时会自动同步写入凭据库；标题禁止包含密钥/密码原文。",
		obj(map[string]any{
			"company_id": intp("公司 id（可选）"),
			"intel_type": map[string]any{
				"type":        "string",
				"enum":        db.AssetIntelTypes,
				"description": "分类。SQL 注入等拿到的用户数据用 user_record，value 存 JSON；可复用凭据（密码/哈希/Token/Cookie/Session/弱口令）用 credential。",
			},
			"title":            str("情报标题（必填，禁止包含密钥/密码原文）"),
			"value":            str("情报值（必填；credential 填实际密码/Token/Cookie 或结构化 JSON）"),
			"attributes":       map[string]any{"type": "object", "description": "结构化属性（可选）。intel_type=credential 时建议填 account/username、domain/host、credential_type(password/hash/token/key/cookie/session/totp/oauth)、expires_at、cooldown_seconds 等；系统会自动写入凭据库。"},
			"source":           str("来源（可选）"),
			"source_url":       str("来源链接（可选）"),
			"confidence":       map[string]any{"type": "number", "description": "置信度 0-1（可选，默认 1）"},
			"sensitivity":      str("low|medium|high（可选）"),
			"related_asset_id": idp("关联资产 id（可选）"),
			"status":           str("new|suspected|confirmed|dismissed（可选）"),
			"collected_at":     str("采集时间（可选，RFC3339）"),
		}, "title", "value"),
		t.needNetwork("record_asset_intel", func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a assetOpsWriteArgs
			_ = json.Unmarshal(in, &a)
			taskID, err := t.assetOpsWriteTaskID(a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Value) == "" {
				return actool.Errorf("title、value 必填"), nil
			}
			if msg := t.networkScopeGuard(a.RelatedAssetID); msg != "" {
				return actool.Errorf(msg), nil
			}
			id, credID, err := t.as.RecordAssetIntelItemWithCredential(db.AssetIntelItemInput{
				CompanyID: a.CompanyID, TaskID: taskID, IntelType: a.IntelType,
				Title: a.Title, Value: a.Value, Attributes: assetOpsJSONText(a.Attributes, "{}"),
				Source: a.Source, SourceURL: a.SourceURL, Confidence: a.Confidence,
				Sensitivity: a.Sensitivity, RelatedAssetID: a.RelatedAssetID,
				Status: a.Status, CollectedAt: a.CollectedAt,
			})
			if err != nil {
				return actool.Errorf("写回情报失败: " + err.Error()), nil
			}
			t.assetOpsNotify()
			out := map[string]any{"ok": true, "id": id}
			if credID > 0 {
				out["credential_id"] = credID
			}
			return jsonResult(out)
		}),
	)
}
