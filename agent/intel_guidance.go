package agent

import (
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// assetIntelGuidance is a code-owned prompt tail injected whenever the intel
// center / credential center tools are visible (11/12). Per-agent prompts are
// user-editable and may be stale, so this block teaches the current workflow:
// record findings structurally (not just in prose), let credentials flow into
// the vault-backed credential center, and respect lockout/cooldown policies.
func assetIntelGuidance(tools []actool.CoreTool) string {
	hasIntel, hasListIntel, hasCredential, hasUsage := false, false, false, false
	for _, tool := range tools {
		switch tool.Name() {
		case "record_asset_intel":
			hasIntel = true
		case "list_asset_intel":
			hasListIntel = true
		case "record_asset_credential":
			hasCredential = true
		case "record_credential_usage":
			hasUsage = true
		}
	}
	if !hasIntel && !hasCredential {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n<asset-intel-guidance>\n")
	b.WriteString("**情报中心 / 凭据中心收集（必须执行）**：本任务过程中只要发现可复用凭据或敏感信息，必须在继续/结束前调用工具写入统一情报中心，不能只在回复文字、record_fact 或 report_finding 里提一句，也不要留给后续阶段：\n")
	b.WriteString("- 凭据/口令/密钥：后台或 SSH/DB 账号密码、弱口令、默认口令、Shiro 默认密钥、Cookie/Session/Token、API Key、云 AK/SK、私钥、数据库连接串等，均属于凭据情报。\n")
	if hasCredential {
		b.WriteString("- 可复用凭据优先调用 `record_asset_credential` 登记凭据中心（系统会自动同步到情报中心 `credential` 分类并做值脱敏）：凭据类型填 password/hash/token/key/cookie/totp/oauth/session 等，`secret_value` 填真实值（加密存 vault，列表/接口只回掩码，不会回显明文），`account`/`domain`/`target_asset_id`/`notes` 写清归属与来源；有 `expires_at` 或 JWT 过期时间时填/由系统推断；TOTP 密钥或 OAuth refresh_token/token_url/client_id/client_secret 放 `secret_extra`（其中敏感字段同样加密存 vault）。\n")
	}
	if hasUsage {
		b.WriteString("- 记录凭据使用结果用 `record_credential_usage` 如实填写 success/failure/locked/captcha/mfa_required/expired/blocked；系统按凭据策略对目标做锁定/冷却，返回冷却错误（含 cooldown_until）时禁止继续高频重试该目标，先换策略或等冷却结束。自动发现候选目标只匹配资产/域名/公司并生成 candidate，不会自动登录。\n")
	}
	if hasIntel {
		b.WriteString("- 调用 `record_asset_intel` 写入情报中心：intel_type 按类型选择（凭据/弱口令/默认口令用 credential，API Key 用 api_key，云凭据用 cloud_key，连接串用 db_uri，手机号/邮箱/身份证/银行卡/人员/公司用对应类型，用户数据或 SQL dump 用 user_record 并只留少量样例与 JSON 摘要）。**intel_type=credential 会自动同步写入凭据中心（asset_credentials）**，情报值入库后会脱敏为掩码，明文只在 vault 凭据中心；如需让 AI/用户显式提取请描述账号/域名/来源，不要依赖情报值回显真实密码。\n")
		b.WriteString("- `title` 禁止包含密码、Token 等秘密原文；`value` 放实际值；credential 类建议在 `attributes` 填 account/username、domain/host、credential_type 及有效期/TOTP/OAuth 字段；`source`/`source_url` 写清来源（命令/请求/响应/文件位置），`related_asset_id` 关联目标资产；`task_id` 省略由系统绑定当前任务。\n")
	}
	if hasListIntel {
		b.WriteString("- 写回前可先调用 `list_asset_intel` 查看本任务/公司已有情报，复用已有结果、避免重复记录。\n")
	}
	b.WriteString("- 只记录真实观察到的值，不要编造；若没有任何凭据/敏感信息则无需调用。\n")
	b.WriteString("</asset-intel-guidance>")
	return b.String()
}
