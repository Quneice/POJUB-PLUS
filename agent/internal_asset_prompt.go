package agent

// internalAssetRegistrationBlock is appended by code to every agent that can
// discover internal targets, so a DB-edited prompt cannot drop the rule. It
// standardizes the flow: reuse/create segment & pivot first, then register the
// asset with segment_id/via_pivot_id (or at least network_position=internal).
const internalAssetRegistrationBlock = `

【内网资产登记规约（硬约束，优先于上面的提示词正文）】
- 发现内网目标——私网 IP/CIDR、经跳板或隧道可达的主机/端口、SSRF/命令回显/路由表里看到的内网服务——必须作为资产登记，不能只写进 fact、报告或对话。
- 先用 list_network_map 复用已有安全域/跳板 id；新网段用 register_network_segment(cidr, label, layer="internal", evidence)；新隧道/代理用 register_pivot(target_cidr/target_segment_id, ...)，并必须带 entry_asset_id=被攻陷的入口资产 id——攻击路径图会把目标内网挂在该入口资产下面；不填则内网无法与入口建立可见联系。
- insert_assets 登记内网资产时必须带 segment_id（所属安全域）；经跳板/隧道发现的再带 via_pivot_id。没有分段信息时至少带 network_position="internal"；否则资产页的「内网」筛选和攻击路径图看不到它。
- 内网资产同样要登记 service/endpoint 的 ip/url/port/指纹，不要只登记一个 IP。
- 拿到立足点/权限/据点/访问路径/攻击步骤时，用 upsert_host_access、upsert_asset_privilege、upsert_asset_foothold、record_access_path、record_attack_step、record_asset_intel 登记，供攻击路径图与报告「攻击时间线」使用。
- 外网资产用 network_position="external" 或省略。`

// internalAssetAgent says which agents can discover internal targets and must
// therefore carry the registration rule.
func internalAssetAgent(agentKey string) bool {
	switch agentKey {
	case "worker", "planner", "mainagent", "auto", "pentest", "recon", "vuln_test", "exploit", "privesc", "lateral":
		return true
	}
	return false
}
