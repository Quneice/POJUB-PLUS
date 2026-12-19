package agent

import (
	"fmt"
	"sort"
	"strings"
)

// Phase keys match the builtin phase agents. PhaseShared is not an agent: it
// groups skills that every phase may need (CTF/reverse/crypto/forensics/router).
const (
	PhaseRecon    = "recon"
	PhaseVulnTest = "vuln_test"
	PhaseExploit  = "exploit"
	PhasePrivesc  = "privesc"
	PhaseLateral  = "lateral"
	PhaseCleanup  = "cleanup"
	PhaseShared   = "shared"
)

// PhaseOrder is the display/seeding order.
var PhaseOrder = []string{
	PhaseRecon, PhaseVulnTest, PhaseExploit, PhasePrivesc, PhaseLateral, PhaseCleanup, PhaseShared,
}

// PhaseAgentKeys are the six actual phase agent keys (PhaseShared is a skill
// bucket, not an agent).
var PhaseAgentKeys = []string{
	PhaseRecon, PhaseVulnTest, PhaseExploit, PhasePrivesc, PhaseLateral, PhaseCleanup,
}

// PhaseSkillLabels maps phase key → Chinese label shown in prompts and the UI.
var PhaseSkillLabels = map[string]string{
	PhaseRecon:    "信息收集",
	PhaseVulnTest: "漏洞测试",
	PhaseExploit:  "漏洞利用",
	PhasePrivesc:  "权限提升",
	PhaseLateral:  "横向移动",
	PhaseCleanup:  "痕迹清理",
	PhaseShared:   "通用",
}

// PhaseSkillCatalog is the single source of truth for phase → skill directories.
// Every bundled skill under desktop/skills belongs to at least one bucket; the
// generated phase-*-kb index skills are included in their own phase.
var PhaseSkillCatalog = map[string][]string{
	PhaseRecon: {
		"phase-recon-kb",
		"recon-and-methodology", "recon-for-sec", "attack-surface-mapping",
		"api-recon", "subdomain-takeover",
		"network-protocol-attacks", "insecure-source-code-management",
		"traffic-analysis-pcap", "ctf-osint", "port-scan", "finger-scan",
		"path-scan", "api-scan", "params-scan",
		"service-enum", "smb-enum", "ftp-enum", "db-enum", "mail-enum",
	},
	PhaseVulnTest: {
		"phase-vuln-test-kb", "pentest-vuln-test",
		"injection-checking", "sqli-sql-injection", "xss-cross-site-scripting",
		"ssrf-server-side-request-forgery", "xxe-xml-external-entity",
		"ssti-server-side-template-injection", "cmdi-command-injection", "nosql-injection",
		"path-traversal-lfi", "upload-insecure-files", "file-access-vuln", "auth-sec",
		"authbypass-authentication-flaws", "api-sec", "api-auth-and-jwt-abuse",
		"api-authorization-and-bola", "idor-broken-object-authorization",
		"jwt-oauth-token-attacks", "oauth-oidc-misconfiguration",
		"saml-sso-assertion-attacks", "cors-cross-origin-misconfiguration",
		"csrf-cross-site-request-forgery", "clickjacking",
		"business-logic-vulnerabilities", "race-condition", "request-smuggling",
		"http-parameter-pollution", "http-host-header-attacks", "crlf-injection",
		"open-redirect", "web-cache-deception", "prototype-pollution",
		"prototype-pollution-advanced", "graphql-and-hidden-parameters", "websocket-security",
		"xslt-injection", "email-header-injection", "csv-formula-injection",
		"dependency-confusion", "waf-bypass-techniques", "ghost-bits-cast-attack",
		"bypass-401-403-techniques", "dangling-markup-injection", "csp-bypass-advanced",
		"dns-rebinding-attacks", "deserialization-insecure", "expression-language-injection",
		"http2-specific-attacks", "type-juggling", "unauthorized-access-common-services",
		"ai-ml-security", "llm-prompt-injection", "defi-attack-patterns",
		"smart-contract-vulnerabilities", "android-pentesting-tricks",
		"ios-pentesting-tricks", "mobile-ssl-pinning-bypass",
	},
	PhaseExploit: {
		"phase-exploit-kb", "pentest-exploit",
		"reverse-shell-techniques", "deserialization-insecure", "jndi-injection",
		"expression-language-injection", "arbitrary-write-to-rce", "format-string-exploitation",
		"stack-overflow-and-rop", "heap-exploitation", "kernel-exploitation",
		"browser-exploitation-v8", "binary-protection-bypass", "container-escape-techniques",
		"sandbox-escape-techniques", "upload-insecure-files", "cmdi-command-injection",
		"ssrf-server-side-request-forgery", "macos-process-injection",
		"unauthorized-access-common-services",
	},
	PhasePrivesc: {
		"phase-privesc-kb", "pentest-privesc",
		"linux-privilege-escalation", "windows-privilege-escalation", "linux-security-bypass",
		"windows-av-evasion", "kernel-exploitation", "container-escape-techniques",
		"active-directory-certificate-services", "active-directory-kerberos-attacks",
		"active-directory-acl-abuse", "macos-security-bypass", "macos-process-injection",
	},
	PhaseLateral: {
		"phase-lateral-kb", "pentest-lateral",
		"linux-lateral-movement", "windows-lateral-movement", "tunneling-and-pivoting",
		"ntlm-relay-coercion", "active-directory-acl-abuse",
		"active-directory-kerberos-attacks", "kubernetes-pentesting",
		"network-protocol-attacks", "reverse-shell-techniques",
	},
	PhaseCleanup: {
		"phase-cleanup-kb", "pentest-cleanup",
		"cleanup-tunnels", "cleanup-files", "cleanup-persistence", "cleanup-config",
	},
	PhaseShared: {
		"hack", "solve-challenge", "ctf-writeup",
		"ctf-web", "ctf-pwn", "ctf-reverse", "ctf-crypto", "ctf-forensics",
		"ctf-misc", "ctf-malware", "ctf-ai-ml",
		"anti-debugging-techniques", "code-obfuscation-deobfuscation",
		"symbolic-execution-tools", "vm-and-bytecode-reverse",
		"classical-cipher-analysis", "hash-attack-techniques", "lattice-crypto-attacks",
		"rsa-attack-techniques", "symmetric-cipher-attacks",
		"memory-forensics-volatility", "steganography-techniques", "playwright-cli",
	},
}

// PlannerSkills are orchestration skills default-bound to the planner agent.
// They are not intent phase buckets: planner runs inside every task engine,
// while intent phases (recon/vuln_test/...) are executed by phase workers.
var PlannerSkills = []string{
	"planner-orchestration",
}

// UnlistedBundledSkills are bundled skill directories intentionally left out of
// every phase bucket. They ship hidden and are enabled per-agent by the user
// when needed (e.g. scopesentry only works after the ScopeSentry MCP is set up).
var UnlistedBundledSkills = map[string]string{
	"scopesentry": "依赖 ScopeSentry MCP（默认禁用），配置后可在 Agent 技能中手动开启",
}

// phaseKBName maps a phase key to the generated knowledge-base index skill.
var phaseKBName = map[string]string{
	PhaseRecon:    "phase-recon-kb",
	PhaseVulnTest: "phase-vuln-test-kb",
	PhaseExploit:  "phase-exploit-kb",
	PhasePrivesc:  "phase-privesc-kb",
	PhaseLateral:  "phase-lateral-kb",
	PhaseCleanup:  "phase-cleanup-kb",
}

// PhaseKBName returns the generated index skill name for a phase ("" for shared).
func PhaseKBName(phase string) string { return phaseKBName[phase] }

// phaseAliases maps user-facing phase keys/labels (including common aliases)
// to canonical PhaseOrder keys.
var phaseAliases = map[string]string{
	"recon": "recon", "信息收集": "recon",
	"vuln_test": "vuln_test", "vuln-test": "vuln_test", "vulnerability_test": "vuln_test", "漏洞测试": "vuln_test",
	"exploit": "exploit", "漏洞利用": "exploit",
	"privesc": "privesc", "权限提升": "privesc",
	"lateral": "lateral", "横向移动": "lateral",
	"cleanup": "cleanup", "痕迹清理": "cleanup",
	"shared": "shared", "general": "shared", "通用": "shared",
}

// NormalizePhases cleans user-supplied phase names into canonical PhaseOrder
// keys: accepts keys, Chinese labels and common aliases, drops unknown values,
// removes duplicates and returns them in display order.
func NormalizePhases(raw []string) []string {
	seen := map[string]bool{}
	for _, item := range raw {
		key := strings.ToLower(strings.TrimSpace(item))
		if key == "" {
			continue
		}
		if canonical, ok := phaseAliases[key]; ok {
			seen[canonical] = true
			continue
		}
		key = strings.ReplaceAll(key, "-", "_")
		if _, ok := PhaseSkillLabels[key]; ok {
			seen[key] = true
		}
	}
	out := make([]string, 0, len(seen))
	for _, phase := range PhaseOrder {
		if seen[phase] {
			out = append(out, phase)
		}
	}
	return out
}

// phaseInferRules maps name/description keywords to a phase for custom skills
// that have no explicit `phases:` metadata and are not in the bundled catalog.
// Only used as a last-resort fallback; explicit metadata always wins.
var phaseInferRules = []struct {
	phase    string
	keywords []string
}{
	{PhaseRecon, []string{"recon", "osint", "subdomain", "attack-surface", "信息收集", "资产发现", "侦察", "子域名", "攻击面"}},
	{PhaseVulnTest, []string{"vuln", "sqli", "sql-injection", "xss", "ssrf", "xxe", "ssti", "sqlmap", "waf", "注入", "漏洞测试", "漏洞验证", "fuzz", "爬虫"}},
	{PhaseExploit, []string{"exploit", "rce", "reverse-shell", "deserial", "jndi", "漏洞利用", "反弹", "利用链"}},
	{PhasePrivesc, []string{"privesc", "privilege", "提权", "权限提升", "权限绕过"}},
	{PhaseLateral, []string{"lateral", "pivot", "tunnel", "横向", "跳板", "内网穿透", "端口转发"}},
	{PhaseCleanup, []string{"cleanup", "清理", "痕迹"}},
	{PhaseShared, []string{"writeup", "ctf-", "crypto", "forensic", "steganography", "misc", "通用"}},
}

// InferPhasesFromText guesses a phase bucket from a custom skill's name and
// description. It returns nil when no keyword clearly matches; callers should
// still let the user override the classification in the UI.
func InferPhasesFromText(name, description string) []string {
	text := strings.ToLower(strings.TrimSpace(name + " " + description))
	if text == "" {
		return nil
	}
	best := ""
	bestScore := 0
	for _, rule := range phaseInferRules {
		score := 0
		for _, kw := range rule.keywords {
			if strings.Contains(text, strings.ToLower(kw)) {
				score++
			}
		}
		if score > bestScore {
			bestScore = score
			best = rule.phase
		}
	}
	if best == "" {
		return nil
	}
	return []string{best}
}

// PhasesForSkill returns every phase bucket containing the skill, in PhaseOrder.
func PhasesForSkill(skill string) []string {
	var out []string
	for _, phase := range PhaseOrder {
		for _, s := range PhaseSkillCatalog[phase] {
			if s == skill {
				out = append(out, phase)
				break
			}
		}
	}
	return out
}

// phaseGeneralCTFExcludes are shared CTF/crypto/reverse/forensics skills that
// are unrelated to the offensive verification and exploitation phases.
var phaseGeneralCTFExcludes = []string{
	"hack",
	"solve-challenge", "ctf-writeup",
	"ctf-pwn", "ctf-reverse", "ctf-crypto", "ctf-forensics", "ctf-misc",
	"ctf-malware", "ctf-ai-ml",
	"anti-debugging-techniques", "code-obfuscation-deobfuscation",
	"symbolic-execution-tools", "vm-and-bytecode-reverse",
	"classical-cipher-analysis", "hash-attack-techniques",
	"lattice-crypto-attacks", "rsa-attack-techniques",
	"symmetric-cipher-attacks", "memory-forensics-volatility",
	"steganography-techniques",
}

// PhaseSharedExcludes lists shared-bucket skills that are unrelated to a
// specific phase (for example cipher/reverse/forensics skills for vuln_test
// and exploit). Excluded skills are not seeded to that phase agent, and its
// generated phase KB index does not list them as available general skills.
var phaseCleanupExcludes = append(append([]string(nil), phaseGeneralCTFExcludes...), "ctf-web")

// PlannerSharedExcludes lists shared-bucket skills that are not relevant to
// the planner agent: planner only orchestrates through PlannerSkills and
// dispatches work as intents rather than loading worker/CTF skills itself.
var PlannerSharedExcludes = append([]string(nil), PhaseSkillCatalog[PhaseShared]...)

var PhaseSharedExcludes = map[string][]string{
	PhaseVulnTest: phaseGeneralCTFExcludes,
	PhaseExploit:  phaseGeneralCTFExcludes,
	PhasePrivesc:  phaseGeneralCTFExcludes,
	PhaseLateral:  phaseGeneralCTFExcludes,
	PhaseCleanup:  phaseCleanupExcludes,
}

// PhaseCatalogExcludes lists skills removed from a phase's own catalog after a
// prior seed may have granted them (for example mobile app testing skills are
// not privilege escalation). They are disabled for that agent once by migration.
var PhaseCatalogExcludes = map[string][]string{
	PhasePrivesc: {"android-pentesting-tricks"},
}

// PhaseSharedSkillsFor returns the shared-bucket skills allowed for a phase.
func PhaseSharedSkillsFor(phase string) []string {
	excluded := make(map[string]bool)
	for _, name := range PhaseSharedExcludes[phase] {
		excluded[name] = true
	}
	out := make([]string, 0, len(PhaseSkillCatalog[PhaseShared]))
	for _, name := range PhaseSkillCatalog[PhaseShared] {
		if !excluded[name] {
			out = append(out, name)
		}
	}
	return out
}

// phaseRootSkills maps a phase worker to its root router skill. When that
// skill is visible it is loaded before the generated phase KB index, so the
// model follows the router/sub-skill flow instead of picking whatever skill
// sorts first (or a leaf skill) directly.
var phaseRootSkills = map[string]string{
	PhaseRecon:    "pentest-recon",
	PhaseVulnTest: "pentest-vuln-test",
	PhaseExploit:  "pentest-exploit",
	PhasePrivesc:  "pentest-privesc",
	PhaseLateral:  "pentest-lateral",
	PhaseCleanup:  "pentest-cleanup",
}

// phaseEntrySkill picks the first Skill() target for a phase prompt.
func phaseEntrySkill(agentKey string, names []string) (string, bool) {
	if root := phaseRootSkills[agentKey]; root != "" && containsName(names, root) {
		return root, true
	}
	if kb := PhaseKBName(agentKey); kb != "" && containsName(names, kb) {
		return kb, true
	}
	if containsName(names, "hack") {
		return "hack", true
	}
	if len(names) > 0 {
		return names[0], false
	}
	return "", false
}

// PhaseRootSkill returns the root router skill name for a phase worker ("" when
// the agent key is not a phase worker).
func PhaseRootSkill(agentKey string) string { return phaseRootSkills[agentKey] }

// PhaseSkillPolicy builds the system-prompt block that makes a phase worker load
// its knowledge base (or root router) before acting. visible is the actual
// per-agent skill list (agent_skill_visibility joined with the filesystem), so
// a user toggle-off is reflected here. Empty visible = no Skill tool = no policy.
func PhaseSkillPolicy(agentKey string, visible []string) string {
	return phaseSkillPolicy(agentKey, visible, "")
}

// PhasePreloadedSkillGuidance embeds the phase root router skill directly into
// the worker system prompt (same optimization as PlannerPreloadedSkillGuidance):
// the worker follows the router immediately instead of spending one LLM tool
// round on Skill("<root>") at the start of every intent. Child skills remain
// loaded on demand via Skill(). Empty body / hidden root falls back to the
// regular phase policy.
func PhasePreloadedSkillGuidance(agentKey string, names []string, rootSkill, skillBody string) string {
	if rootSkill == "" {
		rootSkill = phaseRootSkills[agentKey]
	}
	if strings.TrimSpace(skillBody) == "" || rootSkill == "" || !containsName(names, rootSkill) {
		return PhaseSkillPolicy(agentKey, names)
	}
	base := phaseSkillPolicy(agentKey, names, rootSkill)
	if base == "" {
		return ""
	}
	return base + "\n<preloaded-skill name=\"" + rootSkill + "\">\n" + strings.TrimSpace(skillBody) + "\n</preloaded-skill>"
}

func phaseSkillPolicy(agentKey string, visible []string, preloadedRoot string) string {
	if len(visible) == 0 {
		return ""
	}
	names := append([]string(nil), visible...)
	sort.Strings(names)
	label := PhaseSkillLabels[agentKey]
	if label == "" {
		return genericSkillPolicy(names)
	}

	kb := PhaseKBName(agentKey)
	entry, isPrimary := phaseEntrySkill(agentKey, names)
	preloaded := preloadedRoot != "" && entry == preloadedRoot

	var b strings.Builder
	b.WriteString(`<phase-knowledge-base phase="`)
	b.WriteString(agentKey)
	b.WriteString("\">\n本阶段（")
	b.WriteString(label)
	b.WriteString("）配有独立知识库。当前可见技能：\n")
	b.WriteString(skillNameLines(names, 40))
	b.WriteString("\n执行要求：\n")
	if entry != "" {
		if preloaded {
			b.WriteString("1. 本阶段总路由技能 Skill(\"")
			b.WriteString(entry)
			b.WriteString("\") 已由系统预加载在下方 <preloaded-skill> 中；直接按其中的路由决策表开始工作，**不要再次调用 Skill(\"")
			b.WriteString(entry)
			b.WriteString("\")**（重复调用只会浪费一个回合并重复占用上下文）。\n")
		} else {
			b.WriteString("1. 开始本意图后的第一个工具动作调用 Skill(\"")
			b.WriteString(entry)
			b.WriteString("\")")
			switch {
			case isPrimary && entry == phaseRootSkills[agentKey]:
				b.WriteString("，它是")
				b.WriteString(label)
				b.WriteString("阶段的总路由；按其中的路由决策表判定目标与利用/测试类型并按依赖顺序加载对应子技能，不要跳过总路由直接加载某个具体子技能")
			case isPrimary && entry == kb:
				b.WriteString("，按索引选择本意图最相关的方法")
			case isPrimary:
				b.WriteString("，按其中的索引/路由选择本意图最相关的技能")
			}
			b.WriteString("；如果该技能不可用，改为调用与意图最匹配的具体技能。\n")
		}
	}
	if preloaded {
		b.WriteString("2. 在执行具体技术动作前，用 Skill(\"具体子技能名\") 按需加载路由表指定的子技能，按技能里的检查清单和命令执行，不要只凭通用知识直接开打（预加载的只是总路由，子技能仍需按需加载）。\n")
		b.WriteString("3. 每次 intent 至少加载一个具体子技能；确实没有匹配项时，在总结里说明“无匹配技能”及原因。\n")
	} else {
		b.WriteString("2. 在执行具体技术动作前先加载对应技能，按技能里的检查清单和命令执行，不要只凭通用知识直接开打。\n")
		b.WriteString("3. 每次 intent 至少加载一个技能；确实没有匹配项时，在总结里说明“无匹配技能”及原因。\n")
	}
	b.WriteString("4. 技能是指导不是目标：仍严格遵守本阶段边界、意图范围和操作约束。\n")
	b.WriteString("</phase-knowledge-base>")
	return b.String()
}

func genericSkillPolicy(names []string) string {
	var b strings.Builder
	b.WriteString("<skill-usage-policy>\n当前可见技能：\n")
	b.WriteString(skillNameLines(names, 24))
	if containsName(names, "planner-orchestration") {
		b.WriteString("\n1. 如果提示末尾已自动加载 planner-orchestration 的规划与六阶段路由规则，直接按其执行，不要再次调用 Skill(\"planner-orchestration\")；若未预加载，需要时再调用 Skill(\"planner-orchestration\")。\n")
		b.WriteString("2. 你是规划者，不直接加载或执行具体阶段子技能；需要执行的工作写成 intent 交给对应阶段 worker。\n")
		b.WriteString("3. 只能调用上面列出的可见技能，不要调用未列出的技能。\n</skill-usage-policy>")
		return b.String()
	}
	b.WriteString("\n任务与某项技能匹配时，先用 Skill(\"技能名\") 加载它的流程/检查清单，再开始执行；不要只凭记忆直接操作。\n</skill-usage-policy>")
	return b.String()
}

// PlannerPreloadedSkillGuidance embeds the planner-orchestration skill body
// directly into the planner system prompt. Each planner Plan() is a fresh agent
// session, so forcing a Skill() tool round on every wake-up adds a whole extra
// LLM round-trip. Embedding the editable skill body keeps the same routing
// instructions inside the cacheable system prompt with zero extra tool turns.
func PlannerPreloadedSkillGuidance(names []string, skillBody string) string {
	base := genericSkillPolicy(names)
	if strings.TrimSpace(skillBody) == "" {
		return base
	}
	return base + "\n<preloaded-skill name=\"planner-orchestration\">\n" + strings.TrimSpace(skillBody) + "\n</preloaded-skill>"
}

func skillNameLines(names []string, max int) string {
	var b strings.Builder
	for i, name := range names {
		if i >= max {
			fmt.Fprintf(&b, "- …另有 %d 个技能，完整列表见 Skill 工具\n", len(names)-max)
			break
		}
		b.WriteString("- `")
		b.WriteString(name)
		b.WriteString("`\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func containsName(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// phaseBoundary is the short boundary text embedded in each generated KB index.
var phaseBoundary = map[string]string{
	PhaseRecon:    "只做信息收集：外部攻击面、指纹、入口、参数、子域、端口和可达服务；不验证/利用/提权/横向。",
	PhaseVulnTest: "只验证漏洞是否真实可触发并给出复现证据；不建立访问、不持久化、不提权、不横向。",
	PhaseExploit:  "只利用已确认漏洞/事实获取访问，并登记 host_access/pivot；不做计划外横向、不提权、不清理。",
	PhasePrivesc:  "只在已有 active host_access 的主机上提升权限；不横向、不改目标业务配置、不删日志。",
	PhaseLateral:  "只经已登记的 pivot/access 扩张内网可达面；先登记资产与路径，不做无关漏洞挖掘。",
	PhaseCleanup:  "只回收本平台/本次测试自己产生的东西；不碰目标日志/审计/取证数据，不伪造时间戳。",
}

// PhaseKBMarkdown renders the generated SKILL.md for a phase knowledge base.
// Server seeding writes it only when the skill directory does not exist yet, so
// a user's edits are never overwritten.
func PhaseKBMarkdown(phase string) string {
	label := PhaseSkillLabels[phase]
	kb := PhaseKBName(phase)
	if kb == "" || label == "" {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "---\nname: %s\ndescription: %s阶段知识库索引：按意图加载本阶段具体技能后再执行。\n---\n\n", kb, label)
	fmt.Fprintf(&b, "# %s阶段知识库\n\n", label)
	if boundary := phaseBoundary[phase]; boundary != "" {
		b.WriteString(boundary)
		b.WriteString("\n\n")
	}
	b.WriteString("## 本阶段技能索引\n\n")
	for _, s := range PhaseSkillCatalog[phase] {
		if s == kb {
			continue
		}
		fmt.Fprintf(&b, "- `%s`\n", s)
	}
	b.WriteString("\n## 通用技能（本阶段可用）\n\n")
	for _, s := range PhaseSharedSkillsFor(phase) {
		fmt.Fprintf(&b, "- `%s`\n", s)
	}
	b.WriteString("\n## 使用方式\n\n")
	b.WriteString("1. 根据当前 intent 的目标，从上面选择 1-2 个最相关的技能。\n")
	b.WriteString("2. 调用 `Skill(\"技能名\")` 加载完整方法、检查清单和命令示例，再开始执行。\n")
	b.WriteString("3. 不要把本索引当成操作手册；具体 payload/命令以加载后的技能内容为准。\n")
	b.WriteString("4. 严格执行阶段边界；越界线索写回 fact 交给规划者。\n")
	return b.String()
}

// PhaseAgentsEnabled gates intent phase routing (wired by the server to the
// platform setting phase_agents_enabled, default true). Tests may override it.
var PhaseAgentsEnabled = func() bool { return true }

// PhaseBoundaryGuidance is code-injected into a phase worker's system prompt:
// it pins the phase boundary even if the editable DB prompt was rewritten, and
// reminds the worker to load its role skill before acting.
func PhaseBoundaryGuidance(agentKey string) string {
	boundary := phaseBoundary[agentKey]
	label := PhaseSkillLabels[agentKey]
	if boundary == "" || label == "" {
		return ""
	}
	return "\n\n【阶段边界（" + label + "）】" + boundary +
		"\n你是六阶段流程中的「" + label + "」阶段执行者：只完成分派给你的这一条意图；执行前先从技能索引选择并加载与本意图最匹配的技能，按技能检查清单执行；越界线索写 fact 交给规划者，不要自己追。"
}

// IsPhaseAgent reports whether key is one of the six phase worker agent keys.
func IsPhaseAgent(key string) bool {
	for _, k := range PhaseAgentKeys {
		if k == key {
			return true
		}
	}
	return false
}

// NormalizeIntentPhase validates an optional intent phase label. Empty means
// legacy/classic worker; otherwise it must be one of the six phase keys.
func NormalizeIntentPhase(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return "", nil
	}
	p = strings.ReplaceAll(p, "-", "_")
	if IsPhaseAgent(p) {
		return p, nil
	}
	return "", fmt.Errorf("非法 phase %q（只接受 recon/vuln_test/exploit/privesc/lateral/cleanup）", raw)
}
