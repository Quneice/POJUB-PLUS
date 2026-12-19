package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// segmentRuleMentionsEntry 报告文本里提到 register_network_segment 的那一行是否
// 同时要求带 entry_asset_id。
func segmentRuleMentionsEntry(text string) bool {
	text = strings.ReplaceAll(text, "`", "") // 技能文档里的行内代码反引号
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "register_network_segment(") || strings.Contains(line, "register_network_segment（") {
			return strings.Contains(line, "entry_asset_id")
		}
	}
	return false
}

func TestInternalAssetPromptRequiresSegmentEntry(t *testing.T) {
	const blockName = "内网资产登记规约"

	// 规约本身：登记网段要带入口主机，并说清填哪台主机、不能填什么。
	if !segmentRuleMentionsEntry(internalAssetRegistrationBlock) {
		t.Fatalf("登记规约要求登记网段时带 entry_asset_id：\n%s", internalAssetRegistrationBlock)
	}
	for _, want := range []string{"不要填它在本网段内的地址", "入口主机→网段→主机→网段", "layer=boundary"} {
		if !strings.Contains(internalAssetRegistrationBlock, want) {
			t.Errorf("登记规约缺少 %q", want)
		}
	}
	// 归段现在是自动的，segment_id 不再是“必须”。
	if strings.Contains(internalAssetRegistrationBlock, "必须带 segment_id") {
		t.Errorf("登记规约不应再把 segment_id 写成必须项（IP 落在已登记网段内会自动归段）")
	}

	// 每个可能发现内网目标的 agent 的系统提示里都有这段规约。
	systems := map[string]string{
		"worker":    workerSystem("", "", "/tmp", "/tmp/run"),
		"planner":   plannerSystem("goal", "/tmp", "/tmp"),
		"mainagent": mainAgentSystem("goal", "/tmp", "/tmp"),
	}
	for _, key := range []string{"auto", "pentest", "recon", "vuln_test", "exploit", "privesc", "lateral"} {
		systems[key] = chatSystem(key, "/tmp/x", "/tmp/x")
	}
	for key, out := range systems {
		if !strings.Contains(out, blockName) || !strings.Contains(out, "entry_asset_id") {
			t.Errorf("%s 的系统提示缺少内网资产登记规约或 entry_asset_id", key)
		}
	}
	if out := chatSystem("cleanup", "/tmp/x", "/tmp/x"); strings.Contains(out, blockName) {
		t.Errorf("cleanup 不该背负内网资产登记规约")
	}

	// 发现网段的三个阶段提示词同步。
	for name, tmpl := range map[string]string{"recon": reconDefaultTmpl, "exploit": exploitDefaultTmpl, "lateral": lateralDefaultTmpl} {
		if !segmentRuleMentionsEntry(tmpl) {
			t.Errorf("%s 阶段提示词提到 register_network_segment 时没有要求 entry_asset_id", name)
		}
	}

	// 横向技能同步一句。
	skill, err := os.ReadFile(filepath.Join("..", "skills", "pentest-lateral", "SKILL.md"))
	if err != nil {
		t.Skipf("skill file not available: %v", err)
	}
	if !segmentRuleMentionsEntry(string(skill)) {
		t.Errorf("skills/pentest-lateral/SKILL.md 提到 register_network_segment 时没有要求 entry_asset_id")
	}
}
