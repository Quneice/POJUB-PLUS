package agent

import (
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func stubCoreTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: name, Schema: map[string]any{"type": "object", "properties": map[string]any{}},
	})
}

func TestFootholdGuidanceIsToolDependent(t *testing.T) {
	if g := footholdGuidanceFor(nil); g != "" {
		t.Fatalf("guidance without session tools should be empty, got %q", g)
	}
	if g := footholdGuidanceFor([]actool.CoreTool{stubCoreTool("traffic_search")}); g != "" {
		t.Fatalf("guidance without foothold tools should be empty, got %q", g)
	}
	tools := []actool.CoreTool{
		stubCoreTool("register_session"), stubCoreTool("session_exec"), stubCoreTool("upload_webshell"), stubCoreTool("list_sessions"),
	}
	g := footholdGuidanceFor(tools)
	for _, want := range []string{"<webshell-foothold-guidance>", "</webshell-foothold-guidance>", "upload_webshell", "register_session", "session_exec", "list_sessions", "不可信数据", "scope_violations"} {
		if !strings.Contains(g, want) {
			t.Errorf("guidance missing %q", want)
		}
	}
	// evidenceGuidanceFor wires it into the code-owned prompt tail.
	if eg := evidenceGuidanceFor("worker", tools); !strings.Contains(eg, "<webshell-foothold-guidance>") {
		t.Fatalf("evidenceGuidanceFor should include foothold guidance: %q", eg)
	}
	// 10：隧道/正向代理/反向代理工具可见时追加对应工作流指引。
	tunnelTools := []actool.CoreTool{
		stubCoreTool("tunnel_deploy"), stubCoreTool("suo5_deploy"), stubCoreTool("tunnel_list"),
		stubCoreTool("tunnel_teardown"), stubCoreTool("reverse_proxy_deploy"),
		stubCoreTool("reverse_proxy_list"), stubCoreTool("reverse_proxy_teardown"),
	}
	tg := footholdGuidanceFor(tunnelTools)
	for _, want := range []string{
		"tunnel_deploy", "suo5_deploy", "reverse_proxy_deploy", "reverse_proxy_teardown",
		"scope_violations", "vault", "127.0.0.1", "不可信数据",
	} {
		if !strings.Contains(tg, want) {
			t.Errorf("tunnel guidance missing %q", want)
		}
	}
	// 仅含隧道工具（无会话工具）时也应输出指引。
	if !strings.Contains(footholdGuidanceFor([]actool.CoreTool{stubCoreTool("tunnel_list")}), "tunnel_list") {
		t.Fatal("tunnel-only toolset should still produce guidance")
	}
}
