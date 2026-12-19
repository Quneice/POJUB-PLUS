package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestAssetIntelGuidanceIsToolDependent(t *testing.T) {
	if g := assetIntelGuidance(nil); g != "" {
		t.Fatalf("guidance without intel tools should be empty, got %q", g)
	}
	if g := assetIntelGuidance([]actool.CoreTool{stubCoreTool("traffic_search")}); g != "" {
		t.Fatalf("unrelated tools should not trigger guidance: %q", g)
	}
	tools := []actool.CoreTool{
		stubCoreTool("record_asset_intel"), stubCoreTool("list_asset_intel"),
		stubCoreTool("record_asset_credential"), stubCoreTool("record_credential_usage"),
	}
	g := assetIntelGuidance(tools)
	for _, want := range []string{
		"<asset-intel-guidance>", "</asset-intel-guidance>", "record_asset_intel",
		"list_asset_intel", "record_asset_credential", "record_credential_usage",
		"vault", "冷却", "record_asset_intel", "credential",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("intel guidance missing %q", want)
		}
	}
	// Without credential tools the credential-usage sentence is omitted.
	g2 := assetIntelGuidance([]actool.CoreTool{stubCoreTool("record_asset_intel")})
	if strings.Contains(g2, "record_credential_usage") || !strings.Contains(g2, "record_asset_intel") {
		t.Errorf("unexpected credential guidance for intel-only toolset: %q", g2)
	}
	// evidenceGuidanceFor wires it into the prompt tail.
	eg := evidenceGuidanceFor("worker", tools)
	if !strings.Contains(eg, "<asset-intel-guidance>") {
		t.Fatalf("evidenceGuidanceFor missing intel guidance: %q", eg)
	}
}

func TestToolOutputIntelScannerHook(t *testing.T) {
	type call struct{ tool, text string }
	var calls []call
	SetToolOutputIntelScanner(func(_ context.Context, toolName, text string) {
		calls = append(calls, call{toolName, text})
	})
	defer SetToolOutputIntelScanner(nil)

	mk := func(name string, res actool.Result) actool.CoreTool {
		return &untrustedTool{CoreTool: actool.Build(actool.Spec{
			Name: name, Description: name,
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return res, nil
			},
		})}
	}

	// Ordinary tool output → scanned once with raw text (before wrapping).
	if _, err := mk("Bash", actool.Text("export TOKEN=ghp_"+strings.Repeat("B", 36))).Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].tool != "Bash" || !strings.Contains(calls[0].text, "ghp_") {
		t.Fatalf("ordinary tool output not scanned: %+v", calls)
	}
	// Platform trusted tools and intel/credential tools are skipped.
	if _, err := mk("record_fact", actool.Text("phone 13812345678")).Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mk("list_asset_intel", actool.Text("phone 13812345678")).Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 {
		t.Fatalf("skipped tools were scanned: %+v", calls)
	}
	// Error results are not scanned.
	errRes := actool.Text("phone 13812345678")
	errRes.IsError = true
	if _, err := mk("Bash", errRes).Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 {
		t.Fatalf("error result was scanned: %+v", calls)
	}
}
