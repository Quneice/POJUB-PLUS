package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

var item18ToolNames = []string{
	"register_network_segment", "register_pivot", "close_pivot", "upsert_host_access",
	"list_network_map", "link_network_path",
	"list_access_paths", "list_access_path_events", "list_asset_credentials",
	"list_asset_privileges", "list_asset_footholds", "list_attack_steps", "list_asset_intel",
	"record_access_path", "update_access_path_status", "record_asset_credential",
	"record_credential_usage", "upsert_asset_privilege", "upsert_asset_foothold",
	"record_attack_step", "record_asset_intel",
}

func TestItem18ToolsRegisteredInThreeLists(t *testing.T) {
	ts := NewToolSet(nil, "")
	lists := map[string]map[string]bool{
		"planner":   toolNameSet(ts.PlannerTools()),
		"worker":    toolNameSet(ts.WorkerTools()),
		"mainagent": toolNameSet(ts.MainAgentTools()),
	}
	for listName, set := range lists {
		for _, name := range item18ToolNames {
			if !set[name] {
				t.Errorf("%s tool list missing %q", listName, name)
			}
		}
	}
	seeds := map[string]bool{}
	for _, s := range BuiltinToolSeeds() {
		seeds[s.Key] = true
	}
	for _, name := range item18ToolNames {
		if !seeds[name] {
			t.Errorf("BuiltinToolSeeds missing %q", name)
		}
	}
}

func toolNameSet(tools []actool.CoreTool) map[string]bool {
	out := make(map[string]bool, len(tools))
	for _, tl := range tools {
		out[tl.Name()] = true
	}
	return out
}

func callStructuredTool(t *testing.T, tool actool.CoreTool, payload any) (string, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("%s Call error: %v", tool.Name(), err)
	}
	text := res.Flatten()
	var out map[string]any
	_ = json.Unmarshal([]byte(text), &out)
	return text, out
}

func TestNetworkToolsScopeGuardAndFlow(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("net-tools-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherTask, err := d.CreateTask(fmt.Sprintf("net-other-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cidr := fmt.Sprintf("10.%d.%d.0/24", (stamp/100)%150+20, stamp%150+20)
	defer func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ($1, $2)`, fmt.Sprintf("own-%d.test", stamp), fmt.Sprintf("foreign-%d.test", stamp))
		_, _ = d.Exec(`DELETE FROM network_segments WHERE cidr = $1`, cidr)
		_, _ = d.Exec(`DELETE FROM asset_credentials WHERE account = $1`, fmt.Sprintf("netuser-%d", stamp))
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(otherTask.ID)
	}()

	as := d.Assets()
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())

	// Own asset through insert_assets (task-linked).
	out := callInsertAssets(t, ts, map[string]any{"assets": []any{
		map[string]any{"type": "root_domain", "domain": fmt.Sprintf("own-%d.test", stamp)},
	}})
	results, _ := out["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("insert own asset failed: %v", out)
	}
	ownID := int64(results[0].(map[string]any)["id"].(float64))

	// Foreign asset owned by another task.
	foreignDomain := fmt.Sprintf("foreign-%d.test", stamp)
	foreignID, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: foreignDomain, TaskID: otherTask.ID})
	if err != nil {
		t.Fatal(err)
	}

	// register_network_segment (idempotent).
	text, segOut := callStructuredTool(t, ts.registerNetworkSegment(), map[string]any{"cidr": cidr, "label": "内网办公段", "layer": "internal"})
	if strings.Contains(text, "非法") || segOut["id"] == nil {
		t.Fatalf("register segment: %s", text)
	}
	segID := int64(segOut["id"].(float64))

	// register_pivot rejects a foreign entry asset.
	text, _ = callStructuredTool(t, ts.registerPivot(), map[string]any{
		"entry_asset_id": foreignID, "kind": "socks5", "target_cidr": cidr,
	})
	if !strings.Contains(text, "授权边界") {
		t.Fatalf("register_pivot foreign asset not blocked: %s", text)
	}
	// register_pivot with own entry asset succeeds and writes topology + access path.
	text, pivOut := callStructuredTool(t, ts.registerPivot(), map[string]any{
		"entry_asset_id": ownID, "kind": "socks5", "proxy_url": "socks5://127.0.0.1:1080",
		"target_cidr": cidr, "target_segment_id": segID, "owner_phase": "lateral",
	})
	if pivOut["id"] == nil {
		t.Fatalf("register_pivot own asset failed: %s", text)
	}
	pivotID := int64(pivOut["id"].(float64))

	// list_network_map returns segments/pivots.
	text, mapOut := callStructuredTool(t, ts.listNetworkMap(), map[string]any{})
	if mapOut["segments"] == nil || mapOut["pivots"] == nil {
		t.Fatalf("list_network_map: %s", text)
	}
	paths := as.Network()
	allPaths, err := paths.ListPaths(task.ID)
	if err != nil || len(allPaths) < 2 {
		t.Fatalf("expected pivot topology paths, got %+v err=%v", allPaths, err)
	}
	accessRows, err := as.ListAssetOpsRows("access_paths", db.AssetOpsFilter{TaskID: task.ID})
	if err != nil || len(accessRows) == 0 {
		t.Fatalf("expected dual-written access path, got %+v err=%v", accessRows, err)
	}

	// upsert_host_access: foreign rejected, own accepted.
	text, _ = callStructuredTool(t, ts.upsertHostAccess(), map[string]any{"asset_id": foreignID, "kind": "shell", "privilege": "user"})
	if !strings.Contains(text, "授权边界") {
		t.Fatalf("upsert_host_access foreign not blocked: %s", text)
	}
	text, haOut := callStructuredTool(t, ts.upsertHostAccess(), map[string]any{"asset_id": ownID, "kind": "shell", "privilege": "admin", "username": "root", "pivot_id": pivotID})
	if haOut["id"] == nil {
		t.Fatalf("upsert_host_access own failed: %s", text)
	}

	// link_network_path: foreign dst rejected, own dst accepted.
	text, _ = callStructuredTool(t, ts.linkNetworkPath(), map[string]any{
		"src_kind": "pivot", "src_id": pivotID, "dst_kind": "asset", "dst_id": foreignID, "rel": "reaches",
	})
	if !strings.Contains(text, "授权边界") {
		t.Fatalf("link_network_path foreign not blocked: %s", text)
	}
	text, lpOut := callStructuredTool(t, ts.linkNetworkPath(), map[string]any{
		"src_kind": "pivot", "src_id": pivotID, "dst_kind": "asset", "dst_id": ownID, "rel": "reaches", "confidence": "observed",
	})
	if lpOut["id"] == nil {
		t.Fatalf("link_network_path own failed: %s", text)
	}

	// record_access_path: foreign target rejected; own ok.
	text, _ = callStructuredTool(t, ts.recordAccessPathTool(), map[string]any{"name": "bad-path", "target_asset_id": foreignID})
	if !strings.Contains(text, "授权边界") {
		t.Fatalf("record_access_path foreign not blocked: %s", text)
	}
	text, apOut := callStructuredTool(t, ts.recordAccessPathTool(), map[string]any{
		"name": fmt.Sprintf("lateral-%d", stamp), "path_type": "credential_reuse", "target_asset_id": ownID, "status": "available", "availability": "available",
	})
	if apOut["ok"] != true {
		t.Fatalf("record_access_path own failed: %s", text)
	}
	apID := int64(apOut["id"].(float64))
	text, _ = callStructuredTool(t, ts.updateAccessPathStatusTool(), map[string]any{"access_path_id": apID, "status": "in_use", "availability": "available"})
	if !strings.Contains(text, `"ok":true`) {
		t.Fatalf("update_access_path_status failed: %s", text)
	}

	// record_attack_step + list_attack_steps.
	text, stepOut := callStructuredTool(t, ts.recordAttackStepTool(), map[string]any{
		"step_type": "lateral_move", "title": "经跳板进入内网", "target_asset_id": ownID, "access_path_id": apID,
	})
	if stepOut["ok"] != true {
		t.Fatalf("record_attack_step failed: %s", text)
	}

	// record_asset_intel with credential promotion.
	text, intelOut := callStructuredTool(t, ts.recordAssetIntelTool(), map[string]any{
		"intel_type": "credential", "title": "发现口令", "value": fmt.Sprintf("Passw0rd-%d", stamp),
		"attributes":       map[string]any{"account": fmt.Sprintf("netuser-%d", stamp), "domain": "10.0.0.5", "credential_type": "password"},
		"related_asset_id": ownID,
	})
	if intelOut["credential_id"] == nil {
		t.Fatalf("credential promotion failed: %s", text)
	}
	text, listOut := callStructuredTool(t, ts.listAttackStepsTool(), map[string]any{})
	if listOut["count"].(float64) < 1 {
		t.Fatalf("list_attack_steps empty: %s", text)
	}

	// close_pivot.
	text, closeOut := callStructuredTool(t, ts.closePivot(), map[string]any{"pivot_id": pivotID, "reason": "cleanup"})
	if closeOut["status"] != "closed" {
		t.Fatalf("close_pivot failed: %s", text)
	}
}
