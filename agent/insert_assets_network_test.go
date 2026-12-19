package agent

import (
	"fmt"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

// scopedSegToolFixture 在 segToolFixture 上给任务加一个已批准的域名范围，于是
// 登记进来的私网地址都是“范围外”，会被隔离。
type scopedSegFixture struct {
	*segToolFixture
}

func newScopedSegFixture(t *testing.T) *scopedSegFixture {
	t.Helper()
	f := &scopedSegFixture{segToolFixture: newSegToolFixture(t)}
	domain := fmt.Sprintf("insert-net-%d.example", time.Now().UnixNano())
	if _, err := f.as.RegisterTaskAssetScopes(f.task.ID, []db.ScopeInput{{Kind: "domain", Value: domain}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *segToolFixture) host(addr string) string {
	f.hosts = append(f.hosts, addr)
	return addr
}

func (f *segToolFixture) insertOne(item map[string]any) (int64, map[string]any) {
	f.t.Helper()
	out := callInsertAssets(f.t, f.ts, map[string]any{"assets": []any{item}})
	results, _ := out["results"].([]any)
	if len(results) != 1 {
		f.t.Fatalf("insert_assets: %v", out)
	}
	return int64(results[0].(map[string]any)["id"].(float64)), out
}

func (f *segToolFixture) mustSegmentSource(assetID int64, want string) {
	f.t.Helper()
	var got string
	if err := f.d.QueryRow(`SELECT COALESCE(segment_source,'') FROM assets WHERE id=$1`, assetID).Scan(&got); err != nil {
		f.t.Fatal(err)
	}
	if got != want {
		f.t.Fatalf("asset %d segment_source=%q, want %q", assetID, got, want)
	}
}

func TestInsertAssetsQuarantinedKeepsNetworkLinkage(t *testing.T) {
	f := newScopedSegFixture(t)
	segID, _, _ := f.registerSegment(nil)

	addr := f.host(fmt.Sprintf("10.%d.%d.7", f.octA, f.octB))
	svcID, out := f.insertOne(map[string]any{"type": "service", "url": "http://" + addr + ":8080", "ip": addr})
	f.urls = append(f.urls, "http://"+addr+":8080")

	if q, _ := out["quarantined"].(float64); q != 1 {
		t.Fatalf("quarantined=%v out=%v", out["quarantined"], out)
	}
	a := mustLoadAssetT(t, f.d, svcID)
	if a.SegmentID == nil || *a.SegmentID != segID || a.NetworkPosition != "internal" {
		t.Fatalf("quarantined asset should still carry its segment and zone: %+v", a)
	}
	// 隔离的含义不变：不挂任务、不自动扩范围，隔离区里有它。
	var linked bool
	if err := f.d.QueryRow(`SELECT $1 = ANY(task_ids) FROM assets WHERE id=$2`, f.task.ID, svcID).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked || len(a.TaskIDs) != 0 {
		t.Fatalf("quarantined asset must not be attached to the task: %+v", a)
	}
	rows, err := f.as.ListAssetQuarantine(f.task.ID)
	if err != nil || len(rows) != 1 || rows[0].AssetID != svcID {
		t.Fatalf("quarantine rows=%+v err=%v", rows, err)
	}
	var autoScope int
	if err := f.d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND source='auto'`, f.task.ID).Scan(&autoScope); err != nil {
		t.Fatal(err)
	}
	if autoScope != 0 {
		t.Fatalf("quarantined asset must not create auto scope rows: %d", autoScope)
	}
}

func TestInsertAssetsExplicitSegmentBeatsAuto(t *testing.T) {
	f := newScopedSegFixture(t)
	f.registerSegment(nil) // 资产地址落在它里面，自动归段会选它
	explicitCidr := fmt.Sprintf("10.%d.%d.0/24", f.octA, f.octB%200+1)
	_, out := f.call("register_network_segment", map[string]any{"cidr": explicitCidr, "layer": "internal"})
	if out["id"] == nil {
		t.Fatalf("register explicit segment: %v", out)
	}
	explicitSeg := int64(out["id"].(float64))
	f.segIDs = append(f.segIDs, explicitSeg)

	id, out := f.insertOne(map[string]any{
		"type": "ip", "ip": f.host(fmt.Sprintf("10.%d.%d.8", f.octA, f.octB)), "segment_id": explicitSeg,
	})
	if errs, _ := out["errors"].([]any); len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	a := mustLoadAssetT(t, f.d, id)
	if a.SegmentID == nil || *a.SegmentID != explicitSeg {
		t.Fatalf("explicit segment_id must win over auto membership: %+v", a.SegmentID)
	}
	f.mustSegmentSource(id, "agent")
}

func TestInsertAssetsViaPivotDerivesSegment(t *testing.T) {
	f := newSegToolFixture(t)
	host := f.insertIP(f.publicAddr("198.51.100", f.octA))
	segID, _, _ := f.registerSegment(nil)
	text, out := f.call("register_pivot", map[string]any{
		"entry_asset_id": host, "kind": "socks5", "proxy_url": "socks5://127.0.0.1:1080", "target_segment_id": segID,
	})
	if out["id"] == nil {
		t.Fatalf("register_pivot: %s", text)
	}
	pivot := int64(out["id"].(float64))

	id, out := f.insertOne(map[string]any{
		"type": "service", "url": "http://" + f.publicAddr("203.0.113", f.octA) + ":8443", "via_pivot_id": pivot,
	})
	f.urls = append(f.urls, "http://"+f.publicAddr("203.0.113", f.octA)+":8443")
	if errs, _ := out["errors"].([]any); len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	a := mustLoadAssetT(t, f.d, id)
	if a.SegmentID == nil || *a.SegmentID != segID || a.ViaPivotID == nil || *a.ViaPivotID != pivot {
		t.Fatalf("segment should be derived from the pivot: %+v", a)
	}
	f.mustSegmentSource(id, "agent")
}

func TestInsertAssetsAutoMembershipViaTool(t *testing.T) {
	f := newSegToolFixture(t)
	segID, _, _ := f.registerSegment(nil)

	id, out := f.insertOne(map[string]any{"type": "ip", "ip": f.host(fmt.Sprintf("10.%d.%d.9", f.octA, f.octB))})
	if errs, _ := out["errors"].([]any); len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	a := mustLoadAssetT(t, f.d, id)
	if a.SegmentID == nil || *a.SegmentID != segID || a.Zone != "internal" {
		t.Fatalf("asset inside a registered segment should join it automatically: %+v", a)
	}
	f.mustSegmentSource(id, "auto")
}
