package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// segToolFixture 给网络工具测试准备一个 worker 工具集和唯一的网段、地址。
type segToolFixture struct {
	t        *testing.T
	d        *db.DB
	as       *db.AssetStore
	ts       *ToolSet
	task     *db.Task
	octA     int
	octB     int
	segIDs   []int64
	assetIDs []int64
	coIDs    []int64
	hosts    []string // 登记过程派生出来的地址类资产，按地址清理
	urls     []string
}

func newSegToolFixture(t *testing.T, companyIDs ...int64) *segToolFixture {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	stamp := time.Now().UnixNano()
	f := &segToolFixture{t: t, d: d, as: d.Assets(), octA: int(stamp/100%200 + 1), octB: int(stamp%200 + 1)}
	var err error
	f.task, err = d.CreateTaskWithOptions(fmt.Sprintf("seg-tool-%d", stamp), "goal", db.TaskCreateOptions{CompanyIDs: companyIDs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if len(f.segIDs) > 0 {
			_, _ = d.Exec(`DELETE FROM network_segments WHERE id = ANY($1::bigint[])`, f.segIDs)
		}
		if len(f.assetIDs) > 0 {
			_, _ = d.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, f.assetIDs)
		}
		for _, u := range f.urls {
			_, _ = d.Exec(`DELETE FROM assets WHERE url = $1`, u)
		}
		if len(f.hosts) > 0 {
			_, _ = d.Exec(`DELETE FROM assets WHERE domain = ANY($1::text[]) OR (type = 'ip' AND ip = ANY($1::text[]))`, f.hosts)
		}
		_ = d.DeleteTask(f.task.ID)
		for _, id := range f.coIDs {
			_ = d.Companies().DeleteCompany(id)
		}
	})
	f.ts = NewToolSet(nil, "worker")
	f.ts.SetTaskID(f.task.ID)
	f.ts.SetAssetStore(f.as, d.Companies())
	return f
}

func (f *segToolFixture) cidr() string { return fmt.Sprintf("10.%d.%d.0/24", f.octA, f.octB) }
func (f *segToolFixture) publicAddr(net string, last int) string {
	return fmt.Sprintf("%s.%d", net, last)
}

// insertIP 用 insert_assets 登记一个地址，返回资产 id。
func (f *segToolFixture) insertIP(addr string) int64 {
	f.t.Helper()
	out := callInsertAssets(f.t, f.ts, map[string]any{"assets": []any{
		map[string]any{"type": "ip", "ip": addr},
	}})
	results, _ := out["results"].([]any)
	if len(results) != 1 {
		f.t.Fatalf("insert ip %s: %v", addr, out)
	}
	id := int64(results[0].(map[string]any)["id"].(float64))
	f.assetIDs = append(f.assetIDs, id)
	return id
}

func (f *segToolFixture) tool(name string) actool.CoreTool {
	switch name {
	case "register_network_segment":
		return f.ts.registerNetworkSegment()
	case "register_pivot":
		return f.ts.registerPivot()
	case "link_network_path":
		return f.ts.linkNetworkPath()
	case "list_network_map":
		return f.ts.listNetworkMap()
	}
	f.t.Fatalf("unknown tool %q", name)
	return nil
}

// call 调用一个网络工具，返回展平后的文本和解析出的 JSON。
func (f *segToolFixture) call(name string, payload any) (string, map[string]any) {
	f.t.Helper()
	return callStructuredTool(f.t, f.tool(name), payload)
}

func (f *segToolFixture) registerSegment(extra map[string]any) (int64, string, map[string]any) {
	f.t.Helper()
	payload := map[string]any{"cidr": f.cidr(), "layer": "internal"}
	for k, v := range extra {
		payload[k] = v
	}
	text, out := f.call("register_network_segment", payload)
	if out["id"] == nil {
		f.t.Fatalf("register_network_segment: %s", text)
	}
	id := int64(out["id"].(float64))
	f.segIDs = append(f.segIDs, id)
	return id, text, out
}

func (f *segToolFixture) segment(id int64) *db.NetworkSegment {
	f.t.Helper()
	seg, err := f.as.Network().GetSegment(id)
	if err != nil || seg == nil {
		f.t.Fatalf("get segment %d: %v", id, err)
	}
	return seg
}

func (f *segToolFixture) warnings(out map[string]any) string {
	f.t.Helper()
	raw, _ := out["warnings"].([]any)
	parts := make([]string, 0, len(raw))
	for _, w := range raw {
		parts = append(parts, fmt.Sprint(w))
	}
	return strings.Join(parts, "\n")
}

func TestRegisterSegmentWithEntryHost(t *testing.T) {
	f := newSegToolFixture(t)
	host := f.insertIP(f.publicAddr("198.51.100", f.octA))

	segID, text, out := f.registerSegment(map[string]any{
		"label": "办公网", "entry_asset_id": host, "evidence": "ip route on the jump host",
	})
	if strings.Contains(text, "error") && out["entry_asset_id"] == nil {
		t.Fatalf("register with entry: %s", text)
	}
	if got := out["entry_asset_id"]; got != float64(host) {
		t.Fatalf("entry_asset_id=%v, want %d (%s)", got, host, text)
	}
	if label := fmt.Sprint(out["entry_host_label"]); label == "" || label == "<nil>" {
		t.Fatalf("entry_host_label missing: %s", text)
	}
	seg := f.segment(segID)
	if seg.EntryAssetID == nil || *seg.EntryAssetID != host || seg.EntrySource != db.SegmentEntrySourceAgent {
		t.Fatalf("segment entry: %+v", seg)
	}

	paths, err := f.as.Network().ListPaths(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range paths {
		if p.SrcKind == "asset" && p.SrcID == host && p.DstKind == "segment" && p.DstID == segID && p.Rel == "reaches" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing asset→segment reaches path; paths=%+v", paths)
	}
}

func TestRegisterSegmentEntryValidation(t *testing.T) {
	f := newSegToolFixture(t)

	// 入口是本网段内的地址：网段照常登记，入口不写，错误里说明原因和网段 id。
	text, _ := f.call("register_network_segment", map[string]any{
		"cidr": f.cidr(), "layer": "internal",
		"entry_asset_id": f.insertIP(fmt.Sprintf("10.%d.%d.9", f.octA, f.octB)),
	})
	if !strings.Contains(text, "上游网段") || !strings.Contains(text, "网段已登记（id=") {
		t.Fatalf("entry inside segment: %s", text)
	}
	segs, err := f.as.Network().ListSegments(nil, f.task.ID)
	if err != nil || len(segs) != 1 {
		t.Fatalf("segment should still be registered: %+v err=%v", segs, err)
	}
	segID := segs[0].ID
	f.segIDs = append(f.segIDs, segID)
	if !strings.Contains(text, fmt.Sprintf("网段已登记（id=%d）", segID)) {
		t.Fatalf("error should name the registered segment id: %s", text)
	}
	if seg := f.segment(segID); seg.EntryAssetID != nil {
		t.Fatalf("invalid entry must not be written: %+v", seg)
	}

	// 入口资产不存在。
	text, _ = f.call("register_network_segment", map[string]any{"cidr": f.cidr(), "entry_asset_id": 999999999})
	if !strings.Contains(text, "不存在") || !strings.Contains(text, "网段已登记") {
		t.Fatalf("missing entry asset: %s", text)
	}

	// 入口是别的任务登记的无企业资产：挂接只是拓扑元数据，不需要属于本任务（决策 A）。
	other, err := f.d.CreateTask(fmt.Sprintf("seg-other-%d", time.Now().UnixNano()), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	foreignID, err := f.as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: fmt.Sprintf("foreign-%d.test", time.Now().UnixNano()), TaskID: other.ID})
	if err != nil {
		t.Fatal(err)
	}
	f.assetIDs = append(f.assetIDs, foreignID)
	t.Cleanup(func() { _ = f.d.DeleteTask(other.ID) })
	_, _, out := f.registerSegment(map[string]any{"entry_asset_id": foreignID})
	if out["entry_asset_id"] != float64(foreignID) {
		t.Fatalf("foreign company-less entry should be accepted (decision A): %v", out)
	}

	// 入口由运营者手工设置后，agent 不能覆盖。
	manualHost := f.insertIP(f.publicAddr("192.0.2", f.octA))
	if _, err := f.as.Network().SetSegmentEntry(db.SegmentEntryInput{
		SegmentID: segID, EntryAssetID: &manualHost, Source: db.SegmentEntrySourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	// 网段照常更新，入口不动：这是告警不是失败，并回报当前生效的入口。
	_, text, out = f.registerSegment(map[string]any{"label": "改名", "entry_asset_id": foreignID})
	if w := f.warnings(out); !strings.Contains(w, "运营者") {
		t.Fatalf("agent over a manual entry must get a clear warning: %s", text)
	}
	if got := out["entry_asset_id"]; got != float64(manualHost) {
		t.Fatalf("should report the effective (manual) entry: %s", text)
	}
	if seg := f.segment(segID); seg.EntryAssetID == nil || *seg.EntryAssetID != manualHost || seg.Label != "改名" {
		t.Fatalf("manual entry must survive while the rest of the segment updates: %+v", seg)
	}
}

func TestRegisterSegmentWarnsWhenEntryMissing(t *testing.T) {
	f := newSegToolFixture(t)

	segID, text, out := f.registerSegment(map[string]any{"label": "孤立网段"})
	if w := f.warnings(out); !strings.Contains(w, "entry_asset_id") {
		t.Fatalf("missing-entry warning; text=%s warnings=%q", text, w)
	}

	// 只改名称不清入口（现在还没有入口），带上入口后生效。
	host := f.insertIP(f.publicAddr("203.0.113", f.octA))
	_, _, out = f.registerSegment(map[string]any{"label": "改名", "entry_asset_id": host})
	if w := f.warnings(out); w != "" {
		t.Fatalf("no warning expected once the entry is set: %q", w)
	}
	if seg := f.segment(segID); seg.EntryAssetID == nil || *seg.EntryAssetID != host {
		t.Fatalf("entry not written: %+v", seg)
	}
	_, _, out = f.registerSegment(map[string]any{"label": "再改名"})
	if w := f.warnings(out); w != "" {
		t.Fatalf("label-only update must not warn or clear: %q", w)
	}
	if seg := f.segment(segID); seg.EntryAssetID == nil || *seg.EntryAssetID != host || seg.Label != "再改名" {
		t.Fatalf("label-only update changed the entry: %+v", seg)
	}
}

func TestRegisterSegmentCompanyStamping(t *testing.T) {
	// 没有绑定企业：网段无企业。
	plain := newSegToolFixture(t)
	segID, _, _ := plain.registerSegment(nil)
	if seg := plain.segment(segID); seg.CompanyID != nil {
		t.Fatalf("company-less task must not stamp a company: %+v", seg)
	}

	// 恰好绑定一个企业：网段带上该企业。
	coID, _, err := plain.d.Companies().UpsertCompany(fmt.Sprintf("SegTool %d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	bound := newSegToolFixture(t, coID)
	bound.coIDs = append(bound.coIDs, coID)
	segID, _, _ = bound.registerSegment(nil)
	if seg := bound.segment(segID); seg.CompanyID == nil || *seg.CompanyID != coID {
		t.Fatalf("single-company task must stamp its company: %+v", seg)
	}
	// 该企业后来登记同网段的主机时自动归段（企业网段收本企业资产）。
	addr := fmt.Sprintf("10.%d.%d.30", bound.octA, bound.octB)
	id, err := bound.as.CreateManualAsset(db.ManualAssetInput{Type: "ip", IP: addr, CompanyID: &coID})
	if err != nil {
		t.Fatal(err)
	}
	bound.assetIDs = append(bound.assetIDs, id)
	a := mustLoadAssetT(bound.t, bound.d, id)
	if a.SegmentID == nil || *a.SegmentID != segID {
		t.Fatalf("same-company asset should join the stamped segment: %+v", a.SegmentID)
	}

	// 同一企业的后续任务在网络地图里看得到这个网段（它是后续任务复用的基础）。
	later, err := bound.d.CreateTaskWithOptions(fmt.Sprintf("seg-later-%d", time.Now().UnixNano()), "goal", db.TaskCreateOptions{CompanyIDs: []int64{coID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bound.d.DeleteTask(later.ID) })
	ts2 := NewToolSet(nil, "worker")
	ts2.SetTaskID(later.ID)
	ts2.SetAssetStore(bound.as, bound.d.Companies())
	text, out := callStructuredTool(t, ts2.listNetworkMap(), map[string]any{})
	seen := false
	for _, s := range out["segments"].([]any) {
		if int64(s.(map[string]any)["id"].(float64)) == segID {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("a later task of the same company must see the stamped segment: %s", text)
	}
}

func mustLoadAssetT(t *testing.T, d *db.DB, id int64) *db.Asset {
	t.Helper()
	assets, err := d.Assets().GetByIDs([]int64{id})
	if err != nil || len(assets) != 1 {
		t.Fatalf("load asset %d: %v", id, err)
	}
	return assets[0]
}

func TestRegisterPivotAndLinkPathSetSegmentEntry(t *testing.T) {
	f := newSegToolFixture(t)
	host := f.insertIP(f.publicAddr("198.51.100", f.octA))
	other := f.insertIP(f.publicAddr("203.0.113", f.octA))

	seg1, _, _ := f.registerSegment(nil)
	text, out := f.call("register_pivot", map[string]any{
		"entry_asset_id": host, "kind": "socks5", "proxy_url": "socks5://127.0.0.1:1080", "target_segment_id": seg1,
	})
	if out["id"] == nil {
		t.Fatalf("register_pivot: %s", text)
	}
	if seg := f.segment(seg1); seg.EntryAssetID == nil || *seg.EntryAssetID != host {
		t.Fatalf("pivot must attach its target segment to the entry host: %+v", seg)
	}

	cidr2 := fmt.Sprintf("10.%d.%d.0/24", f.octA, f.octB%200+1)
	_, text, out = f.registerSegment(map[string]any{"cidr": cidr2})
	seg2 := int64(out["id"].(float64))
	f.segIDs = append(f.segIDs, seg2)
	text, out = f.call("link_network_path", map[string]any{
		"src_kind": "asset", "src_id": other, "dst_kind": "segment", "dst_id": seg2, "rel": "reaches",
	})
	if out["id"] == nil {
		t.Fatalf("link_network_path: %s", text)
	}
	if seg := f.segment(seg2); seg.EntryAssetID == nil || *seg.EntryAssetID != other {
		t.Fatalf("asset→segment reaches path must attach the segment: %+v", seg)
	}

	// 网段入口是运营者手工设置的：pivot 照常登记，不覆盖、不报错。
	manual := f.insertIP(f.publicAddr("192.0.2", f.octA))
	seg3, _, _ := f.registerSegment(map[string]any{"cidr": "10.255." + fmt.Sprint(f.octB) + ".0/24"})
	if _, err := f.as.Network().SetSegmentEntry(db.SegmentEntryInput{
		SegmentID: seg3, EntryAssetID: &manual, Source: db.SegmentEntrySourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	text, out = f.call("register_pivot", map[string]any{
		"entry_asset_id": host, "kind": "http", "proxy_url": "http://127.0.0.1:8081", "target_segment_id": seg3,
	})
	if out["id"] == nil {
		t.Fatalf("register_pivot against a manual entry must still succeed: %s", text)
	}
	if seg := f.segment(seg3); seg.EntryAssetID == nil || *seg.EntryAssetID != manual {
		t.Fatalf("manual entry must survive a pivot registration: %+v", seg)
	}
}

func TestListNetworkMapOrphans(t *testing.T) {
	f := newSegToolFixture(t)
	host := f.insertIP(f.publicAddr("198.51.100", f.octA))
	hostLabel := mustLoadAssetT(t, f.d, host).IP

	attached, _, _ := f.registerSegment(map[string]any{"label": "已挂接", "entry_asset_id": host})
	orphanCidr := fmt.Sprintf("10.%d.%d.0/24", f.octA, f.octB%200+1)
	_, out2 := f.call("register_network_segment", map[string]any{"cidr": orphanCidr, "layer": "internal", "label": "孤立"})
	if out2["id"] == nil {
		t.Fatalf("register orphan segment: %v", out2)
	}
	orphan := int64(out2["id"].(float64))
	f.segIDs = append(f.segIDs, orphan)

	text, out := f.call("list_network_map", map[string]any{})
	if out["segments"] == nil {
		t.Fatalf("list_network_map: %s", text)
	}
	orphans, _ := out["orphans"].([]any)
	if len(orphans) != 1 || int64(orphans[0].(float64)) != orphan {
		t.Fatalf("orphans=%v, want [%d]", orphans, orphan)
	}
	hosts, _ := out["entry_hosts"].([]any)
	found := false
	for _, h := range hosts {
		m, _ := h.(map[string]any)
		if int64(m["asset_id"].(float64)) == host && m["label"] == hostLabel {
			found = true
		}
	}
	if !found {
		t.Fatalf("entry_hosts=%v, want an entry for asset %d (%s)", hosts, host, hostLabel)
	}
	for _, s := range out["segments"].([]any) {
		m, _ := s.(map[string]any)
		id := int64(m["id"].(float64))
		if id == attached && m["entry_asset_id"] == nil {
			t.Fatalf("attached segment should expose entry_asset_id: %v", m)
		}
		if id == orphan && m["entry_asset_id"] != nil {
			t.Fatalf("orphan segment must not have an entry: %v", m)
		}
	}
}
