package db

import (
	"fmt"
	"strings"
	"testing"
)

func covNode(t *testing.T, g *CoverageGraphData, key string) *CoverageGraphNode {
	t.Helper()
	for i := range g.Nodes {
		if g.Nodes[i].Key == key {
			return &g.Nodes[i]
		}
	}
	t.Fatalf("node %q not in coverage graph (have %d nodes)", key, len(g.Nodes))
	return nil
}

// covHasEdge 报告是否有一条 src → dst 的边；rel 非空时还要求关系相符。
func covHasEdge(g *CoverageGraphData, src, dst, rel string) bool {
	for _, e := range g.Edges {
		if e.Src == src && e.Dst == dst && (rel == "" || e.Rel == rel) {
			return true
		}
	}
	return false
}

func TestCoverageZonePublicIPAssetIsInternet(t *testing.T) {
	zone, reason := AssetZone(ZoneInput{Kind: "ip", IP: "203.0.113.9"})
	if zone != ZoneInternet || !strings.Contains(reason, "互联网") {
		t.Fatalf("public ip asset: zone=%q reason=%q", zone, reason)
	}
}

func TestCoverageGraphIncludesSegmentPivotAndPath(t *testing.T) {
	f := newSegEntryFixture(t)
	entryAddr := f.publicAddr("198.51.100", f.octA)
	entry := f.ipTask(entryAddr)
	memberAddr := fmt.Sprintf("10.%d.%d.5", f.octA, f.octB)
	member := f.ipTask(memberAddr)
	f.scopeIP(entryAddr)
	f.scopeIP(memberAddr)

	seg := f.segmentRaw(SegmentReq{CIDR: f.cidr(), Layer: "internal", Label: "生产区", SourceTaskID: f.task.ID, Source: "agent"})
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: seg.ID, EntryAssetID: &entry, Source: SegmentEntrySourceManual}); err != nil {
		t.Fatal(err)
	}
	pivot, err := f.n.CreatePivot(PivotReq{
		TaskID: f.task.ID, EntryAssetID: &entry, Kind: "socks5", ProxyURL: "socks5://127.0.0.1:1080", TargetSegmentID: &seg.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.n.UpsertHostAccess(HostAccessReq{TaskID: f.task.ID, AssetID: member, Kind: "shell", Privilege: "admin", PivotID: &pivot}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.n.AddPath(PathReq{TaskID: f.task.ID, SrcKind: "pivot", SrcID: pivot, DstKind: "segment", DstID: seg.ID, Rel: "reaches", Confidence: "observed", CreatedByPhase: "lateral"}); err != nil {
		t.Fatal(err)
	}

	g, err := f.as.BuildCoverageGraph(f.task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}

	segKey, pivKey := segmentKey(seg.ID), "p:"+fmt.Sprint(pivot)
	s := covNode(t, g, segKey)
	if s.Kind != "segment" || s.Zone != "internal" || s.Label != "生产区" || s.InScope {
		t.Fatalf("segment node: %+v", *s)
	}
	if s.SegmentID != seg.ID || s.SegmentCIDR != f.cidr() || s.EntryAssetID != entry || s.EntrySource != "manual" || s.SegmentDepth != 1 {
		t.Fatalf("segment fields: %+v", *s)
	}
	p := covNode(t, g, pivKey)
	if p.Kind != "pivot" || p.PivotKind != "socks5" || p.PivotStatus != "active" {
		t.Fatalf("pivot node: %+v", *p)
	}
	m := covNode(t, g, assetKey(member))
	if m.AccessKind != "shell" || m.AccessPrivilege != "admin" || m.Zone != "internal" || m.SegmentID != seg.ID {
		t.Fatalf("member node: %+v", *m)
	}

	for _, e := range []struct{ src, dst, rel string }{
		{assetKey(member), segKey, ""}, // 成员 → 网段
		{segKey, assetKey(entry), ""},  // 挂接：网段 → 入口主机
		{pivKey, segKey, "reaches"},    // 跳板 → 目标网段
		{pivKey, assetKey(entry), ""},  // 跳板 → 入口主机
	} {
		if !covHasEdge(g, e.src, e.dst, e.rel) {
			t.Errorf("missing edge %s → %s (rel=%q); edges=%+v", e.src, e.dst, e.rel, g.Edges)
		}
	}
	// 有网段的 ip 不再直接连企业节点。
	if covHasEdge(g, assetKey(member), companyKey(0), "") {
		t.Errorf("member must not link to a company node directly")
	}
}

func TestCoverageGraphLegacyUnchanged(t *testing.T) {
	f := newSegEntryFixture(t)
	addr := f.publicAddr("203.0.113", f.octA)
	private := fmt.Sprintf("10.%d.%d.6", f.octA, f.octB)
	privateID := f.ipTask(private)
	publicID := f.ipTask(addr)
	f.scopeIP(addr)
	f.scopeIP(private)

	g, err := f.as.BuildCoverageGraph(f.task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	legacy := map[string]bool{"company": true, "root_domain": true, "subdomain": true, "ip": true, "service": true, "app": true, "endpoint": true}
	for _, n := range g.Nodes {
		if !legacy[n.Kind] {
			t.Errorf("unexpected node kind %q (key %s)", n.Kind, n.Key)
		}
	}
	for _, e := range g.Edges {
		if e.Rel != "" {
			t.Errorf("unexpected rel edge %+v", e)
		}
	}
	if got := covNode(t, g, assetKey(privateID)).Zone; got != "internal" {
		t.Fatalf("private ip zone=%q", got)
	}
	if got := covNode(t, g, assetKey(publicID)).Zone; got != "internet" {
		t.Fatalf("public ip zone=%q", got)
	}
}

func TestCoverageGraphCrossTaskSegmentAndConnectorEntry(t *testing.T) {
	f := newSegEntryFixture(t)
	// 网段不属于本任务，也没有企业：只有被图内资产引用时才应出现。
	seg := f.segmentRaw(SegmentReq{CIDR: f.cidr(), Layer: "internal", Label: "跨任务网段"})
	memberAddr := fmt.Sprintf("10.%d.%d.7", f.octA, f.octB)
	member := f.ipTask(memberAddr)
	f.scopeIP(memberAddr)
	// 入口主机不在任务范围内。
	entry := f.ip(f.publicAddr("192.0.2", f.octA))
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: seg.ID, EntryAssetID: &entry, Source: SegmentEntrySourceManual}); err != nil {
		t.Fatal(err)
	}

	g, err := f.as.BuildCoverageGraph(f.task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	segKey := segmentKey(seg.ID)
	s := covNode(t, g, segKey)
	if s.Kind != "segment" || s.Label != "跨任务网段" {
		t.Fatalf("cross-task segment node: %+v", *s)
	}
	e := covNode(t, g, assetKey(entry))
	if e.InScope || e.IP != f.publicAddr("192.0.2", f.octA) {
		t.Fatalf("entry host must be a gray connector node: %+v", *e)
	}
	if !covHasEdge(g, segKey, assetKey(entry), "") || !covHasEdge(g, assetKey(member), segKey, "") {
		t.Fatalf("missing attach/member edges; edges=%+v", g.Edges)
	}
	if covNode(t, g, assetKey(member)).SegmentID != seg.ID {
		t.Fatalf("member should belong to the cross-task segment")
	}
}
