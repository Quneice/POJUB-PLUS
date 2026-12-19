package db

import (
	"fmt"
	"strings"
	"testing"
)

// labTopology 复刻 enterprise-chain 靶场：入口主机 → DMZ 网段 → 双网卡跳板机 →
// 办公网段 → 双网卡 Jenkins → 核心网段 → redis。另有一个与本链无关的网段和主机。
type labTopology struct {
	dmz, office, core, other NetworkSegment
	entryIP                  int64 // 入口主机（入口是 service，层级里归一到它的 ip 资产）
	jump, jenkinsIP, redis   int64
	jenkinsSvc               int64
	another                  int64 // 无关网段里的主机
	redisAddr                string
}

func buildLabTopology(t *testing.T, f *segEntryFixture) labTopology {
	t.Helper()
	a, b := f.octA, f.octB
	c, d, e := b%200+1, b%200+2, b%200+3
	addr := func(oct, last int) string { return fmt.Sprintf("10.%d.%d.%d", a, oct, last) }
	seg := func(oct int, layer, label string) NetworkSegment {
		return f.segmentRaw(SegmentReq{
			CIDR: fmt.Sprintf("10.%d.%d.0/24", a, oct), Layer: layer, Label: label, SourceTaskID: f.task.ID, Source: "agent",
		})
	}
	manual := func(segID, entry int64) {
		t.Helper()
		if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segID, EntryAssetID: &entry, Source: SegmentEntrySourceManual}); err != nil {
			t.Fatal(err)
		}
	}

	tp := labTopology{redisAddr: addr(d, 30)}
	tp.dmz = seg(b, "boundary", "DMZ")
	tp.office = seg(c, "internal", "办公")
	tp.core = seg(d, "internal", "核心")
	tp.other = seg(e, "internal", "无关")

	entryAddr := f.publicAddr("192.0.2", a)
	entrySvc := f.service("http://"+entryAddr+":18022", entryAddr)
	tp.entryIP = ipAssetID(t, f, entryAddr)
	manual(tp.dmz.ID, entrySvc)

	tp.jump = f.ip(addr(b, 11))
	manual(tp.office.ID, tp.jump)

	jenkinsAddr := addr(c, 20)
	jenkinsSvc := f.service("http://"+jenkinsAddr+":8080", jenkinsAddr)
	tp.jenkinsIP = ipAssetID(t, f, jenkinsAddr)
	tp.jenkinsSvc = jenkinsSvc
	manual(tp.core.ID, jenkinsSvc)

	tp.redis = f.ip(tp.redisAddr)
	tp.another = f.ip(addr(e, 30))
	return tp
}

func ipAssetID(t *testing.T, f *segEntryFixture, addr string) int64 {
	t.Helper()
	var id int64
	if err := f.d.QueryRow(`SELECT id FROM assets WHERE type='ip' AND ip=$1`, addr).Scan(&id); err != nil {
		t.Fatalf("ip asset %s: %v", addr, err)
	}
	f.assetIDs = append(f.assetIDs, id)
	return id
}

func treeNode(t *testing.T, tree *AssetTree, key string) *AssetTreeNode {
	t.Helper()
	for i := range tree.Nodes {
		if tree.Nodes[i].Key == key {
			return &tree.Nodes[i]
		}
	}
	t.Fatalf("node %q not in tree", key)
	return nil
}

func (tp labTopology) has(t *testing.T, tree *AssetTree, key string) bool {
	t.Helper()
	for _, n := range tree.Nodes {
		if n.Key == key {
			return true
		}
	}
	return false
}

func TestBuildAssetTreeNestsLabTopology(t *testing.T) {
	f := newSegEntryFixture(t)
	tp := buildLabTopology(t, f)

	tree, err := f.d.BuildAssetTree("", "")
	if err != nil {
		t.Fatal(err)
	}

	dmz := treeNode(t, tree, "s:"+fmt.Sprint(tp.dmz.ID))
	if dmz.Kind != "segment" || dmz.Parent != assetKey(tp.entryIP) {
		t.Fatalf("dmz: kind=%q parent=%q, want parent %q", dmz.Kind, dmz.Parent, assetKey(tp.entryIP))
	}
	if dmz.Depth != 1 || dmz.Zone != "boundary" || dmz.Label != "边界 · DMZ" {
		t.Fatalf("dmz: depth=%d zone=%q label=%q", dmz.Depth, dmz.Zone, dmz.Label)
	}
	if dmz.SegmentID != tp.dmz.ID || dmz.SegmentCIDR != tp.dmz.CIDR || dmz.SegmentLabel != "DMZ" || dmz.SegmentLayer != "boundary" {
		t.Fatalf("dmz fields: %+v", dmz)
	}
	if dmz.EntryAssetID == 0 || dmz.EntrySource != "manual" {
		t.Fatalf("dmz entry: id=%d source=%q", dmz.EntryAssetID, dmz.EntrySource)
	}

	jump := treeNode(t, tree, assetKey(tp.jump))
	if jump.Parent != dmz.Key || jump.Zone != "boundary" || jump.SegmentID != tp.dmz.ID || jump.EntrySegmentCount != 1 {
		t.Fatalf("jump: parent=%q zone=%q segment=%d entry_count=%d", jump.Parent, jump.Zone, jump.SegmentID, jump.EntrySegmentCount)
	}

	office := treeNode(t, tree, "s:"+fmt.Sprint(tp.office.ID))
	if office.Parent != assetKey(tp.jump) || office.Depth != 2 || office.Label != "内网 · 办公" || office.Zone != "internal" {
		t.Fatalf("office: parent=%q depth=%d label=%q zone=%q", office.Parent, office.Depth, office.Label, office.Zone)
	}
	if !strings.Contains(office.Summary, fmt.Sprintf("10.%d.%d.11", f.octA, f.octB)) {
		t.Fatalf("office summary should name its entry host: %q", office.Summary)
	}

	jenkinsNode := treeNode(t, tree, assetKey(tp.jenkinsIP))
	if jenkinsNode.Parent != office.Key || jenkinsNode.EntrySegmentCount != 1 {
		t.Fatalf("jenkins ip parent=%q entry_count=%d, want %q / 1", jenkinsNode.Parent, jenkinsNode.EntrySegmentCount, office.Key)
	}
	core := treeNode(t, tree, "s:"+fmt.Sprint(tp.core.ID))
	if core.Parent != assetKey(tp.jenkinsIP) || core.Depth != 3 {
		t.Fatalf("core: parent=%q depth=%d", core.Parent, core.Depth)
	}
	if got := treeNode(t, tree, assetKey(tp.redis)).Parent; got != core.Key {
		t.Fatalf("redis parent=%q, want %q", got, core.Key)
	}

	// service 仍挂在它的 ip 资产下，不直接挂网段。
	svcNodes := 0
	for _, n := range tree.Nodes {
		if n.AssetID == tp.jenkinsSvc {
			svcNodes++
			// Jenkins 的 web 服务地址在办公网段里：它归属办公网段，同时是核心网段的入口。
			// 入口主机徽标记在归一后的 ip 资产上。
			if n.Kind != "service" || n.SegmentID != tp.office.ID || n.Parent != assetKey(tp.jenkinsIP) || n.EntrySegmentCount != 0 {
				t.Fatalf("jenkins service node: %+v", n)
			}
		}
	}
	if svcNodes != 1 {
		t.Fatalf("expected the jenkins service in the tree, got %d", svcNodes)
	}
}

func TestBuildAssetTreeEntrylessSegment(t *testing.T) {
	f := newSegEntryFixture(t)
	co := f.company()
	withCo := f.segmentRaw(SegmentReq{CIDR: fmt.Sprintf("10.%d.%d.0/24", f.octA, f.octB), Layer: "internal", CompanyID: &co})
	free := f.segmentRaw(SegmentReq{CIDR: fmt.Sprintf("10.%d.%d.0/24", f.octA, f.octB%200+1), Layer: "internal"})

	tree, err := f.d.BuildAssetTree("", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := treeNode(t, tree, "s:"+fmt.Sprint(withCo.ID)).Parent; got != companyKey(co) {
		t.Fatalf("company segment parent=%q, want %q", got, companyKey(co))
	}
	if got := treeNode(t, tree, "s:"+fmt.Sprint(free.ID)); got.Parent != "" || got.Depth != 0 || got.Zone != "internal" {
		t.Fatalf("company-less segment: %+v", got)
	}
	if got := treeNode(t, tree, "s:"+fmt.Sprint(free.ID)).Label; got != "内网 · "+free.CIDR {
		t.Fatalf("unlabeled segment label=%q", got)
	}
}

func TestBuildAssetTreeFilteredKeepsSegmentAncestors(t *testing.T) {
	f := newSegEntryFixture(t)
	tp := buildLabTopology(t, f)

	tree, err := f.d.BuildAssetTree("ip==\""+tp.redisAddr+"\"", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"s:" + fmt.Sprint(tp.core.ID), assetKey(tp.jenkinsIP),
		"s:" + fmt.Sprint(tp.office.ID), assetKey(tp.jump),
		"s:" + fmt.Sprint(tp.dmz.ID), assetKey(tp.entryIP),
	} {
		if !tp.has(t, tree, key) {
			t.Fatalf("ancestor %q missing from the filtered tree", key)
		}
	}
	redis := treeNode(t, tree, assetKey(tp.redis))
	if !redis.Matched || tree.Matched != 1 {
		t.Fatalf("matched=%v tree.Matched=%d", redis.Matched, tree.Matched)
	}
	for _, key := range []string{assetKey(tp.another), "s:" + fmt.Sprint(tp.other.ID)} {
		if tp.has(t, tree, key) {
			t.Fatalf("unrelated %q leaked into the filtered tree", key)
		}
	}
	for _, key := range []string{"s:" + fmt.Sprint(tp.core.ID), "s:" + fmt.Sprint(tp.dmz.ID)} {
		if treeNode(t, tree, key).Matched {
			t.Fatalf("segment node %q must not count as matched", key)
		}
	}
}
