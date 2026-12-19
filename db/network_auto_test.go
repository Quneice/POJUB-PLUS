package db

import (
	"fmt"
	"testing"
)

// 归段断言：want 为 0 表示不属于任何网段。
func mustAssigned(t *testing.T, f *segEntryFixture, assetID, want int64) {
	t.Helper()
	a := mustLoadAsset(t, f, assetID)
	if want == 0 {
		if a.SegmentID != nil {
			t.Fatalf("asset %d (%s %s) should have no segment, got #%d", assetID, a.Type, a.IP, *a.SegmentID)
		}
		return
	}
	if a.SegmentID == nil || *a.SegmentID != want {
		t.Fatalf("asset %d (%s %s) segment=%v, want #%d", assetID, a.Type, a.IP, a.SegmentID, want)
	}
}

func mustLoadAsset(t *testing.T, f *segEntryFixture, assetID int64) *Asset {
	t.Helper()
	assets, err := f.as.GetByIDs([]int64{assetID})
	if err != nil || len(assets) != 1 || assets[0] == nil {
		t.Fatalf("load asset %d: %v", assetID, err)
	}
	return assets[0]
}

func mustSegmentSource(t *testing.T, f *segEntryFixture, assetID int64, want string) {
	t.Helper()
	var got string
	if err := f.d.QueryRow(`SELECT COALESCE(segment_source,'') FROM assets WHERE id=$1`, assetID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("asset %d segment_source=%q, want %q", assetID, got, want)
	}
}

func mustPosition(t *testing.T, f *segEntryFixture, assetID int64, want string) {
	t.Helper()
	if got := mustLoadAsset(t, f, assetID).NetworkPosition; got != want {
		t.Fatalf("asset %d network_position=%q, want %q", assetID, got, want)
	}
}

func TestAutoAssignSegmentLongestPrefixAndProvenance(t *testing.T) {
	f := newSegEntryFixture(t)
	a, b := f.octA, f.octB
	c := b%200 + 1
	segA := f.segment(fmt.Sprintf("10.%d.0.0/16", a), "internal", nil)
	segB := f.segment(fmt.Sprintf("10.%d.%d.0/24", a, b), "internal", nil)

	// 最长前缀优先。
	inB := f.ip(fmt.Sprintf("10.%d.%d.5", a, b))
	mustAssigned(t, f, inB, segB.ID)
	mustSegmentSource(t, f, inB, "auto")
	mustPosition(t, f, inB, "internal")
	inA := f.ip(fmt.Sprintf("10.%d.%d.5", a, c))
	mustAssigned(t, f, inA, segA.ID)

	// 历史行：segment_source 为空但 segment_id 非空，全量回填也不改写。
	if _, err := f.d.Exec(`UPDATE assets SET segment_source='' WHERE id=$1`, inA); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.AutoAssignSegmentMembership(0); err != nil {
		t.Fatal(err)
	}
	mustAssigned(t, f, inA, segA.ID)
	mustSegmentSource(t, f, inA, "")

	// auto 行在出现更长前缀的网段时被改走；历史行不动。
	movable := f.ip(fmt.Sprintf("10.%d.%d.9", a, c))
	mustAssigned(t, f, movable, segA.ID)
	segC := f.segment(fmt.Sprintf("10.%d.%d.0/24", a, c), "internal", nil)
	mustAssigned(t, f, movable, segC.ID)
	mustAssigned(t, f, inA, segA.ID)

	// 显式归属优先于后来登记的更长前缀网段。
	explicit := f.ip(fmt.Sprintf("10.%d.%d.200", a, c))
	mustAssigned(t, f, explicit, segC.ID)
	if err := f.n.SetAssetNetwork(explicit, &segA.ID, nil); err != nil {
		t.Fatal(err)
	}
	mustAssigned(t, f, explicit, segA.ID)
	mustSegmentSource(t, f, explicit, "agent")
	f.segment(fmt.Sprintf("10.%d.%d.128/25", a, c), "internal", nil)
	mustAssigned(t, f, explicit, segA.ID)
	mustSegmentSource(t, f, explicit, "agent")

	// 非内网网段的外网位置是 external。
	segE := f.segment(fmt.Sprintf("172.16.%d.0/24", a), "boundary", nil)
	inE := f.ip(fmt.Sprintf("172.16.%d.6", a))
	mustAssigned(t, f, inE, segE.ID)
	mustPosition(t, f, inE, "external")

	// IPv6 地址不归入 IPv4 网段。
	v6 := f.ip(fmt.Sprintf("fd%02x:%x::1", f.stamp%256, (f.stamp>>8)%0xffff))
	mustAssigned(t, f, v6, 0)
}

func TestAutoAssignSegmentCompanyRule(t *testing.T) {
	f := newSegEntryFixture(t)
	a, b := f.octA, f.octB
	c := b%200 + 1
	coX, coY := f.company(), f.company()

	s1 := f.segment(fmt.Sprintf("10.%d.%d.0/24", a, b), "internal", &coX)                     // 企业甲的网段
	s2 := f.segment(fmt.Sprintf("10.%d.%d.0/24", a, c), "internal", nil)                      // 无企业，来源任务是本任务
	s3 := f.segmentRaw(SegmentReq{CIDR: fmt.Sprintf("172.17.%d.0/24", b), Layer: "internal"}) // 无企业，无来源任务

	// 企业网段只收本企业的资产。
	x1 := f.ipOfCompany(fmt.Sprintf("10.%d.%d.11", a, b), coX)
	mustAssigned(t, f, x1, s1.ID)
	mustAssigned(t, f, f.ip(fmt.Sprintf("10.%d.%d.12", a, b)), 0)
	mustAssigned(t, f, f.ipOfCompany(fmt.Sprintf("10.%d.%d.13", a, b), coY), 0)

	// 无企业的任务网段：收无主资产，或本任务登记的企业资产。
	probe := f.ip(fmt.Sprintf("10.%d.%d.11", a, c))
	mustAssigned(t, f, probe, s2.ID)
	y2 := f.ipTask(fmt.Sprintf("10.%d.%d.12", a, c))
	f.forceCompany(y2, coY)
	mustAssigned(t, f, y2, s2.ID)
	mustAssigned(t, f, f.ipOfCompany(fmt.Sprintf("10.%d.%d.13", a, c), coY), 0)

	// 无企业的全局网段只收无主资产。
	mustAssigned(t, f, f.ip(fmt.Sprintf("172.17.%d.13", b)), s3.ID)
	mustAssigned(t, f, f.ipOfCompany(fmt.Sprintf("172.17.%d.14", b), coX), 0)
}

func TestAutoAssignDerivedIPAndBackfillOnSegmentUpsert(t *testing.T) {
	f := newSegEntryFixture(t)
	addr := fmt.Sprintf("10.%d.%d.7", f.octA, f.octB)
	lateAddr := fmt.Sprintf("172.16.%d.9", f.octB)
	f.hosts = append(f.hosts, lateAddr)

	// 先有网段：service 行和它派生出来的 ip 行都要归段。
	seg := f.segment(f.cidr(), "internal", nil)
	svcID := f.service("http://"+addr+":8080", addr)
	mustAssigned(t, f, svcID, seg.ID)
	var derived int64
	if err := f.d.QueryRow(`SELECT id FROM assets WHERE type='ip' AND ip=$1`, addr).Scan(&derived); err != nil {
		t.Fatal(err)
	}
	f.assetIDs = append(f.assetIDs, derived)
	mustAssigned(t, f, derived, seg.ID)

	// 先有资产：登记网段时回填。
	late := f.ip(lateAddr)
	mustAssigned(t, f, late, 0)
	lateSeg := f.segment(fmt.Sprintf("172.16.%d.0/24", f.octB), "internal", nil)
	mustAssigned(t, f, late, lateSeg.ID)
}

func TestSetAssetNetworkDerivesSegmentFromPivot(t *testing.T) {
	f := newSegEntryFixture(t)
	seg := f.segment(f.cidr(), "internal", nil)
	host := f.ip(f.publicAddr("198.51.100", f.octA))
	pid, err := f.n.CreatePivot(PivotReq{TaskID: f.task.ID, EntryAssetID: &host, Kind: "socks5", TargetSegmentID: &seg.ID})
	if err != nil {
		t.Fatal(err)
	}

	// 只给 pivot：网段取 pivot 的目标网段。
	target := f.ip(f.publicAddr("203.0.113", f.octA))
	if err := f.n.SetAssetNetwork(target, nil, &pid); err != nil {
		t.Fatal(err)
	}
	mustAssigned(t, f, target, seg.ID)
	mustSegmentSource(t, f, target, "agent")
	if got := mustLoadAsset(t, f, target).ViaPivotID; got == nil || *got != pid {
		t.Fatalf("via_pivot_id=%v, want %d", got, pid)
	}

	// 显式给 segment_id：来源记为 agent。
	other := f.ip(f.publicAddr("192.0.2", f.octA))
	if err := f.n.SetAssetNetwork(other, &seg.ID, nil); err != nil {
		t.Fatal(err)
	}
	mustAssigned(t, f, other, seg.ID)
	mustSegmentSource(t, f, other, "agent")
}
