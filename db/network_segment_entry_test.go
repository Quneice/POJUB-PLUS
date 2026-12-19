package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// segEntryFixture 为网段入口测试准备唯一的网段与主机资产，并在测试结束时清理。
// 地址与网段都由纳秒时间戳派生，共享测试库里并行残留的数据不会互相干扰。
type segEntryFixture struct {
	t        *testing.T
	d        *DB
	as       *AssetStore
	cs       *CompanyStore
	n        *NetworkStore
	task     *Task
	stamp    int64
	octA     int
	octB     int
	assetIDs []int64
	segIDs   []int64
	coIDs    []int64
	urls     []string
	hosts    []string
}

func newSegEntryFixture(t *testing.T) *segEntryFixture {
	t.Helper()
	d, as, cs := testSetup(t)
	t.Cleanup(func() { _ = d.Close() })
	stamp := time.Now().UnixNano()
	f := &segEntryFixture{
		t: t, d: d, as: as, cs: cs, n: as.Network(), stamp: stamp,
		octA: int(stamp/100%200 + 1), octB: int(stamp%200 + 1),
	}
	task, err := d.CreateTask(fmt.Sprintf("seg-entry-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.task = task
	t.Cleanup(func() {
		for _, id := range f.segIDs {
			_, _ = d.Exec(`DELETE FROM network_segments WHERE id = $1`, id)
		}
		for _, id := range f.assetIDs {
			_, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, id)
		}
		for _, u := range f.urls {
			_, _ = d.Exec(`DELETE FROM assets WHERE url = $1`, u)
		}
		if len(f.hosts) > 0 {
			_, _ = d.Exec(`DELETE FROM assets WHERE domain = ANY($1::text[]) OR (type = 'ip' AND ip = ANY($1::text[]))`, f.hosts)
		}
		_ = d.DeleteTask(task.ID)
		for _, id := range f.coIDs {
			_ = cs.DeleteCompany(id)
		}
	})
	return f
}

// cidr 返回本测试专属的 /24。
func (f *segEntryFixture) cidr() string {
	return fmt.Sprintf("10.%d.%d.0/24", f.octA, f.octB)
}

// publicAddr 返回一个公网（TEST-NET）地址，保证不会落进任何私网网段。
func (f *segEntryFixture) publicAddr(net string, last int) string {
	return fmt.Sprintf("%s.%d", net, last)
}

// segment 登记一个归属于本测试任务的网段。
func (f *segEntryFixture) segment(cidr, layer string, companyID *int64) NetworkSegment {
	f.t.Helper()
	return f.segmentRaw(SegmentReq{CIDR: cidr, Layer: layer, CompanyID: companyID, SourceTaskID: f.task.ID, Source: "agent"})
}

// segmentRaw 登记一个网段，来源字段由调用方决定。
func (f *segEntryFixture) segmentRaw(req SegmentReq) NetworkSegment {
	f.t.Helper()
	id, err := f.n.UpsertSegment(req)
	if err != nil {
		f.t.Fatal(err)
	}
	f.segIDs = append(f.segIDs, id)
	return *f.mustSegment(id)
}

func (f *segEntryFixture) mustSegment(id int64) *NetworkSegment {
	f.t.Helper()
	seg, err := f.n.GetSegment(id)
	if err != nil || seg == nil {
		f.t.Fatalf("get segment %d: %+v err=%v", id, seg, err)
	}
	return seg
}

func (f *segEntryFixture) ip(addr string) int64 {
	f.t.Helper()
	id, err := f.as.UpsertIP(UpsertIPReq{IP: addr})
	if err != nil {
		f.t.Fatal(err)
	}
	f.assetIDs = append(f.assetIDs, id)
	return id
}

func (f *segEntryFixture) ipOfCompany(addr string, companyID int64) int64 {
	f.t.Helper()
	id, err := f.as.CreateManualAsset(ManualAssetInput{Type: "ip", IP: addr, CompanyID: &companyID})
	if err != nil {
		f.t.Fatal(err)
	}
	f.assetIDs = append(f.assetIDs, id)
	return id
}

// service 登记一个 HTTP 服务；给出 ip 时一并填入地址列。
func (f *segEntryFixture) service(url string, ip ...string) int64 {
	f.t.Helper()
	req := UpsertHTTPServiceReq{URL: url}
	if len(ip) > 0 {
		req.IP = ip[0]
	}
	id, err := f.as.UpsertHTTPService(req)
	if err != nil {
		f.t.Fatal(err)
	}
	f.urls = append(f.urls, url)
	if len(ip) > 0 {
		f.hosts = append(f.hosts, ip[0])
	}
	return id
}

// ipTask 登记一个挂到本测试任务上的地址。
func (f *segEntryFixture) ipTask(addr string) int64 {
	f.t.Helper()
	id, err := f.as.UpsertIP(UpsertIPReq{IP: addr, TaskID: f.task.ID})
	if err != nil {
		f.t.Fatal(err)
	}
	f.assetIDs = append(f.assetIDs, id)
	return id
}

// scopeIP 以运营者身份把一个地址加进任务的测试范围。AddAutoScope 受归属闸门
// 约束（没有基线的任务、公共基础设施地址都不收），测试里要用覆盖图就得走这条。
func (f *segEntryFixture) scopeIP(addr string) {
	f.t.Helper()
	if _, err := f.as.AddAgentScope(f.task.ID, "ip", addr, "test baseline", "manual"); err != nil {
		f.t.Fatal(err)
	}
}

// forceCompany 直接给资产打上企业（模拟企业归属已经算好的行）。
func (f *segEntryFixture) forceCompany(assetID, companyID int64) {
	f.t.Helper()
	if _, err := f.d.Exec(`UPDATE assets SET company_id=$2, company_source='explicit' WHERE id=$1`, assetID, companyID); err != nil {
		f.t.Fatal(err)
	}
}

func (f *segEntryFixture) company() int64 {
	f.t.Helper()
	id, _, err := f.cs.UpsertCompany(fmt.Sprintf("SegEntry %d-%d", time.Now().UnixNano(), len(f.coIDs)), "")
	if err != nil {
		f.t.Fatal(err)
	}
	f.coIDs = append(f.coIDs, id)
	return id
}

func TestSetSegmentEntryAgentAndManualPrecedence(t *testing.T) {
	f := newSegEntryFixture(t)
	seg := f.segment(f.cidr(), "internal", nil)
	hostA := f.ip(f.publicAddr("198.51.100", f.octA))
	hostB := f.ip(f.publicAddr("203.0.113", f.octB))
	if hostA == hostB {
		t.Fatalf("hosts must be distinct: %d", hostA)
	}

	set := func(entry *int64, source string) (SegmentEntryResult, error) {
		return f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: seg.ID, EntryAssetID: entry, Source: source})
	}
	wantEntry := func(step string, id int64, source string) {
		t.Helper()
		got := f.mustSegment(seg.ID)
		if got.EntryAssetID == nil || *got.EntryAssetID != id || got.EntrySource != source {
			t.Fatalf("%s: entry=%v source=%q, want %d/%q", step, got.EntryAssetID, got.EntrySource, id, source)
		}
	}
	wantNoEntry := func(step string) {
		t.Helper()
		got := f.mustSegment(seg.ID)
		if got.EntryAssetID != nil || got.EntrySource != "" {
			t.Fatalf("%s: expected no entry, got %v/%q", step, got.EntryAssetID, got.EntrySource)
		}
	}

	// agent 写入，再被 agent 覆盖。
	res, err := set(&hostA, SegmentEntrySourceAgent)
	if err != nil {
		t.Fatal(err)
	}
	if res.EntryAssetID != hostA || res.Source != SegmentEntrySourceAgent || res.EntryLabel == "" {
		t.Fatalf("agent set result: %+v", res)
	}
	wantEntry("agent A", hostA, SegmentEntrySourceAgent)
	if _, err := set(&hostB, SegmentEntrySourceAgent); err != nil {
		t.Fatal(err)
	}
	wantEntry("agent B overrides agent A", hostB, SegmentEntrySourceAgent)

	// manual 覆盖 agent；之后 agent 不能再改。
	if _, err := set(&hostA, SegmentEntrySourceManual); err != nil {
		t.Fatal(err)
	}
	wantEntry("manual A", hostA, SegmentEntrySourceManual)
	if _, err := set(&hostB, SegmentEntrySourceAgent); !errors.Is(err, ErrSegmentEntryManual) {
		t.Fatalf("agent over manual: want ErrSegmentEntryManual, got %v", err)
	}
	wantEntry("manual survives agent", hostA, SegmentEntrySourceManual)

	// manual 传 nil 清除。
	if _, err := set(nil, SegmentEntrySourceManual); err != nil {
		t.Fatal(err)
	}
	wantNoEntry("manual clear")

	// agent 传 nil 不动现有入口。
	if _, err := set(&hostB, SegmentEntrySourceAgent); err != nil {
		t.Fatal(err)
	}
	if _, err := set(nil, SegmentEntrySourceAgent); err != nil {
		t.Fatal(err)
	}
	wantEntry("agent nil is a no-op", hostB, SegmentEntrySourceAgent)

	if _, err := set(&hostA, "bogus"); err == nil {
		t.Fatal("expected unknown source to be rejected")
	}
}

func TestSetSegmentEntryValidation(t *testing.T) {
	f := newSegEntryFixture(t)
	base := fmt.Sprintf("10.%d.%d", f.octA, f.octB)
	segA := f.segment(base+".0/25", "internal", nil)
	segB := f.segment(base+".128/25", "internal", nil)

	// 入口资产不存在。
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segA.ID, EntryAssetID: int64Ptr(999999999), Source: SegmentEntrySourceAgent}); err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("missing entry asset: %v", err)
	}

	// 入口是本网段内的地址。
	inside := f.ip(base + ".5")
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segA.ID, EntryAssetID: &inside, Source: SegmentEntrySourceAgent}); err == nil || !strings.Contains(err.Error(), "上游网段") {
		t.Fatalf("entry inside segment by IP: %v", err)
	}

	// 入口地址不在网段内，但 segment_id 指向本网段。
	member := f.ip(f.publicAddr("198.51.100", f.octA))
	if err := f.n.SetAssetNetwork(member, &segA.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segA.ID, EntryAssetID: &member, Source: SegmentEntrySourceAgent}); err == nil || !strings.Contains(err.Error(), "上游网段") {
		t.Fatalf("entry inside segment by segment_id: %v", err)
	}

	// 企业不一致被拒；同企业或一方无企业放行。
	coX := f.company()
	coY := f.company()
	segC := f.segment(fmt.Sprintf("172.16.%d.0/24", f.octA), "internal", &coX)
	hostY := f.ipOfCompany(f.publicAddr("203.0.113", f.octB), coY)
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segC.ID, EntryAssetID: &hostY, Source: SegmentEntrySourceAgent}); err == nil || !strings.Contains(err.Error(), "同一企业") {
		t.Fatalf("company mismatch: %v", err)
	}
	hostX := f.ipOfCompany(f.publicAddr("198.51.100", f.octB), coX)
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segC.ID, EntryAssetID: &hostX, Source: SegmentEntrySourceAgent}); err != nil {
		t.Fatalf("same company: %v", err)
	}
	hostNone := f.ip(f.publicAddr("192.0.2", f.octA))
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segC.ID, EntryAssetID: &hostNone, Source: SegmentEntrySourceManual}); err != nil {
		t.Fatalf("company segment, company-less entry: %v", err)
	}

	// 成环：B 的入口在 A 里，再把 A 的入口设到 B 里的主机。
	if err := f.n.SetAssetNetwork(inside, &segA.ID, nil); err != nil {
		t.Fatal(err)
	}
	inB := f.ip(base + ".200")
	if err := f.n.SetAssetNetwork(inB, &segB.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segB.ID, EntryAssetID: &inside, Source: SegmentEntrySourceManual}); err != nil {
		t.Fatalf("first half of the cycle must be accepted: %v", err)
	}
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: segA.ID, EntryAssetID: &inB, Source: SegmentEntrySourceManual}); err == nil || !strings.Contains(err.Error(), "环") {
		t.Fatalf("cycle: %v", err)
	}
	if got := f.mustSegment(segA.ID); got.EntryAssetID != nil {
		t.Fatalf("cycle must not be written: %+v", got)
	}
	if got := f.mustSegment(segB.ID); got.EntryAssetID == nil || *got.EntryAssetID != inside {
		t.Fatalf("first half must remain: %+v", got)
	}

	// 网段不存在。
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: 999999999, EntryAssetID: &hostNone, Source: SegmentEntrySourceManual}); err == nil {
		t.Fatal("expected unknown segment to be rejected")
	}
}

func TestEffectiveSegmentEntryPivotFallback(t *testing.T) {
	f := newSegEntryFixture(t)
	seg := f.segment(f.cidr(), "internal", nil)
	host := f.ip(f.publicAddr("198.51.100", f.octA))
	other := f.ip(f.publicAddr("203.0.113", f.octB))

	if id, src := f.n.EffectiveSegmentEntry(seg, nil); id != 0 || src != "" {
		t.Fatalf("empty: %d/%q", id, src)
	}

	pid, err := f.n.CreatePivot(PivotReq{TaskID: f.task.ID, EntryAssetID: &host, Kind: "socks5", TargetSegmentID: &seg.ID})
	if err != nil {
		t.Fatal(err)
	}
	if id, src := f.n.EffectiveSegmentEntry(seg, f.mustPivots("active")); id != host || src != "pivot" {
		t.Fatalf("pivot fallback by target segment: %d/%q", id, src)
	}

	// 只按 target_cidr 匹配的 pivot 也算。
	pid2, err := f.n.CreatePivot(PivotReq{TaskID: f.task.ID, EntryAssetID: &host, Kind: "tunnel", TargetCIDR: seg.CIDR})
	if err != nil {
		t.Fatal(err)
	}

	// 存量 manual 入口优先于 pivot。
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: seg.ID, EntryAssetID: &other, Source: SegmentEntrySourceManual}); err != nil {
		t.Fatal(err)
	}
	seg = *f.mustSegment(seg.ID)
	if id, src := f.n.EffectiveSegmentEntry(seg, f.mustPivots("active")); id != other || src != "manual" {
		t.Fatalf("stored entry wins: %d/%q", id, src)
	}

	// 关闭的 pivot 不参与兜底，即使调用方把所有状态都传了进来。
	if err := f.n.ClosePivot(f.task.ID, pid, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: seg.ID, Source: SegmentEntrySourceManual}); err != nil {
		t.Fatal(err)
	}
	seg = *f.mustSegment(seg.ID)
	if id, src := f.n.EffectiveSegmentEntry(seg, f.mustPivots("active")); id != host || src != "pivot" {
		t.Fatalf("second pivot still active: %d/%q", id, src)
	}
	if err := f.n.ClosePivot(f.task.ID, pid2, "done"); err != nil {
		t.Fatal(err)
	}
	if id, src := f.n.EffectiveSegmentEntry(seg, f.mustPivots("")); id != 0 || src != "" {
		t.Fatalf("all pivots closed: %d/%q", id, src)
	}
}

func (f *segEntryFixture) mustPivots(status string) []Pivot {
	f.t.Helper()
	pivots, err := f.n.ListAllPivots(status)
	if err != nil {
		f.t.Fatal(err)
	}
	return pivots
}

func TestHostAssetIDNormalizesServiceToIP(t *testing.T) {
	f := newSegEntryFixture(t)
	addr := f.publicAddr("198.51.100", f.octA)
	ipID := f.ip(addr)
	f.hosts = append(f.hosts, addr, f.publicAddr("203.0.113", f.octB))

	svcID := f.service("http://" + addr + ":8080")
	if got, err := f.n.HostAssetID(svcID); err != nil || got != ipID {
		t.Fatalf("service with an ip asset: %d err=%v, want %d", got, err, ipID)
	}

	// 没有 ip 资产的 service 用它自己。
	url2 := "http://" + f.publicAddr("203.0.113", f.octB) + ":8080"
	svc2 := f.service(url2)
	if got, err := f.n.HostAssetID(svc2); err != nil || got != svc2 {
		t.Fatalf("service without an ip asset: %d err=%v, want %d", got, err, svc2)
	}

	if got, err := f.n.HostAssetID(ipID); err != nil || got != ipID {
		t.Fatalf("ip asset: %d err=%v, want %d", got, err, ipID)
	}
	if got, err := f.n.HostAssetID(999999999); err != nil || got != 0 {
		t.Fatalf("missing asset: %d err=%v", got, err)
	}

	// 成员查询。
	if got, err := f.n.AssetSegmentID(ipID); err != nil || got != 0 {
		t.Fatalf("no membership: %d err=%v", got, err)
	}
	seg := f.segment(f.cidr(), "internal", nil)
	if err := f.n.SetAssetNetwork(ipID, &seg.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := f.n.AssetSegmentID(ipID); err != nil || got != seg.ID {
		t.Fatalf("membership: %d err=%v, want %d", got, err, seg.ID)
	}
}

func int64Ptr(v int64) *int64 { return &v }
