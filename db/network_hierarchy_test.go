package db

import (
	"fmt"
	"strings"
	"testing"
)

// 层级解析器是纯函数：网段、pivot 和两个映射都直接构造，不碰数据库。

func TestResolveSegmentLinksLabTopology(t *testing.T) {
	// 入口 service（记录的入口）归一到同 IP 的 ip 资产；跳板机在 DMZ；Jenkins 在办公网。
	const svcEntry, entryIP, jump, jenkinsSvc, jenkinsIP = 10, 11, 21, 30, 31
	segs := []NetworkSegment{
		{ID: 3, CIDR: "172.28.30.0/24", Layer: "internal", EntryAssetID: int64Ptr(jenkinsSvc), EntrySource: "agent"},
		{ID: 1, CIDR: "172.28.10.0/24", Layer: "boundary", EntryAssetID: int64Ptr(svcEntry), EntrySource: "agent"},
		{ID: 2, CIDR: "172.28.20.0/24", Layer: "internal", EntryAssetID: int64Ptr(jump), EntrySource: "manual"},
	}
	hostOf := func(id int64) (int64, bool) {
		switch id {
		case svcEntry:
			return entryIP, true
		case jenkinsSvc:
			return jenkinsIP, true
		}
		return id, true
	}
	segmentOf := func(host int64) int64 {
		switch host {
		case jump:
			return 1
		case jenkinsIP:
			return 2
		}
		return 0
	}

	links, dropped := ResolveSegmentLinks(segs, nil, hostOf, segmentOf)
	if len(dropped) != 0 {
		t.Fatalf("unexpected dropped links: %+v", dropped)
	}
	want := map[int64]SegmentLink{
		1: {SegmentID: 1, EntryAssetID: svcEntry, HostAssetID: entryIP, Source: "agent", Depth: 1},
		2: {SegmentID: 2, EntryAssetID: jump, HostAssetID: jump, Source: "manual", Depth: 2},
		3: {SegmentID: 3, EntryAssetID: jenkinsSvc, HostAssetID: jenkinsIP, Source: "agent", Depth: 3},
	}
	for id, w := range want {
		if got := links[id]; got != w {
			t.Fatalf("segment %d: got %+v, want %+v", id, got, w)
		}
	}
}

func TestResolveSegmentLinksPivotFallbackAndDrop(t *testing.T) {
	const h1, h2, h3, h4 = 41, 42, 43, 44
	seg1 := int64(1)
	seg4 := int64(4)
	pivots := []Pivot{
		{ID: 5, Status: "active", EntryAssetID: int64Ptr(h1), TargetSegmentID: &seg1},
		// 只按 target_cidr 匹配；id 更小的 closed pivot 不参与。
		{ID: 1, Status: "closed", EntryAssetID: int64Ptr(h3), TargetCIDR: "10.0.0.0/24"},
		{ID: 3, Status: "active", EntryAssetID: int64Ptr(h2), TargetCIDR: "10.0.0.0/24"},
	}
	segs := []NetworkSegment{
		{ID: 1, CIDR: "172.16.0.0/24"},
		{ID: 2, CIDR: "10.0.0.0/24"},
		{ID: 3, CIDR: "10.0.1.0/24", EntryAssetID: int64Ptr(h3), EntrySource: "agent"},
		{ID: 4, CIDR: "10.0.2.0/24", EntryAssetID: int64Ptr(h4), EntrySource: "manual"},
		{ID: 5, CIDR: "10.0.3.0/24"},
	}
	hostOf := func(id int64) (int64, bool) {
		if id == h3 {
			return 0, false
		}
		return id, true
	}
	segmentOf := func(host int64) int64 {
		if host == h4 {
			return seg4
		}
		return 0
	}

	links, dropped := ResolveSegmentLinks(segs, pivots, hostOf, segmentOf)

	if got := links[1]; got.EntryAssetID != h1 || got.HostAssetID != h1 || got.Source != "pivot" || got.Depth != 1 {
		t.Fatalf("pivot fallback by target segment: %+v", got)
	}
	if got := links[2]; got.EntryAssetID != h2 || got.Source != "pivot" {
		t.Fatalf("pivot fallback by target cidr (closed pivot ignored): %+v", got)
	}
	if got := links[5]; got.HostAssetID != 0 || got.Source != "" || got.Depth != 0 {
		t.Fatalf("segment without any entry: %+v", got)
	}
	if got := links[3]; got.HostAssetID != 0 {
		t.Fatalf("missing entry asset must not produce a link: %+v", got)
	}
	if got := links[4]; got.HostAssetID != 0 {
		t.Fatalf("entry inside its own segment must not produce a link: %+v", got)
	}
	if len(dropped) != 2 {
		t.Fatalf("dropped: %+v", dropped)
	}
	if dropped[0].SegmentID != 3 || !strings.Contains(dropped[0].Reason, "不存在") {
		t.Fatalf("first drop: %+v", dropped[0])
	}
	if dropped[1].SegmentID != 4 || !strings.Contains(dropped[1].Reason, "本网段") {
		t.Fatalf("second drop: %+v", dropped[1])
	}
}

func TestResolveSegmentLinksCycleDeterministic(t *testing.T) {
	// A 的入口在 B 里，B 的入口在 A 里；另有一个网段 C 挂在 B 的主机上。
	const hA, hB, hC = 51, 52, 53
	segs := []NetworkSegment{
		{ID: 3, CIDR: "10.1.3.0/24", EntryAssetID: int64Ptr(hC), EntrySource: "agent"},
		{ID: 1, CIDR: "10.1.1.0/24", EntryAssetID: int64Ptr(hA), EntrySource: "manual"},
		{ID: 2, CIDR: "10.1.2.0/24", EntryAssetID: int64Ptr(hB), EntrySource: "manual"},
	}
	hostOf := func(id int64) (int64, bool) { return id, true }
	segmentOf := func(host int64) int64 {
		switch host {
		case hA:
			return 2
		case hB, hC:
			return 1
		}
		return 0
	}

	for round := 0; round < 2; round++ {
		links, dropped := ResolveSegmentLinks(segs, nil, hostOf, segmentOf)
		if len(dropped) != 1 || dropped[0].SegmentID != 2 || !strings.Contains(dropped[0].Reason, "环") {
			t.Fatalf("round %d dropped: %+v", round, dropped)
		}
		if got := links[1]; got.HostAssetID != hA || got.Depth != 1 {
			t.Fatalf("round %d smaller segment keeps its link: %+v", round, got)
		}
		if got := links[2]; got.HostAssetID != 0 || got.Depth != 0 {
			t.Fatalf("round %d larger segment loses its link: %+v", round, got)
		}
		// 环外网段挂在网段 1 的主机上：网段 1 深度为 1，所以它是 2。
		if got := links[3]; got.HostAssetID != hC || got.Depth != 2 {
			t.Fatalf("round %d outside segment: %+v", round, got)
		}
	}
}

func TestAssetZonePriority(t *testing.T) {
	cases := []struct {
		name   string
		in     ZoneInput
		zone   string
		reason string
	}{
		{"segment layer wins over a private address", ZoneInput{Kind: "service", IP: "10.0.0.5", SegmentLayer: "boundary"}, "boundary", "边界"},
		{"pivot wins over a public address", ZoneInput{Kind: "ip", IP: "203.0.113.9", ViaPivot: true}, "internal", "跳板"},
		{"private ipv4", ZoneInput{Kind: "ip", IP: "192.168.1.5"}, "internal", "私有"},
		{"private ipv6", ZoneInput{Kind: "ip", IP: "fd00::5"}, "internal", "私有"},
		{"loopback", ZoneInput{Kind: "ip", IP: "127.0.0.1"}, "internal", "私有"},
		{"private address carried in domain", ZoneInput{Kind: "service", Domain: "10.9.8.7"}, "internal", "私有"},
		{"public ip asset", ZoneInput{Kind: "ip", IP: "203.0.113.9"}, "internet", "互联网"},
		{"public domain", ZoneInput{Kind: "root_domain", Domain: "example.com"}, "internet", "互联网"},
		{"service with a host", ZoneInput{Kind: "service", Domain: "a.example.com"}, "boundary", "边界"},
		{"service without a host", ZoneInput{Kind: "service"}, "internal", "内网"},
		{"company", ZoneInput{Kind: "company"}, "internet", "互联网"},
		{"unknown segment layer falls through", ZoneInput{Kind: "ip", IP: "203.0.113.9", SegmentLayer: "dmz"}, "internet", "互联网"},
	}
	for _, c := range cases {
		zone, reason := AssetZone(c.in)
		if zone != c.zone || !strings.Contains(reason, c.reason) {
			t.Errorf("%s: zone=%q reason=%q, want %q containing %q", c.name, zone, reason, c.zone, c.reason)
		}
	}
}

// SQL 版分区（DSL 的 zone 字段用）必须与 Go 版逐例一致。
func TestAssetZoneSQLMatchesGo(t *testing.T) {
	f := newSegEntryFixture(t)
	octA, octB := f.octA, f.octB

	privWithSeg := f.ip(fmt.Sprintf("10.%d.%d.5", octA, octB))
	seg := f.segment(f.cidr(), "boundary", nil)
	if err := f.n.SetAssetNetwork(privWithSeg, &seg.ID, nil); err != nil {
		t.Fatal(err)
	}

	pubViaPivot := f.ip(f.publicAddr("203.0.113", octA))
	pid, err := f.n.CreatePivot(PivotReq{TaskID: f.task.ID, Kind: "socks5"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.n.SetAssetNetwork(pubViaPivot, nil, &pid); err != nil {
		t.Fatal(err)
	}

	// 自动归段会把落在已登记网段内的地址收进网段，所以“无网段”的用例要取网段之外的地址。
	octC := octB%200 + 1
	privPlain := f.ip(fmt.Sprintf("10.%d.%d.6", octA, octC))
	pubPlain := f.ip(f.publicAddr("198.51.100", octB))
	privViaDomain := f.service(fmt.Sprintf("http://10.%d.%d.7:8080", octA, octC))
	svcHost := f.service(fmt.Sprintf("http://svc-%d.example.com:8080", f.stamp))
	pubViaDomain := f.service(fmt.Sprintf("http://%s:8080", f.publicAddr("192.0.2", octA)))
	f.hosts = append(f.hosts, fmt.Sprintf("10.%d.%d.7", octA, octC), f.publicAddr("192.0.2", octA), fmt.Sprintf("svc-%d.example.com", f.stamp))
	root, err := f.as.UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("zone-%d.test", f.stamp)})
	if err != nil {
		t.Fatal(err)
	}
	f.hosts = append(f.hosts, fmt.Sprintf("zone-%d.test", f.stamp))
	app, err := f.as.CreateManualAsset(ManualAssetInput{Type: "app", AppName: fmt.Sprintf("zone-app-%d", f.stamp)})
	if err != nil {
		t.Fatal(err)
	}
	f.assetIDs = append(f.assetIDs, app)

	ids := []int64{privWithSeg, pubViaPivot, privPlain, pubPlain, privViaDomain, svcHost, pubViaDomain, root, app}
	rows, err := f.d.Query(`SELECT id, `+assetZoneSQLFor("assets")+` FROM assets WHERE id = ANY($1::bigint[])`, ids)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	sqlZone := map[int64]string{}
	for rows.Next() {
		var id int64
		var z string
		if err := rows.Scan(&id, &z); err != nil {
			t.Fatal(err)
		}
		sqlZone[id] = z
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	want := map[int64]string{
		privWithSeg: "boundary", pubViaPivot: "internal", privPlain: "internal", pubPlain: "internet",
		privViaDomain: "internal", svcHost: "boundary", pubViaDomain: "boundary", root: "internet", app: "internal",
	}
	for _, id := range ids {
		assets, err := f.as.GetByIDs([]int64{id})
		if err != nil || len(assets) != 1 {
			t.Fatalf("load %d: %v", id, err)
		}
		a := assets[0]
		layer := ""
		if a.SegmentID != nil && *a.SegmentID == seg.ID {
			layer = seg.Layer
		}
		goZone, _ := AssetZone(ZoneInput{
			Kind: a.Type, IP: a.IP, Domain: a.Domain, SegmentLayer: layer, ViaPivot: a.ViaPivotID != nil,
		})
		if goZone != want[id] {
			t.Errorf("asset %d (%s %s): go zone %q, want %q", id, a.Type, a.IP, goZone, want[id])
		}
		if sqlZone[id] != goZone {
			t.Errorf("asset %d (%s %s): sql zone %q, go zone %q", id, a.Type, a.IP, sqlZone[id], goZone)
		}
	}
}
