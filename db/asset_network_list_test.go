package db

import (
	"fmt"
	"strings"
	"testing"
)

func TestAssetListCarriesZoneSegmentAndEntryOf(t *testing.T) {
	f := newSegEntryFixture(t)
	entryAddr := f.publicAddr("198.51.100", f.octA)
	entryHost := f.ip(entryAddr)
	seg := f.segment(f.cidr(), "internal", nil)
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: seg.ID, EntryAssetID: &entryHost, Source: SegmentEntrySourceManual}); err != nil {
		t.Fatal(err)
	}

	// 网段成员：分区来自网段，并带上“经哪台主机可达”。
	member := mustLoadAsset(t, f, f.ip(fmt.Sprintf("10.%d.%d.20", f.octA, f.octB)))
	if member.Zone != "internal" || member.SegmentLayer != "internal" || member.SegmentEntryLabel != entryAddr {
		t.Fatalf("member zone=%q layer=%q entry=%q", member.Zone, member.SegmentLayer, member.SegmentEntryLabel)
	}

	// 公网地址：互联网，没有网段信息。
	pub := mustLoadAsset(t, f, f.ip(f.publicAddr("203.0.113", f.octA)))
	if pub.Zone != "internet" || pub.SegmentLayer != "" || pub.SegmentEntryLabel != "" {
		t.Fatalf("public zone=%q layer=%q entry=%q", pub.Zone, pub.SegmentLayer, pub.SegmentEntryLabel)
	}

	// 带域名的服务：边界。
	svcURL := fmt.Sprintf("http://svc-%d.example.com:8080", f.stamp)
	svc := mustLoadAsset(t, f, f.service(svcURL))
	if svc.Zone != "boundary" {
		t.Fatalf("service zone=%q, want boundary", svc.Zone)
	}

	// 以它为入口的网段。
	assets, err := f.as.GetByIDs([]int64{entryHost, member.ID, pub.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.as.AttachEntryOfSegments(assets); err != nil {
		t.Fatal(err)
	}
	byID := map[int64]*Asset{}
	for _, a := range assets {
		byID[a.ID] = a
	}
	got := byID[entryHost].EntryOfSegments
	want := []EntrySegment{{ID: seg.ID, CIDR: seg.CIDR, Layer: "internal", EntrySource: SegmentEntrySourceManual}}
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("entry_of_segments=%+v, want %+v", got, want)
	}
	if len(byID[member.ID].EntryOfSegments) != 0 || len(byID[pub.ID].EntryOfSegments) != 0 {
		t.Fatalf("non-entry assets must have no entry_of_segments")
	}
}

func TestDSLZoneViaPivotAndEntryOf(t *testing.T) {
	f := newSegEntryFixture(t)
	entryHost := f.ipTask(f.publicAddr("198.51.100", f.octA))
	seg := f.segment(f.cidr(), "internal", nil)
	if _, err := f.n.SetSegmentEntry(SegmentEntryInput{SegmentID: seg.ID, EntryAssetID: &entryHost, Source: SegmentEntrySourceManual}); err != nil {
		t.Fatal(err)
	}
	member := f.ipTask(fmt.Sprintf("10.%d.%d.21", f.octA, f.octB))
	pub := f.ipTask(f.publicAddr("203.0.113", f.octA))
	pid, err := f.n.CreatePivot(PivotReq{TaskID: f.task.ID, Kind: "socks5"})
	if err != nil {
		t.Fatal(err)
	}
	viaPivot := f.ipTask(f.publicAddr("192.0.2", f.octA))
	if err := f.n.SetAssetNetwork(viaPivot, nil, &pid); err != nil {
		t.Fatal(err)
	}
	svcURL := fmt.Sprintf("http://svc-%d.example.com:8080", f.stamp)
	svc, err := f.as.UpsertHTTPService(UpsertHTTPServiceReq{URL: svcURL, TaskID: f.task.ID})
	if err != nil {
		t.Fatal(err)
	}
	f.urls = append(f.urls, svcURL)

	has := func(dsl string, id int64, want bool) {
		t.Helper()
		assets, err := f.as.QueryDSL(dsl, "", f.task.ID, 50, 0)
		if err != nil {
			t.Fatalf("%s: %v", dsl, err)
		}
		found := false
		for _, a := range assets {
			if a.ID == id {
				found = true
			}
		}
		if found != want {
			t.Errorf("%s: asset %d found=%v, want %v", dsl, id, found, want)
		}
	}

	has("zone==internal", member, true)
	has("zone==internal", pub, false)
	has("zone==internal", viaPivot, true)
	has("zone==internet", pub, true)
	has("zone==internet", member, false)
	has("zone==boundary", svc, true)
	has("zone==boundary", pub, false)
	has("zone!=internal", pub, true)
	has("zone!=internal", member, false)
	has("zone=internet", pub, true)

	has("entry_of_segment==true", entryHost, true)
	has("entry_of_segment==true", member, false)
	has("entry_of_segment==false", member, true)
	has("entry_of_segment==false", entryHost, false)

	has(fmt.Sprintf("via_pivot_id==%d", pid), viaPivot, true)
	has(fmt.Sprintf("via_pivot_id==%d", pid), pub, false)

	for _, bad := range []string{"zone==bogus", "zone>internet", "entry_of_segment==yes", "entry_of_segment!=maybe"} {
		if err := ValidateDSL(bad); err == nil {
			t.Errorf("%s: expected a validation error", bad)
		} else if !strings.Contains(err.Error(), strings.Split(bad, "==")[0]) && !strings.Contains(err.Error(), "zone") && !strings.Contains(err.Error(), "entry_of_segment") {
			t.Errorf("%s: unexpected message %q", bad, err)
		}
	}
}
