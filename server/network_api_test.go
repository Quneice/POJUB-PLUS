package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

func TestNetworkOptionsAndPatchSegmentHTTP(t *testing.T) {
	s, pg := opsTestServer(t)
	mux := opsTestMux(s)
	stamp := time.Now().UnixNano()
	octA, octB := int(stamp/100%200+1), int(stamp%200+1)
	cidr := fmt.Sprintf("10.%d.%d.0/24", octA, octB)

	entryAddr := fmt.Sprintf("198.51.100.%d", octA)
	insideAddr := fmt.Sprintf("10.%d.%d.5", octA, octB)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM network_segments WHERE cidr = $1`, cidr)
		_, _ = pg.Exec(`DELETE FROM assets WHERE ip = ANY($1::text[]) OR domain = ANY($1::text[])`, []string{entryAddr, insideAddr})
	})

	mustIP := func(addr string) int64 {
		t.Helper()
		rec := opsDo(mux, "POST", "/api/assets/manual", map[string]any{"type": "ip", "ip": addr})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", addr, rec.Code, rec.Body.String())
		}
		var a db.Asset
		if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	entry := mustIP(entryAddr)
	inside := mustIP(insideAddr)

	segID, err := pg.Assets().Network().UpsertSegment(db.SegmentReq{CIDR: cidr, Layer: "internal", Label: "办公网"})
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/network/segments/%d", segID)

	// options：筛选下拉用的全库网段。
	rec := opsDo(mux, "GET", "/api/network/options", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("options status=%d body=%s", rec.Code, rec.Body.String())
	}
	var opts struct {
		Segments []struct {
			ID           int64  `json:"id"`
			CIDR         string `json:"cidr"`
			Label        string `json:"label"`
			Layer        string `json:"layer"`
			EntryAssetID *int64 `json:"entry_asset_id"`
			EntrySource  string `json:"entry_source"`
		} `json:"segments"`
		Pivots []map[string]any `json:"pivots"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &opts); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, seg := range opts.Segments {
		if seg.ID == segID {
			found = true
			if seg.CIDR != cidr || seg.Label != "办公网" || seg.Layer != "internal" || seg.EntryAssetID != nil || seg.EntrySource != "" {
				t.Fatalf("options segment: %+v", seg)
			}
		}
	}
	if !found || opts.Pivots == nil {
		t.Fatalf("options must list the segment and carry a pivots array: %+v", opts)
	}

	// 运营者手工挂接。
	patch := func(body any) *httptest.ResponseRecorder {
		return opsDo(mux, "PATCH", path, body)
	}
	var out struct {
		ID           int64  `json:"id"`
		Label        string `json:"label"`
		Layer        string `json:"layer"`
		EntryAssetID *int64 `json:"entry_asset_id"`
		EntrySource  string `json:"entry_source"`
		EntryLabel   string `json:"entry_asset_label"`
	}
	r := patch(map[string]any{"entry_asset_id": entry})
	if r.Code != http.StatusOK {
		t.Fatalf("attach status=%d body=%s", r.Code, r.Body.String())
	}
	_ = json.Unmarshal(r.Body.Bytes(), &out)
	if out.EntryAssetID == nil || *out.EntryAssetID != entry || out.EntrySource != "manual" || out.EntryLabel != entryAddr {
		t.Fatalf("attach result: %+v", out)
	}

	// 入口不能是本网段内的地址。
	if r := patch(map[string]any{"entry_asset_id": inside}); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "上游网段") {
		t.Fatalf("entry inside segment: status=%d body=%s", r.Code, r.Body.String())
	}
	// 入口资产不存在。
	if r := patch(map[string]any{"entry_asset_id": 999999999}); r.Code != http.StatusNotFound {
		t.Fatalf("missing entry asset: status=%d body=%s", r.Code, r.Body.String())
	}
	// 改名称和层，入口保留。
	r = patch(map[string]any{"label": "办公网-改", "layer": "boundary"})
	_ = json.Unmarshal(r.Body.Bytes(), &out)
	if r.Code != http.StatusOK || out.Label != "办公网-改" || out.Layer != "boundary" || out.EntryAssetID == nil || *out.EntryAssetID != entry {
		t.Fatalf("rename: status=%d body=%s", r.Code, r.Body.String())
	}
	if r := patch(map[string]any{"layer": "bogus"}); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid layer: status=%d body=%s", r.Code, r.Body.String())
	}
	// 取消挂接。
	r = patch(map[string]any{"entry_asset_id": nil})
	_ = json.Unmarshal(r.Body.Bytes(), &out)
	if r.Code != http.StatusOK || out.EntryAssetID != nil || out.EntrySource != "" {
		t.Fatalf("detach: status=%d body=%s", r.Code, r.Body.String())
	}
	// 网段不存在。
	if r := opsDo(mux, "PATCH", "/api/network/segments/999999999", map[string]any{"label": "x"}); r.Code != http.StatusNotFound {
		t.Fatalf("missing segment: status=%d body=%s", r.Code, r.Body.String())
	}
	// 非法请求体。
	if r := opsDo(mux, "PATCH", path, map[string]any{"entry_asset_id": "abc"}); r.Code != http.StatusBadRequest {
		t.Fatalf("bad entry type: status=%d body=%s", r.Code, r.Body.String())
	}
}

func TestListAssetsCarriesZoneAndEntryOf(t *testing.T) {
	s, pg := opsTestServer(t)
	mux := opsTestMux(s)
	stamp := time.Now().UnixNano()
	octA, octB := int(stamp/100%200+1), int(stamp%200+1)
	entryAddr := fmt.Sprintf("203.0.113.%d", octA)
	memberAddr := fmt.Sprintf("10.%d.%d.20", octA, octB)
	cidr := fmt.Sprintf("10.%d.%d.0/24", octA, octB)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM network_segments WHERE cidr = $1`, cidr)
		_, _ = pg.Exec(`DELETE FROM assets WHERE ip = ANY($1::text[])`, []string{entryAddr, memberAddr})
	})

	entry, err := pg.Assets().UpsertIP(db.UpsertIPReq{IP: entryAddr})
	if err != nil {
		t.Fatal(err)
	}
	member, err := pg.Assets().UpsertIP(db.UpsertIPReq{IP: memberAddr})
	if err != nil {
		t.Fatal(err)
	}
	ns := pg.Assets().Network()
	segID, err := ns.UpsertSegment(db.SegmentReq{CIDR: cidr, Layer: "internal", Label: "生产区"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ns.SetSegmentEntry(db.SegmentEntryInput{SegmentID: segID, EntryAssetID: &entry, Source: db.SegmentEntrySourceManual}); err != nil {
		t.Fatal(err)
	}

	get := func(addr string) []db.Asset {
		rec := opsDo(mux, "GET", "/api/assets?type=ip&dsl="+urlQueryEscape("ip=="+addr), nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list %s: %d %s", addr, rec.Code, rec.Body.String())
		}
		var page struct {
			Assets []db.Asset `json:"assets"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return page.Assets
	}
	members := get(memberAddr)
	if len(members) != 1 || members[0].ID != member {
		t.Fatalf("member row: %+v", members)
	}
	if m := members[0]; m.Zone != "internal" || m.SegmentID == nil || *m.SegmentID != segID || m.SegmentEntryLabel != entryAddr {
		t.Fatalf("member network fields: %+v", m)
	}
	entries := get(entryAddr)
	if len(entries) != 1 || entries[0].ID != entry {
		t.Fatalf("entry row: %+v", entries)
	}
	if e := entries[0]; e.Zone != "internet" || len(e.EntryOfSegments) != 1 || e.EntryOfSegments[0].ID != segID || e.EntryOfSegments[0].EntrySource != "manual" {
		t.Fatalf("entry_of_segments: %+v", e)
	}
}
