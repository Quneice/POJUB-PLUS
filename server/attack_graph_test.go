package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

func i64p(v int64) *int64 { return &v }
func ip(v int) *int       { return &v }

func attackGraphEdgeSet(g attackGraphData) map[string]bool {
	out := map[string]bool{}
	for _, e := range g.Edges {
		out[e.Src+"|"+e.Rel+"|"+e.Dst] = true
	}
	return out
}

func attackGraphNodeMap(g attackGraphData) map[string]attackGraphNode {
	out := map[string]attackGraphNode{}
	for _, n := range g.Nodes {
		out[n.ID] = n
	}
	return out
}

func TestBuildAttackGraphChainAndEntryRules(t *testing.T) {
	segReached := db.NetworkSegment{ID: 10, CIDR: "10.10.20.0/24", Label: "生产区", Layer: "internal"}
	segUnreached := db.NetworkSegment{ID: 11, CIDR: "10.10.30.0/24", Label: "域控区", Layer: "internal"}

	entry := &db.Asset{
		ID: 1, Type: "service", IP: "203.0.113.10", Port: ip(443), URL: "https://203.0.113.10:443",
		NetworkPosition: "external", SegmentLabel: "DMZ",
	}
	internalReached := &db.Asset{
		ID: 2, Type: "service", IP: "10.10.20.5", Port: ip(22), ServiceName: "ssh",
		NetworkPosition: "internal", SegmentID: i64p(10), SegmentLabel: "生产区",
	}
	internalUnreached := &db.Asset{
		ID: 3, Type: "service", IP: "10.10.30.9", Port: ip(445), ServiceName: "smb",
		NetworkPosition: "internal", SegmentID: i64p(11), SegmentLabel: "域控区",
	}
	internalNoSeg := &db.Asset{ID: 4, Type: "ip", IP: "10.99.0.1", NetworkPosition: "internal"}

	pivots := []db.Pivot{{
		ID: 20, TaskID: 1, EntryAssetID: i64p(1), Kind: "socks5",
		ProxyURL: "socks5://127.0.0.1:1080", TargetSegmentID: i64p(10), Status: "active",
	}}
	accesses := []db.HostAccess{{ID: 30, TaskID: 1, AssetID: 2, Kind: "shell", Privilege: "admin", Status: "active"}}
	paths := []db.NetworkPath{{
		ID: 40, TaskID: 1, SrcKind: "pivot", SrcID: 20, DstKind: "asset", DstID: 2, Rel: "reaches", Confidence: "observed",
	}}
	findings := []*db.DBFinding{
		{ID: 50, Name: "Grafana 未授权", VulnClass: "未授权访问", Severity: "high", Status: "confirmed", AssetIDs: []int64{1}},
		{ID: 51, Name: "SSH 弱口令", VulnClass: "弱口令", Severity: "critical", Status: "confirmed", AssetIDs: []int64{2}},
		{ID: 52, Name: "SMB 匿名共享", VulnClass: "未授权访问", Severity: "medium", Status: "pending", AssetIDs: []int64{3}},
		{ID: 53, Name: "内网无分段漏洞", VulnClass: "其他", Severity: "low", Status: "pending", AssetIDs: []int64{4}},
	}

	g := buildAttackGraph([]*db.Asset{entry, internalReached, internalUnreached, internalNoSeg}, []db.NetworkSegment{segReached, segUnreached}, pivots, accesses, paths, findings)
	nodes := attackGraphNodeMap(g)
	edges := attackGraphEdgeSet(g)

	// External entry only for assets without incoming path whose position is
	// external/unknown, OR internal in a segment no pivot/path has reached.
	for _, want := range []string{
		"external|entry|asset:1", // external entry asset
		"external|entry|asset:3", // internal but segment 11 unreached by any pivot/path
		"asset:1|via|pivot:20",   // pivot fallback edge
		"pivot:20|reaches|segment:10",
		"pivot:20|reaches|asset:2", // recorded path closes chain to next hop
		"segment:10|contains|asset:2",
		"asset:1|has_finding|finding:50",
		"asset:2|has_finding|finding:51",
		"asset:3|has_finding|finding:52",
		"asset:4|has_finding|finding:53",
	} {
		if !edges[want] {
			t.Errorf("missing expected edge %q; edges=%v", want, edges)
		}
	}
	if edges["external|entry|asset:2"] {
		t.Errorf("internal asset reached by path must not be marked external entry")
	}
	if edges["external|entry|asset:4"] {
		t.Errorf("internal asset without segment must not be marked external entry")
	}

	// Asset node carries host access annotation, finding count and segment label.
	if n := nodes["asset:2"]; n.AccessKind != "shell" || n.AccessPrivilege != "admin" || n.FindingCount != 1 || n.SegmentLabel != "生产区" {
		t.Errorf("asset:2 node fields wrong: %+v", n)
	}
	if n := nodes["pivot:20"]; n.Kind != "pivot" || n.Status != "active" {
		t.Errorf("pivot node wrong: %+v", n)
	}
	if n := nodes["segment:10"]; n.Label != "10.10.20.0/24" || n.Sublabel != "生产区" {
		t.Errorf("segment node wrong: %+v", n)
	}
	if n := nodes["finding:51"]; n.Kind != "finding" || n.Severity != "critical" || n.FindingID != 51 {
		t.Errorf("finding node wrong: %+v", n)
	}
	if n := nodes["external"]; n.Kind != "external" || n.Label != "外部攻击者" {
		t.Errorf("external node wrong: %+v", n)
	}
}

func TestTaskAttackGraphHTTP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("attack graph http", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now().UnixNano()
	cidr := fmt.Sprintf("10.%d.%d.0/24", (timestamp/100)%150+20, timestamp%150+20)
	var findingID int64
	var assetID int64
	var segID int64
	t.Cleanup(func() {
		if findingID > 0 {
			_, _ = m.pg.Exec(`DELETE FROM findings WHERE id = $1`, findingID)
		}
		if assetID > 0 {
			_, _ = m.pg.Exec(`DELETE FROM assets WHERE id = $1`, assetID)
		}
		if segID > 0 {
			_, _ = m.pg.Exec(`DELETE FROM network_segments WHERE id = $1`, segID)
		}
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	})
	as := m.Assets()
	taskID := mustTaskID(t, task.ID)
	created, err := as.CreateManualAsset(db.ManualAssetInput{Type: "ip", IP: fmt.Sprintf("10.%d.%d.%d", (timestamp/100)%150+20, timestamp%150+20, timestamp%200+10)})
	if err != nil {
		t.Fatalf("create asset: %v", err)
	}
	assetID = created
	segID, err = as.Network().UpsertSegment(db.SegmentReq{CIDR: cidr, Label: "内网段", Layer: "internal", SourceTaskID: taskID})
	if err != nil {
		t.Fatalf("upsert segment: %v", err)
	}
	pivotID, err := as.Network().CreatePivot(db.PivotReq{TaskID: taskID, EntryAssetID: &assetID, Kind: "socks5", TargetCIDR: cidr, TargetSegmentID: &segID})
	if err != nil {
		t.Fatalf("create pivot: %v", err)
	}
	_ = pivotID
	if err := as.Network().SetAssetNetwork(assetID, &segID, nil); err != nil {
		t.Fatalf("set asset network: %v", err)
	}
	if err := m.pg.QueryRow(`
INSERT INTO findings(task_id, vulnclass, name, severity, status, asset_ids)
VALUES ($1, '未授权访问', 'Grafana 未授权', 'high', 'confirmed', $2::jsonb) RETURNING id`,
		taskID, fmt.Sprintf("[%d]", assetID)).Scan(&findingID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	s := &Server{m: m}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tasks/{id}/attack-graph", s.taskAttackGraph)
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/attack-graph", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var g attackGraphData
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatalf("decode graph: %v body=%s", err, rec.Body.String())
	}
	nodeKinds := map[string]int{}
	for _, n := range g.Nodes {
		nodeKinds[n.Kind]++
	}
	if nodeKinds["asset"] == 0 || nodeKinds["segment"] == 0 || nodeKinds["pivot"] == 0 || nodeKinds["finding"] == 0 {
		t.Fatalf("graph missing node kinds: %v nodes=%+v", nodeKinds, g.Nodes)
	}
	if len(g.Edges) == 0 {
		t.Fatal("graph has no edges")
	}
}

func TestBuildAttackGraphDirectSegmentEntry(t *testing.T) {
	// 网段直接挂在入口主机上（entry_asset_id），没有建隧道、没有 pivot。
	entry := &db.Asset{ID: 61, Type: "ip", IP: "198.51.100.7", NetworkPosition: "external"}
	member := &db.Asset{ID: 62, Type: "ip", IP: "10.60.0.5", NetworkPosition: "internal", SegmentID: i64p(12)}
	seg := db.NetworkSegment{ID: 12, CIDR: "10.60.0.0/24", Label: "办公", Layer: "internal", EntryAssetID: i64p(61), EntrySource: db.SegmentEntrySourceAgent}

	g := buildAttackGraph([]*db.Asset{entry, member}, []db.NetworkSegment{seg}, nil, nil, nil, nil)
	edges := attackGraphEdgeSet(g)
	if !edges["asset:61|reaches|segment:12"] {
		t.Fatalf("missing entry→segment reaches edge; edges=%+v", g.Edges)
	}
	if edges["asset:62|reaches|segment:12"] {
		t.Fatalf("a plain member must not become an entry edge")
	}
	seen := 0
	for _, e := range g.Edges {
		if e.Src == "asset:61" && e.Dst == "segment:12" && e.Rel == "reaches" {
			seen++
		}
	}
	if seen != 1 {
		t.Fatalf("edge appears %d times, want exactly once", seen)
	}
}
