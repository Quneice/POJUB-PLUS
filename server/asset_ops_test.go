package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

func opsTestServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return &Server{m: m}, m.pg
}

func opsTestMux(s *Server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/assets/manual", s.createManualAsset)
	mux.HandleFunc("GET /api/assets/{id}", s.getAsset)
	mux.HandleFunc("PUT /api/assets/{id}", s.updateManualAsset)
	mux.HandleFunc("PATCH /api/assets/{id}", s.patchAssetAnnotation)
	mux.HandleFunc("GET /api/assets/tree", s.assetTree)
	mux.HandleFunc("GET /api/assets", s.listAssets)
	mux.HandleFunc("GET /api/network/options", s.networkOptions)
	mux.HandleFunc("PATCH /api/network/segments/{id}", s.updateNetworkSegment)
	mux.HandleFunc("POST /api/assets/probe", s.startAssetProbe)
	mux.HandleFunc("GET /api/assets/probe", s.getAssetProbe)
	mux.HandleFunc("POST /api/asset-imports/file/parse", s.importFileParse)
	mux.HandleFunc("POST /api/asset-imports/import", s.importCommit)
	mux.HandleFunc("GET /api/asset-imports/batches", s.importBatches)
	mux.HandleFunc("DELETE /api/asset-imports/batches/{batch_key}", s.importBatchRollback)
	mux.HandleFunc("GET /api/settings/search-engines", s.getSearchEngines)
	mux.HandleFunc("PUT /api/settings/search-engines", s.putSearchEngines)
	mux.HandleFunc("PATCH /api/companies/{id}", s.updateCompanyProfile)
	mux.HandleFunc("GET /api/companies/tree", s.getCompanyTree)
	mux.HandleFunc("GET /api/company-relations", s.listCompanyRelations)
	mux.HandleFunc("POST /api/company-relations", s.createOrUpdateCompanyRelation)
	mux.HandleFunc("DELETE /api/company-relations/{id}", s.deleteCompanyRelation)
	return mux
}

func opsDo(mux *http.ServeMux, method, target string, body any) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestAssetManualAndTreeHTTP(t *testing.T) {
	s, pg := opsTestServer(t)
	mux := opsTestMux(s)
	stamp := time.Now().UnixNano()

	companyID, _, err := pg.Companies().UpsertCompany(fmt.Sprintf("OpsHTTP %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("ops-%d.test", stamp)
	defer func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE company_id = $1`, companyID)
		_ = pg.Companies().DeleteCompany(companyID)
	}()

	// Create manual root domain.
	rec := opsDo(mux, "POST", "/api/assets/manual", map[string]any{
		"type": "root_domain", "domain": domain, "icp": "ICP-1", "company_id": companyID,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created db.Asset
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == 0 || created.Domain != domain || created.SourceType != "manual" {
		t.Fatalf("created asset=%+v", created)
	}

	// Duplicate → 409 with existing id in message.
	dup := opsDo(mux, "POST", "/api/assets/manual", map[string]any{"type": "root_domain", "domain": domain})
	if dup.Code != http.StatusConflict {
		t.Fatalf("duplicate status=%d body=%s", dup.Code, dup.Body.String())
	}
	if !strings.Contains(dup.Body.String(), fmt.Sprintf("#%d", created.ID)) {
		t.Fatalf("conflict body missing existing id: %s", dup.Body.String())
	}

	// Invalid input → 400 Chinese message.
	bad := opsDo(mux, "POST", "/api/assets/manual", map[string]any{"type": "service", "service_type": "other", "domain": "x.test", "port": 70000, "service_name": "ssh"})
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "端口") {
		t.Fatalf("invalid status=%d body=%s", bad.Code, bad.Body.String())
	}

	// PUT update.
	upd := opsDo(mux, "PUT", fmt.Sprintf("/api/assets/%d", created.ID), map[string]any{
		"type": "root_domain", "domain": domain, "icp": "ICP-2",
	})
	if upd.Code != http.StatusOK || !strings.Contains(upd.Body.String(), "ICP-2") {
		t.Fatalf("update status=%d body=%s", upd.Code, upd.Body.String())
	}

	// PATCH annotation + GET single.
	pat := opsDo(mux, "PATCH", fmt.Sprintf("/api/assets/%d", created.ID), map[string]any{
		"note": "manual note", "tags": []string{"prod", "edge"}, "asset_status": "alive",
	})
	if pat.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", pat.Code, pat.Body.String())
	}
	got := opsDo(mux, "GET", fmt.Sprintf("/api/assets/%d", created.ID), nil)
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"note":"manual note"`) || !strings.Contains(got.Body.String(), `"prod"`) {
		t.Fatalf("get status=%d body=%s", got.Code, got.Body.String())
	}
	// Missing asset → 404.
	if r404 := opsDo(mux, "GET", "/api/assets/999999999", nil); r404.Code != http.StatusNotFound {
		t.Fatalf("missing asset status=%d", r404.Code)
	}

	// Tree endpoint: filtered by the unique domain, node present + Matched.
	treeRec := opsDo(mux, "GET", "/api/assets/tree?dsl="+urlQueryEscape("domain=="+domain), nil)
	if treeRec.Code != http.StatusOK {
		t.Fatalf("tree status=%d body=%s", treeRec.Code, treeRec.Body.String())
	}
	var tree struct {
		Nodes []struct {
			Key     string `json:"key"`
			AssetID int64  `json:"asset_id"`
			Label   string `json:"label"`
			Kind    string `json:"kind"`
			Status  string `json:"asset_status"`
			Matched bool   `json:"matched"`
		} `json:"nodes"`
		Matched int `json:"matched"`
		Total   int `json:"total"`
	}
	if err := json.Unmarshal(treeRec.Body.Bytes(), &tree); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range tree.Nodes {
		if n.AssetID == created.ID && n.Matched && n.Kind == "root_domain" {
			found = true
		}
	}
	if !found || tree.Matched != 1 {
		t.Fatalf("tree missing matched node: matched=%d nodes=%+v", tree.Matched, tree.Nodes)
	}
}

func urlQueryEscape(s string) string {
	return url.QueryEscape(s)
}

func TestCompanyOrgHTTP(t *testing.T) {
	s, pg := opsTestServer(t)
	mux := opsTestMux(s)
	stamp := time.Now().UnixNano()

	cs := pg.Companies()
	a, _, err := cs.UpsertCompany(fmt.Sprintf("OrgA-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := cs.UpsertCompany(fmt.Sprintf("OrgB-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE company_id = ANY($1::bigint[])`, fmt.Sprintf("{%d,%d}", a, b))
		_ = cs.DeleteCompany(a)
		_ = cs.DeleteCompany(b)
	}()

	// PATCH profile.
	rec := opsDo(mux, "PATCH", fmt.Sprintf("/api/companies/%d", a), map[string]any{
		"org_type": "集团", "industry": "金融", "importance": 5, "aliases": []string{"AliasA"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("profile status=%d body=%s", rec.Code, rec.Body.String())
	}
	// POST relation a → b.
	rel := opsDo(mux, "POST", "/api/company-relations", map[string]any{
		"src_company_id": a, "dst_company_id": b, "relation_type": "subsidiary", "ownership_pct": 60,
	})
	if rel.Code != http.StatusOK {
		t.Fatalf("relation status=%d body=%s", rel.Code, rel.Body.String())
	}
	var relResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rel.Body.Bytes(), &relResp)
	// Cycle b → a → 409.
	cyc := opsDo(mux, "POST", "/api/company-relations", map[string]any{
		"src_company_id": b, "dst_company_id": a, "relation_type": "subsidiary",
	})
	if cyc.Code != http.StatusConflict {
		t.Fatalf("cycle status=%d body=%s", cyc.Code, cyc.Body.String())
	}
	// Tree contains a → b.
	treeRec := opsDo(mux, "GET", "/api/companies/tree", nil)
	if treeRec.Code != http.StatusOK {
		t.Fatalf("tree status=%d body=%s", treeRec.Code, treeRec.Body.String())
	}
	var treeResp struct {
		Tree []db.CompanyTreeNode `json:"tree"`
	}
	if err := json.Unmarshal(treeRec.Body.Bytes(), &treeResp); err != nil {
		t.Fatal(err)
	}
	foundEdge := false
	for _, n := range treeResp.Tree {
		if n.ID == a {
			for _, c := range n.Children {
				if c.ID == b {
					foundEdge = true
				}
			}
		}
	}
	if !foundEdge {
		t.Fatalf("tree does not contain a -> b: %+v", treeResp.Tree)
	}
	// List relations filtered by company.
	listRec := opsDo(mux, "GET", fmt.Sprintf("/api/company-relations?company_id=%d", a), nil)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"relation_type":"subsidiary"`) {
		t.Fatalf("list status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	// DELETE relation.
	del := opsDo(mux, "DELETE", fmt.Sprintf("/api/company-relations/%d", relResp.ID), nil)
	if del.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", del.Code, del.Body.String())
	}
	if del2 := opsDo(mux, "DELETE", fmt.Sprintf("/api/company-relations/%d", relResp.ID), nil); del2.Code != http.StatusNotFound {
		t.Fatalf("second delete status=%d", del2.Code)
	}
}

func TestAssetImportFileCommitAndRollbackHTTP(t *testing.T) {
	s, pg := opsTestServer(t)
	mux := opsTestMux(s)
	stamp := time.Now().UnixNano()

	domain := fmt.Sprintf("csvimp-%d.test", stamp)
	csv := "host,ip,port,protocol,domain,link,title,server,icp,os,country_name,city,asn,org,banner,cert,favicon\n" +
		fmt.Sprintf(`"%s:80","203.0.113.77","80","http","%s","http://%s","CSV Title","nginx","","","CN","BJ","AS1","Org","banner","cert","1"`, domain, domain, domain) + "\n"
	parseRec := opsDo(mux, "POST", "/api/asset-imports/file/parse", map[string]any{
		"content_base64": base64.StdEncoding.EncodeToString([]byte(csv)),
	})
	if parseRec.Code != http.StatusOK {
		t.Fatalf("parse status=%d body=%s", parseRec.Code, parseRec.Body.String())
	}
	var parsed struct {
		Records        []map[string]any `json:"records"`
		DetectedFormat struct {
			Engine    string `json:"engine"`
			Container string `json:"container"`
		} `json:"detected_format"`
	}
	if err := json.Unmarshal(parseRec.Body.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Records) != 1 || parsed.DetectedFormat.Engine != "fofa" || parsed.DetectedFormat.Container != "csv" {
		t.Fatalf("parse result=%s", parseRec.Body.String())
	}

	commitRec := opsDo(mux, "POST", "/api/asset-imports/import", map[string]any{
		"records": parsed.Records,
		"source":  map[string]any{"type": "file", "file_name": "export.csv"},
	})
	if commitRec.Code != http.StatusOK {
		t.Fatalf("commit status=%d body=%s", commitRec.Code, commitRec.Body.String())
	}
	var commit struct {
		BatchKey string   `json:"batch_key"`
		Imported int64    `json:"imported"`
		Updated  int64    `json:"updated"`
		Failed   int64    `json:"failed"`
		Errors   []string `json:"errors"`
	}
	if err := json.Unmarshal(commitRec.Body.Bytes(), &commit); err != nil {
		t.Fatal(err)
	}
	if commit.Imported != 1 || commit.Failed != 0 || commit.BatchKey == "" {
		t.Fatalf("commit result=%+v errors=%v", commit, commit.Errors)
	}
	batchKey := commit.BatchKey
	defer func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE domain LIKE $1 OR root_domain LIKE $1 OR url LIKE $2`, fmt.Sprintf("csvimp-%d.test", stamp), "%"+domain+"%")
		_, _ = pg.Exec(`DELETE FROM asset_import_batches WHERE batch_key = $1`, batchKey)
		_, _ = pg.Exec(`DELETE FROM asset_import_batches WHERE batch_key LIKE $1`, fmt.Sprintf("imp_%%_%d", stamp))
	}()

	// Imported assets carry provenance + source detail.
	rows, err := pg.Assets().QueryDSL("domain=="+domain, "root_domain", 0, 10, 0)
	if err != nil || len(rows) != 1 {
		t.Fatalf("imported root query rows=%d err=%v", len(rows), err)
	}
	r := rows[0]
	if r.SourceType != "file" || r.CreatedByBatch != batchKey || r.BatchID != batchKey {
		t.Fatalf("provenance wrong: %+v", r)
	}
	if r.SourceDetail["file"] != "export.csv" {
		t.Fatalf("source_detail=%v", r.SourceDetail)
	}

	// Batches list includes the batch.
	batches := opsDo(mux, "GET", "/api/asset-imports/batches", nil)
	if batches.Code != http.StatusOK || !strings.Contains(batches.Body.String(), batchKey) {
		t.Fatalf("batches status=%d body=%s", batches.Code, batches.Body.String())
	}

	// Rollback deletes the untouched imported assets.
	rb := opsDo(mux, "DELETE", "/api/asset-imports/batches/"+batchKey, nil)
	if rb.Code != http.StatusOK || !strings.Contains(rb.Body.String(), `"deleted":`) {
		t.Fatalf("rollback status=%d body=%s", rb.Code, rb.Body.String())
	}
	after, _ := pg.Assets().QueryDSL("domain=="+domain, "", 0, 10, 0)
	if len(after) != 0 {
		t.Fatalf("assets survived rollback: %d", len(after))
	}

	// Intercept rules block import writes (candidate gate).
	blockedDomain := fmt.Sprintf("blocked-%d.test", stamp)
	rule, err := pg.CreateAssetInterceptRule("exact_domain", blockedDomain, "test block", true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteAssetInterceptRule(rule.ID) }()
	blkRec := opsDo(mux, "POST", "/api/asset-imports/import", map[string]any{
		"records": []map[string]any{{"engine": "fofa", "ip": "203.0.113.88", "port": 80, "protocol": "http", "domain": blockedDomain, "root_domain": blockedDomain}},
		"source":  map[string]any{"type": "engine", "engine": "fofa", "query": "domain=x"},
	})
	if blkRec.Code != http.StatusOK {
		t.Fatalf("blocked commit status=%d body=%s", blkRec.Code, blkRec.Body.String())
	}
	var blur struct {
		Imported int64    `json:"imported"`
		Failed   int64    `json:"failed"`
		Errors   []string `json:"errors"`
		BatchKey string   `json:"batch_key"`
	}
	_ = json.Unmarshal(blkRec.Body.Bytes(), &blur)
	if blur.Imported != 0 || blur.Failed != 1 {
		t.Fatalf("blocked import result=%+v", blur)
	}
	defer func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE domain = $1 OR root_domain = $1`, blockedDomain)
		_, _ = pg.Exec(`DELETE FROM asset_import_batches WHERE batch_key = $1`, blur.BatchKey)
	}()
	if rows, _ := pg.Assets().QueryDSL("domain=="+blockedDomain, "", 0, 10, 0); len(rows) != 0 {
		t.Fatalf("blocked asset was written: %d", len(rows))
	}
}

func TestAssetProbeHTTPAndInterceptSkip(t *testing.T) {
	s, pg := opsTestServer(t)
	mux := opsTestMux(s)
	stamp := time.Now().UnixNano()

	// Live target: httptest server on loopback (probe bypasses egress for loopback).
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	// Dead target: allocate a listener then close it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	liveURL := fmt.Sprintf("%s/probe-%d", target.URL, stamp)
	deadURL := fmt.Sprintf("http://%s/dead", deadAddr)
	as := pg.Assets()
	liveID, err := as.CreateManualAsset(db.ManualAssetInput{Type: "service", URL: liveURL})
	if err != nil {
		t.Fatalf("create live asset: %v", err)
	}
	deadID, err := as.CreateManualAsset(db.ManualAssetInput{Type: "service", URL: deadURL})
	if err != nil {
		t.Fatalf("create dead asset: %v", err)
	}
	defer func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, fmt.Sprintf("{%d,%d}", liveID, deadID))
	}()

	start := opsDo(mux, "POST", "/api/assets/probe", map[string]any{"ids": []int64{liveID, deadID}})
	if start.Code != http.StatusAccepted {
		t.Fatalf("probe start status=%d body=%s", start.Code, start.Body.String())
	}
	var snap struct {
		Job struct {
			State   string `json:"state"`
			Total   int    `json:"total"`
			Done    int    `json:"done"`
			Alive   int    `json:"alive"`
			Offline int    `json:"offline"`
			Skipped int    `json:"skipped"`
		} `json:"job"`
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		poll := opsDo(mux, "GET", "/api/assets/probe", nil)
		snap = struct {
			Job struct {
				State   string `json:"state"`
				Total   int    `json:"total"`
				Done    int    `json:"done"`
				Alive   int    `json:"alive"`
				Offline int    `json:"offline"`
				Skipped int    `json:"skipped"`
			} `json:"job"`
		}{}
		if err := json.Unmarshal(poll.Body.Bytes(), &snap); err != nil {
			t.Fatalf("poll decode: %v", err)
		}
		if snap.Job.State != "running" && snap.Job.State != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe did not finish: %+v", snap.Job)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if snap.Job.State != "done" || snap.Job.Total != 2 || snap.Job.Done != 2 || snap.Job.Alive != 1 || snap.Job.Offline != 1 {
		t.Fatalf("probe snapshot=%+v", snap.Job)
	}

	rows, _ := as.GetByIDs([]int64{liveID, deadID})
	for _, r := range rows {
		probe, _ := r.Extra["probe"].(map[string]any)
		switch r.ID {
		case liveID:
			if r.AssetStatus != "alive" || probe["status"] != "alive" || probe["method"] != "http" {
				t.Fatalf("live asset result=%+v probe=%v", r.AssetStatus, probe)
			}
		case deadID:
			if r.AssetStatus != "offline" || probe["status"] != "offline" {
				t.Fatalf("dead asset result=%+v probe=%v", r.AssetStatus, probe)
			}
		}
	}

	// Intercept rule blocks probing (no connection attempted; counted skipped).
	rule, err := pg.CreateAssetInterceptRule("exact_ip", "127.0.0.1", "probe block", true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteAssetInterceptRule(rule.ID) }()
	start2 := opsDo(mux, "POST", "/api/assets/probe", map[string]any{"ids": []int64{liveID}})
	if start2.Code != http.StatusAccepted {
		t.Fatalf("probe start2 status=%d body=%s", start2.Code, start2.Body.String())
	}
	for {
		poll := opsDo(mux, "GET", "/api/assets/probe", nil)
		_ = json.Unmarshal(poll.Body.Bytes(), &snap)
		if snap.Job.State != "running" {
			break
		}
		if time.Now().After(deadline.Add(5 * time.Second)) {
			t.Fatalf("second probe stuck")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if snap.Job.Skipped != 1 || snap.Job.Alive != 0 {
		t.Fatalf("intercept skip snapshot=%+v", snap.Job)
	}
}

func TestSearchEnginesSettingsHTTP(t *testing.T) {
	s, pg := opsTestServer(t)
	mux := opsTestMux(s)
	const emailKey = "search_engine.fofa.email"
	const secretKey = "search_engine.fofa.key"
	defer func() {
		_ = pg.SetSetting(emailKey, "")
		_ = pg.SetSetting(secretKey, "")
	}()

	put := opsDo(mux, "PUT", "/api/settings/search-engines", map[string]any{
		"fofa": map[string]any{"email": "ops@example.com", "key": "secret-value-123456"},
	})
	if put.Code != http.StatusOK {
		t.Fatalf("put status=%d body=%s", put.Code, put.Body.String())
	}
	get := opsDo(mux, "GET", "/api/settings/search-engines", nil)
	body := get.Body.String()
	if get.Code != http.StatusOK || strings.Contains(body, "secret-value-123456") {
		t.Fatalf("get leaked secret or failed: status=%d body=%s", get.Code, body)
	}
	if !strings.Contains(body, `"configured":true`) || !strings.Contains(body, "****3456") || !strings.Contains(body, "ops@example.com") {
		t.Fatalf("get response wrong: %s", body)
	}
	// Masked echo must not overwrite the stored secret.
	opsDo(mux, "PUT", "/api/settings/search-engines", map[string]any{
		"fofa": map[string]any{"key": "****3456"},
	})
	cred, err := engineCredentials(pg, "fofa")
	if err != nil || cred.Key != "secret-value-123456" || cred.Email != "ops@example.com" {
		t.Fatalf("credentials after masked echo=%+v err=%v", cred, err)
	}
}
