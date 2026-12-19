package db

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func opsIntPtr(n int) *int       { return &n }
func opsI64Ptr(n int64) *int64   { return &n }
func opsStrPtr(s string) *string { return &s }

func TestManualAssetCreateUpdateAndAnnotation(t *testing.T) {
	d, as, cs := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()

	companyID, _, err := cs.UpsertCompany(fmt.Sprintf("ManualCo %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE company_id = $1`, companyID)
		_ = cs.DeleteCompany(companyID)
	}()

	domain := fmt.Sprintf("manual-%d.test", stamp)
	id, err := as.CreateManualAsset(ManualAssetInput{
		Type: "root_domain", Domain: domain, ICP: "京ICP备1号", CompanyID: &companyID, Country: "CN",
	})
	if err != nil {
		t.Fatalf("create manual root: %v", err)
	}
	got, err := as.GetByIDs([]int64{id})
	if err != nil || len(got) != 1 {
		t.Fatalf("get created asset: %v len=%d", err, len(got))
	}
	a := got[0]
	if a.Type != "root_domain" || a.Domain != domain || a.ICP != "京ICP备1号" {
		t.Fatalf("created asset fields wrong: %+v", a)
	}
	if a.CompanyID == nil || *a.CompanyID != companyID {
		t.Fatalf("explicit company not applied: %+v", a.CompanyID)
	}
	if a.SourceType != "manual" {
		t.Fatalf("source_type=%q want manual", a.SourceType)
	}
	if a.Country != "CN" {
		t.Fatalf("country=%q want CN", a.Country)
	}

	// Natural-key conflict returns existing id in 409-able error.
	_, err = as.CreateManualAsset(ManualAssetInput{Type: "root_domain", Domain: domain})
	var conflict *AssetConflictError
	if !errors.As(err, &conflict) || conflict.ExistingID != id {
		t.Fatalf("expected AssetConflictError id=%d, got %v", id, err)
	}

	// Validation error in Chinese.
	_, err = as.CreateManualAsset(ManualAssetInput{Type: "service", ServiceType: "other", Domain: "x.test", Port: 70000, ServiceName: "ssh"})
	var invalid *ErrAssetInvalid
	if !errors.As(err, &invalid) {
		t.Fatalf("expected ErrAssetInvalid, got %v", err)
	}

	// HTTP service create + update.
	svcURL := fmt.Sprintf("https://svc-%d.test:8443", stamp)
	sid, err := as.CreateManualAsset(ManualAssetInput{
		Type: "service", URL: svcURL, PageTitle: "hello", StatusCode: opsIntPtr(200),
		Technologies: []string{"nginx"}, CompanyID: &companyID,
	})
	if err != nil {
		t.Fatalf("create manual http service: %v", err)
	}
	if err := as.UpdateManualAsset(sid, ManualAssetInput{
		Type: "service", URL: svcURL, PageTitle: "updated", StatusCode: opsIntPtr(403),
		ContentLength: opsI64Ptr(1024), Technologies: []string{"nginx", "php"},
	}); err != nil {
		t.Fatalf("update manual http service: %v", err)
	}
	svcRows, err := as.GetByIDs([]int64{sid})
	if err != nil || len(svcRows) != 1 {
		t.Fatalf("get updated service: %v", err)
	}
	svc := svcRows[0]
	if svc.PageTitle != "updated" || svc.StatusCode == nil || *svc.StatusCode != 403 ||
		svc.ContentLength == nil || *svc.ContentLength != 1024 {
		t.Fatalf("updated service fields wrong: %+v", svc)
	}
	if len(svc.Technologies) != 2 || svc.Technologies[1] != "php" {
		t.Fatalf("technologies=%v", svc.Technologies)
	}
	// Type cannot be changed.
	if err := as.UpdateManualAsset(sid, ManualAssetInput{Type: "endpoint", URL: svcURL, Method: "GET"}); !errors.As(err, &invalid) {
		t.Fatalf("expected type-immutable invalid error, got %v", err)
	}

	// Annotation fields + rollback guard columns.
	note, imp, st := "manual note", "high", "alive"
	tags := []string{"prod", "core", "prod"}
	if err := as.UpdateAssetAnnotation(id, AssetAnnotation{Note: &note, Tags: &tags, Importance: &imp, AssetStatus: &st}); err != nil {
		t.Fatalf("annotation: %v", err)
	}
	annRows, _ := as.GetByIDs([]int64{id})
	if annRows[0].Note != "manual note" || annRows[0].Importance != "high" || annRows[0].AssetStatus != "alive" {
		t.Fatalf("annotation wrong: %+v", annRows[0])
	}
	if len(annRows[0].Tags) != 2 {
		t.Fatalf("tags not deduped: %v", annRows[0].Tags)
	}
}

func TestAssetImportMetaAndRollback(t *testing.T) {
	d, as, cs := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()

	companyID, _, err := cs.UpsertCompany(fmt.Sprintf("ImportCo %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf("imp-%d", stamp)
	batches := []string{"bA-" + prefix, "bB-" + prefix, "bC-" + prefix, "bD-" + prefix, "bE-" + prefix, "bF-" + prefix}
	defer func() {
		for _, b := range batches {
			_, _ = d.Exec(`DELETE FROM asset_import_batches WHERE batch_key = $1`, b)
		}
		_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE $1`, prefix+"%")
		_, _ = d.Exec(`DELETE FROM assets WHERE company_id = $1`, companyID)
		_ = cs.DeleteCompany(companyID)
	}()

	newAsset := func(suffix string, taskID int64) int64 {
		t.Helper()
		id, err := as.UpsertRootDomain(UpsertRootDomainReq{Domain: suffix, TaskID: taskID})
		if err != nil {
			t.Fatalf("upsert %s: %v", suffix, err)
		}
		return id
	}
	apply := func(id int64, batch string, extra map[string]any) {
		t.Helper()
		if err := as.ApplyImportMeta(id, AssetImportMeta{
			BatchKey: batch, SourceType: "engine",
			SourceDetail: map[string]any{"engine": "fofa", "query": "domain=x"},
			CompanyID:    &companyID, Country: "US", ASN: "AS13335", Extra: extra,
		}); err != nil {
			t.Fatalf("apply meta: %v", err)
		}
	}

	// A: batch A, re-touched by batch C -> guard fails, survives.
	idA := newAsset(prefix+"-a.test", 0)
	apply(idA, "bA-"+prefix, map[string]any{"cert": "abc"})
	apply(idA, "bC-"+prefix, nil)
	got, _ := as.GetByIDs([]int64{idA})
	if got[0].SourceType != "engine" || got[0].CreatedByBatch != "bA-"+prefix || got[0].BatchID != "bC-"+prefix {
		t.Fatalf("provenance wrong after re-touch: %+v", got[0])
	}
	if got[0].CompanyID == nil || *got[0].CompanyID != companyID || got[0].Country != "US" {
		t.Fatalf("meta columns not applied: %+v", got[0])
	}

	// B: batch B, annotated -> guard fails, survives.
	idB := newAsset(prefix+"-b.test", 0)
	apply(idB, "bB-"+prefix, nil)
	note := "human"
	if err := as.UpdateAssetAnnotation(idB, AssetAnnotation{Note: &note}); err != nil {
		t.Fatal(err)
	}

	// E: batch E, claimed by a task -> guard fails, survives.
	idE := newAsset(prefix+"-e.test", 424242)
	apply(idE, "bE-"+prefix, nil)

	// F: batch F, untouched -> deleted on rollback.
	idF := newAsset(prefix+"-f.test", 0)
	apply(idF, "bF-"+prefix, nil)

	// D: batch D, annotated -> survives.
	idD := newAsset(prefix+"-d.test", 0)
	apply(idD, "bD-"+prefix, nil)
	if err := as.UpdateAssetAnnotation(idD, AssetAnnotation{Importance: opsStrPtr("high")}); err != nil {
		t.Fatal(err)
	}

	if deleted, skipped, err := as.RollbackImportBatch("bA-" + prefix); err != nil || deleted != 0 || skipped != 1 {
		t.Fatalf("rollback A: deleted=%d skipped=%d err=%v (want 0/1)", deleted, skipped, err)
	}
	if deleted, skipped, err := as.RollbackImportBatch("bB-" + prefix); err != nil || deleted != 0 || skipped != 1 {
		t.Fatalf("rollback B: deleted=%d skipped=%d err=%v (want 0/1)", deleted, skipped, err)
	}
	if deleted, skipped, err := as.RollbackImportBatch("bE-" + prefix); err != nil || deleted != 0 || skipped != 1 {
		t.Fatalf("rollback E: deleted=%d skipped=%d err=%v (want 0/1)", deleted, skipped, err)
	}
	if deleted, skipped, err := as.RollbackImportBatch("bD-" + prefix); err != nil || deleted != 0 || skipped != 1 {
		t.Fatalf("rollback D: deleted=%d skipped=%d err=%v (want 0/1)", deleted, skipped, err)
	}
	if deleted, skipped, err := as.RollbackImportBatch("bF-" + prefix); err != nil || deleted != 1 || skipped != 0 {
		t.Fatalf("rollback F: deleted=%d skipped=%d err=%v (want 1/0)", deleted, skipped, err)
	}
	// The untouched asset is gone; the guarded ones remain.
	if rows, _ := as.GetByIDs([]int64{idF}); len(rows) != 0 {
		t.Fatalf("untouched imported asset survived rollback")
	}
	if rows, _ := as.GetByIDs([]int64{idA, idB, idD, idE}); len(rows) != 4 {
		t.Fatalf("guarded assets lost: %d", len(rows))
	}
}

func TestProbeRecordExtrasAndDSLFilters(t *testing.T) {
	d, as, _ := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()

	root := fmt.Sprintf("tree-%d.test", stamp)
	sub := "sub." + root
	defer func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ($1,$2) OR root_domain = $1 OR url LIKE $3`, root, sub, "http://"+sub+"%")
	}()

	rootID, err := as.UpsertRootDomain(UpsertRootDomainReq{Domain: root, ICP: "ICP-X"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: sub, RecordType: "TXT", RecordValue: []string{"v=spf1"}}); err != nil {
		t.Fatal(err)
	}
	svcID, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://" + sub, PageTitle: "Tree Home", StatusCode: opsIntPtr(200)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "http://" + sub + "/api", Method: "GET"}); err != nil {
		t.Fatal(err)
	}

	// Probe writes asset_status + extra.probe; alive refreshes last_seen.
	if err := as.RecordAssetProbes([]AssetProbeResult{
		{ID: svcID, Info: AssetProbeInfo{Status: "alive", Method: "http", Target: "http://" + sub, StatusCode: 200, LatencyMS: 12}},
		{ID: rootID, Info: AssetProbeInfo{Status: "offline", Method: "dns", Target: root, Error: "no such host"}},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := as.GetByIDs([]int64{svcID, rootID})
	if err != nil || len(rows) != 2 {
		t.Fatalf("get probed rows: %v", err)
	}
	var svc, rt *Asset
	for _, r := range rows {
		if r.ID == svcID {
			svc = r
		} else {
			rt = r
		}
	}
	if svc.AssetStatus != "alive" {
		t.Fatalf("service asset_status=%q want alive", svc.AssetStatus)
	}
	probe, _ := svc.Extra["probe"].(map[string]any)
	if probe["status"] != "alive" || probe["method"] != "http" {
		t.Fatalf("extra.probe=%v", svc.Extra["probe"])
	}
	if rt.AssetStatus != "offline" {
		t.Fatalf("root asset_status=%q want offline", rt.AssetStatus)
	}

	// DSL: asset_status / tag / extra.<key> / batch.
	if n, err := as.CountDSL("asset_status=alive", "service", 0); err != nil || n < 1 {
		t.Fatalf("asset_status DSL count=%d err=%v", n, err)
	}
	tags := []string{"prod", "edge"}
	if err := as.UpdateAssetAnnotation(svcID, AssetAnnotation{Tags: &tags, Note: opsStrPtr("note")}); err != nil {
		t.Fatal(err)
	}
	if n, err := as.CountDSL("tag==prod", "", 0); err != nil || n < 1 {
		t.Fatalf("tag DSL count=%d err=%v", n, err)
	}
	if err := as.ApplyImportMeta(svcID, AssetImportMeta{BatchKey: "batch-dsl", SourceType: "engine", Extra: map[string]any{"cert": "cert-abc-123"}}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`UPDATE assets SET extra = extra - 'cert', created_by_batch = '', batch_id = '' WHERE id = $1`, svcID)
	}()
	if n, err := as.CountDSL(`extra.cert=cert-abc`, "", 0); err != nil || n != 1 {
		t.Fatalf("extra DSL count=%d err=%v", n, err)
	}
	if n, err := as.CountDSL("batch=batch-dsl", "", 0); err != nil || n != 1 {
		t.Fatalf("batch DSL count=%d err=%v", n, err)
	}
	if err := ValidateDSL("extra.bad key=1"); err == nil {
		t.Fatalf("invalid extra key should fail validation")
	}

	// Tree: root → subdomain → service → endpoint, with counts + filters.
	tree, err := d.BuildAssetTree("", "")
	if err != nil {
		t.Fatalf("build tree: %v", err)
	}
	nodeByID := map[int64]AssetTreeNode{}
	for _, n := range tree.Nodes {
		if n.AssetID > 0 {
			nodeByID[n.AssetID] = n
		}
	}
	rn, ok := nodeByID[rootID]
	if !ok {
		t.Fatalf("root node missing from tree")
	}
	if rn.Services != 1 || rn.Endpoints != 1 {
		t.Fatalf("root subtree counts services=%d endpoints=%d want 1/1", rn.Services, rn.Endpoints)
	}
	sn, ok := nodeByID[svcID]
	if !ok || sn.Status != "alive" || sn.Kind != "service" {
		t.Fatalf("service node wrong: %+v ok=%v", sn, ok)
	}

	// Filtered tree: only matched assets + ancestors (Matched flag).
	ft, err := d.BuildAssetTree("asset_status=alive", "")
	if err != nil {
		t.Fatal(err)
	}
	if ft.Matched != 1 {
		t.Fatalf("filtered matched=%d want 1", ft.Matched)
	}
	matched := 0
	for _, n := range ft.Nodes {
		if n.Matched {
			matched++
			if n.AssetID != svcID {
				t.Fatalf("unexpected matched asset %d", n.AssetID)
			}
		}
	}
	if matched != 1 {
		t.Fatalf("matched nodes=%d want 1", matched)
	}
}

func TestCompanyRelationsTreeProfileAndDSL(t *testing.T) {
	d, as, cs := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()

	mk := func(tag string) int64 {
		id, _, err := cs.UpsertCompany(fmt.Sprintf("%s-%d", tag, stamp), "")
		if err != nil {
			t.Fatalf("create company %s: %v", tag, err)
		}
		return id
	}
	a, b, c := mk("RelA"), mk("RelB"), mk("RelC")
	defer func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE company_id = ANY($1::bigint[])`, fmt.Sprintf("{%d,%d,%d}", a, b, c))
		for _, id := range []int64{a, b, c} {
			_ = cs.DeleteCompany(id)
		}
	}()

	// Profile patch + alias normalization.
	orgType, ind, imp := "集团", "金融", 5
	aliases := []string{"Acme", " acme ", "Acme Corp"}
	if err := cs.UpdateCompanyProfile(a, CompanyProfileInput{OrgType: &orgType, Industry: &ind, Importance: &imp, Aliases: &aliases}); err != nil {
		t.Fatalf("update profile: %v", err)
	}
	ca, _ := cs.GetCompany(a)
	if ca == nil || ca.OrgType != "集团" || ca.Importance != 5 || !reflect.DeepEqual(ca.Aliases, []string{"Acme", "Acme Corp"}) {
		t.Fatalf("profile not applied: %+v", ca)
	}
	bad := 9
	if err := cs.UpdateCompanyProfile(a, CompanyProfileInput{Importance: &bad}); err == nil {
		t.Fatalf("importance 9 should fail validation")
	}

	// Relations: A → B (subsidiary), B → C (branch).
	pct := 51.0
	if _, err := cs.UpsertCompanyRelation(CompanyRelationInput{SrcCompanyID: a, DstCompanyID: b, RelationType: "subsidiary", OwnershipPct: &pct}); err != nil {
		t.Fatalf("rel A->B: %v", err)
	}
	if _, err := cs.UpsertCompanyRelation(CompanyRelationInput{SrcCompanyID: b, DstCompanyID: c, RelationType: "branch"}); err != nil {
		t.Fatalf("rel B->C: %v", err)
	}
	// Cycle C → A rejected.
	if _, err := cs.UpsertCompanyRelation(CompanyRelationInput{SrcCompanyID: c, DstCompanyID: a, RelationType: "subsidiary"}); !errors.Is(err, ErrCompanyRelationCycle) {
		t.Fatalf("cycle expected, got %v", err)
	}
	// Self relation rejected.
	if _, err := cs.UpsertCompanyRelation(CompanyRelationInput{SrcCompanyID: a, DstCompanyID: a}); err == nil {
		t.Fatalf("self relation should fail")
	}
	// parent_id synced for hierarchy relations.
	cb, _ := cs.GetCompany(b)
	if cb.ParentID == nil || *cb.ParentID != a {
		t.Fatalf("B parent_id=%v want %d", cb.ParentID, a)
	}

	tree, err := cs.CompanyTree(0)
	if err != nil {
		t.Fatalf("company tree: %v", err)
	}
	var foundA *CompanyTreeNode
	for _, n := range tree {
		if n.ID == a {
			foundA = n
		}
	}
	if foundA == nil || len(foundA.Children) != 1 || foundA.Children[0].ID != b ||
		len(foundA.Children[0].Children) != 1 || foundA.Children[0].Children[0].ID != c {
		t.Fatalf("tree shape wrong: %+v", foundA)
	}
	desc, err := cs.ListCompanyDescendants(a)
	if err != nil || !reflect.DeepEqual(desc, []int64{b, c}) {
		t.Fatalf("descendants=%v err=%v want [%d %d]", desc, err, b, c)
	}
	rels, err := cs.ListCompanyRelations(a)
	if err != nil || len(rels) != 1 {
		t.Fatalf("relations=%d err=%v want 1", len(rels), err)
	}

	// DSL: subtree filter finds assets of descendant company B.
	assetDomain := fmt.Sprintf("rel-asset-%d.test", stamp)
	aid, err := as.CreateManualAsset(ManualAssetInput{Type: "root_domain", Domain: assetDomain, CompanyID: &b})
	if err != nil {
		t.Fatalf("create asset for B: %v", err)
	}
	rows, err := as.QueryDSL(fmt.Sprintf("company_subtree_id=%d", a), "root_domain", 0, 10, 0)
	if err != nil {
		t.Fatalf("dsl subtree query: %v", err)
	}
	found := false
	for _, r := range rows {
		if r.ID == aid {
			found = true
		}
	}
	if !found {
		t.Fatalf("subtree DSL did not return descendant company asset")
	}
	if err := ValidateDSL("company_subtree_id=abc"); err == nil {
		t.Fatalf("non-numeric company_subtree_id should fail")
	}
	if err := ValidateDSL("company_subtree_id!=1"); err == nil {
		t.Fatalf("company_subtree_id!= should fail")
	}

	// Delete A→B: parent_id of B recomputed, C remains under B.
	var relAB int64
	for _, r := range rels {
		if r.SrcCompanyID == a && r.DstCompanyID == b {
			relAB = r.ID
		}
	}
	if err := cs.DeleteCompanyRelation(relAB); err != nil {
		t.Fatalf("delete relation: %v", err)
	}
	cb, _ = cs.GetCompany(b)
	if cb.ParentID != nil {
		t.Fatalf("B parent_id should be cleared, got %v", *cb.ParentID)
	}
	if err := cs.DeleteCompanyRelation(relAB); !errors.Is(err, ErrCompanyRelationNotFound) {
		t.Fatalf("second delete expected not found, got %v", err)
	}
}
