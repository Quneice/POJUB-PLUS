package nday

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("POJUN_PG_DSN"))
	if dsn == "" {
		t.Skip("POJUN_PG_DSN not set — skipping nday postgres test")
	}
	s, err := Open(dsn, filepath.Join(t.TempDir(), "pocs"))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	if _, err := s.db.Exec("TRUNCATE docs, pocs, poc_runs, generations, nday_meta RESTART IDENTITY CASCADE"); err != nil {
		t.Fatalf("truncate nday tables: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustWrite(t *testing.T, root, rel, body string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func fixtureLibrary(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mustWrite(t, root, "Z200 内容管理系统 CMS/S1 WordPress/ND001 CVE-2017-5487 用户信息泄漏.md",
		"# ND001 CVE-2017-5487 用户信息泄漏\n\npayload:\n\n```\n/wp-json/wp/v2/users/\n```\n\nWP_Query SQL注入\n")
	mustWrite(t, root, "Z200 内容管理系统 CMS/S1 WordPress/ND001_WordPress-events.py", "print('fixture')\n")
	mustWrite(t, root, "Z200 内容管理系统 CMS/S1 WordPress/assets/shot.png", "not-an-image")
	mustWrite(t, root, "Z200 内容管理系统 CMS/S1 WordPress/Untitled.md", "")
	mustWrite(t, root, "Z100办公自动化OA/S10华天动力OA系统/ND002 huatian-workFlowService-sqli.md",
		"# ND002\n\nPOST /OAapp/bfapp/buffalo/workFlowService\nSQL注入\n")
	mustWrite(t, root, "My_template/S12_知识共享WIKI/S2_Confluence/CVE-2022-26134.yaml",
		"id: CVE-2022-26134\n\ninfo:\n  name: Confluence - Remote Code Execution\n  severity: critical\n  classification:\n    cve-id: CVE-2022-26134\n    cwe-id: CWE-74\n")
	mustWrite(t, root, "Z004公共组件/S8_ApacheSolr/solr-9.10.0-src/solr/.asf.yaml",
		"github:\n  description: source repo metadata\n")
	mustWrite(t, root, "CRLF Injection导致的安全问题.md", "# CRLF\n\nheader injection\n")
	return root
}

func TestSyncIndexesMarkdownAndNuclei(t *testing.T) {
	s := testStore(t)
	root := fixtureLibrary(t)
	var phases []string
	if err := s.Sync(context.Background(), root, func(p Progress) {
		if p.Phase != "" && (len(phases) == 0 || phases[len(phases)-1] != p.Phase) {
			phases = append(phases, p.Phase)
		}
	}); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM docs`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	// 3 writeups + 1 nuclei template; .asf.yaml, assets, Untitled/empty are skipped.
	if count != 4 {
		t.Fatalf("docs = %d, want 4", count)
	}

	type row struct {
		source, category, categoryCode, vendor, vendorCode, title, cve, tags, related string
	}
	get := func(rel string) row {
		var r row
		err := s.db.QueryRow(`SELECT source,category,category_code,vendor,vendor_code,title,cve,tags,related_files
FROM docs WHERE rel_path=$1`, filepath.ToSlash(rel)).Scan(
			&r.source, &r.category, &r.categoryCode, &r.vendor, &r.vendorCode, &r.title, &r.cve, &r.tags, &r.related)
		if err != nil {
			t.Fatalf("query %s: %v", rel, err)
		}
		return r
	}

	wp := get("Z200 内容管理系统 CMS/S1 WordPress/ND001 CVE-2017-5487 用户信息泄漏.md")
	if wp.source != "writeup" || wp.category != "内容管理系统 CMS" || wp.categoryCode != "Z200" ||
		wp.vendor != "WordPress" || wp.vendorCode != "S1" {
		t.Fatalf("wordpress metadata = %+v", wp)
	}
	if wp.title != "CVE-2017-5487 用户信息泄漏" {
		t.Fatalf("wordpress title = %q", wp.title)
	}
	if wp.cve != "CVE-2017-5487" || !strings.Contains(wp.tags, "sqli") {
		t.Fatalf("wordpress cve/tags = %q/%q", wp.cve, wp.tags)
	}
	if !strings.Contains(wp.related, "ND001_WordPress-events.py") {
		t.Fatalf("wordpress related files = %s", wp.related)
	}

	oa := get("Z100办公自动化OA/S10华天动力OA系统/ND002 huatian-workFlowService-sqli.md")
	if oa.category != "办公自动化OA" || oa.categoryCode != "Z100" || oa.vendor != "华天动力OA系统" || oa.vendorCode != "S10" {
		t.Fatalf("oa metadata = %+v", oa)
	}
	if !strings.Contains(oa.tags, "sqli") {
		t.Fatalf("oa tags = %q", oa.tags)
	}

	conf := get("My_template/S12_知识共享WIKI/S2_Confluence/CVE-2022-26134.yaml")
	if conf.source != "template" || conf.category != "知识共享WIKI" || conf.categoryCode != "S12" ||
		conf.vendor != "Confluence" || conf.vendorCode != "S2" {
		t.Fatalf("confluence metadata = %+v", conf)
	}
	if conf.title != "Confluence - Remote Code Execution" || conf.cve != "CVE-2022-26134" {
		t.Fatalf("confluence title/cve = %q/%q", conf.title, conf.cve)
	}

	rootDoc := get("CRLF Injection导致的安全问题.md")
	if rootDoc.category != "未分类" || rootDoc.vendor != "" {
		t.Fatalf("root doc metadata = %+v", rootDoc)
	}

	var skipped int
	if err := s.db.QueryRow(`SELECT count(*) FROM docs WHERE rel_path LIKE '%assets%' OR rel_path LIKE '%.asf.yaml' OR title='Untitled'`).Scan(&skipped); err != nil {
		t.Fatal(err)
	}
	if skipped != 0 {
		t.Fatalf("skipped files leaked into index: %d", skipped)
	}
	if len(phases) == 0 || phases[0] != "scan" {
		t.Fatalf("phases = %v, want scan first", phases)
	}
}

func TestSyncIsIncrementalAndRemovesDeletedDocs(t *testing.T) {
	s := testStore(t)
	root := fixtureLibrary(t)
	ctx := context.Background()
	if err := s.Sync(ctx, root, nil); err != nil {
		t.Fatal(err)
	}
	wpRel := "Z200 内容管理系统 CMS/S1 WordPress/ND001 CVE-2017-5487 用户信息泄漏.md"
	var firstID, firstMTime int64
	if err := s.db.QueryRow(`SELECT id,mtime FROM docs WHERE rel_path=$1`, wpRel).Scan(&firstID, &firstMTime); err != nil {
		t.Fatal(err)
	}

	// Unchanged second pass must not duplicate rows.
	if err := s.Sync(ctx, root, nil); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM docs`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 4 {
		t.Fatalf("after second sync docs = %d, want 4", count)
	}
	var secondID int64
	if err := s.db.QueryRow(`SELECT id FROM docs WHERE rel_path=$1`, wpRel).Scan(&secondID); err != nil {
		t.Fatal(err)
	}
	if secondID != firstID {
		t.Fatalf("unchanged sync recreated doc: %d -> %d", firstID, secondID)
	}

	// Modified file must update in place.
	wpPath := filepath.Join(root, filepath.FromSlash(wpRel))
	if err := os.WriteFile(wpPath, []byte("# updated\n\nupdated-body\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(wpPath, future, future); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx, root, nil); err != nil {
		t.Fatal(err)
	}
	var body string
	if err := s.db.QueryRow(`SELECT body FROM docs WHERE id=$1`, firstID).Scan(&body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "updated-body") {
		t.Fatalf("modified doc body not refreshed: %q", body)
	}

	// Deleted file must be removed from docs and FTS.
	oaRel := "Z100办公自动化OA/S10华天动力OA系统/ND002 huatian-workFlowService-sqli.md"
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(oaRel))); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx, root, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM docs`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("after delete docs = %d, want 3", count)
	}
	res, err := s.Search(SearchQuery{Q: "buffalo", Page: 1, PageSize: 20})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 0 {
		t.Fatalf("deleted doc still searchable: %d", res.Total)
	}
}

func TestParseCategoryVendorHandlesUnderscoreAndSpace(t *testing.T) {
	cases := []struct{ rel, cat, catCode, vendor, vendorCode string }{
		{"Z200 内容管理系统 CMS/S1 WordPress/x.md", "内容管理系统 CMS", "Z200", "WordPress", "S1"},
		{"My_template/S12_知识共享WIKI/S2_Confluence/x.yaml", "知识共享WIKI", "S12", "Confluence", "S2"},
		{"Z100办公自动化OA/S10华天动力OA系统/x.md", "办公自动化OA", "Z100", "华天动力OA系统", "S10"},
		{"loose.md", "未分类", "", "", ""},
	}
	for _, tc := range cases {
		cat, catCode, vendor, vendorCode := parseCategoryVendor("/root", tc.rel)
		if cat != tc.cat || catCode != tc.catCode || vendor != tc.vendor || vendorCode != tc.vendorCode {
			t.Errorf("parseCategoryVendor(%q) = %q/%q/%q/%q, want %q/%q/%q/%q",
				tc.rel, cat, catCode, vendor, vendorCode, tc.cat, tc.catCode, tc.vendor, tc.vendorCode)
		}
	}
}

// TestSyncStripsNULBytes guards against PostgreSQL rejecting text values that
// contain NUL (0x00) bytes — real markdown exports occasionally include them.
func TestSyncStripsNULBytes(t *testing.T) {
	s := testStore(t)
	root := t.TempDir()
	mustWrite(t, root, "Z100办公自动化OA/S3蓝凌OA/ND1017 蓝凌oa-sysuiextend.do-upload.md",
		"# ND1017 蓝凌OA\n\npayload\x00with-nul\nfile upload\n")
	if err := s.Sync(context.Background(), root, nil); err != nil {
		t.Fatalf("Sync with NUL bytes: %v", err)
	}
	docs, _, err := s.Stats()
	if err != nil || docs != 1 {
		t.Fatalf("docs=%d err=%v, want 1", docs, err)
	}
	res, err := s.Search(SearchQuery{Q: "蓝凌\x00"})
	if err != nil || res.Total != 1 {
		t.Fatalf("search with NUL: total=%d err=%v", res.Total, err)
	}
	doc, err := s.GetDoc(res.Items[0].ID)
	if err != nil {
		t.Fatalf("GetDoc: %v", err)
	}
	if strings.IndexByte(doc.Body, 0) >= 0 || strings.IndexByte(doc.Excerpt, 0) >= 0 {
		t.Fatalf("stored doc still contains NUL: %q", doc.Body)
	}
	if !strings.Contains(doc.Body, "payloadwith-nul") {
		t.Fatalf("body = %q, want NUL stripped", doc.Body)
	}
	// POC metadata and run records sanitize NUL as well.
	poc, err := s.CreatePoc(doc.ID, "nul\x00name", "print(1)\n", "ai", "CVE-2024-0001", "蓝凌\x00OA", PocLanguagePython, ValidationResult{OK: true})
	if err != nil {
		t.Fatalf("CreatePoc with NUL: %v", err)
	}
	if strings.IndexByte(poc.Name, 0) >= 0 || strings.IndexByte(poc.Product, 0) >= 0 {
		t.Fatalf("poc still contains NUL: %+v", poc)
	}
	runID, err := s.StartPocRun(poc.ID, 0, "http://127.0.0.1/\x00x")
	if err != nil {
		t.Fatalf("StartPocRun with NUL: %v", err)
	}
	if err := s.FinishPocRun(runID, RunVulnerable, 0, "out\x00put", "err\x00put", "evi\x00dence", ""); err != nil {
		t.Fatalf("FinishPocRun with NUL: %v", err)
	}
	runs, err := s.ListPocRuns(PocRunFilter{PocID: poc.ID})
	if err != nil || len(runs) != 1 || strings.IndexByte(runs[0].Evidence, 0) >= 0 {
		t.Fatalf("runs=%+v err=%v", runs, err)
	}
}

func TestReindexPathsRefreshesEditedAddedDeleted(t *testing.T) {
	s := testStore(t)
	root := t.TempDir()
	dirRel := "Z100办公自动化OA/S3蓝凌OA"
	relA := dirRel + "/ND901 蓝凌OA upload.md"
	relB := dirRel + "/ND902 蓝凌OA second.md"
	mustWrite(t, root, relA, "# ND901\n\nold-body-marker\n")
	mustWrite(t, root, relB, "# ND902\n\nsecond body\n")
	if err := s.Sync(context.Background(), root, nil); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	res, err := s.Search(SearchQuery{Q: "old-body-marker"})
	if err != nil || res.Total != 1 {
		t.Fatalf("initial search total=%d err=%v", res.Total, err)
	}
	idA := res.Items[0].ID

	// Edit file on disk, reindex just its directory → same doc id, new body.
	mustWrite(t, root, relA, "# ND901\n\nnew-body-marker CVE-2024-9999\n")
	if n, err := s.ReindexPaths(context.Background(), root, []string{relA}); err != nil || n != 2 {
		t.Fatalf("ReindexPaths edit n=%d err=%v", n, err)
	}
	doc, err := s.GetDoc(idA)
	if err != nil {
		t.Fatalf("GetDoc after edit: %v", err)
	}
	if !strings.Contains(doc.Body, "new-body-marker") || doc.CVE != "CVE-2024-9999" {
		t.Fatalf("edited doc body=%q cve=%q", doc.Body, doc.CVE)
	}
	if old, _ := s.Search(SearchQuery{Q: "old-body-marker"}); old.Total != 0 {
		t.Fatalf("old body still searchable: %d", old.Total)
	}

	// Add a new md + sibling .py; reindex dir → new doc indexed, sibling related_files updated.
	relC := dirRel + "/ND903 蓝凌OA third.md"
	mustWrite(t, root, relC, "# ND903\n\nthird body\n")
	mustWrite(t, root, dirRel+"/ND901_exploit.py", "print('x')\n")
	if n, err := s.ReindexPaths(context.Background(), root, []string{relC}); err != nil || n != 3 {
		t.Fatalf("ReindexPaths add n=%d err=%v", n, err)
	}
	docs, _, err := s.Stats()
	if err != nil || docs != 3 {
		t.Fatalf("docs=%d err=%v want 3", docs, err)
	}
	docA, err := s.GetDoc(idA)
	if err != nil {
		t.Fatal(err)
	}
	foundRelated := false
	for _, f := range docA.RelatedFiles {
		if strings.HasSuffix(f, "ND901_exploit.py") {
			foundRelated = true
		}
	}
	if !foundRelated {
		t.Fatalf("sibling related files not refreshed: %v", docA.RelatedFiles)
	}

	// Delete a doc file → row removed.
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(relB))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReindexPaths(context.Background(), root, []string{relB}); err != nil {
		t.Fatalf("ReindexPaths delete: %v", err)
	}
	docs, _, _ = s.Stats()
	if docs != 2 {
		t.Fatalf("docs after delete = %d want 2", docs)
	}
	if _, err := s.GetDoc(idA); err != nil {
		t.Fatalf("other doc should survive: %v", err)
	}

	// Remove the whole directory → remaining rows removed.
	if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(dirRel))); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ReindexPaths(context.Background(), root, []string{relA}); err != nil || n != 0 {
		t.Fatalf("ReindexPaths removed dir n=%d err=%v", n, err)
	}
	docs, _, _ = s.Stats()
	if docs != 0 {
		t.Fatalf("docs after dir removal = %d want 0", docs)
	}
}
