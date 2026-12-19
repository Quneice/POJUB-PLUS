package server

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intercept"
	ndaylib "github.com/chu0119/pojun/nday"
)

const serverTestPoc = `#!/usr/bin/env python3
import argparse
import json

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--proxy", default="")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    print(json.dumps({"vulnerable": False, "evidence": "not triggered"}))

if __name__ == "__main__":
    main()
`

const serverTestNuclei = `id: ND003_confluence
info:
  name: Confluence fixture
  author: pojun
  severity: high
http:
  - raw:
      - |
        GET / HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: status
        status:
          - 200
`

func writeNdayFixture(t *testing.T, root string) {
	t.Helper()
	files := map[string]string{
		"Z200 内容管理系统 CMS/S1 WordPress/ND001 CVE-2017-5487 用户信息泄漏.md": "# ND001\n\npayload:\n\n```\n/wp-json/wp/v2/users/\n```\n\n![shot](assets/shot.png)\n",
		"Z200 内容管理系统 CMS/S1 WordPress/assets/shot.png":               "png-bytes",
		"Z200 内容管理系统 CMS/S1 WordPress/notes.txt":                     "not an image",
		"My_template/S12_知识共享WIKI/S2_Confluence/CVE-2022-26134.yaml": "id: CVE-2022-26134\n\ninfo:\n  name: Confluence - Remote Code Execution\n",
	}
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// ndayTestEnv starts a real server on the shared test PG with clean Nday state.
func ndayTestEnv(t *testing.T) (*Server, *Manager, *ndaylib.Store, string, http.Handler, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	// Clean Nday settings/tables before starting the server so initNday never
	// picks up stale roots from other tests.
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ('nday.root','nday.nuclei')`)
	_, _ = m.pg.Exec(`TRUNCATE docs, pocs, poc_runs, generations, nday_meta RESTART IDENTITY CASCADE`)
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := newTestServer(t, ctx, m, t.TempDir(), td, t.TempDir())
	t.Cleanup(func() {
		cancel()
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ('nday.root','nday.nuclei','custom_tool_python_interp')`)
	})
	st := s.ensureNday()
	if st == nil {
		t.Fatalf("nday store unavailable: %s", s.ndayInitErr)
	}
	root := t.TempDir()
	writeNdayFixture(t, root)
	h := s.Handler()
	tok, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return s, m, st, root, h, tok
}

func ndayDo(t *testing.T, h http.Handler, tok, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, path, bytes.NewReader(b))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func waitNdayBuild(t *testing.T, h http.Handler, tok string, wantDocs int) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var status map[string]any
	for {
		rec := ndayDo(t, h, tok, "GET", "/api/nday/status", nil)
		if rec.Code != 200 {
			t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &status)
		build, _ := status["build"].(map[string]any)
		running, _ := build["running"].(bool)
		docs, _ := status["docs"].(float64)
		if !running && int(docs) >= wantDocs {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("index did not finish: %v", status)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestNdayStatusOffersDefaultRootOnlyBeforeFirstSave(t *testing.T) {
	s, m, _, _, _, _ := ndayTestEnv(t)
	def := t.TempDir()
	t.Setenv("POJUN_NDAY_ROOT", def)
	if got := s.ndayStatusSnapshot().DefaultRoot; got != def {
		t.Fatalf("default_root before save = %q, want %q", got, def)
	}
	if err := m.pg.SetSetting("nday.root", ""); err != nil {
		t.Fatal(err)
	}
	if got := s.ndayStatusSnapshot().DefaultRoot; got != "" {
		t.Fatalf("default_root after explicit empty save = %q, want empty", got)
	}
}

func TestNdaySettingsIndexSearchDocAndAsset(t *testing.T) {
	_, _, _, root, h, tok := ndayTestEnv(t)

	rec := ndayDo(t, h, tok, "PUT", "/api/nday/settings", map[string]any{"root": root})
	if rec.Code != 200 {
		t.Fatalf("save root: %d %s", rec.Code, rec.Body.String())
	}
	status := waitNdayBuild(t, h, tok, 2)
	if got, _ := status["root"].(string); got != root {
		t.Fatalf("status root = %q, want %q", got, root)
	}

	// Nuclei path setting: existing file accepted, missing rejected.
	bin := filepath.Join(t.TempDir(), "nuclei.exe")
	if err := os.WriteFile(bin, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = ndayDo(t, h, tok, "PUT", "/api/nday/settings", map[string]any{"nuclei_path": bin})
	if rec.Code != 200 {
		t.Fatalf("save nuclei path: %d %s", rec.Code, rec.Body.String())
	}
	var nstatus struct {
		NucleiPath  string `json:"nuclei_path"`
		NucleiFound bool   `json:"nuclei_found"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &nstatus); err != nil {
		t.Fatal(err)
	}
	if nstatus.NucleiPath != bin || !nstatus.NucleiFound {
		t.Fatalf("nuclei status = %+v", nstatus)
	}
	missing := filepath.Join(t.TempDir(), "missing.exe")
	if rec := ndayDo(t, h, tok, "PUT", "/api/nday/settings", map[string]any{"nuclei_path": missing}); rec.Code != 400 {
		t.Fatalf("missing nuclei path accepted: %d %s", rec.Code, rec.Body.String())
	}

	rec = ndayDo(t, h, tok, "GET", "/api/nday/facets", nil)
	if rec.Code != 200 {
		t.Fatalf("facets: %d %s", rec.Code, rec.Body.String())
	}
	var facets struct {
		Total      int `json:"total"`
		Categories []struct {
			Name    string `json:"name"`
			Count   int    `json:"count"`
			Vendors []struct {
				Name  string `json:"name"`
				Count int    `json:"count"`
			} `json:"vendors"`
		} `json:"categories"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &facets); err != nil {
		t.Fatal(err)
	}
	if facets.Total != 2 || len(facets.Categories) != 2 || facets.Categories[0].Vendors[0].Count != 1 {
		t.Fatalf("facets = %+v", facets)
	}

	rec = ndayDo(t, h, tok, "GET", "/api/nday/search?q=Confluence&page=1&page_size=20", nil)
	if rec.Code != 200 {
		t.Fatalf("search: %d %s", rec.Code, rec.Body.String())
	}
	var search struct {
		Total int `json:"total"`
		Items []struct {
			ID    int64  `json:"id"`
			Title string `json:"title"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &search); err != nil {
		t.Fatal(err)
	}
	if search.Total != 1 || len(search.Items) != 1 || !strings.Contains(search.Items[0].Title, "Confluence") {
		t.Fatalf("search = %+v", search)
	}
	docID := search.Items[0].ID

	rec = ndayDo(t, h, tok, "GET", "/api/nday/docs/"+strconv.FormatInt(docID, 10), nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Remote Code Execution") {
		t.Fatalf("doc: %d %s", rec.Code, rec.Body.String())
	}

	// WordPress doc + image asset + traversal/traversal/non-image guards.
	rec = ndayDo(t, h, tok, "GET", "/api/nday/search?q=CVE-2017-5487", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &search)
	if search.Total != 1 {
		t.Fatalf("wordpress search = %+v", search)
	}
	wpID := search.Items[0].ID
	rec = ndayDo(t, h, tok, "GET", "/api/nday/docs/"+strconv.FormatInt(wpID, 10)+"/asset?rel=assets/shot.png", nil)
	if rec.Code != 200 || rec.Body.String() != "png-bytes" {
		t.Fatalf("asset: %d %q", rec.Code, rec.Body.String())
	}
	rec = ndayDo(t, h, tok, "GET", "/api/nday/docs/"+strconv.FormatInt(wpID, 10)+"/asset?rel=../../../secret.txt", nil)
	if rec.Code == 200 {
		t.Fatalf("traversal was served: %d %q", rec.Code, rec.Body.String())
	}
	rec = ndayDo(t, h, tok, "GET", "/api/nday/docs/"+strconv.FormatInt(wpID, 10)+"/asset?rel=notes.txt", nil)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-image asset = %d, want 415", rec.Code)
	}

	if rec := ndayDo(t, h, tok, "PUT", "/api/nday/settings", map[string]string{"root": filepath.Join(t.TempDir(), "missing")}); rec.Code != 400 {
		t.Fatalf("missing root accepted: %d %s", rec.Code, rec.Body.String())
	}

	// Reindex endpoint accepted.
	rec = ndayDo(t, h, tok, "POST", "/api/nday/reindex", map[string]any{})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("reindex: %d %s", rec.Code, rec.Body.String())
	}
	waitNdayBuild(t, h, tok, 2)
}

// sequenceLLMProvider returns one scripted response per Complete call.
type sequenceLLMProvider struct {
	responses []string
	calls     int
}

func (p *sequenceLLMProvider) next() string {
	i := p.calls
	p.calls++
	if i >= len(p.responses) {
		i = len(p.responses) - 1
	}
	if i < 0 {
		return ""
	}
	return p.responses[i]
}

func (p *sequenceLLMProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.next()}, nil)
	}
}

func (p *sequenceLLMProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

func setSequenceGlobalLLM(s *Server, responses ...string) *sequenceLLMProvider {
	prov := &sequenceLLMProvider{responses: responses}
	s.cfgMu.Lock()
	s.llmProv = prov
	s.llmOn = true
	s.cfgMu.Unlock()
	return prov
}

func waitNdayGeneration(t *testing.T, st *ndaylib.Store, id int64) *ndaylib.Generation {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		gen, err := st.GetGeneration(id)
		if err != nil {
			t.Fatal(err)
		}
		switch gen.Status {
		case ndaylib.GenEligible, ndaylib.GenIneligible, ndaylib.GenInvalid, ndaylib.GenFailed:
			return gen
		}
		if time.Now().After(deadline) {
			t.Fatalf("generation did not finish: %+v", gen)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNdayGenerationAndPOCLifecycle(t *testing.T) {
	s, _, st, root, h, tok := ndayTestEnv(t)
	if err := st.Sync(context.Background(), root, nil); err != nil {
		t.Fatal(err)
	}
	res, err := st.Search(ndaylib.SearchQuery{Q: "Confluence", Page: 1, PageSize: 10})
	if err != nil || len(res.Items) != 1 {
		t.Fatalf("fixture search = %+v err=%v", res, err)
	}
	docID := res.Items[0].ID
	wpRes, err := st.Search(ndaylib.SearchQuery{Q: "CVE-2017-5487", Page: 1, PageSize: 10})
	if err != nil || len(wpRes.Items) != 1 {
		t.Fatalf("wp search = %+v err=%v", wpRes, err)
	}
	wpDocID := wpRes.Items[0].ID

	eligibleResp, _ := json.Marshal(map[string]any{
		"eligible": true, "confidence": "high", "reason": "doc has request+marker",
		"request":   map[string]any{"method": "GET", "path": "/wp-json/wp/v2/users/"},
		"detection": map[string]any{"kind": "status", "detail": "状态码 200"},
		"python":    map[string]any{"name": "wp users", "code": serverTestPoc},
		"nuclei":    map[string]any{"name": "wp users", "id": "ND001_wp_users", "severity": "high", "code": serverTestNuclei},
	})
	ineligibleResp := `{"eligible":false,"reason":"文档缺少具体请求","missing":["请求/payload","可检测特征"]}`
	prov := setSequenceGlobalLLM(s, string(eligibleResp), ineligibleResp)

	// 1) Generate for eligible doc (asynchronous) → polls to eligible with both POCs.
	rec := ndayDo(t, h, tok, "POST", "/api/nday/docs/"+strconv.FormatInt(wpDocID, 10)+"/generate-poc", map[string]any{})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("generate: %d %s", rec.Code, rec.Body.String())
	}
	var genAck struct {
		GenerationID int64 `json:"generation_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &genAck); err != nil || genAck.GenerationID == 0 {
		t.Fatalf("decode generate ack: %v body=%s", err, rec.Body.String())
	}
	gen := waitNdayGeneration(t, st, genAck.GenerationID)
	if gen.Status != ndaylib.GenEligible || gen.PocID == nil || gen.NucleiPocID == nil {
		t.Fatalf("generation = %+v", gen)
	}
	if *gen.PocID == *gen.NucleiPocID {
		t.Fatalf("python and nuclei poc ids must differ: %+v", gen)
	}

	// 2) 409 on duplicate generation for the same doc.
	rec = ndayDo(t, h, tok, "POST", "/api/nday/docs/"+strconv.FormatInt(wpDocID, 10)+"/generate-poc", map[string]any{})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate generate = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// 3) Ineligible doc: generation recorded with missing list, no POC created.
	rec = ndayDo(t, h, tok, "POST", "/api/nday/docs/"+strconv.FormatInt(docID, 10)+"/generate-poc", map[string]any{})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("generate ineligible: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &genAck)
	gen2 := waitNdayGeneration(t, st, genAck.GenerationID)
	if gen2.Status != ndaylib.GenIneligible || !strings.Contains(gen2.Missing, "请求/payload") || gen2.PocID != nil {
		t.Fatalf("ineligible generation = %+v", gen2)
	}

	// 4) POC API: list / get / validate / update / delete.
	rec = ndayDo(t, h, tok, "GET", "/api/nday/pocs?page=1&page_size=20", nil)
	if rec.Code != 200 {
		t.Fatalf("list pocs: %d %s", rec.Code, rec.Body.String())
	}
	var pocList struct {
		Items []ndaylib.Poc `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pocList); err != nil || len(pocList.Items) != 2 {
		t.Fatalf("poc list = %+v err=%v", pocList, err)
	}
	pocID := *gen.PocID
	rec = ndayDo(t, h, tok, "GET", "/api/nday/pocs/"+strconv.FormatInt(pocID, 10), nil)
	if rec.Code != 200 {
		t.Fatalf("get poc: %d %s", rec.Code, rec.Body.String())
	}
	var gotPoc ndaylib.Poc
	_ = json.Unmarshal(rec.Body.Bytes(), &gotPoc)
	if gotPoc.Code != serverTestPoc || gotPoc.Status != ndaylib.PocReady || gotPoc.DocID != wpDocID {
		t.Fatalf("poc = %+v", gotPoc)
	}
	rec = ndayDo(t, h, tok, "POST", "/api/nday/pocs/"+strconv.FormatInt(pocID, 10)+"/validate", map[string]any{})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("validate: %d %s", rec.Code, rec.Body.String())
	}
	// Updating with invalid code forces status invalid even if ready requested.
	rec = ndayDo(t, h, tok, "PUT", "/api/nday/pocs/"+strconv.FormatInt(pocID, 10), map[string]any{
		"name": "edited", "code": serverTestPoc + "\nimport subprocess\n", "status": "ready",
	})
	if rec.Code != 200 {
		t.Fatalf("update poc: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &gotPoc)
	if gotPoc.Name != "edited" || gotPoc.Status != ndaylib.PocInvalid {
		t.Fatalf("updated poc = %+v", gotPoc)
	}
	// Restore valid ready state for the run-guard tests below.
	rec = ndayDo(t, h, tok, "PUT", "/api/nday/pocs/"+strconv.FormatInt(pocID, 10), map[string]any{
		"name": "edited", "code": serverTestPoc, "status": "ready",
	})
	if rec.Code != 200 {
		t.Fatalf("restore poc: %d %s", rec.Code, rec.Body.String())
	}

	// Export copies both POC files to destination.
	dest := t.TempDir()
	rec = ndayDo(t, h, tok, "POST", "/api/nday/pocs/export", map[string]any{"dest": dest})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"exported":2`) {
		t.Fatalf("export: %d %s", rec.Code, rec.Body.String())
	}

	// Delete POC removes file and cascade-clears generation link.
	rec = ndayDo(t, h, tok, "DELETE", "/api/nday/pocs/"+strconv.FormatInt(pocID, 10), nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete poc: %d %s", rec.Code, rec.Body.String())
	}
	after, err := st.GetGeneration(gen.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.PocID != nil {
		t.Fatalf("generation poc_id not cleared: %+v", after)
	}
	if prov.calls == 0 {
		t.Fatal("LLM was not called")
	}
}

func TestNdayRunPocGuardsAndScope(t *testing.T) {
	s, m, st, root, h, tok := ndayTestEnv(t)
	if err := st.Sync(context.Background(), root, nil); err != nil {
		t.Fatal(err)
	}
	res, err := st.Search(ndaylib.SearchQuery{Q: "CVE-2017-5487", Page: 1, PageSize: 10})
	if err != nil || len(res.Items) != 1 {
		t.Fatalf("search: %+v err=%v", res, err)
	}
	poc, err := st.CreatePoc(res.Items[0].ID, "run guard", serverTestPoc, "manual", "", "", ndaylib.PocLanguagePython, ndaylib.StaticValidate(serverTestPoc))
	if err != nil || poc.Status != ndaylib.PocReady {
		t.Fatalf("create poc: %+v err=%v", poc, err)
	}
	task, err := m.CreateTaskWithOptions("nday-run-"+strconv.FormatInt(time.Now().UnixNano(), 10), "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// HTTP run endpoint without task context.
	rec := ndayDo(t, h, tok, "POST", "/api/nday/pocs/"+strconv.FormatInt(poc.ID, 10)+"/run", map[string]any{
		"task_id": 0, "target": "http://127.0.0.1:1/",
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "任务上下文") {
		t.Fatalf("no task context: %d %s", rec.Code, rec.Body.String())
	}
	// Invalid target (list / bare host / non-http scheme).
	for _, target := range []string{"127.0.0.1:80", "http://a/,http://b/", "ftp://x/", " http://a/"} {
		if err := s.ndayScopeCheck(taskID, "http://in-scope.example/"); err != nil {
			t.Fatalf("unexpected scope error: %v", err)
		}
		if _, err := s.runNdayPoc(context.Background(), poc.ID, taskID, target, time.Second); err == nil || !strings.Contains(err.Error(), "target") {
			t.Fatalf("target %q should be rejected: %v", target, err)
		}
	}
	// Explicit scope that excludes 127.0.0.1 → rejected + scope_violations recorded.
	as := s.assetStore()
	if _, err := as.RegisterTaskAssetScopes(taskID, []db.ScopeInput{{Kind: "domain", Value: "in-scope.example"}}); err != nil {
		t.Fatalf("register scope: %v", err)
	}
	_, err = s.runNdayPoc(context.Background(), poc.ID, taskID, "http://127.0.0.1:1/x", time.Second)
	if err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("out-of-scope target should be rejected: %v", err)
	}
	violations, verr := as.ListScopeViolations(taskID, 10)
	if verr != nil || len(violations) == 0 {
		t.Fatalf("expected scope violation recorded, got %+v err=%v", violations, verr)
	}
	// In-scope target passes scope guard and stops at the interpreter/nuclei check
	// (or executes if a runtime is installed).
	_, err = s.runNdayPoc(context.Background(), poc.ID, taskID, "http://in-scope.example/x", 2*time.Second)
	if err != nil && strings.Contains(err.Error(), "scope") {
		t.Fatalf("in-scope target rejected by scope guard: %v", err)
	}
	// Non-ready POC cannot run even in scope.
	if _, err := st.UpdatePoc(poc.ID, poc.Name, serverTestPoc, ndaylib.PocDisabled, ndaylib.StaticValidate(serverTestPoc)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.runNdayPoc(context.Background(), poc.ID, taskID, "http://in-scope.example/x", time.Second); err == nil || !strings.Contains(err.Error(), "禁用") {
		t.Fatalf("disabled poc should be rejected: %v", err)
	}
	// Runs endpoint returns history (at least the in-scope attempt if a runtime ran).
	rec = ndayDo(t, h, tok, "GET", "/api/nday/runs?poc_id="+strconv.FormatInt(poc.ID, 10), nil)
	if rec.Code != 200 {
		t.Fatalf("list runs: %d %s", rec.Code, rec.Body.String())
	}
}

func TestNdayToolsSeedAskRuleAndReadTools(t *testing.T) {
	s, m, st, root, _, _ := ndayTestEnv(t)
	if err := st.Sync(context.Background(), root, nil); err != nil {
		t.Fatal(err)
	}
	// Seed rows exist for the five tools and default-bind worker/planner/etc.
	names := []string{"nday_search", "nday_get_doc", "nday_list_pocs", "nday_get_poc", "nday_run_poc"}
	for _, key := range names {
		tool, err := m.pg.GetTool(key)
		if err != nil || tool == nil {
			t.Fatalf("tool %s not seeded: %v", key, err)
		}
		foundWorker := false
		for _, a := range tool.Agents {
			if a == "worker" {
				foundWorker = true
			}
		}
		if !foundWorker {
			t.Fatalf("tool %s not bound to worker: %v", key, tool.Agents)
		}
	}
	// Builtin ask rule v8 exists and matches nday_run_poc.
	var action, pattern string
	if err := m.pg.QueryRow(`SELECT action, pattern FROM intercept_rules WHERE name=$1`, "[内置] Nday POC 运行审批").Scan(&action, &pattern); err != nil {
		t.Fatalf("v8 ask rule missing: %v", err)
	}
	if action != "ask" || pattern != "^nday_run_poc$" {
		t.Fatalf("v8 rule action=%q pattern=%q", action, pattern)
	}
	ic := intercept.New(m.pg)
	if !ic.IsToolEnabled("nday_run_poc") {
		t.Fatal("nday_run_poc must be in intercept enabled tools")
	}
	if d, ok := ic.Match("nday_run_poc", []byte(`{}`)); !ok || d.Action != "ask" {
		t.Fatalf("nday_run_poc intercept decision = %+v ok=%v, want ask", d, ok)
	}

	// Read tools: nday_search returns fixture docs.
	tools := s.ndayHostTools()
	search := ndayToolByName(tools, "nday_search")
	if search == nil {
		t.Fatal("nday_search missing")
	}
	res, err := search.Call(context.Background(), json.RawMessage(`{"q":"Confluence"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "Confluence - Remote Code Execution") {
		t.Fatalf("nday_search result = %s err=%v", res.Flatten(), err)
	}
	// nday_run_poc requires task context (RunInfo TaskID).
	runTool := ndayToolByName(tools, "nday_run_poc")
	if runTool == nil {
		t.Fatal("nday_run_poc missing")
	}
	runRes, err := runTool.Call(context.Background(), json.RawMessage(`{"poc_id":1,"target":"http://127.0.0.1/"}`), nil)
	if err != nil || !runRes.IsError || !strings.Contains(runRes.Flatten(), "任务上下文") {
		t.Fatalf("nday_run_poc without task context = %s err=%v", runRes.Flatten(), err)
	}
}

func ndayToolByName(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	return nil
}
