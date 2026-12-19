package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/traffic"
	"github.com/chu0119/pojun/vault"
)

func intelTestEnv(t *testing.T) (*Server, *Manager, *traffic.Traffic) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	root := t.TempDir()
	tr, err := traffic.Open(root, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open traffic: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	m.traffic = tr
	m.trafficOn = true
	dir := t.TempDir()
	vs, err := vault.Open(dir, dir, m.pg)
	if err != nil {
		t.Fatal(err)
	}
	m.pg.SetCredentialSecretVault(&vaultCredentialAdapter{v: vs})
	s := &Server{m: m, vault: vs}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ('intel_scan_cursor','intel_scan_enabled')`)
	})
	return s, m, tr
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func insertIntelExchange(t *testing.T, tr *traffic.Traffic, id, url, respHead string, respBody []byte) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, id, time.Now().Unix(), hostOfURL(url), "GET", "/api", url, 200, "application/json", 0, len(respBody)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,'','',?,?)`, id, respHead, respBody); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPResponseBodyAndDecode(t *testing.T) {
	raw := "HTTP 200\nContent-Type: application/json\n\n{\"phone\":\"13812345678\"}"
	if got := httpResponseBody(raw); got != `{"phone":"13812345678"}` {
		t.Fatalf("body = %q", got)
	}
	if got := httpResponseBody("no separator"); got != "no separator" {
		t.Fatalf("fallback = %q", got)
	}
	plain := []byte(`{"apiKey":"sk_live_1234567890abcdef"}`)
	if got := string(decodeIntelBody("HTTP 200\nContent-Encoding: gzip\n", gzipBytes(t, plain))); got != string(plain) {
		t.Fatalf("gzip decode = %q", got)
	}
	var bb bytes.Buffer
	bw := brotli.NewWriter(&bb)
	_, _ = bw.Write(plain)
	_ = bw.Close()
	if got := string(decodeIntelBody("HTTP 200\ncontent-encoding: br\n", bb.Bytes())); got != string(plain) {
		t.Fatalf("br decode = %q", got)
	}
	if got := string(decodeIntelBody("HTTP 200\n", plain)); got != string(plain) {
		t.Fatalf("identity = %q", got)
	}
}

func TestIntelScanOnceTrafficGzipDedupeAndAttribution(t *testing.T) {
	s, m, tr := intelTestEnv(t)
	as := s.assetStore()
	stamp := time.Now().UnixNano()
	companyName := fmt.Sprintf("IntelScanCo-%d", stamp)
	cid, _, err := as.Companies().UpsertCompany(companyName, "")
	if err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("intelscan-%d.test", stamp)
	assetID, err := as.CreateManualAsset(db.ManualAssetInput{Type: "root_domain", Domain: host, CompanyID: &cid})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM asset_intel_items WHERE title LIKE $1 OR source_url LIKE $1`, "%"+fmt.Sprint(stamp)+"%")
		_, _ = m.pg.Exec(`DELETE FROM asset_credentials WHERE account LIKE $1`, "%"+fmt.Sprint(stamp)+"%")
		_, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		_, _ = m.pg.Exec(`DELETE FROM companies WHERE id=$1`, cid)
	})

	// 1) Attributed host, gzipped response body with API key + phone.
	body1 := fmt.Sprintf(`{"apiKey":"sk_live_%dabcdefghij","tel":"13812345678","note":"stamp-%d"}`, stamp, stamp)
	insertIntelExchange(t, tr, fmt.Sprintf("intel-t1-%d", stamp), "https://"+host+"/api?x="+fmt.Sprint(stamp),
		"HTTP 200\nContent-Type: application/json\nContent-Encoding: gzip\n", gzipBytes(t, []byte(body1)))
	// 2) Noise host without attribution must be skipped.
	noiseBody := []byte(fmt.Sprintf(`{"phone":"13912345679","note":"stamp-%d"}`, stamp))
	insertIntelExchange(t, tr, fmt.Sprintf("intel-t2-%d", stamp), "https://registry.npmjs.org/foo?stamp="+fmt.Sprint(stamp),
		"HTTP 200\nContent-Type: application/json\n", noiseBody)
	// 3) Global (unattributed non-noise) host with brotli-compressed body.
	body3 := fmt.Sprintf(`{"contact":"dev-%d@acme-lab.cn"}`, stamp)
	var bb bytes.Buffer
	bw := brotli.NewWriter(&bb)
	_, _ = bw.Write([]byte(body3))
	_ = bw.Close()
	insertIntelExchange(t, tr, fmt.Sprintf("intel-t3-%d", stamp), fmt.Sprintf("https://unattributed-%d.test/contact", stamp),
		"HTTP 200\nContent-Type: application/json\nContent-Encoding: br\n", bb.Bytes())

	if err := s.intelScanOnce(); err != nil {
		t.Fatalf("scan once: %v", err)
	}
	rows, err := as.ListAssetOpsRows("intel_items", db.AssetOpsFilter{Query: fmt.Sprintf("stamp-%d", stamp), Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	// Note: the "note" fields are not sensitive findings; query by source URL/attributes instead.
	rows, err = as.ListAssetOpsRows("intel_items", db.AssetOpsFilter{Query: fmt.Sprint(stamp), Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	// The "note":"stamp-..." context may produce extra matches only for findings; count real findings.
	var apiID, phoneID, emailID int64
	var phoneCompany, phoneAsset int64
	for _, r := range rows {
		switch r["intel_type"] {
		case "api_key":
			apiID, _ = r["id"].(int64)
			if got, _ := r["company_id"].(int64); got != cid {
				t.Fatalf("api_key company attribution = %d, want %d (row=%+v)", got, cid, r)
			}
			if got, _ := r["related_asset_id"].(int64); got != assetID {
				t.Fatalf("api_key asset attribution = %d, want %d", got, assetID)
			}
		case "phone":
			if phoneID == 0 {
				phoneID, _ = r["id"].(int64)
				phoneCompany, _ = r["company_id"].(int64)
				phoneAsset, _ = r["related_asset_id"].(int64)
			}
		case "email":
			emailID, _ = r["id"].(int64)
		}
	}
	if apiID == 0 {
		t.Fatalf("api_key finding missing (gzip decode/attribution): %+v", rows)
	}
	if phoneID == 0 || phoneCompany != cid || phoneAsset != assetID {
		t.Fatalf("phone finding attribution wrong: id=%d company=%d asset=%d rows=%+v", phoneID, phoneCompany, phoneAsset, rows)
	}
	// Noise host phone 13912345679 must not appear.
	for _, r := range rows {
		if strings.Contains(fmt.Sprint(r["value"]), "13912345679") {
			t.Fatalf("noise host was scanned: %+v", r)
		}
	}
	if emailID == 0 || emailID == apiID {
		t.Fatalf("brotli/global email finding missing: %+v", rows)
	}
	// Cursor advanced; second pass finds nothing new.
	if cur := s.intelScanCursor(); cur == 0 {
		t.Fatal("cursor not advanced")
	}
	if err := s.intelScanOnce(); err != nil {
		t.Fatalf("second scan: %v", err)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM asset_intel_items WHERE source_url LIKE $1`, "%intelscan-"+fmt.Sprint(stamp)+"%").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("second pass duplicated rows: count=%d", count)
	}
	// Rescan from zero is idempotent (dedup) and manual confirmed status survives.
	if err := as.UpdateAssetIntelItemStatus(phoneID, "confirmed"); err != nil {
		t.Fatal(err)
	}
	s.intelScanMu.Lock()
	_ = s.setIntelScanCursor(0)
	s.intelScanMu.Unlock()
	if err := s.intelScanOnce(); err != nil {
		t.Fatalf("rescan: %v", err)
	}
	var st string
	if err := m.pg.QueryRow(`SELECT status FROM asset_intel_items WHERE id=$1`, phoneID).Scan(&st); err != nil || st != "confirmed" {
		t.Fatalf("manual status overwritten: %q err=%v", st, err)
	}
	var total int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM asset_intel_items WHERE source_url LIKE $1`, "%intelscan-"+fmt.Sprint(stamp)+"%").Scan(&total); err != nil || total != 2 {
		t.Fatalf("rescan created duplicates: total=%d err=%v", total, err)
	}
}

func TestIntelScanToolOutputAndAPIHandlers(t *testing.T) {
	s, m, _ := intelTestEnv(t)
	as := s.assetStore()
	stamp := time.Now().UnixNano()
	task, err := m.CreateTaskWithOptions(fmt.Sprintf("intel-api-%d", stamp), "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM asset_intel_items WHERE task_id=$1`, taskID)
		_, _ = m.pg.Exec(`DELETE FROM asset_credentials WHERE first_task_id=$1`, taskID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	})

	// Tool output extraction requires task context.
	text := fmt.Sprintf(`export GITHUB_TOKEN=ghp_%s phone 13812345678 url=https://tool-%d.test/x`, strings.Repeat("A", 36), stamp)
	taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, Kind: agent.KindWorker})
	s.scanToolOutputIntel(context.Background(), "Bash", text) // taskless → ignored
	s.scanToolOutputIntel(taskCtx, "Bash", text)
	rows, err := as.ListAssetOpsRows("intel_items", db.AssetOpsFilter{TaskID: taskID, Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("want 2 tool_output findings, got %d: %+v", len(rows), rows)
	}
	var phoneID int64
	for _, r := range rows {
		if r["source"] != "tool_output" {
			t.Fatalf("source = %v", r["source"])
		}
		if r["intel_type"] == "phone" {
			phoneID, _ = r["id"].(int64)
		}
	}

	// List API: filters + counts + total.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/intel-items?task_id=%d&intel_type=phone", taskID), nil)
	s.listIntelItems(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Items  []map[string]any `json:"items"`
		Total  int              `json:"total"`
		Counts map[string]int   `json:"counts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Items) != 1 || listResp.Total != 1 || listResp.Counts["phone"] != 1 || listResp.Counts["api_key"] != 1 {
		t.Fatalf("unexpected list resp: %+v", listResp)
	}
	// Unknown type → empty result rather than falling to other.
	rec = httptest.NewRecorder()
	s.listIntelItems(rec, httptest.NewRequest(http.MethodGet, "/api/intel-items?intel_type=nonsense_type", nil))
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Items) != 0 {
		t.Fatalf("unknown type should be empty: %+v", listResp)
	}

	// Patch status.
	rec = wsPostJSON(t, s.patchIntelItem, fmt.Sprint(phoneID), http.MethodPatch, `{"status":"dismissed"}`)
	if rec.Code != 200 {
		t.Fatalf("patch status=%d body=%s", rec.Code, rec.Body.String())
	}
	var st string
	if err := m.pg.QueryRow(`SELECT status FROM asset_intel_items WHERE id=$1`, phoneID).Scan(&st); err != nil || st != "dismissed" {
		t.Fatalf("status not updated: %q err=%v", st, err)
	}
	// Patch invalid body/id.
	rec = wsPostJSON(t, s.patchIntelItem, "999999999", http.MethodPatch, `{"status":"confirmed"}`)
	if rec.Code != 400 {
		t.Fatalf("patch missing id status=%d", rec.Code)
	}

	// Scan state GET/PUT + rescan endpoint.
	rec = httptest.NewRecorder()
	s.getIntelScanState(rec, httptest.NewRequest(http.MethodGet, "/api/intel-scan/state", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("state get: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.putIntelScanState(rec, httptest.NewRequest(http.MethodPut, "/api/intel-scan/state", strings.NewReader(`{"enabled":false}`)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("state put false: %d %s", rec.Code, rec.Body.String())
	}
	if s.intelScanEnabled() {
		t.Fatal("scan should be disabled")
	}
	rec = httptest.NewRecorder()
	s.putIntelScanState(rec, httptest.NewRequest(http.MethodPut, "/api/intel-scan/state", strings.NewReader(`{}`)))
	if rec.Code != 400 {
		t.Fatalf("state put empty should be 400, got %d", rec.Code)
	}
	rec = wsPostJSON(t, s.putIntelScanState, "", http.MethodPut, `{"enabled":true}`)
	if rec.Code != 200 || !s.intelScanEnabled() {
		t.Fatalf("re-enable failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.rescanIntel(rec, httptest.NewRequest(http.MethodPost, "/api/intel-scan/rescan", strings.NewReader(`{}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("rescan status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func randomTestToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}
