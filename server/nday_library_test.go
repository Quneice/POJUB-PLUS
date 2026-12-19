package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	ndaylib "github.com/chu0119/pojun/nday"
)

func ndayLibraryUpload(t *testing.T, h http.Handler, tok, dir string, files map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("dir", dir); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		fw, err := mw.CreateFormFile("files", name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/nday/library/upload", &buf)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNdayLibraryUploadEditDelete(t *testing.T) {
	_, _, st, root, h, tok := ndayTestEnv(t)
	rec := ndayDo(t, h, tok, "PUT", "/api/nday/settings", map[string]any{"root": root})
	if rec.Code != http.StatusOK {
		t.Fatalf("save settings: %d %s", rec.Code, rec.Body.String())
	}
	waitNdayBuild(t, h, tok, 2)

	// Upload a new markdown file into a nested vendor directory.
	dir := "Z100办公自动化OA/S3蓝凌OA"
	name := "ND999 蓝凌OA upload.md"
	rel := dir + "/" + name
	rec = ndayLibraryUpload(t, h, tok, dir, map[string]string{name: "# ND999 蓝凌OA\n\nuploaded-marker\n"})
	if rec.Code != http.StatusOK {
		t.Fatalf("upload code=%d body=%s", rec.Code, rec.Body.String())
	}
	var upResp struct {
		OK       bool     `json:"ok"`
		Uploaded []string `json:"uploaded"`
		Indexed  int      `json:"indexed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &upResp); err != nil {
		t.Fatal(err)
	}
	if !upResp.OK || len(upResp.Uploaded) != 1 || upResp.Uploaded[0] != rel || upResp.Indexed < 1 {
		t.Fatalf("upload response = %+v", upResp)
	}
	diskPath := filepath.Join(root, filepath.FromSlash(rel))
	onDisk, err := os.ReadFile(diskPath)
	if err != nil || !strings.Contains(string(onDisk), "uploaded-marker") {
		t.Fatalf("uploaded file on disk = %q err=%v", onDisk, err)
	}
	// Search immediately reflects the upload (no full rescan needed).
	rec = ndayDo(t, h, tok, "GET", "/api/nday/search?q=uploaded-marker", nil)
	var sr ndaylib.SearchResult
	if err := json.Unmarshal(rec.Body.Bytes(), &sr); err != nil || sr.Total != 1 {
		t.Fatalf("search uploaded total=%d err=%v body=%s", sr.Total, err, rec.Body.String())
	}
	docID := sr.Items[0].ID
	docURL := "/api/nday/docs/" + strconv.FormatInt(docID, 10)

	// Path traversal directories are rejected.
	for _, badDir := range []string{"../escape", "Z100办公自动化OA/../../escape"} {
		rec = ndayLibraryUpload(t, h, tok, badDir, map[string]string{"x.md": "body\n"})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad dir %q accepted: %d %s", badDir, rec.Code, rec.Body.String())
		}
	}
	// Symlinked directory inside the library cannot be used to escape the root.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err == nil {
		rec = ndayLibraryUpload(t, h, tok, "linkdir", map[string]string{"y.md": "body\n"})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("symlink dir upload accepted: %d %s", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(outside, "y.md")); err == nil {
			t.Fatal("upload escaped library root through symlink")
		}
	}

	// Edit the doc content; file and index update in place.
	rec = ndayDo(t, h, tok, "PUT", docURL+"/content", map[string]any{"body": "# ND999 蓝凌OA\n\nedited-marker\n"})
	if rec.Code != http.StatusOK {
		t.Fatalf("edit code=%d body=%s", rec.Code, rec.Body.String())
	}
	onDisk, err = os.ReadFile(diskPath)
	if err != nil || !strings.Contains(string(onDisk), "edited-marker") {
		t.Fatalf("file after edit = %q err=%v", onDisk, err)
	}
	rec = ndayDo(t, h, tok, "GET", docURL, nil)
	var doc ndaylib.Doc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.ID != docID || !strings.Contains(doc.Body, "edited-marker") {
		t.Fatalf("doc after edit id=%d body=%q err=%v", doc.ID, doc.Body, err)
	}
	// Empty content is rejected.
	rec = ndayDo(t, h, tok, "PUT", docURL+"/content", map[string]any{"body": "   "})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty edit accepted: %d %s", rec.Code, rec.Body.String())
	}

	// Delete removes the file and its index row.
	rec = ndayDo(t, h, tok, "DELETE", docURL, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete code=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(diskPath); !os.IsNotExist(err) {
		t.Fatalf("deleted file still exists: %v", err)
	}
	if rec = ndayDo(t, h, tok, "GET", docURL, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted doc still readable: %d %s", rec.Code, rec.Body.String())
	}
	rec = ndayDo(t, h, tok, "GET", "/api/nday/search?q=edited-marker", nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &sr); err != nil || sr.Total != 0 {
		t.Fatalf("deleted doc still searchable: total=%d err=%v", sr.Total, err)
	}
	if docs, _, err := st.Stats(); err != nil || docs != 2 {
		t.Fatalf("remaining docs=%d err=%v want 2", docs, err)
	}
}
