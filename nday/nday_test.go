package nday

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenCreatesSchemaAndSearchableDocs(t *testing.T) {
	s := testStore(t)

	for _, table := range []string{"docs", "pocs", "poc_runs", "generations", "nday_meta"} {
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name=$1`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("missing table %q", table)
		}
	}

	var id int64
	if err := s.db.QueryRow(`INSERT INTO docs(source,title,body,rel_path)
VALUES('writeup','Confluence RCE','Atlassian Confluence remote code execution','x.md') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if id == 0 {
		t.Fatal("insert returned id 0")
	}
	res, err := s.Search(SearchQuery{Q: "confluence", Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if res.Total != 1 || len(res.Items) != 1 || res.Items[0].ID != id {
		t.Fatalf("search result = %+v", res)
	}
	// Accent: reopening an existing store (OpenWithDB path) preserves data.
	s2, err := OpenWithDB(s.db, filepath.Join(t.TempDir(), "pocs2"))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	res, err = s2.Search(SearchQuery{Q: "remote", Page: 1, PageSize: 10})
	if err != nil || res.Total != 1 {
		t.Fatalf("search after reopen: %+v err=%v", res, err)
	}
}

func TestOpenTrigramExtensionBestEffort(t *testing.T) {
	s := testStore(t)
	// Whether pg_trgm is installed or not, ILIKE search must work for 1-2 rune
	// terms (LIKE fallback) and 3+ rune terms (trigram index if available).
	if _, err := s.db.Exec(`INSERT INTO docs(source,title,body,rel_path)
VALUES('writeup','OA 注入漏洞','SQL注入 buffalo','t.md')`); err != nil {
		if strings.Contains(err.Error(), "duplicate") {
			return
		}
		t.Fatal(err)
	}
	for _, q := range []string{"注入", "OA", "buffalo"} {
		res, err := s.Search(SearchQuery{Q: q, Page: 1, PageSize: 10})
		if err != nil {
			t.Fatalf("search %q: %v", q, err)
		}
		if res.Total != 1 {
			t.Fatalf("search %q total = %d, want 1", q, res.Total)
		}
	}
}
