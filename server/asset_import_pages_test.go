package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/chu0119/pojun/assetimport"
)

func TestFetchEngineAllPagesPaginatesToTotal(t *testing.T) {
	// 1000 records across 10 pages of 100: previously each request only ever
	// fetched one small page; fetch_all must walk every page with no fixed cap.
	const total = 1000
	calls := 0
	search := func(_ context.Context, page, size int) (assetimport.SearchResult, error) {
		calls++
		if size != 100 {
			t.Fatalf("size=%d want 100", size)
		}
		start := (page - 1) * size
		recs := make([]assetimport.EngineRecord, 0, size)
		for i := start; i < start+size && i < total; i++ {
			recs = append(recs, assetimport.EngineRecord{IP: "203.0.113.1", Port: 80})
		}
		return assetimport.SearchResult{Total: total, Records: recs}, nil
	}
	recs, gotTotal, truncated, err := fetchEngineAllPages(context.Background(), 100, 0, search)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(recs) != total || gotTotal != total || truncated {
		t.Fatalf("recs=%d total=%d truncated=%v want %d/%d/false", len(recs), gotTotal, truncated, total, total)
	}
	if calls != 10 {
		t.Fatalf("calls=%d want 10", calls)
	}
}

func TestFetchEngineAllPagesCapSetsTruncated(t *testing.T) {
	old := assetImportPreviewCap
	assetImportPreviewCap = 250
	defer func() { assetImportPreviewCap = old }()

	search := func(_ context.Context, page, size int) (assetimport.SearchResult, error) {
		start := (page - 1) * size
		recs := make([]assetimport.EngineRecord, 0, size)
		for i := start; i < start+size && i < 1000; i++ {
			recs = append(recs, assetimport.EngineRecord{IP: "203.0.113.1", Port: 80})
		}
		return assetimport.SearchResult{Total: 1000, Records: recs}, nil
	}
	recs, total, truncated, err := fetchEngineAllPages(context.Background(), 100, 0, search)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(recs) != 250 || total != 1000 || !truncated {
		t.Fatalf("recs=%d total=%d truncated=%v want 250/1000/true", len(recs), total, truncated)
	}
}

func TestFetchEngineAllPagesUnknownTotalStopsOnShortPage(t *testing.T) {
	calls := 0
	search := func(_ context.Context, page, size int) (assetimport.SearchResult, error) {
		calls++
		n := size
		if page == 2 {
			n = 7
		}
		recs := make([]assetimport.EngineRecord, n)
		return assetimport.SearchResult{Total: 0, Records: recs}, nil
	}
	recs, _, truncated, err := fetchEngineAllPages(context.Background(), 100, 0, search)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(recs) != 107 || calls != 2 || truncated {
		t.Fatalf("recs=%d calls=%d truncated=%v want 107/2/false", len(recs), calls, truncated)
	}
}

func TestFetchEngineAllPagesMidErrorReportsProgress(t *testing.T) {
	search := func(_ context.Context, page, size int) (assetimport.SearchResult, error) {
		if page >= 2 {
			return assetimport.SearchResult{}, errors.New("rate limited")
		}
		recs := make([]assetimport.EngineRecord, size)
		return assetimport.SearchResult{Total: 300, Records: recs}, nil
	}
	recs, total, _, err := fetchEngineAllPages(context.Background(), 100, 0, search)
	if err == nil || !strings.Contains(err.Error(), "第 2 页") || !strings.Contains(err.Error(), "100") {
		t.Fatalf("expected page-2 error with progress, got %v", err)
	}
	if len(recs) != 100 || total != 300 {
		t.Fatalf("partial recs=%d total=%d want 100/300", len(recs), total)
	}
}
