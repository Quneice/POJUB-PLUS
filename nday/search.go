package nday

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrDocNotFound is returned by GetDoc for an unknown id.
var ErrDocNotFound = errors.New("nday: doc not found")

// SearchQuery narrows the document search.
type SearchQuery struct {
	Q        string
	Category string
	Vendor   string
	Source   string
	CVE      string
	Tag      string
	Page     int
	PageSize int
}

// DocSummary is a compact search hit (no full body).
type DocSummary struct {
	ID                     int64  `json:"id"`
	Title                  string `json:"title"`
	CVE                    string `json:"cve,omitempty"`
	Vendor                 string `json:"vendor,omitempty"`
	Category               string `json:"category,omitempty"`
	Source                 string `json:"source"`
	Excerpt                string `json:"excerpt"`
	HasRelated             bool   `json:"has_related"`
	MTime                  int64  `json:"mtime"`
	PocCount               int    `json:"poc_count"`
	LatestGenerationStatus string `json:"latest_generation_status,omitempty"`
}

// SearchResult is one page of hits plus the exact total.
type SearchResult struct {
	Total int          `json:"total"`
	Items []DocSummary `json:"items"`
}

// Search splits the query on whitespace and ANDs every term across title,
// vendor, category, cve, tags and body using case-insensitive ILIKE. When the
// pg_trgm extension is available the GIN trigram indexes speed up patterns of
// three or more characters; shorter terms transparently fall back to a LIKE
// scan. User input is always passed as a bound parameter; LIKE wildcards in
// terms are escaped.
func (s *Store) Search(q SearchQuery) (SearchResult, error) {
	q.Q = sanitizeText(q.Q)
	q.Category = sanitizeText(q.Category)
	q.Vendor = sanitizeText(q.Vendor)
	q.Source = sanitizeText(q.Source)
	q.CVE = sanitizeText(q.CVE)
	q.Tag = sanitizeText(q.Tag)
	if q.Page <= 0 {
		q.Page = 1
	}
	if q.PageSize <= 0 {
		q.PageSize = 20
	}
	if q.PageSize > 100 {
		q.PageSize = 100
	}
	var where []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	for _, term := range searchTerms(q.Q) {
		p := arg("%" + likeEsc(term) + "%")
		where = append(where, fmt.Sprintf(
			`(d.title ILIKE %s ESCAPE '\' OR d.vendor ILIKE %s ESCAPE '\' OR d.category ILIKE %s ESCAPE '\' OR d.cve ILIKE %s ESCAPE '\' OR d.tags ILIKE %s ESCAPE '\' OR d.body ILIKE %s ESCAPE '\')`,
			p, p, p, p, p, p))
	}
	if v := strings.TrimSpace(q.Category); v != "" {
		where = append(where, "d.category = "+arg(v))
	}
	if v := strings.TrimSpace(q.Vendor); v != "" {
		where = append(where, "d.vendor = "+arg(v))
	}
	if v := strings.TrimSpace(q.Source); v != "" {
		where = append(where, "d.source = "+arg(v))
	}
	if v := strings.ToUpper(strings.TrimSpace(q.CVE)); v != "" {
		where = append(where, "upper(d.cve) = "+arg(v))
	}
	if v := strings.ToLower(strings.TrimSpace(q.Tag)); v != "" {
		where = append(where, `(',' || lower(d.tags) || ',') LIKE `+arg("%,"+likeEsc(v)+",%")+` ESCAPE '\'`)
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM docs d`+whereSQL, args...).Scan(&total); err != nil {
		return SearchResult{}, fmt.Errorf("nday: count search: %w", err)
	}
	out := SearchResult{Total: total, Items: []DocSummary{}}
	if total == 0 {
		return out, nil
	}
	limitP := fmt.Sprintf("$%d", len(args)+1)
	offsetP := fmt.Sprintf("$%d", len(args)+2)
	pageArgs := append(append([]any{}, args...), q.PageSize, (q.Page-1)*q.PageSize)
	rows, err := s.db.Query(`SELECT d.id,d.title,d.cve,d.vendor,d.category,d.source,d.excerpt,d.related_files,d.mtime,
(SELECT count(*) FROM pocs p WHERE p.doc_id=d.id),
COALESCE((SELECT status FROM generations g WHERE g.doc_id=d.id ORDER BY g.id DESC LIMIT 1),'')
FROM docs d`+whereSQL+` ORDER BY d.mtime DESC, d.id DESC LIMIT `+limitP+` OFFSET `+offsetP, pageArgs...)
	if err != nil {
		return SearchResult{}, fmt.Errorf("nday: search: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var item DocSummary
		var related string
		if err := rows.Scan(&item.ID, &item.Title, &item.CVE, &item.Vendor, &item.Category,
			&item.Source, &item.Excerpt, &related, &item.MTime, &item.PocCount, &item.LatestGenerationStatus); err != nil {
			return SearchResult{}, err
		}
		item.HasRelated = related != "" && related != "[]"
		out.Items = append(out.Items, item)
	}
	return out, rows.Err()
}

// Stats returns doc and POC counts for the status API.
func (s *Store) Stats() (docs, pocs int, err error) {
	err = s.db.QueryRow(`SELECT (SELECT count(*) FROM docs), (SELECT count(*) FROM pocs)`).Scan(&docs, &pocs)
	return
}

// CountPocRuns returns the number of recorded POC executions (tests/status).
func (s *Store) CountPocRuns() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM poc_runs`).Scan(&n)
	return n, err
}

// GetDoc returns the full indexed document (raw Markdown/YAML body included).
func (s *Store) GetDoc(id int64) (*Doc, error) {
	var d Doc
	var related string
	err := s.db.QueryRow(`SELECT id,source,category,category_code,vendor,vendor_code,title,cve,tags,
rel_path,body,excerpt,related_files,size,mtime FROM docs WHERE id=$1`, id).Scan(
		&d.ID, &d.Source, &d.Category, &d.CategoryCode, &d.Vendor, &d.VendorCode, &d.Title, &d.CVE,
		&d.Tags, &d.RelPath, &d.Body, &d.Excerpt, &related, &d.Size, &d.MTime)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDocNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("nday: get doc: %w", err)
	}
	if related != "" {
		_ = json.Unmarshal([]byte(related), &d.RelatedFiles)
	}
	if d.RelatedFiles == nil {
		d.RelatedFiles = []string{}
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM pocs WHERE doc_id=$1`, id).Scan(&d.PocCount); err != nil {
		return nil, fmt.Errorf("nday: count doc pocs: %w", err)
	}
	var genID int64
	genErr := s.db.QueryRow(`SELECT id FROM generations WHERE doc_id=$1 ORDER BY id DESC LIMIT 1`, id).Scan(&genID)
	switch {
	case genErr == nil:
		if g, err := s.GetGeneration(genID); err == nil {
			d.LatestGeneration = g
		}
	case errors.Is(genErr, sql.ErrNoRows):
	default:
		return nil, fmt.Errorf("nday: latest generation: %w", genErr)
	}
	return &d, nil
}

// searchTerms splits a query on whitespace and strips double quotes so they
// never leak into LIKE patterns as literal quote noise.
func searchTerms(q string) []string {
	fields := strings.Fields(q)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.ReplaceAll(f, `"`, "")
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func likeEsc(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}
