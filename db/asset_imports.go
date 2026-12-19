package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// =====================================================================
// 网络空间测绘导入批次与来源追踪（15c）
// =====================================================================

// ImportBatch is one row of asset_import_batches.
type ImportBatch struct {
	ID           int64  `json:"id"`
	BatchKey     string `json:"batch_key"`
	Name         string `json:"name"`
	SourceType   string `json:"source_type"`
	Engine       string `json:"engine,omitempty"`
	Query        string `json:"query,omitempty"`
	FileName     string `json:"file_name,omitempty"`
	TotalFetched int64  `json:"total_fetched"`
	Imported     int64  `json:"imported"`
	Updated      int64  `json:"updated"`
	Failed       int64  `json:"failed"`
	CreatedAt    string `json:"created_at"`
}

// CreateImportBatch registers a running import.
func (s *AssetStore) CreateImportBatch(b ImportBatch) (int64, error) {
	if b.BatchKey == "" || b.Name == "" {
		return 0, fmt.Errorf("batch_key and name are required")
	}
	var engineVal, queryVal, fileVal any
	if b.Engine != "" {
		engineVal = b.Engine
	}
	if b.Query != "" {
		queryVal = b.Query
	}
	if b.FileName != "" {
		fileVal = b.FileName
	}
	var id int64
	err := s.db.QueryRow(`
INSERT INTO asset_import_batches(batch_key, name, source_type, engine, query, file_name)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id`, b.BatchKey, b.Name, b.SourceType, engineVal, queryVal, fileVal).Scan(&id)
	return id, err
}

// GetImportBatch returns one batch (sql.ErrNoRows when missing).
func (s *AssetStore) GetImportBatch(batchKey string) (*ImportBatch, error) {
	b := &ImportBatch{}
	var engine, query, fileName sql.NullString
	err := s.db.QueryRow(`
SELECT id, batch_key, name, source_type, engine, query, file_name,
       total_fetched, imported, updated, failed, created_at::text
FROM asset_import_batches WHERE batch_key = $1`, batchKey).
		Scan(&b.ID, &b.BatchKey, &b.Name, &b.SourceType, &engine, &query, &fileName,
			&b.TotalFetched, &b.Imported, &b.Updated, &b.Failed, &b.CreatedAt)
	if err != nil {
		return nil, err
	}
	b.Engine, b.Query, b.FileName = engine.String, query.String, fileName.String
	return b, nil
}

// FinishImportBatch records the final counters of a batch.
func (s *AssetStore) FinishImportBatch(batchKey string, total, imported, updated, failed int64) error {
	_, err := s.db.Exec(`
UPDATE asset_import_batches SET total_fetched = $2, imported = $3, updated = $4, failed = $5
WHERE batch_key = $1`, batchKey, total, imported, updated, failed)
	return err
}

// AddImportBatchCounters accumulates counters across chunked commits.
func (s *AssetStore) AddImportBatchCounters(batchKey string, total, imported, updated, failed int64) error {
	_, err := s.db.Exec(`
UPDATE asset_import_batches SET
    total_fetched = total_fetched + $2,
    imported = imported + $3,
    updated = updated + $4,
    failed = failed + $5
WHERE batch_key = $1`, batchKey, total, imported, updated, failed)
	return err
}

// ListImportBatches returns recent import batches, newest first.
func (s *AssetStore) ListImportBatches(limit int) ([]*ImportBatch, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`
SELECT id, batch_key, name, source_type, engine, query, file_name,
       total_fetched, imported, updated, failed, created_at::text
FROM asset_import_batches ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ImportBatch{}
	for rows.Next() {
		b := &ImportBatch{}
		var engine, query, fileName sql.NullString
		if err := rows.Scan(&b.ID, &b.BatchKey, &b.Name, &b.SourceType, &engine, &query, &fileName,
			&b.TotalFetched, &b.Imported, &b.Updated, &b.Failed, &b.CreatedAt); err != nil {
			return nil, err
		}
		b.Engine, b.Query, b.FileName = engine.String, query.String, fileName.String
		out = append(out, b)
	}
	return out, rows.Err()
}

// RollbackImportBatch deletes the assets CREATED by a batch and still untouched
// since: the row must carry the batch as creator, not have been re-touched by a
// later batch (batch_id == created_by_batch), not be claimed by any task, and
// carry no human annotation. Rows failing any guard survive and count as skipped.
func (s *AssetStore) RollbackImportBatch(batchKey string) (deleted, skipped int64, err error) {
	if batchKey == "" {
		return 0, 0, fmt.Errorf("batch_key is required")
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM assets WHERE created_by_batch = $1`, batchKey).Scan(&skipped); err != nil {
		return 0, 0, err
	}
	res, err := s.db.Exec(`
DELETE FROM assets
WHERE created_by_batch = $1
  AND batch_id = created_by_batch
  AND cardinality(task_ids) = 0
  AND note = '' AND cardinality(tags) = 0 AND importance = '' AND asset_status = ''`, batchKey)
	if err != nil {
		return 0, 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	deleted = n
	skipped -= n
	return deleted, skipped, nil
}

// ExistingURLs reports which normalized URLs already exist as HTTP services
// (preview "already in library" markers).
func (s *AssetStore) ExistingURLs(urls []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(urls) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT url FROM assets WHERE type='service' AND service_type='http' AND url = ANY($1::text[])`, marshalStringArray(urls))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// ExistingDomains reports which domains already exist as root_domain/subdomain.
func (s *AssetStore) ExistingDomains(domains []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(domains) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT domain FROM assets WHERE type IN ('root_domain','subdomain') AND domain = ANY($1::text[])`, marshalStringArray(domains))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// ExistingIPs reports which IPs already exist as ip assets.
func (s *AssetStore) ExistingIPs(ips []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ips) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT ip FROM assets WHERE type='ip' AND ip = ANY($1::text[])`, marshalStringArray(ips))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// ExistingServiceKeys reports which (domain, ip, port, service_name) tuples
// already exist as non-HTTP service assets.
func (s *AssetStore) ExistingServiceKeys(keys [][4]string) (map[[4]string]bool, error) {
	out := map[[4]string]bool{}
	if len(keys) == 0 {
		return out, nil
	}
	const tuplesPerQuery = 200
	for start := 0; start < len(keys); start += tuplesPerQuery {
		end := start + tuplesPerQuery
		if end > len(keys) {
			end = len(keys)
		}
		var ph strings.Builder
		args := make([]any, 0, (end-start)*4)
		for i, k := range keys[start:end] {
			if i > 0 {
				ph.WriteByte(',')
			}
			n := len(args)
			fmt.Fprintf(&ph, "($%d,$%d,$%d,$%d)", n+1, n+2, n+3, n+4)
			args = append(args, k[2], k[3], k[0], k[1])
		}
		rows, err := s.db.Query(`
SELECT COALESCE(domain,''), COALESCE(ip,''), port, COALESCE(service_name,'')
FROM assets
WHERE type='service' AND service_type='other'
  AND (port, service_name, COALESCE(domain,''), COALESCE(ip,''))
  IN (VALUES `+ph.String()+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var d, ip, name string
			var p int
			if err := rows.Scan(&d, &ip, &p, &name); err != nil {
				rows.Close()
				return nil, err
			}
			out[[4]string{d, ip, fmt.Sprint(p), name}] = true
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

// AssetImportMeta carries provenance / enrichment columns applied after an
// imported asset's typed upsert.
type AssetImportMeta struct {
	BatchKey     string
	SourceType   string // engine|file
	SourceDetail map[string]any
	CompanyID    *int64
	OS           string
	Country      string
	City         string
	ASN          string
	Org          string
	Banner       string
	Extra        map[string]any
}

// ApplyImportMeta records provenance, batch ownership, explicit company and
// enrichment fields on a freshly upserted asset. Works inside the caller's tx
// (RunInSavepoint/RunInTx) so the whole record commits or rolls back together.
func (s *AssetStore) ApplyImportMeta(id int64, m AssetImportMeta) error {
	detail := "{}"
	if len(m.SourceDetail) > 0 {
		if b, err := json.Marshal(m.SourceDetail); err == nil {
			detail = string(b)
		}
	}
	extra := "{}"
	if len(m.Extra) > 0 {
		if b, err := json.Marshal(m.Extra); err == nil {
			extra = string(b)
		}
	}
	var companyID any
	if m.CompanyID != nil && *m.CompanyID > 0 {
		companyID = *m.CompanyID
	}
	q := `UPDATE assets SET
       source_type = CASE WHEN source_type = '' THEN $2 ELSE source_type END,
       source_detail = CASE WHEN source_detail = '{}'::jsonb THEN $3::jsonb ELSE source_detail || $3::jsonb END,
       batch_id = $4,
       created_by_batch = CASE WHEN created_by_batch = '' THEN $4 ELSE created_by_batch END,
       company_id = COALESCE($5::bigint, company_id),
       company_source = CASE WHEN $5::bigint IS NOT NULL THEN 'explicit' ELSE company_source END,
       os = COALESCE(NULLIF($6,''), os),
       country = COALESCE(NULLIF($7,''), country),
       city = COALESCE(NULLIF($8,''), city),
       asn = COALESCE(NULLIF($9,''), asn),
       org = COALESCE(NULLIF($10,''), org),
       banner = COALESCE(NULLIF($11,''), banner),
       extra = extra || $12::jsonb,
       last_seen = now()
WHERE id = $1`
	var err error
	if s.tx != nil {
		_, err = s.tx.Exec(q, id, m.SourceType, detail, m.BatchKey, companyID,
			m.OS, m.Country, m.City, m.ASN, m.Org, m.Banner, extra)
	} else {
		_, err = s.db.Exec(q, id, m.SourceType, detail, m.BatchKey, companyID,
			m.OS, m.Country, m.City, m.ASN, m.Org, m.Banner, extra)
	}
	return err
}
