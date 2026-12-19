package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// ── 情报类型与归一化（11：敏感信息中心）─────────────────────────────────────

// AssetIntelTypes lists the fixed intel categories shared by tools and DB.
var AssetIntelTypes = []string{
	"api_key", "cloud_key", "db_uri", "account", "phone", "email",
	"id_card", "bank_card", "user_record", "person", "company",
	"sensitive_data", "credential", "lead", "other",
}

var intelTypeAliases = map[string]string{
	"apikey": "api_key", "api-key": "api_key", "accesskey": "cloud_key",
	"cloudkey": "cloud_key", "oss_key": "cloud_key", "osskey": "cloud_key",
	"database": "db_uri", "db_uri": "db_uri", "dburl": "db_uri", "connection": "db_uri",
	"phone_number": "phone", "mobile": "phone", "telephone": "phone",
	"mail": "email", "idcard": "id_card", "id_number": "id_card",
	"bankcard": "bank_card", "company_info": "company", "organization": "company",
	"org": "company", "person_name": "person", "name": "person",
	"user_records": "user_record", "user_data": "user_record", "users": "user_record",
	"account_info": "account", "username": "account", "sensitive": "sensitive_data",
}

// NormalizeIntelType folds external spellings onto the fixed category list.
func NormalizeIntelType(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	t = strings.ReplaceAll(t, "-", "_")
	t = strings.ReplaceAll(t, " ", "_")
	if t == "" {
		return "other"
	}
	if v := intelTypeAliases[t]; v != "" {
		t = v
	}
	for _, known := range AssetIntelTypes {
		if t == known {
			return t
		}
	}
	if v := intelTypeAliases[strings.ReplaceAll(t, "_", "")]; v != "" {
		return v
	}
	return "other"
}

// ValidIntelType reports whether raw (before normalization) is a known type or
// alias; used by API filters to distinguish "unknown type" from "other".
func ValidIntelType(raw string) bool {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" {
		return false
	}
	if intelTypeAliases[t] != "" {
		return true
	}
	for _, known := range AssetIntelTypes {
		if t == known {
			return true
		}
	}
	return false
}

func normalizeIntelValue(typ, value string) string {
	v := strings.TrimSpace(value)
	v = strings.Trim(v, `"'`)
	switch typ {
	case "email":
		return strings.ToLower(v)
	case "phone", "bank_card":
		return strings.NewReplacer(" ", "", "-", "", "(", "", ")", "").Replace(v)
	case "id_card":
		return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(v))
	case "api_key", "cloud_key", "db_uri":
		return strings.TrimRight(v, ".,;:)]}")
	default:
		return v
	}
}

func maskIntelValue(v string) string {
	r := []rune(strings.TrimSpace(v))
	if len(r) <= 6 {
		return "***"
	}
	if len(r) <= 10 {
		return string(r[:2]) + "***"
	}
	return string(r[:4]) + "***" + string(r[len(r)-2:])
}

func intelTypeLabel(typ string) string {
	switch typ {
	case "api_key":
		return "API Key"
	case "cloud_key":
		return "云凭据"
	case "db_uri":
		return "数据库连接串"
	case "account":
		return "账号"
	case "phone":
		return "手机号"
	case "email":
		return "邮箱"
	case "id_card":
		return "身份证"
	case "bank_card":
		return "银行卡"
	case "user_record":
		return "用户数据"
	case "person":
		return "人员信息"
	case "company":
		return "公司名称"
	case "sensitive_data":
		return "敏感数据"
	case "credential":
		return "凭据"
	case "lead":
		return "线索"
	default:
		return "其他"
	}
}

// AssetIntelItemInput is one structured intelligence item.
type AssetIntelItemInput struct {
	CompanyID       int64
	TaskID          int64
	IntelType       string
	Title           string
	Value           string
	NormalizedValue string
	Attributes      string
	Source          string
	SourceURL       string
	Confidence      float64
	Sensitivity     string
	RelatedAssetID  int64
	Status          string
	CollectedAt     string
	Sources         string
}

// RecordAssetIntelItem stores one intel item (dedup by task/company+type+value).
func (s *AssetStore) RecordAssetIntelItem(in AssetIntelItemInput) (int64, error) {
	id, _, err := s.RecordAssetIntelItemWithCredential(in)
	return id, err
}

// RecordAssetIntelItemWithCredential also returns the credential center id when
// the intel item is intel_type=credential and was promoted into asset_credentials.
func (s *AssetStore) RecordAssetIntelItemWithCredential(in AssetIntelItemInput) (int64, int64, error) {
	if in.TaskID <= 0 && in.CompanyID <= 0 {
		return 0, 0, fmt.Errorf("company id or task id is required")
	}
	return s.recordIntelItem(in)
}

// RecordGlobalIntelItem stores an intel item not owned by any task/company
// (e.g. traffic scanner hits). Dedup key is (NULL company, NULL task, type,
// normalized value), independent of task-scoped rows.
func (s *AssetStore) RecordGlobalIntelItem(in AssetIntelItemInput) (int64, error) {
	id, _, err := s.RecordGlobalIntelItemWithCredential(in)
	return id, err
}

// RecordGlobalIntelItemWithCredential also promotes credential-typed items into
// asset_credentials (global scope).
func (s *AssetStore) RecordGlobalIntelItemWithCredential(in AssetIntelItemInput) (int64, int64, error) {
	in.TaskID = 0
	in.CompanyID = 0
	return s.recordIntelItem(in)
}

func (s *AssetStore) recordIntelItem(in AssetIntelItemInput) (int64, int64, error) {
	if s == nil || s.db == nil {
		return 0, 0, fmt.Errorf("asset store unavailable")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	id, _, err := recordAssetIntelItemTx(tx, in)
	if err != nil {
		return 0, 0, err
	}
	credID, err := promoteCredentialIntelTx(tx, s.secretVault(), in, id)
	if err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return id, credID, nil
}

func recordAssetIntelItemTx(tx *sql.Tx, in AssetIntelItemInput) (int64, bool, error) {
	intelType := NormalizeIntelType(in.IntelType)
	status := opsDefault(strings.TrimSpace(in.Status), "new")
	confidence := in.Confidence
	if confidence <= 0 {
		confidence = 1
	}
	norm := strings.TrimSpace(in.NormalizedValue)
	if norm == "" {
		norm = normalizeIntelValue(intelType, in.Value)
	}
	if norm == "" {
		norm = opsHashString(in.Title + "\x00" + in.Value)
	}
	// 凭据类情报：值在入库前即脱敏（明文只允许经 promote 进 vault 凭据中心），
	// 属性中的口令/Token 等敏感键同样剥离，避免情报列表/工具回显秘密。
	storeValue := in.Value
	storeAttrs := opsDefault(strings.TrimSpace(in.Attributes), "{}")
	if intelType == "credential" {
		storeValue = maskIntelValue(in.Value)
		attrs := parseAttributesMap(storeAttrs)
		stripSensitiveIntelAttributes(attrs)
		if b, err := json.Marshal(attrs); err == nil {
			storeAttrs = string(b)
		}
	}
	var id int64
	var err error
	switch {
	case in.TaskID > 0:
		err = tx.QueryRow(`
SELECT id FROM asset_intel_items
WHERE task_id=$1 AND intel_type=$2 AND normalized_value=$3
LIMIT 1`, in.TaskID, intelType, norm).Scan(&id)
	case in.CompanyID > 0:
		err = tx.QueryRow(`
SELECT id FROM asset_intel_items
WHERE company_id=$1 AND task_id IS NULL AND intel_type=$2 AND normalized_value=$3
LIMIT 1`, in.CompanyID, intelType, norm).Scan(&id)
	default:
		err = tx.QueryRow(`
SELECT id FROM asset_intel_items
WHERE company_id IS NULL AND task_id IS NULL AND intel_type=$1 AND normalized_value=$2
LIMIT 1`, intelType, norm).Scan(&id)
	}
	if err == nil {
		// 自动扫描/重复命中不得回退人工确认/忽略；confidence 只升不降。
		if _, err := tx.Exec(`
UPDATE asset_intel_items
SET status=CASE
      WHEN status IN ('confirmed','dismissed','verified','invalid','stale') THEN status
      ELSE $1 END,
    confidence=CASE WHEN $2 > confidence THEN $2 ELSE confidence END,
    sensitivity=$3,
    updated_at=CURRENT_TIMESTAMP
WHERE id=$4`, status, confidence, opsDefault(strings.TrimSpace(in.Sensitivity), "medium"), id); err != nil {
			return 0, false, err
		}
		return id, false, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, err
	}
	if err := tx.QueryRow(`
INSERT INTO asset_intel_items(company_id, task_id, intel_type, title, value,
    normalized_value, attributes, source, source_url, confidence, sensitivity,
    related_asset_id, status, collected_at, sources)
VALUES ($1::bigint, $2::bigint, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::bigint, $13, $14::timestamptz, $15)
RETURNING id`,
		opsNullableID(in.CompanyID), opsNullableID(in.TaskID), intelType, in.Title, storeValue,
		norm, storeAttrs, in.Source, in.SourceURL,
		confidence, opsDefault(strings.TrimSpace(in.Sensitivity), "medium"), opsNullableID(in.RelatedAssetID),
		status, opsTimeParam(in.CollectedAt), opsDefault(in.Sources, "[]"),
	).Scan(&id); err != nil {
		return 0, false, fmt.Errorf("insert asset intel item: %w", err)
	}
	return id, true, nil
}

var intelStatuses = map[string]bool{
	"new": true, "suspected": true, "confirmed": true, "dismissed": true,
	"verified": true, "invalid": true, "stale": true,
}

// UpdateAssetIntelItemStatus updates the human review status; automatic scans
// never overwrite confirmed/dismissed/verified/invalid/stale rows.
func (s *AssetStore) UpdateAssetIntelItemStatus(id int64, status string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("asset store unavailable")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if !intelStatuses[status] {
		return fmt.Errorf("invalid intel status %q", status)
	}
	res, err := s.db.Exec(`UPDATE asset_intel_items
SET status=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2`, status, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("intel item %d not found", id)
	}
	return nil
}

// IntelTypeCounts returns per-type counts under the filter, ignoring IntelType
// itself so UI chips can show counts across all types.
func (s *AssetStore) IntelTypeCounts(f AssetOpsFilter) (map[string]int, error) {
	out := map[string]int{}
	if s == nil || s.db == nil {
		return out, fmt.Errorf("asset store unavailable")
	}
	where, args := intelItemsWhere(f, false, nil)
	q := `SELECT intel_type, COUNT(*) FROM asset_intel_items`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " GROUP BY intel_type"
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var typ string
		var n int
		if err := rows.Scan(&typ, &n); err != nil {
			return out, err
		}
		out[typ] = n
	}
	return out, rows.Err()
}

// ResolveHost maps a traffic/tool host back to an asset (and its company) for
// automatic attribution. Matches domain/root_domain or URL prefix; returns 0,0
// when unknown (global intel).
func (s *AssetStore) ResolveHost(rawHost string) (companyID, assetID int64) {
	if s == nil || s.db == nil {
		return 0, 0
	}
	host := strings.ToLower(strings.TrimSpace(rawHost))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return 0, 0
	}
	err := s.db.QueryRow(`
SELECT COALESCE(company_id,0), id FROM assets
WHERE company_id IS NOT NULL AND (
  lower(COALESCE(domain,''))=$1 OR lower(COALESCE(root_domain,''))=$1 OR
  lower(COALESCE(url,''))='http://'||$1 OR lower(COALESCE(url,''))='https://'||$1 OR
  lower(COALESCE(url,'')) LIKE 'http://'||$1||'/%' OR lower(COALESCE(url,'')) LIKE 'https://'||$1||'/%' OR
  lower(COALESCE(url,'')) LIKE 'http://'||$1||':%' OR lower(COALESCE(url,'')) LIKE 'https://'||$1||':%'
)
ORDER BY CASE WHEN lower(COALESCE(domain,''))=$1 THEN 0 WHEN lower(COALESCE(root_domain,''))=$1 THEN 1 ELSE 2 END
LIMIT 1`, host).Scan(&companyID, &assetID)
	if err != nil {
		return 0, 0
	}
	return companyID, assetID
}

// CompanyIDForHost only returns the company dimension.
func (s *AssetStore) CompanyIDForHost(rawHost string) int64 {
	companyID, _ := s.ResolveHost(rawHost)
	return companyID
}

// HasIntelJob reports whether an external job id was already ingested.
func (s *AssetStore) HasIntelJob(jobID string) (bool, error) {
	if s == nil || s.db == nil {
		return false, fmt.Errorf("asset store unavailable")
	}
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM intel_ingested_jobs WHERE job_id=$1`, jobID).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// MarkIntelJob records an ingested job id (idempotent).
func (s *AssetStore) MarkIntelJob(jobID string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("asset store unavailable")
	}
	if strings.TrimSpace(jobID) == "" {
		return fmt.Errorf("job id is required")
	}
	_, err := s.db.Exec(`INSERT INTO intel_ingested_jobs(job_id) VALUES($1) ON CONFLICT (job_id) DO NOTHING`, jobID)
	return err
}

// ClearIntelJobsByPrefix removes ingested markers with the given prefix so a
// rescan re-processes previously scanned external jobs.
func (s *AssetStore) ClearIntelJobsByPrefix(prefix string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("asset store unavailable")
	}
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix)
	res, err := s.db.Exec(`DELETE FROM intel_ingested_jobs WHERE job_id LIKE $1 ESCAPE '\'`, escaped+"%")
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
