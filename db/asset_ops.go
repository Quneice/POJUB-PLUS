package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// =====================================================================
// 资产运营数据（item 18）：访问路径 / 凭据 / 权限 / 据点 / 攻击时间线 / 情报
// 移植自 CTF-PENTEST 的 db/asset_access_paths.go、asset_credential*、
// asset_privileges.go、asset_footholds.go、asset_attack_steps.go、
// asset_intel_items.go、asset_ops_lists.go，适配 PostgreSQL。
// =====================================================================

func opsDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func opsNilIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func opsNullableID(id int64) any {
	if id > 0 {
		return id
	}
	return nil
}

func opsMarshalObject(v map[string]any) string {
	if v == nil {
		return "{}"
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func opsHashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// opsTimeParam parses common timestamp inputs; invalid/empty yields nil.
func opsTimeParam(raw string) any {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	layouts := []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02"}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return nil
}

func opsNormalizeCredentialStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "unknown", "suspected", "unverified":
		return "unknown"
	case "valid", "verified", "confirmed", "ok":
		return "valid"
	case "invalid", "failed", "failure":
		return "invalid"
	case "expired":
		return "expired"
	case "locked":
		return "locked"
	case "disabled", "revoked":
		return "disabled"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// ── 访问路径 ────────────────────────────────────────────────────────────────

// AssetAccessPathInput is one cross-boundary or lateral access path.
type AssetAccessPathInput struct {
	CompanyID             int64
	TaskID                int64
	ParentPathID          int64
	Name                  string
	PathType              string
	Direction             string
	EntryAssetID          int64
	EntryZoneID           int64
	TargetAssetID         int64
	TargetZoneID          int64
	SourceNetworkPosition string
	TargetNetworkPosition string
	Status                string
	Availability          string
	CredentialID          int64
	VulnerabilityID       int64
	PivotID               int64
	FirstUsedAt           string
	LastUsedAt            string
	Evidence              string
	Notes                 string
}

var accessPathTypes = map[string]bool{
	"vpn": true, "exposed_service": true, "web_shell": true, "reverse_shell": true,
	"tunnel": true, "proxy": true, "credential_reuse": true, "phishing": true,
	"supply_chain": true, "physical": true, "other": true,
}

var accessPathDirections = map[string]bool{
	"external_to_internal": true, "internal_to_internal": true,
	"internal_to_external": true, "other": true,
}

var accessPathStatuses = map[string]bool{
	"planned": true, "testing": true, "available": true, "in_use": true,
	"unstable": true, "failed": true, "expired": true, "closed": true,
}

var accessPathAvailabilities = map[string]bool{
	"available": true, "unavailable": true, "unknown": true,
}

// UpsertAssetAccessPath creates or updates one access path keyed by pivot id,
// or (task, name, path_type, direction) when no pivot is linked.
func (s *AssetStore) UpsertAssetAccessPath(in AssetAccessPathInput) (int64, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("asset store unavailable")
	}
	if in.TaskID <= 0 {
		return 0, fmt.Errorf("task id is required")
	}
	pathType := opsDefault(strings.TrimSpace(in.PathType), "other")
	if !accessPathTypes[pathType] {
		return 0, fmt.Errorf("非法 path_type %q", in.PathType)
	}
	direction := opsDefault(strings.TrimSpace(in.Direction), "external_to_internal")
	if !accessPathDirections[direction] {
		return 0, fmt.Errorf("非法 direction %q", in.Direction)
	}
	status := opsDefault(strings.TrimSpace(in.Status), "planned")
	if !accessPathStatuses[status] {
		return 0, fmt.Errorf("非法 status %q", in.Status)
	}
	availability := opsDefault(strings.TrimSpace(in.Availability), "unknown")
	if !accessPathAvailabilities[availability] {
		return 0, fmt.Errorf("非法 availability %q", in.Availability)
	}
	name := opsDefault(strings.TrimSpace(in.Name), "access path")
	evidence := opsDefault(strings.TrimSpace(in.Evidence), "{}")
	lastUsed := opsTimeParam(in.LastUsedAt)

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	var id int64
	if in.PivotID > 0 {
		err = tx.QueryRow(`SELECT id FROM asset_access_paths WHERE task_id=$1 AND pivot_id=$2 LIMIT 1`, in.TaskID, in.PivotID).Scan(&id)
	} else {
		err = tx.QueryRow(`SELECT id FROM asset_access_paths WHERE task_id=$1 AND name=$2 AND path_type=$3 AND direction=$4 LIMIT 1`,
			in.TaskID, name, pathType, direction).Scan(&id)
	}
	if err == nil {
		if _, err := tx.Exec(`
UPDATE asset_access_paths
SET status=$1,
    availability=$2,
    last_used_at=COALESCE($3::timestamptz, last_used_at),
    evidence=CASE WHEN $4 <> '{}' THEN $4 ELSE evidence END,
    notes=COALESCE(NULLIF($5,''), notes),
    updated_at=CURRENT_TIMESTAMP
WHERE id=$6`, status, availability, lastUsed, evidence, in.Notes, id); err != nil {
			return 0, err
		}
		return id, tx.Commit()
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	if err := tx.QueryRow(`
INSERT INTO asset_access_paths(company_id, task_id, parent_path_id, name, path_type,
    direction, entry_asset_id, entry_zone_id, target_asset_id, target_zone_id,
    source_network_position, target_network_position, status, availability,
    credential_id, vulnerability_id, pivot_id, first_used_at, last_used_at, evidence, notes)
VALUES ($1::bigint, $2, $3::bigint, $4, $5, $6, $7::bigint, $8, $9::bigint, $10,
    $11, $12, $13, $14, $15::bigint, $16::bigint, $17::bigint, $18::timestamptz, $19::timestamptz, $20, $21)
RETURNING id`,
		opsNullableID(in.CompanyID), in.TaskID, opsNullableID(in.ParentPathID), name, pathType, direction,
		opsNullableID(in.EntryAssetID), in.EntryZoneID, opsNullableID(in.TargetAssetID), in.TargetZoneID,
		opsDefault(strings.TrimSpace(in.SourceNetworkPosition), "unknown"),
		opsDefault(strings.TrimSpace(in.TargetNetworkPosition), "unknown"),
		status, availability, opsNullableID(in.CredentialID), opsNullableID(in.VulnerabilityID),
		opsNullableID(in.PivotID), opsTimeParam(in.FirstUsedAt), lastUsed, evidence, in.Notes,
	).Scan(&id); err != nil {
		return 0, fmt.Errorf("insert asset access path: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// UpdateAssetAccessPathStatus records a status/availability change on an access
// path and appends one status_changed event. taskID>0 enforces task ownership.
func (s *AssetStore) UpdateAssetAccessPathStatus(taskID, id int64, status, availability, reason, source string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("asset store unavailable")
	}
	if id <= 0 {
		return fmt.Errorf("access path id is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var rowTask int64
	var oldStatus, oldAvailability string
	if err := tx.QueryRow(`SELECT task_id, status, availability FROM asset_access_paths WHERE id=$1`, id).
		Scan(&rowTask, &oldStatus, &oldAvailability); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("访问路径 #%d 不存在", id)
		}
		return err
	}
	if taskID > 0 && rowTask != taskID {
		return fmt.Errorf("访问路径 #%d 不属于当前任务", id)
	}
	status = opsDefault(strings.TrimSpace(status), oldStatus)
	availability = opsDefault(strings.TrimSpace(availability), oldAvailability)
	if !accessPathStatuses[status] {
		return fmt.Errorf("非法 status %q", status)
	}
	if !accessPathAvailabilities[availability] {
		return fmt.Errorf("非法 availability %q", availability)
	}
	failureReason := ""
	if status == "failed" || status == "unstable" || availability == "unavailable" {
		failureReason = reason
	}
	if _, err := tx.Exec(`
UPDATE asset_access_paths
SET status=$1,
    availability=$2,
    failure_reason=$3,
    last_verified_at=CURRENT_TIMESTAMP,
    last_success_at=CASE WHEN $1 IN ('available','in_use') AND $2='available' THEN CURRENT_TIMESTAMP ELSE last_success_at END,
    last_failure_at=CASE WHEN $1 IN ('failed','unstable') OR $2='unavailable' THEN CURRENT_TIMESTAMP ELSE last_failure_at END,
    success_count=success_count + CASE WHEN $1 IN ('available','in_use') AND $2='available' THEN 1 ELSE 0 END,
    failure_count=failure_count + CASE WHEN $1 IN ('failed','unstable') OR $2='unavailable' THEN 1 ELSE 0 END,
    updated_at=CURRENT_TIMESTAMP
WHERE id=$4`, status, availability, failureReason, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO asset_access_path_events(access_path_id, task_id, event_type, old_value, new_value, reason, source)
SELECT $1, task_id, 'status_changed', $2, $3, $4, $5
FROM asset_access_paths WHERE id=$1`,
		id, opsMarshalObject(map[string]any{"status": oldStatus, "availability": oldAvailability}),
		opsMarshalObject(map[string]any{"status": status, "availability": availability}),
		reason, source,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// ── 权限 ────────────────────────────────────────────────────────────────────

// AssetPrivilegeInput is one obtained privilege on an asset or domain.
type AssetPrivilegeInput struct {
	CompanyID               int64
	TaskID                  int64
	CredentialID            int64
	AssetID                 int64
	TargetScope             string
	DomainName              string
	Account                 string
	PrivilegeLevel          string
	AccessMethod            string
	ObtainedViaFindingID    int64
	ObtainedViaAccessPathID int64
	Status                  string
	ObtainedAt              string
	LastVerifiedAt          string
	ExpiresAt               string
	Evidence                string
	Notes                   string
}

// UpsertAssetPrivilege creates or updates a privilege keyed by
// (task, asset, account, privilege_level).
func (s *AssetStore) UpsertAssetPrivilege(in AssetPrivilegeInput) (int64, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("asset store unavailable")
	}
	if in.TaskID <= 0 {
		return 0, fmt.Errorf("task id is required")
	}
	scope := opsDefault(strings.TrimSpace(in.TargetScope), "host")
	level := opsDefault(strings.TrimSpace(in.PrivilegeLevel), "user")
	status := opsDefault(strings.TrimSpace(in.Status), "active")
	evidence := opsDefault(strings.TrimSpace(in.Evidence), "{}")

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	var id int64
	err = tx.QueryRow(`
SELECT id FROM asset_privileges
WHERE task_id=$1 AND COALESCE(asset_id,0)=$2 AND COALESCE(account,'')=$3
  AND privilege_level=$4
LIMIT 1`, in.TaskID, in.AssetID, in.Account, level).Scan(&id)
	if err == nil {
		if _, err := tx.Exec(`
UPDATE asset_privileges
SET status=$1,
    last_verified_at=COALESCE($2::timestamptz, last_verified_at),
    evidence=CASE WHEN $3 <> '{}' THEN $3 ELSE evidence END,
    notes=COALESCE(NULLIF($4,''), notes),
    updated_at=CURRENT_TIMESTAMP
WHERE id=$5`, status, opsTimeParam(in.LastVerifiedAt), evidence, in.Notes, id); err != nil {
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		return id, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	if err := tx.QueryRow(`
INSERT INTO asset_privileges(company_id, task_id, credential_id, asset_id, target_scope,
    domain_name, account, privilege_level, access_method, obtained_via_finding_id,
    obtained_via_access_path_id, status, obtained_at, last_verified_at, expires_at, evidence, notes)
VALUES ($1::bigint, $2, $3::bigint, $4::bigint, $5, $6, $7, $8, $9, $10::bigint, $11::bigint, $12,
    COALESCE($13::timestamptz, CURRENT_TIMESTAMP), $14::timestamptz, $15::timestamptz, $16, $17)
RETURNING id`,
		opsNullableID(in.CompanyID), in.TaskID, opsNullableID(in.CredentialID), opsNullableID(in.AssetID),
		scope, in.DomainName, in.Account, level, in.AccessMethod,
		opsNullableID(in.ObtainedViaFindingID), opsNullableID(in.ObtainedViaAccessPathID),
		status, opsTimeParam(in.ObtainedAt), opsTimeParam(in.LastVerifiedAt), opsTimeParam(in.ExpiresAt),
		evidence, in.Notes,
	).Scan(&id); err != nil {
		return 0, fmt.Errorf("insert asset privilege: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// ── 据点 ────────────────────────────────────────────────────────────────────

// AssetFootholdInput is one persistence/session foothold.
type AssetFootholdInput struct {
	CompanyID     int64
	TaskID        int64
	PrivilegeID   int64
	AssetID       int64
	Mechanism     string
	Name          string
	Location      string
	PayloadRef    string
	PayloadSHA256 string
	Details       string
	Status        string
	InstalledAt   string
	LastCheckinAt string
	RemovedAt     string
	CleanupSteps  string
	Evidence      string
	Notes         string
}

// UpsertAssetFoothold creates or updates a foothold keyed by
// (task, asset, mechanism, name, location).
func (s *AssetStore) UpsertAssetFoothold(in AssetFootholdInput) (int64, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("asset store unavailable")
	}
	if in.TaskID <= 0 {
		return 0, fmt.Errorf("task id is required")
	}
	mechanism := opsDefault(strings.TrimSpace(in.Mechanism), "other")
	status := opsDefault(strings.TrimSpace(in.Status), "active")
	details := opsDefault(strings.TrimSpace(in.Details), "{}")
	evidence := opsDefault(strings.TrimSpace(in.Evidence), "{}")

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	var id int64
	err = tx.QueryRow(`
SELECT id FROM asset_footholds
WHERE task_id=$1 AND COALESCE(asset_id,0)=$2 AND mechanism=$3
  AND COALESCE(name,'')=$4 AND COALESCE(location,'')=$5
LIMIT 1`, in.TaskID, in.AssetID, mechanism, in.Name, in.Location).Scan(&id)
	if err == nil {
		if _, err := tx.Exec(`
UPDATE asset_footholds
SET status=$1,
    last_checkin_at=COALESCE($2::timestamptz, last_checkin_at),
    removed_at=COALESCE($3::timestamptz, removed_at),
    cleanup_steps=COALESCE(NULLIF($4,''), cleanup_steps),
    details=CASE WHEN $5 <> '{}' THEN $5 ELSE details END,
    updated_at=CURRENT_TIMESTAMP
WHERE id=$6`, status, opsTimeParam(in.LastCheckinAt), opsTimeParam(in.RemovedAt),
			in.CleanupSteps, details, id); err != nil {
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		return id, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	if err := tx.QueryRow(`
INSERT INTO asset_footholds(company_id, task_id, privilege_id, asset_id, mechanism,
    name, location, payload_ref, payload_sha256, details, status, installed_at,
    last_checkin_at, removed_at, cleanup_steps, evidence, notes)
VALUES ($1::bigint, $2, $3::bigint, $4::bigint, $5, $6, $7, $8, $9, $10, $11,
    $12::timestamptz, $13::timestamptz, $14::timestamptz, $15, $16, $17)
RETURNING id`,
		opsNullableID(in.CompanyID), in.TaskID, opsNullableID(in.PrivilegeID), opsNullableID(in.AssetID),
		mechanism, in.Name, in.Location, in.PayloadRef, in.PayloadSHA256, details, status,
		opsTimeParam(in.InstalledAt), opsTimeParam(in.LastCheckinAt), opsTimeParam(in.RemovedAt),
		in.CleanupSteps, evidence, in.Notes,
	).Scan(&id); err != nil {
		return 0, fmt.Errorf("insert asset foothold: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// ── 攻击步骤 ────────────────────────────────────────────────────────────────

// AssetAttackStepInput is one entry in the engagement attack timeline.
type AssetAttackStepInput struct {
	CompanyID     int64
	TaskID        int64
	StepNo        int
	StepType      string
	Title         string
	Description   string
	SourceAssetID int64
	TargetAssetID int64
	FindingID     int64
	AccessPathID  int64
	CredentialID  int64
	PrivilegeID   int64
	FootholdID    int64
	OccurredAt    string
	Evidence      string
}

var attackStepTypes = map[string]bool{
	"recon": true, "initial_access": true, "cross_domain": true, "lateral_move": true,
	"privilege_escalation": true, "persistence": true, "collection": true, "cleanup": true, "other": true,
}

// RecordAssetAttackStep appends one timeline step.
func (s *AssetStore) RecordAssetAttackStep(in AssetAttackStepInput) (int64, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("asset store unavailable")
	}
	if in.TaskID <= 0 {
		return 0, fmt.Errorf("task id is required")
	}
	stepType := opsDefault(strings.TrimSpace(in.StepType), "other")
	if !attackStepTypes[stepType] {
		return 0, fmt.Errorf("非法 step_type %q", in.StepType)
	}
	var id int64
	if err := s.db.QueryRow(`
INSERT INTO asset_attack_steps(company_id, task_id, step_no, step_type, title, description,
    source_asset_id, target_asset_id, finding_id, access_path_id, credential_id,
    privilege_id, foothold_id, occurred_at, evidence)
VALUES ($1::bigint, $2, $3, $4, $5, $6, $7::bigint, $8::bigint, $9::bigint, $10::bigint, $11::bigint,
    $12::bigint, $13::bigint, COALESCE($14::timestamptz, CURRENT_TIMESTAMP), $15)
RETURNING id`,
		opsNullableID(in.CompanyID), in.TaskID, in.StepNo, stepType, in.Title, in.Description,
		opsNullableID(in.SourceAssetID), opsNullableID(in.TargetAssetID),
		opsNullableID(in.FindingID), opsNullableID(in.AccessPathID),
		opsNullableID(in.CredentialID), opsNullableID(in.PrivilegeID),
		opsNullableID(in.FootholdID), opsTimeParam(in.OccurredAt),
		opsDefault(strings.TrimSpace(in.Evidence), "{}"),
	).Scan(&id); err != nil {
		return 0, fmt.Errorf("insert attack step: %w", err)
	}
	return id, nil
}

// ── 通用只读列表（工具 JSON 输出）────────────────────────────────────────────────

// AssetOpsFilter selects rows from one ops table. Only fields relevant to the
// requested kind are applied.
type AssetOpsFilter struct {
	CompanyID    int64
	TaskID       int64
	AssetID      int64
	AccessPathID int64
	Status       string
	IntelType    string
	Query        string
	Limit        int
	Offset       int
}

// ListAssetOpsRows returns ops-table rows as column maps. The kind→table mapping
// is fixed; caller strings never reach SQL text unchanged.
func (s *AssetStore) ListAssetOpsRows(kind string, f AssetOpsFilter) ([]map[string]any, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("asset store unavailable")
	}
	var table string
	where := []string{}
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	switch kind {
	case "access_paths":
		table = "asset_access_paths"
		if f.TaskID > 0 {
			add("task_id = $%d", f.TaskID)
		}
		if f.AssetID > 0 {
			args = append(args, f.AssetID)
			n := len(args)
			args = append(args, f.AssetID)
			where = append(where, fmt.Sprintf("(entry_asset_id = $%d OR target_asset_id = $%d)", n, len(args)))
		}
		if f.Status != "" {
			add("status = $%d", f.Status)
		}
	case "access_path_events":
		table = "asset_access_path_events"
		if f.AccessPathID > 0 {
			add("access_path_id = $%d", f.AccessPathID)
		}
		if f.TaskID > 0 {
			add("task_id = $%d", f.TaskID)
		}
	case "credentials":
		table = "asset_credentials"
		where = append(where, "deleted_at IS NULL")
		if f.CompanyID > 0 {
			add("company_id = $%d", f.CompanyID)
		}
		if f.AssetID > 0 {
			add("target_asset_id = $%d", f.AssetID)
		}
		if f.Status != "" {
			add("status = $%d", f.Status)
		}
	case "credential_usages":
		table = "asset_credential_usages"
		if f.TaskID > 0 {
			add("task_id = $%d", f.TaskID)
		}
		if f.AssetID > 0 {
			args = append(args, f.AssetID)
			n := len(args)
			args = append(args, f.AssetID)
			where = append(where, fmt.Sprintf("(asset_id = $%d OR service_asset_id = $%d)", n, len(args)))
		}
	case "privileges":
		table = "asset_privileges"
		if f.TaskID > 0 {
			add("task_id = $%d", f.TaskID)
		}
		if f.AssetID > 0 {
			add("asset_id = $%d", f.AssetID)
		}
		if f.Status != "" {
			add("status = $%d", f.Status)
		}
	case "footholds":
		table = "asset_footholds"
		if f.TaskID > 0 {
			add("task_id = $%d", f.TaskID)
		}
		if f.AssetID > 0 {
			add("asset_id = $%d", f.AssetID)
		}
		if f.Status != "" {
			add("status = $%d", f.Status)
		}
	case "attack_steps":
		table = "asset_attack_steps"
		if f.TaskID > 0 {
			add("task_id = $%d", f.TaskID)
		}
		if f.AssetID > 0 {
			args = append(args, f.AssetID)
			n := len(args)
			args = append(args, f.AssetID)
			where = append(where, fmt.Sprintf("(source_asset_id = $%d OR target_asset_id = $%d)", n, len(args)))
		}
	case "intel_items":
		table = "asset_intel_items"
		where, args = intelItemsWhere(f, true, args)
	default:
		return nil, fmt.Errorf("unsupported asset ops kind %q", kind)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	q := "SELECT * FROM " + table
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit, offset)
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for rows.Next() {
		raw := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(map[string]any, len(cols))
		for i, col := range cols {
			row[col] = normalizeDBValue(raw[i])
		}
		if kind == "credentials" {
			// 密钥只在 vault（或历史明文列，已迁移）；列表工具/API 永不回显。
			delete(row, "secret_value")
			if extra, ok := row["secret_extra"].(string); ok && extra != "" {
				safe, _, _ := sanitizeCredentialExtraForView(extra)
				row["secret_extra"] = safe
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func normalizeDBValue(v any) any {
	switch x := v.(type) {
	case []byte:
		return string(x)
	case time.Time:
		return x.UTC().Format(time.RFC3339)
	default:
		return v
	}
}

func intelItemsWhere(f AssetOpsFilter, includeType bool, args []any) ([]string, []any) {
	where := []string{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.CompanyID > 0 {
		add("company_id = $%d", f.CompanyID)
	}
	if f.TaskID > 0 {
		add("task_id = $%d", f.TaskID)
	}
	if f.AssetID > 0 {
		add("related_asset_id = $%d", f.AssetID)
	}
	if f.Status != "" {
		add("status = $%d", f.Status)
	}
	if includeType && strings.TrimSpace(f.IntelType) != "" {
		add("intel_type = $%d", strings.TrimSpace(f.IntelType))
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+q+"%")
		n := len(args)
		where = append(where, fmt.Sprintf("(title ILIKE $%d OR value ILIKE $%d OR source_url ILIKE $%d OR source ILIKE $%d OR attributes ILIKE $%d)", n, n, n, n, n))
	}
	return where, args
}
