package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/chu0119/pojun/credentialsec"
)

// 12：凭据中心（移植自 CTF-PENTEST db/credential_center.go，适配 PostgreSQL +
// vault）。secret_value 与 secret_extra 的敏感键加密存 vault，视图/列表只返回
// 掩码与 has_* 标志；取明文必须显式 Reveal（写审计）。

// ErrCredentialNotFound marks a missing or soft-deleted credential.
var ErrCredentialNotFound = errors.New("凭据不存在")

// CredentialValidationError is a user-facing validation failure.
type CredentialValidationError struct{ Message string }

func (e *CredentialValidationError) Error() string { return e.Message }

// CredentialCooldownTargetError is returned when a credential/target pair is
// currently protected by a lockout/captcha/replay cooldown window.
type CredentialCooldownTargetError struct {
	TargetID int64  `json:"target_id"`
	Status   string `json:"status"`
	Until    string `json:"cooldown_until"`
	Message  string `json:"message"`
}

func (e *CredentialCooldownTargetError) Error() string { return e.Message }

var credentialStatuses = map[string]bool{
	"unknown": true, "valid": true, "invalid": true, "expired": true, "locked": true, "disabled": true,
}

var credentialTargetStatuses = map[string]bool{
	"candidate": true, "unknown": true, "valid": true, "invalid": true, "locked": true,
	"captcha": true, "mfa_required": true, "expired": true, "blocked": true,
}

var credentialUsageResults = map[string]bool{
	"success": true, "failure": true, "unknown": true, "locked": true, "captcha": true,
	"mfa_required": true, "expired": true, "blocked": true,
}

const credentialTimeLayout = "2006-01-02 15:04:05"

func credentialNow() time.Time { return time.Now().UTC() }

func formatCredentialTime(t time.Time) string { return t.UTC().Format(credentialTimeLayout) }

func parseCredentialTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		credentialTimeLayout, time.RFC3339Nano, time.RFC3339,
		"2006-01-02T15:04:05", "2006-01-02 15:04:05.999999", "2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func normalizeCredentialTimeString(raw string) string {
	if t, ok := parseCredentialTime(raw); ok {
		return formatCredentialTime(t)
	}
	return ""
}

func normalizeCredentialStatus(raw string) string { return opsNormalizeCredentialStatus(raw) }

// IsValidCredentialStatus reports whether status can be set explicitly.
func IsValidCredentialStatus(raw string) bool {
	return credentialStatuses[normalizeCredentialStatus(raw)]
}

func normalizeCredentialType(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "password"
	}
	return s
}

// CredentialExpiryState classifies an expiry timestamp relative to now.
func CredentialExpiryState(expiresAt string, now time.Time) string {
	t, ok := parseCredentialTime(expiresAt)
	if !ok {
		return "none"
	}
	if !t.After(now) {
		return "expired"
	}
	if t.Sub(now) <= 7*24*time.Hour {
		return "expiring"
	}
	return "valid"
}

func normalizeSecretExtra(raw string) (string, map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}", map[string]any{}, nil
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "", nil, &CredentialValidationError{Message: "secret_extra 必须是 JSON 对象"}
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return "", nil, &CredentialValidationError{Message: "secret_extra 序列化失败"}
	}
	return string(b), obj, nil
}

func secretExtraString(obj map[string]any, key string) string {
	if obj == nil {
		return ""
	}
	if v, ok := obj[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// CredentialView is one credential-center list/detail row. SecretValue is
// intentionally never populated by list/detail queries (secrets live in vault);
// SecretHint carries the masked display form and SecretSet reports whether a
// secret is stored.
type CredentialView struct {
	ID                int64           `json:"id"`
	CompanyID         int64           `json:"company_id"`
	CompanyName       string          `json:"company_name,omitempty"`
	FirstTaskID       int64           `json:"first_task_id"`
	CredentialType    string          `json:"credential_type"`
	Account           string          `json:"account"`
	Domain            string          `json:"domain"`
	SecretValue       string          `json:"secret_value,omitempty"`
	SecretHint        string          `json:"secret_hint"`
	SecretSet         bool            `json:"secret_set"`
	VaultBacked       bool            `json:"vault_backed"`
	SecretFingerprint string          `json:"secret_fingerprint,omitempty"`
	SecretExtra       json.RawMessage `json:"secret_extra"`
	StorageMode       string          `json:"storage_mode"`
	VaultCredentialID int64           `json:"vault_credential_id,omitempty"`
	TargetAssetID     int64           `json:"target_asset_id"`
	Source            string          `json:"source"`
	SourceAssetID     int64           `json:"source_asset_id"`
	Status            string          `json:"status"`
	ExpiresAt         string          `json:"expires_at,omitempty"`
	ExpiryState       string          `json:"expiry_state"`
	ExpiresInSeconds  *int64          `json:"expires_in_seconds,omitempty"`
	LastRotatedAt     string          `json:"last_rotated_at,omitempty"`
	LockoutThreshold  int             `json:"lockout_threshold"`
	CooldownSeconds   int             `json:"cooldown_seconds"`
	MFARequired       bool            `json:"mfa_required"`
	CaptchaRequired   bool            `json:"captcha_required"`
	TotpConfigured    bool            `json:"totp_configured"`
	RefreshConfigured bool            `json:"refresh_configured"`
	FirstSeenAt       string          `json:"first_seen_at,omitempty"`
	LastSeenAt        string          `json:"last_seen_at,omitempty"`
	LastVerifiedAt    string          `json:"last_verified_at,omitempty"`
	Notes             string          `json:"notes,omitempty"`
	CreatedAt         string          `json:"created_at,omitempty"`
	UpdatedAt         string          `json:"updated_at,omitempty"`
	UsageCount        int             `json:"usage_count"`
	SuccessCount      int             `json:"success_count"`
	FailureCount      int             `json:"failure_count"`
	LastUsedAt        string          `json:"last_used_at,omitempty"`
	TargetCount       int             `json:"target_count"`
	ValidTargetCount  int             `json:"valid_target_count"`
}

// CredentialTarget is one credential→asset/service applicability entry.
type CredentialTarget struct {
	ID                       int64  `json:"id"`
	CredentialID             int64  `json:"credential_id"`
	AssetID                  int64  `json:"asset_id"`
	ServiceAssetID           int64  `json:"service_asset_id"`
	TargetLabel              string `json:"target_label"`
	TargetDomain             string `json:"target_domain"`
	AssetLabel               string `json:"asset_label,omitempty"`
	AssetDomain              string `json:"asset_domain,omitempty"`
	ServiceLabel             string `json:"service_label,omitempty"`
	ServiceType              string `json:"service_type"`
	Status                   string `json:"status"`
	Source                   string `json:"source"`
	Method                   string `json:"method"`
	Attempts                 int    `json:"attempts"`
	FailureCount             int    `json:"failure_count"`
	LastResult               string `json:"last_result,omitempty"`
	LastAttemptAt            string `json:"last_attempt_at,omitempty"`
	LastSuccessAt            string `json:"last_success_at,omitempty"`
	VerifiedAt               string `json:"verified_at,omitempty"`
	CooldownUntil            string `json:"cooldown_until,omitempty"`
	InCooldown               bool   `json:"in_cooldown"`
	CooldownRemainingSeconds int64  `json:"cooldown_remaining_seconds,omitempty"`
	ExpiresAt                string `json:"expires_at,omitempty"`
	MFARequired              bool   `json:"mfa_required"`
	CaptchaRequired          bool   `json:"captcha_required"`
	LockoutThreshold         int    `json:"lockout_threshold"`
	CooldownSeconds          int    `json:"cooldown_seconds"`
	Notes                    string `json:"notes,omitempty"`
	CreatedAt                string `json:"created_at,omitempty"`
	UpdatedAt                string `json:"updated_at,omitempty"`
}

// CredentialUsage is one recorded usage/verification attempt.
type CredentialUsage struct {
	ID             int64  `json:"id"`
	CompanyID      int64  `json:"company_id"`
	TaskID         int64  `json:"task_id"`
	CredentialID   int64  `json:"credential_id"`
	AssetID        int64  `json:"asset_id"`
	ServiceAssetID int64  `json:"service_asset_id"`
	AssetLabel     string `json:"asset_label,omitempty"`
	AssetDomain    string `json:"asset_domain,omitempty"`
	ServiceLabel   string `json:"service_label,omitempty"`
	UseMethod      string `json:"use_method"`
	Result         string `json:"result"`
	UsedAt         string `json:"used_at,omitempty"`
	Notes          string `json:"notes,omitempty"`
}

// CredentialReusePeer is another credential sharing the same secret fingerprint.
type CredentialReusePeer struct {
	ID             int64  `json:"id"`
	Account        string `json:"account"`
	Domain         string `json:"domain"`
	CredentialType string `json:"credential_type"`
	Status         string `json:"status"`
}

// CredentialDetail is the full credential-center detail view.
type CredentialDetail struct {
	Credential CredentialView        `json:"credential"`
	Targets    []CredentialTarget    `json:"targets"`
	Usages     []CredentialUsage     `json:"usages"`
	ReusePeers []CredentialReusePeer `json:"reuse_peers"`
}

// CredentialFilter scopes credential-center list/stats queries.
type CredentialFilter struct {
	CompanyID      int64
	TaskID         int64
	AssetID        int64
	CredentialType string
	Status         string
	ExpiryState    string
	Query          string
	Limit          int
	Offset         int
}

// CredentialCenterStats are the overview counters for the credential center.
type CredentialCenterStats struct {
	Total             int `json:"total"`
	Valid             int `json:"valid"`
	Invalid           int `json:"invalid"`
	Unknown           int `json:"unknown"`
	Expired           int `json:"expired"`
	ExpiringSoon      int `json:"expiring_soon"`
	WithMFA           int `json:"with_mfa"`
	WithCaptcha       int `json:"with_captcha"`
	ReuseGroups       int `json:"reuse_groups"`
	TargetsTotal      int `json:"targets_total"`
	TargetsValid      int `json:"targets_valid"`
	TargetsRestricted int `json:"targets_restricted"`
}

// CredentialListResult is returned by GET /api/credentials.
type CredentialListResult struct {
	Items []CredentialView      `json:"items"`
	Total int                   `json:"total"`
	Stats CredentialCenterStats `json:"stats"`
}

// CredentialReuseRow is one row of the reuse matrix.
type CredentialReuseRow struct {
	Credential CredentialView     `json:"credential"`
	Targets    []CredentialTarget `json:"targets"`
	HasReuse   bool               `json:"has_reuse"`
}

// CredentialTargetInput creates or updates a credential applicability target.
type CredentialTargetInput struct {
	AssetID          int64
	ServiceAssetID   int64
	TargetLabel      string
	TargetDomain     string
	ServiceType      string
	Status           string
	Source           string
	Method           string
	Notes            string
	ExpiresAt        string
	MFARequired      bool
	CaptchaRequired  bool
	LockoutThreshold int
	CooldownSeconds  int
}

// CredentialTargetUpdate is a partial update for a single target row.
type CredentialTargetUpdate struct {
	Status           *string
	Notes            *string
	CooldownUntil    *string
	ClearCooldown    bool
	MFARequired      *bool
	CaptchaRequired  *bool
	LockoutThreshold *int
	CooldownSeconds  *int
}

// CredentialUpdate is a partial update for a credential row.
type CredentialUpdate struct {
	CompanyID        *int64
	FirstTaskID      *int64
	TargetAssetID    *int64
	CredentialType   *string
	Account          *string
	Domain           *string
	SecretValue      *string
	SecretExtra      *string
	Source           *string
	Status           *string
	ExpiresAt        *string
	LockoutThreshold *int
	CooldownSeconds  *int
	MFARequired      *bool
	CaptchaRequired  *bool
	Notes            *string
}

// CredentialUsageResult summarizes how a usage record changed target/credential state.
type CredentialUsageResult struct {
	UsageID          int64  `json:"usage_id"`
	TargetID         int64  `json:"target_id"`
	TargetStatus     string `json:"target_status"`
	CredentialStatus string `json:"credential_status"`
	Attempts         int    `json:"attempts"`
	FailureCount     int    `json:"failure_count"`
	CooldownUntil    string `json:"cooldown_until,omitempty"`
	LastResult       string `json:"last_result"`
}

// CredentialDiscoveryResult is returned by the auto-discovery endpoint.
type CredentialDiscoveryResult struct {
	Added   int                `json:"added"`
	Targets []CredentialTarget `json:"targets"`
}

const credentialTS = `COALESCE(to_char(%s AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),'')`

const credentialViewCols = `
c.id, COALESCE(c.company_id,0), COALESCE(co.name,''), COALESCE(c.first_task_id,0),
COALESCE(c.credential_type,''), COALESCE(c.account,''), COALESCE(c.domain,''),
CASE WHEN COALESCE(c.secret_hint,'') <> '' THEN c.secret_hint
     WHEN COALESCE(c.secret_value,'') <> '' THEN '****'
     ELSE '' END,
COALESCE(c.secret_fingerprint,''), COALESCE(c.secret_extra,'{}'),
COALESCE(c.storage_mode,'plaintext'), COALESCE(c.vault_credential_id,0),
COALESCE(c.target_asset_id,0), COALESCE(c.source,''),
COALESCE(c.source_asset_id,0), COALESCE(c.status,''),
COALESCE(to_char(c.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(c.last_rotated_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(c.lockout_threshold,0),
COALESCE(c.cooldown_seconds,0), COALESCE(c.mfa_required,false), COALESCE(c.captcha_required,false),
COALESCE(to_char(c.first_seen_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(c.last_seen_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(c.last_verified_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(c.notes,''),
COALESCE(to_char(c.created_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(c.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
(SELECT COUNT(*) FROM asset_credential_usages u WHERE u.credential_id=c.id),
(SELECT COUNT(*) FROM asset_credential_usages u WHERE u.credential_id=c.id AND u.result='success'),
(SELECT COUNT(*) FROM asset_credential_usages u WHERE u.credential_id=c.id AND u.result NOT IN ('success','unknown','')),
(SELECT COALESCE(to_char(MAX(u.used_at) AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),'') FROM asset_credential_usages u WHERE u.credential_id=c.id),
(SELECT COUNT(*) FROM asset_credential_targets t WHERE t.credential_id=c.id),
(SELECT COUNT(*) FROM asset_credential_targets t WHERE t.credential_id=c.id AND t.status='valid'),
(COALESCE(c.secret_value,'') <> '' OR COALESCE(c.vault_credential_id,0) > 0)`

func scanCredentialView(sc interface{ Scan(...any) error }, now time.Time) (CredentialView, error) {
	var v CredentialView
	var extraRaw string
	err := sc.Scan(
		&v.ID, &v.CompanyID, &v.CompanyName, &v.FirstTaskID,
		&v.CredentialType, &v.Account, &v.Domain,
		&v.SecretHint, &v.SecretFingerprint, &extraRaw,
		&v.StorageMode, &v.VaultCredentialID, &v.TargetAssetID, &v.Source,
		&v.SourceAssetID, &v.Status, &v.ExpiresAt,
		&v.LastRotatedAt, &v.LockoutThreshold,
		&v.CooldownSeconds, &v.MFARequired, &v.CaptchaRequired,
		&v.FirstSeenAt, &v.LastSeenAt,
		&v.LastVerifiedAt, &v.Notes,
		&v.CreatedAt, &v.UpdatedAt,
		&v.UsageCount, &v.SuccessCount, &v.FailureCount, &v.LastUsedAt,
		&v.TargetCount, &v.ValidTargetCount,
		&v.SecretSet,
	)
	if err != nil {
		return v, err
	}
	safeExtra, totp, refresh := sanitizeCredentialExtraForView(extraRaw)
	v.SecretExtra = json.RawMessage(safeExtra)
	v.TotpConfigured = totp
	v.RefreshConfigured = refresh
	v.VaultBacked = v.VaultCredentialID > 0 || strings.EqualFold(v.StorageMode, credentialStorageVault)
	if strings.TrimSpace(v.ExpiresAt) == "" && strings.TrimSpace(v.SecretFingerprint) != "" {
		// Legacy rows may have an unrecovered JWT expiry; nothing to infer without the secret.
	}
	v.ExpiryState = CredentialExpiryState(v.ExpiresAt, now)
	if exp, ok := parseCredentialTime(v.ExpiresAt); ok {
		secs := int64(exp.Sub(now).Seconds())
		v.ExpiresInSeconds = &secs
	}
	return v, nil
}

func credentialWhere(f CredentialFilter, now time.Time, includeStatus, includeExpiry bool) ([]string, []any) {
	where, args, _ := credentialWhereAt(f, now, includeStatus, includeExpiry, nil)
	return where, args
}

// credentialWhereAt builds the WHERE clauses starting after the supplied leading
// args (used by stats queries that prepend parameters).
func credentialWhereAt(f CredentialFilter, now time.Time, includeStatus, includeExpiry bool, leading []any) ([]string, []any, []any) {
	where := []string{"c.deleted_at IS NULL"}
	all := append([]any{}, leading...)
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		all = append(all, v)
		return fmt.Sprintf("$%d", len(all))
	}
	if f.CompanyID > 0 {
		where = append(where, "c.company_id = "+arg(f.CompanyID))
	}
	if f.TaskID > 0 {
		p1, p2 := arg(f.TaskID), arg(f.TaskID)
		where = append(where, `(c.first_task_id = `+p1+` OR EXISTS (
SELECT 1 FROM asset_credential_usages u WHERE u.credential_id = c.id AND u.task_id = `+p2+`))`)
	}
	if f.AssetID > 0 {
		p1, p2, p3, p4, p5 := arg(f.AssetID), arg(f.AssetID), arg(f.AssetID), arg(f.AssetID), arg(f.AssetID)
		where = append(where, `(c.target_asset_id = `+p1+` OR EXISTS (
SELECT 1 FROM asset_credential_targets t WHERE t.credential_id = c.id AND (t.asset_id = `+p2+` OR t.service_asset_id = `+p3+`)) OR EXISTS (
SELECT 1 FROM asset_credential_usages u WHERE u.credential_id = c.id AND (u.asset_id = `+p4+` OR u.service_asset_id = `+p5+`)))`)
	}
	if typ := strings.ToLower(strings.TrimSpace(f.CredentialType)); typ != "" {
		where = append(where, "LOWER(COALESCE(c.credential_type,'')) = "+arg(typ))
	}
	if includeStatus && strings.TrimSpace(f.Status) != "" {
		if st := strings.ToLower(strings.TrimSpace(f.Status)); st == "attention" {
			where = append(where, "c.status IN ('invalid','expired','locked')")
		} else {
			where = append(where, "COALESCE(c.status,'') = "+arg(normalizeCredentialStatus(st)))
		}
	}
	if includeExpiry && strings.TrimSpace(f.ExpiryState) != "" {
		switch strings.ToLower(strings.TrimSpace(f.ExpiryState)) {
		case "expired":
			where = append(where, "(c.expires_at IS NOT NULL AND c.expires_at <= "+arg(now)+")")
		case "expiring":
			p1, p2 := arg(now), arg(now.Add(7*24*time.Hour))
			where = append(where, "(c.expires_at IS NOT NULL AND c.expires_at > "+p1+" AND c.expires_at <= "+p2+")")
		case "valid":
			p := arg(now)
			where = append(where, "(c.expires_at IS NULL OR c.expires_at > "+p+")")
		case "none":
			where = append(where, "c.expires_at IS NULL")
		case "attention":
			p1, p2, p3 := arg(now), arg(now), arg(now.Add(7*24*time.Hour))
			where = append(where, "((c.expires_at IS NOT NULL AND c.expires_at <= "+p1+") OR (c.expires_at IS NOT NULL AND c.expires_at > "+p2+" AND c.expires_at <= "+p3+"))")
		}
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		p := arg("%" + q + "%")
		where = append(where, "(c.account ILIKE "+p+" OR c.domain ILIKE "+p+" OR c.notes ILIKE "+p+" OR c.source ILIKE "+p+" OR c.credential_type ILIKE "+p+")")
	}
	return where, args, all
}

// ListCredentialsCenter lists credentials with filters + stats.
func (s *AssetStore) ListCredentialsCenter(f CredentialFilter) (CredentialListResult, error) {
	out := CredentialListResult{Items: []CredentialView{}}
	if s == nil || s.db == nil {
		return out, fmt.Errorf("asset store unavailable")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	} else if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	now := credentialNow()
	where, args := credentialWhere(f, now, true, true)
	whereSQL := " WHERE " + strings.Join(where, " AND ")

	rows, err := s.db.Query(`SELECT `+credentialViewCols+`
FROM asset_credentials c LEFT JOIN companies co ON co.id = c.company_id`+whereSQL+`
ORDER BY COALESCE(c.updated_at, c.created_at) DESC, c.id DESC LIMIT $`+fmt.Sprint(len(args)+1)+` OFFSET $`+fmt.Sprint(len(args)+2),
		append(args, limit, offset)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		v, err := scanCredentialView(rows, now)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, v)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_credentials c`+whereSQL, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	out.Stats, err = s.credentialCenterStats(f, now)
	return out, err
}

func (s *AssetStore) credentialCenterStats(f CredentialFilter, now time.Time) (CredentialCenterStats, error) {
	var stats CredentialCenterStats
	f.Status, f.ExpiryState = "", ""
	where, args := credentialWhere(f, now, false, false)
	whereSQL := " WHERE " + strings.Join(where, " AND ")
	rows, err := s.db.Query(`SELECT COALESCE(c.status,''), COALESCE(to_char(c.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
       COALESCE(c.mfa_required,false), COALESCE(c.captcha_required,false), COALESCE(c.secret_fingerprint,'')
FROM asset_credentials c`+whereSQL, args...)
	if err != nil {
		return stats, err
	}
	defer rows.Close()
	fingerprints := map[string]int{}
	for rows.Next() {
		var status, expires, fp string
		var mfa, captcha bool
		if err := rows.Scan(&status, &expires, &mfa, &captcha, &fp); err != nil {
			return stats, err
		}
		stats.Total++
		normStatus := normalizeCredentialStatus(status)
		switch normStatus {
		case "valid":
			stats.Valid++
		case "invalid":
			stats.Invalid++
		case "expired":
			stats.Expired++
		case "unknown":
			stats.Unknown++
		}
		expState := CredentialExpiryState(expires, now)
		if expState == "expired" && normStatus != "expired" {
			stats.Expired++
		}
		if expState == "expiring" {
			stats.ExpiringSoon++
		}
		if mfa {
			stats.WithMFA++
		}
		if captcha {
			stats.WithCaptcha++
		}
		if fp != "" {
			fingerprints[fp]++
		}
	}
	if err := rows.Err(); err != nil {
		return stats, err
	}
	for _, n := range fingerprints {
		if n > 1 {
			stats.ReuseGroups++
		}
	}
	twHere, _, twAll := credentialWhereAt(f, now, false, false, []any{now})
	targetSQL := `SELECT COUNT(*),
       COALESCE(SUM(CASE WHEN t.status='valid' THEN 1 ELSE 0 END),0),
       COALESCE(SUM(CASE WHEN t.status IN ('locked','captcha','blocked')
           AND (t.cooldown_until IS NULL OR t.cooldown_until > $1) THEN 1 ELSE 0 END),0)
FROM asset_credential_targets t JOIN asset_credentials c ON c.id = t.credential_id WHERE ` + strings.Join(twHere, " AND ")
	targetArgs := twAll
	if err := s.db.QueryRow(targetSQL, targetArgs...).Scan(&stats.TargetsTotal, &stats.TargetsValid, &stats.TargetsRestricted); err != nil {
		return stats, err
	}
	return stats, nil
}

// GetCredentialDetail returns the credential + targets + usages + reuse peers.
func (s *AssetStore) GetCredentialDetail(id int64) (*CredentialDetail, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("asset store unavailable")
	}
	now := credentialNow()
	row := s.db.QueryRow(`SELECT `+credentialViewCols+`
FROM asset_credentials c LEFT JOIN companies co ON co.id = c.company_id
WHERE c.id = $1 AND c.deleted_at IS NULL`, id)
	v, err := scanCredentialView(row, now)
	if err == sql.ErrNoRows {
		return nil, ErrCredentialNotFound
	}
	if err != nil {
		return nil, err
	}
	detail := &CredentialDetail{Credential: v, Targets: []CredentialTarget{}, Usages: []CredentialUsage{}, ReusePeers: []CredentialReusePeer{}}
	if detail.Targets, err = s.ListCredentialTargets(id); err != nil {
		return nil, err
	}
	if detail.Usages, err = s.ListCredentialUsages(id); err != nil {
		return nil, err
	}
	if v.SecretFingerprint != "" {
		rows, err := s.db.Query(`SELECT id, COALESCE(account,''), COALESCE(domain,''), COALESCE(credential_type,''), COALESCE(status,'')
FROM asset_credentials WHERE deleted_at IS NULL AND secret_fingerprint = $1 AND id <> $2 ORDER BY id`, v.SecretFingerprint, id)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var p CredentialReusePeer
			if err := rows.Scan(&p.ID, &p.Account, &p.Domain, &p.CredentialType, &p.Status); err != nil {
				return nil, err
			}
			detail.ReusePeers = append(detail.ReusePeers, p)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return detail, nil
}

const credentialTargetCols = `
t.id, t.credential_id, COALESCE(t.asset_id,0), COALESCE(t.service_asset_id,0),
COALESCE(t.target_label,''), COALESCE(t.target_domain,''), COALESCE(t.service_type,''),
COALESCE(t.status,'candidate'), COALESCE(t.source,''), COALESCE(t.method,'login'),
COALESCE(t.attempts,0), COALESCE(t.failure_count,0), COALESCE(t.last_result,''),
COALESCE(to_char(t.last_attempt_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(t.last_success_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(t.verified_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(t.cooldown_until AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(t.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(t.mfa_required,false), COALESCE(t.captcha_required,false),
COALESCE(t.lockout_threshold,0), COALESCE(t.cooldown_seconds,0), COALESCE(t.notes,''),
COALESCE(to_char(t.created_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(to_char(t.updated_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
COALESCE(NULLIF(a.domain,''), NULLIF(a.ip,''), NULLIF(a.url,''), NULLIF(a.app_name,''), ''),
COALESCE(NULLIF(a.domain,''), NULLIF(a.ip,''), ''),
COALESCE(NULLIF(s.service_name,''), NULLIF(s.domain,''), NULLIF(s.ip,''), NULLIF(s.url,''), ''),
COALESCE(s.port,0), COALESCE(a.port,0)`

func scanCredentialTargets(rows *sql.Rows) ([]CredentialTarget, error) {
	now := credentialNow()
	out := []CredentialTarget{}
	for rows.Next() {
		var t CredentialTarget
		var servicePort, assetPort int
		if err := rows.Scan(
			&t.ID, &t.CredentialID, &t.AssetID, &t.ServiceAssetID,
			&t.TargetLabel, &t.TargetDomain, &t.ServiceType,
			&t.Status, &t.Source, &t.Method,
			&t.Attempts, &t.FailureCount, &t.LastResult,
			&t.LastAttemptAt, &t.LastSuccessAt,
			&t.VerifiedAt, &t.CooldownUntil,
			&t.ExpiresAt, &t.MFARequired, &t.CaptchaRequired,
			&t.LockoutThreshold, &t.CooldownSeconds, &t.Notes,
			&t.CreatedAt, &t.UpdatedAt,
			&t.AssetLabel, &t.AssetDomain, &t.ServiceLabel,
			&servicePort, &assetPort,
		); err != nil {
			return nil, err
		}
		if t.TargetLabel == "" {
			t.TargetLabel = t.AssetLabel
		}
		if t.TargetDomain == "" {
			t.TargetDomain = t.AssetDomain
		}
		if (t.ServiceLabel == "" || t.ServiceLabel == t.TargetLabel) && (servicePort > 0 || assetPort > 0) {
			port := servicePort
			if port <= 0 {
				port = assetPort
			}
			if port > 0 && !strings.Contains(t.ServiceLabel, fmt.Sprintf(":%d", port)) {
				label := t.ServiceLabel
				if label == "" {
					label = t.TargetLabel
				}
				if label != "" {
					t.ServiceLabel = fmt.Sprintf("%s:%d", label, port)
				}
			}
		}
		if until, ok := parseCredentialTime(t.CooldownUntil); ok && until.After(now) {
			t.InCooldown = true
			t.CooldownRemainingSeconds = int64(until.Sub(now).Seconds())
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListCredentialTargets returns the applicability targets for a credential.
func (s *AssetStore) ListCredentialTargets(credentialID int64) ([]CredentialTarget, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("asset store unavailable")
	}
	rows, err := s.db.Query(`SELECT `+credentialTargetCols+`
FROM asset_credential_targets t
LEFT JOIN assets a ON a.id = t.asset_id
LEFT JOIN assets s ON s.id = t.service_asset_id
WHERE t.credential_id = $1 ORDER BY CASE t.status
    WHEN 'valid' THEN 0 WHEN 'locked' THEN 1 WHEN 'captcha' THEN 2 WHEN 'mfa_required' THEN 3
    WHEN 'blocked' THEN 4 WHEN 'expired' THEN 5 WHEN 'unknown' THEN 6 WHEN 'invalid' THEN 7 ELSE 8 END, t.id`, credentialID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCredentialTargets(rows)
}

// ListCredentialUsages returns recent usage attempts for a credential.
func (s *AssetStore) ListCredentialUsages(credentialID int64) ([]CredentialUsage, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("asset store unavailable")
	}
	rows, err := s.db.Query(`
SELECT u.id, COALESCE(u.company_id,0), COALESCE(u.task_id,0), u.credential_id,
       COALESCE(u.asset_id,0), COALESCE(u.service_asset_id,0),
       COALESCE(u.use_method,'login'), COALESCE(u.result,'unknown'),
       COALESCE(to_char(u.used_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''), COALESCE(u.notes,''),
       COALESCE(NULLIF(a.domain,''), NULLIF(a.ip,''), NULLIF(a.url,''), NULLIF(a.app_name,''), ''),
       COALESCE(NULLIF(a.domain,''), NULLIF(a.ip,''), ''),
       COALESCE(NULLIF(s.service_name,''), NULLIF(s.domain,''), NULLIF(s.ip,''), NULLIF(s.url,''), '')
FROM asset_credential_usages u
LEFT JOIN assets a ON a.id = u.asset_id
LEFT JOIN assets s ON s.id = u.service_asset_id
WHERE u.credential_id = $1 ORDER BY u.used_at DESC NULLS LAST, u.id DESC LIMIT 500`, credentialID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CredentialUsage{}
	for rows.Next() {
		var u CredentialUsage
		if err := rows.Scan(&u.ID, &u.CompanyID, &u.TaskID, &u.CredentialID,
			&u.AssetID, &u.ServiceAssetID, &u.UseMethod, &u.Result,
			&u.UsedAt, &u.Notes, &u.AssetLabel, &u.AssetDomain, &u.ServiceLabel); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ListCredentialReuseMatrix returns credentials with their targets.
func (s *AssetStore) ListCredentialReuseMatrix(f CredentialFilter) ([]CredentialReuseRow, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 500
	}
	f.Offset = 0
	list, err := s.ListCredentialsCenter(f)
	if err != nil {
		return nil, err
	}
	rows := make([]CredentialReuseRow, 0, len(list.Items))
	for _, item := range list.Items {
		targets, err := s.ListCredentialTargets(item.ID)
		if err != nil {
			return nil, err
		}
		hasReuse := item.SuccessCount > 1 || item.ValidTargetCount > 0 || item.TargetCount > 1
		rows = append(rows, CredentialReuseRow{Credential: item, Targets: targets, HasReuse: hasReuse})
	}
	return rows, nil
}

// CreateCredentialCenter validates and inserts/merges a credential.
func (s *AssetStore) CreateCredentialCenter(in AssetCredentialInput) (int64, error) {
	extraNorm, extraObj, err := normalizeSecretExtra(in.SecretExtra)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(in.SecretValue) == "" && len(extraObj) == 0 {
		return 0, &CredentialValidationError{Message: "secret_value 与 secret_extra 至少填写一项"}
	}
	if strings.TrimSpace(in.Account) == "" && strings.TrimSpace(in.Domain) == "" && in.TargetAssetID <= 0 {
		return 0, &CredentialValidationError{Message: "account、domain、target_asset_id 至少填写一项"}
	}
	if st := strings.TrimSpace(in.Status); st != "" && !IsValidCredentialStatus(st) {
		return 0, &CredentialValidationError{Message: "无效的凭据状态: " + st}
	}
	if in.LockoutThreshold < 0 || in.CooldownSeconds < 0 {
		return 0, &CredentialValidationError{Message: "锁定阈值和冷却时间不能为负数"}
	}
	if raw := strings.TrimSpace(in.ExpiresAt); raw != "" && normalizeCredentialTimeString(raw) == "" {
		return 0, &CredentialValidationError{Message: "无效的过期时间: " + raw}
	}
	in.CredentialType = normalizeCredentialType(in.CredentialType)
	in.SecretExtra = extraNorm
	in.Status = normalizeCredentialStatus(in.Status)
	if strings.TrimSpace(in.Source) == "" {
		in.Source = "manual"
	}
	return s.UpsertAssetCredential(in)
}

// UpdateCredentialCenter applies a partial credential update. Secret changes
// rotate the vault-stored secret and bump last_rotated_at.
func (s *AssetStore) UpdateCredentialCenter(id int64, upd CredentialUpdate) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("asset store unavailable")
	}
	var vaultID, extraVaultID int64
	var credType, account, notes string
	err := s.db.QueryRow(`SELECT COALESCE(vault_credential_id,0), COALESCE(extra_vault_id,0),
       COALESCE(credential_type,''), COALESCE(account,''), COALESCE(notes,'')
FROM asset_credentials WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&vaultID, &extraVaultID, &credType, &account, &notes)
	if err == sql.ErrNoRows {
		return ErrCredentialNotFound
	}
	if err != nil {
		return err
	}
	vault := s.secretVault()
	ctx := context.Background()
	sets := []string{}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if upd.CompanyID != nil {
		if *upd.CompanyID > 0 {
			sets = append(sets, "company_id="+arg(*upd.CompanyID))
		} else {
			sets = append(sets, "company_id=NULL")
		}
	}
	if upd.FirstTaskID != nil {
		if *upd.FirstTaskID > 0 {
			sets = append(sets, "first_task_id="+arg(*upd.FirstTaskID))
		} else {
			sets = append(sets, "first_task_id=NULL")
		}
	}
	if upd.TargetAssetID != nil {
		if *upd.TargetAssetID > 0 {
			sets = append(sets, "target_asset_id="+arg(*upd.TargetAssetID))
		} else {
			sets = append(sets, "target_asset_id=NULL")
		}
	}
	if upd.CredentialType != nil {
		credType = normalizeCredentialType(*upd.CredentialType)
		sets = append(sets, "credential_type="+arg(credType))
	}
	if upd.Account != nil {
		account = strings.TrimSpace(*upd.Account)
		sets = append(sets, "account="+arg(account))
	}
	if upd.Domain != nil {
		sets = append(sets, "domain="+arg(strings.TrimSpace(*upd.Domain)))
	}
	if upd.SecretValue != nil {
		secret := *upd.SecretValue
		if vault != nil && secret != "" {
			sin := CredentialSecretInput{Kind: credType, Account: account, Secret: secret, Note: notes}
			if vaultID > 0 {
				if uerr := vault.UpdateCredentialSecret(ctx, vaultID, sin); uerr != nil {
					return fmt.Errorf("update vault credential secret: %w", uerr)
				}
			} else {
				nid, serr := vault.SaveCredentialSecret(ctx, sin)
				if serr != nil {
					return fmt.Errorf("save vault credential secret: %w", serr)
				}
				vaultID = nid
				sets = append(sets, "vault_credential_id="+arg(nid))
			}
			sets = append(sets, "secret_value=''", "secret_hint="+arg(credentialSecretHint(secret)),
				"storage_mode='vault'", "secret_fingerprint="+arg(opsHashString(secret)), "last_rotated_at=CURRENT_TIMESTAMP")
		} else {
			sets = append(sets, "secret_value="+arg(secret), "secret_fingerprint="+arg(opsHashString(secret)),
				"secret_hint="+arg(credentialSecretHint(secret)), "last_rotated_at=CURRENT_TIMESTAMP")
		}
		if upd.ExpiresAt == nil {
			if exp, ok := credentialsec.InferJWTExpiry(secret); ok {
				sets = append(sets, "expires_at="+arg(formatCredentialTime(exp))+"::timestamptz")
			}
		}
	}
	if upd.SecretExtra != nil {
		norm, _, nerr := normalizeSecretExtra(*upd.SecretExtra)
		if nerr != nil {
			return nerr
		}
		stored := norm
		if vault != nil {
			safe, sensitive := splitSensitiveSecretExtra(norm)
			stored = safe
			if sensitive != "" {
				sin := CredentialSecretInput{Kind: "key", Account: account, Secret: sensitive, Note: "secret_extra"}
				if extraVaultID > 0 {
					if uerr := vault.UpdateCredentialSecret(ctx, extraVaultID, sin); uerr != nil {
						return fmt.Errorf("update vault credential extra: %w", uerr)
					}
				} else {
					nid, serr := vault.SaveCredentialSecret(ctx, sin)
					if serr != nil {
						return fmt.Errorf("save vault credential extra: %w", serr)
					}
					extraVaultID = nid
					sets = append(sets, "extra_vault_id="+arg(nid))
				}
				sets = append(sets, "storage_mode='vault'")
			} else if extraVaultID > 0 {
				_ = vault.DeleteCredentialSecret(ctx, extraVaultID, "admin")
				extraVaultID = 0
				sets = append(sets, "extra_vault_id=0")
			}
		}
		sets = append(sets, "secret_extra="+arg(stored))
	}
	if upd.Source != nil {
		sets = append(sets, "source="+arg(strings.TrimSpace(*upd.Source)))
	}
	if upd.Status != nil {
		if !IsValidCredentialStatus(*upd.Status) {
			return &CredentialValidationError{Message: "无效的凭据状态: " + *upd.Status}
		}
		sets = append(sets, "status="+arg(normalizeCredentialStatus(*upd.Status)))
	}
	if upd.ExpiresAt != nil {
		raw := strings.TrimSpace(*upd.ExpiresAt)
		if raw == "" {
			sets = append(sets, "expires_at=NULL")
		} else {
			norm := normalizeCredentialTimeString(raw)
			if norm == "" {
				return &CredentialValidationError{Message: "无效的过期时间: " + raw}
			}
			sets = append(sets, "expires_at="+arg(norm)+"::timestamptz")
		}
	}
	if upd.LockoutThreshold != nil {
		if *upd.LockoutThreshold < 0 {
			return &CredentialValidationError{Message: "锁定阈值不能为负数"}
		}
		sets = append(sets, "lockout_threshold="+arg(*upd.LockoutThreshold))
	}
	if upd.CooldownSeconds != nil {
		if *upd.CooldownSeconds < 0 {
			return &CredentialValidationError{Message: "冷却时间不能为负数"}
		}
		sets = append(sets, "cooldown_seconds="+arg(*upd.CooldownSeconds))
	}
	if upd.MFARequired != nil {
		sets = append(sets, "mfa_required="+arg(*upd.MFARequired))
	}
	if upd.CaptchaRequired != nil {
		sets = append(sets, "captcha_required="+arg(*upd.CaptchaRequired))
	}
	if upd.Notes != nil {
		notes = *upd.Notes
		sets = append(sets, "notes="+arg(notes))
	}
	sets = append(sets, "updated_at=CURRENT_TIMESTAMP")
	args = append(args, id)
	if _, err := s.db.Exec(`UPDATE asset_credentials SET `+strings.Join(sets, ", ")+` WHERE id=$`+fmt.Sprint(len(args))+` AND deleted_at IS NULL`, args...); err != nil {
		return err
	}
	return nil
}

// DeleteCredentialCenter soft-deletes a credential, drops its target rows and
// deletes the encrypted vault entries.
func (s *AssetStore) DeleteCredentialCenter(id int64) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("asset store unavailable")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var vaultID, extraVaultID int64
	if err := tx.QueryRow(`SELECT COALESCE(vault_credential_id,0), COALESCE(extra_vault_id,0)
FROM asset_credentials WHERE id=$1 FOR UPDATE`, id).Scan(&vaultID, &extraVaultID); err != nil {
		if err == sql.ErrNoRows {
			return ErrCredentialNotFound
		}
		return err
	}
	res, err := tx.Exec(`UPDATE asset_credentials SET deleted_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP,
    vault_credential_id=0, extra_vault_id=0
WHERE id=$1 AND deleted_at IS NULL`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrCredentialNotFound
	}
	if _, err := tx.Exec(`DELETE FROM asset_credential_targets WHERE credential_id=$1`, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if vault := s.secretVault(); vault != nil {
		ctx := context.Background()
		if vaultID > 0 {
			_ = vault.DeleteCredentialSecret(ctx, vaultID, "admin")
		}
		if extraVaultID > 0 {
			_ = vault.DeleteCredentialSecret(ctx, extraVaultID, "admin")
		}
	}
	return nil
}

type credentialRowQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

func assetTargetInfo(q credentialRowQueryer, assetID int64) (label, domain, serviceType string, err error) {
	if assetID <= 0 {
		return "", "", "", nil
	}
	var typ, domainCol, ip, rawURL, appName, serviceName string
	var port int
	err = q.QueryRow(`SELECT COALESCE(type,''), COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,''),
       COALESCE(app_name,''), COALESCE(service_name,''), COALESCE(port,0) FROM assets WHERE id=$1`, assetID).
		Scan(&typ, &domainCol, &ip, &rawURL, &appName, &serviceName, &port)
	if err == sql.ErrNoRows {
		return "", "", "", &CredentialValidationError{Message: fmt.Sprintf("资产 #%d 不存在", assetID)}
	}
	if err != nil {
		return "", "", "", err
	}
	host := domainCol
	if host == "" {
		host = ip
	}
	if host == "" && rawURL != "" {
		if u, uerr := url.Parse(rawURL); uerr == nil {
			host = u.Hostname()
		}
	}
	switch {
	case serviceName != "" && port > 0:
		label = fmt.Sprintf("%s:%d", serviceName, port)
	case appName != "":
		label = appName
	case domainCol != "":
		label = domainCol
	case ip != "":
		label = ip
	case rawURL != "":
		label = rawURL
	default:
		label = fmt.Sprintf("#%d", assetID)
	}
	return label, host, typ, nil
}

func upsertCredentialTargetTx(tx *sql.Tx, credentialID int64, in CredentialTargetInput, preserveStatus bool) (int64, bool, error) {
	status := strings.ToLower(strings.TrimSpace(in.Status))
	if status == "" {
		status = "candidate"
	}
	if !credentialTargetStatuses[status] {
		return 0, false, &CredentialValidationError{Message: "无效的目标状态: " + status}
	}
	var expiresParam any
	if in.ExpiresAt != "" {
		norm := normalizeCredentialTimeString(in.ExpiresAt)
		if norm == "" {
			return 0, false, &CredentialValidationError{Message: "无效的目标过期时间: " + in.ExpiresAt}
		}
		expiresParam = norm
	}
	if in.AssetID > 0 && in.TargetLabel == "" {
		label, domain, typ, err := assetTargetInfo(tx, in.AssetID)
		if err != nil {
			return 0, false, err
		}
		in.TargetLabel, in.TargetDomain = label, domain
		if in.ServiceType == "" {
			in.ServiceType = typ
		}
	}
	if in.ServiceAssetID > 0 && in.ServiceType == "" {
		_, _, typ, err := assetTargetInfo(tx, in.ServiceAssetID)
		if err != nil {
			return 0, false, err
		}
		in.ServiceType = typ
	}
	if strings.TrimSpace(in.Source) == "" {
		in.Source = "manual"
	}
	if strings.TrimSpace(in.Method) == "" {
		in.Method = "login"
	}
	var id int64
	err := tx.QueryRow(`SELECT id FROM asset_credential_targets
WHERE credential_id=$1 AND COALESCE(asset_id,0)=$2 AND COALESCE(service_asset_id,0)=$3`,
		credentialID, in.AssetID, in.ServiceAssetID).Scan(&id)
	if err == nil {
		if preserveStatus {
			_, err = tx.Exec(`UPDATE asset_credential_targets SET
    target_label=CASE WHEN $1 <> '' THEN $1 ELSE target_label END,
    target_domain=CASE WHEN $2 <> '' THEN $2 ELSE target_domain END,
    service_type=CASE WHEN $3 <> '' THEN $3 ELSE service_type END,
    expires_at=COALESCE($4::timestamptz, expires_at),
    mfa_required=CASE WHEN $5 THEN true ELSE mfa_required END,
    captcha_required=CASE WHEN $6 THEN true ELSE captcha_required END,
    lockout_threshold=CASE WHEN $7 > 0 THEN $7 ELSE lockout_threshold END,
    cooldown_seconds=CASE WHEN $8 > 0 THEN $8 ELSE cooldown_seconds END,
    updated_at=CURRENT_TIMESTAMP
WHERE id=$9`, in.TargetLabel, in.TargetDomain, in.ServiceType, expiresParam,
				in.MFARequired, in.CaptchaRequired, in.LockoutThreshold, in.CooldownSeconds, id)
		} else {
			_, err = tx.Exec(`UPDATE asset_credential_targets SET
    target_label=CASE WHEN $1 <> '' THEN $1 ELSE target_label END,
    target_domain=CASE WHEN $2 <> '' THEN $2 ELSE target_domain END,
    service_type=CASE WHEN $3 <> '' THEN $3 ELSE service_type END,
    status=$4,
    source=CASE WHEN $5 <> '' THEN $5 ELSE source END,
    method=CASE WHEN $6 <> '' THEN $6 ELSE method END,
    notes=CASE WHEN $7 <> '' THEN $7 ELSE notes END,
    expires_at=COALESCE($8::timestamptz, expires_at),
    mfa_required=CASE WHEN $9 THEN true ELSE mfa_required END,
    captcha_required=CASE WHEN $10 THEN true ELSE captcha_required END,
    lockout_threshold=CASE WHEN $11 > 0 THEN $11 ELSE lockout_threshold END,
    cooldown_seconds=CASE WHEN $12 > 0 THEN $12 ELSE cooldown_seconds END,
    updated_at=CURRENT_TIMESTAMP
WHERE id=$13`, in.TargetLabel, in.TargetDomain, in.ServiceType, status, in.Source, in.Method, in.Notes,
				expiresParam, in.MFARequired, in.CaptchaRequired, in.LockoutThreshold, in.CooldownSeconds, id)
		}
		if err != nil {
			return 0, false, err
		}
		return id, false, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, err
	}
	if err := tx.QueryRow(`INSERT INTO asset_credential_targets(
    credential_id, asset_id, service_asset_id, target_label, target_domain, service_type,
    status, source, method, expires_at, mfa_required, captcha_required, lockout_threshold, cooldown_seconds, notes)
VALUES ($1, $2::bigint, $3::bigint, $4, $5, $6, $7, $8, $9, $10::timestamptz, $11, $12, $13, $14, $15) RETURNING id`,
		credentialID, opsNullableID(in.AssetID), opsNullableID(in.ServiceAssetID), in.TargetLabel, in.TargetDomain, in.ServiceType,
		status, in.Source, in.Method, expiresParam, in.MFARequired, in.CaptchaRequired,
		in.LockoutThreshold, in.CooldownSeconds, in.Notes).Scan(&id); err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// UpsertCredentialTarget creates or updates one credential→asset/service target.
func (s *AssetStore) UpsertCredentialTarget(credentialID int64, in CredentialTargetInput) (*CredentialTarget, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("asset store unavailable")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var exists int
	if err := tx.QueryRow(`SELECT id FROM asset_credentials WHERE id=$1 AND deleted_at IS NULL`, credentialID).Scan(&exists); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrCredentialNotFound
		}
		return nil, err
	}
	id, _, err := upsertCredentialTargetTx(tx, credentialID, in, false)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.getCredentialTarget(id)
}

func (s *AssetStore) getCredentialTarget(id int64) (*CredentialTarget, error) {
	rows, err := s.db.Query(`SELECT `+credentialTargetCols+`
FROM asset_credential_targets t
LEFT JOIN assets a ON a.id = t.asset_id
LEFT JOIN assets s ON s.id = t.service_asset_id
WHERE t.id = $1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanCredentialTargets(rows)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, sql.ErrNoRows
	}
	return &list[0], nil
}

// UpdateCredentialTarget applies a partial update to a target row.
func (s *AssetStore) UpdateCredentialTarget(credentialID, targetID int64, upd CredentialTargetUpdate) (*CredentialTarget, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("asset store unavailable")
	}
	sets := []string{"updated_at=CURRENT_TIMESTAMP"}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if upd.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*upd.Status))
		if !credentialTargetStatuses[st] {
			return nil, &CredentialValidationError{Message: "无效的目标状态: " + *upd.Status}
		}
		sets = append(sets, "status="+arg(st))
	}
	if upd.Notes != nil {
		sets = append(sets, "notes="+arg(*upd.Notes))
	}
	if upd.ClearCooldown {
		sets = append(sets, "cooldown_until=NULL")
		if upd.Status == nil {
			sets = append(sets, "status=CASE WHEN status IN ('locked','captcha','blocked') THEN 'unknown' ELSE status END")
		}
		sets = append(sets, "failure_count=0")
	} else if upd.CooldownUntil != nil {
		raw := strings.TrimSpace(*upd.CooldownUntil)
		if raw == "" {
			sets = append(sets, "cooldown_until=NULL")
		} else {
			norm := normalizeCredentialTimeString(raw)
			if norm == "" {
				return nil, &CredentialValidationError{Message: "无效的冷却截止时间: " + raw}
			}
			sets = append(sets, "cooldown_until="+arg(norm)+"::timestamptz")
		}
	}
	if upd.MFARequired != nil {
		sets = append(sets, "mfa_required="+arg(*upd.MFARequired))
	}
	if upd.CaptchaRequired != nil {
		sets = append(sets, "captcha_required="+arg(*upd.CaptchaRequired))
	}
	if upd.LockoutThreshold != nil {
		if *upd.LockoutThreshold < 0 {
			return nil, &CredentialValidationError{Message: "锁定阈值不能为负数"}
		}
		sets = append(sets, "lockout_threshold="+arg(*upd.LockoutThreshold))
	}
	if upd.CooldownSeconds != nil {
		if *upd.CooldownSeconds < 0 {
			return nil, &CredentialValidationError{Message: "冷却时间不能为负数"}
		}
		sets = append(sets, "cooldown_seconds="+arg(*upd.CooldownSeconds))
	}
	p1, p2 := arg(targetID), arg(credentialID)
	res, err := s.db.Exec(`UPDATE asset_credential_targets SET `+strings.Join(sets, ", ")+`
WHERE id=`+p1+` AND credential_id=`+p2, args...)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, sql.ErrNoRows
	}
	return s.getCredentialTarget(targetID)
}

// DiscoverCredentialTargets matches a credential's domain/account/company/target
// against assets and records candidate targets without attempting any login.
func (s *AssetStore) DiscoverCredentialTargets(credentialID int64) (CredentialDiscoveryResult, error) {
	res := CredentialDiscoveryResult{Targets: []CredentialTarget{}}
	if s == nil || s.db == nil {
		return res, fmt.Errorf("asset store unavailable")
	}
	var credCompany, targetAssetID int64
	var domain, credType string
	var mfa, captcha bool
	var lockoutThreshold, cooldownSeconds int
	err := s.db.QueryRow(`SELECT COALESCE(company_id,0), COALESCE(target_asset_id,0),
       COALESCE(domain,''), COALESCE(credential_type,''),
       COALESCE(mfa_required,false), COALESCE(captcha_required,false), COALESCE(lockout_threshold,0), COALESCE(cooldown_seconds,0)
FROM asset_credentials WHERE id=$1 AND deleted_at IS NULL`, credentialID).
		Scan(&credCompany, &targetAssetID, &domain, &credType, &mfa, &captcha, &lockoutThreshold, &cooldownSeconds)
	if err == sql.ErrNoRows {
		return res, ErrCredentialNotFound
	}
	if err != nil {
		return res, err
	}
	host := normalizeCredentialHost(domain)
	type candidate struct {
		assetID int64
		label   string
		domain  string
		typ     string
		svcType string
		score   int
	}
	candidates := map[int64]candidate{}
	rows, err := s.db.Query(`
SELECT id, COALESCE(type,''), COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(url,''), COALESCE(app_name,''), COALESCE(service_type,''), COALESCE(service_name,''), COALESCE(port,0)
FROM assets
WHERE ($1::bigint > 0 AND id = $1::bigint)
   OR ($2::text <> '' AND (LOWER(COALESCE(domain,'')) = $2::text OR LOWER(COALESCE(root_domain,'')) = $2::text
        OR LOWER(COALESCE(domain,'')) LIKE '%.' || $2::text OR LOWER(COALESCE(root_domain,'')) LIKE '%.' || $2::text OR LOWER(COALESCE(ip,'')) = $2::text
        OR LOWER(COALESCE(url,'')) LIKE '%//' || $2::text || '%'))
   OR ($3::bigint > 0 AND company_id = $3::bigint AND $2::text = '')
LIMIT 300`, targetAssetID, host, credCompany)
	if err != nil {
		return res, err
	}
	for rows.Next() {
		var id int64
		var typ, d, root, ip, rawURL, appName, svcType, svcName string
		var port int
		if err := rows.Scan(&id, &typ, &d, &root, &ip, &rawURL, &appName, &svcType, &svcName, &port); err != nil {
			rows.Close()
			return res, err
		}
		score := 0
		assetHost := strings.ToLower(strings.TrimSpace(d))
		if assetHost == "" {
			assetHost = strings.ToLower(strings.TrimSpace(ip))
		}
		if assetHost == "" && rawURL != "" {
			if u, uerr := url.Parse(rawURL); uerr == nil {
				assetHost = strings.ToLower(u.Hostname())
			}
		}
		if id == targetAssetID {
			score = 100
		} else if host != "" {
			if assetHost == host || strings.ToLower(root) == host || strings.ToLower(ip) == host {
				score = 80
			} else if strings.HasSuffix(assetHost, "."+host) || strings.HasSuffix(strings.ToLower(root), "."+host) {
				score = 60
			} else if rawURL != "" && strings.Contains(strings.ToLower(rawURL), host) {
				score = 40
			}
		} else if credCompany > 0 {
			score = 20
		}
		if score == 0 {
			continue
		}
		label := appName
		if label == "" {
			label = svcName
			if label != "" && port > 0 {
				label = fmt.Sprintf("%s:%d", svcName, port)
			}
		}
		switch {
		case label != "":
		case d != "":
			label = d
		case ip != "":
			label = ip
		case rawURL != "":
			label = rawURL
		default:
			label = fmt.Sprintf("#%d", id)
		}
		if assetHost == "" {
			assetHost = d
		}
		candidates[id] = candidate{assetID: id, label: label, domain: assetHost, typ: typ, svcType: svcType, score: score}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return res, err
	}
	rows.Close()
	ordered := make([]candidate, 0, len(candidates))
	for _, c := range candidates {
		ordered = append(ordered, c)
	}
	for i := 0; i < len(ordered); i++ {
		for j := i + 1; j < len(ordered); j++ {
			if ordered[j].score > ordered[i].score || (ordered[j].score == ordered[i].score && ordered[j].assetID < ordered[i].assetID) {
				ordered[i], ordered[j] = ordered[j], ordered[i]
			}
		}
	}
	if len(ordered) > 200 {
		ordered = ordered[:200]
	}
	tx, err := s.db.Begin()
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, c := range ordered {
		method := "login"
		if c.svcType == "http" || c.typ == "app" || c.typ == "endpoint" || strings.EqualFold(c.typ, "service") {
			method = "web_login"
		}
		if _, created, err := upsertCredentialTargetTx(tx, credentialID, CredentialTargetInput{
			AssetID: c.assetID, TargetLabel: c.label, TargetDomain: c.domain, ServiceType: c.svcType,
			Status: "candidate", Source: "auto_discover", Method: method, Notes: "auto matched by credential domain/company",
			MFARequired: mfa, CaptchaRequired: captcha,
			LockoutThreshold: lockoutThreshold, CooldownSeconds: cooldownSeconds,
		}, true); err != nil {
			return res, err
		} else if created {
			res.Added++
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	targets, err := s.ListCredentialTargets(credentialID)
	res.Targets = targets
	return res, err
}

func normalizeCredentialHost(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Hostname()
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[:i], ":") {
		port := s[i+1:]
		allDigits := port != ""
		for _, r := range port {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			s = s[:i]
		}
	}
	return strings.TrimSuffix(s, ".")
}

// RecordAssetCredentialUsageStatus is the legacy error-only wrapper around
// RecordAssetCredentialUsage (keeps *CredentialCooldownError compatibility).
func (s *AssetStore) RecordAssetCredentialUsageStatus(in AssetCredentialUsageInput) error {
	_, err := s.RecordAssetCredentialUsage(in)
	if err == nil {
		return nil
	}
	var cooldown *CredentialCooldownTargetError
	if errors.As(err, &cooldown) {
		return &CredentialCooldownError{Message: cooldown.Message}
	}
	return err
}

// RecordAssetCredentialUsage records one usage attempt, updates credential and
// target state, enforces lockout/captcha cooldowns, and returns the new state.
func (s *AssetStore) RecordAssetCredentialUsage(in AssetCredentialUsageInput) (*CredentialUsageResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("asset store unavailable")
	}
	if in.CredentialID <= 0 {
		return nil, &CredentialValidationError{Message: "credential id 必填"}
	}
	result := strings.ToLower(strings.TrimSpace(in.Result))
	if result == "" {
		result = "unknown"
	}
	switch result {
	case "ok", "valid":
		result = "success"
	case "fail", "failed", "invalid":
		result = "failure"
	case "mfa", "otp_required":
		result = "mfa_required"
	}
	if !credentialUsageResults[result] {
		return nil, &CredentialValidationError{Message: "无效的使用结果: " + in.Result}
	}
	method := strings.TrimSpace(in.UseMethod)
	if method == "" {
		method = "login"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	var companyID int64
	var credStatus string
	var credMFA, credCaptcha bool
	var lockoutThreshold, cooldownSeconds int
	err = tx.QueryRow(`SELECT COALESCE(company_id,0), COALESCE(status,''), COALESCE(mfa_required,false),
       COALESCE(captcha_required,false), COALESCE(lockout_threshold,0), COALESCE(cooldown_seconds,0)
FROM asset_credentials WHERE id=$1 AND deleted_at IS NULL`, in.CredentialID).
		Scan(&companyID, &credStatus, &credMFA, &credCaptcha, &lockoutThreshold, &cooldownSeconds)
	if err == sql.ErrNoRows {
		return nil, ErrCredentialNotFound
	}
	if err != nil {
		return nil, err
	}
	if companyID == 0 && in.CompanyID > 0 {
		companyID = in.CompanyID
	}
	if lockoutThreshold <= 0 {
		lockoutThreshold = 3
	}
	if cooldownSeconds <= 0 {
		cooldownSeconds = 900
	}
	if in.AssetID > 0 {
		if _, _, _, err := assetTargetInfo(tx, in.AssetID); err != nil {
			return nil, err
		}
	}
	if in.ServiceAssetID > 0 {
		if _, _, _, err := assetTargetInfo(tx, in.ServiceAssetID); err != nil {
			return nil, err
		}
	}

	now := credentialNow()
	nowStr := formatCredentialTime(now)
	usedAt := nowStr
	if raw := strings.TrimSpace(in.UsedAt); raw != "" {
		if norm := normalizeCredentialTimeString(raw); norm != "" {
			usedAt = norm
		}
	}

	// Locate or create the target row.
	var targetID int64
	var targetStatus, targetCooldown string
	var attempts, failures int
	err = tx.QueryRow(`SELECT id, COALESCE(status,'candidate'),
       COALESCE(to_char(cooldown_until AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),''),
       COALESCE(attempts,0), COALESCE(failure_count,0)
FROM asset_credential_targets
WHERE credential_id=$1 AND COALESCE(asset_id,0)=$2 AND COALESCE(service_asset_id,0)=$3`,
		in.CredentialID, in.AssetID, in.ServiceAssetID).Scan(&targetID, &targetStatus, &targetCooldown, &attempts, &failures)
	if err == sql.ErrNoRows {
		label, domain, svcType, aerr := assetTargetInfo(tx, in.AssetID)
		if aerr != nil {
			return nil, aerr
		}
		if in.AssetID <= 0 && in.ServiceAssetID > 0 {
			label, domain, svcType, aerr = assetTargetInfo(tx, in.ServiceAssetID)
			if aerr != nil {
				return nil, aerr
			}
		}
		if err := tx.QueryRow(`INSERT INTO asset_credential_targets(
    credential_id, asset_id, service_asset_id, target_label, target_domain, service_type,
    status, source, method, mfa_required, captcha_required, lockout_threshold, cooldown_seconds)
VALUES ($1, $2::bigint, $3::bigint, $4, $5, $6, 'unknown', 'usage', $7, $8, $9, $10, $11) RETURNING id`,
			in.CredentialID, opsNullableID(in.AssetID), opsNullableID(in.ServiceAssetID), label, domain, svcType, method,
			credMFA, credCaptcha, lockoutThreshold, cooldownSeconds).Scan(&targetID); err != nil {
			return nil, err
		}
		targetStatus = "unknown"
	} else if err != nil {
		return nil, err
	} else if until, ok := parseCredentialTime(targetCooldown); ok && until.After(now) {
		return nil, &CredentialCooldownTargetError{
			TargetID: targetID, Status: targetStatus, Until: targetCooldown,
			Message: fmt.Sprintf("目标 #%d 处于 %s 冷却期，%s 前禁止再次尝试", targetID, targetStatus, targetCooldown),
		}
	} else if targetStatus == "locked" || targetStatus == "captcha" || targetStatus == "blocked" {
		return nil, &CredentialCooldownTargetError{
			TargetID: targetID, Status: targetStatus,
			Message: fmt.Sprintf("目标 #%d 状态为 %s，请先确认解锁/处理验证码后再尝试", targetID, targetStatus),
		}
	}

	var usageID int64
	if err := tx.QueryRow(`INSERT INTO asset_credential_usages(company_id, task_id, credential_id, asset_id,
    service_asset_id, use_method, result, used_at, notes)
VALUES ($1::bigint, $2::bigint, $3, $4::bigint, $5::bigint, $6, $7, $8::timestamptz, $9) RETURNING id`,
		opsNullableID(companyID), opsNullableID(in.TaskID), in.CredentialID,
		opsNullableID(in.AssetID), opsNullableID(in.ServiceAssetID),
		method, result, usedAt, in.Notes).Scan(&usageID); err != nil {
		return nil, fmt.Errorf("insert credential usage: %w", err)
	}

	attempts++
	newStatus := targetStatus
	cooldownUntil := ""
	newFailures := failures
	newCredStatus := normalizeCredentialStatus(credStatus)
	var lastSuccess any
	verified := false
	switch result {
	case "success":
		newStatus = "valid"
		newFailures = 0
		lastSuccess = nowStr
		verified = true
		newCredStatus = "valid"
	case "failure":
		newFailures++
		newStatus = "invalid"
		if newFailures >= lockoutThreshold {
			newStatus = "locked"
			cooldownUntil = formatCredentialTime(now.Add(time.Duration(cooldownSeconds) * time.Second))
		}
	case "locked":
		newFailures++
		newStatus = "locked"
		cooldownUntil = formatCredentialTime(now.Add(time.Duration(cooldownSeconds) * time.Second))
	case "captcha":
		newStatus = "captcha"
		cooldownUntil = formatCredentialTime(now.Add(time.Duration(cooldownSeconds) * time.Second))
	case "mfa_required":
		newStatus = "mfa_required"
	case "expired":
		newStatus = "expired"
		newCredStatus = "expired"
	case "blocked":
		newStatus = "blocked"
		cooldownUntil = formatCredentialTime(now.Add(time.Duration(cooldownSeconds) * time.Second))
	case "unknown":
		if targetStatus == "candidate" {
			newStatus = "unknown"
		}
	}
	flagMFA := credMFA
	flagCaptcha := credCaptcha
	if result == "mfa_required" {
		flagMFA = true
	}
	if result == "captcha" {
		flagCaptcha = true
	}
	var cooldownParam any
	if cooldownUntil != "" {
		cooldownParam = cooldownUntil
	}
	if _, err := tx.Exec(`UPDATE asset_credential_targets SET
    status=$1, method=$2, attempts=$3, failure_count=$4, last_result=$5, last_attempt_at=$6::timestamptz,
    last_success_at=COALESCE($7::timestamptz, last_success_at),
    verified_at=CASE WHEN $8 THEN $9::timestamptz ELSE verified_at END,
    cooldown_until=$10::timestamptz, mfa_required=CASE WHEN $11 THEN true ELSE mfa_required END,
    captcha_required=CASE WHEN $12 THEN true ELSE captcha_required END,
    lockout_threshold=$13, cooldown_seconds=$14, updated_at=CURRENT_TIMESTAMP WHERE id=$15`,
		newStatus, method, attempts, newFailures, result, nowStr,
		lastSuccess, verified, nowStr, cooldownParam, flagMFA, flagCaptcha,
		lockoutThreshold, cooldownSeconds, targetID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE asset_credentials SET status=$1,
    last_verified_at=CASE WHEN $2 THEN $3::timestamptz ELSE last_verified_at END,
    mfa_required=CASE WHEN $4 THEN true ELSE mfa_required END,
    captcha_required=CASE WHEN $5 THEN true ELSE captcha_required END,
    updated_at=CURRENT_TIMESTAMP WHERE id=$6`,
		newCredStatus, verified, nowStr, flagMFA, flagCaptcha, in.CredentialID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &CredentialUsageResult{
		UsageID: usageID, TargetID: targetID, TargetStatus: newStatus,
		CredentialStatus: newCredStatus, Attempts: attempts, FailureCount: newFailures,
		CooldownUntil: cooldownUntil, LastResult: result,
	}, nil
}

// CredentialSecretExtra fetches the merged secret_extra map (safe fields plus
// encrypted totp_secret / refresh_token / client_secret from the vault) for
// server-side TOTP / token-refresh handlers only.
func (s *AssetStore) CredentialSecretExtra(id int64) (string, map[string]any, error) {
	if s == nil || s.db == nil {
		return "", nil, fmt.Errorf("asset store unavailable")
	}
	var raw string
	var extraVaultID int64
	err := s.db.QueryRow(`SELECT COALESCE(secret_extra,'{}'), COALESCE(extra_vault_id,0) FROM asset_credentials WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&raw, &extraVaultID)
	if err == sql.ErrNoRows {
		return "", nil, ErrCredentialNotFound
	}
	if err != nil {
		return "", nil, err
	}
	norm, _, err := normalizeSecretExtra(raw)
	if err != nil {
		return "", nil, err
	}
	sensitive := ""
	if extraVaultID > 0 {
		if vault := s.secretVault(); vault != nil {
			plain, rerr := vault.RevealCredentialSecret(context.Background(), extraVaultID, "credential-center")
			if rerr != nil {
				return "", nil, fmt.Errorf("读取凭据附加密钥失败: %w", rerr)
			}
			sensitive = plain
		}
	}
	merged := mergeSensitiveSecretExtra(norm, sensitive)
	return norm, merged, nil
}

// RevealCredentialSecret returns the plaintext secret for explicit UI reveal /
// authorized reuse. Vault-backed rows audit the reveal inside the vault store;
// legacy plaintext rows return the stored column directly.
func (s *AssetStore) RevealCredentialSecret(ctx context.Context, id int64, actor string) (string, error) {
	if s == nil || s.db == nil {
		return "", fmt.Errorf("asset store unavailable")
	}
	var vaultID int64
	var legacy string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(vault_credential_id,0), COALESCE(secret_value,'')
FROM asset_credentials WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&vaultID, &legacy)
	if err == sql.ErrNoRows {
		return "", ErrCredentialNotFound
	}
	if err != nil {
		return "", err
	}
	if vaultID > 0 {
		vault := s.secretVault()
		if vault == nil {
			return "", fmt.Errorf("凭据保险库不可用")
		}
		return vault.RevealCredentialSecret(ctx, vaultID, actor)
	}
	if strings.TrimSpace(legacy) == "" {
		return "", &CredentialValidationError{Message: "该凭据未保存明文密钥（可能仅含附加字段）"}
	}
	return legacy, nil
}

// UpdateCredentialToken persists a refreshed OAuth access token, expiry and
// merged secret_extra (rotating the vault-stored secret).
func (s *AssetStore) UpdateCredentialToken(id int64, accessToken, extraJSON, expiresAt string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("asset store unavailable")
	}
	normExtra, _, err := normalizeSecretExtra(extraJSON)
	if err != nil {
		return err
	}
	exp := normalizeCredentialTimeString(expiresAt)
	var expParam any
	if exp != "" {
		expParam = exp
	}
	var vaultID, extraVaultID int64
	var credType, account string
	if err := s.db.QueryRow(`SELECT COALESCE(vault_credential_id,0), COALESCE(extra_vault_id,0),
       COALESCE(credential_type,''), COALESCE(account,'') FROM asset_credentials WHERE id=$1 AND deleted_at IS NULL`, id).
		Scan(&vaultID, &extraVaultID, &credType, &account); err != nil {
		if err == sql.ErrNoRows {
			return ErrCredentialNotFound
		}
		return err
	}
	vault := s.secretVault()
	ctx := context.Background()
	storedExtra := normExtra
	secretCol := accessToken
	storageParam := ""
	hint := ""
	if vault != nil {
		sin := CredentialSecretInput{Kind: credType, Account: account, Secret: accessToken, Note: "oauth refresh"}
		if vaultID > 0 {
			if uerr := vault.UpdateCredentialSecret(ctx, vaultID, sin); uerr != nil {
				return fmt.Errorf("update vault credential secret: %w", uerr)
			}
		} else {
			nid, serr := vault.SaveCredentialSecret(ctx, sin)
			if serr != nil {
				return fmt.Errorf("save vault credential secret: %w", serr)
			}
			vaultID = nid
		}
		secretCol = ""
		storageParam = credentialStorageVault
		hint = credentialSecretHint(accessToken)
		safe, sensitive := splitSensitiveSecretExtra(normExtra)
		storedExtra = safe
		if sensitive != "" {
			esin := CredentialSecretInput{Kind: "key", Account: account, Secret: sensitive, Note: "secret_extra"}
			if extraVaultID > 0 {
				if uerr := vault.UpdateCredentialSecret(ctx, extraVaultID, esin); uerr != nil {
					return fmt.Errorf("update vault credential extra: %w", uerr)
				}
			} else {
				nid, serr := vault.SaveCredentialSecret(ctx, esin)
				if serr != nil {
					return fmt.Errorf("save vault credential extra: %w", serr)
				}
				extraVaultID = nid
			}
		}
	}
	res, err := s.db.Exec(`UPDATE asset_credentials SET
    secret_value=$1, secret_hint=CASE WHEN $2 <> '' THEN $2 ELSE secret_hint END,
    secret_fingerprint=$3, secret_extra=$4, expires_at=COALESCE($5::timestamptz, expires_at),
    vault_credential_id=CASE WHEN $6 > 0 THEN $6 ELSE vault_credential_id END,
    extra_vault_id=CASE WHEN $7 > 0 THEN $7 ELSE extra_vault_id END,
    storage_mode=CASE WHEN $8 <> '' THEN $8 ELSE storage_mode END,
    last_rotated_at=CURRENT_TIMESTAMP,
    status=CASE WHEN status IN ('expired','unknown','invalid') THEN 'valid' ELSE status END,
    updated_at=CURRENT_TIMESTAMP
WHERE id=$9 AND deleted_at IS NULL`, secretCol, hint, opsHashString(accessToken), storedExtra, expParam, vaultID, extraVaultID, storageParam, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrCredentialNotFound
	}
	return nil
}
