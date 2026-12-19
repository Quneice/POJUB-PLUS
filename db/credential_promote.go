package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/chu0119/pojun/intel"
)

// This file guarantees that credentials obtained by AI (record_asset_intel,
// record_asset_credential, insert_assets.auth, automatic tool/traffic
// extraction) are persisted into asset_credentials — the credential center —
// not only into asset_intel_items.

func attributeInt(m map[string]any, keys ...string) int64 {
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch n := v.(type) {
		case float64:
			return int64(n)
		case json.Number:
			if i, err := n.Int64(); err == nil {
				return i
			}
		case int:
			return int64(n)
		case int64:
			return n
		case string:
			if i, ok := numericInt64(n); ok {
				return i
			}
		}
	}
	return 0
}

func attributeString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func attributeBool(m map[string]any, keys ...string) bool {
	for _, key := range keys {
		v, ok := m[key]
		if !ok {
			continue
		}
		switch b := v.(type) {
		case bool:
			if b {
				return true
			}
		case float64:
			if b != 0 {
				return true
			}
		case string:
			if strings.EqualFold(strings.TrimSpace(b), "true") || b == "1" {
				return true
			}
		}
	}
	return false
}

func numericInt64(raw string) (int64, bool) {
	var n int64
	if raw == "" {
		return 0, false
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int64(r-'0')
	}
	return n, true
}

func parseAttributesMap(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}
	}
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil {
		return map[string]any{}
	}
	return m
}

func hostFromRawURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	return ""
}

var cookieSecretRe = regexp.MustCompile(`(?i)^(?:phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|sessionid|session_id|rememberme|_session_id|sid|auth_token)=`)

func inferCredentialType(secret, hint, title string) string {
	hint = strings.ToLower(strings.TrimSpace(hint))
	switch hint {
	case "", "credential", "凭据", "密码", "口令":
	case "basic":
		return "password"
	case "bearer":
		return "token"
	case "secret", "private_key":
		return "key"
	default:
		return hint
	}
	lowTitle := strings.ToLower(title)
	trimmed := strings.TrimSpace(secret)
	lower := strings.ToLower(trimmed)
	if cookieSecretRe.MatchString(trimmed) || strings.Contains(lowTitle, "cookie") || strings.Contains(lowTitle, "session") || strings.Contains(lowTitle, "会话") {
		return "cookie"
	}
	if strings.Count(trimmed, ".") == 2 && strings.HasPrefix(trimmed, "eyJ") {
		return "token"
	}
	if strings.Contains(trimmed, "-----BEGIN") && strings.Contains(lower, "private key") {
		return "key"
	}
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		if len(trimmed) == 32 || len(trimmed) == 40 || len(trimmed) == 64 {
			isHex := true
			for _, r := range lower {
				if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
					isHex = false
					break
				}
			}
			if isHex && (strings.Contains(lowTitle, "hash") || strings.Contains(lowTitle, "哈希")) {
				return "hash"
			}
		}
	}
	return "password"
}

func intelStatusToCredentialStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "verified", "confirmed":
		return "valid"
	case "invalid":
		return "invalid"
	case "stale":
		return "expired"
	case "dismissed":
		return "disabled"
	default:
		return "unknown"
	}
}

func titleCredentialHints(title string) (account, domain, credType string) {
	parts := strings.FieldsFunc(title, func(r rune) bool { return r == '·' || r == '・' })
	if len(parts) < 2 {
		return "", "", ""
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) >= 3 {
		credType = strings.ToLower(parts[1])
		who := parts[2]
		if at := strings.LastIndex(who, "@"); at > 0 {
			return who[:at], who[at+1:], credType
		}
		return who, "", credType
	}
	return "", "", strings.ToLower(parts[1])
}

type intelCredentialFields struct {
	account    string
	domain     string
	credType   string
	secret     string
	expiresAt  string
	extra      map[string]any
	mfa        bool
	captcha    bool
	lockout    int
	cooldown   int
	sourceRole string
}

var intelExtraKeys = []string{
	"totp_secret", "totp_issuer", "totp_account", "refresh_token", "token_url",
	"client_id", "client_secret", "scope", "token_auth", "mfa_required",
	"captcha_required", "lockout_threshold", "cooldown_seconds", "expires_at",
	"label", "protocol", "endpoint",
}

func copyCredentialExtra(attrs map[string]any, parsed map[string]any) map[string]any {
	extra := map[string]any{}
	for k, v := range attrs {
		if k == "credential_id" || k == "credential_ids" {
			continue
		}
		extra[k] = v
	}
	if parsed != nil {
		for _, key := range append(append([]string{}, intelExtraKeys...), "notes", "description") {
			if v, ok := parsed[key]; ok && v != nil && v != "" {
				extra[key] = v
			}
		}
	}
	return extra
}

func intelCredentialType(attrs map[string]any, fields map[string]any) string {
	if fields != nil {
		if v := attributeString(fields, "credential_type", "type"); v != "" {
			return v
		}
	}
	return attributeString(attrs, "credential_type", "cred_type", "type")
}

func collectCredentialFieldsFromMap(m map[string]any, attrs map[string]any, inheritedAccount, inheritedDomain string) []intelCredentialFields {
	lower := map[string]any{}
	for k, v := range m {
		lower[strings.ToLower(strings.TrimSpace(k))] = v
	}
	account := attributeString(lower, "username", "user", "account", "login", "uid")
	if account == "" {
		account = inheritedAccount
	}
	domain := attributeString(lower, "domain", "host", "hostname", "target")
	endpoint := attributeString(lower, "endpoint", "url")
	if domain == "" && endpoint != "" {
		domain = hostFromRawURL(endpoint)
	}
	if domain == "" {
		domain = inheritedDomain
	}
	hint := intelCredentialType(attrs, lower)
	expires := attributeString(lower, "expires_at", "expiry")
	extra := copyCredentialExtra(attrs, lower)
	if account != "" {
		extra["account"] = account
	}
	if domain != "" {
		extra["domain"] = domain
	}
	base := intelCredentialFields{
		account: account, domain: normalizeCredentialHost(domain), expiresAt: expires,
		extra: extra, mfa: attributeBool(lower, "mfa_required", "mfa"),
		captcha:  attributeBool(lower, "captcha_required", "captcha"),
		lockout:  int(attributeInt(lower, "lockout_threshold")),
		cooldown: int(attributeInt(lower, "cooldown_seconds")),
	}
	var out []intelCredentialFields
	appendSecret := func(secret, typHint string) {
		secret = strings.TrimSpace(secret)
		if secret == "" {
			return
		}
		item := base
		item.secret = secret
		item.credType = inferCredentialType(secret, typHint, "")
		out = append(out, item)
	}
	if pwd := attributeString(lower, "password", "passwd", "pwd", "pass", "passcode", "密码", "口令"); pwd != "" {
		appendSecret(pwd, hint)
	}
	if tok := attributeString(lower, "token", "access_token", "api_key", "apikey", "secret_key"); tok != "" {
		appendSecret(tok, "token")
	}
	if cookie := attributeString(lower, "cookie", "session_cookie", "cookies"); cookie != "" {
		appendSecret(cookie, "cookie")
	}
	if hash := attributeString(lower, "hash", "ntlm_hash", "password_hash"); hash != "" {
		appendSecret(hash, "hash")
	}
	if len(out) == 0 {
		if sec := attributeString(lower, "secret_value", "secret"); sec != "" {
			appendSecret(sec, hint)
		}
	}
	return out
}

func credentialFieldsFromValueJSON(value string, attrs map[string]any) []intelCredentialFields {
	trimmed := strings.TrimSpace(value)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return nil
	}
	var root any
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		return nil
	}
	var out []intelCredentialFields
	var walk func(any, int, string, string)
	walk = func(v any, depth int, inheritedAccount, inheritedDomain string) {
		if depth > 10 || len(out) >= 100 {
			return
		}
		switch node := v.(type) {
		case []any:
			for _, item := range node {
				walk(item, depth+1, inheritedAccount, inheritedDomain)
			}
		case map[string]any:
			fields := collectCredentialFieldsFromMap(node, attrs, inheritedAccount, inheritedDomain)
			if len(fields) > 0 {
				out = append(out, fields...)
				if len(out) >= 100 {
					out = out[:100]
					return
				}
			}
			account := attributeString(node, "username", "user", "account", "login", "uid")
			if account == "" {
				account = inheritedAccount
			}
			domain := attributeString(node, "domain", "host", "hostname", "target")
			if domain == "" {
				domain = inheritedDomain
			}
			keys := make([]string, 0, len(node))
			for k := range node {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				switch child := node[k].(type) {
				case map[string]any, []any:
					walk(child, depth+1, account, domain)
				}
			}
		}
	}
	walk(root, 0, "", "")
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func credentialInputsFromIntel(in AssetIntelItemInput, attrs map[string]any) []AssetCredentialInput {
	companyID := in.CompanyID
	if companyID <= 0 {
		companyID = attributeInt(attrs, "company_id")
	}
	targetAssetID := in.RelatedAssetID
	if targetAssetID <= 0 {
		targetAssetID = attributeInt(attrs, "target_asset_id", "asset_id")
	}
	titleAccount, titleDomain, titleType := titleCredentialHints(in.Title)
	attrAccount := attributeString(attrs, "account", "username", "user", "login", "uid")
	if attrAccount == "" {
		attrAccount = titleAccount
	}
	attrDomain := attributeString(attrs, "domain", "host", "hostname", "target")
	if attrDomain == "" {
		attrDomain = hostFromRawURL(in.SourceURL)
	}
	if attrDomain == "" {
		attrDomain = titleDomain
	}
	attrType := attributeString(attrs, "credential_type", "cred_type", "type")
	if attrType == "" {
		attrType = titleType
	}
	status := intelStatusToCredentialStatus(in.Status)
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = "intel"
	}
	baseExtra := copyCredentialExtra(attrs, nil)

	fields := credentialFieldsFromValueJSON(in.Value, attrs)
	if len(fields) == 0 {
		secret := attributeString(attrs, "secret_value", "password", "passwd", "pwd", "pass", "secret", "token", "cookie", "hash")
		if secret == "" {
			secret = strings.TrimSpace(in.Value)
		}
		if secret == "" {
			return nil
		}
		// Skip pure JSON blobs that did not contain any recognized credential field.
		if strings.HasPrefix(secret, "{") || strings.HasPrefix(secret, "[") {
			return nil
		}
		account := attrAccount
		credType := inferCredentialType(secret, attrType, in.Title)
		if account == "" && strings.Count(secret, ":") == 1 && !strings.ContainsAny(secret, " \t\r\n") {
			parts := strings.SplitN(secret, ":", 2)
			if parts[0] != "" && parts[1] != "" {
				account = parts[0]
				secret = parts[1]
			}
		}
		fields = []intelCredentialFields{{
			account: account, domain: normalizeCredentialHost(attrDomain), credType: credType, secret: secret,
			expiresAt: attributeString(attrs, "expires_at", "expiry"), extra: baseExtra,
			mfa: attributeBool(attrs, "mfa_required", "mfa"), captcha: attributeBool(attrs, "captcha_required", "captcha"),
			lockout: int(attributeInt(attrs, "lockout_threshold")), cooldown: int(attributeInt(attrs, "cooldown_seconds")),
		}}
	}
	// Fill defaults from the intel-level context and build credential inputs.
	var out []AssetCredentialInput
	for _, f := range fields {
		if f.secret == "" {
			continue
		}
		dom := f.domain
		if dom == "" {
			dom = normalizeCredentialHost(attrDomain)
		}
		account := f.account
		if account == "" {
			account = attrAccount
		}
		typ := f.credType
		if typ == "" {
			typ = inferCredentialType(f.secret, attrType, in.Title)
		}
		extra := f.extra
		if extra == nil {
			extra = copyCredentialExtra(attrs, nil)
		}
		extraJSON, _ := json.Marshal(extra)
		out = append(out, AssetCredentialInput{
			CompanyID: companyID, FirstTaskID: in.TaskID, CredentialType: typ,
			Account: account, Domain: dom, SecretValue: f.secret,
			SecretExtra: string(extraJSON), TargetAssetID: targetAssetID,
			Source: source, Status: status, Notes: in.Title,
			ExpiresAt: f.expiresAt, LockoutThreshold: f.lockout, CooldownSeconds: f.cooldown,
			MFARequired: f.mfa, CaptchaRequired: f.captcha,
		})
	}
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func credentialDomainAndCompanyFromAssetTx(tx *sql.Tx, assetID int64) (string, int64) {
	if assetID <= 0 {
		return "", 0
	}
	var domain, ip, rawURL string
	var company sql.NullInt64
	if err := tx.QueryRow(`SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,''), company_id FROM assets WHERE id=$1`, assetID).
		Scan(&domain, &ip, &rawURL, &company); err != nil {
		return "", 0
	}
	host := domain
	if host == "" {
		host = ip
	}
	if host == "" && rawURL != "" {
		host = hostFromRawURL(rawURL)
	}
	var cid int64
	if company.Valid {
		cid = company.Int64
	}
	return normalizeCredentialHost(host), cid
}

// promoteCredentialIntelTx stores any credential-typed intel item into the
// credential center within the caller's transaction, then links the intel row
// via attributes.credential_id so repeated writes are idempotent and mirror
// rows (which already carry credential_id) are skipped. The intel row's value
// is redacted to a mask afterwards so the plaintext secret only lives in vault.
func promoteCredentialIntelTx(tx *sql.Tx, vault CredentialSecretVault, in AssetIntelItemInput, intelID int64) (int64, error) {
	if intel.NormalizeType(in.IntelType) != intel.TypeCredential {
		return 0, nil
	}
	attrs := parseAttributesMap(in.Attributes)
	if existing := attributeInt(attrs, "credential_id"); existing > 0 {
		return existing, nil
	}
	inputs := credentialInputsFromIntel(in, attrs)
	if len(inputs) == 0 {
		return 0, nil
	}
	if in.CompanyID <= 0 && in.TaskID > 0 {
		for i := range inputs {
			if inputs[i].CompanyID <= 0 {
				inputs[i].CompanyID = companyIDForTask(tx, in.TaskID)
			}
		}
	}
	assetID := in.RelatedAssetID
	if assetID <= 0 {
		assetID = attributeInt(attrs, "target_asset_id", "asset_id")
	}
	if assetID > 0 {
		dom, company := credentialDomainAndCompanyFromAssetTx(tx, assetID)
		for i := range inputs {
			if inputs[i].Domain == "" {
				inputs[i].Domain = dom
			}
			if inputs[i].CompanyID <= 0 && company > 0 {
				inputs[i].CompanyID = company
			}
			if inputs[i].TargetAssetID <= 0 {
				inputs[i].TargetAssetID = assetID
			}
		}
	}
	ctx := context.Background()
	var firstID int64
	ids := make([]int64, 0, len(inputs))
	for _, ci := range inputs {
		prepared, perr := prepareCredentialSecretWrite(ctx, vault, ci.SecretValue, ci.SecretExtra)
		if perr != nil {
			return 0, perr
		}
		id, _, err := upsertAssetCredentialTx(tx, vault, ci, prepared)
		if err != nil {
			return 0, err
		}
		if id > 0 {
			if firstID == 0 {
				firstID = id
			}
			ids = append(ids, id)
		}
	}
	if firstID == 0 {
		return 0, nil
	}
	attrs["credential_id"] = firstID
	if len(ids) > 1 {
		attrs["credential_ids"] = ids
	}
	stripSensitiveIntelAttributes(attrs)
	if encoded, err := json.Marshal(attrs); err == nil {
		if _, err := tx.Exec(`UPDATE asset_intel_items SET attributes=$1, value=$2, updated_at=CURRENT_TIMESTAMP WHERE id=$3`,
			string(encoded), maskIntelValue(in.Value), intelID); err != nil {
			return 0, err
		}
	}
	return firstID, nil
}

// sensitiveIntelAttrKeys are credential-bearing fields that must never be
// echoed back in intel item attributes once promoted into the credential center.
var sensitiveIntelAttrKeys = []string{
	"totp_secret", "refresh_token", "client_secret", "secret_value",
	"password", "passwd", "pwd", "pass", "passcode", "secret", "token",
	"access_token", "api_key", "apikey", "secret_key", "cookie", "cookies",
	"session_cookie", "hash", "ntlm_hash", "password_hash", "private_key",
}

func stripSensitiveIntelAttributes(attrs map[string]any) {
	if attrs == nil {
		return
	}
	for _, key := range sensitiveIntelAttrKeys {
		delete(attrs, key)
	}
}

// companyIDForTask resolves a task's company inside a transaction.
func companyIDForTask(tx *sql.Tx, taskID int64) int64 {
	if tx == nil || taskID <= 0 {
		return 0
	}
	var company sql.NullInt64
	_ = tx.QueryRow(`SELECT company_id FROM tasks WHERE id=$1`, taskID).Scan(&company)
	if company.Valid {
		return company.Int64
	}
	return 0
}

// BackfillCredentialsFromCredentialIntel promotes existing credential intel rows
// that were written before intel→credential auto-promotion existed. Idempotent:
// linked rows are skipped and upserts dedupe by fingerprint.
func (s *AssetStore) BackfillCredentialsFromCredentialIntel() (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	vault := s.secretVault()
	promoted := 0
	var lastID int64
	for {
		rows, err := s.db.Query(`
SELECT id, COALESCE(company_id,0), COALESCE(task_id,0), intel_type, title, value,
       COALESCE(attributes,'{}'), COALESCE(source,''), COALESCE(source_url,''),
       COALESCE(confidence,1), COALESCE(sensitivity,'medium'), COALESCE(related_asset_id,0),
       COALESCE(status,'new'), COALESCE(to_char(collected_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),'')
FROM asset_intel_items WHERE id > $1 AND intel_type='credential' ORDER BY id LIMIT 200`, lastID)
		if err != nil {
			return promoted, err
		}
		type intelRow struct {
			id  int64
			in  AssetIntelItemInput
			raw string
		}
		var batch []intelRow
		for rows.Next() {
			var r intelRow
			if err := rows.Scan(&r.id, &r.in.CompanyID, &r.in.TaskID, &r.in.IntelType, &r.in.Title,
				&r.in.Value, &r.in.Attributes, &r.in.Source, &r.in.SourceURL,
				&r.in.Confidence, &r.in.Sensitivity, &r.in.RelatedAssetID, &r.in.Status, &r.raw); err != nil {
				rows.Close()
				return promoted, err
			}
			batch = append(batch, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return promoted, err
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}
		for _, r := range batch {
			lastID = r.id
		}
		tx, err := s.db.Begin()
		if err != nil {
			return promoted, err
		}
		for _, r := range batch {
			credID, err := promoteCredentialIntelTx(tx, vault, r.in, r.id)
			if err != nil {
				tx.Rollback()
				return promoted, err
			}
			if credID > 0 {
				promoted++
			}
		}
		if err := tx.Commit(); err != nil {
			return promoted, err
		}
	}
	return promoted, nil
}

// MigratePlaintextCredentialsToVault moves legacy plaintext secrets (and
// sensitive secret_extra keys) into the vault. Idempotent; returns migrated rows.
func (s *AssetStore) MigratePlaintextCredentialsToVault(ctx context.Context) (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	vault := s.secretVault()
	if vault == nil {
		return 0, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, COALESCE(first_task_id,0), COALESCE(target_asset_id,0), COALESCE(credential_type,''), COALESCE(account,''),
       COALESCE(secret_value,''), COALESCE(secret_extra,'{}'), COALESCE(notes,''),
       COALESCE(vault_credential_id,0), COALESCE(extra_vault_id,0)
FROM asset_credentials
WHERE deleted_at IS NULL AND (COALESCE(vault_credential_id,0)=0 OR COALESCE(extra_vault_id,0)=0)
  AND (TRIM(COALESCE(secret_value,'')) <> '' OR COALESCE(secret_extra,'{}') <> '{}')
ORDER BY id LIMIT 500`)
	if err != nil {
		return 0, err
	}
	type legacyRow struct {
		id, taskID, assetID, vaultID, extraVaultID int64
		credType, account, secret, extra, notes    string
	}
	var batch []legacyRow
	for rows.Next() {
		var r legacyRow
		if err := rows.Scan(&r.id, &r.taskID, &r.assetID, &r.credType, &r.account, &r.secret, &r.extra, &r.notes, &r.vaultID, &r.extraVaultID); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	migrated := 0
	for _, r := range batch {
		safeExtra, sensitive := splitSensitiveSecretExtra(r.extra)
		vaultID, extraID := r.vaultID, r.extraVaultID
		changed := false
		if r.secret != "" && vaultID == 0 {
			id, err := vault.SaveCredentialSecret(ctx, CredentialSecretInput{
				TaskID: r.taskID, AssetID: r.assetID, Kind: r.credType, Account: r.account,
				Secret: r.secret, Note: "migrated plaintext credential", Meta: r.extra,
			})
			if err != nil {
				log.Printf("[credentials] migrate #%d secret failed: %v", r.id, err)
				continue
			}
			vaultID = id
			changed = true
		}
		if sensitive != "" && extraID == 0 {
			id, err := vault.SaveCredentialSecret(ctx, CredentialSecretInput{
				TaskID: r.taskID, AssetID: r.assetID, Kind: "key", Account: r.account,
				Secret: sensitive, Note: "migrated credential extra",
			})
			if err != nil {
				log.Printf("[credentials] migrate #%d extra failed: %v", r.id, err)
				continue
			}
			extraID = id
			changed = true
		}
		if !changed {
			continue
		}
		if _, err := s.db.ExecContext(ctx, `
UPDATE asset_credentials SET secret_value='', secret_hint=$1, secret_extra=$2,
    storage_mode='vault', vault_credential_id=$3, extra_vault_id=$4, updated_at=CURRENT_TIMESTAMP
WHERE id=$5`, credentialSecretHint(r.secret), safeExtra, vaultID, extraID, r.id); err != nil {
			log.Printf("[credentials] migrate #%d update failed: %v", r.id, err)
			continue
		}
		migrated++
	}
	return migrated, nil
}
