package db

import (
	"context"
	"encoding/json"
	"strings"
)

// CredentialSecretVault abstracts encrypted secret storage for credential-center
// rows. The server adapts vault.Store (XChaCha20-Poly1305, audit-logged reveal)
// onto this interface; db tests without a vault fall back to plaintext columns.
//
// 12：凭据中心的 secret_value 与 secret_extra 中的敏感字段（totp_secret /
// refresh_token / client_secret）不再明文落 asset_credentials，而是加密进 vault，
// 表里只保存 vault 凭据 id 与掩码提示。接口只返回掩码与 has_* 标志，取明文必须走
// RevealCredentialSecret（写审计）。
type CredentialSecretVault interface {
	SaveCredentialSecret(ctx context.Context, in CredentialSecretInput) (int64, error)
	UpdateCredentialSecret(ctx context.Context, id int64, in CredentialSecretInput) error
	RevealCredentialSecret(ctx context.Context, id int64, actor string) (string, error)
	DeleteCredentialSecret(ctx context.Context, id int64, actor string) error
}

// CredentialSecretInput describes one encrypted secret saved into the vault.
type CredentialSecretInput struct {
	TaskID  int64
	AssetID int64
	Kind    string
	Account string
	Secret  string
	Note    string
	Meta    string // non-secret JSON metadata
}

const (
	credentialStorageVault     = "vault"
	credentialStoragePlaintext = "plaintext"
)

// SetCredentialSecretVault wires encrypted secret storage onto the shared DB.
// Assets() derives fresh AssetStores from this DB, so setting it once at server
// startup reaches every caller.
func (d *DB) SetCredentialSecretVault(v CredentialSecretVault) { d.credVault = v }

// CredentialSecretVault returns the configured secret vault (nil = plaintext
// fallback for tests/standalone stores).
func (d *DB) CredentialSecretVault() CredentialSecretVault {
	if d == nil {
		return nil
	}
	return d.credVault
}

func (s *AssetStore) secretVault() CredentialSecretVault {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.credVault
}

// credentialSecretHint mirrors vault.Store's mask format: **** + last 2 runes.
func credentialSecretHint(secret string) string {
	r := []rune(secret)
	switch {
	case len(r) == 0:
		return ""
	case len(r) <= 4:
		return "****"
	default:
		return "****" + string(r[len(r)-2:])
	}
}

// credentialSensitiveExtraKeys are secret_extra fields that must not be stored
// or returned in plaintext: they move into the vault as a separate encrypted
// JSON blob and are only merged back for server-side TOTP/OAuth refresh use.
var credentialSensitiveExtraKeys = []string{"totp_secret", "refresh_token", "client_secret"}

// splitSensitiveSecretExtra separates sensitive keys from a secret_extra JSON
// object. The safe JSON keeps non-secret fields plus boolean markers
// (totp_configured / refresh_configured) so the UI can show capabilities without
// ever seeing the secrets. Invalid/non-object input is returned untouched as
// safe (callers validate where needed).
func splitSensitiveSecretExtra(raw string) (safeJSON string, sensitiveJSON string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return "{}", ""
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return trimmed, ""
	}
	sens := map[string]any{}
	for _, key := range credentialSensitiveExtraKeys {
		v, ok := obj[key]
		if !ok {
			continue
		}
		delete(obj, key)
		s, isStr := v.(string)
		if !isStr || strings.TrimSpace(s) == "" {
			continue
		}
		sens[key] = s
		if key == "totp_secret" {
			obj["totp_configured"] = true
		}
		if key == "refresh_token" {
			obj["refresh_configured"] = true
		}
	}
	safe, err := json.Marshal(obj)
	if err != nil {
		return "{}", ""
	}
	if len(sens) == 0 {
		return string(safe), ""
	}
	sensRaw, err := json.Marshal(sens)
	if err != nil {
		return string(safe), ""
	}
	return string(safe), string(sensRaw)
}

// sanitizeCredentialExtraForView strips sensitive keys from a stored
// secret_extra object and reports TOTP / refresh capability flags. Legacy rows
// written before vault migration still carry these keys inline; they are
// redacted here so API responses never echo them.
func sanitizeCredentialExtraForView(raw string) (safeJSON string, totp bool, refresh bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}", false, false
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "{}", false, false
	}
	for _, key := range credentialSensitiveExtraKeys {
		v, ok := obj[key]
		if !ok {
			continue
		}
		if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
			if key == "totp_secret" {
				totp = true
			}
			if key == "refresh_token" {
				refresh = true
			}
		}
		delete(obj, key)
	}
	if v, ok := obj["totp_configured"].(bool); ok && v {
		totp = true
	}
	if v, ok := obj["refresh_configured"].(bool); ok && v {
		refresh = true
	}
	safe, err := json.Marshal(obj)
	if err != nil {
		return "{}", totp, refresh
	}
	return string(safe), totp, refresh
}

// mergeSensitiveSecretExtra merges vault-held sensitive keys back into the safe
// secret_extra map (server-side TOTP / token refresh use only).
func mergeSensitiveSecretExtra(safeJSON, sensitiveJSON string) map[string]any {
	out := map[string]any{}
	parseInto := func(raw string, overwrite bool) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed == "{}" {
			return
		}
		var obj map[string]any
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil || obj == nil {
			return
		}
		for k, v := range obj {
			if _, exists := out[k]; exists && !overwrite {
				continue
			}
			out[k] = v
		}
	}
	parseInto(safeJSON, true)
	parseInto(sensitiveJSON, true)
	return out
}
