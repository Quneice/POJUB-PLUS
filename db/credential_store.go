package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/chu0119/pojun/credentialsec"
)

// AssetCredentialInput is one reusable credential in the credential center.
// SecretValue is encrypted into the vault when a vault is wired; otherwise it
// falls back to the legacy plaintext column (tests / standalone stores).
type AssetCredentialInput struct {
	CompanyID         int64
	FirstTaskID       int64
	CredentialType    string
	Account           string
	Domain            string
	SecretValue       string
	SecretExtra       string
	SecretFingerprint string
	StorageMode       string
	TargetAssetID     int64
	Source            string
	SourceAssetID     int64
	Status            string
	ExpiresAt         string
	LockoutThreshold  int
	CooldownSeconds   int
	MFARequired       bool
	CaptchaRequired   bool
	Notes             string
}

// AssetCredentialUsageInput records a credential use on an asset.
type AssetCredentialUsageInput struct {
	CompanyID      int64
	TaskID         int64
	CredentialID   int64
	AssetID        int64
	ServiceAssetID int64
	UseMethod      string
	Result         string
	UsedAt         string
	Notes          string
}

// CredentialCooldownError is the legacy cooldown error returned by
// RecordAssetCredentialUsageStatus (kept for callers/tests that only need the
// error form). New code uses CredentialCooldownTargetError via
// RecordAssetCredentialUsage.
type CredentialCooldownError struct{ Message string }

func (e *CredentialCooldownError) Error() string { return e.Message }

// UpsertAssetCredential creates or updates one credential (dedup by company +
// account + domain + secret fingerprint) and mirrors it into asset_intel_items.
// Secret material goes to the vault when one is wired; the intel mirror only
// stores a masked value + normalized dedup key.
func (s *AssetStore) UpsertAssetCredential(in AssetCredentialInput) (int64, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("asset store unavailable")
	}
	vault := s.secretVault()
	ctx := context.Background()
	// Save/refresh the encrypted secret before opening the tx so validation
	// failures never touch the vault.
	prepared, err := prepareCredentialSecretWrite(ctx, vault, in.SecretValue, in.SecretExtra)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	id, _, err := upsertAssetCredentialTx(tx, vault, in, prepared)
	if err != nil {
		return 0, err
	}
	// Mirror failures are logged but never block saving the credential itself.
	if mirErr := mirrorCredentialIntelTx(tx, id, in); mirErr != nil {
		log.Printf("[asset-credentials] mirror credential #%d into intel center failed: %v", id, mirErr)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// preparedSecret holds the vault-split form of a credential write.
type preparedSecret struct {
	useVault      bool
	safeExtra     string
	sensitiveJSON string
	secretHint    string
}

func prepareCredentialSecretWrite(ctx context.Context, vault CredentialSecretVault, secret, rawExtra string) (preparedSecret, error) {
	p := preparedSecret{safeExtra: opsDefault(strings.TrimSpace(rawExtra), "{}")}
	if secret != "" {
		p.secretHint = credentialSecretHint(secret)
	}
	if vault == nil {
		return p, nil
	}
	p.useVault = true
	p.safeExtra, p.sensitiveJSON = splitSensitiveSecretExtra(rawExtra)
	return p, nil
}

func credentialExtraVaultMeta(in CredentialSecretInput) string {
	meta := map[string]any{"purpose": "credential_extra"}
	if strings.TrimSpace(in.Meta) != "" {
		var extra map[string]any
		if json.Unmarshal([]byte(in.Meta), &extra) == nil && extra != nil {
			for k, v := range extra {
				meta[k] = v
			}
		}
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// upsertAssetCredentialTx inserts or updates one credential row. The vault
// secret is written/updated through the CredentialSecretVault when present; the
// row keeps only the vault id, masked hint and non-sensitive secret_extra.
func upsertAssetCredentialTx(tx *sql.Tx, vault CredentialSecretVault, in AssetCredentialInput, prepared preparedSecret) (int64, bool, error) {
	ctx := context.Background()
	credType := opsDefault(strings.ToLower(strings.TrimSpace(in.CredentialType)), "other")
	status := opsNormalizeCredentialStatus(in.Status)
	secret := in.SecretValue
	fingerprint := in.SecretFingerprint
	if fingerprint == "" && secret != "" {
		fingerprint = opsHashString(secret)
	}
	expiresAt := normalizeCredentialTimeString(in.ExpiresAt)
	if expiresAt == "" && secret != "" {
		if exp, ok := credentialsec.InferJWTExpiry(secret); ok {
			expiresAt = formatCredentialTime(exp)
		}
	}
	useVault := vault != nil && prepared.useVault
	secretCol := secret
	storage := opsDefault(strings.TrimSpace(in.StorageMode), credentialStoragePlaintext)
	secretHint := ""
	if useVault {
		secretCol = ""
		storage = credentialStorageVault
		secretHint = prepared.secretHint
	}
	safeExtra := opsDefault(strings.TrimSpace(prepared.safeExtra), "{}")
	if !useVault {
		safeExtra = opsDefault(strings.TrimSpace(in.SecretExtra), "{}")
	}
	expiresParam := any(nil)
	if expiresAt != "" {
		expiresParam = expiresAt
	}

	var id, vaultID, extraVaultID int64
	err := tx.QueryRow(`
SELECT id, COALESCE(vault_credential_id,0), COALESCE(extra_vault_id,0) FROM asset_credentials
WHERE COALESCE(company_id,0)=$1 AND account=$2 AND domain=$3
  AND secret_fingerprint=$4 AND deleted_at IS NULL
LIMIT 1`, in.CompanyID, in.Account, in.Domain, fingerprint).Scan(&id, &vaultID, &extraVaultID)
	if err == nil {
		if useVault && secret != "" {
			sin := CredentialSecretInput{
				TaskID: in.FirstTaskID, AssetID: in.TargetAssetID, Kind: credType,
				Account: in.Account, Secret: secret, Note: in.Notes,
				Meta: credentialExtraVaultMeta(CredentialSecretInput{TaskID: in.FirstTaskID, AssetID: in.TargetAssetID, Meta: in.SecretExtra}),
			}
			if vaultID > 0 {
				if uerr := vault.UpdateCredentialSecret(ctx, vaultID, sin); uerr != nil {
					return 0, false, fmt.Errorf("update vault credential secret: %w", uerr)
				}
			} else {
				nid, serr := vault.SaveCredentialSecret(ctx, sin)
				if serr != nil {
					return 0, false, fmt.Errorf("save vault credential secret: %w", serr)
				}
				vaultID = nid
			}
			storage = credentialStorageVault
		}
		if useVault && prepared.sensitiveJSON != "" {
			sin := CredentialSecretInput{
				TaskID: in.FirstTaskID, AssetID: in.TargetAssetID, Kind: "key",
				Account: in.Account, Secret: prepared.sensitiveJSON, Note: "secret_extra",
			}
			if extraVaultID > 0 {
				if uerr := vault.UpdateCredentialSecret(ctx, extraVaultID, sin); uerr != nil {
					return 0, false, fmt.Errorf("update vault credential extra: %w", uerr)
				}
			} else {
				nid, serr := vault.SaveCredentialSecret(ctx, sin)
				if serr != nil {
					return 0, false, fmt.Errorf("save vault credential extra: %w", serr)
				}
				extraVaultID = nid
			}
			storage = credentialStorageVault
		}
		storageParam := ""
		if storage == credentialStorageVault {
			storageParam = credentialStorageVault
		}
		if _, err := tx.Exec(`
UPDATE asset_credentials
SET last_seen_at=CURRENT_TIMESTAMP,
    updated_at=CURRENT_TIMESTAMP,
    status=$1,
    source=COALESCE(NULLIF(source,''), $2),
    secret_extra=CASE WHEN $3 <> '{}' THEN $3 ELSE secret_extra END,
    expires_at=COALESCE($4::timestamptz, expires_at),
    lockout_threshold=CASE WHEN $5 > 0 THEN $5 ELSE lockout_threshold END,
    cooldown_seconds=CASE WHEN $6 > 0 THEN $6 ELSE cooldown_seconds END,
    mfa_required=CASE WHEN $7 THEN true ELSE mfa_required END,
    captcha_required=CASE WHEN $8 THEN true ELSE captcha_required END,
    secret_value=CASE WHEN $9 THEN '' ELSE secret_value END,
    secret_fingerprint=CASE WHEN $10 <> '' THEN $10 ELSE secret_fingerprint END,
    secret_hint=CASE WHEN $11 <> '' THEN $11 ELSE secret_hint END,
    storage_mode=CASE WHEN $12 <> '' THEN $12 ELSE storage_mode END,
    vault_credential_id=CASE WHEN $13 > 0 THEN $13 ELSE vault_credential_id END,
    extra_vault_id=CASE WHEN $14 > 0 THEN $14 ELSE extra_vault_id END
WHERE id=$15`, status, in.Source, safeExtra, expiresParam,
			in.LockoutThreshold, in.CooldownSeconds, in.MFARequired, in.CaptchaRequired,
			useVault && secret != "", fingerprint, secretHint, storageParam, vaultID, extraVaultID, id); err != nil {
			return 0, false, err
		}
		return id, false, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, err
	}

	if useVault && secret != "" {
		sin := CredentialSecretInput{
			TaskID: in.FirstTaskID, AssetID: in.TargetAssetID, Kind: credType,
			Account: in.Account, Secret: secret, Note: in.Notes,
			Meta: credentialExtraVaultMeta(CredentialSecretInput{TaskID: in.FirstTaskID, AssetID: in.TargetAssetID, Meta: in.SecretExtra}),
		}
		nid, serr := vault.SaveCredentialSecret(ctx, sin)
		if serr != nil {
			return 0, false, fmt.Errorf("save vault credential secret: %w", serr)
		}
		vaultID = nid
	}
	if useVault && prepared.sensitiveJSON != "" {
		sin := CredentialSecretInput{
			TaskID: in.FirstTaskID, AssetID: in.TargetAssetID, Kind: "key",
			Account: in.Account, Secret: prepared.sensitiveJSON, Note: "secret_extra",
		}
		nid, serr := vault.SaveCredentialSecret(ctx, sin)
		if serr != nil {
			return 0, false, fmt.Errorf("save vault credential extra: %w", serr)
		}
		extraVaultID = nid
	}
	if err := tx.QueryRow(`
INSERT INTO asset_credentials(company_id, first_task_id, credential_type, account, domain,
    secret_value, secret_hint, secret_extra, secret_fingerprint, storage_mode, target_asset_id,
    source, source_asset_id, status, expires_at, lockout_threshold, cooldown_seconds,
    mfa_required, captcha_required, vault_credential_id, extra_vault_id, notes)
VALUES ($1::bigint, $2::bigint, $3, $4, $5, $6, $7, $8, $9, $10, $11::bigint,
    $12, $13::bigint, $14, $15::timestamptz, $16, $17, $18, $19, $20, $21, $22)
RETURNING id`,
		opsNullableID(in.CompanyID), opsNullableID(in.FirstTaskID), credType, in.Account, in.Domain,
		secretCol, secretHint, safeExtra, fingerprint, storage, opsNullableID(in.TargetAssetID),
		in.Source, opsNullableID(in.SourceAssetID), status, expiresParam, in.LockoutThreshold, in.CooldownSeconds,
		in.MFARequired, in.CaptchaRequired, vaultID, extraVaultID, in.Notes,
	).Scan(&id); err != nil {
		return 0, false, fmt.Errorf("insert asset credential: %w", err)
	}
	return id, true, nil
}

func credentialIntelTitle(credType, account, domain string) string {
	typ := strings.TrimSpace(credType)
	if typ == "" {
		typ = "credential"
	}
	who := strings.TrimSpace(account)
	host := strings.TrimSpace(domain)
	switch {
	case who != "" && host != "":
		return fmt.Sprintf("凭据 · %s · %s@%s", typ, who, host)
	case who != "":
		return fmt.Sprintf("凭据 · %s · %s", typ, who)
	case host != "":
		return fmt.Sprintf("凭据 · %s · %s", typ, host)
	default:
		return "凭据 · " + typ
	}
}

func credentialIntelStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "valid", "verified", "confirmed":
		return "confirmed"
	case "invalid", "expired", "revoked", "disabled":
		return "invalid"
	default:
		return "suspected"
	}
}

// mirrorCredentialIntelTx upserts a credential into asset_intel_items within the
// caller's transaction. The value is a masked hint (never the plaintext secret);
// dedup uses normalized_value derived from the real secret so repeated writes
// with the same secret hit the same row.
func mirrorCredentialIntelTx(tx *sql.Tx, credID int64, in AssetCredentialInput) error {
	if tx == nil || strings.TrimSpace(in.SecretValue) == "" {
		return nil
	}
	credType := opsDefault(strings.TrimSpace(in.CredentialType), "other")
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = "credential"
	}
	attrs, _ := json.Marshal(map[string]any{
		"credential_id":     credID,
		"credential_type":   credType,
		"account":           in.Account,
		"domain":            in.Domain,
		"status":            in.Status,
		"source":            in.Source,
		"notes":             in.Notes,
		"target_asset_id":   in.TargetAssetID,
		"expires_at":        in.ExpiresAt,
		"lockout_threshold": in.LockoutThreshold,
		"cooldown_seconds":  in.CooldownSeconds,
		"mfa_required":      in.MFARequired,
		"captcha_required":  in.CaptchaRequired,
	})
	_, _, err := recordAssetIntelItemTx(tx, AssetIntelItemInput{
		CompanyID:       in.CompanyID,
		TaskID:          in.FirstTaskID,
		IntelType:       "credential",
		Title:           credentialIntelTitle(credType, in.Account, in.Domain),
		Value:           maskIntelValue(in.SecretValue),
		NormalizedValue: normalizeIntelValue("credential", in.SecretValue),
		Attributes:      string(attrs),
		Source:          source,
		Confidence:      1,
		Sensitivity:     "high",
		RelatedAssetID:  in.TargetAssetID,
		Status:          credentialIntelStatus(in.Status),
		CollectedAt:     time.Now().UTC().Format(time.RFC3339),
	})
	return err
}
