package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeCredVault struct {
	mu      sync.Mutex
	next    int64
	secrets map[int64]string
	reveals []int64
	deletes []int64
}

func newFakeCredVault() *fakeCredVault { return &fakeCredVault{secrets: map[int64]string{}} }

func (f *fakeCredVault) SaveCredentialSecret(_ context.Context, in CredentialSecretInput) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	f.secrets[f.next] = in.Secret
	return f.next, nil
}

func (f *fakeCredVault) UpdateCredentialSecret(_ context.Context, id int64, in CredentialSecretInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.secrets[id]; !ok {
		return fmt.Errorf("vault: not found %d", id)
	}
	f.secrets[id] = in.Secret
	return nil
}

func (f *fakeCredVault) RevealCredentialSecret(_ context.Context, id int64, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.secrets[id]
	if !ok {
		return "", fmt.Errorf("vault: not found %d", id)
	}
	f.reveals = append(f.reveals, id)
	return s, nil
}

func (f *fakeCredVault) DeleteCredentialSecret(_ context.Context, id int64, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.secrets, id)
	f.deletes = append(f.deletes, id)
	return nil
}

func (f *fakeCredVault) secretFor(id int64) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.secrets[id]
}

func TestCredentialCenterLifecycleWithVault(t *testing.T) {
	d, as, _ := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()
	fv := newFakeCredVault()
	d.SetCredentialSecretVault(fv)

	secret := fmt.Sprintf("S3cret-%d!", stamp)
	extra := fmt.Sprintf(`{"totp_secret":"JBSWY3DPEHPK3PXP","token_url":"https://idp.example/token","refresh_token":"rt-%d","client_secret":"cs-%d","label":"web-%d"}`, stamp, stamp, stamp)
	credID, err := as.CreateCredentialCenter(AssetCredentialInput{
		CredentialType: "password", Account: fmt.Sprintf("alice-%d", stamp), Domain: "app.example.test",
		SecretValue: secret, SecretExtra: extra, Source: "test", Notes: "test credential",
		LockoutThreshold: 2, CooldownSeconds: 300, MFARequired: true,
	})
	if err != nil {
		t.Fatalf("create credential: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM asset_credentials WHERE id=$1`, credID)
		_, _ = d.Exec(`DELETE FROM asset_intel_items WHERE value LIKE $1 OR title LIKE $1`, "%"+fmt.Sprint(stamp)+"%")
	})

	// Raw row: plaintext column must be empty; vault ids + mask populated.
	var secretValue, hint, storage, extraStored string
	var vaultID, extraVaultID int64
	if err := d.QueryRow(`SELECT secret_value, secret_hint, storage_mode, secret_extra, vault_credential_id, extra_vault_id
FROM asset_credentials WHERE id=$1`, credID).Scan(&secretValue, &hint, &storage, &extraStored, &vaultID, &extraVaultID); err != nil {
		t.Fatal(err)
	}
	if secretValue != "" {
		t.Fatalf("plaintext secret_value must be empty, got %q", secretValue)
	}
	if storage != "vault" || vaultID == 0 || extraVaultID == 0 {
		t.Fatalf("vault columns not set: storage=%q vault=%d extra=%d", storage, vaultID, extraVaultID)
	}
	if hint == "" || strings.Contains(hint, secret) {
		t.Fatalf("bad hint %q", hint)
	}
	if strings.Contains(extraStored, "JBSWY3DPEHPK3PXP") || strings.Contains(extraStored, "rt-"+fmt.Sprint(stamp)) || strings.Contains(extraStored, "cs-"+fmt.Sprint(stamp)) {
		t.Fatalf("sensitive extra leaked to column: %s", extraStored)
	}
	if fv.secretFor(vaultID) != secret {
		t.Fatalf("vault secret mismatch: %q", fv.secretFor(vaultID))
	}
	if !strings.Contains(fv.secretFor(extraVaultID), "JBSWY3DPEHPK3PXP") {
		t.Fatalf("vault extra missing sensitive fields: %q", fv.secretFor(extraVaultID))
	}

	// List/detail views never expose plaintext; flags reflect vault-held fields.
	list, err := as.ListCredentialsCenter(CredentialFilter{Query: fmt.Sprintf("alice-%d", stamp)})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list.Items) != 1 || list.Total != 1 {
		t.Fatalf("want 1 credential, got %d (total %d)", len(list.Items), list.Total)
	}
	item := list.Items[0]
	if item.SecretValue != "" || item.SecretHint == "" || !item.SecretSet || !item.VaultBacked {
		t.Fatalf("unexpected view secret fields: %+v", item)
	}
	if !item.TotpConfigured || !item.RefreshConfigured {
		t.Fatalf("flags missing: totp=%v refresh=%v", item.TotpConfigured, item.RefreshConfigured)
	}
	if strings.Contains(string(item.SecretExtra), "totp_secret") || strings.Contains(string(item.SecretExtra), "refresh_token") {
		t.Fatalf("secret_extra leaked in view: %s", item.SecretExtra)
	}
	if list.Stats.Total != 1 || list.Stats.WithMFA != 1 {
		t.Fatalf("unexpected stats: %+v", list.Stats)
	}

	// Reveal merges plaintext through the vault adapter.
	got, err := as.RevealCredentialSecret(context.Background(), credID, "tester")
	if err != nil || got != secret {
		t.Fatalf("reveal = %q err=%v", got, err)
	}
	_, merged, err := as.CredentialSecretExtra(credID)
	if err != nil {
		t.Fatalf("secret extra: %v", err)
	}
	if merged["totp_secret"] != "JBSWY3DPEHPK3PXP" || merged["refresh_token"] != "rt-"+fmt.Sprint(stamp) || merged["token_url"] != "https://idp.example/token" {
		t.Fatalf("merged extra = %+v", merged)
	}

	// Discover targets: asset whose IP matches credential domain.
	ip := fmt.Sprintf("10.%d.%d.%d", (stamp/1000)%200+1, (stamp/10)%200+1, stamp%200+1)
	assetID, err := as.CreateManualAsset(ManualAssetInput{Type: "ip", IP: ip})
	if err != nil {
		t.Fatalf("create asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	if err := as.UpdateCredentialCenter(credID, CredentialUpdate{Domain: strPtr(ip)}); err != nil {
		t.Fatalf("update domain: %v", err)
	}
	disc, err := as.DiscoverCredentialTargets(credID)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if disc.Added == 0 || len(disc.Targets) == 0 {
		t.Fatalf("expected discovered targets, got %+v", disc)
	}
	var targetID int64
	for _, tg := range disc.Targets {
		if tg.AssetID == assetID {
			targetID = tg.ID
		}
	}
	if targetID == 0 {
		t.Fatalf("matching target missing: %+v", disc.Targets)
	}

	// Usage policy: second failure reaches lockout threshold → locked + cooldown.
	if _, err := as.RecordAssetCredentialUsage(AssetCredentialUsageInput{CredentialID: credID, AssetID: assetID, Result: "failure"}); err != nil {
		t.Fatalf("usage failure 1: %v", err)
	}
	res, err := as.RecordAssetCredentialUsage(AssetCredentialUsageInput{CredentialID: credID, AssetID: assetID, Result: "failure"})
	if err != nil {
		t.Fatalf("usage failure 2: %v", err)
	}
	if res.TargetStatus != "locked" || res.CooldownUntil == "" || res.FailureCount != 2 {
		t.Fatalf("unexpected lockout result: %+v", res)
	}
	_, err = as.RecordAssetCredentialUsage(AssetCredentialUsageInput{CredentialID: credID, AssetID: assetID, Result: "success"})
	var coolErr *CredentialCooldownTargetError
	if !errors.As(err, &coolErr) {
		t.Fatalf("expected cooldown target error, got %v", err)
	}
	if coolErr.Until == "" || coolErr.TargetID != targetID {
		t.Fatalf("cooldown error fields: %+v", coolErr)
	}
	// Legacy wrapper still maps to *CredentialCooldownError.
	err = as.RecordAssetCredentialUsageStatus(AssetCredentialUsageInput{CredentialID: credID, AssetID: assetID, Result: "success"})
	var legacyCool *CredentialCooldownError
	if !errors.As(err, &legacyCool) {
		t.Fatalf("expected legacy cooldown error, got %v", err)
	}
	// Clear cooldown → success marks target and credential valid.
	if _, err := as.UpdateCredentialTarget(credID, targetID, CredentialTargetUpdate{ClearCooldown: true}); err != nil {
		t.Fatalf("clear cooldown: %v", err)
	}
	res, err = as.RecordAssetCredentialUsage(AssetCredentialUsageInput{CredentialID: credID, AssetID: assetID, Result: "success"})
	if err != nil {
		t.Fatalf("usage success: %v", err)
	}
	if res.TargetStatus != "valid" || res.CredentialStatus != "valid" || res.FailureCount != 0 {
		t.Fatalf("unexpected success result: %+v", res)
	}
	detail, err := as.GetCredentialDetail(credID)
	if err != nil {
		t.Fatalf("detail: %v", err)
	}
	if detail.Credential.Status != "valid" || detail.Credential.SuccessCount != 1 || len(detail.Usages) != 3 {
		t.Fatalf("unexpected detail: status=%s success=%d usages=%d", detail.Credential.Status, detail.Credential.SuccessCount, len(detail.Usages))
	}
	if len(detail.Targets) == 0 || detail.Targets[0].Status != "valid" || detail.Targets[0].Attempts != 3 {
		t.Fatalf("unexpected target: %+v", detail.Targets)
	}

	// Rotation updates the vault secret in place and refreshes the hint.
	oldVaultID := vaultID
	newSecret := fmt.Sprintf("Rotated-%d!", stamp)
	newHint := credentialSecretHint(newSecret)
	if err := as.UpdateCredentialCenter(credID, CredentialUpdate{SecretValue: &newSecret}); err != nil {
		t.Fatalf("rotate secret: %v", err)
	}
	if fv.secretFor(oldVaultID) != newSecret {
		t.Fatalf("vault not updated: %q", fv.secretFor(oldVaultID))
	}
	var rotatedHint string
	if err := d.QueryRow(`SELECT secret_hint FROM asset_credentials WHERE id=$1`, credID).Scan(&rotatedHint); err != nil || rotatedHint != newHint {
		t.Fatalf("hint not rotated: %q vs %q err=%v", rotatedHint, newHint, err)
	}

	// Token refresh persists the new access token into vault.
	if err := as.UpdateCredentialToken(credID, "access-"+fmt.Sprint(stamp), `{"refresh_token":"rt2","token_url":"https://idp.example/token"}`, ""); err != nil {
		t.Fatalf("update token: %v", err)
	}
	if fv.secretFor(oldVaultID) != "access-"+fmt.Sprint(stamp) {
		t.Fatalf("token not stored in vault: %q", fv.secretFor(oldVaultID))
	}
	if _, merged, err := as.CredentialSecretExtra(credID); err != nil || merged["refresh_token"] != "rt2" {
		t.Fatalf("refresh token not merged: %v %+v", err, merged)
	}

	// Reuse matrix + stats smoke.
	matrix, err := as.ListCredentialReuseMatrix(CredentialFilter{Query: fmt.Sprintf("alice-%d", stamp)})
	if err != nil || len(matrix) != 1 {
		t.Fatalf("reuse matrix: %+v err=%v", matrix, err)
	}

	// Soft delete removes targets and vault entries.
	if err := as.DeleteCredentialCenter(credID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := as.GetCredentialDetail(credID); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("expected not found after delete, got %v", err)
	}
	if fv.secretFor(oldVaultID) != "" {
		t.Fatal("vault secret not deleted")
	}
	var targetCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM asset_credential_targets WHERE credential_id=$1`, credID).Scan(&targetCount); err != nil || targetCount != 0 {
		t.Fatalf("targets not deleted: count=%d err=%v", targetCount, err)
	}
}

func strPtr(s string) *string { return &s }

func TestCredentialCenterMigratePlaintextAndBackfill(t *testing.T) {
	d, as, _ := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()
	fv := newFakeCredVault()
	d.SetCredentialSecretVault(fv)

	// Legacy plaintext row (pre-vault) with inline sensitive extra.
	legacySecret := fmt.Sprintf("LegacyPass-%d", stamp)
	legacyExtra := fmt.Sprintf(`{"totp_secret":"LEGACYOTPSECRET","label":"old-%d"}`, stamp)
	var legacyID int64
	if err := d.QueryRow(`INSERT INTO asset_credentials(credential_type, account, domain, secret_value, secret_extra, secret_fingerprint, storage_mode, status, notes)
VALUES('password', $1, 'legacy.example.test', $2, $3, $4, 'plaintext', 'unknown', 'legacy') RETURNING id`,
		fmt.Sprintf("legacy-%d", stamp), legacySecret, legacyExtra, opsHashString(legacySecret)).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM asset_credentials WHERE id=$1`, legacyID) })

	// Legacy credential intel row with raw value & no credential link.
	legacyIntelValue := fmt.Sprintf("IntelPass-%d", stamp)
	legacyAttrs := fmt.Sprintf(`{"account":"bob-%d","domain":"intel.example.test","credential_type":"password","password":"%s"}`, stamp, legacyIntelValue)
	var legacyIntelID int64
	if err := d.QueryRow(`INSERT INTO asset_intel_items(intel_type, title, value, normalized_value, attributes, source, status)
VALUES('credential', $1, $2, $3, $4, 'legacy', 'new') RETURNING id`,
		"legacy credential", legacyIntelValue, legacyIntelValue, legacyAttrs).Scan(&legacyIntelID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM asset_intel_items WHERE id=$1`, legacyIntelID)
		_, _ = d.Exec(`DELETE FROM asset_credentials WHERE account=$1`, fmt.Sprintf("bob-%d", stamp))
	})

	migrated, err := as.MigratePlaintextCredentialsToVault(context.Background())
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if migrated < 1 {
		t.Fatalf("expected at least 1 migrated row, got %d", migrated)
	}
	var secretValue, storage string
	var vaultID int64
	if err := d.QueryRow(`SELECT secret_value, storage_mode, vault_credential_id FROM asset_credentials WHERE id=$1`, legacyID).Scan(&secretValue, &storage, &vaultID); err != nil {
		t.Fatal(err)
	}
	if secretValue != "" || storage != "vault" || vaultID == 0 || fv.secretFor(vaultID) != legacySecret {
		t.Fatalf("legacy row not migrated: value=%q storage=%q vault=%d secret=%q", secretValue, storage, vaultID, fv.secretFor(vaultID))
	}
	if _, merged, err := as.CredentialSecretExtra(legacyID); err != nil || merged["totp_secret"] != "LEGACYOTPSECRET" || merged["label"] != fmt.Sprintf("old-%d", stamp) {
		t.Fatalf("legacy extra not merged: %v %+v", err, merged)
	}

	promoted, err := as.BackfillCredentialsFromCredentialIntel()
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if promoted < 1 {
		t.Fatalf("expected promoted rows, got %d", promoted)
	}
	rows, err := as.ListAssetOpsRows("intel_items", AssetOpsFilter{Query: "legacy credential", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	for _, r := range rows {
		if id, ok := r["id"].(int64); ok && id == legacyIntelID {
			row = r
		}
	}
	if row == nil {
		t.Fatalf("legacy intel row missing: %+v", rows)
	}
	if strings.Contains(fmt.Sprint(row["value"]), legacyIntelValue) {
		t.Fatalf("intel value still plaintext: %v", row["value"])
	}
	var attrs map[string]any
	_ = json.Unmarshal([]byte(fmt.Sprint(row["attributes"])), &attrs)
	if attrs["credential_id"] == nil {
		t.Fatalf("credential_id missing from attributes: %s", row["attributes"])
	}
	if _, ok := attrs["password"]; ok {
		t.Fatalf("sensitive attribute not stripped: %s", row["attributes"])
	}
	// The promoted credential must be vault-backed.
	var pv float64
	_ = pv
	credRows, err := as.ListAssetOpsRows("credentials", AssetOpsFilter{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range credRows {
		if c["account"] == fmt.Sprintf("bob-%d", stamp) {
			found = true
			if _, has := c["secret_value"]; has {
				t.Fatalf("list credentials leaked secret_value key: %+v", c)
			}
			if c["storage_mode"] != "vault" {
				t.Fatalf("promoted credential not vault-backed: %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("promoted credential missing: %+v", credRows)
	}
}

func TestAssetIntelCenterDedupeCountsAndJobs(t *testing.T) {
	d, as, _ := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()
	email := fmt.Sprintf("Security-%d@Acme.Test", stamp)
	id1, err := as.RecordGlobalIntelItem(AssetIntelItemInput{
		IntelType: "email", Title: "邮箱", Value: email, Source: "test", Status: "new",
	})
	if err != nil {
		t.Fatalf("record intel: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM asset_intel_items WHERE id=$1`, id1)
		_, _ = d.Exec(`DELETE FROM intel_ingested_jobs WHERE job_id LIKE $1`, fmt.Sprintf("intel-test-%d%%", stamp))
	})
	id2, err := as.RecordGlobalIntelItem(AssetIntelItemInput{
		IntelType: "email", Title: "邮箱2", Value: strings.ToLower(email), Source: "test2", Status: "new",
	})
	if err != nil || id2 != id1 {
		t.Fatalf("dedup failed: %d vs %d err=%v", id1, id2, err)
	}
	if err := as.UpdateAssetIntelItemStatus(id1, "confirmed"); err != nil {
		t.Fatalf("update status: %v", err)
	}
	// Automated rescan must not downgrade a human-confirmed item.
	if _, err := as.RecordGlobalIntelItem(AssetIntelItemInput{
		IntelType: "email", Title: "邮箱", Value: email, Source: "traffic_scan", Status: "suspected",
	}); err != nil {
		t.Fatalf("rescan intel: %v", err)
	}
	rows, err := as.ListAssetOpsRows("intel_items", AssetOpsFilter{Query: email, Limit: 10})
	if err != nil || len(rows) != 1 || rows[0]["status"] != "confirmed" {
		t.Fatalf("status overwritten or missing: %+v err=%v", rows, err)
	}
	if err := as.UpdateAssetIntelItemStatus(id1, "bogus"); err == nil {
		t.Fatal("expected invalid status error")
	}
	counts, err := as.IntelTypeCounts(AssetOpsFilter{Query: email})
	if err != nil || counts["email"] != 1 {
		t.Fatalf("counts = %+v err=%v", counts, err)
	}

	job := fmt.Sprintf("intel-test-%d", stamp)
	if ok, err := as.HasIntelJob(job); err != nil || ok {
		t.Fatalf("job should be missing: ok=%v err=%v", ok, err)
	}
	if err := as.MarkIntelJob(job); err != nil {
		t.Fatalf("mark job: %v", err)
	}
	if ok, err := as.HasIntelJob(job); err != nil || !ok {
		t.Fatalf("job should exist: ok=%v err=%v", ok, err)
	}
	if n, err := as.ClearIntelJobsByPrefix(job); err != nil || n != 1 {
		t.Fatalf("clear jobs: n=%d err=%v", n, err)
	}

	// ResolveHost attributes a known asset host to its company/asset.
	host := fmt.Sprintf("intelres-%d.test", stamp)
	cid, _, err := as.Companies().UpsertCompany(fmt.Sprintf("IntelCo-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1`, host)
		_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, cid)
	})
	rootID, err := as.CreateManualAsset(ManualAssetInput{Type: "root_domain", Domain: host, CompanyID: &cid})
	if err != nil {
		t.Fatalf("create root domain: %v", err)
	}
	gotCompany, gotAsset := as.ResolveHost(host)
	if gotCompany != cid || gotAsset != rootID {
		t.Fatalf("ResolveHost = (%d,%d), want (%d,%d)", gotCompany, gotAsset, cid, rootID)
	}
}
