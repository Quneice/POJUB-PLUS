package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

func credCall(t *testing.T, handler http.HandlerFunc, id, targetID, method, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, "/x", nil)
	} else {
		r = httptest.NewRequest(method, "/x", strings.NewReader(body))
	}
	if id != "" {
		r.SetPathValue("id", id)
	}
	if targetID != "" {
		r.SetPathValue("targetID", targetID)
	}
	rec := httptest.NewRecorder()
	handler(rec, r)
	return rec
}

func TestCredentialCenterAPIAndVault(t *testing.T) {
	s, m, taskID := wsSessionTestEnv(t)
	as := s.assetStore()
	stamp := time.Now().UnixNano()
	fv := &vaultCredentialAdapter{v: s.vault}
	m.pg.SetCredentialSecretVault(fv)

	account := fmt.Sprintf("alice-%d", stamp)
	host := fmt.Sprintf("credc-%d.test", stamp)
	plainSecret := fmt.Sprintf("VaultOnly-%d!", stamp)
	totpSecret := "JBSWY3DPEHPK3PXP"
	refreshTok := fmt.Sprintf("rt-%d", stamp)

	cid, _, err := as.Companies().UpsertCompany(fmt.Sprintf("CredCo-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := as.CreateManualAsset(db.ManualAssetInput{Type: "root_domain", Domain: host, CompanyID: &cid})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var ids []int64
		rows, _ := m.pg.Query(`SELECT id FROM asset_credentials WHERE account=$1`, account)
		if rows != nil {
			for rows.Next() {
				var id int64
				_ = rows.Scan(&id)
				ids = append(ids, id)
			}
			rows.Close()
		}
		for _, id := range ids {
			var vid, evid int64
			_ = m.pg.QueryRow(`SELECT vault_credential_id, extra_vault_id FROM asset_credentials WHERE id=$1`, id).Scan(&vid, &evid)
			if vid > 0 {
				_, _ = m.pg.Exec(`DELETE FROM credential_access_log WHERE credential_id=$1`, vid)
				_, _ = m.pg.Exec(`DELETE FROM credentials WHERE id=$1`, vid)
			}
			if evid > 0 {
				_, _ = m.pg.Exec(`DELETE FROM credentials WHERE id=$1`, evid)
			}
			_, _ = m.pg.Exec(`DELETE FROM asset_intel_items WHERE attributes LIKE $1`, fmt.Sprintf("%%\"credential_id\": %d%%", id))
			_, _ = m.pg.Exec(`DELETE FROM asset_intel_items WHERE title LIKE $1`, "%"+account+"%")
			_, _ = m.pg.Exec(`DELETE FROM asset_credentials WHERE id=$1`, id)
		}
		_, _ = m.pg.Exec(`DELETE FROM credentials WHERE username=$1`, account)
		_, _ = m.pg.Exec(`DELETE FROM asset_intel_items WHERE title LIKE $1`, "%"+account+"%")
		_, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		_, _ = m.pg.Exec(`DELETE FROM companies WHERE id=$1`, cid)
	})

	// Create credential with vault-backed secret + sensitive extra keys.
	body := fmt.Sprintf(`{"company_id":%d,"task_id":%d,"credential_type":"password","account":%q,"domain":%q,
"secret_value":%q,"secret_extra":{"totp_secret":%q,"totp_issuer":"Acme","token_url":"https://idp.acme.test/token","refresh_token":%q,"client_id":"cid","client_secret":"csec-%d","token_auth":"basic","label":"web"},
"lockout_threshold":2,"cooldown_seconds":300,"mfa_required":true,"source":"test"}`,
		cid, taskID, account, host, plainSecret, totpSecret, refreshTok, stamp)
	rec := credCall(t, s.createCredential, "", "", http.MethodPost, body)
	if rec.Code != 200 {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), plainSecret) || strings.Contains(rec.Body.String(), totpSecret) || strings.Contains(rec.Body.String(), refreshTok) || strings.Contains(rec.Body.String(), "csec-") {
		t.Fatalf("create response leaked secret: %s", rec.Body.String())
	}
	var created struct {
		OK         bool  `json:"ok"`
		ID         int64 `json:"id"`
		Credential struct {
			SecretValue       string          `json:"secret_value"`
			SecretHint        string          `json:"secret_hint"`
			SecretSet         bool            `json:"secret_set"`
			VaultBacked       bool            `json:"vault_backed"`
			TotpConfigured    bool            `json:"totp_configured"`
			RefreshConfigured bool            `json:"refresh_configured"`
			SecretExtra       json.RawMessage `json:"secret_extra"`
		} `json:"credential"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == 0 {
		t.Fatalf("decode create: %v body=%s", err, rec.Body.String())
	}
	credID := created.ID
	if created.Credential.SecretValue != "" || created.Credential.SecretHint == "" || !created.Credential.SecretSet || !created.Credential.VaultBacked {
		t.Fatalf("unexpected created credential view: %+v", created.Credential)
	}
	if !created.Credential.TotpConfigured || !created.Credential.RefreshConfigured {
		t.Fatalf("missing capability flags: %s", created.Credential.SecretExtra)
	}
	if strings.Contains(string(created.Credential.SecretExtra), "totp_secret") || strings.Contains(string(created.Credential.SecretExtra), "client_secret") {
		t.Fatalf("secret_extra leaked: %s", created.Credential.SecretExtra)
	}

	// Raw DB: secret_value empty, vault ciphertext stored (not plaintext), extra vault id set.
	var dbSecret, dbHint string
	var vaultID, extraVaultID int64
	if err := m.pg.QueryRow(`SELECT secret_value, secret_hint, vault_credential_id, extra_vault_id FROM asset_credentials WHERE id=$1`, credID).
		Scan(&dbSecret, &dbHint, &vaultID, &extraVaultID); err != nil {
		t.Fatal(err)
	}
	if dbSecret != "" || dbHint == "" || vaultID == 0 || extraVaultID == 0 {
		t.Fatalf("vault columns not populated: secret=%q hint=%q vault=%d extra=%d", dbSecret, dbHint, vaultID, extraVaultID)
	}
	var enc []byte
	var vaultHint string
	if err := m.pg.QueryRow(`SELECT secret_enc, secret_hint FROM credentials WHERE id=$1`, vaultID).Scan(&enc, &vaultHint); err != nil {
		t.Fatal(err)
	}
	if len(enc) == 0 || strings.Contains(string(enc), plainSecret) {
		t.Fatalf("vault ciphertext suspicious: len=%d", len(enc))
	}
	if vaultHint == "" || strings.Contains(vaultHint, plainSecret) {
		t.Fatalf("vault hint = %q", vaultHint)
	}
	var extraEnc []byte
	if err := m.pg.QueryRow(`SELECT secret_enc FROM credentials WHERE id=$1`, extraVaultID).Scan(&extraEnc); err != nil || len(extraEnc) == 0 {
		t.Fatalf("extra vault ciphertext missing: %v", err)
	}
	if strings.Contains(string(extraEnc), totpSecret) {
		t.Fatal("extra vault stored plaintext")
	}

	// List handler: no plaintext leaks.
	rec = httptest.NewRecorder()
	s.listCredentialsCenter(rec, httptest.NewRequest(http.MethodGet, "/api/credentials?q="+account, nil))
	if rec.Code != 200 {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	listBody := rec.Body.String()
	if strings.Contains(listBody, plainSecret) || strings.Contains(listBody, totpSecret) || strings.Contains(listBody, refreshTok) || strings.Contains(listBody, "csec-") {
		t.Fatalf("list leaked secret: %s", listBody)
	}
	var listResp db.CredentialListResult
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil || len(listResp.Items) != 1 || listResp.Items[0].ID != credID {
		t.Fatalf("list decode: %v body=%s", err, rec.Body.String())
	}
	if listResp.Stats.Total != 1 || listResp.Stats.WithMFA != 1 {
		t.Fatalf("stats = %+v", listResp.Stats)
	}

	// Detail handler.
	rec = credCall(t, s.getCredentialDetail, fmt.Sprint(credID), "", http.MethodGet, "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), plainSecret) {
		t.Fatalf("detail: %d %s", rec.Code, rec.Body.String())
	}

	// Reveal: explicit endpoint returns plaintext and writes an audit row.
	rec = credCall(t, s.revealCredentialSecret, fmt.Sprint(credID), "", http.MethodPost, "{}")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), plainSecret) {
		t.Fatalf("reveal: %d %s", rec.Code, rec.Body.String())
	}
	var revealAudit int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM credential_access_log WHERE credential_id=$1 AND action='reveal'`, vaultID).Scan(&revealAudit); err != nil || revealAudit == 0 {
		t.Fatalf("reveal not audited: %d err=%v", revealAudit, err)
	}

	// TOTP generation from vault-held totp_secret.
	rec = credCall(t, s.getCredentialTOTP, fmt.Sprint(credID), "", http.MethodGet, "")
	if rec.Code != 200 {
		t.Fatalf("totp: %d %s", rec.Code, rec.Body.String())
	}
	var totpResp struct {
		Code             string `json:"code"`
		RemainingSeconds int    `json:"remaining_seconds"`
		Period           int    `json:"period"`
		Issuer           string `json:"issuer"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &totpResp); err != nil || len(totpResp.Code) != 6 || totpResp.Period != 30 || totpResp.Issuer != "Acme" {
		t.Fatalf("unexpected totp: %+v err=%v", totpResp, err)
	}

	// OAuth refresh: fake token endpoint, new access token stored in vault again.
	newAccess := fmt.Sprintf("access-token-%d", stamp)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("unexpected refresh request: %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
			t.Errorf("expected basic client auth, got %q", r.Header.Get("Authorization"))
		}
		_ = r.ParseForm()
		if r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != refreshTok {
			t.Errorf("unexpected form: %v", r.Form)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"refresh_token":"rt-new-%d","token_type":"Bearer","expires_in":3600,"scope":"read"}`, newAccess, stamp)
	}))
	defer tokenSrv.Close()
	// Point token_url to the fake server while preserving the vault-stored refresh_token.
	rec = credCall(t, s.patchCredential, fmt.Sprint(credID), "", http.MethodPatch,
		fmt.Sprintf(`{"secret_extra":{"totp_secret":%q,"totp_issuer":"Acme","token_url":%q,"refresh_token":%q,"client_id":"cid","client_secret":"csec-%d","token_auth":"basic"}}`,
			totpSecret, tokenSrv.URL, refreshTok, stamp))
	if rec.Code != 200 {
		t.Fatalf("patch extra: %d %s", rec.Code, rec.Body.String())
	}
	rec = credCall(t, s.refreshCredentialToken, fmt.Sprint(credID), "", http.MethodPost, "{}")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"has_refresh_token":true`) {
		t.Fatalf("refresh: %d %s", rec.Code, rec.Body.String())
	}
	rec = credCall(t, s.revealCredentialSecret, fmt.Sprint(credID), "", http.MethodPost, "{}")
	if !strings.Contains(rec.Body.String(), newAccess) {
		t.Fatalf("refreshed token not in vault: %s", rec.Body.String())
	}
	_, merged, err := as.CredentialSecretExtra(credID)
	if err != nil || merged["refresh_token"] != fmt.Sprintf("rt-new-%d", stamp) || merged["totp_secret"] != totpSecret {
		t.Fatalf("extra after refresh: %v %+v", err, merged)
	}
	detail, err := as.GetCredentialDetail(credID)
	if err != nil || detail.Credential.ExpiresAt == "" || detail.Credential.LastRotatedAt == "" {
		t.Fatalf("expiry/rotation not recorded: %+v err=%v", detail, err)
	}
	if detail.Credential.ExpiryState == "none" {
		t.Fatalf("expiry state = %q", detail.Credential.ExpiryState)
	}

	// Discover targets + usage policy via API.
	rec = credCall(t, s.discoverCredentialTargets, fmt.Sprint(credID), "", http.MethodPost, "{}")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("discover: %d %s", rec.Code, rec.Body.String())
	}
	var discoverResp struct {
		Added   int                   `json:"added"`
		Targets []db.CredentialTarget `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &discoverResp); err != nil || discoverResp.Added == 0 {
		t.Fatalf("discover decode: %v body=%s", err, rec.Body.String())
	}
	var targetID int64
	for _, tg := range discoverResp.Targets {
		if tg.AssetID == assetID {
			targetID = tg.ID
		}
	}
	if targetID == 0 {
		t.Fatalf("asset target missing: %+v", discoverResp.Targets)
	}

	usageBody := func(result string) string {
		return fmt.Sprintf(`{"asset_id":%d,"task_id":%d,"use_method":"web_login","result":%q}`, assetID, taskID, result)
	}
	rec = credCall(t, s.recordCredentialUsageCenter, fmt.Sprint(credID), "", http.MethodPost, usageBody("failure"))
	if rec.Code != 200 {
		t.Fatalf("usage 1: %d %s", rec.Code, rec.Body.String())
	}
	rec = credCall(t, s.recordCredentialUsageCenter, fmt.Sprint(credID), "", http.MethodPost, usageBody("failure"))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"target_status":"locked"`) {
		t.Fatalf("usage 2 should lock: %d %s", rec.Code, rec.Body.String())
	}
	rec = credCall(t, s.recordCredentialUsageCenter, fmt.Sprint(credID), "", http.MethodPost, usageBody("success"))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"cooldown_until"`) {
		t.Fatalf("usage in cooldown should 409: %d %s", rec.Code, rec.Body.String())
	}
	rec = credCall(t, s.patchCredentialTarget, fmt.Sprint(credID), fmt.Sprint(targetID), http.MethodPatch, `{"clear_cooldown":true}`)
	if rec.Code != 200 {
		t.Fatalf("clear cooldown: %d %s", rec.Code, rec.Body.String())
	}
	rec = credCall(t, s.recordCredentialUsageCenter, fmt.Sprint(credID), "", http.MethodPost, usageBody("success"))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"target_status":"valid"`) {
		t.Fatalf("usage success: %d %s", rec.Code, rec.Body.String())
	}

	// Reuse matrix handler.
	rec = httptest.NewRecorder()
	s.credentialReuseMatrix(rec, httptest.NewRequest(http.MethodGet, "/api/credentials/reuse-matrix?q="+account, nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"has_reuse":true`) {
		t.Fatalf("reuse matrix: %d %s", rec.Code, rec.Body.String())
	}

	// Rotate secret via PATCH; vault updated.
	rotated := fmt.Sprintf("Rotated-%d!", stamp)
	rec = credCall(t, s.patchCredential, fmt.Sprint(credID), "", http.MethodPatch, fmt.Sprintf(`{"secret_value":%q}`, rotated))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), rotated) {
		t.Fatalf("patch secret: %d %s", rec.Code, rec.Body.String())
	}
	rec = credCall(t, s.revealCredentialSecret, fmt.Sprint(credID), "", http.MethodPost, "{}")
	if !strings.Contains(rec.Body.String(), rotated) {
		t.Fatalf("rotated secret not revealed: %s", rec.Body.String())
	}

	// Delete: 200, subsequent detail 404, vault entries removed.
	rec = credCall(t, s.deleteCredential, fmt.Sprint(credID), "", http.MethodDelete, "")
	if rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	rec = credCall(t, s.getCredentialDetail, fmt.Sprint(credID), "", http.MethodGet, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted detail should 404, got %d %s", rec.Code, rec.Body.String())
	}
	var left int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM credentials WHERE id IN ($1,$2)`, vaultID, extraVaultID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("vault entries not deleted: left=%d err=%v", left, err)
	}
}

func TestCredentialCenterValidationErrors(t *testing.T) {
	s, _, _ := wsSessionTestEnv(t)
	// Empty secret+extra → 400.
	rec := credCall(t, s.createCredential, "", "", http.MethodPost, `{"account":"x","domain":"y.test"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty secret should 400: %d %s", rec.Code, rec.Body.String())
	}
	// Negative cooldown → 400.
	rec = credCall(t, s.createCredential, "", "", http.MethodPost, `{"account":"x","domain":"y.test","secret_value":"s","cooldown_seconds":-1}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("negative cooldown should 400: %d %s", rec.Code, rec.Body.String())
	}
	// Missing credential detail → 404.
	rec = credCall(t, s.getCredentialDetail, "999999999", "", http.MethodGet, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing detail should 404: %d %s", rec.Code, rec.Body.String())
	}
	// Out-of-range usage result for a nonexistent credential reports not found.
	rec = credCall(t, s.recordCredentialUsageCenter, "999999999", "", http.MethodPost, `{"result":"success"}`)
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
		t.Fatalf("missing credential usage: %d %s", rec.Code, rec.Body.String())
	}
}
