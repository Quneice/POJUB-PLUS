package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/credentialsec"
	"github.com/chu0119/pojun/db"
)

func credentialCenterFilter(r *http.Request) db.CredentialFilter {
	q := r.URL.Query()
	parse := func(key string) int64 {
		n, _ := strconv.ParseInt(q.Get(key), 10, 64)
		return n
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	return db.CredentialFilter{
		CompanyID:      parse("company_id"),
		TaskID:         parse("task_id"),
		AssetID:        parse("asset_id"),
		CredentialType: q.Get("type"),
		Status:         q.Get("status"),
		ExpiryState:    q.Get("expiry_state"),
		Query:          q.Get("q"),
		Limit:          limit,
		Offset:         offset,
	}
}

func writeCredentialCenterError(w http.ResponseWriter, err error) {
	var validation *db.CredentialValidationError
	var cooldown *db.CredentialCooldownTargetError
	switch {
	case errors.As(err, &cooldown):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":          cooldown.Message,
			"status":         cooldown.Status,
			"cooldown_until": cooldown.Until,
			"target_id":      cooldown.TargetID,
		})
	case errors.As(err, &validation):
		writeErr(w, http.StatusBadRequest, validation.Message)
	case errors.Is(err, db.ErrCredentialNotFound), errors.Is(err, errCredentialAssetNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		if isCredentialNotFoundText(err) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

var errCredentialAssetNotFound = errors.New("credential target not found")

func isCredentialNotFoundText(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "资产 #") && strings.Contains(msg, "不存在")
}

func (s *Server) listCredentialsCenter(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	res, err := as.ListCredentialsCenter(credentialCenterFilter(r))
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) credentialReuseMatrix(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	rows, err := as.ListCredentialReuseMatrix(credentialCenterFilter(r))
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows, "total": len(rows)})
}

func (s *Server) getCredentialDetail(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	detail, err := as.GetCredentialDetail(id)
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

type credentialPayload struct {
	CompanyID        int64           `json:"company_id"`
	TaskID           int64           `json:"task_id"`
	CredentialType   string          `json:"credential_type"`
	Account          string          `json:"account"`
	Domain           string          `json:"domain"`
	SecretValue      string          `json:"secret_value"`
	SecretExtra      json.RawMessage `json:"secret_extra"`
	TargetAssetID    int64           `json:"target_asset_id"`
	Source           string          `json:"source"`
	Status           string          `json:"status"`
	ExpiresAt        string          `json:"expires_at"`
	LockoutThreshold int             `json:"lockout_threshold"`
	CooldownSeconds  int             `json:"cooldown_seconds"`
	MFARequired      bool            `json:"mfa_required"`
	CaptchaRequired  bool            `json:"captcha_required"`
	Notes            string          `json:"notes"`
}

func rawJSONText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "{}"
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return s
		}
	}
	return trimmed
}

func (s *Server) createCredential(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var req credentialPayload
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	id, err := as.CreateCredentialCenter(db.AssetCredentialInput{
		CompanyID: req.CompanyID, FirstTaskID: req.TaskID, CredentialType: req.CredentialType,
		Account: req.Account, Domain: req.Domain, SecretValue: req.SecretValue,
		SecretExtra: rawJSONText(req.SecretExtra), TargetAssetID: req.TargetAssetID,
		Source: req.Source, Status: req.Status, Notes: req.Notes, ExpiresAt: req.ExpiresAt,
		LockoutThreshold: req.LockoutThreshold, CooldownSeconds: req.CooldownSeconds,
		MFARequired: req.MFARequired, CaptchaRequired: req.CaptchaRequired,
	})
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	detail, err := as.GetCredentialDetail(id)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "credential": detail.Credential})
}

type credentialPatchPayload struct {
	CompanyID        *int64           `json:"company_id"`
	TaskID           *int64           `json:"task_id"`
	CredentialType   *string          `json:"credential_type"`
	Account          *string          `json:"account"`
	Domain           *string          `json:"domain"`
	SecretValue      *string          `json:"secret_value"`
	SecretExtra      *json.RawMessage `json:"secret_extra"`
	TargetAssetID    *int64           `json:"target_asset_id"`
	Source           *string          `json:"source"`
	Status           *string          `json:"status"`
	ExpiresAt        *string          `json:"expires_at"`
	LockoutThreshold *int             `json:"lockout_threshold"`
	CooldownSeconds  *int             `json:"cooldown_seconds"`
	MFARequired      *bool            `json:"mfa_required"`
	CaptchaRequired  *bool            `json:"captcha_required"`
	Notes            *string          `json:"notes"`
}

func (s *Server) patchCredential(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	var req credentialPatchPayload
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	upd := db.CredentialUpdate{
		CompanyID: req.CompanyID, FirstTaskID: req.TaskID, TargetAssetID: req.TargetAssetID,
		CredentialType: req.CredentialType, Account: req.Account, Domain: req.Domain,
		SecretValue: req.SecretValue, Source: req.Source, Status: req.Status,
		ExpiresAt: req.ExpiresAt, LockoutThreshold: req.LockoutThreshold,
		CooldownSeconds: req.CooldownSeconds, MFARequired: req.MFARequired,
		CaptchaRequired: req.CaptchaRequired, Notes: req.Notes,
	}
	if req.SecretExtra != nil {
		text := rawJSONText(*req.SecretExtra)
		upd.SecretExtra = &text
	}
	if err := as.UpdateCredentialCenter(id, upd); err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	detail, err := as.GetCredentialDetail(id)
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	if err := as.DeleteCredentialCenter(id); err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) discoverCredentialTargets(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	res, err := as.DiscoverCredentialTargets(id)
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "added": res.Added, "targets": res.Targets})
}

func (s *Server) upsertCredentialTarget(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	var req struct {
		AssetID          int64  `json:"asset_id"`
		ServiceAssetID   int64  `json:"service_asset_id"`
		TargetLabel      string `json:"target_label"`
		TargetDomain     string `json:"target_domain"`
		ServiceType      string `json:"service_type"`
		Status           string `json:"status"`
		Source           string `json:"source"`
		Method           string `json:"method"`
		Notes            string `json:"notes"`
		ExpiresAt        string `json:"expires_at"`
		MFARequired      bool   `json:"mfa_required"`
		CaptchaRequired  bool   `json:"captcha_required"`
		LockoutThreshold int    `json:"lockout_threshold"`
		CooldownSeconds  int    `json:"cooldown_seconds"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	target, err := as.UpsertCredentialTarget(id, db.CredentialTargetInput{
		AssetID: req.AssetID, ServiceAssetID: req.ServiceAssetID, TargetLabel: req.TargetLabel,
		TargetDomain: req.TargetDomain, ServiceType: req.ServiceType, Status: req.Status,
		Source: req.Source, Method: req.Method, Notes: req.Notes, ExpiresAt: req.ExpiresAt,
		MFARequired: req.MFARequired, CaptchaRequired: req.CaptchaRequired,
		LockoutThreshold: req.LockoutThreshold, CooldownSeconds: req.CooldownSeconds,
	})
	if err != nil {
		if errors.Is(err, db.ErrCredentialNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, target)
}

func (s *Server) patchCredentialTarget(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	targetID, err := strconv.ParseInt(r.PathValue("targetID"), 10, 64)
	if err != nil || targetID <= 0 {
		writeErr(w, http.StatusBadRequest, "非法目标 id")
		return
	}
	var req struct {
		Status           *string `json:"status"`
		Notes            *string `json:"notes"`
		CooldownUntil    *string `json:"cooldown_until"`
		ClearCooldown    bool    `json:"clear_cooldown"`
		MFARequired      *bool   `json:"mfa_required"`
		CaptchaRequired  *bool   `json:"captcha_required"`
		LockoutThreshold *int    `json:"lockout_threshold"`
		CooldownSeconds  *int    `json:"cooldown_seconds"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	target, err := as.UpdateCredentialTarget(id, targetID, db.CredentialTargetUpdate{
		Status: req.Status, Notes: req.Notes, CooldownUntil: req.CooldownUntil,
		ClearCooldown: req.ClearCooldown, MFARequired: req.MFARequired,
		CaptchaRequired: req.CaptchaRequired, LockoutThreshold: req.LockoutThreshold,
		CooldownSeconds: req.CooldownSeconds,
	})
	if err != nil {
		if errors.Is(err, db.ErrCredentialNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		var validation *db.CredentialValidationError
		if errors.As(err, &validation) {
			writeErr(w, http.StatusBadRequest, validation.Message)
			return
		}
		if strings.Contains(err.Error(), "sql: no rows") {
			writeErr(w, http.StatusNotFound, "目标不存在")
			return
		}
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, target)
}

func (s *Server) recordCredentialUsageCenter(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	var req struct {
		AssetID        int64  `json:"asset_id"`
		ServiceAssetID int64  `json:"service_asset_id"`
		TaskID         int64  `json:"task_id"`
		CompanyID      int64  `json:"company_id"`
		UseMethod      string `json:"use_method"`
		Result         string `json:"result"`
		UsedAt         string `json:"used_at"`
		Notes          string `json:"notes"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	result, err := as.RecordAssetCredentialUsage(db.AssetCredentialUsageInput{
		CompanyID: req.CompanyID, TaskID: req.TaskID, CredentialID: id,
		AssetID: req.AssetID, ServiceAssetID: req.ServiceAssetID,
		UseMethod: req.UseMethod, Result: req.Result, UsedAt: req.UsedAt, Notes: req.Notes,
	})
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": result})
}

func (s *Server) getCredentialTOTP(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	_, extra, err := as.CredentialSecretExtra(id)
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	secret := extraStringValue(extra, "totp_secret")
	if secret == "" {
		writeErr(w, http.StatusBadRequest, "该凭据未配置 TOTP 密钥（secret_extra.totp_secret）")
		return
	}
	code, err := credentialsec.GenerateTOTP(secret, time.Now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if code.Issuer == "" {
		code.Issuer = extraStringValue(extra, "totp_issuer")
	}
	if code.Account == "" {
		code.Account = extraStringValue(extra, "totp_account")
	}
	writeJSON(w, http.StatusOK, code)
}

func (s *Server) revealCredentialSecret(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	secret, err := as.RevealCredentialSecret(r.Context(), id, "admin")
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "secret_value": secret})
}

func extraStringValue(extra map[string]any, key string) string {
	if extra == nil {
		return ""
	}
	if v, ok := extra[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func (s *Server) refreshCredentialToken(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法凭据 id")
		return
	}
	_, extra, err := as.CredentialSecretExtra(id)
	if err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	refreshToken := extraStringValue(extra, "refresh_token")
	tokenURL := extraStringValue(extra, "token_url")
	if refreshToken == "" || tokenURL == "" {
		writeErr(w, http.StatusBadRequest, "该凭据未配置刷新令牌（secret_extra.refresh_token + token_url）")
		return
	}
	u, err := url.Parse(tokenURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErr(w, http.StatusBadRequest, "secret_extra.token_url 必须是有效的 http(s) 地址")
		return
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	clientID := extraStringValue(extra, "client_id")
	clientSecret := extraStringValue(extra, "client_secret")
	scope := extraStringValue(extra, "scope")
	if scope != "" {
		form.Set("scope", scope)
	}
	authStyle := strings.ToLower(extraStringValue(extra, "token_auth"))
	useBasic := clientID != "" && (authStyle == "basic" || authStyle == "header")
	if !useBasic {
		if clientID != "" {
			form.Set("client_id", clientID)
		}
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "构造刷新请求失败: "+err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if useBasic {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(clientID+":"+clientSecret)))
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "刷新 Token 请求失败: "+err.Error())
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "读取刷新响应失败: "+err.Error())
		return
	}
	var payload map[string]any
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("刷新响应不是有效 JSON（HTTP %d）", resp.StatusCode))
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := extraStringValue(payload, "error_description")
		if msg == "" {
			msg = extraStringValue(payload, "error")
		}
		if msg == "" {
			msg = strings.TrimSpace(string(body))
		}
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("刷新 Token 失败（HTTP %d）: %s", resp.StatusCode, msg))
		return
	}
	accessToken := extraStringValue(payload, "access_token")
	if accessToken == "" {
		writeErr(w, http.StatusBadGateway, "刷新响应缺少 access_token")
		return
	}
	expiresAt := ""
	if v, ok := payload["expires_in"]; ok {
		if secs, ok := numericInt64(v); ok && secs > 0 {
			expiresAt = time.Now().UTC().Add(time.Duration(secs) * time.Second).Format("2006-01-02 15:04:05")
		}
	}
	if expiresAt == "" {
		if exp, ok := credentialsec.InferJWTExpiry(accessToken); ok {
			expiresAt = exp.UTC().Format("2006-01-02 15:04:05")
		}
	}
	merged := map[string]any{}
	for k, v := range extra {
		merged[k] = v
	}
	if nt := extraStringValue(payload, "refresh_token"); nt != "" {
		merged["refresh_token"] = nt
	}
	if tt := extraStringValue(payload, "token_type"); tt != "" {
		merged["token_type"] = tt
	}
	if sc := extraStringValue(payload, "scope"); sc != "" {
		merged["scope"] = sc
	}
	if expiresAt != "" {
		merged["token_expires_at"] = expiresAt
	}
	extraJSON, err := json.Marshal(merged)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := as.UpdateCredentialToken(id, accessToken, string(extraJSON), expiresAt); err != nil {
		writeCredentialCenterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"expires_at":        expiresAt,
		"has_refresh_token": extraStringValue(merged, "refresh_token") != "",
		"token_type":        extraStringValue(merged, "token_type"),
	})
}

func numericInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
			return i, true
		}
	}
	return 0, false
}
