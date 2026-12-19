package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/vault"
)

// 10：FRP 反向代理「公网服务器」配置。
// 非敏感字段存 settings（frp.*）；SSH 密码/私钥与 FRP token 只以 vault 凭据保存，
// settings 只存 vault credential id；API 只返回 has_* 标记，不回显明文。
// metadata_json / 隧道台账同样不写 token/密码。

const (
	frpSettingPrefix      = "frp."
	frpKeySSHHost         = "frp.ssh_host"
	frpKeySSHPort         = "frp.ssh_port"
	frpKeySSHUser         = "frp.ssh_user"
	frpKeySSHPasswordCred = "frp.ssh_password_cred"
	frpKeySSHKeyCred      = "frp.ssh_key_cred"
	frpKeyServerAddr      = "frp.server_addr"
	frpKeyBindPort        = "frp.bind_port"
	frpKeyVhostHTTPPort   = "frp.vhost_http_port"
	frpKeyVhostHTTPSPort  = "frp.vhost_https_port"
	frpKeyCustomDomain    = "frp.custom_domain"
	frpKeyVersion         = "frp.version"
	frpKeyRemoteDir       = "frp.remote_dir"
	frpKeyDownloadURL     = "frp.download_url"
	frpKeyTokenCred       = "frp.token_cred"
	frpDefaultVersion     = "0.69.1"
	frpDefaultBindPort    = 7000
	frpDefaultVhostHTTP   = 8080
	frpDefaultVhostHTTPS  = 8443
	frpDefaultSSHPort     = 22
	frpVaultUserSSHPass   = "frp_ssh_password"
	frpVaultUserSSHKey    = "frp_ssh_key"
	frpVaultUserToken     = "frp_token"
)

// frpSettings is the non-secret view returned to the UI.
type frpSettings struct {
	SSHHost        string `json:"ssh_host"`
	SSHPort        int    `json:"ssh_port"`
	SSHUser        string `json:"ssh_user"`
	ServerAddr     string `json:"server_addr"`
	BindPort       int    `json:"bind_port"`
	VhostHTTPPort  int    `json:"vhost_http_port"`
	VhostHTTPSPort int    `json:"vhost_https_port"`
	CustomDomain   string `json:"custom_domain"`
	Version        string `json:"version"`
	RemoteDir      string `json:"remote_dir"`
	DownloadURL    string `json:"download_url"`
	HasSSHPassword bool   `json:"has_ssh_password"`
	HasSSHKey      bool   `json:"has_ssh_key"`
	HasToken       bool   `json:"has_token"`
}

// frpRuntimeConfig carries the resolved secrets for deployment (never serialized).
type frpRuntimeConfig struct {
	frpSettings
	SSHPassword  string
	SSHKey       string
	Token        string
	PasswordCred int64
	KeyCred      int64
	TokenCred    int64
}

func frpSettingInt(pg *db.DB, key string, def int) int {
	raw, ok, err := pg.GetSetting(key)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 || n > 65535 {
		return def
	}
	return n
}

func frpSettingStr(pg *db.DB, key string) string {
	raw, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return ""
	}
	return strings.TrimSpace(raw)
}

func (s *Server) loadFRPSettings() frpSettings {
	st := frpSettings{
		SSHPort:        frpDefaultSSHPort,
		BindPort:       frpDefaultBindPort,
		VhostHTTPPort:  frpDefaultVhostHTTP,
		VhostHTTPSPort: frpDefaultVhostHTTPS,
		Version:        frpDefaultVersion,
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return st
	}
	pg := s.m.pg
	st.BindPort = frpSettingInt(pg, frpKeyBindPort, frpDefaultBindPort)
	st.VhostHTTPPort = frpSettingInt(pg, frpKeyVhostHTTPPort, frpDefaultVhostHTTP)
	st.VhostHTTPSPort = frpSettingInt(pg, frpKeyVhostHTTPSPort, frpDefaultVhostHTTPS)
	if v := frpSettingStr(pg, frpKeyVersion); v != "" {
		st.Version = v
	}
	st.RemoteDir = frpSettingStr(pg, frpKeyRemoteDir)
	st.DownloadURL = frpSettingStr(pg, frpKeyDownloadURL)
	st.HasToken = frpSettingInt(pg, frpKeyTokenCred, 0) > 0
	// 公网服务器 SSH 地址/端口/用户/凭据与默认域名统一来自 VPS 配置
	//（loadVPSSettings 对旧 frp.* 字段做兜底兼容）。
	vps := s.loadVPSSettings()
	st.SSHHost = vps.Host
	st.SSHPort = vps.SSHPort
	st.SSHUser = vps.SSHUser
	st.HasSSHPassword = vps.SSHPasswordSet
	st.HasSSHKey = vps.SSHKeySet
	// frps 对外地址：统一 VPS 显式配置时以 VPS 地址为准；否则兼容旧的 frp.server_addr。
	if frpSettingStr(pg, vpsKeyHost) == "" && frpSettingStr(pg, frpKeyServerAddr) != "" {
		st.ServerAddr = frpSettingStr(pg, frpKeyServerAddr)
	} else {
		st.ServerAddr = vps.Host
	}
	st.CustomDomain = vps.Domain
	return st
}

func (s *Server) frpVaultSecret(ctx context.Context, credID int64) (string, error) {
	if credID <= 0 {
		return "", nil
	}
	if s == nil || s.vault == nil {
		return "", errors.New("凭据保险库未初始化")
	}
	it, err := s.vault.Get(ctx, credID, -1)
	if err != nil || it == nil {
		return "", errors.New("读取 FRP 凭据保险库条目失败")
	}
	return it.Secret, nil
}

// frpResolvedConfig loads settings + resolved secrets (vault). SSH credentials
// come from the unified VPS configuration (with legacy frp.* fallback); the FRP
// token remains FRP-specific.
func (s *Server) frpResolvedConfig(ctx context.Context) (frpRuntimeConfig, error) {
	cfg := frpRuntimeConfig{frpSettings: s.loadFRPSettings()}
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg, errors.New("数据库不可用")
	}
	pg := s.m.pg
	cfg.TokenCred = int64(frpSettingInt(pg, frpKeyTokenCred, 0))
	if ctx == nil {
		ctx = context.Background()
	}
	var err error
	var vps vpsRuntimeConfig
	if vps, err = s.vpsResolvedConfig(ctx); err != nil {
		return cfg, err
	}
	cfg.PasswordCred = vps.PasswordCred
	cfg.KeyCred = vps.KeyCred
	cfg.SSHPassword = vps.SSHPassword
	cfg.SSHKey = vps.SSHKey
	if cfg.Token, err = s.frpVaultSecret(ctx, cfg.TokenCred); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (s *Server) frpConfigured(cfg frpRuntimeConfig) bool {
	return strings.TrimSpace(cfg.SSHHost) != "" && strings.TrimSpace(cfg.SSHUser) != "" &&
		(strings.TrimSpace(cfg.SSHPassword) != "" || strings.TrimSpace(cfg.SSHKey) != "")
}

// frpEnsureToken loads the persisted relay token or generates and stores a new
// random one in the vault (never written to settings/metadata).
func (s *Server) frpEnsureToken(ctx context.Context, cfg *frpRuntimeConfig) (string, error) {
	if cfg == nil {
		return "", errors.New("FRP 配置为空")
	}
	if strings.TrimSpace(cfg.Token) != "" && cfg.TokenCred > 0 {
		return cfg.Token, nil
	}
	if s.vault == nil {
		return "", errors.New("凭据保险库未初始化")
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	meta, _ := json.Marshal(map[string]any{"purpose": "frp_token"})
	cid, err := s.vault.Save(ctx, vault.SaveInput{
		TaskID: 0, Kind: "key", Username: frpVaultUserToken, Secret: token, Meta: meta,
	}, "admin")
	if err != nil {
		return "", fmt.Errorf("保存 FRP token 到保险库失败: %w", err)
	}
	if old := cfg.TokenCred; old > 0 {
		_ = s.vault.Delete(ctx, old, "admin")
	}
	if err := s.m.pg.SetSetting(frpKeyTokenCred, strconv.FormatInt(cid, 10)); err != nil {
		_ = s.vault.Delete(ctx, cid, "admin")
		return "", err
	}
	cfg.Token = token
	cfg.TokenCred = cid
	cfg.HasToken = true
	return token, nil
}

func (s *Server) saveFRPSecretSetting(ctx context.Context, credSettingKey, username, secret string, oldCred int64) (int64, error) {
	if s.vault == nil {
		return 0, errors.New("凭据保险库未初始化")
	}
	meta, _ := json.Marshal(map[string]any{"purpose": "frp_" + username})
	cid, err := s.vault.Save(ctx, vault.SaveInput{
		TaskID: 0, Kind: "key", Username: username, Secret: secret, Meta: meta,
	}, "admin")
	if err != nil {
		return 0, fmt.Errorf("保存 FRP 凭据到保险库失败: %w", err)
	}
	if err := s.m.pg.SetSetting(credSettingKey, strconv.FormatInt(cid, 10)); err != nil {
		_ = s.vault.Delete(ctx, cid, "admin")
		return 0, err
	}
	if oldCred > 0 && oldCred != cid {
		_ = s.vault.Delete(ctx, oldCred, "admin")
	}
	return cid, nil
}

func (s *Server) getFrpSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.loadFRPSettings()})
}

func (s *Server) putFrpSettings(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, http.StatusServiceUnavailable, "凭据保险库未初始化")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	var req struct {
		SSHHost        *string `json:"ssh_host"`
		SSHPort        *int    `json:"ssh_port"`
		SSHUser        *string `json:"ssh_user"`
		SSHPassword    *string `json:"ssh_password"` // 空串=不变更
		SSHKey         *string `json:"ssh_key"`      // 空串=不变更
		ServerAddr     *string `json:"server_addr"`
		BindPort       *int    `json:"bind_port"`
		VhostHTTPPort  *int    `json:"vhost_http_port"`
		VhostHTTPSPort *int    `json:"vhost_https_port"`
		CustomDomain   *string `json:"custom_domain"`
		Version        *string `json:"version"`
		RemoteDir      *string `json:"remote_dir"`
		DownloadURL    *string `json:"download_url"`
		Token          *string `json:"token"`       // 空串=不变更
		ClearToken     bool    `json:"clear_token"` // 重新生成随机 token
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	pg := s.m.pg
	setStr := func(key string, v *string) error {
		if v == nil {
			return nil
		}
		return pg.SetSetting(key, strings.TrimSpace(*v))
	}
	validatePort := func(name string, v *int, min int) error {
		if v == nil {
			return nil
		}
		if *v < min || *v > 65535 {
			return fmt.Errorf("%s 必须在 %d-65535 之间", name, min)
		}
		return nil
	}
	if err := validatePort("SSH 端口", req.SSHPort, 1); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validatePort("FRP bind_port", req.BindPort, 1); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validatePort("FRP vhost_http_port", req.VhostHTTPPort, 1); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validatePort("FRP vhost_https_port", req.VhostHTTPSPort, 1); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.CustomDomain != nil {
		if _, err := validateFRPValue(*req.CustomDomain, "custom_domain", frpDomainValueRe); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.ServerAddr != nil {
		if _, err := validateFRPValue(*req.ServerAddr, "server_addr", frpHostValueRe); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	for key, v := range map[string]*string{
		frpKeySSHHost: req.SSHHost, frpKeySSHUser: req.SSHUser, frpKeyServerAddr: req.ServerAddr,
		frpKeyCustomDomain: req.CustomDomain, frpKeyVersion: req.Version,
		frpKeyRemoteDir: req.RemoteDir, frpKeyDownloadURL: req.DownloadURL,
	} {
		if err := setStr(key, v); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	setInt := func(key string, v *int) error {
		if v == nil {
			return nil
		}
		return pg.SetSetting(key, strconv.Itoa(*v))
	}
	for key, v := range map[string]*int{
		frpKeySSHPort: req.SSHPort, frpKeyBindPort: req.BindPort,
		frpKeyVhostHTTPPort: req.VhostHTTPPort, frpKeyVhostHTTPSPort: req.VhostHTTPSPort,
	} {
		if err := setInt(key, v); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	oldPassCred := int64(frpSettingInt(pg, frpKeySSHPasswordCred, 0))
	oldKeyCred := int64(frpSettingInt(pg, frpKeySSHKeyCred, 0))
	oldTokenCred := int64(frpSettingInt(pg, frpKeyTokenCred, 0))
	if req.SSHPassword != nil && strings.TrimSpace(*req.SSHPassword) != "" {
		if _, err := s.saveFRPSecretSetting(r.Context(), frpKeySSHPasswordCred, frpVaultUserSSHPass, *req.SSHPassword, oldPassCred); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.SSHKey != nil && strings.TrimSpace(*req.SSHKey) != "" {
		if _, err := s.saveFRPSecretSetting(r.Context(), frpKeySSHKeyCred, frpVaultUserSSHKey, *req.SSHKey, oldKeyCred); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.Token != nil && strings.TrimSpace(*req.Token) != "" {
		if _, err := s.saveFRPSecretSetting(r.Context(), frpKeyTokenCred, frpVaultUserToken, strings.TrimSpace(*req.Token), oldTokenCred); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.ClearToken {
		if oldTokenCred > 0 && s.vault != nil {
			_ = s.vault.Delete(r.Context(), oldTokenCred, "admin")
		}
		_ = pg.SetSetting(frpKeyTokenCred, "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.loadFRPSettings()})
}
