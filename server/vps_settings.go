package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/vault"
)

// 统一 VPS / 公网服务器配置：一处配置，多处复用。
//
//	FRP 反向代理    —— frps 的 SSH 部署主机、frpc 的 server_addr、http/https 默认域名
//	C2 反弹回连     —— ResolveConnectBack 的 LHOST + 监听器 SSH 反向隧道（ssh -R 等价）
//	sidecar 工具    —— JNDI / 监听器 / FRP 的 ssh_host/ssh_port/ssh_user/ssh_pass/ssh_key/lhost/server_addr
//
// 非敏感字段存 settings（vps.*）；SSH 密码与私钥只存凭据保险库（vault），
// settings 只记录 vault credential id；API 只返回 *_set 标记，不回显明文，
// 日志/台账也不写明文。旧的 frp.* SSH 配置作为逐字段兜底只读兼容，已有部署
// 无需重新填写凭据；一旦统一 VPS 填写了地址，统一配置优先。
const (
	vpsKeyHost            = "vps.host"
	vpsKeySSHPort         = "vps.ssh_port"
	vpsKeySSHUser         = "vps.ssh_user"
	vpsKeySSHPasswordCred = "vps.ssh_password_cred"
	vpsKeySSHKeyCred      = "vps.ssh_key_cred"
	vpsKeyDomain          = "vps.domain"
	vpsKeyLabel           = "vps.label"
	vpsDefaultSSHPort     = 22
	vpsVaultUserSSHPass   = "vps_ssh_password"
	vpsVaultUserSSHKey    = "vps_ssh_key"
)

// vpsSettings is the non-secret view returned to the UI.
type vpsSettings struct {
	Host           string `json:"host"`
	SSHPort        int    `json:"ssh_port"`
	SSHUser        string `json:"ssh_user"`
	Domain         string `json:"domain"`
	Label          string `json:"label"`
	SSHPasswordSet bool   `json:"ssh_password_set"`
	SSHKeySet      bool   `json:"ssh_key_set"`
	Configured     bool   `json:"configured"`
	// InheritedFRP is true when the values are being read from the legacy
	// frp.* settings (existing FRP-only deployment) rather than vps.*.
	InheritedFRP bool `json:"inherited_from_frp,omitempty"`
}

// vpsRuntimeConfig carries resolved secrets for callers (never serialized).
type vpsRuntimeConfig struct {
	vpsSettings
	SSHPassword  string `json:"-"`
	SSHKey       string `json:"-"`
	PasswordCred int64  `json:"-"`
	KeyCred      int64  `json:"-"`
}

func (c vpsRuntimeConfig) usable() bool {
	return strings.TrimSpace(c.Host) != ""
}

func (c vpsRuntimeConfig) hasPassword() bool {
	return strings.TrimSpace(c.SSHPassword) != ""
}

func (c vpsRuntimeConfig) hasKey() bool {
	return strings.TrimSpace(c.SSHKey) != ""
}

// normalizeVPSHost strips an http(s) scheme / trailing slash and spaces.
func normalizeVPSHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
		raw = u.Host
	}
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "/"))
}

// loadVPSSettings reads the unified VPS settings, falling back per field to the
// legacy frp.* public-server settings when vps.* is not configured yet.
func (s *Server) loadVPSSettings() vpsSettings {
	st := vpsSettings{SSHPort: vpsDefaultSSHPort}
	if s == nil || s.m == nil || s.m.pg == nil {
		return st
	}
	pg := s.m.pg
	host := frpSettingStr(pg, vpsKeyHost)
	user := frpSettingStr(pg, vpsKeySSHUser)
	port := frpSettingInt(pg, vpsKeySSHPort, 0)
	domain := frpSettingStr(pg, vpsKeyDomain)
	label := frpSettingStr(pg, vpsKeyLabel)
	passCred := int64(frpSettingInt(pg, vpsKeySSHPasswordCred, 0))
	keyCred := int64(frpSettingInt(pg, vpsKeySSHKeyCred, 0))

	inherited := false
	if host == "" {
		if v := frpSettingStr(pg, frpKeySSHHost); v != "" {
			host = v
			inherited = true
		}
	}
	if user == "" {
		if v := frpSettingStr(pg, frpKeySSHUser); v != "" {
			user = v
			inherited = true
		}
	}
	if port <= 0 {
		if v := frpSettingInt(pg, frpKeySSHPort, 0); v > 0 {
			port = v
			inherited = true
		} else {
			port = vpsDefaultSSHPort
		}
	}
	if domain == "" {
		if v := frpSettingStr(pg, frpKeyCustomDomain); v != "" {
			domain = v
			inherited = true
		}
	}
	if passCred <= 0 {
		if c := int64(frpSettingInt(pg, frpKeySSHPasswordCred, 0)); c > 0 {
			passCred = c
			inherited = true
		}
	}
	if keyCred <= 0 {
		if c := int64(frpSettingInt(pg, frpKeySSHKeyCred, 0)); c > 0 {
			keyCred = c
			inherited = true
		}
	}

	st.Host = host
	st.SSHPort = port
	st.SSHUser = user
	st.Domain = domain
	st.Label = label
	st.SSHPasswordSet = passCred > 0
	st.SSHKeySet = keyCred > 0
	st.Configured = host != "" && user != "" && (passCred > 0 || keyCred > 0)
	st.InheritedFRP = inherited && frpSettingStr(pg, vpsKeyHost) == ""
	return st
}

func (s *Server) vpsVaultSecret(ctx context.Context, credID int64) (string, error) {
	if credID <= 0 {
		return "", nil
	}
	if s == nil || s.vault == nil {
		return "", errors.New("凭据保险库未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	it, err := s.vault.Get(ctx, credID, -1)
	if err != nil || it == nil {
		return "", errors.New("读取 VPS 凭据保险库条目失败")
	}
	return it.Secret, nil
}

// vpsResolvedConfig loads settings + resolved vault secrets.
func (s *Server) vpsResolvedConfig(ctx context.Context) (vpsRuntimeConfig, error) {
	cfg := vpsRuntimeConfig{vpsSettings: s.loadVPSSettings()}
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg, errors.New("数据库不可用")
	}
	pg := s.m.pg
	if c := int64(frpSettingInt(pg, vpsKeySSHPasswordCred, 0)); c > 0 {
		cfg.PasswordCred = c
	} else {
		cfg.PasswordCred = int64(frpSettingInt(pg, frpKeySSHPasswordCred, 0))
	}
	if c := int64(frpSettingInt(pg, vpsKeySSHKeyCred, 0)); c > 0 {
		cfg.KeyCred = c
	} else {
		cfg.KeyCred = int64(frpSettingInt(pg, frpKeySSHKeyCred, 0))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var err error
	if cfg.SSHPassword, err = s.vpsVaultSecret(ctx, cfg.PasswordCred); err != nil {
		return cfg, err
	}
	if cfg.SSHKey, err = s.vpsVaultSecret(ctx, cfg.KeyCred); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// vpsResolvedForInjection is the best-effort variant used on hot paths (manual
// tool runs / MCP tool assembly): a vault read failure still returns the
// settings-only view so host/user defaults keep working.
func (s *Server) vpsResolvedForInjection() vpsRuntimeConfig {
	if s == nil || s.m == nil || s.m.pg == nil {
		return vpsRuntimeConfig{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg, err := s.vpsResolvedConfig(ctx)
	if err != nil {
		return vpsRuntimeConfig{vpsSettings: s.loadVPSSettings()}
	}
	return cfg
}

func (s *Server) saveVPSCredSetting(ctx context.Context, credSettingKey, username, secret string, oldCred int64) (int64, error) {
	if s.vault == nil {
		return 0, errors.New("凭据保险库未初始化")
	}
	meta, _ := json.Marshal(map[string]any{"purpose": "vps_" + username})
	cid, err := s.vault.Save(ctx, vault.SaveInput{
		TaskID: 0, Kind: "key", Username: username, Secret: secret, Meta: meta,
	}, "admin")
	if err != nil {
		return 0, fmt.Errorf("保存 VPS 凭据到保险库失败: %w", err)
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

func (s *Server) getVPSSettings(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.loadVPSSettings()})
}

func (s *Server) putVPSSettings(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, http.StatusServiceUnavailable, "凭据保险库未初始化")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	var req struct {
		Host          *string `json:"host"`
		SSHPort       *int    `json:"ssh_port"`
		SSHUser       *string `json:"ssh_user"`
		SSHPassword   *string `json:"ssh_password"` // 空串=不变更
		ClearPassword bool    `json:"clear_password"`
		SSHKey        *string `json:"ssh_key"` // 空串=不变更
		ClearKey      bool    `json:"clear_key"`
		Domain        *string `json:"domain"`
		Label         *string `json:"label"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	pg := s.m.pg
	if req.Host != nil {
		host := normalizeVPSHost(*req.Host)
		if host != "" {
			if _, err := validateFRPValue(host, "VPS 地址", frpHostValueRe); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if err := pg.SetSetting(vpsKeyHost, host); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	if req.SSHPort != nil {
		if *req.SSHPort < 1 || *req.SSHPort > 65535 {
			writeErr(w, http.StatusBadRequest, "SSH 端口必须在 1-65535 之间")
			return
		}
		if err := pg.SetSetting(vpsKeySSHPort, strconv.Itoa(*req.SSHPort)); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	if req.SSHUser != nil {
		user := strings.TrimSpace(*req.SSHUser)
		if strings.ContainsAny(user, " \t\r\n") {
			writeErr(w, http.StatusBadRequest, "SSH 用户名不能包含空白字符")
			return
		}
		if err := pg.SetSetting(vpsKeySSHUser, user); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	if req.Domain != nil {
		domain := strings.TrimSpace(*req.Domain)
		if domain != "" {
			if _, err := validateFRPValue(domain, "自定义域名", frpDomainValueRe); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if err := pg.SetSetting(vpsKeyDomain, domain); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	if req.Label != nil {
		if err := pg.SetSetting(vpsKeyLabel, strings.TrimSpace(*req.Label)); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}

	oldPassCred := int64(frpSettingInt(pg, vpsKeySSHPasswordCred, 0))
	oldKeyCred := int64(frpSettingInt(pg, vpsKeySSHKeyCred, 0))
	if req.ClearPassword {
		if oldPassCred > 0 && s.vault != nil {
			_ = s.vault.Delete(r.Context(), oldPassCred, "admin")
		}
		// Also drop a legacy frp.* password so clearing does not silently
		// resurrect the old credential through the fallback path.
		if c := int64(frpSettingInt(pg, frpKeySSHPasswordCred, 0)); c > 0 && s.vault != nil {
			_ = s.vault.Delete(r.Context(), c, "admin")
		}
		_ = pg.SetSetting(vpsKeySSHPasswordCred, "")
		_ = pg.SetSetting(frpKeySSHPasswordCred, "")
	} else if req.SSHPassword != nil && strings.TrimSpace(*req.SSHPassword) != "" {
		if _, err := s.saveVPSCredSetting(r.Context(), vpsKeySSHPasswordCred, vpsVaultUserSSHPass, *req.SSHPassword, oldPassCred); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.ClearKey {
		if oldKeyCred > 0 && s.vault != nil {
			_ = s.vault.Delete(r.Context(), oldKeyCred, "admin")
		}
		if c := int64(frpSettingInt(pg, frpKeySSHKeyCred, 0)); c > 0 && s.vault != nil {
			_ = s.vault.Delete(r.Context(), c, "admin")
		}
		_ = pg.SetSetting(vpsKeySSHKeyCred, "")
		_ = pg.SetSetting(frpKeySSHKeyCred, "")
	} else if req.SSHKey != nil && strings.TrimSpace(*req.SSHKey) != "" {
		if _, err := s.saveVPSCredSetting(r.Context(), vpsKeySSHKeyCred, vpsVaultUserSSHKey, strings.TrimSpace(*req.SSHKey), oldKeyCred); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.loadVPSSettings()})
}
