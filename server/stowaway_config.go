package server

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

const (
	settingStowawayListenHost    = "stowaway_listen_host"
	settingStowawayListenPort    = "stowaway_listen_port"
	settingStowawaySecret        = "stowaway_secret"
	settingStowawayProtocol      = "stowaway_protocol"
	settingStowawayTLS           = "stowaway_tls_enable"
	settingStowawayDomain        = "stowaway_domain"
	settingStowawayHeartbeat     = "stowaway_heartbeat"
	settingStowawayAdvertiseHost = "stowaway_advertise_host"
	settingStowawayAdminPath     = "stowaway_admin_path"

	defaultStowawayPort = 10000
)

type stowawayConfig struct {
	ListenHost    string `json:"listen_host"`
	ListenPort    int    `json:"listen_port"`
	Secret        string `json:"secret"`
	Protocol      string `json:"protocol"`
	TLS           bool   `json:"tls_enable"`
	Domain        string `json:"domain"`
	Heartbeat     bool   `json:"heartbeat"`
	AdvertiseHost string `json:"advertise_host"`
	AdminPath     string `json:"admin_path"`
}

type stowawayConfigPatch struct {
	ListenHost    *string `json:"listen_host"`
	ListenPort    *int    `json:"listen_port"`
	Secret        *string `json:"secret"`
	Protocol      *string `json:"protocol"`
	TLS           *bool   `json:"tls_enable"`
	Domain        *string `json:"domain"`
	Heartbeat     *bool   `json:"heartbeat"`
	AdvertiseHost *string `json:"advertise_host"`
	AdminPath     *string `json:"admin_path"`
}

func defaultStowawayConfig() stowawayConfig {
	return stowawayConfig{
		ListenHost: "0.0.0.0",
		ListenPort: defaultStowawayPort,
		Protocol:   "tcp",
	}
}

var (
	stowawaySecretRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	stowawayHostnameRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	stowawayHostTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)
)

func validateStowawayHostToken(field, value string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return nil
	}
	if strings.ContainsAny(v, " \t\r\n/\\") {
		return fmt.Errorf("%s 不能包含空白或斜杠", field)
	}
	if net.ParseIP(v) != nil {
		return nil
	}
	if !stowawayHostTokenRe.MatchString(v) {
		return fmt.Errorf("%s 格式无效", field)
	}
	return nil
}

func normalizeStowawayConfig(cfg stowawayConfig) stowawayConfig {
	cfg.ListenHost = strings.TrimSpace(cfg.ListenHost)
	if cfg.ListenHost == "" {
		cfg.ListenHost = "0.0.0.0"
	}
	cfg.Secret = strings.TrimSpace(cfg.Secret)
	cfg.Protocol = strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if cfg.Protocol == "" {
		cfg.Protocol = "tcp"
	}
	cfg.Domain = strings.TrimSpace(cfg.Domain)
	cfg.AdvertiseHost = strings.TrimSpace(cfg.AdvertiseHost)
	cfg.AdminPath = strings.TrimSpace(cfg.AdminPath)
	if cfg.ListenPort == 0 {
		cfg.ListenPort = defaultStowawayPort
	}
	return cfg
}

func validateStowawayConfig(cfg stowawayConfig) error {
	cfg = normalizeStowawayConfig(cfg)
	if err := validateStowawayHostToken("监听地址", cfg.ListenHost); err != nil {
		return err
	}
	if cfg.ListenPort <= 0 || cfg.ListenPort > 65535 {
		return fmt.Errorf("监听端口必须在 1-65535 之间")
	}
	if cfg.Secret != "" && !stowawaySecretRe.MatchString(cfg.Secret) {
		return fmt.Errorf("通信密钥仅支持字母、数字、点、下划线和短横线（1-128 位）")
	}
	switch cfg.Protocol {
	case "tcp", "http", "ws":
	default:
		return fmt.Errorf("下游协议仅支持 tcp、http、ws")
	}
	if cfg.Domain != "" {
		if len(cfg.Domain) > 253 || !stowawayHostnameRe.MatchString(cfg.Domain) {
			return fmt.Errorf("Domain 格式无效")
		}
	}
	if err := validateStowawayHostToken("对外连接地址", cfg.AdvertiseHost); err != nil {
		return err
	}
	if len(cfg.AdminPath) > 512 {
		return fmt.Errorf("Admin 程序路径过长")
	}
	if strings.ContainsAny(cfg.AdminPath, "\r\n\x00") {
		return fmt.Errorf("Admin 程序路径包含非法字符")
	}
	return nil
}

// ListenArg 返回 -l 参数值。
func (cfg stowawayConfig) ListenArg() string {
	cfg = normalizeStowawayConfig(cfg)
	return net.JoinHostPort(cfg.ListenHost, strconv.Itoa(cfg.ListenPort))
}

// AdminArgs 生成 Stowaway admin 的启动参数（被动监听模式）。
func (cfg stowawayConfig) AdminArgs() []string {
	cfg = normalizeStowawayConfig(cfg)
	args := []string{"-l", cfg.ListenArg()}
	if cfg.Secret != "" {
		args = append(args, "-s", cfg.Secret)
	}
	if cfg.Protocol == "http" || cfg.Protocol == "ws" {
		args = append(args, "--down", cfg.Protocol)
	}
	if cfg.TLS {
		args = append(args, "--tls-enable")
	}
	if cfg.Domain != "" {
		args = append(args, "--domain", cfg.Domain)
	}
	if cfg.Heartbeat {
		args = append(args, "--heartbeat")
	}
	return args
}

func (cfg stowawayConfig) view() stowawayConfigView {
	cfg = normalizeStowawayConfig(cfg)
	return stowawayConfigView{
		ListenHost: cfg.ListenHost, ListenPort: cfg.ListenPort, Secret: cfg.Secret,
		Protocol: cfg.Protocol, TLS: cfg.TLS, Domain: cfg.Domain,
		Heartbeat: cfg.Heartbeat, AdvertiseHost: cfg.AdvertiseHost, AdminPath: cfg.AdminPath,
	}
}

type stowawayConfigView struct {
	ListenHost    string `json:"listen_host"`
	ListenPort    int    `json:"listen_port"`
	Secret        string `json:"secret"`
	Protocol      string `json:"protocol"`
	TLS           bool   `json:"tls_enable"`
	Domain        string `json:"domain"`
	Heartbeat     bool   `json:"heartbeat"`
	AdvertiseHost string `json:"advertise_host"`
	AdminPath     string `json:"admin_path"`
}

func (cfg stowawayConfig) applyPatch(p stowawayConfigPatch) stowawayConfig {
	if p.ListenHost != nil {
		cfg.ListenHost = *p.ListenHost
	}
	if p.ListenPort != nil {
		cfg.ListenPort = *p.ListenPort
	}
	if p.Secret != nil {
		cfg.Secret = *p.Secret
	}
	if p.Protocol != nil {
		cfg.Protocol = *p.Protocol
	}
	if p.TLS != nil {
		cfg.TLS = *p.TLS
	}
	if p.Domain != nil {
		cfg.Domain = *p.Domain
	}
	if p.Heartbeat != nil {
		cfg.Heartbeat = *p.Heartbeat
	}
	if p.AdvertiseHost != nil {
		cfg.AdvertiseHost = *p.AdvertiseHost
	}
	if p.AdminPath != nil {
		cfg.AdminPath = *p.AdminPath
	}
	return normalizeStowawayConfig(cfg)
}

// stowawayConnectHost 返回 Agent 命令提示中使用的 Admin 可达地址。
func stowawayConnectHost(cfg stowawayConfig, addresses []string) string {
	cfg = normalizeStowawayConfig(cfg)
	if cfg.AdvertiseHost != "" {
		return cfg.AdvertiseHost
	}
	if cfg.ListenHost != "" && cfg.ListenHost != "0.0.0.0" && cfg.ListenHost != "::" {
		if net.ParseIP(cfg.ListenHost) != nil {
			return cfg.ListenHost
		}
	}
	if len(addresses) > 0 {
		return addresses[0]
	}
	return "127.0.0.1"
}
