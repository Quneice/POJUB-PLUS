// C2 出口配置（可选功能）：解决「回连地址怎么填」的问题。两种网络形态：
//
//	direct —— POJUN 主机与目标网络可达（本机有公网或同内网）：LHOST 用本机
//	          网卡地址（net_context 已有），LPORT = 监听端口。
//	ssh    —— POJUN 主机无公网，用户有一台 VPS：POJUN 自动建立 SSH 反向隧道
//	          （把 VPS 的 :port 转发到本机 127.0.0.1:port），LHOST/LPORT 用 VPS
//	          的公网地址。隧道由平台托管（断线重连），监听器停止时拆除。
//	manual —— 用户已手工在 VPS 上配好端口转发：平台只负责在回连信息里展示
//	          中转地址，不管理隧道。
//
// 未单独配置 C2 出口时：若「设置 → VPS 服务器」已配置，则自动以 ssh 模式复用
// 该 VPS（地址 + SSH 端口/用户/密码或私钥），无需再单独填写；未配置 VPS 时
// 等价 direct（回退到 net_context 的本机地址）。旧的 c2_relay_* 设置仍作为
// 未配置 VPS 时的兼容回退。
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// netInterfaceAddrs 列出指定网卡的地址（CIDR 形态）。
func netInterfaceAddrs(name string) ([]string, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out, nil
}

// netDialUDP 建一条不出包的 UDP「连接」用于取默认路由源地址。
func netDialUDP(target string) (*net.UDPConn, error) {
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, raddr)
}

// C2 出口设置键（兼容旧配置；统一 VPS 配置见 vps_settings.go）。
const (
	settingC2RelayMode  = "c2_relay_mode"  // direct | ssh | manual（留空时：已配置 VPS → ssh，否则 direct）
	settingC2RelayHost  = "c2_relay_host"  // 未配置 VPS 时的中转机公网地址（回连 LHOST）
	settingC2RelaySSH   = "c2_relay_ssh"   // 未配置 VPS 时的 SSH 目标 "user@host:port"
	settingC2RelayPass  = "c2_relay_pass"  // 旧 SSH 密码（空=走 key）；脱敏回显
	settingC2RelayKey   = "c2_relay_key"   // 旧 SSH 私钥路径（可选，优先于密码）
	settingC2RelayIface = "c2_relay_iface" // direct 模式指定网卡（空=自动选默认路由网卡）
)

// ConnectBack 是给 agent 的回连参数（payload 里 LHOST/LPORT 该填什么）。
type ConnectBack struct {
	Mode  string `json:"mode"`  // direct | ssh | manual
	LHOST string `json:"lhost"` // 目标该连的地址
	LPORT int    `json:"lport"` // 目标该连的端口
	Via   string `json:"via,omitempty"`
}

// c2RelayCfg 是解析后的当前配置（含统一 VPS 解析出的 SSH 目标与凭据）。
type c2RelayCfg struct {
	Mode        string // 生效模式：direct | ssh | manual
	Host        string // 生效回连地址 LHOST
	SSH         string // 生效 SSH 目标展示串 user@host:port
	Iface       string // direct 模式网卡
	FromVPS     bool   // 地址与 SSH 凭据来自统一 VPS 配置
	HasPass     bool   // 是否有可用密码（脱敏提示）
	SSHHost     string
	SSHPort     int
	SSHUser     string
	SSHPassword string
	SSHKey      string // 私钥内容（VPS vault 或旧 c2_relay_key 文件）
	KeyReadErr  string // 旧 c2_relay_key 文件读取失败原因
}

func c2SettingStr(pg interface {
	GetSetting(key string) (string, bool, error)
}, key string) string {
	if pg == nil {
		return ""
	}
	v, _, err := pg.GetSetting(key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// parseRelaySSH parses "user@host:port" / "user@host" / "host:port".
func parseRelaySSH(raw string) (user, host string, port int) {
	port = 22
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		user, raw = raw[:i], raw[i+1:]
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			port = n
		}
		return
	}
	host = strings.Trim(raw, "[]")
	return
}

func readRelayKeyFile(path string) (string, string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", ""
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, strings.TrimPrefix(path, "~/"))
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Sprintf("读取 SSH 私钥文件 %s 失败: %v", path, err)
	}
	return string(b), ""
}

func (s *Server) c2RelayConfig() c2RelayCfg {
	cfg := c2RelayCfg{Mode: "direct"}
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg
	}
	pg := s.m.pg
	rawMode := c2SettingStr(pg, settingC2RelayMode)
	rawHost := c2SettingStr(pg, settingC2RelayHost)
	rawSSH := c2SettingStr(pg, settingC2RelaySSH)
	rawPass := c2SettingStr(pg, settingC2RelayPass)
	rawKey := c2SettingStr(pg, settingC2RelayKey)
	cfg.Iface = c2SettingStr(pg, settingC2RelayIface)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	vps, verr := s.vpsResolvedConfig(ctx)
	if verr != nil {
		vps = vpsRuntimeConfig{vpsSettings: s.loadVPSSettings()}
	}
	useVPS := strings.TrimSpace(vps.Host) != ""

	if useVPS {
		// Unified VPS is the single source of relay host + SSH credentials.
		cfg.FromVPS = true
		cfg.Host = strings.TrimSpace(vps.Host)
		cfg.SSHHost = cfg.Host
		cfg.SSHPort = vps.SSHPort
		if cfg.SSHPort <= 0 {
			cfg.SSHPort = vpsDefaultSSHPort
		}
		cfg.SSHUser = strings.TrimSpace(vps.SSHUser)
		cfg.SSHKey = strings.TrimSpace(vps.SSHKey)
		if cfg.SSHKey != "" {
			cfg.SSHPassword = "" // 私钥优先，与旧行为一致
			cfg.HasPass = strings.TrimSpace(vps.SSHPassword) != ""
		} else {
			cfg.SSHPassword = strings.TrimSpace(vps.SSHPassword)
			cfg.HasPass = cfg.SSHPassword != "" || vps.SSHPasswordSet
		}
		if cfg.SSHUser != "" {
			cfg.SSH = fmt.Sprintf("%s@%s:%d", cfg.SSHUser, cfg.SSHHost, cfg.SSHPort)
		} else {
			cfg.SSH = fmt.Sprintf("%s:%d", cfg.SSHHost, cfg.SSHPort)
		}
	} else {
		// Legacy c2_relay_* configuration (no unified VPS configured yet).
		cfg.Host = rawHost
		if rawSSH != "" {
			cfg.SSH = rawSSH
			cfg.SSHUser, cfg.SSHHost, cfg.SSHPort = parseRelaySSH(rawSSH)
		}
		if rawKey != "" {
			cfg.SSHKey, cfg.KeyReadErr = readRelayKeyFile(rawKey)
		}
		if cfg.SSHKey == "" {
			cfg.SSHPassword = rawPass
		}
		cfg.HasPass = rawPass != ""
	}

	switch rawMode {
	case "direct", "ssh", "manual":
		cfg.Mode = rawMode
	default:
		if useVPS {
			cfg.Mode = "ssh"
		} else {
			cfg.Mode = "direct"
		}
	}
	return cfg
}

// ResolveConnectBack 把监听端口解析成目标应连的地址。
// ssh/manual 模式：LPORT=本机监听端口（隧道按 1:1 转发到 VPS 同号端口——规则
// 简单，agent 与人工排查都不用对表）；LHOST=统一 VPS 地址（或旧 c2_relay_host）。
func (s *Server) ResolveConnectBack(listenerPort int) ConnectBack {
	cfg := s.c2RelayConfig()
	if cfg.Mode == "ssh" || cfg.Mode == "manual" {
		if strings.TrimSpace(cfg.Host) != "" {
			via := "中转 " + cfg.Host
			if cfg.FromVPS {
				via = "VPS 中转 " + cfg.Host
			}
			return ConnectBack{Mode: cfg.Mode, LHOST: strings.TrimSpace(cfg.Host), LPORT: listenerPort, Via: via}
		}
	}
	return ConnectBack{Mode: "direct", LHOST: s.localIPFor(cfg.Iface), LPORT: listenerPort}
}

// localIPFor 取本机出口地址（net_context 工具同款思路的精简版）：
// 指定网卡用其地址；否则拨 UDP 8.8.8.8:80 取默认路由源地址（不发包）；
// 全失败回落 127.0.0.1。
func (s *Server) localIPFor(iface string) string {
	if strings.TrimSpace(iface) != "" {
		if addrs, err := netInterfaceAddrs(iface); err == nil {
			for _, a := range addrs {
				if ip := strings.Split(a, "/")[0]; ip != "" && ip != "127.0.0.1" {
					return ip
				}
			}
		}
	}
	c, err := netDialUDP("8.8.8.8:80")
	if err == nil {
		defer func() { _ = c.Close() }()
		if addr := c.LocalAddr().String(); strings.Contains(addr, ":") {
			if ip := strings.Split(addr, ":")[0]; ip != "" {
				return ip
			}
		}
	}
	return "127.0.0.1"
}

// ── SSH 反向隧道托管（原生 Go SSH：跨平台，无需系统 ssh / sshpass） ──────────

// relayTunnel 是一个监听器对应的 SSH 反向隧道。
type relayTunnel struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	client *ssh.Client
	ln     net.Listener
}

func (t *relayTunnel) set(client *ssh.Client, ln net.Listener) {
	t.mu.Lock()
	oldLn, oldClient := t.ln, t.client
	t.client, t.ln = client, ln
	t.mu.Unlock()
	if oldLn != nil {
		_ = oldLn.Close()
	}
	if oldClient != nil {
		_ = oldClient.Close()
	}
}

func (t *relayTunnel) close() {
	if t == nil {
		return
	}
	t.cancel()
	t.mu.Lock()
	ln, client := t.ln, t.client
	t.ln, t.client = nil, nil
	t.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if client != nil {
		_ = client.Close()
	}
}

// relayTunnels 托管每监听器一条的 SSH 反向隧道。
type relayTunnels struct {
	mu     sync.Mutex
	byName map[string]*relayTunnel
}

var relayTunnelMgr = &relayTunnels{byName: map[string]*relayTunnel{}}

func openRelayForward(ctx context.Context, ccfg *ssh.ClientConfig, addr string, port int) (*ssh.Client, net.Listener, error) {
	d := net.Dialer{Timeout: 15 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("连接公网服务器 SSH %s 失败: %w", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(raw, addr, ccfg)
	if err != nil {
		_ = raw.Close()
		return nil, nil, fmt.Errorf("SSH 认证/握手失败: %w", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	ln, err := client.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("在公网服务器建立反向端口转发失败（需 sshd 允许 AllowTcpForwarding 且 GatewayPorts yes/clientspecified）: %w", err)
	}
	return client, ln, nil
}

// serveRelayListener accepts forwarded connections on ln and pipes each one to
// 127.0.0.1:localPort. It returns when Accept fails (tunnel closed / dropped).
func serveRelayListener(ln net.Listener, localPort int) {
	for {
		remote, err := ln.Accept()
		if err != nil {
			return
		}
		go func(r net.Conn) {
			defer r.Close()
			local, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 10*time.Second)
			if err != nil {
				return
			}
			defer local.Close()
			done := make(chan struct{}, 2)
			go func() {
				_, _ = io.Copy(local, r)
				done <- struct{}{}
			}()
			go func() {
				_, _ = io.Copy(r, local)
				done <- struct{}{}
			}()
			<-done
			_ = r.Close()
			_ = local.Close()
			<-done
		}(remote)
	}
}

// startRelayTunnel 为监听器建 SSH 反向隧道：VPS :port → 本机 127.0.0.1:port。
// 首次连接同步建立（失败随响应返回）；之后由后台 goroutine 在断线时指数退避
// 重连，直到监听器停止（ctx 取消）。
func (s *Server) startRelayTunnel(name string, port int) error {
	cfg := s.c2RelayConfig()
	if cfg.KeyReadErr != "" {
		return fmt.Errorf("%s", cfg.KeyReadErr)
	}
	if cfg.SSHHost == "" || cfg.SSHUser == "" {
		return fmt.Errorf("SSH 中继未配置：请先在「设置 → VPS 服务器」填写 VPS 地址与 SSH 用户（或配置 c2_relay_ssh）")
	}
	var auths []ssh.AuthMethod
	if cfg.SSHKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(cfg.SSHKey))
		if err != nil {
			return fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if cfg.SSHPassword != "" {
		auths = append(auths, ssh.Password(cfg.SSHPassword))
	}
	if len(auths) == 0 {
		return fmt.Errorf("SSH 中继缺少认证凭据：请先在「设置 → VPS 服务器」填写 SSH 密码或私钥")
	}
	sshPort := cfg.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}
	addr := net.JoinHostPort(cfg.SSHHost, strconv.Itoa(sshPort))
	ccfg := &ssh.ClientConfig{
		User:            cfg.SSHUser,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // 运维自有的中转机，与 frp_ssh 一致
		Timeout:         15 * time.Second,
	}
	tunnelCtx, cancel := context.WithCancel(context.Background())
	client, ln, err := openRelayForward(tunnelCtx, ccfg, addr, port)
	if err != nil {
		cancel()
		return err
	}
	t := &relayTunnel{cancel: cancel}
	t.set(client, ln)

	relayTunnelMgr.mu.Lock()
	if old := relayTunnelMgr.byName[name]; old != nil {
		old.close()
	}
	relayTunnelMgr.byName[name] = t
	relayTunnelMgr.mu.Unlock()

	go func() {
		curClient, curLn := client, ln
		backoff := 3 * time.Second
		for {
			serveRelayListener(curLn, port)
			if tunnelCtx.Err() != nil {
				return
			}
			_ = curClient.Close()
			log.Printf("[c2] SSH 中继隧道断开（%s :%d），%s 后重连", name, port, backoff)
			for {
				select {
				case <-tunnelCtx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff < time.Minute {
					backoff *= 2
				}
				nc, nl, oerr := openRelayForward(tunnelCtx, ccfg, addr, port)
				if oerr != nil {
					log.Printf("[c2] SSH 中继重连失败（%s :%d）: %v", name, port, oerr)
					continue
				}
				if tunnelCtx.Err() != nil {
					_ = nl.Close()
					_ = nc.Close()
					return
				}
				backoff = 3 * time.Second
				t.set(nc, nl)
				curClient, curLn = nc, nl
				log.Printf("[c2] SSH 中继隧道已重连（%s）：中转 :%d → 本机 127.0.0.1:%d", name, port, port)
				break
			}
		}
	}()
	log.Printf("[c2] SSH 中继隧道已建立（%s）：中转 :%d → 本机 127.0.0.1:%d", name, port, port)
	return nil
}

// stopRelayTunnel 拆除监听器对应的隧道：取消重连并关闭当前 SSH 连接与转发监听。
func stopRelayTunnel(name string) {
	relayTunnelMgr.mu.Lock()
	t := relayTunnelMgr.byName[name]
	delete(relayTunnelMgr.byName, name)
	relayTunnelMgr.mu.Unlock()
	if t != nil {
		t.close()
	}
}

// ── REST ────────────────────────────────────────────────────────────

// GET /api/c2/config — 回显当前 C2 出口配置（密码脱敏），并附带统一 VPS 的
// 生效信息，便于前端展示「复用 VPS 配置」。
func (s *Server) c2ConfigGet(w http.ResponseWriter, r *http.Request) {
	cfg := s.c2RelayConfig()
	rawHost, rawSSH, rawKey := "", "", ""
	if s.m != nil && s.m.pg != nil {
		rawHost = c2SettingStr(s.m.pg, settingC2RelayHost)
		rawSSH = c2SettingStr(s.m.pg, settingC2RelaySSH)
		rawKey = c2SettingStr(s.m.pg, settingC2RelayKey)
	}
	vpsHost := ""
	if cfg.FromVPS {
		vpsHost = cfg.Host
	}
	writeJSON(w, 200, map[string]any{
		"mode":           cfg.Mode,
		"host":           rawHost,
		"ssh":            rawSSH,
		"key":            rawKey,
		"iface":          cfg.Iface,
		"has_pass":       cfg.HasPass,
		"vps_configured": cfg.FromVPS,
		"vps_host":       vpsHost,
		"effective_host": cfg.Host,
		"effective_ssh":  cfg.SSH,
	})
}

// PUT /api/c2/config — 保存 C2 出口配置。字段为 nil 时保持不变；mode 只收
// direct/ssh/manual；清空 password 用空串。已配置统一 VPS 时，地址与 SSH
// 凭据以 VPS 配置为准，这里的 host/ssh/password/key 仅作为未配置 VPS 时的兼容项。
func (s *Server) c2ConfigPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode  *string `json:"mode"`
		Host  *string `json:"host"`
		SSH   *string `json:"ssh"`
		Pass  *string `json:"password"`
		Key   *string `json:"key"`
		Iface *string `json:"iface"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Mode != nil {
		m := strings.TrimSpace(*req.Mode)
		if m != "direct" && m != "ssh" && m != "manual" {
			writeErr(w, 400, "mode 只允许 direct/ssh/manual")
			return
		}
		if err := s.m.pg.SetSetting(settingC2RelayMode, m); err != nil {
			writeErr(w, 500, "保存 mode 失败: "+err.Error())
			return
		}
	}
	// 落库失败必须回错——配置写丢了用户却看到 200，下次重连回连地址就错了。
	put := func(key string, v *string) error {
		if v == nil {
			return nil
		}
		return s.m.pg.SetSetting(key, *v)
	}
	for _, kv := range []struct {
		key string
		val *string
	}{
		{settingC2RelayHost, req.Host},
		{settingC2RelaySSH, req.SSH},
		{settingC2RelayPass, req.Pass},
		{settingC2RelayKey, req.Key},
		{settingC2RelayIface, req.Iface},
	} {
		if err := put(kv.key, kv.val); err != nil {
			writeErr(w, 500, "保存 "+kv.key+" 失败: "+err.Error())
			return
		}
	}
	s.c2ConfigGet(w, r)
}
