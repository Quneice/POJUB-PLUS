package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// 10：FRP 反向代理公网服务器侧 —— 通过 SSH 在配置的公网服务器部署/更新 frps。
// 凭据来自 frp 设置（密码/私钥存 vault）；frps.toml 的 token 只通过 stdin 写入，
// 不落日志、不写台账 metadata。

func sshRun(ctx context.Context, client *ssh.Client, cmd string, stdin []byte, timeout time.Duration) (string, error) {
	if client == nil {
		return "", errors.New("SSH 未连接")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	type result struct {
		out []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		out, rerr := sess.CombinedOutput(cmd)
		ch <- result{out: out, err: rerr}
	}()
	wait := timeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < wait {
			wait = rem
		}
	}
	select {
	case r := <-ch:
		if r.err != nil {
			return string(r.out), fmt.Errorf("%w（输出: %s）", r.err, truncateTunnelText(string(r.out), 300))
		}
		return string(r.out), nil
	case <-ctx.Done():
		_ = sess.Close()
		return "", ctx.Err()
	case <-time.After(wait):
		_ = sess.Close()
		return "", fmt.Errorf("SSH 命令超时（%s）: %s", wait, truncateTunnelText(cmd, 120))
	}
}

// dialFRPSSH opens an SSH connection to the configured public server.
func dialFRPSSH(ctx context.Context, cfg frpRuntimeConfig) (*ssh.Client, error) {
	host := strings.TrimSpace(cfg.SSHHost)
	if host == "" {
		return nil, errors.New("未配置公网服务器 SSH 主机")
	}
	if strings.TrimSpace(cfg.SSHUser) == "" {
		return nil, errors.New("未配置公网服务器 SSH 用户名")
	}
	port := cfg.SSHPort
	if port <= 0 {
		port = frpDefaultSSHPort
	}
	var auths []ssh.AuthMethod
	if pw := strings.TrimSpace(cfg.SSHPassword); pw != "" {
		auths = append(auths, ssh.Password(pw))
	}
	if key := strings.TrimSpace(cfg.SSHKey); key != "" {
		signer, err := ssh.ParsePrivateKey([]byte(key))
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if len(auths) == 0 {
		return nil, errors.New("未配置公网服务器 SSH 密码或私钥（请先在设置 → VPS 服务器 填写，密钥存入 vault）")
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: 15 * time.Second}
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("连接公网服务器 SSH %s 失败: %w", addr, err)
	}
	ccfg := &ssh.ClientConfig{
		User:            strings.TrimSpace(cfg.SSHUser),
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // 运维自有的公网中转机，TOFU 不落盘
		Timeout:         15 * time.Second,
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, ccfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("SSH 认证/握手失败: %w", err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// frpSSHDetectPlatform detects the public server OS/arch via SSH.
func frpSSHDetectPlatform(ctx context.Context, client *ssh.Client) (frpTargetPlatform, error) {
	out, err := sshRun(ctx, client, "uname -s; uname -m", nil, 20*time.Second)
	if err != nil {
		return frpTargetPlatform{}, fmt.Errorf("检测公网服务器平台失败: %w", err)
	}
	plat, perr := parseUnamePlatform(out)
	if perr != nil {
		return frpTargetPlatform{}, fmt.Errorf("公网服务器需为 Linux x86_64/aarch64（%v）", perr)
	}
	if plat.GOOS != "linux" {
		return frpTargetPlatform{}, fmt.Errorf("公网服务器系统 %s 暂不支持（需要 Linux）", plat.GOOS)
	}
	return plat, nil
}

func buildFRPSTOML(bindPort, vhostHTTPPort, vhostHTTPSPort int, token string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "bindPort = %d\n", bindPort)
	if vhostHTTPPort > 0 {
		fmt.Fprintf(&b, "vhostHTTPPort = %d\n", vhostHTTPPort)
	}
	if vhostHTTPSPort > 0 {
		fmt.Fprintf(&b, "vhostHTTPSPort = %d\n", vhostHTTPSPort)
	}
	b.WriteString("auth.method = \"token\"\n")
	fmt.Fprintf(&b, "auth.token = %q\n", token)
	b.WriteString("log.to = \"console\"\n")
	b.WriteString("log.level = \"info\"\n")
	return []byte(b.String())
}

// deployFRPSViaSSH writes frps + frps.toml to the public server and (re)starts
// frps, then waits for the bind port to become reachable from this host.
func (s *Server) deployFRPSViaSSH(ctx context.Context, client *ssh.Client, cfg frpRuntimeConfig, frpsBin []byte, token string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	homeOut, err := sshRun(ctx, client, "echo $HOME", nil, 15*time.Second)
	if err != nil {
		return fmt.Errorf("读取公网服务器 HOME 失败: %w", err)
	}
	home := strings.TrimSpace(homeOut)
	if home == "" {
		home = "/root"
	}
	dir := strings.TrimSpace(cfg.RemoteDir)
	if dir == "" {
		dir = "~/.pojun-frp"
	}
	if strings.HasPrefix(dir, "~/") {
		dir = strings.TrimRight(home, "/") + dir[1:]
	} else if dir == "~" {
		dir = home
	}
	dir = strings.TrimRight(dir, "/")
	if dir == "" || !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("无效的公网服务器 FRP 部署目录: %q（需为绝对路径或以 ~/ 开头）", cfg.RemoteDir)
	}
	dirQ := shellQuote(dir)
	if _, err := sshRun(ctx, client, "mkdir -p "+dirQ, nil, 20*time.Second); err != nil {
		return fmt.Errorf("创建公网服务器 FRP 目录失败: %w", err)
	}
	pidPathQ := shellQuote(dir + "/frps.pid")
	confPathQ := shellQuote(dir + "/frps.toml")
	tmpPathQ := shellQuote(dir + "/frps.tmp")
	binPathQ := shellQuote(dir + "/frps")
	// Stop any previous instance recorded in frps.pid.
	_, _ = sshRun(ctx, client, fmt.Sprintf("if [ -f %s ]; then kill \"$(cat %s)\" 2>/dev/null || true; fi", pidPathQ, pidPathQ), nil, 20*time.Second)
	conf := buildFRPSTOML(cfg.BindPort, cfg.VhostHTTPPort, cfg.VhostHTTPSPort, token)
	if _, err := sshRun(ctx, client, "cat > "+confPathQ, conf, 20*time.Second); err != nil {
		return fmt.Errorf("写入公网服务器 frps.toml 失败: %w", err)
	}
	if _, err := sshRun(ctx, client, "cat > "+tmpPathQ+" && mv -f "+tmpPathQ+" "+binPathQ+" && chmod 755 "+binPathQ, frpsBin, 120*time.Second); err != nil {
		return fmt.Errorf("上传公网服务器 frps 二进制失败: %w", err)
	}
	startCmd := fmt.Sprintf("cd %s && (nohup ./frps -c frps.toml > frps.log 2>&1 < /dev/null & echo $! > frps.pid) && cat frps.pid", dirQ)
	if _, err := sshRun(ctx, client, startCmd, nil, 25*time.Second); err != nil {
		return fmt.Errorf("启动公网服务器 frps 失败: %w", err)
	}
	// Wait for the frps bind port to accept connections from this host.
	addr := net.JoinHostPort(strings.TrimSpace(cfg.SSHHost), strconv.Itoa(cfg.BindPort))
	deadline := time.Now().Add(8 * time.Second)
	for {
		conn, derr := net.DialTimeout("tcp", addr, 800*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			logOut, _ := sshRun(context.Background(), client, "tail -n 20 "+shellQuote(dir+"/frps.log")+" 2>/dev/null || true", nil, 10*time.Second)
			msg := strings.TrimSpace(strings.ReplaceAll(logOut, token, "***"))
			if msg == "" {
				msg = derr.Error()
			}
			return fmt.Errorf("等待公网服务器 frps 监听 %s 超时（请检查安全组/防火墙是否放行 TCP %d 与 vhost 端口）；日志: %s",
				addr, cfg.BindPort, truncateTunnelText(msg, 500))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}
