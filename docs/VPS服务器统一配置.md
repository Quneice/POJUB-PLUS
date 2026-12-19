# 统一 VPS / 公网服务器配置

> 一处配置，所有需要远程服务器的能力自动复用：**FRP 反向代理**、**C2 反弹回连**、**JNDI / 远程监听器 / FRP 渗透工具**。
> 入口：系统设置 → 网络与流量 →「VPS 服务器（统一公网服务器）」；接口 `GET/PUT /api/settings/vps`。

## 1. 配置项

| 字段 | 说明 | 存储 |
| --- | --- | --- |
| `host` | VPS 公网地址（IP 或域名；允许粘贴 `http(s)://...` 自动规范化） | `settings.vps.host` |
| `ssh_port` | SSH 端口，默认 22 | `settings.vps.ssh_port` |
| `ssh_user` | SSH 用户名 | `settings.vps.ssh_user` |
| `ssh_password` | SSH 密码（PUT 时留空 = 不变更；`clear_password:true` 清除） | 仅存 vault（`vps_ssh_password`），settings 只存 credential id |
| `ssh_key` | SSH 私钥文本（OpenSSH/PEM；留空 = 不变更；`clear_key:true` 清除） | 仅存 vault（`vps_ssh_key`） |
| `domain` | 可选，FRP http/https 默认自定义域名 | `settings.vps.domain` |
| `label` | 可选备注/标签 | `settings.vps.label` |

响应只返回 `host/ssh_port/ssh_user/domain/label/ssh_password_set/ssh_key_set/configured/inherited_from_frp`，**不回显密码/私钥明文**；日志与台账同样不写明文。

## 2. 复用范围

### 2.1 FRP 反向代理（`server/frp_settings.go` + `frp_ssh.go` + `reverse_proxy.go`）
- `frpResolvedConfig` 从统一 VPS 读取 SSH 地址/端口/用户/密码或私钥（vault）与默认域名；FRP 专属参数（`bind_port`、`vhost_*`、`version`、`remote_dir`、`download_url`、独立 `token`）仍在「FRP 反向代理（专属参数）」卡片配置。
- `frps` 部署与 `frpc.toml` 的 `server_addr`/`custom_domain` 自动使用 VPS 地址/域名。

### 2.2 C2 反弹回连（`server/c2_relay.go` + `listeners_api.go`）
- `c2RelayConfig()` 在统一 VPS 已配置（`host` 非空）时自动复用 VPS 地址与 SSH 凭据：
  - 未显式保存 `c2_relay_mode` 时生效模式默认 `ssh`；收到目标连接前由平台用原生 Go `x/crypto/ssh` 建立反向端口转发（VPS `:port` → 本机 `127.0.0.1:port`，断线指数退避重连，监听器停止即拆除）。
  - `ResolveConnectBack(port)` / `listener_start` 工具 / agent 回连参数中的 `LHOST` 自动为 VPS 地址。
  - C2 页仍可切换 `direct` / `ssh` / `manual`；已配置 VPS 时页面不再要求重复填写地址与 SSH 凭据。
- 原生 C2 监听器创建时 `base_url` 留空 → 自动生成 `http://<VPS 地址>:<port>`。

### 2.3 sidecar 渗透工具（`server/vps_defaults.go` + `pentesttools/tools/pentest/*`）
- **手动运行**（`/system/pentest-tools` → `POST /api/pentest-tools/tools/{id}/run`）：主服务代理在任务 scope 校验之后、转发 sidecar 之前补齐空白参数；显式填写永远优先；自动填入的 VPS 地址不会误触发目标 scope 拦截。
- **AI/MCP 调用**：组装 Agent 工具时按 input schema 包装含 `ssh_host`/`lhost`/`server_addr` 的 MCP 工具并补默认值（`wrapVPSDefaultMCPTools`）。
- 注入字段：`ssh_host`、`ssh_port`（处理表单默认 22 与 VPS 端口不同的情况）、`ssh_user`、`ssh_pass`、`ssh_key`、`lhost`、`server_addr`、`custom_domain`（仅 `proxy_type=http/https`）。
- sidecar 的 `web.jndi`、`pentest.tunnel.listener`、`pentest.tunnel.frp` 支持 `ssh_key` 私钥文本参数（与 `ssh_pass` 可二选一或同时提供）。

## 3. 兼容与迁移

- 旧「FRP 反向代理（公网服务器）」的 `frp.ssh_host` / `frp.ssh_user` / `frp.ssh_port` / `frp.ssh_password_cred` / `frp.ssh_key_cred` / `frp.custom_domain` 作为逐字段只读兜底：未写 `vps.host` 时设置页显示 `inherited_from_frp:true` 并提示保存迁移。
- 旧 `c2_relay_*`（含 `c2_relay_host`/`c2_relay_ssh`/`c2_relay_pass`/`c2_relay_key`）仅在未配置统一 VPS 时生效。
- 一旦统一 VPS 配置了 `host`，统一配置优先于旧 FRP/C2 地址与凭据。

## 4. 运维要点

- 目标 VPS 的 `sshd` 需允许 `AllowTcpForwarding yes`；要让反向隧道/C2 监听端口对外可达，还需 `GatewayPorts clientspecified`（或 `yes`）并放行对应防火墙/安全组端口。
- JNDI / 反向监听器需要目标能直连 VPS 的引用端口/HTTP 端口/监听端口；FRP http/https 需自定义域名解析到 VPS。
- 相关测试：`server/vps_settings_test.go`（设置往返与 vault、旧 FRP 回退、FRP/C2 接线、手动/MCP 注入、代理链路）、`pentesttools/tools/pentest/ssh_auth_test.go`。
