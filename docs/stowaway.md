# Stowaway 多级代理图形化管理

项目内置 Stowaway 预编译二进制（`server/stowaway_files/`，通过 `go:embed` 打包进主服务），
在「立足点 → Stowaway」页面即可托管 Admin、查看按内网层数形成的节点图、自动生成 Agent 命令提示，
并对每个节点做本地管理。

## 功能概览

- **Admin 托管**：在主服务进程内通过伪终端（Windows ConPTY / Unix PTY）启动并托管 Stowaway Admin，
  自动处理 go-prompt 控制台的重绘、异步事件与交互式提问；提供控制台输出查看、启动/停止/刷新拓扑。
- **内嵌资产**：包含 14 个预编译二进制（admin / agent × Linux x64/x86/arm64、Windows x64/x86、FreeBSD x86/arm）。
  启动 Admin 时按当前主机平台释放内置 Admin 到 `<dataDir>/stowaway/bin/`；也可在配置中填写自定义 Admin 程序路径。
- **命令提示**：根据 Agent 所处内网层数自动生成 Admin 控制台步骤与 Agent 启动命令。
  - 第 1 层：`./<agent> -c <对外连接地址>:<监听端口> -s <密钥> [--up ws|http] [--tls-enable] [--domain <域名>]`。
  - 命令中的 Agent 路径默认是 `./<agent>`（Windows 为 `.\<agent>`）；可通过 `agent_path`（页面「目标主机上的 Agent 路径」）指定目标机上的实际保存路径，已提前下载/上传 Agent 时直接复用即可。
  - 第 N+1 层：页面给出 `use <父节点ID>` → `listen` → `1` → `<端口>` 的 Admin 操作步骤，
    以及 `-c <节点可达IP>:<端口>` 的 Agent 命令；点击「让节点监听」可直接自动执行这些 Admin 步骤。
- **节点拓扑图（左键状态 / 右键交互）**：页面主体是 SVG 代理拓扑图，按内网层级从左到右分列（Admin → 第 1 层内网 → 第 2 层内网 …，带父子连线、层级列标题、缩放与状态高亮），默认仅显示一个 Admin 节点；
  - 左键点击节点：右侧展开「节点状态」面板，显示层级、主机/IP、父节点、子节点、备注，并实时读取节点 `status`（SOCKS5 / 正向映射 / 反向映射及活跃连接数），可手动刷新，并提供配置代理/节点管理入口；同时页面底部切换为该节点的「命令行」终端面板，可直接输入命令并查看回显（每个节点独立保存命令记录，支持 ↑/↓ 浏览历史、清空当前节点回显）；
  - 右键 Admin 节点：配置并启动/停止 Admin、添加第一层子节点、刷新拓扑；
  - 右键普通节点：查看状态、添加子节点、配置监听端口、配置代理（SOCKS5 / 正向 / 反向映射）、节点管理、下线节点；
  - 添加子节点弹窗中选择目标操作系统后生成对应内嵌 Agent 的可复制启动命令，结果区明确显示对应 Agent 并提供显式的「下载对应 Agent」按钮（不再选择即强制下载；已有文件时仅复制命令即可）；可填写目标主机上的实际 Agent 路径并更新命令（普通节点会先按填写的端口开启监听；平台列表按常见程度排序：Linux x86_64/Windows x64 优先，arm64 排在后面，避免选错架构；命令默认使用 `background_command` 后台运行并重定向输入输出，并带 `--reconnect 5` 自动重连；若节点未上线请检查目标架构 `uname -m` 与 `/tmp/stowaway-agent.log`）；复制完整命令后上传 Agent 到目标主机执行即可；
  - 不展示 Admin 控制台/命令行原始输出；节点管理弹窗执行 shell 命令后会直接显示目标 shell 回显（含命令、输出与错误信息），其它操作结果通过轻提示反馈；Agent 连接/上线/下线事件会自动触发拓扑刷新。
- **节点本地管理**：
  - shell 命令执行（进入节点 shell，执行单行命令并通过随机标记回收输出后退出，页面底部命令行/节点管理弹窗内展示命令回显）；默认超时 30 分钟（API 与 AI 工具可通过 `timeout_sec` 调整，最大 7200 秒），适配 fscan 等长耗时扫描；若命令超时仍未结束，不会向忙碌的 shell 注入 `exit`/`back`（Stowaway shell 为非交互 shell，Ctrl-C 无法中断前台命令，排队输入会打乱控制台），而是记录 pending 状态，待命令自行输出结束标记后再自动退出 shell 恢复控制台；
  - 节点备注（addmemo / delmemo）；
  - 扩展下一层：被动监听（Normal passive / IPTables Reuse / SOReuse 后端参数）、主动 `connect`；
  - SOCKS5 代理启动/停止；
  - 正向端口映射（forward）与反向端口映射（backward）启动/停止（停止时使用 `All` 关闭当前节点全部同类映射）；
  - 文件上传（multipart 上传后写入临时文件，再执行 Stowaway `upload`；远程路径以 `/` 或 `\` 结尾、或填写的实际是目标机上已存在的目录时，会自动拼接所选文件名，避免 Stowaway 把目录当文件创建而报 `Unable to create file`）与下载（`download` 到临时文件后回传浏览器）；
  - 节点下线（shutdown）。

## Admin 配置项

| 配置 | 对应 Stowaway 参数 | 说明 |
| --- | --- | --- |
| 监听地址 / 端口 | `-l <host>:<port>` | 默认 `0.0.0.0:10000` |
| 通信密钥 | `-s <secret>` | 可选；仅允许字母、数字、`.`、`_`、`-`（1-128 位） |
| 下游协议 | `--down tcp\|http\|ws` | `tcp` 时不传参数；`http`/`ws` 时 Agent 需带 `--up` 一致 |
| TLS | `--tls-enable` | 开启后禁用 AES，`-s` 仅用于节点认证与端口复用 |
| Domain / SNI | `--domain <domain>` | 主动模式下用于 TLS SNI / WebSocket Host |
| 心跳保活 | `--heartbeat` | 持续向第一个节点发送心跳，适配反向代理长连接 |
| 对外连接地址 | 仅用于生成提示 | 目标机访问项目主机使用的 IP/域名；为空时自动取本机网卡 IPv4 |
| Admin 程序路径 | 覆盖内置二进制 | 留空使用内置对应平台 Admin |

配置持久化在主服务 settings 表；Admin 运行期间不允许修改配置，需先停止。

## 实现要点

- `server/stowaway_pty_windows.go`：Windows ConPTY 启动器。Stowaway admin 的 go-prompt 控制台直接操作控制台，
  普通管道无法驱动；这里使用 `CreatePseudoConsole` + `STARTF_USESTDHANDLES`（标准输入/输出绑定到管道）
  并通过 `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` 附加伪控制台。
- `server/stowaway_pty_unix.go`：Unix 平台使用 `creack/pty`。
- `server/stowaway_terminal.go`：极简终端屏幕模型，处理 `\r` 重绘、`ESC[K` 擦除、退格、CSI/OSC 与自动换行，
  维护只增不减的已提交行用于命令输出/事件解析。
- `server/stowaway_session.go`：串行化控制台操作；识别 `(admin) >>` / `(node N) >>` 提示符；处理异步输出
  覆盖提示符、进度条与提示符重绘竞争、`shutdown` 后事件顶掉提示符等情况；解析交互式提问（listen、
  stopsocks/stopforward/stopbackward 的 y/n 与索引）。
- `server/stowaway_topology.go`：`detail` / `topo` / `status` 解析、内网层数计算（Admin 为第 0 层，
  直接连接 Admin 的节点为第 1 层内网，其子节点为第 2 层…）、层级命令提示生成。
- `server/stowaway_manager.go` / `stowaway_api.go`：配置持久化、生命周期、参数校验、REST API。
- 前端：`web/src/app/(main)/system/stowaway/page.tsx`、`stores/use-stowaway-store.ts`、
  `lib/stowaway-types.ts`，路由 `/system/stowaway`，导航「行动 → Stowaway 代理」。

## REST API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/stowaway/status` | Admin 状态、配置、节点列表、控制台尾部 |
| PUT | `/api/stowaway/settings` | 保存配置（运行中返回 409） |
| POST | `/api/stowaway/start` / `stop` | 启动 / 停止 Admin |
| POST | `/api/stowaway/refresh` | 强制刷新 detail/topo |
| GET | `/api/stowaway/assets` | 内嵌 Stowaway 资产列表 |
| GET | `/api/stowaway/assets/{name}` | 下载指定资产（如 agent 二进制） |
| POST | `/api/stowaway/hints` | 生成第一层或指定节点下一层的命令提示（可选 `agent_path` 指定目标机 Agent 路径） |
| GET | `/api/stowaway/nodes/{id}/status` | 节点 SOCKS/forward/backward 状态 |
| POST | `/api/stowaway/nodes/{id}/exec` | 执行单行 shell 命令 |
| POST/DELETE | `/api/stowaway/nodes/{id}/memo` | 添加 / 删除备注 |
| POST | `/api/stowaway/nodes/{id}/listen` | 在节点上开启被动监听 |
| POST | `/api/stowaway/nodes/{id}/connect` | 让节点主动连接新 Agent |
| POST | `/api/stowaway/nodes/{id}/socks`、`/socks/stop` | 启动 / 停止 SOCKS5 |
| POST | `/api/stowaway/nodes/{id}/forward`、`/forward/stop` | 启动 / 停止正向映射 |
| POST | `/api/stowaway/nodes/{id}/backward`、`/backward/stop` | 启动 / 停止反向映射 |
| POST | `/api/stowaway/nodes/{id}/shutdown` | 下线节点 |
| POST | `/api/stowaway/nodes/{id}/upload` | multipart 字段 `file` + `remote_path` |
| GET | `/api/stowaway/nodes/{id}/download?path=...` | 下载远端文件 |

命令类操作统一返回 `{ok, output, error?}`；会话未就绪/节点不存在等使用 HTTP 错误码。

## 测试

- 单元测试：`go test ./server -run 'TestStowaway|TestParseStowaway'`（终端解析、detail/topo/status 解析、
  层级提示、配置校验、内嵌资产、REST 校验、假进程生命周期）。
- 真实端到端测试（默认跳过，使用内嵌 admin/agent 二进制与真实伪终端）：
  `POJUN_STOWAWAY_E2E=1 go test ./server -run TestStowawayRealE2E -v`。
- 前端：`cd web && npx tsc --noEmit` 与 `NEXT_EXPORT=1 npx next build`（拓扑布局/页面随主前端构建）。

## 已知限制

- 每个 Admin 只接受一个直接连接的 Agent（Stowaway 协议限制），其余节点通过 `listen` / `connect` 挂到已有节点下。
- 未实现交互式 `ssh` / `sshtunnel` 与完整交互式 shell 会话；shell 以「执行单条命令并回收输出」方式提供。
- `stopforward` / `stopbackward` 实际二进制的索引选择存在 0 基偏差，界面固定以 `0 (All)` 关闭该节点全部同类映射。
- Stowaway 的 `upload` / `download` 参数按空白分隔，远程路径不能包含空白字符；本机临时路径含空格时 Windows 上会尝试 8.3 短路径。
- Stowaway 的 `upload` 第二个参数是远程**文件路径**而不是目录：直接传目录（如 `/usr/local/mysql/data/`）会触发 `Unable to create file, check ... status!`。本工具会自动拼接上传文件名；若仍报该错误，请检查目标目录是否存在、运行 Agent 的用户是否有写权限以及路径是否含空格。
- 停止 Admin 会终止本地 Admin 进程；目标机上的被动模式 Agent 仍会保持监听，可重新通过 `connect` 接入。


## AI / Agent 工具调用与优先级

平台把 Stowaway 作为 AI 搭建代理/隧道/多级内网跳板的**第一优先级方案**，通过 host tools 暴露给 AI（`server/stowaway_tools.go`），并随服务启动幂等播种到 tools 表，默认绑定到 `worker`、`lateral`、`exploit`、`privesc`、`pentest`、`worker.intranet`、`auto`、`vuln_test`、`mainagent`：

| 工具 | 类型 | 作用 |
| --- | --- | --- |
| `stowaway_deploy` | 写（默认人工审批） | 部署/复用平台主机 Stowaway Admin，返回状态、第一层 Agent 命令提示与内嵌 Agent 资产列表 |
| `stowaway_status` | 读 | 查看 Admin 状态、在线节点树/内网层级、Agent 资产与第一层命令提示 |
| `stowaway_hint` | 读 | 按内网层数生成第一层或指定节点下一层的 Agent 命令与 Admin 步骤 |
| `stowaway_node` | 写 | 节点本地管理：`status` / `exec` / `memo` / `listen` / `connect` / `socks_start` / `socks_stop` / `forward_start` / `forward_stop` / `backward_start` / `backward_stop` / `upload` / `shutdown` |
| `stowaway_stage_agent` | 写 | 把内嵌 Stowaway Agent 二进制经已登记 Webshell 立足点写入目标主机（自动分块，可选 `chmod`） |
| `stowaway_teardown` | 写 | 停止平台主机上的 Stowaway Admin |

AI 优先流程：

1. `stowaway_deploy` 启动/复用 Admin（可指定 `listen_port`、`secret`、`protocol`、`tls_enable`、`advertise_host`、`asset`）。
2. 按 `stowaway_hint` / `stowaway_deploy` 返回的命令，用 `stowaway_stage_agent(session_id, asset, remote_path, chmod=true)` 经 Webshell 写入内嵌 Agent，再用 `session_exec` 直接执行 `background_command`（Linux 为 `nohup ... >/tmp/stowaway-agent.log 2>&1 </dev/null &`，Windows 为 `cmd /c start "" /b ... >nul 2>&1`，避免前台常驻进程阻塞 WebShell 请求导致会话断开）。
3. `stowaway_status` 确认节点上线及 `layer_label`（第 N 层内网）。
4. `stowaway_node(action="socks_start", ...)` 启动本地 SOCKS5 并返回 `socks_addr/proxy_addr` 与 curl 用法（可再 `register_pivot`）；或 `forward_start` / `backward_start` 做端口映射。
5. 多级内网：`stowaway_node(action="listen", node_id=父节点, listen_port=...)` 开启被动监听并返回下一层 Agent 命令；用 `stowaway_stage_agent` 或 `stowaway_node(action="upload", asset=...)` + `exec` 投递下一层 Agent。
6. 结束时 `stowaway_teardown` 停止 Admin，并清理目标上的 Agent 进程/文件。

**回退规则**：代码注入的代理工作流（`agent/webshell_guidance.go`）与默认提示词要求 AI 先尝试 Stowaway；只有在 Stowaway 确实无法实现时（Admin 启动失败/端口受限、无执行通道无法投递或运行 Agent、目标平台无对应 Agent、被杀软/EDR 拦截、仅 HTTP 出网等）才回退到其他方式，并在结果中说明失败原因：

- 正向代理回退：`tunnel_deploy`（Neo-reGeorg / PHP Eval）或 `suo5_deploy`（SUO5 HTTP 正向代理）
- 反向代理 / 公网暴露：`reverse_proxy_deploy`（FRP）

`stowaway_deploy` 通过内置拦截规则 seed 批次 v9（`db/intercept_builtin_rules.go` + `db/db.go` `seedDefaultInterceptRulesV9`，含按名补种与 `intercept_enabled_tools` 合并）默认播种 `ask` 人工审批规则「[内置] Stowaway 代理部署审批」，并加入拦截默认启用工具集；`stowaway_stage_agent` 复用 Webshell 会话的归属与任务 scope 校验，经 `wsSessionLocker()` 串行写文件并把写入结果记入 `webshell_audit` 审计。
