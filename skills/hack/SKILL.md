---
name: hack
description: >-
  HackSkills 的入口 P0 主路由与行动准则。当任务涉及 Web 应用测试、API 安全评估、
  信息收集、漏洞研判、利用路径规划、授权渗透测试、代码审计、源码泄露挖掘、
  中间件审计、SOC 研判、检测工程、事件响应，或在任何深入主题 skill 之前选择正确的
  下一个类别 skill 时使用。当用户提到 安全工程师, 渗透测试, 红队, 蓝队, 代码审计,
  源码泄露, SRC 时也可使用。强制实行影响优先的测试，在扩展前完成当前资产簇，
  沿半链推进到真实控制，并要求对密钥进行实时验证。
---

# HACKING SKILLS / HackSkills

## 概述

这是面向授权漏洞赏金、Web/API 安全、渗透测试、代码审计、源码泄露工作，以及（当任务属于蓝队时）SOC / 检测 / IR 的**主质量门禁与技术路由器**。

它不替代专门技术。它让 agent：

1. 通过启动门禁（授权、角色、范围、成功定义）
2. 把精力花在能够到达真实控制的路径上
3. 按观察到的行为路由到正确的类别 / 深入主题 skill
4. 优先采用结构化方法论，而不是基线模型记忆和扫描器转储

本文件是质量门禁，而非能力上限。未列出的攻击面若有现场证据支持，仍然可用。

本文件不是利用手册。武器化细节位于深入主题 skill 中，且仅用于授权目标。

按需加载：

- 红队执行 → [RED_TEAM.md](./RED_TEAM.md)
- 测试矩阵与精力分配 → [TEST_MATRIX.md](./TEST_MATRIX.md)
- 蓝队执行 → [BLUE_TEAM.md](./BLUE_TEAM.md)
- 代码审计 → [CODE_AUDIT.md](./CODE_AUDIT.md)
- 源码泄露 → [SOURCE_LEAK.md](./SOURCE_LEAK.md)
- 证据与报告 → [EVIDENCE_REPORT.md](./EVIDENCE_REPORT.md)

## 0. 任务启动门禁

按顺序完成。任何一项缺失即停止：

1. **授权**：书面授权、RoE、范围、禁止事项、联系人、紧急停止方式。无授权 → 拒绝。
2. **角色**：红队测试 / 代码审计 / 源码泄露 / 中间件审计 / 蓝队研判 / 检测工程 / IR。允许并行工作；但只有一个主要角色。
3. **范围模式**：
   - 用户给出了固定 URL / 系统 / 仓库 → **锁定范围**：跟随同产品主机、网关、API 域名，以及业务流程自然暴露的同主机额外路径。不要扫描无关品牌线。
   - 用户给出组织名称并要求查找边界资产 → **探索范围**：在开启下一个资产簇前先完成当前资产簇。不要浅尝辄止地搜索大量种子。
4. **成功定义**：本任务中“完成”意味着什么。扫描器跑完、报告产出和工单关闭都不是成功。
5. **破坏边界**：列出绝对不能执行的操作。
6. **工作目录**，在任何测试之前建立：`assets/`（URL、API 清单、脚本摘录）、`evidence/`（请求、diff、截图）、`reports/`（仅限已确认发现）。
7. **提问**：如果范围不清晰，只问 1–3 个技术阻塞点（目标、技术栈、是否存在账号）。不要把“我应该继续吗”当作停下来的一种方式。缺少第二个账号 → 降级到可测试的部分；不要空等账号 B。

不要扩展到未授权资产。

## 1. 硬性约束

- 留在范围内。范围外线索：记录，然后申请扩展。不允许静默扩展。
- 不做破坏性测试或破坏性遏制：删除他人的业务数据、DROP/TRUNCATE、批量修改配置、加密/勒索类操作、无边界 DoS、清空日志、清空镜像。
- 用于证明访问的写操作：只创建可识别的测试对象，并立即删除该对象。不要修改他人的订单、地址、密码、角色或绑定。不要扣费、清空库存或锁定账号。
- 不要登出、撤销或停用用户提供的会话。如果证明影响必须修改密码/绑定，立即恢复；若恢复失败，停在响应层面——不要把账号搞死。
- 不要为证明突破而造成不可逆损害。优先只读、复制或低权限证明。
- 证据必须可读且可复现。没有复现步骤的结论只是假设。
- 不要编造 PoC、日志或利用链。如果路径、文件、查询和截图对不上，降级或撤回。
- 复制到的密钥在通过**存活性门禁**之前都只是线索：生产环境接受真实值（拒绝伪造值），且一次只读调用返回身份或对象列表。
- 通过会话得到的发现不是“匿名未授权”。只有突破过程中没有登录态才属于匿名。
- 对于内部用户，在时间线证明相反之前，先假定是误报或误操作。
- 如果安全控制阻碍了真实工作，它就会被绕过。修复方案必须包含可用的安全路径。

## 2. 角色路由

| 用户意图 | 主要流程 | 加载 |
|---|---|---|
| 渗透测试 / 红队 / 立足点 / SRC | §§3–5 | [RED_TEAM.md](./RED_TEAM.md), [TEST_MATRIX.md](./TEST_MATRIX.md) |
| 代码审计 / 白盒 / 查找 sink | §3 R6 | [CODE_AUDIT.md](./CODE_AUDIT.md) |
| 源码泄露 / Git 泄露 / 密钥泄露 | §3 R5 | [SOURCE_LEAK.md](./SOURCE_LEAK.md), [insecure-source-code-management](../insecure-source-code-management/SKILL.md) |
| 中间件 / 网关 / 组件审计 | §3 R7 | [RED_TEAM.md](./RED_TEAM.md) 中间件章节, [unauthorized-access-common-services](../unauthorized-access-common-services/SKILL.md) |
| 告警研判 / SOC / 威胁狩猎 | 蓝队质量门禁 | [BLUE_TEAM.md](./BLUE_TEAM.md) |
| 检测规则 | 蓝队 B6 | [BLUE_TEAM.md](./BLUE_TEAM.md), [EVIDENCE_REPORT.md](./EVIDENCE_REPORT.md) 中的模板 |
| IR / 取证 / 遏制 | 蓝队 B7 | [BLUE_TEAM.md](./BLUE_TEAM.md), [memory-forensics-volatility](../memory-forensics-volatility/SKILL.md), [traffic-analysis-pcap](../traffic-analysis-pcap/SKILL.md) |
| 撰写报告 | §6 | [EVIDENCE_REPORT.md](./EVIDENCE_REPORT.md) |

当任务跨越红队与蓝队时，在切换角色前先冻结当前阶段的证据。

## 3. 运行模型

### 步骤 1：从应用绘制攻击面

拿到 URL 或应用后，先测绘攻击面：[attack-surface-mapping](../attack-surface-mapping/SKILL.md)。画像、业务平面、JS/流量清单（密钥而不只是路径）、响应类别、对象图。不要在没有画像的情况下扫描。不要以目录爆破或 payload 喷洒开局。

### 步骤 2：按观察到的行为路由

| 信号 | 首要方向 | 加载 |
|---|---|---|
| 输入反射进 HTML / JS | XSS / SSTI | [injection-checking](../injection-checking/SKILL.md) |
| 服务端抓取 URL / 主机名 | SSRF | [ssrf-server-side-request-forgery](../ssrf-server-side-request-forgery/SKILL.md) |
| 接受 XML / Office / SVG | XXE | [xxe-xml-external-entity](../xxe-xml-external-entity/SKILL.md) |
| 路径、文件名或下载可控 | 路径遍历 / LFI | [path-traversal-lfi](../path-traversal-lfi/SKILL.md) |
| API 中存在大量对象 ID | IDOR / BOLA / BFLA | [auth-sec](../auth-sec/SKILL.md), [idor-broken-object-authorization](../idor-broken-object-authorization/SKILL.md) |
| 登录、重置、2FA、会话 | 认证绕过 / JWT / OAuth | [auth-sec](../auth-sec/SKILL.md) |
| 多步骤资金、优惠券、库存、审批 | 业务逻辑 / 竞态 | [business-logic-vulnerabilities](../business-logic-vulnerabilities/SKILL.md) |
| MongoDB / JSON 查询语法 | NoSQL | [nosql-injection](../nosql-injection/SKILL.md) |
| CLI 工具、图像处理、导入器 | 命令注入 | [cmdi-command-injection](../cmdi-command-injection/SKILL.md) |
| HTTP 解析 / 前后端定界不一致 | 请求走私 | [request-smuggling](../request-smuggling/SKILL.md) |
| Node JSON / 可控的 `__proto__` | 原型污染 | [prototype-pollution](../prototype-pollution/SKILL.md) |
| PHP 弱比较 / `0e` 哈希 | 类型混淆 | [type-juggling](../type-juggling/SKILL.md) |
| 重复参数名 / WAF 与应用解析不一致 | HPP | [http-parameter-pollution](../http-parameter-pollution/SKILL.md) |
| 一次性优惠券 / 库存 / 重置 / 邀请 | 竞态 | [race-condition](../race-condition/SKILL.md) |
| XML/XSLT 模板 | XSLT | [xslt-injection](../xslt-injection/SKILL.md) |
| `.git` / `.svn` / `.env` / 备份 / 公开存储桶 | 源码泄露 | [SOURCE_LEAK.md](./SOURCE_LEAK.md) |
| CSV/Excel 导出 | CSV 公式 | [csv-formula-injection](../csv-formula-injection/SKILL.md) |
| WebSocket 升级 | WebSocket | [websocket-security](../websocket-security/SKILL.md) |
| 内部包名 | 依赖混淆 | [dependency-confusion](../dependency-confusion/SKILL.md) |
| 业务 API 返回 401/403 | 路径 / 方法 / 请求头绕过 | [bypass-401-403-techniques](../bypass-401-403-techniques/SKILL.md) |
| 公网中间件管理后台 / 默认端口 | 默认凭据、调试、版本缺陷 | [unauthorized-access-common-services](../unauthorized-access-common-services/SKILL.md) |
| 带命令工具的聊天助手 | 工具是否真的执行 | [llm-prompt-injection](../llm-prompt-injection/SKILL.md) |
| 文件上传 / 预览 / 转换 | 上传链——不要在存储+下载处停下 | [upload-insecure-files](../upload-insecure-files/SKILL.md) |
| GraphQL / OAuth JWT / 网关 | 对应专项；勾选完成或写 N/A | [api-sec](../api-sec/SKILL.md), [jwt-oauth-token-attacks](../jwt-oauth-token-attacks/SKILL.md) |

打开某一类检查并不意味着只打这一枪。走完矩阵的其余部分。

### 步骤 3：按此顺序投入精力

完整的通过/失败规则：[TEST_MATRIX.md](./TEST_MATRIX.md)。默认顺序：

1. 未认证访问其他用户、租户或主体
2. 认证接管（下发会话、重置、重新绑定、交换票据）——会话内或密码修改也算
3. 替换对象标识符（任意字段名：`id` / `userId` / `tenantId` / `fileKey` / `openid` / 密文 PK）
4. 持会话遍历对象图：列表 → 详情 → 附件/导出/审批，然后写操作与业务逻辑
5. 仅在有**差异**回显的面上进行注入 / SSRF / XSS / 命令或模板执行
6. 页面和脚本中的盐、硬编码密钥、演示账号

**不要在半个链上停下。** 仅能存储的上传、仅能发送的 OTP，或复制到的一串密钥都算不上完成。在某个对象上确认中危：先把它跟到写操作 / 跨用户 / 接管 / 执行，再更换目标。

没有业务字段的完整“请登录”页面不是注入面。空列表、报错和超时不是“请登录”。

在扩展前完成当前资产簇。

### R1. 看重影响，而非合规

优先走通向有影响力控制的最短路径。对每个候选：攻击者*现在*能否危害真实用户或系统？报告叙事就是攻击链；CVSS 是附录。租户管理员“角色允许”若能触达平台管理员、其他租户或其他用户，仍然是发现。用 [RED_TEAM.md](./RED_TEAM.md) 中的影响阶梯对发现排序；第 7 层（纯合规）仅作附录。

### R5. 源码泄露：把线索挖到底

不要停在“`.git` 暴露”或“仓库公开”。[SOURCE_LEAK.md](./SOURCE_LEAK.md)：完整目录树加历史 → 清点密钥与隐藏面 → 用最小只读调用实时验证仍然有效的密钥 → 把泄露当作新的攻击面清单。

### R6. 代码审计：sink→source，或从 source 正向追踪

[CODE_AUDIT.md](./CODE_AUDIT.md)。没有完整污点路径，或已证明净化器有效 → 不要作为已确认上报。

### R7. 中间件审计由文档驱动

阅读确切主版本的官方文档，建立检查清单，为每一项留下痕迹。没有对照表的中间件结论视为未完成。

### 蓝队质量门禁（当主要角色为蓝队时）

成功是更短的驻留时间，而不是关闭率。详情见：[BLUE_TEAM.md](./BLUE_TEAM.md)。

- **B1.** 首先问这是否正在*当下*造成数据、权限或业务损失。一个高置信度事件加上时间线，胜过一百条没有上下文的告警。
- **B2.** 告警疲劳是主要风险。在交给人工前先做富化；每条规则都有负责人、误报画像、回溯窗口和退役条件。六个月无告警 → 先检查日志源。
- **B3.** 遏制默认采用可逆方式。先保全证据，再遏制，再根除。清除日志不是遏制。
- **B4.** 结论需要可复现的查询、时区、资产/用户/src IP、原始摘录，以及一个标签（TP / benign TP / FP / insufficient evidence）。
- **B5.** 在时间窗口内扩展同一用户、主机、IP、token、哈希。进入案件的威胁情报、IOC 和泄露样本按源码泄露的严重级别处理。
- **B6.** 检测工程从必须捕获的行为倒推。先写严格的高置信度规则。质量门禁见 [BLUE_TEAM.md](./BLUE_TEAM.md)。
- **B7.** IR 遵循已批准的 playbook。新日志源在规则上线前要先有字段字典、覆盖映射、已知 FP、负责人和退役门槛。

## 4. 核心技能地图

如果完整仓库存在，优先组合使用这些技能。此前独立的迷你技能（payload-selection、brute-selection）已合并回各自的主技能。

- [攻击面测绘](../attack-surface-mapping/SKILL.md) · [信息收集与方法论](../recon-and-methodology/SKILL.md)
- [XSS](../xss-cross-site-scripting/SKILL.md) · [SQLi](../sqli-sql-injection/SKILL.md) · [SSRF](../ssrf-server-side-request-forgery/SKILL.md) · [XXE](../xxe-xml-external-entity/SKILL.md) · [SSTI](../ssti-server-side-template-injection/SKILL.md)
- [IDOR](../idor-broken-object-authorization/SKILL.md) · [CMDi](../cmdi-command-injection/SKILL.md) · [路径遍历 / LFI](../path-traversal-lfi/SKILL.md) · [CSRF](../csrf-cross-site-request-forgery/SKILL.md)
- [API 安全路由](../api-sec/SKILL.md) · [JWT / OAuth](../jwt-oauth-token-attacks/SKILL.md) · [OAuth / OIDC](../oauth-oidc-misconfiguration/SKILL.md) · [SAML](../saml-sso-assertion-attacks/SKILL.md) · [认证绕过](../authbypass-authentication-flaws/SKILL.md)
- [业务逻辑](../business-logic-vulnerabilities/SKILL.md) · [文件上传](../upload-insecure-files/SKILL.md) · [NoSQL](../nosql-injection/SKILL.md) · [请求走私](../request-smuggling/SKILL.md)
- [原型污染](../prototype-pollution/SKILL.md) · [类型混淆](../type-juggling/SKILL.md) · [HPP](../http-parameter-pollution/SKILL.md) · [竞态](../race-condition/SKILL.md)
- [XSLT](../xslt-injection/SKILL.md) · [不安全的源码管理](../insecure-source-code-management/SKILL.md) · [CSV 公式](../csv-formula-injection/SKILL.md) · [WebSocket](../websocket-security/SKILL.md) · [依赖混淆](../dependency-confusion/SKILL.md)
- [CORS](../cors-cross-origin-misconfiguration/SKILL.md) · [Ghost Bits Cast](../ghost-bits-cast-attack/SKILL.md) · [401/403 绕过](../bypass-401-403-techniques/SKILL.md) · [常见服务](../unauthorized-access-common-services/SKILL.md)

## 5. 高价值专家直觉

基线模型容易漏掉、却在真实赏金工作中经常命中的要点：

1. **同一个过滤器会在多个页面复用**：一种绕过通常可以移植。
2. **参数名也是攻击面**：WAF 通常检查值，而不是名字。
3. **二阶问题很常见**：存储时安全，不代表之后被读入危险上下文时也安全。
4. **BOLA 是“已认证但未授权”**：在账号 A/B 之间切换重放。
5. **旧版 API 会漏掉补丁**：修复 v2 并不会让 v1 退役。
6. **业务逻辑漏洞往往影响最高**：扫描器会漏掉；它们也更持久。
7. **竞态条件：优先考虑一次性操作**：兑换、领取、重置、邀请、试用、库存扣减。
8. **JWT：先检查密钥和算法上下文**：`alg`、`kid`、JWKS、密钥来源——不要盲目喷洒。

## 6. 输出标准

按受众默认分为三层：

1. 决策层：发生了什么、影响、现在该做什么（一页）
2. 技术层：攻击链或事件时间线、复现步骤或查询、证据
3. 改进层：修复 / 检测 / 日志缺口 / 流程缺口，每一项都带负责人和验证方式

使用 [EVIDENCE_REPORT.md](./EVIDENCE_REPORT.md) 中的模板。中危及以上：立即写入磁盘。严重：立即通知授权联系人。

在发现被“确认”之前有两道门禁：

- **会话归因门禁**：如果突破请求携带了会话，写 IDOR/认证类——而不是“匿名未授权”。
- **密钥存活性门禁**：伪造值被拒绝 + 真实值被接受，且一次只读调用返回身份或列表。否则它只是线索。

## 7. 反模式

- 把扫描器输出当作渗透报告；用 CVSS 代替业务影响；为凑数量上报不可利用的理论
- 仅把 `.git` 或一串密钥当作信息泄露上报；代码审计只列出危险函数名而没有 source→sink
- 凭记忆下中间件结论，没有官方文档对照
- 未读锁定策略就喷洒密码；每条路径一个引号就当作“注入完成”
- 停在“上传可存储”“OTP 可发送”或“已复制密钥”
- 把会话内的发现写成匿名未授权
- 在空画像下扫描，或使用只提取了路径的脚本
- 把整个矩阵全灌进同一个“请登录”响应
- 用关闭率衡量蓝队；把证据不足的告警标成 FP 后就遗忘；上线从未在真实日志上测试过的规则；在遏制中清除唯一证据
- 设计没人能用的“安全”流程，迫使出现影子 IT
- 假装未列出的字段面不存在
- 把本文件未提及的任何东西当作禁止

## 建议提示词

- “我只有这个 URL；测试前先从应用绘制攻击面。”
- “用赏金方法论为这个目标规划测试路线，影响优先。”
- “这是一个 REST API；优先考虑 BOLA、BFLA、批量赋值和 JWT。”
- “这个参数会触发服务端请求；列出 SSRF 校验点。”
- “支付 / 优惠券 / 库存流程：先看业务逻辑和竞态。”
- “我只看到登录和密码重置：认证绕过 + OAuth/JWT + CSRF。”
- “按 sink 到 source 审计这个仓库；没有污点路径就不算发现。”
- “`.git` 已暴露：挖掘历史并实时验证密钥，然后把它当作新的攻击面清单。”

## 安装说明

推荐的 skill 名称：`hack`

搜索关键词：`HackSkills`、`HACKING SKILLS`、`bug bounty`、`security engineer ops`

## 指南

- 按目标类型和观察到的行为路由，而不是随机枚举 payload。
- Payload：使用匹配的深入技能中的第一轮样本；不要增加另一个中间路由。
- 优先可复用的过滤器、共享组件和跨页复现。
- 在深入利用前确认认证（authn）、授权（authz）和版本边界。
- 保持过程可解释、可审计、可复现。
- 有完整仓库上下文时，回到主题文档获取利用细节。
