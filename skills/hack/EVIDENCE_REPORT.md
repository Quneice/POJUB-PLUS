# 证据与报告标准

红蓝两队共用。写结论之前先读这个。

## 最小证据块

任何“已确认”的漏洞、入侵或风险，都必须能被不在现场的人复现。

```
Title
Location (URL / host / repo path / rule name / event ID)
Time (with timezone)
Preconditions
Step-by-step repro or step-by-step query
Observed result (redacted response, command output, or raw event)
Impact (what control was obtained / what harm was done)
Non-destructive proof (what was done, what was not)
Residual risk
Fix or detection recommendation
Evidence attachment names
```

缺少复现步骤或查询 → 只能标为“假设”或“证据不足”。

工作目录：`assets/` 放清单和脚本摘录，`evidence/` 放请求和 diff，`reports/` 只放已确认项。过程笔记不算正式发现。

## 可读性

- 截图包含地址栏、关键参数、时间、结果；需要时红框加一句说明
- 请求与响应去除 cookie、token、ID 号码、完整密钥
- 命令输出保留能证明权限的几行——而不是满屏垃圾
- 查询完整且可复制；过滤器、索引、时间窗口明确写出
- 时区保持一致；跨时区系统在时间线上注明换算

## 如何书写密钥

| 可写 | 不可写 |
|---|---|
| 密钥类型、后四位、指纹 | 完整密钥、完整 cookie |
| 权限范围、是否验证过有效性 | 可直接登录的连接字符串 |
| 文件路径与提交 | 未脱敏的 ID 号码、电话、邮件正文 |

完整密钥只能放在授权方约定的保险库中，并设置过期时间。

## 红队报告结构

1. 决策摘要：达到的最深影响层级、现在要修什么
2. 攻击链叙事（按时间，而不是按 CVE 编号）
3. 已确认发现（模板见下方）
4. 未覆盖项与时间盒限制
5. 检测缺口（给蓝队）
6. 附录：原始扫描器输出、合规项

不要把 Nessus/Nuclei 导出结果放进正文。

## 蓝队案件结构

1. 一句话结论
2. 影响范围（用户、主机、数据、业务）
3. 时间线
4. 查询与原始事件摘录
5. 已做遏制及其回滚方式
6. 清除 / 恢复
7. 检测与日志改进
8. 待决问题

## 严重度（影响优先）

使用影响阶梯；CVSS 仅作交叉校验：

- Critical：已掌控或可立即触达生产环境高权限或大批敏感数据，或入侵正在进行
- High：认证绕过、可访问核心数据的对象级 IDOR、有效云密钥、稳定通往主机的路径
- Medium：需要额外条件但路径真实
- Low：孤立的配置问题
- Info：有助于后续测试的线索；本身不构成危害

无法利用的理论不算 High。High 必须把利用条件写清楚。

## 立即通知

出现以下情况时不要等到收尾：

- 无需授权即可读取或修改生产数据
- 有效云密钥 / 域管理员等价权限
- 入侵正在进行的迹象
- 测试意外影响了业务（锁定、故障）

通知内容：时间、资产、已确认影响、建议的立即行动、我们已停止的操作。

## 两道写盘门禁

### 会话归因门禁

在写“匿名”或“无身份未授权”之前，先问：突破性请求是否携带会话？

- 有会话 → IDOR 或认证问题：“使用当前会话访问他人对象”
- 去掉凭据后仍可用 → 才写未认证
- 用会话测试过，却在报告中删掉 cookie 来标注匿名 = 禁止

### 密钥有效性门禁

复制一个字符串不算发现。私钥、访问密钥、连接字符串、JWT、可冒充他人的会话，必须同时满足：

1. 伪造值被拒，真实值被生产环境接受
2. 一次无影响的只读调用返回身份或对象列表

未通过门禁 → 仅算线索。占位符、过期值、伪造与真实得到相同错误、用于加密手机号的前端 salt——都不算结果。

## 不要作为结果归档

半条链；从未签发会话的弱口令；只有主机没有凭据的连接字符串；未通过有效性门禁的密钥；仅影响自身的 CSRF；缺少安全响应头；无利用路径的过期证书；HTTP 200 的 JSON；同角色可读或公开的运维数据；未造成账户接管或密码修改的未认证短信发送。拿不准就不要归档。

Medium、high、critical：确认后立即写盘。不要攒到最后批量写。同一任务中同一 URL 上的同类型问题：不要重复归档。

## 表述风格

- 说清取得了什么成果，不要宣传册腔调，不要“攻击者”表演
- 影响是这扇门实际打开的权限面，而不是这次测试打了多少发
- 不要编造未执行的破坏性操作；可以描述可改/可删表面，并标注未执行
- 复现步骤只保留突破所需的请求；对比和复制的参数放在使用它们的步骤里——不要空步骤

---

## 发现模板

复制并填写。删除不适用的行；不要留下占位内容。

~~~~md
## [ID] Title (impact in one sentence)

- Severity: critical / high / medium / low / info
- Status: confirmed / hypothesis / insufficient evidence
- Impact-ladder position: cloud/domain-admin equivalent | host or service privilege | service-account abuse | auth bypass or IDOR | chainable misconfig | isolated medium | compliance
- Asset:
- Environment: prod / staging / test / unknown
- Found at (timezone):
- Found how: red-team test / code audit / source leak / blue triage / hunt
- Did the break carry a session: yes / no (session present → do not write "anonymous unauthorized")
- Title register: anonymous unauthenticated (no session, reached someone else) / IDOR (session, someone else's object) / auth takeover / other
- Secret liveness gate: n/a / not passed (clue) / passed (fake-vs-real + identity or list)
- Matrix ticks: unauth / IDOR / injection / SSRF / exec / logic / upload chain / other; no entry → N/A + reason

### Problem
(Three to six sentences. What the attacker can do now, whom it harms.)

### Location
- URL / host / account / resource ID:
- Code: `path:line` symbol
- Config: effective file path
- Related commit / image / pipeline:

### Preconditions
- Account required:
- Role:
- Network position:
- Other:

### Repro or query
1.
2.
3.

### Diff
- Baseline:
- After probe:
- Subject or fields that changed:

### Observation
```
(redacted response, command output, or raw event)
```

### Taint or control path (code audit)
- Source:
- Propagation:
- Sink:
- Sanitizer: none / present but failed (why) / effective (if effective, do not file as confirmed)
- Authz-matrix gap:

### Source-leak clues (if applicable)
- Leak shape:
- History mined:
- Secret type and fingerprint:
- Read-only verified:
- Next-hop assets:

### Impact
- Control proven:
- Possible but unverified (hypothesis):
- Data or systems involved:

### Non-destructive statement
- Did:
- Did not:

### Remediation
1. Immediate:
2. Root:
3. How to verify the fix:

### Detection (for blue)
- Telemetry that should have been visible:
- Suggested rule hypothesis:
- Why existing rules missed it:

### Attachments
- Screenshot / request / query-export filenames:
~~~~

---

## 检测规则模板

上线前完整填写。质量门禁不通过 → 不要部署。

```md
## Rule name

- Status: draft / test / prod / retired
- Owner:
- Created:
- Last tuned:
- ATT&CK: Txxxx (sub-technique too)
- Severity: by business impact, not the product default
- Mode: strict / broad (broad needs a reason)

### Hypothesis
If the attacker does ________, we should see ________ in ________.

### Data source
- Product and index:
- Key fields:
- Field-dictionary link:
- Source health check:
- Retention:

### Logic
(Pseudocode or Sigma-style. Intent, not an unportable private GUI screenshot as the only truth.)

### Known TP fixture
- Source: red team / hunt / historical case / controlled exercise
- How to fire:
- Last hit:

### FP profile
- Expected benign fires:
- Suppression:
- Retro window and result (7–30 days):
- FP rate:

### Investigation hints
1. Look first at:
2. Then expand to:
3. When to label benign TP:
4. When to contain immediately:

### Containment suggestions
- Reversible actions:
- Actions that need approval:

### Retirement
- When to merge, shrink, or take offline:
- On six-month silence, check what first:

### Coverage gap
- What this rule explicitly cannot catch:
- Logs needed but not yet ingested:
```

---

## 模式卡片模板

仅用于可在同形态的其他系统上识别的技术。针对具体站点的路径、活动 ID 和已失效端点不构成卡片。Medium 发现写入报告，不写卡片。

```md
## Recognize
(Framework / parameter shape / business surface. Not a vendor, product, or path.)

## Where to hit
(A method, not the only entry. Say whether a session is required.)

## What counts as success
(Must answer: whose what appeared beyond baseline. HTTP 200 alone is forbidden.)

## False points
(When this shape is not a bug. This run not breaking through does not retire the technique.)

## Do not stop at
(Common half-chain endpoints, and where the chain must go)
```
