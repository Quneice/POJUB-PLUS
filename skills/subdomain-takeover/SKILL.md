---
name: subdomain-takeover
description: >-
  子域名接管检测与利用实战手册。当目标存在悬空的 CNAME/NS/MX 记录，指向已取消配置的云资源、
  已过期的第三方服务，或攻击者可注册的未认领 SaaS 租户，从而以受害者域名提供内容时使用。
---

# SKILL：子域名接管 — 检测与利用实战手册

> **AI LOAD INSTRUCTION**：涵盖 CNAME/NS/MX 接管、按服务商指纹匹配、认领流程以及防御性监控。基础模型经常混淆“CNAME 存在”与“可接管”——关键在于 *CNAME 背后的资源是否无人认领且可被认领*。

## 0. 相关路由

- [ssrf-server-side-request-forgery](../ssrf-server-side-request-forgery/SKILL.md) 当子域名接管被用于绕过信任 `*.target.com` 的 SSRF 白名单时
- [cors-cross-origin-misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md) 当 CORS 信任 `*.target.com` 时 —— 接管即可进行完整的跨源读取
- [xss-cross-site-scripting](../xss-cross-site-scripting/SKILL.md) 接管使你在目标源下有脚本执行能力（cookie 窃取、OAuth 重定向滥用）
- [http-host-header-attacks](../http-host-header-attacks/SKILL.md) 当 Host 路由导致子域名范围的缓存或认证问题时
- [web-cache-deception](../web-cache-deception/SKILL.md) 当被接管的子域名与主域名共享缓存时

---

## 1. 核心概念

子域名接管发生于：

1. `sub.target.com` 有一条指向外部服务的 DNS 记录（CNAME、NS、A）
2. 外部资源**不再被配置**（已删除的 S3 bucket、已移除的 Heroku 应用等）
3. 攻击者能够在服务商处**注册/认领**完全相同的资源名
4. 攻击者现在控制了在 `sub.target.com` 下提供的内容

**影响**：cookie 窃取（父域 cookie）、OAuth token 拦截、在受信任域名下钓鱼、CORS 绕过、通过白名单子域名绕过 CSP。

---

## 2. 检测方法论

### 2.1 CNAME 枚举

```
1. Collect subdomains (amass, subfinder, assetfinder, crt.sh, SecurityTrails)
2. Resolve DNS for each:
   dig CNAME sub.target.com +short
3. For each CNAME → check if the CNAME target returns NXDOMAIN or a provider error
4. Match error response against fingerprint table (Section 3)
```

### 2.2 关键信号

| 信号 | 含义 |
|---|---|
| CNAME → `xxx.s3.amazonaws.com` + HTTP 404 "NoSuchBucket" | S3 bucket 已删除，可认领 |
| CNAME → `xxx.herokuapp.com` + "No such app" | Heroku 应用已删除 |
| CNAME → `xxx.github.io` + 404 "There isn't a GitHub Pages site here" | GitHub Pages 未认领 |
| CNAME 目标域名本身返回 NXDOMAIN | 目标域名已过期或从未存在 |
| CNAME → 服务商但 HTTP 200 返回默认停放页 | 可能可认领也可能不可 —— 需验证 |

### 2.3 自动化工具

| 工具 | 用途 |
|---|---|
| `subjack` | 自动化 CNAME 接管检查 |
| `nuclei -t takeovers/` | Nuclei 接管检测模板 |
| `can-i-take-over-xyz`（GitHub） | 哪些服务存在漏洞的参考 |
| `dnsreaper` | 多服务商接管扫描器 |
| `subzy` | 快速子域名接管验证 |

---

## 3. 服务商指纹表

| 服务商 | CNAME 模式 | 指纹（HTTP 响应） | 可认领？ |
|---|---|---|---|
| **AWS S3** | `*.s3.amazonaws.com` / `*.s3-website-*.amazonaws.com` | `NoSuchBucket` (404) | 是 —— 创建同名 bucket |
| **GitHub Pages** | `*.github.io` | `There isn't a GitHub Pages site here` (404) | 是 —— 创建仓库并启用 Pages |
| **Heroku** | `*.herokuapp.com` / `*.herokudns.com` | `No such app` | 是 —— 创建同名应用 |
| **Azure** | `*.azurewebsites.net` / `*.cloudapp.azure.com` / `*.trafficmanager.net` | 各种默认页面、NXDOMAIN | 是 —— 注册匹配的资源 |
| **Shopify** | `*.myshopify.com` | `Sorry, this shop is currently unavailable` | 是 —— 创建商店并添加自定义域名 |
| **Fastly** | CNAME 到 Fastly 边缘节点 | `Fastly error: unknown domain` | 是 —— 将域名添加到 Fastly 服务 |
| **Pantheon** | `*.pantheonsite.io` | 带 Pantheon 品牌标识的 `404 Site Not Found` | 是 |
| **Tumblr** | `*.tumblr.com`（自定义域名 CNAME） | `There's nothing here` / `Whatever you were looking for doesn't exist` | 是 |
| **WordPress.com** | CNAME 到 `*.wordpress.com` | `Do you want to register` | 是 —— 在 WP.com 认领域名 |
| **Zendesk** | `*.zendesk.com` | `Help Center Closed` / 错误页带 Zendesk 品牌标识 | 是 —— 创建匹配的子域名 |
| **Unbounce** | `*.unbouncepages.com` | `The requested URL was not found` | 是 |
| **Ghost** | `*.ghost.io` | Ghost 的 `404 Not Found` 错误 | 是 |
| **Surge.sh** | `*.surge.sh` | `project not found` | 是 |
| **Fly.io** | CNAME 到 `*.fly.dev` | Fly.io 默认 404 | 是 |

---

## 4. 接管流程 — 常见服务商

### 4.1 AWS S3

```
1. Confirm: curl -s http://sub.target.com → "NoSuchBucket"
2. Extract bucket name from CNAME (e.g., sub.target.com.s3.amazonaws.com → bucket = "sub.target.com")
3. aws s3 mb s3://sub.target.com --region <region>
4. Upload index.html proving control
5. Enable static website hosting
```

### 4.2 GitHub Pages

```
1. Confirm: curl -s https://sub.target.com → "There isn't a GitHub Pages site here"
2. Create GitHub repo (any name)
3. Add CNAME file containing "sub.target.com"
4. Enable GitHub Pages in repo settings
5. Wait for DNS propagation (GitHub verifies CNAME match)
```

### 4.3 Heroku

```
1. Confirm: curl -s http://sub.target.com → "No such app"
2. heroku create <app-name-from-cname>
3. heroku domains:add sub.target.com
4. Deploy proof-of-concept page
```

---

## 5. NS 接管 — 高严重性

NS 接管比 CNAME 接管**危险得多**：你控制了该区域的**所有 DNS 解析**。

### 如何发生

```
target.com NS → ns1.expireddomain.com
                 ↓
attacker registers expireddomain.com
                 ↓
attacker now controls ALL DNS for target.com
(A records, MX records, TXT records — everything)
```

### 检测

```
1. Enumerate NS records: dig NS target.com +short
2. Check each NS domain: whois ns1.example.com → is the domain expired or available?
3. Also check: dig A ns1.example.com → NXDOMAIN/SERVFAIL?
4. Subdelegated zones: check NS for sub.target.com specifically
```

### 影响

- 完全接管域名（提供任意内容、拦截邮件、通过 DNS-01 签发 TLS 证书）
- 使用 DNS 挑战从任意 CA 签发 DV 证书
- 修改 SPF/DKIM/DMARC → 以目标身份发送通过认证的邮件

---

## 6. MX 接管 — 邮件拦截

当 MX 记录指向已取消配置的邮件服务时：

```
target.com MX → mail.deadservice.com (service discontinued)
```

如果攻击者能够认领 `mail.deadservice.com` 或该邮件租户：
- 接收密码重置邮件
- 拦截敏感通信
- 可能重置使用基于邮件认证的账户

### 常见场景

已过期的 Google Workspace / Microsoft 365 租户 → MX 仍指向 Google/Microsoft → 攻击者创建新租户并认领该域名。

---

## 7. 泛域名 DNS 风险

如果 `*.target.com` 有指向可认领服务的泛解析 CNAME：
- **每个**未定义的子域名都有漏洞
- `anything.target.com` 都可以被接管
- 大幅增加攻击面

检测：`dig A random1234567.target.com` —— 如果解析成功，说明存在泛解析。

---

## 8. 检测与利用决策树

```
Subdomain discovered (sub.target.com)?
├── Resolve DNS records
│   ├── Has CNAME → external service?
│   │   ├── HTTP response matches known fingerprint? (Section 3)
│   │   │   ├── YES → Attempt claim on provider (Section 4)
│   │   │   │   ├── Claim successful → TAKEOVER CONFIRMED
│   │   │   │   └── Claim blocked (name reserved, region locked) → document, try variations
│   │   │   └── NO → Service active, no takeover
│   │   └── CNAME target NXDOMAIN?
│   │       ├── Target is a registrable domain? → Register it → full control
│   │       └── Target is a subdomain of active provider → check provider claim process
│   │
│   ├── Has NS records → external nameserver?
│   │   ├── NS domain expired/available? → Register → FULL ZONE TAKEOVER
│   │   └── NS domain active → no takeover
│   │
│   ├── Has MX → external mail service?
│   │   ├── Mail service deprovisioned/claimable? → Claim tenant → EMAIL INTERCEPTION
│   │   └── Active mail service → no takeover
│   │
│   └── Has A record → IP address?
│       ├── IP belongs to elastic cloud (AWS EIP, Azure, GCP)?
│       │   ├── IP unassigned? → Claim IP → serve content
│       │   └── IP assigned to another customer → no takeover
│       └── IP belongs to dedicated server → no takeover
│
└── Post-takeover impact assessment
    ├── Shared cookies with parent domain? → Session hijacking
    ├── CORS trusts *.target.com? → Cross-origin data theft
    ├── CSP whitelists *.target.com? → XSS via taken-over subdomain
    ├── OAuth redirect_uri allows sub.target.com? → Token theft
    └── Can issue TLS cert for sub.target.com? → Full MITM
```

---

## 9. 防御与修复

| 操作 | 优先级 |
|---|---|
| 取消配置云资源时删除 DNS 记录 | 关键 |
| 监控 CNAME 目标的 NXDOMAIN 响应 | 高 |
| 使用 DNS 监控工具（SecurityTrails、DNSHistory） | 高 |
| 在删除 DNS 记录前认领/预留资源名 | 高 |
| 审计 NS 委派 —— 确保 NS 域名归己所有并已续费 | 关键 |
| 避免指向第三方服务的泛解析 CNAME | 中 |
| 实施证书透明度（Certificate Transparency）监控 | 中 |

---

## 10. 技巧提示 — AI 模型遗漏之处

1. **CNAME ≠ 接管**：指向 S3 且返回 403 的 CNAME（bucket 存在但私有）并**不**存在漏洞。只有 `NoSuchBucket` (404) 才是。
2. **区域对 S3 很重要**：bucket 名称是全局的，但网站端点是区域性的。尝试从 CNAME 匹配区域。
3. **GitHub Pages 验证**：GitHub 增加了域名验证 —— 组织验证过的域名不能被他人认领。检查目标是否使用了此功能。
4. **边界情况**：某些服务商（例如 Cloudfront）需要特定的分发配置，而不仅仅是认领域名。
5. **二阶接管**：`sub.target.com CNAME → other.target.com CNAME → dead-service.com` —— 必须完整跟踪整条链。
6. **SPF 子域名接管**：如果 SPF 包含 `include:sub.target.com`，而你接管了 `sub.target.com`，你可以修改其 SPF TXT 记录以授权你的邮件服务器 → 以 `target.com` 发送伪造邮件。
