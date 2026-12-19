# WAF 产品绕过矩阵

> **AI LOAD INSTRUCTION**：当你已识别出具体的 WAF 产品并需要针对该产品的绕过技术时加载本文档。假定通用绕过方法论的主文档 [SKILL.md](./SKILL.md) 已经加载。

---

## 1. Cloudflare WAF

### 检测

- `cf-ray` 头部、`Server: cloudflare`、拦截页面提及 "Cloudflare"
- Cookie：`__cfduid`、`__cf_bm`

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| Unicode 规范化 | Cloudflare 对 Unicode 的规范化方式与后端不同 — `＜script＞`（全角）可能通过 WAF，但渲染为 `<script>` |
| 分块 body | 将 payload 拆分到多个 HTTP 分块中；Cloudflare 可能在检查前不重组 |
| payload 变异（SQLi） | `/*!50000UniOn*/SeLeCt` — MySQL 版本注释可绕过关键字匹配 |
| payload 变异（XSS） | `<svg/onload=alert&#40;1&#41;>`、`<details open ontoggle=alert(1)>` |
| 直接访问源站 | 通过 DNS 历史、Shodan `ssl.cert.subject.cn:target.com`、邮件头部查找源站 IP |
| JSON body | 从 form-urlencoded 切换为 JSON — 解析器不同，规则更弱 |
| 超长参数名 | 参数名 >128 字符可能导致 Cloudflare 跳过检查 |

### Cloudflare 特定说明

- Cloudflare 有多种 WAF 模式："Managed Rules"（Cloudflare 自编）和 "OWASP ModSecurity Core Rule Set"。两者具有不同的绕过面。
- Cloudflare 免费版 WAF 的规则数量显著少于 Business/Enterprise 版。
- Browser Integrity Check 与 Bot Management 独立于 WAF — 不要混淆。

---

## 2. AWS WAF

### 检测

- `x-amzn-requestid` 头部，部署在 ALB/CloudFront/API Gateway 之前
- 拦截响应通常返回 403，附带 JSON body 或自定义错误页面

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 正则复杂度 | AWS WAF 正则规则有执行时间限制 — 复杂输入可导致正则超时 → 请求通过 |
| 大小限制 | AWS WAF 检查 body 的前 8KB（CloudFront 为 16KB）。此边界之后的 payload 不会被检查 |
| 自定义规则缺口 | 默认 AWS Managed Rules 遗漏许多边界情况；自定义规则常有逻辑错误 |
| JSON 深度 | 深度嵌套的 JSON 对象可能超出解析器深度限制 |
| 参数中的 Base64 | AWS WAF 不会自动解码参数值中的 Base64（除非配置了自定义转换） |
| URI 与 body 规则 | 规则可能覆盖 URI 但不覆盖 body，反之亦然 — 两者都要测试 |

### AWS WAF 特定说明

- AWS WAF v2（WAFV2）具有 `SizeConstraintStatement` — 超出大小限制的 body 会被拦截或放行，取决于配置。如果是“超限放行”，将 payload 填充到 8KB 以上。
- AWS Managed Rule Groups 会定期更新，但滞后于新颖攻击模式。
- IP 信誉列表可能过时 — 来自云提供商的新 IP 通常不在列表中。

---

## 3. ModSecurity + OWASP CRS

### 检测

- `Server: Apache` 或带 ModSecurity 模块的 `nginx`
- 拦截页面：提及 "ModSecurity"，或通用 403
- 错误中包含规则 ID（例如 `id:942100`）

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| Paranoia Level (PL) 缺口 | PL1（默认）规则最少；PL2-4 逐级更严格。大多数部署运行 PL1-2，遗漏许多攻击模式 |
| 特定规则 ID 绕过 | 每条规则针对特定模式 — 从错误中识别拦截规则 ID，针对该特定正则构造绕过 |
| SQL 注释注入 | `/*! ... */` MySQL 条件注释可绕过许多 CRS SQLi 规则 |
| PL1 中的 Unicode | PL1 不检查 Unicode 编码的 payload：`%u0027` 代替 `'` |
| 转换顺序 | CRS 会应用 `t:urlDecodeUni,t:htmlEntityDecode`，但并非所有规则都应用所有转换 |
| Multipart 解析器 | CRS 的 multipart 解析可能被畸形边界混淆 |
| 请求体限制 | `SecRequestBodyLimit` 默认 13MB — 但 `SecRequestBodyNoFilesLimit` 只有 128KB（可更改）。如果只强制执行 `NoFiles` 限制，文件上传字段中的 payload 可绕过 body 规则 |

### CRS 特定说明

- CRS v4（2023+）相对 v3 显著提升了覆盖率。检查目标的 CRS 版本。
- 异常评分模式：单条规则违规会累加分数，只有总分超过阈值时才拦截。让单条违规保持在检测阈值之下，但累积效果。
- 配置中的 `SecRuleRemoveById` 指令可能禁用了特定规则 — 测试这些缺口。

---

## 4. Akamai (Kona Site Defender / App & API Protector)

### 检测

- `Server: AkamaiGHost`、`x-akamai-*` 头部
- 拦截页面中的错误参考编号

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 头部注入 | Akamai 对某些头部的处理方式不同；`X-Forwarded-Host` 注入可混淆路由 |
| 编码链 | 三重编码或混合编码（URL + Unicode + HTML） |
| JSON body 绕过 | Akamai 的 JSON 解析器可能不检查深度嵌套的对象 |
| 慢速 POST | Akamai 有基于超时的防护；缓慢投递可能导致检查不完整 |
| HTTP/2 push | H2 服务器推送响应可能绕过 WAF 检查 |
| IP 轮换 | Akamai 按 IP 限速；轮换源 IP 可规避行为封禁 |

### Akamai 特定说明

- Akamai 具有 "Adaptive Security Engine" — 它会学习应用行为。不符合已学行为的新攻击模式可能一开始能绕过。
- 惩罚盒（penalty box）：触发 Akamai WAF 后，你的 IP 可能在几分钟内被限速。每次测试使用全新 IP。
- Akamai Pragma 头部（`Pragma: akamai-x-check-cacheable`）可泄露有助于理解部署架构的内部路由信息。

---

## 5. Imperva / Incapsula

### 检测

- `X-CDN: Imperva`、`Set-Cookie: incap_ses_*`、`visid_incap_*`
- 拦截页面："Powered by Incapsula" 或 Imperva 品牌标识

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 参数污染 | 重复参数：Imperva 检查其中一次出现，应用处理另一次 |
| JSON 深度嵌套 | `{"a":{"b":{"c":{"d":"payload"}}}}` — 深度嵌套的 JSON 超出解析器深度 |
| Multipart 滥用 | 畸形的 multipart 边界会混淆 Imperva 的解析器 |
| UTF-8 BOM 注入 | body 开头的 `\xEF\xBB\xBF` 可能使解析器对齐发生偏移 |
| 超大 Cookie 头部 | 极长的 Cookie 头部可能导致检查被截断 |
| WebSocket 升级 | WebSocket 升级后，后续流量可能绕过 WAF 检查 |

### Imperva 特定说明

- Imperva 具有 "Client Classification" — 浏览器指纹识别。无头浏览器可能在 WAF 规则生效之前就被拦截。使用真实浏览器指纹。
- Imperva 的 API 安全模块独立于 Web WAF — API 端点的防护可能更弱。
- Imperva 中的自定义规则使用 "IncapRule" 语法 — 配置错误很常见。

---

## 6. F5 BIG-IP ASM / Advanced WAF

### 检测

- `Server: BigIP`、`BIGipServer` cookie、`TS` cookie 前缀
- 拦截页面："The requested URL was rejected"，附带 support ID

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 序列化格式绕过 | ASM 对序列化数据（Java、PHP、.NET 序列化）的检查较弱 |
| JSON/XML 内容切换 | 在 JSON 与 XML 之间切换 — ASM 可能按内容类型使用不同规则集 |
| 参数元字符 | ASM 的 "meta-character enforcement" 可通过双重编码绕过 |
| Cookie 操纵 | ASM 会设置跟踪 Cookie；修改它们可能造成会话跟踪问题，从而影响规则应用 |
| 规避技术 | ASM 针对目录遍历、多编码等有显式 "evasion detection"。但技术组合仍可能绕过 |
| 学习模式利用 | 如果 ASM 处于 "transparent"（学习）模式，不会发生拦截 — 先用明显恶意 payload 测试 |

### F5 特定说明

- BIG-IP ASM 区分 "attack signatures" 与 "violations"。签名基于模式；违规是结构性的（参数长度、数据类型）。两者都必须绕过。
- ASM 的 "Bot Defense" 模块是独立的，可通过注入 JavaScript 挑战来检测。
- `TS` cookie 包含会话数据 — 篡改它会使 ASM 将请求视为新会话。

---

## 7. Sucuri WAF

### 检测

- `Server: Sucuri/Cloudproxy`、`X-Sucuri-ID` 头部
- 拦截页面："Access Denied - Sucuri Website Firewall"

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 标签/事件组合 | Sucuri 拦截常见 XSS 标签，但可能遗漏：`<svg/onload>`、`<details/ontoggle>`、`<marquee onstart>` |
| SQL 函数替代 | 用 `MID()` 代替 `SUBSTRING()`，用 `CONV()` 做十六进制转换 |
| 路径遍历编码 | 用 `..%252f..%252f`（双重 URL 编码）进行目录遍历 |
| 直接访问源站 | Sucuri 是反向代理；发现源站 IP 即可完全绕过 |
| HTTP 方法切换 | Sucuri 对 GET、POST、PUT 可能有不同规则 |
| 空字节注入 | 参数值中的 `%00` 可能截断 Sucuri 的检查 |

### Sucuri 特定说明

- Sucuri 常见于 WordPress 站点 — 结合 WordPress 特有的攻击向量。
- Sucuri 的 "Hardening" 功能（禁止上传目录中的 PHP 等）独立于 WAF 规则。
- Sucuri 免费版的 WAF 规则显著弱于付费版。

---

## 8. 快速参考 — 按 WAF 分类的绕过速查表

| WAF | 首要绕过向量 | 大小限制 | 关键弱点 |
|---|---|---|---|
| Cloudflare | Unicode 规范化 + 源站 IP | 128KB | 全角字符、免费版缺口 |
| AWS WAF | body 大小 > 8KB | 8KB (body) | 大小限制绕过、正则超时 |
| ModSecurity CRS | PL1 缺口 + MySQL 注释 | 可配置 | 默认 paranoia 级别低 |
| Akamai | 编码链 + 慢速 POST | 因配置而异 | 自适应引擎学习延迟 |
| Imperva | HPP + JSON 嵌套 | 未知 | 参数污染 |
| F5 BIG-IP | 序列化数据 + 学习模式 | 可配置 | 序列化检查弱 |
| Sucuri | 源站 IP + 替代标签 | 未知 | 规则偏重 WordPress |
