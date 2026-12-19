# Web 与 DNS OSINT

## 目录
- [Google Dorking](#google-dorking)
- [OSINT 中的 Google Docs/Sheets](#google-docssheets-in-osint)
- [DNS 侦察](#dns-reconnaissance)
- [DNS TXT 记录 OSINT](#dns-txt-record-osint)
- [Tor 中继查询](#tor-relay-lookups)
- [GitHub 仓库评论](#github-repository-comments)
- [Telegram Bot 调查](#telegram-bot-investigation)
- [FEC 政治捐款调查](#fec-political-donation-research)
- [Wayback Machine](#wayback-machine)
- [WHOIS 调查](#whois-investigation)
- [Shodan SSH 指纹查询（EKOPARTY CTF 2016）](#shodan-ssh-fingerprint-lookup-ekoparty-ctf-2016)
- [通过指纹识别检测伪造服务 Banner（MetaCTF Flash 2026）](#fake-service-banner-detection-via-fingerprinting-metactf-flash-2026)
- [从 Git 提交作者中挖掘凭据（Hackover 2018）](#git-commit-author-mining-for-credentials-hackover-2018)
- [使用 Python-dsstore 枚举 .DS_Store 目录（35C3 2018）](#ds_store-directory-enumeration-with-python-dsstore-35c3-2018)
- [针对混淆 CAPTCHA 的 TTF 字形轮廓比对（Square CTF 2018）](#ttf-glyph-contour-diffing-for-obfuscated-captcha-square-ctf-2018)
- [跨题目复用容器 IP（RITSEC 2018）](#cross-challenge-container-ip-reuse-ritsec-2018)
- [资源](#resources)

---

## Google Dorking 搜索技巧

```text
site:example.com filetype:pdf
intitle:"index of" password
inurl:admin
"confidential" filetype:doc
```

**Google 图片 TBS（To Be Searched）参数：**

在 Google 图片搜索 URL 后追加 `&tbs=` 过滤器，以实现精确筛选：

| 过滤器 | 参数 | 示例 |
|--------|-----------|---------|
| 仅人脸 | `itp:face` | 查找头像照片 |
| 剪贴画 | `itp:clipart` | 徽标、图标 |
| 动态 GIF | `itp:animated` | 动态图片 |
| 特定颜色 | `ic:specific,isc:green` | 主色过滤 |
| 透明背景 | `ic:trans` | 带透明度的 PNG |
| 大尺寸图片 | `isz:l` | 仅高分辨率 |
| 最小分辨率 | `isz:lt,islt:2mp` | 大于 2 百万像素 |

**组合示例：** 在一家公司中搜索 LinkedIn 上实习生的面部照片：
```text
https://www.google.com/search?q="orange"+"alternant"+site:linkedin.com&tbm=isch&tbs=itp:face
```

**关键洞察：** `itp:face` 过滤器对 OSINT 尤其有用——它会从结果中剔除徽标、横幅和 UI 截图，只保留头像照片。将其与 `site:` 和日期范围（`after:YYYY-MM-DD`）结合，可进行针对性侦察。

## OSINT 中的 Google Docs/Sheets

- 嫌疑人可能在推文或帖子中链接到 Google Sheets/Docs
- 尝试公开访问 URL：
  - `/export?format=csv` - 导出为 CSV
  - `/pub` - 已发布版本
  - `/gviz/tq?tqx=out:csv` - Visualization API 的 CSV 导出
  - `/htmlview` - HTML 视图
- 私有表格需要身份验证；flag 可能就在表格本身中
- 即使共享设置发生变化，表格 ID 仍是稳定的标识符

## DNS 侦察

Flag 通常位于子域名的 TXT 记录中，而不是根域名：
```bash
dig -t txt subdomain.ctf.domain.com
dig +short -t cname domain.com
dig +short -t mx domain.com
dig axfr @ns.domain.com domain.com  # Zone transfer
```

## DNS TXT 记录 OSINT

```bash
dig TXT ctf.domain.org
dig TXT _dmarc.domain.org
dig +short -t cname domain.org
dig +short -t mx domain.org
```

**经验：** DNS TXT 记录可公开查询。对于 CTF 域名和子域名，务必检查 TXT、CNAME、MX。

## Tor 中继查询

```text
https://metrics.torproject.org/rs.html#simple/<FINGERPRINT>
```
检查 family members，并按“首次发现”日期排序，以获得有序的 flag。

## GitHub 仓库评论

**模式（Rogue，VuwCTF 2025）：** 隐藏信息位于 GitHub 仓库评论中（issue 评论、PR 审查、提交信息、wiki 编辑）。

**检查：** `gh api repos/OWNER/REPO/issues/comments`、`gh api repos/OWNER/REPO/commits`、wiki 编辑历史。

## Telegram Bot 调查

**模式：** 取证产物（浏览器历史记录、聊天日志）可能引用需要主动交互的 Telegram bot。

**在取证中发现 bot 引用：**
```python
# Search browser history for Telegram URLs
import sqlite3
conn = sqlite3.connect("History")  # Edge/Chrome history DB
cur = conn.cursor()
cur.execute("SELECT url FROM urls WHERE url LIKE '%t.me/%'")
# Example: https://t.me/comrade404_bot
```

**Bot 交互流程：**
1. 访问 `https://t.me/<botname>` -> 在 Telegram 中打开
2. 使用 `/start` 或 bot 的自定义命令开始对话
3. Bot 可能要求验证（CTF 风格挑战）
4. 答案通常需要来自取证分析的知识

**验证问题模式：**
- “你使用了哪个用户账户来执行 X？” -> 检查浏览器历史记录、登录记录
- “哪个账户被修改了？” -> 检查 Security.evtx 事件 4781（重命名）
- “你访问了哪个文件？” -> 检查 MRU、Recent files、Shellbags

**示例 bot 流程：**
```text
Bot: "TIER 1: Which account used for online search?"
-> Answer from Edge history showing Bing/Google searches

Bot: "TIER 2: Which account name did you change?"
-> Answer from Security event log (account rename events)

Bot: [Grants access] "Website: http://x.x.x.x:5000, Username: mehacker, Password: flaghere"
```

**关键洞察：** Bot 的响应可能泄露：
- 攻击者的真实身份/用户名
- 二级系统的凭据
- 直接的 flag 组成部分
- 指向隐藏 Web 服务的链接

## FEC 政治捐款调查

**模式（Shell Game）：** 通过 FEC 备案文件追踪组织捐赠者。

**关键资源：**
- [FEC.gov](https://www.fec.gov/data/) - 委员会收支
- 501(c)(4) 组织可以向 Super PACs 捐款而不披露原始资助者
- 查找最大的组织捐赠者，然后调查组织领导班子（CEO/President）

## Wayback Machine

```bash
# Find all archived URLs for a site
curl "http://web.archive.org/cdx/search/cdx?url=example.com*&output=json&fl=timestamp,original,statuscode"
```

- 检查已删除的帖子、旧个人资料、缓存页面
- 使用 CDX API 以编程方式访问归档索引

## WHOIS 调查

```bash
# Basic WHOIS lookup
whois example.com

# Key fields to extract:
# - Registrant name/email/org (often redacted by privacy services)
# - Creation/expiration dates (timeline correlation)
# - Name servers (shared hosting identification)
# - Registrar (can indicate sophistication level)

# Historical WHOIS (before privacy was enabled)
# Use SecurityTrails, WhoisXML API, or DomainTools
curl "https://api.securitytrails.com/v1/domain/example.com/whois" \
  -H "APIKEY: YOUR_KEY"

# Reverse WHOIS — find all domains registered by same entity
# Search by registrant email, org name, or phone number
curl "https://reverse-whois-api.whoisxmlapi.com/api/v2" \
  -d '{"searchType":"current","mode":"purchase","basicSearchTerms":{"include":["target@email.com"]}}'

# IP WHOIS (find network owner)
whois 1.2.3.4
# Look for: NetName, OrgName, CIDR range, abuse contact

# ASN lookup
whois -h whois.radb.net AS12345
# Or use bgp.tools: https://bgp.tools/as/12345
```

**关键洞察：** WHOIS 数据最常用于时间线关联（域名相对于 CTF 事件何时注册？）、反向查询（哪些其他域名共享同一注册人？）以及识别共享基础设施。通过 SecurityTrails 或 Wayback Machine 获取的历史 WHOIS 可以揭示隐私保护启用前的注册人详情。

---

## Shodan SSH 指纹查询（EKOPARTY CTF 2016）

通过搜索 Shodan 中该服务的 SSH 指纹，发现 Tor 隐藏服务或 CDN 背后的真实 IP。

```bash
# Step 1: Get SSH fingerprint from target
ssh-keyscan -t rsa target.onion 2>/dev/null | ssh-keygen -lf - -E md5
# Or use a dedicated scanner:
# pip install ssh-audit
ssh-audit target.onion

# Step 2: Extract the fingerprint hash
# e.g., MD5:ab:cd:ef:12:34:56:78:90:ab:cd:ef:12:34:56:78:90

# Step 3: Search Shodan for matching fingerprint
# Via API:
import shodan
api = shodan.Shodan('YOUR_API_KEY')
results = api.search('ssh.fingerprint:"ab:cd:ef:12:34:56:78:90:ab:cd:ef:12:34:56:78:90"')
for result in results['matches']:
    print(f"IP: {result['ip_str']}")
    print(f"Port: {result['port']}")
    print(f"Banner: {result['data'][:200]}")

# Via Shodan CLI:
shodan search 'ssh.fingerprint:"ab:cd:ef:12:34:56:78:90"'

# Via web: https://www.shodan.io/search?query=ssh.fingerprint:%22...%22

# Also works with TLS certificate fingerprints:
# shodan search 'ssl.cert.fingerprint:"SHA256_HASH"'
```

**关键洞察：** SSH 主机密钥对每台服务器都是唯一的。如果隐藏服务运行 SSH，可以在 Shodan/Censys 上搜索其指纹以找到真实 IP。该技术同样适用于去匿名化 CloudFlare 或其他 CDN 后面的服务。同时搜索 SSH 指纹和 TLS 证书指纹。

---

## 通过指纹识别检测伪造服务 Banner（MetaCTF Flash 2026）

**模式（O-Syn-T）：** 某个端口在标准服务端口上显示为开放（例如 22/SSH），但其背后的服务并非它声称的那样。基础 SYN 扫描会报告该端口开放，但服务版本检测会揭示一个包含 flag 的伪造或自定义 banner。

```bash
# Step 1: Basic port scan finds port 22 open
nmap -sS target.ctf
# PORT   STATE SERVICE
# 22/tcp open  ssh

# Step 2: Service version fingerprinting reveals the deception
nmap -sV -sC target.ctf -p 22
# PORT   STATE SERVICE VERSION
# 22/tcp open  ssh?
# |_banner: MetaCTF{fake_banner_flag_here}

# Step 3: Or simply connect with netcat to read the banner
nc target.ctf 22
# MetaCTF{fake_banner_flag_here}

# Alternative: use curl or openssl for TLS-wrapped banners
echo "" | timeout 3 nc -w 3 target.ctf 22
```

**关键洞察：** 永远不要只相信端口号。SYN 扫描只能确认端口开放，而不能确认运行的是什么服务。务必运行 `nmap -sV`（版本检测）或用 `nc` 连接读取实际 banner。CTF 挑战会利用“端口 22 = SSH、端口 80 = HTTP”之类的假设。标准端口上的自定义 banner 服务是一种常见的 OSINT/网络侦察技巧。

**识别时机：** 挑战名称暗示网络扫描或侦察（“SYN”、“scan”、“port”）。预期方法是枚举开放端口，但 flag 就在服务 banner 本身中，而不需要利用漏洞。

---

## 从 Git 提交作者中挖掘凭据（Hackover 2018）

**模式：** 挑战提到某个用户名但没有给出凭据，期望攻击者转向该用户拥有的公开仓库（GitHub/GitLab/Bitbucket）。`git shortlog -sne` 或 `git log --format="%an <%ae>"` 会从提交历史中提取每个作者邮箱——在尝试任何密码重置或 SQL 注入流程之前，该地址通常就是目标服务所期望的有效登录用户名。

```bash
# Clone the target's public repo and list every contributor email
git clone https://github.com/<target-user>/<repo>.git
cd repo
git shortlog -sne
# 23  John Doe <[email protected]>
#  5  John Doe <[email protected]>     ← often the real login

# Pull every historic author at once:
git log --format="%an <%ae>%n%cn <%ce>" | sort -u
```

```bash
# GitHub-wide enumeration — list every event from a user
gh api "users/<target-user>/events/public" --paginate \
   | jq -r '.[] | .payload.commits[]?.author.email' | sort -u
```

**关键洞察：** Git 仓库是一份经过签名的审计日志，记录了每个曾接触过它的作者、提交者和合著者。即使某人更换了邮箱，历史记录中仍保留旧地址。同时挖掘 `author.email` 和 `committer.email`，并查看 `.mailmap`、`CONTRIBUTORS` 以及 GPG 签名的提交（`git log --show-signature`）。将每个恢复出的邮箱视为目标服务的候选登录名——许多 CTF Web 靶机、HR 门户和密码重置流程都直接接受来自公开仓库的作者邮箱。

**参考：** Hackover CTF 2018 — who knows john dows?，writeups 11537、11646

---

## 使用 Python-dsstore 枚举 .DS_Store 目录（35C3 2018）

**模式：** macOS 的 `.DS_Store` 文件会泄露目录列表，即使 Web 服务器将其隐藏在 `robots.txt` 或模糊路径之后。在任何可能的位置下载 `.DS_Store`（根目录、`/uploads/`、`/static/`），并解析它以枚举原本无法猜到的文件名。

```bash
curl -sO https://target/.DS_Store
python3 -m dsstore .DS_Store
# prints every file the Finder ever saw in that directory
```

**关键洞察：** `.DS_Store` 由 macOS 自动生成，并且经常被意外推送到生产环境。它暴露的是文件名而非内容，但这足以找到隐藏的管理面板、备份文件和上传的 flag。

**参考：** 35C3 CTF 2018 — McDonald，writeup 12763

---

## 针对混淆 CAPTCHA 的 TTF 字形轮廓比对（Square CTF 2018）

**模式：** CAPTCHA 通过将字形 ID 重映射到随机的 `cmap` 条目来提供混淆字符，因此浏览器仍然显示“5”，但底层的 Unicode 码位是 `U+E042`。提取 TTF，用 `ttx` 导出每个字形的轮廓，构建已知数字/字母轮廓的参考库，并将传入字形与参考库进行 `diff`，以恢复真实字符。

```bash
ttx -t glyf -g -d glyph_out font.ttf
# glyph_out/font.glyf/<glyph_name>.ttx holds contour XML
diff glyph_out/font.glyf/zero.ttx reference/zero.ttx
```

**关键洞察：** 依赖自定义字体的视觉 CAPTCHA 很容易被攻破，因为字形*形状*在 cmap 重映射下是不变的。只需从任意标准字体构建一次参考库，即可在每种挑战变体中复用。

**参考：** Square CTF 2018 — C8，writeup 12161

---

## 跨题目复用容器 IP（RITSEC 2018）

**模式：** 在 Docker 托管的 CTF 基础设施中，同一子网内的所有挑战通常共享一个内部 IP 范围。从一个挑战中泄露容器的 `REMOTE_ADDR` 或路由表（通常通过命令注入或 SSRF），然后将泄露的 IP 应用于任何其他以 `REMOTE_ADDR` 哈希、`X-Forwarded-For` 检查或基于 MD5(IP) 的上传路径为条件的挑战。

```text
# Challenge A leaks REMOTE_ADDR = 10.0.10.254
# Challenge B expects upload at /uploads/md5(10.0.10.254)/md5(time()).ext
```

**关键洞察：** 多题目 CTF 经常跨挑战泄露基础设施细节。务必先映射共享子网，然后将信息从最弱的挑战转移到限制最严格的挑战。

**参考：** RITSEC CTF 2018 — Lazy Dev → Archivr，writeups 12234-12235

---

## 资源

- **Shodan** - 互联网连接的设备
- **Censys** - 证书与主机搜索
- **VirusTotal** - 文件/URL 信誉
- **WHOIS** - 域名注册
- **Wayback Machine** - 历史快照
