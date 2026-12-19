---
name: ctf-osint
description: 提供用于 CTF 题目的开源情报技术。用于从公开来源、社交媒体、地理定位、DNS 记录、用户名枚举、反向图像搜索、Google dorking、Wayback Machine、Tor 中继、FEC 申报文件中收集信息，或识别哈希和坐标等未知数据。
license: MIT
compatibility: 需要基于文件系统的 agent（Claude Code 或类似工具），具备 bash、Python 3，并能访问互联网进行 OSINT 查询。
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF OSINT

OSINT CTF 题目的快速参考。每项技术在本文中给出一行摘要；完整细节见配套文件。

## 前置条件

**Python 包（所有平台）：**
```bash
pip install shodan Pillow
```

**Linux（apt）：**
```bash
apt install whois dnsutils nmap libimage-exiftool-perl imagemagick curl
```

**macOS（Homebrew）：**
```bash
brew install whois bind nmap exiftool imagemagick curl
```

**MCP 服务器（可选）：** Playwright MCP（[microsoft/playwright-mcp](https://github.com/microsoft/playwright-mcp)）用于浏览器驱动的 OSINT（JS 渲染页面、反向图像/地图流程）—— 见 [tools-mcp.md](tools-mcp.md)。

## 其他资源

- [social-media.md](social-media.md) - Twitter/X（用户 ID、Snowflake 时间戳、syndication API、memory.lol、Wayback CDX）、Tumblr（博客检查、帖子 JSON、头像）、BlueSky 搜索 + API、Unicode 同形异义字符隐写、Discord API、用户名 OSINT（namechk、whatsmyname、Osint Industries）、用户名元数据挖掘（邮政编码）、平台误报、多平台链、Strava 健身路线 OSINT
- [geolocation-and-media.md](geolocation-and-media.md) - 图像分析、反向图像搜索（包括面向中国的 Baidu）、Google Lens 裁剪区域搜索、反射/镜像文本识读、地理定位技术（铁路标志、基础设施地图、MGRS）、Google Plus Codes、EXIF/元数据、硬件识别、报纸档案、IP 地理定位、Google Street View 全景匹配、What3Words 微地标匹配、Google Maps 众包照片验证、Overpass Turbo 空间查询、带密钥编码的音乐主题地标地理定位
- [web-and-dns.md](web-and-dns.md) - Google dorking（包括 TBS 图像过滤器）、Google Docs/Sheets 枚举、DNS 侦察（TXT、区域传送）、Wayback Machine、FEC 研究、Tor 中继查询、GitHub 仓库分析、Telegram 机器人调查、WHOIS 调查（反向 WHOIS、历史 WHOIS、IP/ASN 查询）、通过 nmap 指纹识别检测伪造服务横幅
- [tools-mcp.md](tools-mcp.md) - 用于 OSINT 的 Playwright MCP：读取 JS 渲染页面、截图、交互式反向图像和地图/Street View 搜索流程、社交媒体和 Wayback 快照、通过 `browser_network_requests`（列表）+ `browser_network_request part="response-body"`（载荷）挖掘 profile-API

---

## 何时切换

- 如果你已有本地文件或数据包，现在需要提取或雕刻，切换到 `/ctf-forensics`。
- 如果任务变成对在线 HTTP 服务的主动利用，切换到 `/ctf-web`。
- 如果你在归属分析过程中发现恶意软件样本、beacon 或可疑二进制，切换到 `/ctf-malware`。

## 快速开始命令

```bash
# DNS recon
dig +short -t txt target.com
dig +short -t cname target.com
dig +short -t mx target.com
dig -t txt target.com
dig axfr @ns.target.com target.com
whois target.com

# Image metadata
exiftool image.jpg
identify -verbose image.jpg | head -30

# Web archive
curl "https://web.archive.org/web/20230101*/target.com"

# Username lookup (site is browser-only — no JSON API; curl returns 403)
git clone https://github.com/WebBreacher/WhatsMyName
cd WhatsMyName/scripts/checker && python3 wmn_check.py --help  # needs requests + playwright

# Shodan
shodan search "hostname:target.com"
shodan host <ip>
```

## 字符串识别

- 40 个十六进制字符 -> SHA-1（Tor 指纹）
- 64 个十六进制字符 -> SHA-256
- 32 个十六进制字符 -> MD5

## Twitter/X 账号追踪

- 持久数字 User ID：`https://x.com/i/user/<id>` 即使改名后仍然有效。
- Snowflake 时间戳：`(id >> 22) + 1288834974657` = Unix 毫秒。
- 用于历史数据的 Wayback CDX、syndication API、memory.lol（Nitter 已死 —— 不要使用）。见 [social-media.md](social-media.md)。

## Tumblr 调查

- 博客检查：`curl -sI` 查看 `x-tumblr-user` 头。头像位于 `/avatar/512`。见 [social-media.md](social-media.md)。

## 用户名 OSINT

- [whatsmyname.app](https://whatsmyname.app)（截至 2026-10 约 717 个站点；仅浏览器、无 JSON API —— 脚本化请使用 [WebBreacher/WhatsMyName](https://github.com/WebBreacher/WhatsMyName) 数据集）、[namechk.com](https://namechk.com)。注意平台误报。见 [social-media.md](social-media.md)。

## 图像分析与反向图像搜索

- Google Lens（裁剪到感兴趣区域）、Google Images、TinEye、Yandex（人脸）。检查角落是否有视觉隐写。Twitter 会剥离 EXIF。见 [geolocation-and-media.md](geolocation-and-media.md)。
- **裁剪区域搜索：** 隔离有辨识度的元素（商店招牌、建筑立面），通过 Google Lens 搜索，比完整场景搜索效果更好。见 [geolocation-and-media.md](geolocation-and-media.md)。
- **反射文本：** 水平翻转镜像/反射文本（水面、玻璃）；用带引号字符串搜索部分文本。见 [geolocation-and-media.md](geolocation-and-media.md)。

## 地理定位

- 铁路标志、基础设施地图（OpenRailwayMap、OpenInfraMap）、排除法。见 [geolocation-and-media.md](geolocation-and-media.md)。
- **Street View 全景匹配：** 特征提取 + 多指标图像相似度排序，对照候选全景。当题目图像是 Street View 照片的裁剪时有用。见 [geolocation-and-media.md](geolocation-and-media.md)。
- **路牌 OCR：** 从方向标志提取文本（城镇名称、路线编号）以精确定位道路走廊。行驶侧 + 标志风格 + 文字识别国家。见 [geolocation-and-media.md](geolocation-and-media.md)。
- **建筑 + 品牌识别：** 后苏联混凝土 = 俄罗斯/独联体；具名商户 → 搜索 locations/branches → 与海岸线/地形交叉参考。见 [geolocation-and-media.md](geolocation-and-media.md)。
- **音乐主题地标地理定位：** 多张全球音乐相关地标的图像；每张产生一个钢琴键编号，编码 flag 的一个字符。先识别所有位置，再解码键序列。见 [geolocation-and-media.md](geolocation-and-media.md)。

## MGRS 坐标

- 网格格式 "4V FH 246 677" -> 在线转换器 -> 经纬度 -> Google Maps。见 [geolocation-and-media.md](geolocation-and-media.md)。

## Google Plus Codes

- 格式 `XXXX+XXX`（字符：`23456789CFGHJMPQRVWX`）。在 Google Maps 上放置图钉 → Plus Code 出现在详情中。免费，无需 API 密钥。见 [geolocation-and-media.md](geolocation-and-media.md)。

## 元数据提取

```bash
exiftool image.jpg           # EXIF data
pdfinfo document.pdf         # PDF metadata
mediainfo video.mp4          # Video metadata
```

## Google Dorking

```text
site:example.com filetype:pdf
intitle:"index of" password
```

**图像 TBS 过滤器：** 在 Google Image URL 后附加 `&tbs=itp:face` 以仅过滤人脸（去除 logo/横幅）。见 [web-and-dns.md](web-and-dns.md)。

## Google Docs/Sheets

- 尝试 `/export?format=csv`、`/pub`、`/gviz/tq?tqx=out:csv`、`/htmlview`。见 [web-and-dns.md](web-and-dns.md)。

## DNS 侦察

```bash
dig -t txt subdomain.ctf.domain.com
dig axfr @ns.domain.com domain.com  # Zone transfer
```

始终检查 CTF 域名的 TXT、CNAME、MX。见 [web-and-dns.md](web-and-dns.md)。

## Tor 中继查询

- `https://metrics.torproject.org/rs.html#simple/<FINGERPRINT>` —— 检查 family，按 "first seen" 排序。见 [web-and-dns.md](web-and-dns.md)。

## GitHub 仓库分析

- 通过 `gh api` 检查 issue 评论、PR 评审、提交信息、wiki 编辑。见 [web-and-dns.md](web-and-dns.md)。

## Telegram 机器人调查

- 在浏览器历史中查找 bot 引用，通过 `/start` 交互，回答验证问题。见 [web-and-dns.md](web-and-dns.md)。

## FEC 政治捐款研究

- FEC.gov 获取委员会收据；501(c)(4) 组织会隐藏原始资助者。见 [web-and-dns.md](web-and-dns.md)。

## IP 地理定位

```bash
curl "http://ip-api.com/json/103.150.68.150"
```

见 [geolocation-and-media.md](geolocation-and-media.md)。

## Unicode 同形异义字符隐写

**模式：** 来自不同区块（西里尔、希腊、数学）的视觉相同 Unicode 字符在社交媒体帖子中编码二进制数据。ASCII = 0，同形异义字符 = 1。将比特分组为字节得到 flag。见 [social-media.md](social-media.md#unicode-homoglyph-steganography-on-bluesky-metactf-2026)。

## BlueSky 公共 API

无需认证。端点：`public.api.bsky.app/xrpc/app.bsky.feed.searchPosts?q=...`、`app.bsky.actor.searchActors`、`app.bsky.feed.getAuthorFeed`。检查官方帖子的所有回复。见 [social-media.md](social-media.md#unicode-homoglyph-steganography-on-bluesky-metactf-2026)。

## 伪造服务横幅检测

**模式：** 端口在标准服务端口上看似开放（22/SSH、80/HTTP），但运行的是伪造服务。`nmap -sV` 或 `nc host port` 会在横幅中显示 flag。绝不要仅凭端口号判断 —— 始终对服务进行指纹识别。见 [web-and-dns.md](web-and-dns.md#fake-service-banner-detection-via-fingerprinting-metactf-flash-2026)。

## Shodan SSH 指纹查询

按 SSH 主机密钥指纹搜索 Shodan 以识别服务器：`shodan search "fingerprint:AA:BB:CC:..."`。见 [web-and-dns.md](web-and-dns.md#shodan-ssh-fingerprint-lookup-ekoparty-ctf-2016)。

## 游戏平台 OSINT

跨游戏平台（Steam、Xbox、PSN、MMO）查询用户名以获取角色资料、活动和关联账号。见 [social-media.md](social-media.md#gaming-platform-osint--mmo-character-lookup-csaw-ctf-2016)。

## 资源

- **Shodan** - 联网设备
- **Censys** - 证书和主机搜索
- **VirusTotal** - 文件/URL 信誉
- **WHOIS** - 域名注册
- **Wayback Machine** - 历史快照
