# 社交媒体 OSINT

## 目录
- [Twitter/X 账号追踪](#twitterx-account-tracking)
- [Tumblr 调查](#tumblr-investigation)
- [BlueSky 高级搜索](#bluesky-advanced-search)
- [用户名 OSINT](#username-osint)
- [平台误报](#platform-false-positives)
- [社交媒体通用技巧](#social-media-general-tips)
- [多平台 OSINT 链](#multi-platform-osint-chain)
- [游戏平台 OSINT / MMO 角色查询（CSAW CTF 2016）](#gaming-platform-osint--mmo-character-lookup-csaw-ctf-2016)
- [MetaCTF OSINT 题目模式](#metactf-osint-challenge-patterns)
- [BlueSky 上的 Unicode 同形异义字符隐写（MetaCTF 2026）](#unicode-homoglyph-steganography-on-bluesky-metactf-2026)
- [Strava 健身路线 OSINT（MidnightCTF 2026）](#strava-fitness-route-osint-midnightctf-2026)
- [Discord API 枚举](#discord-api-enumeration)

---

## Twitter/X 账号追踪

**持久数字 User ID（关键技术）：**
- 每个 Twitter/X 账号都有一个永不改变的永久数字 ID
- 通过 ID 访问任意账号：`https://x.com/i/user/<numeric_id>` —— 即使用户名更改后仍然有效
- 从归档页面查找用户 ID（JSON-LD `"author":{"identifier":"..."}`）
- 当用户名被删除/更改但你从取证工件中获得了 ID 时很有用

**用户名改名检测：**
- Twitter User ID 在用户名更改后仍然存在；t.co 短链接指向旧用户名
- 使用 Wayback CDX API 查找归档 profile：`http://web.archive.org/cdx/search/cdx?url=twitter.com/USERNAME*&output=json`
- 归档页面包含带用户 ID、创建日期、粉丝/关注数的 JSON-LD
- 归档推文中的 t.co 链接会揭示之前的用户名（重定向 URL 包含发布时的用户名）
- 同一 tweet ID 在不同用户名下可访问 = 确认改名

**Twitter 替代数据源：**
- Syndication API：`https://syndication.twitter.com/srv/timeline-profile/screen-name/USERNAME`
- Twitter Snowflake ID 编码时间戳：`(id >> 22) + 1288834974657` = Unix 毫秒
- memory.lol 和 twitter.lolarchiver.com 追踪用户名历史

**用于 Twitter 的 Wayback Machine：**
```bash
# Find all archived URLs for a username
curl "http://web.archive.org/cdx/search/cdx?url=twitter.com/USERNAME*&output=json&fl=timestamp,original,statuscode"

# Also check profile images
curl "http://web.archive.org/cdx/search/cdx?url=pbs.twimg.com/profile_images/*&output=json"

# Check t.co shortlinks
curl "http://web.archive.org/cdx/search/cdx?url=t.co/SHORTCODE&output=json"
```

## Tumblr 调查

**博客存在性检查：**
- `curl -sI "https://USERNAME.tumblr.com"` -> 查找 `x-tumblr-user` 头（即使 API 返回 401 也能确认博客存在）
- Tumblr API 可能返回 401（Unauthorized），但博客仍可通过浏览器公开查看

**从 Tumblr HTML 提取帖子内容：**
- Tumblr 将帖子数据以 JSON 嵌入页面 HTML 中
- 搜索 `"content":[` 以找到帖子正文数据
- 帖子包含 `type: "text"` 及其 `text` 字段，以及带媒体 URL 的 `type: "image"`
- 头像 URL 模式：`https://64.media.tumblr.com/HASH/HASH-XX/s512x512u_c1/FILENAME.jpg`

**头像作为 flag 容器：**
- 直接头像端点：`https://api.tumblr.com/v2/blog/USERNAME.tumblr.com/avatar/512`
- 或直接：`https://USERNAME.tumblr.com/avatar/512`（重定向到 CDN URL）
- 可用尺寸：16, 24, 30, 40, 48, 64, 96, 128, 512
- Flag 可能以微小文本隐藏在头像图像中（视觉隐写，不是二进制隐写）
- 始终下载最高分辨率（512）并放大所有区域

## BlueSky 高级搜索

**模式（Ms Blue Sky）：** 在 BlueSky 社交媒体上找到目标的帖子。

**搜索过滤器：**
```text
from:username        # Posts from specific user
since:2025-01-01     # Date range
has:images           # Posts with images
```

**参考：** https://bsky.social/about/blog/05-31-2024-search

## 用户名 OSINT

- [namechk.com](https://namechk.com) - 跨平台检查用户名
- [whatsmyname.app](https://whatsmyname.app) - 在浏览器中枚举用户名（截至 2026-10 约 717 个站点）；脚本化请克隆 [WebBreacher/WhatsMyName](https://github.com/WebBreacher/WhatsMyName) 数据集（`wmn-data.json`）—— 该站点没有 JSON API（curl 返回 403）
- [Osint Industries](https://osint.industries) - 跨平台人物搜索（付费，覆盖健身/小众平台）
- 在主流平台上用引号搜索 `"username"`

**用户名元数据挖掘：**
用户名经常在其结构中嵌入地理或时间信号。提取并研究数字后缀、前缀或嵌入模式：

| 模式 | 示例 | 信号 |
|---------|---------|--------|
| 末尾数字 = 邮政编码/ZIP code | `LinXiayu35170` | 35170 = 法国 Bruz |
| 出生年份后缀 | `jsmith1998` | 生于 1998 |
| 区号 | `user212nyc` | 212 = 曼哈顿 |
| 国家代码 | `player44uk` | +44 = 英国 |

将提取到的代码与邮政编码数据库、电话号码登记表或地名词典交叉参考，以缩小目标位置范围。（MidnightCTF 2026）

**用户名链追踪（账号改名）：**
1. 从已知用户名开始 -> 查找 Wayback 归档
2. 在归档页面中寻找 t.co 链接或其他用户名的交叉引用
3. 发现新用户名 -> 再次在所有平台上枚举
4. 重复直到找到含 flag 的平台

**CTF 用户名枚举的优先平台：**
- Twitter/X、Tumblr、GitHub、Reddit、Bluesky、Mastodon
- Spotify、SoundCloud、Steam、Keybase
- Strava、Garmin Connect、MapMyRun（健身/GPS —— 泄露物理位置）
- Pastebin、LinkedIn、YouTube、TikTok
- bio-link 服务（linktr.ee、bio.link、about.me）

## 平台误报

返回 200 但没有真实资料的平台：
- Telegram（`t.me/USER`）：总是返回 200 并显示 "Contact @USER" 页面；检查标题中是 "View" 还是 "Contact"
- TikTok：返回 200，正文包含 "Couldn't find this account"
- Smule：返回 200，页面内容包含 "Not Found"
- linkin.bio：对未认领的名称重定向到 Later.com 产品页面
- Instagram：返回 200 但显示登录墙（可能不存在）

## 社交媒体通用技巧

- 检查 Wayback Machine 上 Bluesky、Twitter 等的已删除帖子
- 未公开（unlisted）的 YouTube 视频可能链接在已删除帖子中
- Bio 链接可能指向 itch.io、带有更多信息的个人站点
- 在平台特定搜索中用引号搜索 `"username"`
- 题目标题往往是提示（例如 "Linked Traces" -> LinkedIn / 关联账号）
- **Twitter 在上传时会剥离 EXIF** —— 不要在 Twitter 提供的图像上浪费时间做隐写
- **Tumblr 在头像中保留的元数据**比帖子图像中更多

## 多平台 OSINT 链

**模式（Massive-Equipment393）：** Reddit 用户名 -> Spotify 社交链接 -> Base58 编码字符串 -> Spotify 播放列表描述（base64）-> 歌曲标题首字母藏头。

**关键技术：**
- 用于非标准编码的 Base58 解码
- Spotify 播放列表在描述和歌曲标题首字母中编码数据
- 平台链：每个平台链接到下一个

## 游戏平台 OSINT / MMO 角色查询（CSAW CTF 2016）

CTF OSINT 题目可能需要跨 MMO 平台查询游戏角色、公会或资料。

```text
# World of Warcraft character/guild lookup:
# - Blizzard API: https://develop.battle.net/documentation/world-of-warcraft
# - WoW Progress: https://www.wowprogress.com
# - Raider.IO: https://raider.io
# Search: guild name + realm name (e.g., "Blackfathom Deep Dish" on US-Turalyon)

# Steam profile search:
# - steamcommunity.com/id/[username]
# - steamid.io for SteamID lookups

# Minecraft player lookup:
# - NameMC: https://namemc.com
# - Shows skin, name history, servers

# Discord user lookup:
# - discord.id for user/server lookups
# - Bot: UserInfo for detailed profiles

# Gaming OSINT chain pattern:
# 1. Blog/Twitter mentions guild or game name
# 2. Look up guild on game-specific tracker site
# 3. Find character name from guild roster
# 4. Character name may be used on other platforms
# 5. Cross-reference with other OSINT findings
```

**关键洞察：** 游戏资料在 OSINT 中常被忽视，但包含丰富的元数据（游戏时长、真实姓名、关联账号、服务器区域）。公会/战队追踪器索引公开游戏 API 并缓存历史数据。角色名经常跨平台重复使用。

---

## MetaCTF OSINT 题目模式

**常见流程：**
1. 从带隐藏 EXIF/元数据的图像开始 -> 提取用户名
2. 跨平台用户名枚举（Sherlock/WhatsMyName）
3. 在平台 X 上找到 profile，其线索指向平台 Y
4. Flag 隐藏在最终平台上（Spotify bio、BlueSky 帖子、Tumblr 头像等）

**平台特定的 flag 位置：**
- Spotify：播放列表名称、艺人 bio
- BlueSky：帖子内容
- Tumblr：头像图像、帖子文本
- Reddit：帖子/评论内容
- Smule：歌曲录音或 bio
- SoundCloud：曲目描述

**关键技术：**
- 通过 Wayback + t.co 链接追踪账号改名
- 跨平台用户名关联
- 以最大分辨率目视检查所有头像图像
- 歌词识别 -> 艺人/歌曲作为 flag 组成部分

## BlueSky 上的 Unicode 同形异义字符隐写（MetaCTF 2026）

**模式（Skybound Secrets）：** Flag 使用 Unicode 同形异义字符隐写隐藏在 Bluesky 帖子中 —— 来自不同 Unicode 区块的视觉相同字符编码二进制数据。

**检测：**
- 帖子文本看起来正常，但逐字符分析会揭示非 ASCII 码点
- 来自西里尔（`а` U+0430 vs `a` U+0061）、希腊、亚美尼亚、数学等宽等区块的字符
- 每个字符编码 1 bit：ASCII = 0，同形异义字符 = 1

**Bluesky API 搜索工作流：**
```bash
# Search for posts about the CTF
curl -s "https://public.api.bsky.app/xrpc/app.bsky.feed.searchPosts?q=metactf+flash+ctf&sort=latest" | jq '.posts[].record.text'

# Search for specific accounts
curl -s "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=metactf" | jq '.actors[].handle'

# Get profile
curl -s "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=metactf.bsky.social" | jq

# Get author feed (all posts)
curl -s "https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed?actor=metactf.bsky.social&limit=50" | jq '.feed[].post.record.text'

# Get post thread (including replies)
curl -s "https://public.api.bsky.app/xrpc/app.bsky.feed.getPostThread?uri=at://did:plc:.../app.bsky.feed.post/..." | jq
```

**解码同形异义字符隐写：**
```python
def decode_homoglyph_stego(text):
    bits = []
    for ch in text:
        if ch in ('\u2019',):  # Platform auto-inserted right single quote
            continue  # Skip, not intentional homoglyph
        if ord(ch) < 128:
            bits.append(0)  # Standard ASCII
        else:
            bits.append(1)  # Unicode homoglyph = 1 bit

    # Group into bytes (MSB first)
    flag = ''
    for i in range(0, len(bits) - 7, 8):
        byte_val = 0
        for j in range(8):
            byte_val = (byte_val << 1) | bits[i + j]
        flag += chr(byte_val)
    return flag
```

**常见同形异义字符对：**
| ASCII | 同形异义字符 | Unicode 区块 |
|-------|-----------|---------------|
| `a` (U+0061) | `а` (U+0430) | 西里尔 |
| `o` (U+006F) | `о` (U+043E) | 西里尔 |
| `e` (U+0065) | `е` (U+0435) | 西里尔 |
| `s` (U+0073) | `ѕ` (U+0455) | 西里尔 DZE |
| `t` (U+0074) | `𝚝` (U+1D69D) | 数学等宽 |
| `p` (U+0070) | `р` (U+0440) | 西里尔 |

**关键经验：**
- 检查官方 CTF 帖子的所有回复，而不仅仅是主帖
- 平台自动格式化（智能引号 `'` → `'`）必须从比特编码中排除
- 像 "hype comes with its own secrets" 这样的提示暗示社交媒体帖子本身存在隐写
- Bluesky 公共 API 无需认证 —— 使用 `public.api.bsky.app`

---

## Strava 健身路线 OSINT（MidnightCTF 2026）

**模式（Where was Chine）：** 通过健身追踪数据识别目标物理位置。在 Twitter 上发现用户名 → 在 GitHub 代码中找到别名 → 在 Strava 上搜索别名 → 跑步路线端点揭示位置。

**Strava 公开数据暴露：**
- 公开运动员资料：`https://www.strava.com/athletes/<id>`
- 活动地图显示带起点/终点的 GPS 路线
- 即使 "privacy zones" 也可通过分析区域外的路线形状绕过
- Segment 排行榜无需关注即可揭示运动员位置

**位置提取工作流：**
1. 通过用户名枚举找到目标的 Strava 资料（Whatsmyname、Osint Industries）
2. 检查公开活动的 GPS 路线地图
3. 识别路线起点/终点或频繁出现的位置
4. 在 Google Maps 上搜索端点位置
5. 用 Google Maps 用户提交照片验证（见 [geolocation-and-media.md](geolocation-and-media.md#google-maps-crowd-sourced-photo-verification-midnightctf-2026)）

**关键洞察：** 健身应用是高价值 OSINT 目标，因为用户很少限制活动可见性。一次公开跑步就会泄露家/工作社区。将 GPS 端点与 Google Maps 交叉参考以识别具体公园、建筑或地标。

**检测：** 题目提到运动、跑步、骑行、健身、GPS 或健康追踪。目标人物有活跃/运动型 profile。

---

## Discord API 枚举

**模式（Insanity 1 & 2，0xFun 2026）：** Flag 隐藏在正常 UI 中不可见的 Discord 服务器元数据中。

**藏匿点：**
- 角色名称
- 动态 GIF emoji（flag 在第 2 帧，持续时长极短）
- 消息 embeds
- 服务器描述、贴纸、活动

```bash
# Enumerate with user token
TOKEN="your_token"
# List roles
curl -H "Authorization: $TOKEN" "https://discord.com/api/v10/guilds/GUILD_ID/roles"
# List emojis
curl -H "Authorization: $TOKEN" "https://discord.com/api/v10/guilds/GUILD_ID/emojis"
# Search messages
curl -H "Authorization: $TOKEN" "https://discord.com/api/v10/guilds/GUILD_ID/messages/search?content=flag"
```

**动态 emoji：** 下载 GIF，提取帧 —— 隐藏数据在正常速度下不可见的短暂帧中。
