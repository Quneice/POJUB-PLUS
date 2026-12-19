# CTF OSINT - MCP 服务器集成

OSINT 高度依赖浏览器：反向图像搜索、地图/Street View 探索、
社交媒体资料、归档页面，以及 `curl` 无法
读取的 JS 渲染站点。**Playwright MCP** 从 agent 驱动真实浏览器，使其能够导航、
截图、读取渲染后的内容，并逐步执行交互式搜索流程。

## 目录
- [安装配置](#setup)
- [渲染页面读取与截图](#rendered-page-reading--screenshots)
- [反向图像与地图搜索流程](#reverse-image--map-search-flows)
- [社交媒体与归档页面](#social-media--archived-pages)
- [何时使用 Playwright MCP 而非 curl/API](#when-to-use-playwright-mcp-vs-curlapi)

完整工具列表和通用浏览器工作流见
[../ctf-web/tools-mcp.md](../ctf-web/tools-mcp.md#playwright-mcp-browser-automation)。

---

## 安装配置

仓库：`https://github.com/microsoft/playwright-mcp`（Apache-2.0，Microsoft 官方，
已测试 v0.0.78+）。

```bash
npx @playwright/mcp@latest        # most MCP clients auto-launch this
# The browser binary is a separate download; without it every call errors with
# 'Browser "chrome-for-testing" is not installed':
npx @playwright/mcp@latest install-browser chrome-for-testing
```

快照、控制台日志和非文本响应体会写入工作目录下的
`.playwright-mcp/`，并以文件路径形式返回 —— 读取该
文件，并将该目录排除在版本控制之外。

---

## 渲染页面读取与截图

现代 OSINT 目标使用 JavaScript 渲染内容 —— 原始 fetch 返回空
壳。Playwright 在 JS 运行*之后*读取页面。

```text
browser_navigate "https://example.com/profile/target"
browser_snapshot                # rendered text/links/roles as an accessibility tree
browser_take_screenshot         # capture the visual for geolocation clues
browser_evaluate "() => document.body.innerText"   # full rendered text dump
```

**关键洞察：** 对于在 `curl` 下显示空白页面或加载旋转指示器的任何站点，
Playwright MCP 就是解决方案 —— `browser_snapshot` 按人类看到的方式返回
客户端渲染后的内容，因此名称、时间戳和隐藏
元数据变得可读。

---

## 反向图像与地图搜索流程

反向图像搜索和地图探索是 agent 可以端到端脚本化的
多步骤交互流程。

```text
# Reverse image search
browser_navigate "https://images.google.com"
browser_click <camera / "Search by image" ref from snapshot>
browser_type <url field ref> "https://example.com/clue.jpg"
browser_press_key Enter
browser_snapshot                # read the visual-match results + candidate locations

# Map / Street View narrowing (cross-ref geolocation-and-media.md)
browser_navigate "https://www.google.com/maps/@<lat>,<lon>,3a,75y/data=..."
browser_take_screenshot         # compare panorama landmarks against the target photo
```

**关键洞察：** 地理定位题目是迭代式的 —— 搜索、读取候选、
细化、再搜索。Playwright MCP 让 agent 自主运行该循环：
提交图像，从快照读取最佳匹配，然后转向地图
确认地标。与
[geolocation-and-media.md](geolocation-and-media.md) 中的手动技术配合使用。

---

## 社交媒体与归档页面

```text
browser_navigate "https://web.archive.org/web/*/example.com"
browser_snapshot                # list all snapshots; open one to read content deleted from the live site
browser_navigate "https://example.com/@target"
browser_evaluate "() => document.body.innerText"   # bio, post timestamps, geotags
browser_network_requests static=false filter="/api/"   # find the profile JSON endpoint
browser_network_request index=<n> part="response-body" # read the JSON itself
```

**关键洞察：** 社交站点的 profile JSON API 才是真正的情报
所在 —— ID、精确时间戳、渲染 HTML 会四舍五入或
省略的坐标。但 `browser_network_requests` 只*列出*端点；结构化
数据来自 `browser_network_request part="response-body"`。完成这两步，
然后转向用户名/元数据挖掘（见 [social-media.md](social-media.md)
和 [web-and-dns.md](web-and-dns.md)）。

---

## 何时使用 Playwright MCP 而非 curl/API

| 场景 | 使用 |
|-----------|-----|
| JS 渲染页面、无限滚动或登录墙 | Playwright MCP |
| 交互式反向图像 / 地图搜索流程 | Playwright MCP |
| 目视读取归档（Wayback）快照 | Playwright MCP |
| 批量 WHOIS / DNS / 证书透明日志查询 | CLI/API（见 [web-and-dns.md](web-and-dns.md)） |
| 带文档化端点的结构化 API | `requests`/API —— 更快，无需浏览器 |

**关键洞察：** 当情报被锁定在客户端渲染或交互式 UI
之后时，使用 Playwright MCP。对于结构化查询（DNS、WHOIS、
证书透明日志、平台 API），直接 CLI/API 路径仍然更快且更易
脚本化。
