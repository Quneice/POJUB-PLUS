# 浏览器会话管理

并发运行多个相互隔离的浏览器会话，并支持状态持久化。

## 命名浏览器会话

使用 `-s` 标志隔离浏览器上下文：

```bash
# Browser 1: Authentication flow
playwright-cli -s=auth open https://app.example.com/login

# Browser 2: Public browsing (separate cookies, storage)
playwright-cli -s=public open https://example.com

# Commands are isolated by browser session
playwright-cli -s=auth fill e1 "user@example.com"
playwright-cli -s=public snapshot
```

## 浏览器会话隔离属性

每个浏览器会话都拥有独立的：
- Cookie
- LocalStorage / SessionStorage
- IndexedDB
- 缓存
- 浏览历史
- 打开的标签页

## 浏览器会话命令

```bash
# List all browser sessions
playwright-cli list

# Stop a browser session (close the browser)
playwright-cli close                # stop the default browser
playwright-cli -s=mysession close   # stop a named browser

# Stop all browser sessions
playwright-cli close-all

# Forcefully kill all daemon processes (for stale/zombie processes)
playwright-cli kill-all

# Delete browser session user data (profile directory)
playwright-cli delete-data                # delete default browser data
playwright-cli -s=mysession delete-data   # delete named browser data
```

## 环境变量

通过环境变量设置默认浏览器会话名称：

```bash
export PLAYWRIGHT_CLI_SESSION="mysession"
playwright-cli open example.com  # Uses "mysession" automatically
```

## 常见模式

### 并发抓取

```bash
#!/bin/bash
# Scrape multiple sites concurrently

# Start all browsers
playwright-cli -s=site1 open https://site1.com &
playwright-cli -s=site2 open https://site2.com &
playwright-cli -s=site3 open https://site3.com &
wait

# Take snapshots from each
playwright-cli -s=site1 snapshot
playwright-cli -s=site2 snapshot
playwright-cli -s=site3 snapshot

# Cleanup
playwright-cli close-all
```

### A/B 测试会话

```bash
# Test different user experiences
playwright-cli -s=variant-a open "https://app.com?variant=a"
playwright-cli -s=variant-b open "https://app.com?variant=b"

# Compare
playwright-cli -s=variant-a screenshot
playwright-cli -s=variant-b screenshot
```

### 持久化配置档

默认情况下，浏览器配置文件仅保存在内存中。使用 `--persistent` 标志（作用于 `open`）可将浏览器配置持久化到磁盘：

```bash
# Use persistent profile (auto-generated location)
playwright-cli open https://example.com --persistent

# Use persistent profile with custom directory
playwright-cli open https://example.com --profile=/path/to/profile
```

## 附加到运行中的浏览器

使用 `attach` 连接到已经在运行的浏览器，而不是启动新的浏览器。

### 按通道名称附加

通过通道名称连接到正在运行的 Chrome 或 Edge 实例。该浏览器必须已启用远程调试 —— 在目标浏览器中导航到 `chrome://inspect/#remote-debugging` 并勾选 "Allow remote debugging for this browser instance"。

```bash
# Attach to Chrome
playwright-cli attach --cdp=chrome

# Attach to Chrome Canary
playwright-cli attach --cdp=chrome-canary

# Attach to Microsoft Edge
playwright-cli attach --cdp=msedge

# Attach to Edge Dev
playwright-cli attach --cdp=msedge-dev
```

支持的通道：`chrome`、`chrome-beta`、`chrome-dev`、`chrome-canary`、`msedge`、`msedge-beta`、`msedge-dev`、`msedge-canary`。

当未提供 `--session` 时，会话以通道名称命名（例如 `--cdp=msedge` 会创建一个名为 `msedge` 的会话），因此并行附加到 Chrome 和 Edge 时不会在 `default` 上冲突。可传入 `--session=<name>` 覆盖。

### 通过 CDP 端点附加

连接到暴露 Chrome DevTools Protocol 端点的浏览器：

```bash
playwright-cli attach --cdp=http://localhost:9222
```

### 通过浏览器扩展附加

连接到安装了 Playwright 扩展的浏览器：

```bash
playwright-cli attach --extension
```

### 分离

在不影响外部浏览器的情况下拆除已附加的会话：

```bash
# Detach the default attached session
playwright-cli detach

# Detach a specific attached session
playwright-cli -s=msedge detach
```

`detach` 仅适用于通过 `attach` 创建的会话。对于通过 `open` 创建的会话，请使用 `close`。

## 默认浏览器会话

当省略 `-s` 时，命令使用默认浏览器会话：

```bash
# These use the same default browser session
playwright-cli open https://example.com
playwright-cli snapshot
playwright-cli close  # Stops default browser
```

## 浏览器会话配置

在打开时使用特定设置配置浏览器会话：

```bash
# Open with config file
playwright-cli open https://example.com --config=.playwright/my-cli.json

# Open with specific browser
playwright-cli open https://example.com --browser=firefox

# Open in headed mode
playwright-cli open https://example.com --headed

# Open with persistent profile
playwright-cli open https://example.com --persistent
```

## 最佳实践

### 1. 按语义命名浏览器会话

```bash
# GOOD: Clear purpose
playwright-cli -s=github-auth open https://github.com
playwright-cli -s=docs-scrape open https://docs.example.com

# AVOID: Generic names
playwright-cli -s=s1 open https://github.com
```

### 2. 始终清理

```bash
# Stop browsers when done
playwright-cli -s=auth close
playwright-cli -s=scrape close

# Or stop all at once
playwright-cli close-all

# If browsers become unresponsive or zombie processes remain
playwright-cli kill-all
```

### 3. 删除过期的浏览器数据

```bash
# Remove old browser data to free disk space
playwright-cli -s=oldsession delete-data
```
