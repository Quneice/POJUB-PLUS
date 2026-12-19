---
name: insecure-source-code-management
description: >-
  源代码管理与制品暴露（.git、.svn、.hg、备份、.env）。当侦察发现 VCS 路径、隐藏目录返回 403，或在授权测试期间发现备份/配置泄漏时使用。
---

# SKILL：不安全的源代码管理

> **AI 加载指令**：本技能涵盖暴露的版本控制元数据、常见备份制品及相关错误配置的检测与恢复。仅在**已授权**评估中使用。将恢复的凭据和 URL 视为敏感信息；不得超出范围外传真实数据。对于广泛的发现工作流，当工作区中存在 [recon-for-sec](../recon-for-sec/SKILL.md) 和 [recon-and-methodology](../recon-and-methodology/SKILL.md) 技能时，交叉加载它们。

## 0. 快速开始

应优先探测的高价值路径（使用 GET 或 HEAD，遵守速率限制）：

```http
/.git/HEAD
/.git/config
/.svn/entries
/.svn/wc.db
/.hg/requires
/.bzr/README
/.DS_Store
/.env
```

**路由说明**：先快速探测这些路径；对于完整的侦察工作流，在更深入测试前从 `recon-for-sec` 与 `recon-and-methodology` 加载方法论。

---

## 1. GIT 暴露

### 检测

- **`/.git/HEAD`**——有效仓库通常返回类似如下的纯文本：

```text
ref: refs/heads/main
```

- **`/.git/config`**——可能暴露 `remote.origin.url`、用户身份或嵌入的凭据。
- **`/.git/index`**、**`/.git/objects/`**——部分对象存储访问配合合适的工具即可实现重建。

### 403 与 404

- **`404`**——路径可能不存在或在边缘被完全阻止。
- **`403` 针对 `/.git/`**——目录可能**存在**但禁止列目录；仍应尝试直接访问文件 URL：

```http
/.git/HEAD
/.git/config
/.git/logs/HEAD
/.git/refs/heads/main
```

**目录返回 403** 加上 **`HEAD` 返回 200** 强烈表明存在暴露。

### 恢复工具（开源）

- **`arthaud/git-dumper`**——当单个文件可获取时转储可达的 `.git` 树。
- **`internetwache/GitTools`**——用于部分/损坏转储的 Dumper、Extractor、Finder 模块。
- **`WangYihang/GitHacker`**——当标准转储器遗漏边界情况时的替代恢复工具。

### 优先关注的关键文件

| 路径 | 重要性 |
|------|----------------|
| `.git/config` | 远程仓库、凭据、hooks 路径 |
| `.git/logs/HEAD` | 提交历史、reflog 式泄漏 |
| `.git/refs/heads/*` | 分支顶端、commit SHA |
| `.git/packed-refs` | 打包的分支/标签引用 |
| `.git/objects/**` | 用于重建的对象 blob |

---

## 2. SVN 暴露

### 检测

- **SVN 1.7 之前**：**`/.svn/entries`**——列出路径和修订版本的 XML 或文本元数据。
- **SVN ≥ 1.7**：**`/.svn/wc.db`**——SQLite 工作副本数据库（下载后执行 `PRAGMA table_info`）。

探测示例：

```http
GET /.svn/entries HTTP/1.1
GET /.svn/wc.db HTTP/1.1
```

### 恢复

- **`anantshri/svn-extractor`**——从暴露的 `.svn` 中自动提取。
- **手动**：下载 `wc.db`，用 `sqlite3` 查询文件路径和校验和，若 **`/.svn/pristine/`** 暴露则请求其中的 blob。

---

## 3. MERCURIAL 暴露

### 检测

- **`/.hg/requires`**——列出仓库特性的小型文本文件；可确认 Mercurial 元数据。

```http
GET /.hg/requires HTTP/1.1
GET /.hg/store/ HTTP/1.1
```

### 恢复

- **`sahildhar/mercurial_source_code_dumper`**——当 store 路径可达时转储仓库。

---

## 4. 其他泄漏

### Bazaar（Bzr）

- 探测 **`/.bzr/README`** 与 **`/.bzr/branch-format`** 以获取 Bazaar 元数据。

### macOS `.DS_Store`

- **`/.DS_Store`** 可编码目录和文件名列。
- 工具：**`gehaxelt/ds-store`**、**`lijiejie/ds_store_exp`**——离线解析 `.DS_Store`。

### 备份与配置制品

探测（根据应用根目录和命名约定调整）：

```text
/.env
/backup.zip
/backup.tar.gz
/wwwroot.rar
/backup.sql
/config.php.bak
/.config.php.swp
```

### Web 服务器错误配置信号（示例：NGINX）

- **`location /.git { deny all; }`**——对 `/.git/` 可能返回 **403**，同时仍根据规则允许或拒绝特定子路径。
- **受保护位置返回 403** 可**确认路由存在**；始终要与不存在路径上的 **404** 区分。

---

## 5. 决策树

1. **探测 `/.git/HEAD`** → 出现 `ref: refs/heads/` 模式？→ 运行 **git-dumper / GitTools / GitHacker**；检查 `config` 与 `logs/HEAD` 中的密钥。
2. **否则探测 `/.svn/wc.db` 或 `entries`** → 成功？→ **svn-extractor** 或手动 `wc.db` + pristine 恢复。
3. **否则探测 `/.hg/requires`** → 成功？→ **mercurial dumper**。
4. **否则探测 `/.bzr/README`** → Bazaar 工具或手动遍历路径。
5. **并行**：在应用根目录和父路径上获取 **`/.DS_Store`**、**`/.env`** 以及常见**备份扩展名**。
6. **解读状态码**：**目录返回 403** + **特定文件返回 200** → 视为**高优先级**，逐文件提取。

---

## 6. 相关路由

- 来自 **[recon-for-sec](../recon-for-sec/SKILL.md)**——在深入 VCS 测试前进行范围安全的发现、爬取与指纹识别。
- 来自 **[recon-and-methodology](../recon-and-methodology/SKILL.md)**——结构化方法论与证据处理。

**注意**：与侦察技能协调——先设定范围和请求速率，再执行针对性的 VCS/备份验证。
