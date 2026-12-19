---
name: attack-surface-mapping
description: >-
  从一个授权目标 URL 或一个应用画出可测试的攻击面。当用户说 攻击面, 供给面, 画攻击面, map the surface,
  application recon, find the business host, JS inventory，或唯一可见页面是登录页时使用。
  从应用已经暴露的内容中推导主机、API、密钥与对象图。不要以目录暴力枚举或 payload
  喷洒开场。当用户运行 /attack-surface-mapping 时使用。
---

# 攻击面映射

给定**一个目标**与**一个应用**，从该应用已经暴露的内容中画出攻击面。然后停止。测试工作属于其他技能。

本技能是快速路径。成功标准是：一份画像、一份主机/API 清单、一张密钥表、响应类别标签以及一张对象图。探测次数不是成功。

关于攻击面其余部分实际所在位置的字段模式：[SURFACE_PATTERNS.md](./SURFACE_PATTERNS.md)。

## 何时使用

- 新 URL、新应用，或“我只看到一个登录页”
- 在加载注入 / 认证 / 上传技能前需要知道**要测试什么**
- Agent 即将对目录进行暴力枚举、喷引号，或扩展到无关主机

**不要**用本技能扩展到整个组织范围的主机宇宙。映射当前应用集群。完成它。然后，如果范围允许，再处理下一个集群。

授权与破坏边界：[hack](../hack/SKILL.md) 启动门禁。保持在范围内。

## 必须具备的内容（不是文件树）

在任何漏洞技能之前，这些事实必须可检索。将它们持久化到本地工作区已用于笔记和证据的任何载体中——现有任务文件夹、代理项目、会话笔记、工单。当已有目录布局在用时，不要发明新的目录布局。

| 事实 | 保留内容 |
|---|---|
| 画像 | 3–5 句话，不是长篇大论 |
| 主机 | 该应用已点名的业务主机、网关、API 域名 |
| 端点 | 方法、路径、参数、是否需要认证？ |
| 密钥 | 签名 salt、密文 id + 前端公钥、隐藏/管理路由、硬编码演示账号。若不存在，每行记录 `none` |
| 响应类别 | 登录门禁 / 差分 / 未认证例外 |
| 对象图 | list → detail → attachment / export / approval |

当捕获存储已是当前工作集时，请求、差异与截图就留在捕获它们的原处。空清单加上“我接下来会爆破路径”就是失败的映射。

## 快速路径

```
Portrait
  → find the business plane (login is a shell)
  → inventory from the app (JS / traffic / docs), keys not just paths
  → classify responses
  → grow the object graph from responses
  → same-skin / same-gate collapse
  → surface-done → hand off
```

不要将目录暴力枚举、全模板扫描或密码喷洒插入此循环。

### 1. 画像（强制，在任何请求喷洒之前）

三到五句话：

- 谁在使用它（消费者 / 商家 / 运营人员）
- 核心对象（订单、工单、优惠券、文档、租户）
- 哪些字段持有金钱、权限或状态
- 未认证调用者已经能触及什么

写不出来 → 先捕获一个真实页面的流量。不要在空白画像下开始扫描。

小程序、原生 App、GraphQL、WebSocket、批量导出、带工具的 agent、模板预览、文件转换、命令 RPC：都视为**本站点的攻击面**，而不是边注。

### 2. 找到业务平面

登录页只是外壳。攻击面是登录后的业务主机，或**表单背后的同主机网关**。看到登录页不是更换资产的理由。

无需登录即可找到该平面：

- 查询：`service=` / `redirect_uri=` / `callback=` / `returnUrl=` / `jumpUrl=` / `next=`
- 客户端：`env.js` / `baseURL` / `apiHost` / `/prod-api` / `VUE_APP_*` / `REACT_APP_*`
- 传输：302 `Location`, `X-Frame-Options: ALLOW-FROM`
- 命名：同产品的 `api` / `admin` / `gateway` / 产品主机

他人的 SSO / CAS / OAuth 页面：不要审计身份产品。沿回调回到**本**产品的业务平面。判断标准：登录页的归属者不是该业务。

存活与失效：

| 视为存活 | 视为失效 |
|---|---|
| 401、403、登录墙、管理挑战页 | 超时、停放页、无业务响应 |
| 管理控制台挑战页 | 默认 CDN / 无脚本的空静态壳 |

存活 ≠ 死磕表单。验证码 OCR、滑块农场与登录框字典都不是映射。

属于映射范围的表单检查（做一次，然后停止）：空密码、跳过密码步骤、登录 API 上的额外字段（`tenant` / `corpId` / `moduleId`）、表单旁已可见的业务路径（list / detail / stats）。用户名与密码框不是业务参数。

### 3. 从应用获取清单

**存在前端：**打开一个业务页面 → 收集脚本（包括异步 chunk 与 sourcemap）→ 提取 API **与密钥** → 捕获流量补齐缺口 → 将端点与密钥持久化到本地证据存储。

JS 能提取的不只是 `/api/` 路径。对每一行，写出值或 `none`：

| 提取项 | 为什么它是攻击面 |
|---|---|
| `/api/` 路径、RPC cmd 编号、GraphQL 操作 | 端点列表 |
| 签名 salt、硬编码密钥、不需要 cookie 的 `sign` | 无需会话即可重放 |
| 密文 id + 前端公钥（`modulus` / JSEncrypt） | 相邻 id 可被加密 |
| 路由器中的隐藏/管理路由、未发布的 chunk | UI 从不展示的 API |
| 硬编码演示账号、测试租户、体验入口 | 是一把钥匙，不是登录框字典 |
| 命令 / 模板 / 表达式 / 文件转换 / 带执行的 RPC / agent 工具 | 执行平面；若不存在参数则不要编造参数 |

**无前端 / JS 被拦截：**Swagger、OpenAPI、捕获的流量、内联 HTML、已知网关前缀。不要空等完整 JS dump。

**前端存在但清单为空 → 目录暴力枚举**是禁止的。

文档与调试平面，如果该应用已经链接了它们：[api-recon](../api-recon/SKILL.md)。暴露的 VCS / 备份：[insecure-source-code-management](../insecure-source-code-management/SKILL.md)。两者都是*本集群*的额外平面，不是新一轮搜索。

### 4. 在任何探测之前对响应分类

| 响应 | 类别 | 映射动作 |
|---|---|---|
| 一句“请登录” / `NotLogin`，没有 list / total / roster / detail | 登录门禁 | 不要标记为注入面 |
| 有 list / total / 业务字段，即使 `total=0` | 差分 | 保留在测试列表 |
| 错误、500、超时，或长度/时间偏离基线 | 差分 | 保留；不稳定差分 → 一到两次比较后停止 |
| 缺少参数就 dump 出名单或详情 | 未认证例外 | 最高优先级的未认证攻击面 |

空列表是“结构已返回，计数为 0”，不是登录门禁。

### 5. 对象图就是攻击面

任何字段名中的标识符（`id` / `userId` / `tenantId` / `fileKey` / `openid` / 密文 PK）都是攻击面。

走一遍，并记下来：

```
list → detail → attachment / export / preview / approval
```

父级已授权，子级常常没有。列表通过后，下一个攻击面是附件，而不是新主机。

响应新点名的任何东西——id、下载 URL、token、内部主机、角色字段——立即进入**本站点**的队列。切换页面时不要丢掉它。

### 6. 折叠同皮与同门禁

指纹相同（标题、骨架、构建哈希、API 前缀、登录链）：挑 2–3 个代表。同级只需扫一眼：新路径 / 新端口 / 另一个应用 / 另一个 `jump` / `service=` / `moduleId` 业务平面。没有新平面 → 不要展开完整矩阵。

**同门禁**（四条全部满足）：

1. 业务路径已提取
2. 未认证例外已探测
3. 其余业务端点返回**同一登录码家族**
4. 没有未认证的其他主体数据，也没有缺参 dump

然后停止该门禁。具有相同 `baseURL` + 相同代码的同级：扫一眼是否有新路径或代码变化。认证端点（发放会话 / 重置 / 重绑 / ticket-swap）如果存在仍要列入列表；它们不是“请登录，所以跳过”。

同一主机不等于同皮。同一主机上的额外路径始终要展开。

没有业务脚本、默认服务器页面，或是同一登录码家族背后的遗留物：证伪一次后离开。不要用完整矩阵凑数。

### 7. 攻击面完成（然后交接）

映射完成的条件：

1. 画像存在，或记录为无业务对象的空壳
2. 端点清单存在（完整或降级）；密钥有值或 `none` —— 在本地证据存储中，而非指定路径
3. 响应类别已标注；未认证例外已勾选
4. 对象图已记录，或记录为不可列举
5. 同皮 / 同门禁遗留物已扫一眼，未重新做成矩阵
6. 如果清单包含发放会话 / 重置 / 重绑 / ticket-swap / 2FA，则已列出认证端点——仅列出，尚未利用

然后加载 [hack](../hack/SKILL.md) 获取投入顺序与匹配的类别技能。不要在本文件内开始测试。

## 交接

| 你画出的攻击面 | 加载 |
|---|---|
| 未认证的其他主体数据、对象 id | [auth-sec](../auth-sec/SKILL.md), [idor-broken-object-authorization](../idor-broken-object-authorization/SKILL.md) |
| 发放会话 / 重置 / 重绑 / ticket-swap | [authbypass-authentication-flaws](../authbypass-authentication-flaws/SKILL.md) |
| 差分过滤器、URL 获取参数、模板 | [injection-checking](../injection-checking/SKILL.md) |
| 上传 / 预览 / 转换 | [upload-insecure-files](../upload-insecure-files/SKILL.md) |
| 金钱 / 优惠券 / 库存 / 审批 | [business-logic-vulnerabilities](../business-logic-vulnerabilities/SKILL.md) |
| REST / GraphQL / 网关文档 | [api-sec](../api-sec/SKILL.md) |
| 公共中间件管理 | [unauthorized-access-common-services](../unauthorized-access-common-services/SKILL.md) |

## 反模式

- 以目录暴力枚举或全模板扫描开场
- 死磕登录 HTML 上的验证码 / 默认密码
- 看到登录页就更换资产
- 脚本只提取了路径；salt、密文 id、隐藏路由、演示账号都没看
- 将 401 / 403 / 登录墙视为失效
- 向同一登录码家族灌完整矩阵
- 在应用的实时攻击面未完成时扩展到新集群
- 因为首页返回 200 就宣称映射“完成”
- 在工作区或代理项目已持有证据时新建一套笔记树
