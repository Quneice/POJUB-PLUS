# TCC 绕过矩阵 — 按版本与按保护类型的技术

> **AI LOAD INSTRUCTION**: 当你需要特定版本的 TCC 绕过细节、按保护类型划分的技术或 MDM/PPPC 滥用模式时加载本文。假定主文件 [SKILL.md](./SKILL.md) 已为 TCC 基础知识加载。

---

## 1. 按 macOS 版本的 TCC 绕过

### 1.1 Mojave (10.14)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| SSH TCC 绕过 | FDA | SSH 登录 localhost 继承 Terminal 的 FDA |
| Finder 脚本 | 文件访问 | AppleScript 控制 Finder 且不触发 TCC 提示 |
| 直接编辑 TCC.db | 全部 | 用户 TCC.db 可修改，无 SIP 限制 |
| `tccutil` 操作 | 全部 | 以编程方式重置并授予 TCC |

### 1.2 Catalina (10.15)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| TCC.db 移至 SIP 保护下 | — | 直接编辑现被阻止（防御改进） |
| 挂载技巧 | FDA | 挂载带有构造 TCC.db 的磁盘映像覆盖用户数据库 |
| 环境变量注入 | 视情况而定 | 通过环境变量注入拥有 entitlement 的进程 |
| CVE-2020-9934 | 全部 | 描述文件迁移期间的 TCC.db 竞态条件 |
| Inetloc 文件处理程序 | Automation | `.inetloc` 文件触发应用而无需隔离检查 |

### 1.3 Big Sur (11.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2021-30713 | 全部 | XCSSET 恶意软件：通过 `screencapture` 伪造合成点击 |
| CVE-2021-30970 | FDA | 通过 scripts 目录注入 `com.apple.systempreferences` |
| 辅助功能 API 滥用 | Accessibility | 拥有 entitlement 的进程 → 注入已获辅助功能授权的应用 |
| 签名系统卷（SSV） | — | 卷封印限制修改（防御改进） |

### 1.4 Monterey (12.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2022-22583 | FDA | `PackageKit` 框架利用 |
| CVE-2021-30892 (Shrootless) | SIP + TCC | 已签名 pkg 中的 `system_installd` 安装后脚本 |
| CVE-2022-32900 | Automation | 快捷指令应用可被滥用以在未经同意的情况下执行自动化 |
| Python/Perl TCC 继承 | FDA | 脚本解释器继承调用应用的 TCC |
| 后台任务管理代理 | 持久化 | 新增 `BTM` 可见性（防御改进） |

### 1.5 Ventura (13.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2023-32369 (Migraine) | SIP + TCC | 迁移助手期间 `systemmigrationd` 滥用 |
| CVE-2023-32364 | FDA | 通过构造 bundle ID 在 TCC 子系统中进行 SQL 注入 |
| CVE-2023-38571 | FDA | Archive Utility 绕过 — 解压文件不携带隔离属性 |
| CVE-2022-46689 (MacDirtyCow) | 全部 | 通过 COW 竞态条件覆盖受 SIP 保护的 TCC.db |
| 登录项通知 | — | 通知用户新增登录项（防御改进） |

### 1.6 Sonoma (14.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2024-44133 (HM Surf) | 摄像头、麦克风、定位 | 通过 `dscl` 操作用户主目录实现 Safari TCC 绕过 |
| CVE-2024-44131 | FDA | `FileProvider` 符号链接竞态条件 |
| 第三方应用 FDA 利用 | FDA | 借道第三方应用已有的 FDA 授权 |
| App Management 保护 | — | 针对应用修改的新保护（防御改进） |

### 1.7 Sequoia (15.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2024-44243 | SIP + TCC | 利用 StorageKit 守护进程实现 SIP 绕过 |
| CVE-2025-24086 | FDA | CoreMedia 框架利用 |
| 屏幕录制同意提示 | — | 屏幕录制每周重新征得同意（防御改进） |
| 网络扩展提示变更 | — | 对网络扩展更严格的提示 |

---

## 2. 按保护类型的 TCC 绕过

### 2.1 摄像头与麦克风

| 技术 | 要求 | 备注 |
|---|---|---|
| 利用已获摄像头授权的应用 | 在已授权应用中执行代码 | Zoom、Teams、FaceTime 均拥有摄像头 TCC |
| Safari HM Surf (CVE-2024-44133) | Safari 特有绕过 | 操纵用户主目录配置 |
| 通过 XPC 访问 VDCAssistant/coreaudiod | 特权 IPC | 摄像头/音频守护进程 |
| 虚拟摄像头/麦克风注入 | 内核扩展或 DriverKit | 在驱动层注入虚拟设备 |

### 2.2 完全磁盘访问（FDA）

| 技术 | 要求 | 备注 |
|---|---|---|
| Terminal/iTerm 继承 | Terminal 应用拥有 FDA | 所有子进程继承 FDA |
| 备份软件利用 | 备份应用（CCC、Time Machine）被授予 FDA | 企业中常见 |
| MDM 代理利用 | 拥有 FDA 的 MDM 代理 | Jamf、Mosyle、Kandji 等 |
| SSH localhost | 已授予 FDA 的 Terminal + 启用 SSH | SSH 会话继承 FDA |
| 脚本解释器继承 | 在 FDA 上下文中运行 Python/Ruby/Perl | 解释器继承授权 |

### 2.3 Automation（Apple Events）

| 技术 | 要求 | 备注 |
|---|---|---|
| 通过 osascript 控制 Finder | Automation→Finder 权限（门槛更低） | 通过 Finder 移动、复制、读取文件 |
| System Events 脚本 | Automation→System Events | UI 脚本、按键注入 |
| Terminal `do script` | Automation→Terminal | 在 Terminal 上下文中运行命令 |
| 日历提醒利用 | 带提醒动作的日历事件 | 触发时执行脚本 |

### 2.4 定位服务

| 技术 | 要求 | 备注 |
|---|---|---|
| 通过拥有 entitlement 的应用访问 CoreLocation | 利用拥有定位权限的应用 | 天气、地图 |
| 通过 Wi-Fi SSID 推断位置 | 网络访问（无需 TCC） | 将 SSID 与位置数据库关联 |

### 2.5 屏幕录制 / 屏幕捕获

| 技术 | 要求 | 备注 |
|---|---|---|
| 通过拥有 entitlement 的进程执行 `screencapture` | 利用拥有屏幕录制 TCC 的进程 | Zoom、Teams 桌面代理 |
| 无需 TCC 的 CGWindowListCreateImage | 仅 Catalina 之前 | 该 API 因隐私原因被弃用 |
| Window server 利用 | 特权访问 | `WindowServer` 进程拥有固有的屏幕访问权限 |

---

## 3. MDM / PPPC 描述文件滥用

### 3.1 PPPC（Privacy Preferences Policy Control）描述文件

MDM 管理的设备可以推送 PPPC 描述文件，在未经用户同意的情况下预先批准 TCC 权限。

```xml
<!-- Example PPPC payload granting FDA to a bundle -->
<dict>
  <key>Authorization</key>
  <string>AllowStandardUserToSetSystemService</string>
  <key>CodeRequirement</key>
  <string>identifier "com.attacker.tool" and anchor apple generic</string>
  <key>IdentifierType</key>
  <string>bundleID</string>
  <key>Identifier</key>
  <string>com.attacker.tool</string>
  <key>Services</key>
  <dict>
    <key>SystemPolicyAllFiles</key>
    <dict>
      <key>Authorization</key>
      <string>Allow</string>
    </dict>
  </dict>
</dict>
```

### 3.2 攻击途径

| 途径 | 描述 |
|---|---|
| 恶意 MDM 注册 | 社工诱骗用户注册攻击者控制的 MDM |
| 已失陷的 MDM 服务器 | 利用 Jamf Pro、Mosyle、Kandji 等推送恶意描述文件 |
| 通过本地管理员注入描述文件 | `profiles install -path /path/to/profile.mobileconfig`（需要管理员或 MDM） |
| 继承的注册 | 设备被出售/转让时 MDM 注册仍然有效 |

---

## 4. TCC 检查与侦察

```bash
# List all TCC databases accessible
find / -name "TCC.db" 2>/dev/null

# Dump user TCC (requires FDA or SIP off)
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT service, client, client_type, auth_value, auth_reason FROM access;"

# auth_value meanings
# 0 = denied, 1 = unknown, 2 = allowed, 3 = limited

# List apps with specific TCC grants
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT client FROM access WHERE service='kTCCServiceSystemPolicyAllFiles' AND auth_value=2;"

# Check effective TCC for a running process
# (no direct API — must infer from TCC.db + entitlements + code signature)

# Enumerate entitlements of all running processes
ps -eo pid,comm | while read pid comm; do
  codesign -d --entitlements :- "$comm" 2>/dev/null
done
```

---

## 5. 防御与检测

| 指标 | 检测方法 |
|---|---|
| 来自异常进程的 TCC.db 访问 | 端点遥测（对 TCC.db 的 ES_EVENT_TYPE_NOTIFY_OPEN） |
| 对隔离属性执行 `xattr -d` | 文件完整性监控 |
| 针对敏感应用的 AppleScript | 通过 Endpoint Security 审计 Apple Events |
| 新增 LaunchAgents/LaunchDaemons | 监控 `~/Library/LaunchAgents/` 和 `/Library/LaunchDaemons/` |
| MDM 描述文件安装 | 对意外新增的描述文件告警 |
| `csrutil disable` | 监控启动时的 SIP 状态变更 |
