---
name: macos-security-bypass
description: >-
  macOS 安全绕过手册。在授权的红队或渗透测试行动中针对 macOS 端点，且需要绕过 TCC、Gatekeeper、SIP、沙箱、代码签名或基于 entitlement 的保护时使用。
---

# SKILL: macOS 安全绕过 — 专家攻击手册

> **AI LOAD INSTRUCTION**: 专家级 macOS 安全绕过技术。涵盖 TCC 绕过、Gatekeeper 规避、SIP 限制、沙箱逃逸以及 entitlement 滥用。基础模型常常忽略特定版本的绕过细微差别以及保护机制之间的交互影响。

## 0. 相关路由

深入之前，考虑加载：

- [macos-process-injection](../macos-process-injection/SKILL.md)：在获得初始访问后需要 dylib 注入、XPC 利用或 Electron 滥用时
- [linux-privilege-escalation](../linux-privilege-escalation/SKILL.md)：同样适用于 macOS 的 Unix 层提权技术（SUID、cron、可写路径）
- [linux-security-bypass](../linux-security-bypass/SKILL.md)：共享的 Unix 安全绕过概念

### 进阶参考

当需要以下内容时，也请加载 [TCC_BYPASS_MATRIX.md](./TCC_BYPASS_MATRIX.md)：
- 按 macOS 版本划分的 TCC 绕过映射
- 按保护类型划分的技术（摄像头、麦克风、FDA、Automation）
- MDM/配置描述文件滥用模式

---

## 1. TCC（TRANSPARENCY, CONSENT, CONTROL）概览

TCC 是 macOS 的权限框架，控制对敏感资源（摄像头、麦克风、通讯录、完全磁盘访问等）的访问。

### 1.1 TCC 数据库位置

| 数据库 | 路径 | 控制内容 | 保护方式 |
|---|---|---|---|
| 用户级 | `~/Library/Application Support/com.apple.TCC/TCC.db` | 每用户的授权决定 | 自 Catalina 起受 SIP 保护 |
| 系统级 | `/Library/Application Support/com.apple.TCC/TCC.db` | 系统范围的授权决定 | 受 SIP 保护 |
| MDM 管理 | 通过配置描述文件 | 推送 PPPC（Privacy Preferences Policy Control） | 设备管理 |

```sql
-- Query TCC database (requires FDA or SIP off)
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT service, client, allowed FROM access;"
```

### 1.2 TCC 绕过类别

| 类别 | 机制 | 典型前提条件 |
|---|---|---|
| FDA 应用利用 | 借道已被授予完全磁盘访问权限的应用 | 对 FDA 应用的 bundle 或插件目录有写权限 |
| 直接修改数据库 | 编辑 TCC.db 以授予同意 | SIP 已禁用或拥有 FDA |
| 权限继承 | 子进程继承父进程的 TCC 授权 | 在拥有 FDA 授权的应用上下文中执行代码 |
| Automation 滥用 | 通过 Apple Events / osascript 控制已获 TCC 授权的应用 | Automation 权限（门槛低于直接获取 TCC） |
| 挂载技巧 | 挂载包含被修改 TCC.db 的构造磁盘映像 | 本地访问，Ventura 之前 |
| TCC 中的 SQL 注入 | 格式错误的 bundle ID 在 TCC 子系统中触发 SQL 注入 | CVE-2023-32364 及类似漏洞 |

### 1.3 已知 TCC 绕过模式

**Terminal / iTerm FDA 继承**：Terminal.app 被授予 FDA → 运行的任何命令都继承 FDA → 可读取任意文件。

```bash
# If Terminal has FDA, this reads protected files directly
cat ~/Library/Mail/V*/MailData/Envelope\ Index
cat ~/Library/Messages/chat.db
```

**Finder 自动化**：自动化 Finder（权限门槛更低）以访问受保护位置的文件。

```applescript
tell application "Finder"
  set f to POSIX file "/Users/target/Library/Mail/V9/MailData/Envelope Index"
  duplicate f to desktop
end tell
```

**System Preferences / System Settings 注入**：通过写入其 Application Scripts 文件夹，注入到已拥有 TCC 权限的进程中。

**MDM 描述文件滥用**：PPPC 描述文件可以预先批准 TCC 权限。恶意 MDM 注册或已失陷的 MDM 服务器 → 推送 PPPC payload。

---

## 2. GATEKEEPER 绕过

Gatekeeper 阻止未签名或未公证的应用执行。核心执行依赖于 `com.apple.quarantine` 扩展属性。

### 2.1 移除隔离属性

```bash
# Check quarantine attribute
xattr -l /path/to/app
# Output: com.apple.quarantine: 0083;...

# Remove quarantine (requires write access)
xattr -d com.apple.quarantine /path/to/app
# Recursive for app bundles
xattr -rd com.apple.quarantine /path/to/MyApp.app
```

### 2.2 绕过技术

| 技术 | 工作原理 | macOS 版本 |
|---|---|---|
| `xattr -d` 移除 | 执行前移除隔离属性 | 全部版本（需要本地访问） |
| App translocation 绕过 | 位于特定位置的应用跳过 translocation | Catalina 之前 |
| 剥离隔离属性的归档工具 | 某些解压应用不会传播隔离属性 | 因工具而异 |
| 已签名 bundle 中的未签名代码 | 公证过的应用 bundle 带有未签名的嵌套 helper | Ventura 之前（CVE-2022-42821） |
| Safari 自动解压 + 打开 | 下载的 ZIP 被自动解压，应用在隔离属性完全应用前被打开 | Safari 特有，已修补 |
| ACL 滥用 | 下载前设置的 ACL 可阻止写入 `com.apple.quarantine` | 需要预先布置 |
| 磁盘映像（DMG）技巧 | 从网络共享挂载的 DMG 可能不携带隔离属性 | 网络共享场景 |
| BOM（Bill of Materials）绕过 | pkg 中精心构造的 BOM 为解压文件跳过隔离检查 | CVE-2022-22616 |

### 2.3 Gatekeeper 检查流程

```
App launched
│
├── com.apple.quarantine attribute present?
│   ├── No → execute (no Gatekeeper check)
│   └── Yes ↓
│
├── Code signature valid?
│   ├── No → block
│   └── Yes ↓
│
├── Notarized (stapled ticket or online check)?
│   ├── No → block (Catalina+)
│   └── Yes → execute
│
└── User override? (right-click → Open → confirm)
    └── Bypasses Gatekeeper once for this app
```

---

## 3. SIP（SYSTEM INTEGRITY PROTECTION）

SIP 限制 root 修改受保护的系统位置、加载未签名内核扩展以及调试系统进程。

### 3.1 SIP 保护位置

```
/System/
/usr/ (except /usr/local/)
/bin/
/sbin/
/var/ (selected subdirs)
/Applications/ (pre-installed Apple apps)
```

### 3.2 SIP 状态与配置

```bash
csrutil status              # Check SIP status
csrutil disable             # Recovery Mode only
csrutil enable --without fs # Partial disable (risky)
```

### 3.3 可绕过 SIP 的 Entitlements

| Entitlement | 效果 |
|---|---|
| `com.apple.rootless.install` | 写入受 SIP 保护的路径 |
| `com.apple.rootless.install.heritable` | 子进程继承 SIP 绕过 |
| `com.apple.security.cs.allow-unsigned-executable-memory` | 内存中的 JIT/未签名代码 |
| `com.apple.private.security.clear-library-validation` | 加载未签名的库 |

### 3.4 历史 SIP 绕过

| CVE | macOS | 技术 |
|---|---|---|
| CVE-2021-30892 (Shrootless) | Monterey pre-12.0.1 | `system_installd` + 已签名 pkg 中的安装后脚本 |
| CVE-2022-22583 | Monterey pre-12.2 | `packagekit` + 挂载点操作 |
| CVE-2022-46689 (MacDirtyCow) | Ventura pre-13.1 | 写时复制上的竞态条件，覆盖 SIP 文件 |
| CVE-2023-32369 (Migraine) | Ventura pre-13.4 | 通过 systemmigrationd 的迁移助手 TCC/SIP 绕过 |
| CVE-2024-44243 | Sequoia pre-15.2 | StorageKit 守护进程利用 |

---

## 4. 沙箱逃逸

macOS 沙箱（App Sandbox，通过 `sandbox-exec` 或 entitlements 实现）限制应用对文件系统、网络和 IPC 的访问。

### 4.1 Office 沙箱逃逸模式

| 途径 | 描述 |
|---|---|
| 打开/保存对话框滥用 | 用户通过对话框授予文件访问权限 → 宏可读写沙箱之外的内容 |
| `~/Library/LaunchAgents/` 持久化 | 某些沙箱配置允许写入 LaunchAgent plist |
| 登录项操作 | 添加指向沙箱外 payload 的登录项 |
| 共享容器利用 | 多个应用共享同一个 App Group 容器 |

### 4.2 基于 IPC 的逃逸

| IPC 机制 | 逃逸途径 |
|---|---|
| XPC 服务 | 连接客户端验证不足的特权 XPC 服务 |
| Mach 端口 | 获取特权 task 端口的发送权 |
| Apple Events | 自动化非沙箱应用以执行操作 |
| 分布式通知 | 通知非沙箱 helper 执行 payload |
| 剪贴板 | 将 payload 写入剪贴板，让非沙箱应用消费它 |

### 4.3 浏览器沙箱

- Chromium：多进程模型，renderer 在沙箱中，浏览器进程不在沙箱中
- Safari：WebContent 进程在沙箱中，父 Safari 进程拥有更多权限
- 利用链：renderer RCE → 沙箱逃逸（通过 IPC bug 攻击浏览器进程）→ 系统权限

---

## 5. 代码签名与 ENTITLEMENTS

### 5.1 检查签名与 Entitlements

```bash
codesign -dv --verbose=4 /path/to/app       # Signature details
codesign -d --entitlements :- /path/to/app   # Dump entitlements
security cms -D -i /path/to/mobileprovision  # Provisioning profile

# Verify signature validity
codesign --verify --deep --strict /path/to/app
spctl --assess --type execute /path/to/app   # Gatekeeper assessment
```

### 5.2 利用 Entitlement 提权

| Entitlement | 滥用场景 |
|---|---|
| `com.apple.security.cs.disable-library-validation` | 将攻击者 dylib 加载进拥有该 entitlement 的进程 |
| `com.apple.security.cs.allow-dyld-environment-variables` | DYLD_INSERT_LIBRARIES 注入 |
| `com.apple.security.get-task-allow` | 附加调试器、注入代码 |
| `com.apple.security.cs.debugger` | 调试任意进程 |
| `com.apple.private.apfs.revert-to-snapshot` | 回滚 APFS 快照、绕过修改 |

### 5.3 Hardened Runtime 绕过

Hardened Runtime 阻止：DYLD 环境变量、调试、未签名内存执行。绕过方式：
- 寻找削弱 Hardened Runtime 的拥有 entitlement 的应用（`disable-library-validation`）
- 利用拥有 JIT entitlement 的应用（浏览器、虚拟机）执行未签名代码
- 利用遗留在生产环境中的拥有 `get-task-allow` entitlement 的调试版本

### 5.4 库验证（Library Validation）绕过

库验证确保仅加载 Apple 签名或同团队签名的 dylib。

```bash
# Find apps with library validation disabled
codesign -d --entitlements :- /Applications/*.app/Contents/MacOS/* 2>/dev/null | \
  grep -l "disable-library-validation"
```

---

## 6. 绕过后的持久化

| 方法 | 位置 | 重启后存活 | 备注 |
|---|---|---|---|
| LaunchAgent | `~/Library/LaunchAgents/` | 是 | 用户级，登录时运行 |
| LaunchDaemon | `/Library/LaunchDaemons/` | 是 | root 级，开机时运行 |
| 登录项 | `~/Library/Application Support/com.apple.backgroundtaskmanagementagent/` | 是 | 在系统设置中可见 |
| Cron | `crontab -e` | 是 | 防御者常忽略 |
| dylib 劫持 | 可写的 dylib 搜索路径 | 是 | 目标应用启动时触发 |
| Folder Action | `~/Library/Scripts/Folder Action Scripts/` | 是 | 文件夹事件时触发 |

---

## 7. macOS 安全绕过决策树

```
Target is macOS endpoint
│
├── Need to execute untrusted binary?
│   ├── Quarantine attribute present?
│   │   ├── Yes → xattr -d com.apple.quarantine (§2.1)
│   │   └── No → execute directly
│   └── Gatekeeper still blocks?
│       ├── Signed but not notarized → right-click → Open override
│       └── Unsigned → embed in signed bundle or use archive tricks (§2.2)
│
├── Need access to TCC-protected resources?
│   ├── FDA-granted app available?
│   │   ├── Yes → exploit FDA app context (§1.3)
│   │   └── No ↓
│   ├── Automation permission obtainable?
│   │   ├── Yes → Apple Events to TCC-granted app (§1.3)
│   │   └── No ↓
│   ├── SIP disabled?
│   │   ├── Yes → direct TCC.db modification (§1.2)
│   │   └── No → check version-specific TCC bypass (→ TCC_BYPASS_MATRIX.md)
│   └── MDM present?
│       └── Compromised MDM → push PPPC profile (§1.3)
│
├── Need to bypass SIP?
│   ├── Check macOS version → historical SIP CVE? (§3.4)
│   ├── Find entitled Apple binary → piggyback SIP-bypass entitlement (§3.3)
│   └── Recovery Mode access? → csrutil disable (§3.2)
│
├── Need sandbox escape?
│   ├── Office macro context → dialog/LaunchAgent tricks (§4.1)
│   ├── XPC service with weak validation → IPC escape (§4.2)
│   └── Browser context → renderer → sandbox escape chain (§4.3)
│
├── Need to inject into signed process?
│   ├── disable-library-validation entitlement? → dylib injection
│   ├── allow-dyld-environment-variables? → DYLD_INSERT_LIBRARIES
│   ├── get-task-allow? → debugger attach
│   └── None → check macos-process-injection SKILL.md
│
└── Need persistence?
    └── Choose method by access level (§6)
```

---

## 8. 快速参考：工具命令

```bash
# Enumerate TCC permissions
tccutil reset All                              # Reset all TCC (admin)
sqlite3 TCC.db "SELECT * FROM access;"         # Read TCC DB

# Gatekeeper status
spctl --status                                 # Gatekeeper enabled?
spctl --assess -v /path/to/app                 # Check app assessment

# SIP status
csrutil status

# Find interesting entitlements across system
find /System/Applications /Applications -name "*.app" -exec sh -c \
  'codesign -d --entitlements :- "$1" 2>/dev/null | grep -q "disable-library-validation" && echo "$1"' _ {} \;

# List loaded kexts (kernel extensions)
kextstat | grep -v com.apple

# Sandbox profile inspection
sandbox-exec -p "(version 1)(allow default)" /bin/ls  # Test sandbox rules
```
