---
name: volatility-cheatsheet
description: >-
  Volatility 2 与 3 命令对照表，以及针对特定调查类型的常用插件序列。
---

# VOLATILITY 速查表 — Vol2 / Vol3 命令参考

> [memory-forensics-volatility](./SKILL.md) 的补充参考。快速访问的命令表。

---

## 1. 命令对照表

### 系统信息

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 操作系统识别 | `imageinfo` | `windows.info` |
| 内核调试扫描 | `kdbgscan` | （自动） |
| 操作系统横幅 | `imageinfo` | `banners.Banners` |

### 进程分析

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 进程列表（链表） | `pslist` | `windows.pslist` |
| 进程列表（扫描） | `psscan` | `windows.psscan` |
| 进程树 | `pstree` | `windows.pstree` |
| 进程命令行 | `cmdline` | `windows.cmdline` |
| 进程环境变量 | `envars` | `windows.envars` |
| 进程句柄 | `handles` | `windows.handles` |
| 进程权限 | `privs` | `windows.privileges` |
| 进程 SID | `getsids` | `windows.getsids` |

### 内存 / DLL

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 已加载 DLL | `dlllist` | `windows.dlllist` |
| 解链 DLL 检测 | `ldrmodules` | `windows.ldrmodules` |
| 代码注入 | `malfind` | `windows.malfind` |
| VAD 树 | `vadinfo` | `windows.vadinfo` |
| 转储进程内存 | `memdump -p PID` | `windows.memmap --dump --pid PID` |
| 转储 DLL | `dlldump -p PID` | `windows.dlllist --pid PID --dump` |

### 网络

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 所有连接（Vista+） | `netscan` | `windows.netscan` |
| 活动连接（XP） | `connections` | N/A |
| 监听套接字（XP） | `sockets` | N/A |
| 连接扫描（XP） | `connscan` | N/A |
| 网络统计 | N/A | `windows.netstat` |

### 凭据

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| SAM 哈希 | `hashdump` | `windows.hashdump` |
| LSA 机密 | `lsadump` | `windows.lsadump` |
| 缓存的凭据 | `cachedump` | `windows.cachedump` |
| Mimikatz | `mimikatz`（插件） | 不适用（使用 hashdump/lsadump） |

### 文件系统

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 文件扫描 | `filescan` | `windows.filescan` |
| 文件转储 | `dumpfiles -Q OFFSET` | `windows.dumpfiles --virtaddr ADDR` |
| MFT 分析 | `mftparser` | `windows.mftscan` |

### 注册表

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 列出 hive | `hivelist` | `windows.registry.hivelist` |
| 打印键 | `printkey -K "path"` | `windows.registry.printkey --key "path"` |
| User assist | `userassist` | `windows.registry.userassist` |
| Shimcache | `shimcache` | N/A（第三方） |

### 历史 / 用户活动

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| CMD 历史 | `cmdscan` | `windows.cmdline` |
| 控制台输出 | `consoles` | `windows.consoles` |
| 剪贴板 | `clipboard` | `windows.clipboard` |
| 截图 | `screenshot` | N/A |
| IE 历史 | `iehistory` | N/A |

### Rootkit / Hook

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| SSDT hook | `ssdt` | `windows.ssdt` |
| IDT hook | `idt` | N/A |
| 驱动扫描 | `driverscan` | `windows.driverscan` |
| 内核模块 | `modules` | `windows.modules` |
| Mod 转储 | `modscan` | `windows.modscan` |
| 回调 | `callbacks` | `windows.callbacks` |

### 时间线

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 生成时间线 | `timeliner` | `timeliner.Timeliner` |

---

## 2. 常见调查流程

### 恶意软件分诊（快速）

```bash
# Vol3
vol -f mem.raw windows.info
vol -f mem.raw windows.pstree
vol -f mem.raw windows.malfind
vol -f mem.raw windows.netscan
```

### 完整恶意软件调查

```bash
# Vol3
vol -f mem.raw windows.info
vol -f mem.raw windows.pslist
vol -f mem.raw windows.psscan         # compare with pslist
vol -f mem.raw windows.pstree         # check parent-child
vol -f mem.raw windows.cmdline        # command lines
vol -f mem.raw windows.netscan        # C2 connections
vol -f mem.raw windows.malfind        # code injection
vol -f mem.raw windows.dlllist --pid SUSPICIOUS_PID
vol -f mem.raw windows.handles --pid SUSPICIOUS_PID
vol -f mem.raw windows.filescan | grep -i "suspicious_name"
vol -f mem.raw windows.dumpfiles --virtaddr OFFSET
```

### 凭据提取

```bash
# Vol3
vol -f mem.raw windows.hashdump
vol -f mem.raw windows.lsadump
vol -f mem.raw windows.cachedump
```

### 事件响应时间线

```bash
# Vol3
vol -f mem.raw windows.info
vol -f mem.raw timeliner.Timeliner
vol -f mem.raw windows.cmdline
vol -f mem.raw windows.registry.userassist
vol -f mem.raw windows.netscan
vol -f mem.raw windows.filescan
```

### CTF 挑战

```bash
# Vol3
vol -f mem.raw windows.info           # or banners.Banners
vol -f mem.raw windows.filescan | grep -iE "flag|secret|password|key"
vol -f mem.raw windows.cmdline        # look for typed commands
vol -f mem.raw windows.pslist         # find interesting processes
vol -f mem.raw windows.netscan        # find interesting connections
vol -f mem.raw windows.dumpfiles --virtaddr OFFSET  # extract files
vol -f mem.raw windows.hashdump       # extract hashes
```

### Linux Rootkit 检测

```bash
# Vol3
vol -f mem.lime linux.pslist
vol -f mem.lime linux.check_syscall
vol -f mem.lime linux.check_afinfo
vol -f mem.lime linux.tty_check
vol -f mem.lime linux.bash
vol -f mem.lime linux.elfs            # find injected ELFs
```

---

## 3. PROFILE 管理（Vol2）

```bash
# List available profiles
vol.py --info | grep -i "Profile"

# Common Windows profiles
Win7SP1x64, Win10x64_19041, Win10x64_17763, WinXPSP3x86, Win2016x64_14393

# Determine correct profile
vol.py -f mem.raw imageinfo
# Use "Suggested Profile(s)" from output

# Custom Linux profile
# On target system:
cd volatility/tools/linux && make
zip profile.zip module.dwarf /boot/System.map-$(uname -r)
cp profile.zip volatility/plugins/overlays/linux/
```

---

## 4. 有用的 GREP 模式

```bash
# Find interesting files
vol -f mem.raw windows.filescan | grep -iE '\.(txt|doc|xls|pdf|kdbx|key|pem|conf|ini|bat|ps1)$'

# Find web-related files
vol -f mem.raw windows.filescan | grep -iE '\.(php|asp|jsp|html)$'

# Find executables in unusual locations
vol -f mem.raw windows.filescan | grep -iE '\\(temp|tmp|appdata|downloads)\\.*\.exe'

# Network connections to external IPs
vol -f mem.raw windows.netscan | grep -v "127.0.0.1\|0.0.0.0\|::1\|::"
```
