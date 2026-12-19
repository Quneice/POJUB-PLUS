# CTF 取证 - Windows

## 目录
- [Windows 事件日志 (.evtx)](#windows-event-logs-evtx)
- [注册表分析](#registry-analysis)
  - [OEMInformation 后门检测](#oeminformation-backdoor-detection)
- [SAM 数据库分析](#sam-database-analysis)
- [回收站取证](#recycle-bin-forensics)
- [浏览器历史](#browser-history)
- [Windows 遥测 (imprbeacons.dat)](#windows-telemetry-imprbeaconsdat)
- [Hosts 文件隐藏数据](#hosts-file-hidden-data)
- [联系人文件 (.contact)](#contact-files-contact)
- [WinZip AES 加密归档](#winzip-aes-encrypted-archives)
- [NTFS 备用数据流](#ntfs-alternate-data-streams)
- [NTFS MFT 分析](#ntfs-mft-analysis)
- [USN 日志 ($J) 分析](#usn-journal-j-analysis)
- [SAM 账户创建时间](#sam-account-creation-timing)
- [Impacket wmiexec.py 痕迹](#impacket-wmiexecpy-artifacts)
- [作为时间线的 PowerShell 历史](#powershell-history-as-timeline)
- [用户配置文件创建作为首次登录指标](#user-profile-creation-as-first-login-indicator)
- [RDP 会话事件 ID](#rdp-session-event-ids)
- [Windows Defender MPLog 分析](#windows-defender-mplog-analysis)
- [反取证检测清单](#anti-forensics-detection-checklist)
- [Windows 内存取证：certutil Base64 ZIP 恢复 (SEC-T CTF 2017)](#windows-memory-forensics-certutil-base64-zip-recovery-sec-t-ctf-2017)
- [NTFS EFSTMPWP 文件夹作为 cipher.exe 擦除痕迹 (Security Fest CTF 2018)](#ntfs-efstmpwp-folder-as-cipherexe-wipe-artifact-security-fest-ctf-2018)
- [Volatility clipboard 插件用于复制粘贴机密恢复 (OtterCTF 2018)](#volatility-clipboard-plugin-for-copy-paste-secret-recovery-otterctf-2018)
- [Volatility 凭据恢复工具包 (OtterCTF 2018)](#volatility-credential-recovery-toolkit-otterctf-2018)

---

## Windows 事件日志 (.evtx)

**关键事件 ID：**

| 事件 ID | 描述 |
|----------|-------------|
| 1001 | Bugcheck/重启 |
| 41 | 非正常关机 |
| 4720 | 用户账户已创建 |
| 4722 | 用户账户已启用 |
| 4724 | 尝试重置密码 |
| 4726 | 用户账户已删除 |
| 4738 | 用户账户已更改 |
| 4781 | 账户名称已更改（重命名） |

**使用 python-evtx 解析：**
```python
import Evtx.Evtx as evtx
import xml.etree.ElementTree as ET

with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        xml_str = record.xml()
        root = ET.fromstring(xml_str)
        ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}

        event_id = root.find('.//ns:EventID', ns).text
        if event_id == '4720':
            data = {}
            for d in root.findall('.//ns:Data', ns):
                data[d.get('Name')] = d.text
            print(f"User created: {data.get('TargetUserName')}")
```

---

## 注册表分析

```bash
# RegRipper
rip.pl -r NTUSER.DAT -p all

# Key hives
NTUSER.DAT   # User settings
SAM          # User accounts
SYSTEM       # System config
SOFTWARE     # Installed software
```

### OEMInformation 后门检测

**位置：** `SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation`

```python
from Registry import Registry

reg = Registry.Registry("SOFTWARE")
key = reg.open("Microsoft\\Windows\\CurrentVersion\\OEMInformation")
for val in key.values():
    print(f"{val.name()}: {val.value()}")
```

**恶意软件指标：** 被修改的 `SupportURL` 指向 C2。

---

## SAM 数据库分析

**所需文件：**
- `Windows/System32/config/SAM` - 密码哈希
- `Windows/System32/config/SYSTEM` - Boot key（启动密钥）

**使用 impacket 提取哈希：**
```python
from impacket.examples.secretsdump import LocalOperations, SAMHashes

localOps = LocalOperations('SYSTEM')
bootKey = localOps.getBootKey()
sam = SAMHashes('SAM', bootKey)
sam.dump()  # username:RID:LM:NTLM:::
```

**验证/破解 NTLM：**
```python
from Crypto.Hash import MD4

def ntlm_hash(password):
    h = MD4.new()
    h.update(password.encode('utf-16-le'))
    return h.hexdigest()

# Crack with hashcat
# hashcat -m 1000 hashes.txt wordlist.txt
```

**常见 RID：**
- 500 = Administrator
- 501 = Guest
- 1000+ = 用户账户

---

## 回收站取证

**位置：** `$Recycle.Bin\<SID>\`

**文件结构：**
- `$R<random>.<ext>` - 实际删除的内容
- `$I<random>.<ext>` - 元数据（原始路径、时间戳）

**解析 $I 元数据：**
```python
# strings shows original path
# C.:.\.U.s.e.r.s.\.U.s.e.r.4.\.D.o.c.u.m.e.n.t.s.\.file.docx
```

**十六进制编码的 flag 片段：**
```bash
cat '$R_InternSecret.txt'
# Output: 4B4354467B72656330...
echo "4B4354467B72656330..." | xxd -r -p
```

---

## 浏览器历史

**Edge/Chrome（SQLite）：**
```python
import sqlite3

history = "Users/<user>/AppData/Local/Microsoft/Edge/User Data/Default/History"
conn = sqlite3.connect(history)
cur = conn.cursor()
cur.execute("SELECT url, title FROM urls ORDER BY last_visit_time DESC")
for url, title in cur.fetchall():
    print(f"{title}: {url}")
```

---

## Windows 遥测 (imprbeacons.dat)

**位置：** `Users/<user>/AppData/Local/Packages/Microsoft.Windows.ContentDeliveryManager_*/LocalState/`

```bash
strings imprbeacons.dat | tr '&' '\n' | grep -E "CIP|geo_|COUNTRY"
```

**关键字段：** `CIP`（客户端 IP）、`geo_lat/long`、`COUNTRY`、`SMBIOSDM`

---

## Hosts 文件隐藏数据

**位置：** `Windows/System32/drivers/etc/hosts`

攻击者使用过多的空白字符隐藏数据：
```bash
# Detect hidden content
xxd hosts | tail -20
```

---

## 联系人文件 (.contact)

**位置：** `Users/<user>/Contacts/*.contact`

**Notes 中的隐藏数据：**
```xml
<c:Notes>h1dden_c0ntr4ct5</c:Notes>
```

---

## WinZip AES 加密归档

```bash
# Extract hash
zip2john encrypted.zip > zip_hash.txt

# Crack with hashcat (mode 13600)
hashcat -m 13600 zip_hash.txt wordlist.txt

# Hybrid: word + 4 digits
hashcat -m 13600 zip_hash.txt wordlist.txt -a 6 '?d?d?d?d'
```

---

## NTFS 备用数据流

**模式：** NTFS 支持每个文件具有多个数据流。默认流存储普通文件内容，但额外的命名流（Alternate Data Streams / ADS）可以不可见地隐藏任意数据。`dir`、资源管理器和大多数工具只显示默认流。

**检测与枚举：**

```bash
# On a mounted NTFS volume (Linux):
getfattr -R -n ntfs.streams.list /mnt/ntfs/     # List all streams on all files

# Using Sleuth Kit on a raw NTFS image (best for forensics):
fls -r ntfs_image.dd                              # Recursive file listing
fls -r ntfs_image.dd | grep -i ":"                # ADS entries contain ":"
# Output: r/r 66-128-4: Documents/credentials.txt:hidden_flag.jpg

# Extract ADS by inode — find inode first:
istat ntfs_image.dd 66                            # Show all attributes for inode 66
# Look for $DATA attributes with names (e.g., $DATA "hidden_flag.jpg")

icat ntfs_image.dd 66-128-4 > hidden_flag.jpg    # Extract ADS by full address

# Using ntfsstreams (part of ntfs-3g):
ntfs_streams_list /dev/sda1
```

**在 Windows 上（实时分析）：**

```powershell
# List ADS on a file
Get-Item -Path C:\file.txt -Stream *

# Read ADS content
Get-Content -Path C:\file.txt -Stream hidden_data

# dir /r shows ADS (Windows Vista+)
dir /r C:\Users\suspect\Documents\

# Common ADS names to check:
# Zone.Identifier — marks files downloaded from the internet
# (contains ZoneId, ReferrerUrl, HostUrl)
Get-Content -Path C:\file.exe -Stream Zone.Identifier
```

**从原始 NTFS 镜像用 Python 提取：**

```python
# Using pytsk3 (Python bindings for Sleuth Kit)
import pytsk3

img = pytsk3.Img_Info("ntfs_image.dd")
fs = pytsk3.FS_Info(img)

# Walk all files and check for ADS
for entry in fs.open_dir("/"):
    for attr in entry:
        if attr.info.type == pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA:
            name = attr.info.name or "(default)"
            if name != "(default)":
                print(f"ADS found: {entry.info.name.name}/{name} "
                      f"(size: {attr.info.size})")
                # Read ADS content
                data = entry.read_random(0, attr.info.size, attr.info.type, attr.info.id)
```

**关键洞察：** ADS 对 `dir`（不带 `/r`）、资源管理器以及只检查默认数据流的大多数取证工具不可见。Sleuth Kit 的 `fls` 配合冒号表示法（`inode-type-id`）是从镜像中枚举和提取 ADS 最可靠的方式。恶意软件使用 ADS 隐藏 payload；CTF 题目用它隐藏 flag。`Zone.Identifier` 流是最常见的 ADS——浏览器和电子邮件客户端会自动将其添加到下载的文件中。

**何时识别：** 题目提供 NTFS 镜像，提到 "hidden data"、"hidden in plain sight" 或 "alternate streams"。看似过于简单的凭据文件或文档可能附带了 ADS。对任何 NTFS 取证题目始终运行 `fls -r image.dd | grep ":"`。

**参考：** Google CTF 2019 "Home Computer"、TCP1P CTF 2023 "hide and split"、De1CTF 2019 "DeeplnReal"

---

## NTFS MFT 分析

**位置：** `C:\$MFT`（主文件表，Master File Table）

**关键技术：**
- 文件名在 MFT 中以 UTF-16LE 存储
- 每个文件有两组时间戳：`$STANDARD_INFORMATION`（用户可修改）和 `$FILE_NAME`（系统控制）
- 时间戳篡改 (Timestomping) 检测：比较 SI 与 FN 时间戳；如果 SI 日期比 FN 日期旧得多，则该文件被篡改过时间戳

```python
# Search MFT for filenames (binary file, use strings)
# ASCII:
# strings $MFT | grep -i "suspicious"
# UTF-16LE:
# strings -el $MFT | grep -i "suspicious"

# MFT record structure (1024 bytes each, starting at offset 0):
# - Offset 0x00: "FILE" signature
# - Attribute 0x30 ($FILE_NAME): Contains FN timestamps (reliable)
# - Attribute 0x10 ($STANDARD_INFORMATION): Contains SI timestamps (modifiable)
```

---

## USN 日志 ($J) 分析

**位置：** `C:\$Extend\$J`（更新序列号日志，Update Sequence Number Journal）

跟踪所有文件系统更改。在事件日志被清除时至关重要。

```python
import struct, datetime

def parse_usn_record(data, offset):
    """Parse USN_RECORD_V2 at given offset"""
    rec_len = struct.unpack_from('<I', data, offset)[0]
    major = struct.unpack_from('<H', data, offset + 4)[0]  # Must be 2
    file_ref = struct.unpack_from('<Q', data, offset + 8)[0] & 0xFFFFFFFFFFFF
    parent_ref = struct.unpack_from('<Q', data, offset + 16)[0] & 0xFFFFFFFFFFFF
    timestamp = struct.unpack_from('<Q', data, offset + 32)[0]
    reason = struct.unpack_from('<I', data, offset + 40)[0]
    file_attr = struct.unpack_from('<I', data, offset + 52)[0]
    fn_len = struct.unpack_from('<H', data, offset + 56)[0]
    fn_off = struct.unpack_from('<H', data, offset + 58)[0]  # Usually 60
    filename = data[offset + fn_off:offset + fn_off + fn_len].decode('utf-16-le')
    dt = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=timestamp // 10)
    return dt, filename, reason, file_attr, parent_ref

# USN Reason flags:
# 0x1=DATA_OVERWRITE, 0x2=DATA_EXTEND, 0x4=DATA_TRUNCATION
# 0x100=FILE_CREATE, 0x200=FILE_DELETE, 0x1000=NAMED_DATA_OVERWRITE
# 0x80000000=CLOSE
```

**关键取证用途：**
- 即使日志被清除也能找到文件创建/删除时间
- 跟踪 wmiexec.py 输出文件（`__<timestamp>.<random>`）
- 确定 PowerShell 历史何时被写入（命令时间线）
- 检测用户配置文件创建（首次交互登录时间）

---

## SAM 账户创建时间

当安全事件日志（EventID 4720）被清除时，从 SAM 注册表确定账户创建时间：

```python
from regipy.registry import RegistryHive

sam = RegistryHive('SAM')
# Navigate to: SAM\Domains\Account\Users\Names\<username>
# The key's last_modified timestamp = account creation time
names_key = sam.get_key('SAM\\Domains\\Account\\Users\\Names')
for subkey in names_key.iter_subkeys():
    print(f"{subkey.name}: created {subkey.header.last_modified}")
```

---

## Impacket wmiexec.py 痕迹

**wmiexec.py** 是一个流行的使用 WMI 的远程命令执行工具。关键痕迹：

1. **输出文件：** 创建 `__<unix_timestamp>.<random>`，位于 `C:\Windows\`（ADMIN$ 共享）
   - 文件被创建、写入命令输出、读回，然后删除
   - 每次命令执行都会创建一个新周期
   - 即使文件被删除，USN 日志仍保留创建/删除时间戳

2. **WMI Provider Host：** `WMIPRVSE.EXE` 预取文件确认了 WMI 的使用

3. **时间线重建：** 统计输出文件的 USN 创建-删除周期，以确定执行的命令数量

```python
# Search for wmiexec output files in MFT
# strings -el $MFT | grep -E '^__[0-9]{10}'
# The unix timestamp in the filename = approximate execution start time
```

---

## 作为时间线的 PowerShell 历史

**位置：** `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt`

PSReadLine 会增量写入命令。**该文件上的 USN 日志 DATA_EXTEND 事件对应每次单独的命令执行：**

```text
08:05:19 - FILE_CREATE + DATA_EXTEND → First command entered
08:05:50 - DATA_EXTEND → Second command entered
08:09:57 - DATA_EXTEND → Third command entered
```

即使 PowerShell 日志被清除，这也能为每条命令提供精确的执行时间戳。

---

## 用户配置文件创建作为首次登录指标

当事件日志被清除时，USN 日志中的用户配置文件目录创建记录揭示了首次交互登录：

```python
# Search USN journal for username directory creation
# Reason flag 0x100 (FILE_CREATE) with parent ref matching C:\Users (MFT ref 512)
# Example: ithelper DIR FILE_CREATE parent=512 at 08:03:51
# → First login (RDP/console) was at approximately 08:03
```

**关键洞察：** 用户配置文件仅在首次交互登录（RDP 或控制台）时创建，不会通过 WMI/wmiexec 远程执行创建。

---

## RDP 会话事件 ID

**TerminalServices-LocalSessionManager\Operational：**

| 事件 ID | 描述 |
|----------|-------------|
| 21 | 会话登录成功 |
| 22 | 收到 shell 启动通知 |
| 23 | 会话注销成功 |
| 24 | 会话已断开 |
| 25 | 会话重新连接成功 |
| 40 | 会话已创建 |
| 41 | 会话开始（用户通知） |
| 42 | shell 启动（用户通知） |

**TerminalServices-RemoteConnectionManager\Operational：**

| 事件 ID | 描述 |
|----------|-------------|
| 261 | 侦听器收到连接 |
| 1149 | RDP 用户认证成功（包含源 IP） |

**RemoteDesktopServices-RdpCoreTS\Operational：**

| 事件 ID | 描述 |
|----------|-------------|
| 131 | 已接受连接（TCP，包含 ClientIP:port） |
| 102 | 来自客户端的连接 |
| 103 | 已断开（检查 ReasonCode） |

---

## Windows Defender MPLog 分析

**位置：** `C:\ProgramData\Microsoft\Windows Defender\Support\MPLog-*.log`

丰富的威胁检测时间线来源，即使其他日志被清除：

```bash
# Find threat detections
grep -i "DETECTION\|THREAT\|QUARANTINE" MPLog*.log

# Find ASR (Attack Surface Reduction) rule activity
grep -i "ASR\|Process.*Block" MPLog*.log

# Key ASR rules (indicators of attack attempts):
# - "Block Process Creations originating from PSExec & WMI commands"
# - "Block credential stealing from lsass.exe"
```

**检测历史文件：** `C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\`
- 包含 SHA256、文件路径和检测名称的二进制文件
- 使用 `strings` 解析以提取 IOC

---

## 反取证检测清单

当事件日志被清除（攻击者使用了 `wevtutil cl` 或 `Clear-EventLog`）：

1. **USN 日志** - 在日志清除后依然存在；显示文件操作时间线
2. **SAM 注册表** - 账户创建时间戳得以保留
3. **PowerShell 历史** - ConsoleHost_history.txt 通常能保留
4. **Prefetch 文件** - 显示已执行的程序 (C:\Windows\Prefetch\)
5. **MFT** - 即使文件被删除，文件元数据仍保留
6. **Defender MPLog** - 独立于 Windows 事件日志，通常不会被清除
7. **RDP 事件日志** - TerminalServices 日志独立于 Security.evtx
8. **WMI 仓库** - C:\Windows\System32\wbem\Repository\OBJECTS.DATA
9. **浏览器历史** - 用户 AppData 中的 SQLite 数据库
10. **注册表时间戳** - 键的 last_modified 时间揭示活动

**Security.evtx EventID 1102** = "The audit log was cleared"（讽刺的是，清除期间也会记录此事件）

---

## Windows 内存取证：certutil Base64 ZIP 恢复 (SEC-T CTF 2017)

Volatility 内存转储分析，其中 `psxview` 揭示了隐藏的 cmd/powershell 进程。恶意批处理脚本使用 `bitsadmin` 下载，并使用 `certutil -decode` 对 payload 进行 base64 解码。在内存中搜索 `UEsD`（ZIP 魔数 `PK\x03` 的 base64 编码）以找到传输中的 base64 归档，然后解码以恢复 ZIP 内容，包括注册表项。

```bash
# Step 1: Find hidden processes (psxview compares multiple process lists)
vol.py -f dump.raw --profile=Win7SP1x64 psxview

# Step 2: Dump suspicious process memory
vol.py -f dump.raw --profile=Win7SP1x64 procdump -p <PID> -D ./dumps/

# Step 3: Scan raw memory for base64-encoded ZIP archives
# UEsD = base64("PK\x03") — ZIP magic bytes encoded in base64
strings dump.raw | grep -o 'UEsD[A-Za-z0-9+/=]*' > candidates.txt

# Step 4: Decode each candidate
python3 -c "
import base64, sys
with open('candidates.txt') as f:
    for line in f:
        line = line.strip()
        # Pad to valid base64 length
        padded = line + '=' * (-len(line) % 4)
        try:
            data = base64.b64decode(padded)
            if data[:4] == b'PK\x03\x04':
                with open('recovered.zip', 'wb') as out:
                    out.write(data)
                print('ZIP recovered')
                break
        except Exception:
            pass
"

# Step 5: Extract ZIP contents
unzip recovered.zip
```

**需要查找的恶意软件指标：**
- `bitsadmin /transfer` — 无需浏览器的后台下载
- `certutil -decode input.b64 output.exe` — base64 解码滥用
- 批处理文件（`.bat`、`.cmd`）位于异常位置（`%TEMP%`、`%APPDATA%`）
- ZIP payload 中的注册表导出（`.reg` 文件）

**关键洞察：** `certutil` 常被恶意软件滥用作为 living-off-the-land 技术进行 base64 解码。`UEsD` 是 ZIP 魔数字节 `PK\x03` 的 base64 编码——将其用作内存扫描特征，以在传输中的 ZIP 归档写入磁盘之前或删除之后找到它们。

---

## NTFS EFSTMPWP 文件夹作为 cipher.exe 擦除痕迹 (Security Fest CTF 2018)

**模式 (Mr.reagan)：** NTFS 镜像包含 `$RECYCLE.BIN`，但也包含一个名为 `EFSTMPWP` 的稀疏使用的隐藏目录。该目录由 `cipher.exe /w` 创建——Windows 内置的用于覆盖卷空闲空间的工具——用于存放多遍擦除过程中使用的临时文件。它的存在意味着嫌疑人执行了安全擦除命令，因此已删除数据的文件恢复不太可能成功。

**检测：**
```bash
# Mount the NTFS image read-only
sudo mount -o ro,loop,show_sys_files image.dd /mnt/ntfs

# Look for the wipe artifact
find /mnt/ntfs -maxdepth 2 -iname 'EFSTMPWP' -o -iname '$Recycle.Bin'

# MFT entry also records the directory with `cipher.exe` as the creator process
mft_parser -i image.dd -o mft.csv
grep -i 'EFSTMPWP' mft.csv
```

**影响：**
- 不要在空闲空间中浪费时间雕刻已删除的用户数据；它已被覆盖。
- 将重点转移到其他持久化路径：`$Recycle.Bin` 内容、NTFS 日志 ($LogFile / $UsnJrnl)、卷影副本以及 MFT 驻留数据。
- 检查 `Event Log`（`Security.evtx`、`Microsoft-Windows-Application-Experience%4Program-Inventory.evtx`）中 `cipher.exe` 的执行时间戳——它们锚定反取证时间线。

**关键洞察：** 安全擦除工具会留下自己的文件系统指纹。`cipher.exe /w` 创建 `EFSTMPWP`；`sdelete` 创建以被擦除目标命名、带 `.ZZZ` 样式扩展名的文件；BleachBit 留下 `~BleachBit*.tmp`。在启动任何恢复任务之前 grep 这些痕迹名称——它们告诉你恢复是否值得尝试。

**参考：** Security Fest CTF 2018 — writeup 10206

---

## Volatility clipboard 插件用于复制粘贴机密恢复 (OtterCTF 2018)

**模式：** 用户将密码 / 密钥 / flag 复制到剪贴板中。即使源应用程序关闭，Windows 仍将剪贴板数据保留在内存中。Volatility 2 的 `clipboard` 插件枚举 `CF_UNICODETEXT` / `CF_TEXT` 缓冲区，并原样打印最近的复制粘贴内容。Volatility 3 没有 `windows.clipboard` 插件（在 volatility3 2.27.0 中，`windows/` 目录从 `callbacks.py` 直接跳到 `cmdline.py`）——使用 `windows.vadyarascan` 扫描进程内存中的剪贴板文本，或用 `windows.memmap --dump` 转储进程并对结果运行 `strings`。

```bash
vol.py -f memory.vmem --profile=Win7SP1x64 clipboard
# Volatility 3 equivalents (no windows.clipboard plugin exists):
vol -f memory.vmem windows.vadyarascan --yara-string "rule clip { strings: $u = /flag\\{[^{}]+\\}/ nocase wide ascii condition: $u }"
vol -f memory.vmem windows.memmap --pid <PID> --dump
strings pid.<PID>.dmp | grep -iE 'pass|flag'
```

**关键洞察：** 在花数小时雕刻 LSASS 或遍历进程堆之前，先运行 `clipboard`——关于 "Silly Rick copied his password" 的 CTF 题目总是能在这里找到线索。将其与 `cmdline`、`consoles` 和 `filescan` 结合，实现完整的用户活动重建。

**参考：** OtterCTF 2018 — Silly Rick, writeup 12596

---

## Volatility 凭据恢复工具包 (OtterCTF 2018)

**模式：** 一个内存转储，一份按顺序尝试的 Volatility 插件清单：

```bash
# 1. Recent copy-pasted passwords
vol.py -f dump.vmem --profile=Win7SP1x64 clipboard

# 2. Loaded plugins: mimikatz (third-party) — plaintext wdigest creds
vol.py --plugins=./plugin/ -f dump.vmem --profile=Win7SP1x64 mimikatz

# 3. NTLM / LM hashes from SAM hive
vol.py -f dump.vmem --profile=Win7SP1x64 hivelist          # find SAM offset
vol.py -f dump.vmem --profile=Win7SP1x64 hashdump -y SYSTEM_off -s SAM_off

# 4. Registry values (computer name, policies)
vol.py -f dump.vmem --profile=Win7SP1x64 printkey \
    -K 'ControlSet001\Control\ComputerName\ComputerName'

# 5. Process memory carving: dump and grep for patterns
vol.py -f dump.vmem --profile=Win7SP1x64 memdump -p 3720 -D out/
strings out/3720.dmp | grep -iE 'pass|flag'

# 6. Network connection artifacts
vol.py -f dump.vmem --profile=Win7SP1x64 netscan

# 7. Process tree and loaded DLLs for malware triage
vol.py -f dump.vmem --profile=Win7SP1x64 pstree
vol.py -f dump.vmem --profile=Win7SP1x64 dlllist -p PID
```

**关键洞察：** 不要只用 `strings` 搜寻。Volatility 插件套件为每种痕迹都提供了插件：mimikatz（明文）、hashdump（哈希）、printkey（注册表）、memdump（每进程内存）、netscan（套接字）、pstree（进程层次结构）、dlllist（已加载模块）。按从最省时到最耗时的顺序运行它们。

**参考：** OtterCTF 2018 — multiple challenges, writeups 12569–12572, 12596
