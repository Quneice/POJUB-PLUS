# CTF 取证 - 磁盘与内存分析

## 目录
- [内存取证（Volatility 3）](#memory-forensics-volatility-3)
- [磁盘镜像分析](#disk-image-analysis)
- [VM 取证（OVA/VMDK）](#vm-forensics-ovavmdk)
- [VMware 快照取证](#vmware-snapshot-forensics)
- [GIMP 原始内存转储可视化检查（INShAck 2018）](#gimp-raw-memory-dump-visual-inspection-inshack-2018)
- [Coredump 分析](#coredump-analysis)
- [Windows KAPE Triage 分析（UTCTF 2026）](#windows-kape-triage-analysis-utctf-2026)
- [PowerShell 勒索软件分析](#powershell-ransomware-analysis)
- [Android 取证](#android-forensics)
- [容器取证（Docker）](#container-forensics-docker)
- [云存储取证（AWS S3 / GCP / Azure）](#cloud-storage-forensics-aws-s3--gcp--azure)
- [BSON（Binary JSON）格式重建（IceCTF 2016）](#bson-binary-json-format-reconstruction-icectf-2016)
- [TrueCrypt / VeraCrypt 卷挂载（GreHack CTF 2016）](#truecrypt--veracrypt-volume-mounting-grehack-ctf-2016)
- [Volatility mftparser 基于偏移的已删除文件恢复（BSides Delhi 2018）](#volatility-mftparser-offset-based-deleted-file-recovery-bsides-delhi-2018)
- [通过 ASCII-Art 签名检测 Brotli Blob（ASIS Finals 2018）](#brotli-blob-detection-via-ascii-art-signature-asis-finals-2018)
- [corkami/pocs MD5 PDF 碰撞生成（35C3 2018）](#corkamipocs-md5-pdf-collision-generation-35c3-2018)
- [另请参阅](#see-also)

---

## 内存取证（Volatility 3）

```bash
vol -f memory.dmp windows.info
vol -f memory.dmp windows.pslist
vol -f memory.dmp windows.cmdline
vol -f memory.dmp windows.netscan
vol -f memory.dmp windows.filescan
vol -f memory.dmp windows.dumpfiles --physaddr <addr>
vol -f memory.dmp windows.mftscan | grep flag
```

**常用插件：**
- `windows.pslist` / `windows.pstree` - 进程列表
- `windows.cmdline` - 命令行参数
- `windows.netscan` - 网络连接
- `windows.filescan` - 内存中的文件对象
- `windows.dumpfiles` - 按物理地址提取文件
- `windows.mftscan` - 内存中的 MFT FILE 对象（时间戳、文件名）。注意：`mftparser` 仅适用于 Volatility 2；Vol3 使用 `mftscan`

---

## 磁盘镜像分析

```bash
# Mount read-only
sudo mount -o loop,ro image.dd /mnt/evidence

# Autopsy / Sleuth Kit
fls -r image.dd              # List files recursively
icat image.dd <inode>        # Extract file by inode

# Carving deleted files
photorec image.dd
foremost -i image.dd
```

---

## VM 取证（OVA/VMDK）

```bash
# OVA = TAR archive containing VMDK + OVF
tar -xvf machine.ova

# 7z reads VMDK directly (no mount needed)
7z l disk.vmdk | head -100
7z x disk.vmdk -oextracted "Windows/System32/config/SAM" -r
```

**需要从 VM 镜像中提取的关键文件：**
- `Windows/System32/config/SAM` - 密码哈希
- `Windows/System32/config/SYSTEM` - 启动密钥
- `Windows/System32/config/SOFTWARE` - 已安装软件
- `Users/*/NTUSER.DAT` - 用户注册表
- `Users/*/AppData/` - 浏览器数据、凭据

---

## VMware 快照取证

**将 VMware 快照转换为内存转储：**
```bash
# .vmss (suspended state) + .vmem (memory) → memory.dmp
vmss2core -W path/to/snapshot.vmss path/to/snapshot.vmem
# Output: memory.dmp (analyzable with Volatility/MemprocFS)
```

**在快照中追猎恶意软件（Armorless）：**
1. 在加密时间戳附近检查 Amcache 中的已执行二进制
2. 寻找欺骗性名称（Unicode 相似字符：用 `ṙ` 代替 `r`）
3. 从内存中转储可疑可执行文件
4. 如果经过 PyInstaller 打包：`pyinstxtractor` → 反编译 `.pyc`
5. 如果受 PyArmor 保护：使用 PyArmor-Unpacker

**通过 MFT 恢复勒索软件密钥：**
- 即使原始文件已删除，MFT 仍保留修改时间戳
- 基于种子的加密：恢复 mtime → 推导密钥
```bash
vol -f memory.dmp windows.mftscan | grep flag
# mtime as Unix epoch → seed for PRNG → derive encryption key
```

---

## GIMP 原始内存转储可视化检查（INShAck 2018）

**模式：** 当 Volatility 失败或 profile 不匹配时，直接在 GIMP 中把原始内存转储作为原始图像数据打开。在调整图像宽度的同时滚动浏览内存，以查找曾被显示过、以像素数据形式呈现的图像。

**步骤：**
1. 在 GIMP 中打开 `.dmp` 文件：File > Open，将图像类型设为 "Raw image data"
2. 将像素格式设为 RGB，宽度设为约 1920（显示器分辨率）
3. 在滚动文件偏移的同时用方向键调整宽度
4. 当宽度与原始 stride 匹配时，之前显示过的图像（桌面、浏览器内容）就会显现出来

```bash
# Alternative: use Python + PIL to scan memory as pixel data
python3 -c "
from PIL import Image
import numpy as np

with open('memory.dmp', 'rb') as f:
    data = f.read()

# Try common display widths: 1920, 1366, 1280, 1024
for width in [1920, 1366, 1280, 1024]:
    stride = width * 3  # RGB = 3 bytes per pixel
    # Sample at various offsets through the dump
    for offset in range(0, len(data) - stride * 100, stride * 500):
        chunk = data[offset:offset + stride * 100]
        if len(chunk) == stride * 100:
            img = Image.frombytes('RGB', (width, 100), chunk)
            # Check if image has meaningful content (not all zeros/noise)
            arr = np.array(img)
            if 10 < arr.mean() < 245 and arr.std() > 20:
                img.save(f'frame_{width}_{offset}.png')
                print(f'Potential image at offset {offset}, width {width}')
"
```

**关键洞察：** 原始内存转储包含曾显示在屏幕上的 framebuffer 数据。GIMP 可以将任意二进制数据渲染为像素。当图像宽度与原始显示 stride 匹配时，无需任何取证工具、profile 或解密即可看到用户桌面的截图。

---

## Coredump 分析

```bash
gdb -c core.dump
(gdb) info registers
(gdb) x/100x $rsp
(gdb) find 0x0, 0xffffffff, "flag"
```

---

## Windows KAPE Triage 分析（UTCTF 2026）

**模式（Landfall、Sherlockk、Cold Workspace）：** KAPE（Kroll Artifact Parser and Extractor）triage 收集 ZIP，包含 Windows 取证工件。多道题目引用了同一份 triage 数据集。

**KAPE triage 结构：**
```text
Modified_KAPE_Triage_Files/
├── C/
│   ├── Users/<username>/
│   │   ├── AppData/Local/Microsoft/Windows/PowerShell/PSReadLine/
│   │   │   └── ConsoleHost_history.txt    # PowerShell command history
│   │   ├── NTUSER.DAT                     # User registry hive
│   │   └── AppData/Roaming/Microsoft/Windows/Recent/  # Recent files
│   ├── Windows/
│   │   ├── System32/config/
│   │   │   ├── SAM          # Password hashes
│   │   │   ├── SYSTEM       # System config + boot key
│   │   │   └── SOFTWARE     # Installed software
│   │   └── appcompat/Programs/
│   │       └── Amcache.hve  # Execution history with SHA-1 hashes
│   └── $MFT                 # Master File Table
└── ...
```

**高价值工件：**

1. **PowerShell 历史记录** — 揭示攻击者命令：
```bash
cat "C/Users/*/AppData/Local/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
# Look for: credential access, lateral movement, data staging
```

2. **Amcache** — 已执行程序及其时间戳和哈希：
```bash
# Parse with Eric Zimmerman's AmcacheParser or regipy
python3 -c "
from regipy.registry import RegistryHive
reg = RegistryHive('C/Windows/appcompat/Programs/Amcache.hve')
for entry in reg.recurse_subkeys(as_json=True):
    print(entry)
" | grep -i "flag\|suspicious\|malware"
```

3. **MFT 常驻数据** — 直接存储在 MFT 记录中的小文件：
```python
# Parse MFT for resident file data (files < ~700 bytes stored inline)
# Use analyzeMFT or python-ntfs
import struct

with open('$MFT', 'rb') as f:
    mft_data = f.read()

# Search for flag patterns in raw MFT data
import re
flags = re.findall(rb'utflag\{[^}]+\}', mft_data)
for flag in flags:
    print(f"Found: {flag.decode()}")
```

4. **来自内存转储的环境变量**（Cold Workspace 模式）：
```bash
# Small .dmp files may be minidumps with environment variable blocks
strings -a cold-workspace.dmp | grep -i "flag\|password\|key\|secret"
# Environment variables survive in process memory snapshots
```

**UTCTF 2026 的题目模式：**
- **Landfall：** Flag 隐藏在 PowerShell 历史记录或 Amcache 执行记录中
- **Sherlockk：** 将 Amcache 条目与 MFT 时间戳关联，以识别恶意活动
- **Cold Workspace：** Flag 位于从内存转储中提取的环境变量里
- **Checkpoint A/B：** 使用组合工件的多部分调查

**关键洞察：** KAPE triage ZIP 包含预先收集的取证工件——无需完整磁盘镜像。从 PowerShell 历史记录（最快突破）→ Amcache（执行时间线）→ MFT（小文件的常驻数据）→ 注册表配置单元（持久化、凭据）依次入手。

---

## PowerShell 勒索软件分析

**模式（Email From Krampus）：** PowerShell 内存转储 + 网络抓包。

**分析流程：**
1. 从 minidump 中提取脚本块：
```bash
python power_dump.py powershell.DMP
# Or: strings powershell.DMP | grep -A5 "function\|Invoke-"
```

2. 识别加密方式（通常为使用 SHA-256 密钥派生的 AES-CBC）

3. 从 PCAP 中提取加密附件：
```bash
# Filter SMTP traffic in Wireshark
# Export attachment, base64 decode
```

4. 在内存转储中查找加密密钥：
```bash
# Key often generated with Get-Random, regex search:
strings powershell.DMP | grep -E '^[A-Za-z0-9]{24}$' | sort | head
```

5. 以类似方式找到压缩包密码，逐层解密

---

## Android 取证

```bash
# Extract APK from device
adb pull /data/app/com.target.app/base.apk

# Analyze APK contents
apktool d base.apk -o decompiled/
# Check: AndroidManifest.xml, res/values/strings.xml, shared_prefs/

# Extract data from Android backup
adb backup -apk -shared -all -f backup.ab
java -jar abe.jar unpack backup.ab backup.tar
tar xf backup.tar

# SQLite databases (contacts, messages, browser history)
sqlite3 /data/data/com.android.providers.contacts/databases/contacts2.db ".tables"
sqlite3 /data/data/com.android.providers.telephony/databases/mmssms.db "SELECT * FROM sms"

# Parse Android filesystem image
mkdir android_mount && mount -o ro android_image.img android_mount/
# Key locations:
# /data/data/<app>/databases/     — app SQLite databases
# /data/data/<app>/shared_prefs/  — app preferences (XML)
# /data/system/packages.xml       — installed packages
# /data/misc/wifi/wpa_supplicant.conf — saved WiFi passwords
```

**关键洞察：** Android 将应用数据存储在 `/data/data/<package>/` 中，包括 SQLite 数据库和 XML 共享首选项。`adb backup` 会捕获完整的应用状态。在 CTF 中，检查 `shared_prefs/` 中是否有硬编码的秘密，并检查 `databases/` 中是否有 flag。

---

## 容器取证（Docker）

```bash
# Export Docker image layers
docker save IMAGE:TAG -o image.tar
tar xf image.tar
# Each layer is a directory with layer.tar containing filesystem changes
# Check: layer.tar files for added/modified files, deleted files (.wh.* whiteout)

# Inspect image history for build commands (may contain secrets)
docker history IMAGE:TAG --no-trunc
# Shows every Dockerfile instruction including ARGs and ENV values

# Extract filesystem without running the container
docker create --name extract IMAGE:TAG
docker export extract -o container_fs.tar
docker rm extract

# Analyze with dive (layer-by-layer diff viewer)
dive IMAGE:TAG

# Common forensic targets in container images:
# /app/.env, /app/config/* — application secrets
# /root/.bash_history     — build-time commands
# /etc/shadow             — leaked credentials
# Deleted files visible in earlier layers even if removed in later ones
```

**关键洞察：** Docker 镜像是分层的——在后续层中删除的文件仍存在于更早层的 tar 中。使用 `docker history --no-trunc` 可查看完整的 Dockerfile 命令，包括通过 `ARG` 或 `ENV` 传入的秘密。`dive` 工具可以交互式可视化层差异。

---

## 云存储取证（AWS S3 / GCP / Azure）

```bash
# Enumerate public S3 buckets
aws s3 ls s3://target-bucket/ --no-sign-request
aws s3 cp s3://target-bucket/flag.txt . --no-sign-request

# Check bucket versioning (previous versions may contain deleted flags)
aws s3api list-object-versions --bucket target-bucket --no-sign-request
aws s3api get-object --bucket target-bucket --key secret.txt --version-id VERSION_ID out.txt

# GCP Cloud Storage
gsutil ls gs://target-bucket/
gsutil cp gs://target-bucket/flag.txt .

# Azure Blob Storage
az storage blob list --container-name target --account-name storageaccount
az storage blob download --container-name target --name flag.txt --account-name storageaccount
```

**关键洞察：** 云存储版本控制会保留已删除的对象。即使 flag 文件已从存储桶中删除，之前的版本仍可能通过 `list-object-versions` 访问。始终检查启用了版本控制的存储桶。

---

## BSON（Binary JSON）格式重建（IceCTF 2016）

BSON 是 MongoDB 的二进制序列化格式。损坏的 BSON 文件在解析前需要修复头部，其中可能包含 base64 编码的文件片段。

```python
import bson

# BSON header: first 4 bytes = little-endian document size
# Fix corrupted header by setting correct size
with open('data.bson', 'rb') as f:
    data = bytearray(f.read())

# Fix size header if corrupted (e.g., missing first 3 bytes)
import struct
correct_size = len(data) + 3  # account for missing bytes
data = struct.pack('<I', correct_size)[1:] + data  # prepend missing bytes

# Parse BSON documents
docs = bson.decode_all(bytes(data))
for doc in docs:
    print(doc)

# Reconstruct file from BSON chunks (common pattern):
# Each document has: {index: N, data: "base64_chunk"}
import base64
chunks = sorted(docs, key=lambda d: d.get('index', d.get('i', 0)))
reconstructed = b''
for chunk in chunks:
    b64_data = chunk.get('data', chunk.get('d', ''))
    reconstructed += base64.b64decode(b64_data)

with open('reconstructed.png', 'wb') as f:
    f.write(reconstructed)
```

**关键洞察：** BSON 以 4 字节小端序大小字段开头。如果文件看似损坏，检查开头字节是否缺失或错误。使用 `bson.decode_all()`（来自 pymongo）解析，按索引对分块排序，并拼接 base64 解码后的数据以重建嵌入的文件。

---

## TrueCrypt / VeraCrypt 卷挂载（GreHack CTF 2016）

CTF 题目中的加密卷可能使用 TrueCrypt 或 VeraCrypt。通过 logo/品牌线索识别，然后用恢复出的 keyfile 或密码挂载。

```bash
# Identify TrueCrypt volumes:
# - No file signature/magic bytes (by design)
# - Exact size is multiple of 512 bytes
# - High entropy throughout the file
# - Context clues: TrueCrypt logo in related images

# Mount with password:
truecrypt -t -p "password123" volume.tc /mnt/tc
veracrypt -t -p "password123" volume.tc /mnt/vc

# Mount with keyfile (no password):
truecrypt -t -p "" -k keyfile.png volume.tc /mnt/tc
veracrypt -t -p "" -k keyfile.png volume.tc /mnt/vc

# Mount hidden volume (different password):
truecrypt -t -p "hidden_password" volume.tc /mnt/tc

# Common keyfile locations in CTFs:
# - Images extracted from other challenge steps
# - GPG-encrypted files with keys found in git repos
# - Files embedded in other forensic artifacts

# If TrueCrypt is not available (discontinued):
# Use VeraCrypt (backwards-compatible with TrueCrypt volumes)
# Add --truecrypt flag for old TC volumes:
veracrypt -t --truecrypt -p "password" volume.tc /mnt/vc
```

**关键洞察：** TrueCrypt 卷没有魔数字节或可识别的头部——它们看起来像随机数据。可通过上下文线索识别它们（相关图像中显示 TrueCrypt logo、文件大小恰好为 512 的倍数，或题目描述提到加密）。带 `--truecrypt` 标志的 VeraCrypt 可处理旧式 TC 卷。

---

## Volatility mftparser 基于偏移的已删除文件恢复（BSides Delhi 2018）

**模式：** 标准的 `dumpfiles` 或 `filescan` + `dumpfiles --physaddr` 对已删除文件会失败，因为其目录项已被标记为空闲。只要 MFT 记录尚未被复用，仍然保存该文件 `$DATA` 属性的记录就会留存。Volatility 2 的 `mftparser` 可以直接转储常驻的 `$DATA`，只要给出 MFT 记录的准确 `--offset`（该记录通过 `filescan` 找到）。

```bash
# 1. Locate the MFT record offset (Volatility 2 example; Vol3 uses windows.mftscan)
vol.py -f Challenge.raw --profile=Win7SP1x86 mftparser \
    | grep -A2 "target_filename"

# 2. Dump every attribute of the matching MFT entry, including $DATA
vol.py -f Challenge.raw --profile=Win7SP1x86 mftparser \
    --offset=0x7ca3c00 --dump-dir=./out/

ls ./out/
# file.data.$DATA contains the recovered content
```

**关键洞察：** NTFS 通过翻转 MFT 记录头中的一个比特（`0x16` 字节：`0x01 == in use`）将文件标记为“已删除”。在记录被重新分配之前，整个 `$DATA` 属性仍然完好，只是被延迟释放。对于常驻文件（约 700 字节以下——内联存储在 MFT 中），使用 `mftparser --offset=<record>`；对于更大的文件，使用 `dd`/`icat` 配合 cluster runs。放弃之前，始终还要在 `windows.mftscan` 输出中 grep 文件名：即使磁盘上的文件已删除，驻留内存的 MFT 片段仍然可以找到。

**参考：** BSides Delhi CTF 2018 — Never Too Late Mister，writeups 11963、11970

---

## 通过 ASCII-Art 签名检测 Brotli Blob（ASIS Finals 2018）

**模式：** Binwalk 和 `file` 会漏掉 Brotli 压缩数据，因为该格式没有固定魔数。使用 `brotli.decompress()` 解压候选 blob；Brotli 参考实现会嵌入自己的 ASCII-art logo `Brrroootttllliii` 作为完整性检查输出。如果解压后的字节包含该内容或其他 Brotli 特有的遥测字符串，则原始 blob 就是 Brotli。

```python
import brotli
try:
    out = brotli.decompress(blob)
    if b'rrrooottl' in out or b'Brotli' in out:
        print('Brotli-compressed')
except Exception: pass
```

**关键洞察：** 任何没有魔数字节的压缩器都可以通过尝试解压来识别。对于 Brotli、`zstd`、`snappy`、`lzma-alone`，依次尝试每个库，直到某一个成功且不抛出异常。

**参考：** ASIS CTF Finals 2018 — Green Cabbage，writeup 12419

---

## corkami/pocs MD5 PDF 碰撞生成（35C3 2018）

**模式：** 题目要求两个内容不同但 MD5 相同的有效 PDF。将 corkami/pocs 的 `pdf.py` 与 `enscript | ps2pdf` 结合，生成带有便于碰撞填充的 PDF 头，然后通过 `fastcoll`（或使用 `hashclash` 进行 chosen-prefix 碰撞）驱动碰撞。这之所以可行，是因为 PDF 格式容忍 `%PDF` trailer 区域中的垃圾数据，而 MD5 碰撞块可以覆盖该区域。

```bash
enscript -p out.ps content.txt
ps2pdf out.ps base.pdf
python pdf.py base.pdf target1.pdf target2.pdf
fastcoll -p base.pdf -o target1.pdf target2.pdf
md5sum target1.pdf target2.pdf    # identical
```

**关键洞察：** 使用合适的工具链，PDF 碰撞就是一条命令的流水线。更难的变体是 chosen-prefix MD5（可见内容不同），需要 `hashclash` 和 10-20 CPU 小时。检查 `pocs/collisions/` 以获取各文件格式的预制脚手架。

**参考：** 35C3 CTF 2018 — collider，writeup 12836

---

## 另请参阅

- [disk-advanced.md](disk-advanced.md) - 高级磁盘与内存技术（已删除分区恢复、ZFS 取证、GPT GUID 编码、VMDK 稀疏格式解析、内存转储字符串雕刻、勒索软件密钥恢复、WordPerfect 宏 XOR、minidump ISO 9660 恢复、APFS 快照恢复、RAID 5 XOR 恢复、Kyoto Cabinet 哈希数据库取证）
- [disk-recovery.md](disk-recovery.md) - 磁盘恢复与提取模式（LUKS 主密钥恢复、PRNG 时间戳种子暴力破解、VBA 宏二进制恢复、FemtoZip 解压、XFS 重建、tar 重复条目提取、嵌套俄罗斯套娃式文件系统提取、通过空字节交错反雕刻）
