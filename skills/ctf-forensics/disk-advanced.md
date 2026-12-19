# CTF 取证 - 高级磁盘与内存技术

## 目录
- [已删除分区恢复](#deleted-partition-recovery)
- [ZFS 取证（Nullcon 2026）](#zfs-forensics-nullcon-2026)
- [GPT 分区 GUID 数据编码（VuwCTF 2025）](#gpt-partition-guid-data-encoding-vuwctf-2025)
- [Windows Minidump 字符串雕刻（0xFun 2026）](#windows-minidump-string-carving-0xfun-2026)
- [VMDK 稀疏格式解析（0xFun 2026）](#vmdk-sparse-parsing-0xfun-2026)
- [内存转储字符串雕刻（Pragyan 2026）](#memory-dump-string-carving-pragyan-2026)
- [内存转储恶意软件提取 + XOR（VuwCTF 2025）](#memory-dump-malware-extraction--xor-vuwctf-2025)
- [Linux 勒索软件内存密钥恢复（MetaCTF 2026）](#linux-ransomware-memory-key-recovery-metactf-2026)
- [WordPerfect 宏 XOR 提取（srdnlenCTF 2026）](#wordperfect-macro-xor-extraction-srdnlenctf-2026)
- [Minidump ISO 9660 恢复 + XOR 密钥（srdnlenCTF 2026）](#minidump-iso-9660-recovery--xor-key-srdnlenctf-2026)
- [APFS 快照历史文件恢复（srdnlenCTF 2026）](#apfs-snapshot-historical-file-recovery-srdnlenctf-2026)
- [通过 XOR 恢复 RAID 5 磁盘（Crypto-Cat）](#raid-5-disk-recovery-via-xor-crypto-cat)
- [HFS+ 资源分支隐藏二进制恢复（CONFidence CTF 2017）](#hfs-resource-fork-hidden-binary-recovery-confidence-ctf-2017)
- [通过增量键插入进行 Kyoto Cabinet 哈希数据库取证（ASIS CTF 2018）](#kyoto-cabinet-hash-database-forensics-via-incremental-key-insertion-asis-ctf-2018)
- [根据 Diff 表重建 SQLite 编辑历史（Google CTF 2017）](#sqlite-edit-history-reconstruction-from-diff-table-google-ctf-2017)
- [另请参阅](#see-also)

---

## 已删除分区恢复

**模式（Till Delete Do Us Part）：** 带有已删除分区表的 USB 镜像。

**恢复流程：**
```bash
# Check for partitions
fdisk -l image.img              # Shows no partitions

# Recover partition table
testdisk image.img              # Interactive recovery

# Or use kpartx to map partitions
kpartx -av image.img            # Maps as /dev/mapper/loop0p1

# Mount recovered partition
mount /dev/mapper/loop0p1 /mnt/evidence

# Check for hidden directories
ls -la /mnt/evidence            # Look for .dotfolders
find /mnt/evidence -name ".*"   # Find hidden files
```

**Flag 隐藏方式：** 将路径组成部分作为 flag 字符（例如 `/.Meta/CTF/{f/l/a/g}`）

---

## ZFS 取证（Nullcon 2026）

**模式：** 损坏的 ZFS 存储池镜像，包含加密数据集。

**恢复流程：**
1. **标签重建：** 4 个 ZFS 标签可能全部被清零。使用 `strings` + 偏移搜索在镜像其他位置寻找打包的 nvlist 数据。
2. **MOS 对象修复：** 将已知良好的 nvlist 字节复制到块位置，重新计算 Fletcher4 校验和：
```python
def fletcher4(data):
    a = b = c = d = 0
    for i in range(0, len(data), 4):
        a = (a + int.from_bytes(data[i:i+4], 'little')) & 0xffffffff
        b = (b + a) & 0xffffffff
        c = (c + b) & 0xffffffff
        d = (d + c) & 0xffffffff
    return (d << 96) | (c << 64) | (b << 32) | a
```
3. **加密破解：** 从 ZAP 对象中提取 PBKDF2 参数（迭代次数、salt）。使用 PyOpenCL 对 PBKDF2-HMAC-SHA1 进行 GPU 加速，在 CPU 上验证 AES-256-GCM 解包。
4. **口令字典：** rockyou.txt 或类似字典。GPU 速率：约 24k 密码/秒。

---

## GPT 分区 GUID 数据编码（VuwCTF 2025）

**模式（Undercut）：** “仅限 LLM” + “undercut” → 不是 AI 的 GPT，而是 GUID 分区表（GUID Partition Table）。

**关键洞察：** GPT 分区 GUID 是 16 个任意字节——可以编码任何内容。留意 GUID 中的文件魔数头。

```bash
# Parse GPT partition table
gdisk -l image.img
# Or with Python:
python3 -c "
import struct
data = open('image.img','rb').read()
# GPT header at LBA 1 (offset 512)
# Partition entries start at LBA 2 (offset 1024)
# Each entry is 128 bytes, GUID at offset 16 (16 bytes)
for i in range(128):
    entry = data[1024 + i*128 : 1024 + (i+1)*128]
    guid = entry[16:32]
    if guid != b'\x00'*16:
        print(f'Partition {i}: {guid.hex()}')
"
```

**第一个 GUID 以 `BZh11AY&SY` 开头**（bzip2 魔数）→ 拼接各 GUID，按 bzip2 解压，然后解码 ASCII85。

---

## Windows Minidump 字符串雕刻（0xFun 2026）

**模式（kd）：** Go 二进制崩溃转储。位于 .data 段中作为明文字符串常量的 flag 会保留在 minidump 内存中。

```bash
strings -a minidump.dmp | grep -i "flag\|ctf\|0xFUN"
```

**经验：** Minidump 包含完整的内存区域。字符串常量、密钥和秘密都会留存。`strings -a` + `grep` 是快速路径。

---

## VMDK 稀疏格式解析（0xFun 2026）

**模式（VMware）：** 拆分式稀疏 VMDK 需要遍历 grain 目录 + grain 表。

**关键步骤：**
1. 解析 VMDK 稀疏头（grain 大小、GD 偏移、GT 覆盖范围）
2. 依次追踪 grain 目录 → grain 表 → 数据 grain
3. 跨拆分文件计算磁盘绝对偏移
4. 挂载提取出的文件系统（ext4、NTFS）

**经验：** 不要假设 VM 镜像可以直接挂载。应手动解析 VMDK 稀疏格式。

---

## 内存转储字符串雕刻（Pragyan 2026）

**模式（c47chm31fy0uc4n）：** Linux 内存转储，flag 位于环境变量或进程数据中。

```bash
strings -a -n 6 memdump.bin | grep -E "SYNC|FLAG|SSH_CLIENT|SESSION_KEY"
# SSH artifacts reveal source IP and ephemeral port
# Environment variables may contain keys/tokens
```

---

## 内存转储恶意软件提取 + XOR（VuwCTF 2025）

**模式（Jellycat）：** 从 Windows 内存转储中提取伪造的可执行文件。加密方式：先减去 0x32，再与循环密钥（大型多行字符串，例如 ASCII art）做 XOR。

**关键经验：** 始终从内存中提取并逆向实际的二进制文件，而不是信任 `strings` 的输出（字符串表可能是红鲱鱼）。XOR 密钥可以长达数百字节（ASCII art、lorem ipsum）。

```python
# Extract binary, find XOR key in data section
key = b"..."  # Large ASCII art string
cipher = open('extracted.bin', 'rb').read()
plaintext = bytes((b - 0x32) ^ key[i % len(key)] for i, b in enumerate(cipher))
```

---

## Linux 勒索软件内存密钥恢复（MetaCTF 2026）

**模式：** Linux 内存转储 + 加密的 `.veg` 文件 + `enc_key.bin`；勒索软件使用混合加密（文件用 AES，密钥用 RSA 包装）。由于符号/KASLR（Kernel Address Space Layout Randomization，内核地址空间布局随机化）不匹配，Volatility 可能无法枚举进程。

**快速流程：**
1. **分析前确认归档完整性。**
```bash
unzip -l encrypted_files.zip
# Compare listed files/sizes vs extracted tree; re-extract cleanly if mismatch
unzip -o encrypted_files.zip -d encrypted_full
```

2. **快速逆向勒索软件二进制以确定模式/布局。**
```bash
strings -a ransomware.elf | grep -E "enc_key|EVP_aes|PUBLIC KEY|.veg"
objdump -d ransomware.elf | less
```
- 典型发现：`AES-256-OFB`，IV 前置在每个 `.veg` 中，全局 32 字节 AES 密钥，RSA 公钥硬编码。

3. **先正常尝试 Volatility，若结果为空/不稳定则立即转向。**
```bash
vol -f memdump.raw linux.pslist
vol -f memdump.raw linux.proc.Maps
vol -f memdump.raw linux.vmayarascan
```
- 如果尽管 banner/符号正确，Linux 插件仍返回空/无效输出，则执行**原始内存候选扫描**。

4. **通过锚点候选扫描 + 魔数校验恢复 AES 密钥。**
- 使用内存中重复出现的锚点字符串（例如 `/home/.../enc_key.bin`、HOME 路径）。
- 在锚点附近推导候选偏移（页对齐窗口）。
- 通过解密多个 `.veg` 文件的首个块并检查魔数字节（`%PDF-`、`PK\x03\x04`、`\x89PNG\r\n\x1a\n`）来测试每个 32 字节候选。
- 保留满足多个独立签名的候选。

5. **解密完整数据集并验证输出完整性。**
```bash
# OFB: iv = first 16 bytes, ciphertext starts at +16
# Decrypt all *.veg recursively from a clean extraction directory
```
- 对照 zip 列表校验恢复出的文件数量。
- 注意重复的镜像目录树（例如 `snap/*/Downloads/...`）并在逻辑上去重。

6. **防范假 flag。**
- 对仅出现在元数据中的 flag 保持怀疑，直到被题目上下文佐证。
- 优先采用主要项目工件中的 token，并执行唯一性检查：
```bash
rg -n -a '[A-Za-z]+CTF\\{[^}]+\\}' recovered_full
pdftotext recovered_full/**/*.pdf - 2>/dev/null | rg '[A-Za-z]+CTF\\{'
```

**关键经验：**
- 不要信任不完整/过期的解压目录树；应干净地重新解压 zip。
- 在 OFB 勒索软件中，魔数校验是快速的密钥预言机。
- 元数据中看似合理的 `CTF{...}` 可能是诱饵；应通过全语料一致性确认。

---

## WordPerfect 宏 XOR 提取（srdnlenCTF 2026）

**模式（Trilogy of Death Vol I: Corel）：** Corel Linux 磁盘镜像，包含带有 XOR 加密字节数组的 WordPerfect 宏文件（fc.wcm）。

**关键洞察：** WordPerfect 宏文件（`.wcm`）可以包含带有嵌入加密数据的可执行宏。XOR 公式 `(bb + kb) - 2*(bb & kb)` 在数学上等价于按位 XOR。

**在字符集约束下暴力破解 4 字节 XOR 密钥：**
```python
import string

docbody = [206, 56, 8, 128, 209, 47, 2, 149, ...]  # encrypted bytes from macro
allowed = set(map(ord, string.ascii_lowercase + string.digits + "_{}"))

# Find valid key bytes independently for each position mod 4
cands = []
for j in range(4):
    good = []
    for k in range(256):
        if all((docbody[i] ^ k) in allowed for i in range(j, len(docbody), 4)):
            good.append(k)
    cands.append(good)

# Try all combinations (usually very few candidates per position)
for k0 in cands[0]:
    for k1 in cands[1]:
        for k2 in cands[2]:
            for k3 in cands[3]:
                key = [k0, k1, k2, k3]
                pt = ''.join(chr(c ^ key[i % 4]) for i, c in enumerate(docbody))
                if pt.startswith("srd") and pt.endswith("}"):
                    print(pt)
```

**经验：** 旧式文档格式（WordPerfect、Lotus 1-2-3）可以嵌入带有混淆数据的可执行宏。当你已知 flag 字符集时，通过独立过滤每个密钥字节来暴力破解短 XOR 密钥非常简单。

---

## Minidump ISO 9660 恢复 + XOR 密钥（srdnlenCTF 2026）

**模式（Trilogy of Death Vol II: The Legendary Armory）：** 易失内存（minidump）中有两件遗物必须进行 XOR；内存碎片中的 ISO 9660 目录项指向隐藏数据。

**技术：**
1. 在 minidump 中搜索 ISO 9660 目录项签名
2. 解析目录项以定位目标文件偏移与大小
3. 使用恢复出的 XOR 密钥（例如 8 字节循环密钥）解密文件
4. 将得到的数据按没有中央目录的 ZIP 解析（仅本地文件头）

**无中央目录时的 ZIP 本地文件头解析：**
```python
import struct, zlib

pos = 0
files = {}
while True:
    off = dec.find(b"PK\x03\x04", pos)
    if off < 0:
        break
    (ver, flag, method, _, _, crc, csize, usize, nlen, xlen) = struct.unpack_from(
        "<HHHHHIIIHH", dec, off + 4)
    name = dec[off + 30:off + 30 + nlen].decode()
    data_off = off + 30 + nlen + xlen
    comp = dec[data_off:data_off + csize]
    if method == 8:  # Deflate
        raw = zlib.decompress(comp, -15)
    else:
        raw = comp
    files[name] = raw
    pos = data_off + csize
```

**关键洞察：** 当 ZIP 中央目录缺失/损坏时，直接迭代本地文件头（`PK\x03\x04`）。每个本地文件头都包含足够的元数据（压缩方法、大小、文件名），可独立提取文件。

---

## APFS 快照历史文件恢复（srdnlenCTF 2026）

**模式（Trilogy of Death Vol III: The Poisoned Apple）：** APFS 宗卷维护历史快照；恢复某个密钥文件的早期状态可揭示投毒前的真实值。

**技术：**
1. 从 DMG 中提取 APFS 分区（按扇区偏移定位）
2. 在所有快照中搜索 APFS 卷超级块（魔数 `APSB`），并记录事务 ID（XID）
3. 使用 `icat`（支持 APFS 的 Sleuth Kit）读取不同快照 XID 中的特定 inode
4. 比较不同 XID 边界之间的文件内容，以确定投毒发生的时间
5. 使用投毒前的值进行解密

**跨快照查找 APFS 卷超级块：**
```python
import struct

with open("apfs_partition.img", "rb") as f:
    mm = f.read()

snaps = []
pos = 0
while True:
    idx = mm.find(b"APSB", pos)
    if idx < 0:
        break
    # XID is at offset -16 from magic (in block header)
    hdr_start = idx - 32
    xid = struct.unpack_from("<Q", mm, hdr_start + 16)[0]
    blk = hdr_start // 4096
    snaps.append((xid, blk))
    pos = idx + 1

# Read target inode across snapshots
import subprocess
for xid, blk in sorted(set(snaps)):
    try:
        out = subprocess.check_output(
            ["icat", "-f", "apfs", "-P", "apfs", "-B", str(blk),
             "apfs_partition.img", "449414"])  # target inode number
        print(f"XID {xid}: {out[:64]}...")
    except:
        pass
```

**使用恢复出的真实密钥解密：**
```python
import hashlib
from Cryptodome.Cipher import AES

# Pre-poisoning key value (found in earlier snapshot)
authentic_key_hex = "39f520679fd68654500f9cd44e8caed2bc897a3227dc297c4520336de2a59dd7"
key = hashlib.pbkdf2_hmac('sha256', bytes.fromhex(authentic_key_hex), salt, iterations)
cipher = AES.new(key, AES.MODE_CBC, iv)
plaintext = cipher.decrypt(encrypted_flag)
```

**关键洞察：** APFS（以及其他写时复制文件系统，如 ZFS/Btrfs）会在快照中保留历史文件状态。当题目涉及“被投毒”或“被篡改”的数据时，始终检查包含原始值的较旧快照。使用带不同块偏移的 `icat` 读取不同事务 ID 中的同一 inode。

---

## 通过 XOR 恢复 RAID 5 磁盘（Crypto-Cat）

**模式：** 一个 RAID 5 阵列有一块损坏/缺失的磁盘。提供了两块正常磁盘，必须使用 XOR 奇偶校验重建第三块。

**RAID 5 奇偶校验原理：** 数据以条带形式分布在 N 块磁盘上，并采用分布式奇偶校验。对于任意条带，`Disk1 XOR Disk2 XOR ... XOR DiskN = 0`。如果一块磁盘缺失，对剩余磁盘做 XOR 即可恢复它。

**恢复脚本：**
```python
# Recover missing disk2 from disk1 and disk3
with open('disk1.img', 'rb') as f:
    disk1 = f.read()
with open('disk3.img', 'rb') as f:
    disk3 = f.read()

# XOR byte-by-byte to recover the missing disk
disk2 = bytes(a ^ b for a, b in zip(disk1, disk3))

with open('disk2.img', 'wb') as f:
    f.write(disk2)
```

**恢复之后：**
```bash
# Reassemble the RAID array
mdadm --create /dev/md0 --level=5 --raid-devices=3 \
  disk1.img disk2.img disk3.img

# Or mount individual recovered disk if it contains a filesystem
mount -o loop,ro disk2.img /mnt/recovered
```

**关键洞察：** RAID 5 在每个条带的所有磁盘上使用 XOR 奇偶校验。XOR 是自逆的：如果 `A XOR B XOR C = 0`，则 `B = A XOR C`。对于 N 块磁盘的 RAID 5，将所有 N-1 块正常磁盘做 XOR 即可恢复缺失的那一块。

**检测：** 题目提供多个大小相同的磁盘镜像，并提到“array”、“redundancy”或“parity”。`file` 命令可能将它们识别为文件系统镜像或原始数据。

---

## HFS+ 资源分支隐藏二进制恢复（CONFidence CTF 2017）

HFS+ 文件可以拥有资源分支（Resource Fork），其中包含大多数工具不可见的隐藏数据。可使用 HFSExplorer 检查目录，并使用带 HFS 模板的 010 Editor 进行提取。

```bash
# 1. Mount or open the HFS+ image
# Standard tools miss Resource Forks:
binwalk image.dmg    # Won't find resource fork contents
strings image.dmg    # May show fragments

# 2. Use HFSExplorer to browse the catalog
# Look for files with non-zero Resource Fork size
# Suspicious: nodeID 1337 or similar CTF-typical IDs

# 3. Check .fseventsd logs for historical file operations
pip install FSEventsParser
python FSEventsParser.py -s image.dmg -o events.csv
# Reveals creation/deletion of files across the volume

# 4. Extract Resource Fork data with 010 Editor:
# - Load disk image with HFS+ template
# - Navigate to catalog -> target file -> resource fork extents
# - Note start block and length from extent records
# - If split across multiple extents, extract and concatenate:
dd if=image.dmg bs=4096 skip=$BLOCK1 count=$LEN1 of=part1.bin
dd if=image.dmg bs=4096 skip=$BLOCK2 count=$LEN2 of=part2.bin
cat part1.bin part2.bin > recovered_binary
```

**关键洞察：** HFS+ 资源分支是附加到文件上的第二数据流，大多数只检查数据分支（Data Fork）的取证工具都看不到它。`binwalk`、`foremost` 和 `strings` 都会漏掉它。HFSExplorer 在目录中显示两个分支；带 HFS 模板的 010 Editor 会显示 extent 记录以便手动提取。`.fseventsd` 日志可揭示隐藏文件曾被创建/删除。

**检测：** DMG 或 HFS+ 磁盘镜像，标准 carving 一无所获。`file` 识别为 "Apple HFS+" 或 "Apple Partition Map"。题目提到 "Mac"、"Apple" 或 "hidden data"。

---

## 通过增量键插入进行 Kyoto Cabinet 哈希数据库取证（ASIS CTF 2018）

**模式：** 未知二进制文件被识别为 Kyoto Cabinet（KC）哈希数据库。Flag 字符作为值存储，键被清零。由于该数据库使用固定大小的哈希表，可通过逐个插入顺序键并用二进制 diff 观察哪个哈希槽引用被覆盖，来恢复顺序。

```bash
# Identify format
file unknown.db  # may not recognize KC format
strings unknown.db | head  # look for "KCPH" magic

# Enumerate values
kchashmgr list tokyo.kch

# Recover key ordering via incremental insertion + binary diff
for i in $(seq -w 000 088); do
    cp tokyo.kch test.kch
    kchashmgr set test.kch "$i" "probe"
    diff <(xxd tokyo.kch) <(xxd test.kch) | head -5
    # Changed offset reveals which original entry maps to key $i
done
```

**完整恢复脚本（Python）：**
```python
import subprocess, shutil

original = 'tokyo.kch'
# Get all values from the database
values = subprocess.check_output(['kchashmgr', 'list', original]).decode().splitlines()

mapping = {}
for i in range(len(values)):
    key = f'{i:03d}'
    shutil.copy(original, 'test.kch')
    subprocess.run(['kchashmgr', 'set', 'test.kch', key, 'probe'], check=True)
    # Binary diff to find which slot changed
    orig_hex = subprocess.check_output(['xxd', original]).decode()
    test_hex = subprocess.check_output(['xxd', 'test.kch']).decode()
    for orig_line, test_line in zip(orig_hex.splitlines(), test_hex.splitlines()):
        if orig_line != test_line:
            mapping[i] = orig_line  # Record which entry was overwritten
            break

# Reconstruct flag from ordered values
flag = ''.join(values[i] for i in sorted(mapping.keys()))
print(flag)
```

**关键洞察：** 哈希数据库根据键哈希值决定条目存储位置。当键被清零/损坏时，存储顺序基于哈希，而非插入顺序。逐个插入探测键并对数据库做二进制 diff，找出每个探测键覆盖哪个槽，即可揭示原始的键到值映射。

---

## 根据 Diff 表重建 SQLite 编辑历史（Google CTF 2017）

将笔记/文档编辑历史存储为 diff 条目（operation、position、text、diffset）的 SQLite 数据库，可通过重放来重建任意时间点的内容。

```python
import sqlite3

db = sqlite3.connect('notes.db')
# Table structure: diffs(id, type, position, text, diffset)
# type: 'insert' or 'remove'
diffs = db.execute("SELECT type, position, text FROM diffs ORDER BY id").fetchall()

document = ""
for op_type, position, text in diffs:
    if op_type == 'insert':
        document = document[:position] + text + document[position:]
    elif op_type == 'remove':
        document = document[:position] + document[position + len(text):]
    # Check for flag at each step (may have been typed then deleted)
    if 'CTF{' in document or 'flag{' in document:
        print(f"Flag found: {document}")
```

**关键洞察：** 协作编辑工具存储增量 diff。依次重放所有操作可揭示编辑历史中任意时刻存在过的内容，包括后来被删除的秘密。应在每个中间状态检查 flag，而不仅仅是最终文档。

**检测：** SQLite 数据库中的表包含 `type`/`operation`、`position`、`text` 列。题目提到 "notes"、"editor"、"collaboration" 或 "history"。通过 `.schema` 或 `sqlite3 db.sqlite ".tables"` 检查 schema 可发现 diff 风格的表。

---

## 另请参阅

- [disk-and-memory.md](disk-and-memory.md) - 核心磁盘与内存取证（Volatility 3、磁盘镜像分析、VM/OVA/VMDK 取证、VMware 快照、GIMP 原始内存转储可视化检查、coredump 分析、Windows KAPE 分类取证、PowerShell 勒索软件、Android 取证、Docker 容器取证、云存储取证、BSON 重建、TrueCrypt/VeraCrypt 挂载）
- [disk-recovery.md](disk-recovery.md) - 磁盘恢复与提取模式（LUKS 主密钥恢复、PRNG 时间戳种子暴力破解、VBA 宏二进制恢复、FemtoZip 解压、XFS 重建、tar 重复条目提取、嵌套俄罗斯套娃式文件系统提取、通过空字节交错反雕刻）
