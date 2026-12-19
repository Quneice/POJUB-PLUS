# CTF Forensics - 磁盘恢复与数据提取模式

## 目录
- [从内存转储恢复 LUKS 主密钥 (Hack.lu 2015)](#luks-master-key-recovery-from-memory-dump-hacklu-2015)
- [基于 PRNG 时间戳种子的暴力破解加密密钥恢复 (CSAW 2015)](#prng-timestamp-seed-brute-force-for-encryption-key-recovery-csaw-2015)
- [VBA 宏编码二进制恢复 (Sharif CTF 2016)](#vba-macro-encoded-binary-recovery-sharif-ctf-2016)
- [FemtoZip 共享字典解压 (Sharif CTF 2016)](#femtozip-shared-dictionary-decompression-sharif-ctf-2016)
- [从损坏元数据重建 XFS 文件系统 (BSidesSF 2025)](#xfs-filesystem-reconstruction-from-corrupted-metadata-bsidessf-2025)
- [Tar 归档重复条目提取 (BSidesSF 2025)](#tar-archive-duplicate-entry-extraction-bsidessf-2025)
- [嵌套俄罗斯套娃文件系统提取 (BSidesSF 2025)](#nested-matryoshka-filesystem-extraction-bsidessf-2025)
- [通过空字节交错的抗 carving (BSidesSF 2024)](#anti-carving-via-null-byte-interleaving-bsidessf-2024)
- [BTRFS 子卷/快照恢复 (BSidesSF 2026)](#btrfs-subvolumesnapshot-recovery-bsidessf-2026)
- [FAT16 空闲空间数据恢复 (BSidesSF 2026)](#fat16-free-space-data-recovery-bsidessf-2026)
- [通过 Sleuth Kit 恢复 FAT16 删除文件 (MetaCTF Flash 2026)](#fat16-deleted-file-recovery-via-sleuth-kit-metactf-flash-2026)
- [通过 fsck 恢复 Ext2 孤立 inode (BSidesSF 2026)](#ext2-orphaned-inode-recovery-via-fsck-bsidessf-2026)
- [通过头字段修改修复损坏的 ZIP (PlaidCTF 2017)](#corrupted-zip-repair-via-header-field-manipulation-plaidctf-2017)
- [从 FAT 镜像恢复已删除的 .git 仓库 (Square CTF 2017)](#recovering-deleted-git-repository-from-fat-image-square-ctf-2017)
- [从 Git 提交历史恢复 DNSSEC 密钥 (Hack.lu 2017)](#dnssec-key-recovery-from-git-commit-history-hacklu-2017)
- [通过 CRC32 重建修复 XZ 流头 (Hackover 2018)](#xz-stream-header-repair-via-crc32-reconstruction-hackover-2018)
- [通过 bkcrack 进行 ZipCrypto 已知明文破解 (Codegate 2019)](#zipcrypto-known-plaintext-cracking-via-bkcrack-codegate-2019)
- [SQLite 序列类型字节取证 (RITSEC 2018)](#sqlite-serial-type-byte-forensics-ritsec-2018)
- [递归 Binwalk 链 PNG->PDF->DOCX->PNG->Base64 (TAMUctf 2019)](#recursive-binwalk-chain-png-pdf-docx-png-base64-tamuctf-2019)
- [使用 exrex 的正则密码嵌套 Zip 链 (UTCTF 2019)](#regex-password-nested-zip-chain-with-exrex-utctf-2019)
- [另请参阅](#see-also)

---

## 从内存转储恢复 LUKS 主密钥 (Hack.lu 2015)

使用 AES 密钥调度检测从 VM 内存转储中恢复 LUKS 加密密钥：

1. **提取内存：** 从 VM 快照中获取内存转储（.elf、.vmem、.raw）
2. **查找 AES 密钥：** 使用 `aeskeyfind` 检测内存中的 AES 密钥调度

```bash
aeskeyfind memory.elf
# Output: candidate AES-256 keys (64 hex chars each)
```

3. **将密钥写入文件：** 将十六进制密钥转换为二进制

```bash
echo "deadbeef..." | xxd -r -p > master.key
```

4. **使用主密钥添加新的 LUKS 口令：**

```bash
cryptsetup luksAddKey --master-key-file master.key /dev/mapper/volume
# Enter new passphrase when prompted
cryptsetup luksOpen /dev/mapper/volume decrypted
mount /dev/mapper/decrypted /mnt
```

**关键洞察：** AES 密钥调度具有独特的数学结构，无论它们出现在内存的何处，`aeskeyfind` 都能检测到。适用于 LUKS、dm-crypt、FileVault 和 BitLocker 卷。

配套工具：`rsakeyfind`（RSA 密钥）、`aesfix`（损坏密钥恢复）。

---

## 基于 PRNG 时间戳种子的暴力破解加密密钥恢复 (CSAW 2015)

当加密密钥由以时间戳为种子的 PRNG 生成时，暴力破解种子：

1. **识别种子来源：** 查找被用作 PRNG 种子的 `Time.now.to_i`、`time(NULL)`、`System.currentTimeMillis()`
2. **确定时间窗口：** 利用文件元数据（创建/修改时间戳）限定搜索范围
3. **暴力破解种子：** 尝试文件时间戳前后 +/-24 小时窗口内的每一秒

```python
import struct
from Crypto.Cipher import AES

# Ruby-compatible Random implementation (or use ctypes for C rand)
for seed in range(timestamp - 86400, timestamp + 86400):
    rng = RandomWithSeed(seed)
    key = bytes([rng.rand(256) for _ in range(32)])  # AES-256
    iv = bytes([rng.rand(256) for _ in range(16)])

    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = cipher.decrypt(ciphertext)

    # Validate: check for known file signatures
    if plaintext[:4] == b'\x89PNG' or plaintext[:2] == b'\xff\xd8':
        print(f"Found key with seed: {seed}")
        break
```

**关键洞察：** 将时间窗口扩展到明显的时间戳之外 -- 时钟偏差、时区差异和文件系统粒度可能使有效种子偏移数小时。

---

## VBA 宏编码二进制恢复 (Sharif CTF 2016)

Excel/Word 宏可能将二进制数据编码到单元格值中。提取并解码：

1. **提取宏：** 使用 `olevba` 或在 LibreOffice 中打开以检查 VBA 代码
2. **识别编码：** 查找类似 `Cells(i, j).Value` 的单元格迭代模式
3. **逆向编码公式：**

```python
# If macro encodes as: cell_value = byte_value * 3 + 78
# Reverse: byte_value = (cell_value - 78) // 3

import openpyxl
wb = openpyxl.load_workbook('challenge.xlsx')
ws = wb.active

binary_data = bytearray()
for row in ws.iter_rows():
    for cell in row:
        if cell.value is not None:
            binary_data.append((int(cell.value) - 78) // 3)

with open('recovered.elf', 'wb') as f:
    f.write(binary_data)
```

**关键洞察：** 使用 `file` 命令检查恢复出的文件 -- 常见输出为 ELF 二进制、PE 可执行文件或包含 flag 的图像。

---

## FemtoZip 共享字典解压 (Sharif CTF 2016)

FemtoZip 使用共享字典模型压缩相似文档语料库。当给定 `.model` 文件和压缩数据时：

```bash
# Install femtozip
git clone https://github.com/gtoubassi/femtozip
cd femtozip && make

# Decompress using provided model
./fzip --model fashion.model --decompress compressed_dir/ --output decompressed_dir/
```

解压后，在可能数以千计的文件中搜索：

```bash
# Filter by metadata fields
grep -r "category.*forensic" decompressed_dir/ | grep "year.*2016"
```

**关键洞察：** FemtoZip 在 CTF 中很罕见。可通过 `.model` 文件以及大量共享通用结构（JSON、XML 模板）的小型压缩文件来识别它。

---

## 从损坏元数据重建 XFS 文件系统 (BSidesSF 2025)

当 XFS 超级块或分配组元数据损坏但 inode 完好时：

1. **直接解析 inode：** XFS inode 包含带有 `[startoff, startblock, blockcount]` 元组的 extent 列表
2. **计算块偏移：** 将 startblock 乘以文件系统块大小（通常为 4K）
3. **提取文件数据：** 直接从原始磁盘镜像复制块

```bash
# Extract file from known inode extent
# startblock=104333, blockcount=256, block_size=4096
dd if=disk.img bs=4096 skip=104333 count=256 of=recovered.jpg

# Parse XFS inode structure (at known offset)
python3 -c "
import struct
with open('disk.img', 'rb') as f:
    f.seek(inode_offset)
    magic = f.read(2)  # 'IN' = 0x494e
    # Parse di_core (96 bytes): mode, uid, gid, nlink, size, etc.
    # Parse extent list: each extent = 16 bytes
    # startoff (54 bits) | startblock (52 bits) | blockcount (21 bits)
"
```

**关键洞察：** XFS 将 extent 映射内联存储在 inode 中（最多约 4 个 extent）。对于拥有更多 extent 的文件，需跟随 inode 中的 B+tree 根节点。如果可用，使用 `xfs_db`：`xfs_db -r disk.img` → `inode <num>` → `print`。

---

## Tar 归档重复条目提取 (BSidesSF 2025)

Tar 格式允许存在多个同名条目。标准提取会覆盖较早的条目，但可以针对特定出现位置进行提取：

```bash
# List all entries (shows duplicates)
tar -tvf archive.tar.xz | grep -c '^\.'

# Extract specific occurrence (1-indexed)
tar -Jxvf archive.tar.xz '.' --occurrence=2 -O > second_entry.bin

# Extract all occurrences via file carving
binwalk -e archive.tar
# Or iterate programmatically
python3 -c "
import tarfile
with tarfile.open('archive.tar.xz') as tf:
    for i, member in enumerate(tf.getmembers()):
        if member.name == '.':
            data = tf.extractfile(member).read()
            with open(f'entry_{i}.bin', 'wb') as f:
                f.write(data)
"
```

**关键洞察：** GNU tar 中的 `--occurrence=N` 标志选择具有匹配名称的第 N 个条目。如果不使用它，提取后只有最后一个条目会保留。挑战可能将 flag 隐藏在正常提取所跳过的中间条目中。

---

## 嵌套俄罗斯套娃文件系统提取 (BSidesSF 2025)

包含嵌套压缩文件系统层的磁盘镜像（可能深达 10-20+ 层）：

```bash
#!/bin/bash
# Automated layer extraction
IMG="disk.img"
for i in $(seq 1 20); do
    echo "=== Layer $i ==="
    file "$IMG"

    # Detect and decompress
    case "$(file -b "$IMG")" in
        *XZ*)     xz -d "$IMG"; IMG="${IMG%.xz}" ;;
        *gzip*)   gunzip "$IMG"; IMG="${IMG%.gz}" ;;
        *ext4*)
            mkdir -p "layer_$i"
            sudo mount -o ro,loop "$IMG" "layer_$i"
            IMG=$(find "layer_$i" -type f -name "*.img" -o -name "*.xz" | head -1)
            ;;
        *ISO*|*HFS*|*XFS*|*AmigaDOS*)
            mkdir -p "layer_$i"
            sudo mount -o ro,loop "$IMG" "layer_$i" 2>/dev/null || \
            sudo mount -t affs -o ro,loop "$IMG" "layer_$i" 2>/dev/null
            IMG=$(find "layer_$i" -type f | head -1)
            ;;
    esac
done
```

遇到的文件系统类型：ext4、XFS、HFS/HFS+、AFFS (AmigaDOS)、FAT。对于分区镜像，使用 `losetup` 并结合 `--offset`。最后一层通常包含带有 flag 的图像或文本文件。

**关键洞察：** 预先安装不常见的文件系统驱动（`hfsplus`、`affs`）。某些层在缺少分区表时需要手动计算扇区偏移。

---

## 通过空字节交错的抗 carving (BSidesSF 2024)

每隔一个位置插入空字节存储的文件可以击败基于魔数的文件 carving 工具（binwalk、foremost、scalpel）：

1. **识别抗 carving：** 文件 carving 找不到任何内容，但 `xfs_db` 或文件系统级工具显示文件存在且大小正确
2. **提取原始块：** 利用文件系统 extent 信息定位文件数据

```bash
# XFS: find file extents
xfs_db -r disk.img -c 'inode <inum>' -c 'print'
# Extract extent data
dd if=disk.img bs=4096 skip=<startblock> count=<blockcount> of=raw.bin
```

3. **移除交错的空字节：** 仅保留偶数位置（或奇数位置）的字节

```python
with open('raw.bin', 'rb') as f:
    data = f.read()
# Remove null bytes at odd positions
cleaned = bytes(data[i] for i in range(0, len(data), 2))
with open('recovered.png', 'wb') as f:
    f.write(cleaned)
```

```perl
# Perl one-liner equivalent
perl -0777 -pe 's/(.)./\1/gs' raw.bin > recovered.png
```

**关键洞察：** 当文件 carving 失败但文件系统元数据完好时，通过块级访问提取，并寻找字节级混淆模式。空字节交错会使文件大小翻倍 — 可以将实际大小与预期大小进行比较作为检测启发式方法。

---

---

## BTRFS 子卷/快照恢复 (BSidesSF 2026)

**模式（turn-back-the-clock）：** BTRFS 文件系统上已删除的文件可能保留在快照或备用子卷中。默认挂载只显示活动子卷，但备份快照包含历史文件状态。

**恢复流程：**
```bash
# 1. Set up loop device
sudo losetup /dev/loop0 challenge.img

# 2. List available subvolumes
sudo btrfs subvolume list /dev/loop0
# Output: ID 256 gen 7 top level 5 path @
#         ID 257 gen 5 top level 5 path @backup

# 3. Mount the default subvolume (may show deleted files as missing)
sudo mount /dev/loop0 /mnt/default
ls /mnt/default/  # Flag file missing

# 4. Mount the backup subvolume
sudo mount -o subvol=@backup /dev/loop0 /mnt/backup
ls /mnt/backup/   # Flag file present!
cat /mnt/backup/flag.txt

# 5. Alternative: mount by subvolume ID
sudo mount -o subvolid=257 /dev/loop0 /mnt/backup
```

**用于取证的关键 BTRFS 命令：**
```bash
# Show filesystem info
btrfs filesystem show /dev/loop0

# List all subvolumes (including snapshots)
btrfs subvolume list -a /mnt

# Show snapshot details
btrfs subvolume show /mnt/@backup

# Find deleted subvolumes (orphaned)
btrfs-find-root /dev/loop0
```

**BTRFS 快照类型：**
- **可写子卷：** `@`, `@home` — 标准 Ubuntu 布局
- **只读快照：** 由 `btrfs subvolume snapshot -r` 创建 — 不可变副本
- **备份子卷：** `@backup`, `@snap-YYYYMMDD` — 命名因工具而异（Timeshift、snapper）

**关键洞察：** BTRFS 是写时复制（copy-on-write）的。如果快照或备用子卷仍引用这些块，从活动子卷删除文件并不会擦除数据。始终使用 `btrfs subvolume list` 枚举所有子卷。`-o subvol=` 挂载选项是访问非默认子卷的关键。

**检测：** `file disk.img` 显示 "BTRFS Filesystem"。题目描述提到 "snapshots"、"time travel"、"turn back" 或 "recovery"。

**参考：** BSidesSF 2026 "turn-back-the-clock"

---

## FAT16 空闲空间数据恢复 (BSidesSF 2026)

**模式（freeflag）：** 数据隐藏在 FAT16 文件系统的空闲（未分配）簇中。挂载的文件系统显示没有可疑文件，但空闲簇中包含可恢复的数据。

```python
import struct

with open("disk.img", "rb") as f:
    # Read FAT16 boot sector
    f.seek(0)
    boot = f.read(512)
    bytes_per_sector = struct.unpack_from("<H", boot, 11)[0]
    sectors_per_cluster = boot[13]
    reserved_sectors = struct.unpack_from("<H", boot, 14)[0]
    num_fats = boot[16]
    sectors_per_fat = struct.unpack_from("<H", boot, 22)[0]
    root_entries = struct.unpack_from("<H", boot, 17)[0]

    cluster_size = bytes_per_sector * sectors_per_cluster
    fat_start = reserved_sectors * bytes_per_sector
    root_dir_start = fat_start + (num_fats * sectors_per_fat * bytes_per_sector)
    data_start = root_dir_start + (root_entries * 32)

    # Read FAT table
    f.seek(fat_start)
    fat = f.read(sectors_per_fat * bytes_per_sector)

    # Find free clusters (FAT entry == 0x0000)
    free_data = b""
    for cluster in range(2, len(fat) // 2):
        entry = struct.unpack_from("<H", fat, cluster * 2)[0]
        if entry == 0x0000:  # Free cluster
            offset = data_start + (cluster - 2) * cluster_size
            f.seek(offset)
            free_data += f.read(cluster_size)

    # Search for flag in free space
    if b"CTF{" in free_data:
        idx = free_data.index(b"CTF{")
        print(free_data[idx:idx+100])
```

**关键洞察：** FAT16/FAT32 将已删除文件的簇标记为 "free"（entry = 0x0000），但不会将数据清零。枚举空闲簇并读取其内容可恢复已删除或隐藏的数据。诸如 `foremost`、`scalpel` 的工具或手动解析 FAT 可提取这些数据。检查卷标以获取线索（例如 "FREESPACE"）。

**何时识别：** 题目提供文件系统镜像。挂载后看不到任何有用内容，但 `file` 将其识别为 FAT16/FAT32。卷标或题目描述暗示 "free space"、"deleted" 或 "hidden in plain sight"。

**参考：** BSidesSF 2026 "freeflag"

---

## 通过 Sleuth Kit 恢复 FAT16 删除文件 (MetaCTF Flash 2026)

**模式（rm -rf flag.png）：** 一个文件已从 FAT16 文件系统镜像中删除。文件的数据和簇链仍然完好，但目录项的第一个字节被替换为 `0xE5`（FAT 删除标记）。Sleuth Kit 的 `fls` 和 `icat` 可按 inode 恢复该文件。

```bash
# Step 1: Identify the filesystem
file flash.img
# flash.img: DOS/MBR boot sector, code offset 0x3e+2, ... FAT (16 bit) ...

# Step 2: List all files including deleted ones (-d = deleted only, -r = recursive)
fls -r -d flash.img
# r/r * 4:    _lag.png    (first char replaced by FAT deletion marker)

# Step 3: Recover the deleted file by its inode number
icat flash.img 4 > recovered_flag.png

# Step 4: Verify recovery
file recovered_flag.png
# recovered_flag.png: PNG image data, 800 x 600, 8-bit/color RGBA
```

**关键洞察：** FAT16/FAT32 删除操作仅将目录项的第一个字节标记为 `0xE5`，并在 FAT 表中将簇标记为空闲，但实际文件数据会保留在磁盘上直到被覆盖。文件名看起来被打乱（例如 `flag.png` 变成 `_lag.png`），但 `fls -d` 会列出已删除的条目，`icat` 则通过跟随原始簇链提取完整文件。这比空闲空间 carving 更有针对性，因为它保留了原始文件边界。

**何时识别：** 题目提供包含已删除文件的 FAT 文件系统镜像。题目名称或描述暗示删除（`rm`、`deleted`、`removed`）。挂载显示文件缺失，但 `fls` 会揭示已删除的目录项。

**替代方法：**
- `foremost` / `scalpel` 用于不依赖文件系统感知的 carving
- `fatcat` 用于底层 FAT 操作
- 手动十六进制编辑：在目录簇中搜索 `0xE5` 条目

**参考：** MetaCTF Flash CTF 2026 "rm -rf flag.png"

---

## 通过 fsck 恢复 Ext2 孤立 inode (BSidesSF 2026)

**模式（orphan）：** 一个文件已从 ext2 文件系统中删除，留下孤立的 inode。该文件不会出现在任何目录列表中，但 `fsck` 检测到未附加的 inode，并可将其重新连接到 `/lost+found`。

```bash
# Mount the image — no flag visible
sudo mount -o loop disk.img /mnt
ls /mnt  # Nothing useful

# Run fsck to detect orphaned inodes
sudo umount /mnt
e2fsck -y disk.img
# Output: "Unattached inode 13"
# Output: "Connect to /lost+found? yes"

# Re-mount and check lost+found
sudo mount -o loop disk.img /mnt
ls /mnt/lost+found/
# Found: #13
file /mnt/lost+found/\#13  # Identify file type (e.g., PNG)
cp /mnt/lost+found/\#13 recovered_flag.png
```

**关键洞察：** Ext2/ext3/ext4 删除操作会移除目录项，但 inode 和数据块可能一直保留直到被覆盖。`e2fsck`（带 `-y` 用于自动修复）检测这些孤立的 inode，并以数字名称将它们重新连接到 `/lost+found`。特别是对于 ext2（无日志），恢复更可靠，因为删除时块不会被清零。

**何时识别：** 题目提供 ext2/ext3/ext4 文件系统镜像。正常挂载看不到任何内容。题目暗示 "deleted"、"orphan"、"lost" 或 "recovery"。始终对取证文件系统镜像运行 `fsck`。

**替代工具：**
- `debugfs` — 交互式 ext2 探索：`debugfs disk.img` 然后 `lsdel` 列出已删除的 inode
- `extundelete` — 自动化的 ext3/ext4 恢复
- `icat` (Sleuth Kit) — 按 inode 编号提取文件：`icat disk.img 13 > recovered`

**参考：** BSidesSF 2026 "orphan"

---

## 通过头字段修改修复损坏的 ZIP (PlaidCTF 2017)

文件名长度字段损坏的 ZIP 归档可通过同时十六进制编辑本地文件头（Local File Header）和中央目录项（Central Directory Entry）来修复。

```python
# ZIP Local File Header format (at offset 0x04 from PK\x03\x04):
# Offset 26: filename length (2 bytes, little-endian)
# ZIP Central Directory Entry (at PK\x01\x02):
# Offset 28: filename length (2 bytes, little-endian)

# Fix: set both filename lengths to actual filename size
import struct
with open('broken.zip', 'rb') as f:
    data = bytearray(f.read())

# Find and fix Local File Header filename length
lfh = data.index(b'PK\x03\x04')
struct.pack_into('<H', data, lfh + 26, 8)  # set to 8 bytes

# Find and fix Central Directory filename length
cde = data.index(b'PK\x01\x02')
struct.pack_into('<H', data, cde + 28, 8)  # must match

# Write fixed bytes as filename
data[lfh+30:lfh+38] = b'flag.txt'

with open('fixed.zip', 'wb') as f:
    f.write(data)

# Alternative: brute-force deflate at candidate offsets
import zlib
with open('broken.zip', 'rb') as f:
    raw = f.read()
for offset in range(0x1E, 0x100):
    try:
        result = zlib.decompress(raw[offset:], -15)
        print(f"Offset {offset:#x}: {result}")
        break
    except zlib.error:
        continue
```

**关键洞察：** ZIP 文件名长度字段同时出现在本地文件头（偏移 26）和中央目录（偏移 28）中。两者必须匹配并反映实际文件名。当这些值被损坏为荒谬的数值（例如 9001）时，归档看起来是空的。作为后备方案，可在候选数据偏移处暴力尝试原始 deflate 解压缩。

**检测：** `unzip -l` 报告为空的 ZIP 文件，或产生关于无效文件名长度的错误。`hexdump` 显示有效的 `PK\x03\x04` 和 `PK\x01\x02` 签名，但长度字段中的值不合理。

---

## 从 FAT 镜像恢复已删除的 .git 仓库 (Square CTF 2017)

一个包含已删除 `.git` 目录的 FAT 文件系统镜像。使用 TSK `fls -r` 列出所有文件，包括已删除的文件（以 `*` 标记）。使用 `icat` 提取已删除的 inode。根据提取的文件重建 git 对象目录结构，然后使用 `git fsck` 和 `git log` 恢复提交历史和 flag。

```bash
# Step 1: List all files including deleted ones (* prefix = deleted)
fls -r disk.img | grep '\*'
# Example output:
# r/r * 5:   .git/HEAD
# r/r * 6:   .git/config
# r/r * 7:   .git/objects/ab/cdef1234...

# Step 2: Extract deleted files by inode number
icat disk.img 5 > HEAD
icat disk.img 6 > config
# Repeat for all git object inodes

# Step 3: Rebuild .git directory structure
mkdir -p recovered/.git/objects/ab/
# Place each extracted object at its correct path

# Step 4: Recover commit history
cd recovered
git fsck --full        # Check object integrity, find dangling commits
git log --all          # Show all commits including unreferenced ones
git show <commit_hash> # Inspect specific commit for flag
```

**关键洞察：** FAT 通过将目录项的第一个字节改为 `0xE5` 来标记已删除文件，但在簇被重用之前其数据保持完好。TSK 的 `fls`/`icat` 按 inode 提取已删除文件，使删除在取证上可逆。Git 对象是内容寻址的 — 一旦提取出来，即使没有有效的 HEAD 引用，`git fsck` 也能找到所有可达的提交。

---

## 从 Git 提交历史恢复 DNSSEC 密钥 (Hack.lu 2017)

提交到 git 仓库并随后被删除的 DNSSEC 私有签名密钥会永久保留在提交历史中。恢复这些密钥以搭建本地 BIND 实例并伪造 DNSSEC 签名的 DNS 响应。

```bash
# Step 1: Find commits that deleted key files
git log --all --diff-filter=D -- '*.private' '*.key' 'Kexample.*.+*.+*.key'

# Step 2: Recover the deleted key files from the commit before deletion
git show <commit_hash>^:<path/to/Kzone.+005+12345.private> > recovered.private
git show <commit_hash>^:<path/to/Kzone.+005+12345.key> > recovered.key

# Alternative: search all commits for key material
git log --all -p -- '*.private' | grep -A 20 'Private-key-format'

# Step 3: Verify key contents
cat recovered.private
# Private-key-format: v1.3
# Algorithm: 5 (RSASHA1)
# ...

# Step 4: Use recovered keys to forge DNSSEC-signed responses
# Configure BIND with the recovered signing keys and sign the zone
dnssec-signzone -K /path/to/keys -o example.com zone.db
```

**关键洞察：** git 历史中的敏感加密密钥材料可被永久恢复 — `git log --diff-filter=D` 找到所有删除文件的提交，`git show <commit>^:<path>` 可检索删除前的文件状态。DNSSEC 私钥可用于伪造该区域任何 DNS 记录，从而实现 DNS 缓存投毒或将流量重定向到攻击者控制的服务器。

---

## 通过 CRC32 重建修复 XZ 流头 (Hackover 2018)

**模式：** 该文件具有有效的 XZ 流尾部，但流头已被覆盖（通常覆盖为 `PK\x03\x04`，使其看起来像 ZIP）。根据格式规范重建 12 字节的 XZ 头：魔数 `FD 37 7A 58 5A 00`、两字节流标志，以及这两字节标志的 4 字节小端 CRC32。将重建的头前置到文件其余部分，`xz -d` 即可干净解压。

```bash
# 1. Confirm the footer — XZ stream footer magic is "YZ" at the end.
xxd broken.xz | tail -1
# 00002ff0: 00 00 01 59 5A  ...YZ

# 2. Read stream_flags from the footer (byte at offset -6 from EOF)
STREAM_FLAGS=$(xxd -p -s -6 -l 2 broken.xz)
# e.g. 00 04  → CHECK_CRC64

# 3. Compute CRC32 of the 2 flag bytes (little-endian output)
CRC=$(python3 -c "import binascii; print(binascii.crc32(bytes.fromhex('$STREAM_FLAGS')).to_bytes(4,'little').hex())")

# 4. Rebuild the header and replace the first 12 bytes
printf '\xFD7zXZ\x00' > newhdr.bin
printf '%s' "$STREAM_FLAGS" | xxd -r -p >> newhdr.bin
printf '%s' "$CRC"          | xxd -r -p >> newhdr.bin
dd if=newhdr.bin of=broken.xz bs=1 count=12 conv=notrunc

# 5. Decompress
xz -d broken.xz
```

**关键洞察：** XZ 流由固定的 12 字节头和 12 字节尾定义，两者都包含相同的 `stream_flags` 字节 — 当头损坏时，可以从仍然完好的尾部复制标志并在本地重新计算头部 CRC32。同样的头重建技巧适用于任何校验输入小到足以暴力破解或可从尾部推导的格式：GZIP（末尾 `isize`/`crc32`）、ZIP（本地文件头之前的中央目录）以及 zstd（带 skip-frames 的帧头）。当题目给出的数据块其魔数属于错误格式时，在尝试抢救头部之前，先检查**最后几个字节**以寻找真实的尾部签名。

**参考：** Hackover CTF 2018 — UnbreakMyStart，writeup 11508

---

## 通过 bkcrack 进行 ZipCrypto 已知明文破解 (Codegate 2019)

**模式：** 当你拥有加密文件至少 12 字节的已知明文时，ZipCrypto（传统的 PKZIP 流密码，而非 AES-256）可被已知明文攻击攻破。`pkcrack` 是经典工具，但在现代归档上经常失败；`bkcrack` (https://github.com/kimci86/bkcrack) 可处理部分头的边缘情况。

```bash
# Extract any unencrypted neighbour and its encrypted version
unzip secret.zip unencrypted_known.txt
bkcrack -C secret.zip -c target.txt -p unencrypted_known.txt -P known.zip
# Decrypt the whole archive with the recovered internal state
bkcrack -C secret.zip -k <k0> <k1> <k2> -d target_decrypted.bin
```

**关键洞察：** ZIP 头通常包含众所周知的常量（PNG/JPEG 魔数、空的 `README.txt`、`.gitignore`）。任何同时附带未加密参考文件的加密 ZIP — 或者你可以猜出 12+ 字节头部的情况 — 会立即被 `bkcrack` 攻破。当 `pkcrack` 报错时，换用它。

**参考：** Codegate CTF 2019 — Rich Project，writeup 12907

---

## SQLite 序列类型字节取证 (RITSEC 2018)

**模式：** 两个几乎相同的 SQLite 文件仅在特定字节上不同。SQLite 记录使用 "serial type" varint 编码每一列，该 varint 既描述类型又携带长度（类型 ≥13 表示字符串，长度为 `(type - 13) / 2`）。遍历记录，定位两个版本之间发生变化的序列类型字节，并读取相邻的文本负载以恢复隐藏字符。

```python
def extract_hidden(path):
    with open(path, 'rb') as f: db = f.read()
    offsets = [0x892, 0xBA5, 0xE13]   # diff the two files first
    return bytes(db[off] for off in offsets)
```

**关键洞察：** SQLite 的 varint 序列类型方案将元数据*内联*存储于负载中，因此能翻转一个 varint 的攻击者可以改变后续 N 字节的解释。逐字节比较两个版本，按记录聚类差异，并解码每个 varint 以定位隐藏的文本字段。

**参考：** RITSEC CTF 2018 — Lite Forensics，writeup 12223

---

## 递归 Binwalk 链 PNG->PDF->DOCX->PNG->Base64 (TAMUctf 2019)

**模式：** 一个载体文件隐藏了一条嵌入式文档链 — 附加了 PDF 的 PNG，PDF 内嵌 DOCX（即 ZIP），DOCX 内嵌另一个 PNG，而该 PNG 在 IEND/EOF 之后附加了 Base64。每一层都更改容器格式以逃避简单的字符串搜索。

```bash
# Layer 1-2: carve everything out of the outer PNG (pulls PDF, ZIP streams, etc.)
binwalk --dd=".*" art.png
cd _art.png.extracted
file *                      # identify the Microsoft Word 2007+ blob

# Layer 3: DOCX is a ZIP archive
unzip 34591D -d docx/        # hex offset from binwalk becomes the filename
ls docx/word/media/          # image1.png is the next-layer carrier

# Layer 4: recurse binwalk into the inner PNG to pull an embedded PDF
binwalk --dd=".*" docx/word/media/image1.png

# Layer 5: check for data appended after %%EOF of the inner PDF
strings _image1.png.extracted/*.pdf | tail -n 10
# -> ZmxhZ3tQMGxZdEByX0QwX3kwdV9HM3RfSXRfTjB3P30K
echo 'ZmxhZ3tQMGxZdEByX0QwX3kwdV9HM3RfSXRfTjB3P30K' | base64 -d
```

**关键洞察：** 当对外层文件运行 `grep flag` 失败时，假设每个提取出的文件本身也是载体。DOCX/XLSX/PPTX/APK/JAR 都是 ZIP，因此 `unzip` 可直接使用。PDF 通常将数据携带在最终的 `%%EOF`*之后*，因此总是用 `strings | tail` 或越过尾部进行查找。`binwalk --dd=".*"` 会将每个签名命中写入磁盘，让你以最少的输入递归处理。

**参考：** TAMUctf 2019 — I Heard You Like Files，writeups 13412 和 13587

---

## 使用 exrex 的正则密码嵌套 Zip 链 (UTCTF 2019)

**模式：** 外层 zip 包含 `hint.txt`（正则）和 `archive.zip`；该正则枚举了内层 zip 的密码集合。每解压一个 zip 就会产生下一个正则提示。链条很深（1000+ 层），因此必须脚本化。`exrex.generate(regex)` 会生成所有匹配正则的字符串，非常适合受限的密码空间。

```python
import exrex, zipfile, os

hint = r'^  7  y  RU[A-Z]KKx2 R4\d[a-z]B  N$'
archive = 'RegularZips.zip'

for i in range(10000):
    candidates = list(exrex.generate(hint))
    out_dir = f'layer{i}'
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(archive) as zf:
        for pw in candidates:
            try:
                zf.extractall(out_dir, pwd=pw.encode())
                print(f'[{i}] pw={pw}')
                break
            except Exception:
                continue
        else:
            raise RuntimeError(f'no password matched regex at layer {i}')
    with open(os.path.join(out_dir, 'hint.txt')) as f:
        hint = f.read().strip()
    archive = os.path.join(out_dir, 'archive.zip')
    if not os.path.exists(archive):
        print('FLAG IN', out_dir)
        break
```

**关键洞察：** 当 zip 的密码由正则描述时，不要暴力尝试 ASCII — 使用 `exrex` 仅枚举匹配的字符串（每层通常只有少量候选）。自动化"提取—读取提示—重复"循环；由于每层搜索空间极小，1000 层可在几秒内完成。

**参考：** UTCTF 2019 — Regular Zips，writeups 13951 和 13861

---

## 另请参阅

- [disk-and-memory.md](disk-and-memory.md) - 核心磁盘/内存取证（Volatility、磁盘镜像分析、VM/OVA/VMDK、VMware 快照、coredumps、KAPE triage、PowerShell 勒索软件、Android/Docker/云取证、BSON 重建、TrueCrypt/VeraCrypt 挂载）
- [disk-advanced.md](disk-advanced.md) - 高级磁盘与内存技术（删除分区、ZFS 取证、GPT GUID 编码、VMDK 稀疏解析、内存转储字符串 carving、勒索软件密钥恢复、WordPerfect 宏 XOR、minidump ISO 9660 恢复、APFS 快照、RAID 5 XOR 恢复）
