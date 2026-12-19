# CTF 取证 - 3D 打印 / CAD 文件取证

## 目录
- [PrusaSlicer 二进制 G-code（.g / .bgcode）](#prusaslicer-binary-g-code-g--bgcode)
- [QOIF（Quite OK 图像格式）](#qoif-quite-ok-image-format)
- [G-code 分析技巧](#g-code-analysis-tips)
- [G-code 侧视图可视化（0xFun 2026）](#g-code-side-view-visualization-0xfun-2026)
- [不常见的文件 Magic Bytes](#uncommon-file-magic-bytes)

---

## PrusaSlicer 二进制 G-code（.g / .bgcode）

**文件魔数：** `GCDE`（4 字节）

`.g` 扩展名是 PrusaSlicer 的二进制 G-code 格式（bgcode）。它以基于块的结构存储 G-code，并支持压缩。

**文件结构：**
```text
Header: "GCDE"(4) + version(4) + checksum_type(2)
Blocks: [type(2) + compression(2) + uncompressed_size(4)
         + compressed_size(4) if compressed
         + type-specific fields
         + data + CRC32(4)]
```

**块类型：**
- 0 = FileMetadata（包含 encoding 字段，2 字节）
- 1 = GCode（包含 encoding 字段，2 字节）
- 2 = SlicerMetadata（包含 encoding 字段，2 字节）
- 3 = PrinterMetadata（包含 encoding 字段，2 字节）
- 4 = PrintMetadata（包含 encoding 字段，2 字节）
- 5 = Thumbnail（包含 format(2) + width(2) + height(2)）

**压缩类型：** 0=None, 1=Deflate, 2=Heatshrink(11,4), 3=Heatshrink(12,4)

**缩略图格式：** 0=PNG, 1=JPEG, 2=QOI（Quite OK Image）

**解析并提取 G-code：**
```python
import struct, zlib
import heatshrink2  # pip install heatshrink2

with open('file.g', 'rb') as f:
    data = f.read()

pos = 10  # After header
while pos < len(data) - 8:
    block_type = struct.unpack('<H', data[pos:pos+2])[0]
    compression = struct.unpack('<H', data[pos+2:pos+4])[0]
    uncompressed_size = struct.unpack('<I', data[pos+4:pos+8])[0]
    pos += 8
    if compression != 0:
        compressed_size = struct.unpack('<I', data[pos:pos+4])[0]
        pos += 4
    else:
        compressed_size = uncompressed_size
    # Type-specific extra header fields
    if block_type in [0,1,2,3,4]:
        pos += 2  # encoding field
    elif block_type == 5:
        pos += 6  # format + width + height
    block_data = data[pos:pos+compressed_size]
    pos += compressed_size + 4  # data + CRC32

    if block_type == 1:  # GCode block
        if compression == 3:  # Heatshrink 12/4
            gcode = heatshrink2.decompress(block_data, window_sz2=12, lookahead_sz2=4)
        elif compression == 1:  # Deflate (zlib)
            gcode = zlib.decompress(block_data)
        # Search gcode for hidden comments/flags
```

**常见隐藏位置：**
- 特定层高处的 G-code 注释（`;=== FLAG_CHAR ... ===`）
- 自定义 G-code 段（`;TYPE:Custom`）
- 元数据字段（对象名称、耗材信息）
- 缩略图图像（提取并查看 QOIF/PNG）

## QOIF（Quite OK 图像格式）

**魔数：** `qoif`（4 字节）+ width(4 BE) + height(4 BE) + channels(1) + colorspace(1)

用于 PrusaSlicer 缩略图的轻量级图像格式。可用 Python struct 解码，或使用 `qoi` 库。

## G-code 分析技巧

```bash
# Search for flag patterns in decompressed gcode
grep -i "flag\|meta\|ctf\|secret" output.gcode

# Look for custom comments at layer changes
grep ";.*FLAG\|;.*LAYER_CHANGE" output.gcode

# Extract XY coordinates for visual patterns
grep "^G1" output.gcode | awk '{print $2, $3}' > coords.txt
```

## G-code 侧视图可视化（0xFun 2026）

**模式（PrintedParts）：** 绘制 X 对 Z 的图（侧视图）并做 Y 过滤。特定 Y 范围内的挤出线段会构成可读文本。

```bash
# Extract XY coordinates from G-code
grep "^G1" output.gcode | awk '{print $2, $3}' > coords.txt
# Plot with matplotlib for visual patterns
```

**经验：** G-code 只是坐标列表。侧向投影（XZ 或 YZ）会显露浮雕/雕刻文字。

---

## 不常见的文件 Magic Bytes

| 魔数 | 格式 | 扩展名 | 备注 |
|-------|--------|-----------|-------|
| `GCDE` | PrusaSlicer 二进制 G-code | `.g`, `.bgcode` | 3D 打印，heatshrink 压缩 |
| `qoif` | Quite OK 图像格式 | `.qoi` | 轻量级图像格式，经常被嵌入 |
| `OggS` | Ogg 容器 | `.ogg` | 音频/视频 |
| `RIFF` | RIFF 容器 | `.wav`,`.avi` | 检查子格式 |
| `%PDF` | PDF | `.pdf` | 检查元数据与嵌入对象 |
