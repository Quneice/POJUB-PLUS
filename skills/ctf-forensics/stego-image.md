# CTF 取证 - 图像隐写术

适用于在图像格式（JPEG、PNG、BMP、GIF）中隐藏数据的技术。关于非图像隐写（PDF、音频、终端、文本），请参阅 [steganography.md](steganography.md)。关于高级技术（FFT、SSTV、音频、视频、JPEG XL），请参阅 [stego-advanced.md](stego-advanced.md) 和 [stego-advanced-2.md](stego-advanced-2.md)。

## 目录
- [JPEG 未使用量化表 LSB 隐写 (EHAX 2026)](#jpeg-unused-quantization-table-lsb-steganography-ehax-2026)
- [BMP 位平面 QR 码提取 + Steghide (BYPASS CTF 2025)](#bmp-bitplane-qr-code-extraction--steghide-bypass-ctf-2025)
- [通过边缘匹配重建图像拼图 (BYPASS CTF 2025)](#image-jigsaw-puzzle-reassembly-via-edge-matching-bypass-ctf-2025)
- [F5 JPEG DCT 系数比率检测 (ApoorvCTF 2026)](#f5-jpeg-dct-coefficient-ratio-detection-apoorvctf-2026)
- [PNG 未使用调色板条目隐写 (ApoorvCTF 2026)](#png-unused-palette-entry-steganography-apoorvctf-2026)
- [QR 码分块重建 (UTCTF 2026)](#qr-code-tile-reconstruction-utctf-2026)
- [基于种子的像素置换 + 多位平面 QR (L3m0nCTF 2025)](#seed-based-pixel-permutation--multi-bitplane-qr-l3m0nctf-2025)
- [JPEG 缩略图像素到文本映射 (RuCTF 2013)](#jpeg-thumbnail-pixel-to-text-mapping-ructf-2013)
- [条件 LSB 提取 — 近黑像素过滤 (BaltCTF 2013)](#conditional-lsb-extraction--near-black-pixel-filter-baltctf-2013)
- [JPEG 松弛空间隐写 (BSidesSF 2025)](#jpeg-slack-space-steganography-bsidessf-2025)
- [最近邻插值隐写 (BSidesSF 2025)](#nearest-neighbor-interpolation-steganography-bsidessf-2025)
- [RGB 奇偶性隐写 (Break In 2016)](#rgb-parity-steganography-break-in-2016)
- [像素坐标链隐写 (H4ckIT CTF 2016)](#pixel-coordinate-chain-steganography-h4ckit-ctf-2016)
- [AVI 帧差分像素隐写 (H4ckIT CTF 2016)](#avi-frame-differential-pixel-steganography-h4ckit-ctf-2016)
- [JPEG 单比特翻转暴力破解 + OCR (SECCON 2017)](#jpeg-single-bit-flip-brute-force-with-ocr-seccon-2017)
- [GIF 帧 PLTE 块拼接为 ELF (IceCTF 2018)](#gif-frame-plte-chunk-concatenation-to-elf-icectf-2018)
- [在幸存像素上叠加嵌套缩放 QR (SECCON 2018)](#nested-resize-qr-overlay-at-survivor-pixels-seccon-2018)
- [ImageMagick +append 拼图拼接 + gaps 求解器 (X-MAS CTF 2018)](#imagemagick-append-puzzle-stitching--gaps-solver-x-mas-ctf-2018)
- [JPEG 头部元数据中的 Steghide 口令 (Saudi/Oman CTF 2019)](#steghide-passphrase-in-jpeg-header-metadata-saudioman-ctf-2019)
- [损坏 PNG 魔数与大小写分块修复 (Pragyan CTF 2019)](#corrupted-png-magic-and-lowercase-chunk-repair-pragyan-ctf-2019)

---

## JPEG 未使用量化表 LSB 隐写 (EHAX 2026)

**模式 (Jpeg Soul)：** "Insignificant" 提示指向 JPEG 量化表（DQT）中的最低有效位。JPEG 可以嵌入从未被帧标记引用的 DQT 表（ID 2、3）——对渲染器不可见，但携带隐藏数据。

**检测：** JPEG 中的 DQT 表数量多于分量所引用的数量。标准 JPEG 使用 2 个表（亮度 + 色度）；ID 为 2、3 的额外表可疑。

```python
from PIL import Image

img = Image.open('challenge.jpg')

# Access quantization tables (PIL exposes them as dict)
# Standard: tables 0 (luminance) and 1 (chrominance)
# Hidden: tables 2, 3 (unreferenced by SOF marker)
qtables = img.quantization

bits = []
for table_id in sorted(qtables.keys()):
    if table_id >= 2:  # Unused tables
        table = qtables[table_id]
        for i in range(64):  # 8x8 = 64 values per DQT
            bits.append(table[i] & 1)  # Extract LSB

# Convert bits to ASCII
flag = ''
for i in range(0, len(bits) - 7, 8):
    byte = int(''.join(str(b) for b in bits[i:i+8]), 2)
    if 32 <= byte <= 126:
        flag += chr(byte)
print(flag)
```

**手动提取 DQT（当 PIL 未暴露所有表时）：**
```python
# Parse JPEG manually to find all DQT markers (0xFFDB)
data = open('challenge.jpg', 'rb').read()
pos = 0
while pos < len(data) - 1:
    if data[pos] == 0xFF and data[pos+1] == 0xDB:
        length = int.from_bytes(data[pos+2:pos+4], 'big')
        dqt_data = data[pos+4:pos+2+length]
        table_id = dqt_data[0] & 0x0F
        precision = (dqt_data[0] >> 4) & 0x0F  # 0=8-bit, 1=16-bit
        values = list(dqt_data[1:65]) if precision == 0 else []
        print(f"DQT table {table_id}: {values[:8]}...")
        pos += 2 + length
    else:
        pos += 1
```

**关键洞察：** JPEG 量化表是元数据——它们能在重新压缩和大多数图像处理中幸存。未使用的表 ID (2-15) 可以携带任意数据而不影响图像。

---

## BMP 位平面 QR 码提取 + Steghide (BYPASS CTF 2025)

**模式 (Gold Challenge)：** BMP 图像在特定位平面中隐藏了 QR 码。提取 QR 码以获得 steghide 密码。

**技术：** 为每个 RGB 通道提取单个位平面（bit 0-2），渲染为图像，扫描 QR 码。

```python
from PIL import Image
import numpy as np

img = Image.open('challenge.bmp')
pixels = np.array(img)

# Extract individual bitplanes
for ch_idx, ch_name in enumerate(['R', 'G', 'B']):
    for bit in range(3):  # Check bits 0, 1, 2
        channel = pixels[:, :, ch_idx]
        bit_plane = ((channel >> bit) & 1) * 255
        Image.fromarray(bit_plane.astype(np.uint8)).save(f'bit_{ch_name}_{bit}.png')

# Combined LSB across all channels
lsb_img = np.zeros_like(pixels)
for ch in range(3):
    lsb_img[:, :, ch] = (pixels[:, :, ch] & 1) * 255
Image.fromarray(lsb_img).save('lsb_all.png')
```

**完整攻击链：**
1. 提取位平面 → 在特定位平面中找到 QR 码（通常是 bit 1，而非 bit 0）
2. 用 `zbarimg bit_G_1.png` 扫描 QR → 获得 steghide 密码
3. `steghide extract -sf challenge.bmp -p <password>` → 提取隐藏文件

**关键洞察：** 标准 LSB（最低有效位）工具只检查 bit 0。隐藏的 QR 码可能在 bit 1 或 bit 2 中——始终系统地检查多个位平面。BMP 格式保留精确的像素值（无压缩伪影）。

---

## 通过边缘匹配重建图像拼图 (BYPASS CTF 2025)

**模式 (Jigsaw Puzzle)：** 归档包含多个拼图块图像，必须重新组装成原始图像。重新组装的图像包含 flag（可能经过 ROT13 编码）。

**技术：** 计算所有拼图块对之间共享边缘的像素强度差异，然后贪心地放置拼图块以最小化总边缘差异。

```python
from PIL import Image
import numpy as np
import os

# Load all pieces
pieces = {}
for f in sorted(os.listdir('pieces/')):
    pieces[f] = np.array(Image.open(f'pieces/{f}'))

piece_list = list(pieces.keys())
n = len(piece_list)
grid_size = int(n ** 0.5)  # e.g., 25 pieces → 5x5

# Calculate edge compatibility
def edge_diff(img1, img2, direction):
    if direction == 'right':
        return np.sum(np.abs(img1[:, -1].astype(int) - img2[:, 0].astype(int)))
    elif direction == 'bottom':
        return np.sum(np.abs(img1[-1, :].astype(int) - img2[0, :].astype(int)))

# Build compatibility matrices
right_compat = np.full((n, n), float('inf'))
bottom_compat = np.full((n, n), float('inf'))
for i in range(n):
    for j in range(n):
        if i != j:
            right_compat[i, j] = edge_diff(pieces[piece_list[i]], pieces[piece_list[j]], 'right')
            bottom_compat[i, j] = edge_diff(pieces[piece_list[i]], pieces[piece_list[j]], 'bottom')

# Greedy placement
grid = [[None] * grid_size for _ in range(grid_size)]
used = set()
for row in range(grid_size):
    for col in range(grid_size):
        best_piece, best_diff = None, float('inf')
        for idx in range(n):
            if idx in used:
                continue
            diff = 0
            if col > 0:
                diff += right_compat[grid[row][col-1], idx]
            if row > 0:
                diff += bottom_compat[grid[row-1][col], idx]
            if diff < best_diff:
                best_diff, best_piece = diff, idx
        grid[row][col] = best_piece
        used.add(best_piece)

# Reassemble
piece_h, piece_w = pieces[piece_list[0]].shape[:2]
final = Image.new('RGB', (grid_size * piece_w, grid_size * piece_h))
for row in range(grid_size):
    for col in range(grid_size):
        final.paste(Image.open(f'pieces/{piece_list[grid[row][col]]}'),
                     (col * piece_w, row * piece_h))
final.save('reassembled.png')
```

**后处理：** 检查重新组装图像中的文本是否为 ROT13 编码。使用 `tr 'A-Za-z' 'N-ZA-Mn-za-m'` 解码。

**关键洞察：** 边缘匹配通过最小化共享边界的像素差异来工作。贪心方法（放置与已放置邻居总边缘差异最小的拼图块）对大多数 CTF 拼图效果良好。对于更难的拼图，可加入回溯。

---

## F5 JPEG DCT 系数比率检测 (ApoorvCTF 2026)

**模式 (Engraver's Fault)：** 通过分析 DCT 系数分布来检测 JPEG 图像中的 F5 隐写。F5 将 ±1 AC 系数向 0 递减，产生可测量的比率偏移。

**检测指标 — ±1/±2 AC 系数比率：**
```python
import numpy as np
from PIL import Image
import jpegio  # or use jpeg_toolbox

def f5_ratio(jpeg_path):
    """Ratio below 0.15 indicates F5 modification; above 0.20 indicates clean."""
    jpg = jpegio.read(jpeg_path)
    coeffs = jpg.coef_arrays[0].flatten()  # Luminance Y channel
    coeffs = coeffs[coeffs != 0]  # Remove DC/zeros
    count_1 = np.sum(np.abs(coeffs) == 1)
    count_2 = np.sum(np.abs(coeffs) == 2)
    return count_1 / max(count_2, 1)
```

**稀疏图像边缘情况：** DCT 系数超过 80% 为零的图像会给出误导性的 ±1/±2 比率。使用辅助指标：
```python
def f5_sparse_check(jpeg_path):
    """For sparse images, ±2/±3 ratio below 2.5 indicates modification."""
    jpg = jpegio.read(jpeg_path)
    coeffs = jpg.coef_arrays[0].flatten()
    count_2 = np.sum(np.abs(coeffs) == 2)
    count_3 = np.sum(np.abs(coeffs) == 3)
    return count_2 / max(count_3, 1)

# Combined classifier:
r12 = f5_ratio(path)
r23 = f5_sparse_check(path)
is_modified = r12 < 0.15 or (r12 < 0.25 and r23 < 2.5)
```

**关键洞察：** F5 隐写将 ±1 系数向 0 移动，从而降低 ±1/±2 比率。自然 JPEG 的比率为 0.25-0.45；经 F5 修改的图像降至 0.10 以下。稀疏图像（大多平坦/白色）需要辅助的 ±2/±3 指标，因为它们本身 ±1 计数就很低。

---

## PNG 未使用调色板条目隐写 (ApoorvCTF 2026)

**模式 (The Gotham Files)：** 调色板 PNG（8-bit 索引色）将数据隐藏在没有任何像素引用的调色板条目中。图像使用索引 0-199，但 PLTE 块有 256 个条目——索引 200-255 的红色通道值中包含隐藏的 ASCII。

```python
from PIL import Image
import struct

def extract_unused_plte(png_path):
    img = Image.open(png_path)
    palette = img.getpalette()  # Flat list: [R0,G0,B0, R1,G1,B1, ...]
    pixels = list(img.getdata())
    used_indices = set(pixels)

    # Extract red channel from unused palette entries
    flag = ''
    for i in range(256):
        if i not in used_indices:
            r = palette[i * 3]  # Red channel
            if 32 <= r <= 126:
                flag += chr(r)
    return flag
```

**关键洞察：** PNG 调色板最多可有 256 个条目，但图像通常使用较少的条目。未使用的条目对查看器不可见，但保留在文件中。像 "collector"、"the entries that don't make it to the page" 或 "red light" 这样的元数据提示指向此技术。始终检查哪些调色板索引实际被引用，哪些只是被分配。

---

## QR 码分块重建 (UTCTF 2026)

**模式 (QRecreate)：** QR 码被拆分成必须重新组装的图块/碎片。图块可能被打乱、旋转，或缺少定位图案。

**重建流程：**
```python
from PIL import Image
import numpy as np

# Load scrambled tiles
tiles = []
for i in range(N_TILES):
    tile = Image.open(f'tile_{i}.png')
    tiles.append(np.array(tile))

# Strategy 1: Edge matching (like jigsaw puzzle)
# Each tile edge has a unique bit pattern — match adjacent edges
def edge_signature(tile, side):
    if side == 'top': return tuple(tile[0, :].flatten())
    if side == 'bottom': return tuple(tile[-1, :].flatten())
    if side == 'left': return tuple(tile[:, 0].flatten())
    if side == 'right': return tuple(tile[:, -1].flatten())

# Strategy 2: QR structure constraints
# - Finder patterns (large squares) MUST be at 3 corners
# - Timing patterns (alternating B/W) run between finders
# - Use these as anchors to orient remaining tiles

# Strategy 3: Brute force small grids
# For 3x3 or 4x4 grids, try all permutations and scan with zbarimg
from itertools import permutations
import subprocess

grid_size = 3
tile_size = tiles[0].shape[0]
for perm in permutations(range(len(tiles))):
    img = Image.new('L', (grid_size * tile_size, grid_size * tile_size))
    for idx, tile_idx in enumerate(perm):
        row, col = divmod(idx, grid_size)
        img.paste(Image.fromarray(tiles[tile_idx]),
                  (col * tile_size, row * tile_size))
    img.save('/tmp/qr_attempt.png')
    result = subprocess.run(['zbarimg', '/tmp/qr_attempt.png'],
                          capture_output=True, text=True)
    if result.stdout.strip():
        print(f"DECODED: {result.stdout}")
        break
```

**关键洞察：** QR 码具有结构性约束（定位图案、时序图案、格式信息），可大幅缩小搜索空间。在暴力尝试图块位置之前，使用 QR 结构作为锚点。

---

## 基于种子的像素置换 + 多位平面 QR (L3m0nCTF 2025)

**模式 (Lost Signal)：** 像素颜色随机的图像隐藏了一个 QR 码。像素按种子确定的置换顺序访问，数据交错分布在亮度 (Y) 通道的多个位平面中。

**提取流程：**
1. 将图像转换为 YCbCr 并提取 Y（亮度）通道
2. 使用已知种子生成像素访问顺序
3. 按交错顺序从多个位平面提取 LSB 位
4. 重建为二值图像并作为 QR 码扫描

```python
from PIL import Image
import numpy as np

SEED = 739391  # Given or brute-forced

# 1. Extract Y channel
img = Image.open("challenge.png").convert("YCbCr")
Y = np.array(img.split()[0], dtype=np.uint8)
h, w = Y.shape

# 2. Generate deterministic pixel permutation
rng = np.random.RandomState(SEED)
perm = np.arange(h * w)
rng.shuffle(perm)

# 3. Extract bits from multiple bitplanes (interleaved)
bitplanes = [0, 1]  # LSB0 and LSB1
total_bits = h * w
bits = np.zeros(total_bits, dtype=np.uint8)

for i in range(total_bits):
    pix_idx = perm[i // len(bitplanes)]
    bp = bitplanes[i % len(bitplanes)]
    y, x = divmod(pix_idx, w)
    bits[i] = (Y[y, x] >> bp) & 1

# 4. Reconstruct QR code
qr = bits.reshape((h, w))
qr_img = Image.fromarray((255 * (1 - qr)).astype(np.uint8))
qr_img.save("recovered_qr.png")
# zbarimg recovered_qr.png
```

**关键洞察：** 种子定义了确定性的像素访问顺序（通过 `RandomState` 的 Fisher-Yates 洗牌）。没有正确的种子，输出就是随机噪声。来自不同位平面的位被交错排列（像素 N 的 bit 0、像素 N 的 bit 1、像素 N+1 的 bit 0……），使数据密度翻倍。首先尝试 Y（亮度）通道——它对隐藏的二进制数据具有最高的对比度。

**种子恢复：** 如果种子未知，可在以下位置寻找：EXIF 元数据、文件名、图像尺寸、题目描述中的数字，或暴力枚举小范围。

**检测：** 图像看起来是随机彩色噪声，但具有可疑的尺寸（完全平方数、2 的幂）。题目提到 "seed"、"random" 或 "signal"。

---

## JPEG 缩略图像素到文本映射 (RuCTF 2013)

**模式：** JPEG 包含一个嵌入的缩略图，其中暗像素与主图像上可见文本的字符位置一一对应。

```python
from PIL import Image
# Extract thumbnail: exiftool -b -ThumbnailImage secret.jpg > thumb.jpg
thumb = Image.open('thumb.jpg')
text_lines = ["line1 of visible text...", "line2..."]  # OCR or type from photo
result = ''
for y in range(thumb.height):
    for x in range(thumb.width):
        r, g, b = thumb.getpixel((x, y))[:3]
        if r < 100 and g < 100 and b < 100:  # Dark pixel = selected char
            result += text_lines[y][x]
```

**关键洞察：** 使用 `exiftool -b -ThumbnailImage` 提取缩略图。暗像素充当拍摄文本上的选择掩码。使用 OCR（ABBYY FineReader、Tesseract）获取文本网格，然后将缩略图的暗像素映射到字符位置。

---

## 条件 LSB 提取 — 近黑像素过滤 (BaltCTF 2013)

**模式：** 只有满足 R<=1 且 G<=1 且 B<=1 的像素携带隐写数据。标准 LSB 工具因为处理所有像素而遗漏这些数据。

```python
from PIL import Image
img = Image.open('image.png')
bits = ''
for pixel in img.getdata():
    r, g, b = pixel[0], pixel[1], pixel[2]
    if not (r <= 1 and g <= 1 and b <= 1):
        continue  # Skip non-carrier pixels
    bits += str(r & 1) + str(g & 1) + str(b & 1)
# Convert bits to bytes
flag = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits)-7, 8))
```

**关键洞察：** 当标准 `zsteg`/`stegsolve` 毫无发现时，在提取 LSB 之前尝试按值范围过滤像素。载体像素可能被限制在近黑、近白或特定颜色范围内。

---

## JPEG 松弛空间隐写 (BSidesSF 2025)

JPEG 压缩会将图像填充到 8x8 像素块边界。数据隐藏在超出可见图像尺寸的填充像素中：

1. **识别填充后的尺寸：** JPEG 向上取整到最接近的 8 的倍数。253x195 的图像会填充到 256x200
2. **提取松弛像素：** 使用工具将可见区域扩展到真实的块尺寸

```bash
# Extend image to see slack pixels
python3 jpeg_uncrop.py input.jpg --width 256 --height 200
# Or use ImageMagick to force full decode
magick input.jpg -define jpeg:size=256x200 extended.png
```

3. **从松弛像素解码二进制：** 填充区域中黑色=0、白色=1。常见编码：
   - 2 字节：magic number
   - 1 字节：密钥长度
   - N 字节：加密密钥
   - 1 字节：消息长度
   - N 字节：加密消息

**关键洞察：** 大多数图像编辑器和查看器会裁剪到声明的尺寸，从而隐藏填充内容。使用 `jpegtran -crop` 或原始 DCT 解码器访问完整块数据。

---

## 最近邻插值隐写 (BSidesSF 2025)

隐藏数据以规则间隔的像素网格编码在高分辨率图像中。使用最近邻插值缩小图像只提取隐藏像素：

```bash
# Hidden pixels spaced 16 apart in a 4096x3072 image
# Downscale by 16x with nearest-neighbor to recover 256x192 hidden image
magick flag.webp -interpolate nearest-neighbor -interpolative-resize 256x192 flag_visible.png
```

**关键洞察：** 最近邻插值选择精确的像素值（无混合），从而保留隐藏数据。双线性或双三次插值会对周围像素取平均，破坏消息。题目名称或描述通常会暗示插值方法。

**检测：** 在图像查看器中打开并放大，观察规则间隔的重复像素模式。计算图像尺寸与疑似网格间距的最大公约数 (GCD)。

---

## RGB 奇偶性隐写 (Break In 2016)

隐藏图像编码在像素 RGB 和的奇偶性中。计算每个像素的 R+G+B——偶数和 = 白色，奇数和 = 黑色。渲染出包含隐藏消息的二值位图。

```python
from PIL import Image
img = Image.open('image.png')
out = Image.new('1', img.size)
for x in range(img.width):
    for y in range(img.height):
        r, g, b = img.getpixel((x, y))[:3]
        out.putpixel((x, y), (r + g + b) % 2)
out.save('hidden.png')
```

**关键洞察：** 与 LSB（最低有效位）隐写（单通道、单比特）不同，奇偶性隐写使用所有通道的组合和。寻找关于 "pairs"、"couples" 或 "adding colors" 的题目提示。

**检测：** 图像看起来正常，但像素 RGB 和的奇偶性分布并非随机。

---

## 像素坐标链隐写 (H4ckIT CTF 2016)

每个像素在红色通道中编码一个数据字节，并在绿色和蓝色通道中编码下一个要读取像素的坐标，形成穿过图像的链表遍历。

```python
from PIL import Image

def extract_coordinate_chain(image_path, start_x=0, start_y=0):
    """Follow coordinate chain: R=data, G=next_x, B=next_y"""
    img = Image.open(image_path)
    flag = ""
    x, y = start_x, start_y
    visited = set()

    while (x, y) not in visited:
        visited.add((x, y))
        r, g, b = img.getpixel((x, y))[:3]

        if r == 0:  # null terminator
            break

        flag += chr(r)
        x, y = g, b  # next pixel coordinates from green and blue channels

    return flag

# Variants:
# - (R,G) = coordinates, B = data byte
# - Coordinates stored as (G*256+B) for images wider than 256px
# - Starting pixel indicated by metadata or known offset
```

**关键洞察：** 链表像素遍历同时隐藏了消息和读取顺序。标准 LSB 分析会遗漏这一点，因为只有特定像素携带数据。寻找绿色/蓝色通道具有可疑结构化值的图像（可能是坐标的小数字）。

---

## AVI 帧差分像素隐写 (H4ckIT CTF 2016)

逐像素比较连续视频帧。恰好增加 1 的像素编码 "1" 位；未变化的像素编码 "0"。收集这些位组成 Brainfuck 程序或二进制消息。

```python
from PIL import Image
import subprocess

def extract_frame_differential(frame_dir, num_frames):
    """Compare consecutive frames: incremented pixel = 1, same = 0"""
    bits = ""

    for i in range(num_frames - 1):
        img1 = Image.open(f"{frame_dir}/frame_{i:04d}.png")
        img2 = Image.open(f"{frame_dir}/frame_{i+1:04d}.png")

        pixels1 = list(img1.getdata())
        pixels2 = list(img2.getdata())

        for p1, p2 in zip(pixels1, pixels2):
            if p1 != p2:
                # Pixel changed (incremented by 1) = bit "1"
                bits += "1"
            else:
                bits += "0"

    # Convert bits to ASCII or interpret as Brainfuck
    message = ""
    for i in range(0, len(bits), 8):
        byte = int(bits[i:i+8], 2)
        if 32 <= byte < 127:
            message += chr(byte)

    return message

# Extract frames from AVI first:
# binwalk video.avi  (extracts embedded PNG/BMP frames)
# or: ffmpeg -i video.avi frame_%04d.png
```

**关键洞察：** 帧差分隐写将数据隐藏在时间域而非空间域。标准图像隐写工具分析单帧，会遗漏帧间变化。提取所有帧，然后对连续帧对做差分，寻找单像素值的增量。

---

### JPEG 单比特翻转暴力破解 + OCR (SECCON 2017)

损坏的 JPEG 存在单个比特翻转。生成所有单比特变体并用 OCR 扫描：

```python
data = open('corrupted.jpg', 'rb').read()
for byte_pos in range(len(data)):
    for bit in range(8):
        candidate = data[:byte_pos] + bytes([data[byte_pos] ^ (1 << bit)]) + data[byte_pos+1:]
        with open(f'attempt_{byte_pos}_{bit}.jpg', 'wb') as f:
            f.write(candidate)
```

```bash
# Automated OCR scan for flag
for f in attempt_*.jpg; do
    result=$(tesseract "$f" stdout 2>/dev/null)
    if echo "$result" | grep -qi "flag\|ctf\|SECCON"; then
        echo "FOUND in $f: $result"
    fi
done
```

**关键洞察：** 对于小文件（< 10KB），单比特翻转的总搜索空间为 `8 * file_size`——通常少于 80,000 个候选，易于暴力枚举。使用缩略图生成作为快速有效性检查（损坏的 JPEG 会解码失败），然后对幸存者执行 OCR。JPEG 压缩数据规则：`0xFF` 后面总是跟着 `0x00`（填充字节）或一个标记——违反此规则的位置指示损坏位置。

---

## GIF 帧 PLTE 块拼接为 ELF (IceCTF 2018)

**模式：** GIF 通过将 Linux ELF 二进制拆分成索引 PNG 帧来隐藏它。每个帧的 `PLTE`（调色板）块保存二进制的下一个切片——实际像素数据无关紧要。使用 Pillow 提取：遍历帧，将每个帧转换为 PNG，遍历 PNG 块，拼接每个 `PLTE` 主体，结果就是有效的 ELF 文件。

```python
from PIL import Image, ImagePalette
import struct

def read_png_plte(png_bytes):
    i = 8  # skip PNG magic
    while i < len(png_bytes):
        length = struct.unpack(">I", png_bytes[i:i+4])[0]
        ctype  = png_bytes[i+4:i+8]
        body   = png_bytes[i+8:i+8+length]
        if ctype == b"PLTE":
            return body
        i += 12 + length
    return b""

payload = bytearray()
with Image.open("carrier.gif") as gif:
    for frame in range(gif.n_frames):
        gif.seek(frame)
        png_buf = io.BytesIO()
        gif.save(png_buf, "PNG")
        payload += read_png_plte(png_buf.getvalue())

open("recovered.elf", "wb").write(payload)
```

**关键洞察：** GIF 帧在内部以各自的调色板存储。当你将每个帧重新编码为 PNG 时，调色板作为 `PLTE` 块保留下来——这是一个被忽略但字节精确的容器。任何使用带逐帧元数据的多帧格式（GIF 调色板、APNG 帧数据、PDF 页面流、MKV 轨道）的隐写载体都可以让你将数据嵌入*元数据通道*而非像素通道，从而绕过大多数 LSB 类检测。当 GIF 看起来是无害的动画但包含额外帧或调色板条目时，先逐块转储，再处理像素。

**参考：** IceCTF 2018 — ilovebees, writeup 11418

---

## 在幸存像素上叠加嵌套缩放 QR (SECCON 2018)

**模式：** 题目 PNG 根据使用最近邻插值缩小的次数解码为两个不同的 QR 码（500 → 250 → 100 → 50）。跟踪哪些源像素在每次缩小后幸存：对于使用 `PIL.Image.resize(size, Image.NEAREST)` 的 10× 链，幸存者位于索引 `(10i+7, 10j+7)`。在恰好这些位置上叠加第二个 QR，使其仅在链式缩放之后才显现。

```python
from PIL import Image
big = Image.open('qr1.png')              # 500x500 visible QR
small = Image.open('qr2.png')            # 50x50 hidden QR
px = big.load()
sx = small.load()
for i in range(50):
    for j in range(50):
        px[10*i+7, 10*j+7] = sx[i, j]
big.save('trap.png')
```

**关键洞察：** 最近邻缩放每个源块恰好保留一个像素；其偏移取决于舍入（PIL 选择 `floor(original*scale)+0.5`）。为每个缩放步骤计算一次幸存索引，然后在那些索引处合成嵌套隐写。只要插值是最近邻，对任意数量的级联缩放都有效。

**参考：** SECCON 2018 — QRChecker, writeup 12014

---

## ImageMagick +append 拼图拼接 + gaps 求解器 (X-MAS CTF 2018)

**模式：** 磁盘镜像包含由 `foremost` 或 `scalpel` 雕刻出的 N 个拼图块 PNG。使用 ImageMagick `convert +append` 将所有拼图块水平拼接，然后将长条输入 `gaps` 拼图求解器 (https://github.com/nemanja-m/gaps)，配合已知的拼图块尺寸（通常存储在 EXIF 中）自动重新组装。

```bash
foremost -t png -i disk.img -o pieces
convert +append pieces/*.png strip.png
gaps --image=strip.png --size=273
```

**关键洞察：** CTF 拼图题目很少需要手工处理。雕刻碎片、拼接、运行 `gaps`——它使用遗传算法在几分钟内重新组装。对每个拼图块读取 `exiftool` 获取尺寸提示。

**参考：** X-MAS CTF 2018 — Message from Santa, writeup 12662

---

## JPEG 头部元数据中的 Steghide 口令 (Saudi/Oman CTF 2019)

**模式：** JPEG 文件包含 `steghide` 嵌入的 payload，其口令以明文 ASCII 隐藏在 JPEG 头部/元数据区域中。如果字节范围未被标记为正确的 EXIF/comment 标签，标准工具（`exiftool`、`strings`）可能会遗漏它，但用 `xxd` 查看前几百个字节即可揭示该字符串。

```bash
# Scan header for suspicious ASCII
xxd info.jpg | head -20
# 00000010: ffdb 0043 0008 6261 6469 7362 6164 0008  ...C..badisbad..
#                      ^^^^^^^^^^^^^^^^^ passphrase at offset 0x18

# Confirm steghide payload with the passphrase
steghide --info info.jpg       # prompts for passphrase
steghide extract -sf info.jpg -p badisbad
```

**关键洞察：** 始终使用 `xxd`/`hexdump -C` 扫描 JPEG 的前约 256 字节，查找 ASCII 连续段——出题者有时会将口令塞入 JFIF/APPn 段的保留区域，`exiftool` 不会显示它们，但在十六进制视图中却一目了然。将此泄露与 `steghide`、`outguess` 或 `stegseek` 字典种子结合使用。

**参考：** Quals Saudi and Oman National Cyber Security CTF 2019 — Hack a nice day, writeup 13232

---

## 损坏 PNG 魔数与大小写分块修复 (Pragyan CTF 2019)

**模式：** PNG 无法读取，因为 8 字节魔数被篡改（例如 `89 50 4E 47 2E 0A 2E 0A` 而非正确的 `89 50 4E 47 0D 0A 1A 0A`），且关键块名称被改为小写（`idat` 而非 `IDAT`）。PNG 解码器将小写块名称视为 "ancillary" 并跳过它们，因此在修正大小写之前图像看起来是空的。之后元数据（例如 `exiftool` 的 Artist 字段）会给出下一步。

```bash
# Step 1: patch magic bytes
printf '\x89PNG\r\n\x1a\n' | dd of=broken.png conv=notrunc bs=1 count=8

# Step 2: re-capitalise critical chunk names (IHDR, IDAT, IEND, PLTE)
python3 -c "
d = open('broken.png','rb').read()
d = d.replace(b'idat', b'IDAT').replace(b'iend', b'IEND')
open('fixed.png','wb').write(d)
"

# Step 3: pull hidden metadata
exiftool fixed.png | grep -Ei 'artist|comment|desc'
# Artist : md5_MEf89jf4h9   -> use md5(...) as zip password
```

**关键洞察：** PNG 有两个相互独立的可解析性关口：8 字节签名和每个块名称的大小写（首字母大写 = 关键块）。在断定文件为空之前，先修复两者。`pngcheck -v` 会准确指出哪个字节/块有误。一旦可读，将 EXIF `Artist`、`Description` 以及 `tEXt`/`iTXt` 块视为首要隐藏位置。

**参考：** Pragyan CTF 2019 — Magic PNGs, writeup 13833
