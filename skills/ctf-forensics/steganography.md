# CTF 取证 - 隐写

非图像隐写技术（PDF、SVG、终端、文本、压缩、电子表格）与通用图像隐写模式（PNG 结构、文件覆盖层、GIF、自动立体图、交错）。图像专用隐写（JPEG DQT/F5/slack、BMP 位平面、PNG 调色板、像素置换、边缘匹配）请参见 [stego-image.md](stego-image.md)。高级技术（FFT、SSTV、音频、视频、JPEG XL）请参见 [stego-advanced.md](stego-advanced.md) 和 [stego-advanced-2.md](stego-advanced-2.md)。

## 目录
- [快速工具](#quick-tools)
- [二进制边框隐写](#binary-border-steganography)
- [多层 PDF 隐写（Pragyan 2026）](#multi-layer-pdf-steganography-pragyan-2026)
- [高级 PDF 隐写（Nullcon 2026 rdctd 系列）](#advanced-pdf-steganography-nullcon-2026-rdctd-series)
- [SVG 动画关键帧隐写（UTCTF 2024）](#svg-animation-keyframe-steganography-utctf-2024)
- [PNG 块重排（0xFun 2026）](#png-chunk-reordering-0xfun-2026)
- [文件格式覆盖层（0xFun 2026）](#file-format-overlays-0xfun-2026)
- [使用迭代 XOR 密钥的嵌套 PNG（VuwCTF 2025）](#nested-png-with-iterating-xor-keys-vuwctf-2025)
- [GIF 帧差分 + 摩尔斯码（BaltCTF 2013）](#gif-frame-differential--morse-code-baltctf-2013)
- [GZSteg + Spammimic 文本隐写（VolgaCTF 2013）](#gzsteg--spammimic-text-steganography-volgactf-2013)
- [电子表格频率分析二进制恢复（Sharif CTF 2016）](#spreadsheet-frequency-analysis-binary-recovery-sharif-ctf-2016)
- [Kitty 终端图形协议解码（BSidesSF 2026）](#kitty-terminal-graphics-protocol-decoding-bsidessf-2026)
- [终端艺术中的 ANSI 转义序列隐写（BSidesSF 2026）](#ansi-escape-sequence-steganography-in-terminal-art-bsidessf-2026)
- [自动立体图 / Magic Eye 求解（BSidesSF 2026）](#autostereogram--magic-eye-solving-bsidessf-2026)
- [双层字节+行交错（BSidesSF 2026）](#two-layer-byteline-interleaving-bsidessf-2026)
- [渐进式 PNG 分层 XOR 解密（OpenCTF 2016）](#progressive-png-layered-xor-decryption-openctf-2016)
- [多流视频容器隐写（BSidesSF 2026）](#multi-stream-video-container-steganography-bsidessf-2026)
- [APNG（动画 PNG）帧提取（IceCTF 2016）](#apng-animated-png-frame-extraction-icectf-2016)
- [用于隐藏内容的 PNG 高度/CRC 篡改（H4ckIT CTF 2016）](#png-heightcrc-manipulation-for-hidden-content-h4ckit-ctf-2016)
- [从视频中曲面玻璃反射重建 QR 码（PlaidCTF 2018）](#qr-code-reconstruction-from-curved-glass-reflection-in-video-plaidctf-2018)
- [通过 GIF 调色板篡改重建 QR 码（3DSCTF 2017）](#gif-palette-manipulation-for-qr-code-reconstruction-3dsctf-2017)
- [Angecryption：用 AES-CBC 将一个有效文件加密为另一个（34C3 CTF 2017）](#angecryption-aes-cbc-encrypting-one-valid-file-into-another-34c3-ctf-2017)
- [SVG 微坐标隐写（SharifCTF 8）](#svg-micro-coordinate-steganography-sharifctf-8)

---

## 快速工具

```bash
steghide extract -sf image.jpg
zsteg image.png              # PNG/BMP analysis
stegsolve                    # Visual analysis

# Steghide brute-force (0xFun 2026)
stegseek image.jpg rockyou.txt  # Faster than stegcracker
# Common weak passphrases: "simple", "password", "123456"
```

---

## 二进制边框隐写

**模式（Framer，PascalCTF 2026）：** 消息编码为图像周围 1 像素边框中的黑/白像素。

```python
from PIL import Image

img = Image.open('output.jpg')
w, h = img.size
bits = []

# Read border clockwise: top → right → bottom (reversed) → left (reversed)
for x in range(w): bits.append(0 if sum(img.getpixel((x, 0))[:3]) < 384 else 1)
for y in range(1, h): bits.append(0 if sum(img.getpixel((w-1, y))[:3]) < 384 else 1)
for x in range(w-2, -1, -1): bits.append(0 if sum(img.getpixel((x, h-1))[:3]) < 384 else 1)
for y in range(h-2, 0, -1): bits.append(0 if sum(img.getpixel((0, y))[:3]) < 384 else 1)

# Convert bits to ASCII
msg = ''.join(chr(int(''.join(map(str, bits[i:i+8])), 2)) for i in range(0, len(bits)-7, 8))
```

---

## 多层 PDF 隐写（Pragyan 2026）

**模式（epstein files）：** Flag 隐藏在 PDF 的多个层中。

**分层检查清单：**
1. `strings file.pdf | grep -i hidden` -- PDF 对象中的隐藏注释
2. 提取十六进制字符串，尝试用主题相关关键词 XOR
3. 检查 **`%%EOF`** 标记之后的字节 -- 可能包含 GPG/加密数据
4. 尝试 ROT18（字母 ROT13 + 数字 ROT5）作为最终解码层

```bash
# Extract post-EOF data
python3 -c "
data = open('file.pdf','rb').read()
eof = data.rfind(b'%%EOF')
print(data[eof+5:].hex())
"
```

---

## 高级 PDF 隐写（Nullcon 2026 rdctd 系列）

单个 PDF 中的六种不同隐藏技术：

**1. 不可见文本分隔符：** 下划线被渲染为不可见线段。使用 `pdftotext -layout` 提取，并将空白规范化为下划线。

**2. 带转义花括号的 URI 注释：** 链接注释在 URI 中包含 flag，并使用 `\{` 和 `\}` 转义：
```python
import pikepdf
pdf = pikepdf.Pdf.open(pdf_path)
for page in pdf.pages:
    for annot in (page.get("/Annots") or []):
        obj = annot.get_object()
        if obj.get("/Subtype") == pikepdf.Name("/Link"):
            uri = str(obj.get("/A").get("/URI")).replace(r"\{", "{").replace(r"\}", "}")
            # Check for flag pattern
```

**3. 带 Wiener 反卷积的模糊/涂黑图像：**
```python
from skimage.restoration import wiener
import numpy as np

def gaussian_psf(sigma):
    k = int(sigma * 6 + 1) | 1
    ax = np.arange(-(k//2), k//2 + 1, dtype=np.float32)
    xx, yy = np.meshgrid(ax, ax)
    psf = np.exp(-(xx**2 + yy**2) / (2 * sigma * sigma))
    return psf / psf.sum()

img_arr = np.asarray(img.convert("L")).astype(np.float32) / 255.0
deconv = wiener(img_arr, gaussian_psf(3.0), balance=0.003, clip=False)
```

**4. 矢量矩形 QR 码：** 数百个微小实心矩形（如 1.718x1.718 单位）组成 QR 码。解析 PDF 内容流中的 `re` 操作符，提取中心，渲染为网格，用 `zbarimg` 解码。

**5. 压缩对象流：** 使用 `mutool clean -d -c -m input.pdf output.pdf` 解压所有流，然后用 `strings` 搜索。

**6. 文档元数据：** 检查 Producer、Author、Keywords 字段：`pdfinfo doc.pdf` 或 `exiftool doc.pdf`。

**官方题解细节（Nullcon 2026 rdctd 1-6）：**
- **rdctd 1：** Flag 以明文可见（第 3.4 节）
- **rdctd 2：** Flag 位于带转义花括号（`\{`、`\}`）的超链接 URI 中
- **rdctd 3：** 蓝色通道的 LSB 隐写，**位平面 5**（不是位 0！）。使用 `zsteg` 检查所有平面：`zsteg -a extracted.ppm | grep ENO`
- **rdctd 4：** QR 码隐藏在黑色涂黑框下。使用 Master PDF Editor 移除黑框，扫描 QR
- **rdctd 5：** Flag 位于 FlateDecode 压缩流中（`strings` 不可见）：
  ```python
  import re, zlib
  pdf = open('file.pdf', 'rb').read()
  for s in re.findall(b'stream[\r\n]+(.*?)[\r\n]+endstream', pdf, re.S):
      try:
          dec = zlib.decompress(s)
          if b'ENO{' in dec: print(dec)
      except: pass
  ```
- **rdctd 6：** Flag 位于 `/Producer` 元数据字段

**全面的 PDF flag 搜寻清单：**
1. `strings -a file.pdf | grep -o 'FLAG_FORMAT{[^}]*}'`
2. `exiftool file.pdf`（所有元数据字段）
3. `pdfimages -all file.pdf img` + `zsteg -a img-*.ppm`
4. 在 PDF 编辑器中打开，检查是否有覆盖层/涂黑框隐藏内容
5. 解压 FlateDecode 流并搜索
6. 解析链接注释，查找带转义字符的 URI
7. `mutool clean -d file.pdf clean.pdf && strings clean.pdf`

---

## SVG 动画关键帧隐写（UTCTF 2024）

**模式（Insanity Check）：** SVG favicon 包含带交替填充色的动画关键帧。

**编码：** `#FFFF` = 1，`#FFF6` = 0。时间间隔（约 0.314s 或 3x0.314s）编码摩尔斯码的点/划。

**检测：** 带 `<animate>` 标签、`keyTimes`/`values` 属性的 SVG 文件。检查 favicon.svg 及其他矢量资源。双值交替模式可编码二进制或摩尔斯码。

---

## APNG（动画 PNG）帧提取（IceCTF 2016）

APNG 文件在标准 PNG 容器内包含多个帧。`tweakpng` 或 `apngdis` 等工具可提取可能含隐藏数据的单帧。

```bash
# Check if PNG is actually APNG (contains acTL chunk)
python3 -c "
import struct
with open('image.png', 'rb') as f:
    data = f.read()
    if b'acTL' in data:
        print('APNG detected!')
        idx = data.index(b'acTL')
        num_frames = struct.unpack('>I', data[idx+4:idx+8])[0]
        print(f'Number of frames: {num_frames}')
"

# Extract frames using apngdis
apngdis image.apng  # produces frame_01.png, frame_02.png, ...

# Alternative: use PHP or Python libraries
# pip install apng
python3 -c "
from apng import APNG
im = APNG.open('image.apng')
for i, (png, control) in enumerate(im.frames):
    png.save(f'frame_{i:02d}.png')
"
```

**关键洞察：** 普通 PNG 查看器只显示 APNG 的第一帧。隐藏数据可以在任意后续帧中。`acTL` 块标识 APNG 格式；`fcTL`/`fdAT` 块包含额外帧数据。

---

## 用于隐藏内容的 PNG 高度/CRC 篡改（H4ckIT CTF 2016）

IHDR 尺寸不正确的 PNG 图像会在可见区域下方隐藏内容。通过匹配 IHDR CRC 暴力枚举正确高度。

```python
import struct, zlib

def fix_png_height(filename):
    with open(filename, 'rb') as f:
        data = bytearray(f.read())

    # IHDR chunk starts at offset 8 (after 8-byte PNG signature)
    # IHDR layout: width(4) height(4) bitdepth(1) colortype(1) ...
    ihdr_start = 8 + 4  # skip signature + chunk length
    ihdr_data = data[ihdr_start:ihdr_start + 17]  # "IHDR" + 13 bytes
    stored_crc = struct.unpack('>I', data[ihdr_start + 17:ihdr_start + 21])[0]

    width = struct.unpack('>I', ihdr_data[4:8])[0]

    # Brute-force correct height
    for h in range(1, 4096):
        test_ihdr = ihdr_data[:8] + struct.pack('>I', h) + ihdr_data[12:]
        if zlib.crc32(test_ihdr) & 0xffffffff == stored_crc:
            print(f"Correct height: {h} (was: {struct.unpack('>I', ihdr_data[8:12])[0]})")
            data[ihdr_start + 8:ihdr_start + 12] = struct.pack('>I', h)
            with open('fixed_' + filename, 'wb') as f:
                f.write(data)
            return h

    # If no CRC match, the CRC itself may need fixing after setting height
    # Manual approach: set height larger, fix CRC
    return None
```

**关键洞察：** PNG 将图像尺寸连同 CRC 存储在 IHDR 块中。如果高度被缩小，可见区域下方的数据被隐藏但仍存在于 IDAT 块中。针对存储的 CRC 暴力枚举高度可揭示正确尺寸。如果 CRC 也被修改，尝试增大高度并重新计算 CRC。

---

## PNG 块重排（0xFun 2026）

**模式（Spectrum）：** 无效 PNG 的块顺序错乱。

**修复：** 重排为：`signature + IHDR + (ancillary chunks) + (all IDAT in order) + IEND`。

```python
import struct

with open('broken.png', 'rb') as f:
    data = f.read()

sig = data[:8]
chunks = []
pos = 8
while pos < len(data):
    length = struct.unpack('>I', data[pos:pos+4])[0]
    chunk_type = data[pos+4:pos+8]
    chunk_data = data[pos+8:pos+8+length]
    crc = data[pos+8+length:pos+12+length]
    chunks.append((chunk_type, length, chunk_data, crc))
    pos += 12 + length

# Sort: IHDR first, IEND last, IDATs in original order
ihdr = [c for c in chunks if c[0] == b'IHDR']
idat = [c for c in chunks if c[0] == b'IDAT']
iend = [c for c in chunks if c[0] == b'IEND']
other = [c for c in chunks if c[0] not in (b'IHDR', b'IDAT', b'IEND')]

with open('fixed.png', 'wb') as f:
    f.write(sig)
    for typ, length, data, crc in ihdr + other + idat + iend:
        f.write(struct.pack('>I', length) + typ + data + crc)
```

---

## 文件格式覆盖层（0xFun 2026）

**模式（Pixel Rehab）：** 归档追加在 PNG IEND 之后，但 magic 字节被覆盖为 PNG 签名。

**检测：** 检查 IEND 之后的追加数据。将 magic 字节与已知格式比较。

```python
# Find IEND, check what follows
data = open('image.png', 'rb').read()
iend_pos = data.find(b'IEND') + 8  # After IEND + CRC
trailer = data[iend_pos:]
# Replace first 6 bytes with 7z magic if they match PNG sig
if trailer[:4] == b'\x89PNG':
    trailer = b'\x37\x7a\xbc\xaf\x27\x1c' + trailer[6:]
    open('hidden.7z', 'wb').write(trailer)
```

---

## 使用迭代 XOR 密钥的嵌套 PNG（VuwCTF 2025）

**模式（Matroiska）：** 每一层 PNG 使用递增密钥（“layer2”、“layer3”等）进行 XOR 加密。

**识别：** 套娃/嵌套提示。尝试递增密钥模式进行递归提取。

---

## GIF 帧差分 + 摩尔斯码（BaltCTF 2013）

**模式：** 动画 GIF 包含仅在将帧与原始帧比较时可见的隐藏点。点编码摩尔斯码。

```bash
# Extract frames from animated GIF
convert animated.gif frame_%03d.gif

# Compare each frame against its base using ImageMagick
for i in $(seq 1 100); do
    compare -fuzz 10% -compose src stego_$i.gif original_$i.gif diff_$i.gif
done

# Inspect diff images — dots appear at specific positions
# Map dot patterns to Morse: small dot = dit, large dot = dah
```

**关键洞察：** `compare -fuzz 10%` 可揭示肉眼不可见的细微单像素修改。差分图像显示孤立的点，其时间/间距编码摩尔斯码。解码：点 → 划/点 → 字母 → flag。

---

## GZSteg + Spammimic 文本隐写（VolgaCTF 2013）

**模式：** 数据隐藏在 gzip 压缩元数据内，通过 spammimic.com 解码。

1. 将 GZSteg 补丁应用到 gzip 1.2.4 源码，编译，使用 `gzip --s` 选项提取
2. 提取的文本类似垃圾邮件 — 提交到 [spammimic.com](https://www.spammimic.com/) 解码器
3. 解码输出即为 flag

**关键洞察：** GZSteg 利用 gzip DEFLATE 压缩格式的冗余嵌入隐蔽数据。提取的 payload 常使用第二层隐写（spammimic 将数据编码为看似无害的垃圾邮件文本）。留意比其内容预期更大的 `.gz` 文件。

---

## 电子表格频率分析二进制恢复（Sharif CTF 2016）

当电子表格单元格包含出现频率不同的数字时，频率排名可能编码二进制数据：

1. **统计出现次数**：统计每个唯一值的出现次数
2. **按频率排序** 以建立映射：value -> frequency rank (0-255)
3. **替换每个单元格** 为其频率排名以恢复原始字节

```python
from collections import Counter

# Count frequency of each value
freq = Counter(all_cell_values)

# Create mapping: value -> index in frequency-sorted list
sorted_vals = sorted(freq.keys(), key=lambda x: freq[x])
mapping = {v: i for i, v in enumerate(sorted_vals)}

# Apply mapping to recover binary
binary = bytes(mapping[v] for v in all_cell_values)
# Result is typically an ELF binary or image
```

**关键洞察：** 256 个唯一值提示字节级编码。映射输出的频率分布应接近典型二进制文件统计特征。

---

## Kitty 终端图形协议解码（BSidesSF 2026）

**模式（kitty）：** 文件包含 Kitty 终端图形协议转义序列（`ESC_G`），以 base64 编码分块嵌入 zlib 压缩的 RGB 图像数据。

**协议格式：**
```text
\x1b_Ga=T,q=2,f=24,o=z,m=1,s=WIDTH,v=HEIGHT;BASE64DATA\x1b\\
```

**头部字段：**
- `a=T` — 动作：传输
- `q=2` — 静默模式（抑制响应）
- `f=24` — 格式：24 位 RGB
- `o=z` — 压缩：zlib
- `m=1` — 后续仍有分块；`m=0` — 最后一块
- `s=WIDTH,v=HEIGHT` — 图像尺寸（仅首块包含）

**解码流程：**
```python
import re
import base64
import zlib
from PIL import Image

# Read the raw file
data = open('kitty_output.bin', 'rb').read()

# Extract all base64 payloads from escape sequences
# Pattern: \x1b_G...;BASE64\x1b\\
chunks = re.findall(rb'\x1b_G([^;]*);([^\x1b]*)\x1b\\\\', data)

# Parse dimensions from first chunk's header
first_header = chunks[0][0].decode()
width = int(re.search(r's=(\d+)', first_header).group(1))
height = int(re.search(r'v=(\d+)', first_header).group(1))

# Concatenate all base64 payloads
b64_data = b''.join(chunk[1] for chunk in chunks)
compressed = base64.b64decode(b64_data)
raw_rgb = zlib.decompress(compressed)

# Reconstruct image
img = Image.frombytes('RGB', (width, height), raw_rgb)
img.save('recovered.png')
```

**关键洞察：** Kitty 图形协议是一种现代终端图像显示机制。在非 Kitty 终端中查看时数据不可见，但可从原始转义序列解码。多块消息（`m=1` 后接续块）必须先拼接再 base64 解码。

**检测：** 包含 `\x1b_G` 序列的二进制文件。`strings` 输出显示与转义码交织的 base64 类数据。题目提到 “kitty”、“terminal graphics”或“meow”。

**参考：** BSidesSF 2026 “kitty”

---

## 终端艺术中的 ANSI 转义序列隐写（BSidesSF 2026）

**模式（roar）：** Flag 文本穿插在终端艺术中的 ANSI 颜色转义码和 Unicode 盲文点字之间。在终端中渲染时，图案正常显示，而 flag 字符不可见（零宽或与背景同色）。不过，通过剥离所有转义序列和非 ASCII 字符即可提取 flag。

**提取：**
```python
import re

data = open('art.txt', 'rb').read().decode('utf-8', errors='replace')

# Strip ANSI escape sequences
clean = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', data)

# Extract only printable ASCII (flag characters)
flag_chars = [c for c in clean if 32 <= ord(c) <= 126 and c not in ' \t\n']

# Or: filter out braille unicode block (U+2800-U+28FF) and other non-ASCII
flag_chars = [c for c in clean if ord(c) < 128 and c.isprintable() and c != ' ']

print(''.join(flag_chars))
```

**替代方法 — 与渲染输出做差分：**
```bash
# Render with ANSI codes, capture visible text
cat art.txt | col -b > rendered.txt
# Compare raw vs rendered to find hidden characters
```

**关键洞察：** ANSI 转义序列控制终端颜色、光标位置和文本属性。插入在转义码之间的 flag 字符在文件中确实存在，但在渲染时不可见，原因是它们：(a) 与背景同色，(b) 后接光标回退序列，或 (c) 被后续字符覆盖。原始字节提取可绕过所有渲染技巧。

**检测：** 包含大量 `\x1b[` 序列（ANSI 码）、Unicode 盲文点字（U+2800-U+28FF）且文件大小相对可见内容异常偏大的文件。题目提到 “terminal”、“art”、“ANSI”，或展示 ASCII/Unicode 艺术。

**参考：** BSidesSF 2026 “roar”

---

### 自动立体图 / Magic Eye 求解（BSidesSF 2026）

**模式（stereotype）：** 题目图像是自动立体图（Magic Eye）。隐藏的 3D 内容（flag 文本）可通过交叉眼/平行眼观看或通过程序化的图层差分来显现。

**程序化求解（GIMP 或 Python）：**
1. 复制图像为第二图层
2. 将顶层图层的混合模式设为 “Difference”
3. 将顶层图层水平滑动一个重复宽度（约 100 像素）
4. 隐藏的深度图案以暗背景上的亮线显现

```python
from PIL import Image
import numpy as np

img = np.array(Image.open('stereogram.png'))
shift = 100  # Repeat width — try values 80-120
diff = np.abs(img[:, shift:].astype(int) - img[:, :-shift].astype(int))
Image.fromarray(diff.astype(np.uint8)).save('revealed.png')
```

**寻找偏移值：** 重复宽度是相同垂直条带之间的水平距离。对单行做自相关：`np.correlate(row, row, mode='full')` — 中心之后的第一个峰值即为偏移。

**关键洞察：** 自动立体图通过相对于重复图案的水平像素位移编码深度。用图像减去其平移后的副本可抵消重复背景，并将深度变化显现为 flag 文本。

**何时识别：** 图像具有重复纹理/图案，题目提到 “eyes”、“seeing”、“3D”、“magic”或“stereogram”。

**参考：** BSidesSF 2026 “stereotype”

---

### 双层字节+行交错（BSidesSF 2026）

**模式（seeing-double）：** 两个 PNG 文件在字节级别交错为单个文件。字节级去交错后，所得图像的扫描行仍是交错的，需要第二轮行级去交错。

**步骤 1 — 字节去交错：**
```python
data = open('interleaved.ppnngg', 'rb').read()
file_a = bytes(data[i] for i in range(0, len(data), 2))  # Even bytes
file_b = bytes(data[i] for i in range(1, len(data), 2))  # Odd bytes
# file_a and file_b are valid PNGs
```

**步骤 2 — 行去交错（如需要）：**
```python
from PIL import Image
import numpy as np

img = np.array(Image.open('file_a.png'))
# Even lines form one sub-image, odd lines form another
sub1 = img[0::2]  # Lines 0, 2, 4, ...
sub2 = img[1::2]  # Lines 1, 3, 5, ...
Image.fromarray(sub1).save('final_a.png')
Image.fromarray(sub2).save('final_b.png')
```

**关键洞察：** 双层交错（先字节、后扫描行）意味着仅做单层去交错会得到乱码结果。可通过以下特征识别多层交错：(1) 去交错后的文件是有效图像但内容看起来“有条纹”或存在交替行伪影；(2) 文件扩展名给出提示（`.ppnngg` = 两个 PNG 交错）。

**检测：** 文件具有双重扩展名或不寻常扩展名。`file` 命令可能将其识别为 data 或某一种格式。提取偶/奇字节会产生有效的文件头（例如两半都以 PNG magic `89 50 4E 47` 开头）。

**参考：** BSidesSF 2026 “seeing-double”

---

### 多流视频容器隐写（BSidesSF 2026）

**模式（ads）：** 一个 MP4 视频容器包含多个视频流。默认流（0:0）正常播放，但第二个流（0:1）包含 flag。大多数播放器只显示第一个/默认流。次要流使用 AV1 编码，许多工具对其支持较差，增加了难度。

```bash
# Detect multiple streams
ffprobe -hide_banner flag.mp4
# Look for Stream #0:1 — a second video stream

# Extract second stream to its own file
ffmpeg -i flag.mp4 -map 0:1 -c copy second_stream.mp4

# Or extract just the first frame from stream 1
ffmpeg -i flag.mp4 -map 0:1 -frames:v 1 flag.jpg
```

**关键洞察：** MP4/MKV 容器可以容纳多个视频、音频和字幕轨道。大多数播放器默认使用流 0:0。始终运行 `ffprobe` 或 `mediainfo` 枚举所有流。ffmpeg 中的 `-map 0:N` 选项用于选择特定流。VLC 也可通过 Video → Video Track 菜单切换轨道。

**何时识别：** 题目提供视频文件，可见内容看似无关或为干扰项。`ffprobe` 显示多个 `Stream` 条目。检查 `handler_name` 等元数据字段是否有提示（如 “CTF Trickery”）。

**检测清单：**
1. `ffprobe -hide_banner file.mp4` — 统计 Stream 行数
2. `mediainfo file.mp4` — 检查轨道数
3. VLC → Video → Video Track → 尝试所有轨道

**参考：** BSidesSF 2026 “ads”

---

## 渐进式 PNG 分层 XOR 解密（OpenCTF 2016）

**模式（Progressive Encryption）：** PNG 包含标准 `IDAT` 块（粗粒度首次扫描）以及自定义 `scRT` 块。每个 `scRT` 块使用多字节密钥进行 XOR 加密。解密后显现另一个 `IDAT` 块和另一个 `scRT`，形成嵌套层。

1. 从 PNG 中提取自定义 `scRT` 块数据
2. 使用 xortool 猜测 XOR 密钥（图像数据预期最高频字节：`\xFF`）：
```bash
# Extract scRT chunk contents
python3 -c "
import struct
with open('image.png', 'rb') as f:
    data = f.read()
# Parse PNG chunks, find scRT
pos = 8  # skip PNG signature
while pos < len(data):
    length = struct.unpack('>I', data[pos:pos+4])[0]
    chunk_type = data[pos+4:pos+8]
    if chunk_type == b'scRT':
        with open('layer.bin', 'wb') as out:
            out.write(data[pos+8:pos+8+length])
    pos += 12 + length
"

# Guess XOR key
xortool -c ff layer.bin
# Output: key = 'nacho'
```

3. 解密并切分：解密数据包含一个有效 `IDAT` 块，后接另一个 `scRT`
4. 对每一层重复，直到所有 `scRT` 块都被解密
5. 重组：拼接 PNG 头 + 所有解密后的 `IDAT` 块 + `IEND`

**此挑战中的各层密钥：** `nacho`、`savages`、`president`、`kilobits`、`monkey`、`butler`

**捷径：** 在 GraphBitStreamer 中将原始 PNG 字节作为原始图像打开（32 bpp，宽度匹配原图）。弱 XOR 加密会保留视觉图案（类似 ECB 加密图像），使 flag 无需完整解密即可阅读。

**关键洞察：** 自定义 PNG 块（非标准 4 字母类型）常包含隐藏数据。PNG 规范允许任意 ancillary 块——解析器会忽略未知类型。当多层使用不同 XOR 密钥时，必须通过频率分析分别破解每一层。该捷径之所以有效，是因为短重复密钥的 XOR 会保留大尺度像素图案，类似 ECB 模式的视觉泄漏。

---

### 从视频中曲面玻璃反射重建 QR 码（PlaidCTF 2018）

**模式：** QR 码仅以玻璃球上的曲面反射形式出现在监控录像中（约 100px 宽）。需要人工重建：翻转、去畸变、识别为 Version 2（25x25）、解码格式字符串以确定 ECC 级别，并利用已知 flag 前缀修正初始数据字节，逐像素重建。

**步骤：**
1. 从视频提取最佳帧，裁剪反射区域
2. 水平翻转（镜面反射）并去畸变
3. 识别 QR 版本（25x25 = Version 2），解码格式位以获取 ECC 级别和掩码模式
4. 开始人工转录 25x25 网格像素
5. 初始解码失败时，使用已知明文（flag 前缀 “PCTF{”）修正前部数据字节
6. 高 ECC 级别（Q = 25% 恢复）可纠正剩余像素错误

```python
from PIL import Image
import numpy as np

# Step 1: Extract and flip the reflection
frame = Image.open('best_frame.png')
reflection = frame.crop((x1, y1, x2, y2))
flipped = reflection.transpose(Image.FLIP_LEFT_RIGHT)

# Step 2: Scale up for manual transcription
scaled = flipped.resize((500, 500), Image.NEAREST)
scaled.save('reflection_scaled.png')

# Step 3: Manual 25x25 grid transcription (Version 2 QR)
# After manual pixel identification, create the QR matrix
qr_matrix = np.zeros((25, 25), dtype=np.uint8)
# Fill in identified modules from visual inspection...
# qr_matrix[row][col] = 1  # dark module
# qr_matrix[row][col] = 0  # light module

# Step 4: Render as clean QR image for scanning
cell_size = 20
qr_img = Image.new('L', (25 * cell_size, 25 * cell_size), 255)
for r in range(25):
    for c in range(25):
        if qr_matrix[r][c]:
            for dy in range(cell_size):
                for dx in range(cell_size):
                    qr_img.putpixel((c * cell_size + dx, r * cell_size + dy), 0)
qr_img.save('reconstructed_qr.png')

# Step 5: Scan with zbarimg or use known prefix to fix errors
# zbarimg reconstructed_qr.png
```

**关键洞察：** 高 ECC 级别（Q 或 H）的 QR 码可容忍明显的重建误差。当 QR 码仅部分可见（反射、损坏、低分辨率）时，人工重建可识别的部分，用已知明文修正前部数据模块，再让 ECC 纠正其余部分。

---

### 通过 GIF 调色板篡改重建 QR 码（3DSCTF 2017）

包含 108,900 个单像素帧的 GIF。每帧像素数据相同但调色板条目不同。将调色板颜色映射为黑/白以重建 330x330 的 QR 码：

```python
from PIL import Image
gif = Image.open('challenge.gif')
width = int(gif.n_frames ** 0.5)  # sqrt(108900) = 330
pixels = []
for i in range(gif.n_frames):
    gif.seek(i)
    palette = gif.getpalette()
    # First palette entry: yellow=(255,255,0) or green=(0,255,0)
    pixels.append(0 if palette[0] > 128 else 255)  # black or white

out = Image.new('L', (width, width))
out.putdata(pixels)
out.save('qr.png')
# zbarimg qr.png
```

**关键洞察：** 像素数据相同但调色板不同的 GIF 帧通过调色板篡改编码二进制数据。帧数是完全平方数，给出隐藏图像的边长。每帧代表一个像素；调色板的第一个条目决定其颜色。当 GIF 的帧数异常多且数量为完全平方数时，检查基于调色板的编码。

---

### Angecryption：用 AES-CBC 将一个有效文件加密为另一个（34C3 CTF 2017）

基于 Ange Albertini 的技术：精心构造的 AES-CBC 密钥和 IV 可以将一个有效图像文件加密为另一个有效图像文件：

```python
from Crypto.Cipher import AES
key = bytes.fromhex('...')  # provided or recovered
iv = bytes.fromhex('...')
aes = AES.new(key, AES.MODE_CBC, iv)
encrypted = aes.encrypt(open('flag.png', 'rb').read())
# encrypted is ALSO a valid PNG (a mask image)
# Overlay the mask on the original to reveal hidden content
```

**关键洞察：** Angecryption 利用文件格式头部拥有足够自由度、可在选定密钥/IV 下经 AES-CBC 加密后仍保持有效的特性。该技术精心构造 IV，使解密“mask”文件头时产生有效的“flag”文件头。当你在题目中发现两个有效图像文件以及 AES 密钥/IV 时，尝试加密其中一个——结果可能是另一个，视觉比较即可揭示 flag。

---

### SVG 微坐标隐写（SharifCTF 8）

SVG 包含可见图形以及另一个 `<g>` 元素，其坐标值极小（如 450.xxxxx、835.xxxxx）。应用 SVG transform 放大查看：

```xml
<svg viewBox="448.75 834.69 2 2" width="2000" height="2000">
  <!-- or apply transform: -->
  <g transform="scale(200, 200) translate(-448.75, -834.69)">
    <!-- hidden content becomes visible -->
  </g>
</svg>
```

**关键洞察：** 具有很多小数位的 SVG 坐标隐藏了正常缩放比例下不可见的微尺度绘图。检查坐标值聚集在极小范围内的 `<g>` 元素。坐标的小数部分定义了隐藏图像。放大 100-1000 倍并平移至聚集中心即可显现。当 SVG 文件大小相对可见内容异常偏大时，检查 `<path>`、`<line>` 或 `<g>` 元素中的坐标精度。
