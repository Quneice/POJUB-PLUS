# CTF 取证 - 高级隐写（第 2 部分）

另请参见：[stego-advanced.md](stego-advanced.md)，了解音频隐写（FFT 频域、DTMF、SSTV、LSB 音频、音符、元数据编码、波形二进制、频谱图 QR）以及空白/归档编码。

## 目录
- [用于隐藏图像的视频帧累积（ASIS CTF Finals 2013）](#video-frame-accumulation-for-hidden-image-asis-ctf-finals-2013)
- [倒放音频隐藏消息（ASIS CTF Finals 2013）](#reversed-audio-hidden-message-asis-ctf-finals-2013)
- [用于隐藏内容的视频帧平均（SECCON 2015）](#video-frame-averaging-for-hidden-content-seccon-2015)
- [JPEG XL TOC 置换隐写（BSidesSF 2026）](#jpeg-xl-toc-permutation-steganography-bsidessf-2026)
- [Arnold 猫映射图像去置乱（Nuit du Hack 2017）](#arnolds-cat-map-image-descrambling-nuit-du-hack-2017)
- [高分辨率 SSTV 自定义 FM 解调（PlaidCTF 2017）](#high-resolution-sstv-custom-fm-demodulation-plaidctf-2017)
- [FFD9 之后的 MJPEG 额外字节隐写（PoliCTF 2017）](#mjpeg-extra-bytes-after-ffd9-steganography-polictf-2017)
- [带非默认 LSB 像素模式的 EXIF Zlib 数据（ASIS CTF Finals 2017）](#exif-zlib-data-with-non-default-lsb-pixel-pattern-asis-ctf-finals-2017)
- [PDF 交叉引用表隐蔽信道（SEC-T CTF 2017）](#pdf-cross-reference-table-covert-channel-sec-t-ctf-2017)
- [网络抓包中的 ANSI 转义码隐写（Square CTF 2017）](#ansi-escape-code-steganography-in-network-capture-square-ctf-2017)
- [用于图像恢复的逐像素 ECB 去重（BackdoorCTF 2017）](#pixel-wise-ecb-deduplication-for-image-recovery-backdoorctf-2017)
- [多色 QR 码二进制映射暴力破解（STEM CTF 2019）](#multi-color-qr-code-binary-mapping-brute-force-stem-ctf-2019)

---

## 用于隐藏图像的视频帧累积（ASIS CTF Finals 2013）

**模式：** 视频在不同屏幕位置短暂闪现小图像（图标、形状）。单帧看似随机，但将所有帧合成后，这些位置会描绘出隐藏图案（QR 码、文本、图像）。

**提取流程：**

1. 从视频中提取单个帧：
```bash
ffmpeg -i challenge.mp4 -vsync 0 frames/frame_%04d.png
```

2. 通过取所有像素值的最大值（或并集）合成所有帧：
```python
from PIL import Image
import os

frames_dir = 'frames'
frame_files = sorted(os.listdir(frames_dir))

# Load first frame as base
base = Image.open(os.path.join(frames_dir, frame_files[0])).convert('L')

# Accumulate: take maximum pixel value across all frames
import numpy as np
accumulated = np.array(base, dtype=np.float64)
for f in frame_files[1:]:
    frame = np.array(Image.open(os.path.join(frames_dir, f)).convert('L'), dtype=np.float64)
    accumulated = np.maximum(accumulated, frame)

result = Image.fromarray(accumulated.astype(np.uint8))
result.save('accumulated.png')
```

3. 替代方法：转换为 GIF，并在 GIMP 中删除黑色背景帧以查看所有叠加位置。

4. 清理显现出的图案（如 QR 码）——选择前景、扩展/收缩选区、填充、缩放到预期尺寸（如 Version 1 QR 为 21x21）：
```bash
# Scan for QR code
zbarimg accumulated.png
```

**关键洞察：** 当视频在看似随机的位置闪现物体时，合成所有帧。位置本身编码了隐藏数据——每帧为更大的图像贡献一个像素/单元格。转换为 GIF 以便在 GIMP 中逐帧检查，或使用 PIL/NumPy 对所有帧逐像素取最大值。

---

## 倒放音频隐藏消息（ASIS CTF Finals 2013）

**模式：** 音轨（独立存在或从视频提取）听起来杂乱或难以理解。倒放后会出现语音、数字或其他有意义的内容。

**提取与倒放：**
```bash
# Extract audio from video
ffmpeg -i challenge.mp4 -vn -acodec pcm_s16le audio.wav

# Reverse audio
sox audio.wav reversed.wav reverse
# Or: ffmpeg -i audio.wav -af areverse reversed.wav

# Play to hear hidden message
play reversed.wav
```

**替代方法：** 在 Audacity 中打开 -> Effect -> Reverse。聆听语音、数字或编码数据。

**关键洞察：** 倒放音频是最简单的音频隐写技术之一。如果音频听起来像杂乱语音且具有可辨认的节奏，先尝试倒放。隐藏内容通常是数字字符串（如 MD5 hash）或挑战下一步的指示。分别检查多媒体文件的音频和视频轨道。

---

## 用于隐藏内容的视频帧平均（SECCON 2015）

通过时间平均提取隐藏在多个视频帧中的内容：

```python
import numpy as np
from PIL import Image
import glob

frames = sorted(glob.glob('frames/*.png'))
N = len(frames)

# Accumulate frames as floating-point to preserve precision
acc = np.zeros(np.array(Image.open(frames[0])).shape, dtype=np.float64)
for f in frames:
    acc += np.array(Image.open(f), dtype=np.float64) / N

# Convert back to uint8
result = Image.fromarray(np.round(acc).astype(np.uint8))
result.save('averaged.png')
```

如果平均后的图像较淡，使用直方图均衡化增强对比度：

```python
from PIL import ImageOps
enhanced = ImageOps.equalize(result.convert('L'))
enhanced.save('enhanced.png')
```

**关键洞察：** 被运动、噪声或帧间快速变化遮蔽的内容在平均后会显现。先使用 `ffmpeg -i video.mp4 frames/%04d.png` 提取帧。适用于隐藏的 QR 码、文本和水印。

---

## JPEG XL TOC 置换隐写（BSidesSF 2026）

**模式（image-progress）：** JPEG XL 的目录（TOC）支持置换字段，可重排 AC 组（渐进扫描瓦片）在文件中的存储顺序。渐进解码期间的收敛顺序——随着在递增偏移处截断文件，哪些 256x256 瓦片最先出现——编码了 flag。

**解码方法：**
1. **渐进式截断：** 在递增的字节偏移处截断 JXL 文件（如每 1KB）
2. **解码每个截断文件：** 使用 `djxl` 解码每个截断文件
3. **测量瓦片收敛：** 将每个解码截断结果与完整解码对比，确定哪些 256x256 瓦片已收敛（与最终图像一致）
4. **读取收敛顺序：** 瓦片达到最终状态的顺序拼出 flag

```python
import subprocess
import numpy as np
from PIL import Image

# Full decode as reference
subprocess.run(['djxl', 'flag.jxl', 'full.png'])
full = np.array(Image.open('full.png'))
h, w = full.shape[:2]
tile_size = 256
tiles_x = (w + tile_size - 1) // tile_size
tiles_y = (h + tile_size - 1) // tile_size

# Track when each tile converges
converged = {}
jxl_data = open('flag.jxl', 'rb').read()

for offset in range(1000, len(jxl_data), 1000):
    # Write truncated file
    with open('/tmp/trunc.jxl', 'wb') as f:
        f.write(jxl_data[:offset])

    # Try to decode (may fail for very short truncations)
    result = subprocess.run(['djxl', '/tmp/trunc.jxl', '/tmp/trunc.png'],
                          capture_output=True)
    if result.returncode != 0:
        continue

    partial = np.array(Image.open('/tmp/trunc.png'))

    # Check which tiles match the full decode
    for ty in range(tiles_y):
        for tx in range(tiles_x):
            tile_id = ty * tiles_x + tx
            if tile_id in converged:
                continue
            y0, y1 = ty * tile_size, min((ty+1) * tile_size, h)
            x0, x1 = tx * tile_size, min((tx+1) * tile_size, w)
            if np.array_equal(partial[y0:y1, x0:x1], full[y0:y1, x0:x1]):
                converged[tile_id] = offset

# Sort tiles by convergence order
order = sorted(converged.items(), key=lambda x: x[1])
flag_chars = [chr(tile_id) for tile_id, _ in order]
print('Flag:', ''.join(flag_chars))
```

**替代方案 — 直接提取 TOC：**
```bash
# Modified djxl with debug prints can extract TOC permutation directly
# Look for the permutation array in the JXL frame header
# The TOC permutation maps: stored_order[i] -> logical_group[i]
# Inverse gives: logical_group -> stored_order (convergence priority)
```

**JPEG XL 渐进结构：**
- **DC 组：** 低频数据（最先收敛，给出模糊预览）
- **AC 组：** 高频细节，按 256x256 瓦片存储
- **TOC 置换：** 重排 AC 组的存储顺序——控制渐进加载时哪些瓦片先获得细节
- **Lehmer 码：** JXL 在 TOC 头中以 Lehmer 码序列编码该置换

**关键洞察：** JPEG XL 的 TOC 置换是渐进渲染优化的合法特性（优先处理重要图像区域）。作为隐写信道，它是不可见的——无论置换如何，完整解码后的图像看起来完全相同。只有观察渐进收敛顺序才能揭示隐藏数据，这需要在多个点截断文件。

**检测：** JXL 文件在渐进渲染时瓦片以不寻常顺序出现（如拼出文本）。题目提到 “progressive”、“convergence”或“order matters”。

**参考：** BSidesSF 2026 “image-progress”

---

## Arnold 猫映射图像去置乱（Nuit du Hack 2017）

Arnold 猫映射是一种周期性混沌保面积变换——迭代足够多次会还原原始图像。当图像看起来被噪声状图案置乱，但保留了正确的尺寸和颜色直方图时，应怀疑是猫映射置乱。

```python
from PIL import Image
import numpy as np

img = np.array(Image.open('scrambled.png'))
N = img.shape[0]  # Must be square

def arnold_cat_map(image, n):
    """Apply Arnold's Cat Map transformation"""
    result = np.zeros_like(image)
    for x in range(n):
        for y in range(n):
            nx = (2*x + y) % n
            ny = (x + y) % n
            result[nx, ny] = image[x, y]
    return result

# Iterate until original image reappears (period depends on N)
current = img.copy()
for i in range(1, N * N):
    current = arnold_cat_map(current, N)
    Image.fromarray(current).save(f'frame_{i:04d}.png')
    # Check if we've returned to original (or visually inspect)
```

**关键洞察：** Arnold 猫映射是周期的：周期是 `[[2,1],[1,1]]` 在 `GL(2, Z_N)` 中的乘法阶——对于本文档中的映射，N=3 得 4，N=5 得 10，N=6 得 12，N=7 得 8（均不整除 `3*N`），而 2 的幂次 N >= 8 会坍缩为 `3*N/4`（16 -> 12，32 -> 24，64 -> 48，128 -> 96，256 -> 192）。实践中只需迭代正向变换直到图像重复（上界为矩阵的阶，可通过反复平方并与单位矩阵比较求得）；对于大图像，分析性地计算阶，而不是暴力枚举每一帧。

**检测：** 看起来像均匀置乱噪声、但具有合理颜色分布的方形图像。题目提到 “cat”、“Arnold”、“chaotic”或“permutation”。

---

## 高分辨率 SSTV 自定义 FM 解调（PlaidCTF 2017）

当 WAV 文件包含高于标准采样率的 SSTV 信号（如 96kHz 对比标准 2.3kHz 带宽）时，标准 SSTV 解码器会在高频内容上失败。请使用自定义 FM 解调。

```python
# Method 1: GNU Radio
# Hilbert Transform -> Quadrature Demod -> low-pass filter

# Method 2: Manual arccos + derivative (handles clipping)
import numpy as np
from scipy.io import wavfile

rate, data = wavfile.read('signal.wav')
# Normalize to [-1, 1]
data = data / np.max(np.abs(data))
# Clamp to valid arccos range
data = np.clip(data, -0.999, 0.999)
# Instantaneous frequency via arccos derivative
phase = np.arccos(data)
freq = np.diff(phase) * rate / (2 * np.pi)
# Map frequency to pixel intensity (1500-2300Hz typical SSTV range)
pixels = np.clip((freq - 1500) / 800 * 255, 0, 255).astype(np.uint8)
```

**关键洞察：** 标准 SSTV 解码器（QSSTV、MMSSTV）假定标准带宽（约 2.3kHz）。高采样率录音可能包含更宽带宽的信号，而这些解码器会将其截断。通过 `arccos` + 微分进行手动 FM 解调（避免希尔伯特变换在削波信号上的伪影）可恢复完整频率范围。

**检测：** WAV 文件采样率异常高（48kHz、96kHz），标准 SSTV 解码器输出乱码或不完整。频谱图显示频率调制信号结构。

---

## FFD9 之后的 MJPEG 额外字节隐写（PoliCTF 2017）

MJPEG 视频帧在 JPEG 图像结束标记（FFD9）后包含额外字节，将数据隐藏在填充区中。

```python
# Split MJPEG into individual frames
frames = open('video.mjpeg', 'rb').read().split(b'\xff\xd8')

hidden = b""
for frame in frames:
    if not frame: continue
    frame = b'\xff\xd8' + frame
    # Find JPEG EOI marker
    eoi = frame.find(b'\xff\xd9')
    if eoi != -1:
        extra = frame[eoi + 2:]  # bytes after FFD9
        if extra:
            hidden += extra

print(hidden.decode(errors='ignore'))
```

**关键洞察：** JPEG 解码器在 FFD9（End of Image）标记处停止并忽略尾随字节。在 MJPEG 流中，每帧都是完整的 JPEG——在每帧 FFD9 后附加 1 个以上额外字节即可创建对视频播放器不可见的隐蔽信道。

**检测：** MJPEG 文件的单个帧比预期略大。对原始 MJPEG 运行 `binwalk` 可能显示重复的 JPEG 头。Hex dump 显示 FFD9 与下一个 FFD8 之间存在非零数据。

---

## 带非默认 LSB 像素模式的 EXIF Zlib 数据（ASIS CTF Finals 2017）

JPG 的 EXIF `ImageDescription` 字段包含先经 zlib 压缩再 base64 编码的数据。base64 解码后通过 `\x78\x9C` zlib magic 字节检测。解压后，提示指向 Stegano Python 库及用于非连续像素选择（位置 1、3、6、10、...）的 `triangular_numbers` 生成器。

```bash
# Step 1: Extract EXIF ImageDescription
exiftool -ImageDescription image.jpg
# Or:
python3 -c "
from PIL import Image
img = Image.open('image.jpg')
desc = img._getexif()[270]  # Tag 270 = ImageDescription
print(repr(desc))
"

# Step 2: Base64-decode, then zlib-decompress
python3 -c "
import base64, zlib
desc = '<exif_description_value>'
decoded = base64.b64decode(desc)
print(zlib.decompress(decoded).decode())
"

# Step 3: Extract hidden data using Stegano with triangular_numbers generator
python3 -c "
from stegano import lsb
from stegano.lsb import generators
print(lsb.reveal('image.png', generators.triangular_numbers()))
"
```

**关键洞察：** 标准 LSB 工具（zsteg、stegsolve）在非连续像素模式下会失败。Stegano 库支持自定义生成器；始终检查 EXIF 元数据以获取使用哪种生成器的提示。`\x78\x9C` 字节是 deflate magic——zlib 压缩内容的可靠指示。

---

## PDF 交叉引用表隐蔽信道（SEC-T CTF 2017）

PDF xref 表条目的 generation number 通常为 0（活动对象）或 65535（空闲/已删除）。非标准 generation number 编码数据：按顺序读取每个非零且非 65535 的 generation number，将其解释为 hex -> ASCII 字符（可能需要反转字符串）。

```bash
# Inspect raw xref entries with pdf-parser.py
python pdf-parser.py --stats suspicious.pdf
python pdf-parser.py --type /XRef suspicious.pdf

# Or read the raw xref table directly
python3 -c "
with open('suspicious.pdf', 'rb') as f:
    data = f.read().decode('latin-1')

# Find xref section
xref_idx = data.rfind('xref')
xref_section = data[xref_idx:xref_idx+2000]
gen_numbers = []
for line in xref_section.splitlines():
    parts = line.split()
    if len(parts) == 3 and parts[2] in ('n', 'f'):
        gen = int(parts[1])
        if gen not in (0, 65535):
            gen_numbers.append(gen)

# Convert hex values to ASCII
flag = bytes.fromhex(''.join(f'{g:02x}' for g in gen_numbers)).decode()
print(flag)
# Also try reversed: print(flag[::-1])
"
```

**关键洞察：** PDF xref generation number 很少被查看器校验，使其成为低噪声的隐写信道。任何不是 0（活动）或 65535（已删除）的值都可疑。使用 `pdf-parser.py --raw` 检查未经解析器标准化的原始 xref 条目。

---

## 网络抓包中的 ANSI 转义码隐写（Square CTF 2017）

网络数据包数据包含 ANSI 转义序列（颜色码、光标移动）。原始 hex 和 strings 工具显示乱码。将原始字节通过终端分页器（`more`、`less -r`）渲染转义码——flag 将以彩色或定位文本显现。

```bash
# Extract raw TCP stream payload
tshark -r capture.pcap -q -z "follow,tcp,raw,0" | \
  tail -n +7 | tr -d '\n' | xxd -r -p > stream.bin

# Render ANSI escape codes (simplest approach)
more stream.bin
# or
cat stream.bin | less -r

# Alternative: extract data field directly
tshark -r capture.pcap -T fields -e data | xxd -r -p | more
```

可识别的 ANSI 转义模式：
- `\x1b[<n>m` — 颜色/属性码
- `\x1b[<row>;<col>H` — 光标位置
- `\x1b[<n>A/B/C/D` — 光标移动（上/下/右/左）

**关键洞察：** ANSI 转义序列编码的视觉信息只有通过终端渲染才能显现。如果内容看起来像终端输出，始终尝试 `more` 或 `less -r`。光标定位序列可以拼出只有在终端上才正确显示的文本。

---

## 用于图像恢复的逐像素 ECB 去重（BackdoorCTF 2017）

图像通过将每个像素值替换为其 hash 来加密（ECB 模式像素加密）。由于像素值空间很小（灰度 256 种，或有限调色板），可预先计算 hash 到像素的查找表，并将每个 hash 值映射回原始像素。

```python
from PIL import Image
import hashlib

img = Image.open('encrypted.png').convert('L')  # Grayscale
pixels = list(img.getdata())

# Build lookup table: hash(pixel) -> pixel value
# The encryption maps each unique pixel value to a unique hash
# Since the space is small (256 values), enumerate all possible originals
lookup = {}
for original_val in range(256):
    # Determine which hash function was used (MD5, SHA1, etc.)
    h = hashlib.md5(bytes([original_val])).hexdigest()
    lookup[h] = original_val

# Reconstruct: each "pixel" in encrypted image is actually a hash index
# For palette-based images, map color index -> original pixel
unique_colors = list(set(pixels))
color_map = {}
for i, color in enumerate(unique_colors):
    # ECB: identical pixels -> identical cipher values
    # Count unique values to confirm small space
    pass

# Simpler: if encrypted values are small integers (0-255 remapped)
# The structure is preserved — just find the right permutation
reconstructed = Image.new('L', img.size)
# Map each encrypted value back using the lookup
```

**关键洞察：** ECB 模式像素加密会因相同明文像素产生相同密文而泄漏结构。由于灰度值仅有 256 种可能，完整查找表极易预先计算。加密图像会呈现与原图相同的形状/边缘——可辨认的结构可确认是 ECB 模式。

---

## 多色 QR 码二进制映射暴力破解（STEM CTF 2019）

**模式：** 类 QR 图像使用 N 种颜色而非黑/白。有效 QR 码只需要两种状态（黑=1，白=0），因此每种颜色必须映射到其中之一。对于 N 个非平凡颜色，遍历所有 2^N 种二进制划分并尝试解码每个候选。典型 N=6 会产生 64 个候选；其中常有 3 个能解码（QR 纠错中内置的冗余）。

```python
from PIL import Image
from itertools import product
import subprocess, os

img = Image.open('QvR.png').convert('RGB')
px = img.load()
w, h = img.size

# Collect distinct non-pure colors (ignore black/white which are unambiguous)
palette = set()
for y in range(h):
    for x in range(w):
        c = px[x, y]
        if c not in ((0, 0, 0), (255, 255, 255)):
            palette.add(c)
palette = sorted(palette)                       # deterministic order
print(f'{len(palette)} variable colors -> {2**len(palette)} attempts')

for bits in product([0, 1], repeat=len(palette)):
    mapping = dict(zip(palette, bits))
    out = Image.new('1', (w, h), 1)
    op = out.load()
    for y in range(h):
        for x in range(w):
            c = px[x, y]
            if c == (0, 0, 0):       v = 0
            elif c == (255, 255, 255): v = 1
            else:                     v = mapping[c]
            op[x, y] = v
    fn = f'try_{"".join(map(str, bits))}.png'
    out.save(fn)
    r = subprocess.run(['zbarimg', '-q', fn], capture_output=True, text=True)
    if r.stdout.strip():
        print(fn, '->', r.stdout.strip())
```

**关键洞察：** QR 码严格是二值的——任何“看起来像”QR 的多色图像都隐藏了 2^N 种着色。由于 QR 具有强力的 Reed-Solomon 纠错，多种划分都能解码（每种在同一物理网格中携带不同消息）。始终尝试所有 2^N 种映射；当 N<=8 时暴力计算微不足道，`zbarimg` 会自动过滤出有效结果。

**参考：** STEM CTF: Cyber Challenge 2019 — QvR Code，writeup 13375
