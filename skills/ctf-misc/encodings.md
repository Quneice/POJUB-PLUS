# CTF Misc - 编码与媒体

## 目录
- [常见编码](#common-encodings)
  - [Base64](#base64)
  - [Base32](#base32)
  - [Hex](#hex)
  - [IEEE 754 浮点编码](#ieee-754-floating-point-encoding)
  - [UTF-16 字节序反转（LACTF 2026）](#utf-16-endianness-reversal-lactf-2026)
  - [BCD（二进制编码十进制）编码（VuwCTF 2025）](#bcd-binary-coded-decimal-encoding-vuwctf-2025)
  - [多层编码检测（0xFun 2026）](#multi-layer-encoding-detection-0xfun-2026)
  - [URL 编码](#url-encoding)
  - [ROT13 / 凯撒密码](#rot13--caesar)
  - [凯撒密码暴力破解](#caesar-brute-force)
- [二维码](#qr-codes)
  - [基本命令](#basic-commands)
  - [二维码结构](#qr-structure)
  - [修复受损二维码](#repairing-damaged-qr)
  - [定位图案模板](#finder-pattern-template)
  - [二维码分块重组（LACTF 2026）](#qr-code-chunk-reassembly-lactf-2026)
  - [通过索引目录重组二维码分块（UTCTF 2026）](#qr-code-chunk-reassembly-via-indexed-directories-utctf-2026)
- [多级 URL 编码链（UTCTF 2026）](#multi-stage-url-encoding-chain-utctf-2026)
- [深奥语言](#esoteric-languages)
  - [Whitespace 语言解析器（BYPASS CTF 2025）](#whitespace-language-parser-bypass-ctf-2025)
  - [自定义 Brainfuck 变体（主题化 esolang）](#custom-brainfuck-variants-themed-esolangs)
  - [多层深奥语言链（Break In 2016）](#multi-layer-esoteric-language-chains-break-in-2016)
- [base65536 CJK Unicode 二进制编码（IceCTF 2018）](#base65536-cjk-unicode-binary-encoding-icectf-2018)

另见：[encodings-advanced.md](encodings-advanced.md) - Verilog/HDL、格雷码、二叉树编码、RTF 自定义标签、SMS PDU 解码、多编码求解器、UTF-9、像素二进制编码、十六进制数独 + 二维码、TOPKEK、MaxiCode

---

## 常见编码

### Base64
```bash
echo "encoded" | base64 -d
# Charset: A-Za-z0-9+/=
```

### Base32
```bash
echo "OBUWG32DKRDHWMLUL53TI43OG5PWQNDSMRPXK3TSGR3DG3BRNY4V65DIGNPW2MDCGFWDGX3DGBSDG7I=" | base32 -d
# Charset: A-Z2-7= (no lowercase, no 0,1,8,9)
```

### Hex
```bash
echo "68656c6c6f" | xxd -r -p
```

### IEEE 754 浮点编码

当以原始 IEEE 754 字节查看时能编码 ASCII 文本的数字：

```python
import struct

values = [240600592, 212.2753143310547, 2.7884192016691608e+23]

# Each float32 packs to 4 ASCII bytes
for v in values:
    packed = struct.pack('>f', v)  # Big-endian single precision
    print(f"{v} -> {packed}")      # b'Meta', b'CTF{', b'fl04'

# For double precision (8 bytes per value):
# struct.pack('>d', v)
```

**关键洞察：** 如果题目给出一串数字（整数、小数、科学计数法混合），尝试把每个数字打包为 IEEE 754 float32（`struct.pack('>f', v)`）——这 4 个字节通常能拼出 ASCII 文本。

### UTF-16 字节序反转（LACTF 2026）

**模式（endians）：** 文本"变成了日语"——由 UTF-16 字节序不匹配导致的乱码。

**修复：** 反转编码/解码顺序：
```python
# If encoded as UTF-16-LE but decoded as UTF-16-BE:
fixed = mojibake.encode('utf-16-be').decode('utf-16-le')

# If encoded as UTF-16-BE but decoded as UTF-16-LE:
fixed = mojibake.encode('utf-16-le').decode('utf-16-be')
```

**识别：** 文本显示为 CJK 字符（日语/中文），题目提到 "translation" 或 "endian"。

### BCD（二进制编码十进制）编码（VuwCTF 2025）

**模式：** 题目名称暗示比例（例如 "1.5x" = 1.5:1 的字节比例）。每个半字节编码一个十进制数字。

```python
def bcd_decode(data):
    """Decode BCD: each byte = 2 decimal digits."""
    return ''.join(f'{(b>>4)&0xf}{b&0xf}' for b in data)

# Then convert decimal string to ASCII
ascii_text = ''.join(chr(int(decoded[i:i+2])) for i in range(0, len(decoded), 2))
```

### 多层编码检测（0xFun 2026）

**模式（139 steps）：** 递归解码，其间用 troll flag 作为诱饵。

**关键规则：** 当数据全部是十六进制字符（0-9、a-f）时，要**优先按十六进制**解码，而不是 base64（base64 也接受这些字符）。通过魔数区分压缩格式：**zlib** `78 01`/`78 9c`、**gzip** `1f 8b`、**bz2** `42 5a 68`（`BZh`）、**lzma/xz** `fd 37 7a 58 5a 00`。

```python
import base64, zlib, gzip, bz2, lzma

def try_xor(data, key_hint='flag'):
    """Single-byte brute 256 + repeating-key hint; xor_flag heuristic."""
    raw = data.encode() if isinstance(data, str) else data
    best = None
    # First pass: exact hint match (case-sensitive) — avoids FLAG false positive
    # (e.g. key 0x20 maps FLAG->flag; exact pass prefers the true key).
    for key in range(256):
        decoded = bytes(b ^ key for b in raw)
        if key_hint and decoded.count(key_hint.encode()) > 0:
            return decoded
    # Second pass: case-insensitive flag + printable fallback
    for key in range(256):
        decoded = bytes(b ^ key for b in raw)
        printable = all(32 <= b < 127 or b in b'\n\r\t' for b in decoded[:64]) if decoded else False
        if printable and b'flag' in decoded.lower():
            return decoded
        if printable and best is None:
            best = decoded
    # repeating-key hint (key_hint as repeating key)
    if key_hint:
        kh = key_hint.encode()
        decoded = bytes(b ^ kh[i % len(kh)] for i, b in enumerate(raw))
        if b'flag{' in decoded or b'CTF{' in decoded:
            return decoded
    return best

def _as_text(raw: bytes):
    """Decode only for str-only passes; return None if not text-safe."""
    try:
        return raw.decode('ascii')
    except UnicodeDecodeError:
        return None

def auto_decode(data):
    # Keep raw bytes across passes — never lossy-decode mid-chain with
    # errors='replace' (that corrupts the next pass's input). Text-only
    # decoders (hex/base64) run on the ASCII view; compression/xor run on bytes.
    raw = data.encode() if isinstance(data, str) else bytes(data)
    while True:
        text = _as_text(raw)
        s = text.strip() if text is not None else None
        if s is not None and s.startswith('REAL_DATA_FOLLOWS:'):
            raw = s.split(':', 1)[1].encode()
            continue
        # Distinguish zlib (78 01/78 9c) vs gzip (1f 8b) vs bz2 vs lzma magic before text decoders
        if raw.startswith(b'\x78\x01') or raw.startswith(b'\x78\x9c'):  # zlib
            try:
                raw = zlib.decompress(raw)
                continue
            except Exception:
                pass
        if raw.startswith(b'\x1f\x8b'):  # gzip 1f 8b
            try:
                raw = gzip.decompress(raw)
                continue
            except Exception:
                pass
        if raw.startswith(b'BZh'):  # bz2
            try:
                raw = bz2.decompress(raw)
                continue
            except Exception:
                pass
        if raw.startswith(b'\xfd7zXZ\x00'):  # lzma/xz
            try:
                raw = lzma.decompress(raw)
                continue
            except Exception:
                pass
        # xor branch — try_xor(data, key_hint='flag') single-byte brute 256 + repeating-key hint
        # (two-pass: exact hint first, then case-insensitive printable fallback)
        xor_res = try_xor(raw, key_hint='flag')
        if xor_res is not None and xor_res != raw and b'flag' in xor_res.lower():
            raw = xor_res
            continue
        # Prioritize hex when ambiguous — hex-first rule (str-only passes)
        if s is not None and len(s) % 2 == 0 and len(s) > 0 and all(c in '0123456789abcdefABCDEF' for c in s):
            try:
                raw = bytes.fromhex(s)
                continue
            except Exception:
                pass
        if s is not None and len(s) % 4 == 0 and set(s) <= set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='):
            try:
                raw = base64.b64decode(s)
                continue
            except Exception:
                pass
        break
    return raw
```

**忽略 troll flag**——检查是否存在 "keep decoding" 或 "REAL_DATA_FOLLOWS:" 标记。

> **CyberChef Magic 验证：** 把剩余字节粘贴到 CyberChef 的 *Magic* 操作中——它会暴力尝试相同的 xor/base/压缩栈，并确认手动 `auto_decode` 链的结果。用 Magic 的 intensity 滑块来复现十六进制优先规则。

### URL 编码
```python
import urllib.parse
urllib.parse.unquote('hello%20world')
```

### ROT13 / 凯撒密码
```bash
echo "uryyb" | tr 'a-zA-Z' 'n-za-mN-ZA-M'
```

**ROT13 特征：** `gur` = "the"，`synt` = "flag"

### 凯撒密码暴力破解
```python
text = "Khoor Zruog"
for shift in range(26):
    decoded = ''.join(
        chr((ord(c) - 65 - shift) % 26 + 65) if c.isupper()
        else chr((ord(c) - 97 - shift) % 26 + 97) if c.islower()
        else c for c in text)
    print(f"{shift:2d}: {decoded}")
```

---

## 二维码

### 基本命令
```bash
zbarimg qrcode.png           # Decode
zbarimg -S*.enable qr.png    # All barcode types
qrencode -o out.png "data"   # Encode
```

### 二维码结构

**定位图案（3 个角）：** 左上、右上、左下的 7x7 模块

**版本公式：** 每边 `(version * 4) + 17` 个模块

### 修复受损二维码

```python
from PIL import Image
import numpy as np

img = Image.open('damaged_qr.png')
arr = np.array(img)

# Convert to binary
gray = np.mean(arr, axis=2)
binary = (gray < 128).astype(int)

# Find QR bounds
rows = np.any(binary, axis=1)
cols = np.any(binary, axis=0)
rmin, rmax = np.where(rows)[0][[0, -1]]
cmin, cmax = np.where(cols)[0][[0, -1]]

# Check finder patterns
qr = binary[rmin:rmax+1, cmin:cmax+1]
print("Top-left:", qr[0:7, 0:7].sum())  # Should be ~25
```

### 定位图案模板
```python
finder_pattern = [
    [1,1,1,1,1,1,1],
    [1,0,0,0,0,0,1],
    [1,0,1,1,1,0,1],
    [1,0,1,1,1,0,1],
    [1,0,1,1,1,0,1],
    [1,0,0,0,0,0,1],
    [1,1,1,1,1,1,1],
]
```

### 二维码分块重组（LACTF 2026）

**模式（error-correction）：** 二维码被切成网格状分块（例如 5x5 个 9x9 像素块），并被打乱顺序。

**求解方法：**
1. **固定已知分块：** 利用结构图案——定位图案（3 个角）、定时图案、校正图案——放置约 50% 的分块
2. **提取码字约束：** 对每个候选 payload 长度，利用 QR 规范识别在不同编码下保持不变的像素
3. **回溯搜索：** 在像素约束下分配剩余分块，直到二维码成功解码

**工具：** `segno`（Python 二维码库）、`zbarimg` 用于解码。

### 通过索引目录重组二维码分块（UTCTF 2026）

**模式（QRecreate）：** 二维码被切成带编号的分块，存放在不同目录中。目录名以 base64 编码分块索引（例如 `MDAx` → `001` → 索引 1）。

**求解方法：**
1. 将每个目录名从 base64 解码，得到数字索引
2. 按解码后的索引排序分块
3. 排列成网格（例如 100 块 → 10x10），拼接成单张图片
4. 解码重建出的二维码

```python
import os, base64, math
from PIL import Image

# 1. Decode directory names to get indices
chunks = []
for dirname in os.listdir('chunks/'):
    index = int(base64.b64decode(dirname).decode())
    tile = Image.open(f'chunks/{dirname}/tile.png')
    chunks.append((index, tile))

# 2. Sort by index and arrange in grid
chunks.sort(key=lambda x: x[0])
n = len(chunks)
side = int(math.isqrt(n))
tile_w, tile_h = chunks[0][1].size

canvas = Image.new("RGB", (side * tile_w, side * tile_h), (255, 255, 255))
for i, (_, tile) in enumerate(chunks):
    r, c = divmod(i, side)
    canvas.paste(tile, (c * tile_w, r * tile_h))

canvas.save('reconstructed_qr.png')
# 3. Decode with zbarimg or pyzbar
```

**关键洞察：** 与 LACTF 变体（分块被打乱，需要结构分析）不同，带索引的分块只需要排序即可。难点在于认出目录名是 base64 编码的索引。当文件夹名看起来像随机字符串时，对其运行 `base64 -d` 检查。

---

## 多级 URL 编码链（UTCTF 2026）

**模式（Breadcrumbs）：** Flag 隐藏在一串 URL 之后，每个 URL 的编码方式都不同。沿着面包屑线索访问外部资源（GitHub Gists、Pastebin 等），在每一跳进行解码。

**每一跳的常见编码层：**
1. **Base64** → 指向下一个资源的 URL
2. **Hex** → 指向下一个资源的 URL（例如 `68747470733a2f2f...` = `https://...`）
3. **ROT13** → 最终的 flag

**解码工作流：**
```python
import base64, codecs

# Hop 1: Base64
hop1 = "aHR0cHM6Ly9naXN0Lmdp..."
url2 = base64.b64decode(hop1).decode()

# Hop 2: Hex-encoded URL
hop2 = "68747470733a2f2f..."
url3 = bytes.fromhex(hop2).decode()

# Hop 3: ROT13-encoded flag
hop3 = "hgsynt{...}"
flag = codecs.decode(hop3, 'rot_13')
```

**关键洞察：** 每个资源都包含关于下一种编码的提示（例如 "Three letters follow" 暗示 3 字符编码，如 hex）。留意周围文本（诗歌、注释、文件名）中指示编码类型的上下文线索。

**检测：** 题目提到 "trail"、"breadcrumbs"、"follow" 或 "scavenger hunt"。第一个资源中包含看起来像编码数据的内容，而不是直接的 flag。

---

## 深奥语言

| 语言 | 模式 |
|----------|---------|
| Brainfuck | `++++++++++[>+++++++>` |
| Whitespace | 仅空格、制表符、换行（或 S/T/L 替换） |
| Ook! | `Ook. Ook? Ook!` |
| Malbolge | 极度混淆 |
| Piet | 基于图像 |

### Whitespace 语言解析器（BYPASS CTF 2025）

**模式（Whispers of the Cursed Scroll）：** 文件仅包含 S（空格）、T（制表符）、L（换行）字符——或其可见替代字符。这是一个基于栈的虚拟机（VM），带有 PUSH、OUTPUT 和 EXIT 指令。

**指令集（IMP = Instruction Modification Parameter，指令修改参数）：**
| 指令 | 编码 | 动作 |
|-------------|----------|--------|
| PUSH | `S S` + 符号 + 二进制 + `L` | 将数字压入栈（S=0，T=1，L=终止符） |
| OUTPUT CHAR | `T L S S` | 弹出栈顶，按 ASCII 字符打印 |
| EXIT | `L L L` | 停止程序 |

```python
def solve_whitespace(content):
    # Convert to S/T/L tokens (handle both raw whitespace and visible chars)
    if any(c in content for c in 'STL'):
        code = [c for c in content if c in 'STL']
    else:
        code = [{'\\s': 'S', '\\t': 'T', '\\n': 'L'}.get(c, '') for c in content]
        code = [c for c in code if c]

    stack, output, i = [], "", 0

    while i < len(code):
        if code[i:i+2] == ['S', 'S']:  # PUSH
            i += 2
            sign = 1 if code[i] == 'S' else -1
            i += 1
            val = 0
            while i < len(code) and code[i] != 'L':
                val = (val << 1) + (1 if code[i] == 'T' else 0)
                i += 1
            i += 1  # skip terminator L
            stack.append(sign * val)
        elif code[i:i+4] == ['T', 'L', 'S', 'S']:  # OUTPUT CHAR
            i += 4
            if stack:
                output += chr(stack.pop())
        elif code[i:i+3] == ['L', 'L', 'L']:  # EXIT
            break
        else:
            i += 1

    return output
```

**识别：** 文件只含空白字符，或题目提到 "invisible code"、"blank page"，或使用 S/T/L 替换。可尝试 [Whitespace 在线解释器](https://vii5ard.github.io/whitespace/) 快速测试。

---

### 自定义 Brainfuck 变体（主题化 esolang）

**模式：** 文件包含重复的主题词（例如 "arch"、"linux"、"btw"），用来代替 Brainfuck 操作符。常见于 Easy/Misc 类 CTF 题目。

**识别：**
- 文件是 ASCII 文本，包含很长的重复单词行
- 词汇量很小（5-8 个不同单词）
- 其中一个单词作为行终止符出现（映射到 `.` 输出）
- 两个单词用于递增/递减（其中一个每行重复很多次）
- 这些单词通常与某个梗或主题相关（例如 "I use Arch Linux BTW"）

**需要映射的标准 Brainfuck 操作：**
| 操作 | 含义 | 典型模式 |
|----|---------|-----------------|
| `+` | 递增单元格 | 重复最多的单词（决定取值） |
| `-` | 递减单元格 | 重复第二多的单词 |
| `>` | 指针右移 | 短单词，单独出现或与 `.` 一起出现 |
| `<` | 指针左移 | 与 `>` 单词成对出现 |
| `[` | 循环开始 | 出现在行首，并伴有对应的 `]` |
| `]` | 循环结束 | 出现在与 `[` 相同的行尾 |
| `.` | 输出字符 | 行终止符单词 |

**求解方法：**
```python
from collections import Counter
words = content.split()
freq = Counter(words)
# Most frequent = likely + or -, line-ender = likely .

# Map words to BF ops, translate, run standard BF interpreter
mapping = {'arch': '+', 'linux': '-', 'i': '>', 'use': '<',
           'the': '[', 'way': ']', 'btw': '.'}
bf = ''.join(mapping.get(w, '') for w in words)
# Then execute bf string with a standard Brainfuck interpreter
```

**真实例子（0xL4ugh CTF - "iUseArchBTW"）：** `.archbtw` 扩展名，"I use Arch Linux BTW" 梗主题。

**提示：** 如果输出不是 ASCII，尝试交换 `+`/`-` 或 `>`/`<`。验证输出是否以已知 flag 格式开头。

---

### 多层深奥语言链（Break In 2016）

赛题可能叠加多种深奥语言，需要按顺序解释执行：

1. **Piet：** 使用彩色像素块的视觉编程语言。把 PNG 图片作为代码执行：
```bash
npiet challenge.png         # npiet interpreter
# Or: java -jar PietDev.jar challenge.png
```

2. **Malbolge：** 极其困难的深奥语言。解码上一层的输出：
```bash
# Piet output → base64 decode → Malbolge source
echo "piet_output" | base64 -d > program.mal
malbolge program.mal        # Or use online interpreter
```

常见的深奥语言链：Piet → base64 → Malbolge、Brainfuck → Ook → Whitespace、JSFuck → 标准 JS。

**关键洞察：** 当 PNG 文件不包含明显的视觉隐写时，尝试将其解释为 Piet 代码。用 `file` 加目视检查识别第一层，然后依次解码。

---

## base65536 CJK Unicode 二进制编码（IceCTF 2018）

**模式：** 看起来像一面中文字符（CJK Unified Ideographs）墙的数据块，实际上是 **base65536** 编码：每个字符携带两个字节的数据，把 0x0000..0xFFFF 映射到 65,536 个 Unicode 码点中挑选出的一个子集。通过 `file` 报告 "Unicode text, UTF-8" 且大部分是 CJK 码点来识别；使用 `base65536` npm 包或 Python 移植版解码。

```bash
# Node.js / npm path
npm install -g base65536
echo -n "宝䀈䀋..." | base65536 --decode > out.bin

# Python port
pip install base65536
python3 - <<'PY'
import base65536, sys
sys.stdout.buffer.write(base65536.decode(open("blob.txt").read()))
PY > out.bin

file out.bin
# common outcome: "Zip archive data" or "ELF 64-bit"
```

**关键洞察：** base64 把 3 字节扩展为 4 个字符；base65536 把 2 字节扩展为 1 个 *Unicode 码点*，而且由于一个码点在 UTF-8 中渲染为 1–4 字节，编码后的流在磁盘上实际上*膨胀*约 2 倍——但视觉上看起来很紧凑，这正是 CTF 的障眼法。任何在基本多文种平面上缺乏变化、以 CJK、谚文或藏文为主的 Unicode 文本墙都值得怀疑。对于相关技巧，也检查一下 base1024（BMP）、base2048、base4096 和 base32768。

**参考：** IceCTF 2018——Rabbit Hole，writeup 11421
