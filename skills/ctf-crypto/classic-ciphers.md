# CTF Crypto - 经典密码

## 目录
- [Vigenere 密码](#vigenere-cipher)
- [Atbash 密码](#atbash-cipher)
- [Polybius 方阵密码（Qiwi-Infosec 2016）](#polybius-square-cipher-qiwi-infosec-2016)
- [带旋转轮的替换密码](#substitution-cipher-with-rotating-wheel)
- [用 Kasiski 检验确定密钥长度](#kasiski-examination-for-key-length)
- [XOR 变体](#xor-variants)
  - [通过频率分析恢复多字节 XOR 密钥](#multi-byte-xor-key-recovery-via-frequency-analysis)
  - [级联 XOR（首字节暴力破解）](#cascade-xor-first-byte-brute-force)
  - [带旋转的 XOR：2 的幂次位隔离（Pragyan 2026）](#xor-with-rotation-power-of-2-bit-isolation-pragyan-2026)
  - [弱 XOR 校验暴力破解（Pragyan 2026）](#weak-xor-verification-brute-force-pragyan-2026)
- [带负载均衡后端的确定性 OTP（Pragyan 2026）](#deterministic-otp-with-load-balanced-backends-pragyan-2026)
- [OTP 密钥复用 / 多次一密 XOR（BYPASS CTF 2025）](#otp-key-reuse--many-time-pad-xor-bypass-ctf-2025)
- [书籍密码](#book-cipher)
- [变长同音替换密码（ASIS CTF Finals 2013）](#variable-length-homophonic-substitution-asis-ctf-finals-2013)
- [网格置换密码的密钥空间缩减（BSidesSF 2026）](#grid-permutation-cipher-keyspace-reduction-bsidessf-2026)
- [基于图像的 Caesar 移位密码（BSidesSF 2026）](#image-based-caesar-shift-ciphers-bsidessf-2026)
  - [变体 A — 垂直条带移位（caesar1）](#variant-a--vertical-strip-shift-caesar1)
  - [变体 B — 水平移位并编码 ASCII（caesar2）](#variant-b--horizontal-shift-with-ascii-encoding-caesar2)
- [通过文件格式头恢复 XOR 密钥（MetaCTF Flash 2026）](#xor-key-recovery-via-file-format-headers-metactf-flash-2026)
- [3D Vigenere 回文对称密钥恢复（SECCON 2017）](#3d-vigenere-palindrome-symmetry-key-recovery-seccon-2017)
- [Nihilist 密码双 crib 密钥恢复（Security Fest CTF 2018）](#nihilist-cipher-double-crib-key-recovery-security-fest-ctf-2018)
- [16 字节 XOR 分组密码结构逆向（h4ckc0n 2018）](#16-byte-xor-block-cipher-structural-reversal-h4ckc0n-2018)
- [旗语照片解码（DefCamp CTF 2018）](#flag-semaphore-photo-decoding-defcamp-ctf-2018)
- [带随机填充的双字节 nibble 重组（Trend Micro 2018）](#two-byte-nibble-reassembly-with-random-padding-trend-micro-2018)

---

## Vigenere 密码

**已知明文攻击（CTF 中最常见）：**
```python
def vigenere_decrypt(ciphertext, key):
    result = []
    key_index = 0
    for c in ciphertext:
        if c.isalpha():
            shift = ord(key[key_index % len(key)].upper()) - ord('A')
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((ord(c) - base - shift) % 26 + base))
            key_index += 1
        else:
            result.append(c)
    return ''.join(result)

def derive_key(ciphertext, plaintext):
    """Derive key from known plaintext (e.g., flag format CCOI26{)"""
    key = []
    for c, p in zip(ciphertext, plaintext):
        if c.isalpha() and p.isalpha():
            c_val = ord(c.upper()) - ord('A')
            p_val = ord(p.upper()) - ord('A')
            key.append(chr((c_val - p_val) % 26 + ord('A')))
    return ''.join(key)
```

### 用 Kasiski 检验确定密钥长度

没有已知明文时，使用 Kasiski 检验确定 Vigenere 密钥长度：在密文中寻找重复序列，并计算它们之间距离的 GCD。

```python
from math import gcd
from functools import reduce
from collections import Counter

def kasiski_examination(ciphertext, min_seq=3):
    """Find repeating sequences and compute likely key lengths."""
    ct = ''.join(c.upper() for c in ciphertext if c.isalpha())
    distances = []

    # Find repeated trigrams and their distances
    for seq_len in range(min_seq, 6):
        seen = {}
        for i in range(len(ct) - seq_len):
            seq = ct[i:i+seq_len]
            if seq in seen:
                for prev_pos in seen[seq]:
                    distances.append(i - prev_pos)
                seen[seq].append(i)
            else:
                seen[seq] = [i]

    # Key length is likely the GCD of distances
    if distances:
        key_len = reduce(gcd, distances)
        print(f"Likely key length: {key_len}")
        print(f"All distances: {sorted(set(distances))}")
        return key_len
    return None

def frequency_attack(ciphertext, key_length):
    """Break Vigenere by frequency analysis on each key-position group."""
    ct = [c.upper() for c in ciphertext if c.isalpha()]
    english_freq = [0.082,0.015,0.028,0.043,0.127,0.022,0.020,0.061,0.070,
                   0.002,0.008,0.040,0.024,0.067,0.075,0.019,0.001,0.060,
                   0.063,0.091,0.028,0.010,0.023,0.002,0.020,0.001]
    key = []

    for i in range(key_length):
        group = [ct[j] for j in range(i, len(ct), key_length)]
        # Try each shift, score by English letter frequency
        best_shift, best_score = 0, -1
        for shift in range(26):
            decrypted = [chr((ord(c) - ord('A') - shift) % 26 + ord('A')) for c in group]
            freq = Counter(decrypted)
            score = sum(freq.get(chr(j+65), 0) / len(group) * english_freq[j]
                       for j in range(26))
            if score > best_score:
                best_score = score
                best_shift = shift
        key.append(chr(best_shift + ord('A')))

    return ''.join(key)
```

**关键洞察：** Vigenere 密文中重复序列出现的位置距离是密钥长度的倍数。所有此类距离的 GCD 即可揭示密钥长度，之后每个位置都变成简单的 Caesar 密码，可用频率分析求解。

**标准密钥不奏效时：**
1. 密钥可能不重复——长度可能与消息一样长
2. 密钥派生自题目主题（角色名、短语）
3. 密钥可能有“填充”——重复字母（用 IICCHHAA 代替 ICHA）
4. 尝试从主题猜测明文字词，推导完整密钥

---

## Atbash 密码

简单替换：A<->Z、B<->Y、C<->X 等。

```python
def atbash(text):
    return ''.join(
        chr(ord('Z') - (ord(c.upper()) - ord('A'))) if c.isalpha() else c
        for c in text
    )
```

**识别：** 题目名称有暗示（"Abashed" = Atbash），保留空格/标点，一对一替换。

---

## Polybius 方阵密码（Qiwi-Infosec 2016）

5x5 网格密码，每个字母映射到两位坐标（行、列）。I/J 通常共用一个格子。

```python
import string

def polybius_decrypt(ciphertext, key="ABCDEFGHIKLMNOPQRSTUVWXYZ"):
    """Decrypt Polybius square cipher (pairs of digits 1-5)"""
    grid = {}
    for i, ch in enumerate(key):
        row, col = i // 5 + 1, i % 5 + 1
        grid[(row, col)] = ch

    digits = [int(d) for d in ciphertext if d.isdigit()]
    plaintext = ""
    for i in range(0, len(digits), 2):
        plaintext += grid.get((digits[i], digits[i+1]), '?')
    return plaintext

# Example: "5211251521531412" -> pairs (5,2)(1,1)(2,5)(1,5)(2,1)(5,3)(1,4)(1,2)
print(polybius_decrypt("5211251521531412"))
```

**关键洞察：** Polybius 密码生成仅含数字 1-5 的密文。5x5 网格将 I/J 合并到一个格子。自定义密钥字母表会改变网格布局，但两位坐标结构保持不变。

---

## 带旋转轮的替换密码

**模式（Wheel of Mystery）：** 带有内/外字母表的实体密码轮。

**自动求解器：** 对一般替换密码可使用 [quipqiup.com](https://quipqiup.com/) —— 它通过词模式匹配和语言熵在不知道密钥的情况下求解。

**暴力枚举所有旋转：**
```python
outer = "ABCDEFGHIJKLMNOPQRSTUVWXYZ{}"
inner = "QNFUVWLEZYXPTKMR}ABJICOSDHG{"  # Given

for rotation in range(len(outer)):
    rotated = inner[rotation:] + inner[:rotation]
    mapping = {outer[i]: rotated[i] for i in range(len(outer))}
    decrypted = ''.join(mapping.get(c, c) for c in ciphertext)
    if decrypted.startswith("METACTF{"):
        print(decrypted)
```

---

## XOR 变体

### 通过频率分析恢复多字节 XOR 密钥

**模式：** 密文与重复的多字节密钥进行 XOR。密钥长度未知。

**第 1 步 — 确定密钥长度：** 尝试每个候选长度，按位置对密钥长度取模将密文分组，将各组字节频率与英文文本对照打分（空格 = 0x20 是最常见的字节）。

**第 2 步 — 恢复每个密钥字节：** 对每个位置暴力枚举全部 256 个字节值，选出解密文本最像英文的那个。

```python
from collections import Counter

def score_english(data):
    """Score how English-like a byte sequence is."""
    freq = Counter(data)
    # Space is the most common character in English text
    return freq.get(ord(' '), 0) + sum(freq.get(c, 0) for c in range(ord('a'), ord('z')+1))

def find_key_length(ciphertext, max_len=40):
    """Test key lengths by scoring single-byte XOR on each column."""
    best_len, best_score = 1, 0
    for kl in range(1, max_len + 1):
        total = 0
        for col in range(kl):
            group = ciphertext[col::kl]
            best_col_score = max(
                score_english(bytes(b ^ k for b in group))
                for k in range(256)
            )
            total += best_col_score
        if total > best_score:
            best_score = total
            best_len = kl
    return best_len

def recover_key(ciphertext, key_length):
    """Recover each key byte via frequency analysis."""
    key = []
    for col in range(key_length):
        group = ciphertext[col::key_length]
        best_k = max(range(256), key=lambda k: score_english(bytes(b ^ k for b in group)))
        key.append(best_k)
    return bytes(key)

ct = open('encrypted.bin', 'rb').read()
kl = find_key_length(ct)
key = recover_key(ct, kl)
print(f"Key ({kl} bytes): {key}")
print(bytes(c ^ key[i % len(key)] for i, c in enumerate(ct)))
```

**关键洞察：** 多字节重复 XOR 可拆解为 `key_length` 个独立的单字节 XOR 问题。英文文本频率（尤其是空格 = 0x20）能可靠识别正确的密钥字节。密文长度超过约 100 字节时效果最佳。

### 级联 XOR（首字节暴力破解）

**模式（Shifty XOR）：** 每个字节与前一个密文字节进行 XOR。

```python
# c[i] = p[i] ^ c[i-1] (or similar cascade)
# Brute force first plaintext byte, then recover each plaintext byte from the previous one
for first_byte in range(256):
    pt = [first_byte]
    for i in range(1, len(ct)):
        pt.append(ct[i] ^ pt[i-1])
    if all(32 <= b < 127 for b in pt):
        print(bytes(pt))
```

### 带旋转的 XOR：2 的幂次位隔离（Pragyan 2026）

**模式（R0tnoT13）：** 给定多个旋转偏移 k 对应的 `S XOR ROTR(S, k)`，恢复 S。

**关键洞察：** 当所有旋转偏移都是 2 的幂（2, 4, 8, 16, 32, 64）时，偶数位与奇数位在任何帧中都不会混合。这将 N-bit 恢复缩减为只需 2 bits 的暴力枚举。

**算法：**
1. 利用 k=2 帧，把 S 的每个 bit 表示为两个未知量（s_0 对应偶数位，s_1 对应奇数位）
2. 仅 4 个候选状态 -> 全部尝试，并对所有帧验证
3. 将有效状态与密文 XOR -> 得到明文

### 弱 XOR 校验暴力破解（Pragyan 2026）

**模式（Dor4_Null5）：** 校验将所有比较字节 XOR 成单个字节，而不是逐个检查。

**漏洞：** 任何固定响应都有 1/256 的概率通过。只要有足够的交互次数预算（例如 4919 次尝试），暴力破解的期望尝试次数约为 256 次即可成功。

```python
for attempt in range(3000):
    r.sendlineafter(b"prompt: ", b"00" * 8)  # Fixed zero response
    result = r.recvline()
    if b"successful" in result:
        break
```

---

## 带负载均衡后端的确定性 OTP（Pragyan 2026）

**模式（DumCows）：** 服务使用确定性密钥流加密数据，该密钥流在每次连接时重置。负载均衡器后面有多个使用不同密钥流的后端。

**攻击：**
1. 发送已知明文（例如 18 字节的 'A'），与密文 XOR -> 恢复密钥流
2. 将密钥流与目标密文 XOR -> 解密秘密
3. **后端匹配：** 必须连接到同一后端，密钥流才会匹配。重试连接直到模式对齐。

```python
def recover_keystream(known, ciphertext):
    return bytes(k ^ c for k, c in zip(known, ciphertext))

def decrypt(keystream, target_ct):
    return bytes(k ^ c for k, c in zip(keystream, target_ct))
```

**关键洞察：** 当加密是每连接确定性的且没有 nonce/IV 时，已知明文攻击轻而易举。难点在于匹配后端。

---

## OTP 密钥复用 / 多次一密 XOR（BYPASS CTF 2025）

**模式（Once More Unto the Same Wind）：** 两个密文使用相同的 OTP 密钥加密。已知其中一条消息的明文即可恢复另一条。

**XOR 性质：** `C1 XOR C2 = P1 XOR P2`（密钥抵消）。当其中一个明文（P1）已知时，可恢复另一个：`P2 = C1 XOR C2 XOR P1`。

```python
from pwn import xor

c1 = bytes.fromhex("7713283f5e9979...")
c2 = bytes.fromhex("740b393f4c8b67...")

# If one plaintext is known (or guessable, e.g., padded 'A' chars)
known_plaintext = b"A" * len(c1)
flag = xor(xor(c1, c2), known_plaintext)
print(flag)
```

**明文未知时——crib dragging（crib 拖动）：**
```python
def crib_drag(c1, c2, crib, max_pos=None):
    """Slide known word across XOR of two ciphertexts."""
    xored = xor(c1[:min(len(c1), len(c2))], c2[:min(len(c1), len(c2))])
    for pos in range(len(xored) - len(crib)):
        candidate = xor(xored[pos:pos+len(crib)], crib)
        if all(32 <= b < 127 for b in candidate):
            print(f"pos {pos}: {candidate}")
```

**关键洞察：** OTP（One-Time Pad，一次性密码本）XOR 加密只有在密钥真正只用一次时才安全。在两个消息上复用密钥会泄漏 `P1 XOR P2` —— 可用已知明文或 crib dragging 加以利用。

---

## 书籍密码

**模式（Booking Key, Nullcon 2026）：** 使用“向前步数”编码的书籍密码。结合字符集过滤暴力枚举起始位置，可将约 56k 个候选缩减到 3-4 个。

完整实现见 [historical.md](historical.md)。

---

## 变长同音替换密码（ASIS CTF Finals 2013）

**模式（Rookie Agent）：** 密文由字母数字字符组成，按 5 个一组分块。单字符频率分析显示分布不均匀。N-gram 分析揭示了重复的多字符组映射到单个明文字符，不同明文字符由不同长度（1-4 个字符）的组编码。

**分析流程：**

1. 折叠空白并计算 n-gram 频率（1 到 6）：
```python
from collections import Counter

ct = "6di16ovhtmnzslsxqcjo8fkdmtyrbn..."  # cleaned ciphertext
for n in range(1, 7):
    ngrams = [ct[i:i+n] for i in range(len(ct)-n+1)]
    freq = Counter(ngrams).most_common(20)
    print(f"{n}-grams: {freq[:10]}")
```

2. 识别等频组——如果 `8f`、`fk` 和 `kd` 都恰好出现 36 次，检查 `8fkd` 是否也出现 36 次。如果是，则它是一个单独的替换单元：
```python
# Iteratively replace most-frequent fixed groups with single symbols
substitutions = {
    '8fkd': 'E', '4bg9': 'I', 'lsxq': 'A', 'fmrk': 'B',
    '9gle': 'C', 'mtyr': 'D', 'cjo': 'F', 'htm': 'G',
    # ... continue for all identified groups
}
reduced = ct
for pattern, symbol in sorted(substitutions.items(), key=lambda x: -len(x[0])):
    reduced = reduced.replace(pattern, symbol)
```

3. 精简后的文本现在是一个单表替换密码——可用 [quipqiup.com](https://quipqiup.com/) 或基于英文的统计分析求解。

4. 解密后若仍有部分字符存在歧义，可针对已知的 flag 哈希暴力枚举排列：
```python
from itertools import permutations
from hashlib import sha256

partial_flag = '3c6a1c371b381c943065864b95ae5546'
ambiguous_chars = '12456789x'  # chars with uncertain mapping
known_hash = '9f2a579716af14400c9ba1de8682ca52c17b3ed4235ea17ac12ae78ca24876ef'

for p in permutations(ambiguous_chars):
    mapping = dict(zip(ambiguous_chars, p))
    candidate = ''.join(mapping.get(c, c) for c in partial_flag)
    if sha256(('ASIS_' + candidate).encode()).hexdigest() == known_hash:
        print(f"Flag: ASIS_{candidate}")
        break
```

**关键洞察：** 变长同音替换将常见明文字母映射到更长的编码组，从而隐藏字母频率。攻击反向而行：找到总作为整体出现的 n-gram（其所有子 n-gram 频率相同），用单个符号替换它们，然后求解得到的单表替换密码。当 flag 格式提供了用于验证的哈希时，可离线暴力枚举剩余有歧义字符的排列。

---

## 网格置换密码的密钥空间缩减（BSidesSF 2026）

**模式（ghostcrypt）：** 一个构建在 5x5 网格上的替换密码，密钥独立置换行和列。行置换与列置换可交换——先做所有行交换再做所有列交换，与顺序无关，结果相同。这把密钥空间从可能极大缩减到仅 5! x 5! = 14,400 种组合，使暴力破解变得轻而易举。

```python
from itertools import permutations

# 5x5 grid substitution cipher — brute force row+column permutations
grid_size = 5
ciphertext = "..."  # encrypted text
wordlist = set(open("/usr/share/dict/words").read().split())

for row_perm in permutations(range(grid_size)):
    for col_perm in permutations(range(grid_size)):
        # Apply inverse permutation to grid
        decrypted = apply_grid_permutation(ciphertext, row_perm, col_perm)
        words = decrypted.split()
        if sum(1 for w in words if w.lower() in wordlist) > len(words) * 0.5:
            print(f"Key: rows={row_perm}, cols={col_perm}")
            print(decrypted)
            break
```

**关键洞察：** 网格上的行置换与列置换是相互独立且可交换的操作。总密钥空间是行置换数 x 列置换数（n!^2）的乘积，而不是总格子数的阶乘。对 5x5 网格：120 x 120 = 14,400 —— 毫秒级即可暴力完成。

**何时识别：** 题目使用基于网格的密码、提到“行/列打乱”，或提供一个看起来像置换矩阵的替换表。任何行和列独立打乱的网格密码都具有这种 n!^2 密钥空间特性。

---

## 基于图像的 Caesar 移位密码（BSidesSF 2026）

将 Caesar 密码概念应用于二维图像数据的两个变体：

### 变体 A — 垂直条带移位（caesar1）

每个垂直像素条带向下移动 `(column / strip_width) * multiplier mod height`。乘数是小整数（1-50），因此可以暴力枚举。

```python
from PIL import Image
import sys

img = Image.open("shifted.png")
w, h = img.size
pixels = img.load()
strip_width = 10  # Determined by visual inspection

for multiplier in range(1, 51):
    out = Image.new("RGB", (w, h))
    out_px = out.load()
    for x in range(w):
        shift = (x // strip_width) * multiplier % h
        for y in range(h):
            out_px[x, (y - shift) % h] = pixels[x, y]
    out.save(f"attempt_{multiplier}.png")
```

### 变体 B — 水平移位并编码 ASCII（caesar2）

每一行水平移动不同的量。每个条带的移位值直接编码了 flag 中的一个 ASCII 字符。

```python
from PIL import Image

original = Image.open("original.png")
shifted = Image.open("shifted.png")
w, h = original.size

flag = ""
prev_shift = -1
for y in range(h):
    orig_row = [original.getpixel((x, y)) for x in range(w)]
    shift_row = [shifted.getpixel((x, y)) for x in range(w)]
    # Find shift by comparing rows
    for offset in range(128):
        if all(orig_row[(x + offset) % w] == shift_row[x] for x in range(min(20, w))):
            if offset != prev_shift:
                flag += chr(offset)
                prev_shift = offset
            break
print(flag)
```

**关键洞察：** 图像像素移位是 Caesar 密码的视觉形式。比较原始图像与移位图像时，每行/每列的移位量直接编码了隐藏数据。当给出同一图像的两个版本时，务必逐行或逐列比较。

**何时识别：** 题目提供一个或两个图像文件，并带有可见的水平或垂直“错切”痕迹。如果同时提供了原始图像和移位版本，计算每行或每列的偏移量，并检查它们是否能解码为 ASCII。

---

## 通过文件格式头恢复 XOR 密钥（MetaCTF Flash 2026）

**模式（In The Door）：** 文件声称是已知格式（如 PDF、PNG、ZIP），但 `file` 却报告为 "data"。该文件已用重复密钥进行 XOR 加密。通过将加密字节与预期文件格式头做 XOR 来恢复密钥，然后利用文件末尾的已知结构元素扩展密钥。

```python
# Step 1: XOR first bytes against expected header to derive key start
encrypted = open('encrypted.pdf', 'rb').read()

# PDF files always start with %PDF-1.
expected_header = b'%PDF-1.'
key_start = bytes(a ^ b for a, b in zip(encrypted[:len(expected_header)], expected_header))
print(f"Key prefix: {key_start}")  # e.g., b'h4ck4ll'

# Step 2: Extend key using known trailer structures
# PDF files end with %%EOF (possibly followed by newline)
# Try known trailer patterns at the end of the file
pdf_trailers = [b'%%EOF\n', b'%%EOF\r\n', b'%%EOF']
for trailer in pdf_trailers:
    tail = encrypted[-len(trailer):]
    key_tail = bytes(a ^ b for a, b in zip(tail, trailer))
    print(f"Key tail candidate: {key_tail}")

# Step 3: Once key length is known, combine fragments
# Common structures to anchor: 'startxref', 'trailer', 'endobj'
key = b'h4ck4llth3cryp70'  # 16-byte repeating key
key_len = len(key)

# Step 4: Decrypt entire file
decrypted = bytes(encrypted[i] ^ key[i % key_len] for i in range(len(encrypted)))
with open('decrypted.pdf', 'wb') as f:
    f.write(decrypted)

# Verify
import subprocess
result = subprocess.run(['file', 'decrypted.pdf'], capture_output=True, text=True)
print(result.stdout)  # Should show: PDF document
```

**关键洞察：** 每种文件格式在固定位置都有已知字节序列——开头的 magic bytes、贯穿全文的结构标记、以及末尾的 trailer 签名。当你在已知偏移处掌握足够多的明文时，重复密钥 XOR 完全可以恢复。对于长度为 N 的密钥，你需要已知位置的 N 个明文字节（它们不必连续，但你必须知道它们对密钥长度取模的偏移）。

**用于密钥恢复的常见文件格式锚点：**

| 格式 | 文件头 | Trailer/Footer |
|--------|--------|----------------|
| PDF | `%PDF-1.` | `%%EOF` |
| PNG | `\x89PNG\r\n\x1a\n` | `IEND\xaeB\x60\x82` |
| ZIP | `PK\x03\x04` | `PK\x05\x06` (EOCD) |
| JPEG | `\xff\xd8\xff\xe0` | `\xff\xd9` |
| ELF | `\x7fELF` | -- |
| GIF | `GIF89a` 或 `GIF87a` | `\x3b` (trailer) |

**何时识别：** 题目提供的文件本应是已知格式（扩展名或描述如此说明），但 `file` 报告为 "data" 或错误类型。十六进制转储显示不出可识别的 magic bytes。将前几个字节与预期文件头做 XOR——如果结果看起来像 ASCII 字符串或重复模式，那就是重复 XOR 密钥。

**确定密钥长度：** 如果从头推导出的密钥片段重复，或密钥是可读字符串，尝试常见长度（8, 16, 32）。或者，将文件与按候选密钥长度移位的自身做 XOR，寻找低熵输出（大量空字节表示移位量 = 密钥长度是正确的）。

**参考文献：** MetaCTF Flash CTF 2026 "In The Door"

---

## 3D Vigenere 回文对称密钥恢复（SECCON 2017）

**模式：** 在 3D Vigenere 密码中，当 k2 = reverse(k1) 时，加密仅依赖于 `k1[i] + k1[key_len-1-i]`（对称和）。只需恢复一半密钥：

```python
# Encryption: ct[i] = table[k1[i%kl]][k2[i%kl]][pt[i]]
# With k2 = reverse(k1): ct[i] depends on k1[i%kl] + k1[(kl-1-i)%kl]
# Known-plaintext with flag prefix recovers kl/2 sum values
# Then brute-force one half of the key (the sums constrain the other)
for c1 in range(len(s)):
    for c2 in range(len(s)):
        if (c1 + c2) % len(s) == known_sum:
            # test this key pair
            pass
```

**关键洞察：** 回文密钥结构（k2 = reverse(k1)）使有效密钥空间减半。每个明文位置依赖于镜像位置上两个密钥字符之和。长度 >= key_length/2 的已知明文足以完全约束这些和，从而大幅减少剩余暴力枚举量。这可以推广到任何因密钥对称性而减少独立密钥变量的多表替换密码。

**参考文献：** SECCON CTF 2017

---

## Nihilist 密码双 crib 密钥恢复（Security Fest CTF 2018）

**模式（Mission Impossible）：** Nihilist 密码通过 Polybius 方阵查表 + 加法数字密钥加密。每个明文字母变成两位 Polybius 坐标，然后加上密钥的数字流得到密文数字。

**关键洞察：** flag 格式 `midnight{...}` 在已知位置包含两个 `i` 字符。两者必须产生相同的 Polybius 坐标（如 `24`），因此它们的密文差值直接揭示两对密钥数字——足以约束加法密钥。每个有效的 Polybius 坐标必须在 1-5 范围内，这会激进地剪枝无效的密钥候选。

**恢复方法：**
```python
# For each pair of key digits (k1, k2) in 1..9:
#   for each ciphertext two-digit group:
#     plain = ((c1 - k1) % 10, (c2 - k2) % 10)
#     if plain[0] not in 1..5 or plain[1] not in 1..5: reject
#   otherwise test frequency (most common letter => 'e') and look up Polybius
```
利用 flag 前缀中两个重复字符的约束，将密钥空间缩小到少数几个，再根据剩余密文频率暴力枚举 Polybius 方阵。

**参考文献：** Security Fest CTF 2018 — writeup 10210

---

## 16 字节 XOR 分组密码结构逆向（h4ckc0n 2018）

**模式（自定义 XOR 分组密码）：** 加密在 16 字节分组上进行，分为四个 4 字节 lane。每个输出字节是同一分组内若干输入字节的 XOR；其中一个 lane 可通过其余三个 lane 的 XOR 恢复。

**利用：** 由于每个加密字节都是同一分组内明文字节的线性组合，将三个 lane 做 XOR 即可重建第四个。无需恢复密钥——一旦识别出线性结构，算法即可自逆。

```python
def decrypt(ciphertext):
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        for j in range(4):
            xorsum = 0
            for k in range(4):
                if k != j:
                    for l in range(i + k*4, i + k*4 + 4):
                        xorsum ^= ciphertext[l]
            for m in range(i + j*4, i + j*4 + 4):
                out.append(ciphertext[m] ^ xorsum)
    return bytes(out)
```

**关键洞察：** 任何仅由 XOR 运算构成、作用于固定大小分组的无密钥密码都是线性系统。如果每个输出位都是输入位的线性组合，求解相关的 lane 即可求逆——无需密钥或暴力破解。

**参考文献：** h4ckc0n 2018 — writeup 10806

---

## 旗语照片解码（DefCamp CTF 2018）

**模式：** 题目提供一个人以固定姿势持旗的照片。使用标准旗语图解（8 个罗盘方向 × 2 只手臂 = 约 32 个字母）将每个姿势映射为字母。两个特殊姿势——`J`（切换到“字母”模式）和 `#`（切换到“数字”模式）——用于切换模式；解码时需维护一个模式标志。

```python
SEMAPHORE = {
    ('NW','N'): 'A', ('NW','NE'): 'B', ('NW','E'): 'C', ('NW','SE'): 'D',
    # ... full table on Wikipedia
    ('N','NE'):  'J',  # letters shift
    ('NE','SE'): '#',  # numbers shift
}
letters = [SEMAPHORE[pose] for pose in pose_sequence]
```

**关键洞察：** 旗语常被伪装成“人物跳舞”或“艺术装置”照片。每帧恰好有两条伸出的肢体就是线索。

**参考文献：** DefCamp CTF 2018 — Multiple Flags, writeup 12005

---

## 带随机填充的双字节 nibble 重组（Trend Micro 2018）

**模式：** 自定义编码为每个输入字节输出两个字节，其中每个输入字节被拆分为高和低 nibble，并给每个 nibble 填充一个随机高 nibble。通过掩码取出低 nibble 并重新组合，即可恢复原始数据。

```python
def decode(src):
    return bytes(((src[2*i] & 0xf) << 4) | (src[2*i+1] & 0xf)
                 for i in range(len(src)//2))
```

**关键洞察：** *高* nibble 中的随机填充可以完全忽略——只有低 nibble 携带信息。当编码长度正好是明文长度的 2 倍，且直方图显示高 nibble 分布均匀时，就可识别此模式。

**参考文献：** Trend Micro CTF 2018 — J1, writeup 12874
