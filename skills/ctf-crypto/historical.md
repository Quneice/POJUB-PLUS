# CTF Crypto - 历史密码

## 目录
- [Lorenz SZ40/42（Tunny）密码](#lorenz-sz4042-tunny-cipher)
- [书籍密码暴力破解（Nullcon 2026）](#book-cipher-brute-force-nullcon-2026)

---

## Lorenz SZ40/42（Tunny）密码

Lorenz 密码使用 12 个轮子加密 5 位 ITA2/Baudot 字符。在已知明文的条件下，结构化攻击可以恢复所有轮子设置。

**机器结构：**
- 5 个 χ（chi）轮：周期为 41、31、29、26、23 —— 每一步都前进
- 5 个 Ψ（psi）轮：周期为 43、47、51、53、59 —— 仅在 μ37=1 时前进
- μ61 轮：周期为 61 —— 每一步都前进，控制 μ37 的步进
- μ37 轮：周期为 37 —— 仅在 μ61=1 时前进，控制 Ψ 的步进

**加密：** `ciphertext[i] = plaintext[i] XOR chi[i] XOR psi[i]`（按 5 位字符）

**关键：delta（Δ）方法是根本技术：**

```python
# Step 1: Get keystream from known plaintext
key_stream = [pt[i] ^ ct[i] for i in range(N)]

# Step 2: Compute delta keystream (THE key insight)
delta_k = [key_stream[i] ^ key_stream[i+1] for i in range(N-1)]
# delta_k = delta_chi XOR delta_psi
# Since psi only moves ~25% of the time, delta_k BIASES toward delta_chi

# Step 3: Recover delta_chi via majority vote at each wheel position
# Assume wheels start at position 1
for bit in range(5):
    P = chi_periods[bit]  # [41, 31, 29, 26, 23]
    delta_chi = []
    for phase in range(P):
        # Collect all delta_k values at this wheel phase
        vals = [delta_k_bit[i] for i in range(phase, len(delta_k_bit), P)]
        delta_chi.append(1 if sum(vals) > len(vals)/2 else 0)

# Step 4: Integrate delta_chi to get chi (2 candidates per wheel, start 0 or 1)
chi = [start]  # start = 0 or 1
for i in range(P-1):
    chi.append(chi[-1] ^ delta_chi[i])
# Circular consistency: chi[0] ^ chi[-1] should equal delta_chi[P-1]

# Step 5: Subtract chi from keystream to get psi contribution
# Identify when psi steps: delta_psi = delta_k XOR delta_chi
# When ALL 5 bits of delta_psi are 0 → μ37 was off (psi didn't step)
# (Statistically very rare for all 5 cams to not change when stepping)

# Step 6: From stepping pattern, determine μ61 (period 61)
# μ61[pos] = 1 when we see psi resume stepping after being stopped

# Step 7: Cross-reference to get μ37 (period 37)
# μ37 position advances only when μ61=1

# Step 8: Determine psi wheels from delta_psi values when stepping occurs
# Look for repeating patterns with periods 43, 47, 51, 53, 59

# Step 9: Brute force remaining ambiguity
# Total candidates: 2^5 (chi) × 2^5 (psi) × 61×37 (μ positions) = 2,313,472
# Trivially brutable - decrypt and check if known plaintext matches
```

**应避免的常见错误：**
- 不要假设 psi 是“周期 2”或只是交替 —— 它有真正周期为 43-59 的轮子
- 不要在电机（motor）上花时间做统计周期检测 —— 直接使用结构化 Δ 方法
- 不要对步进序列尝试 LFSR 分析 —— 步进来自机械轮子，而非 LFSR
- “步进率”（约 35%）是 μ37 约 50% 开启、μ61 约 50% 开启的结果，即 psi 约 25% 步进
- 除非有证据表明并非如此，否则始终假设使用标准轮子周期
- 总暴力搜索空间很小（<3M）—— 不要过度优化

**ITA2/Baudot 编码（5 位）：**
```python
# Standard ITA2 mapping used in Lorenz challenges
char_to_code = {
    'A': 24, 'B': 19, 'C': 14, 'D': 18, 'E': 16, 'F': 22, 'G': 11,
    'H': 5,  'I': 12, 'J': 26, 'K': 30, 'L': 9,  'M': 7,  'N': 6,
    'O': 3,  'P': 13, 'Q': 29, 'R': 10, 'S': 20, 'T': 1,  'U': 28,
    'V': 15, 'W': 25, 'X': 23, 'Y': 21, 'Z': 17,
    '9': 4,  '5': 27, '8': 31, '3': 8,  '4': 2,  '/': 0,
}
# Code 27 = FIGS shift, Code 31 = LTRS shift
```

---

## 书籍密码暴力破解（Nullcon 2026）

**模式（Booking Key）：** 书籍密码把密码编码为参考文本中的一系列“向前步数”。

**关键洞察：** 字符集约束会大幅缩小候选起始位置：
```python
def decode_book_cipher(cipher_distances, book_text, valid_chars):
    """Brute-force starting position; filter by charset."""
    candidates = []
    for start_key in range(len(book_text)):
        pos = start_key
        password = []
        valid = True
        for dist in cipher_distances:
            pos = (pos + dist) % len(book_text)
            ch = book_text[pos]
            if ch not in valid_chars:
                valid = False
                break
            password.append(ch)
        if valid:
            candidates.append((start_key, ''.join(password)))
    return candidates  # Typically 3-4 candidates out of ~56k positions
```
