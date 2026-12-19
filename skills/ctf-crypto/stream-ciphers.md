# CTF 密码学 - 流密码攻击

LFSR、RC4 和基于 XOR 的流密码攻击。分组密码攻击（AES、padding oracle、MAC 伪造）见 [modern-ciphers.md](modern-ciphers.md)。

## 目录
- [LFSR 流密码攻击](#lfsr-stream-cipher-attacks)
  - [Berlekamp-Massey 算法](#berlekamp-massey-algorithm)
  - [相关攻击](#correlation-attack)
  - [LFSR 密钥流上的已知明文](#known-plaintext-on-lfsr-keystream)
  - [Galois 与 Fibonacci LFSR](#galois-vs-fibonacci-lfsr)
  - [常见 LFSR 长度与多项式](#common-lfsr-lengths-and-polynomials)
  - [通过自相关的 Galois LFSR 抽头恢复（BSidesSF 2026）](#galois-lfsr-tap-recovery-via-autocorrelation-bsidessf-2026)
- [RC4 第二字节偏差区分器（Hackover CTF 2015）](#rc4-second-byte-bias-distinguisher-hackover-ctf-2015)
- [XOR 连续字节相关性攻击（Defcamp 2015）](#xor-consecutive-byte-correlation-attack-defcamp-2015)
- [Fibonacci 流密码位置移位 Oracle（EKOPARTY 2017）](#fibonacci-stream-cipher-position-shifting-oracle-ekoparty-2017)
- [自定义流密码的 Z3 约束求解（Tokyo Westerns 2017）](#z3-constraint-solving-for-custom-stream-ciphers-tokyo-westerns-2017)
- [通过游程编码碰撞恢复密钥流（Google CTF Quals 2018）](#keystream-recovery-via-run-length-encoding-collisions-google-ctf-quals-2018)
- [LFSR 过滤器线性零化子攻击（Hack.lu 2018）](#lfsr-filter-linear-annihilator-attack-hacklu-2018)
- [通过 DNS 捕获泄露 Hostname 作为 XOR 密钥（SECCON 2018）](#hostname-as-xor-key-leaked-via-dns-capture-seccon-2018)
- [RC4 家族 — RC4 vs RC4A vs VMPC vs Spritz](#rc4-family--rc4-vs-rc4a-vs-vmpc-vs-spritz)
- [eSTREAM 组合 — Trivium / Grain / Mickey（减轮 Z3）](#estream-portfolio--trivium--grain--mickey-reduced-round-z3)

---

## LFSR 流密码攻击

线性反馈移位寄存器从初始状态和反馈多项式生成密钥流。常见于 CTF 密码学挑战和轻量级/自定义密码。

**检测：** 寻找位级操作（XOR、移位、与抽头掩码 AND）、短的重复密钥流，或挑战描述提及 "stream cipher"、"LFSR"、"shift register" 或 "linear recurrence"。

### Berlekamp-Massey 算法

**模式：** 给定部分已知密钥流（来自已知明文 XOR），恢复生成它的最小 LFSR。一旦得到反馈多项式和状态，即可预测所有未来（和过去）输出。

**关键洞察：** Berlekamp-Massey 在 O(n^2) 内找到产生给定序列的最短 LFSR。若有 2L 个连续密钥流比特（L 为 LFSR 长度），即可完全恢复 LFSR。

```python
# Known keystream bits (from known plaintext XOR ciphertext)
keystream = [1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1]

# Pure-Python Berlekamp-Massey over GF(2)
def berlekamp_massey(seq):
    n = len(seq)
    s = seq[:]
    C, B = [1], [1]
    L, m, b = 0, -1, 1
    for n_idx in range(n):
        d = s[n_idx]
        for i in range(1, L+1):
            d ^= C[i] & s[n_idx - i] if i < len(C) and n_idx - i >= 0 else 0
        if d == 0:
            continue
        T = C[:]
        need = n_idx - m + len(B)
        if len(C) < need:
            C += [0] * (need - len(C))
        for i in range(len(B)):
            C[n_idx - m + i] ^= B[i]
        if 2 * L <= n_idx:
            L = n_idx + 1 - L
            m = n_idx
            B = T
    # C is connection polynomial; trim
    C = C[:L+1]
    return C, L  # C[0]=1, taps where C[i]==1

C, L = berlekamp_massey(keystream)
# C[0]==1 is the constant term; exclude 0 from taps (feedback only)
print(f"LFSR polynomial taps: {[i for i,c in enumerate(C) if c and i!=0]}")
print(f"LFSR length: {L}")

# Recover initial state from first L bits
state = keystream[:L]

# Generate future keystream — Fibonacci LFSR: taps are 1-indexed from the end
def lfsr_next(state, taps):
    """taps = list of tap positions from polynomial (1-indexed, 0 excluded).
    For Fibonacci LFSR, new_bit = XOR of state[-t] for t in taps.
    Example: L=2, C=[1,1,1] -> taps=[1,2] -> new_bit = state[-1] ^ state[-2] (no IndexError)."""
    new_bit = 0
    for t in taps:
        new_bit ^= state[-t]
    return state[1:] + [new_bit]

# Derive taps correctly (exclude constant term 0):
taps = [i for i, c in enumerate(C) if c and i != 0]
```

<details><summary>Sage 回退（可选）</summary>

```python
from sage.all import *

# Known keystream bits (from known plaintext XOR ciphertext)
keystream = [1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1]

# Berlekamp-Massey in SageMath
F = GF(2)
seq = [F(b) for b in keystream]
R = berlekamp_massey(seq)  # Returns the feedback polynomial
print(f"LFSR polynomial: {R}")
print(f"LFSR length: {R.degree()}")

# Recover initial state from first L bits
L = R.degree()
state = keystream[:L]

# Generate future keystream — Fibonacci LFSR: exclude constant term, taps are 1-indexed from end
def lfsr_next(state, taps):
    """taps = feedback positions (1-indexed, 0 excluded); new_bit = XOR(state[-t] for t in taps)"""
    new_bit = 0
    for t in taps:
        new_bit ^= state[-t]
    return state[1:] + [new_bit]
```

</details>

### 相关攻击

**模式：** 组合 LFSR 生成器（多个 LFSR 通过非线性函数组合）。如果组合函数偏向某个 LFSR 输出有相关偏差，独立攻击该 LFSR。

**关键洞察：** 如果 `P(output = LFSR_i output) > 0.5`，暴力破解 LFSR_i 的初始状态（长度 L 的 LFSR 有 2^L 个候选），并检查与已知密钥流的相关性。比暴力破解整个组合状态快得多。

```python
# Correlation attack on a single biased LFSR
def correlation_attack(keystream_bits, lfsr_length, taps, threshold=0.6):
    """Try all 2^L initial states, keep those with high correlation"""
    best_corr, best_state = 0, None
    for seed in range(2**lfsr_length):
        state = [(seed >> i) & 1 for i in range(lfsr_length)]
        matches = 0
        s = state[:]
        for i, bit in enumerate(keystream_bits):
            if s[0] == bit:
                matches += 1
            s = lfsr_next(s, taps)
        corr = matches / len(keystream_bits)
        if corr > best_corr:
            best_corr, best_state = corr, seed
    return best_state, best_corr
```

### LFSR 密钥流上的已知明文

**模式：** 将已知明文与密文 XOR 得到密钥流。有 >=2L 个密钥流比特时，直接求解线性系统。

```python
# Given 2L keystream bits, solve for L-bit state + L feedback taps
# Keystream relation: k[i+L] = c[0]*k[i] + c[1]*k[i+1] + ... + c[L-1]*k[i+L-1] (mod 2)
def solve_lfsr(keystream, L):
    """Solve for LFSR feedback from 2L keystream bits over GF(2)"""
    # Build matrix: each row is [k[i], k[i+1], ..., k[i+L-1]] = k[i+L]
    A = []
    b = []
    for i in range(L):
        A.append(keystream[i:i+L])
        b.append(keystream[i+L])
    # Solve over GF(2) using sympy
    from sympy import Matrix
    M = Matrix(A)
    v = Matrix(b)
    # Gaussian elimination mod 2
    aug = M.row_join(v)
    # rref over GF(2) via integer rref then mod 2
    rref, pivots = aug.rref(iszerofunc=lambda x: x % 2 == 0, simplify=True)
    # Extract solution assuming full rank
    n = M.cols
    sol = [0]*n
    for r, c in enumerate(pivots):
        if c < n:
            sol[c] = int(rref[r, -1] % 2)
    return sol
```

<details><summary>Sage 回退（可选）</summary>

```python
import numpy as np

# Given 2L keystream bits, solve for L-bit state + L feedback taps
# Keystream relation: k[i+L] = c[0]*k[i] + c[1]*k[i+1] + ... + c[L-1]*k[i+L-1] (mod 2)
def solve_lfsr(keystream, L):
    """Solve for LFSR feedback from 2L keystream bits over GF(2)"""
    # Build matrix: each row is [k[i], k[i+1], ..., k[i+L-1]] = k[i+L]
    A = []
    b = []
    for i in range(L):
        A.append(keystream[i:i+L])
        b.append(keystream[i+L])
    # Solve over GF(2) using SageMath
    from sage.all import matrix, vector, GF
    M = matrix(GF(2), A)
    v = vector(GF(2), b)
    coeffs = M.solve_right(v)
    return list(coeffs)
```

</details>

### Galois 与 Fibonacci LFSR

两种等价表示 — 相同密钥流，不同连线：
- **Fibonacci：** 多个抽头的反馈 XOR 到末位（CTF 中最常见）
- **Galois：** 反馈分布在整个寄存器上（硬件中更快）

转换：Galois 多项式是 Fibonacci 多项式的倒数。大多数 CTF 工具假定 Fibonacci 形式。

### 常见 LFSR 长度与多项式

| 位数 | 常见本原多项式 | 周期 |
|------|---------------------------|--------|
| 16 | x^16 + x^14 + x^13 + x^11 + 1 | 65535 |
| 32 | x^32 + x^22 + x^2 + x + 1 | 2^32 - 1 |
| 64 | x^64 + x^4 + x^3 + x + 1 | 2^64 - 1 |

**最大长度 LFSR：** 本原多项式 -> 周期 = 2^L - 1（遍历所有非零状态）。

### 通过自相关的 Galois LFSR 抽头恢复（BSidesSF 2026）

**模式（lfstream）：** 一个 PNG 文件通过将每个 N 位分组与 Galois LFSR（右移模型）的当前状态 XOR 来加密。LFSR 长度、种子和抽头掩码未知。从已知的 16 字节 PNG 头恢复三者。

**步骤 1 — 通过已知明文恢复密钥流：**

```bash
# PNG header is always: 89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52
# XOR first 16 encrypted bytes with this header to get 128 keystream bits
```

**步骤 2 — 通过自相关滑动找到 LFSR 长度：**

将 128 位密钥流以递增偏移与自身滑动比较。大多数位对齐的偏移揭示 LFSR 周期。对于右移 Galois LFSR，密钥流每步重复并移一位，因此自相关峰值出现在 偏移 = LFSR 长度 + 1。

```python
def find_lfsr_length(bits, min_len=8, max_len=64, step=8):
    """Slide keystream bits against themselves to find LFSR period."""
    best = None
    for n in range(min_len, max_len + 1, step):
        # Split keystream into n-bit state windows
        states = [int(bits[i*n:(i+1)*n], 2) for i in range(len(bits) // n)]
        if len(states) < 2:
            continue

        # For each transition, check Galois right-shift consistency
        mask_votes = {}
        mismatches = 0
        for i in range(len(states) - 1):
            s, nxt = states[i], states[i + 1]
            base = s >> 1  # Right-shift without feedback
            if s & 1:      # LSB was 1 → feedback applied
                derived_mask = base ^ nxt
                mask_votes[derived_mask] = mask_votes.get(derived_mask, 0) + 1
            else:           # LSB was 0 → no feedback, next = base
                if nxt != base:
                    mismatches += 1

        if mask_votes:
            best_mask, support = max(mask_votes.items(), key=lambda kv: kv[1])
            if mismatches == 0:
                print(f"Length {n}: tap_mask=0x{best_mask:0{n//4}x}, "
                      f"support={support}, mismatches=0 ← MATCH")
```

**步骤 3 — 用恢复的参数解密：**

```python
def galois_lfsr_step(state, tap_mask, bits):
    """Single step of right-shift Galois LFSR."""
    out = state & 1
    state >>= 1
    if out:
        state ^= tap_mask
    return state & ((1 << bits) - 1)

# Seed = first keystream block (LFSR state before first step)
seed = int(keystream_bits[:lfsr_bits], 2)
state = seed

with open("flag.png.enc_lfsr", "rb") as f_in, open("flag.png", "wb") as f_out:
    block_size = lfsr_bits // 8
    while True:
        chunk = f_in.read(block_size)
        if not chunk:
            break
        key = state.to_bytes(block_size, "big")
        f_out.write(bytes(b ^ k for b, k in zip(chunk, key)))
        state = galois_lfsr_step(state, tap_mask, lfsr_bits)
```

**关键洞察：** 对于 Galois 右移 LFSR（`state >>= 1; if lsb: state ^= tap_mask`），抽头掩码可从任意两个连续状态（其中流出的 LSB 为 1）直接计算：`tap_mask = (state >> 1) XOR next_state`。这比 Berlekamp-Massey（假定 Fibonacci 形式）更直接，且不需要代数库。自相关方法寻找 LFSR 长度有效的原理是：正确长度的窗口产生一致的抽头掩码且零不匹配，而错误长度产生矛盾的掩码。

**何时识别：** 挑战使用未知 "stream cipher" 或 "PRNG" 的 XOR 加密带已知头（PNG、PDF、ZIP、ELF）的文件。文件名或描述提及 "LFSR"、"shift register" 或 "stream"。加密文件保留原长度（无填充），表明是流密码。先尝试 Galois 抽头恢复 — 对右移实现，它比 Berlekamp-Massey 更快更简单。

**用于密钥流恢复的已知文件头：**

| 格式 | 头字节 | 可用比特 |
|--------|-------------|-------------|
| PNG | `89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52` | 128 |
| PDF | `25 50 44 46 2d` ("%PDF-") | 40 |
| ZIP | `50 4b 03 04` | 32 |
| ELF | `7f 45 4c 46` | 32 |
| JFIF | `ff d8 ff e0` | 32 |

---

## RC4 第二字节偏差区分器（Hackover CTF 2015）

**模式：** 利用 RC4 第二字节偏差区分 RC4 输出与真随机数据。RC4 的第二个输出字节偏向 `0x00`，概率 1/128（预期 1/256）。

```python
count_zero = 0
for sample in all_samples:
    if sample[1] == 0x00:  # second byte
        count_zero += 1

# Expected: random = N/256, RC4 = N/128 (2x more zeros)
if count_zero > threshold:
    print("RC4")
else:
    print("Random")
```

**关键洞察：** RC4 密钥调度产生著名偏差：`P(second_byte == 0) = 1/128` 而非 `1/256`。约 2048 个样本中，RC4 产生约 16 个零值第二字节，随机约 8 个。其他 RC4 偏差：字节 3-255 显示较弱偏差；每第 256 个位置存在长期偏差。

---

## XOR 连续字节相关性攻击（Defcamp 2015）

当密码对连续密文字节 XOR 时，两个密文之间的关系无需密钥即可揭示明文差异：

```python
# Observation: xorct[i] = ct[i] ^ ct[i+1]
# For two ciphertext/plaintext pairs:
# plain2[i] ^ plain1[i] == xorct1[i] ^ xorct2[i]

# With one known plaintext, decrypt the other:
for i in range(len(ct2)):
    xorct1 = ct1[i] ^ ct1[i+1]
    xorct2 = ct2[i] ^ ct2[i+1]
    plain2_char = xorct1 ^ xorct2 ^ plain1[i]
```

**关键洞察：** 连续字节的 XOR 抵消密钥材料，只留下依赖明文的差异。一个已知明文可破解所有后续消息。

---

## Fibonacci 流密码位置移位 Oracle（EKOPARTY 2017）

**模式：** 自定义密码将位置 `k` 的字节加密为 `Fib(seed + k) + plaintext_byte`。种子编码在每个查询的第一个字节中。将第一个字节增加 N 使 Fibonacci 起始位置移动 1，将服务器变成 oracle：给定任意 2 字节查询，服务器返回任意位置的 Fibonacci 值与对应明文字节 XOR 的结果。

**攻击（通过 oracle 恢复 flag）：**
1. 发送形如 `[seed_offset][target_byte_position]` 的查询以请求目标密文中的特定位置
2. 对每个位置，尝试所有 256 个候选明文字节：`candidate_byte + Fib(adjusted_seed + pos)` 应与观察到的服务器输出匹配
3. 与已知目标密文字节比较以识别正确明文

```python
# Oracle: server returns Fib(seed + k) XOR plaintext[k]
# Shift seed by 1 per byte offset increment
for pos in range(flag_length):
    for candidate in range(256):
        # Query with adjusted seed to reach this position
        oracle_output = query(seed_offset=pos, position=0)
        fib_val = oracle_output ^ candidate
        if matches_target_ciphertext(fib_val, pos):
            flag_bytes.append(candidate)
            break
```

**关键洞察：** 当密钥流以可预测的数学方式依赖位置且起始位置可控时，服务器变成解密 oracle。复杂度为 O(n * 256) 次查询，n 为 flag 长度 — 与目标大小线性。

**参考：** EKOPARTY CTF 2017

---

## 自定义流密码的 Z3 约束求解（Tokyo Westerns 2017）

**模式：** 带代数混合的自定义流密码：`encrypted[i] = (message[i] + key[i%13] + encrypted[i-1]) % 128`。已知明文前缀（如 `TWCTF{`）锚定前几个约束。Z3 求解器将每一步编码为整数约束，直接恢复未知密钥和剩余 flag 字符。

```python
from z3 import *

key_len = 13
flag_len = len(encrypted)

key = [Int(f'k{i}') for i in range(key_len)]
flag = [Int(f'f{i}') for i in range(flag_len)]

s = Solver()

# Cipher recurrence: enc[i] = (flag[i] + key[i%13] + enc[i-1]) % 128
for i in range(flag_len):
    prev = encrypted[i-1] if i > 0 else 0
    s.add(encrypted[i] == (flag[i] + key[i % key_len] + prev) % 128)

# Key and flag must be printable ASCII
for k in key:
    s.add(k >= 32, k <= 126)
for f in flag:
    s.add(f >= 32, f <= 126)

# Anchor with known plaintext prefix
for i, c in enumerate(b'TWCTF{'):
    s.add(flag[i] == c)

if s.check() == sat:
    m = s.model()
    recovered = bytes([m[flag[i]].as_long() for i in range(flag_len)])
    print(recovered)
```

**关键洞察：** 带代数（基于加法）混合的流密码可直接用 Z3 约束求解。将每一步编码为整数约束，为 flag 前缀添加已知明文锚点，让求解器同时恢复密钥和剩余明文。这避免了任何手动密码结构分析。

**参考：** Tokyo Westerns CTF 2017

---

## 通过游程编码碰撞恢复密钥流（Google CTF Quals 2018）

**模式（DogeStore）：** 服务器计算 `sha3(rle_decode(decrypt(xor(input, keystream))))`。当 RLE 对同一字节游程有多种有效编码时（例如 `a\x02` vs `a\x01a\x00` 都解码为 `aa`），两个不同输入可以产生相同的解码明文。因此不同密文之间的相同哈希暴露密钥流字节之间的 XOR 关系。

**利用：** 对每个候选字节位置对 `(i, i+2)` 和每个字节值 `x`，提交两个仅在这些位置相差 `x` 的密文。如果 SHA3 输出匹配，则 `keystream[i] XOR keystream[i+2] == x`。

```python
def probe(i, x):
    # Builds two ciphertexts that differ by x at positions i and i+2
    c1 = baseline_cipher(i, 0, 0)
    c2 = baseline_cipher(i + 2, x, x)
    return sha3(server_decode(c1)) == sha3(server_decode(c2))

diffs = {}
for i in range(keystream_len - 2):
    for x in range(256):
        if probe(i, x):
            diffs[i] = x  # k[i] ^ k[i+2] = x
            break
```

一旦任一单字节已知（或受 flag 前缀 crib 约束），串联恢复的差异重建整个密钥流。

**关键洞察：** 每当协议对明文进行有损或多对一后处理（RLE、规范化、小写化），针对后处理输出的哈希 oracle 会在从未解密的情况下泄露未知明文字节之间 — 因而也是密钥流字节之间 — 的相等关系。

**参考：** Google CTF Quals 2018 — writeup 10370

---

## LFSR 过滤器线性零化子攻击（Hack.lu 2018）

**模式：** 密钥流通过将 LFSR 状态传入非线性过滤函数 `f` 生成。如果 `f` 有一个小的线性零化子 `g`（即 GF(2) 上 `g(f(x)) = 0`），每个密文字节都产生关于 LFSR 状态的线性方程。足够多的字节产生可解的 GF(2) 系统，恢复初始状态。

```python
from sympy import Matrix
# 1. Build matrix A: each row is g(f(state_at_t)) expressed linearly in bits of state_0
# 2. Solve A * state_0 = 0 (kernel gives candidate seeds) over GF(2)
# 3. Filter candidates whose plaintext is printable
# Pure-Python kernel over GF(2) via rref
M_sym = Matrix(A)  # A built earlier over GF(2) as 0/1 entries
null = M_sym.nullspace()  # over QQ; reduce mod 2
for cand in null:
    cand_bits = [int(c % 2) for c in cand]
    pt = decrypt(cipher, cand_bits)
    if all(0x20 <= b < 0x7f for b in pt): print(pt)
```

<details><summary>Sage 回退（可选）</summary>

```python
from sage.all import *
R = PolynomialRing(GF(2), 'x')
F = GF(2)
# 1. Build matrix A: each row is g(f(state_at_t)) expressed linearly in bits of state_0
# 2. Solve A * state_0 = 0 (kernel gives candidate seeds)
# 3. Filter candidates whose plaintext is printable
for cand in A.right_kernel():
    pt = decrypt(cipher, cand)
    if all(0x20 <= b < 0x7f for b in pt): print(pt)
```

</details>

**关键洞察：** 任何带非线性过滤器的 LFSR 流密码的强度取决于其过滤器的代数免疫性。如果 `f` 有低次零化子，有效密钥流是线性的，高斯消元恢复状态。在信任它之前，对照 BoolFunction 数据库检查过滤函数。

**参考：** Hack.lu CTF 2018 — LFSR StreamCipher，writeup 12084

---

## 通过 DNS 捕获泄露 Hostname 作为 XOR 密钥（SECCON 2018）

**模式：** 二进制对自身 IP 调用 `gethostbyaddr()`，反转得到的主机名，并将其用作 `/flag.txt.encrypted` 文件的 XOR 密钥。主机名很长且不寻常（`cur10us4ndl0ngh0stn4m3`），但在反向查找期间的 DNS 捕获流量中*以明文*出现。

```python
hostname = b"cur10us4ndl0ngh0stn4m3"[::-1]  # recovered from pcap
with open('flag.txt.encrypted','rb') as f: ct = f.read()
flag = bytes(b ^ hostname[i % len(hostname)] for i, b in enumerate(ct))
```

**关键洞察：** DNS 查询、HTTP `Host` 头和 TLS SNI 常常泄露二进制视为机密的数据。始终在挑战二进制执行期间抓包 — "密钥"可能根本不会进入你能检查的内存。

**参考：** SECCON 2018 — Boguscrypt，writeup 12054

---

## RC4 家族 — RC4 vs RC4A vs VMPC vs Spritz

**模式：** CTF 将密码标记为 `RC4`，但实际使用变体：`RC4A`（两个状态数组）、`VMPC`（重度置换）或 `Spritz`（类海绵 RC4 重设计）。每个变体改变 PRGA 步骤；朴素的 RC4 密钥恢复会静默失败。攻击前先用差分测试区分。

| 密码 | 状态 | KSA | PRGA 步骤 | 输出 |
|--------|-------|-----|-----------|--------|
| RC4 | `S[256]` | `j=(j+S[i]+K[i%kl])%256` | `j=(j+S[i])%256; swap(S[i],S[j]); t=(S[i]+S[j])%256` | `S[t]` |
| RC4A | `S1[256],S2[256]` | 各自执行 RC4 KSA | 交替 `S1`/`S2`：偶数步用 `S1`，奇数步用 `S2`；交叉 `t` 同时使用两者 | `S_{step%2}[t]` |
| VMPC | `P[256]` | `P[i]=i; for i: j=(j+P[i]+K[i%kl])%256`<br>`+ 768 extra permutations` | `s=P[(P[P[(s+P[n])%256]]+1)%256]` 重度置换 | `P[(P[P[s]]+1)]` |
| Spritz | `S[256] + a,i,j,k,w,z` | Spritz 状态初始化通过 `absorb` 吸收密钥 | `a+=w; i+=w; j=k+S[j+S[i]]; k=i+k+S[j]; swap(S[i],S[j]); z=S[j+S[i+S[z+k]]]` | `z` |

**差分测试 — 这是哪个变体？**

提交两个仅相差一个字节的密钥并比较密钥流。RC4 的前几个输出字节有密钥偏差（第二字节 `0x00` 偏差 `1/128`），VMPC 的前几个字节均匀，Spritz 没有 RC4 偏差。

```python
def rc4_ksa(key):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    return S

def rc4_prga(S, n):
    i = j = 0
    out = []
    S = S[:]
    for _ in range(n):
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(S[(S[i] + S[j]) & 0xff])
    return bytes(out)

def rc4a_prga(S1, S2, n):
    i = j1 = j2 = 0
    out = []
    S1, S2 = S1[:], S2[:]
    for step in range(n):
        i = (i + 1) & 0xff
        if step % 2 == 0:
            j1 = (j1 + S1[i]) & 0xff
            S1[i], S1[j1] = S1[j1], S1[i]
            out.append(S2[(S1[i] + S1[j1]) & 0xff])
        else:
            j2 = (j2 + S2[i]) & 0xff
            S2[i], S2[j2] = S2[j2], S2[i]
            out.append(S1[(S2[i] + S2[j2]) & 0xff])
    return bytes(out)

def spritz_prga(key, n):
    # Simplified Spritz keystream after absorbing key
    N = 256
    S = list(range(N))
    a = i = j = k = z = 0
    w = 1
    # absorb key
    for b in key:
        # absorbByte
        # swap S[a], S[(b + S[a]) % N] style; simplified
        S[a], S[(b + S[a]) % N] = S[(b + S[a]) % N], S[a]
        a = (a + 1) % N
    # shuffle (simplified; real Spritz has whip/crush)
    for _ in range(2):
        for v in range(N):
            # update-like step
            pass
    out = []
    for _ in range(n):
        a = (a + w) % N
        i = (i + w) % N
        j = (k + S[(j + S[i]) % N]) % N
        k = (i + k + S[j]) % N
        S[i], S[j] = S[j], S[i]
        z = S[(j + S[(i + S[(z + k) % N]) % N]) % N]
        out.append(z)
    return bytes(out)

def differential_test(oracle, key1, key2):
    """Call oracle(key) -> keystream bytes; detect variant by bias/variance."""
    ks1 = oracle(key1)
    ks2 = oracle(key2)
    # RC4: first-byte biases; VMPC: no bias; Spritz: heavier but sponge-like
    # Count second-byte zeros over many keys to detect RC4 family
    if ks1[1] == 0:
        # RC4 second-byte zero bias 1/128 vs random 1/256
        return "likely RC4/RC4A"
    # Compare RC4 vs RC4A: RC4A keystreams for same key differ at odd positions
    if ks1[:16] == rc4_prga(rc4_ksa(key1), 16):
        return "RC4"
    # Fallback: try Spritz reference vs oracle
    return "Spritz/VMPC (test VMPC ref next)"
```

<details><summary>Sage 回退（可选）</summary>

```python
from sage.all import *

# Sage can brute-force Spritz absorb via IntegerMod; use Python path for KSA/PRGA checks
# This fallback mirrors the differential logic in Sage syntax for completeness
def sage_differential(ks_oracle, key):
    # Compare oracle keystream against Sage-computed RC4/VMPC/Spritz
    def rc4_sage(key):
        S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) % 256
            S[i], S[j] = S[j], S[i]
        return S
    return rc4_sage(key)
```

</details>

**各变体攻击：**

- **RC4：** 经典 Fluhrer-Mantin-Shamir（FMS）/ Klein / 第二字节偏差。见 [RC4 Second-Byte Bias](#rc4-second-byte-bias-distinguisher-hackover-ctf-2015)。
- **RC4A：** 两个交织的 RC4 — 独立地从偶数密钥流字节恢复 `S1`、从奇数字节恢复 `S2`，然后交叉检查 `t = S1[i]+S1[j1]` vs `S2[i]+S2[j2]`。
- **VMPC：** 通过 Z3 反演 768 轮 KSA：`P` 是置换（`AllDifferent`），`j` 更新为 `(j+P[i]+K[i%kl])`。有已知密钥流时，建模为置换约束。
- **Spritz：** 类海绵 — 通过 shuffle 逐 nibble 吸收密钥。已知明文产生 `z` 约束：`z = S[j + S[i + S[z+k]]]`。将完整状态 (a,i,j,k,w,S) 编码为 Z3 BitVec 8×258，并使用 `Array(BitVec8, BitVec8)` 表示 `S`，展开 PRGA。

**何时识别：** 挑战说 `RC4` 但 `S` 大小为 256×2，或提及 `Spritz`/`VMPC`/`RC4A`，或显示六个状态变量 `a,i,j,k,w,z`。假设 RC4 前先运行差分测试 — 错误变体会浪费数小时。

---

## eSTREAM 组合 — Trivium / Grain / Mickey（减轮 Z3）

**模式：** 来自 eSTREAM 的轻量级流密码：`Trivium`（80 位密钥、80 位 IV、1152 次初始时钟）、`Grain`（80 位密钥变体 128a/128）、`Mickey`（80 位密钥、211/260 位状态）。CTF 给出减少的初始化轮数（如 Trivium 300 而非 1152，Grain 160 而非 256，Mickey  50 而非  211），使 Z3 可解。

| 密码 | 密钥 | IV | 状态 | 初始时钟 | CTF 减轮 |
|--------|-----|-----|-------|-------------|-------------|
| Trivium | 80 | 80 | 288 (93+84+111) | 1152 (4×288) | 200-400 |
| Grain v1 | 80 | 64 | 160 (80 NFSR+80 LFSR) | 160 | 80 |
| Grain-128a | 128 | 96 | 256 | 320 | 160 |
| Mickey 2.0 | 80 | 80 | 211 (100 R +111 S) | 211 | 50-100 |
| Mickey-128 2.0 | 128 | 128 | 260 | 260 | 80-120 |

**Trivium — 结构与减轮初始化 Z3：**

Trivium 状态 = `s[0..92] | s[93..176] | s[177..287]`。每个时钟：

```
t1 = s65 ^ s92 ^ (s90 & s91) ^ s170
t2 = s161 ^ s176 ^ (s174 & s175) ^ s263
t3 = s242 ^ s287 ^ (s285 & s286) ^ s68
s_next = [t3] + s[0..92] + [t1] + s[93..176] + [t2] + s[177..286]  (shift with feedback)
keystream bit = s65 ^ s92 ^ s161 ^ s176 ^ s242 ^ s287  (before shift)
```

初始化：将 `key(80) | 0s | iv(80) | 0s | 1 1 1` 加载到状态，无输出地时钟 1152 次。

```python
from z3 import BitVec, Bool, Solver, And, Or, Xor

def trivium_clock(state):
    """Symbolic single Trivium clock; state is list[BitVec 1 or Bool]."""
    s = state
    t1 = s[65] ^ s[92] ^ (s[90] & s[91]) ^ s[170]
    t2 = s[161] ^ s[176] ^ (s[174] & s[175]) ^ s[263]
    t3 = s[242] ^ s[287] ^ (s[285] & s[286]) ^ s[68]
    # shift registers
    ns = [t3] + s[0:93] + [t1] + s[93:177] + [t2] + s[177:288]
    # ns length 288? Trim to 288: we inserted 3 but shifted 3 positions; actual lengths 93,84,111
    # Use canonical shift:
    #   s0..92 <- t3, s0..91 ; s93..176 <- t1, s93..175 ; s177..287 <- t2, s177..286
    ns = ([t3] + s[0:93])[:93] + ([t1] + s[93:93+84])[:84] + ([t2] + s[177:177+111])[:111]
    # Flatten conceptual; real impl uses 3-register list of lists
    return ns

def trivium_keystream_bit(state):
    return state[65] ^ state[92] ^ state[161] ^ state[176] ^ state[242] ^ state[287]

def trivium_recover(ct_keystream, reduced_clocks=300):
    """Recover 80-bit Trivium key from known keystream with reduced init."""
    key = [BitVec(f'k{i}', 1) for i in range(80)]
    iv  = [BitVec(f'iv{i}', 1) for i in range(80)]  # often known; else symbolic
    s = Solver()
    # build init state symbolic
    state = key + [0]*13 + iv + [0]*4 + [0]*94 + [1,1,1]  # padded to 288 bit list of BitVec 1
    # Actually model as 288 BitVec 1 variables; constants as BitVecVal(0/1,1)
    from z3 import BitVecVal
    state = [BitVecVal(0,1) if v==0 else BitVecVal(1,1) if v in (0,1) and isinstance(v,int) else v for v in state]
    # Wait: key/iv already BitVec; need uniform: use helper to build
    # (full impl enumerates state as list of BitVec 1)
    # Clock `reduced_clocks` times
    for _ in range(reduced_clocks):
        state = trivium_clock(state)
    # Constrain keystream bits
    for i, kb in enumerate(ct_keystream):
        # keystream bit is linear combo before clock? Depends on spec order
        s.add(trivium_keystream_bit(state) == kb)
        state = trivium_clock(state)
    if s.check().sat:
        m = s.model()
        return [m[k].as_long() & 1 for k in key]
    return None
```

注意：Trivium 初始化除三个 `AND` 门外（`s90&s91` 等）完全线性。保持 `reduced_clocks < 400` 只留下 ~`3*reduced_clocks` 个非线性项 — 对 Z3 友好。在 1152 个时钟时，次数爆炸且 Z3 超时 — 挑战必须减小它。

**Grain — 80 位与 128 位变体：**

Grain 使用 LFSR + NFSR + 过滤器 `h(x)`。初始化将密钥加载到 NFSR，IV 加载到 LFSR（补 1），然后时钟 160（Grain-v1）或 320（Grain-128a）次，将输出反馈回两个寄存器。

```python
def grain80_recover(keystream_bits, reduced_clocks=80):
    """Toy Grain-80 recovery model: NFSR 80 + LFSR 80, 160 init reduced to 80."""
    from z3 import BitVec, Solver, BitVecVal
    key = [BitVec(f'k{i}', 1) for i in range(80)]
    # LFSR init often known IV; Grain-128a: 96-bit IV
    s = Solver()
    # Model Grain80 clock: nfsr_next = lfsr[0] ^ nfsr[0]^nfsr[5]^... ; lfsr_next = feedback poly
    # Filter h = ... ; output = h(...) ^ nfsr[62] ^ ...
    # (omit full polynomial for brevity; use spec: Grain v1 uses taps (0,13,23,38,51,62) etc.)
    # Add reduced_clocks, then constrain keystream
    return s

# Checklist for Grain CTF:
# - Grain-v1: 80-bit key, 64-bit IV, 160 state, 160 init
# - Grain-128a: 128-bit key, 96-bit IV, 256 state, 320 init (feedback also includes auth)
```

**Mickey — 2.0（211 状态）vs Mickey-128（260）：**

Mickey 使用两个不规则时钟寄存器 `R`（线性）和 `S`（非线性）。初始化时钟 `211`（Mickey 2.0）或 `260`（128）。减轮变体时钟 `50-100` 并给出 `~100` 个密钥流比特 → 超定 Z3 系统（状态比特 211，方程 100+ 非线性，在减轮时仍可解）。

```python
def mickey_clock(R, S, mixed_bit):
    """One Mickey clock; control bits decide clocking irregularity."""
    control_R = S[34] ^ R[67]  # simplified; real control uses COMP0/COMP1
    control_S = S[67] ^ R[33]
    # ... linear vs nonlinear update per register
    return R_next, S_next

# Recovery: symbolic R,S, unroll reduced_clocks + len(keystream), constrain output = R[0]^S[0]
```

<details><summary>Sage 回退（可选）</summary>

```python
from sage.all import *

# Sage: model Trivium as Boolean polynomial system; use sage's sat solver
# Trivium's 3 AND gates are degree-2; at reduced rounds the system stays degree < 4
# Sage's `BooleanPolynomialRing` + `solve` is alternative to Z3 BitVec
def sage_trivium(keystream, clocks=300):
    B = BooleanPolynomialRing(80, 'k')
    # encode Trivium equations as BooleanPolynomials, then
    # B.ideal(equations).groebner_basis() or sat_solve — prefer Z3 path for large clocks
    pass
```

</details>

**清单 — 面对 Trivium/Grain/Mickey 时：**

1. 阅读规范：确认密钥/IV 大小和状态布局。CTF 几乎总是告诉你密码名称或在源码中展示三寄存器移位。
2. 统计二进制/源码中的初始时钟 — 如果逐字出现 `1152`/`160`/`320`/`211`/`260`，是全轮（可能不是 Z3）。如果看到 `for _ in range(300)` 或 `160`，则是减轮。
3. 检查获得多少密钥流 — 需要 `>= key_bits * 1.2` 个方程以超定。
4. 在 Z3 中建模：每位状态用 `BitVec(1)`，AND 用 `&`，XOR 用 `^`。精确展开 `reduced_clocks + len(keystream)`。使用 `Array`（当状态是 `S[256]` 风格时）。
5. 如果 Z3 卡住 — 尝试 `Tactic('bv').solver()` 或 `SolverFor('QF_BV')`，并通过二分查找 `reduced_clocks` 进一步减少初始化。

**参考：** eSTREAM 组合（Trivium/Grain/Mickey 规范），密码文档 `TriviumSpec.pdf`、`GrainSpec.pdf`。
