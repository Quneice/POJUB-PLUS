# CTF Crypto - 现代密码攻击

分组密码攻击、MAC 伪造、padding oracle 以及认证加密。关于哈希/签名攻击（哈希扩展、PBKDF2、MD5 碰撞、Rabin、ECB oracle），参见 [modern-ciphers-2.md](modern-ciphers-2.md)。关于流密码攻击（LFSR、RC4、XOR），参见 [stream-ciphers.md](stream-ciphers.md)。

## 目录
- [AES-CFB-8 静态 IV 状态伪造](#aes-cfb-8-static-iv-state-forging)
- [图像上的 ECB 模式泄露](#ecb-pattern-leakage-on-images)
- [Padding Oracle 攻击](#padding-oracle-attack)
- [CBC-MAC 与 OFB-MAC 漏洞对比](#cbc-mac-vs-ofb-mac-vulnerability)
- [非置换 S-box 碰撞攻击](#non-permutation-s-box-collision-attack)
- [LCG 部分输出恢复（0xFun 2026）](#lcg-partial-output-recovery-0xfun-2026)
- [弱哈希函数 / GF(2) 高斯消元](#weak-hash-functions--gf2-gaussian-elimination)
- [合数模上的仿射密码（Nullcon 2026）](#affine-cipher-over-composite-modulus-nullcon-2026)
- [使用派生密钥的 AES-GCM（EHAX 2026）](#aes-gcm-with-derived-keys-ehax-2026)
- [AES-GCM Nonce 重用 / Forbidden 攻击](#aes-gcm-nonce-reuse--forbidden-attack)
- [类 Ascon 减轮差分密码分析（srdnlenCTF 2026）](#ascon-like-reduced-round-differential-cryptanalysis-srdnlenctf-2026)
- [自定义线性 MAC 伪造（Nullcon 2026）](#custom-linear-mac-forgery-nullcon-2026)
- [CBC Padding Oracle 攻击](#cbc-padding-oracle-attack)
- [Bleichenbacher / PKCS#1 v1.5 RSA 填充 Oracle](#bleichenbacher--pkcs1-v15-rsa-padding-oracle)
- [生日攻击 / 中间相遇](#birthday-attack--meet-in-the-middle)
- [基于 CRC32 碰撞的签名伪造（iCTF 2013）](#crc32-collision-based-signature-forgery-ictf-2013)
- [通过逐字节归零 Oracle 恢复 AES 密钥（CONFidence CTF 2017）](#aes-key-recovery-via-byte-by-byte-zeroing-oracle-confidence-ctf-2017)
- [AES-CTR 常量计数器 / 重复密钥流（SHA2017）](#aes-ctr-constant-counter--repeating-keystream-sha2017)
- [自定义 SPN 按列 XOR 暴力破解（Hack Dat Kiwi 2017）](#custom-spn-column-wise-xor-brute-force-hack-dat-kiwi-2017)
- [AES-CTR 比特翻转 + CRC 线性签名伪造（hxp CTF 2017）](#aes-ctr-bitflip--crc-linearity-signature-forgery-hxp-ctf-2017)
- [通过错误消息解密 Oracle 伪造 AES-CBC 密文（Nuit du Hack CTF 2018）](#aes-cbc-ciphertext-forging-via-error-message-decryption-oracle-nuit-du-hack-ctf-2018)
- [用于 PDF 签名伪造的 SHA-1 选择前缀碰撞（DEF CON Quals 2018）](#sha-1-chosen-prefix-collision-for-pdf-signature-forgery-def-con-quals-2018)
- [哈希链原像认证绕过（picoCTF 2017）](#hash-chain-preimage-authentication-bypass-picoctf-2017)
- [通过块边界对齐剥离 AES-CBC Nonce（Trend Micro 2018）](#aes-cbc-nonce-strip-via-block-boundary-alignment-trend-micro-2018)

另请参见 [modern-ciphers-2.md](modern-ciphers-2.md)，其中涵盖 CRC32 伪造、Blum-Goldwasser、哈希长度扩展、压缩 oracle、哈希时间反转、OFB 可逆 RNG、弱密钥派生、HMAC-CRC、DES 弱密钥、SRP 绕过、修改版 AES S-Box、square 攻击、AES-ECB 逐字节攻击、AES-ECB 剪切粘贴攻击、AES-CBC IV 比特翻转、Rabin LSB 奇偶 Oracle、PBKDF2 预哈希绕过、MD5 多重碰撞、自定义哈希状态逆转以及 CRC32 暴力破解。

---

## AES-CFB-8 静态 IV 状态伪造

**模式（Cleverly Forging Breaks）：** 使用 8 位反馈并重用 IV 的 AES-CFB 允许重建内部状态。

**关键洞察：** 加密 16 个已知字节后，AES 内部移位寄存器的状态完全由这些密文字节确定。从已知状态继续加密即可伪造新的密文。

---

## 图像上的 ECB 模式泄露

**模式（Electronic Christmas Book）：** AES-ECB 作用于 BMP/图像数据时会保留视觉模式。

**利用：** 相同的明文块会产生相同的密文块，即使加密后也会暴露图像结构。可通过目视方式重排或识别这些模式。

---

## Padding Oracle 攻击

**模式（The Seer）：** 服务器会泄露解密后的填充是否有效。

**逐字节解密：**
```python
def decrypt_byte(block, prev_block, position, oracle, known):
    """known = bytearray(16) tracking recovered intermediate bytes for this block."""
    for guess in range(256):
        modified = bytearray(prev_block)
        # Set known bytes to produce valid padding
        pad_value = 16 - position
        for j in range(position + 1, 16):
            modified[j] = known[j] ^ pad_value
        modified[position] = guess
        if oracle(bytes(modified) + block):
            return guess ^ pad_value
```

---

## CBC-MAC 与 OFB-MAC 漏洞对比

OFB 模式生成的密钥流可被用于 XOR 操作以伪造签名。

**攻击：** 如果已拥有已知明文 P1 的签名，则可为 P2 伪造：
```text
new_sig = known_sig XOR block2_of_P1 XOR block2_of_P2
```

**重要：** 计算时别忘了 PKCS#7 填充！暴力破解空间很小？把全部组合都试一遍即可（例如 2 个未知数字共 100 种）。

**关键洞察：** OFB-MAC 生成的密钥流与明文无关，因此只要知道一组（消息, MAC）对，就能通过 XOR 消去已知明文块并 XOR 加入新明文块，从而为任意消息伪造 MAC。CBC-MAC 没有这一弱点，因为每个块的加密都依赖于前一个密文块。

---

## 非置换 S-box 碰撞攻击

**模式（Tetraes, Nullcon 2026）：** 具有 S-box 碰撞的自定义类 AES 密码。

**检测：** `len(set(sbox)) < 256` 意味着存在碰撞。找出碰撞对及其 XOR 差值（delta）。

**攻击：** 对每个密钥字节，尝试相差该 delta 的 256 个明文。当 `ct1 == ct2` 时，说明 S-box 输入落在碰撞集合中。每个字节有 2 路歧义，共 2^16 的暴力破解空间。总计需要 4,097 次 oracle 查询。

完整的 S-box 碰撞分析代码参见 [advanced-math.md](advanced-math.md)。

---

## LCG 部分输出恢复（0xFun 2026）

**参数已知：** 如果 LCG（线性同余生成器）的常量（M, A, C）已知，且输出为 `state mod N`，则从 output 起以 N 为步长遍历模数范围来查找状态：
```python
# output = state % N, state = (A * prev + C) % M
for candidate in range(output, M, N):
    # Check if candidate is consistent with next output
    next_state = (A * candidate + C) % M
    if next_state % N == next_output:
        print(f"State: {candidate}")
```

**仅高位可见（例如 64 位中的高 32 位）：** 暴力枚举低 32 位：
```python
for low in range(2**32):
    state = (observed_upper << 32) | low
    next_state = (A * state + C) % M
    if (next_state >> 32) == next_observed_upper:
        print(f"Full state: {state}")
```

**关键洞察：** LCG 输出截断（取模或只保留高位）会隐藏部分状态，但连续输出会对其形成约束。当输出为 `state mod N` 时，以 N 为步长遍历模数范围生成候选；当只有高位可见时，暴力枚举隐藏的低位并用下一个输出进行验证。

---

## 弱哈希函数 / GF(2) 高斯消元

仅由 XOR 和旋转构成的线性置换可以从代数上攻破。构造变换矩阵并在 GF(2) 上求解即可。

```python
import numpy as np

def solve_gf2(A, b):
    """Solve Ax = b over GF(2)."""
    m, n = A.shape
    Aug = np.hstack([A, b.reshape(-1, 1)]) % 2
    pivot_cols, row = [], 0
    for col in range(n):
        pivot = next((r for r in range(row, m) if Aug[r, col]), None)
        if pivot is None: continue
        Aug[[row, pivot]] = Aug[[pivot, row]]
        for r in range(m):
            if r != row and Aug[r, col]: Aug[r] = (Aug[r] + Aug[row]) % 2
        pivot_cols.append((row, col)); row += 1
    if any(Aug[r, -1] for r in range(row, m)): return None
    x = np.zeros(n, dtype=np.uint8)
    for r, c in reversed(pivot_cols):
        x[c] = Aug[r, -1] ^ sum(Aug[r, c2] * x[c2] for c2 in range(c+1, n)) % 2
    return x
```

**关键洞察：** 仅由 XOR 和旋转构建的哈希函数（不含 S-box 或模加法）在 GF(2) 上是线性的。将变换表示为二进制矩阵，再用高斯消元求逆即可直接恢复原像。这可以攻破任何避开非线性运算的“自定义哈希”。

---

## 合数模上的仿射密码（Nullcon 2026）

合数模 M 下的仿射加密 `c = A*x + b (mod M)`：将其拆分到各素因子域中分别求逆，再用 CRT 重组。完整的选择明文密钥恢复与实现参见 [advanced-math.md](advanced-math.md#affine-cipher-over-non-prime-modulus-nullcon-2026)。

---

## 使用派生密钥的 AES-GCM（EHAX 2026）

**模式：** 恢复出秘密（例如来自 LWE、密钥交换）后的最后一步解密。会话 nonce 和 AES 密钥由恢复出的秘密经 SHA-256 哈希派生得到。

```python
import hashlib
from Crypto.Cipher import AES

# Common key derivation chain:
# 1. Recover secret bytes (s_bytes) from crypto challenge
# 2. Unwrap session nonce: nonce = wrapped_nonce XOR SHA256(s_bytes)[:nonce_len]
# 3. Derive AES key: key = SHA256(s_bytes + session_nonce)
# 4. Decrypt AES-GCM

def decrypt_with_derived_key(s_bytes, wrapped_nonce, ciphertext, aes_nonce, tag, nonce_len=16):
    secret_hash = hashlib.sha256(s_bytes).digest()
    session_nonce = bytes(a ^ b for a, b in zip(wrapped_nonce, secret_hash[:nonce_len]))
    aes_key = hashlib.sha256(s_bytes + session_nonce).digest()
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=aes_nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)
```

**关键洞察：** 当 AES-GCM 认证失败（`ValueError: MAC check failed`）时，说明派生密钥有误 —— 通常意味着上游的秘密恢复不正确，或字节序被颠倒。

---

## AES-GCM Nonce 重用 / Forbidden 攻击

AES-GCM（Galois/Counter Mode）将 AES-CTR 加密与 GHASH 多项式认证标签结合在一起。在相同密钥下重用一个 nonce 是灾难性的 —— 它既允许恢复明文，也允许恢复认证密钥。

**CTR 密钥流重用：** 相同 nonce = 相同密钥流。将两个密文 XOR 即可消去密钥流：`C1 XOR C2 = P1 XOR P2`。若其中一条消息的明文已知，即可恢复另一条。

**GHASH 认证密钥恢复：** 认证标签是 GF(2^128) 上的多项式求值。两条使用相同 nonce 的消息会针对同一个认证密钥 H 给出两个方程。将标签多项式 XOR 后在 GF(2^128) 上因式分解，即可恢复 H。得到 H 后，便可为任意消息伪造有效标签。

```python
from Crypto.Cipher import AES
# Pure-Python GHASH over GF(2^128) using pycryptodome / galois
# GHASH is polynomial evaluation; use galois or manual GF(2^128) arithmetic

def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))

# Given: two (ciphertext, tag, nonce) pairs with same nonce
# Step 1: Recover plaintext via CTR keystream reuse
keystream = xor(known_plaintext, ciphertext1)
plaintext2 = xor(keystream, ciphertext2)

# Step 2: Recover GHASH auth key H
# GHASH(H, aad, ciphertext) = sum blocks * H^{n-i+1} over GF(2^128).
# Long messages: pip install galois + factor P(H)=T1-T2-GHASH_diff(H),
# or use nonce-disrespect tool. 1-block case below needs nothing else:
# verified end-to-end against real AES-GCM (forge passes decrypt_and_verify).
_MASK128 = (1 << 128) - 1

def gmul(x, y):
    """GF(2^128) multiply, NIST SP 800-38D Alg.1. Ints are big-endian blocks."""
    z, v = 0, y & _MASK128
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xE1000000000000000000000000000000
    return z & _MASK128

def _gpow(a, e):
    r = 1 << 127  # field identity in this encoding
    while e:
        if e & 1:
            r = gmul(r, a)
        a = gmul(a, a)
        e >>= 1
    return r

def ginv(a):
    return _gpow(a, (1 << 128) - 2)  # Fermat, single-primitive

def _gsqrt(a):
    for _ in range(127):  # a^(2^127): sqrt in char 2, single-primitive
        a = gmul(a, a)
    return a

# 1-block empty-AAD: GHASH = ((C*H) ^ L)*H with L = 128-bit length block,
# so T1 ^ T2 = (C1 ^ C2)*H^2 -- quadratic, solve H^2 then sqrt.
def ghash_recover_h_1block(c1, c2, t1, t2):
    d = (int.from_bytes(c1, "big") ^ int.from_bytes(c2, "big")) & _MASK128
    t = (int.from_bytes(t1, "big") ^ int.from_bytes(t2, "big")) & _MASK128
    if d == 0:
        raise ValueError("ciphertexts identical -- need distinct blocks")
    return _gsqrt(gmul(t, ginv(d)))  # H as int; verify by recomputing tag

# Step 3: Forge tags for arbitrary messages
# GHASH(H, aad, ciphertext) computed with recovered H
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from Crypto.Cipher import AES
from sage.all import GF, PolynomialRing

# Given: two (ciphertext, tag, nonce) pairs with same nonce
# Step 1: Recover plaintext via CTR keystream reuse
keystream = xor(known_plaintext, ciphertext1)
plaintext2 = xor(keystream, ciphertext2)

# Step 2: Recover GHASH auth key H
# Construct tag difference polynomial in GF(2^128)
F = GF(2**128, 'x', modulus=...)  # GCM polynomial
# T1 XOR T2 = P(H) where P is polynomial from ciphertext difference
# Factor P(H) = 0 to find H candidates
# Verify H against known tags

# Step 3: Forge tags for arbitrary messages
# GHASH(H, aad, ciphertext) computed with recovered H
```

</details>

**工具：** [nonce-disrespect](https://github.com/nonce-disrespect/nonce-disrespect) 可自动从重用 nonce 的 GCM 密文中恢复 GHASH 密钥并伪造标签。

**短 nonce 暴力破解：** 当 GCM 使用较短的 nonce（1-4 字节）且密钥已知时，可暴力枚举所有 nonce 取值。1 字节 nonce 的 AES-GCM 只有 256 个候选值。

**关键洞察：** AES-GCM 是“一次性 nonce”方案 —— 仅一次 nonce 重用就会同时破坏机密性（CTR 密钥流重用）和真实性（GHASH 密钥恢复）。在 GCM 题目流量中务必检查是否有重复 nonce。

---

## 类 Ascon 减轮差分密码分析（srdnlenCTF 2026）

**模式（Lightweight）：** 扩散能力减弱的 4 轮类 Ascon 置换。输出比特差分中的密钥相关偏置使得可以通过选择输入差分来恢复密钥。

**攻击：**
1. 精确复现该置换（关键点：S-box 之后 x4 的赋值顺序很关键）
2. 使用预计算的 64×64 GF(2) 逆矩阵对 x0 的线性层求逆
3. 对每个比特位置 i，使用 `diff = (1<<i, 1<<i)` 在多个样本上进行查询
4. 测量输出比特 `j1 = (i+1) mod 64` 与 `j2 = (i+14) mod 64` 处的经验偏置
5. 借助符号模式掩码，通过基于质心的聚类对密钥比特 `(k0[i], k1[i])` 进行分类
6. 在会话内验证候选密钥；用额外样本细化低余量的比特

**GF(2) 线性层求逆：**
```python
def build_inverse(shifts=(19, 28)):
    """Construct GF(2) inverse matrix for Ascon-like linear layer: x ^= rot(x,19) ^ rot(x,28)."""
    # Build 64x64 matrix over GF(2)
    # Convention: (M*v)[i] = v[i] ^ v[(i+19)%64] ^ v[(i+28)%64], i.e. bit index
    # shifted UP by the shift. If your implementation rotates the other way
    # (Ascon's reference uses ROTR), mirror the index: M[out_bit][(out_bit-s)%64].
    M = [[0]*64 for _ in range(64)]
    for out_bit in range(64):
        M[out_bit][out_bit] = 1
        for shift in shifts:
            M[out_bit][(out_bit + shift) % 64] ^= 1
    # Gaussian elimination to find inverse
    aug = [row + [1 if i == j else 0 for j in range(64)] for i, row in enumerate(M)]
    for col in range(64):
        pivot = next(r for r in range(col, 64) if aug[r][col])
        aug[col], aug[pivot] = aug[pivot], aug[col]
        for r in range(64):
            if r != col and aug[r][col]:
                aug[r] = [a ^ b for a, b in zip(aug[r], aug[col])]
    return [row[64:] for row in aug]
```

**用于密钥分类的质心聚类：**
```python
# For each bit position, measure bias at two output positions
# 4 possible (k0[i], k1[i]) pairs → 4 centroid patterns
# Uses sign-pattern mask CMASK=0x73 to account for bit-position-dependent behavior
# Classify by minimum Euclidean distance in 2D bias space
CMASK = 0x73
for i in range(64):
    bias_j1, bias_j2 = measure_biases(i, samples)
    mask_bit = (CMASK >> (i % 8)) & 1
    centroids = centroid_table[mask_bit]  # Precomputed per-position centroids
    k0_bit, k1_bit = min(range(4), key=lambda c: euclidean_dist(
        (bias_j1, bias_j2), centroids[c]))
```

**关键洞察：** 当轮数不足以实现完全扩散时，减轮轻量级密码（Ascon、GIFT 等）会出现可利用的偏置。线性层的逆可以代数地求出，而在选择明文查询中测得的差分偏置能够揭示单个密钥比特。只要有足够多的样本，即使测量带有噪声，这种方法也是实用的。

---

## 自定义线性 MAC 伪造（Nullcon 2026）

**模式（Pasty）：** 服务器用一种自定义的基于 SHA-256 的构造为粘贴 ID 签名。该签名对由密钥派生出的三个 8 字节秘密块是线性的。

**结构：** 对每个 8 字节输出块 `i`：
- `selector = SHA256(id)[i*8] % 3` → 选择使用哪个秘密块
- `out[i] = hash_block[i] XOR secret[selector] XOR chain[i-1]`

**恢复：** 创建约 10 条粘贴以收集 `(id, sig)` 对。每个对可揭示 4 个 selector 对应的 `secret[selector]`。大约 4-5 对即可恢复全部 3 个秘密块。随后即可为目标 ID 伪造签名。

**关键洞察：** 自定义密码构造中的线性性（基于 XOR 的签名）使其极易被伪造。务必检查 MAC 是否具有这样的性质：知道秘密分量后，就能为任意输入计算出有效签名。

---

## CBC Padding Oracle 攻击

**模式：** 服务器会泄露 CBC 模式密文是否具有有效的 PKCS#7 填充（通过错误消息、时序或状态码）。无需密钥即可逐块解密任意密文。

```python
from pwn import *
import requests

def padding_oracle(iv, ct):
    """Returns True if server accepts padding."""
    resp = requests.post(URL, data={'iv': iv.hex(), 'ct': ct.hex()})
    return 'padding' not in resp.text.lower()  # or check status code

def decrypt_block(prev_block, target_block):
    """Decrypt one 16-byte block using padding oracle."""
    intermediate = bytearray(16)
    plaintext = bytearray(16)

    for byte_pos in range(15, -1, -1):
        pad_val = 16 - byte_pos
        # Set already-known bytes to produce correct padding
        crafted = bytearray(16)
        for k in range(byte_pos + 1, 16):
            crafted[k] = intermediate[k] ^ pad_val

        for guess in range(256):
            crafted[byte_pos] = guess
            if padding_oracle(bytes(crafted), target_block):
                intermediate[byte_pos] = guess ^ pad_val
                plaintext[byte_pos] = intermediate[byte_pos] ^ prev_block[byte_pos]
                break

    return bytes(plaintext)
```

**工具：**
```bash
# PadBuster — automated padding oracle exploitation
padbuster http://target/decrypt.php ENCRYPTED_B64 16 \
  -encoding 0 -error "Invalid padding"

# Python: pip install padding-oracle
from padding_oracle import PaddingOracle
oracle = PaddingOracle(block_size=16, oracle_fn=check_padding)
plaintext = oracle.decrypt(ciphertext, iv=iv)
```

**关键洞察：** oracle 只需能区分“填充有效”与“填充无效”即可。这种区分可以表现为不同的 HTTP 状态码、错误消息、响应时间，甚至应用程序是否继续处理该请求。每次查询 1 比特的信息就足够了。每个块最多需要 256 x 16 = 4096 次查询。

**检测：** CBC 模式加密 + 填充错误时任何可区分的行为差异。常见于 Cookie 加密、令牌系统和加密的 API 参数中。

---

## Bleichenbacher / PKCS#1 v1.5 RSA 填充 Oracle

**模式：** 使用 PKCS#1 v1.5 填充的 RSA 加密，服务器会泄露解密后的明文是否具有有效的 `0x00 0x02` 前缀。通过自适应选择密文攻击即可恢复明文。

```python
import gmpy2

def bleichenbacher_oracle(c, n, e):
    """Returns True if RSA decryption has valid PKCS#1 v1.5 padding (0x00 0x02 prefix)."""
    resp = send_to_server(c)
    return resp.status_code != 400  # Server returns 400 on bad padding

def bleichenbacher_attack(c0, n, e, oracle, k):
    """
    c0: target ciphertext (integer)
    k: byte length of modulus (e.g., 256 for RSA-2048)
    """
    B = pow(2, 8 * (k - 2))

    # Step 1: Start with s1 = ceil(n / 3B)
    s = (n + 3 * B - 1) // (3 * B)

    # Step 2: Search for s where oracle(c0 * s^e mod n) is True
    while True:
        c_prime = (c0 * pow(s, e, n)) % n
        if oracle(c_prime, n, e):
            break
        s += 1

    # Step 3: Narrow interval [a, b] using s values
    # Repeat: find new s, narrow interval, until a == b
    # When interval collapses, plaintext = a * modinv(s, n) % n
    # (Full implementation requires interval tracking — use existing tools)
```

**工具：**
```bash
# ROBOT attack scanner (modern Bleichenbacher variant)
python3 robot-detect.py -H target.com

# TLS-Attacker framework
java -jar TLS-Attacker.jar -connect target:443 -workflow_type BLEICHENBACHER
```

**关键洞察：** 该攻击是自适应的 —— 每次 oracle 响应都会缩小可能明文的范围。对 RSA-2048 通常需要约 10,000 次 oracle 查询。ROBOT 攻击（Return Of Bleichenbacher's Oracle Threat）表明，借助细微的时序差异，该攻击会影响现代 TLS 实现。任何能区分“填充错误”和“内容错误”的服务器都存在漏洞。

---

## 生日攻击 / 中间相遇

**模式：** 利用生日悖论在哈希函数或 MAC 中寻找碰撞。对于 n 位哈希，经过约 2^(n/2) 个随机输入即可期望出现碰撞。

```python
import hashlib, os

def birthday_collision(hash_fn, output_bits, prefix=b''):
    """Find two inputs with the same truncated hash."""
    target_bytes = output_bits // 8
    seen = {}

    while True:
        msg = prefix + os.urandom(16)
        h = hash_fn(msg).digest()[:target_bytes]
        if h in seen:
            return seen[h], msg  # Collision found!
        seen[h] = msg

# Example: find collision on first 4 bytes of SHA-256 (~65536 attempts)
msg1, msg2 = birthday_collision(hashlib.sha256, 32)
```

**中间相遇（2DES、双重加密）：**
```python
def meet_in_the_middle(encrypt_fn, decrypt_fn, plaintext, ciphertext, keyspace):
    """Break double encryption E(k2, E(k1, pt)) = ct."""
    # Forward: encrypt plaintext with all possible k1
    forward = {}
    for k1 in keyspace:
        intermediate = encrypt_fn(k1, plaintext)
        forward[intermediate] = k1

    # Backward: decrypt ciphertext with all possible k2
    for k2 in keyspace:
        intermediate = decrypt_fn(k2, ciphertext)
        if intermediate in forward:
            return forward[intermediate], k2  # Found k1, k2!
```

**关键洞察：** 生日攻击：n 位哈希要达到 50% 的碰撞概率需要约 2^(n/2) 次查询。32 位哈希约需 6.5 万次，64 位约需 40 亿次。中间相遇将双重加密从 O(2^(2k)) 降低到 O(2^k) 时间 + O(2^k) 空间 —— 这就是 2DES 相比 DES 只多提供 1 位安全性的原因。

---

## 基于 CRC32 碰撞的签名伪造（iCTF 2013）

**模式：** CRC32 是线性的 —— 在任意消息后追加 4 个精心选择的字节即可得到目标 CRC32 值，从而在不知道密钥的情况下伪造签名。

**关键洞察：** `CRC32(msg || secret)` 不是安全的 MAC。给定任意已签名响应 `(msg, sig)`，可以计算出 4 个后缀字节，使得 `CRC32(forged_msg || suffix || secret) == target_sig`。CRC32 的线性性意味着后缀计算是确定性的，且瞬间完成。

```python
import struct, binascii

# CRC-32 (reflected, poly 0xEDB88320) is GF(2)-affine in the register and in the
# bytes fed in, so the 4-byte suffix is a linear system -- solve it, do not guess.
_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0xEDB88320 if _c & 1 else _c >> 1
    _TABLE.append(_c)

def _register(data):
    r = 0xFFFFFFFF
    for b in data:
        r = (r >> 8) ^ _TABLE[(r ^ b) & 0xFF]
    return r

def crc32_forge(data, target_crc, n=4):
    """Append n bytes so binascii.crc32(data + suffix) == target_crc."""
    def final(reg0, svec):
        r = reg0
        for b in svec:
            r = (r >> 8) ^ _TABLE[(r ^ b) & 0xFF]
        return r
    A = final(_register(data), [0] * n)      # register after data + 4 zero bytes
    B0 = final(0, [0] * n)
    cols = []
    for j in range(8 * n):                    # image of each suffix bit
        s = [0] * n; s[j // 8] = 1 << (j % 8)
        cols.append(final(0, s) ^ B0)
    rows = [sum(1 << j for j, c in enumerate(cols) if (c >> b) & 1) for b in range(32)]
    rhs = (target_crc ^ 0xFFFFFFFF) ^ A
    aug = [(rows[b], (rhs >> b) & 1) for b in range(32)]
    pivrow = {}
    for col in range(31, -1, -1):
        sel = next((r for r in range(32)
                    if (aug[r][0] >> col) & 1 and r not in pivrow.values()), None)
        if sel is None:
            continue
        pivrow[col] = sel
        for r in range(32):
            if r != sel and (aug[r][0] >> col) & 1:
                aug[r] = (aug[r][0] ^ aug[sel][0], aug[r][1] ^ aug[sel][1])
    sol = [0] * n
    for col, r in pivrow.items():
        if aug[r][1]:
            sol[col // 8] |= 1 << (col % 8)
    return bytes(sol)

# usage: forged = crc32_forge(msg, target_sig)  ->  crc32(forged) == target_sig
```

**适用场景：** 任何使用 CRC32 作为消息认证码（MAC）的协议。CRC32 是一种校验和，而非密码学哈希 —— 它不能抵御对抗性篡改，无法提供完整性保证。

---

## 通过逐字节归零 Oracle 恢复 AES 密钥（CONFidence CTF 2017）

**模式：** 当服务允许有选择地将密钥字节清零时（例如通过密钥槽索引中的整数溢出），可以一次测试一个字节来恢复完整的 AES 密钥。

```python
# Service has key slots and a "regenerate" function with integer overflow
# offset = index * ENTRY_SIZE wraps around, allowing arbitrary byte zeroing

# Strategy: zero bytes progressively, brute-force each unknown byte
for byte_pos in range(16):
    # Zero all bytes EXCEPT byte_pos (by overflowing index calculation)
    zero_index = (target_offset * modinv(ENTRY_SIZE, 2**32)) % 2**32
    regenerate(zero_index)

    # Key is now: [0,0,...,key[byte_pos],...,0,0]
    # Brute-force the single non-zero byte (256 possibilities)
    known_ct = encrypt(known_pt)
    for guess in range(256):
        test_key = bytes([0]*byte_pos + [guess] + [0]*(15-byte_pos))
        if AES.new(test_key, AES.MODE_ECB).encrypt(known_pt) == known_ct:
            recovered_key[byte_pos] = guess
            break
```

**关键洞察：** `index * ENTRY_SIZE` 计算中的整数溢出可以指向任意内存偏移。通过有选择地将除一个字节之外的所有密钥字节清零，密钥就变得可以逐字节轻松暴力破解（每字节 256 次尝试，共 4096 次，而完整密钥需 2^128）。

**参考资料：** CONFidence CTF 2017

---

## AES-CTR 常量计数器 / 重复密钥流（SHA2017）

**模式：** 当 AES-CTR 实现使用 `counter=lambda: secret`（一个常量函数）时，计数器永不递增。固定计数器的 AES-CTR 每次调用都会产生相同的 16 字节块 —— 等价于字节级别、使用 16 字节重复密钥的维吉尼亚密码。

```python
# Constant counter makes CTR equivalent to repeating-key XOR
key_byte = ciphertext_byte ^ known_plaintext_byte
# Apply recovered key bytes across all 16-byte-aligned blocks
for i, ct_byte in enumerate(ciphertext):
    plaintext_byte = ct_byte ^ keystream[i % 16]
```

**借助文件格式头进行利用：**
1. 根据上下文识别文件格式（例如 PDF 文件的 `%PDF-1.`）
2. 将已知文件头字节与密文 XOR，恢复出 `keystream[0:len(header)]`
3. 迭代扩展：利用已恢复的明文猜测下一个结构关键字（`endobj`、`/Page`、`stream` 等），验证 XOR 结果是否为一致的 ASCII，并进一步延长密钥流
4. 工具：`otp_pwn` 支持针对该工作流的交互式块对齐 crib-dragging

**关键洞察：** 常量 AES-CTR 计数器 = 重复的 16 字节维吉尼亚密钥。已知文件格式的 magic 字节可为通过 crib-dragging 进行的迭代密钥恢复提供起点。任何位于块对齐位置的已知明文都会揭示该位置完整的密钥流字节。

**参考资料：** SHA2017

---

## 自定义 SPN 按列 XOR 暴力破解（Hack Dat Kiwi 2017）

**模式：** SPN（Substitution-Permutation Network，代换-置换网络）密码，使用基于种子的 sbox/pbox 以及最后的 XOR 密钥层。如果 XOR 密钥按列施加（每个密钥字节独立影响一个列位置），那么就可以利用可打印文本一致性作为 oracle，分别对每个密钥字节进行暴力破解。

**攻击：**
1. 收集多个密文块（相同密钥、不同明文）
2. 对每个列位置 `c`（0-15），尝试全部 256 个候选密钥字节 `k`
3. 应用逆 pbox 和 sbox 撤销 SPN 轮，然后与候选 `k` 做 XOR
4. 仅保留所有块在位置 `c` 均产生可打印 ASCII 的候选值
5. 对多个块的有效候选取交集即可恢复每个密钥字节

**多轮变体：** 每次剥去一层。恢复最外层 XOR 密钥后，使用已恢复的字节应用该轮的逆 pbox/sbox，然后对下一内层轮重复此过程。

**基于种子的置换依赖：** 当 sbox 与 pbox 由同一个种子生成时，恢复部分密钥字节就能约束该种子（进而约束其余置换表项）。可利用这一点在存在跨列依赖的列之间传播部分解。

**关键洞察：** SPN 密码中按列对齐的 XOR 层允许借助可打印文本一致性作为 oracle 进行独立的逐字节暴力破解。种子派生的置换在不同列之间复用密钥，从而传播部分解。

**参考资料：** Hack Dat Kiwi 2017

---

## AES-CTR 比特翻转 + CRC 线性签名伪造（hxp CTF 2017）

**模式：** AES-CTR 允许通过 XOR 对明文进行定向修改。CRC 对 XOR 是线性的：`CRC(A ^ B) = CRC(A) ^ CRC(B) ^ CRC(zeros)`。在密文中把 `{admin: 0}` 翻转为 `{admin: 1}`，并修正加密的 CRC：

```python
import binascii
# X = desired_plaintext XOR original_plaintext (flip bit)
X = b'\x00' * offset + b'\x01' + b'\x00' * remaining
crc_diff = binascii.crc32(X) ^ binascii.crc32(b'\x00' * len(X))
# New ciphertext = old_ciphertext XOR X (for data portion)
# New CRC ciphertext = old_CRC_ciphertext XOR pack(crc_diff)
```

**关键洞察：** CRC 是 GF(2) 线性的 —— 对明文的基于 XOR 的修改会在不知道密钥的情况下产生可预测的 CRC 变化。当系统使用 AES-CTR 保证机密性、用 CRC 保证完整性（而非 HMAC 或 GCM 等正规 MAC）时，你就可以同时翻转任意明文比特并修正 CRC。这是把 CRC 当作 MAC 的根本性失败：CRC 能检测随机错误，但在流密码下对对抗性篡改毫无防护能力。

**参考资料：** hxp CTF 2017

---

### 通过错误消息解密 Oracle 伪造 AES-CBC 密文（Nuit du Hack CTF 2018）

**模式：** 服务器解密 AES-CBC Cookie，并在错误消息中显示解密后的值。发送全零块，从错误信息中读出解密得到的中间值，与目标明文 XOR 即可逐块伪造密文。可利用伪造的密文通过加密 Cookie 投递盲 SQLi payload。（Nuit du Hack CTF 2018）

```python
# Forge ciphertext for arbitrary plaintext
for i in range(blocks):
    payload = b'\x00' * 16 * (blocks - 1) + last_forged_block
    response = send_payload(payload)
    decrypted = parse_error_message(response)  # server leaks decrypted bytes
    intermediate = decrypted[-16:]
    new_block = xor(target_plaintext_block, intermediate)
    forged_blocks.append(new_block)
```

**关键洞察：** 当服务器在错误消息中泄露解密密文时，无需知道密钥即可伪造任意明文。发送全零 IV 块以获知中间状态，再与目标明文 XOR 得到正确的密文。从最后一个块向前逐块构造。

---

## 用于 PDF 签名伪造的 SHA-1 选择前缀碰撞（DEF CON Quals 2018）

**模式（EmojiVote）：** 服务器通过 OCR 从上传的 PDF 中提取命令，然后对 OCR 得到的字节串计算 `sha1(data)` 作为签名并附上。利用 shattered 风格的 SHA-1 选择前缀碰撞，可构造两个 PDF，它们 OCR 出的命令不同，但具有相同的 SHA-1 摘要。

**利用流程：**
1. 构造 PDF A，使其 OCR 结果为无害命令（不含 `EXECUTE`）；构造 PDF B，使其 OCR 结果为 `EXECUTE <attacker command>`。
2. 为两者填充 shattered 风格的后缀数据，使得 `sha1(A) == sha1(B)`。
3. 提交 A 以获得针对该共享摘要的有效签名。
4. 将该签名重放到 B 上 —— 服务器验证 SHA-1 匹配并执行攻击者命令。

```bash
# Build the two colliding PDFs (cpc = chosen-prefix collision tool)
./cpc prefix_A prefix_B collision_A.pdf collision_B.pdf
sha1sum collision_A.pdf collision_B.pdf  # identical
# Upload A, capture signature, replay on B
```

**关键洞察：** 当协议以 `sign(sha1(M))` 而非直接对 `sign(M)` 的形式对消息签名时，任何 SHA-1 碰撞都会变成签名伪造。选择前缀碰撞已经实用化（cpc/shattered 工具集）—— 签名方只检查摘要，从不检查第二原像。

**参考资料：** DEF CON CTF Qualifier 2018 — writeup 10075

---

## 哈希链原像认证绕过（picoCTF 2017）

**模式（hash_chain）：** 服务器通过要求给出 `hash^(N-1)(seed)`（已知 `hash^N(seed)`）来认证第 N 个挑战。该 seed 可从公开的用户数据推导（例如 `md5(username)`），因此任意攻击者都能从头预计算整条链并回答任意一步。

**利用：**
```python
import hashlib

def H(x): return hashlib.md5(x).digest()

seed = H(username.encode())        # public-derived seed
chain = [seed]
for _ in range(TARGET_N + 1):
    chain.append(H(chain[-1]))

# Server sends chain[N]; answer with chain[N-1]
```

**关键洞察：** 只有 seed 保密时，哈希链才是单向的。如果 seed 可以由公开输入（用户名、挑战 ID、时间戳）重构，整条链就能正向计算出来，“给出前一个哈希”的挑战也就轻而易举。应像对待密钥一样对待 seed。

**参考资料：** picoCTF 2017 — writeup 10031

---

## 通过块边界对齐剥离 AES-CBC Nonce（Trend Micro 2018）

**模式：** 服务器用 AES-CBC 加密 `nonce | padding | identity | timestamp` 并返回 `(iv, ciphertext)`。如果攻击者能选择 padding，使第一个 AES 块（16 字节）*恰好*只容纳 nonce，那么将 IV 向前偏移一个块 —— 复用 `ciphertext[:16]` 作为新 IV、`ciphertext[16:]` 作为新密文 —— 就能得到仅包含 `identity | timestamp` 的有效加密结果。整个过程不需要密钥，因为 CBC 模式对第 2 块的解密是 `AES⁻¹(c[16:32]) XOR c[0:16]`，一旦 nonce 块被提升为 IV，它就恰好是 identity 与 timestamp 的明文。

```python
from Crypto.Cipher import AES
import os

key = os.urandom(16)

# Server builds plaintext and encrypts
def encrypt_with_nonce(identity, timestamp):
    nonce = os.urandom(8)
    padding = b"\x00" * 8          # brings nonce + padding to 16 bytes
    plaintext = nonce + padding + identity + timestamp
    iv = os.urandom(16)
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(plaintext)
    return iv, ct

iv, ct = encrypt_with_nonce(b"admin___________", b"2018-11-01T00:00")

# Attacker rewrites (iv', ct') to drop the nonce block
new_iv = ct[:16]
new_ct = ct[16:]
recovered = AES.new(key, AES.MODE_CBC, new_iv).decrypt(new_ct)
assert recovered.startswith(b"admin")
```

**关键洞察：** CBC 的 IV 只对第一个块起作用 —— 后续每个块都把前一个密文块当作自己的“IV”。这意味着，只要把前一个块（或提供的 IV）提升为新的 IV，CBC 密文的任意连续切片本身就是一段有效的 CBC 密文。只要固定大小的头（nonce、magic 字节、计数器）恰好占据一个块，攻击者就可以复用该块作为 IV 将其剥离。防御方法是将头部绑定进认证标签（AEAD），或将其偏移量纳入 HMAC 计算。

**参考资料：** Trend Micro CTF 2018 — Offensive-Analysis 400, writeup 11130
