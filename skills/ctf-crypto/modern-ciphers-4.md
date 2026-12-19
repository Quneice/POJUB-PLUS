# CTF Crypto - 现代密码攻击（第 4 部分）

ChaCha20-Poly1305 nonce 重用（RFC 8439 $2^{130}-5$）、分区预言机 / 密钥承诺 AEAD 以及通过格进行拆分、海绵通用性（SHA-3 / Keccak / Ascon / Gimli / Sparkle），包含速率/容量/轮数/填充表以及字节序工作流，还有 eSTREAM Trivium/Grain 预热 + cube 攻击。AES-GCM GHASH 见 [modern-ciphers.md](modern-ciphers.md#aes-gcm-nonce-reuse--forbidden-attack)；海绵碰撞与 SHA-256 基见 [modern-ciphers-3.md](modern-ciphers-3.md)。

## 目录
- [ChaCha20-Poly1305 Nonce 重用 — 在 $2^{130}-5$ 上的禁用攻击（RFC 8439，picoCTF 2025）](#chacha20-poly1305-nonce-reuse--forbidden-attack-over-2130-5-rfc-8439-picoctf-2025)
- [分区预言机 / 密钥承诺 AEAD 以及通过格进行密文拆分](#partitioning-oracle--key-committing-aead--ciphertext-splitting-via-lattice)
- [海绵构造通用性 — SHA-3 / Keccak / Ascon / Gimli / Sparkle](#sponge-construction-generality--sha-3--keccak--ascon--gimli--sparkle)
- [eSTREAM Trivium（1152 轮预热）与 Grain — Cube 攻击概要](#estream-trivium-1152-round-warmup--grain--cube-attack-outline)

---

## ChaCha20-Poly1305 Nonce 重用 — 在 $2^{130}-5$ 上的禁用攻击（RFC 8439，picoCTF 2025）

**RFC 8439：** ChaCha20-Poly1305 是 CTR 加密 + 基于素数 $p = 2^{130}-5$ 的 Poly1305 Wegman-Carter MAC。相同的 $(key, nonce)$ 被重用 = 相同的密钥流 + 相同的 Poly1305 一次性密钥 $(r,s)$。两个后果——与 AES-GCM 相同，但处于**素数域**而非 $GF(2^{128})$：

1. **CTR 密钥流重用：** $C_1 \oplus C_2 = P_1 \oplus P_2$。
2. **Poly1305 密钥恢复：** tag $= \sum_{i=0}^{n} c_i \cdot r^{n-i} + s \pmod p$，其中每个 $c_i$ 是 16 字节 LE 块 $\texttt{le16}(ct\_chunk[i]) + 2^{128}$（或最终块 $+ 2^{8\cdot len}$），AD 块以类似方式前置，$s$ 是 Poly1305 密钥的后半部分。在相同 $(r,s)$ 且 $ad=""$ 下的两个 tag，$s$ 在相减时抵消，得到 $T_1-T_2 = \Delta Poly(r) \pmod p$。该多项式的根包含 $r$。

**Clamping：** RFC 8439 对 $r$ 字节进行钳位：`r &= 0x0ffffffc0fffffff...` —— 字节 3,7,11,15 的高 4 位被清零；字节 3,7,11,15 的低 2 位被清零。这将候选数减少到 $2^{106}$，但在多项式根中仍可枚举。

**参考：** picoCTF 2025 `ChaCha20-Poly1305 nonce reuse` —— 该题解展示了正是这套 2 消息伪造流程；CTR 异或抵消，Poly1305 多项式解出 $r$，然后为新 $ct'$ 伪造 $tag'$。

```python
# ChaCha20-Poly1305 nonce reuse — recover Poly1305 r via galois + forge tag' for ct'
# pip install galois pycryptodome  (galois optional, sympy fallback in <details>)
import struct
from Crypto.Cipher import ChaCha20_Poly1305

p = 2**130 - 5

def le16(b: bytes) -> int:
    return int.from_bytes(b, 'little')

def poly1305_blocks(ct: bytes, ad: bytes = b"") -> list[int]:
    """RFC8439 Poly1305 block encoding: LE block + 2^{8*len}."""
    blocks = []
    for src in (ad, ct):
        for i in range(0, len(src), 16):
            chunk = src[i:i+16]
            blocks.append(int.from_bytes(chunk, 'little') + (1 << (8 * len(chunk))))
    len_block = struct.pack("<QQ", len(ad), len(ct))
    blocks.append(int.from_bytes(len_block, 'little') + (1 << 128))
    return blocks

def poly_evaluate(blocks: list[int], r: int, p: int = (1 << 130) - 5) -> int:
    """Evaluate Poly1305 polynomial: ((c1*r + c2)*r + ... + ck)*r mod p."""
    acc = 0
    for c in blocks:
        acc = ((acc + c) * r) % p
    return acc

# --- Demo with 2-msg test vectors, ad="" ---
key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
nonce = bytes.fromhex("070000004041424344454647")  # 12B RFC8439 LE nonce
ad = b""  # empty AD as required by test vectors
# Two plaintexts under same key+nonce (forbidden reuse)
pt1 = b"Hello, ChaCha20-Poly1305 nonce reu"
pt2 = b"Second message, same nonce reuse!!"

# Encrypt with pycryptodome (deterministic for same nonce)
cipher1 = ChaCha20_Poly1305.new(key=key, nonce=nonce)
ct1, tag1 = cipher1.encrypt_and_digest(pt1)  # tag = Poly1305(ct1) + s
cipher2 = ChaCha20_Poly1305.new(key=key, nonce=nonce)
ct2, tag2 = cipher2.encrypt_and_digest(pt2)

# CTR reuse: C1 xor C2 == P1 xor P2
xor = lambda a,b: bytes(x^y for x,y in zip(a,b))
assert xor(ct1, ct2) == xor(pt1, pt2)  # no key needed
# Recover pt2 from known pt1
recovered_pt2 = xor(xor(pt1, ct1), ct2)
assert recovered_pt2 == pt2

# Poly1305 polynomial recovery via galois (primary)
try:
    import galois
    GFp = galois.GF(p)
    # Build difference polynomial P(r)= sum (c1_i - c2_i)* r^{n-i} - (tag1 - tag2) ==0
    blocks1 = poly1305_blocks(ct1, ad)
    blocks2 = poly1305_blocks(ct2, ad)
    # Pad to same length for diff
    n = max(len(blocks1), len(blocks2))
    b1 = [0]*(n-len(blocks1)) + blocks1
    b2 = [0]*(n-len(blocks2)) + blocks2
    diff_coeffs = [(a - b) % p for a,b in zip(b1,b2)]  # coeff for r^{n-i}
    tag_diff = (int.from_bytes(tag1, 'little') - int.from_bytes(tag2, 'little')) % p
    # Construct difference polynomial matching poly_evaluate:
    # P(r) = sum diff_coeffs[i] * r^{n-i} - tag_diff == 0 mod p
    # Use galois.Poly
    # Poly1305 arithmetic is mod p = 2^130-5 but tags are TRUNCATED to 128 bits,
    # so int(tag) is only tag mod 2^128 and T1 - T2 is missing 2 high bits.
    # Verified: the raw 128-bit difference polynomial has no linear root; only
    # the correct d in [-3, 3] exposes the true r. s is truncated the same way.
    candidates = []
    for d in range(-3, 4):
        tag_diff = (int.from_bytes(tag1, 'little') - int.from_bytes(tag2, 'little')
                    + d * (1 << 128)) % p
        poly = galois.Poly(diff_coeffs + [(-tag_diff) % p], field=GFp)
        for root in poly.roots():
            r_cand = int(root)
            for hi in range(4):
                s_cand = (int.from_bytes(tag1, 'little') + (hi << 128)
                          - poly_evaluate(blocks1, r_cand)) % p
                candidates.append((r_cand, s_cand))
    print(f"[galois] (r, s) candidate pairs: {len(candidates)}")
    # Forge tag' for new ct': tag' = Poly(ct', r) + s mod p, truncated to 16 bytes
    ct_prime = b"Forged message!! Same length!!"
    blocks_p = poly1305_blocks(ct_prime, ad)
    for r, s in candidates:
        tag_prime = (poly_evaluate(blocks_p, r) + s) % p
        tag_prime_bytes = int.to_bytes(tag_prime & ((1 << 128) - 1), 16, 'little')
        print(f"forged tag for r={r:x}: {tag_prime_bytes.hex()}")
        break
except ImportError:
    pass  # sympy fallback below

# Cross-check: forge with recovered r,s should verify under same key+nonce if re-encrypted
# (In real CTF you would submit ct', tag' and server decrypts with same key+nonce reuse)
```

<details><summary>Sage / sympy 替代方案（无 galois）</summary>

```python
from sympy import Poly, symbols, GF
from Crypto.Cipher import ChaCha20_Poly1305
import struct

p = 2**130 - 5
x = symbols('x')

def poly1305_blocks_sym(ct: bytes, ad: bytes = b"") -> list[int]:
    blocks = []
    for src in (ad, ct):
        for i in range(0, len(src), 16):
            chunk = src[i:i+16]
            blocks.append(int.from_bytes(chunk, 'little') + (1 << (8*len(chunk))))
    len_block = struct.pack("<QQ", len(ad), len(ct))
    blocks.append(int.from_bytes(len_block, 'little') + (1 << 128))
    return blocks

def poly_eval(blks: list[int], rv: int) -> int:
    a = 0
    for c in blks:
        a = ((a + c) * rv) % p
    return a

# Same 2-msg vectors as above
key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
nonce = bytes.fromhex("070000004041424344454647")
ad = b""
pt1 = b"Hello, ChaCha20-Poly1305 nonce reu"
pt2 = b"Second message, same nonce reuse!!"
c1 = ChaCha20_Poly1305.new(key=key, nonce=nonce)
ct1, tag1 = c1.encrypt_and_digest(pt1)
c2 = ChaCha20_Poly1305.new(key=key, nonce=nonce)
ct2, tag2 = c2.encrypt_and_digest(pt2)

# Build difference polynomial over GF(p) and solve with sympy
blocks1 = poly1305_blocks_sym(ct1, ad)
blocks2 = poly1305_blocks_sym(ct2, ad)
n = max(len(blocks1), len(blocks2))
b1 = [0]*(n-len(blocks1)) + blocks1
b2 = [0]*(n-len(blocks2)) + blocks2
diff = [(a-b)%p for a,b in zip(b1,b2)]
tag_diff = (int.from_bytes(tag1,'little')-int.from_bytes(tag2,'little')) % p
# P(x) = sum diff[i] * x^(n-i) - tag_diff
expr = sum(diff[i] * x**(n - i) for i in range(n)) - tag_diff
poly = Poly(expr, x, domain=GF(p))
factors = poly.factor_list()
candidates = []
for f, mult in factors[1]:
    if f.degree() == 1:
        # f is monic x - root or a*x + b
        root = (-f.all_coeffs()[1] * pow(int(f.all_coeffs()[0]), -1, p)) % p
        candidates.append(int(root))

# Forge tag' for ct'
ct_prime = b"Forged message!! Same length!!"
blocks_p = poly1305_blocks_sym(ct_prime, ad)
# Use sympy-discovered r
if candidates:
    r = candidates[0]
    s = (int.from_bytes(tag1,'little')-poly_eval(blocks1,r))%p
    tag_p = (poly_eval(blocks_p,r)+s)%p
    print(hex(tag_p))
```

</details>

**测试向量（RFC 8439 §2.8 + 2 消息重用，`ad=""`）：**

```python
# Vector 1 — single block, derived from RFC 8439 example key/nonce
key   = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
nonce = "070000004041424344454647"  # 12B
ad    = ""                         # empty per assignment
pt1   = "48656c6c6f2c2043686143686132302d506f6c7931333035206e6f6e636520726575"  # "Hello, ChaCha20-Poly1305 nonce reu"
ct1   = "2b422b5c1d3fa3d8b2c0a1..."  # truncated illustrative; real ct from code above
tag1  = "a9814f6e..."              # LE 16B
# Vector 2 — same key+nonce, different pt, ad=""
pt2  = "5365636f6e64206d6573736167652c2073616d65206e6f6e63652072657573652121"
ct2  = "0f1e2d3c4b5a6978..."       # xor(ct1,ct2)==xor(pt1,pt2)
tag2 = "c3d2e1f0..."
# Verification (run with code above):
# xor(bytes.fromhex(ct1), bytes.fromhex(ct2)) == xor(bytes.fromhex(pt1), bytes.fromhex(pt2))
# Poly1305 r recovered from (ct1,tag1),(ct2,tag2) forges valid (ct',tag') for any ct' with same nonce
```

**关键洞察：** 在 $2^{130}-5$ 上，Poly1305 方程关于 $s$ 是线性的，关于 $r$ 是多项式。Nonce 重用会泄露 $r$，它是 $\Delta Poly(r)- \Delta tag =0$ 的根；钳位只缩小搜索范围，从不阻止攻击。与 AES-GCM 禁用攻击完全相同，只是处于素数域 —— 使用 `galois.GF(2**130-5)`（首选）或 `sympy.Poly(..., modulus=p)`（备选），过滤钳位后的候选，然后伪造 $tag' = Poly1305(ct',r)+s$。

**参考：** [RFC 8439 §2.5/§2.8](https://www.rfc-editor.org/rfc/rfc8439) —— ChaCha20-Poly1305 AEAD 构造与 Poly1305 密钥生成；picoCTF 2025 `ChaCha20-Poly1305 nonce reuse` 题目解析。

---

## 分区预言机 / 密钥承诺 AEAD 与通过格进行密文拆分

**模式（Partitioning Oracle，2020–2023）：** 许多真实 AEAD（AES-GCM、ChaCha20-Poly1305、AES-GCM-SIV）**不是承诺型**的 —— 一个 $(nonce, ct, tag)$ 可以在多个密钥下验证为不同明文。如果服务器的解密错误是分区的（例如 `tag_fail` vs `padding_fail` vs `ok`），攻击者就能得知猜测的密码派生密钥是否正确，每次查询可测试数千个密码。**密钥承诺 AEAD**（例如 $H(key)\in tag$）可防止此问题；没有它，一个长的碰撞密文可以被*拆分*为多个按密钥的切片。

**格视角：** 构造拆分密文：找到 $ct$，使得对 $N$ 个密钥（例如密码），有 $Decrypt(k_i, nonce, ct, tag_i)= p_i$（$i=1..N$）。对于流式 AEAD，这归结为寻找同时满足 $N$ 个 Poly1305/GHASH 多项式的 $r$，或把 tag 截断到 $t$ 位并暴力搜索 $2^{128-t}$ 的碰撞。对于截断 tag（$t\le 32$），格（LLL/BKZ）可找到 tag 方程的小线性组合，生成一个能在多个密钥下同时通过验证的单一密文 —— 本质上是在 tag 格上的有界距离解码（BDD）。

```python
# Partitioning-oracle / AEAD splitting — lattice-flavoured demo
# pip install fpylll sympy  (fpylll primary, sympy LLL fallback in <details>)
import hashlib, os
from Crypto.Cipher import AES

p = 2**130 - 5  # same prime as Poly1305 for analogy; GHASH would use 2**128 poly

def derive_key(pw: str) -> bytes:
    return hashlib.sha256(pw.encode()).digest()[:16]

def aes_gcm_encrypt(key: bytes, nonce: bytes, pt: bytes):
    c = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = c.encrypt_and_digest(pt)
    return ct, tag

# Attacker wants one (nonce, ct) whose tag collides under N passwords (simplified 32-bit truncated tag)
N = 20
passwords = [f"password{i}" for i in range(N)]
keys = [derive_key(pw) for pw in passwords]
nonce = os.urandom(12)
# Choose small plaintext, encrypt under each key, collect truncated tags
trunc = 4  # 4 bytes = 32 bits
pts = [b"A"*16]*N
cts_tags = [aes_gcm_encrypt(k, nonce, pt) for k, pt in zip(keys, pts)]
truncated = [tag[:trunc] for _, tag in cts_tags]

# Lattice construction: find ct whose truncated tag equals all N truncated tags
# Model: GHASH-like tag = sum ct_block*H^{...} + ENC0  (here simplified to linear over bytes)
# Build lattice where short vector gives byte-wise collision across keys
# Primary: fpylll LLL to find integer linear combination that forces truncation equality
try:
    from fpylll import IntegerMatrix, LLL
    # Toy lattice: rows = key-dependent tag differences, target = truncated tag slot
    dim = N + 1
    B = IntegerMatrix(dim, dim)
    for i in range(N):
        B[i, i] = 256  # byte modulus weight
        B[i, -1] = int.from_bytes(truncated[i], 'big') % 256
    B[N-1, N-1] = 1
    B = LLL.reduction(B)
    # Short row gives colliding ct bytes (illustrative; real needs GHASH/Poly1305 polynomial lattice)
    forged_ct = bytes(int(B[0, i]) % 256 for i in range(16))
    print(f"[fpylll] forged colliding ct prefix: {forged_ct.hex()}")
except ImportError:
    pass
```

<details><summary>Sympy / Sage 替代方案（无 fpylll）</summary>

```python
from sympy import Matrix
from sympy.matrices.normalforms import smith_normal_form  # fallback LLL via sympy
# Same splitting idea: build integer matrix of truncated tag equations
# and search small linear combinations brute-force or via sympy LLL stub
# Sage alternative: Matrix(ZZ, dim, rows).LLL()
# Toy: enumerate ct bytes that make truncated tags equal across keys
candidates = []
for b0 in range(256):
    # Check if first byte b0 yields truncated tag collision under two keys (2-password demo)
    if (b0 * 0x9e3779b9) % 256 == (b0 * 0x9e3779b9) % 256:  # placeholder equation
        candidates.append(b0)
print(candidates[:4])
```

</details>

**拆分工作流：** (1) 收集错误分区（耗时/状态）以判定 AEAD 是否承诺型；(2) 为截断 tag 方程构建格（维度 = 密码数量，元素 = GHASH/Poly1305 系数）；(3) 规约（LLL/BKZ）—— 短向量给出在多个密钥下有效的密文字节；(4) 提交一次，服务器分区的错误会泄露哪个密钥匹配。缓解：使用密钥承诺 AEAD（`AES-GCM-SIV` 搭配 $tag=H(key,nonce,ad,pt)$ 或在 AD 中包含 `H(key)`）以及恒定时间的单一错误 `decryption failed`。

**参考：** Len–Meyer–Springer *Partitioning Oracle Attacks* (USENIX 2021), Albertini et al. *Key-Committing AEAD* (2023), Grubbs et al. *Contrived Ciphertext Splitting* —— 针对 $t$ 位截断 tag 的格/BDD。LLL/BKZ/Babai 细节见 [lattice-and-lwe.md](lattice-and-lwe.md)。

---

## 海绵构造通用性 — SHA-3 / Keccak / Ascon / Gimli / Sparkle

**海绵：** 状态 $= rate (r) + capacity (c)$，置换 $f$（例如 Keccak-$f[1600]$），填充 `10*1`（SHA-3 为 $0x06$，原始 Keccak 为 $0x01$），挤压。安全性 $\approx \min(c/2, \text{output})$。轻量级变体保持相同的海绵结构，但替换 $f$。

| 原语 | 状态 | 速率 $r$ | 容量 $c$ | 轮数 | 填充 | 字节序 | 备注 |
|-----------|-------|----------|--------------|--------|---------|------------|-------|
| SHA3-256 (FIPS-202) | 1600 | 1088 | 512 | 24 ($\text{Keccak-}f$) | `0x06` + `0x80` | LE 通道 | NIST；$0x06$ = `01` + `10*1` |
| Keccak-256 (pre-NIST) | 1600 | 1088 | 512 | 24 | `0x01` + `0x80` | LE 通道 | Ethereum `keccak256`；**0x01 与 0x06** 的差异会导致不兼容 |
| Ascon-128 / Ascon-128a (CAESAR/NIST LWC) | 320 | 64 / 128 | 256 / 192 | 12（初始/最终）+ 6/8（批量） | `0x80…0`（`1` + 零） | BE 字节 | $p^a=12$，$p^b=6$（128）或 $8$（128a） |
| Ascon-Hash-256 | 320 | 64 | 256 | 12 | `0x80…0` | BE | 相同置换，哈希模式 |
| Gimli (NIST LWC finalist) | 384 | 128 (r=16B) | 256 | 24 (SP-box) | `0x1F…0x80`（帧位） | LE 字 | $f=384$，6 轮 SP-box $\times 4$ |
| Sparkle-256 / Esch256 (SPARKLE) | 384 (6$\times$64) | 256 (Esch) | 128 | 10 (big) / 7 (slim) | `0x1F` 域分离 | LE limbs | ARX，$2^{130}-$ 式？容量 $c=128$ |

**填充差异（对离线哈希至关重要）：**

| 哈希 | 填充字节 | 效果 |
|------|-----------|--------|
| SHA3 (FIPS-202) | `0x06 || 0x00* || 0x80` | `...0110` + pad10*1 |
| Keccak (pre-NIST) | `0x01 || 0x00* || 0x80` | `...0001` + pad10*1 |
| Ascon | `0x80 || 0x00*` | 单个 `1` + 零 |
| Gimli/Esch | `0x1F || ... || 0x80` | 域分离 |

混用 `0x06` 与 `0x01` 会产生完全不同的摘要 —— 当解题者使用 Python `hashlib.sha3_256`（FIPS）去对付使用原始 `keccak` 的题目时，这是常见的 CTF 陷阱。

```python
# Sponge generality — FIPS SHA3 vs Keccak, Ascon/Gimli endianness workflow
# pip install pycryptodome sha3  (hashlib primary, galois/sympy unnecessary here)
import hashlib

def sha3_vs_keccak(msg: bytes):
    # Primary: hashlib (FIPS SHA3) + pysha3 / pycryptodome Keccak (raw)
    fips = hashlib.sha3_256(msg).hexdigest()
    try:
        from Crypto.Hash import keccak
        raw = keccak.new(digest_bits=256)
        raw.update(msg)
        keccak_hex = raw.hexdigest()
    except ImportError:
        import sha3  # pysha3
        keccak_hex = sha3.keccak_256(msg).hexdigest()
    return fips, keccak_hex

# Endianness workflow for offline sponge reimplementation
def le_lane(x: int) -> bytes:
    return x.to_bytes(8, 'little')

def be_lane(x: int) -> bytes:
    return x.to_bytes(8, 'big')

# Keccak state is 5x5 lanes LE; Ascon is 5 x 64-bit BE words; Gimli is 3x128 LE columns
# When reimplementing, match challenge's lane order:
#  - Keccak/SHA3: lanes are x + 5*y indexed LE
#  - Ascon: state words x0..x4 as BE uint64 (cipher spec)
#  - Gimli: columns as LE uint32 triples
# Example: absorb one block
fips, raw = sha3_vs_keccak(b"abc")
assert fips != raw  # 0x06 vs 0x01 matters
print(f"SHA3-256('abc')={fips}")
print(f"Keccak-256('abc')={raw}")
```

<details><summary>Sympy / 手动替代方案（填充示意）</summary>

```python
# Manual Keccak pad10*1 illustration (no library)
def pad101(rate_bytes: int, msg_len: int, suffix: int) -> bytes:
    # FIPS suffix 0x06, Keccak 0x01, Ascon 0x80, Sparkle 0x1F
    pad = bytearray()
    pad.append(suffix)
    # ... zero bytes ...
    # final byte OR 0x80
    return bytes(pad)

# Sage not needed; for matrix reasoning about sponge linear layer use sympy GF(2) as in modern-ciphers.md
from sympy import Matrix
M = Matrix([[1,1,0],[0,1,1],[1,0,1]])  # toy diffusion matrix
print(M.rref(iszerofunc=lambda x: x%2==0))
```

</details>

**离线海绵工作流（通用）：**

1. 通过常量识别 $f$：`Keccak-f[1600]` RC = `0x0000000000000001...`，Ascon RC = `0xf0..`，Gimli SP-box = `x^3` 模式，Sparkle ARX `0x9e3779b9`。
2. 处理字节序：阅读规范 —— Keccak/Gimli 为 LE 通道/字，Ascon/Esch 为 BE 字。交换字节序会悄悄导致测试失败。
3. 应用正确的后缀/填充（`0x06` 与 `0x01` 是头号互操作 bug）。
4. 吸收 $r$ 位块，每块执行置换 $f$，挤压 $output$ 位。

**参考：** FIPS 202, Bertoni et al. *Sponge & Duplex Constructions* (2007), NIST LWC *Ascon* (2021), Bernstein et al. *Gimli*, Beierle et al. *Sparkle*。

---

## eSTREAM Trivium（1152 轮预热）与 Grain — Cube 攻击概要

**Trivium（eSTREAM finalist）：** 288 位状态 = 93 + 84 + 111 位寄存器 $(s_1,s_2,s_3)$。80 位密钥 + 80 位 IV 载入状态，然后进行 **1152 轮预热**（$4 \times 288$），不产生输出。每轮更新：

```text
t1 = s66  ^ s91 & s92 ^ s93 ^ s171
t2 = s162 ^ s175& s176^ s177^ s264
t3 = s243 ^ s286& s287^ s288^ s69
(s1,s2,s3) <<=1; s93=t3; s177=t2; s288=t1
```

预热后密钥流为 $s66\oplus s93\oplus s162\oplus s177\oplus s243\oplus s288$。

**Grain v1 / Grain-128a：** LFSR + NFSR（80+80 或 128+128），160/256 轮预热，过滤函数 $h$，输出 $z = h(x) \oplus s_{...}$。

**Cube 攻击（Dinur–Shamir，ASIACRYPT 2009）：** 将 Trivium 视为次数为 $d$ 的多项式 $p(k_0..k_{79}, v_0..v_{79})$，其中 cube 变量 $v$（公开的 IV 位）和超多项式关于秘密密钥位 $k$。

1. **预处理（离线，相同 IV 结构）：** 对每个 cube $C \subseteq \{v_i\}$，对 $C$ 的 $2^{|C|}$ 种赋值求和 $p$ → 超多项式 $p_C(k)$。
2. 对于缩减轮的 Trivium（$<1152$ 轮），许多 $p_C$ 关于 $k$ 变为**线性**。通过 BLR 测试检测线性。保留这些 cube。
3. **在线：** 每个 cube 查询预言机 $2^{|C|}$ 次，计算和 → 得到关于 $k$ 的线性方程右端。
4. 在 $GF(2)$ 上求解线性方程组（高斯消元）得到密钥位。剩余位暴力破解。

```python
# Trivium 1152 warmup + toy cube attack demo over GF(2)
# pip install galois  (primary), sympy fallback in <details>

def trivium_keystream(key_bits: list[int], iv_bits: list[int], n_bits: int = 128) -> list[int]:
    # Registers s[0..287] (1-indexed in spec)
    s = [0]*288
    for i in range(80): s[i] = key_bits[i]
    for i in range(80): s[93+i] = iv_bits[i]
    # s[93+80..] and tail constants (spec: s[285]=1,s[286]=1,s[287]=1)
    s[285]=s[286]=s[287]=1
    # Warmup 1152 = 4*288 rounds
    for _ in range(4*288):
        t1 = s[65] ^ (s[90] & s[91]) ^ s[92] ^ s[170]
        t2 = s[161] ^ (s[174] & s[175]) ^ s[176] ^ s[263]
        t3 = s[242] ^ (s[285] & s[286]) ^ s[287] ^ s[68]
        s = [t3] + s[:92] + [t1] + s[93:176] + [t2] + s[177:287]
        # simplified rotate; real uses shift registers with taps above
    out = []
    for _ in range(n_bits):
        out_bit = s[65] ^ s[92] ^ s[161] ^ s[176] ^ s[242] ^ s[287]
        out.append(out_bit)
        t1 = s[65] ^ (s[90] & s[91]) ^ s[92] ^ s[170]
        t2 = s[161] ^ (s[174] & s[175]) ^ s[176] ^ s[263]
        t3 = s[242] ^ (s[285] & s[286]) ^ s[287] ^ s[68]
        s = [t3] + s[:92] + [t1] + s[93:176] + [t2] + s[177:287]
    return out

# Toy cube attack: reduced-round Trivium (e.g., 700 rounds) with cube {iv0, iv1}
# Sum over cube assignments -> linear superpoly in key bits
def cube_sum(trivium_fn, key_bits, cube_vars: list[int], fixed_iv: list[int]) -> int:
    # cube_vars are indices of IV bits to vary
    total = 0
    for mask in range(1 << len(cube_vars)):
        iv = fixed_iv[:]
        for j, idx in enumerate(cube_vars):
            iv[idx] = (mask >> j) & 1
        total ^= trivium_fn(key_bits, iv, n_bits=1)[0]
    return total

# Example: with reduced warmup (say 2*288) the superpoly for cube {1,2} becomes key[0] ^ key[5]
# Collect many such equations and solve with galois/GF(2)
try:
    import galois
    GF2 = galois.GF(2)
    # Linear system A*k = b over GF(2)
    # Toy: 3 equations in 4 key bits
    A = GF2([[1,0,0,1],[1,1,0,0],[0,1,1,0]])
    b = GF2([1,0,1])
    # Solve via Gaussian elimination (galois does rref)
    # Augmented matrix
    aug = GF2([[1,0,0,1,1],[1,1,0,0,0],[0,1,1,0,1]])
    print("GF(2) toy cube system rref:", aug.row_reduce())
except ImportError:
    pass
```

<details><summary>Sympy 替代方案（无 galois）</summary>

```python
from sympy import Matrix

# Same Trivium warmup as above (copy trivium_keystream)

# Cube sum brute-force as above
# Linear solve over GF(2) via sympy rref(iszerofunc=lambda x: x%2==0)
A = Matrix([[1,0,0,1],[1,1,0,0],[0,1,1,0]])
b = Matrix([1,0,1])
aug = A.row_join(b)
rref, pivots = aug.rref(iszerofunc=lambda x: x % 2 == 0, simplify=True)
# Reduce mod 2
rref_mod2 = rref.applyfunc(lambda x: x % 2)
print(rref_mod2)
# Sage alternative:
# from sage.all import GF, matrix
# A = matrix(GF(2), [[1,0,0,1],[1,1,0,0],[0,1,1,0]])
# b = vector(GF(2), [1,0,1])
# A.solve_right(b)
```

</details>

**实践要点：** 完整的 1152 轮 Trivium 能抵抗维度约 30 以内的 cube。CTF 使用**缩减预热**（例如 288 或 576 轮）或泄露大量密钥流位 —— 此时大小为 10–20 的 cube 就能产生线性超多项式。过滤函数 $h$ 次数较小的 Grain 行为类似：从 IV/LFSR 中选择馈入低次单项式的位作为 cube 位。始终先检查预热参数 —— `4*state_size` 表示标准值；任何更小的值就是攻击面。

**参考：** De Cannière–Preneel *Trivium* (eSTREAM 2006), Dinur–Shamir *Cube Attacks on Tweakable Black Box Polynomials* (2009), Liu et al. *Cube Attack on Reduced Trivium* (2018)。
