# CTF Crypto - 奇异代数结构（第 2 部分）

涵盖 2017 年以后的奇异密码学攻击（BB-84 QKD、ElGamal 变体、Paillier oracle、差分隐私、同态比特提取、Jordan 标准形、OSS 伪造、Cayley-Purser、BIP39 暴力破解、Asmuth-Bloom、Rabin 多项式素数、LCG 周期、Vandermonde 恢复）。关于第 1 部分的基础奇异结构，见 [exotic-crypto.md](exotic-crypto.md)。

## 目录
- [BB-84 量子密钥分发 MITM 攻击（PlaidCTF 2017）](#bb-84-quantum-key-distribution-mitm-attack-plaidctf-2017)
- [当 B = p-1 时 ElGamal 的平凡 DLP（Hack.lu 2017）](#elgamal-trivial-dlp-when-b--p-1-hacklu-2017)
- [通过同态倍增的 Paillier LSB Oracle（CODE BLUE 2017）](#paillier-lsb-oracle-via-homomorphic-doubling-code-blue-2017)
- [差分隐私 Laplace 噪声抵消（Pwn2Win 2017）](#differential-privacy-laplace-noise-cancellation-pwn2win-2017)
- [同态加密 Oracle 比特提取（Tokyo Westerns 2017）](#homomorphic-encryption-oracle-bit-extraction-tokyo-westerns-2017)
- [通过 Jordan 标准形的矩阵 ElGamal（SharifCTF 8）](#elgamal-over-matrices-via-jordan-normal-form-sharifctf-8)
- [通过 Pollard 方法伪造 OSS（Ong-Schnorr-Shamir）签名（SharifCTF 8）](#oss-ong-schnorr-shamir-signature-forgery-via-pollards-method-sharifctf-8)
- [无需私钥的 Cayley-Purser 解密（TJCTF 2018）](#cayley-purser-decryption-without-private-key-tjctf-2018)
- [通过校验和暴力破解 BIP39 部分助记词（SECCON 2018）](#bip39-partial-mnemonic-brute-force-via-checksum-seccon-2018)
- [通过 CRT 的 Asmuth-Bloom 门限秘密共享（X-MAS 2018）](#asmuth-bloom-threshold-secret-sharing-via-crt-x-mas-2018)
- [使用多项式素数的 Rabin 密码系统（X-MAS 2018）](#rabin-cryptosystem-with-polynomial-primes-x-mas-2018)
- [LCG 周期检测以实现无限输出预测（X-MAS 2018）](#lcg-period-detection-for-unlimited-output-prediction-x-mas-2018)
- [通过 Vandermonde 线性系统恢复多项式系数（X-MAS 2018）](#polynomial-coefficient-recovery-via-vandermonde-linear-system-x-mas-2018)
- [通过四根 CRT 组合的 Rabin 解密（Pragyan CTF 2019）](#rabin-decryption-via-four-roots-crt-combination-pragyan-ctf-2019)

---

## BB-84 量子密钥分发 MITM 攻击（PlaidCTF 2017）

**模式：** 在无认证的模拟 BB-84 QKD 中，通过与 Alice 和 Bob 分别独立协商，执行完整的中间人攻击。

```python
# Strategy: Always use basis Z, always send value 1 to Bob
# Alice side: measure in random bases, record results
# Bob side: always receives 1 in basis Z
# Bob's key = all 1s (known to attacker)
# Alice's key = attacker's measured qbit values

# Heuristic: throttle Bob's correct-guess count to match Alice's
# Both parties verify by comparing subset of bits — attacker controls both sides
for qbit in alice_qbits:
    my_basis = 'Z'  # always measure in Z basis
    my_value = measure(qbit, my_basis)
    send_to_bob(basis='Z', value=1)  # always send 1

# After basis reconciliation:
# key_with_alice = [measured values where bases matched]
# key_with_bob = [all 1s]
```

**关键洞察：** BB-84 QKD 只有在经典信道经过认证时才安全。缺少认证时，攻击者可以分别与双方独立协商密钥。强迫某一方使用常量值会让其密钥完全可预测，而另一方的密钥则通过测量被捕获。

**参考文献：** PlaidCTF 2017

---

## 当 B = p-1 时 ElGamal 的平凡 DLP（Hack.lu 2017）

**模式：** ElGamal 公钥 `B = g^key mod p`。如果 `B + 1 == p`，则 `B = p-1 = -1 mod p`。根据欧拉判别法，`g^((p-1)/2) ≡ -1 (mod p)` 对任意本原根 `g` 成立。因此 `g^key ≡ g^((p-1)/2) (mod p)`，可直接得出 `key = (p-1)/2`。无需任何 DLP 算法。

```python
# Check for trivial case
if (B + 1) == p:
    key = (p - 1) // 2
    # Verify
    assert pow(g, key, p) == B
    # Decrypt ElGamal: shared_secret = pow(ephemeral, key, p)
```

**关键洞察：** 生成元的 `(p-1)/2` 次幂总是等于 `-1 mod p`（二次剩余的欧拉判别法）。当公钥 `B` 等于 `p-1` 时，私钥平凡地就是 `(p-1)/2`。在尝试通用 DLP 之前，始终检查 `B == p-1`（以及 key=0 时的 `B == 1`）。

**参考文献：** Hack.lu CTF 2017

---

## 通过同态倍增的 Paillier LSB Oracle（CODE BLUE 2017）

**模式：** Paillier 加密具有加法同态性：将密文自乘（`ct^2 mod n^2`）会使明文翻倍。反复翻倍并观察 LSB 何时变化（由于模 n 约简），可逐位揭示明文比特 —— 与 RSA LSB oracle 完全相同的二分搜索。

**攻击（从 MSB 到 LSB 逐位恢复）：**
```python
def paillier_double(ct, n):
    """Homomorphically double the plaintext."""
    return pow(ct, 2, n * n)

def recover_plaintext(ct, oracle_lsb, n):
    """Oracle returns LSB of decrypted plaintext."""
    lower, upper = 0, n
    current_ct = ct
    for _ in range(n.bit_length()):
        current_ct = paillier_double(current_ct)
        lsb = oracle_lsb(current_ct)
        mid = (lower + upper) // 2
        if lsb == 1:
            lower = mid  # plaintext > n/2, wraparound occurred
        else:
            upper = mid
    return lower

# Alternative: homomorphic subtraction to isolate each bit
def paillier_encrypt_scalar(m, n, g=None):
    """Encrypt scalar m under Paillier (with r=1 for known randomness)."""
    g = g or (n + 1)
    return pow(g, m, n * n)  # simplified (r=1)

def subtract_plaintext(ct, val, n):
    """Compute E(pt - val) = ct * E(-val) mod n^2."""
    neg_enc = paillier_encrypt_scalar(n - val, n)
    return (ct * neg_enc) % (n * n)
```

**关键洞察：** Paillier 的加法同态性可实现二分搜索 oracle：通过 `ct^2` 将明文翻倍并观察 LSB 变化，每次查询揭示一位。等价地，也可利用已知掩码的同态减法来分离每一位。总查询次数：log2(n) ≈ 2048（对于 2048 位模数）。

**参考文献：** CODE BLUE CTF 2017

---

## 差分隐私 Laplace 噪声抵消（Pwn2Win 2017）

**模式：** 服务器通过在返回前为字符码点添加 Laplace 噪声（均值 0，尺度 λ）来实现差分隐私。由于 Laplace 噪声均值为零，对同一位置多次查询并取平均，可依据大数定律抵消噪声。

```python
import requests
import statistics

def recover_char(position, num_queries=1000):
    """Average 1000 noisy responses to cancel Laplace noise."""
    samples = []
    for _ in range(num_queries):
        noisy_val = query_server(position)
        samples.append(noisy_val)
    # Mean converges to true value as queries → ∞
    true_val = round(statistics.mean(samples))
    return chr(true_val)

flag = ''.join(recover_char(i) for i in range(flag_length))
```

**关键洞察：** 零均值的 Laplace 差分隐私在查询次数足够时可以被攻破 —— 对 N 个样本取平均可将噪声方差降低 N 倍（标准误差 ∝ 1/sqrt(N)）。当 λ=1、查询 1000 次时，均值与真值相差 ±0.1 以内。四舍五入到最近整数即可恢复精确的字符码点。这适用于任何加性零均值噪声机制。

**参考文献：** Pwn2Win CTF 2017

---

## 同态加密 Oracle 比特提取（Tokyo Westerns 2017）

**模式：** 加密 oracle 具有同态性质 —— 可以通过对密文执行已知操作来给明文加 1。通过观察明文值跨越 2 的幂边界时密文的变化，从未知明文中提取比特。

**低位提取（观察溢出）：**
```python
# Increment plaintext by 1 repeatedly via homomorphic add-1
# Detect when bit N overflows: ciphertext "wraps" at value 2^N
ct = target_ciphertext
for bit_pos in range(num_bits):
    threshold = 2 ** bit_pos
    # Add 1 repeatedly until bit flips
    increments = 0
    prev_ct = ct
    while True:
        ct = homomorphic_add_one(ct)
        increments += 1
        if bit_has_flipped(ct, prev_ct, bit_pos):
            low_bits = (threshold - increments) % threshold
            break
```

**高位提取（对偶数值除以 2）：**
```python
# Subtract recovered low bits to make value even
even_ct = homomorphic_subtract(target_ct, low_bits)
# Repeatedly divide by 2 and observe the resulting high bits
for i in range(high_bit_count):
    even_ct = homomorphic_halve(even_ct)
    high_bits = (high_bits << 1) | observe_lsb(even_ct)
```

**关键洞察：** 同态 oracle 使得比特提取成为可能：对低位，通过递增检测特定比特位的溢出；对高位，对偶数使用除以 2 操作。总查询次数与明文的比特数呈线性关系。

**参考文献：** Tokyo Westerns CTF 2017

---

## 通过 Jordan 标准形的矩阵 ElGamal（SharifCTF 8）

**模式：** 矩阵上的离散对数：将生成元 G 化为 Jordan 标准形，然后从非对角元素中提取指数。

```sage
G = Matrix(GF(p), [[...]])  # generator matrix
H = Matrix(GF(p), [[...]])  # H = G^alpha
J, P = G.jordan_form(transformation=True)
H_prime = ~P * H * P  # H in Jordan basis
# For Jordan block with eigenvalue lambda:
# J^alpha has alpha * lambda^(alpha-1) on super-diagonal
# alpha = J[3][3] * H_prime[3][4] / H_prime[3][3]
alpha = int(J[3][3] * H_prime[3][4] / H_prime[4][4])
```

**关键洞察：** 当矩阵可对角化时，矩阵 DLP 归约为标量 DLP；当 Jordan 块具有重复特征值时，则归约为多项式提取。J^alpha 的超对角元素为 `alpha * lambda^(alpha-1)`，当 lambda 已知时通过除法即可直接得到 alpha。对于可对角化矩阵，DLP 分解为每个特征值对应的独立标量 DLP。应始终先计算 Jordan 标准形，以确定适用哪种归约。

**参考文献：** SharifCTF 8 (2018)

---

## 通过 Pollard 方法伪造 OSS（Ong-Schnorr-Shamir）签名（SharifCTF 8）

**模式：** 给定两个有效的 OSS 签名，利用 Pollard 的组合公式伪造它们消息乘积的签名：

```python
# OSS signature: (x, y) valid for message m if x^2 + k*y^2 = m (mod n)
# Pollard's forgery for m1*m2:
def forge_product(x1, y1, x2, y2, k, n):
    X = (x1*x2 + k*y1*y2) % n
    Y = (x1*y2 - x2*y1) % n
    return X, Y
# (X, Y) is a valid signature for m1*m2 mod n
```

**关键洞察：** OSS 签名方案基于二次型 `x^2 + ky^2 = m (mod n)`。Pollard 证明这些二次型可以乘法组合 —— 给定 m1 和 m2 的签名，无需私钥即可伪造 m1*m2 的签名。这是根本性的代数破解，而非实现缺陷。要为任意目标消息 `m_target` 签名，可将其分解为已签名消息的乘积；或者利用同态性质，取 `m1 = known_signed_message`，若能获得 m2 的签名，则构造 `m2 = m_target * modinv(m1, n)`。

**参考文献：** SharifCTF 8 (2018)

---

## 无需私钥的 Cayley-Purser 解密（TJCTF 2018）

**模式：** Cayley-Purser 是一种基于矩阵的公钥系统，使用模素数的 2x2 矩阵。公钥为 `(alpha, beta, gamma)`，其中 `gamma = alpha^r * beta * alpha^(-r)`，`epsilon = gamma^s`。私钥是 `r`，但解密只需要一个矩阵 `H`，满足 `H * gamma = gamma * H`。

**利用：** 任何矩阵 `H` 只要与 `gamma` 可交换就能正确解密，而 Cayley-Hamilton 定理允许完全由公开值构造这样一个矩阵 —— 无需恢复 `r`。

```python
from sympy import Matrix
import operator

# Given public alpha, beta, gamma, epsilon, mu (ciphertext) as 2x2 Matrices over GF(p) (sympy/numpy)
def mat_inv(M, mod):
    det = int(M.det() % mod)
    inv_det = pow(det, -1, mod)
    adj = Matrix([[M[1,1], -M[0,1]], [-M[1,0], M[0,0]]])
    return (inv_det * adj) % mod

# Given public alpha, beta, gamma, epsilon, mu (ciphertext)
invalpha = mat_inv(alpha, p)
# Recover scaling entry h via elementwise division mod p
h_elems = (invalpha * gamma - gamma * beta) % p
h_denom = (beta - invalpha) % p
# Elementwise division mod p
h = Matrix([[ (h_elems[i,j] * pow(int(h_denom[i,j]), -1, p)) % p for j in range(2)] for i in range(2)])

H = (h[0,0] * Matrix.eye(2) + gamma) % p
H_inv = mat_inv(H, p)
plaintext = (H_inv * epsilon * H) * mu * (H_inv * epsilon * H) % p
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import matrix, identity_matrix
import operator

# Given public alpha, beta, gamma, epsilon, mu (ciphertext)
invalpha = alpha.inverse()
# Recover scaling entry h via elementwise division
h_elems = (invalpha * gamma - gamma * beta)
h_denom = (beta - invalpha)
h = matrix([[h_elems[i][j] / h_denom[i][j] for j in range(2)] for i in range(2)])

H = h[0][0] * identity_matrix(2) + gamma
plaintext = (H.inverse() * epsilon * H) * mu * (H.inverse() * epsilon * H)
```

</details>

**关键洞察：** 任何可交换矩阵都可以充当解密密钥。Cayley-Hamilton 定理保证 `H = c1 * I + c2 * gamma` 与 `gamma` 可交换，而所需的标量 `c1` 可通过比较 `alpha^(-1) * gamma` 与 `gamma * beta` 的对应元素读出。始终检查“私钥”操作是否可被由公开数据导出的交换等价操作替代。

**参考文献：** TJCTF 2018 —— writeup 10680

---

## 通过校验和暴力破解 BIP39 部分助记词（SECCON 2018）

**模式：** 题目给出 24 个 BIP39 助记词中的 23 个（日语词表），目标 flag = `md5(entropy)`。每个词编码 11 位，因此缺失的词只需 `2^11 = 2048` 次猜测。对还原出的熵运行 BIP39 内置的 SHA-256 校验和来验证每个候选 —— 只有正确的猜测才能通过。

```python
from mnemonic import Mnemonic
lg = Mnemonic("japanese")
known = ["...23 words..."]
for w in lg.wordlist:
    try:
        if lg.check(" ".join(known + [w])):
            entropy = lg.to_entropy(" ".join(known + [w]))
            print(md5(entropy).hexdigest())
    except Exception: pass
```

**关键洞察：** BIP39 内置了每词 4 位的校验和，因此部分助记词具有自验证性。同样的技巧适用于 Electrum 的种子格式以及任何带内部校验的助记词方案。

**参考文献：** SECCON 2018 —— mnemonic, writeup 12053

---

## 通过 CRT 的 Asmuth-Bloom 门限秘密共享（X-MAS 2018）

**模式：** Asmuth-Bloom 不像 Shamir 那样使用多项式插值，而是将秘密 `S` 拆分为份额 `(s_i, p_i)`，其中每个 `s_i = S mod p_i`，`p_i` 是两两互素的素数。对任意达到门限数量的份额应用中国剩余定理即可恢复 `S`。

```python
from sympy.ntheory.modular import crt
from Crypto.Util.number import long_to_bytes
# shares = [(s1,p1), (s2,p2), ..., (sk,pk)]
residues = [s for s, _ in shares]
moduli   = [p for _, p in shares]
S, M = crt(moduli, residues)
flag = long_to_bytes(int(S))
```

**关键洞察：** 门限共享方案可以基于 CRT，而非多项式。通过份额格式 `(residue, modulus)` 识别 Asmuth-Bloom；Shamir 方案只公布 `(x, y)` 坐标而不带模数。

**参考文献：** X-MAS CTF 2018 —— writeup 12660

---

## 使用多项式素数的 Rabin 密码系统（X-MAS 2018）

**模式：** Rabin 密钥生成器从多项式派生 `p, q`，该多项式以 `r` 为基值，例如 `p = r^2 + 3`、`q = r^2 + 7`。模数 `N = p*q` 是关于 `r` 的多项式；对 `r` 求解：使用 `iroot(N - known_constant, 4)`，再恢复两个素数，并按常规方式解密四个平方根候选。

```python
from gmpy2 import iroot
from math import isqrt
# N = (r^2+3)(r^2+7) = r^4 + 10 r^2 + 21
# Solve u^2 + 10*u + 21 - N = 0 with u = r^2, then r = isqrt(u)
disc = 100 + 4 * (N - 21)
r, _ = iroot((isqrt(disc) - 10) // 2, 2)
p, q = r*r + 3, r*r + 7
x_p = pow(ct, (p+1)//4, p)
x_q = pow(ct, (q+1)//4, q)
# CRT combine x_p, x_q; flag is the candidate with known padding
```

**关键洞察：** 只要素数来自小变量的多项式，任何密码系统都会在整数开根下崩溃。可通过绘制 `N` 与假设 `r` 猜测的关系图，或观察可疑的常数差来识别这类题目。

**参考文献：** X-MAS CTF 2018 —— writeups 12657, 12724

---

## LCG 周期检测以实现无限输出预测（X-MAS 2018）

**模式：** 服务器使用周期较短的 LCG 作为 RNG。不断发送请求，直到看到之前出现过的输出 —— 就找到了周期。从那一刻起，由于 LCG 会循环，所有未来值都已知。

```python
seen = {}
for i in itertools.count():
    v = fetch_next()
    if v in seen:
        period = i - seen[v]
        break
    seen[v] = i
# Now predict: future[i] == history[(i - period_start) % period]
```

**关键洞察：** 所有 LCG 都是周期的，且周期以 `m` 为界。任何长度足以包含一个周期的输出缓冲，都能让你免费预测之后的全部输出。

**参考文献：** X-MAS CTF 2018 —— writeups 12668, 12669

---

## 通过 Vandermonde 线性系统恢复多项式系数（X-MAS 2018）

**模式：** Oracle 求值一个隐藏的 `n` 次多项式在 `n+1` 个点上的值。以各求值输入构造 Vandermonde 矩阵，求解线性方程组得到系数；恢复出的多项式揭示了秘密常数。

```python
from sympy import Matrix
pts = [(x_i, f(x_i)) for x_i in range(degree+1)]
A = Matrix([[pow(xi, k, p) if 'p' in globals() else xi**k for k in range(degree+1)] for xi, _ in pts])
b = Matrix([yi for _, yi in pts])
# Solve A * coeffs = b over field (mod p if p defined, else QQ)
coeffs = A.gauss_jordan_solve(b) if hasattr(A, 'gauss_jordan_solve') else A.LUsolve(b)
# For GF(p): use rref mod p helper as in modern-ciphers-3
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import matrix, vector, GF
pts = [(x_i, f(x_i)) for x_i in range(degree+1)]
A = matrix([[xi**k for k in range(degree+1)] for xi, _ in pts])
b = vector([yi for _, yi in pts])
coeffs = A.solve_right(b)
```

</details>

**关键洞察：** 任何秘密多项式、Shamir 式共享，或“插值一条曲线”的 oracle，都可以用 `degree + 1` 个点做 Vandermonde 求解来攻破。Sage 的 `solve_right` 能处理非常大的次数。

**参考文献：** X-MAS CTF 2018 —— writeup 12722

---

## 通过四根 CRT 组合的 Rabin 解密（Pragyan CTF 2019）

**模式（Help Rabin）：** Rabin 加密 `c = m^2 mod n`，其中 `n = p*q` 且 `p, q ≡ 3 mod 4`。一旦恢复 `p, q`（这里通过 Fermat 式平方根搜索，因为 `q = nextPrime(p+1)` 紧邻 `p`），计算 `mp = c^((p+1)/4) mod p` 和 `mq = c^((q+1)/4) mod q`，再通过扩展 GCD 组合得到四个平方根 `±r, ±s`。四个根中只有一个能解码为可读文本 —— 那就是明文。

```python
from Crypto.Util.number import inverse

def ext_gcd(a, b):
    c0, c1, a0, a1, b0, b1 = a, b, 1, 0, 0, 1
    while c1:
        q, r = divmod(c0, c1)
        c0, c1 = c1, r
        a0, a1 = a1, a0 - q * a1
        b0, b1 = b1, b0 - q * b1
    return a0, b0, c0

# p, q already recovered (e.g. via Fermat: p ~ sqrt(n))
pe, qe = (p + 1) // 4, (q + 1) // 4
mp, mq = pow(c, pe, p), pow(c, qe, q)
yp, yq, _ = ext_gcd(p, q)                      # yp*p + yq*q == 1

r1 = (yp * p * mq + yq * q * mp) % n
r2 = n - r1
s1 = (yp * p * mq - yq * q * mp) % n
s2 = n - s1

for cand in (r1, r2, s1, s2):
    try:
        pt = bytes.fromhex(hex(cand)[2:])
        if pt.isascii(): print(pt)            # pick the readable one
    except Exception: pass
```

**关键洞察：** Rabin 解密天然会产生四个候选，因为 `x^2 ≡ c mod n` 在模 `n = p*q` 下有四个根。当 `p, q ≡ 3 mod 4` 时，模每个素数的根由闭式幂运算 `c^((p+1)/4) mod p` 给出 —— 无需 Tonelli-Shanks。结合 Bezout 系数 `yp*p + yq*q = 1`，可得到四个 CRT 候选 `±(yp*p*mq ± yq*q*mp) mod n`，再根据明文合理性（ASCII、magic bytes、已知前缀）进行选择。四根歧义正是 Rabin 通常需要在明文中加入冗余才能作为密码系统使用的原因。
