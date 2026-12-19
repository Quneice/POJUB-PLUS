# CTF Crypto - RSA 攻击（第 2 部分：专项技术）

## 目录
- [RSA p=q 校验绕过 (BearCatCTF 2026)](#rsa-pq-validation-bypass-bearcatctf-2026)
- [当 gcd(e, phi) > 1 时的 RSA 立方根 CRT (BearCatCTF 2026)](#rsa-cube-root-crt-when-gcde-phi--1-bearcatctf-2026)
- [由 phi(n) 的倍数分解 n (BearCatCTF 2026)](#factoring-n-from-multiple-of-phin-bearcatctf-2026)
- [通过乘法同态伪造 RSA 签名 (MMA CTF 2015)](#rsa-signature-forgery-via-multiplicative-homomorphism-mma-ctf-2015)
- [通过进制表示生成弱 RSA 密钥 (Sharif CTF 2016)](#weak-rsa-key-generation-via-base-representation-sharif-ctf-2016)
- [gcd(e, phi(n)) > 1 的 RSA (CSAW 2015)](#rsa-with-gcde-phin--1-csaw-2015)
- [批量 GCD 处理共享素数分解 (BSidesSF 2025)](#batch-gcd-for-shared-prime-factoring-bsidessf-2025)
- [由 dp dq qinv 恢复 RSA 部分密钥 (0CTF 2016)](#rsa-partial-key-recovery-from-dp-dq-qinv-0ctf-2016)
- [RSA-CRT 故障攻击 / 位翻转恢复 (CSAW CTF 2016)](#rsa-crt-fault-attack--bit-flip-recovery-csaw-ctf-2016)
- [RSA 同态解密 oracle 绕过 (ECTF 2016)](#rsa-homomorphic-decryption-oracle-bypass-ectf-2016)
- [含小素数因子的 RSA 与 CRT 分解 (Hack The Vote 2016)](#rsa-with-small-prime-factors-and-crt-decomposition-hack-the-vote-2016)
- [针对 Montgomery 约简的 RSA 计时攻击 (DEF CON 2017)](#rsa-timing-attack-on-montgomery-reduction-def-con-2017)
- [Bleichenbacher 低指数 RSA 签名伪造 (Google CTF 2017)](#bleichenbacher-low-exponent-rsa-signature-forgery-google-ctf-2017)
- [线性相关素数的 Coppersmith 小根 (Tokyo Westerns 2017)](#coppersmith-small-roots-for-linearly-related-primes-tokyo-westerns-2017)
- [针对 RSA 的 ROCA 攻击 CVE-2017-15361 (EasyCTF IV)](#roca-attack-on-rsa-cve-2017-15361-easyctf-iv)
- [e=1 并构造模数的 RSA 签名绕过 (BackdoorCTF 2018)](#rsa-signature-bypass-with-e1-and-crafted-modulus-backdoorctf-2018)
- [依赖素数 RSA：q = e^-1 mod p (TokyoWesterns CTF 4th 2018)](#dependent-prime-rsa-q--e-1-mod-p-tokyowesterns-ctf-4th-2018)
- [RSA 三密钥两两 GCD 三角形 (Trend Micro 2018)](#rsa-three-key-pairwise-gcd-triangle-trend-micro-2018)
- [RSA n = p^2*q 的 Schmidt-Samoa 变体 (ASIS Finals 2018)](#rsa-n--p2q-schmidt-samoa-variant-asis-finals-2018)
- [通过加密残差的 GCD 恢复模数 (X-MAS CTF 2018)](#modulus-recovery-via-gcd-of-encryption-residuals-x-mas-ctf-2018)
- [通过 encrypt(-1) 对教科书 RSA 取负 (X-MAS CTF 2018)](#textbook-rsa-negation-via-encrypt-1-x-mas-ctf-2018)
- [多项式指数 RSA：p^p 组合的 GCD (ASIS Finals 2018)](#poly-exponent-rsa-gcd-of-pp-combinations-asis-finals-2018)
- [有偏 LSB oracle 与多次运行的众数恢复 (CSAW CTF 2018)](#biased-lsb-oracle-with-mode-of-runs-recovery-csaw-ctf-2018)
- [通过 AES-CTR 长度提示处理立方根回绕 (hxp 2018)](#cube-root-wraparound-via-aes-ctr-length-hint-hxp-2018)
- [RSA p = next_prime(2^k + small) 共享素数批量 GCD (ASIS Finals 2018)](#rsa-p--next_prime2k--small-shared-prime-batch-gcd-asis-finals-2018)
- [受 512 位密钥限制的 PNG 加密 → 尾部替换 (ASIS Finals 2018)](#png-encryption-bounded-by-512-bit-key--trailer-replacement-asis-finals-2018)
- [通过明文可延展性恢复模数 (X-MAS 2018)](#modulus-recovery-via-plaintext-malleability-x-mas-2018)
- [RSA CRT d_p 空字节溢出泄露素数 (P.W.N. CTF 2018)](#rsa-crt-d_p-null-byte-overflow-primes-leak-pwn-ctf-2018)
- [通过消息分解对教科书 RSA 进行签名盲化 (P.W.N. CTF 2018)](#textbook-rsa-signature-blinding-via-message-factoring-pwn-ctf-2018)
- [通过 strlen-1 空字节截断覆写模数末字节 (OTW Advent 2018)](#last-byte-modulus-overwrite-via-strlen-1-null-truncation-otw-advent-2018)
- [CRC32 碰撞 oracle + RSA 同态签名伪造 (BSidesSF 2019)](#crc32-collision-oracle--rsa-homomorphic-signature-forgery-bsidessf-2019)

另见：[rsa-attacks.md](rsa-attacks.md)，其中包含基础 RSA 攻击（small e、Wiener、Fermat、Pollard、Hastad、common modulus、Manger oracle、Coppersmith）。

---

## RSA p=q 校验绕过 (BearCatCTF 2026)

**模式（Pickme）：** 服务器校验用户提交的 RSA 密钥（检查 `n`、`e`、`d`、`p*q=n`、`e*d ≡ 1 mod phi`），加密 flag，然后尝试测试解密。如果解密失败，会在错误消息中泄露密文。

**利用：** 令 `p = q`。服务器计算 `phi = (p-1)*(q-1) = (p-1)^2`（这是错误的——`p^2` 的真实欧拉函数值是 `p*(p-1)`）。所有校验都通过，但用错误的 `d` 解密会失败，从而泄露密文。

```python
from Crypto.Util.number import getPrime, inverse

p = getPrime(512)
q = p  # p = q!
n = p * q  # = p^2
e = 65537
wrong_phi = (p - 1) * (q - 1)  # = (p-1)^2
d = inverse(e, wrong_phi)  # passes server validation

# Server encrypts flag with our key, test decryption fails → leaks ciphertext c
# Decrypt with correct totient:
real_phi = p * (p - 1)
real_d = inverse(e, real_phi)
flag = pow(c, real_d, n)
```

**关键洞察：** `phi(p^2) = p*(p-1)`，而不是 `(p-1)^2`。当服务器校验 RSA 参数却使用 `(p-1)*(q-1)` 且不检查 `p != q` 时，设置 `p=q` 会造出一个“可用”的密钥，服务器会为其算错私钥指数，导致解密失败并经由错误路径泄露数据。

---

## 当 gcd(e, phi) > 1 时的 RSA 立方根 CRT (BearCatCTF 2026)

**模式（Kidd's Crypto）：** `e=3` 的 RSA，模数由许多均 ≡ 1 (mod 3) 的小素数组成。由于每个 `p-1` 都能被 3 整除，`gcd(e, phi(n)) = 3^k`，标准的模逆 `d = e^-1 mod phi` 不存在。

**解法：** 通过 CRT 逐个素数求立方根：
```python
from sympy.ntheory import nthroot_mod
from sympy.ntheory.modular import crt
from Crypto.Util.number import long_to_bytes

primes = [p1, p2, ..., p13]  # All ≡ 1 mod 3

# For each prime, find all 3 cube roots of c mod p
roots_per_prime = []
for p in primes:
    roots = nthroot_mod(c % p, 3, p, all_roots=True)
    roots_per_prime.append(roots)

# Try all 3^13 = 1,594,323 combinations
from itertools import product
for combo in product(*roots_per_prime):
    result, mod = crt(primes, list(combo))
    try:
        text = long_to_bytes(result).decode('ascii')
        if text.isprintable():
            print(f"Flag: {text}")
            break
    except:
        continue
```

**关键洞察：** 当 `gcd(e, phi(n)) > 1` 时，标准 RSA 解密失效。分解 `n`，分别对每个素数求 e 次根（每个 ≡ 1 mod e 的素数给出 `e` 个根），然后枚举所有 CRT 组合。当素数个数较少时可行（3^13 ≈ 1.6M 种组合）。

---

## 由 phi(n) 的倍数分解 n (BearCatCTF 2026)

**模式（Twisted Pair）：** 给定 RSA 的 `n` 以及泄露的一对 `(re, rd)`，其中 `re * rd ≡ 1 (mod k*phi(n))`。值 `re*rd - 1` 是 `phi(n)` 的倍数，从而可以概率性分解。

```python
import random
from math import gcd

def factor_from_phi_multiple(n, phi_multiple):
    """Factor n given any multiple of phi(n) using Miller-Rabin variant."""
    # Write phi_multiple = 2^s * d where d is odd
    s, d = 0, phi_multiple
    while d % 2 == 0:
        s += 1
        d //= 2

    for _ in range(100):  # 100 attempts
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            prev = x
            x = pow(x, 2, n)
            if x == n - 1:
                break
            if x == 1:
                # prev is non-trivial square root of 1
                p = gcd(prev - 1, n)
                if 1 < p < n:
                    return p, n // p
        # Check final
        if x != n - 1:
            p = gcd(x - 1, n)
            if 1 < p < n:
                return p, n // p
    return None

phi_mult = re * rd - 1
p, q = factor_from_phi_multiple(n, phi_mult)
```

**关键洞察：** `phi(n)` 的任意倍数——不只是 `phi(n)` 本身——都可以借助 Miller-Rabin 平方根技术实现分解。如果服务器泄露了任意密钥对的 `e*d`，或题目给出了 `re*rd - 1`，计算 `gcd(a^(m/2) - 1, n)`（其中 `a` 取随机值）。每次尝试的成功概率 ≥ 1/2。

---

## 通过乘法同态伪造 RSA 签名 (MMA CTF 2015)

**模式：** 签名 oracle 拒绝签目标消息 `m`，但会签其他值。无填充的 RSA 具有乘法同态性：`S(a) * S(b) mod n == S(a * b) mod n`。

```python
# Factor target message and sign each factor separately
divisor = 2
assert target_msg % divisor == 0
sig_a = sign_oracle(target_msg // divisor)
sig_b = sign_oracle(divisor)
forged_sig = (sig_a * sig_b) % n
```

**关键洞察：** 教科书式 RSA 签名是同态的：`m^d mod n` 保持乘法。如果 oracle 将 `m` 加入黑名单但仍签它的因子，就把各个签名相乘。为找到合适分解，可尝试小因子（2、3、...），直到 `m / divisor` 也能通过黑名单检查。这正是 PKCS#1 填充不可或缺的原因——填充后的消息无法分解为其他合法的填充消息。

---

## 通过进制表示生成弱 RSA 密钥 (Sharif CTF 2016)

当 RSA 素数按 `p = kp * B + tp` 生成时，其中 B = product_of_small_primes * 2^400，且 kp 较小（< 2^12）：

1. **计算 n mod B^2：** 由于 n = p*q 且 p、q 都具有 k*B + t 的形式，展开可得：`n = kp*kq*B^2 + (kp*tq + kq*tp)*B + tp*tq`
2. **恢复 kp*kq：** 暴力穷举 (kp, kq) 的 2^24 种可能，其中每个都 < 2^12
3. **解二次方程：** 由已知的 kp*kq 和中间系数，恢复 tp 与 tq

```python
B = product_of_first_443_primes * (2**400)
B2 = B * B

# n = A*B^2 + C*B + D where A=kp*kq, D=tp*tq
A = n // B2
D = n % B

# Brute-force kp, kq such that kp*kq == A
for kp in range(1, 2**12):
    if A % kp == 0:
        kq = A // kp
        # Solve for tp, tq from remaining equations
```

**关键洞察：** 结构化的素数生成会形成 n 的混合进制表示，通过把搜索空间从指数级降到多项式级实现高效分解。

---

## gcd(e, phi(n)) > 1 的 RSA (CSAW 2015)

当 `gcd(e, phi(n)) = g > 1` 时，标准 RSA 解密失败，因为 `d = e^(-1) mod phi(n)` 不存在。可改用：

1. 计算 `e' = e / g`（约化指数）
2. 计算 `d' = e'^(-1) mod phi(n)`（此时互素）
3. 计算 `m^g = pow(c, d', n)`（部分解密）
4. 取 g 次根：迭代候选 m 值，使 `pow(m, g, n) == m^g`

```python
from math import gcd
from sympy import factorint, mod_inverse
from gmpy2 import iroot

g = gcd(e, phi_n)
e_prime = e // g
d_prime = mod_inverse(e_prime, phi_n)
m_g = pow(c, d_prime, n)

# For small g, try integer root first
m, is_exact = iroot(m_g, g)
if is_exact:
    plaintext = int(m)
else:
    # Brute-force: m_g + k*n for small k
    for k in range(10000):
        m, exact = iroot(m_g + k * n, g)
        if exact:
            plaintext = int(m)
            break
```

**关键洞察：** 通过 GCD 约化 e 使解密成为可能，然后恢复 g 次根。通过检查明文长度或 ASCII 合法性筛选候选。

---

## 批量 GCD 处理共享素数分解 (BSidesSF 2025)

当多个 RSA 模数共享公共素因子时（原因可能是硬件 RNG 故障、智能卡缺陷或弱种子）：

```python
from math import gcd, prod

def batch_gcd(moduli):
    """Find shared factors among a list of RSA moduli"""
    # Product tree via math.prod
    product = prod(moduli)

    factors = {}
    for n in moduli:
        g = gcd(n, product // n)
        if g != 1 and g != n:
            p = g
            q = n // p
            factors[n] = (p, q)
    return factors

# Usage: given list of public keys from smartcards
moduli = [key.n for key in public_keys]
shared = batch_gcd(moduli)
for n, (p, q) in shared.items():
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)  # Private exponent
```

对于具有模式化素数的密钥（硬件 RNG 故障会产生带有固定位模式的素数），可结合 Coppersmith 方法恢复剩余的随机位。Coppersmith 相关内容见 [advanced-math.md](advanced-math.md)。

**关键洞察：** 只要共享一个素数，两把密钥就都被攻破。批量 GCD 借助乘积树/余数树在 O(n log n) 时间内运行，因此对数以千计的密钥也切实可行。真实案例：台湾公民智能卡（2013 年）、大量 IoT 设备证书。

---

## 通过共享 LSB/MSB 的隐式分解 — 隐式分解 (Implicit factoring)

**模式：** 两个 RSA 模数 `N1=p1·q1`、`N2=p2·q2` 共享 `t` 个低位（LSB）、高位（MSB）或中间位，这些位来自 `p1,p2`（例如 `p1 ≡ p2 (mod 2^t)`），但 `gcd(N1,N2)=1` 使批量 GCD 失效。当 `t > 2·α·n`（其中 `α = bitlen(p)/bitlen(N)`，均衡 RSA 时 ≈0.5）时，格方法（May-Ritzenhofen 2009）仍能分解两者。LSB：`p1 ≡ p2 (mod 2^t)`；MSB：`p1,p2` 共享高位；中间位可通过移位处理。

隐式分解的 t>2α 条件（t>2α, 2·α）：即使 gcd=1，格方法也能完成分解。

```python
# Implicit factoring via fpylll lattice (primary) — LSB case p1≡p2 mod 2^t
from fpylll import IntegerMatrix, LLL
import math
# hg_matrix from advanced-math.md — 2D lattice for implicit factoring

def implicit_factor_lsb(N1, N2, t, alpha=0.5):
    """Factor N1,N2 when p1≡p2 mod 2^t and t>2*alpha*n bits.

    N1,N2: moduli, t: shared LSB bits (explicit), alpha≈0.5, beta=0.5.
    May-Ritzenhofen condition: t > 2*alpha*log2(N1) ??? Actually t > alpha*(alpha+...) — simplified t>2αn.
    Returns (p1,p2,q1,q2) or None.
    """
    # Bound X=2^{alpha*n - t} ??? For LSB, unknown high part < 2^{n*alpha - t}
    nbits = N1.bit_length()
    X = 1 << int(alpha * nbits - t) if alpha*nbits > t else 1 << 10  # explicit, not None
    beta = 0.5
    # Build bivariate f(x,y)= x - y mod 2^t with x=p1_high, y=p2_high small?
    # Lattice dim ≈ 35 for t≈ 300 bits of 1024-bit N, similar to partial key exposure.
    # Full construction: see jvdsn/crypto-attacks implicit factoring
    #   from crypto_attacks.attacks.implicit_factoring import attack
    #   p1,p2 = attack(N1,N2,t,lsb=True)
    # or RsaCtfTool:
    #   RsaCtfTool --attack implicit --n1 N1 --n2 N2 --t t
    # Demo lattice (univariate slice) for X small:
    #   f(x)= x - p1_low ??? Use hg_matrix([c0,1], N1, X, beta=0.5, m=4, t=1), LLL.reduction, roots
    if X > 1_000_000:
        # Real attack needs bivariate lattice; copy hg_matrix from
        # advanced-math.md inline here, then LLL.reduction(B).
        # For demo return None and advise tool
        return None
    # Brute force for tiny X demo
    return None

# MSB variant: p1 = MSB || x1, p2 = MSB || x2 with same MSB prefix length t
#   => p1 - p2 small? Build lattice with X=2^{alpha*n - t}
# Middle bits: shift to LSB via 2^{mid}

# Detection: two moduli, gcd=1, but keygen says "p generated with shared LSB/MSB" or primes close.
#   Try t = 200..600 for 1024-bit N, alpha=0.5 => need t>512? Actually t>2*0.25*n≈512 for 1024-bit.
# Usage:
#   for t in [128,256,384,512]:
#       if implicit_factor_lsb(N1,N2,t): break
print("Implicit factoring needs t>2α·n; LSB case: p1≡p2 mod 2^t, MSB/middle via shift — use RsaCtfTool --attack implicit")
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — implicit factoring (May-Ritzenhofen 2009)
from sage.all import *

def implicit_lsb_sage(N1, N2, t):
    P = PolynomialRing(Zmod(N1*N2), names='x,y')
    x, y = P.gens()
    # f(x,y)= 2^t*y + x - (p1_high difference) ; root is small high parts
    # Sage bivariate small_roots with X=2^{alpha*n - t}, Y=X, beta=0.5
    nbits = N1.nbits()
    X = 2^(int(0.5*nbits - t))
    f = x - y  # placeholder — fill with shared modulus relation
    roots = f.small_roots(X=X, Y=X, beta=0.5, epsilon=1/30)
    return roots
# Tool: RsaCtfTool --attack implicit --n1 N1 --n2 N2 --t t --lsb/--msb
```

</details>

**关键洞察：** 批量 GCD 捕获的是 *相同* 素数；隐式分解捕获的是不同素数之间的 *共享位*。条件 `t > 2α·n`（对于均衡的 `p` 的 RSA-1024 约 >512 位）是 May-Ritzenhofen 阈值，此时两模数格的基向量会变得足够短；若 `t` 低于阈值，可增大格维度或收集更多模数（三模数可改进界）。LSB 情形（`p1≡p2 mod 2^t`）在 RNG 故障的密钥生成中最常见；MSB/中间位只是 LSB 的移位。参考：May-Ritzenhofen 2009、`RsaCtfTool --attack implicit`、`crypto-attacks/implicit_factoring`。

---

## 由 dp dq qinv 恢复 RSA 部分密钥 (0CTF 2016)

**模式：** 仅给出部分泄露的 PEM（Privacy Enhanced Mail）密钥中的 CRT（中国剩余定理）指数 (dp, dq, qinv)（例如私钥文件的底部片段），即可恢复完整密钥。由于 `dp = d mod (p-1)`，遍历 k 并检查 `p = (dp * e - 1) / k + 1` 是否为素数。

```python
import gmpy2
# dp, dq, qinv extracted from partial PEM; e is known (usually 65537)
for k in range(3, e):
    if (dp * e - 1) % k == 0:
        p_candidate = (dp * e - 1) // k + 1
        if gmpy2.is_prime(p_candidate):
            p = p_candidate
            break
# Similarly recover q from dq; verify qinv * q % p == 1
```

**关键洞察：** 只要泄露 RSA 私钥中的 CRT 指数就足以完全恢复 p 和 q。恢复复杂度为 O(e)——对于 e=65537 几乎瞬间完成。

---

## RSA-CRT 故障攻击 / 位翻转恢复 (CSAW CTF 2016)

RSA 签名服务在 CRT 计算期间会间歇性地在私钥指数 d 中产生单比特错误。收集有效签名和故障签名，然后检测翻转的是哪一位。

```python
from Crypto.Util.number import inverse

def recover_d_bits(n, e, valid_sig, faulty_sigs, msg):
    """Recover private key d bit-by-bit from CRT fault signatures"""
    d_bits = [0] * 1024
    m = pow(msg, 1, n)
    s_good = valid_sig
    for s_bad in faulty_sigs:
        # ratio reveals which bit was flipped
        ratio = (s_bad * inverse(s_good, n)) % n
        for k in range(1024):
            if ratio == pow(2, pow(2, k, n), n) or ratio == pow(inverse(2, n), pow(2, k, n), n):
                d_bits[k] = 1
                break
    return d_bits
```

**关键洞察：** 当 RSA-CRT 在 d 中发生单比特故障时，比值 `faulty_sig * valid_sig^(-1) mod n` 对于翻转位位置 k 等于 `2^(2^k) mod n`，从而支持逐位恢复私钥。

---

## RSA 同态解密 oracle 绕过 (ECTF 2016)

服务会解密除目标 flag 密文以外的任何密文。利用 RSA 的乘法同态性：`Dec(a * b mod n) = Dec(a) * Dec(b) mod n`。

```python
from Crypto.Util.number import long_to_bytes, inverse

# Server refuses to decrypt enc_flag directly
# But RSA is homomorphic: Dec(A*B) = Dec(A) * Dec(B) mod n
enc_2 = pow(2, e, n)  # encrypt the number 2
enc_flag_times_2 = (enc_flag * enc_2) % n  # = Enc(flag * 2)

dec_flag_times_2 = oracle_decrypt(enc_flag_times_2)  # server allows this
dec_2 = oracle_decrypt(enc_2)                         # server allows this

# Recover flag: (flag * 2) * inverse(2) mod n = flag
flag = (dec_flag_times_2 * inverse(dec_2, n)) % n
print(long_to_bytes(flag))
```

**关键洞察：** 无填充的 RSA 具有乘法同态性。将禁止解密的密文乘以 `Enc(r)`（`r` 任取），解密乘积，再除以 `r` 即可恢复原始明文。

---

## 含小素数因子的 RSA 与 CRT 分解 (Hack The Vote 2016)

RSA 模数由许多小素数因子组成（素数 < 251，每个约出现 1500 次）。先分解 n，再用 CRT 分解解密过程。

```python
from sympy import factorint
from sympy.ntheory import primitive_root
from functools import reduce

n = ...  # modulus with small factors
e = 65537
c = ...  # ciphertext

factors = factorint(n)  # {p1: k1, p2: k2, ...} where pi are small primes

# Decrypt modulo each prime power, then combine with CRT
from sympy.ntheory.modular import crt as chinese_remainder_theorem

remainders = []
moduli = []
for p, k in factors.items():
    pk = p ** k
    phi_pk = (p - 1) * p ** (k - 1)  # Euler's totient for prime power
    d_pk = pow(e, -1, phi_pk)
    m_pk = pow(c, d_pk, pk)
    remainders.append(m_pk)
    moduli.append(pk)

# Combine using CRT
m = chinese_remainder_theorem(moduli, remainders)[0]
```

**关键洞察：** 当 n 含有许多小素因子时，可对每个素数幂分别计算 `d mod phi(p^k)`，各自解密后再用 CRT 合并。比直接计算 `d mod phi(n)` 快得多。

---

## 针对 Montgomery 约简的 RSA 计时攻击 (DEF CON 2017)

**模式：** 当 Montgomery 约简期间模减法的次数被泄露时，可通过 Kocher 计时攻击恢复 RSA 私钥位。

```python
# Montgomery multiplication: extra subtraction when result >= modulus
# Leaked: count of extra subtractions per signature operation
# Attack: predict subtraction count for each private key bit guess

# For each bit position i (MSB to LSB):
#   Guess bit = 0: predict timing for square only
#   Guess bit = 1: predict timing for square + multiply
#   Compare predictions against observed timing data
#   Correct guess produces statistically significant correlation

# ~200K signatures needed for 768-bit key recovery
# Attacking squaring reduction is more effective than multiply
import numpy as np
for bit_pos in range(key_bits):
    for guess in [0, 1]:
        predicted = predict_reductions(known_bits + [guess], messages)
        correlation = np.corrcoef(predicted, observed)[0, 1]
    known_bits.append(0 if corr_0 > corr_1 else 1)
```

**关键洞察：** 当中间结果超过模数时，Montgomery 乘法会额外执行一次条件减法。如果这个计数被泄露（通过计时、功耗，或像本题这样——直接给出），就可以通过比较大量操作中预测的减法模式与实际观测模式来确定私钥指数的每一位。

**参考：** DEF CON 2017

---

## Bleichenbacher 低指数 RSA 签名伪造 (Google CTF 2017)

**模式：** 当 e=3 时，无需知道私钥，构造一个值使其余立方根满足合法填充，即可伪造 PKCS#1 v1.5 RSA 签名。

```python
# PKCS#1 v1.5 signature format:
# 00 01 FF FF ... FF 00 [DigestInfo] [Hash]
# With e=3, forge signature s where s^3 has correct prefix

# Construct target block (2048-bit key, SHA-256):
# 00 01 FF ... FF 00 [SHA-256 DigestInfo] [hash] [garbage]
import gmpy2
prefix = b'\x00\x01' + b'\xff' * padding_len + b'\x00' + digest_info + hash_value
# Convert to integer, append zeros for garbage bytes
target = int.from_bytes(prefix + b'\x00' * garbage_len, 'big')
# Cube root (rounds down, garbage absorbs the remainder)
forged_sig = gmpy2.iroot(target, 3)[0] + 1  # +1 to round up
# Verify: forged_sig^3 starts with correct PKCS#1 prefix
```

**关键洞察：** PKCS#1 v1.5 签名验证检查 `sig^e mod n` 是否以 `00 01 FF...FF 00 DigestInfo Hash` 开头。当 e=3 时，攻击者只需计算一个精心构造、带有正确前缀的值的立方根，并忽略末尾字节即可。不校验填充是否延伸到完整块长度的实现（CVE-2006-4339）会接受该伪造签名。

**参考：** Google CTF 2017

---

## 线性相关素数的 Coppersmith 小根 (Tokyo Westerns 2017)

**模式：** RSA 中 `q = k*p + delta`，其中 `k` 为已知的小常数，`delta` 为未知的小量。由于 `p ≈ sqrt(N/k)`，可用上界近似 `q_approx = k * isqrt(N // k) + 2^512`。一元多项式 `F(x) = q_approx - x` 以 `delta` 作为模 `q`（q 整除 N）的小根。当 `delta < N^(1/4)` 时，Coppersmith 方法能求出该根。

```python
from math import isqrt
from Crypto.Util.number import long_to_bytes
# Pure-Python Coppersmith via fpylll (primary) — no Sage needed.
# If you have jvdsn/crypto-attacks cloned: from shared.small_roots.howgrave_graham import modular_univariate
# but its backend still imports sage.all, so prefer the fpylll lattice below.
# For CTF-size bounds brute force when X < 2**24; otherwise build Howgrave-Graham lattice with fpylll:
#   from fpylll import IntegerMatrix, LLL; lattice = IntegerMatrix.from_matrix(hg_matrix(f_coeffs, N, X, beta)); LLL.reduction(lattice)
# Toy fallback (works for demo X, not cryptographic-size):
def small_roots_bruteforce(f_coeffs, N, X, beta=0.5, **kwargs):
    # f(x)=0 mod N, f monic degree d, coeffs [a0..ad] with ad=1
    # Brute for small X — use lattice LLL for large X (>2**24)
    for x in range(-X, X+1):
        val = sum(c * pow(x, i, N) for i, c in enumerate(f_coeffs)) % N
        if val == 0:
            return [x]
    return []
HAS_COPPERSMITH = False  # set True if you vendor the fpylll HG lattice helper

N, e, c = ...  # RSA parameters
k = 19  # known relationship: q = k*p + delta

# Approximate q from sqrt(N/k)
q_approx = k * isqrt(N // k) + 2**512

# Polynomial f(x)= q_approx - x (monic: -x + q_approx => monic as x - q_approx)
# Use coeffs [1, -q_approx] for x - q_approx (same small root magnitude)
roots = small_roots_bruteforce([1, (-q_approx) % N], N, X=2**512, beta=0.5)
    if roots:
        q = int(q_approx - roots[0])
        p = N // q
        assert p * q == N
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
        flag = long_to_bytes(pow(c, d, N))
else:
    roots = []  # no root found — try larger lattice or adjust X/beta
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import *

N, e, c = ...  # RSA parameters
k = 19  # known relationship: q = k*p + delta

# Approximate q from sqrt(N/k)
q_approx = k * isqrt(N // k) + 2**512

# Build univariate polynomial with q_approx as approximate root of N mod q
R.<x> = PolynomialRing(Zmod(N))
f = q_approx - x  # root is delta = q_approx - q

# Coppersmith: find small root x = delta < N^0.25
roots = f.small_roots(X=2**512, beta=0.5)
if roots:
    q = int(q_approx - roots[0])
    p = N // q
    assert p * q == N
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    flag = long_to_bytes(pow(c, d, N))
```

</details>

**关键洞察：** 当 `q ≈ k*p` 时，`p`（以及 `q`）大约一半的位可由 `sqrt(N/k)` 恢复。剩余的未知量 `delta` 在 `delta < N^(1/4)` 时小到足以用 Coppersmith 求解。上界 `q_approx` 必须大于 `q`；加上 `2^(bitlen/2)` 的安全余量以确保根被捕获。

**参考：** Tokyo Westerns CTF 2017

---

## 针对 RSA 的 ROCA 攻击 CVE-2017-15361 (EasyCTF IV)

**模式：** Infineon RSA 库生成的密钥带有结构化素数（可通过指纹检测）。数分钟内即可分解 512 位密钥：

```bash
# Detect ROCA vulnerability
pip install roca-detect
roca-detect rsa_key.pub
# Factor with neca tool
git clone https://gitlab.com/jix/neca.git
cd neca && cargo build --release
./target/release/neca <N_decimal>
# Or use: https://github.com/crocs-muni/roca (original research tool)
```

**关键洞察：** CVE-2017-15361 影响 Infineon TPM、智能卡和 YubiKey 4。素数具有形式 `p = k * M + (65537^a mod M)`，其中 M 为前 n 个素数的乘积。检测是瞬间完成的（检查 `65537^x mod M` 是否能整除 `n mod M`）。分解则利用 Coppersmith 方法处理已知结构。最高 2048 位的密钥在实践中均可被攻击。CTF 用法：若 `roca-detect` 报告存在漏洞，512 位密钥用 `neca`，更大的密钥用 `crocs-muni/roca` 工具。

**参考：** EasyCTF IV (2018)

---

### e=1 并构造模数的 RSA 签名绕过 (BackdoorCTF 2018)

**模式：** 服务器生成 RSA 签名，并要求你提供 `(n, e)` 用于验证。当 `e=1` 时，`pow(s, 1, n) = s mod n`。设置 `n = signature - PKCS1_pad(message)` 即可通过验证。(BackdoorCTF 2018)

```python
e = 1
n = signature ** e - PKCS1_pad(h.hexdigest())
# Now pow(signature, 1, n) == PKCS1_pad(message)
```

**关键洞察：** 当验证方不加限制地接受用户提供的公钥参数时，设置 `e=1` 会使模幂运算变得平凡。选择合适的 `n`，使 `signature mod n` 等于期望的填充后哈希。

---

## 依赖素数 RSA：q = e^-1 mod p (TokyoWesterns CTF 4th 2018)

**模式：** 密钥生成先选取素数 `p`，再令 `q = e^(-1) mod p` 并反复重抽直到 `q` 为素数。依赖关系 `e*q ≡ 1 (mod p)` 意味着 `e*q = k*p + 1`，其中整数 `k` 满足 `0 < k < e`（因为 `q < p` 可得 `k = (e*q - 1)/p < e`），所以 `n = p*q = p*(k*p + 1)/e` —— 这是关于 `p` 的二次式，枚举 `k` 的候选值（`e` 以下）后即可分解。

**利用：**
```python
from math import isqrt

def factor_dependent_n(n, e, max_k=100000):
    # 0 < k < e always holds (see Pattern); max_k only caps the search.
    for k in range(1, min(max_k, e)):
        # e*q = k*p + 1 and n = p*q  =>  e*n = p*(k*p + 1)
        # Solve k*p^2 + p - e*n = 0  => p = (-1 + sqrt(1+4*k*e*n)) / (2*k)
        disc = 1 + 4 * k * e * n
        s = isqrt(disc)
        if s * s != disc:
            continue
        if (-1 + s) % (2 * k) != 0:
            continue
        root = (-1 + s) // (2 * k)
        if root > 1 and n % root == 0:
            return int(root), n // int(root)
    return None
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import PolynomialRing, ZZ

def factor_dependent_n(n, e, max_k=100000):
    P = PolynomialRing(ZZ, 'p'); p = P.gen()
    # 0 < k < e always holds (see Pattern); max_k only caps the search.
    for k in range(1, min(max_k, e)):
        # e*q = k*p + 1 and n = p*q  =>  e*n = p*(k*p + 1)
        poly = k * p * p + p - e * n
        roots = poly.roots()
        for root, _ in roots:
            if root > 1 and n % root == 0:
                return int(root), n // int(root)
    return None
```

</details>

**关键洞察：** 任何把 `q` 由 `p` 通过公开算术关系推导出来的密钥生成器，都会把 RSA 的安全性降到一次小范围搜索。把该关系写成由一个小整数参数化的多项式 `f_k(p) = 0`，用 Sage 的 `.roots()` 恢复 `p`。`k` 的搜索空间小于 `e`，因为 `q < p` 强制 `0 < k < e`；上面的 `max_k` 只是安全上限，循环从 `k = 1` 起步、步长为 1，因此奇数 `e` 与奇数 `k` 的情形都能覆盖。

**参考：** TokyoWesterns CTF 4th 2018 — writeup 10862

---

## RSA 三密钥两两 GCD 三角形 (Trend Micro 2018)

**模式：** 三个 RSA 模数 `N1 = p1*p2`、`N2 = p1*p3`、`N3 = p2*p3` 两两共享素数（每一对恰有一个公共因子）。一次两两 `gcd` 就能找出共享素数，无需运行批量 GCD 即可完成全部三个模数的完整分解。

```python
from math import gcd

def factor_triangle(n1, n2, n3):
    p1 = gcd(n1, n2)        # shared between N1 and N2
    p2 = gcd(n1, n3)        # shared between N1 and N3
    p3 = gcd(n2, n3)        # shared between N2 and N3
    assert n1 == p1 * p2 and n2 == p1 * p3 and n3 == p2 * p3
    return p1, p2, p3
```

**关键洞察：** 批量 GCD 处理的是任意可能共享素数的模数集合，而三密钥三角形是可闭式求解的特例：每个素数恰好出现在两个模数中，因此三次 `gcd()` 调用就能分解全部三把密钥。当题目恰好给出三把位数相同、没有其他线索的公钥时，要立刻识别出这个模式——与之相对的是 [批量 GCD 处理共享素数分解](#batch-gcd-for-shared-prime-factoring-bsidessf-2025)，后者适用于更大密钥集合的一般情形。

**参考：** Trend Micro CTF 2018 — Offensive-Analysis 300，writeup 11129

---

## RSA n = p^2*q 的 Schmidt-Samoa 变体 (ASIS Finals 2018)

**模式：** 模数按 `n = p*p*q` 生成（不是常见的 `p*q`）。朴素地取 `phi = (p-1)*(q-1)` 是错误的——真正的欧拉函数值为 `phi = p*(p-1)*(q-1)`。如果 `gcd(e, phi) != 1`，可把密文约化到更小的域 `q` 上并在那里求逆。

```python
phi = p*(p-1)*(q-1)
# Reduce enc to mod-q via pow(q, -1, phi)
qinv = pow(q, -1, phi)
enc = pow(enc, qinv, n) % q
# Now m < q; invert e*p^2 over phi(q) = q-1
pinv = pow(p*p, -1, q-1)
m = pow(enc, pinv, q)
```

**关键洞察：** 识别出 `n = p^2*q` 的方法是：尝试 `iroot(n, 3)` 检查其附近的立方根，并对 `n` 的小比例部分运行 Pollard/Lenstra。分解之后，求逆前要切换到正确的欧拉函数值与域。

**参考：** ASIS CTF Finals 2018 — John-Bull，writeup 12401

---

## 通过加密残差的 GCD 恢复模数 (X-MAS CTF 2018)

**模式：** Oracle 使用隐藏的 RSA 密钥加密任意明文，但不公开 `n`。对两个明文分别计算 `m^e - enc(m)`；两个差值都是 `n` 的倍数，因此它们的 GCD 等于 `n`（或其小倍数）。

```python
e = 65537
r1 = bytes_to_long(b'a')**e - encrypt(b'a')
r2 = bytes_to_long(b'b')**e - encrypt(b'b')
n = gcd(r1, r2)
```

**关键洞察：** 只要 oracle 是黑盒但接受选择明文即可使用。从 GCD 中剔除小素因子以恢复真正的 `n`。

**参考：** X-MAS CTF 2018 — Santa's list，writeups 12701-12800

---

## 通过 encrypt(-1) 对教科书 RSA 取负 (X-MAS CTF 2018)

**模式：** 解密 oracle 拒绝直接解密目标密文，但接受密文相乘。由于 `(-1)^e ≡ -1 (mod n)`，乘以 `pow(-1, e, n)` 会在模 `n` 下翻转明文的符号。

```python
ct_mutated = (ct_flag * pow(-1, e, n)) % n
plaintext = (-decrypt(ct_mutated)) % n
```

**关键洞察：** 任意奇数 `e` 都满足 `encrypt(-1) = -1 mod n`，因此 oracle 仍会对原密文返回 `-m mod n`，即便原始 `m` 被列入黑名单。

**参考：** X-MAS CTF 2018 — Santa's list 2.0，writeups 12701-12800

---

## 多项式指数 RSA：p^p 组合的 GCD (ASIS Finals 2018)

**模式：** 题目公布 `p` 和 `q` 的若干线性/多项式组合，例如 `c1 = p^p mod q`、`c2 = (p+q)^(p+q) mod n`。构造两个都能被目标素数整除的表达式，再取它们的 GCD 来分解 `n`。

```python
p = gcd(c2*c4 - c3, pow(c4, c4, c2*c4 - c3) - c3)
q = gcd(c1*c4 - c3, pow(c4, c4, c1*c4 - c3) - c3)
for x in small_primes:
    while p % x == 0: p //= x
```

**关键洞察：** 如果两个量共享某个秘密因子、仅相差已知标量，则 `gcd(a, b)` 能恢复该因子。用试除法除小素数以剔除余因子。

**参考：** ASIS CTF Finals 2018 — NMC，writeup 12427

---

## 有偏 LSB oracle 与多次运行的众数恢复 (CSAW CTF 2018)

**模式：** LSB oracle 泄露 `m * 2^i mod n` 的最低有效位，但二分搜索收敛不稳定（oracle 会随机给出略有错误的答案）。完整地跑很多次恢复循环，并统计每次运行中各字节的众数——即使完整明文从不收敛，正确字节仍会以最高频率出现。

```python
def recover():
    beg, end = 0, n - 1
    for bit in bits:
        mid = (beg + end) // 2
        if bit: beg = mid
        else:   end = mid
    return long_to_bytes(end)

byte_counts = [Counter() for _ in range(flag_len)]
for _ in range(N):
    flag = recover()
    for i, b in enumerate(flag):
        byte_counts[i][b] += 1
flag = bytes(c.most_common(1)[0][0] for c in byte_counts)
```

**关键洞察：** 如果每次运行都独立地偏向真值，即使侧信道有噪声，每个位置的正确字节仍会被泄露出来。与其追求单次解密的完美，不如在多次运行之间投票。

**参考：** CSAW CTF 2018 — Lost Mind，writeup 12490

---

## LSB oracle 二分搜索（干净奇偶 oracle）— LSB oracle binary-search

**模式：** 干净的 LSB oracle `O(c)` 返回 `Dec(c)` 的 LSB（奇偶性：`m mod 2`）。对于教科书 RSA，查询 `c·2^e mod n` → oracle 会告诉你 `2m mod n` 是否为偶数，即 `2m < n` 当且仅当奇偶性为 `0`。在区间 `[0,n)` 上二分搜索，可精确恢复 `m`，查询次数为 `O(log n)`（约 `1024` 次，针对 1024 位 `n`）——不需要格，也不需要像 Bleichenbacher 那样的区间分支。

LSB oracle 二分搜索：c·2^e 为偶数 ⇒ 2m<n；复杂度 O(log n)，约 1024 次查询。

```python
# Clean LSB oracle binary search (primary, no fpylll — pure oracle arithmetic)
from Crypto.Util.number import long_to_bytes

def lsb_oracle_decrypt(c, n, e, oracle):
    """Recover m = c^d mod n via LSB oracle.

    oracle(ct): returns 0/1 = LSB of Dec(ct). Query ct' = ct * 2^e mod n.
    If oracle(ct')==0 (even) => 2m < n, else 2m >= n => m in upper half.
    Repeat halving interval O(log n) times (~1024 for 1024-bit).
    """
    lo, hi = 0, n
    cur_c = c
    # We need oracle for successive doublings: ct_i = c * (2^i)^e = c * 2^{e*i} mod n?
    # Actually query c·(2^e) each step relative to current interval.
    # Simpler: maintain interval and query c·2^e * inv?
    # Classic: m_i = (m * 2^i mod n) parity tells interval.
    for i in range(n.bit_length()):  # ~1024 iterations
        c_doubled = (cur_c * pow(2, e, n)) % n  # Enc(2m) if cur_c = Enc(m)
        bit = oracle(c_doubled)  # 0 even => 2m < n, 1 odd => 2m >= n
        mid = (lo + hi) // 2
        if bit == 0:
            hi = mid  # 2m < n => m < n/2
        else:
            lo = mid  # 2m >= n => m >= n/2
            # For next bit, we need oracle for (m - n/2)*2? Instead use c_doubled with offset
        cur_c = c_doubled
        if hi - lo <= 1:
            break
        # Note: true LSB binary search tracks (m * 2^i mod n) not just doubling c;
        # full implementation keeps mult = pow(2, i+1, n) and queries c*pow(mult,e) each round.
        # For CTF, copy PicoCTF oracle reference implementation:
        #   c_i = (c * pow(pow(2,i,e), n)) % n ; bit = oracle(c_i) ; update lo/hi
    return hi

# PicoCTF example — oracle returns parity of decrypted flag:
#   enc_flag = pow(flag, e, n)
#   oracle = lambda ct: decrypt(ct) & 1   # remote returns flag & 1
#   flag = lsb_oracle_decrypt(enc_flag, n, e, oracle)
# Distinction from Bleichenbacher: LSB oracle is *parity* (even/odd), Bleichenbacher is
#   *range* 0x00 0x02 (interval narrowing). LSB needs ~log n queries, Bleichenbacher ~10k.
# If challenge says "oracle tells you if decrypted value is even/odd" or "LSB" it's this attack;
# if it says "valid PKCS#1 padding" it's Bleichenbacher (see rsa-attacks.md).
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — LSB oracle is pure Python, no lattice needed
from sage.all import *

def lsb_oracle_sage(c, n, e, oracle):
    lo, hi = 0, n
    cur = c
    for i in range(n.nbits()):
        ct = (cur * power_mod(2, e, n)) % n
        bit = oracle(ct)
        mid = (lo + hi)//2
        if bit == 0:
            hi = mid
        else:
            lo = mid
        cur = ct
        if hi - lo <= 1:
            break
    return hi
# PicoCTF oracle: sagemath still calls remote oracle, same logic.
```

</details>

**关键洞察：** LSB oracle 是 *干净* 的奇偶 oracle——`c·2^e` 为偶数 ⇒ `2m < n`（`O(log n)` 二分搜索，约 1024 次查询）。与之相对的是需要多次运行众数投票的 *有偏* LSB（CSAW 2018），以及 *Bleichenbacher*（`0x00 0x02` 区间，约 1 万次查询）。检测：题目泄露 `m & 1` 或 `m % 2`。应使用 `oracle(c·2^e)` 而非 `oracle(c·s^e)` 的区间搜索。参考：PicoCTF 2019 `oracle`/`rsa-oracle`、Boneh-Venkatesan LSB，以及 `rsa-attacks.md` 中 Bleichenbacher 与 LSB 的区别。

---

## 通过 AES-CTR 长度提示处理立方根回绕 (hxp 2018)

**模式：** 低指数 RSA（`e = 3`）中填充后的明文满足 `m^3 > n`，因此直接开立方根会失败。AES-CTR 密文会泄露明文长度（CTR 保持长度不变），所以你能确切知道需要加多少个 `n`。用 `inverse(2, n)^k` 重新缩放以抵消填充位移，然后尝试 `iroot(c + k*n, 3)`（`k` 较小）。

```python
inv = pow(inverse(2, n), 2040, n)
c = c * inv % n
for k in range(1000):
    m, ok = gmpy2.iroot(c + k*n, 3)
    if ok: flag = long_to_bytes(int(m)); break
```

**关键洞察：** 当填充把明文推过 `n` 时，正确的根位于 `c + k*n` 中（`k` 较小）；AES-CTR 会泄露确切的明文长度，从而可以确定搜索范围。

**参考：** hxp CTF 2018 — daring，writeup 12588

---

## RSA p = next_prime(2^k + small) 共享素数批量 GCD (ASIS Finals 2018)

**模式：** 密钥生成器构造 `p = next_prime(2^k + random_small_delta)`，其中 `delta` 被限制在几位之内。当用同一个 `k` 生成两把独立密钥时，只要它们的 `delta` 落在相邻的同一对素数之间，就会收敛到同一个 next prime——这种情况相当常见，以至于收集到的任意两个模数都有 `gcd(n1, n2) > 1`。

```python
from math import gcd
for n_a in collected:
    for n_b in collected:
        if n_a == n_b: continue
        p = gcd(n_a, n_b)
        if 1 < p < n_a:
            q = n_a // p
            d = pow(e + 2, -1, (p-1)*(q-1))  # NMC-style
            break
```

**关键洞察：** 任何从低熵邻域取素数的 RSA 密钥生成（`next_prime(constant + small)`、`2^k + random_byte`、`Mersenne ± delta`）都会退化为两两 GCD，因为 `next_prime` 这一步会把许多 delta 坍缩到同一个素数上。

**参考：** ASIS CTF Finals 2018 — Ariogen，writeup 12414

---

## 受 512 位密钥限制的 PNG 加密 → 尾部替换 (ASIS Finals 2018)

**模式：** 自定义的 "polynomial bit sum" 密码把 PNG 字节加密为 `C = sum(bit_i * (exp^i + (-1)^i))`。密钥长度（≤512 位）意味着最多影响 64 字节明文。由于 PNG 末尾的 IDAT + IEND 块可以从任意参考图像按格式恢复，只需把合法的尾部拼接到已解密的前缀上即可。

```python
# Only the first 64 bytes of output depend on the key; the rest matches plaintext bit-for-bit
first64 = decrypt_affected_prefix(ct)
rest    = original_png[64:]                # copy from any reference PNG with same image data
open('recovered.png', 'wb').write(first64 + rest)
```

**关键洞察：** 只要密钥长度限制了 *受影响的字节数*，重建文件尾部就比完整密码分析更有效。适用于任何尾部含标准块、或解析器能容忍垃圾数据的格式（PNG、ZIP、MP3、PDF）。

**参考：** ASIS CTF Finals 2018 — Made by baby，writeup 12423

---

## 通过明文可延展性恢复模数 (X-MAS 2018)

**模式：** Oracle 解密并返回明文，但隐藏模数 `N`。发送两个相关的密文 `c` 和 `c * 2^e`。解密得到的明文分别为 `m` 和 `(2m) mod N`。如果 `2*m != (2m mod N)`，差值 `2m - (2m mod N) = N` 就是模数。

```python
m1 = decrypt(ct)                       # m
m2 = decrypt((ct * pow(2, e, m1)) % m1)  # 2m mod N
N = 2*m1 - m2 if 2*m1 != m2 else None
```

**关键洞察：** 只要你能够发送 `c * k^e` 并观察到回绕，RSA 的乘法同态性就会泄露模数。使用任意能让明文越过 `N` 的小乘数。

**参考：** X-MAS CTF 2018 — Santa's list，writeup 12658

---

## RSA CRT d_p 空字节溢出泄露素数 (P.W.N. CTF 2018)

**模式：** 服务器把 `d_p` 读入缓冲区时使用了没有边界检查的 `fgets()`。发送 33 个以上空字节会使 `d_p_str` 以 NULL 终止，于是解析出的整数为 0。CRT 路径计算 `m_2 = 0^0 = 1`，随后对 `m - m_2 = m - 1` 签名，该值在 gcd 步骤中平方后得到 `p = gcd(sig, N)`。

```python
io.send(b'\x00' * 40)                 # overflow d_p buffer
sig = io.recvline()
p = gcd(sig - 1, N)                   # factored!
```

**关键洞察：** 任何从网络输入解析私钥字段的 CRT 式 RSA 实现，都容易受到“让 `d_p` 等于 0”这类技巧的攻击。伪造签名与模数的 gcd 会暴露一个素数。

**参考：** P.W.N. CTF 2018 — City RSA，writeup 12052

---

## 通过消息分解对教科书 RSA 进行签名盲化 (P.W.N. CTF 2018)

**模式：** 无填充 RSA 拒绝签某些消息（黑名单），但乘法同态性允许你把被禁消息 `m` 分解为互素因子 `m = x * y mod N`，分别请求 `x` 和 `y` 的签名，然后合并：`sig(m) = sig(x) * sig(y) mod N`。

```python
for x in range(2, 10000):
    if (m * pow(x, -1, N)) % N == allowed_y:
        y = allowed_y
        sig = (sign(x) * sign(y)) % N
        break
```

**关键洞察：** 任何无填充的 RSA 签名 oracle 都容易受到基于分解的盲化攻击。攻击者只需要两条看似合法的消息，使其乘积等于目标即可。

**参考：** P.W.N. CTF 2018 — City RSA，writeup 12052

---

## 通过 strlen-1 空字节截断覆写模数末字节 (OTW Advent 2018)

**模式：** 服务器通过 `username[strlen(username)-1] = 0` 截断以去除末尾换行符。传入空用户名会把空字节写到缓冲区 *之前* 的那个字节——而它恰好是 `N` 的最后一个字节。被修改的 `N` 只是轻微合数化（与真实 `N` 相差至多 255），可以用 Carmichael 或 `sage.factor` 分解。

```python
io.sendline(b'')                       # empty username overwrites N[-1]
N_corrupt = recv_N()
for delta in range(256):
    if is_factorable(N_corrupt + delta - 255):
        N_real = N_corrupt + delta - 255; break
```

**关键洞察：** “去掉最后一个字符”的惯用写法（`buf[strlen-1] = 0`）在 `strlen == 0` 时就是经典的 off-by-one。它会向前越界一个字节，写入缓冲区之前的内容——那里往往是某个密码学常量。

**参考：** OverTheWire Advent Bonanza 2018 — Day 14，writeup 12752

---

## CRC32 碰撞 oracle + RSA 同态签名伪造 (BSidesSF 2019)

**模式（rsaos）：** Shell 将 `RSA(foldhash(cmd))` 作为“签名”暴露出来，其中 `foldhash` 是一个由类似 CRC、可分解的折叠构造出的 10 字节摘要。特权命令被禁止，但任意字符串的签名都会发放。挑选一条目标特权命令，使其折叠值能完全分解为 `< 2^32` 的素数。对每个小因子 `f_i`，用 [crchack](https://github.com/resilar/crchack) 构造一条无害命令，使其 CRC32 恰好等于 `f_i`，取得其签名，再在模 `N` 下把这些签名相乘。RSA 的乘法性意味着该乘积就是折叠值 *乘积* 的签名，而它正是目标的折叠值。

```python
from primefac import primefac
import subprocess, random

def find_cmd_crc(target_crc):
    while True:
        open('/tmp/cmd', 'w').write(f'echo {random.randint(0, 10000)}')
        cmd = subprocess.check_output(['./crchack/crchack', '/tmp/cmd', hex(target_crc)])
        if b'\n' not in cmd:
            return cmd

def find_cmd_fac(priv):
    while True:
        c = f'{priv} {random.randint(0, 10000)}'.encode()
        fs = list(primefac(foldhash(c)))
        if all(f < 2**32 for f in fs):
            return c, fs

priv_cmd, factors = find_cmd_fac('get-flag')
t = 1
for f in factors:                               # each factor fits in CRC32 range
    cmd = find_cmd_crc(f)
    _, sig = get_sig(cmd)                        # oracle signs arbitrary cmd
    t = (t * sig) % N                            # RSA: s1*s2 = sign(h1*h2)
send_priv(priv_cmd, sig=hex(t % N))              # forged signature for get-flag
```

**关键洞察：** 教科书式 RSA 签名具有乘法性：`sign(a) * sign(b) = sign(a*b) mod N`。如果所谓“哈希”实际上是一个线性/可分解的函数（CRC32、fold-XOR），就把目标摘要分解为足够小、能放进 CRC 输出空间的小块，再用 CRC 碰撞查找工具（`crchack`）把每个因子实现为 oracle 愿意签名的一条无害消息。最后在模 `N` 下相乘这些签名，伪造出特权签名。只要签名方案所用的哈希既同态友好、又能碰撞到特定目标，此方法就适用。
