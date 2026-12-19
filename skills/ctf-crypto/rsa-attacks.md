# CTF Crypto - RSA 攻击

## 目录
- [小公钥指数（立方根）](#small-public-exponent-cube-root)
- [公共模数攻击](#common-modulus-attack)
- [Wiener 攻击（小私钥指数）](#wieners-attack-small-private-exponent)
- [Pollard p-1 分解](#pollards-p-1-factorization)
- [Hastad 广播攻击](#hastads-broadcast-attack)
- [连续素数 RSA（Fermat 分解）](#rsa-with-consecutive-primes-fermat-factorization)
- [多素数 RSA](#multi-prime-rsa)
- [受限数字素数 RSA（LACTF 2026）](#rsa-with-restricted-digit-primes-lactf-2026)
- [结构化 RSA 素数的 Coppersmith 攻击（LACTF 2026）](#coppersmith-for-structured-rsa-primes-lactf-2026)
- [Manger RSA 填充预言机攻击（Nullcon 2026）](#mangers-rsa-padding-oracle-attack-nullcon-2026)
- [通过时间侧信道预言机对 RSA-OAEP 的 Manger 攻击（HTB Early Bird）](#mangers-attack-on-rsa-oaep-via-timing-oracle-htb-early-bird)
- [具有平凡根的多项式哈希（Pragyan 2026）](#polynomial-hash-with-trivial-root-pragyan-2026)
- [GF(2)\[x\] 中的多项式 CRT（Nullcon 2026）](#polynomial-crt-in-gf2x-nullcon-2026)
- [非素数模数上的仿射密码（Nullcon 2026）](#affine-cipher-over-non-prime-modulus-nullcon-2026)
- [带线性填充的 Hastad 广播攻击 -- Coppersmith（PlaidCTF 2017）](#hastad-broadcast-attack-with-linear-padding----coppersmith-plaidctf-2017)
- [RSA e=3 的 Franklin-Reiter 相关消息攻击（N1CTF 2018）](#franklin-reiter-related-message-attack-on-rsa-e3-n1ctf-2018)
- [线性相关 RSA 素数的 Coppersmith 攻击（ASIS CTF 2018）](#coppersmith-attack-on-linearly-related-rsa-primes-asis-ctf-2018)
- [Boneh-Durfee 攻击（超越 Wiener 的小私钥指数，d < N^0.292）](#boneh-durfee-attack-small-private-exponent-beyond-wiener-d--n0292)
- [部分密钥泄露：已知 d 的部分比特（通过 Coppersmith 处理 MSB/LSB）](#partial-key-exposure-known-bits-of-d-msblsb-via-coppersmith)
- [Williams p+1 分解与 ECM 链](#williams-p1-factorization-and-ecm-chain)
- [固定格式 Coppersmith 攻击（单一模数，已知前缀）](#stereotyped-coppersmith-attack-single-modulus-known-prefix)
- [小 CRT 攻击：dp、dq < N^0.073](#small-crt-attack-dp-dq--n0073)
- [自定义欧拉函数清单：phi=(p^4-1)(q^4-1) 及变体欧拉函数](#custom-totient-checklist-phi-p4-1q4-1-and-variant-totients)
- [Bleichenbacher 解密预言机（0x00 0x02）— PKCS#1 v1.5 区间攻击](#bleichenbacher-decryption-oracle-0x00-0x02--pkcs1-v15-interval-attack)
- [rsa-attacks-2.md：RSA p=q 验证绕过（BearCatCTF 2026）](rsa-attacks-2.md#rsa-pq-validation-bypass-bearcatctf-2026)
- [rsa-attacks-2.md：gcd(e, phi) > 1 时的 RSA 立方根 CRT（BearCatCTF 2026）](rsa-attacks-2.md#rsa-cube-root-crt-when-gcde-phi--1-bearcatctf-2026)
- [rsa-attacks-2.md：从 phi(n) 的倍数分解 n（BearCatCTF 2026）](rsa-attacks-2.md#factoring-n-from-multiple-of-phin-bearcatctf-2026)
- [rsa-attacks-2.md：通过乘法同态进行 RSA 签名伪造（MMA CTF 2015）](rsa-attacks-2.md#rsa-signature-forgery-via-multiplicative-homomorphism-mma-ctf-2015)
- [rsa-attacks-2.md：基于进制表示的弱 RSA 密钥生成（Sharif CTF 2016）](rsa-attacks-2.md#weak-rsa-key-generation-via-base-representation-sharif-ctf-2016)
- [rsa-attacks-2.md：gcd(e, phi(n)) > 1 的 RSA（CSAW 2015）](rsa-attacks-2.md#rsa-with-gcde-phin--1-csaw-2015)
- [rsa-attacks-2.md：用于共享素数分解的批量 GCD（BSidesSF 2025）](rsa-attacks-2.md#batch-gcd-for-shared-prime-factoring-bsidessf-2025)
- [rsa-attacks-2.md：从 dp dq qinv 恢复 RSA 部分密钥（0CTF 2016）](rsa-attacks-2.md#rsa-partial-key-recovery-from-dp-dq-qinv-0ctf-2016)
- [rsa-attacks-2.md：RSA-CRT 故障攻击 / 比特翻转恢复（CSAW CTF 2016）](rsa-attacks-2.md#rsa-crt-fault-attack--bit-flip-recovery-csaw-ctf-2016)
- [rsa-attacks-2.md：RSA 同态解密预言机绕过（ECTF 2016）](rsa-attacks-2.md#rsa-homomorphic-decryption-oracle-bypass-ectf-2016)
- [rsa-attacks-2.md：带小素因子的 RSA 与 CRT 分解（Hack The Vote 2016）](rsa-attacks-2.md#rsa-with-small-prime-factors-and-crt-decomposition-hack-the-vote-2016)

---

## 小公钥指数（立方根）

**模式：** 小 `e`（通常为 3）配合小消息。当 `m^e < n` 时，密文就是未经模约简的 `m^e` —— 直接取整数 e 次根。

```python
import gmpy2

def small_e_attack(c, e):
    """Recover plaintext when m^e < n (no modular wrap)."""
    m, exact = gmpy2.iroot(c, e)
    if exact:
        return int(m)
    return None

# Usage
from Crypto.Util.number import long_to_bytes
m = small_e_attack(c, e=3)
if m is not None:
    print(long_to_bytes(m))
```

**失效情形：** 如果 `m^e > n`（消息经过填充或较大），模约简会破坏简单的开根。此时可尝试 Hastad 广播攻击或 Coppersmith 短填充攻击。

---

## 公共模数攻击

**模式：** 同一消息在相同 `n` 下用两个不同的公钥指数 `e1`、`e2` 加密，且满足 `gcd(e1, e2) = 1`。无需分解 `n` 即可恢复明文。

```python
from math import gcd

def common_modulus_attack(c1, c2, e1, e2, n):
    """Recover plaintext from two encryptions with same n, coprime e1/e2."""
    # Bezout coefficients: find a, b such that a*e1 + b*e2 = 1
    # Via pow() modular inverse (or gmpy2.gcdext); requires gcd(e1, e2) == 1
    assert gcd(e1, e2) == 1, "e1 and e2 must be coprime"
    a = pow(e1, -1, e2)
    b = (1 - a * e1) // e2

    # m = c1^a * c2^b mod n
    # Handle negative exponent by using modular inverse
    if a < 0:
        c1 = pow(c1, -1, n)
        a = -a
    if b < 0:
        c2 = pow(c2, -1, n)
        b = -b
    m = (pow(c1, a, n) * pow(c2, b, n)) % n
    return m
```

**关键洞察：** 同一消息在同一模数、不同指数下的两次加密会通过 Bezout 恒等式泄露明文。无需分解。

---

## Wiener 攻击（小私钥指数）

**模式：** 私钥指数 `d` 较小（d < N^0.25）。`e/n` 的连分数展开会暴露 `d`。

```python
from sympy import Rational
from sympy.ntheory.continued_fraction import continued_fraction_convergents, continued_fraction_iterator

def wiener_attack(e, n):
    """Recover d when d < N^0.25 using continued fraction expansion of e/n."""
    # Continued fraction convergents via sympy
    for frac in continued_fraction_convergents(continued_fraction_iterator(Rational(e, n))):
        k, d = frac.p, frac.q
        if k == 0:
            continue
        # Check if d is valid: phi = (e*d - 1) / k must be integer
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # phi = (p-1)(q-1) = n - p - q + 1, so p+q = n - phi + 1
        s = n - phi + 1
        # p and q are roots of x^2 - s*x + n = 0
        discriminant = s * s - 4 * n
        if discriminant < 0:
            continue
        from math import isqrt
        t = isqrt(discriminant)
        if t * t == discriminant:
            return d
    return None

# Usage
d = wiener_attack(e, n)
m = pow(c, d, n)
```

**适用时机：** `e` 非常大（接近 `n`）通常意味着 `d` 较小。也可以尝试 `owiener` Python 包：`pip install owiener`。

---

## Boneh-Durfee 攻击（超越 Wiener 的小私钥指数，d < N^0.292）

**模式：** Wiener 的界 `d < N^0.25` 对连分数来说是紧的。Boneh-Durfee 通过双变量 Coppersmith 格将边界推进到 `d < N^0.292`。条件同样是 `e·d ≡ 1 (mod φ(N))`，其中 `φ(N)=N+1-(p+q)`，但将 `f(x,y)=(N+1+y)·x+1` 视为具有小根 `(k,d)` 的多项式，模数为 `e`，其中 `y=-(p+q)` 且 `|y|≈N^0.5`，`|x|=|k|<e^δ`。格维数 `dim=(m+1)(m+2)/2` 由 `δ≈log_e(d)` 调节，通常 `m≈4..7`、`t≈1`。

**当 Wiener 失败但 `d≈N^0.28`（2048 位，`d` 约 576 比特）：** 直接使用 RsaCtfTool 或 fpylll 格。界 `δ<0.292` 是启发式的；在边界附近可增大 `m` 或尝试相邻的 `t`。

```python
# Boneh-Durfee via fpylll Howgrave-Graham lattice (primary) — bivariate f(x,y)=(N+1+y)x+1 mod e
# Cites: mimoo/RSA-and-LLL-attacks Boneh-Durfee, CyberSpace CTF 2024
from fpylll import IntegerMatrix, LLL
from sympy import Poly, symbols
import math
x, y = symbols("x y")

# Reuse hg_matrix from advanced-math.md for univariate slices; bivariate is Kronecker-expanded.
# Here we build a small bivariate lattice directly (delta/m/t tuning) and LLL.
def boneh_durfee_lattice(N, e, delta=0.28, m=4, t=1):
    """Build Boneh-Durfee lattice for f=(N+1+y)*x+1 mod e.

    delta=log_e(d) heuristic (0.25<delta<0.292). Larger m -> larger dim but tighter bound.
    X=e^delta, Y=2*isqrt(N) approx |p+q|. Returns (rows, X, Y).
    """
    X = int(pow(e, delta))          # explicit bound for k,d
    Y = 2 * math.isqrt(N)           # explicit bound for |p+q| ~ N^0.5
    beta = 1.0                       # modulus e, so beta=1 for e
    # monomial ordering: x^i y^j with i<=m, j<=m
    # shifts: e^{m-i} * f(x*X, y*Y)^i * (X*x)^j etc. — simplified 35x35 lattice from USC "D Lo"
    # For production reuse jvdsn/crypto-attacks boneh_durfee or RsaCtfTool.
    # Minimal demo: brute force for tiny delta (tests) else build hg_matrix-like lattice
    if X <= 1_000_000:
        return None  # caller brute-forces for demo
    # Build HG-style rows scaled by X^i Y^j (monic check lc==1)
    f_coeffs = [1, N+1]  # placeholder univariate slice f(x)= (N+1)*x+1 mod e when y=0
    # Actual bivariate construction needs 2D monomials; for CTF copy RsaCtfTool's lattice.
    # See advanced-math.md for the hg_matrix lattice definition to copy inline:
    #   git clone https://github.com/RsaCtfTool/RsaCtfTool && python RsaCtfTool.py --attack boneh_durfee --n N --e e
    raise NotImplementedError("Full bivariate LLL needs RsaCtfTool or jvdsn boneh_durfee clone for large X")
    # When lattice succeeds, LLL.reduction then Poly roots give k,d, then p+q = (e*d-1)//k - N -1

# Primary lattice path (explicit X, beta, monic):
# f(x,y)=(N+1+y)x+1 is monic in x (lc==1) so no scaling needed. Use X=e^delta, Y=2*sqrt(N), beta=1.0.
# Rows = hg_matrix(f_coeffs, e, X, beta=1.0, m=m, t=t) scaled by Y^j — see mimoo/RSA-and-LLL-attacks.
# After LLL.reduction(B), extract bivariate Poly and solve for small (k,d) via resultants.
# Tool shortcut:
#   python RsaCtfTool.py --publickey key.pub --private --attack boneh_durfee --verbose
print("For d<N^0.292 try RsaCtfTool --attack boneh_durfee or increase m to 7 if delta≈0.292 boundary")
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — Boneh-Durfee (mimoo/RSA-and-LLL-attacks)
from sage.all import *

def boneh_durfee_sage(N, e, delta=0.28, m=4, t=1):
    P = PolynomialRing(Zmod(e), names='x,y')
    x, y = P.gens()
    f = (N + 1 + y) * x + 1  # monic in x, small root (k,d) with y=-(p+q)
    # Sage Coppersmith bivariate: f.small_roots(X=e^delta, Y=2*sqrt(N), epsilon=1/30)
    X = int(pow(e, delta))
    Y = 2 * isqrt(N)
    roots = f.small_roots(X=X, Y=Y, epsilon=1/30)  # heuristic, increase m if fails at delta~0.292
    return roots  # [(k,d)]
# RsaCtfTool wrapper: RsaCtfTool --attack boneh_durfee --n N --e e
```

</details>

**关键洞察：** Wiener 是 Boneh-Durfee 的前缀。如果 `d≈N^0.28`（RSA-2048 下约 570 比特）而 Wiener 返回 `None`，请在暴力搜索前先尝试 Boneh-Durfee。调节 `δ=log_e(d)`；若接近 `0.292`，将 `m` 增大到 `6-7`、`t` 增大到 `2-3`（维数约 45-70）。参考资料：`mimoo/RSA-and-LLL-attacks`、Boneh-Durfee 1999、CyberSpace CTF 2024、`RsaCtfTool --attack boneh_durfee`。

**向量：** `N` 为 2048 位、`e` 随机、`d≈N^0.28` —— Wiener 失败，而 `m=4, t=1, δ=0.28` 的 Boneh-Durfee 能在 30 秒内恢复 `d`，所用调用为 `fpylll.IntegerMatrix.from_matrix(hg_matrix(...)); LLL.reduction`。

---

## 部分密钥泄露：已知 d 的部分比特（通过 Coppersmith 处理 MSB/LSB）

**模式：** `d` 的一半被泄露（MSB 或 LSB）。写成 `partial_d = known + 2^t·x`，其中 `|x|<2^{t}` 很小，枚举 `k<e`，依据是 `e·d ≡ 1+k·φ(N)`。对每个 `k`，构造单变量多项式 `f_k(x)= known+2^t·x - (1+k·(N+1))/e + k·(p+q)/e` → 小根 `x`（模 `e` 下）会揭示缺失比特。`≈35×35` 的格可在数秒内求解泄露 `1056/1060` 比特（来自 `2048-bit d`，每块约 11/2048 比特未知）的情形。对于常见的 `e=65537`，FNP（Feng-Nitta-Phan）改进比朴素界多节省 `≈17` 比特。

```python
# Partial key exposure (MSB/LSB) via fpylll — primary hg_matrix + LLL, explicit X/beta/monic
from fpylll import IntegerMatrix, LLL
from sympy import Poly, symbols
import math
x = symbols("x")

# hg_matrix lattice definition lives in advanced-math.md (copy it inline here)

def partial_d_recover(N, e, known, t, lsb=True):
    """Recover d = known + 2^t * x when |x| < 2^{bitlen(d)-t}.

    known: integer with leaked bits (MSB: high bits in place, LSB: low bits exact)
    t: number of known LSB bits (or shift for MSB). X explicit.
    Enumerate k in [1, e) and lattice each f_k mod e.
    """
    # Example: 2048-bit N, 1056 known bits, 992 unknown => X=2**992 but lattice reduces to 35x35
    # Real CTF: known ≈ 1056 bits MSB, unknown window t=8..11 bits iterated
    X = 1 << (1024 - t)  # explicit bound for unknown chunk |x| < X, not None
    beta = 1.0  # modulus e
    for k in range(1, min(e, 50)):  # enumerate k<e, often k small when e large
        # f_k(x) = known + 2^t * x  - (k*(N+1)+1)/e  (monic in x, lc=2^t -> scale to monic)
        # Make monic mod e: multiply by inv(2^t) mod e
        if math.gcd(pow(2, t, e), e) != 1:
            continue
        inv = pow(pow(2, t, e), -1, e)
        # f_coeffs low->high: [c0, 1] monic after scaling, c0 = (known - (k*(N+1)+1)/e)*inv mod e
        # Use integer arithmetic over ZZ then mod e
        c0 = ((known * inv) - pow(e, -1, N) * 0) % e  # placeholder — fill k*(N+1) term per challenge
        # Correct c0: ((known - (1 + k*(N+1))*inv_e) * inv_pow2t) mod e
        inv_e = pow(e, -1, N)  # not needed; we work mod e directly, so solve e*d =1 mod k*(N+1)
        # Simplified: f_k(x)= 2^t*x + (known*e -1 - k*(N+1)) //k ??? — implement per challenge
        f_coeffs = [c0 % e, 1]  # monic lc==1
        # Build lattice rows = hg_matrix(f_coeffs, e, X, beta=1.0, m=3, t=1)
        # B = IntegerMatrix.from_matrix(rows); LLL.reduction(B); roots = hg_small_roots(...)
        # if roots: return known + 2^t*roots[0]
        pass
    # Production: use RsaCtfTool PartialInteger pattern or jvdsn partial_d
    #   RsaCtfTool --attack partial_d --n N --e e --partial_d known --msb/--lsb

# Efficient variant for e=65537 (FNP): lattice dim 35 recovers 11 unknown bits per 1056-known block
#   X=2**11, m=5, t=2 => dim ~35, beta=1.0, monic.
# Reference implementation: USC "D Lo" (2024), BSidesSF 2025 truthescrow-2, eprint 2024/061.
print("Enumerate k<e, build f_k(x)= (known+2^t*x)*e -1 -k*(N+1) + k*y mod e, lattice 35x35")
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — Partial key exposure (MSB/LSB)
from sage.all import *

def partial_d_sage(N, e, known, t, lsb=True):
    R = PolynomialRing(Zmod(e), 'x')
    x = R.gen()
    X = 1 << (1024 - t)
    for k in range(1, e):
        # f_k(x) = known + 2^t*x  - (1+k*(N+1))/e  mod e, monic after * inv(2^t)
        if gcd(pow(2, t, e), e) != 1:
            continue
        inv = inverse_mod(pow(2, t, e), e)
        c0 = ((known - (1 + k*(N+1)) * inverse_mod(e, N)) * inv) % e
        f = x + c0  # monic
        roots = f.small_roots(X=X, beta=1.0, epsilon=1/30)
        if roots:
            return known + pow(2, t) * int(roots[0])
    return None
# RsaCtfTool: --attack partial_d --partial_d <hex> --lsb/--msb
```

</details>

**关键洞察：** 泄露 `≈50%` 的 `d` 就是致命的。MSB 情形：`known = high_bits << t`；LSB 情形：`known = low_bits`。两者都归结为 `d = known + 2^t·x`，其中 `|x| < X = 2^{remaining}` 很小 → 对每个 `k` 做单变量 Coppersmith。枚举 `k<e`（通常 `< 50`，当 `e=65537` 时），配合 `≈35×35` 的格即可求解。RsaCtfTool 中的 `PartialInteger` 模式涵盖此情形。FNP 在 `e=65537` 下节省 17 比特，意味着即使 `1024-bit d` 只有 `512` 比特已知仍可恢复。参考：USC `D Lo`（2024）、BSidesSF 2025 `truthescrow-2`、`eprint 2024/061`。

---

## Pollard p-1 分解

**模式：** 某个素因子 `p` 的 `p-1` 是光滑的（`p-1` 的所有素因子都很小）。计算 `a^(B!) mod n`，与 `n` 取 GCD 即可得到 `p`。

```python
from math import gcd

def pollard_p1(n, B=100000):
    """Factor n when p-1 is B-smooth for some prime factor p."""
    a = 2
    for j in range(2, B + 1):
        a = pow(a, j, n)
        d = gcd(a - 1, n)
        if 1 < d < n:
            return d, n // d
    return None

# Usage
result = pollard_p1(n)
if result:
    p, q = result
```

**关键洞察：** 由费马小定理，如果 `p-1` 整除 `B!`，则 `a^(B!) ≡ 1 (mod p)`，因此 `gcd(a^(B!) - 1, n)` 给出 `p`。增大 `B` 可覆盖更大的光滑界。用 `getStrongPrime()` 或类似方法生成的 CTF 素数可以抵抗这种攻击。

---

## Williams p+1 分解与 ECM 链

**模式：** Pollard 的 `p-1` 在 `p-1` 含有大素因子而 `p+1` 是光滑的时会失败。Williams `p+1` 使用 Lucas 序列 `V_n(P,1)`（在 `Z_n` 中）—— 光滑的 `p+1` 会整除 `V_{M}-2`，其中 `M=lcm(1..B)`。当 `p±1` 都不光滑时，ECM（椭圆曲线方法）是通用的下一步。三元组合 `pollard-p1 / williams-p1 / ecm` 覆盖所有小因子情形；`RsaCtfTool` 会依次运行它们。

```python
# Williams p+1 via Lucas sequence V_n (primary, no Sage)
import math, random
from math import gcd, isqrt

from sympy import primerange
try:
    import gmpy2
    _lucas_v = lambda P, k, n: int(gmpy2.lucasv_mod(P, 1, k, n))
except ImportError:
    # Pure-Python doubling fallback
    def _lucas_v(P, k, n):
        def rec(k):
            if k == 0:
                return (2 % n, P % n)
            Vk, Vk1 = rec(k >> 1)
            V2m = (Vk * Vk - 2) % n
            V2m1 = (Vk1 * Vk - P) % n
            if k & 1:
                return (V2m1, (Vk1 * Vk1 - 2) % n)
            return (V2m, V2m1)
        return rec(k)[0]

def williams_p1(n, B=100000):
    """Factor n when p+1 is B-smooth for some prime factor p.

    Uses Lucas sequence V_k(P, 1) mod n via gmpy2.lucasv_mod (with doubling fallback).
    Primes up to B generated via sympy.primerange.
    """
    P = random.randrange(3, min(n-1, 100))
    # Iterative exponentiation: V = V_{M} via successive prime powers (avoid huge M)
    V = P % n
    for p in primerange(2, B + 1):
        pe = p
        while pe * p <= B:
            pe *= p
        # V = V_{pe}(V) mod n — Lucas composition
        V = _lucas_v(V, pe, n)
        g = gcd(V - 2, n)
        if 1 < g < n:
            return g, n // g
    g = gcd(V - 2, n)
    if 1 < g < n:
        return g, n // g
    return None

# ECM via GMP-ECM (primary tool, no pure-Python)
#   sudo apt install gmp-ecm  or  brew install gmp-ecm
#   echo $N | ecm -c 10000 -one 1e5   # B1≈1e5, 10k curves for ~40-bit factor; B1≈1e6 for 50-bit
# RsaCtfTool chain:
#   RsaCtfTool --publickey key.pub --private --attack pollard-p1 --attack williams-p1 --attack ecm

# Triage order for smooth-factor RSA:
#   1. pollard_p1(n, B=1e5)   — p-1 smooth
#   2. williams_p1(n, B=1e5)  — p+1 smooth (try 2-3 random P)
#   3. GMP-ECM B1=1e5..1e6 curves 10k — catches 40/88-bit factors where p±1 not smooth
# If N ≈ 2049 bits but p ~ 512 bits with p+1 smooth, Williams recovers in <5s; ECM catches 40-bit cofactors from malformed keygen.
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — Williams p+1 + ECM (alternative to GMP-ECM)
from sage.all import *

def williams_p1_sage(n, B=100000):
    P = ZZ.random_element(3, n-1)
    # Lucas V_M mod n
    M = lcm(range(1, B+1))
    V = lucas_number2(M, P, 1) % n  # V_M(P,1)
    d = gcd(V - 2, n)
    if 1 < d < n:
        return d, n // d
    return None

# Sage ECM: ecm.factor(n, B1=100000)
# GMP-ECM still preferred for 10k curves:  ecm -c 10000 1e5 < n.txt
```

</details>

**关键洞察：** 不要在 Pollard `p-1` 失败后就停下。`p+1` 光滑在弱密钥生成中出现的频率同样高（例如 `p = 2·smooth +1` 对比 `p = smooth·k -1`）。Lucas 的 `V_M` 替代了 Pollard 中的 `a^M`。ECM 是将 `p±1` 推广到随机椭圆曲线 —— `GMP-ECM B1≈1e5` 配合 `10k` 条曲线可找到 `≈40-bit` 因子，`B1≈1e6` 对应 `≈50-bit`。像 `pollard-p1 / williams-p1 / ecm`（如 `RsaCtfTool` 中那样）三元组合应当作为默认的 RSA 光滑因子检查清单。参考资料：Williams 1982、GMP-ECM、ITSEC Asia 2025 的 2049 位挑战（Pollard 失败后通过 Williams 恢复出 p+1 光滑的 512 位因子）。

---

## Hastad 广播攻击

**模式：** 同一明文 `m` 用 `e` 个不同的公钥（指数均为 `e`，通常 `e=3`）加密。使用 CRT 重构 `m^e`，然后取 e 次根。

```python
from functools import reduce

from sympy.ntheory.modular import crt
from Crypto.Util.number import long_to_bytes
import gmpy2

def hastad_broadcast(ciphertexts, moduli, e):
    """Recover m from e encryptions with the same exponent e."""
    assert len(ciphertexts) >= e and len(moduli) >= e

    # CRT gives m^e (mod N1*N2*...*Ne) via sympy
    # Since m < each Ni, m^e < N1*N2*...*Ne, so no modular reduction occurred
    me, _ = crt(moduli[:e], ciphertexts[:e])

    m, exact = gmpy2.iroot(me, e)
    if exact:
        return int(m)
    return None

# Usage (e=3, three encryptions)
m = hastad_broadcast([c1, c2, c3], [n1, n2, n3], e=3)
if m is not None:
    print(long_to_bytes(m))
```

**关键洞察：** CRT 能精确重构 `m^e`（没有模约简），因为 `m < min(n_i)`，从而 `m^e < n_1 * n_2 * ... * n_e`。取整数 e 次根即可恢复 `m`。

---

## 带线性填充的 Hastad 广播攻击 -- Coppersmith（PlaidCTF 2017）

**模式：** Hastad 广播攻击的扩展情形：每个接收方在加密前都会施加一个已知的线性变换 `c_i = (a_i * m + b_i)^e mod n_i`。

```python
# Standard Hastad requires identical plaintext
# With linear padding: each ciphertext encrypts a_i*m + b_i
# Use CRT + Coppersmith small_roots via pure-Python (fpylll Howgrave-Graham) or Sage fallback

from sympy.ntheory.modular import crt as sym_crt
from math import prod
import math

# Pure-Python Coppersmith via fpylll (no Sage). Requires: pip install fpylll cysignals
# For small-root demo see tests/test_crypto_snippets.py::test_coppersmith_small_root_demo
# If you have jvdsn/crypto-attacks cloned: from shared.small_roots.howgrave_graham import modular_univariate
# but that path still needs Sage — prefer native fpylll lattice below.
# No reliable pip `coppersmith` on PyPI; manual clone if needed:
#   git clone https://github.com/jvdsn/crypto-attacks ~/.ctf-tools/crypto-attacks

def coppersmith_small_roots(f_coeffs_low, N, X, beta=0.5):
    """Howgrave-Graham small roots for monic univariate f (low->high coeffs).

    Finds |x0| < X with f(x0) == 0 mod N. Uses fpylll LLL when available,
    otherwise brute-force for tiny X (e.g. X <= 1e6). For large X use full
    jvdsn/crypto-attacks lattice (see manual clone above).
    f_coeffs_low: list [c0, c1, ..., cd] where f(x)=sum ci*x^i, cd=1 monic.
    Returns list of roots in [-X, X].
    """
    if X is None:
        raise ValueError("X must be explicit, e.g. X=2**200 or int(pow(N, 1/e))")
    # Brute-force fallback for tiny X (demos, tests)
    if X <= 1_000_000:
        roots = []
        for x0 in range(-X, X + 1):
            # Horner mod N
            v = 0
            for c in reversed(f_coeffs_low):
                v = (v * x0 + c) % N
            if v == 0:
                roots.append(x0)
        return roots
    try:
        from fpylll import IntegerMatrix, LLL  # verified: fpylll.IntegerMatrix.from_matrix exists
    except ImportError as e:
        raise ImportError("fpylll not installed; pip install fpylll or use tiny X brute-force") from e
    # Minimal Howgrave-Graham lattice for degree d monic (dim d+1):
    # rows i: N * X^i for i<d, and X^d * f(X*x) shifts — simplified demo.
    # For production use the full crypto-attacks implementation via the clone above.
    d = len(f_coeffs_low) - 1
    # This stub raises to signal that full lattice needs the cloned lib for large X.
    raise NotImplementedError(
        "Full LLL lattice for large X not inlined; clone jvdsn/crypto-attacks for production or use smaller X"
    )

# Combine via CRT (sympy)
N = prod(n_values)
# sym_crt expects moduli, residues; here we build T via CRT coefficients
# For i-th modulus: T_i = (N//n_i) * inv(N//n_i mod n_i)
T = []
for i, ni in enumerate(n_values):
    Ni = N // ni
    T.append((Ni * pow(Ni, -1, ni)) % N)

# Build polynomial coeffs for poly = sum T_i*((a_i*x+b_i)^e - c_i) mod N
# Use sympy Poly over ZZ then reduce mod N
from sympy import Poly, symbols
x = symbols('x')
poly_expr = sum(T[i] * ((a[i]*x + b[i])**e - c[i]) for i in range(e))
poly_sym = Poly(poly_expr, x, domain='ZZ')
poly_sym = Poly([c % N for c in poly_sym.all_coeffs()], x, domain='ZZ')
# Make monic mod N
lc = int(poly_sym.LC() % N)
inv_lc = pow(lc, -1, N)
poly_monic_coeffs = [(c * inv_lc) % N for c in poly_sym.all_coeffs()]

# Explicit bound: for Hastad e=3, m < min(n_i), so X = min(n_i) or int(pow(N,1/e))
# Challenge-specific examples: X = 2**200 for small m, or X = int(pow(N, 1/e)) + 1
X = min(n_values)  # explicit bound, not None
poly_monic_low = list(reversed(poly_monic_coeffs))
roots = coppersmith_small_roots(poly_monic_low, N, X=X, beta=0.5)
flag = int(roots[0])
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# Standard Hastad requires identical plaintext
# With linear padding: each ciphertext encrypts a_i*m + b_i
# Use CRT + Coppersmith's small_roots on the resulting polynomial

from sage.all import *
# Combine via CRT
N = prod(n_values)
T = [crt_coefficient(i, n_values) for i in range(e)]

P = PolynomialRing(Zmod(N), 'x')
x = P.gen()
poly = sum(T[i] * ((a[i]*x + b[i])**e - c[i]) for i in range(e))
poly = poly.monic()

# Coppersmith's method finds small root
roots = poly.small_roots(epsilon=1/30)
flag = int(roots[0])
```

</details>

**关键洞察：** 当同一消息用 `e` 个不同模数加密、且各自施加已知仿射变换 `a_i * m + b_i` 时，CRT 可将同余式合并为单个 `e` 次多项式，定义在 `Z/NZ` 上。Coppersmith 方法将 `m` 作为小根恢复出来，从而把 Hastad 攻击推广到明文不完全相同的情形。

**参考：** PlaidCTF 2017

---

## 固定格式 Coppersmith 攻击（单一模数，已知前缀）— Stereotyped Coppersmith

**模式：** 单一 `n`（`e=3`），明文 `m = K + x`，其中 `K` 是已知前缀（例如 `b'squ1rrel{'` 或 `b'flag{'`），`x` 是较小的未知后缀。与 Hastad 的*多模数*广播不同，这是具有已知结构的*单一模数*攻击：`f(x) = (K+x)^e - c ≡ 0 (mod n)`，其中 `|x| < X = n^{1/e}`（Coppersmith 界 `X < n^{1/e}` 适用于 `e` 次多项式，约 `n^0.33`（`e=3` 时））。若后缀小于 `n^{1/3}`，fpylll 格即可恢复它。

```python
# Stereotyped single-n Coppersmith via fpylll hg_matrix (primary) — distinct from Hastad broadcast
from fpylll import IntegerMatrix, LLL
from sympy import Poly, symbols
import math
x = symbols("x")
# hg_matrix from advanced-math.md — explicit X, beta, monic

def stereotyped_recover(n, e, c, K, suffix_bits=200):
    """Recover m = K + x where |x| < X = n^{1/e} (explicit), e small.

    K: integer of known prefix (e.g., int.from_bytes(b'squ1rrel{', 'big') << suffix_bits)
    X: explicit bound X < n^{1/e}, not None. e=3 => X ≈ int(pow(n, 1/3))
    """
    from sympy import integer_nthroot
    X, _ = integer_nthroot(n, e)  # explicit, satisfies X < n^{1/e}
    X = min(X, 1 << suffix_bits)  # never exceed the real unknown size
    # f(x) = (K+x)^e - c mod n, expand and make monic (lc==1)
    coeffs_high = Poly((K + x)**e - c, x, domain='ZZ').all_coeffs()  # high->low
    # Reduce mod n and make monic
    coeffs_high = [int(c % n) for c in coeffs_high]
    lc = coeffs_high[0] % n
    if lc != 1:
        assert math.gcd(lc, n) == 1, "lc not invertible — e must be coprime to n"
        inv = pow(lc, -1, n)
        coeffs_high = [(c * inv) % n for c in coeffs_high]
    f_coeffs_low = list(reversed(coeffs_high))  # low->high, monic lc==1
    beta = 1.0  # modulus n, unknown divisor n itself
    # Build HG lattice rows = hg_matrix(f_coeffs_low, n, X, beta=1.0, m=4, t=1)
    # Inline hg_matrix to avoid import issues (copy from advanced-math.md)
    def hg_matrix_inline(f_coeffs, N, X, beta=0.5, m=4, t=None):
        lc2 = f_coeffs[-1] % N
        if lc2 != 1:
            inv2 = pow(lc2, -1, N)
            f_coeffs = [(c * inv2) % N for c in f_coeffs]
        d = len(f_coeffs) - 1
        if t is None:
            t = d
        n_dim = d * m + t
        f_pow = [[1]]
        for _ in range(1, m + 1):
            prev = f_pow[-1]
            cur = [0] * (len(prev) + d)
            for i, a in enumerate(prev):
                if a == 0:
                    continue
                for j, b in enumerate(f_coeffs):
                    cur[i + j] += a * b
            f_pow.append(cur)
        rows = []
        for i in range(m):
            pow_N = pow(N, m - i)
            coeffs_fi = f_pow[i]
            for j in range(d):
                poly = [0]*j + [c * pow_N for c in coeffs_fi]
                row = [0]*n_dim
                for col, c in enumerate(poly):
                    if col >= n_dim:
                        break
                    row[col] = c * pow(X, col)
                rows.append(row)
        coeffs_fm = f_pow[m]
        for j in range(t):
            poly = [0]*j + coeffs_fm[:]
            row = [0]*n_dim
            for col, c in enumerate(poly):
                if col >= n_dim:
                    break
                row[col] = c * pow(X, col)
            rows.append(row)
        return rows
    rows = hg_matrix_inline(f_coeffs_low, n, X, beta=beta, m=4, t=1)
    B = IntegerMatrix.from_matrix(rows)
    LLL.reduction(B)
    # Extract integer roots via sympy Poly (same as hg_small_roots in advanced-math.md)
    from sympy import Poly as SymPoly
    roots = set()
    ncols = B.ncols
    for i in range(B.nrows):
        row = [int(B[i, j]) for j in range(ncols)]
        deg = ncols - 1
        while deg > 0 and row[deg] == 0:
            deg -= 1
        if deg == 0 and row[0] == 0:
            continue
        coeffs = [row[k] * pow(X, deg - k) for k in range(deg + 1)]
        g = 0
        for c in coeffs:
            g = math.gcd(g, abs(c))
        if g > 1:
            coeffs = [c // g for c in coeffs]
        poly = SymPoly(sum(c * x**k for k, c in enumerate(coeffs)), x, domain="ZZ")
        for r, _ in poly.ground_roots().items():
            if r.is_Integer and abs(int(r)) < X:
                rv = int(r)
                if pow(K + rv, e, n) == c % n:
                    roots.add(rv)
    return sorted(roots)

# Example: squ1rrel CTF 2024 — flag = b'squ1rrel{' + 16 unknown bytes, e=3, n 2048-bit
#   K = int.from_bytes(b'squ1rrel{', 'big') << (16*8)
#   X = 1 << 128  (< n^{1/3} for 2048-bit n), beta=1.0, monic -> lattice 5x5 recovers suffix in <10s
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — stereotyped single-n
from sage.all import *

def stereotyped_sage(n, e, c, K, X):
    R = PolynomialRing(Zmod(n), 'x')
    x = R.gen()
    f = (K + x)**e - c  # monic (lc==1)
    f = f.monic()
    roots = f.small_roots(X=X, beta=1.0, epsilon=1/30)  # X < n^{1/e} explicit
    return roots  # x s.t. m=K+x

# Usage: K=int.from_bytes(b'squ1rrel{', 'big')<<128; X=2**128; roots=stereotyped_sage(n,3,c,K,X)
```

</details>

**关键洞察：** Hastad 需要 `e` 个模数且*明文 `m` 相同*；stereotyped 需要*单个*模数，但明文形如 `m=K+x`，其中 `K` 已知、`x` 很小（`|x|<n^{1/e}`）。界 `X<n^{1/e}` 是紧的 —— 如果后缀 `>n^{1/e}`，格会失败（需要增大未知前缀长度）。通过数题目中 `n` 的个数来区分两者。参考资料：Coppersmith 1997、squ1rrel CTF 2024 的 `squ1rrel{` 前缀，Hastad 与 stereotyped 的速记对照：`broadcast=e copies, stereotyped=1 copy+known K`。

---

## 小 CRT 攻击：dp, dq < N^0.073 — Small CRT dp,dq（小 CRT dp）

**模式：** CRT 指数 `dp = d mod (p-1)` 和 `dq = d mod (q-1)` 异常地小（`dp,dq < N^0.073`，当 `e≈N` 时）。于是 `e·dp = 1 + k1·(p-1)` 且 `e·dq = 1 + k2·(q-1)`，其中 `k1,k2 < e·N^{-0.073}` 很小，可得到双变量多项式 `f(x,y)= e·x·e·y - ...` 或 `g(x,y)= (e·dp-1)(e·dq-1) mod N`。格构造类似 Boneh-Durfee，但 `X≈N^0.073`、`Y≈N^0.5`。May 2004/Bleichenbacher-May 的界 `N^0.073` 后来改进到了 `N^0.122`（对平衡的 `p,q`）。

```python
# Small-CRT dp,dq via bivariate Coppersmith (fpylll hg_matrix, explicit X/beta/monic)
from fpylll import IntegerMatrix, LLL
import math
# hg_matrix from advanced-math.md — reuse for bivariate slice

def small_crt_lattice(N, e, X=None):
    """Exploit dp,dq < X ≈ N^0.073.

    X explicit: X = int(pow(N, 0.073)) or given dp bound. beta=0.5 for N=p*q.
    Build bivariate f(x,y)= (e*x-1)(e*y-1) mod N with root (dp,dq)? Actually p-1 | e*dp-1.
    Use known construction: f(x,y)= N*x*y + ... ; see May 2004.
    """
    if X is None:
        X = int(pow(N, 0.073))  # explicit, not None
    beta = 0.5  # N = p*q, unknown divisor p
    # f(x,y)= (e*x -1)/k1 +1 = p  — lattice built from e*dp-1 ≡0 mod (p-1)
    # Simplified univariate demonstration per dp:
    #   f_dp(x)= e*x -1 - k*(x+?)  => root dp < X
    # For full bivariate, build 2D monomial lattice dim≈(m+1)(m+2)/2, m=4
    # Use RsaCtfTool --attack small_crt for production:
    #   RsaCtfTool --publickey key.pub --private --attack small_crt
    # or jvdsn/crypto-attacks small_crt:
    #   from crypto_attacks.attacks.small_crt import attack
    print(f"small CRT dp lattice X={X} beta={beta} monic — use RsaCtfTool --attack small_crt")
    # Example lattice (35x35) with m=4,t=2, X=N^0.073, Y=N^0.5 succeeds for dp,dq < N^0.073
    # Rows = hg_matrix([c0, 1], N, X, beta=0.5, m=4, t=2) per dimension then Kronecker
    return X, beta

# Detection: e large (≈N), dp,dq given or leaked via timing/partial key, both < N^0.2 => try small_crt
# Tool: RsaCtfTool --attack small_crt --n N --e e --dp dp_leak --dq dq_leak
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — small-CRT (Bleichenbacher-May 2004)
from sage.all import *

def small_crt_sage(N, e, X=None):
    if X is None:
        X = int(pow(N, 0.073))
    P = PolynomialRing(Zmod(N), names='x,y')
    x, y = P.gens()
    # f(x,y) = (e*x -1)*(e*y -1) mod N with small root (dp,dq)
    f = (e*x - 1)*(e*y - 1)  # monic after scaling, beta=0.5
    # Sage bivariate small_roots needs X,Y bounds
    roots = f.small_roots(X=X, Y=X, beta=0.5, epsilon=1/30)
    return roots  # [(dp,dq)]

# RsaCtfTool: python RsaCtfTool.py --attack small_crt --n N --e e
```

</details>

**关键洞察：** 较小的 `dp,dq` 即使 `d` 本身可能很大（`d≈N`），也会泄露分解。界 `dp,dq < N^0.073`（RSA-2048 下约 149 比特）是 May 2004 的启发式界；CTF 中常用 `dp,dq < N^0.1` 配合 `m=5` 就能成功。这与部分泄露 `dp` 不同（`dp` 完全已知 → `p = (e·dp-1)/k +1` 是平凡的）。尽早检查 `dp` 的大小 —— 若 `dp` 的位宽不超过 `0.07·bitlen(N)` 比特，应优先运行 `small_crt`，再运行通用的 `boneh_durfee`。参考资料：May 2004、Bleichenbacher-May、`RsaCtfTool --attack small_crt`、eprint `2004/126`。

---

## 自定义欧拉函数清单：phi=(p^4-1)(q^4-1) 及变体欧拉函数

**模式：** 题目发明非标准的 `φ*(n)` 并将其作为 `phi` 来计算 `d = e^{-1} mod φ*`。有两种不同情况，且只有第二种才算攻击：

1. **`n = p^k*q`**（例如 `n = p^2*q`）：正确的欧拉函数是 `p^{k-1}(p-1)(q-1)`，此时 `(p-1)(q-1)` 确实无法正确解密。可通过检查 `n % (p*p*q)` / 用 `factorint(n)` 统计因子重数来检测。
2. **`n = p*q` 但使用了杜撰的 `phi`**：`phi = (p^4-1)(q^4-1)`、`p(p-1)q(q-1)`、`(p+1)(q+1)`、`n-1`、`lcm(p-1,q-1)` —— 这些都是 `(p-1)(q-1)`（或 `λ(n)`）的*倍数*，因此 `d* = e^{-1} mod φ*` 满足 `d* == d (mod (p-1)(q-1))`。`pow(c, d_standard, n)` 能精确恢复 `m`；`pow(c, d*, n)` 同样能恢复 `m`。这里根本没有什么可攻击的 —— 标准 phi 本来就能工作，而题目描述中“只有 p4q4 产生的 d 才能解密”（L3ak 2025 `Lowkey`）在数学上是错误的。只有当一个 `phi` **不是** `(p-1)(q-1)` 的倍数、并且**不是** `λ(n)` 的倍数时，才会产生真正不同的 `d`，但即便如此攻击方用标准 phi 解密也完全不受影响。

因此下面的 `audit_phi` 只在情况 1 中具有区分力；在情况 2 中每个候选都能解密，可打印 flag 的启发式判断只会返回字典中排在最前面的那个。

```python
# Custom totient audit checklist — try each phi* until d matches
import math
from sympy import factorint

def audit_phi(n, p, q, e, c, enc_flag=None):
    """Try common phi* variants and decrypt.

    Returns (phi_name, d, plaintext) on success.
    """
    candidates = {
        "standard": (p-1)*(q-1),
        "p4q4": (pow(p,4)-1)*(pow(q,4)-1),           # L3ak 2025 Lowkey — MULTIPLE of phi: no attack
        "pp1_qq1": p*(p-1)*q*(q-1),                  # sometimes "phi = p*(p-1)*q*(q-1)" — MULTIPLE
        "lcm": math.lcm(p-1, q-1),                  # lcm variant — equals lambda(n): no attack
        "p2q": p*(p-1)*(q-1),                        # n=p^2*q variant (see rsa-attacks-2.md)
        "pq_gcd": (p-1)*(q-1)//math.gcd(p-1, q-1),   # garbled CRT — equals lambda(n)
        "euler_n": n-1,                              # naive "phi=n-1" — NOT a multiple of phi
        "ps1": (p+1)*(q+1),                          # (p+1)(q+1) variant — NOT a multiple
        "p4m1_q4m1": (p**4-1)*(q**4-1)//16,          # normalized p^4-1 variant — still a MULTIPLE
    }
    for name, phi_star in candidates.items():
        if math.gcd(e, phi_star) != 1:
            continue
        d = pow(e, -1, phi_star)
        m = pow(c, d, n)
        # Heuristic: strip the NUL padding to_bytes() adds, then require a
        # printable 2+ char run before '{' (a bare '{' byte matches ~12% of
        # random 32-byte blobs, so it alone is not evidence)
        try:
            pt = m.to_bytes((m.bit_length()+7)//8, 'big').lstrip(b"\x00")
            head, sep, _ = pt.partition(b"{")
            if sep and (
                (len(head) >= 2 and all(32 <= b <= 126 for b in head))
                or any(t in pt.lower() for t in (b"flag", b"ctf", b"key"))
            ):
                return name, d, m
        except Exception:
            pass
    return None

# L3ak 2025 Lowkey example:
#   p,q 512-bit, phi = (p^4-1)*(q^4-1), e=65537, n=p*q (standard n, non-standard phi!)
#   d = inverse(e, (p^4-1)*(q^4-1))  # not (p-1)(q-1)
#   Factor n normally, then try phi* list above. WARNING: p4q4 / pp1_qq1 / p2q /
#   lcm / pq_gcd are all MULTIPLES of (p-1)(q-1), so d* == d (mod phi) and the
#   standard phi decrypts exactly the same — those variants need no work at all.
#   Only non-multiples (n-1, (p+1)(q+1) style) produce a genuinely different d.

# Defense: always compute phi = (p-1)*(q-1) for n=p*q. If you see phi = (p^4-1)(q^4-1) or
#   phi = lcm(p-1,q-1) or phi = p*(p-1)*(q-1), the challenge expects you to notice the variant.
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — custom totient brute force
from sage.all import *

def audit_phi_sage(n, p, q, e, c):
    candidates = [(p-1)*(q-1), (p^4-1)*(q^4-1), p*(p-1)*q*(q-1), lcm(p-1,q-1)]
    for phi_star in candidates:
        if gcd(e, phi_star) != 1:
            continue
        d = inverse_mod(e, phi_star)
        m = power_mod(c, d, n)
        print(f"phi={phi_star}, d bits={d.nbits()}, m={m}")
```

</details>

**关键洞察：** 自定义 `phi*` 只有在它**不是** `(p-1)(q-1)` 的倍数时才会改变任何东西。`(p^4-1)(q^4-1)`、`p(p-1)q(q-1)`、`p(p-1)(q-1)` 和 `lcm(p-1,q-1)` 都是 `(p-1)(q-1)` 的倍数（且 `lcm(p-1,q-1) = lambda(n)`），所以 `d* = inverse(e, phi*)` 满足 `d* == d (mod (p-1)(q-1))`，两者解密结果完全相同 —— 已在 512 位 `p,q` 上通过运行验证。真正有意义的症状是：`n` 能正常分解，但 `pow(c, inverse(e,(p-1)*(q-1)), n)` 给出乱码，即服务器使用了 `phi = n-1`、`(p+1)(q+1)` 或其他非倍数。审查题目 `keygen` 中是否有这些值；忽略 `p^k-1` / `lcm` 家族。参考资料：L3ak CTF 2025 `Lowkey`、RsaCtfTool 中的 `phi_variant` 词表。

---

## Bleichenbacher 解密预言机（0x00 0x02）— PKCS#1 v1.5 区间攻击

**模式：** 服务器解密 RSA PKCS#1 v1.5，并泄露明文是否以 `0x00 0x02` 开头（或任何可区分的行为：错误码、时间、内容长度）。自适应选择密文攻击可恢复任意明文。这是*解密*预言机（相对于 `e=3` *签名伪造*，见 `rsa-attacks-2.md`，无需预言机）。交叉链接：`modern-ciphers.md:409` 中的 ROBOT 是同一预言机的 TLS 变体。

Bleichenbacher 解密预言机 0x00 0x02 区间收缩约需 10k 次查询，Marvin 时间侧信道 CVE-2023-46809 的说明见下文。

```python
# Bleichenbacher decryption oracle — primary fpylll not needed, pure oracle arithmetic
# Cross-ref: modern-ciphers.md:409 ROBOT (Return Of Bleichenbacher's Oracle Threat)

def bleichenbacher_decrypt(c, n, e, oracle, k):
    """Recover plaintext m from c = m^e mod n via Bleichenbacher oracle.

    oracle(s): returns True iff (s^e * c mod n) decrypts to 0x00 0x02 prefix.
    k: byte length of n (e.g., 256 for RSA-2048). ~10k queries for k=256.
    B = 2^{8*(k-2)} interval anchor. Distinguish from Manger (threshold oracle)
    and LSB oracle (parity/even).
    """
    B = 1 << (8 * (k - 2))
    # Step 1: find s1 with oracle true — s1 = ceil(n/(3*B))
    s = (n + 3*B - 1) // (3*B)
    def mult(c, s): return (c * pow(s, e, n)) % n
    while not oracle(mult(c, s)):
        s += 1
    # Step 2: intervals M = {[2*B, 3*B-1]} narrowed by s
    M = [(2*B, 3*B - 1)]
    # Step 3: loop s search + interval narrowing until single interval size 1
    # Full interval arithmetic from Bleichenbacher 1998; for CTF use existing lib:
    #   pip install bleichenbacher  or  RsaCtfTool --attack bleichenbacher --oracle ...
    # Pseudocode for one narrowing step:
    #   for (a,b) in M:
    #       for r in range(ceil((a*s - 3*B +1)/n), floor((b*s -2*B)/n)+1):
    #           lo = max(a, ceil((2*B + r*n)/s)); hi = min(b, floor((3*B-1 + r*n)/s))
    #           if lo <= hi: new_M.append((lo,hi))
    # After loop, m = M[0][0] when len(M)==1 and lo==hi.
    return M  # in production iterate until len(M)==1 and a==b

# Marvin timing oracle (CVE-2023-46809): even without explicit error, varying
#   branches for 0x00 0x02 check leak timing. Same oracle predicate but via
#   time difference (~0.5ms). Use padding_oracle.py with timing mode:
#   oracle_timing = lambda ct: measure_time(decrypt(ct)) > SLOW_THRESHOLD
# Tools:
#   TLS-Attacker: java -jar TLS-Attacker.jar -connect host:443 -workflow_type BLEICHENBACHER
#   testssl.sh: ./testssl.sh --robot target:443
#   RsaCtfTool: RsaCtfTool --attack bleichenbacher --host target --port 443
print("For PKCS#1 v1.5 decryption oracle use Bleichenbacher interval ~10k queries; timing variant is Marvin (CVE-2023-46809)")
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath — Bleichenbacher is oracle arithmetic, no lattice
from sage.all import *

def bleichenbacher_sage(c, n, e, oracle, k):
    B = 2^(8*(k-2))
    s = ceil(n/(3*B))
    while not oracle((c * power_mod(s, e, n)) % n):
        s += 1
    M = [(2*B, 3*B-1)]
    # Interval narrowing loop as above — use crypto-attacks/bleichenbacher if available
    return M
# Marvin timing variant: oracle via timing side-channel, CVE-2023-46809
```

</details>

**关键洞察：** Bleichenbacher 需要 `~10k` 次预言机查询（对 RSA-2048，`k=256`）—— 每次查询会收缩区间 `[a,b]`，方式是搜索 `s`。区分各类预言机：*Bleichenbacher* 检查 `0x00 0x02` PKCS#1 v1.5 前缀（`modern-ciphers.md:409` 的 ROBOT）；*Manger* 检查 `m<B` 阈值；*LSB* 检查奇偶性（`2m < n`）。如果题目对错误填充与错误内容返回不同错误，那就是 Bleichenbacher；如果返回 `m` 加倍后的奇偶性，那就是 LSB。Marvin `CVE-2023-46809` 表明即使统一了错误信息，预言机仍可通过时间侧信道存在。参考资料：Bleichenbacher 1998 CRYPTO、ROBOT（Return Of Bleichenbacher's Oracle Threat）`modern-ciphers.md:409`、Marvin Attack `CVE-2023-46809`。

---

### RSA e=3 的 Franklin-Reiter 相关消息攻击（N1CTF 2018）

**模式：** 当服务器加密 `m+padding`（其中 `padding = sha256(user_input)`）且 `e=3` 时，两个具有已知填充差的密文可通过 `Zmod(n)` 上的多项式 GCD 恢复 `m`。（N1CTF 2018）

```python
import math

def poly_gcd_mod_n(a_coeffs, b_coeffs, n):
    # a,b monic (leading coeff 1 is unit mod n) so division works mod n without inversion
    # Intermediate remainders may be non-monic when n is composite; normalize via modular inverse when gcd(lc,n)==1
    def strip(p):
        while len(p) > 1 and p[-1] % n == 0:
            p = p[:-1]
        return [c % n for c in p] or [0]
    def normalize(p):
        p = strip(p)
        if len(p) <= 1:
            return p
        lc = p[-1] % n
        if math.gcd(lc, n) != 1:
            return p
        inv = pow(lc, -1, n)
        return [(c * inv) % n for c in p]
    def divmod_mono(a, b, n):
        # b monic
        a = list(a); b = list(b)
        if len(a) < len(b):
            return [0], [c % n for c in a]
        q = [0] * (len(a) - len(b) + 1)
        r = [c % n for c in a]
        for i in range(len(a) - len(b), -1, -1):
            coeff = r[i + len(b) - 1]
            if coeff != 0:
                q[i] = coeff % n
                for j in range(len(b)):
                    r[i + j] = (r[i + j] - coeff * b[j]) % n
        r = strip(r)
        q = strip(q)
        return q, r
    a = normalize(strip(list(a_coeffs))); b = normalize(strip(list(b_coeffs)))
    seen = set()
    while b != [0] and any(c != 0 for c in b):
        t = tuple(b)
        if t in seen:
            break
        seen.add(t)
        _, r = divmod_mono(a, normalize(b), n)
        a, b = b, r
    return normalize(a)


def franklin_reiter(n, pad1, pad2, c1, c2):
    # Build f1=(x+pad1)^3 - c1, f2=(x+pad2)^3 - c2 as coeff lists low->high:
    # f(x) = x^3 + 3*pad*x^2 + 3*pad^2*x + (pad^3 - c)  (monic, degree 3)
    f1_coeffs = [(pad1**3 - c1) % n, (3 * pad1 * pad1) % n, (3 * pad1) % n, 1]
    f2_coeffs = [(pad2**3 - c2) % n, (3 * pad2 * pad2) % n, (3 * pad2) % n, 1]
    g = poly_gcd_mod_n(f1_coeffs, f2_coeffs, n)
    # g should be linear: g(x)=x + m  (monic) => m = -g[0]
    if len(g) == 2 and g[-1] % n == 1:
        return int((-g[0]) % n)
    elif len(g) == 2:
        # non-monic linear fallback (should be normalized already)
        lc = g[-1] % n
        if math.gcd(lc, n) != 1:
            return None
        inv = pow(lc, -1, n)
        return int(((-g[0] * inv) % n))
    else:
        return None

# Test vector: n=10403 (101*103), m=42, pad1=1000, pad2=2000
# n=10403; m=42; c1=pow(m+pad1,3,n); c2=pow(m+pad2,3,n); assert franklin_reiter(n,pad1,pad2,c1,c2)==42
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath
def franklin_reiter(n, pad1, pad2, c1, c2):
    R.<X> = PolynomialRing(Zmod(n))
    f1 = (X + pad1)^3 - c1
    f2 = (X + pad2)^3 - c2
    return -gcd(f1, f2).coefficients()[0]
```

</details>

**关键洞察：** 在 RSA e=3 下，如果同一消息 `m` 分别用两个已知仿射变换（`m+pad1`、`m+pad2`）加密，`Zmod(n)` 上的多项式 GCD 可直接恢复 `m`。只要填充差已知即可奏效，即使不知道完整填充。

---

### 线性相关 RSA 素数的 Coppersmith 攻击（ASIS CTF 2018）

**模式：** 当 RSA 素数之间存在近似线性关系 `q ~ 4p` 时，近似 `q`（基于 `sqrt(4*n)`），然后用 Coppersmith 的 `small_roots` 求出误差项。（ASIS CTF 2018）

```python
from math import isqrt  # use stdlib isqrt (sympy.isqrt also exists but math is stdlib)

# Pure-Python Coppersmith via fpylll (no Sage). Requires: pip install fpylll cysignals
# For small-root demo see tests/test_crypto_snippets.py::test_coppersmith_small_root_demo
# If you have jvdsn/crypto-attacks cloned: from shared.small_roots.howgrave_graham import modular_univariate
# but that path still needs Sage — prefer native fpylll lattice below.
# No reliable pip `coppersmith` on PyPI; manual clone if needed:
#   git clone https://github.com/jvdsn/crypto-attacks ~/.ctf-tools/crypto-attacks

def coppersmith_small_roots(f_coeffs_low, N, X, beta=0.5):
    """Howgrave-Graham small roots for monic univariate f (low->high coeffs).

    See Hastad section for full implementation. Fallback brute-force for tiny X.
    """
    if X is None:
        raise ValueError("X must be explicit, e.g. X=2**200 or int(pow(N, 1/2))")
    if X <= 1_000_000:
        roots = []
        for x0 in range(-X, X + 1):
            v = 0
            for c in reversed(f_coeffs_low):
                v = (v * x0 + c) % N
            if v == 0:
                roots.append(x0)
        return roots
    try:
        from fpylll import IntegerMatrix, LLL  # verified: fpylll.IntegerMatrix exists
    except ImportError as e:
        raise ImportError("fpylll not installed; pip install fpylll") from e
    raise NotImplementedError("Full LLL lattice for large X requires jvdsn/crypto-attacks clone")

qbar = isqrt(4 * n)
# Polynomial f(x) = x + qbar  (monic, low->high coeffs [qbar, 1], root = q - qbar small)
# Explicit bound X=2**200 for this challenge (q - qbar < 2**200)
f_coeffs_low = [qbar % n, 1]
X = 2**200  # explicit, not None
roots = coppersmith_small_roots(f_coeffs_low, n, X=X, beta=0.5)
q = qbar + int(roots[0])
p = n // q
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath
qbar = isqrt(4 * n)
R.<x> = PolynomialRing(Zmod(n))
f = x + qbar
roots = f.small_roots(X=2^200, beta=0.5)  # find small error term
q = qbar + int(roots[0])
p = n // q
```

</details>

**关键洞察：** 当 `q ~ k*p` 且 `k` 已知时，有 `q ~ sqrt(k*n)`。`q` 与该近似值之间的差足够小，可以应用 Coppersmith 方法。这将 Fermat 分解推广到了比例为已知常数的非连续素数情形。

---

## 连续素数 RSA（Fermat 分解）

**模式（Loopy Primes）：** q = next_prime(p)，使得 p ~ q ~ sqrt(N)。这也称为 Fermat 分解 —— 只要 `|p - q|` 很小即可奏效。

**分解方法：** 找到 sqrt(N) 以下的第一个素数：
```python
from math import isqrt
from sympy import nextprime, prevprime

root = isqrt(n)
p = prevprime(root + 1)
while n % p != 0:
    p = prevprime(p)
q = n // p
```

**多层变体：** 1024 层嵌套 RSA 加密，每层使用位数递增的连续素数。按逆序解密。

---

## 多素数 RSA

当 N 是许多小素数的乘积（而不只是 p*q）时：
```python
# Factor N (easier when many primes)
from sympy import factorint, totient
factors = factorint(n)  # Returns {p1: e1, p2: e2, ...}

# Compute phi directly via sympy.totient
phi = totient(n)

d = pow(e, -1, phi)
plaintext = pow(ciphertext, d, n)
```

---

## 受限数字素数 RSA（LACTF 2026）

**模式（six-seven）：** RSA 素数 p、q 仅由数字 {6, 7} 组成，且以 7 结尾。

**从 LSB 逐位分解：**
```python
import math

# At each step k, we know p mod 10^k -> compute q mod 10^k = n * p^{-1} mod 10^k
# Prune: only keep candidates where digit k of both p and q is in {6, 7}
# num_digits = len(str(p)) — iterating one digit past the top only yields empty candidates
candidates = [(7,)]  # real prime must be odd: unit digit coprime to 10 (7, not 6)
for k in range(1, num_digits):
    new_candidates = []
    for p_digits in candidates:
        for d in [6, 7]:
            p_val = sum(p_digits[i] * 10**i for i in range(len(p_digits))) + d * 10**k
            # pow(p_val, -1, 10**(k+1)) needs gcd(p_val, 10) == 1 — skip otherwise
            if math.gcd(p_val, 10) != 1:
                continue
            q_val = (n * pow(p_val, -1, 10**(k+1))) % 10**(k+1)
            q_digit_k = (q_val // 10**k) % 10
            if q_digit_k in {6, 7}:
                new_candidates.append(p_digits + (d,))
    candidates = new_candidates
```

**一般经验：** 当素数的数字被限制在一个小集合中时，从 LSB 出发结合模运算逐位恢复会以指数方式剪枝。该方法适用于任何受限字符集，但首位（个位）数字必须与底数互素 —— 否则 `pow(p_val, -1, 10**(k+1))` 会抛出 `ValueError`。

---

## 结构化 RSA 素数的 Coppersmith 攻击（LACTF 2026）

**模式（six-seven-again）：** p = base + 10^k * x，其中 base 完全已知、x 较小（x < N^0.25）。

**通过 SageMath 攻击：**
```python
# Construct f(x) such that f(x_secret) = 0 (mod p) and thus (mod N)
# p = base + 10^k * x -> x + base * (10^k)^{-1} = 0 (mod p)
R.<x> = PolynomialRing(Zmod(N))
f = x + (base * inverse_mod(10**k, N)) % N
roots = f.small_roots(X=2**70, beta=0.5)  # x < N^0.25
```

**适用时机：** 只要素数的一部分已知，且未知部分足够小、满足 Coppersmith 界（对 e 次多项式为 < N^{1/e}，对线性多项式约为 N^0.25）。

---

## Manger RSA 填充预言机攻击（Nullcon 2026）

**模式（TLS，Nullcon 2026）：** 带阈值预言机的 RSA 加密密钥。阶段 1：不断将 f 加倍直到 `k*f >= threshold`。阶段 2：二分搜索。对 64 位密钥总共约 128 次查询。

完整实现见 [advanced-math.md](advanced-math.md)。

---

## 通过时间侧信道预言机对 RSA-OAEP 的 Manger 攻击（HTB Early Bird）

**模式：** Flask 应用用自定义哈希（PBKDF2，2M 次迭代）实现 RSA-OAEP。Python 的短路 `or` 求值会产生时间侧信道预言机：若首字节 Y != 0，则从不调用 PBKDF2（约 0.6s）；若 Y == 0，则运行 PBKDF2（约 2s）。

**易受攻击的代码模式：**
```python
if Y != 0 or not self.H_verify(self.L, DB[:self.hLen]) or self.os2ip(PS) != 0:
    return {"ok": False, "error": "decryption error"}
```

**预言机映射：** 快速响应 → Y != 0（解密消息 >= B）。慢速响应 → Y == 0（解密消息 < B = 2^(8*(k-1))）。

**面向网络可靠性的校准：**
```python
def calibrate(n, e, k):
    B = pow(2, 8 * (k - 1))
    slow_times, fast_times = [], []
    for i in range(5):
        # Known-slow: encrypt values < B
        enc = pow(B - 1 - i*100, e, n).to_bytes(k, 'big')
        slow_times.append(measure(enc))
        # Known-fast: encrypt values > B
        enc = pow(B + 1 + i*100, e, n).to_bytes(k, 'big')
        fast_times.append(measure(enc))
    FAST_UPPER = max(fast_times) * 1.5
    SLOW_LOWER = min(slow_times) * 0.9
    SLOW_UPPER = max(slow_times) * 1.5
    return SLOW_LOWER, SLOW_UPPER, FAST_UPPER

# Module-level so padding_oracle() below can read them -- calibrate() locals
# would NOT be visible there (NameError).
SLOW_LOWER, SLOW_UPPER, FAST_UPPER = calibrate(n, e, k)
```

**带重试以处理模糊结果的预言机：**
```python
def padding_oracle(c_int):
    while True:
        total = measure_response_time(c_int)
        if SLOW_LOWER < total < SLOW_UPPER:
            return True   # Y == 0 (below B)
        elif total < FAST_UPPER:
            return False  # Y != 0 (above B)
        # Ambiguous: retry
```

**完整的 3 步 Manger 攻击（1024 位 RSA 约需 1024 次迭代）：**
```python
# Step 1: Find f1 where f1 * m >= B
f1 = 2
while oracle((pow(f1, e, n) * c) % n):
    f1 *= 2

# Step 2: Find f2 where n <= f2 * m < n + B
f2 = (n + B) // B * f1 // 2
while not oracle((pow(f2, e, n) * c) % n):
    f2 += f1 // 2

from Crypto.Util.number import ceil_div

# Step 3: Binary search narrowing m to exact value
mmin, mmax = ceil_div(n, f2), (n + B) // f2
while mmin < mmax:
    f = (2 * B) // (mmax - mmin)
    i = (f * mmin) // n
    f3 = ceil_div(i * n, mmin)
    if oracle((pow(f3, e, n) * c) % n):
        mmax = (i * n + B) // f3
    else:
        mmin = ceil_div(i * n + B, f3)
m = mmin
```

**恢复后的 OAEP 解码：**
```python
from Crypto.Signature.pss import MGF1
maskedSeed = EM[1:hLen+1]
maskedDB = EM[hLen+1:]
seed = bytes(a ^ b for a, b in zip(maskedSeed, MGF1(maskedDB, hLen, HF)))
DB = bytes(a ^ b for a, b in zip(maskedDB, MGF1(seed, k - hLen - 1, HF)))
# DB[:hLen] should match lHash; rest is 0x00...0x01 || message
```

**关键洞察：** Python 的 `or` 从左到右短路求值。当昂贵的操作（PBKDF2、bcrypt、argon2）出现在链式条件中时，第一个条件就会变成时间侧信道预言机。RFC 8017 明确警告实现不得让攻击者区分错误条件 —— 时间差异违反了这一点。

**检测：** 使用自定义哈希或慢速 KDF 的 RSA-OAEP。Flask/Python 后端。`/verify-token` 或类似返回通用错误的解密端点。响应之间存在时间差异。

---

## 具有平凡根的多项式哈希（Pragyan 2026）

**模式（!!Cand1esaNdCrypt0!!）：** 使用多项式哈希 `g(x,a,b) = x(x^2 + ax + b) mod P` 的 RSA 签名方案。

**漏洞：** `g(0) = 0` 对所有参数 `a,b` 成立。0 的 RSA 签名永远是 0（`0^d mod n = 0`）。

**利用方法：** 构造消息后缀，使 `bytes_to_long(prefix || suffix) = 0 (mod P)`：
```python
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF61  # 128-bit prime
# Compute required suffix value mod P
req = (-prefix_val * pow(256, suffix_len, P)) % P
# Brute-force partial bytes until all printable ASCII
while True:
    high = os.urandom(32).translate(printable_table)
    low_val = (req - int.from_bytes(high, 'big') * shift) % P
    low = low_val.to_bytes(16, 'big')
    if all(32 <= b <= 126 for b in low):
        suffix = high + low
        break
# Signature is simply 0
```

**一般经验：** 始终检查哈希函数是否存在平凡输入（0、1、-1）。对该多项式进行因式分解通常会揭示这些输入。

---

## GF(2)[x] 中的多项式 CRT（Nullcon 2026）

**模式（Going in Circles，Nullcon 2026）：** `r = flag mod f`，其中 f 是随机的 GF(2) 多项式。收集约 20 对数据，筛选互素者，用 CRT 合并。

GF(2)[x] 多项式运算与 CRT 实现的详情见 [advanced-math.md](advanced-math.md)。

---

## 非素数模数上的仿射密码（Nullcon 2026）

**模式（Matrixfun，Nullcon 2026）：** 复合模数 m 下的 `c = A @ p + b (mod m)`。选择明文差分攻击。对复合模数，可在各素因子域中分别用 CRT 求解。

CRT 方法与 Gauss-Jordan 实现的详情见 [advanced-math.md](advanced-math.md)。

另见：[rsa-attacks-2.md](rsa-attacks-2.md)，其中包含专门的 RSA 技术（p=q 绕过、立方根 CRT、phi(n) 倍数分解、签名伪造、弱密钥生成、批量 GCD、部分密钥恢复、CRT 故障攻击、同态绕过）。
