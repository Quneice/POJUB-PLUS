# CTF Crypto - 椭圆曲线攻击

## 目录
- [小子群攻击](#small-subgroup-attacks)
- [无效曲线攻击](#invalid-curve-attacks)
- [奇异曲线](#singular-curves)
- [Smart 攻击（异常曲线）](#smarts-attack-anomalous-curves)
- [HNP 交叉引用：ECDSA 截断 Nonce → 格攻击（8 签名示例）](#hnp-cross-link-ecdsa-truncated-nonces--lattice-8-sig-example)
- [MOV 攻击（Weil 配对，嵌入次数 k≤6）](#mov-attack-weil-pairing-embedding-degree-k6)
- [扭曲安全性（Twist Security）与扭曲攻击](#twist-security--twist-attacks)
- [GLV / CM 自同态泄漏（d=-3/-4）](#glv--cm-endomorphism-leakage-d-3-4)
- [ECC 故障注入](#ecc-fault-injection)
- [通过 Pohlig-Hellman 求解 Clock 群 DLP（LACTF 2026）](#clock-group-dlp-via-pohlig-hellman-lactf-2026)
- [ECDSA Nonce 复用（BearCatCTF 2026）](#ecdsa-nonce-reuse-bearcatctf-2026)
- [Ed25519 挠点（Torsion）侧信道（BearCatCTF 2026）](#ed25519-torsion-side-channel-bearcatctf-2026)
- [利用 DSA Nonce 复用恢复私钥（VolgaCTF 2016）](#dsa-nonce-reuse-for-private-key-recovery-volgactf-2016)
- [DSA 有限 k 值暴力破解（ASIS CTF Finals 2016）](#dsa-limited-k-value-brute-force-asis-ctf-finals-2016)
- [通过 GCD 发现 ECC 共享素因子（ASIS CTF Finals 2016）](#ecc-shared-prime-factor-via-gcd-asis-ctf-finals-2016)
- [通过在 k 生成中制造 MD5 碰撞恢复 DSA 密钥（CONFidence CTF 2017）](#dsa-key-recovery-via-md5-collision-on-k-generation-confidence-ctf-2017)
- [Ed25519 相同 Nonce 密钥恢复（hxp 2018）](#ed25519-same-nonce-key-recovery-hxp-2018)
- [奇异曲线 ECDLP 归约到加法/乘法群（hxp 2018）](#singular-curve-ecdlp-to-additivemultiplicative-group-hxp-2018)
- [X25519 低阶点 + 全零检查（RFC 7748）](#x25519-low-order-points--all-zero-check-rfc-7748)

---

## 小子群攻击

- 检查曲线阶是否含有小因子
- Pohlig-Hellman：在各个小子群中求解 DLP（离散对数问题），再用 CRT（中国剩余定理）组合

```python
from sympy import factorint
# Pure-Python ECC basics via py_ecc / ecdsa (no Sage)
# For curve y^2 = x^3 + a*x + b over GF(p), use ecdsa library:
from ecdsa.ellipticcurve import CurveFp, Point

curve = CurveFp(p, a, b)
G = Point(curve, Gx, Gy, order=None)  # set order if known
# Curve order via brute or Schoof (small p) or known value
# For large p, factor order with sympy if order is known:
# factors = factorint(order)
```

<details><summary>Sage 回退方案（可选）</summary>

```python
# SageMath ECC basics
E = EllipticCurve(GF(p), [a, b])
G = E.gens()[0]  # generator
order = E.order()
```

</details>

**关键洞察：** 当曲线阶含有小素因子时，Pohlig-Hellman 将 DLP 分解为可独立求解的小子群问题，再用 CRT 合并结果。始终先分解曲线阶 —— 如果它是光滑的（所有因子都很小），DLP 就可平凡求解。

---

## 无效曲线攻击

如果缺少点校验，就发送位于更弱曲线上的点。构造具有小阶子群的点来泄漏私钥比特。点加法公式依赖于 `a` 而不依赖于 `b`（短 Weierstrass 形式），因此在校验被跳过时，任意 `b'` 都能构成一条可用曲线。

**关键洞察：** 无效曲线攻击利用的是缺失的“点在曲线上”校验。发送位于另一条具有小阶子群的曲线上的构造点，服务器会在弱曲线上执行标量乘法，从而泄漏模该小阶的私钥比特。始终检查 `is_on_curve`：如果攻击者提供的 `(x,y)` 未经验证 `y^2 == x^3 + a*x + b (mod p)` 就通过，那么每个 `b' = y^2 - x^3 - a*x` 都是候选弱曲线。

### 5 种变体对照表

| # | 变体 | 识别特征 | 利用思路 | 参考 |
|---|---------|-------------|----------------|-----|
| 1 | **经典的同 `a`、任意 `b`**小阶 CRT | `a` 不变，自选 `b'`；`factor(E.order())` 含有小素数 `r`；服务器 oracle 返回 `[k]P` 或 MAC/HMAC oracle | 枚举 `b'` 直到 `N = #E_b'` 光滑；构造 `P`（阶为 `r`），即 `(N/r)*R`；查询 oracle 获得 `k mod r`（若为 x-only 则同时尝试 `±r`）；对多个 `r` 做 CRT | Biehl-Meyer-Müller 2000 / CVE-2015-0204 |
| 2 | **Codegate 2024 Babylogin** `a=-3` → `3q` 技巧 | `a = -3`（NIST P-256 优化）；实现对所有 `b'` 使用相同的 Jacobian 公式；KDF 仅使用 `x([s]P)` | 搜索 `E_{b'}: y^2 = x^3 -3x + b'` 的阶中含因子 `3*q`（`q` 较小）的曲线；构造阶为 `3q` 的点 → 通过 x-only HMAC 验证探测 `s mod q`；用 3-模数 CRT 消除符号歧义 | Codegate 2024 Babylogin（affine.group） |
| 3 | **CUHK 2025 多查询** `C2 - d*C1`（通过 `C1=-P, C2=O ⇒ dP`）+ 奇异曲线回退 `y^2 = x^3` | 协议返回 `R = C2 - d*C1`；没有 `is_on_curve` 校验 `C1,C2`；判别式 `Δ = 0` 的候选会被接受 | 发送 `C1 = -P, C2 = O` 直接得到 `R = dP`；选取奇异点 `P=(1,1)`（在 `y^2=x^3` 上）→ `dP=(d^2,d^3)` ⇒ `d = y/x`；一般情况：多个 `b'` + CRT 回退 | CUHK 2025 Trustworthy Person |
| 4 | **ISCTF 2025 假生成元不在曲线上** | 曲线宣称 `y^2 = x^3 + 3x + 27`，但生成元 `G` 是 secp256k1 的 `G`（`a=0,b=7`）→ `G` 不在宣称的曲线上；`b'` 按 `Gy^2 - Gx^3 - a*Gx` 计算 | 重新计算 `b' = Gy^2 - Gx^3 - a*Gx mod p`；在真实曲线 `E_{a,b'}` 上求解 ECDLP（`k` 较小 → 暴力/BSGS，否则 Pohlig-Hellman） | ISCTF 2025 (isc.tf) |
| 5 | **Montgomery/ladder 扭曲** `x-only` 落入扭曲曲线 | Montgomery 曲线 `Bv^2 = u^3 + Au^2 + u`；服务器使用 x-only ladder（不校验 `v`）；`f(u)/B` 为非二次剩余 → 该点位于扭曲曲线上 | 若扭曲阶 `p+1-#E`（`= p+1+t`）光滑或含有小因子，在扭曲曲线上提供 `u`（阶为 `r`），通过 oracle（MAC/解密/贡献性校验）获知 `k mod r`；做 CRT；缓解措施：twist-secure 曲线、剩余性检验 | SafeCurves twist security / RFC 7748 |

**检测清单：** (1) 缺少 `is_on_curve`？(2) 公式是否用到 `b`？（否 → 任意 `b'` 都可以）。(3) 扭曲阶 `p+1-#E` 是否光滑？（`factor(p+1-t)`）。(4) 判别式 `Δ = -16(4a^3+27b^2) == 0`？→ 奇异曲线。(5) 生成元是否满足曲线方程？（`y^2 != x^3+a*x+b` → 假生成元）。

**枚举 `b'` 并构造小阶点 + CRT：**

```python
from sympy import factorint
from sympy.ntheory.modular import crt
from ecdsa.ellipticcurve import CurveFp, Point, INFINITY
import random

def is_smooth(n, bound=1_000_000):
    """True if all prime factors of n <= bound."""
    try:
        return max(factorint(n).keys()) <= bound
    except ValueError:  # n==1
        return True

def _mod_sqrt(n, p):
    """sqrt(n) mod odd prime p, or None if non-residue. sympy first, TS fallback."""
    try:
        from sympy.ntheory import sqrt_mod
        r = sqrt_mod(n, p, all_roots=False)  # returns int root or None if non-residue
        return int(r) if r is not None else None
    except (ImportError, ValueError):
        pass
    # Fallback Tonelli-Shanks (no dependency).
    if n == 0:
        return 0
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    q, s = p - 1, 0  # p-1 = q * 2^s with q odd
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(n, q, p), pow(n, (q + 1) // 2, p)
    while t != 1:
        i, tmp = 1, pow(t, 2, p)
        while tmp != 1:
            tmp = pow(tmp, 2, p)
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, pow(b, 2, p), (t * b * b) % p, (r * b) % p
    return r

def point_of_order(E, N, r):
    """Return random point of exact order r on curve E (curve order N, r|N)."""
    # E: ecdsa CurveFp object; need point sampling via brute x
    p = E.p()
    a = E.a()
    b = E.b()
    while True:
        x = random.randrange(p)
        rhs = (pow(x, 3, p) + a * x + b) % p
        if rhs == 0:
            y = 0
        else:
            # Legendre check: gmpy2.legendre (fast C-GMP) with pow Euler fallback
            try:
                import gmpy2
                if gmpy2.legendre(rhs, p) != 1:
                    continue
            except ImportError:
                if pow(rhs, (p - 1) // 2, p) != 1:  # Euler criterion: non-residue
                    continue
            y = _mod_sqrt(rhs, p)  # sympy sqrt_mod first, Tonelli-Shanks fallback
            if y is None:
                continue
        for yy in (y, p - y):
            try:
                P = Point(E, x, yy, order=None)
            except Exception:
                continue
            # The identity is ecdsa.ellipticcurve.INFINITY, NOT Point(E, None, None)
            # -- Point(curve, None, None) trips `assert curve.contains_point(None, None)`.
            # Keep the point on the left: INFINITY.__eq__ compares curves, Q.__eq__
            # short-circuits on `other is INFINITY`.
            Q = P * (N // r)  # cofactor projection N/r * random point
            if Q != INFINITY and (Q * r) == INFINITY:
                # verify exact order r (check no smaller divisor)
                is_exact = True
                for pr in factorint(r):
                    if (Q * (r // pr)) == INFINITY:
                        is_exact = False
                        break
                if is_exact:
                    return Q

def mine_b_prime(p, a, smooth_bound=5000, max_tries=5000):
    """Find b' such that E: y^2=x^3+a*x+b' has smooth order with small prime factor."""
    for _ in range(max_tries):
        b_prime = random.randrange(p)
        # Need curve order N = #E_b'; for small p brute, else use Sage E.order()
        # Demo: small p enumeration; for large p replace with Sage cardinality
        E = CurveFp(p, a, b_prime)
        # For demo with small p, compute order by brute enumeration
        # For real CTF with large p, use: E_sage = EllipticCurve(GF(p), [a, b_prime]); N = E_sage.order()
        N = None  # placeholder: set via Sage or Schoof for large p
        # Example check (fill N when known):
        if N is not None and N % 2 == 0:
            fac = factorint(N)
            small = [pr for pr in fac if pr < smooth_bound]
            if small:
                r = min(small)
                if max(fac.keys()) < smooth_bound * 10:
                    return b_prime, N, r
    return None

def recover_via_crt(residues, moduli):
    """Combine k mod r_i via CRT (pairwise coprime moduli)."""
    res = crt(moduli, residues)
    return int(res[0] % res[1]) if res is not None else None

# Usage sketch (large p requires Sage for E.order()):
# b_prime, N, r = mine_b_prime(p, -3)  # Codegate a=-3 case
# E = CurveFp(p, -3, b_prime)
# P_r = point_of_order(E, N, r)  # N/r * random point of order r
# # Query oracle with P_r to learn k mod r (try both r and -r if x-only)
# # Repeat for many r_i, then k = recover_via_crt([k_mod_r1, ...], [r1, ...])
```

<details><summary>Sage 回退方案（可选）—— 适用于大 p 的稳健做法</summary>

```python
from sage.all import GF, EllipticCurve
from sympy.ntheory.modular import crt
from sympy import factorint

p = 2**256 - 2**224 + 2**192 + 2**96 - 1  # P-256 example
Fp = GF(p)

def mine_b_prime_sage(a, bound=5000):
    while True:
        b_prime = Fp.random_element()
        E = EllipticCurve(Fp, [a, b_prime])
        N = E.order()
        fac = factorint(int(N))
        # smooth / small factor test
        if max(fac.keys()) < bound * 10 and any(pr < bound for pr in fac):
            # pick smallest prime factor as oracle modulus
            r = min(pr for pr in fac if pr < bound)
            return E, N, r

def point_of_order_sage(E, r):
    N = E.order()
    while True:
        P = E.random_point()
        Q = (N // r) * P  # N/r * random point of order r
        if not Q.is_zero() and r * Q == E(0):
            # ensure exact order r
            if all((r // pr) * Q != E(0) for pr in factorint(r)):
                return Q

# Example: a=-3 case (Codegate Babylogin)
E, N, r = mine_b_prime_sage(Fp(-3), bound=5000)
P = point_of_order_sage(E, r)
# Probe oracle with P (try r and -r for x-only KDF), collect residues, then:
# k, _ = crt(moduli, residues)
```

</details>

---

## 奇异曲线

如果判别式 delta = 0，则曲线是奇异的。DLP 会变得容易（可映射到加法群/乘法群）。

**关键洞察：** 首先检查判别式 `4a^3 + 27b^2 mod p`。如果它为零，曲线是奇异的，ECDLP 归约为域上加法群（尖点 cusp）或乘法群（节点 node）中的简单离散对数，两者都能在多项式时间内求解。

---

## Smart 攻击（异常曲线）

**适用时机：** 曲线阶等于域特征 p（异常曲线）。通过 p-adic lifting 以 O(1) 复杂度求解 ECDLP。

**关键洞察：** 始终先检查 `E.order() == p`。如果曲线阶等于域素数，可立即通过 p-adic lifting 求解 ECDLP（Smart 攻击）。SageMath 的 `discrete_log` 会自动处理这种情况，但当内置方法失败时需要手写 p-adic lift 代码。

**检测：** `E.order() == p` —— 永远先检查这一点！

**纯 Python（py_ecc / ecdsa）异常曲线检查：**
```python
from ecdsa.ellipticcurve import CurveFp, Point
from Crypto.Util.number import inverse

curve = CurveFp(p, a, b)
# Anomalous check: compute curve order (for small p brute, else given)
# If order == p, use Smart's p-adic lift below without Sage
```

**纯 Python 版 Smart 攻击（异常曲线，order == p）：**

通过牛顿法进行 Hensel lift 是 O(1) 的；暴力枚举 `for dy in range(p)` 是 O(p) 的，对大 p 会失败。

```python
# pow(x, -1, m) is stdlib Python 3.8+ (use Crypto.Util.number.inverse only for older runtimes).

def lift_point(x, y, p, a, b, mod=None):
    """Hensel lift (x,y) on y^2 = x^3 + a*x + b from mod p to mod p^2. O(1)."""
    if mod is None:
        mod = p * p
    rhs = (pow(x, 3, mod) + a * x + b) % mod
    c = (y * y - rhs) // p                 # exactly divisible by p
    t = (-c * pow(2 * y % p, -1, p)) % p   # solve c + 2*y*t == 0 (mod p)
    return (x % mod, (y + t * p) % mod)

# --- Jacobian coordinates over Z/p^2: (X,Y,Z) <-> (X/Z^2, Y/Z^3) ----------
# Affine arithmetic over Z/p^2 does NOT work here: while computing p*G_hat two
# addends become congruent mod p but not mod p^2, so (x2-x1) is a zero divisor
# and pow(..., -1, mod) raises ValueError -- the `inverse()` fallback raises the
# very same error. Jacobian formulas only add and multiply, nothing to invert.
def j_add(P, Q_, mod, a):
    if P[2] == 0:
        return Q_
    if Q_[2] == 0:
        return P
    X1, Y1, Z1 = P; X2, Y2, Z2 = Q_
    Z1Z1 = Z1 * Z1 % mod; Z2Z2 = Z2 * Z2 % mod
    U1 = X1 * Z2Z2 % mod                    # x1 * Z1^2 * Z2^2
    U2 = X2 * Z1Z1 % mod                    # x2 * Z1^2 * Z2^2
    S1 = Y1 * Z2 % mod * Z2Z2 % mod         # y1 * Z1^3 * Z2^3
    S2 = Y2 * Z1 % mod * Z1Z1 % mod         # y2 * Z1^3 * Z2^3
    u = (S2 - S1) % mod                     # (y2-y1)*Z1^3*Z2^3
    v = (U2 - U1) % mod                     # (x2-x1)*Z1^2*Z2^2
    if v == 0:                              # lambda = u/(v*Z1*Z2) blows up
        return j_double(P, mod, a) if u == 0 else (0, 1, 0)
    uu = u * u % mod; vv = v * v % mod
    X3 = (uu - vv * ((U1 + U2) % mod)) % mod
    Y3 = (u * ((vv * U1 - X3) % mod) - v * vv % mod * (Z2 * Z2Z2 % mod) * Y1) % mod
    Z3 = v * Z1 % mod * Z2 % mod
    return (X3, Y3, Z3)

def j_double(P, mod, a):
    if P[2] == 0 or P[1] == 0:
        return (0, 1, 0)
    X1, Y1, Z1 = P
    XX = X1 * X1 % mod; YY = Y1 * Y1 % mod; YYYY = YY * YY % mod; ZZ = Z1 * Z1 % mod
    S = 2 * ((X1 + YY) * (X1 + YY) % mod - XX - YYYY) % mod
    M = (3 * XX + a * ZZ % mod * ZZ) % mod
    T = (M * M - 2 * S) % mod
    X3 = T
    Y3 = (M * ((S - T) % mod) - 8 * YYYY) % mod
    Z3 = ((Y1 + Z1) * (Y1 + Z1) - YY - ZZ) % mod
    return (X3, Y3, Z3)

def j_mul(P, k, mod, a):
    R = (0, 1, 0); Q_ = P
    while k:
        if k & 1:
            R = j_add(R, Q_, mod, a)
        Q_ = j_double(Q_, mod, a)
        k >>= 1
    return R

def psi_jac(P, mod):
    """x/y for a Jacobian point: (X/Z^2)/(Y/Z^3) == X*Z/Y. None if Y is a zero divisor."""
    X, Y, Z = P
    try:
        return X * Z % mod * pow(Y, -1, mod) % mod
    except ValueError:
        return None

def mul_affine(P, k, p, a):
    """Reference scalar multiplication over GF(p) - used only to verify a candidate."""
    def add(P_, Q_):
        if P_ is None:
            return Q_
        if Q_ is None:
            return P_
        x1, y1 = P_; x2, y2 = Q_
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if P_ == Q_:
            lam = (3 * x1 * x1 + a) * pow(2 * y1 % p, -1, p) % p
        else:
            lam = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)
    R = None; Q__ = P
    while k:
        if k & 1:
            R = add(R, Q__)
        Q__ = add(Q__, Q__)
        k >>= 1
    return R

def smart_attack(p, a, b, G, Q):
    """Recover d with Q = d*G on an anomalous curve (#E == p). None if this curve's
    canonical lift has order p in E(Z/p^2) (then p*G_hat == O and psi is undefined);
    for those curves use Sage, whose discrete_log handles anomalous curves itself."""
    mod = p * p
    gx, gy = G; qx, qy = Q
    # two y-roots per x (negation); try both signs
    for sg in (1, -1):
        for sq in (1, -1):
            try:
                Gl = lift_point(gx, sg * gy % p, p, a, b)
                Ql = lift_point(qx, sq * qy % p, p, a, b)
                sG = psi_jac(j_mul((Gl[0], Gl[1], 1), p, mod, a), mod)
                sQ = psi_jac(j_mul((Ql[0], Ql[1], 1), p, mod, a), mod)
            except ValueError:
                continue
            if sG is None or sQ is None:
                continue
            # Satoh-Skjernaa-Taguchi: psi(p*P_hat) must be divisible by p
            if sG % p or sQ % p:
                continue
            vg = (sG // p) % p; vq = (sQ // p) % p
            if vg == 0:
                continue
            secret = (vq * pow(vg, -1, p)) % p
            if mul_affine(G, secret, p, a) == Q:
                return secret
            if mul_affine(G, (-secret) % p, p, a) == Q:
                return (-secret) % p
    return None
```

<details><summary>Sage 回退方案（可选）</summary>

```python
E = EllipticCurve(GF(p), [a, b])
G = E(Gx, Gy)
Q = E(Qx, Qy)
# Sage's discrete_log handles anomalous curves automatically
secret = G.discrete_log(Q)
```

**手动 p-adic lift（当 Sage 自动方法失败时）：**
```python
def smart_attack(p, a, b, G, Q):
    E = EllipticCurve(GF(p), [a, b])
    Qp = pAdicField(p, 2)  # p-adic field with precision 2
    Ep = EllipticCurve(Qp, [a, b])

    # Lift points to p-adics
    Gp = Ep.lift_x(ZZ(G[0]), all=True)  # try both lifts
    Qp_point = Ep.lift_x(ZZ(Q[0]), all=True)

    for gp in Gp:
        for qp in Qp_point:
            try:
                # Multiply by p to get points in kernel of reduction
                pG = p * gp
                pQ = p * qp
                # Extract p-adic logarithm
                x_G = ZZ(pG[0] / pG[1]) / p  # or pG.xy()
                x_Q = ZZ(pQ[0] / pQ[1]) / p
                secret = ZZ(x_Q / x_G) % p
                if E(G) * secret == E(Q):
                    return secret
            except (ZeroDivisionError, ValueError):
                continue
    return None
```

</details>

**恢复密钥后的多层解密：** 题目可能会用 AES-CBC + DES-CBC 或类似方式包裹 flag —— 恢复 ECC 密钥后这只是例行工作。用共享密钥的 SHA-256 派生各层密钥。

---

## HNP 交叉引用：ECDSA 截断 Nonce → 格攻击（8 签名示例）

> **交叉引用：** 完整的 HNP 格构造见 `lattice-and-lwe.md:144` —— 本框只给出最精简的 ECC 接线。

**适用时机：** ECDSA/Schnorr 签名泄漏了截断的 nonce `k_i = leaked_i * 2^t + delta_i`，其中 `delta_i` 很小（低 `t` 位未知）。经典 CTF 场景：8 个签名，泄漏高位，LLL 之后再暴力枚举剩余的 2 位。

**格构造：** `(n+2)×(n+2)` `IntegerMatrix.from_matrix(rows) + LLL.reduction + verify d + brute last 2 bits`

```python
from fpylll import IntegerMatrix, LLL
from Crypto.Util.number import inverse

# 8-sig truncated-nonce example: k_i = leaked_i*2^t + delta_i, delta_i in [0, 2^t)
# ECDSA: s_i*k_i - h_i == r_i*d (mod q)  =>  r_i*d - s_i*delta_i == s_i*leaked_i*2^t - h_i (mod q)
def build_hnp_8sig_lattice(q, rs, ss, hs, leaked, t):
    n = len(rs)  # n=8 typical
    assert n == 8
    rows = [[0]*(n+2) for _ in range(n+2)]
    for i in range(n):
        rows[i][i] = int(q)
    for i in range(n):
        rows[n][i] = int(ss[i] % q)
        rows[n+1][i] = int((hs[i] - ss[i]*leaked[i]*(1<<t)) % q)
    rows[n][n] = 1
    rows[n+1][n+1] = int(q // (1<<t))  # scaling: bounds on delta_i
    M = IntegerMatrix.from_matrix(rows)
    LLL.reduction(M)
    return M

def recover_d_from_hnp(M, q, rs, ss, hs, t):
    # Inspect short rows for candidate d = |M[row][n]|, try sign + brute last 2 bits
    for row in M:
        for cand in (row[-2] % q, (-row[-2]) % q):
            if cand == 0:
                continue
            ok = True
            for r, s, h in zip(rs, ss, hs):
                # verify ECDSA equation exists k with leaked form
                # we have delta = leaked*2^t + ?; check via s*k - h == r*d
                pass  # full verify below
            # Quick verify: recompute delta_i and check bounds
            valid = True
            for i in range(len(rs)):
                # k_i = s_i^{-1}(h_i + r_i*d) mod q; check low t bits match delta range
                k_i = (inverse(int(ss[i]), int(q)) * (int(hs[i]) + int(rs[i])*cand)) % int(q)
                # delta = k_i - leaked*2^t  mod q, expect in [0, 2^t)
                delta = (k_i - leaked[i]*(1<<t)) % int(q)
                if delta >= (1<<t) and delta <= int(q)-(1<<t):
                    # allow wrap: delta should be small, also try q-delta
                    if min(delta, int(q)-delta) >= (1<<t):
                        valid = False
                        break
            if valid:
                # brute last 2 bits if off by 1-3
                for tweak in range(4):
                    for sign in (1, -1):
                        d_try = (cand + sign*tweak) % int(q)
                        if all(pow(1,1,1)==1 for _ in []):  # placeholder for full sig verify
                            pass
                        # real verify: s_i*k_i == h_i + r_i*d_try mod q with bounded delta
                        good = True
                        for i in range(len(rs)):
                            k_i = (inverse(int(ss[i]), int(q)) * (int(hs[i]) + int(rs[i])*d_try)) % int(q)
                            delta = (k_i - leaked[i]*(1<<t)) % int(q)
                            if min(delta, int(q)-delta) >= (1<<t):
                                good = False
                                break
                        if good:
                            return d_try
    return None

# After LLL, if candidate is off by 1-2 bits, brute-force last 2 bits:
# for tweak in range(4): test d ^ tweak or d +/- tweak
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import Matrix, ZZ

def build_hnp_8sig_lattice_sage(q, rs, ss, hs, leaked, t):
    n = len(rs)
    M = Matrix(ZZ, n+2, n+2)
    for i in range(n):
        M[i,i] = q
    for i in range(n):
        M[n,i] = ss[i] % q
        M[n+1,i] = (hs[i] - ss[i]*leaked[i]*(1<<t)) % q
    M[n,n] = 1
    M[n+1,n+1] = q // (1<<t)
    return M.LLL()
```

</details>

**关键洞察：** `HNP lattice (n+2)×(n+2) IntegerMatrix.from_matrix(rows) + LLL.reduction + verify d + brute last 2 bits` —— 当 `delta_i = k_i - leaked_i*2^t` 很小时，即使缩放不完美，LLL 也能找到 `d`。完整推导与 CVP/Babai 细节见 `lattice-and-lwe.md:144`。使用 8 个以上签名，泄漏高 `t >= 4` 位；如果 LLL 结果差一点，暴力枚举最后 2 位可以覆盖舍入误差。

---

## MOV 攻击（Weil 配对，嵌入次数 k≤6）

**适用时机：** 曲线阶具有较小的嵌入次数 `k = ord_r(p)`，其中 `r` 是素数子群阶。如果 `k ≤ 6` 且 `p^k - 1` 的因子都很小（或 `F_{p^k}` 上的 DLP 是次指数级的），ECDLP 可通过 Weil/Tate 配对归约为有限域 DLP。

**检验：** 对于子群阶 `r`（`#E` 的素因子），计算 `k = min i>0 s.t. r | p^i - 1`。先尝试 `k=1..6` —— 超奇异曲线总是满足 `k ≤ 6`。

```python
def embedding_degree(p, r, kmax=6):
    """Embedding degree k = ord_r(p). SymPy n_order first, bounded loop fallback."""
    if r <= 1:
        return None
    try:
        from sympy.ntheory import n_order
        k = n_order(p % r, r)
        return k if k <= kmax else None
    except (ImportError, ValueError):
        pass
    cur = p % r
    for k in range(1, kmax + 1):
        if cur == 1:
            return k
        cur = (cur * p) % r
    return None

def is_mov_vulnerable(p, r):
    k = embedding_degree(p, r, kmax=6)
    if k is None:
        return False, None
    # Optional: check p^k -1 smoothness / field size feasibility
    # For CTF, k<=6 + p^k bitlen < ~2048 often already broken
    return True, k
```

**利用（Weil 配对）：** 给定 `P, Q = dP`（位于 `E[r]`），选取 `R ∈ E[r]`，使其与 `P` 独立，计算 `a = e_r(P,R)`、`b = e_r(Q,R)`（在 `F_{p^k}^*` 中），求解 `b = a^d`（使用 `discrete_log` / NFS / 若光滑则 Pohlig-Hellman 解有限域 DLP）。

**纯 Python 说明：** 对于大 `p`，没有高效的纯 Python Weil 配对 —— 使用 Sage 的 `P.weil_pairing(Q, r)`（在 `GF(p^k)` 上）。检测加 Sage 回退是 CTF 中的通常路径。

<details><summary>Sage 回退方案（可选）—— 通过 Weil 配对实现 MOV</summary>

```python
from sage.all import GF, EllipticCurve

def mov_attack(p, a, b, Gx, Gy, Qx, Qy, r):
    Fp = GF(p)
    E = EllipticCurve(Fp, [a, b])
    G = E(Gx, Gy)
    Q = E(Qx, Qy)
    k = 1
    while (pow(p, k, r) - 1) % r != 0 and k <= 6:
        k += 1
    if k > 6:
        return None  # MOV not applicable for large embedding degree
    Fpk = GF(p**k, 'alpha')
    Ek = EllipticCurve(Fpk, [a, b])
    Gk = Ek(Gx, Gy)
    Qk = Ek(Qx, Qy)
    R = None
    cofactor = Ek.order() // r
    for _ in range(100):
        pt = Ek.random_point() * cofactor
        if pt != Ek(0) and pt.weil_pairing(Gk, r) != Fpk(1):
            R = pt
            break
    if R is None:
        return None
    a_pair = Gk.weil_pairing(R, r)
    b_pair = Qk.weil_pairing(R, r)
    # finite-field DLP: b = a^d
    d = b_pair.discrete_log(a_pair)
    return int(d % r)
```

</details>

**参考文献：** Menezes-Okamoto-Vanstone 1993；Frey-Rück（Tate）变体；`crypto.stanford.edu/pbc/notes/elliptic/movattack.html`。

---

## 扭曲安全性（Twist Security）与扭曲攻击

**扭曲曲线阶：** 若 `#E = p + 1 - t`（迹为 `t`），则二次扭曲的阶为 `#E' = p + 1 + t = p + 1 - #E + (p+1) ???`，具体为 `p+1+t`。检查 `twist_order = p + 1 + t = 2*(p+1) - #E`。

```python
def twist_order(p, E_order):
    # #E = p+1 - t => t = p+1 - #E => #E' = p+1 + t = 2*(p+1) - #E
    return 2*(p+1) - E_order
```

**何时存在漏洞：** 实现使用 Montgomery `x-only` ladder（例如 X25519）且不校验 `f(u)/B` 是否为 QR（二次剩余）—— 输入可能落在扭曲曲线上。如果 `twist_order` 光滑或含有小因子 `r`，发送扭曲曲线上阶为 `r` 的点，即可获知 `k mod r`。

**检查：** `factor(twist_order)` —— 如果其光滑或存在 `< 1e6` 的因子，且协议提供了 oracle（MAC/有效性判断），就按无效曲线变体 5 进行攻击。

**缓解措施：** 使用 twist-secure 曲线（`#E` 与 `#E'` 都含有大素因子，例如 Curve25519），校验 `is_on_curve` 或做 QR 检查，拒绝全零共享密钥（`RFC 7748`）。

**参考文献：** SafeCurves `safecurves.cr.yp.to/twist.html`；Bernstein 2006 扭曲攻击。

---

## GLV / CM 自同态泄漏（d=-3/-4）

**模式：** 曲线具有 CM 判别式 `d = -3`（`j=0`、`a=0`、`y^2=x^3+b`，六次扭曲，`E: y^2=x^3+b` 在 `p ≡ 1 mod 3` 时给出自同态 `phi: (x,y)->(zeta*x, y)`），或 `d=-4`（`j=1728`、`a=...`、`y^2=x^3+a*x`，四次扭曲，`phi: (x,y)->(-x, i*y)`，当 `p ≡ 1 mod 4` 时）。GLV 利用 `phi` 分解标量：`kP = k1*P + k2*phi(P)`，其中 `|k1|,|k2| ~ sqrt(n)`。

**CTF 相关性：**
- 如果题目通过时序/侧信道泄漏 `k1` 或 `k2`，或使用了有偏的 GLV 分解，可用格方法恢复 `k`。
- 如果 `d=-3` 曲线以较小常数复用 `zeta` 自同态，检查是否存在弱 `b`（较小的 `b` → 额外自同构）。
- 检测：`j==0` → `d=-3`；`j==1728` → `d=-4`；`a==0 and p%3==1` 或 `b==0 and p%4==1`。

```python
def has_glv_endomorphism(p, a, b):
    # j=0 => d=-3, j=1728 => d=-4
    if a == 0 and b != 0:
        # y^2 = x^3 + b, j=0
        return p % 3 == 1, "-3 (j=0, sextic)"
    if b == 0 and a != 0:
        # y^2 = x^3 + a*x, j=1728
        return p % 4 == 1, "-4 (j=1728, quartic)"
    # generic: compute j
    j = 1728 * (4*a**3) * pow(4*a**3 + 27*b*b, -1, p) % p if (4*a**3+27*b*b)%p!=0 else None
    if j == 0:
        return True, "-3"
    if j == 1728 % p:
        return True, "-4"
    return False, None
```

**参考文献：** Gallant-Lambert-Vanstone 2001；`d=-3/-4` 的 GLV 自同态。

---

## ECC 故障注入

**模式（Faulty Curves）：** ECC 计算过程中的比特翻转会泄漏私钥比特。

**攻击：** 比较正确与错误密文，逐比特恢复密钥：
```python
# Bit flip simulation: gmpy2.bit_flip(scalar, bit_i) or scalar ^ (1 << bit_i)
# For each key bit position:
# If fault at bit i changes output -> key bit i affects computation
# Binary distinguisher: faulty_output == correct_output -> bit is 0
```

---

## 通过 Pohlig-Hellman 求解 Clock 群 DLP（LACTF 2026）

**模式（the-clock）：** 单位圆群上的 Diffie-Hellman：x^2 + y^2 = 1 (mod p)。

**关键事实：**
- 群运算律：(x1,y1) * (x2,y2) = (x1*y2 + y1*x2, y1*y2 - x1*x2)
- **群阶 = p + 1（当 p ≡ 3 (mod 4)）**，以及 **p - 1（当 p ≡ 1 (mod 4)）** —— 即 `#E = p + 1` 恰好等价于 `-1` 是模 p 的二次非剩余。不要想当然假设 `p+1`；两种都试（点 (x,y) ↔ z = y + i·x，因此这是 `GF(p^2)^*` 中范数为 1 的子群）
- 同构于 GF(p^2)* 中范数为 1 的元素

**群运算：**
```python
def clock_mul(P, Q, p):
    x1, y1 = P
    x2, y2 = Q
    return ((x1*y2 + y1*x2) % p, (y1*y2 - x1*x2) % p)

def clock_pow(P, n, p):
    result = (0, 1)  # identity
    base = P
    while n > 0:
        if n & 1:
            result = clock_mul(result, base, p)
        base = clock_mul(base, base, p)
        n >>= 1
    return result
```

**恢复隐藏素数 p：**
```python
# Given points on the curve, p divides (x^2 + y^2 - 1)
from math import gcd
from functools import reduce
vals = [x**2 + y**2 - 1 for x, y in known_points]
p = reduce(gcd, vals)
# May need to remove small factors
```

**当 p+1 光滑时的攻击：**
```python
# 1. Recover p from points: gcd(x^2 + y^2 - 1) across known points
# 2. Factor p+1 into small primes
# 3. Pohlig-Hellman: solve DLP in each small subgroup, CRT combine
# 4. Compute shared secret, derive AES key (e.g., via MD5)
```

**识别：** 题目提到 "clock"、"circle"，或给出满足 x^2+y^2=1 的点。检查 `p+1` 和 `p-1` **两者**的光滑性（`p ≡ 3 mod 4` 给出 `p+1`，`p ≡ 1 mod 4` 给出 `p-1`）—— 断言 "p+1 not p-1" 会在 `p ≡ 1 (mod 4)` 情形下悄然失效。

---

## Ed25519 挠点侧信道（BearCatCTF 2026）

**模式（Curvy Wurvy）：** Ed25519 签名 oracle 按 `user_key = MASTER_KEY * uid mod l` 为每个用户派生密钥（其中 `l` 是 Ed25519 子群阶）。目标：通过 oracle 查询恢复 `MASTER_KEY`。

**该攻击利用了 Ed25519 的余因子 h=8：**
- 完整曲线阶 = `8*l`，但标量会模 `l` 约简
- 当 `MASTER_KEY * 2^t` 绕回 `l` 时，乘法会产生一个挠点分量，表现为 y 坐标的变化

**通过二进制分解提取密钥：**
```python
# Query sign(uid=3, 2^t) for t = 0..255
# S_t = (MASTER_KEY * 2^t mod l) * P3
# Check: does doubling S_t match S_{t+1}?

bits = []
for t in range(255):
    S_t = query_sign(3, 2**t)
    S_t1 = query_sign(3, 2**(t+1))
    doubled = point_double(S_t)
    # Wrap occurred if doubled.y != S_{t+1}.y (torsion shift)
    bits.append(0 if doubled.y == S_t1.y else 1)

# Reconstruct: MASTER_KEY ≈ l * (0.bit0 bit1 bit2 ...)_binary
# Try all 8 torsion corrections for exact value
```

**关键洞察：** Ed25519 的余因子造成了一个可观测的侧信道：当标量乘法绕过子群阶 `l` 时，结果会偏移一个挠点元素（8 个点之一）。通过查询 2 的幂并检查 y 坐标一致性，秘密标量的每一位都会泄漏。像 `ecpy` 这类做模 `l` 约简的库在用于多用户密钥派生方案时容易受此影响。

**检测：** 存在用户可控 UID 或乘数的 Ed25519 签名 oracle。密钥派生公式为 `key = master * uid mod l`。

---

## ECDSA Nonce 复用（BearCatCTF 2026）

**模式（Chatroom）：** secp256k1 上的 ECDSA 签名使用固定 nonce `k`。当两个签名共享相同的 `r` 值时，nonce 与私钥都可恢复。

**恢复过程：**
```python
from hashlib import sha256
from Crypto.Util.number import inverse

# Two signatures (r, s1) and (r, s2) with same r → same nonce k
h1 = int(sha256(msg1).hexdigest(), 16)
h2 = int(sha256(msg2).hexdigest(), 16)
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # secp256k1 order

# pow(a, -1, n) is stdlib Python 3.8+; Crypto.Util.number.inverse is fallback
k = ((h1 - h2) * pow(s1 - s2, -1, n)) % n
d = ((s1 * k - h1) * pow(r, -1, n)) % n  # private key
```

**关键洞察：** 多个 ECDSA 签名中出现相同的 `r` 值，意味着 nonce `k` 被复用。这与攻破 PlayStation 3 签名密钥的是同一类漏洞。始终检查签名数据集中是否存在重复的 `r` 值。

**检测：** 多个 ECDSA 签名具有相同的 `r` 分量。题目提到 "nonce"、"deterministic signing"，或提供签名 oracle。

---

## 利用 DSA Nonce 复用恢复私钥（VolgaCTF 2016）

**模式：** 两个共享同一 nonce k（相同 r 值）的 DSA（Digital Signature Algorithm）签名会泄漏私钥。原理上与 ECDSA nonce 复用相同，只是使用 DSA 特定的群参数。

```python
from Crypto.Util.number import inverse

# Two signatures (r, s1, H(m1)) and (r, s2, H(m2)) with same r
# pow(..., -1, q) is stdlib; Crypto.Util.number.inverse is fallback
k = ((H_m1 - H_m2) * pow(s1 - s2, -1, q)) % q
x = ((s1 * k - H_m1) * pow(r, -1, q)) % q  # private key
# Then forge signatures for arbitrary messages
```

**关键洞察：** DSA nonce 复用在原理上与 ECDSA nonce 复用完全相同。在任何 DSA/ECDSA 签名集合中寻找重复的 r 值。两者适用相同的恢复公式。

---

## DSA 有限 k 值暴力破解（ASIS CTF Finals 2016）

DSA 实现从受限空间生成 k（例如仅有 1024 种可能）。给定多个签名，暴力枚举 k 值并求解私钥。

```python
from Crypto.Util.number import inverse

def recover_dsa_key(signatures, q, g, p):
    """Recover DSA private key when k has limited possible values"""
    (r1, s1, h1), (r2, s2, h2) = signatures[0], signatures[1]

    # From DSA: s = k^-1 * (h + x*r) mod q, so x*r = k*s - h and
    # x = (k*s - h) * r^-1 mod q -- per signature, no linear system needed.
    for k1 in range(1, 1024):
        # Verify: r1 == (g^k1 mod p) mod q -- only depends on k1, so hoist it
        # out of the inner loop instead of re-running a modexp per (k1, k2).
        if pow(g, k1, p) % q != r1:
            continue
        x = ((k1 * s1 - h1) * pow(r1, -1, q)) % q  # stdlib pow; inverse() fallback
        # Confirm against the second signature before returning
        k2 = (h2 + x * r2) * pow(s2, -1, q) % q
        if pow(g, k2, p) % q == r2:
            return x
    return None
```

**关键洞察：** 标准的 DSA nonce 复用攻击要求 `k1 == k2`。当 k 值取自较小空间时，不需要 2×2 线性方程组：将两个 `x = (k*s - h)*r^-1` 交叉相乘只得到*一致性*条件 `(k1*s1 - h1)*r2 == (k2*s2 - h2)*r1`。每个 `k1` 只要满足 `r1 == (g^k1 mod p) mod q` 就已经直接确定了 `x`，因此只需暴力枚举 `k1`（1024 次模幂），而不是所有 `(k1,k2)` 组合（2^20 次模幂）。

---

## 通过 GCD 发现 ECC 共享素因子（ASIS CTF Finals 2016）

多个 ECC 公钥由一个存在缺陷的素数生成器生成，该生成器过滤 `prime % 3 == 2`，缩小了密钥空间，足以让共享因子出现。

```python
from math import gcd
from Crypto.Util.number import inverse

# Collect moduli from multiple ECC public keys
moduli = [key.n for key in public_keys]

# Find shared factors via pairwise GCD
for i in range(len(moduli)):
    for j in range(i + 1, len(moduli)):
        g = gcd(moduli[i], moduli[j])
        if 1 < g < moduli[i]:
            p = g
            q = moduli[i] // p
            print(f"Key {i} factored: p={p}, q={q}")
            # Now decrypt using recovered factors
```

**关键洞察：** 当素数生成器根据模条件排除素数时（例如 `p % 3 == 2`），缩小的密钥空间会大大增加独立生成的密钥之间出现 GCD 碰撞的概率。始终对多个公钥尝试两两 GCD。

---

## 通过在 k 生成中制造 MD5 碰撞恢复 DSA 密钥（CONFidence CTF 2017）

**模式：** 当 DSA nonce `k` 由 `MD5(prefix + counter)` 派生时，生成 MD5 前缀碰撞，迫使两个不同的 counter 值产生相同的 `k`，从而启用标准的 nonce 复用私钥恢复。

```python
# k = int(MD5("K = {n: " + str(counter) + ...))
# Use fastcoll to find MD5 collision on prefix "K = {n: "
# Two different counter values -> same MD5 -> same k -> nonce reuse

import subprocess
# Generate collision pair
subprocess.run(["fastcoll", "-p", prefix_file, "-o", "col1", "col2"])

# Get two signatures with same k (same r value)
sig1 = sign(msg1, counter1)  # uses MD5(prefix + counter1)
sig2 = sign(msg2, counter2)  # uses MD5(prefix + counter2) = same hash!

from Crypto.Util.number import inverse

# Standard DSA nonce reuse recovery (stdlib pow or Crypto.Util.number.inverse)
k = (hash1 - hash2) * pow(sig1.s - sig2.s, -1, q) % q
private_key = (sig1.s * k - hash1) * pow(sig1.r, -1, q) % q
```

**关键洞察：** 像 `fastcoll` 这样的 MD5 碰撞生成器可以从选定前缀产生哈希相同的输入对。当签名方案从可控数据的 MD5 哈希派生 nonce 时，制造碰撞就会产生 nonce 复用，从而可进行标准私钥恢复。

**参考文献：** CONFidence CTF 2017

---

## Ed25519 相同 Nonce 密钥恢复（hxp 2018）

**模式：** 一个 Ed25519 签名器以确定性 nonce 派生方式复用同一个私钥标量，但公钥在签名之间发生变化（故障注入或密钥材料被调包）。两个签名 `(R1, S1, h1)` 与 `(R2, S2, h2)` 共享 `a`，因此 `a = (S1 - S2) * inverse(h1 - h2) mod L`。

```python
from Crypto.Util.number import inverse

L = 2**252 + 27742317777372353535851937790883648493
# pow(..., -1, L) is stdlib; Crypto.Util.number.inverse is fallback
a = (S1 - S2) * pow(h1 - h2, -1, L) % L   # recovered scalar
```

**关键洞察：** Ed25519 是确定性的，但任何导致 `(r, k)` 与 `(H(privkey, msg))` 失步的实现缺陷都会产生经典的 nonce 复用。检查跨密钥轮换进行签名的实现 —— 标量在重新换钥后往往仍然存活。

**参考文献：** hxp CTF 2018 —— writeup 12561

---

## 奇异曲线 ECDLP 归约到加法/乘法群（hxp 2018）

**模式：** 题目发布了一条实际上是奇异的“椭圆曲线” —— 其判别式为零。通过求 `f(x) = x^3 + ax + b` 的二重根来计算奇异点。将曲线映射到加法群 `(GF(p), +)`（尖点 cusp）或乘法群 `GF(p)^*`（节点 node），在这些群中 DLP 很容易。

```python
# Find singular point r
P.<x> = PolynomialRing(GF(p))
f = x^3 + a*x + b
r = (f.derivative()).roots()[0][0]
# Shift curve so singularity is at origin
# Then map (x, y) -> (x - r) / y  for nodal singularity
```

**关键洞察：** 判别式 `-16(4a^3 + 27b^2)` 为零意味着曲线奇异。奇异曲线要么是尖点（映射到 `(GF(p), +)`），要么是节点（映射到 `GF(p)^*`）—— 两者的 DLP 都能在多项式时间内求解。

**参考文献：** hxp CTF 2018 —— writeup 12563

---

## X25519 低阶点 + 全零检查（RFC 7748）

Curve25519 的余因子为 8：群阶为 `8q`。X25519 会钳制标量（清除低 3 位，设置最高位），因此无论私钥是什么，小阶对端点总会产生全零共享密钥。RFC 7748 §6 规定实现可以拒绝全零 `K`（对所有字节做 OR，若为零则中止）；但许多实现没有这样做。CTF 模式：服务器跳过该检查，攻击者发送低阶 `u`，迫使 `K` 可预测。

```python
def x25519_clamped(sk: bytes) -> int:
    assert len(sk) == 32
    b = bytearray(sk)
    b[0] &= 0xF8   # clear low 3 bits -> multiple of cofactor 8
    b[31] &= 0x7F  # clear high bit
    b[31] |= 0x40  # set second-high bit
    return int.from_bytes(bytes(b), "little")

def is_all_zero(shared: bytes) -> bool:
    r = 0
    for byte in shared:
        r |= byte
    return r == 0  # constant-time shape, same as RFC 7748

# Triage: u = 0 and u = 1 are always small-order (orders 4 and 4).
# Full low-order set has 8 points of order dividing 8; enumerate others by
# scanning small u and keeping inputs whose X25519 output is all-zero for
# two independent clamped scalars (Sage: E = EllipticCurve(GF(2^255-19), [0,486662,0,1,0])).
LOW_ORDER_PROBES = (0, 1)
```

**工作流程：** 发送每个探测值 `u`（32 字节小端编码），为 ≤8 种可能输出分别派生 `KDF(K)` 候选（通常只有全零一种），与服务器的 MAC/密文/成功响应比对。如果服务器接受全零 `K`，1-2 次查询即可确定密钥。如果服务器中止，说明存在检查：转而针对非 Montgomery 路径尝试扭曲/无效曲线攻击。

**参考文献：** RFC 7748 §6-7；Kleppmann 的 curve25519 笔记（余因子/小子群）；Valenta 等 ePrint 2016/995（测量小子群 DH）。
