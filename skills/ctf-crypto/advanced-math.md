# CTF Crypto - 高级数学攻击

## 目录
- [椭圆曲线同源](#elliptic-curve-isogenies)
- [Pohlig-Hellman 攻击（弱 ECC）](#pohlig-hellman-attack-weak-ecc)
- [用于一般 DLP 的 Baby-Step Giant-Step](#baby-step-giant-step-for-general-dlp)
- [用 LLL 算法求解近似 GCD](#lll-algorithm-for-approximate-gcd)
- [通过 LLL 攻破 Merkle-Hellman 背包密码系统（ASIS 2014）](#merkle-hellman-knapsack-cryptosystem-via-lll-asis-2014)
- [Coppersmith 方法（相近私钥）](#coppersmiths-method-close-private-keys)
- [Coppersmith 方法（结构化素数，LACTF 2026）](#coppersmiths-method-structured-primes-lactf-2026)
- [Clock 群（x^2+y^2=1 mod p）DLP（LACTF 2026）](#clock-group-x2y21-mod-p-dlp-lactf-2026)
- [四元数 RSA](#quaternion-rsa)
- [GF(2)\[x\] 中的多项式运算](#polynomial-arithmetic-in-gf2x)
- [RSA 签名实现缺陷](#rsa-signing-bug)
- [非置换 S-box 碰撞攻击（Nullcon 2026）](#non-permutation-s-box-collision-attack-nullcon-2026)
- [GF(2)\[x\] 中的多项式 CRT（Nullcon 2026）](#polynomial-crt-in-gf2x-nullcon-2026)
- [Manger RSA 填充 Oracle 攻击（Nullcon 2026）](#mangers-rsa-padding-oracle-attack-nullcon-2026)
- [通过 CVP 的 LWE 格攻击（EHAX 2026）](#lwe-lattice-attack-via-cvp-ehax-2026)
- [非素数模数上的仿射密码（Nullcon 2026）](#affine-cipher-over-non-prime-modulus-nullcon-2026)
- [通过 GF(2) 线性代数求解自指 CRC（Google CTF 2017）](#introspective-crc-via-gf2-linear-algebra-google-ctf-2017)
- [用于稀疏/低汉明重量指数的 Baby-Step Giant-Step（SEC-T CTF 2017）](#baby-step-giant-step-for-sparselow-hamming-weight-exponents-sec-t-ctf-2017)
- [Hensel 引理：模 p^k 的多项式根提升（CONFidence CTF 2019 Teaser）](#hensels-lemma-polynomial-root-lifting-mod-pk-confidence-ctf-2019-teaser)

---

## 椭圆曲线同源

同源（isogeny）加密题目往往是**伪装的图遍历问题**：

**关键概念：**
- j-invariant 唯一标识曲线的同构类
- 由同源连接的曲线构成一张图（通常呈树状）
- 2 次同源：每个节点约有 3 个邻居（2 个子节点 + 1 个父节点）

**模多项式方法：**
- 相连的 j-invariant j₁、j₂ 满足 Φ₂(j₁, j₂) = 0
- 通过在有限域中计算 Φ₂(j, Y) 的根来寻找邻居
- 比计算实际的同源快得多

**同源图中的寻路：**
```python
# Height estimation via random walks to leaves
def estimate_height(j, neighbors_func, trials=100):
    min_depth = float('inf')
    for _ in range(trials):
        depth, curr = 0, j
        while True:
            nbrs = neighbors_func(curr)
            if len(nbrs) <= 1:  # leaf node
                break
            curr = random.choice(nbrs)
            depth += 1
        min_depth = min(min_depth, depth)
    return min_depth

# Find path between two nodes via LCA
def find_path(start, end):
    # Ascend from both nodes tracking heights
    # Find least common ancestor
    # Concatenate: path_up(start) + reversed(path_up(end))
    pass
```

**复乘（CM）曲线：**
- 判别式 D = f² · D_K，其中 D_K 为基本判别式
- 导子（conductor）f 决定树深度
- 留意特殊判别式：-163、-67、-43 等（类数为 1）

> ⚠️ **SIDH 已被攻破——当 p = 2^a·3^b ± 1 且辅助挠点像被公开时，不要使用 Φ₂ 游走。**
>
> 如果题目给出 `p = 2^a·3^b ± 1`，且公开数据包含 `φ_A(P3), φ_A(Q3)`（或 `φ_B(P2), φ_B(Q2)`），那么这是 SIDH/SIKE，而不是一般的同源火山。应使用 **Castryck-Decru** 攻击：`(2,2)-isogenies` 作用于 `E × E`，通过 **glue-and-split**（Kani 定理），而不是模多项式图搜索。参考 Sage 实现：`castryck_decru_shortcut.sage`（Castryck-Decru 2022，eprint 2022/975 与 2022/1283；SIKEp434 在单核上约 1 小时被攻破）。套路：猜一个 `3`-isogeny 步骤，构造辅助同源 `γ: E0 → X0`（基于已知的 `E0: y^2 = x^3 + 6x^2 + x` 自同态环，`(2i)^2 = [-4]`），构成 `X0 × E_B → Jac(H)`（亏格 2），应用 Richelot `(2,2)`-链；**当且仅当猜测正确时分裂**——oracle 迭代恢复三进制秘密位。

```python
# Detection: SIDH vs generic isogeny
def is_sidh_params(p):
    # p = 2^a * 3^b * f ± 1  (SIKEp434: 2^216*3^137-1)
    tmp = p + 1 if p % 2 == 1 else p - 1  # try ±1
    # strip powers of 2 and 3
    for pr in (2, 3):
        while tmp % pr == 0:
            tmp //= pr
    return tmp < 1000  # small cofactor f
# If is_sidh_params(p) and challenge publishes torsion images, STOP: run Castryck-Decru, not Φ2 walk.
```

<details><summary>Sage 备用方案（可选）-- Castryck-Decru glue-and-split 简析</summary>

```python
# Sage reference: castryck_decru_shortcut.sage (Wouter Castryck & Thomas Decru)
# https://github.com/WouterCastryck/Castryck-Decru-SageMath
from sage.all import GF, EllipticCurve

# E0: y^2 = x^3 + 6*x^2 + x  (j=287496), known endomorphism ring with 2i s.t. (2i)^2 = -4
# Auxiliary isogeny gamma = [u] + [v]*(2i)  of degree d = u^2 + 4*v^2
# Glue X0 x E_B -> Jac(H) via Kani's theorem, then Richelot (2,2)-isogeny chain
# Split test: Jac(H') splits as E x E' iff guess for next 3-isogeny step is correct
# Full attack loops over ternary digits of Bob's secret (x_i in {0,1,2})
print("Use castryck_decru_shortcut.sage: load('castryck_decru_shortcut.sage'); attack(E0, EB, P3_images)")
```

</details>

**CSIDH vs SIDH——类群作用，而非 SIDH 挠点：**

- **CSIDH：** 理想类群 `cl(O)` 在 `F_p` 上的超奇异曲线上的作用（`p = 4·l1·...·ln - 1`）。私钥是指数向量 `(e_i)`（对应理想 `l_i`）；公钥是 `E_A = [a]·E0`。没有辅助挠点——安全性依赖类群作用，而非 SIDH 挠点 oracle。困难问题：求 `a` 使 `E_A = [a]E0`。
- **Volcano / 普通同源游走逆向（RITSEC）：** 普通曲线构成以 `j-invariant` 和 `Φ_l(j1,j2)=0` 邻居为键的火山。如果题目给出 `l`-isogeny oracle 或没有 SIDH 挠点的 `j`-walk 步骤，那就是火山游走：通过从 `j` 出发沿 `Φ_l` 的根走并估计高度（随机游走到火山口/底部）来逆向，而不是 Castryck-Decru。
- **如何区分：** `p = 4*prod(l_i)-1` + 类群 / `l`-isogeny 术语 → CSIDH；`p = 2^a3^b±1` + `φ(P),φ(Q)` 像 → SIDH（已攻破）；一般性的 `Φ₂ walk` + `j-invariant` + 火山口/叶子术语 → 普通火山。

**参考文献：** Castryck-Decru eprint 2022/975 & 2022/1283；De Feo-Jao SIDH；Castryck et al. CSIDH (2018)；RITSEC volcano `j`-invariant walk。

## Pohlig-Hellman 攻击（弱 ECC）

对于阶光滑（含许多小素因子）的椭圆曲线：

```python
from sympy import factorint
from sympy.ntheory.modular import crt

def bsgs(g, h, p, order=None):
    from math import isqrt
    if order is None:
        order = p - 1
    m = isqrt(order) + 1
    table = {}
    power = 1
    for j in range(m):
        table[power] = j
        power = (power * g) % p
    factor = pow(g, -m, p)
    gamma = h
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = (gamma * factor) % p
    return None

def pohlig_hellman(g, h, p):
    order = p - 1
    factors = factorint(order)
    residues, moduli = [], []
    for prime, exp in factors.items():
        pe = prime ** exp
        cofactor = order // pe
        gi = pow(g, cofactor, p)
        hi = pow(h, cofactor, p)
        xi = bsgs(gi, hi, p, order=pe)
        residues.append(xi)
        moduli.append(pe)
    x, _ = crt(moduli, residues)
    return x

# For ECC: use ecdsa/py_ecc point multiplication instead of pow;
# factor curve order with factorint, then Pohlig-Hellman via BSGS on points
# Example for multiplicative group DLP: pohlig_hellman(g, h, p)
from sympy import factorint as _factorint
# E order: factor with sympy, then BSGS per subgroup (see ecc-attacks.md Smart/Pohlig)
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import *

# Factor curve order
E = EllipticCurve(GF(p), [a, b])
n = E.order()
factors = factor(n)

# Solve DLP in each small subgroup
partial_logs = []
for (prime, exp) in factors:
    # Compute subgroup generator
    cofactor = n // (prime ** exp)
    G_sub = cofactor * G
    P_sub = cofactor * P  # Target point

    # Solve small DLP
    d_sub = discrete_log(P_sub, G_sub, ord=prime**exp)
    partial_logs.append((d_sub, prime**exp))

# Combine with CRT
from sympy.ntheory.modular import crt
moduli = [m for (_, m) in partial_logs]
residues = [r for (r, _) in partial_logs]
private_key, _ = crt(moduli, residues)
```

</details>

## 用于一般 DLP 的 Baby-Step Giant-Step

**模式：** 以 O(sqrt(n)) 的时间与空间计算离散对数 `x`，满足 `g^x = h (mod p)`，其中 n 为群的阶。适用于任何循环群——模 p 乘法群、椭圆曲线或抽象群。与用于光滑阶群的 Pohlig-Hellman 结合，当 `p-1`（或群的阶）仅含小素因子时可解 DLP。

**Baby-step giant-step 算法：**

```python
from math import isqrt

def bsgs(g, h, p, order=None):
    """Baby-step giant-step: find x such that g^x = h (mod p).

    Time/space: O(sqrt(order)). For subgroups, pass the subgroup order.
    """
    if order is None:
        order = p - 1
    m = isqrt(order) + 1

    # Baby step: build table of g^j for j in [0, m)
    table = {}
    power = 1
    for j in range(m):
        table[power] = j
        power = (power * g) % p

    # Giant step: compute g^(-m), then check h * (g^(-m))^i
    factor = pow(g, -m, p)  # g^(-m) mod p
    gamma = h
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = (gamma * factor) % p
    return None  # No solution found (order was wrong)

# Example: ElGamal with smooth p-1 (MMA CTF 2015 "Alicegame")
# p-1 = 2 * 3^4 * 5 * 13 * 397 * 34703 * ... (all small factors)
# Pohlig-Hellman: solve DLP in each prime-power subgroup, combine with CRT
```

**完整的 Pohlig-Hellman + BSGS 流程：**

```python
from sympy.ntheory import factorint
from sympy.ntheory.modular import crt

def pohlig_hellman(g, h, p):
    """Solve g^x = h (mod p) when p-1 is smooth."""
    order = p - 1
    factors = factorint(order)  # {prime: exponent}

    residues = []
    moduli = []
    for prime, exp in factors.items():
        pe = prime ** exp
        # Project to subgroup of order prime^exp
        cofactor = order // pe
        gi = pow(g, cofactor, p)  # Generator of subgroup
        hi = pow(h, cofactor, p)  # Target in subgroup

        # Solve DLP in small subgroup via BSGS
        xi = bsgs(gi, hi, p, order=pe)
        if xi is None:
            return None
        residues.append(xi)
        moduli.append(pe)

    # Combine via CRT
    x, _ = crt(moduli, residues)
    assert pow(g, x, p) == h % p
    return x
```

**关键洞察：** 对阶为 q 的子群，BSGS 的运行时间为 O(sqrt(q))。Pohlig-Hellman 将完整 DLP 分解为子群 DLP。如果 `p-1 = q1^e1 * q2^e2 * ...` 且所有 qi 都很小，总代价为 O(sum(sqrt(qi^ei)))。一个 `p-1` 光滑（所有因子小于约 40 bits）的 1024-bit 素数可在数秒内求解。Sage 的 `discrete_log()` 会自动应用 Pohlig-Hellman + BSGS。

**何时识别：**
- 使用随机生成素数的 ElGamal、DSA 或 Diffie-Hellman——检查 `p-1` 是否光滑：在 Sage 中运行 `factor(p-1)`
- 曲线阶光滑的 ECC——同样方法，把模幂替换为点乘
- 题目每次连接都生成新参数——不断重试直到得到光滑素数
- 题目描述提到“弱参数”，或使用了可疑的小素数

**Sage 一行代码：** `discrete_log(Mod(h, p), Mod(g, p))` 自动处理一切。

**参考文献：** MMA CTF 2015 "Alicegame"、SEC-T CTF "Madlog"、Crypto CTF 2021 "RoHaLd"

---

## 用 LLL 算法求解近似 GCD

**模式（Grinch's Cryptological Defense）：** 服务器给出提示 `h_i = f * p_i + n_i`，其中 f 是 flag，p_i 是小素数，n_i 是小噪声。

**格构造：**
```python
from fpylll import IntegerMatrix, LLL

# Collect 3 hints from server
# h_i = f * p_i + n_i (noise is small)
# Construct lattice where short vector reveals primes

M = IntegerMatrix.from_matrix([
    [1, 0, 0, h1],
    [0, 1, 0, h2],
    [0, 0, 1, h3],
    [0, 0, 0, -1]  # Scaling factor
])
LLL.reduction(M)
# Short vector contains p1, p2, p3
# Recover f = (h1 - n1) / p1
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import *

# Collect 3 hints from server
# h_i = f * p_i + n_i (noise is small)
# Construct lattice where short vector reveals primes

M = matrix(ZZ, [
    [1, 0, 0, h1],
    [0, 1, 0, h2],
    [0, 0, 1, h3],
    [0, 0, 0, -1]  # Scaling factor
])

reduced = M.LLL()
# Short vector contains p1, p2, p3
# Recover f = (h1 - n1) / p1
```

</details>

## 通过 LLL 攻破 Merkle-Hellman 背包密码系统（ASIS 2014）

Merkle-Hellman 背包是一种已被攻破的非对称方案。给定公钥 P = [p0, ..., pn-1] 和密文 C（所选公钥元素之和），恢复二进制明文向量：

```python
from fpylll import IntegerMatrix, LLL

nbit = len(pubKey)
rows = [[0]*(nbit+1) for _ in range(nbit+1)]
for i in range(nbit):
    rows[i][i] = 1
    rows[i][nbit] = int(pubKey[i])
rows[nbit][nbit] = -int(encoded)
A = IntegerMatrix.from_matrix(rows)
LLL.reduction(A)

# Find row with last element == 0 and all others in {0, 1}
for row in A:
    if row[-1] == 0 and all(b in (0, 1) for b in row[:-1]):
        plaintext_bits = list(row[:-1])
        break
```

<details><summary>Sage 备用方案（可选）</summary>

```python
# Sage
nbit = len(pubKey)
A = Matrix(ZZ, nbit + 1, nbit + 1)

# Identity matrix in upper-left (tracks which elements are selected)
for i in range(nbit):
    A[i, i] = 1
    A[i, nbit] = pubKey[i]

# Target sum in bottom-right
A[nbit, nbit] = -int(encoded)

# LLL reduction finds short vector where last element is 0
res = A.LLL()

# Find row with last element == 0 and all others in {0, 1}
for row in res:
    if row[-1] == 0 and all(b in (0, 1) for b in row[:-1]):
        plaintext_bits = list(row[:-1])
        break
```

</details>

**关键洞察：** 将背包问题重新表述为最短向量问题后便迎刃而解。当最后一列为零时，LLL 约化后的基中包含一行即代表二进制明文。

## 通过 Howgrave-Graham 格的 Coppersmith（以 fpylll 为主）

纯 Python 的 Coppersmith——与 Sage 使用相同的 `fplll`，仅需 `uv`。显式保持 `X`，取 `beta=0.5`，做首一性检查 `lc==1`，否则用 `inv_lc`。`flatter` 对 `dim>100` 可选（`cargo install flatter`——约 26x 加速，仅 LLL）。

```python
from fpylll import IntegerMatrix, LLL
from sympy import Poly, symbols
import math

x = symbols("x")

def hg_matrix(f_coeffs, N, X, beta=0.5, m=4, t=None):
    """Howgrave-Graham lattice for f(x)=0 mod N, |x|<X.

    f_coeffs: [a0..ad] with ad==lc, monic required (lc==1) else scaled by inv_lc mod N.
    beta: fraction of N for the unknown divisor (0.5 for N=p*q, p~N^0.5).
    m, t: lattice params; dim = d*m+t, max degree = d*m+t-1.
    Shifts: x^j * N^{m-i} * f^i for i<m, j<d  and  x^j * f^m for j<t.
    Scales: column j multiplied by X^j (so row = coeffs of g(X*x)).
    Returns list-of-lists (d*m+t) x (d*m+t) scaled by X^j.
    dim>100: consider flatter -- fpylll primary still correct.
    """
    lc = f_coeffs[-1] % N
    if lc != 1:
        if math.gcd(lc, N) != 1:
            raise ValueError(f"lc={lc} not invertible mod N -- f must be monic")
        inv_lc = pow(lc, -1, N)
        f_coeffs = [(c * inv_lc) % N for c in f_coeffs]
    d = len(f_coeffs) - 1
    if d == 0:
        raise ValueError("f must have degree >=1")
    if t is None:
        t = d
    n = d * m + t
    # f^i as coefficient lists (least-significant first), integer coeffs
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
            poly = [0] * j + [c * pow_N for c in coeffs_fi]
            row = [0] * n
            for col, c in enumerate(poly):
                if col >= n:
                    break
                row[col] = c * pow(X, col)
            rows.append(row)
    coeffs_fm = f_pow[m]
    for j in range(t):
        poly = [0] * j + coeffs_fm[:]
        row = [0] * n
        for col, c in enumerate(poly):
            if col >= n:
                break
            row[col] = c * pow(X, col)
        rows.append(row)
    return rows
# pipeline: hg_matrix(f_coeffs,N,X,beta,m,t) -> IntegerMatrix -> LLL.reduction -> sympy Poly (beta=0.5, monic check)

def hg_small_roots(f_coeffs, N, X, beta=0.5, m=4, t=None):
    """Build HG lattice, LLL, extract integer roots via sympy Poly.

    Keeps X explicit, beta=0.5. Monic check inside hg_matrix.
    After LLL, each row h(y) with y=X*x gives G(x)=X^{deg} h(x/X).
    """
    rows = hg_matrix(f_coeffs, N, X, beta, m, t)
    B = IntegerMatrix.from_matrix(rows)
    LLL.reduction(B)  # delta=0.99 default; use float_type="mpfr" if precision issues
    ncols = B.ncols
    roots = set()
    for i in range(B.nrows):
        row = [int(B[i, j]) for j in range(ncols)]
        deg = ncols - 1
        while deg > 0 and row[deg] == 0:
            deg -= 1
        if deg == 0 and row[0] == 0:
            continue
        # G(x)=X^{deg} * h(x/X) = sum row[k] * X^{deg-k} * x^k
        coeffs = [row[k] * pow(X, deg - k) for k in range(deg + 1)]
        g = 0
        for c in coeffs:
            g = math.gcd(g, abs(c))
        if g > 1:
            coeffs = [c // g for c in coeffs]
        poly = Poly(sum(c * x**k for k, c in enumerate(coeffs)), x, domain="ZZ")
        for r, _ in poly.ground_roots().items():
            if r.is_Integer and abs(int(r)) < X:
                rv = int(r)
                if sum(c * pow(rv, idx, N) for idx, c in enumerate(f_coeffs)) % N == 0:
                    roots.add(rv)
    return sorted(roots)
```

## Coppersmith 方法（相近私钥）

**模式（Duality of Key）：** 两个 RSA 密钥对的 d1 近似等于 d2（差值很小）。

**攻击：**
```python
from fpylll import IntegerMatrix, LLL
from sympy import Poly, symbols
import math
x = symbols("x")
# hg_matrix defined above -- reuse here

# From e1*d1 == 1 mod phi and e2*d2 == 1 mod phi:
# d2 - d1 == (e1*e2)^(-1) * (e1 - e2) mod p
r = (pow(e1 * e2, -1, N) * (e1 - e2)) % N
# f(x) = x - r  (monic, lc==1) with root x0 = d2-d1
f_coeffs = [(-r) % N, 1]
X = 2**128
beta = 0.5
B = IntegerMatrix.from_matrix(hg_matrix(f_coeffs, N, X, beta, m=4, t=1))
LLL.reduction(B)
roots = hg_small_roots(f_coeffs, N, X, beta=0.5, m=4, t=1)
if roots:
    x_val = int(roots[0])
    p = math.gcd(int(r - x_val) % N, N)
    q = N // p
else:
    roots = []  # no root -- try larger m/t or adjust X/beta
```

<details><summary>Sage 备用方案（可选）</summary>

```python
# From e1*d1 == 1 mod phi and e2*d2 == 1 mod phi:
# d2 - d1 == (e1*e2)^(-1) * (e1 - e2) mod p

# Construct polynomial f(x) = (r - x) mod p where x = d2-d1
# Use Coppersmith small_roots() to find x

R.<x> = PolynomialRing(Zmod(N))
r = inverse_mod(e1*e2, N) * (e1 - e2) % N
f = r - x
roots = f.small_roots(X=2^128, beta=0.5)  # Adjust bounds
# x = d2 - d1, recover p from gcd(f(x), N)
```

</details>

## Coppersmith 方法（结构化素数，LACTF 2026）

**模式（six-seven-again）：** p = base + 10^k * x，其中 base 完全已知，x 很小。

**条件：** 对 e 次多项式，x < N^{1/e}（线性多项式约为 N^0.25）。

**攻击：**
```python
from fpylll import IntegerMatrix, LLL
import math
# hg_matrix / hg_small_roots defined above

# p = base + 10^k * x, so x == -base * (10^k)^{-1} (mod p)
# Since p | N, construct polynomial with root x mod N
inv_10k = pow(10**k, -1, N)
f_const = (base * inv_10k) % N  # f(x)= x + const, monic lc==1
f_coeffs = [f_const, 1]
X = 2**70
beta = 0.5
B = IntegerMatrix.from_matrix(hg_matrix(f_coeffs, N, X, beta, m=4, t=1))
LLL.reduction(B)
roots = hg_small_roots(f_coeffs, N, X, beta=0.5, m=4, t=1)
if roots:
    x_val = int(roots[0])
    p = base + 10**k * x_val
    q = N // p
else:
    roots = []  # no root -- try larger m/t or adjust X/beta
```

<details><summary>Sage 备用方案（可选）</summary>

```python
# p = base + 10^k * x, so x == -base * (10^k)^{-1} (mod p)
# Since p | N, construct polynomial with root x mod N
R.<x> = PolynomialRing(Zmod(N))
inv_10k = inverse_mod(10^k, N)
f = x + (base * inv_10k) % N  # Must be monic!
roots = f.small_roots(X=2^70, beta=0.5)
if roots:
    x_val = int(roots[0])
    p = base + 10^k * x_val
    q = N // p
```

</details>

**关键细节：**
- 多项式必须是首一的（首项系数为 1）——hg_matrix 会检查 lc==1，否则按 inv_lc mod N 缩放
- `beta=0.5` 表示我们要寻找 >= N^0.5 的因子
- `X` 参数是根大小的显式上界（例如 `2**128`、`2**70`）
- `m, t` 控制格维数 `d*m+t`；在边界与 dim>100 之间调整（可选 flatter）
- 适用于任何“部分已知素数”模式

## Clock 群（x^2+y^2=1 mod p）DLP（LACTF 2026）

**模式（the-clock）：** 单位圆群上的 Diffie-Hellman。

**群结构：**
```python
# Group law: (x1,y1) * (x2,y2) = (x1*y2 + y1*x2, y1*y2 - x1*x2)
# Identity: (0, 1)
# Inverse of (x, y): (-x, y)
# Group order: p + 1 (NOT p - 1!)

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

**p+1 光滑时的 Pohlig-Hellman：**
```python
order = p + 1
factors = factor(order)
# Standard Pohlig-Hellman in the clock group
# Solve d in each prime-power subgroup, CRT combine
```

**关键：** 群的阶是 p+1，同构于 GF(p²)* 中范数为 1 的元素。这不同于乘法群（阶为 p-1）和椭圆曲线（阶约为 p）。

## 四元数 RSA

**模式：** 使用 Z/nZ 上的 Hamilton 四元数代数进行 RSA 加密。明文被嵌入到四元数分量中，这些分量是 m、p、q 的线性组合，然后四元数矩阵取 e 次幂 mod n。

**密钥结构：**
```python
# Quaternion q = a0 + a1*i + a2*j + a3*k
# Components are linear in m, p, q:
a0 = m
a1 = m + α1*p + β1*q  # e.g., m + 3p + 7q
a2 = m + α2*p + β2*q  # e.g., m + 11p + 13q
a3 = m + α3*p + β3*q  # e.g., m + 17p + 19q

# 4x4 matrix representation:
# Row 0: [a0, -a1, -a2, -a3]
# Row 1: [a1,  a0, -a3,  a2]
# Row 2: [a2,  a3,  a0, -a1]
# Row 3: [a3, -a2,  a1,  a0]

# Ciphertext = first row of matrix^e mod n
```

**关键性质：** 对四元数 `q = s + v`（标量 + 向量），`q^k = s_k + t_k*v`——向量部分在求幂后保持**成比例**。这意味着虚分量的比值被保留：

`c1 : c2 : c3 = a1 : a2 : a3 (mod n)`

**分解 n（攻击）：**

```python
import math

# Extract quaternion components from ciphertext row [ct0, ct1, ct2, ct3]
# Row 0 = [c0, -c1, -c2, -c3], so negate last 3:
c0, c1, c2, c3 = ct[0], (-ct[1]) % n, (-ct[2]) % n, (-ct[3]) % n

# From ratio preservation: c1*a2 = c2*a1 (mod n), c1*a3 = c3*a1 (mod n)
# Substituting a_i = m + αi*p + βi*q and eliminating m between two equations:
# Result: A*p + B*q ≡ 0 (mod n=pq) => q|A, p|B

# For components a1=m+α1p+β1q, a2=m+α2p+β2q, a3=m+α3p+β3q:
# Eliminate m from (c1*a2=c2*a1) and (c1*a3=c3*a1):
A = (-(α1*c1 - α2*c2)*(c1-c3) + (α1*c1 - α3*c3)*(c1-c2)) % n
B = (-(β1*c1 - β2*c2)*(c1-c3) + (β1*c1 - β3*c3)*(c1-c2)) % n

# More concretely for coefficients [3,7], [11,13], [17,19]:
A = (-(11*c1-3*c2)*(c1-c3) + (17*c1-3*c3)*(c1-c2)) % n
B = (-(13*c1-7*c2)*(c1-c3) + (19*c1-7*c3)*(c1-c2)) % n

q_factor = math.gcd(A, n)  # gives q
p_factor = math.gcd(B, n)  # gives p
```

**分解后解密：**

在 F_p 上，四元数代数 H_p ≅ M_2(F_p)（Wedderburn 定理），因此四元数的乘法阶整除 p²-1。按如下方式解密：

```python
from sympy.ntheory.modular import crt
from Crypto.Util.number import long_to_bytes

# Group order for quaternions over F_p divides p²-1
d_p = pow(e, -1, p**2 - 1)
d_q = pow(e, -1, q**2 - 1)

# Decrypt mod p and mod q separately, then CRT
enc_mod_p = [[x % p for x in row] for row in enc_matrix]
enc_mod_q = [[x % q for x in row] for row in enc_matrix]
dec_p = matrix_pow(enc_mod_p, d_p, p)
dec_q = matrix_pow(enc_mod_q, d_q, q)

# CRT combine: dec_matrix[0][0] = m (the flag) via sympy.ntheory.modular.crt
m, _ = crt([p, q], [dec_p[0][0], dec_q[0][0]])
flag = long_to_bytes(m)
```

**为何有效：** “降维”在于四维四元数求幂可归约为二维递推（标量 + 向量模长），且向量部分的方向不变。这从密文直接泄漏比值 a1:a2:a3，从而实现分解。

**参考文献：** SECCON CTF 2023 "RSA 4.0"、0xL4ugh CTF "Reduced Dimension"

---

## GF(2)[x] 中的多项式运算

**CTF 密码中的关键运算：**
```python
def poly_add(a, b):
    """Addition in GF(2)[x] = XOR of coefficient integers."""
    return a ^ b

def poly_mul(a, b):
    """Carry-less multiplication in GF(2)[x]."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        b >>= 1
    return result

def poly_divmod(a, b):
    """Division with remainder in GF(2)[x]."""
    if b == 0:
        raise ZeroDivisionError
    deg_a, deg_b = a.bit_length() - 1, b.bit_length() - 1
    q = 0
    while deg_a >= deg_b and a:
        shift = deg_a - deg_b
        q ^= (1 << shift)
        a ^= (b << shift)
        deg_a = a.bit_length() - 1
    return q, a  # quotient, remainder
```

**应用：** GF(2)[x] 中的 CRT，用于从多项式余数中恢复秘密；类 Reed-Solomon 纠错。

---

## RSA 签名实现缺陷

**漏洞：** 签名时使用了错误的指数
- 正确：`sign = m^d mod n`（私钥指数）
- 缺陷：`sign = m^e mod n`（公钥指数）

**利用：**
```python
# If signature is m^e mod n, we can "encrypt" to verify
# and compute e-th root to forge signatures
from sympy import integer_nthroot

# For small e (e.g., 3), take e-th root if m^e < n
forged_sig, exact = integer_nthroot(message, e)
if exact:
    print(f"Forged signature: {forged_sig}")
```

---

## 非置换 S-box 碰撞攻击（Nullcon 2026）

**检测：** 检查 S-box 是否为置换：
```python
sbox = [...]  # 256 entries
if len(set(sbox)) < 256:
    from collections import Counter
    counts = Counter(sbox)
    for val, cnt in counts.items():
        if cnt > 1:
            colliders = [i for i in range(256) if sbox[i] == val]
            delta = colliders[0] ^ colliders[1]
            print(f"S[{hex(colliders[0])}] = S[{hex(colliders[1])}] = {hex(val)}, delta = {hex(delta)}")
```

**攻击：** 对每个密钥字节位置 k（0-15）：
1. 尝试全部 256 个值 v：加密两个在位置 k 处相差 `delta` 的明文
2. 当 `ct1 == ct2` 时：位置 k 处的 S-box 输入属于碰撞集合 `{c0, c1}`
3. 推导：`key[k] = v ^ round_const` 或 `key[k] = v ^ round_const ^ delta`
4. 每个字节有 2 路歧义 -> 共 2^16 = 65,536 个候选，本地暴力枚举

**总 oracle 查询数：** 16 x 256 + 1 = 4,097（参考密文 + 探测）。

**关键经验：**
- 即使 S-box 已简化，SAT/SMT 求解器对 15+ 轮的符号化 AES 也会超时
- 积分/平方攻击会失败，因为非置换 S-box 破坏了平衡性
- 在尝试复杂密码分析之前，务必先检查 S-box 是否非置换

---

## GF(2)[x] 中的多项式 CRT（Nullcon 2026）

**模式：** 服务器给出 `r = flag mod f`，其中 `f` 是 GF(2) 上的随机多项式。

**攻击：** 在多项式环 GF(2)[x] 中使用中国剩余定理：
1. 从服务器收集约 20 对 `(r_i, f_i)`（每个 `f_i` 是约 32-bit 的随机多项式）
2. 用多项式 GCD 筛选互素对
3. 应用 CRT 组合所有 i 的 `flag = r_i (mod f_i)`
4. 约 13-20 个互素的 32-bit 模数（合并后 >= 400 bits）即可唯一确定 flag

```python
def poly_crt(remainders, moduli):
    """CRT in GF(2)[x]: combine (r_i, f_i) pairs."""
    result, mod = remainders[0], moduli[0]
    for i in range(1, len(remainders)):
        g, s, t = poly_xgcd(mod, moduli[i])
        combined_mod = poly_mul(mod, moduli[i])
        result = poly_add(poly_mul(poly_mul(remainders[i], s), mod),
                         poly_mul(poly_mul(result, t), moduli[i]))
        result = poly_mod(result, combined_mod)
        mod = combined_mod
    return result, mod
```

---

## Manger RSA 填充 Oracle 攻击（Nullcon 2026）

**前提设置：**
- 密钥 `k < 2^64`（较小），RSA 模数 `n` 很大（1337+ bits）
- Oracle："invalid padding" = `decrypt < threshold`，"error" = `decrypt >= threshold`
- 由于 `k << n`，不存在模回绕

**攻击（简化版 Manger）：**
```python
# Phase 1: Find f1 where k * f1 >= threshold
f1 = 1
while oracle(encrypt(f1)) == "below":  # multiply ciphertext by f1^e mod n
    f1 *= 2
# f1/2 < threshold/k <= f1, so k is in [threshold/f1, threshold/(f1/2)]

from Crypto.Util.number import ceil_div

# Phase 2: Binary search for exact key
lo, hi = 0, threshold
while lo < hi:
    mid = (lo + hi) // 2
    f_test = ceil_div(threshold, mid + 1)  # f such that k*f >= threshold iff k > mid
    if oracle(encrypt(f_test)) == "above":
        hi = mid
    else:
        lo = mid + 1
key = lo  # ~64 queries for 64-bit key
```

**总查询数：** 约 128 次（阶段 1 用 64 次 + 阶段 2 用 64 次）。

---

## 通过 CVP 的 LWE 格攻击（EHAX 2026）

**模式（Dream Labyrinth）：** 以 Learning With Errors（LWE）恢复收尾的多层题目。秘密向量 `s` 属于 {-1, 0, 1}^n，公开矩阵 A，密文 `b = A*s + e (mod q)`。

**使用 fpylll 求解 LWE（CVP/Babai）：**
```python
from fpylll import IntegerMatrix, LLL, CVP, GSO
import numpy as np

q = 3329  # Common LWE modulus (Kyber uses this)
n = 256   # Secret dimension
m = 512   # Number of samples

# A is m×n matrix, b is m-vector, all mod q
# Construct lattice basis for CVP approach
# Lattice: rows of [q*I_m | 0] on top, [A^T | I_n] below
# Target: b

def solve_lwe_cvp(A, b, q, n, m):
    # Build lattice basis (m+n) × (m+n)
    dim = m + n
    B = IntegerMatrix(dim, dim)

    # Top m rows: q*I_m (ensures solutions mod q)
    for i in range(m):
        B[i, i] = q

    # Bottom n rows: A columns + identity
    for j in range(n):
        for i in range(m):
            B[m + j, i] = int(A[i][j])
        B[m + j, m + j] = 1

    # LLL reduce the basis
    LLL.reduction(B)

    # Target vector: (b | 0...0)
    target = [int(b[i]) for i in range(m)] + [0] * n

    # CVP via Babai's nearest plane (GSO.Mat.babai).
    # Exact alternative for small dims (<40): CVP.closest_vector(B, target).
    from fpylll import GSO
    M_gso = GSO.Mat(B)
    M_gso.update_gso()
    w = M_gso.babai(target)
    closest = B.multiply_left(w)

    # Extract secret from last n components
    s_candidate = [closest[m + j] for j in range(n)]

    # Project to ternary {-1, 0, 1}
    s = []
    for val in s_candidate:
        val_mod = val % q
        if val_mod == 0:
            s.append(0)
        elif val_mod == 1:
            s.append(1)
        elif val_mod == q - 1:
            s.append(-1)
        else:
            # Try closest ternary value
            s.append(min([-1, 0, 1], key=lambda t: abs((val_mod - t) % q)))
    return s

s = solve_lwe_cvp(A, b, q, n, m)
```

**关键：字节序陷阱。** 服务器可能将数据描述为 "big-endian"，但实际使用 little-endian（反之亦然）。如果 CVP 结果毫无意义，尝试交换秘密解释的字节序：
```python
# If server says big-endian but actually uses little-endian:
s_bytes_le = bytes([(v % 256) for v in s])  # little-endian
s_bytes_be = s_bytes_le[::-1]               # big-endian
# Try both interpretations for key derivation
```

**LWE 恢复后的密钥派生（常见套路）：**
```python
import hashlib
from Crypto.Cipher import AES

s_bytes = bytes([(v % 256) for v in s])

# Recover session nonce: XOR wrapped_nonce with hash of secret
session_nonce = bytes(a ^ b for a, b in
    zip(wrapped_nonce, hashlib.sha256(s_bytes).digest()[:16]))

# Derive AES key from secret + nonce
aes_key = hashlib.sha256(s_bytes + session_nonce).digest()

# Decrypt AES-GCM
cipher = AES.new(aes_key, AES.MODE_GCM, nonce=aes_nonce)
plaintext = cipher.decrypt_and_verify(ciphertext, tag)
```

**多阶段密码题目中的分层模式：**
- **第 1 层（几何）：** 从含噪距离测量重建点位置。使用最小二乘或带多种模型的三边测量。计算恢复点的凸包。
- **第 2 层（子空间）：** 在高维数据中寻找隐藏的低维子空间。候选向量的自点积可识别正确答案（自点积最小 = 最接近子空间）。
- **第 3 层（LWE）：** 从格问题恢复秘密向量。用 fpylll 的 CVP，并将结果投影到预期域（三进制、二进制等）。

**参考文献：** EHAX CTF 2026 "Dream Labyrinth"。相关：Kyber/CRYSTALS 格密码。

---

## 非素数模数上的仿射密码（Nullcon 2026）

**模式：** `c = A @ p + b (mod m)`，其中 A 是 nxn 矩阵，m 不一定为素数（例如 65）。

**选择明文攻击：**
1. 发送 n+1 个构造的输入，得到 n+1 个密文块
2. 差分攻击：`c_i - c_0 = A @ (p_i - p_0) (mod m)`
3. 构造差分矩阵 D（明文）和 E（密文）
4. 求解：`A = E @ D^{-1} (mod m)`，使用带 GCD 可逆性检查的 Gauss-Jordan
5. 恢复：`b = c_0 - A @ p_0 (mod m)`

**合数模数的 CRT 方法（推荐）：**
```python
def crt2(r1, m1, r2, m2):
    """CRT: x = r1 (mod m1) and x = r2 (mod m2)"""
    m1_inv = pow(m1, -1, m2)
    t = ((r2 - r1) * m1_inv) % m2
    return (r1 + m1 * t) % (m1 * m2)

def gauss_elim(A, b, mod):
    """Gaussian elimination over Z/modZ. A=matrix, b=vector, returns solution x."""
    n = len(b)
    M = [list(A[i]) + [b[i]] for i in range(n)]  # augmented matrix
    for col in range(n):
        pivot = next((r for r in range(col, n) if M[r][col] % mod), None)
        if pivot is None: continue
        M[col], M[pivot] = M[pivot], M[col]
        inv = pow(M[col][col], -1, mod)
        M[col] = [x * inv % mod for x in M[col]]
        for r in range(n):
            if r != col and M[r][col] % mod:
                f = M[r][col]
                M[r] = [(M[r][j] - f * M[col][j]) % mod for j in range(n + 1)]
    return [M[i][n] % mod for i in range(n)]

# For m=65=5x13: Gaussian elimination in GF(5) and GF(13) separately
A5, b5 = A % 5, rhs % 5
A13, b13 = A % 13, rhs % 13
x5 = gauss_elim(A5, b5, mod=5)
x13 = gauss_elim(A13, b13, mod=13)
x = [crt2(x5[i], 5, x13[i], 13) for i in range(len(x5))]
```

---

## 通过 GF(2) 线性代数求解自指 CRC（Google CTF 2017）

**模式：** 寻找一个 ASCII 字符串，其 CRC-N 值等于该字符串本身（自指 CRC）。将 CRC 建模为 GF(2) 上的线性函数，并求解所得方程组。

```python
# CRC is linear over GF(2): CRC(a XOR b) = CRC(a) XOR CRC(b)
# Goal: find x where CRC(x) = x (as ASCII hex)
# 1. Compute CRC of all-zeros baseline
# 2. For each bit position, compute the CRC difference (remainder)
# 3. Set up GF(2) linear system: CRC(x) XOR x = 0
# 4. Solve with Gaussian elimination over GF(2)
from sympy import Matrix
from sympy.polys.domains import GF as SymGF

F = SymGF(2)
# Build matrix where each column represents flipping one bit
# Rows represent the CRC output bits XOR input bits
M = Matrix.zeros(n_bits, n_bits)
# ... fill with CRC remainders (0/1 entries) ...
# Solve: use sympy rref or gauss_jordan over GF(2)
# solution = M.gauss_jordan_solve(target_vector)  # or custom GF(2) elimination
# Example helper:
def solve_gf2(M, b):
    # M: sympy Matrix over GF(2), b: column vector
    aug = M.row_join(b)
    rref, pivots = aug.rref(iszerofunc=lambda x: x % 2 == 0, simplify=True)
    # Extract solution (assumes unique)
    sol = [int(rref[i, -1] % 2) for i in range(len(pivots))]
    return sol
solution = solve_gf2(M, target_vector)
```

<details><summary>Sage 备用方案（可选）</summary>

```python
# CRC is linear over GF(2): CRC(a XOR b) = CRC(a) XOR CRC(b)
# Goal: find x where CRC(x) = x (as ASCII hex)
# 1. Compute CRC of all-zeros baseline
# 2. For each bit position, compute the CRC difference (remainder)
# 3. Set up GF(2) linear system: CRC(x) XOR x = 0
# 4. Solve with Gaussian elimination over GF(2)
from sage.all import *
F = GF(2)
# Build matrix where each column represents flipping one bit
# Rows represent the CRC output bits XOR input bits
M = Matrix(F, n_bits, n_bits)
# ... fill with CRC remainders ...
solution = M.solve_right(target_vector)
```

</details>

**关键洞察：** CRC 是 GF(2) 上的线性函数。自指约束 CRC(x)=x 变成 GF(2) 上的线性方程组，可用高斯消元求解。ASCII 约束要求选择自由变量，使所有字节都位于可打印范围内。

**参考文献：** Google CTF 2017

---

## 用于稀疏/低汉明重量指数的 Baby-Step Giant-Step（SEC-T CTF 2017）

**模式：** 已知指数具有低汉明重量的 DLP——例如 128-bit 指数中至多设置了 k=11 个 bit。将指数拆成两半 `e = e1 * 2^64 + e2`。为所有设置 ⌊k/2⌋ = 5 个 bit 的 `e1` 值预计算 baby steps，然后对设置 ⌈k/2⌉ = 6 个 bit 的所有 `e2` 值做 giant steps。

**复杂度：** `C(128, 5) ≈ 10^8` 个 baby steps + `C(128, 6) ≈ 10^9` 个 giant steps——远少于 `O(2^128)` 暴力破解或 `O(2^64)` 标准 BSGS。

```python
from itertools import combinations
from math import comb

# Parameters: g^x = a (mod p), x has at most k=11 bits set in 128 bits
# Split: x = x1 * 2^64 + x2, where x1 has 5 bits set, x2 has 6 bits set
half = 64
k_low, k_high = 5, 6

# Baby step: g^(x1 * 2^64) for all x1 with k_low bits set
baby = {}
for bit_positions in combinations(range(half), k_low):
    x1 = sum(1 << b for b in bit_positions)
    val = pow(g, x1 * (2**half), p)
    baby[val] = x1

# Giant step: check if a * g^(-x2) is in baby table
# a = g^x = g^(x1*2^64) * g^x2, so g^(x1*2^64) = a * g^(-x2)
g_inv = pow(g, -1, p)
for bit_positions in combinations(range(half), k_high):
    x2 = sum(1 << b for b in bit_positions)
    candidate = (a * pow(g_inv, x2, p)) % p
    if candidate in baby:
        x1 = baby[candidate]
        x = x1 * (2**half) + x2
        assert pow(g, x, p) == a
        print(f"Found exponent: {x}")
        break
```

**验证：**
```python
# Check Hamming weight of recovered exponent
assert bin(x).count('1') <= 11
```

**关键洞察：** 仅设置 k 个 bit 的稀疏指数 DLP 可用中间相遇攻击：每一半使用 `C(n, k/2)` 个条目，将复杂度从 `O(2^k)` 降到 `O(C(n, k/2))`。对 128 bits 中的 k=11，约为 10^8 对 2^128。始终检查题目是否泄漏或约束了指数的汉明重量。

**参考文献：** SEC-T CTF 2017

---

## Hensel 引理：模 p^k 的多项式根提升（CONFidence CTF 2019 Teaser）

**模式（Bro, do you even lift?）：** 题目给出多项式 `P(x)`，其模 `N = p^k` 的唯一根即 flag，其中 `p` 是已知小素数，`k` 很大（例如 `p ~ 2^16`、`k = 100`）。在 `p^k` 上暴力枚举毫无希望，但 Hensel 引理可通过牛顿迭代把模 `p` 的任意单根提升为模 `p^k` 的唯一根：已知 `P(r) ≡ 0 mod p^i`，提升为 `r' = r - P(r) * inverse(P'(r), p) mod p^(i+1)`。每一步都要对 `mod p^(i+1)` 取模以约去中间值，否则整数会指数级膨胀。

```python
from sympy import Poly, symbols
x = symbols('x')
pol = Poly(..., x, domain='ZZ')  # polynomial with huge coefficients
p     = 35671
k     = 100

# Step 1: roots mod p (small, enumerable)
roots_p = [r for r in range(p) if pol(r) % p == 0]

# Step 2: Newton lift to p, p^2, ..., p^k
def hensel_lift(pol, root, p, k):
    dpol = pol.derivative()
    r = root
    mod = p
    for i in range(1, k):
        mod_next = mod * p
        # r' = r - P(r) * inverse(P'(r), p) mod p^(i+1)
        inv = pow(int(dpol(r)) % p, -1, p)
        r = (r - int(pol(r)) * inv) % mod_next
        mod = mod_next
    return r

flag_int = hensel_lift(pol, roots_p[0], p, k)
```

**关键洞察：** 任何多项式方程 `P(x) ≡ 0 mod p^k`，只要 `p` 较小且 `p` 不整除 `P'(root)`，都可归约为枚举模 `p` 的根（代价低）加上 `k - 1` 次牛顿式提升。每次提升都需要*在每一步对 `p^(i+1)` 取模约去中间值*——Sage 天真的 `solve_right` 或不做约化的迭代会寸步难行，因为 `P(r)` 会增长为巨大的整数。适用于任何 `N = p^k`，更一般地 `N = prod(p_i^{k_i})`，只需对每个素数幂因子独立提升再用 CRT 重组。
