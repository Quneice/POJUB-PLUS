# CTF Crypto - 奇异代数结构

## 目录
- [辫群 DH —— Alexander 多项式的乘法性（DiceCTF 2026）](#braid-group-dh--alexander-polynomial-multiplicativity-dicectf-2026)
- [带部分输出的单调函数求逆](#monotone-function-inversion-with-partial-output)
- [热带半环残差攻击（BearCatCTF 2026）](#tropical-semiring-residuation-attack-bearcatctf-2026)
- [Paillier 密码系统攻击（SECCON 2015）](#paillier-cryptosystem-attack-seccon-2015)
- [带螺旋交织的 Hamming 码纠错（Sharif CTF 2016）](#hamming-code-error-correction-with-helical-interleaving-sharif-ctf-2016)
- [ElGamal 通用重加密（Sharif CTF 2016）](#elgamal-universal-re-encryption-sharif-ctf-2016)
- [通过密文因式分解绕过 Paillier Oracle 大小限制（BSidesSF 2025）](#paillier-oracle-size-bypass-via-ciphertext-factoring-bsidessf-2025)
- [格式保留加密 Feistel 暴力破解（BSidesSF 2026）](#format-preserving-encryption-feistel-brute-force-bsidessf-2026)
- [二十面体对称群密码（BSidesSF 2026）](#icosahedral-symmetry-group-cipher-bsidessf-2026)
- [Goldwasser-Micali 密文复制 Oracle（BSidesSF 2026）](#goldwasser-micali-ciphertext-replication-oracle-bsidessf-2026)
- [ForkAES-5-2-2 反射差分（BSidesSF 2026）](#forkaes-5-2-2-reflective-differential-bsidessf-2026)
- [GhostBlood —— 有缺陷的 ChaCha ARX 旋转（BSidesSF 2026）](#ghostblood--faulty-chacha-arx-rotate-bsidessf-2026)

---

## 辫群 DH —— Alexander 多项式的乘法性（DiceCTF 2026）

**模式（Plane or Exchange）：** 建立在数学辫（braid）之上的 Diffie-Hellman 密钥交换。公钥通过将私有辫与公开信息连接，再用类 Reidemeister 变换打乱得到。共享密钥 = `sha256(normalize(calculate(connect(my_priv, their_pub))))`。`calculate()` 函数计算辫的 Alexander 多项式。

**协议结构：**
```python
import sympy as sp
import hashlib

t = sp.Symbol('t')

def compose(p1, p2):
    return [p1[p2[i]] for i in range(len(p1))]

def inverse(p):
    inv = [0] * len(p)
    for i, j in enumerate(p):
        inv[j] = i
    return inv

def connect(g1, g2):
    """Concatenate two braids with a swap at the junction."""
    x1, o1 = g1
    x2, o2 = g2
    l = len(x1)
    new_x = list(x1) + [v + l for v in x2]
    new_o = list(o1) + [v + l for v in o2]
    # Swap at junction
    new_x[l-1], new_x[l] = new_x[l], new_x[l-1]
    return (new_x, new_o)

def sweep(ap):
    """Compute winding number matrix from arc presentation."""
    l = len(ap)
    current_row = [0] * l
    matrix = []
    for pair in ap:
        c1, c2 = sorted(pair)
        diff = pair[1] - pair[0]
        s = 1 if diff > 0 else (-1 if diff < 0 else 0)
        for c in range(c1, c2):
            current_row[c] += s
        matrix.append(list(current_row))
    return matrix

def mine(point):
    x, o = point
    return sweep([*zip(x, o)])

def calculate(point):
    """Compute Alexander polynomial from braid."""
    mat = sp.Matrix([[t**(-x) for x in y] for y in mine(point)])
    return mat.det(method='bareiss') * (1 - t)**(1 - len(point[0]))

def normalize(calculation):
    """Convert Laurent polynomial to standard form."""
    poly = sp.expand(sp.simplify(calculation))
    all_exp = [term.as_coeff_exponent(t)[1] for term in poly.as_ordered_terms()]
    min_exp = min(all_exp)
    poly = sp.expand(sp.simplify(poly * t**(-min_exp)))
    if poly.coeff(t, 0) < 0:
        poly *= -1
    return poly

# Key exchange:
# alice_pub = scramble(connect(pub_info, alice_priv), 1000)
# bob_pub = scramble(connect(pub_info, bob_priv), 1000)
# shared = sha256(str(normalize(calculate(connect(alice_priv, bob_pub)))))
```

**致命漏洞 —— Alexander 多项式的乘法性：**

Alexander 多项式在辫拼接下满足 `Δ(β₁·β₂) = Δ(β₁) × Δ(β₂)`。这使得该方案是阿贝尔的（可交换）：

```python
# Eve computes shared secret from public values only:
calc_pub = normalize(calculate(pub_info))
calc_alice = normalize(calculate(alice_pub))
calc_bob = normalize(calculate(bob_pub))

# Recover Alice's private polynomial
calc_alice_priv = sp.cancel(calc_alice / calc_pub)  # exact division

# Shared secret = calc(alice_priv) * calc(bob_pub) = calc(bob_priv) * calc(alice_pub)
shared_poly = normalize(sp.expand(calc_alice_priv * calc_bob))
shared_hex = hashlib.sha256(str(shared_poly).encode()).hexdigest()

# Decrypt XOR stream cipher
key = bytes.fromhex(shared_hex)
while len(key) < len(ciphertext):
    key += hashlib.sha256(key).digest()
plaintext = bytes(a ^ b for a, b in zip(ciphertext, key))
```

**大矩阵的计算技巧：**

直接对有理函数矩阵（例如 30×30、元素为 `t^(-w)`）使用 sympy 的 Bareiss 算法非常缓慢。先清除分母：

```python
# Winding numbers range from w_min to w_max (e.g., -1 to 5)
# Multiply all entries by t^w_max to get polynomial matrix
k = max(abs(w) for row in winding_matrix for w in row)
n = len(winding_matrix)

# Original: M[i][j] = t^(-w[i][j])
# Scaled:   M'[i][j] = t^(k - w[i][j])  (all non-negative powers)
mat_poly = sp.Matrix([[t**(k - w) for w in row] for row in winding_matrix])
det_scaled = mat_poly.det(method='bareiss')  # Much faster!

# Recover true determinant: det(M) = det(M') / t^(k*n)
det_true = sp.cancel(det_scaled / t**(k * n))
# Then: (1-t)^(n-1) divides det_true (topological property)
result = sp.cancel(det_true * (1 - t)**(1 - n))
```

**验证 —— 回文性质：**
所有合法的 Alexander 多项式都是回文的（系数正读和反读相同）。可将其用作中间结果的合理性检查：
```python
def is_palindromic(poly, var=t):
    coeffs = sp.Poly(poly, var).all_coeffs()
    return coeffs == coeffs[::-1]
```

**何时识别：** 题目提到辫、结、置换对、绕数（winding number）、Reidemeister 变换或“拓扑密钥交换”。关键的数学洞察是：Alexander 多项式虽然是强大的结/辫不变量，但它是乘法性的，因此从根本上不适合作为 Diffie-Hellman 的单向函数。

**关键教训：**
- **Diffie-Hellman 需要非阿贝尔意义上的困难性。** 如果用于共享密钥的不变量在群运算下是乘法/可交换的，Eve 就能仅凭公开值计算出来。
- **打乱（Reidemeister 变换）没有帮助** —— Alexander 多项式是不变量，因此打乱后的辫产生相同的多项式。
- **大型符号行列式** 需要通分技巧：乘以 `t^k` 得到多项式，计算行列式后再除回去。

**参考：** DiceCTF 2026 "Plane or Exchange"

---

## 带部分输出的单调函数求逆

**模式：** 将 flag 转换为一个实数，通过可逆/单调函数（例如迭代映射、螺旋）变换，然后输出中的部分数字被掩码/擦除。恢复被掩码的数字以进行求逆并得到 flag。

**识别：**
- 输出是一个高精度十进制数，其中部分数字被替换为 `?`
- 变换是平滑/单调的（可通过求根求逆）
- Flag 格式把输入限制在很窄的范围内
- 题目提示如“暴力破解行不通”或“二分查找”

**关键洞察：** 对于单调函数 `f`，已知 flag 格式（例如 `0xL4ugh{...}`）会把输出限制在一个极小的区间内。许多“未知”的输出数字实际上在所有合法输入下都是**固定**的，可以立即确定。

**攻击：逐级数字恢复**

1. **确定固定数字：** 对所有合法 flag 计算 `f(flag_min)` 和 `f(flag_max)`。两个输出中相同的数字无论 flag 内容如何都是固定的。

2. **顺序细化：** 逐个确定剩余的未知数字（贡献最大的优先）。对每个候选值（0-9），求 `f` 的逆并检查结果是否是合法 flag（ASCII、格式正确）。

3. **验证：** 正确的数字会产生可读的 ASCII 文本；错误的数字会在 flag 中产生乱码字节。

```python
import mpmath

# Match SageMath's RealField(N) precision exactly:
# RealField(256) = 256-bit MPFR mantissa
mpmath.mp.prec = 256  # BINARY precision (not decimal!)
# For decimal: mpmath.mp.dps = N sets decimal places

phi = (mpmath.mpf(1) + mpmath.sqrt(mpmath.mpf(5))) / 2

def forward(x0):
    """The challenge's transformation (e.g., iterated spiral)."""
    x = x0
    for i in range(iterations):
        r = mpmath.mpf(i) / mpmath.mpf(iterations)
        x = r * mpmath.sqrt(x*x + 1) + (1 - r) * (x + phi)
    return x

def invert(y_target, x_guess):
    """Invert via root-finding (Newton's method)."""
    def f(x0):
        return forward(x0) - y_target
    return mpmath.findroot(f, x_guess, tol=mpmath.mpf(10)**(-200))

# Hierarchical search: determine unknown digits sequentially
masked = "?7086013?3756162?51694057..."
unknown_positions = [0, 8, 16, 25, 33, ...]

# Step 1: Fix digits that are constant across all valid flags
# (compute forward for min/max valid flag, compare)

# Step 2: For each remaining unknown (largest positional weight first):
for pos in remaining_unknowns:
    for digit in range(10):
        # Set this digit, others to middle value (5)
        output_val = construct_number(known_digits | {pos: digit})
        x_inv = invert(output_val, x_guess=0.335)
        flag_int = int(x_inv * mpmath.power(10, flag_digits))
        flag_bytes = flag_int.to_bytes(30, 'big')

        # Check: starts with prefix? Ends with suffix? All ASCII?
        if is_valid_flag(flag_bytes):
            known_digits[pos] = digit
            break
```

**为什么有效：** 每个未知数字影响输出数字中的不同十进制位。最大的未知数字（最靠前的位置）使求逆后的值偏移最多，决定 flag 的若干字节。确定它之后再处理下一个未知数字会揭示更多字节。总工作量：`10 * num_unknowns` 次求逆（线性，而非指数级）。

**精度匹配：** SageMath 的 `RealField(N)` 使用 N 位尾数的 MPFR。在 mpmath 中应设置 `mp.prec = N`（而不是 `mp.dps`）。最后几位输出数字对精度敏感，只有正确的二进制精度才能匹配。

**导数分析：** 对于螺旋型映射 `x → r*sqrt(x²+1) + (1-r)*(x+φ)`，每步导数为 `r*x/sqrt(x²+1) + (1-r) ≈ 1`，因此在全部 81 次迭代中总导数保持在 1 附近。这意味着求逆过程中精度得以保持 —— 67 位已知输出数字可提供约 67 位输入精度。

**参考：** 0xL4ugh CTF "SpiralFloats"

---

## 热带半环残差攻击（BearCatCTF 2026）

**模式（Tropped）：** 使用热带矩阵（min-plus 代数）进行 Diffie-Hellman 密钥交换。每字符的共享密钥与加密后的 flag 进行 XOR。

**热带代数：**
- 加法 = `min(a, b)`
- 乘法 = `a + b`
- 矩阵乘法：`(A*B)[i,j] = min_k(A[i,k] + B[k,j])`

**热带残差法可从公开数据中恢复共享密钥：**
```python
def tropical_residuate(M, Mb, aM, n):
    """Recover shared secret from public matrices.
    M = public matrix, Mb = M*b (Bob's public), aM = a*M (Alice's public)
    """
    # Right residual: b*[j] = max_i(Mb[i] - M[i][j])
    b_star = [max(Mb[i] - M[i][j] for i in range(n)) for j in range(n)]
    # Shared secret: aMb = min_j(aM[j] + b*[j])
    aMb = min(aM[j] + b_star[j] for j in range(n))
    return aMb

# Decrypt per-character: key = aMb % 32; plaintext = key ^ ciphertext
for i, enc_char in enumerate(encrypted):
    key = shared_secret % 32
    plaintext_char = chr(key ^ ord(enc_char))
```

**关键洞察：** 热带 DH 被攻破，是因为 min-plus 半环缺少消去律 —— 给定 `M` 和 `M*b`，其“残差” `b*` 可以直接通过 `max(Mb[i] - M[i][j])` 计算出来。与标准 DH 中恢复 `b`（从 `g^b` 出发）很困难不同，热带残差法恢复了 `b` 效果的足够信息以计算共享密钥。这使得热带矩阵 DH 对任何矩阵大小都不安全。

**检测：** 题目提到 “tropical”、“min-plus”、“exotic algebra”，或用 `min` 和 `+` 自定义矩阵乘法。

---

## Paillier 密码系统攻击（SECCON 2015）

Paillier 密码系统是一种同态加密方案，其中 `c = g^m * r^n mod n^2`。当给出涉及 c、o、h 值的 oracle 方程时：

1. **恢复 n：** 计算下界 `sqrt(max(c, o, h))` 以近似 n，然后对附近的值进行暴力搜索
2. **验证 n：** 检查方程 `h = (c * o) % (n^2)` 是否正确
3. **分解 n：** 使用标准方法（例如 factordb）求 p、q
4. **解密：** 应用 Paillier 解密：

```python
from sympy import lcm, mod_inverse

# n = p * q (factored)
lam = lcm(p - 1, q - 1)  # Carmichael function
n2 = n * n

def L(x):
    return (x - 1) // n

# Compute mu
g_lam = pow(g, lam, n2)
mu = mod_inverse(L(g_lam), n)

# Decrypt
c_lam = pow(c, lam, n2)
m = (L(c_lam) * mu) % n
```

**关键洞察：** Paillier 在 mod n^2 下运算，因此密文值比 RSA 大得多。同态性质 `E(m1) * E(m2) = E(m1 + m2)` 可能泄露明文之间的关系。

---

## 带螺旋交织的 Hamming 码纠错（Sharif CTF 2016）

当数据使用 Hamming(31,26) 码并配合螺旋扫描交织进行保护时：

1. **确定矩阵维度：** 暴力枚举宽/高（30x30 搜索空间），测试哪些维度能产生合法的 Hamming 码字
2. **按螺旋模式读取数据：** 从交织矩阵中沿对角线提取比特
3. **应用 Hamming 校验：** 将码字乘以校验矩阵 H 以检测/纠正错误

```python
import numpy as np

def check_hamming(codeword, H):
    """Syndrome = H * c^T; zero syndrome means valid codeword"""
    syndrome = np.dot(H, codeword) % 2
    return np.all(syndrome == 0)

# Brute-force dimensions
for w in range(1, 31):
    for h in range(1, 31):
        # Reshape data into w x h matrix
        matrix = data[:w*h].reshape(h, w)
        # Read diagonals (helical scan)
        bits = read_helical(matrix)
        # Check if bits form valid Hamming codewords
        if validate_hamming_stream(bits, H):
            print(f"Dimensions: {w}x{h}")
```

**关键洞察：** 当起始位置未知时，尝试 8 种不同的比特对齐偏移。合法的 Hamming 码字乘以校验矩阵后的伴随式为 0。

---

## ElGamal 通用重加密（Sharif CTF 2016）

给定类 ElGamal 密文元组 (a, b, c, d) = (g^r, h^r, g^s, m*h^s)，在不知道私钥的情况下生成另一个有效的密文，使其解密为相同消息：

变换指数 r -> 2r, s -> r+s：

```python
def reencrypt(a, b, c, d, p):
    return [
        (a * a) % p,    # g^(2r)
        (b * b) % p,    # h^(2r)
        (a * c) % p,    # g^(r+s)
        (d * b) % p     # m*h^(r+s)
    ]
```

**关键洞察：** ElGamal 的同态性质允许通过相乘各分量来重随机化密文。指数之间的关系必须保持一致：两对分量必须共享相同的指数偏移。

---

## 通过密文因式分解绕过 Paillier Oracle 大小限制（BSidesSF 2025）

当 Paillier 解密 oracle 拒绝超过大小限制的消息（例如 >2000 位）时，利用同态性质将加密的 flag 分解成更小的片段：

1. **Paillier 加法同态：** `E(m1) * E(m2) mod n^2 = E(m1 + m2 mod n)`
2. **乘法（标量）：** `E(m)^k mod n^2 = E(k*m mod n)`
3. **密文分片：** 将 n 划分为小范围，用 `E(flag) * E(-offset)^1` 查询 oracle 以确定 flag 位于哪个范围
4. **分块提取：** 将 flag 值拆分为每块都低于 oracle 大小限制的片段，分别解密后求和以恢复原始值

```python
from Crypto.Util.number import inverse

def paillier_sub(c, plaintext_sub, n):
    """Compute E(m - plaintext_sub) from E(m) using homomorphic property"""
    n2 = n * n
    # E(-plaintext_sub) = E(n - plaintext_sub) = (n+1)^(n-plaintext_sub) * r^n mod n^2
    neg_enc = pow(n + 1, n - plaintext_sub, n2)
    return (c * neg_enc) % n2

# Binary search for flag value using oracle
def recover_flag(enc_flag, n, oracle_decrypt):
    low, high = 0, n
    while high - low > 1:
        mid = (low + high) // 2
        test_ct = paillier_sub(enc_flag, mid, n)
        result = oracle_decrypt(test_ct)
        if result < n // 2:  # Positive (flag > mid)
            low = mid
        else:  # Negative (flag < mid, wraps around)
            high = mid
    return low
```

**关键洞察：** Paillier 的加法同态允许在不解密的情况下计算 `E(flag - offset)`。如果 oracle 能揭示解密值是“小”（在限制内）还是“大”（被拒绝/回绕），二分查找就能在 O(log n) 次查询内恢复 flag。

---

## 格式保留加密 Feistel 暴力破解（BSidesSF 2026）

**模式（tokencrypt）：** 使用带小轮密钥的 Feistel 网络进行格式保留加密（FPE）。96 位密钥拆分为三个不同角色的分量：可暴力破解的核心、GF(2) 混合矩阵、仿射偏移。

**密钥结构：**
- `s`（16 位）：Feistel 轮子密钥 —— 只有 2^16 = 65536 种可能
- `seed56`（56 位）：生成可逆的 GF(2) 仿射混合矩阵 `M`（24x24）
- `b24`（24 位）：混合后应用的仿射偏移

**攻击：**
1. **收集加密对：** 从 FPE oracle 获取多个 `(plaintext, ciphertext)` 对
2. **暴力破解 `s`：** 对 65536 个候选轮密钥逐一在已知明文上运行 Feistel 网络。如果 Feistel 核心正确，剩余的变换在 GF(2) 上是仿射的
3. **求解线性系统：** 当 `s` 正确时，关系 `ciphertext = M * feistel_output XOR b24` 是线性的。收集 24 个以上配对，建立 GF(2) 矩阵方程，通过高斯消元求出 `M` 和 `b24`

```python
import numpy as np

def feistel_encrypt(pt_24bit, s, rounds=3):
    """24-bit Feistel with 16-bit round key s."""
    L, R = pt_24bit >> 12, pt_24bit & 0xFFF
    for r in range(rounds):
        f = (R * s + r) & 0xFFF  # Round function (example)
        L, R = R, L ^ f
    return (L << 12) | R

# Brute-force s (16-bit)
for s_candidate in range(1 << 16):
    feistel_outputs = [feistel_encrypt(pt, s_candidate) for pt in known_pts]
    # Check if feistel_outputs -> known_cts is affine over GF(2)
    # Build system: for each bit position, collect equations
    # If consistent -> found correct s, solve for M and b24
```

**何时识别：** 题目提到 “format-preserving encryption”、“FPE”，或使用带有可疑小密钥分量的 Feistel 结构。任何小于 32 位的轮密钥都可以暴力破解。

**关键教训：**
- 尽管总密钥看起来很大（96 位），带小 Feistel 轮密钥的 FPE 仍可轻易攻破
- 恢复 Feistel 核心后，剩余的仿射层可作为 GF(2) 上的线性系统求解
- 收集足够多的明文-密文对以超定该线性系统

**参考：** BSidesSF 2026 "tokencrypt"

---

## 二十面体对称群密码（BSidesSF 2026）

**模式（dodecacrypt）：** 加密将消息字节映射为正十二面体的面置换。二十面体对称群的阶为 120（正十二面体/正二十面体的旋转群），因此 base-120 中的每个“数字”将群元素编码为 12 个面标签的一种特定排列。

**工作原理：**
1. 消息转换为一个大整数并以 base 120 表示
2. 每个 base-120 数字选择 120 种可能面置换之一
3. 正十二面体从固定视角渲染，只显示 12 个面中的 6 个
4. 尽管只有 6 个面可见，120 种置换之间的碰撞仍然很少，足以唯一恢复

**攻击：**
1. **构建查找表：** 用全部 120 个单数字输入（base 120 中的 0-119）探测加密 API，捕获每次渲染出的面排列
2. **匹配可见面：** 对密文中的每个加密符号，将可见面模式与查找表比较以恢复 base-120 数字
3. **重建消息：** 将 base-120 数字序列转回整数，再转为字节

```python
import itertools

# Build lookup: probe API with single-digit values
lookup = {}
for digit in range(120):
    # Send digit, capture 6 visible face labels from rendered image
    visible = get_visible_faces(encrypt_single(digit))
    lookup[tuple(visible)] = digit

# Decrypt ciphertext
base120_digits = []
for symbol in ciphertext_symbols:
    visible = get_visible_faces(symbol)
    base120_digits.append(lookup[tuple(visible)])

# Convert base-120 to bytes
value = sum(d * 120**i for i, d in enumerate(reversed(base120_digits)))
plaintext = value.to_bytes((value.bit_length() + 7) // 8, 'big')
```

**何时识别：** 题目涉及多面体、正十二面体、正二十面体，或提到 “120 rotations”、“symmetry group”，或展示带标签面的 3D 渲染几何体。

**关键洞察：** 二十面体旋转群足够小（阶 120），完整查找表可以轻松放入内存。即使只有部分信息（12 个面中仅 6 个可见），这些置换在实际中也足够区分，不会发生碰撞。

**参考：** BSidesSF 2026 "dodecacrypt"

---

## Goldwasser-Micali 密文复制 Oracle（BSidesSF 2026）

**模式（kproof）：** 一个“知识证明”协议使用 Goldwasser-Micali（GM）逐位加密用户选择的 AES 密钥。服务解密 GM 密文位以重建 AES 密钥，然后用它解密并对探测 payload 计算哈希。漏洞在于：单个 GM 密文值可以被重放，同一 GM 加密比特的 128 份拷贝会产生 `0x00...00` 或 `0xFF...FF` 的 AES 密钥。

**Goldwasser-Micali 基础：**
- 每次加密一位：比特 0 → 模 n 的二次剩余，比特 1 → 非二次剩余
- 解密测试每个密文值是否为二次剩余
- 每个密文值独立编码恰好一位

**漏洞：**
服务接收 128 行 GM 密文作为 AES 密钥。通过将同一个 GM 密文值发送 128 次，解密得到的密钥要么全零（如果该比特为 0），要么全一（如果该比特为 1）。由于你可以控制探测明文和 IV，可以预先计算两种可能的 SHA-256 哈希并与服务响应比较。

**攻击（128 次 oracle 查询完成完整密钥恢复）：**

```python
from Crypto.Cipher import AES
import hashlib

def recover_bit(gm_ciphertext_line, probe_ct, probe_iv, oracle):
    """Determine if a single GM ciphertext encodes 0 or 1."""
    # Replicate the single GM bit 128 times as the AES key
    key_all_zero = b'\x00' * 16
    key_all_ones = b'\xff' * 16

    # Precompute expected hashes for both possible keys
    hash0 = hashlib.sha256(
        AES.new(key_all_zero, AES.MODE_CBC, probe_iv).decrypt(probe_ct)
    ).hexdigest()
    hash1 = hashlib.sha256(
        AES.new(key_all_ones, AES.MODE_CBC, probe_iv).decrypt(probe_ct)
    ).hexdigest()

    # Query oracle with replicated GM line
    result_hash = oracle.query(gm_ciphertext_line, copies=128)

    if result_hash == hash0:
        return 0
    elif result_hash == hash1:
        return 1

# Recover all 128 bits of the AES key
captured_gm_lines = parse_transcript(transcript)  # 128 GM ciphertext values
key_bits = [recover_bit(line, probe_ct, probe_iv, oracle)
            for line in captured_gm_lines]

# Reconstruct AES key and decrypt the captured payload
aes_key = bits_to_bytes(key_bits)
plaintext = AES.new(aes_key, AES.MODE_CBC, captured_iv).decrypt(captured_ct)
```

**关键洞察：** Goldwasser-Micali 的逐位加密意味着每个密文值独立编码一位。如果协议允许将单个 GM 值作为更大密钥的组成部分重放，那么每一位都可以被隔离并通过区分 oracle（此处为 SHA-256 哈希比较）确定。这把密钥恢复从 2^128 暴力搜索降为 128 次线性查询。

**何时识别：** 题目使用逐位公钥加密（GM、Rabin）并结合对称密钥派生步骤。服务解密单个密文值时没有将其绑定到某个位置，也没有防止重放。

**更广泛的原则：** 任何（1）逐位加密密钥且（2）对重建后的密钥提供 oracle 的协议，都容易受到通过复制进行逐位恢复的攻击。具体 oracle（哈希、解密检查、时序）可能不同，但攻击结构相同。

**参考：** BSidesSF 2026 "kproof"

---

## ForkAES-5-2-2 反射差分（BSidesSF 2026）

**模式（forkaes）：** ForkAES 将 10 轮类 AES 置换拆分为顺序的 `fork` 结构：分支前 5 轮，然后是两个并行的 2 轮分支。分支是反射性的 —— 两个输出块共享相同的中间状态，因此通过 5 轮主干的差分轨迹可以同时在两个分支上匹配。

```text
          5 rounds
    P ─────────────► W  (fork point)
                     ├─► 2 rounds ─► C0  (branch 0)
                     └─► 2 rounds ─► C1  (branch 1)
```

状态是类 AES 的：4×4 字节矩阵，`SubBytes`（相同 S-box）、`ShiftRows`、`MixColumns`、`AddRoundKey`，使用不同的轮密钥（分支前为 `k0..k4`，每个分支为 `k5..k6`）。

```python
from Crypto.Cipher import AES  # for S-box reference only; ForkAES is custom
# Standard AES S-box (256 bytes); verify against `AES.new(b'\0'*16, AES.MODE_ECB).`
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
INV_SBOX = [0]*256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i

def forkaes_reflect(P, keys5, keys_branch0, keys_branch1):
    """Reference ForkAES-5-2-2: 5 before fork, 2 per branch. keys are 16-byte round keys."""
    state = list(P)
    for r in range(5):
        # SubBytes, ShiftRows, MixColumns (skip last), AddRoundKey
        state = [SBOX[b] for b in state]
        state = shift_rows(state)
        if r != 4:
            state = mix_columns(state)
        state = [s ^ k for s, k in zip(state, keys5[r])]
    # fork
    c0 = list(state)
    c1 = list(state)
    for r in range(2):
        c0 = [SBOX[b] for b in c0]
        c0 = shift_rows(c0)
        if r != 1: c0 = mix_columns(c0)
        c0 = [s ^ k for s, k in zip(c0, keys_branch0[r])]
    for r in range(2):
        c1 = [SBOX[b] for b in c1]
        c1 = shift_rows(c1)
        if r != 1: c1 = mix_columns(c1)
        c1 = [s ^ k for s, k in zip(c1, keys_branch1[r])]
    return bytes(c0), bytes(c1)

def shift_rows(state):
    # state 16 bytes column-major: index = row + 4*col
    out = [0]*16
    for r in range(4):
        for c in range(4):
            out[r + 4*c] = state[r + 4*((c + r) % 4)]
    return out

def mix_columns(state):
    # AES MixColumns per column
    out = [0]*16
    for c in range(4):
        a0, a1, a2, a3 = state[0+4*c], state[1+4*c], state[2+4*c], state[3+4*c]
        out[0+4*c] = xtime(a0)^xtime(a1)^a1^a2^a3
        out[1+4*c] = a0^xtime(a1)^xtime(a2)^a2^a3
        out[2+4*c] = a0^a1^xtime(a2)^xtime(a3)^a3
        out[3+4*c] = xtime(a0)^a0^a1^a2^xtime(a3)
    return out

def xtime(a):
    return ((a << 1) ^ 0x11b) & 0xff if a & 0x80 else (a << 1) & 0xff
```

**反射差分 —— 区分器：**

两个分支共享分支点状态 `W`。差分 `ΔW` 独立地通过分支 0 → `ΔC0` 和分支 1 → `ΔC1` 传播。若对最后两轮密钥的猜测正确，从 `C0` 和 `C1` 反向传播的差分必须汇聚到同一个 `ΔW` —— 即反射。错误的密钥会给出不一致的 `ΔW`。

```python
def fork_differential_attack(pairs):
    """pairs: list of ((P, P'), (C0, C1, C0', C1')) with chosen ΔP."""
    # 1. Filter pairs where differential trail through 5-round stem is plausible
    #    (precompute DDT for S-box; MixColumns diffusion tells you which bytes active)
    # 2. For each surviving pair, brute-force last-round keys branch0/branch1 separately:
    for c0, c1, c0p, c1p in ciphertext_pairs:
        for k6_0_guess in range(256):  # last round key byte-wise; real brute over SubBytes diff
            # invert last round: C -> state before last AddRoundKey -> InvShiftRows -> InvSubBytes differential
            delta_w0 = inv_branch_differential(c0, c0p, k6_0_guess, branch=0)
            for k6_1_guess in range(256):
                delta_w1 = inv_branch_differential(c1, c1p, k6_1_guess, branch=1)
                if delta_w0 == delta_w1 and delta_w0 is not None:
                    # reflective match -> key bytes correct, proceed to full key
                    return k6_0_guess, k6_1_guess, delta_w0
    return None

def inv_branch_differential(c, cp, k_guess, branch=0):
    """Invert 2-round branch one round back using key guess, return Δ at fork."""
    # c ^ k_guess -> InvShiftRows -> InvSubBytes difference -> MixColumns inverse
    pre = [b ^ k_guess for b in c]  # toy: per-byte; real per 4-byte column
    # ... apply InvSBOX differential check via DDT ...
    return pre  # placeholder for fork delta
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import *

# Sage: model ForkAES differential as linear layer over GF(2^8) with S-box DDT
# Use sage's AES SBOX DDT for trail search: sage.crypto.block_cipher.sboxes.AES
from sage.crypto.sboxes import AES as SageAES
ddt = SageAES.difference_distribution_table()
# Trail search via sage's MILP or brute over 256 byte values
```

</details>

**为什么 5-2-2 很脆弱：**

- 5 轮主干有一条已知的 AES 差分轨迹，仅有约 8 个活跃 S-box；题目会选择低权重的轨迹，使足够多的配对存活。
- 2 轮分支足够短，单个密钥字节的猜测就能完全逆向（最后一轮没有 MixColumns）。
- 反射使信号加倍：两个分支必须一致，因此一个分支的误报会被另一个分支剔除 —— 有效过滤强度平方化。

**何时识别：** 题目说 `ForkAES`，展示分支图，或将一个明文加密为两个密文。密钥调度按分支拆分轮密钥 —— 如果你看到 `keys[0:5]` + `keys_branchA[0:2]` + `keys_branchB[0:2]`，就是这个结构。

**参考：** BSidesSF 2026 "forkaes"，ForkAES 规格 5-2-2。

---

## GhostBlood —— 有缺陷的 ChaCha ARX 旋转（BSidesSF 2026）

**模式（GhostBlood）：** 实现的 ChaCha20 中存在一个有缺陷的旋转 —— quarter-round 中四个 ARX 旋转之一偏差 1（例如用 `<<< 12` 代替 `<<< 16`，或用 `<<< 8` 代替 `<<< 7`）。该 bug 是静默的：加密仍然工作，密钥流看起来仍然随机，但有缺陷的旋转会产生线性相关性，通过差分泄露密钥位。

**ChaCha quarter-round（正确版本）：**

```text
a += b; d ^= a; d <<<= 16;
c += d; b ^= c; b <<<= 12;
a += b; d ^= a; d <<<= 8;
c += d; b ^= c; b <<<= 7;
```

缺陷变体（示例）：第二个旋转用 `11` 代替 `12`，或最后一个用 `8` 代替 `7`。

```python
def chacha_qr(a, b, c, d, rotations=(16, 12, 8, 7), faulty=None):
    MASK32 = 0xffffffff
    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & MASK32
    rots = list(rotations)
    if faulty is not None:
        idx, val = faulty
        rots[idx] = val
    a = (a + b) & MASK32; d ^= a; d = rotl(d, rots[0])
    c = (c + d) & MASK32; b ^= c; b = rotl(b, rots[1])
    a = (a + b) & MASK32; d ^= a; d = rotl(d, rots[2])
    c = (c + d) & MASK32; b ^= c; b = rotl(b, rots[3])
    return a, b, c, d

def chacha_block(key, nonce, counter, faulty=None):
    """Build ChaCha state 4x4: constants, key, counter, nonce; run 20 rounds (10 column+diagonal)."""
    import struct
    consts = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    k = struct.unpack('<8I', key)  # 32-byte key -> 8 words
    n = struct.unpack('<3I', nonce[:12])  # 12-byte nonce -> 3 words (pad if shorter)
    state = consts + list(k) + [counter] + list(n[:3])
    working = state[:]
    for _ in range(10):
        # column rounds
        working[0], working[4], working[8], working[12] = chacha_qr(working[0], working[4], working[8], working[12], faulty=faulty)
        working[1], working[5], working[9], working[13] = chacha_qr(working[1], working[5], working[9], working[13], faulty=faulty)
        working[2], working[6], working[10], working[14] = chacha_qr(working[2], working[6], working[10], working[14], faulty=faulty)
        working[3], working[7], working[11], working[15] = chacha_qr(working[3], working[7], working[11], working[15], faulty=faulty)
        # diagonal rounds
        working[0], working[5], working[10], working[15] = chacha_qr(working[0], working[5], working[10], working[15], faulty=faulty)
        working[1], working[6], working[11], working[12] = chacha_qr(working[1], working[6], working[11], working[12], faulty=faulty)
        working[2], working[7], working[8], working[13] = chacha_qr(working[2], working[7], working[8], working[13], faulty=faulty)
        working[3], working[4], working[9], working[14] = chacha_qr(working[3], working[4], working[9], working[14], faulty=faulty)
    return [(w + s) & 0xffffffff for w, s in zip(working, state)]
```

**寻找缺陷 —— 旋转枚举：**

尝试全部四个旋转位置 × 可能的偏差 1 的值（6,7,8,11,12,13,15,16,17,8...）。对每个候选，检查已知明文-密文对是否解密为可读 ASCII。

```python
CANDIDATES = [(1, 11), (1, 13), (3, 6), (3, 8), (0, 15), (0, 17)]  # (index, faulty rotation)
PNG_MAGIC = b'\x89PNG'

def find_fault(cipher, known_pt_prefix, key_guess):
    for idx, val in CANDIDATES:
        ks = chacha_block(key_guess, nonce, counter, faulty=(idx, val))
        keystream = b''.join(v.to_bytes(4, 'little') for v in ks)
        pt = bytes(c ^ k for c, k in zip(cipher, keystream))
        if pt.startswith(known_pt_prefix) or PNG_MAGIC in pt:
            print(f"fault found: rotate index {idx} should be {(16,12,8,7)[idx]}, faulty={val}")
            return idx, val, pt
    return None

# Full key recovery when key unknown: faulty rotate linearizes part of ARX
# Differential: flip bit in `b`, the faulty rotate propagates differently.
# Collect ~2^16 pairs with single-bit input difference, brute-force that rotation's key byte.
def ghostblood_key_recovery(oracle):
    """oracle(plaintext) -> ciphertext under faulty ChaCha with unknown key."""
    # Chosen-plaintext differential: P and P^delta (one bit) -> C, C'
    # The faulty rotate causes the difference to stay in one nibble longer
    c0 = oracle(b'\x00'*64)
    c1 = oracle(b'\x00'*63 + b'\x01')
    delta = bytes(a ^ b for a, b in zip(c0, c1))
    # For correct fault, delta has low Hamming weight at known positions
    best = None
    for idx, val in CANDIDATES:
        # simulate delta distribution for this fault
        score = simulate_delta_weight(idx, val, delta)
        if best is None or score > best[0]:
            best = (score, idx, val)
    return best
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import *

# Sage: model ARX differential as bit-vector constraints
# The faulty rotate is symbolic: rot_amount is variable, differential trail weight depends on it
# Use sage's z3 bridge or pure IntegerMod for Hamming weight
def sage_arx_delta(weight):
    R = IntegerModRing(2**32)
    # carry analysis via R; not needed — Python path suffices
    pass
```

</details>

**关键洞察：** ARX 的安全性依赖于旋转量恰好为 `(16,12,8,7)`。偏差 1 会破坏扩散：ARX 进位链不再在轮间充分混合，因此单比特输入差分会在密钥流差分中留下可检测的模式。在 CTF 中，扩散减弱还使得 Z3 仅用约 4 块已知明文就能求解 ChaCha 状态（而无需完整的 20 轮求逆）。

**何时识别：** 题目提到 `ChaCha`、`ARX`，或展示带有魔数 `16,12,8,7` 的 quarter-round 代码。与参考实现比较 —— 任何不匹配就是漏洞。如果提供了二进制文件，用 `objdump` 反汇编 ChaCha 核心并比较旋转量。

**参考：** BSidesSF 2026 "GhostBlood"。

关于 2017 年以后的奇异密码攻击（BB-84、ElGamal 变体、Paillier oracle、Cayley-Purser、BIP39、Asmuth-Bloom、Rabin 多项式、Vandermonde），参见 [exotic-crypto-2.md](exotic-crypto-2.md)。
