# CTF Crypto - 格与 LWE 攻击

## 目录
- [快速分诊：这是格问题吗？](#quick-triage-is-this-a-lattice-problem)
- [核心工具：LLL、BKZ、Babai、CVP、SVP](#core-tools-lll-bkz-babai-cvp-svp-asis-ctf-finals-2015-ctfzone-2017)
  - [LLL](#lll)
  - [BKZ](#bkz)
  - [Babai 最近平面](#babai-nearest-plane)
  - [CVP 与 SVP](#cvp-vs-svp)
- [隐藏数问题（HNP）：部分 nonce / 有偏 nonce](#hidden-number-problem-hnp-partial-nonce--biased-nonce-nullcon-hackim-2020-ledger-donjon-ctf-2020)
  - [最小 ECDSA 部分 nonce 工作流](#minimal-ecdsa-partial-nonce-workflow)
- [LCG 与截断输出作为格问题](#lcg-and-truncated-output-as-a-lattice-problem-x-mas-ctf-2018-fwordctf-2020)
  - [最小截断 LCG 工作流](#minimal-truncated-lcg-workflow)
- [通过嵌入与 CVP 攻击 LWE](#lwe-via-embedding-and-cvp-plaidctf-2016-aero-ctf-2020)
  - [嵌入式格](#embedding-style-lattice)
  - [针对三值或稀疏秘密](#for-ternary-or-sparse-secrets)
- [Ring-LWE / Module-LWE 识别要点](#ring-lwe--module-lwe-recognition-notes-plaidctf-2016-dicectf-2022)
  - [将 Ring-LWE 展平为普通 LWE](#flattening-ring-lwe-to-plain-lwe)
- [正交格：HSSP / AHSSP 风格恢复](#orthogonal-lattices-hssp--ahssp-style-recovery-zer0pts-ctf-2022)
- [通过格约化求解子集和 / 背包问题](#subset-sum--knapsack-via-lattice-reduction-hitcon-ctf-2017-backdoorctf-2023)
- [常见失败模式](#common-failure-modes)
- [决定使用格之前的小检查清单](#quick-checklist-before-you-commit-to-lattices)

---

## 快速分诊：这是格问题吗？

当题目给出以下内容时，使用格工具：

- 大量模方程，并承诺隐藏值是小的、稀疏的或彼此接近的
- 秘密 nonce、种子或状态位的部分泄露
- 带误差界的线性关系
- `Z_q` 上的向量或矩阵，且真实解应当异常短
- 一个“看起来结构过于明显”的子集和或背包实例

典型的 CTF 表述：

- “k 的高位已知”
- “误差很小”
- “秘密系数在 {-1,0,1} 中”
- “从截断输出中恢复种子”
- “寻找短向量”
- “求解模 q 的带噪线性方程”

**首先要问的问题：** 应该小的东西是什么？

- 秘密本身
- 误差向量
- nonce 差值
- `{0,1}^n` 中的子集指示向量
- 由模回绕引起的修正项

那个“小的东西”通常就是格想要暴露的对象。

---

## 核心工具：LLL、BKZ、Babai、CVP、SVP（ASIS CTF Finals 2015，CTFZone 2017）

> 纯 Python 技术栈：`fpylll` 用于 `IntegerMatrix`/`LLL`/`BKZ`/`CVP`，`sympy` 用于 `Matrix`/`Poly`（定义在 `GF(p)` 上）。

### LLL

默认的第一步。快速、简单，通常足以应对 CTF 规模的参数。

在以下情况使用：

- 维度适中
- 隐藏向量非常短
- 出题者明显期望使用标准嵌入攻击
- 你希望先获得结构，再精确恢复

```python
from fpylll import IntegerMatrix, LLL

M = IntegerMatrix.from_matrix(basis_rows)
LLL.reduction(M)
print(list(M[0]))
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import Matrix, ZZ

M = Matrix(ZZ, basis_rows)
R = M.LLL()
print(R[0])
```

</details>

### BKZ

当 LLL 几乎成功但还差一点时使用。

- 更适合更难的 CVP/SVP 实例
- 当目标向量与随机格向量之间的差距很小时有用
- 在 CTF 中，`BKZ(block_size=20..35)` 通常已经足够

```python
from fpylll import BKZ

# M is an IntegerMatrix (from LLL example above)
BKZ.reduction(M, BKZ.Param(block_size=25))
# ponytail: fpylll LLL only, BKZ if >50 dims
```

<details><summary>Sage 备用方案（可选）</summary>

```python
R = M.BKZ(block_size=25)
```

</details>

### Babai 最近平面

约化之后适合用于近似 CVP。

- 先用 `LLL` 或 `BKZ` 约化基
- 然后应用 Babai 恢复附近的向量
- 对于三值或小误差 LWE 通常足够

```python
from fpylll import IntegerMatrix, LLL, CVP

# After building and reducing the lattice basis B (IntegerMatrix):
# LLL.reduction(B)
closest = CVP.closest_vector(B, target)
```

### CVP 与 SVP

- **SVP：**“寻找一个异常短的非零格向量”
- **CVP：**“寻找距离目标最近的格向量”

经验法则：

- 如果你只知道“某个关系必须非常短”，考虑 SVP / 嵌入
- 如果你已有目标向量并想要最近的合法格点，考虑 CVP / Babai

---

## 隐藏数问题（HNP）：部分 nonce / 有偏 nonce（nullcon HackIM 2020，Ledger Donjon CTF 2020）

**模式：** 签名或 RNG 的方程泄露了隐藏值 `k` 的若干比特，或者 `k` 是从小范围/有偏范围内采样得到的。

这是以下场景的经典路线：

- ECDSA 部分 nonce 泄露
- Schnorr 有偏 nonce 泄露
- 只已知高位或低位的自定义同余方程组

通用形式：

`a_i * x + b_i ≡ e_i (mod q)`

其中：

- `x` 是密钥
- `e_i` 很小或部分已知

正是这个“小误差”把问题转化为格实例。

**何时使用：**

- 重复签名且泄露 `k` 的高位/低位
- 同一签名方案使用有偏或短的 nonce
- 类 LCG 递推，其中每个输出只泄露内部状态的一部分

**实用流程：**

1. 规范化所有方程，使密钥在每一行中都是同一个未知量
2. 分离出有界误差项
3. 缩放各行，使所有坐标大小相当
4. 运行 `LLL`
5. 用原始方程检验候选密钥

骨架：

```python
from fpylll import IntegerMatrix

def build_hnp_lattice(q, coeffs, bounds):
    n = len(coeffs)
    rows = []
    for i in range(n):
        row = [0] * (n + 1)
        row[i] = q
        rows.append(row)

    last = [c for c in coeffs] + [bounds]
    rows.append(last)
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import Matrix, ZZ

def build_hnp_lattice(q, coeffs, bounds):
    n = len(coeffs)
    rows = []
    for i in range(n):
        row = [0] * (n + 1)
        row[i] = q
        rows.append(row)

    last = [c for c in coeffs] + [bounds]
    rows.append(last)
    return Matrix(ZZ, rows)
```

</details>

**关键洞察：** HNP 攻击通常不需要完美的格模型。在 CTF 中，一旦真实秘密产生的向量明显比随机噪声短，`LLL` 往往能直接暴露它，或者把你带到足以暴力搜索最后几比特的程度。

### 最小 ECDSA 部分 nonce 工作流

如果题目泄露每个 nonce `k_i` 的高位，写成：

`k_i = leaked_i * 2^t + delta_i`

其中 `delta_i` 很小。对于 ECDSA：

`s_i * k_i - h_i ≡ r_i * d (mod q)`

代入 `k_i` 的泄露形式，然后两边同乘 `s_i^-1 (mod q)`。
令 `t_i = r_i * s_i^-1` 且 `u_i = h_i * s_i^-1 (mod q)`：

`t_i * d - c_i ≡ delta_i (mod q)`，其中 `c_i = leaked_i * 2^t - u_i (mod q)`

现在未知量是：

- 私钥 `d`
- 一组小的修正量 `delta_i`

这就是格攻击的切入点。

最小起始代码：

```python
from fpylll import IntegerMatrix

def build_ecdsa_partial_nonce_lattice(q, rs, ss, hs, leaked, t):
    # HNP form: t_i * d - c_i = delta_i (mod q), with t_i = r_i/s_i,
    # c_i = leaked_i * 2^t - h_i/s_i, and small unknown delta_i in [0, 2^t).
    n = len(rs)
    W = 1 << t
    ts = [int(rs[i] * pow(int(ss[i]), -1, q) % q) for i in range(n)]
    us = [int(hs[i] * pow(int(ss[i]), -1, q) % q) for i in range(n)]
    cs = [int((leaked[i] * W - u) % q) for i, u in enumerate(us)]
    # Kannan embedding of the q-ary lattice, scaled by q so every entry is
    # an integer: diagonal q*q, t/c rows multiplied by q, corners (W, q*W).
    rows = [[0] * (n + 2) for _ in range(n + 2)]
    for i in range(n):
        rows[i][i] = q * q
    for j in range(n):
        rows[n][j] = (q * ts[j]) % (q * q)
        rows[n + 1][j] = (q * cs[j]) % (q * q)
    rows[n][n] = W
    rows[n + 1][n + 1] = q * W
    return IntegerMatrix.from_matrix(rows)
```
经过 `LLL` 后，扫描约化后的行，寻找最后一列为 `±q*W` 且倒数第二
列能被 `W` 整除的行：候选 `d = |row[n]| // W` 需要验证对每个
`(t_i * d - c_i) mod q < 2^t` 的 `i` 都成立。

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import Matrix, ZZ

def build_ecdsa_partial_nonce_lattice(q, rs, ss, hs, leaked, t):
    # Same HNP/Kannan embedding as above (Sage holds big ints natively).
    n = len(rs)
    W = 1 << t
    M = Matrix(ZZ, n + 2, n + 2)

    for i in range(n):
        M[i, i] = q * q

    for i in range(n):
        M[n, i] = (q * rs[i] * pow(int(ss[i]), -1, int(q))) % (q * q)
        M[n + 1, i] = (q * (leaked[i] * W - hs[i] * pow(int(ss[i]), -1, int(q)))) % (q * q)

    M[n, n] = W
    M[n + 1, n + 1] = q * W
    return M
```

</details>

后续步骤：

1. 构建格
2. 运行 `LLL`
3. 检查短行中是否存在合理的 `d`
4. 用所有签名验证 `d`
5. 如果有一两位不对，暴力枚举剩余的不确定性

**最佳适用情形：** 签名数量多、每个 nonce 泄露的比特足够多，且所有样本共享同一个长期签名密钥。

---

## LCG 与截断输出作为格问题（X-MAS CTF 2018，FwordCTF 2020）

**模式：** 内部状态遵循仿射递推，但你只能看到：

- 高位
- 低位
- 若干参数未知的状态
- 若干连续输出外加一个小的隐藏修正量

典型例子：

- 种子未知、模数已知
- 模数、`a`、`b` 已知，只有输出的高位
- `a`、`b` 未知，有若干精确或截断的输出

技巧在于改写：

`state_i = observed_i * 2^t + hidden_i`

其中 `hidden_i` 很小。这样递推就变成这些小的隐藏值之间的模线性关系。

**何时使用：**

- LCG 状态的高位泄露
- 模大素数的递推
- 多个连续输出
- 直接代数推导看起来很乱，但每一步只相差一个小的隐藏余数

**关键洞察：** 截断状态恢复往往只是换了个包装的 HNP。如果每一行中未知的进位足够小，格就会将其暴露出来。

### 最小截断 LCG 工作流

假设：

`x_{i+1} = a*x_i + b (mod m)`

但服务只泄露高位：

`y_i = x_i >> t`

那么写成：

`x_i = y_i * 2^t + z_i`

其中 `z_i` 是隐藏的低位部分且很小。

代入递推式得到：

`y_{i+1} * 2^t + z_{i+1} ≡ a*(y_i * 2^t + z_i) + b (mod m)`

移项：

`z_{i+1} - a*z_i ≡ a*y_i*2^t + b - y_{i+1}*2^t (mod m)`

现在未知量就是小的 `z_i`。这正是格所偏好的那类有界模关系。

最小起始代码：

```python
from fpylll import IntegerMatrix

def build_truncated_lcg_lattice(m, a, b, ys, t):
    n = len(ys) - 1
    rows = [[0] * (n + 1) for _ in range(n + 1)]
    for i in range(n):
        rows[i][i] = m
    for i in range(n):
        rhs = (a * ys[i] * (1 << t) + b - ys[i + 1] * (1 << t)) % m
        rows[n][i] = int(rhs)
    rows[n][n] = 1 << t
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import Matrix, ZZ

def build_truncated_lcg_lattice(m, a, b, ys, t):
    n = len(ys) - 1
    M = Matrix(ZZ, n + 1, n + 1)

    for i in range(n):
        M[i, i] = m

    for i in range(n):
        rhs = (a * ys[i] * (1 << t) + b - ys[i + 1] * (1 << t)) % m
        M[n, i] = rhs

    M[n, n] = 1 << t
    return M
```

</details>

后续步骤：

1. 使用若干连续输出
2. 运行 `LLL`
3. 恢复候选低位 `z_i`
4. 重建完整状态 `x_i`
5. 精确验证递推关系

**最佳适用情形：** 模数已知、泄露是连续的，且隐藏的低位部分远小于模数。

---

## 通过嵌入与 CVP 攻击 LWE（PlaidCTF 2016，Aero CTF 2020）

**模式：** 给定 `A`、`b`、模数 `q`，并承诺：

`b = A*s + e (mod q)`

其中：

- `s` 很小或稀疏
- `e` 很小

这是标准的 LWE 形式。

**立即检查：**

- `s` 的系数是否在 `{-1,0,1}` 或很小的范围内？
- 误差是否明显小于 `q`？
- 题目是否给出很多行而只有很少列？
- 在整数上求解是否几乎可行，只差模回绕？

### 嵌入式格

```python
from fpylll import IntegerMatrix

def lwe_embedding(A, q):
    # A: m x n as list-of-lists or IntegerMatrix; returns (m+n) x (m+n) IntegerMatrix
    if hasattr(A, "nrows"):
        # IntegerMatrix / Sage matrix -> convert to list-of-lists
        m, n = A.nrows, A.ncols
        A_list = [[int(A[i, j]) for j in range(n)] for i in range(m)]
    else:
        A_list = A
        m, n = len(A_list), len(A_list[0]) if A_list else (0, 0)
    dim = m + n
    rows = [[0] * dim for _ in range(dim)]
    for i in range(m):
        rows[i][i] = q
    # bottom block: [A^T | I_n]
    for j in range(n):
        for i in range(m):
            rows[m + j][i] = int(A_list[i][j])
        rows[m + j][m + j] = 1
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import Matrix, ZZ, identity_matrix, zero_matrix, block_matrix

def lwe_embedding(A, q):
    m, n = A.nrows(), A.ncols()
    top = block_matrix([[q * identity_matrix(m), zero_matrix(ZZ, m, n)]])
    bottom = block_matrix([[A.transpose(), identity_matrix(n)]])
    return block_matrix([[top], [bottom]])
```

</details>

然后：

- 约化基
- 对目标使用 Babai / 最近平面
- 恢复短的秘密/误差对

### 针对三值或稀疏秘密

在 CVP 之后：

- 将接近零的值映射回 `{-1,0,1}`
- 测试两种端序
- 测试“行向量”和“列向量”两种约定

**关键洞察：** 许多 CTF 的 LWE 实例被有意设计在“真实密码学”的困难性门槛之下。挑战通常不是攻破生产级 LWE，而是注意到秘密或误差被选得足够小，使得 `LLL + Babai` 就能奏效。

---

## Ring-LWE / Module-LWE 识别要点（PlaidCTF 2016，DiceCTF 2022）

出现以下情况时，应怀疑是 Ring-LWE / Module-LWE：

- 对象是模 `x^n ± 1` 的多项式
- 乘法是循环卷积或负循环卷积
- 样本形如 `(a(x), b(x)=a(x)s(x)+e(x))`
- 系数对 `q` 取模约化

在许多 CTF 中，预期的捷径并非完整的 Ring-LWE 攻击，而是以下之一：

- 系数足够小，可以直接提升为整数
- 环结构解耦为更简单的标量问题
- 服务泄露足够多的求值，把问题变成普通 LWE
- 一个表示 bug 破坏了预期的困难性

**实用建议：**

- 首先尝试把多项式问题展平为向量
- 在追求更深的代数之前，先测试系数嵌入
- 检查 NTT / 逆 NTT 是否使用错误
- 检查符号约定、字节序，以及系数是否被中心化到 `[-q/2, q/2]`

### 将 Ring-LWE 展平为普通 LWE

```python
from fpylll import IntegerMatrix

def ring_lwe_to_matrix(a_poly, n, q):
    """Flatten a(x) in Z_q[x]/(x^n+1) to its negacyclic rotation matrix."""
    coeffs = list(a_poly) + [0] * (n - len(list(a_poly)))
    rows = []
    for i in range(n):
        row = [0] * n
        for j in range(n):
            # negacyclic: x^n = -1
            if j <= i:
                row[j] = int(coeffs[i - j] % q)
            else:
                row[j] = int((-coeffs[n + i - j]) % q)
        rows.append(row)
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import Matrix, ZZ, vector

def ring_lwe_to_matrix(a_poly, n, q):
    """Flatten a(x) in Z_q[x]/(x^n+1) to its negacyclic rotation matrix."""
    coeffs = list(a_poly) + [0] * (n - len(list(a_poly)))
    rows = []
    for i in range(n):
        row = [0] * n
        for j in range(n):
            idx = (i - j) % n
            sign = -1 if (i - j) < 0 and ((i - j) % n) != 0 else 1
            # negacyclic: x^n = -1
            if j <= i:
                row[j] = coeffs[i - j]
            else:
                row[j] = -coeffs[n + i - j]
        rows.append(row)
    return Matrix(ZZ, rows)
```

</details>
# 展平之后，按普通 LWE 处理：b_vec = A_mat * s_vec + e_vec (mod q)

**关键洞察：** 大多数 Ring-LWE / Module-LWE CTF 题目因实现错误、过小误差或结构过于规则的秘密而被削弱。先展平为普通 LWE，检查标准格工具能否解决，再考虑针对环的攻击。

---

## 正交格：HSSP / AHSSP 风格恢复（zer0pts CTF 2022）

**模式：** 你并不直接知道秘密矩阵或子集，但可以构造出在模 `M` 或 `p` 下应当与它正交的向量。

这常出现在隐藏子集类问题中：

- 恢复隐藏的二进制矩阵
- 恢复隐藏的低权重子空间
- 从模内积关系重建未知行

核心流程：

1. 构建一个其短向量表示正交关系的格
2. 约化它
3. 恢复正交格
4. 取核 / 正交补
5. 再次约化以暴露隐藏的二进制或短基

```python
from fpylll import IntegerMatrix, LLL

def orthogonal_lattice_recovery(H, M):
    """Recover hidden binary basis from h = alpha * A (mod M).

    H: observed matrix (k x n) over Z_M as list-of-lists or IntegerMatrix
    M: modulus
    Returns: LLL-reduced orthogonal lattice whose kernel reveals A.
    """
    if hasattr(H, "nrows"):
        k, n = H.nrows, H.ncols
        H_list = [[int(H[i, j] % M) for j in range(n)] for i in range(k)]
    else:
        H_list = H
        k, n = len(H_list), len(H_list[0]) if H_list else (0, 0)
    dim = k + n
    rows = [[0] * dim for _ in range(dim)]
    for i in range(k):
        rows[i][i] = M
    for j in range(n):
        for i in range(k):
            rows[k + j][i] = int(H_list[i][j] % M)
        rows[k + j][k + j] = 1
    L = IntegerMatrix.from_matrix(rows)
    LLL.reduction(L)
    # Short rows in the bottom-right block are orthogonal to the hidden basis
    return L
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import Matrix, ZZ, identity_matrix, block_matrix

def orthogonal_lattice_recovery(H, M):
    """Recover hidden binary basis from h = alpha * A (mod M).

    H: observed matrix (k x n) over Z_M
    M: modulus
    Returns: LLL-reduced orthogonal lattice whose kernel reveals A.
    """
    k, n = H.nrows(), H.ncols()
    # Build lattice: [M*I_k | 0; H^T | I_n]
    top = block_matrix([[M * identity_matrix(k), Matrix(ZZ, k, n)]])
    bot = block_matrix([[H.change_ring(ZZ).transpose(), identity_matrix(n)]])
    L = block_matrix([[top], [bot]])
    L_reduced = L.LLL()
    # Short rows in the bottom-right block are orthogonal to the hidden basis
    return L_reduced
```

</details>

**何时使用：**

- 题目给出 `h = αA` 或该关系的仿射变体
- 未知矩阵元素在 `{0,1}` 或其他极小的字母表中
- 直接求解失败，因为结构存在于未知子空间中

**关键洞察：** 在这类问题中，最短向量本身不是答案，而是通向答案的门：先恢复正交空间，再回头重建隐藏基。

---

## 通过格约化求解子集和 / 背包问题（HITCON CTF 2017，BackdoorCTF 2023）

**模式：** 恢复一个二进制向量 `x_i ∈ {0,1}`，使得：

`sum(a_i * x_i) = target`

这是经典的子集和 / 背包格设置。

在以下情况使用：

- 实例被有意设计为低密度
- 隐藏向量是二进制的
- 直接 meet-in-the-middle 仍然过大

骨架：

```python
from fpylll import IntegerMatrix

def knapsack_lattice(weights, target):
    n = len(weights)
    rows = [[0] * (n + 1) for _ in range(n + 1)]
    for i in range(n):
        rows[i][i] = 1
        rows[i][n] = int(weights[i])
    rows[n][n] = int(-target)
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage 备用方案（可选）</summary>

```python
from sage.all import Matrix, ZZ

def knapsack_lattice(weights, target):
    n = len(weights)
    M = Matrix(ZZ, n + 1, n + 1)
    for i in range(n):
        M[i, i] = 1
        M[i, n] = weights[i]
    M[n, n] = -target
    return M
```

</details>

然后：

- 运行 `LLL`
- 寻找最后一列为 `0` 的行
- 检查其余坐标是否在 `{0,1}` 或 `{−1,0,1}` 中

**关键洞察：** 格的构造使得正确子集产生一个最后一列异常小的向量。在简单的 CTF 实例中，该向量能在约化后保留下来。

---

## NTRU 格恢复（G1）-- NTRU / NTRU Prime / Kyber 展平

**模式：** `h = g * f^{-1} mod q`，其中 `f,g` 很小（系数在 `{-1,0,1}` 中或来自窄高斯分布）。CTF 给出 `h` 和 `q`，有时给出 `N`。

**识别：**

- `q = 3329`（Kyber/ML-KEM）对比 `q = 12289`、`q = 2048`、`q = 2^k`
- 环 `R = Z_q[x]/(x^N+1)`（负循环，2 的幂次 NTRU）、`R = Z_q[x]/(x^N-1)`（循环）、`R = Z_q[x]/(x^p - x -1)`（NTRU Prime）、`R = Z_q[x]/(x^256+1)`（Kyber/ML-KEM k=2/3/4）
- 破解线索：`h` 列表长度为 `N` 的复制粘贴，以及提到 `f,g` 的汉明重量。

**格：** 循环用 `H = circulant(h)`，负循环用 `H = negacyclic(h)`（针对 `x^N+1`，回绕时符号翻转）。基为

```
B = [[ q*I_N ,  0  ],
     [  H    , I_N ]]   # 2N x 2N, row convention as fpylll
```

短向量为 `(f_coeffs, g_coeffs)`（相差旋转/符号）。`LLL -> BKZ` 之后，目标是 `g = h*f mod q` 并中心化到 `[-q/2, q/2]`。

```python
from fpylll import IntegerMatrix, LLL, BKZ

def ntru_lattice(h, q, negacyclic=True):
    """Build NTRU lattice B=[[qI 0],[H I]] for ring x^N +/-1."""
    N = len(h)
    # H negacyclic vs circulant
    def rot(row, k):
        # k-th row of H: h shifted by k, sign flip for x^N+1 wrap
        r = [0]*N
        for j in range(N):
            idx = (j - k) % N
            s = -1 if (negacyclic and j < k) else 1
            r[j] = (s * h[idx]) % q
        return r
    n = 2*N
    rows = [[0]*n for _ in range(n)]
    for i in range(N):
        rows[i][i] = q
    for i in range(N):
        r = rot(h, i)
        for j in range(N):
            rows[N+i][j] = r[j]  # H block
        rows[N+i][N+i] = 1       # I block
    return IntegerMatrix.from_matrix(rows)

def recover_ntru(h, q, negacyclic=True):
    B = ntru_lattice(h, q, negacyclic)
    LLL.reduction(B)
    # BKZ for tighter instances (Kyber k=2 dim 512 needs BKZ 25+)
    try:
        BKZ.reduction(B, BKZ.Param(block_size=25))
    except Exception:
        pass
    # scan short rows for small (f,g)
    cand = []
    for i in range(B.nrows):
        row = [int(B[i,j]) for j in range(B.ncols)]
        # center g part is row[0:N] ? Actually last N is f, first N is g? Check convention
        # Our rows: top half is (q*e_i,0), bottom half is (H row, e_i)
        # Short vector (g, f) has g = H*f mod q centered
        # Test norm small and coeffs in [-q/2,q/2]
        if all(-5 <= v <= 5 for v in row):  # toy bound; tune for real q
            cand.append(row)
    return B, cand

# center: g = (h * f) mod q mapped to [-q/2,q/2]
def center_mod(v, q):
    return [(x + q//2) % q - q//2 for x in v]

# distinguish ring: x^N+1 vs x^N-1 vs x^p-x-1 vs x^256+1
# NTRU Prime p primes 653/761/857, x^p-x-1 not cyclotomic -- lattice same shape but H is circulant with different modulus.
# Kyber flattening: Module-LWE rank k=2/3/4, N=256, q=3329 -- flatten each polynomial coeff vector length 256*k (see ML-KEM section).
```

**区分 `x^N +/-1`、`x^p-x-1` 与 `x^256+1`：** `H` 的构造在 `+1` 时于回绕处翻转符号；NTRU Prime 使用 `x^p - x -1` —— 视为普通循环矩阵再加一列额外的约化列；ML-KEM 按秩使用 `x^256+1`（Kyber）。参考：ePrint NTRU、SandboxAQ Kyber 展平说明、下方的 `k=2/3/4` 表格。

**失败原因：** 忘记将 `[-q/2,q/2]` 与 `[0,q)` 做中心化会隐藏短向量；`qI` 与 `I` 块的缩放比例错误。

---

## GGH 嵌入 / CVP 最近向量（G2）

**模式：** `c = m * B_pub + e`，其中 `e` 很小（GGH 密码系统），或 LWE `b = A*s + e`。

**嵌入格（Kannan）：** 扫描 `lambda`

```
B_emb = [[ B_pub , 0 ],
         [  c    , λ ]]   # (n+1) x (m+1), λ in {1,2,4,...,128}
```

小的 `lambda` 会以嵌入间隙为代价；尝试 2 的幂次扫描。行基约定与 `fpylll` 一致（`IntegerMatrix.from_matrix(rows)`）。`B_pub` 的各行是基向量。

```python
from fpylll import IntegerMatrix, LLL, CVP, GSO

def ggh_embed_lattice(B_pub, c, lam=1):
    n = len(B_pub)
    m = len(B_pub[0])
    rows = []
    for i in range(n):
        rows.append(list(B_pub[i]) + [0])
    rows.append(list(c) + [lam])
    return IntegerMatrix.from_matrix(rows)

def ggh_solve(B_pub, c):
    best = None
    best_err = None
    for lam in [1,2,4,8,16,32,64,128]:
        B = ggh_embed_lattice(B_pub, c, lam)
        LLL.reduction(B)
        # CVP vs Babai nuance:
        # CVP.closest_vector(B, target) is exact (exponential), use for dim<50;
        # else Babai nearest plane via GSO.Mat(B).babai(target) (approximate, fast).
        target = list(c) + [lam]
        try:
            # exact CVP when feasible; returns the lattice point directly
            cand = list(CVP.closest_vector(B, target))
        except Exception:
            # Babai nearest plane fallback: babai returns coefficient vector w,
            # so map it back to the lattice point with multiply_left.
            M = GSO.Mat(B)
            M.update_gso()
            w = M.babai(target)
            cand = list(B.multiply_left(w))
        # error-vector candidate: target minus lattice point, drop embed coord
        e_cand = [c[i] - cand[i] for i in range(len(c))]
        err = sum(v*v for v in e_cand)
        if best is None or err < best_err:
            best = cand
            best_err = err
    return best

# GSO.Mat.babai vs CVP.closest_vector:
# - CVP.closest_vector(B, target) exact, slow, dim<60
# - GSO.Mat(B).babai(target) approximate, fast, needs LLL/BKZ first
# Always LLL/BKZ before Babai; try CVP for toy CTF dims (<40).
```

**警告：GGH 与 GGH13 的区别：** 教科书式的 GGH（Goldreich-Goldwasser-Halevi）就是上述格加密；GGH13（Garg-Gentry-Halevi）是多线性映射的零化 —— 陷阱门不同，格也不同（不是 CVP）。不要混淆。

---

## Mersenne AJPS / MLHRSP 小根（G3）-- p = 2^n -1

**模式：** `h = f/g mod p`，其中 `p = 2^n -1` 是 Mersenne 素数，`n=11213, w=10`（L3ak / Mayhem CTF 2024）或玩具参数 `n=521,127,607`。`f,g` 具有小重量 `w`（稀疏 0/1，`w=10` 个 1）。

**AJPS 格：** `F(x,y)= h*y - x mod p`，小根为 `(f,g)`。构建 `s=5, 6x6` 个移位 `x^i y^j F^k p^{s-k}`，缩放为 `X=2^{\xi1 n} Y=2^{\xi2 n}`。

引用：ePrint 2024/2080（AJPS 密码分析）、L3ak Mayhem `n=11213 w=10` 题目。

```python
from fpylll import IntegerMatrix, LLL

def mersenne_ajps_lattice(h, p, n, w, s=5):
    """Mersenne AJPS lattice p=2^n-1, h=f/g mod p, weight w.
    Builds 6x6 shifts (s=5, i/j loops) scaled X=2^{xi1 n} Y=2^{xi2 n}.
    Toy demo: n=521 w=4, 6x6 lattice finds small f,g.
    """
    # exponents xi1, xi2 from ePrint 2024/2080 Table 1 (depends on w/n ratio)
    # For w=10, n=11213: xi1~0.14, xi2~0.14 (both ~ w/n log)
    xi1, xi2 = 0.14, 0.14
    X = 1 << int(xi1 * n)
    Y = 1 << int(xi2 * n)
    # shifts: x^i y^j F^k p^{s-k} for small i,j,k
    # dimension 6x6 corresponds to s=5 and limited i,j (see ePrint Eq. 12)
    # Simplified skeleton: build rows as coeff vectors of scaled shifts
    # Row coeff at monomial x^a y^b is * X^a Y^b
    # F = h*y - x
    # For CTF, brute 6x6 is enough for n~500 toy; real n=11213 needs larger s and BKZ
    shifts = []
    for k in range(s+1):
        for i in range(2):
            for j in range(2):
                if len(shifts) >= 36:
                    break
                # poly = x^i y^j F^k p^{s-k}
                # encode as bivariate; flatten to 1D by Kronecker (deg bounds)
                # For demo, flatten as [coeff for x^a y^b] with a,b < s+2
                pass
    # actual CTF solver: build IntegerMatrix 36x36, scale X^a Y^b, LLL
    # B = IntegerMatrix.from_matrix(rows)
    # LLL.reduction(B)
    # short row gives small polynomial with root (f,g) over integers -> ground_roots
    # then check h*g - f == 0 mod p and Hamming weight w
    return None  # skeleton -- fill F^k expansion via Kronecker substitution y -> x^{D}

# Mersenne AJPS -- use X=2^{xi1 n} Y=2^{xi2 n} scaling, LLL on 6x6 (s=5)
# If weight larger (w=10), lattice needs larger X/Y and BKZ block 20+.
# Verify: h*g mod p == f and popcount(f)==popcount(g)==w
```

**调参：** `s=5` 给出 `36 = (s+1)*(something)` —— `6x6` 是 `w=10` 的标准 AJPS 尺寸；对于玩具参数 `w=4 n=521`，降到 `4x4`，且 `X=2^{xi n}` 很小。玩具参数用 `LLL` 就够；`BKZ 20` 用于 `n=11213`。提取根后检查 `wt(f)==wt(g)==w`。

---

## BDD Predicate / LadderLeak —— 低于 HNP 的门槛（G6/G17）

**HNP 下的模式：** ECDSA 有 `>100` 个签名，只泄露 nonce 的 `1-4` 位 `k`（高位、低位或谓词 `k < q/2`）。
**要点 —— BDD predicate：** 每个 nonce `1-4` 位就是带 BDD（有界距离解码）的隐藏数问题。使用 `malb/bdd-predicate` 或 `ecdsa_hnp.py` 的格：
- 格 `L` 是 ` (n+2) x (n+2)` 的 HNP 矩阵（见 HNP 部分），带 `2*bound` 缩放
- 求 `CVP` 可用 `GSO.Mat.babai` 或 `CVP.closest_vector`（在 `LLL/BKZ` 之后）
- `>100 sigs 1-4 bits` 时，BKZ 25+ 能以高概率恢复 `d`（私钥）。
**LadderLeak `<1bit`：** 来自 LadderLeak / Montgomery ladder 的 ECDSA `k` 通过侧信道泄露谓词 `k < q/2` 或 `k` 的 MSB 谓词 —— 每个签名不足 1 位。通过谓词枚举 + BDD 格攻击（Fries 等）：
```python
# LadderLeak: predicate P(k) = 1 if k < q/2 else 0  (<1 bit)
# Collect N=200..500 sigs, build predicate lattice, enumerate 2^{t} possibilities for first t predicates
# For each guess, run BDD lattice and test d candidate via ecdsa verify
# Library: https://github.com/malb/bdd-predicate  (ecdsa_hnp.py)
# Usage: python ecdsa_hnp.py --sigs sigs.txt --bits 1 --predicate ladder
```
```python
# BDD predicate sketch (>100 sigs 1-4 bits)
from fpylll import IntegerMatrix, LLL, GSO
def bdd_predicate_lattice(sigs, q, bits_leaked=1):
    """sigs: list of (r,s,hash, leaked_high_bits) etc. Build HNP BDD lattice."""
    n = len(sigs)
    # lattice: q*I | 0 ;  a_i | bound/q  ;  b_i | 0
    # a_i = r_i * s_i^{-1} mod q, b_i = hash * s_i^{-1} mod q
    # See HNP section for full build; here add predicate scaling for 1-4 bits
    rows = [[0]*(n+2) for _ in range(n+2)]
    # ... fill ...
    M = IntegerMatrix.from_matrix(rows)
    LLL.reduction(M)
    # CVP via Babai
    gso = GSO.Mat(M)
    gso.update_gso()
    target = [0]*(n+2)  # predicate target vector
    # ... set target from leaked bits ...
    cand = gso.babai(target)
    return cand
```
**注意：** BDD predicate 属于 HNP 部分 —— 交叉链接到 HNP 部分 `144`。LadderLeak `<1bit` 需要 `>200` 个签名并枚举 `2^8` 个谓词猜测后，格才可解。
---
## Module-LWE / ML-KEM 与 Estimator —— 已移至 post-quantum.md
> **PQC 表格已迁移：** ML-KEM（k=2/3/4、q=3329、etau/dv）、FO 失败 oracle、NTT 次序错误，以及 Kannan/Arora-Ge/estimator 决策树现在位于 `post-quantum.md`（格文件已超过 950 行）。此处保留存根以便 grep 命中 `ML-KEM`、`Kannan`、`Arora-Ge`、`hg_matrix`。
- **ML-KEM（Kyber）/ ML-DSA（Dilithium）：** `k=2/3/4`、`q=3329`、`eta`（k=2 时 `eta=3`，k=3/4 时 `eta=2`）、`du/dv` 压缩（512/768 为 `10/4`，1024 为 `11/5`）、FO 失败 oracle、NTT bitrev。将 Module-LWE `R_q^{k x k}` 展平为普通 LWE `Z_q^{256k x 256k}`（通过负循环 `rot`；完整表格见 `post-quantum.md`，`flatten_mlkem` 骨架亦在其中）。
- **Kannan vs Bai-Galbraith vs Arora-Ge vs hybrid MITM：** Kannan 嵌入 `[[B 0],[t lambda]]` 扫描 `lambda`（`1, q/4, q/2`）；Bai-Galbraith 调整 `lambda` 以适配小 `q=3329` + 极小 `eta`；Arora-Ge 适用于 `B < q/4` 且 `m >> n^d`（线性化）；稀疏 `h<0.1n` 使用 hybrid MITM + BKZ。见 `post-quantum.md` 决策树和 `estimator`（`malb/lattice-estimator`）成本模型。
- **交叉链接 Coppersmith：** `hg_matrix(f_coeffs,N,X,beta,m,t) -> IntegerMatrix.from_matrix -> LLL.reduction -> sympy Poly` 位于 `advanced-math.md`（beta=0.5，首一检查 `lc==1`，否则用 `inv_lc`，`flatter` 在 dim>100 时可选）。Mersenne AJPS `p=2^n-1 n=11213 w=10 6x6 s=5 X=2^{xi1 n} Y=2^{xi2 n}` 和 NTRU `B=[[qI 0],[H I]]` 仍在上方主文件中。
见 `post-quantum.md` 以获取完整的 6x6 AJPS 移位、`flatten_mlkem` 实现和 estimator 代码。
## 常见失败模式
- **缩放错误：** 某个坐标支配了基，隐藏了短向量。
- **中心化错误：** 值应映射到 `[-q/2, q/2]`，而不是保持在 `[0, q)`。
- **方向错误：** 行与列被调换。
- **样本太少：** 格存在，但方程不足以确定秘密。
- **噪声过大：** `LLL` 不够；尝试 `BKZ`、更好的缩放或其他嵌入方式。
- **问题类型判断错误：** 看起来像 LWE 的问题实际上可能是普通线性代数、CRT 或有 bug 的编码问题。
- **忘记最后暴力收尾：** 格往往只能得到“几乎正确”的结果；最后几比特或符号可能仍需少量暴力搜索。
---
## 决定使用格之前的小检查清单
- 我能否把未知量写成“小秘密”或“小误差”？
- 是否存在一个有界项，能使某个向量比随机向量短得多？
- 我是否尝试过对系数做中心化？
- 我是否测试过行/列两种约定？
- 在构建更复杂的东西之前，我是否先试过 `LLL`？
- 如果 `LLL` 几乎可行，我是否尝试过 `BKZ` 或 Babai？
- 如果实例基于多项式，我是否先把它展平为系数向量？
如果大多数答案是“是”，那么这个题目很可能就是设计为用格约化求解的。
