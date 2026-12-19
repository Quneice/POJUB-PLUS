# CTF Crypto - 后量子识别（ML-KEM / ML-DSA / Estimator）

> 拆分自 `lattice-and-lwe.md` —— 当格文件超过 950 行时，PQC 表格放在这里。

## Module-LWE / ML-KEM (Kyber) 识别（G7）

**标准化：** ML-KEM（Kyber）、ML-DSA（Dilithium）—— NIST PQC。CTF 中会给出 `q=3329`、`N=256`、秩 `k=2/3/4`。

| 方案 | k | q | eta（私钥） | du/dv（压缩） | 环 |
|--------|---|---|---------------|----------------------|------|
| ML-KEM-512 | 2 | 3329 | 3 | du=10, dv=4 | Z_q[x]/(x^256+1) |
| ML-KEM-768 | 3 | 3329 | 2 | du=10, dv=4 | Z_q[x]/(x^256+1) |
| ML-KEM-1024| 4 | 3329 | 2 | du=11, dv=5 | Z_q[x]/(x^256+1) |

**将 Ring-LWE 展平为普通 LWE：** 将 `A in R_q^{k x k}` -> `A_flat in Z_q^{256k x 256k}`，方法是对每个多项式做负循环（negacyclic）`rot`。`b = A*s + e` 同理。于是 LWE 变为 `b_flat = A_flat * s_flat + e_flat`，其中 `s_flat,e_flat` 很小，服从 `eta`（中心二项分布）。

```python
# flatten Module-LWE to plain LWE for lattice attack (SandboxAQ style)
def flatten_mlkem(A_poly, s_poly=None, e_poly=None, q=3329):
    """A_poly: k x k list of polys length 256, s_poly: k polys.
    Returns A_flat (256k x 256k), s_flat (256k), e_flat (256k).
    Each poly -> 256x256 negacyclic matrix.
    """
    k = len(A_poly)
    N = 256
    dim = k * N
    A_flat = [[0] * dim for _ in range(dim)]
    for i in range(k):
        for j in range(k):
            poly = list(A_poly[i][j]) + [0] * (N - len(A_poly[i][j]))
            for r in range(N):
                for c in range(N):
                    if r >= c:
                        A_flat[i * N + r][j * N + c] = poly[r - c] % q
                    else:
                        A_flat[i * N + r][j * N + c] = (-poly[N + r - c]) % q
    s_flat = []
    if s_poly is not None:
        for s in s_poly:
            s_flat.extend(list(s) + [0] * (N - len(s)))
    e_flat = []
    if e_poly is not None:
        for e in e_poly:
            e_flat.extend(list(e) + [0] * (N - len(e)))
    return A_flat, s_flat, e_flat
```

**FO 失败预言机：** ML-KEM 使用 Fujisaki-Okamoto 变换 —— 解密失败会泄露 `e`，途径是 `du/dv` 压缩（有损）。CTF 可能提供失败预言机（是/否）-> 通过 BDD 加以利用。

**NTT 顺序错乱：** Kyber 的 NTT 采用位反转顺序；题目可能给出 `A_ntt` 而没有 `bitrev` —— 在 `inv_ntt` 之前先重排顺序。

---

## Kannan / Arora-Ge / LWE Estimator 决策树（G10）

**何时选用何种方法：**

- **Kannan 嵌入**（`lambda=1` 对比 Bai-Galbraith `BDGL16`）：Kannan `[[B 0],[t 1]]` 是通用的 CVP -> BDD。Bai-Galbraith 调整 `lambda` 以平衡 `||e||` 与 `||s||`，适用于 `q` 适中且 `secret` 较小的情况。启发式取 `lambda = q / (2*bound)`；可扫描 `1, q/4, q/2`。

- **Arora-Ge：** 当误差 `B < q/4` 较小且样本很多时使用线性化。构造多项式系统 `f_i(s) = ( <a_i,s> - b_i )*(...)` 于 `Z_q` 上，通过 Gröbner 基 / 线性化求解。适用于 `m >> n^d`（例如 `n=64, B<8`）。若 `B >= q/4`，优先使用格方法。

- **针对稀疏私钥的混合 MITM：** 私钥 `s` 稀疏，`h=20`，`n=512` -> 拆分 `s = s1 + s2`，在投影格上通过 `BKZ` 做中间相遇（meet-in-the-middle）。

- **LWE estimator：** 使用 `https://github.com/malb/lattice-estimator`（Albrecht 等人）来选择策略：

```python
# estimator decision sketch (run offline: python -m estimator ...)
# Input: n=512, q=3329, Xs=CBeta(eta=2), Xe=CBeta(eta=2), m=256k
# Output: cost of BKZ 40 vs Arora-Ge vs hybrid
# In CTF, estimate with: from estimator import LWE
# LWE.estimate(n, q, Xs, Xe, m)
```

**决策树：**

```
LWE instance (n,q,m,Xs,Xe)
 ├─ B < q/4 and m > 2n  --> Arora-Ge (linearize, Gröbner)
 ├─ secret sparse (h < 0.1n) --> hybrid MITM + BKZ
 ├─ dim < 80  --> Kannan embedding + LLL then CVP.closest_vector
 ├─ dim 80-150 --> Bai-Galbraith embedding + BKZ 20-30 + GSO.Mat.babai
 └─ dim >150  --> estimator + BKZ 40+ or flatter (dim>100)
```

**Estimator 指导：** `lambda=1` 为通用做法；使用 `Bai-Galbraith` 的情形是 `q` 较小（`3329`）且 `eta` 极小（`2,3`）；`estimator` 会在 `block_size` 与 `hybrid` 之间做选择。

**交叉链接：** 关于 Coppersmith 小根，参见 `advanced-math.md` 中的 `hg_matrix(f_coeffs,N,X,beta,m,t) -> IntegerMatrix -> LLL -> sympy Poly`（beta=0.5、monic 检查，flatter 可选）。



---

*反向链接：格构造参见 `lattice-and-lwe.md` 中的 NTRU（G1）、GGH（G2）、Mersenne AJPS（G3）；Coppersmith 的 `hg_matrix` 位于 `advanced-math.md`。*

