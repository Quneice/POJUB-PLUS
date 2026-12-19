# CTF 密码学 - ZKP、求解器与高级技巧

## 目录
- [ZKP 攻击](#zkp-attacks)
- [图 3-着色](#graph-3-coloring)
- [Z3 SMT 求解器指南](#z3-smt-solver-guide)
- [混淆电路：Free XOR Delta 恢复（LACTF 2026）](#garbled-circuits-free-xor-delta-recovery-lactf-2026)
- [二元组/三元组替换 -> 约束求解（LACTF 2026）](#bigramtrigram-substitution---constraint-solving-lactf-2026)
- [确定性系数的 Shamir 秘密共享（LACTF 2026）](#shamir-secret-sharing-with-deterministic-coefficients-lactf-2026)
- [受加密保护端点中的竞态条件（LACTF 2026）](#race-condition-in-crypto-protected-endpoints-lactf-2026)
- [混淆电路：通过元数据泄露恢复 AES 密钥（srdnlenCTF 2026）](#garbled-circuits-aes-key-recovery-via-metadata-leakage-srdnlenctf-2026)
- [后量子签名故障注入：MAYO（srdnlenCTF 2026）](#post-quantum-signature-fault-injection-mayo-srdnlenctf-2026)
- [基于格的阈值签名攻击：FROST（srdnlenCTF 2026）](#lattice-based-threshold-signature-attack-frost-srdnlenctf-2026)
- [Groth16 损坏的可信设置 — delta == gamma（DiceCTF 2026）](#groth16-broken-trusted-setup--delta--gamma-dicectf-2026)
- [Groth16 证明重放 — 未受约束的 Nullifier（DiceCTF 2026）](#groth16-proof-replay--unconstrained-nullifier-dicectf-2026)
- [通过验证者预言机伪造 DV-SNARG（DiceCTF 2026）](#dv-snarg-forgery-via-verifier-oracle-dicectf-2026)
- [用于排列恢复的 KZG 配对预言机（UNbreakable 2026）](#kzg-pairing-oracle-for-permutation-recovery-unbreakable-2026)
- [复用多项式系数的 Shamir 秘密共享（PoliCTF 2017）](#shamir-secret-sharing-with-reused-polynomial-coefficients-polictf-2017)

---

## ZKP 攻击

- 寻找证明中的信息泄露
- 如果要证明不可能的问题（例如对 K4 进行 3-着色），就必须作弊
- 寻找哈希碰撞，以承诺一个值却揭示另一个值
- PRNG 状态恢复：由带种子的 PRNG 生成的盐值可以被预测
- 小域暴力破解：如果你知道 `commit(i) = sha256(salt(i), color(i))` 且拥有 salt，就暴力枚举所有颜色

---

## 图 3-着色

```python
import networkx as nx
nx.coloring.greedy_color(G, strategy='saturation_largest_first')
```

---

## Z3 SMT 求解器指南

Z3 用于求解约束满足问题——当密码学问题可归约为寻找满足条件的值时很有用。

**基本用法：**
```python
from z3 import *

# Boolean variables (for bit-level problems)
bits = [Bool(f'b{i}') for i in range(64)]

# Integer/bitvector variables
x = BitVec('x', 32)  # 32-bit bitvector
y = Int('y')         # arbitrary precision int

solver = Solver()
solver.add(x ^ 0xdeadbeef == 0x12345678)
solver.add(y > 100, y < 200)

if solver.check() == sat:
    model = solver.model()
    print(model.eval(x))
```

**BPF/SECCOMP 过滤器求解：**

当题目使用 BPF 字节码校验 flag（例如自定义系统调用处理程序）时：

```python
from z3 import *

# Model flag as array of 4-byte chunks (how BPF sees it)
flag = [BitVec(f'f{i}', 32) for i in range(14)]
s = Solver()

# Constraint: printable ASCII
for f in flag:
    for byte in range(4):
        b = (f >> (byte * 8)) & 0xff
        s.add(b >= 0x20, b < 0x7f)

# Extract constraints from BPF dump (seccomp-tools dump ./binary)
mem = [BitVec(f'm{i}', 32) for i in range(16)]

# Example BPF constraint reconstruction
s.add(mem[0] == flag[0])
s.add(mem[1] == mem[0] ^ flag[1])
s.add(mem[4] == mem[0] + mem[1] + mem[2] + mem[3])
s.add(mem[8] == 4127179254)  # From BPF if statement

if s.check() == sat:
    m = s.model()
    flag_bytes = b''
    for f in flag:
        val = m[f].as_long()
        flag_bytes += val.to_bytes(4, 'little')
    print(flag_bytes.decode())
```

**将比特转换为 flag：**
```python
from Crypto.Util.number import long_to_bytes

if solver.check() == sat:
    model = solver.model()
    flag_bits = ''.join('1' if model.eval(b) else '0' for b in bits)
    print(long_to_bytes(int(flag_bits, 2)))
```

**何时使用 Z3：**
- 类型系统约束（OCaml GADTs、Haskell 类型）
- 具有代数结构的自定义哈希/密码
- 有限域上的方程组
- 题目中编码的布尔可满足性问题
- 约束传播谜题

---

## 混淆电路：Free XOR Delta 恢复（LACTF 2026）

**模式（sisyphus）：** 采用 Free XOR 优化的 Yao 混淆电路。电路被设计成正常求值只能到达一个线路标签（wire label），但需要另一个。

**Free XOR 性质：** 线路标签满足 `W_0 XOR W_1 = delta`，其中 delta 为全局秘密值。

**攻击：** 对四个加密真值表条目中的三个做 XOR，以抵消 AES 项：
```python
# Encrypted rows: E_i = AES(key_a_i XOR key_b_i, G_out_f(a,b))
# XOR of three rows where AES inputs differ by delta causes cancellation
# Reveals delta directly, then compute: W_1 = W_0 XOR delta
```

**通用经验：** 在混淆电路中，如果你能获得同一根线路的任意两个标签，就能恢复 delta 并计算出所有标签。

---

## 二元组/三元组替换 -> 约束求解（LACTF 2026）

**模式（lazy-bigrams）：** 二元组替换密码，其明文具有已知结构（NATO 音标字母表）。

**OR-Tools CP-SAT 方法：**
1. 将替换建模为单射映射（每个二元组对应一个 IntVar）
2. 根据已知 flag 前缀添加 crib 约束
3. 为合法的 NATO 单词序列添加**正则语言约束**（自动机）
4. 求解器找到唯一解

**模式（not-so-lazy-trigrams）：** “三元组替换”可分解为三个独立的单表替换密码，分别作用于位置 mod 3 的字符。

**分解洞察：** 如果密码使用 `shuffle[pos % n][char]`，则每个余数类 `pos = k (mod n)` 都是独立的单表替换。可用频率分析或已知明文分别求解每一个。

---

## 确定性系数的 Shamir 秘密共享（LACTF 2026）

**模式（spreading-secrets）：** 系数 `a_1...a_9` 是秘密 s 的确定性函数（通过以 s 为种子的 RNG 生成）。公开了一个共享份额 (x_0, y_0)。

**漏洞：** 已知一个共享份额时，方程 `y_0 = s + g(s)*x_0 + g^2(s)*x_0^2 + ... + g^9(s)*x_0^9` 关于 s 是**单变量**的。

**通过 Frobenius 求根：**
```python
# In GF(p), find roots of h(s) via gcd with x^p - x
# h(s) = s + g(s)*x_0 + ... + g^9(s)*x_0^9 - y_0
# Compute x^p mod h(x) via binary exponentiation with polynomial reduction
# gcd(x^p - x, h(x)) = product of (x - root_i) for all roots
R.<x> = PolynomialRing(GF(p))
h = construct_polynomial(x0, y0)
xp = pow(x, p, h)  # Fast modular exponentiation
g = gcd(xp - x, h)  # Extract linear factors
roots = [-g[0]/g[1]] if g.degree() == 1 else g.roots()
```

**通用经验：** 如果所有 Shamir 系数都由秘密派生，那么单个共享份额就会产生一个单变量方程。这会彻底破坏 (k,n) 阈值方案。

---

## 受加密保护端点中的竞态条件（LACTF 2026）

**模式（misdirection）：** 端点存在 TOCTOU 漏洞：`if counter < 4` 检查发生在自增之前，使得并发请求都能通过检查。

**利用：**
1. **绕过签名缓存：** 对每个请求稍作修改（例如在 nonce 前补零），使服务器无法使用缓存的验证结果
2. **同步请求：** 使用带 barrier 的多进程同时发送约 80 个请求
3. 所有请求在任何自增发生之前都通过了 `counter < 4` 检查 -> counter 跳过了上限

```python
from multiprocessing import Process, Barrier
barrier = Barrier(80)

def make_request(barrier, modified_sig):
    barrier.wait()  # Synchronize all processes
    requests.post(url, json={"sig": modified_sig})

# Launch 80 processes with unique signature modifications
processes = [Process(target=make_request, args=(barrier, modify_sig(i))) for i in range(80)]
```

**关键洞察：** `check-then-act` 模式中的 TOCTOU。寻找没有原子性/加锁的读-改-写。

---

## 混淆电路：通过元数据泄露恢复 AES 密钥（srdnlenCTF 2026）

**模式（FHAES）：** 服务使用混淆电路求值 AES，且每条连接使用固定密钥。利用混淆元数据而不是 AES 密码分析。

**攻击：**
1. 构造一个自定义电路，其中包含一个由攻击者控制的 AND 门，用于泄露全局 Free-XOR 偏移量 delta
2. 以求值者身份使用 delta 在本地对密钥编排部分（前 1360 个 AND 门）求值
3. 对前 16 次密钥编排 S-box 调用中的每一次，通过重新混淆该 S-box 分块并比较观察到的 AND 表来暴力破解输入字节
4. 根据 S-box 输出重建密钥字，并通过对 AES-128 密钥编排递推式进行代数变换来恢复完整的 128 位密钥

```python
def garble_and(A, B, D, and_idx):
    """Reproduce garbling with proper parity handling."""
    r = B & 1
    alpha = A & 1
    beta = B & 1
    # Computes gate0, gate1, z output via hash-based approach
    return gate0, gate1, z

def evaluator_and(A, B, gate0, gate1, and_idx):
    """Evaluate AND gate using hash-based approach."""
    hashA = h_wire(A, and_idx)
    hashB = h_wire(B, and_idx)
    L = hashA if (A & 1) == 0 else (hashA ^ gate0)
    R = hashB if (B & 1) == 0 else (hashB ^ gate1)
    return L ^ R ^ (A * (B & 1))
```

**关键洞察：** 跨会话使用固定密钥并采用 Free XOR 优化的混淆电路，会通过 AND 门真值表泄露密钥材料。当你知道 delta 时，每个 S-box 的输入空间足够小（256 个值），可以暴力破解。这把 LACTF 技术从“恢复 delta”扩展到了“恢复整个 AES 密钥”。

---

## 后量子签名故障注入：MAYO（srdnlenCTF 2026）

**模式（Faulty Mayo）：** 在 `mayo_sign_signature` 中，最终构造 `s = v + O*x` 之前存在一字节的故障注入窗口。通过 64 次签名查询进行受控比特翻转，可逐行恢复秘密矩阵 O。

**攻击：**
1. 逆向二进制，以将故障偏移映射到 `mayo_sign_signature` 指令
2. 对秘密矩阵 O 的 64 行中的每一行，利用含故障的签名提取 GF(16) 上的线性方程
3. 对每一行使用高斯消元求解 GF(16) 上的 17 变量线性方程组
4. 使用恢复出的 O 以及来自压缩公钥的公开种子重建等效签名器
5. 为题目消息伪造有效签名

**GF(16) 高斯消元：**
```python
# Precompute multiplication and inverse tables for GF(16)
# GF(16) = GF(2)[x] / (x^4 + x + 1), elements 0-15
INV = [0] * 16  # multiplicative inverses
MUL = [[0]*16 for _ in range(16)]  # multiplication table

def solve_linear_gf16(equations, nvars=17):
    """Gaussian elimination over GF(16)."""
    A = [x[:] + [y] for x, y in equations]
    m, row = len(A), 0
    for col in range(nvars):
        piv = next((r for r in range(row, m) if A[r][col] != 0), None)
        if piv is None: continue
        A[row], A[piv] = A[piv], A[row]
        invp = INV[A[row][col]]
        A[row] = [MUL[invp][v] for v in A[row]]
        for r in range(m):
            if r != row and A[r][col] != 0:
                f = A[r][col]
                A[r] = [A[r][c] ^ MUL[f][A[row][c]] for c in range(nvars + 1)]
        row += 1
    return [A[i][nvars] for i in range(nvars)]
```

**关键洞察：** 如果你能在签名过程中引发受控比特翻转，就可以通过故障注入攻破像 MAYO 这样的后量子签名方案。每次故障都会在 GF(16) 上产生一个线性方程，每行 17 个以上方程就足以恢复秘密。这类似于经典方案上的 DFA，只不过是在扩域上进行。

---

## 基于格的阈值签名攻击：FROST（srdnlenCTF 2026）

**模式（Threshold）：** 预处理队列容量允许收集大量签名。固定的挑战值构造使得可以对每个系数求解一维含噪线性方程。

**攻击：**
1. 通过交替选择菜单选项，利用队列深度上限（活跃数 ≤8）而不是总使用次数上限
2. 强制得到固定挑战值 `c`：每次查询时选择承诺 `w₀`，使聚合承诺在高位提取前归零
3. 在 `c` 固定时，每个系数变为：`z = λ·u + noise (mod q)`
4. 选择多个签名者子集，为每个目标签名者获得不同的拉格朗日系数尺度（小/中/大）
5. 通过区间求交与最大似然选择求解
6. 恢复 7 个签名者份额；与自己的份额结合；通过拉格朗日插值重建主秘密

**区间求交算法：**
```python
from math import ceil, floor

def intersect_intervals(intervals, lam, z, q, B):
    """Refine candidate intervals using one (λ, z) observation with noise bound B."""
    out = []
    for lo, hi in intervals:
        if lam > 0:
            kmin = ceil((lam * lo - z - B) / q)
            kmax = floor((lam * hi - z + B) / q)
            for k in range(kmin, kmax + 1):
                a = (z + q * k - B) / lam
                b = (z + q * k + B) / lam
                lo2, hi2 = max(lo, a), min(hi, b)
                if lo2 <= hi2:
                    out.append((lo2, hi2))
    # Merge overlapping intervals
    out.sort()
    merged = [out[0]] if out else []
    for lo, hi in out[1:]:
        if lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged
```

**关键洞察：** 当挑战值可控时，阈值签名方案会泄露单个份额。通过使用不同签名者子集进行查询，同一未知份额会得到不同的拉格朗日系数尺度，从而可以迭代细化区间。观测足够多时，区间会收敛到唯一值。

---

## Groth16 损坏的可信设置 — delta == gamma（DiceCTF 2026）

**模式（Housing Crisis）：** Groth16 验证器满足 `vk_delta_2 == vk_gamma_2`，这完全破坏了可靠性（soundness）。证明可以被轻易伪造。

**伪造：**
```python
from py_ecc.bn128 import G1, G2, multiply, add, neg, pairing
from py_ecc.bn128 import curve_order as q

# When delta == gamma, the pairing equation simplifies:
# e(A, B) = e(alpha, beta) * e(vk_x + C, gamma)
# Set A = vk_alpha1, B = vk_beta2, then:
# e(alpha, beta) * e(vk_x + C, gamma) = e(alpha, beta)
# → e(vk_x + C, gamma) = 1 → C = -vk_x (point negation)

forged_A = vk_alpha1   # alpha point from verification key
forged_B = vk_beta2    # beta point from verification key
forged_C = neg(vk_x)   # negate the public input accumulator

# This proof verifies for ANY public inputs
```

**检测：** 比较验证器合约中的 `vk_delta_2` 与 `vk_gamma_2`。如果相等，整个 Groth16 方案就会崩溃——任何陈述都可以被“证明”。

**何时检查：** 在尝试复杂攻击前，始终检查 Groth16 验证密钥常量。损坏的可信设置会让其他一切攻击都变得不必要。

---

## Groth16 证明重放 — 未受约束的 Nullifier（DiceCTF 2026）

**模式（Housing Crisis）：** DAO 治理从未跟踪已使用的 `proposalNullifierHash` 值，且电路没有对 nullifier 施加约束。来自设置交易的有效证明可以被无限重放。

**攻击：**
1. 找到 DAO 合约的部署/设置交易
2. 提取包含有效 Groth16 证明的构造函数参数
3. 对每个提案重放同一证明——它始终能验证通过
4. 利用提案控制 DAO 操作（下注、创建市场、结算）

**关键洞察：** 让输入不受约束的 ZK 电路以及不跟踪 nullifier 的系统容易受到重放攻击。始终检查：验证器合约是否跟踪证明的 nullifier？电路是否真的对所有声明的公开输入施加了约束？

---

## 通过验证者预言机伪造 DV-SNARG（DiceCTF 2026）

**模式（Dot）：** 针对加法器电路的 DV-SNARG（Designated Verifier Succinct Non-interactive ARGument，指定验证者简洁非交互式论证）。必须为**错误**答案生成 20 个有效证明。

**关键洞察：** 当证明者可以对验证者进行预言机访问时，DV-SNARG 会明确丧失可靠性（ePrint 2024/1138）。验证者的秘密随机性可通过查询模式提取出来。

**DPP（Dot Product Proof，点积证明）结构：**
```text
q[i] = v[i] + b*(tensor[i] - constraint[i])
where b = fixed constant (e.g., 162817)
      v[i] = random in [-256, 256]
      constraint weights r = random in [-2^40, 2^40]
```

**通过 CRS 条目抵消进行伪造：**
对于错误答案，只有输出约束（线路 N）被违反。找到两个约束贡献可相互抵消的 CRS 条目：

1. 线路 N 同时被门 G 和输出约束触及
2. 门 G 的 `pair(input1, input2)` 仅被门 G 触及
3. 在错误证明中加上 `CRS[wire_N]` 并减去 `CRS[pair]`，可抵消 `b*r_G` 项
4. 剩余的亏空 `b*r_output` 也被抵消
5. 调整 `delta = -v[N] + 2*b*v[input1]*v[input2]`，方法是在 h2 上使用 `delta*G`

**通过预言机学习秘密 v 值：**
```python
# At streak=0, submitting correct answer is "safe" — doesn't reset streak
# Use oracle to learn |v[i]| from unconstrained diagonal pairs:

for guess in range(257):  # v[i] in [-256, 256], |v[i]| in [0, 256]
    # Set pair(i,i) coefficient to guess^2
    # If guess == |v[i]|, specific oracle response differs
    response = oracle_query(guess)
    if response == "hit":
        abs_v_i = guess
        break

# Learn signs from off-diagonal unconstrained pairs (1 query each)
# Learn product sign: v[a]*v[b] sign from pair(a,b)
```

**性能：** 第 1 阶段约 364 次预言机查询（约 97 秒），20 个伪造证明约 300 秒，总计约 400 秒。

**关键洞察：** 在拥有预言机访问的情况下攻击 DV-SNARG 时，策略是：(1) 从验证者的随机性中学习少量秘密值；(2) 利用 CRS 条目之间的代数抵消来伪造证明。未受约束的 pair 索引会暴露秘密向量的纯张量积。

---

## 用于排列恢复的 KZG 配对预言机（UNbreakable 2026）

**模式（toxicwaste）：** KZG 承诺方案公开了打乱顺序的点 `{alpha^i * G1}`（i=0..n）。打乱操作隐藏了哪个点对应哪个指数。使用双线性配对作为预言机恢复指数顺序，然后提取 toxic waste `alpha`。

**扭曲映射技术：** 在超奇异配对友好曲线上，扭曲映射 `psi((x,y)) = (zeta*x, y)`（其中 `zeta^3 = 1`）可以实现指数之间的加法比较：

```python
# Pure-Python KZG pairing oracle via py_ecc (BN128) — no Sage
from py_ecc.bn128 import G1, add, multiply, pairing, curve_order, FQ, FQ2, FQ12
# Distortion map psi((x,y)) = (zeta*x, y) where zeta^3==1 in FQ2
# e(P_i, psi(P_j)) = e(G1, psi(G1))^(alpha^(a_i+a_j))
# If e(P_i, psi(P_j)) == e(P_k, psi(G1)), then a_i + a_j == a_k

# Step 1: Identify G1 (alpha^0) — the only point where e(P, psi(P)) == e(G1, psi(G1))
# Use py_ecc pairing(P, Q) after mapping Q via distortion
# Step 2: Walk the chain — find alpha*G1 via pairing comparisons
# Step 3: With ordered points, solve A(x)=0 over GF(q) to get alpha (sympy nroots)
# Step 4: Forge KZG opening proofs using recovered alpha
# Note: full pairing arithmetic requires BN128 field; see py_ecc.bn128.pairing
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import *

# For points P_i = alpha^a_i * G1 and P_j = alpha^a_j * G1:
# e(P_i, psi(P_j)) = e(G1, psi(G1))^(alpha^(a_i + a_j))
# If e(P_i, psi(P_j)) == e(P_k, psi(G1)), then a_i + a_j == a_k

# Step 1: Identify G1 (alpha^0) — the only point where e(P, psi(P)) == e(G1, psi(G1))
g1 = None
base_pairing = None
for P in shuffled_points:
    val = P.weil_pairing(psi(P), order)
    if base_pairing is None:
        base_pairing = val
        g1 = P
    elif val == base_pairing:
        g1 = P
        break

# Step 2: Walk the chain — find alpha*G1 via e(P_?, psi(G1)) comparisons
# Then alpha^2*G1 via e(alpha*G1, psi(alpha*G1)) == e(alpha^2*G1, psi(G1))
# Continue until full ordering recovered

# Step 3: With ordered points, solve A(x) = 0 over GF(q) to get alpha
# Step 4: Forge KZG opening proofs using recovered alpha
```

</details>

**关键洞察：** 双线性配对可以揭示指数之间的加法关系，而无需解决离散对数问题。配对 `e(P_i, psi(P_j))` 依赖于 `alpha^(a_i + a_j)`，因此与已知配对值比较即可确定哪个打乱点具有哪个指数。这将一个密码学打乱转化为可求解的排序问题。

---

## 复用多项式系数的 Shamir 秘密共享（PoliCTF 2017）

**模式：** 当 Shamir SSS 实现为秘密的每个字符复用相同的随机多项式系数时，份额相减会抵消高阶项。

```python
# Standard Shamir: y_i = f_i + a1*x + a2*x^2 + ... (different a_j per character)
# Broken: y_i = f_i + a1*x + a2*x^2 + ... (SAME a_j for all characters)
# Since higher-order terms are identical:
# y_1[i] - y_1[0] = f[i] - f[0]  (for share x=1)
# If f[0] is known (e.g., 'f' from flag prefix):
flag = ''.join(chr(shares[i] - shares[0] + ord('f')) for i in range(len(shares)))
```

**关键洞察：** 在正确的 Shamir SSS 中，每个秘密字节都使用独立的随机系数。当系数被复用时，在同一求值点上相减任意两个份额会抵消所有随机性，只留下对应秘密字节之间的差值。

**参考：** PoliCTF 2017
