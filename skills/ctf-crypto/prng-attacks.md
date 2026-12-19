# CTF Crypto - PRNG 攻击（CTF 时代技巧）

2017 年及以后的高级 CTF 专用 PRNG 攻击。关于基础 PRNG 恢复（MT19937、LCG 参数恢复、ChaCha20、V8 XorShift128+、密码破解），参见 [prng.md](prng.md)。

## 目录
- [通过子集和恢复 Mersenne Twister 种子（Tokyo Westerns 2017）](#mersenne-twister-seed-recovery-from-subset-sum-tokyo-westerns-2017)
- [通过约束传播恢复 MT19937 状态（HITCON 2017）](#mt19937-state-recovery-via-constraint-propagation-hitcon-2017)
- [通过 Z3 逆转 Rule 86 元胞自动机 PRNG（Insomni'hack 2018）](#rule-86-cellular-automaton-prng-reversal-via-z3-insomnihack-2018)
- [通过部分取模的 Java LCG 种子中间相遇（P.W.N. CTF 2018）](#java-lcg-seed-meet-in-the-middle-via-partial-modulo-pwn-ctf-2018)
- [通过乘法逆元反向步进 LCG（P.W.N. CTF 2018）](#lcg-backward-stepping-via-multiplicative-inverse-pwn-ctf-2018)
- [利用 ASCII 奇偶性恢复 LFSR 位折叠（X-MAS CTF 2018）](#lfsr-bit-fold-recovery-from-ascii-parity-x-mas-ctf-2018)
- [针对 PRNG 的 Z3 求解时间时序 Oracle（X-MAS CTF 2018）](#z3-solve-time-timing-oracle-on-prng-x-mas-ctf-2018)
- [向 randcrack 喂数据预测 DSA 的 k（CSAW CTF 2018）](#randcrack-fed-dsa-k-prediction-csaw-ctf-2018)
- [通过格式化字符串全局写实现时间种子 PRNG 偏移（FireShell 2019）](#time-seeded-prng-offset-via-format-string-global-write-fireshell-2019)
- [通过 UUID XOR 泄露被 NTP 投毒的 PRNG 状态（RuCTFe 2018）](#ntp-poisoned-prng-state-leak-via-uuid-xor-ructfe-2018)

---

## 通过子集和恢复 Mersenne Twister 种子（Tokyo Westerns 2017）

**模式：** 用 32 位值作种子的 MT19937 会生成子集和问题（例如“该集合中哪些元素相加等于目标值？”）。求解这些小规模子集和问题会泄露特定的 MT 输出值。恢复出索引 0 和 227 处的两个输出，就足以逆转 MT 的种子初始化过程。

**MT twist 函数关系：**
```text
mt[i] = mt[i-624] XOR twist(mt[i-624], mt[i-623])
```
在回绕处：`mt[624]` 依赖于 `mt[0]`（新周期）和 `mt[397]`（旧周期）。通过子集和求解恢复 `mt[0]` 和 `mt[227]`（后者与 `mt[624-227] = mt[397]` 相关），就足以逆转 twist 递推。

```python
import random

def crack_seed_from_two_outputs(mt0_val, mt227_val):
    """Try all 2^32 seeds until MT outputs match recovered values."""
    for seed in range(2**32):
        r = random.Random()
        r.seed(seed)
        # Generate enough to reach indices 0 and 227
        outputs = [r.getrandbits(32) for _ in range(228)]
        if outputs[0] == mt0_val and outputs[227] == mt227_val:
            return seed
    return None

# After recovering seed, all future (and past) outputs are predictable
r = random.Random()
r.seed(recovered_seed)
```

**关键洞察：** 借助 twist 函数的回绕关系，只需两个状态值（索引 0 和 227）即可恢复 MT19937 种子。任何通过可解的数学谜题暴露 MT 状态值的题目，都存在完整恢复种子的弱点。

**参考资料：** Tokyo Westerns CTF 2017

---

## 通过约束传播恢复 MT19937 状态（HITCON 2017）

**模式：** 服务器生成的问题每轮会泄露 24-120 比特的 PRNG 输出（例如部分位模式、子集和、模约减结果）。与其收集 624 个完整的 32 位输出，不如把 MT 状态建模为每个单元候选集合组成的数组，并沿 MT 递推双向传播约束。

**MT 递推依赖关系：**
```text
state[i] = state[i-624] XOR twist(state[i-624], state[i-623])
```
这意味着 `state[x]` 依赖于 `state[x-624]`、`state[x-623]` 和 `state[x-227]`（经由 generate 步骤）。任意索引处的部分知识都会向两个方向传播。

**约束传播方法：**
```python
# Model: each state word starts as a set of 2^32 candidates
# Partial observation: narrow candidates for observed indices
# Propagate: for each constrained cell, narrow related cells

def propagate_forward(state_candidates, idx):
    """MT: state[idx+624] = f(state[idx], state[idx+1])"""
    for s0 in state_candidates[idx]:
        for s1 in state_candidates[idx + 1]:
            new_val = mt_twist(s0, s1)
            state_candidates[idx + 624].add(new_val)

def propagate_backward(state_candidates, idx):
    """Invert MT twist to constrain earlier states from later ones."""
    for val in state_candidates[idx]:
        # Recover state[idx-624] given state[idx] and state[idx-623]
        for s1 in state_candidates[idx - 623]:
            s0 = mt_untwist(val, s1)
            state_candidates[idx - 624].add(s0)

# After ~20 partial observations across different positions:
# Most cells converge to single candidates → full state determined
```

**关键洞察：** MT19937 的递推依赖关系支持双向约束传播 —— 多个位置上的部分知识会不断缩小候选范围，直至确定完整的 624 字状态。所需部分观测的数量与每次观测泄露的比特数成反比：通常约 20 次、每次 24 比特以上的观测就足够了。

**参考资料：** HITCON CTF 2017

---

## 通过 Z3 逆转 Rule 86 元胞自动机 PRNG（Insomni'hack 2018）

**模式：** 使用 Wolfram 初等元胞自动机 Rule 86 作为 PRNG。借助 Z3 的 Bool 数组逆向推演 128 轮：

```python
from z3 import *

def RULE86(x, y, z):
    return Or(And(Not(x), Not(y), z), And(Not(x), y, Not(z)),
              And(x, Not(y), Not(z)), And(x, y, Not(z)))

s = Solver()
state = [Bool(f'b{i}') for i in range(256)]
# Forward-compute 128 rounds symbolically
for round in range(128):
    new_state = [RULE86(state[(i-1)%256], state[i], state[(i+1)%256]) for i in range(256)]
    state = new_state
# Constrain final state to known output
for i, bit in enumerate(known_output):
    s.add(state[i] == (bit == 1))
s.check()
model = s.model()
```

**关键洞察：** 初等元胞自动机不是单射的 —— 可能存在多个原像。但 Z3 将每个单元视为布尔变量、每次规则应用视为 CNF 子句，可以高效地处理该搜索。对 Rule 86 而言，其 DNF 有 4 项（规则号 86 的第 1、2、4、6 位 = 01010110）。可使用 `s.push()`/`s.pop()` 在各轮之间迭代回溯。该方法可推广到任何用作 PRNG 的初等 CA 规则：将规则真值表编码为布尔公式，符号化地复合 N 轮，再施加已知输出的约束。

**参考资料：** Insomni'hack CTF 2018

---

## 通过部分取模的 Java LCG 种子中间相遇（P.W.N. CTF 2018）

**模式：** Java `Random` 的输出只能看到模 62 的结果（例如密码中的字符）。完整的 48 位种子搜索不可行，但部分输出仍会泄露 LSB（`output mod 2`），而且高位可以独立恢复，因为 Java 的 LCG 采用 `(seed*a + c) >> 16`。可将其拆分为 `2^18` 的低位搜索和 `2^30` 的高位搜索。

```python
# Phase 1: enumerate 2^18 low-18-bit candidates whose nextInt(62) parities match known chars
for low in range(1 << 18):
    if simulate(low)[: K] == known_prefix: candidates.append(low)

# Phase 2: extend each candidate to 48 bits, matching next outputs
for low in candidates:
    for high in range(1 << 30):
        seed = (high << 18) | low
        if simulate(seed) == full_known: return seed
```

**关键洞察：** Java 的 LCG 会丢弃最低 16 位，因此低 18 位只影响每次 `nextInt()` 的 LSB。在该边界处拆分种子，就能把不可行的 `2^48` 搜索变成两趟 `2^18 + 2^30` 的搜索。

**参考资料：** P.W.N. CTF 2018 — PW API, writeup 12065

---

## 通过乘法逆元反向步进 LCG（P.W.N. CTF 2018）

**模式：** 恢复出正向种子后，利用乘数的模逆元向后步进：`prev = a^-1 * (state - c) mod m`。对 Java 而言：`a^-1 = -35320271006875` mod `2^48`。

```python
M = 1 << 48
a_inv = pow(25214903917, -1, M)  # Java multiplier inverse
prev_state = (a_inv * (state - 11)) % M
```

**关键洞察：** 每个模数为 2 的幂的 LCG 都是可逆的；一旦获得任意一个状态，就可以双向遍历这条链，无需从种子重新模拟。

**参考资料：** P.W.N. CTF 2018 — PW API, writeup 12065

---

## 利用 ASCII 奇偶性恢复 LFSR 位折叠（X-MAS CTF 2018）

**模式：** 自定义 PRNG 将 32 位状态的多个移位值 XOR 成 8 位输出字节。观测到的字节是 ASCII（`top bit = 0`），因此每个观测字节都会泄露内部状态的一个奇偶校验位。通过 GF(2) 上的高斯消元组合足够多的奇偶约束，即可无需暴力破解地恢复状态。

```python
# Collect parity constraints: each observed ASCII byte gives top_bit == 0
# Each bit of each byte is a linear combination of state bits
# Stack rows, solve in GF(2)
import numpy as np
A = np.array(constraint_rows, dtype=np.uint8)
b = np.array(known_bits,      dtype=np.uint8)
state = gf2_solve(A, b)
```

**关键洞察：** 输出字节折叠并不会隐藏状态；每个输出比特对状态仍然是线性的。利用 ASCII 约束可将输出字节转化为免费的奇偶方程。

**参考资料：** X-MAS CTF 2018 — Probably Really Nice Goodies from Santa, writeup 12686

---

## 针对 PRNG 的 Z3 求解时间时序 Oracle（X-MAS CTF 2018）

**模式：** 无法直接校验 PRNG 猜测，但对于正确的输入，`Solver.check()` 的耗时会明显更长，因为约束图会变成难解的 UNSAT 问题而非轻易可满足的 SAT。设置很紧的超时，通过对 Z3 计时来逐字符暴力破解。

```python
from z3 import Solver, sat
for c in string.printable:
    s = Solver()
    s.set('timeout', 500)
    s.add(prng_constraints(flag + c, ciphertext))
    t = time.time()
    if s.check() == sat and (time.time() - t) > 0.4:
        flag += c
        break
```

**关键洞察：** 许多 oracle 内部会运行求解器；错误的猜测会很快返回，因为 SAT 实例已经明显地可满足。设置一个很紧的超时，并把求解较慢的候选筛选出来。

**参考资料：** X-MAS CTF 2018 — Probably Really Nice Goodies from Santa, writeup 12686

---

## 向 randcrack 喂数据预测 DSA 的 k（CSAW CTF 2018）

**模式：** DSA 签名使用 `random.randrange()` 选取 `k`。如果服务器还暴露了会泄露 Python `random` 输出的“忘记密码”端点，就可以向 `randcrack` 喂入 624 个 32 位样本，预测下一个 `k`，并解 `x = (s*k - h) * r^-1 mod q` 得到私钥。

```python
from randcrack import RandCrack
rc = RandCrack()
for _ in range(624 // 2):
    v = getrand64()
    rc.submit(v & 0xffffffff); rc.submit(v >> 32)
k = rc.predict_randrange(2, q)
x = ((s*k - h) * pow(r, -1, q)) % q
```

**关键洞察：** Python 的 `random` 在所有调用之间共享。任何泄露 `random` 输出的端点都会污染包括 DSA 签名在内的其他所有 RNG 使用者。

**参考资料：** CSAW CTF 2018 — Disastrous Security Apparatus, writeup 12495

---

## 通过格式化字符串全局写实现时间种子 PRNG 偏移（FireShell 2019）

**模式：** 服务器用 `srand((time(0)/10) + bet)` 播种，其中 `bet` 是可写的全局变量。利用格式化字符串原语设置 `bet`，然后离线使用与目标匹配的 libc 预测后续所有 `rand()` 输出。

```python
# 1. Format-string: %Xc%Y$n  writes desired bet value at &bet (0x602020)
# 2. Locally: predict rand() with C stdlib
from ctypes import CDLL
libc = CDLL('libc.so.6')
libc.srand((int(time.time())//10) + bet_value)
predicted = [libc.rand() for _ in range(n)]
```

**关键洞察：** 用一个可写常量来偏移已知种子，会把基于时间的 RNG 变成确定性的 RNG，因为此时攻击者掌控了整个种子。

**参考资料：** FireShell CTF 2019 — casino, writeup 12916

---

## 通过 UUID XOR 泄露被 NTP 投毒的 PRNG 状态（RuCTFe 2018）

**模式：** 服务器按 `uuid = time ^ hash_state` 生成 UUID。使用返回 `0x00` 的自定义 NTP 端点注册用户；此时返回的 UUID 直接等于 `hash_state`。之后的 UUID 就可预测了：`target_uuid ^ hash_state = required_timestamp`。

```python
# 1. Point the server at attacker-controlled NTP that returns 0
# 2. Register; received UUID == internal state
# 3. For desired uuid, compute needed timestamp = uuid ^ state
# 4. Send the crafted timestamp and read the message
```

**关键洞察：** 任何通过 XOR 与用户可控值混合的随机性，都等同于直接把状态交给攻击者。应检查所有时间来源是否可被用户控制。

**参考资料：** RuCTFe 2018 — vch, writeup 12146
