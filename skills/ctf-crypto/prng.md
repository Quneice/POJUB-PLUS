# CTF Crypto - PRNG 与密钥恢复

基础性的 PRNG 状态/种子恢复技术。对于 CTF 时期的高级攻击（MT19937 约束传播、Rule 86 元胞自动机、Java LCG MITM、LFSR 位折叠、Z3 计时 oracle、randcrack DSA、NTP 投毒 UUID），参见 [prng-attacks.md](prng-attacks.md)。

## 目录
- [Mersenne Twister (MT19937) 状态恢复](#mersenne-twister-mt19937-state-recovery)
- [通过 GF(2) 矩阵从 random.random() 浮点数恢复 MT 状态 (PHD CTF Quals 2012)](#mt-state-recovery-from-randomrandom-floats-via-gf2-matrix-phd-ctf-quals-2012)
- [基于时间的种子攻击](#time-based-seed-attacks)
- [通过 Python ctypes 同步 C 的 srand/rand](#c-srandrand-synchronization-via-python-ctypes)
- [多层加密恢复](#layered-encryption-recovery)
- [LCG 参数恢复攻击](#lcg-parameter-recovery-attack)
- [ChaCha20 密钥恢复](#chacha20-key-recovery)
- [GF(2) 矩阵 PRNG 种子恢复 (0xFun 2026)](#gf2-matrix-prng-seed-recovery-0xfun-2026)
- [平方取中 PRNG 暴力破解 (UTCTF 2024)](#middle-square-prng-brute-force-utctf-2024)
- [由 Flag 字节生成的确定性 RNG + 爬山法 (VuwCTF 2025)](#deterministic-rng-from-flag-bytes--hill-climbing-vuwctf-2025)
- [逐字节 oracle 与随机模式匹配 (VuwCTF 2025)](#byte-by-byte-oracle-with-random-mode-matching-vuwctf-2025)
- [RSA 密钥复用 / 重放 (UTCTF 2024)](#rsa-key-reuse--replay-utctf-2024)
- [密码破解策略](#password-cracking-strategy)
- [Logistic 映射 / 混沌 PRNG 种子恢复 (BYPASS CTF 2025)](#logistic-map--chaotic-prng-seed-recovery-bypass-ctf-2025)
- [V8 XorShift128+ 状态恢复（Math.random 预测）](#v8-xorshift128-state-recovery-mathrandom-prediction)
- [PCG 家族 — 置换同余生成器 (XSH-RR / XSL-RR / DXSM)](#pcg-family--permuted-congruential-generator-xsh-rr--xsl-rr--dxsm)
- [xoroshiro / xoshiro 家族 — 常量与加扰器](#xoroshiro--xoshiro-family--constants--scramblers)
- [Blum-Blum-Shub (BBS) — LSB 困难性与奇偶性陷阱](#blum-blum-shub-bbs--lsb-hardness--parity-trap)
- [混沌映射 — Henon 与 Arnold 猫映射（图像置乱）](#chaotic-maps--henon--arnold-cat-map-image-scrambling)

CTF 时期（2017+）的高级攻击参见 [prng-attacks.md](prng-attacks.md)。

---

## Mersenne Twister (MT19937) 状态恢复

Python 的 `random` 模块使用 Mersenne Twister。如果你能观察到输出，就可以恢复状态并预测后续值。

**关键属性：**
- 624 × 32 位内部状态
- 每个输出都由状态经 tempering 处理得到
- 输出 624 个值后，状态会被 twist（重新生成）

**基础 untemper（反转单个输出）：**
```python
def untemper(y):
    y ^= y >> 18
    y ^= (y << 15) & 0xefc60000
    for _ in range(7):
        y ^= (y << 7) & 0x9d2c5680
    y ^= y >> 11
    y ^= y >> 22
    return y

# Given 624 consecutive outputs, recover state
state = [untemper(output) for output in outputs]
```

**64 位平台上 Python 的 randrange(maxsize)：**
- `maxsize = 2^63 - 1`，因此使用 `getrandbits(63)`
- 每个 63 位输出使用 2 个 MT 输出：`(mt1 << 31) | (mt2 >> 1)`
- 每个输出丢失 1 位 → 需要符号求解

**使用 z3 的符号方法：**
```python
from z3 import *

def symbolic_temper(y):
    y = y ^ (LShR(y, 11))
    y = y ^ ((y << 7) & 0x9d2c5680)
    y = y ^ ((y << 15) & 0xefc60000)
    y = y ^ (LShR(y, 18))
    return y

# Create symbolic MT state
mt = [BitVec(f'mt_{i}', 32) for i in range(624)]
solver = Solver()

# For each observed 63-bit output
for i, out63 in enumerate(outputs):
    if 2*i + 1 >= 624: break
    y1 = symbolic_temper(mt[2*i])
    y2 = symbolic_temper(mt[2*i + 1])
    combined = Concat(Extract(31, 0, y1), Extract(31, 1, y2))
    solver.add(combined == out63)

if solver.check() == sat:
    state = [solver.model()[mt[i]].as_long() for i in range(624)]
```

**应用场景：**
- MIME 边界预测（邮件库）
- 会话 token 预测
- CAPTCHA 绕过（可预测的验证码）
- 游戏 RNG 利用

## 通过 GF(2) 矩阵从 random.random() 浮点数恢复 MT 状态 (PHD CTF Quals 2012)

**模式：** 服务器暴露 `random.random()` 浮点输出（例如通过某个 API 端点）。标准 MT untemper 需要 624 个 32 位整数输出，但 `random.random()` 产生的是 53 位浮点数——每个观测值截断后只有 8 个可用位。预先计算好的 GF(2) 魔术矩阵可将观测到的字节值映射回 624 字的 MT 状态。

**关键洞察：** `random.random()` 返回 `(a*2^27+b)/2^53`，其中 `a` 为一个 MT 输出的 27 位，`b` 为下一个 MT 输出的 26 位。将 `int(float * 256)` 截断后每个浮点数仅得到 8 位，因此需要 3360+ 个观测值（而整数输出只需 624 个）。`not_random` 库预先计算了观测位与状态位之间的 GF(2) 关系。

```python
import random, gzip, hashlib

# Load precomputed GF(2) magic matrix (from github.com/fx5/not_random)
f = gzip.GzipFile("magic_data", "r")
magic = eval(f.read())
f.close()

def rebuild_from_floats(floats):
    """Convert float observations to byte values, then recover MT state."""
    vals = [int(f * 256) for f in floats]  # truncate to 8-bit
    return rebuild_random(vals)

def rebuild_random(vals):
    """Recover MT19937 state from 3360+ byte observations using GF(2) matrix."""
    def getbit(bit):
        assert bit >= 0
        return (vals[bit // 8] >> (7 - bit % 8)) & 1
    state = []
    for i in range(624):
        val = 0
        data = magic[i % 2]
        for bit in data:
            val <<= 1
            for b in bit:
                val ^= getbit(b + (i // 2) * 8 - 8)
        state.append(val)
    state.append(0)
    ran = random.Random()
    ran.setstate((3, tuple(state), None))
    # Advance past consumed outputs
    for i in range(len(vals) - 3201 + 394):
        ran.randint(0, 255)
    return ran

# Collect 3360+ random.random() floats from the target
floats = [...]  # observed values from server API

# Recover state and predict future outputs
my_random = rebuild_from_floats(floats[:3360])

# Verify predictions match remaining observations
for observed, predicted in zip(floats[3360:], [my_random.random() for _ in range(40)]):
    assert '%.16f' % observed == '%.16f' % predicted

# Forge password reset token (same hash the server computes)
token = hashlib.md5(('%.16f' % my_random.random()).encode()).hexdigest()
reset_url = f'http://target/reset/{user_id}-{token}/'
```

**攻击流程（密码重置 token 预测）：**
1. 从暴露随机值的 API 端点（例如 `/?count=3360`）请求 3360+ 个随机浮点值
2. 同时触发一次密码重置（重置 token 为 `md5(random.random())`）
3. 根据观测到的浮点数恢复 MT 状态
4. 预测用于生成重置 token 的那次 `random.random()` 调用
5. 用预测出的 token 构造重置 URL

**使用场景：** 服务器使用 Python 的 `random.random()` 生成安全敏感的 token（会话 ID、密码重置、CSRF token），同时又通过另一个端点暴露随机值。`not_random` 库负责位级运算——你只需专注于收集足够多的浮点观测值，并与目标操作同步时序。

---

## 基于时间的种子攻击

当加密使用基于时间的 PRNG 种子时：
```python
seed = f"{username}_{timestamp}_{random_bits}"
```

**攻击方法：**
1. **用户名：** 从元数据、邮件头、题目上下文中提取
2. **时间戳：** 从文件元数据获取（ZIP、exiftool）
3. **随机位：** 检查二进制中是否存在硬编码种子，若范围较小则暴力破解

**时间戳提取：**
```bash
# Set timezone to match target
TZ=Pacific/Galapagos exiftool file.enc
# Look for File Modification Date/Time
```

**暴力破解毫秒：**
```python
from datetime import datetime
import random

for ms in range(1000):
    ts = f"2021-02-09!07:23:54.{ms:03d}"
    seed = f"{username}_{ts}_{rdata}"
    rng = random.Random()
    rng.seed(seed)
    key = bytes(rng.getrandbits(8) for _ in range(32))
    if try_decrypt(ciphertext, key):
        print(f"Found seed: {seed}")
        break
```

## 通过 Python ctypes 同步 C 的 srand/rand

**模式：** 二进制程序启动时用 `srand(time(NULL))` 为 C 的 PRNG 设置种子，并使用 `rand()` 生成加密密钥、随机挑战或 XOR 掩码。Python 的 `random` 模块使用 Mersenne Twister（算法不同），因此调用 `random.seed(t)` 会得到错误的输出。应使用 `ctypes` 加载同一个 libc，直接调用 C 的 `srand()`/`rand()`。

**基础同步（L3akCTF 2024、MireaCTF）：**
```python
from ctypes import CDLL
from time import time

# Load the SAME libc used by the target binary
libc = CDLL('./libc.so.6')  # or CDLL('libc.so.6') for system libc

# Seed at the same second as the binary starts
libc.srand(int(time()))

# Generate the same sequence as the binary's rand() calls
for i in range(16):
    value = libc.rand() & 0xff  # match binary's truncation (e.g., & 0xff for byte)
    print(value)
```

**解密 XOR 加密数据（L3akCTF 2024 chonccfile）：**
```python
from ctypes import CDLL
from time import time
from pwn import u32, p32

libc_imp = CDLL('./libc.so.6')
libc_imp.srand(int(time()))

# Binary XORs each 4-byte block with rand() output
encrypted_data = b'...'  # read from heap/memory
result = b''
for i in range(0, len(encrypted_data), 4):
    block = u32(encrypted_data[i:i+4])
    libc_imp.rand()       # skip delay-related rand() call if binary does extra calls
    key = libc_imp.rand()
    block ^= key
    result += p32(block)
```

**时序注意事项：**
- `time(NULL)` 的粒度为 1 秒——需在与二进制程序启动的同一秒内启动利用
- 远程目标可能存在启动延迟——可尝试 `+1` 或 `+2` 秒的偏移
- 要考虑 `rand()` 调用：`srand()` 与目标使用之间可能存在这类调用（例如随机延迟）
- 首次尝试并非 100% 可靠——必要时用相邻种子重试

**关键洞察：** Python 的 `random` 与 C 的 `rand()` 是完全不同的 PRNG。当 C 二进制使用 `srand(time(NULL))` 时，要从 Python 复现该序列，唯一办法是通过 `ctypes.CDLL` 调用同一个 libc 的 `srand`/`rand`。加载题目提供的 `libc.so.6` 可获得完全一致的兼容性。这适用于任何 C PRNG 输出预测——XOR 密钥、随机挑战、token 生成或加密的堆数据。

**替代方案 — 自定义共享库（MireaCTF）：**
```c
// random_lib.c — compile with: gcc -shared -o random_lib.so random_lib.c
#include <stdlib.h>
void setseed(int seed) { srand(seed); }
int generate() { return rand() & 0xff; }
```
```python
from ctypes import CDLL
lib = CDLL('./random_lib.so')
lib.setseed(int(time()) + 1)  # +1 for remote delay
numbers = [lib.generate() for _ in range(16)]
```

---

## 多层加密恢复

当二进制程序使用多层加密时：
1. 确定加密顺序（例如 Serpent → TEA）
2. 找出种子推导方式（例如 flag 字符之和）
3. 密钥通常由 `srand()` 序列推导
4. 暴力穷举种子范围（可打印 ASCII 之和的范围有限）

## LCG 参数恢复攻击

线性同余生成器（LCG）是弱 PRNG。给定连续输出即可恢复参数：

**LCG 公式：** `x_{n+1} = (a * x_n + c) mod m`

**从输出序列恢复（SageMath）：**
```python
# Given sequence: [s0, s1, s2, s3, ...]
# crypto-attacks library: github.com/jvdsn/crypto-attacks
from attacks.lcg import parameter_recovery

sequence = [
    72967016216206426977511399018380411256993151454761051136963936354667101207529,
    49670218548812619526153633222605091541916798863041459174610474909967699929824,
    # ... more outputs
]

m, a, c = parameter_recovery.attack(sequence)
print(f"Modulus m: {m}")
print(f"Multiplier a: {a}")
print(f"Increment c: {c}")
```

**由 LCG 素数生成的弱 RSA：**
- 如果 RSA 素数由 LCG 生成，先恢复 LCG 参数
- 用已知明文异或密文提取 LCG 输出
- 重新生成相同的素数序列以分解 N

```python
# Recover XOR key (which is LCG output)
def recover_lcg_output(plaintext, ciphertext, timestamp):
    pt_bytes = plaintext.encode('utf-8').ljust(32, b'\0')
    ct_int = int.from_bytes(bytes.fromhex(ciphertext), 'big')
    return timestamp ^ int.from_bytes(pt_bytes, 'big') ^ ct_int

# After recovering LCG params, generate RSA primes
lcg = LCG(a, c, m, seed)
primes = []
while len(primes) < 8:
    candidate = lcg.next()
    if is_prime(candidate) and candidate.bit_length() == 256:
        primes.append(candidate)

n = prod(primes)
phi = prod(p - 1 for p in primes)
d = pow(65537, -1, phi)
```

## ChaCha20 密钥恢复

当 ChaCha20 密钥由可恢复的数据推导得到时：

```python
from Crypto.Cipher import ChaCha20

# If key derived from predictable source (timestamp, PID, etc.)
for candidate_key in generate_candidates():
    cipher = ChaCha20.new(key=candidate_key, nonce=nonce)
    plaintext = cipher.decrypt(ciphertext)
    if is_valid(plaintext):  # Check for expected format
        print(f"Key found: {candidate_key.hex()}")
        break
```

**用 Ghidra 模拟器提取密钥：**
当密钥由复杂函数计算得到时，用模拟执行而不是重新实现该函数。

## GF(2) 矩阵 PRNG 种子恢复 (0xFun 2026)

**模式（BitStorm）：** 仅使用 XOR、移位和循环移位的 PRNG 在 GF(2) 上是线性的。

**关键洞察：** 将整个 PRNG 表示为矩阵乘法：`output_bits = M * seed_bits (mod 2)`。只要有足够的输出，高斯消元即可恢复种子。

```python
import numpy as np

def build_prng_matrix(prng_func, seed_bits=2048, output_bits=2048):
    """Build GF(2) matrix by running PRNG on unit vectors."""
    M = np.zeros((output_bits, seed_bits), dtype=np.uint8)
    for i in range(seed_bits):
        # Set bit i of seed
        seed = 1 << (seed_bits - 1 - i)
        output = prng_func(seed)
        for j in range(output_bits):
            M[j, i] = (output >> (output_bits - 1 - j)) & 1
    return M

# Given output, solve: M * seed = output (mod 2)
# Use GF(2) Gaussian elimination (see modern-ciphers.md solve_gf2)
seed = solve_gf2(M, output_bits_array)
```

**识别：** 任何只使用 `^`、`<<`、`>>` 和按位循环移位的 PRNG。不要尝试迭代式状态恢复——直接使用矩阵方法。

---

## 平方取中 PRNG 暴力破解 (UTCTF 2024)

**模式（numbers go brrr）：** 平方取中法，种子空间很小。

```python
# PRNG: seed = int(str(seed * seed).zfill(12)[3:9])  — 6-digit seed
# Seed source: int(time.time() * 1000) % (10**6) — only 1M possibilities
# AES key: 8 rounds of PRNG, each produces seed % 2^16 as 2-byte fragment

def middle_square_keygen(seed):
    key = b''
    for _ in range(8):
        seed = int(str(seed * seed).zfill(12)[3:9])
        key += (seed % (2**16)).to_bytes(2, 'big')
    return key

# Brute-force: encrypt known plaintext, compare
for seed in range(10**6):
    key = middle_square_keygen(seed)
    if try_decrypt(ciphertext, key):
        print(f"Seed: {seed}")
        break
```

**即使交互有时间限制：** 仅需 1 组已知明密文对即可离线暴力破解。

---

## 由 Flag 字节生成的确定性 RNG + 爬山法 (VuwCTF 2025)

**模式（Totally Random Art）：** flag 字节作为 Python `random.Random()` 的种子。flag 的前 N 个字节格式已知，剩余字节会产生确定性输出。

**攻击：** 当 PRNG 种子已知或可由 flag 格式推导时，对未知字符进行爬山搜索：
```python
import random

def render(flag_bytes):
    rng = random.Random()
    rng.seed(flag_bytes)
    grid = [[0]*10 for _ in range(5)]
    for b in flag_bytes:
        steps, stroke = divmod(b, 16)
        x, y = 0, 0
        for _ in range(steps):
            dx, dy = rng.choice([(0,1),(0,-1),(1,0),(-1,0)])
            x = (x + dx) % 10
            y = (y + dy) % 5
        grid[y][x] = (grid[y][x] + stroke) % 16
    return grid

# Hill climb: try each byte value, keep the one that maximizes grid match
target = parse_target_art()
flag = list(b'VuwCTF{')
for pos in range(7, 17):
    best_score, best_char = -1, 0
    for c in range(32, 127):
        candidate = bytes(flag + [c])
        score = sum(1 for y in range(5) for x in range(10)
                    if render(candidate)[y][x] == target[y][x])
        if score > best_score:
            best_score, best_char = score, c
    flag.append(best_char)
```

---

## 逐字节 oracle 与随机模式匹配 (VuwCTF 2025)

**模式（Unorthodox IV）：** 服务器每次加密都会随机选用 N 种模式/IV 之一。可以提交自己的明文。

**攻击策略：**
1. 连接，获取加密后的 flag
2. 用已知前缀探测，检查当前连接能否“命中”flag 的模式（同一模式 = 相同密文前缀）。约 50 次探测仍不匹配则重新连接。
3. 一旦可达，测试候选字符。模式匹配且下一字节匹配 = 字符正确。模式匹配但字节不匹配 = 永久排除该候选。
4. 排除结果在重连之间持续有效。

**关键洞察：** 先探测模式可达性以避免浪费尝试次数。当模式随机化时，基于排除的搜索比基于确认的搜索更高效。

---

## RSA 密钥复用 / 重放 (UTCTF 2024)

**模式（simple signature）：** RSA 密钥在多轮之间复用，输入交替变化。

**攻击：** 把之前捕获的加密输出重新提交给服务器。如果密钥在多次交互之间保持不变，重放攻击轻而易举。务必检查不同轮次之间加密密钥是否变化。

---

## Logistic 映射 / 混沌 PRNG 种子恢复 (BYPASS CTF 2025)

**模式（Chaotic Trust）：** 使用 logistic 映射 `x_{n+1} = r * x * (1 - x)` 作为 PRNG 的流密码。密钥流由迭代后的浮点数值打包生成。

**关键洞察：** 当 `r ≈ 4.0` 时，logistic 映射是混沌但确定性的——恢复种子（初始 x 值）即可完整重建密钥流。种子通常是 0 到 1 之间的小数，例如 0.123456789。

```python
import struct

def logistic_map(x, r=3.99):
    return r * x * (1 - x)

def decrypt_logistic(cipher_hex, seed):
    cipher = bytes.fromhex(cipher_hex)
    x = seed
    stream = b""

    while len(stream) < len(cipher):
        x = logistic_map(x)
        # Pack float as bytes for keystream (check endianness)
        stream += struct.pack("<f", x)[-2:]  # or full 4 bytes

    stream = stream[:len(cipher)]
    return bytes(a ^ b for a, b in zip(cipher, stream))

# Brute-force seed precision
for precision in range(6, 12):
    for base in [123456, 234567, 314159, 271828]:
        seed = base / (10 ** precision)
        result = decrypt_logistic(cipher_hex, seed)
        if b"FLAG" in result or b"CTF" in result:
            print(f"Seed: {seed}, Flag: {result}")
```

**变体：**
- **r 参数：** 通常是 `r = 3.99` 或 `r = 4.0`（完全混沌区间）
- **打包方式：** `struct.pack("<f", x)`（4 字节）、`struct.pack("<d", x)`（8 字节），或 `[-2:]` 取 2 字节片段
- **种子范围：** 通常是可辨识的小数如 `0.123456789`，或由题目提示推导

**识别：** 题目提到 "chaos"、"logistic"、"butterfly effect"，或给出 `r` 参数。寻找包含 `x = r * x * (1 - x)` 迭代的源码。

---

## V8 XorShift128+ 状态恢复（Math.random 预测）

**模式：** Web 题目使用 `Math.floor(CONST * Math.random())` 生成 token、验证码或游戏数值。V8 的 `Math.random()` 使用 XorShift128+（xs128p）PRNG。给定连续的取整输出，可用 Z3 恢复内部状态 (state0, state1)，进而预测后续值。

**V8 内部机制：**
1. xs128p 产生 64 位状态；V8 使用 `state0 >> 12 | 0x3FF0000000000000` 构造 [1.0, 2.0) 区间内的 double，然后减去 1.0
2. `Math.random()` 从一个 **64 个值的 LIFO 缓存** 中读取。缓存为空时，`RefillCache()` 会生成 64 个新值。缓存中的值按逆序被消费
3. 输出只使用 `state0`（不使用 `state1`）

**xs128p 算法：**
```python
def xs128p(state0, state1):
    s1 = state0 & 0xFFFFFFFFFFFFFFFF
    s0 = state1 & 0xFFFFFFFFFFFFFFFF
    s1 ^= (s1 << 23) & 0xFFFFFFFFFFFFFFFF
    s1 ^= (s1 >> 17) & 0xFFFFFFFFFFFFFFFF
    s1 ^= s0 & 0xFFFFFFFFFFFFFFFF
    s1 ^= (s0 >> 26) & 0xFFFFFFFFFFFFFFFF
    state0 = state1 & 0xFFFFFFFFFFFFFFFF
    state1 = s1 & 0xFFFFFFFFFFFFFFFF
    return state0, state1, state0  # output is new state0
```

**用于 `Math.floor(CONST * Math.random())` 的 Z3 求解器：**
```python
from z3 import *
from decimal import Decimal
import struct

def to_double(value):
    double_bits = (value >> 12) | 0x3FF0000000000000
    return struct.unpack('d', struct.pack('<Q', double_bits))[0] - 1

def from_double(dbl):
    return struct.unpack('<Q', struct.pack('d', dbl + 1))[0] & 0x7FFFFFFFFFFFFFFF

def sym_xs128p(s0, s1):
    s1_ = s0
    s0_ = s1
    s1_ ^= (s1_ << 23)
    s1_ ^= LShR(s1_, 17)
    s1_ ^= s0_
    s1_ ^= LShR(s0_, 26)
    return s1, s1_  # new state0, state1

def solve_v8_random(observed_values, multiple):
    """Recover xs128p state from consecutive Math.floor(multiple * Math.random()) outputs.
    observed_values must be in REVERSE order (oldest first after tac)."""
    ostate0, ostate1 = BitVecs('ostate0 ostate1', 64)
    sym_s0, sym_s1 = ostate0, ostate1
    slvr = SolverFor("QF_BV")

    for val in observed_values:
        sym_s0, sym_s1 = sym_xs128p(sym_s0, sym_s1)
        calc = LShR(sym_s0, 12)  # V8's ToDouble mantissa bits
        # Constrain: floor(multiple * to_double(state0)) == val
        lower = from_double(Decimal(val) / Decimal(multiple))
        upper = from_double(Decimal(val + 1) / Decimal(multiple))
        lower_m = lower & 0x000FFFFFFFFFFFFF
        upper_m = upper & 0x000FFFFFFFFFFFFF
        upper_e = (upper >> 52) & 0x7FF
        slvr.add(And(lower_m <= calc, Or(upper_m >= calc, upper_e == 1024)))

    if slvr.check() == sat:
        m = slvr.model()
        return m[ostate0].as_long(), m[ostate1].as_long()
    return None, None

# Predict next values after state recovery
def predict_next(state0, state1, multiple, count):
    results = []
    for _ in range(count):
        state0, state1, output = xs128p(state0, state1)
        import math
        results.append(math.floor(multiple * to_double(output)))
    return results
```

**用法（工具：d0nutptr/v8_rand_buster）：**
```bash
# Collect observed values, reverse them (LIFO cache order), pipe to solver
cat observed_codes.txt | tac | python3 xs128p.py --multiple 100000

# Generate predictions from recovered state
python3 xs128p.py --multiple 100000 --gen <state0>,<state1>,<count>
```

**关键洞察：** LIFO 缓存意味着观测值按生成顺序的逆序排列——求解前先用 `tac` 反转。Z3 的 `QF_BV`（无量词位向量）理论能高效处理位运算。通常 5-10 个连续输出就足以得到唯一解。

**常见陷阱：**
- 忘记反转观测顺序（缓存是 LIFO）
- 多个浏览器标签页或 web worker 可能拥有各自独立的 PRNG 状态
- 当观测值跨越一次 refill 时，缓存边界（每 64 次调用）可能引入不连续

**逆向 xorshift128+（向后预测）：** 恢复状态后，将 PRNG 向后回退一步，以预测在观测序列 *之前* 生成的值。当目标值早于观测生成时（例如预测另一位用户的 2FA 验证码）这至关重要。(Midnight Flag 2026)

```python
def undo_rshift_xor(val, shift):
    """Invert val ^= (val >> shift)"""
    result = val
    for _ in range(3):  # 3 iterations sufficient for 64-bit
        result = val ^ (result >> shift)
    return result & 0xFFFFFFFFFFFFFFFF

def undo_lshift_xor(val, shift):
    """Invert val ^= (val << shift)"""
    result = val
    for _ in range(3):
        result = val ^ ((result << shift) & 0xFFFFFFFFFFFFFFFF)
    return result & 0xFFFFFFFFFFFFFFFF

def reverse_step(s0, s1):
    """Run xs128p one step backward: (s0, s1) → (old_s0, old_s1)"""
    old_s1 = s0
    known = (s1 ^ s0 ^ ((s0 >> 26) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
    x = undo_rshift_xor(known, 17)
    old_s0 = undo_lshift_xor(x, 23)
    return old_s0, old_s1

# Usage: step backward N times from recovered state
for _ in range(N):
    state0, state1 = reverse_step(state0, state1)
    predicted = math.floor(CONST * to_double(state0))
```

**使用场景：** Web 题目中 JavaScript 使用 `Math.random()` 生成看似随机的值（token、验证码、游戏掷骰）。在客户端或服务端 Node.js 代码中寻找 `Math.floor(N * Math.random())` 或 `Math.random().toString(36).substr(2)` 之类的模式。

---

## 密码破解策略

**未知密码的攻击顺序：**
1. 常见字典：`rockyou.txt`、`10k-common.txt`
2. 基于主题的字典（用户名、题目关键词）
3. 规则攻击：字典 + `best66.rule`、`dive.rule`
4. 混合攻击：`word + ?d?d?d?d`（单词 + 4 位数字）
5. 暴力破解：从 4 个字符开始，逐步增加

**带十六进制 salt 的 SHA256（VuwCTF 2025，Delicious Cooking）：** 格式为 `hash$hex_salt`。必须先将 salt 做十六进制解码，再进行 `SHA256(password + salt_bytes)`。密码通常可由安全问题推导（例如 "fav movie + PIN" = "ratatouille0000"-"ratatouille9999"）。

**CTF 密码模式：**
```text
base_password + year     → actnowonclimatechange2026
username + digits        → nemo123, admin2026
theme + numbers          → flag2026, ctf2025
leet speak               → p@ssw0rd, s3cr3t
```

**Hashcat 模式参考：**
```bash
# Common modes
-m 0      # MD5
-m 1000   # NTLM
-m 5600   # NTLMv2
-m 13600  # WinZip AES
-m 13000  # RAR5
-m 11600  # 7-Zip

# Attack modes
-a 0      # Dictionary
-a 3      # Brute force mask
-a 6      # Hybrid (word + mask)
-a 7      # Hybrid (mask + word)
```

**当题目中的密码与另一个密码相关时：**
- 尝试变体：`password + year`、`password + 123`
- 尝试反转：`drowssap`
- 尝试常见后缀：`!`、`@`、`#`、`1`、`123`
- 若已知 SMB/FTP 密码，ZIP 密码往往与之相关

---

## PCG 家族 — 置换同余生成器 (XSH-RR / XSL-RR / DXSM)

**模式：** CTF 中会使用 PCG-64（例如 NumPy 的 `pcg64`）或状态较小的自定义 PCG-32。状态更新为 LCG：`s_{n+1} = a * s_n + c mod 2^k`，其中 `k = 64` 或 `128`。输出是一个置换后的切片：`XSH-RR`、`XSL-RR` 或较新的 `DXSM`。PCG 的输出函数隐藏了若干位，但 LCG 这一步完全可逆。

**识别：** 题目导入了 `numpy.random.PCG64`、提到 `pcg`，或出现常量 `a = 6364136223846793005`（PCG 的 64 位默认乘数）或 128 位状态使用的 `a = 25492914187169442445`。

**输出置换：**

| 变体 | 状态位数 | 输出位数 | 置换 |
|---------|-----------|-------------|-------------|
| XSH-RR 64/32 | 64 | 32 | `xorshift(state>>something)`, `rotate32` 按 `state>>58` |
| XSH-RR 64/64 | 128 | 64 | `rotate64(state ^ (state>>64), state>>122)` |
| XSL-RR 128/64 | 128 | 64 | `rotate64((state>>64) ^ state, state>>122)` — 先低半与高半异或再循环移位 |
| DXSM 128/64 | 128 | 64 | `state * c2 ^ (state>>64)` 双重 xorshift 乘法 |

**标准的 128/64 XSH-RR（CTF 常用）：**

```python
MASK128 = (1 << 128) - 1
MASK64  = (1 << 64) - 1
MUL = 25492914187169442445   # PCG 128-bit default
INC = 1234567890123456789    # odd increment (challenge-specific, may be 1442695040888963407)

def rotr64(v, r):
    r &= 63
    return ((v >> r) | (v << (64 - r))) & MASK64

def pcg_output(state128):
    """XSH-RR 128->64 : rotate64(state ^ (state>>64), state>>122)"""
    xorshifted = (((state128 >> 64) ^ state128) >> 58) & MASK64  # upper bits for rotate not used here
    # canonical form per spec:
    rot = (state128 >> 122) & 63
    x = (state128 ^ (state128 >> 64)) & MASK64
    return rotr64(x, rot)

def pcg_step(state):
    return (state * MUL + INC) & MASK128

# Collect outputs, then reverse
outs = [...]  # observed 64-bit outputs
```

**为什么暴力破解可行 — 64 分支反演：**

给定一个 64 位输出 `o`，其原像状态并不唯一：循环移位量 `rot = state>>122` 是 6 位（0..63），而 `x = rotr_inv(o, rot)` 只约束了 128 位状态中的 64 位。每个 `rot` 给出一个 64 位搜索空间，通过 LCG 关系可缩减到 2 个候选。

```python
def rotl64(v, r):
    r &= 63
    return ((v << r) | (v >> (64 - r))) & MASK64

def invert_pcg_output(out, rot):
    """Given output `out` and guessed rot, recover the x = state ^ (state>>64) low 64."""
    return rotl64(out, rot)

# Full reversal: try all 64 rotations, solve LCG linkage with Z3
from z3 import BitVec, BitVecVal, Solver, LShR, RotateRight

def recover_pcg_z3(outputs):
    s = [BitVec(f's{i}', 128) for i in range(len(outputs)+1)]
    solver = Solver()
    for i in range(len(outputs)):
        solver.add(s[i+1] == s[i] * MUL + INC)  # mod 2^128 automatic for BitVec
        rot = LShR(s[i], 122)  # 6-bit rotate
        x = (s[i] ^ LShR(s[i], 64)) & 0xFFFFFFFFFFFFFFFF  # low 64 of xor
        # Z3 RotateRight expects concrete or symbolic rotation
        solver.add(RotateRight(x & 0xFFFFFFFFFFFFFFFF, rot) == outputs[i])
    # Alternative: branch instead of symbolic rotate for older Z3
    #   solver.add(Or(*[And(rot==r, RotateRight(x,r)==outputs[i]) for r in range(64)]))
    if solver.check().sat:
        m = solver.model()
        return [m[si].as_long() for si in s]
    return None
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import *

# Sage brute-force over 64 rotations, then meet-in-the-middle on state
MUL = 25492914187169442445
INC = 1442695040888963407
MASK64 = (1<<64)-1

def rotr64(v, r):
    return ((v >> r) | (v << (64 - r))) & MASK64

def sage_pcg_recover(outputs):
    # Try each rotation for first output; derive high bits, propagate via LCG, test second output
    for rot in range(64):
        x = ((outputs[0] << rot) | (outputs[0] >> (64-rot))) & MASK64  # rotl
        # x = low64(state ^ (state>>64)); so high64(state) = low64(state) ^ x ^ carry from cross
        # Brute-force low64 via second output filter (still 2^64 worst; use Z3 in practice)
        # With 3 outputs, Sage's IntegerMod ring solves directly
        R = Zmod(2**128)
        # Encode as IntegerMod and let Sage solve — prefer Z3 path above for speed
        pass
```

</details>

**Branch-Or Z3 模型：** 符号化的 `RotateRight(x, rot)`（其中 `rot` 为 `state>>122`）对 Z3 来说很难处理（符号循环移位）。可改写为对具体移位量的 64 路 `Or` —— `Or(And(rot==r, RotateRight(x, r)==out) for r in range(64))`。这样枚举了 6 位循环移位，并使求解器保持在 QF_BV 可判定片段内。两个连续输出通常就能确定唯一种子；三个输出可消除 64 分支带来的误报。

**识别方法：** 题目泄露 2-3 个连续的 `pcg64` 输出（64 位整数或由其派生的浮点数）。留意 `numpy`、`pcg` 或乘数 `6364136223846793005`（64 位）/ `25492914187169442445`（128 位）。

---

## xoroshiro / xoshiro 家族 — 常量与加扰器

**模式：** 非密码学但 CTF 可预测的生成器：`xoroshiro128+`、`xoroshiro128**`、`xoshiro256**`、`xoshiro256++`，以及 V8 中 `xoroshiro128+` 的别名 `xs128p`。它们各自有独特的线性转移（xor/shift/rotate）和一个用于隐藏状态的加扰器。

| 生成器 | 状态 | 转移常量 | 加扰器 | 输出 |
|-----------|-------|---------------------|-----------|--------|
| xs128p (V8 Math.random) | 128 (2x64) | `a=23, b=17, c=26` | `+`（加法） | `s0 + s1` |
| xoroshiro128+ | 128 (2x64) | `a=23, b=17, c=26` | `+` | `s0 + s1` |
| xoroshiro128** | 128 (2x64) | `a=24, b=16, c=22` | `**` (`rotl(s0*5,7)*9`) | `rotl(s0*5,7)*9` |
| xoshiro256** | 256 (4x64) | `a=23, b=17, c=26` 经循环移位 | `**` (`rotl(s0*5,7)*9`) | `rotl(s0*5,7)*9` |
| xoshiro256+ | 256 (4x64) | 同上 | `+` (`s0 + s3`) | `s0 + s3` |
| xoshiro256++ | 256 (4x64) | 同上 | `++` (`rotl(s0+s3,23)+s0`) | `rotl(s0+s3,23)+s0` |

**状态转移（xoroshiro128 家族）：**

```python
MASK64 = (1 << 64) - 1

def rotl64(x, k):
    return ((x << k) | (x >> (64 - k))) & MASK64

def xoroshiro128_next(s0, s1, a=23, b=17, c=26):
    s1 ^= s0
    s0 = rotl64(s0, a) ^ s1 ^ ((s1 << b) & MASK64)
    s1 = rotl64(s1, c)
    return s0, s1

def xoshiro256_next(s):
    # s = [s0,s1,s2,s3]
    t = (s[1] << 17) & MASK64
    s[2] ^= s[0]
    s[3] ^= s[1]
    s[1] ^= s[2]
    s[0] ^= s[3]
    s[2] ^= t
    s[3] = rotl64(s[3], 45)
    return s

def scrambler_plus(s0, s1):            # xoroshiro128+
    return (s0 + s1) & MASK64

def scrambler_starstar(s0):             # xoroshiro128** / xoshiro256**
    return (rotl64((s0 * 5) & MASK64, 7) * 9) & MASK64
```

**恢复状态 — 线性部分 + 加扰器：**

状态转移在 GF(2) 上是线性的；只有加扰器是非线性的（`+` 或 `*`）。对于 `+`，求和会泄露进位；对于 `**`，乘法会泄露低位。给定 3-4 个连续输出，用 BitVec 64 上的 Z3 即可恢复完整状态。

```python
from z3 import BitVec, BitVecVal, Solver, LShR, RotateLeft

def recover_xoroshiro128_plus(outputs):
    s0, s1 = BitVec('s0', 64), BitVec('s1', 64)
    solver = Solver()
    cur0, cur1 = s0, s1
    for o in outputs:
        solver.add((cur0 + cur1) == o)
        # step: s1 ^= s0; s0 = rotl(s0,23) ^ s1 ^ (s1<<17); s1 = rotl(s1,26)
        ns1 = cur1 ^ cur0
        ns0 = RotateLeft(cur0, 23) ^ ns1 ^ (ns1 << 17)
        ns1 = RotateLeft(ns1, 26)
        cur0, cur1 = ns0, ns1
    if solver.check().sat:
        m = solver.model()
        return m[s0].as_long(), m[s1].as_long()
    return None

def recover_xoshiro256_starstar(outputs):
    s = [BitVec(f's{i}', 64) for i in range(4)]
    solver = Solver()
    cur = s[:]
    for o in outputs:
        solver.add(RotateLeft((cur[0] * 5) & 0xFFFFFFFFFFFFFFFF, 7) * 9 == o)
        # xoshiro256 transition
        t = cur[1] << 17
        cur[2] ^= cur[0]
        cur[3] ^= cur[1]
        cur[1] ^= cur[2]
        cur[0] ^= cur[3]
        cur[2] ^= t
        cur[3] = RotateLeft(cur[3], 45)
        # loop continues with new cur
    if solver.check().sat:
        m = solver.model()
        return [m[si].as_long() for si in s]
    return None
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import *

# Sage: model xoroshiro as linear system over GF(2) plus scrambler as integer constraints
# For xoroshiro128+, brute-force via Sage's BitVector SAT or convert to z3 via sage's z3 interface
# Prefer pure-Python Z3 path above; Sage path mirrors it with sage's z3 solver bridge
def sage_xoroshiro(outputs):
    from sage.sat.boolean_polynomials import solve as sat_solve
    # Encode transition as Boolean polynomials, scrambler as carry constraints
    pass
```

</details>

**差分选择：** `+` 加扰器比 `**` 更弱——加法的低位是线性的（没有进位进入第 0 位），因此输出的第 0 位直接泄露 `s0[0] ^ s1[0]`。从 LSB 开始向上猜。对于 `**`，乘 5（`s0*5 = s0*4 + s0`）同样会泄露低位；`rotl(...,7)` 再将其移到第 7 位以上——先枚举低字节。

**识别方法：** 题目提到 `xoroshiro`、`xoshiro`，或出现 `rotl`/`xor`/`<<` 以及 `23,17,26` 或 `45` 之类的常量。查阅 `numpy.random` 文档：`SFC64`、`Philox` 是不同的生成器；`MT19937` 是 Mersenne。将常量与上表对照即可确认。

---

## Blum-Blum-Shub (BBS) — LSB 困难性与奇偶性陷阱

**模式：** BBS：`x_{i+1} = x_i^2 mod n`，其中 `n = p*q`，`p,q` 为满足 `= 3 mod 4` 的素数。其安全性依赖二次剩余假设——预测 LSB 与分解 `n` 同样困难——但 CTF 中的突破口往往来自 `n` 为偶数、`n` 较小，或重复泄露同一位从而将 `x_0` 钉在边界附近。

**核心代码：**

```python
def bbs_next(x, n):
    return pow(x, 2, n)

def bbs_bits(x0, n, count):
    x = x0
    out = []
    for _ in range(count):
        x = pow(x, 2, n)
        out.append(x & 1)  # LSB oracle; some CTFs use parity (x % 2) or x & 1
    return out

# BBS is unbiased: P(LSB=0) ~ 0.5 when p,q = 3 mod 4 (Blum primes)
# When n is even, parity leaks directly and LSB is trivially predictable!
```

**困难性 vs CTF 实例化：**

在分解困难性假设下（Blum-Micali），BBS 的 LSB 可证明不可预测。HTB/Bloom 的观察是：每次迭代提取超过 `O(log log n)` 位（经由 `x_i % 2^k`）会破坏该证明——但仅取 LSB 时，除非 `n` 具有特殊结构，否则仍然是困难的。

**奇偶性陷阱 — `n` 为偶数：**

如果题目生成 `n` 的方式是 `random.getrandbits(512)` 且不检查奇偶性，则 `n` 有 0.5 的概率为偶数。此时 `x_{i+1} = x_i^2 mod n` 会保持奇偶性：偶数 `x` 仍为偶数，奇数 `x` 仍为奇数，因此 LSB 序列恒为 `0` 或 `1`。检测非常简单：

```python
import hashlib

def bloom_parity_trap(n, bits):
    """If n even and 256 consecutive BBS bits are identical, we brute-force x0."""
    if n % 2 == 1:
        return None  # not trapped; need factoring path
    # All bits same => x0 had that parity throughout
    if len(set(bits)) != 1:
        return None
    const_bit = bits[0]
    # sha256('0'*256) vs sha256('1'*256) fingerprint — challenge checks this
    # HTB Bloom: service hashes the bitstring; we compare
    h0 = hashlib.sha256(b'0'*256).hexdigest()
    h1 = hashlib.sha256(b'1'*256).hexdigest()
    # Only 2 candidates survive: x0 even vs odd preimage
    # Brute-force x0 parity class and step backward via modular sqrt mod even n
    candidates = []
    if const_bit == 0:
        # x0 even — any even seed squares to even mod even n
        candidates = [2, 4]  # minimal even representatives; real solver tries sqrt chain
    else:
        candidates = [1, 3]
    return candidates, (h0, h1)

# Full BBS solver for even-n parity trap (HTB Bloom pattern)
def solve_bloom_bbs(n, observed_bits):
    # observed_bits is 256 copies of same bit? Then:
    assert len(observed_bits) == 256 and len(set(observed_bits)) == 1
    # Challenge expects you to notice the trap and return the 2 possible hash preimages
    bit = str(observed_bits[0])
    h = hashlib.sha256((bit*256).encode()).hexdigest()
    # The flag is hidden behind which candidate the oracle accepts
    print(h)
    # Then invert BBS one step at a time via Tonelli-Shanks mod n (when n even, just parity)
    return h
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import *

def sage_bbs_sqrt(x_next, n):
    # Square roots mod n = p*q via CRT; needs factorization
    # For even n, factor 2 out and solve mod odd part, then combine
    p, q = factor(n)  # Sage factor
    # Tonelli-Shanks for p,q = 3 mod 4: sqrt(x) = x^((p+1)//4) mod p
    roots_p = [pow(int(x_next % p), (int(p)+1)//4, int(p))]
    roots_p.append(int(p) - roots_p[0])
    roots_q = [pow(int(x_next % q), (int(q)+1)//4, int(q))]
    roots_q.append(int(q) - roots_q[0])
    # CRT combine — 4 roots
    return crt_combine(roots_p, roots_q, p, q)
```

</details>

**BBS 通用攻击检查清单：**

1. 检查 `n % 2 == 0` → 奇偶性陷阱 → 常量位指纹 `sha256('0'*256)` / `sha256('1'*256)`，只有 2 个候选。
2. 若 `n` 较小（< 512 位）→ 用 `yafu`/`factordb`/`sage` 分解，然后对 Blum 素数用 Tonelli-Shanks `(p+1)//4` 求平方根，从任意 `x_i` 反向回退。
3. 若每次迭代泄露多位（>1 位，例如 `x_i & 0xFF`）→ 对截断后的 `x_i` 使用 Coppersmith/格方法。
4. 仅泄露 LSB、`n` 为奇数且很大 → 困难；题目必须给出偶数 `n` 或泄露额外位。

**参考：** HTB Bloom，Blum-Micali 1984。

---

## 混沌映射 — Henon 与 Arnold 猫映射（图像置乱）

**模式：** 通过混沌映射进行图像加密：Henon 映射打乱像素位置或与密钥流 XOR；Arnold 猫映射对 `N x N` 块进行置换，所用矩阵为 `[[1,p],[q,p*q+1]] mod N`。第一层置乱很容易被削弱——暴力穷举混沌种子 + 映射参数，并用 PNG 文件头评分。

**Henon 映射：**

```
x_{n+1} = 1 - a*x_n^2 + y_n
y_{n+1} = b*x_n
a = 1.4, b = 0.3  (classic chaotic regime)
```

```python
def henon(x, y, a=1.4, b=0.3):
    x_next = 1 - a*x*x + y
    y_next = b*x
    return x_next, y_next

def henon_keystream(x0, y0, n, a=1.4, b=0.3):
    x, y = x0, y0
    ks = []
    for _ in range(n):
        x, y = henon(x, y, a, b)
        ks.append(int(abs(x) * 1e9) & 0xff)  # challenge-specific extraction
    return bytes(ks)

# Brute-force x0 when quantized to 4 decimals (10000 possibilities per y0)
def brute_henon(cipher, y0=0.0):
    best = (None, -1)
    for x0_int in range(-10000, 10000):
        x0 = x0_int / 10000
        ks = henon_keystream(x0, y0, len(cipher))
        pt = bytes(c ^ k for c, k in zip(cipher, ks))
        # PNG header scoring: 89 50 4E 47 0D 0A 1A 0A
        score = sum(1 for a, b in zip(pt[:8], b'\x89PNG\r\n\x1a\n') if a == b)
        if score > best[1]:
            best = ((x0, y0, pt), score)
            if score == 8:
                return best[0]
    return best[0]
```

**Arnold 猫映射 — 正向、逆向与暴力破解：**

猫映射按如下方式置换像素 `(x,y)`：

```
[x'] = [[1, p    ]] [x]  mod N
[y']   [[q, p*q+1]] [y]
```

其逆变换为：

```
M^{-1} = [[p*q+1, -p]]  mod N
         [[-q,     1]]
```

```python
def arnold_forward(x, y, p, q, N):
    return ( (x + p*y) % N, (q*x + (p*q+1)*y) % N )

def arnold_inverse(x, y, p, q, N):
    return ( ((p*q+1)*x - p*y) % N, (-q*x + y) % N )

def arnold_scramble(img, p, q, N, rounds=1):
    """Permute N x N image `rounds` times with cat map."""
    out = [[0]*N for _ in range(N)]
    for y in range(N):
        for x in range(N):
            nx, ny = x, y
            for _ in range(rounds):
                nx, ny = arnold_forward(nx, ny, p, q, N)
            out[ny][nx] = img[y][x]
    return out

def arnold_unscramble(img, p, q, N, rounds=1):
    out = [[0]*N for _ in range(N)]
    for y in range(N):
        for x in range(N):
            nx, ny = x, y
            for _ in range(rounds):
                nx, ny = arnold_inverse(nx, ny, p, q, N)
            out[ny][nx] = img[y][x]
    return out

# Brute-force p,q in [1,5] + quantized x0 for Henon-XOR layer, score with PNG header
PNG_MAGIC = b'\x89PNG\r\n\x1a\n'

def brute_arnold_henon(cipher_img, N):
    for p in range(1, 6):
        for q in range(1, 6):
            # try unscrambling with this cat map
            unscrambled = arnold_unscramble(cipher_img, p, q, N, rounds=1)
            flat = bytes(v & 0xff for row in unscrambled for v in row)
            # score header
            if flat[:8] == PNG_MAGIC:
                print(f"cat map p={p} q={q} -> PNG header matched")
                return p, q, flat
            # if Henon XOR layer present, nest x0 brute-force inside (4-decimal quantized)
            for x0_int in range(0, 10000):
                x0 = x0_int / 10000
                ks = henon_keystream(x0, 0.0, len(flat))
                pt = bytes(c ^ k for c, k in zip(flat, ks))
                if pt[:8] == PNG_MAGIC:
                    return p, q, x0, pt
    return None
```

<details><summary>Sage 回退方案（可选）</summary>

```python
from sage.all import *

def sage_arnold_period(p, q, N):
    M = matrix(Zmod(N), [[1, p],[q, p*q+1]])
    # period is order of M in GL(2, Z_N)
    return M.multiplicative_order()
```

</details>

**评分 oracle：** 每次尝试解置乱后，检查 `pt[:8] == b'\x89PNG\r\n\x1a\n'` 或 `pt[1:4] == b'PNG'` 以及 `pt[12:16] == b'IHDR'`。猫映射的周期整除 `3*N`（`N` 为素数时；`N` 为 2 的幂时周期则极小），因此迭代 `period` 次会回到原始图像——可用它来限定搜索范围。

**识别方法：** 题目给出被打乱的图像，提到 `Henon`、`Arnold`、`cat map`、`chaotic`，或给出矩阵 `[[1,p],[q,pq+1]]`。密钥空间极小：`p,q` 在 `[1,5]` 内，`x0` 量化到 4 位小数（1 万次尝试）。从文件头评分入手，而不是熵值。
