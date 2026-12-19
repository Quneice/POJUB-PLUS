# CTF 逆向 - 竞赛特定模式（第 1 部分）

## 目录
- [隐藏模拟器操作码 + LD_PRELOAD 密钥提取 (0xFun 2026)](#hidden-emulator-opcodes--ld_preload-key-extraction-0xfun-2026)
- [Spectre-RSB SPN 密码 — 静态参数提取 (0xFun 2026)](#spectre-rsb-spn-cipher--static-parameter-extraction-0xfun-2026)
- [通过平滑度恢复图像 XOR 掩码 (VuwCTF 2025)](#image-xor-mask-recovery-via-smoothness-vuwctf-2025)
- [通过 mmap RWX 在数据区段执行 shellcode (VuwCTF 2025)](#shellcode-in-data-section-via-mmap-rwx-vuwctf-2025)
- [递归 execve 减法 (VuwCTF 2025)](#recursive-execve-subtraction-vuwctf-2025)
- [逐字节分组密码攻击 (UTCTF 2024)](#byte-at-a-time-block-cipher-attack-utctf-2024)
- [数学收敛位图 (EHAX 2026)](#mathematical-convergence-bitmap-ehax-2026)
- [Windows PE XOR 位图提取 + OCR (srdnlenCTF 2026)](#windows-pe-xor-bitmap-extraction--ocr-srdnlenctf-2026)
- [两阶段加载器：RC4 门 + VM 约束 (srdnlenCTF 2026)](#two-stage-loader-rc4-gate--vm-constraints-srdnlenctf-2026)
- [通过中间相遇攻击反演 GBA ROM VM 哈希 (srdnlenCTF 2026)](#gba-rom-vm-hash-inversion-via-meet-in-the-middle-srdnlenctf-2026)
- [Sprague-Grundy 博弈论二进制 (DiceCTF 2026)](#sprague-grundy-game-theory-binary-dicectf-2026)
- [内核模块迷宫求解 (DiceCTF 2026)](#kernel-module-maze-solving-dicectf-2026)
- [带通道同步的多线程 VM (DiceCTF 2026)](#multi-threaded-vm-with-channel-synchronization-dicectf-2026)
- [通过字符串差异检测被植入后门的共享库 (Hack.lu CTF 2012)](#backdoored-shared-library-detection-via-string-diffing-hacklu-ctf-2012)
- [自定义 binfmt 内核模块与 RC4 平坦二进制 (BSidesSF 2026)](#custom-binfmt-kernel-module-with-rc4-flat-binaries-bsidessf-2026)
- [哈希解析导入 / 无导入勒索软件 (BSidesSF 2026)](#hash-resolved-imports--no-import-ransomware-bsidessf-2026)
- [ELF 区段头损坏反分析 (BSidesSF 2026)](#elf-section-header-corruption-for-anti-analysis-bsidessf-2026)
- [用 VM 跟踪差异比较代替完整反汇编 (CONFidence CTF 2019 Teaser)](#vm-trace-diffing-instead-of-full-disassembly-confidence-ctf-2019-teaser)

---

## 隐藏模拟器操作码 + LD_PRELOAD 密钥提取 (0xFun 2026)

**模式（CHIP-8）：** 非标准操作码 `FxFF` 触发隐藏的 `superChipRendrer()` → AES-256-CBC 解密。密钥由二进制常量派生。

**技术：**
1. 检查所有指令分派分支，寻找非标准操作码
2. 隐藏操作码可能触发加密函数（OpenSSL）
3. 使用 `LD_PRELOAD` 钩住 `EVP_DecryptInit_ex`，在运行时捕获 AES 密钥：

```c
#include <openssl/evp.h>
int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                       ENGINE *impl, const unsigned char *key,
                       const unsigned char *iv) {
    // Log key
    for (int i = 0; i < 32; i++) printf("%02x", key[i]);
    printf("\n");
    // Call original
    return ((typeof(EVP_DecryptInit_ex)*)dlsym(RTLD_NEXT, "EVP_DecryptInit_ex"))
           (ctx, type, impl, key, iv);
}
```

```bash
gcc -shared -fPIC -ldl -lssl hook.c -o hook.so
LD_PRELOAD=./hook.so ./emulator rom.ch8
```

---

## Spectre-RSB SPN 密码 — 静态参数提取 (0xFun 2026)

**模式：** 二进制使用缓存侧信道实现 S-box，但所有密码参数（轮密钥、S-box 表、置换）都位于二进制的数据区段中。

**关键洞察：** 不要尝试在特殊硬件上运行。静态提取参数：
- 8 个 S-box × 8 个输出位，每个 256 项
- 值 `0x340` = 位 1，`0x100` = 位 0
- 64 字节置换表，8 个轮密钥

```python
# Extract from binary data section
import struct
sbox = [[0]*256 for _ in range(8)]
for i in range(8):
    for j in range(256):
        val = struct.unpack('<I', data[sbox_offset + (i*256+j)*4 : ...])[0]
        sbox[i][j] = 1 if val == 0x340 else 0
```

**经验：** 侧信道实现会将查找表嵌入内存中。静态提取它们。

---

## 通过平滑度恢复图像 XOR 掩码 (VuwCTF 2025)

**模式（Trianglification）：** 图像被划分为三角形区域，每个区域用 `key = (mask * x - y) & 0xFF` 进行 XOR 加密，其中 mask 未知（0-255）。

**恢复：** 自然图像具有平滑的梯度。暴力枚举 mask（每个区域 256 个值），按相邻像素差异评分：

```python
import numpy as np
from PIL import Image

img = np.array(Image.open('encrypted.png'))

def score_smoothness(region_pixels, mask, positions):
    decrypted = []
    for (x, y), pixel in zip(positions, region_pixels):
        key = (mask * x - y) & 0xFF
        decrypted.append(pixel ^ key)
    # Score: sum of absolute differences between adjacent pixels
    return -sum(abs(decrypted[i] - decrypted[i+1]) for i in range(len(decrypted)-1))

for region in regions:
    best_mask = max(range(256), key=lambda m: score_smoothness(region, m, positions))
```

**搜索空间：** 256 个候选 × N 个区域 = 微不足道。平滑度对自然图像是可靠的评分指标。

---

## 通过 mmap RWX 在数据区段执行 shellcode (VuwCTF 2025)

**模式（Missing Function）：** 二进制将数据重定位到 RWX 内存（使用 PROT_READ|PROT_WRITE|PROT_EXEC 的 mmap）并跳转执行。

**检测：** 查找带 PROT_EXEC 标志的 `mmap`。嵌入的 shellcode 常使用带轮换密钥的 XOR。

**分析：** 提取数据区段，应用 XOR 密钥（尝试 3 字节轮换），反汇编结果。

---

## 递归 execve 减法 (VuwCTF 2025)

**模式（String Inspector）：** 二进制通过 `execve` 递归调用自身，每次减去常量。

**解法：** 找到基线情况并反向推导。通常是像 `N * M + remainder` 这样的数学关系。

---

## 逐字节分组密码攻击 (UTCTF 2024)

**模式（PES-128）：** 第一个输出字节仅依赖于第一个输入字节（无扩散）。

**攻击：** 对每个位置尝试全部 256 个字节值，将输出字节与目标密文比较。每个字节一个匹配 = 无需知道密钥即可完整恢复明文。

**检测：** 改变一个输入字节 → 仅对应的输出字节变化。这意味着零跨字节扩散 = 可轻易破解。

---

## 数学收敛位图 (EHAX 2026)

**模式（Compute It）：** 二进制通过牛顿法收敛性对复平面坐标分类。分类结果排列成网格，以 ASCII 艺术拼出 flag。

**识别：**
- 包含坐标对 (x, y) 的输入文件
- 二进制迭代数学函数（例如 z^3 - 1 = 0）并输出通过/失败
- 网格尺寸由点数量暗示（例如 2600 = 130×20）
- 5 像素高的 ASCII 艺术字体在 CTF 中很常见

**z^3 - 1 的牛顿法：**
```python
def newton_converges_to_one(px, py, max_iter=50, target_count=12):
    """Returns True if Newton's method converges to z=1 in exactly target_count steps."""
    x, y = px, py
    count = 0
    for _ in range(max_iter):
        f_real = x**3 - 3*x*y**2 - 1.0
        f_imag = 3*x**2*y - y**3
        J_rr = 3.0 * (x**2 - y**2)
        J_ri = 6.0 * x * y
        det = J_rr**2 + J_ri**2
        if det < 1e-9:
            break
        x -= (f_real * J_rr + f_imag * J_ri) / det
        y -= (f_imag * J_rr - f_real * J_ri) / det
        count += 1
        if abs(x - 1.0) < 1e-6 and abs(y) < 1e-6:
            break
    return count == target_count

# Read coordinates and render bitmap
points = [(float(x), float(y)) for x, y in ...]
bits = [1 if newton_converges_to_one(px, py) else 0 for px, py in points]
WIDTH = 130  # 2600 / 20 rows
for r in range(len(bits) // WIDTH):
    print(''.join('#' if bits[r*WIDTH+c] else '.' for c in range(WIDTH)))
```

**关键洞察：** 该二进制是一个数学分类器，而不是 flag 校验器。flag 存在于分类结果的视觉模式中，而不是二进制的输出中。逆向数学逻辑，应用到所有坐标，并可视化为位图。

---

## Windows PE XOR 位图提取 + OCR (srdnlenCTF 2026)

**模式（Artistic Warmup）：** 二进制渲染输入文本，并将渲染后的位图与存储在 `.rdata` 中经常量 XOR 的期望像素数据比较。无需计算——直接提取期望像素。

**攻击：**
1. 逆向核心校验函数以识别渲染和比较逻辑
2. 在 `.rdata` 中找到期望像素数据块（寻找比较附近引用的大型数据块）
3. 与常量（例如 0xAA）XOR 以恢复期望的渲染 DIB
4. 保存为图像并 OCR 以恢复 flag 文本

```python
import numpy as np
from PIL import Image

with open("binary.exe", "rb") as f:
    data = f.read()

# Extract from .rdata section (offsets from reversing)
blob_offset = 0xC3620  # .rdata offset to XOR'd blob
blob_size = 0x15F90     # 450 * 50 * 4 (BGRA)
blob = np.frombuffer(data[blob_offset:blob_offset + blob_size], dtype=np.uint8)
expected = blob ^ 0xAA  # XOR with constant key

# Reshape as BGRA image (dimensions from reversing)
img = expected.reshape(50, 450, 4)
channel = img[:, :, 0]  # Take one channel (grayscale text)
Image.fromarray(channel, "L").save("target.png")

# OCR with charset whitelist
import subprocess
result = subprocess.run(
    ["tesseract", "target.png", "stdout", "-c",
     "tessedit_char_whitelist=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789{}_"],
    capture_output=True, text=True)
print(result.stdout)
```

**关键洞察：** 当二进制渲染文本并比较像素时，期望像素数据就是渲染为图像的 flag。直接从二进制数据区段中提取它，无需理解渲染逻辑。使用字符集白名单的 OCR 可提高 CTF flag 字符的准确率。

---

## 两阶段加载器：RC4 门 + VM 约束 (srdnlenCTF 2026)

**模式（Cornflake v3.5）：** 两阶段恶意软件加载器——阶段 1 使用 RC4 用户名门，阶段 2 从 C2 下载，包含基于 VM 的密码校验。

**阶段 1 — RC4 用户名恢复：**
```python
def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)

# Key from binary strings, ciphertext from stored hex
username = rc4(b"s3cr3t_k3y_v1", bytes.fromhex("46f5289437bc009c17817e997ae82bfbd065545d"))
```

**阶段 2 — VM 约束提取：**
1. 从 C2 端点下载阶段 2（例如 `/updates/check.php`）
2. 逆向 VM 字节码解释器（通常 15-20 个操作码）
3. 提取关于 flag 字符的线性等式约束
4. 求解约束系统（Z3 或手动）

**关键洞察：** 多阶段加载器通常对第一道门使用简单加密（RC4），对第二道门使用更复杂的校验（自定义 VM）。VM 内存可能未初始化（全为零），这极大简化了约束提取，因为依赖内存的操作变成了常量。

---

## 通过中间相遇攻击反演 GBA ROM VM 哈希 (srdnlenCTF 2026)

**模式（Dante's Trial）：** Game Boy Advance ROM 实现了一个自定义 VM。哈希函数使用 FNV-1a 变体，并带未初始化内存（保持全零）。中间相遇攻击拆分搜索空间。

**哈希函数结构：**
```python
# FNV-1a variant with XOR/multiply
P = 0x100000001b3        # FNV prime
CUP = 0x9e3779b185ebca87  # Golden ratio constant
MASK64 = (1 << 64) - 1

def fmix64(h):
    """Finalization mixer."""
    h ^= h >> 33; h = (h * 0xff51afd7ed558ccd) & MASK64
    h ^= h >> 33; h = (h * 0xc4ceb9fe1a85ec53) & MASK64
    h ^= h >> 33
    return h

def hash_input(chars, seed_lo=0x84222325, seed_hi=0xcbf29ce4):
    hlo, hhi, ptr = seed_lo, seed_hi, 0
    for c in chars:
        # tri_mix(c, mem[ptr]) — mem is always 0
        delta = ((ord(c) * CUP) ^ (0 * P)) & MASK64
        hlo = ((hlo ^ (delta & 0xFFFFFFFF)) * (P & 0xFFFFFFFF)) & 0xFFFFFFFF
        hhi = ((hhi ^ (delta >> 32)) * (P >> 32)) & 0xFFFFFFFF
        ptr = (ptr + 1) & 0xFF
    combined = ((hhi << 32) | (hlo ^ ptr)) & MASK64
    return fmix64((combined * P) & MASK64)
```

**中间相遇攻击：**
```python
import string

TARGET = 0x73f3ebcbd9b4cd93
LENGTH = 6
SPLIT = 3
charset = [c for c in string.printable if 32 <= ord(c) < 127]

# Forward pass: enumerate first 3 characters from seed state
forward = {}
for c1 in charset:
    for c2 in charset:
        for c3 in charset:
            state = hash_forward(seed, [c1, c2, c3])
            forward[state] = c1 + c2 + c3

# Backward pass: invert fmix64 and final multiply, enumerate last 3 chars
inv_target = invert_fmix64(TARGET)
for c4 in charset:
    for c5 in charset:
        for c6 in charset:
            state = hash_backward(inv_target, [c4, c5, c6])
            if state in forward:
                print(f"Found: {forward[state]}{c4}{c5}{c6}")
```

**关键洞察：** 中间相遇将搜索量从 `95^6 ≈ 7.4×10^11` 降到 `2×95^3 ≈ 1.7×10^6`——约 430,000 倍加速。当哈希函数可从输出侧求逆（即 `fmix64` 和最后的乘法可以撤销）时至关重要。此外，保持为零的未初始化 VM 内存通过移除一个变量简化了哈希函数。

---

## Sprague-Grundy 博弈论二进制 (DiceCTF 2026)

**模式（Bedtime）：** stripped Rust 二进制进行 N 轮有界 Nim。每轮有若干堆和一个最大移动参数 k。当处于必败局面时，二进制使用 PRNG 决定移动；用户必须最优应对，使 PRNG 最终生成非法移动（返回 1）。返回值之和必须等于目标值。

**博弈论识别：**
- 有界 Nim：每回合从任意堆中移除 1 到 k 个物品
- 每堆的 **Grundy 值**：`pile_value % (k+1)`
- 所有 Grundy 值的 **XOR**：非零 = 必胜（N 局面），零 = 必败（P 局面）
- N 局面：计算机自动获胜（返回 0）
- P 局面：计算机使用 PRNG，可能做出非法移动（返回 1）

**通过用户反馈跟踪 PRNG 状态：**
```python
MASK64 = (1 << 64) - 1

def prng_step(state, pile_count, k):
    """Computer's PRNG move. Returns (pile_idx, amount, new_state)."""
    r12 = state[2] ^ 0x28027f28b04ccfa7
    rax = (state[1] + r12) & MASK64
    s0_new = ROL64((state[0] ** 2 + rax) & MASK64, 32)
    r12_upd = (r12 + rax) & MASK64
    s0_final = ROL64((s0_new ** 2 + r12_upd) & MASK64, 32)

    pile_idx = rax % pile_count
    amount = (r12_upd % k) + 1
    return pile_idx, amount, [s0_final, r12_upd, state[2]]

# Critical: state[2] updated ONLY by user moves (XOR of pile_idx, amount, new_value)
# PRNG moves do NOT affect state[2] — creates feedback loop
```

**求解方法：**
1. 用 GDB 转储游戏数据（所有带堆值和参数的条目）
2. 分类：统计 P 局面（返回 1）与 N 局面（返回 0）
3. 模拟每个 P 局面：PRNG 移动 → 用户最优应对 → 跟踪 state[2]
4. 将用户移动编码为输入格式（4 位十进制对，逆序）

**关键洞察：** 当游戏二进制的 PRNG 状态依赖于用户输入时，必须模拟整个反馈循环——而不仅仅是求解博弈论。使用 GDB 硬件观察点来发现哪些状态变量受用户移动与计算机移动影响。

---

## 内核模块迷宫求解 (DiceCTF 2026)

**模式（Explorer）：** Rust 内核模块通过 `/dev/challenge` ioctl 实现 3D 迷宫。在迷宫中导航，避开诱饵出口（status=2），找到真正出口（status=1），读取 flag。

**Ioctl 枚举：**
| 命令 | 描述 |
|---------|-------------|
| `0x80046481-83` | 获取迷宫维度（3 个轴，各 8-16） |
| `0x80046485` | 获取状态：0=进行中，1=WIN，2=诱饵 |
| `0x80046486` | 获取墙体位域（6 个方向） |
| `0x80406487` | 获取 flag（64 字节，仅当 status=1） |
| `0x40046488` | 向某方向移动（0-5） |
| `0x6489` | 重置位置 |

**带诱饵规避的 DFS 求解器：**
```c
// Minimal static binary using raw syscalls (no libc) for small upload size
// gcc -nostdlib -static -Os -fno-builtin -o solve solve.c -Wl,--gc-sections && strip solve

int visited[16][16][16];
int bad[16][16][16];   // decoy positions across resets

void dfs(int fd, int x, int y, int z) {
    if (visited[x][y][z] || bad[x][y][z]) return;
    visited[x][y][z] = 1;

    int status = ioctl_get_status(fd);
    if (status == 1) { read_flag(fd); exit(0); }
    if (status == 2) { bad[x][y][z] = 1; return; }  // decoy — mark bad

    int walls = ioctl_get_walls(fd);
    int dx[] = {1,-1,0,0,0,0}, dy[] = {0,0,1,-1,0,0}, dz[] = {0,0,0,0,1,-1};
    int opp[] = {2,3,0,1,5,4};  // opposite directions for backtracking

    for (int dir = 0; dir < 6; dir++) {
        if (!(walls & (1 << dir))) continue;  // wall present
        ioctl_move(fd, dir);
        dfs(fd, x+dx[dir], y+dy[dir], z+dz[dir]);
        ioctl_move(fd, opp[dir]);  // backtrack
    }
}
// After decoy hit: reset via ioctl 0x6489, clear visited, re-run DFS
```

**远程部署：** 通过 netcat shell 以 base64 分块上传二进制，解码并执行。

**关键洞察：** 对于内核模块挑战，将测试二进制注入 initramfs 并动态探测 ioctl 比静态逆向 stripped 内核模块更快。保持求解器二进制最小化（原始系统调用，无 libc）以实现快速上传。

---

## 带通道同步的多线程 VM (DiceCTF 2026)

**模式（locked-in）：** 自定义栈式 VM 运行 16 个并发线程校验一个 30 字符的 flag。线程通过基于 futex 的通道通信。流水线：输入 → XOR 打乱 → 变换 → base-4 状态机 → 最终校验。

**分析方法：**
1. **识别线程角色** 通过在 GDB 中跟踪通道读写模式
2. **提取常量**（XOR 打乱值、查找表）通过在特定操作码上设置断点
3. **注意逻辑反转：** 有效性检查对有效返回 0，对阻止返回非零（与直觉相反）
4. **检测 futex 怪癖：** 对未持有 mutex 的 `unlock_pi` 返回 EPERM=1，可能改变所有计算

**针对受限状态机的 BFS 状态空间搜索：**
```python
from collections import deque

def solve_flag(scramble_vals, lookup_table, initial_state, target_state):
    """BFS through state machine to find valid flag bytes."""
    flag = [None] * 30
    # Known prefix/suffix from flag format
    flag[0:5] = list(b'dice{')
    flag[29] = ord('}')

    # For each unknown position, try all printable ASCII
    states = {initial_state}
    for pos in range(28, 4, -1):  # processed in reverse
        next_states = {}
        for state in states:
            for ch in range(32, 127):
                transformed = transform(ch, scramble_vals[pos])
                digits = to_base4(transformed)
                new_state = apply_digits(state, digits, lookup_table)
                if new_state is not None:  # valid path exists
                    next_states.setdefault(new_state, []).append((state, ch))
        states = set(next_states.keys())

    # Trace back from target_state to recover flag
```

**关键洞察：** 多线程 VM 需要跨线程边界跟踪数据流。基于通道的通信形成流水线——通过观察每个线程读写的通道来识别其角色（输入、变换、校验、输出）。影响计算的常量可能来自意外来源（futex 返回值、线程 ID）。

---

## 通过字符串差异检测被植入后门的共享库 (Hack.lu CTF 2012)

**模式（Zombie Lockbox）：** 一个 setuid 二进制使用 `strcmp` 进行密码校验。期望密码可通过 `strings` 看到，并且在 GDB 下有效（GDB 会丢弃 suid），但正常运行时会失败。该二进制链接到一个非标准 libc，它会根据 suid 状态修补函数行为。

**检测步骤：**
1. 使用 `ldd` 检查非标准库路径：
```bash
ldd ./binary
# Suspicious: libc.so.6 => /lib/libc/libc.so.6  (non-standard path)
# Normal:    libc.so.6 => /lib32/libc.so.6
```

2. 比较可疑 libc 与系统 libc 的字符串差异：
```bash
strings /lib/libc/libc.so.6 > suspicious_strings
strings /lib32/libc-2.15.so > normal_strings
diff suspicious_strings normal_strings
```

3. 反汇编被修补的函数（例如 `puts`）以找到注入的代码：
```bash
gdb /lib/libc/libc.so.6
(gdb) disas puts
# Look for unexpected calls or branches
# Injected code may check suid status (getuid/geteuid syscalls)
# and swap the expected password at runtime
```

**关键洞察：** 当二进制在 GDB 下与正常执行时行为不同，检查 `ldd` 是否有非标准库路径。Suid 二进制在调试器下会丢弃权限，因此被植入后门的 libc 可以通过 `getuid`/`geteuid` 系统调用检测到这一点并相应改变程序行为。`strings | diff` 方法可快速揭示注入的数据，无需完整反汇编。

---

---

## 自定义 binfmt 内核模块与 RC4 平坦二进制 (BSidesSF 2026)

**模式（Private Binary）：** 自定义 Linux 内核模块（`.ko`）为非标准二进制格式注册 `binfmt` 处理器。当执行具有特定 magic number 的文件时，内核模块拦截它，在内存中解密内容，然后跳转到入口点。

**逆向方法：**
1. **分析 `.ko`：** 查找 `register_binfmt()` 调用——它注册一个 `struct linux_binfmt`，带有 `load_binary` 回调
2. **找到 magic number：** `load_binary` 函数检查文件前几个字节是否匹配特定 magic number，以识别其格式
3. **提取加密密钥：** 查找加载 8 字节常量的 `movabs` 指令——这些通常是 RC4 密钥字节
4. **识别加密方案：** 常见选择是 RC4、XOR 或 AES-ECB。RC4 可通过 S-box 初始化循环识别（256 字节数组，交换模式）
5. **解密平坦二进制：** 将恢复的密钥应用到加密文件内容，跳过任何头部

```python
from Crypto.Cipher import ARC4

# Extract RC4 key from kernel module (found via movabs instructions)
key = bytes([0x41, 0x42, 0x43, ...])  # Key bytes from .ko disassembly

with open('encrypted.bin', 'rb') as f:
    header = f.read(HEADER_SIZE)  # Skip binfmt header
    encrypted = f.read()

cipher = ARC4.new(key)
decrypted = cipher.decrypt(encrypted)

# The decrypted output is a flat binary (no ELF headers)
# Load at the fixed virtual address specified in the kernel module
# Disassemble with: objdump -b binary -m i386:x86-64 -D decrypted.bin
# Or in Ghidra: import as "Raw Binary", set base address from .ko
```

**在内核模块中检测：**
- `register_binfmt` / `unregister_binfmt` 调用
- 用于在固定地址分配内存的 `vm_mmap()` 或 `vm_brk()`
- 直接跳转到映射内存（入口点执行）
- S-box 初始化模式（RC4）：循环 0-255，交换 `S[i]` 与 `S[j]`

**关键洞察：** 平坦二进制没有 ELF 头，因此标准工具无法识别它。必须从内核模块中提取加载地址（查看 `vm_mmap` 调用的地址参数），并在反汇编器中于该地址导入解密后的数据块。内核模块中的 RC4 密钥通常作为立即数存储在 `mov` 或 `movabs` 指令中，而不是数据区段中。

**参考：** BSidesSF 2026 "Private Binary"

---

## 哈希解析导入 / 无导入勒索软件 (BSidesSF 2026)

**模式（Ran Somewhere）：** 恶意软件二进制没有任何可见导入——所有 API 调用都在运行时通过哈希符号名并与预计算哈希值比较来解析。该二进制使用 `dlopen` + 自定义哈希表来查找 libc 和 libcrypto 函数。

**识别：**
- `readelf -d` 显示没有动态符号或极少（仅 `dlopen`/`dlsym`）
- 字符串中不显示标准 API 名称
- 反汇编显示哈希计算循环后跟间接调用
- RC4 加密的嵌入字符串（RSA 公钥、文件路径、口令短语）

**分析捷径 — LD_PRELOAD 密钥提取：**

与其逆向完整的哈希解析和密钥派生，不如钩住恶意软件最终调用的加密函数：

```c
// hook_crypto.c — captures AES key used by the ransomware
#define _GNU_SOURCE
#include <dlfcn.h>
#include <openssl/evp.h>
#include <stdio.h>

int EVP_CipherInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                       ENGINE *impl, const unsigned char *key,
                       const unsigned char *iv) {
    if (key) {
        FILE *f = fopen("/tmp/aes_key.bin", "wb");
        fwrite(key, 1, 32, f);  // AES-256
        fclose(f);
        fprintf(stderr, "[HOOK] AES key captured\n");
    }
    typedef int (*orig_t)(EVP_CIPHER_CTX*, const EVP_CIPHER*, ENGINE*,
                          const unsigned char*, const unsigned char*);
    orig_t orig = (orig_t)dlsym(RTLD_NEXT, "EVP_CipherInit_ex");
    return orig(ctx, type, impl, key, iv);
}
```

```bash
# Compile and run
gcc -shared -fPIC -o hook.so hook_crypto.c -ldl
# Run in Docker container (ransomware may be destructive!)
docker run --rm -v $(pwd):/work -w /work ubuntu:22.04 \
  bash -c "LD_PRELOAD=./hook.so ./ransomware; xxd /tmp/aes_key.bin"
```

**哈希解析模式：**
- **SipHash 变体：** 两个 64 位种子，用符号名字节进行迭代混合
- **DJB2/FNV 变体：** 更简单的哈希函数，具有可识别的常量（`5381`、`0xcbf29ce484222325`）
- **基于 ROR13：** Windows 恶意软件的最爱：`hash = (hash >> 13) | (hash << 19); hash += c`

**密钥捕获后的解密：**
```python
from Crypto.Cipher import AES

key = open('/tmp/aes_key.bin', 'rb').read()
iv = open('/tmp/aes_iv.bin', 'rb').read()  # Also hookable
cipher = AES.new(key, AES.MODE_CBC, iv)

with open('flag.txt.enc', 'rb') as f:
    ct = f.read()
pt = cipher.decrypt(ct)
# Remove PKCS7 padding
pt = pt[:-pt[-1]]
print(pt.decode())
```

**关键洞察：** 当二进制通过哈希解析所有导入时，不要浪费时间逆向哈希函数并构建彩虹表。相反，让恶意软件在沙箱环境中运行并自行解析一切，在你关心的函数（OpenSSL 加密函数、文件 I/O、网络调用）上使用 `LD_PRELOAD` 钩子。AES 密钥在各次运行之间是确定性的——如果一次有效，就永远有效。

**安全：** 始终在 Docker 容器或 VM 中运行疑似勒索软件。只挂载加密文件的副本，绝不挂载原始文件。

**参考：** BSidesSF 2026 "Ran Somewhere"

---

## ELF 区段头损坏反分析 (BSidesSF 2026)

**模式（stubborn-elf）：** 一个 ELF 二进制故意损坏了区段头表条目，导致标准分析工具（`readelf`、`objdump`、IDA、Ghidra）崩溃或产生错误。然而，**程序头**（操作系统加载器使用的）完好无损，因此二进制可以正常执行。flag 附加在损坏的区段之后，以 magic bytes 标记。

```python
import sys

# Standard tools fail on corrupted section headers
# Manual parsing bypasses section headers entirely

with open("stubborn_elf", "rb") as f:
    data = f.read()

# Search for magic marker appended after ELF sections
magic = b"\xDE\xAD\xBE\xEF\xCA\xFE\xBA\xBE"
idx = data.find(magic)
if idx >= 0:
    # Data after magic is XOR-encrypted
    encrypted = data[idx + len(magic):]
    decrypted = bytes(b ^ 0x42 for b in encrypted)
    print(decrypted.decode(errors='ignore'))
```

**关键洞察：** ELF 执行需要**程序头**（PT_LOAD 段），而非区段头。区段头是给调试器和分析工具用的元数据——运行时是可选的。损坏 ELF 头中的 `e_shoff`、`e_shnum` 或 `e_shstrndx` 会破坏工具但不会影响执行。当工具失败时，手动解析二进制，或在反汇编器中加载前修补 ELF 头以将区段头引用清零。

**恢复方法：**
```bash
# Patch section header offset to 0 (removes section table)
printf '\x00\x00\x00\x00\x00\x00\x00\x00' | dd of=binary bs=1 seek=40 conv=notrunc
# Now Ghidra/IDA can load it using program headers only

# Or use readelf -l (program headers only, ignores sections)
readelf -l stubborn_elf
```

**何时识别：** `readelf -S` 崩溃或显示垃圾数据。`file` 命令将其识别为 ELF。`readelf -l`（小写 L，程序头）工作正常。尽管工具失败，二进制仍正常运行。

**参考：** BSidesSF 2026 "stubborn-elf"

---

## 用 VM 跟踪差异比较代替完整反汇编 (CONFidence CTF 2019 Teaser)

**模式（Go Machine）：** Go 二进制运行一个 15 个处理器的栈式 VM（分派字符串 `0123456789OEQLCI`），其操作码含义在每个 tick 后由一个 LCG 驱动的 `shuffle` 处理器轮换。忠实重写解释器很痛苦；该 VM 实际上计算的是对 4 字符输入组的简单 32 位哈希。

改为将调试器驱动的跟踪器附加到分派例程，逐步转储 `(opcode, stack)`——然后比较两个几乎相同输入的跟踪：

```python
# Pseudo-code for an IDAPython / gdb conditional-breakpoint tracer
def on_dispatch():
    op  = read_byte(bytecode + pc)
    top = stack[:sp+1]
    print(f"{decode(op)}\t({'|'.join(hex(x) for x in top)})")

# Replay the dumped trace in plain Python; no bytecode parsing, no shuffle logic:
elif line.startswith('save at (0x51)'):
    return stack[top] == expected_hash   # calculated hash lands at mem[0x51]

# Diff trace("abcd") vs trace("dcba") -> the same mul/mod sequence shows up,
# revealing the real algorithm:
def calc_hash(x, mod):
    for _ in range(8):
        x = x * x % mod
    return x * x_original % mod
```

从跟踪中转储每组模数（`[0x88ca6b51, 0x8405b751, 0xbfa08c87, 0x82013f23, 0x4666751b, 0x5271083f]`）和期望哈希，然后对 `string.printable` 的 4 字符排列使用 `calc_hash` 暴力破解。

**关键洞察：** 带自修改分派（shuffle、rotor、LCG 键控操作码表）的自定义 VM 旨在惩罚天真的重新实现。记录已执行的指令流完全绕过这一技巧——对于给定输入，跟踪是确定性的，对仅差一位的两个跟踪做差异比较即可定位隐藏在 VM 开销之下的"真正"算法。

**参考：** CONFidence CTF 2019 Teaser — Go Machine，writeup 13947

---

另见：[patterns-ctf-2.md](patterns-ctf-2.md) 第 2 部分（多层自解密二进制、嵌入式 ZIP+XOR 许可、栈字符串去混淆、前缀哈希暴力破解、CVP/LLL 格、决策树混淆、GF(2^8) 高斯消元），[patterns-ctf-3.md](patterns-ctf-3.md) 第 3 部分（Z3 布尔电路、滑动窗口 popcount、键盘 LED 摩尔斯电码、C++ 析构函数隐藏校验、VM 顺序密钥链暴力破解、BWT 求逆、OpenType 字体连字利用、带自修改代码的 GLSL 着色器 VM）。
