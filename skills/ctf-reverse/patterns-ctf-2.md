# CTF Reverse - 赛事特定模式（第 2 部分）

## 目录
- [多层自解密二进制（DiceCTF 2026）](#multi-layer-self-decrypting-binary-dicectf-2026)
- [内嵌 ZIP + XOR 许可证解密（MetaCTF 2026）](#embedded-zip--xor-license-decryption-metactf-2026)
- [从 .rodata XOR 数据块去混淆栈字符串（Nullcon 2026）](#stack-string-deobfuscation-from-rodata-xor-blob-nullcon-2026)
- [前缀哈希暴力破解（Nullcon 2026）](#prefix-hash-brute-force-nullcon-2026)
- [用 CVP/LLL 格求解受约束的整数校验（HTB ShadowLabyrinth）](#cvplll-lattice-for-constrained-integer-validation-htb-shadowlabyrinth)
- [决策树函数混淆（HTB WonderSMS）](#decision-tree-function-obfuscation-htb-wondersms)
- [GF(2^8) 高斯消元恢复 Flag（ApoorvCTF 2026）](#gf28-gaussian-elimination-for-flag-recovery-apoorvctf-2026)
- [修改后二进制中的 ROP 链混淆（PlaidCTF 2016）](#rop-chain-obfuscation-in-modified-binary-plaidctf-2016)

---

## 多层自解密二进制（DiceCTF 2026）

**模式（another-onion）：** 具有 N 层（例如 256 层）的二进制，每一层读取 2 个密钥字节、通过 SHA-256 NI 指令派生密钥流、对下一层做 XOR 解密，然后跳转到下一层。必须在时限内（例如 30 分钟）求解。

**判断密钥正确的 Oracle：** 错误的密钥字节会产生垃圾代码。正确的密钥字节会产生恰好包含 2 条 `call read@plt` 指令的代码（即下一层的读取调用）。利用这个 oracle 对每一层的全部 65536 个候选进行暴力枚举。

**JIT 执行方案（最快）：**
```c
// Map binary's memory at original virtual addresses into solver process
// Compile solver at non-overlapping address: -Wl,-Ttext-segment=0x10000000
void *text = mmap((void*)0x400000, text_size, PROT_RWX, MAP_FIXED|MAP_PRIVATE, fd, 0);
void *bss = mmap((void*)bss_addr, bss_size, PROT_RW, MAP_FIXED|MAP_SHARED, shm_fd, 0);

// Patch read@plt to inject candidate bytes instead of reading stdin
// Patch tail jmp/call to next layer with ret/NOP to return from layer

// Fork-per-candidate: COW gives isolated memory without memcpy
for (int candidate = 0; candidate < 65536; candidate++) {
    pid_t pid = fork();
    if (pid == 0) {
        // Child: remap BSS as MAP_PRIVATE (COW from shared file)
        mmap(bss_addr, bss_size, PROT_RW, MAP_FIXED|MAP_PRIVATE, shm_fd, 0);
        inject_key(candidate >> 8, candidate & 0xff);
        ((void(*)())layer_addr)();  // Execute layer as function call
        // Check: does decrypted code contain exactly 2 call read@plt?
        if (count_read_calls(next_layer_addr) == 2) signal_found(candidate);
        _exit(0);
    }
}
```

**性能档位：**
| 方案 | 速度 | 256 层估算 |
|----------|-------|--------------------|
| Python subprocess | ~2/s | 数天 |
| Ptrace fork 注入 | ~119/s | 6+ 小时 |
| JIT + 每候选 fork | ~1000/s | 140 分钟 |
| JIT + 共享 BSS + 32 worker | ~3500/s | **约 17 分钟** |

**共享 BSS 优化：** BSS（16MB+）被存放在 `/dev/shm` 中，并在父进程中以 `MAP_SHARED` 映射。子进程重新以 `MAP_PRIVATE` 映射以实现 COW。这将 fork 开销从 16MB 的页表设置降低到约 4KB。

**关键洞察：** 多层解密题目的本质在于构建高速的暴力破解引擎。JIT 执行（把二进制内存映射进求解进程，直接作为函数调用运行代码）比 ptrace 快几个数量级。基于 fork 的 COW 为每个候选提供了免费的内存隔离。

**注意事项：**
- 真实二进制可能使用 `call`（0xe8）而非 `jmp`（0xe9）来进行层间跳转——需相应调整尾部修补
- BSS 可能通过内核 brk 映射超出 ELF MemSiz——需要多映射一些空间
- SHA-NI 指令即使在 `/proc/cpuinfo` 中没有标明也可用

---

## 内嵌 ZIP + XOR 许可证解密（MetaCTF 2026）

**模式（License To Rev）：** 二进制需要以许可证文件作为参数。其中包含一个内嵌 ZIP 归档（带有期望的许可证），以及一个 XOR 加密的 flag。

**识别：**
- `strings` 会显示 `EMBEDDED_ZIP` 和 `ENCRYPTED_MESSAGE` 符号
- 二进制未被 strip——`nm` 或 `readelf -s` 会在 `.rodata` 中显示数据符号
- `file` 显示为 PIE 可执行文件，源文件名为 `licensed.c`

**分析工作流程：**
1. **查找数据符号：**
```bash
readelf -s binary | grep -E "EMBEDDED|ENCRYPTED|LICENSE"
# EMBEDDED_ZIP at offset 0x2220, 384 bytes
# ENCRYPTED_MESSAGE at offset 0x21e0, 35 bytes
```

2. **提取内嵌 ZIP：**
```python
import struct
with open('binary', 'rb') as f:
    data = f.read()
# Find PK\x03\x04 magic in .rodata
zip_start = data.find(b'PK\x03\x04')
# Extract ZIP (size from symbol table or until next symbol)
open('embedded.zip', 'wb').write(data[zip_start:zip_start+384])
```

3. **从 ZIP 中提取许可证：**
```bash
unzip embedded.zip  # Contains license.txt
```

4. **XOR 解密 flag：**
```python
license = open('license.txt', 'rb').read()
enc_msg = open('encrypted_msg.bin', 'rb').read()  # Extract from .rodata
flag = bytes(a ^ b for a, b in zip(enc_msg, license))
print(flag.decode())
```

**关键洞察：** 无需运行二进制或绕过到期日期检查。内嵌 ZIP 和加密消息都位于 `.rodata` 中——离线提取并做 XOR 即可。

**反汇编验证：**
- `memcmp(user_license, decompressed_embedded_zip, size)` —— 许可证校验
- 用 `sscanf("%d-%d-%d")` 对 `EXPIRY_DATE=` 字段做日期解析
- XOR 循环：`ENCRYPTED_MESSAGE[i] ^ license[i]` → 逐字节 `putc()`

**经验：** 当二进制带有具名符号（`EMBEDDED_*`、`ENCRYPTED_*`）时，无需执行即可直接从二进制中提取数据。与已知明文（许可证）做 XOR 是平凡可逆的。

---

## 从 .rodata XOR 数据块去混淆栈字符串（Nullcon 2026）

**模式（stack_strings_1/2）：** 二进制对 `.rodata` 中的一段数据块做 mmap，对其进行 XOR 去混淆，然后用该数据块校验输入。通过重新实现校验循环可以恢复 flag。

**识别：**
- `mmap()` 调用后紧跟对 `.rodata` 数据的 XOR 循环
- 校验循环维护运行状态（`eax`、`ebx`、`r9`），并用 `0x9E3779B9`、`0x85EBCA6B`、`0xA97288ED` 等常量更新
- 带位置相关移位的 `rol32()` 操作
- 期望字节存放在去混淆后的缓冲区中

**思路：**
1. 用 pyelftools 提取 `.rodata` 数据块：
   ```python
   from elftools.elf.elffile import ELFFile
   with open(binary, "rb") as f:
       elf = ELFFile(f)
       ro = elf.get_section_by_name(".rodata")
       blob = ro.data()[offset:offset+size]
   ```
2. 通过与反汇编中已知密钥做 XOR，恢复内嵌常量（长度、魔数）
3. 重新实现逐字节校验循环：
   - 每次迭代：从运行状态计算出两个类哈希值
   - 将它们互相 XOR，并与期望字节 XOR 以恢复输入字节
   - 用常量加法更新运行状态

**变体（stack_strings_2）：** 增加了位置置换 + 状态对前一个字符的依赖：
- 位置置换：字节 `i` 可能被放到输出中的位置 `pos[i]`
- 状态依赖：`need = (expected - rol8(prev_char, 1)) & 0xFF`
- 必须跟踪每轮迭代更新为当前字符的 `state` 变量

**值得关注的密钥常量：**
- `0x9E3779B9`（黄金比例小数部分，常见于哈希函数）
- `0x85EBCA6B`（MurmurHash3 终结器常量）
- `0xA97288ED`（相关的哈希常量）
- `rol32()`，移位为 `i & 7`

---

## 前缀哈希暴力破解（Nullcon 2026）

**模式（Hashinator）：** 二进制独立地对输入的每个前缀做哈希，并为每个前缀输出一个摘要。给定 N 个输出摘要，flag 有 N-1 个字符。

**攻击：** 逐字符恢复输入：
```python
for pos in range(1, len(target_hashes)):
    for ch in charset:
        candidate = known_prefix + ch + padding
        hashes = run_binary(candidate)
        if hashes[pos] == target_hashes[pos]:
            known_prefix += ch
            break
```

**关键洞察：** 如果每个前缀哈希都是独立的（没有链式依赖/HMAC），问题就分解为 `N` x `|charset|` 次二进制执行。这相当于哈希版本的逐字节分组密码攻击。

**检测：** 二进制输出多行哈希。修改最后一个字符只会改变最后一个哈希。不同的输入长度会产生不同数量的输出行。

---

## 用 CVP/LLL 格求解受约束的整数校验（HTB ShadowLabyrinth）

**模式：** 二进制通过矩阵乘法校验 flag：把分组的输入字符乘以系数矩阵，再与期望的 64 位结果比对。常规代数方法无法求解，因为解必须是可打印 ASCII（32-126）。基于格的 CVP（Closest Vector Problem，最近向量问题）配合 LLL 约化可以高效地解决这个问题。

**识别：**
1. 二进制对输入字符分组（例如每次 4 个）
2. 每组与系数矩阵相乘
3. 结果与硬编码的 64 位值比较
4. 需要受约束范围（可打印 ASCII）内的整数解

**SageMath CVP 求解器：**
```python
from sage.all import *

def solve_constrained_matrix(coefficients, targets, char_range=(32, 126)):
    """
    coefficients: list of coefficient rows (e.g., 4 values per group)
    targets: expected output values
    char_range: valid character range (printable ASCII)
    """
    n = len(coefficients[0])  # characters per group
    mid = (char_range[0] + char_range[1]) // 2

    # Build lattice: [coeff_matrix | I*scale]
    # The target vector includes adjusted targets
    M = matrix(ZZ, n + len(targets), n + len(targets))
    scale = 1000  # Weight to constrain character range

    for i, row in enumerate(coefficients):
        for j, c in enumerate(row):
            M[j, i] = c
        M[n + i, i] = 1  # padding

    for j in range(n):
        M[j, len(targets) + j] = scale

    target_vec = vector(ZZ, [t - sum(c * mid for c in row)
                              for row, t in zip(coefficients, targets)]
                        + [0] * n)

    # LLL + CVP
    L = M.LLL()
    closest = L * L.solve_left(target_vec)  # or use Babai
    solution = [closest[len(targets) + j] // scale + mid for j in range(n)]
    return bytes(solution)
```

**两阶段校验模式：**
1. **阶段 1（矩阵运算）：** 通过 CVP/LLL 求解 → 恢复前 N 个字符
2. 前 N 个字符作为 AES 密钥 → 解密 `file.bin`（对最后 16 字节做 XOR + AES-256-CBC + zlib 解压）
3. **阶段 2（自定义 VM）：** 解密后的字节码在自定义 VM 中运行，通过另一个线性方程组（mod 2^32）校验剩余的字符

**模线性方程组求解（阶段 2 —— VM 校验）：**
```python
import numpy as np
from sympy import Matrix

# M * x = v (mod 2^32)
M_mod = Matrix(coefficients) % (2**32)
v_mod = Matrix(targets) % (2**32)
# Gaussian elimination in Z/(2^32)
solution = M_mod.solve(v_mod)  # Returns flag characters
```

**关键洞察：** 当二进制通过大系数的线性组合校验输入，且解必须落在小范围（可打印 ASCII）内时，这其实是一个伪装的格问题。LLL 约化 + CVP 可以找到最近的格点，从而恢复受约束的解。交叉参考：关于 LLL/CVP 基础，可调用 `/ctf-crypto`（ctf-crypto 中的 advanced-math.md）。

**检测：** 二进制对分组输入执行类似矩阵的运算、与 64 位常量比较，且暴力搜索空间过大（例如每组 256^4 × 12 组）。

---

## 决策树函数混淆（HTB WonderSMS）

**模式：** 二进制把输入路由经过约 200 多个自动生成的函数，每个函数根据输入的某些位置计算一个多项式表达式、与常量比较，然后向左或向右分支。如果不借助脚本化提取，这棵决策树会让静态分析变得不切实际。

**识别：**
1. 大量结构相似、名字看起来随机的函数（例如 `f315732804`）
2. 每个函数对特定的输入位置做算术运算
3. 函数调用树上的其他函数或最终校验函数
4. 反编译代码呈现 `if (expr cmp constant) call_left() else call_right()`

**用 Ghidra 无头脚本批量提取：**
```python
# Extract comparison constants from all tree functions
# Run via: analyzeHeadless project/ tmp -import binary -postScript extract_tree.py
from ghidra.program.model.listing import *
from ghidra.program.model.symbol import *

fm = currentProgram.getFunctionManager()
results = []
for func in fm.getFunctions(True):
    name = func.getName()
    if name.startswith('f') and name[1:].isdigit():
        # Find CMP instruction and extract immediate constant
        inst_iter = currentProgram.getListing().getInstructions(func.getBody(), True)
        for inst in inst_iter:
            if inst.getMnemonicString() == 'CMP':
                operand = inst.getOpObjects(1)
                if operand:
                    results.append((name, int(operand[0].getValue())))
```

**从已知输出格式进行约束传播：**
1. 从已知的输出字节（例如 `http://HTB{...}`）出发 → 固定若干输入位置
2. 固定的位置通过算术约束级联传播 → 确定依赖它的位置
3. 树的根方程可以确定剩余的自由变量
4. 在部分 flag 中识别英文单词，以消歧多个解

**关键洞察：** 自动生成的决策树看起来令人望而生畏，但按构造方式来说是重复的。用脚本进行提取（Ghidra、Binary Ninja、radare2），而不是手工逆向每个函数。树只是一个分发器——真正的逻辑在叶子函数及其约束中。

**检测：** 二进制中存在数百个结构相似的函数，每个函数引用 3-5 个输入位置，并分支到另外两个函数或一个公共叶子。

---

## GF(2^8) 高斯消元恢复 Flag（ApoorvCTF 2026）

**模式（Forge）：** 被 strip 的二进制在 GF(2^8)（含 256 个元素的伽罗瓦域，使用 AES 多项式）上进行高斯消元。矩阵和增广向量内嵌在 `.rodata` 中。解向量就是 flag。

**使用 AES 多项式的 GF(2^8) 算术（x^8+x^4+x^3+x+1 = 0x11b）：**
```python
def gf_mul(a, b):
    """Multiply in GF(2^8) with AES reduction polynomial."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi:
            a ^= 0x1b  # Reduction: x^8 = x^4+x^3+x+1
        b >>= 1
    return p

def gf_inv(a):
    """Brute-force multiplicative inverse (fine for 256 elements)."""
    if a == 0: return 0
    for x in range(1, 256):
        if gf_mul(a, x) == 1:
            return x
    return 0
```

**求解线性方程组：**
```python
# Extract N×N matrix + N-byte augmentation from binary .rodata
N = 56  # Flag length
# Build augmented matrix: N rows × (N+1) cols

for col in range(N):
    # Find non-zero pivot
    pivot = next((r for r in range(col, N) if aug[r][col] != 0), -1)
    if pivot != col:
        aug[col], aug[pivot] = aug[pivot], aug[col]
    # Scale pivot row by inverse
    inv = gf_inv(aug[col][col])
    aug[col] = [gf_mul(v, inv) for v in aug[col]]
    # Eliminate column in all other rows
    for row in range(N):
        if row == col: continue
        factor = aug[row][col]
        if factor == 0: continue
        aug[row] = [v ^ gf_mul(factor, aug[col][j]) for j, v in enumerate(aug[row])]

flag = bytes(aug[i][N] for i in range(N))
```

**关键洞察：** GF(2^8) 不是普通整数算术——加法是 XOR，乘法需要多项式约化。AES 多项式（0x11b）最为常见；在反汇编中寻找常量 `0x1b`。二进制之后可能还会用 AES-GCM 加密结果，但原始解向量（加密前）就是 flag。

**检测：** 二进制在 `.rodata` 中有大矩阵（N² 字节）、基于 XOR 的行操作、常量 `0x1b` 或 `0x11b`，且 flag 长度与矩阵大小的平方根一致。

---

## 修改后二进制中的 ROP 链混淆（PlaidCTF 2016）

**模式（quite quixotic quest）：** 修改过的 `curl` 二进制，带有一个自定义选项 `--pctfkey KEY`。密钥校验会用缓冲区地址替换 `esp`，并返回到存储在 `magic_buf` 符号中的约 250KB ROP 链。该 ROP 链通过 XOR、MD5 和常量比较来校验密钥。

**分析思路：**

1. **检测 ROP 分发：** 查找 `mov esp, eax; ret` 或类似的栈迁移——它会把执行流重定向到 ROP 链中
2. **转储 ROP 链：** 编写 GDB 脚本，对链中每个返回地址之后的指令进行反汇编：
```python
# GDB script to trace ROP gadgets
import gdb

magic_buf = 0x080b0000  # symbol address
buf_size = 0x40000       # quarter megabyte
offset = 0

while offset < buf_size:
    addr = int.from_bytes(gdb.selected_inferior().read_memory(magic_buf + offset, 4), 'little')
    gdb.execute(f'x/3i {addr}')
    # Advance past the gadget (typically 4 bytes per return address)
    offset += 4
```

3. **识别链中的模式：** 寻找展开的循环（重复的 gadget 序列）、跳过数据的 `pop` 指令，以及跳过较大代码块的 `ret imm16`
4. **重建算法：** 该链通常会执行：
   - 密钥长度检查（与常量比较）
   - 字符级操作（ASCII 值求和、与常量 XOR）
   - 哈希计算（对派生值做 MD5）
   - 哈希前缀比较
   - 把输入与作为密钥流的哈希做 XOR
   - 与内嵌常量比较

5. **提取并求解：** 转储内嵌常量，对任何中间值进行暴力搜索（例如字符和 → 具有匹配前缀的 MD5），然后做 XOR 以恢复密钥：
```python
import hashlib

# Brute-force the sum that produces correct MD5 prefix
target_prefix = 0xc0050bdd  # extracted from ROP chain
for s in range(128 * 0x35):  # max sum of printable chars * key_length
    h = hashlib.md5(str(s ^ xor_constant).encode()).hexdigest()
    if int(h[:8], 16) == target_prefix:
        md5_key = bytes.fromhex(h)
        break

# XOR embedded values with MD5 keystream to get flag
flag = bytes(v ^ md5_key[i % 16] for i, v in enumerate(embedded_values))
```

**关键洞察：** ROP 链混淆（"ROPfuscation"）把算法隐藏在返回导向 gadget 的链条中。作为原始地址来看这条链难以理解，但当你：(a) 转储每个 gadget 的反汇编、(b) 过滤重复部分和跳过区域、(c) 标注寄存器影响之后，它就可以被分析了。该链在功能上等价于普通代码——只是用 `ret` 代替了顺序执行。大型链（100K+ 个 gadget）通常包含展开的循环，可以压缩成约 1000 行伪代码。

另见：[patterns-ctf.md](patterns-ctf.md) 的第 1 部分（隐藏的模拟器 opcode、SPN 静态提取、图像 XOR 平滑度、逐字节密码、数学收敛位图、Windows PE XOR 位图 OCR、两阶段 RC4+VM 加载器、GBA ROM 中间相遇、Sprague-Grundy 博弈论、内核模块迷宫求解、多线程 VM 信道）。[patterns-ctf-3.md](patterns-ctf-3.md) 的第 3 部分（Z3 单行 Python 电路、滑动窗口 popcount、键盘 LED 摩尔斯电码、C++ 析构函数隐藏校验、系统调用副作用内存破坏、MFC 对话框事件处理器、VM 顺序密钥链暴力破解、Burrows-Wheeler 变换求逆、OpenType 字体连字利用、带自修改代码的 GLSL 着色器 VM、作为密码学状态的指令计数器）。
