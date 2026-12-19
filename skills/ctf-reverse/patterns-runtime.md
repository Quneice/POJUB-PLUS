# CTF 逆向 - 运行时修补与预言机技术

恶意软件脱壳、多阶段 shellcode、时序/信号侧信道，以及依赖运行时状态而非静态模式匹配的 CTF 特定预言机攻击。

有关静态逆向模式（自定义 VM、反调试、自修改代码、LLVM 混淆、S-box 生成、SECCOMP/BPF、内存转储、x86-64 陷阱、逐字节变换），请参阅 [patterns.md](patterns.md)。

## 目录
- [通过修补绕过恶意软件反分析](#malware-anti-analysis-bypass-via-patching)
- [多阶段 shellcode 加载器](#multi-stage-shellcode-loaders)
- [时序侧信道攻击](#timing-side-channel-attack)
- [多线程反调试：诱饵 + 信号处理器 + 混合布尔算术 (ApoorvCTF 2026)](#multi-thread-anti-debug-with-decoy--signal-handler-mixed-boolean-arithmetic-apoorvctf-2026)
- [INT3 修补 + 核心转储暴力破解预言机 (Pwn2Win 2016)](#int3-patch--coredump-brute-force-oracle-pwn2win-2016)
- [信号处理器链 + LD_PRELOAD 预言机 (Nuit du Hack 2016)](#signal-handler-chain--ld_preload-oracle-nuit-du-hack-2016)
- [printf 格式字符串 VM 反编译为 Z3 (SECCON 2017)](#printf-format-string-vm-decompilation-to-z3-seccon-2017)
- [四叉树递归图像格式解析器 (Google CTF Quals 2018)](#quadtree-recursive-image-format-parser-google-ctf-quals-2018)

---

## 通过修补绕过恶意软件反分析

**模式（Carrot）：** 在执行 payload 前进行多项环境检查的恶意软件。

**需要修补的常见检查：**
| 检查 | 技术 | 修补 |
|-------|-----------|-------|
| `ptrace(PTRACE_TRACEME)` | 反调试 | 将 `cmp -1` 改为 `cmp 0` |
| `sleep(150)` | 反沙箱时序 | 将 sleep 值改为 1 |
| `/proc/cpuinfo` "hypervisor" | 反 VM | 将 `JNZ` 翻转为 `JZ` |
| "VMware"/"VirtualBox" strings | 反 VM | 将 `JNZ` 翻转为 `JZ` |
| `getpwuid` username check | 环境 | 翻转比较 |
| `LD_PRELOAD` check | 反钩子 | 跳过检查 |
| Fan count / hardware check | 反 VM | 将 `JLE` 翻转为 `JGE` |
| Hostname check | 环境 | 将 `JNZ` 翻转为 `JZ` |

**Ghidra 修补流程：**
1. 找到检查函数，识别条件跳转
2. 点击指令 → `Ctrl+Shift+G` → 修改操作码
3. 对于 `JNZ` (0x75) → `JZ` (0x74)，或反之
4. 对于立即数：直接修改操作数字节
5. 导出：按 `O` → 选择 "Original File" 格式
6. 对修补后的二进制执行 `chmod +x`

**服务器端校验绕过：**
- 如果修补后的二进制向远程服务器发送系统信息，也要修补数据
- 修改数据收集函数中的字符串地址
- 修改格式字符串以直接嵌入正确的值

---

## 多阶段 shellcode 加载器

**模式（I Heard You Liked Loaders）：** 带 XOR 解码循环和反调试的嵌套 shellcode。

**调试流程：**
1. 在启动器的 `call rax` 处中断，单步进入 shellcode
2. 绕过 ptrace 反调试：单步到系统调用，`set $rax=0`
3. 单步执行 XOR 解码循环（或在隐藏时于 `int3` 处中断）
4. 对每个阶段重复，直到最终 payload

**从 `mov` 指令中提取 flag：**
```python
# Final stage loads flag 4 bytes at a time via mov ebx, value
# Extract little-endian 4-byte chunks
values = [0x6174654d, 0x7b465443, ...]  # From disassembly
flag = b''.join(v.to_bytes(4, 'little') for v in values)
```

---

## 时序侧信道攻击

**模式（Clock Out）：** 校验时间随每个正确字符而变化（匹配时 sleep 更长）。

**利用：**
```python
import time
from pwn import *

flag = ""
for pos in range(flag_length):
    best_char, best_time = '', 0
    for c in string.printable:
        io = remote(host, port)
        start = time.time()
        io.sendline((flag + c).ljust(total_len, 'X'))
        io.recvall()
        elapsed = time.time() - start
        if elapsed > best_time:
            best_time = elapsed
            best_char = c
        io.close()
    flag += best_char
```

---

## 多线程反调试：诱饵 + 信号处理器 + 混合布尔算术 (ApoorvCTF 2026)

**模式（A Golden Experience Requiem）：** 多层反分析的多线程二进制：线程 1 执行诱饵操作（假 AES + 通过 `ud2` 故意崩溃），线程 2 在 SIGSEGV 信号处理器中使用混合布尔算术（MBA）进行真正的 flag 计算，线程 3 擦除内存以防止事后分析。

**线程布局：**
| 线程 | 目的 | 陷阱 |
|--------|---------|------|
| 线程 1 | 诱饵：类 AES 操作 → `ud2` 崩溃 | 分析人员浪费时间逆向假加密 |
| 线程 2 | 真正的 flag：带 MBA 变换的 SIGSEGV 处理器 | 隐藏在信号处理器中，而非主代码路径 |
| 线程 3 | 内存擦除器：计算后将 flag 数据清零 | 防止内存转储 |
| 主线程 | 基于 rdtsc 的反调试时序检查 | 惩罚附加调试器的执行 |

**求解方法 — 纯 Python 模拟 MBA 逻辑：**
```python
# MBA helpers (extracted from assembly)
def mba_add(a, b): return (a + b) & 0xff
def mba_xor(a, b): return (a ^ b) & 0xff

def mba_transform(i):
    """Position-dependent transform from signal handler."""
    val = (i * 7 + 0x3f) & 0xff
    rotated = ((i << 3) | (i >> 5)) & 0xff
    return mba_xor(val, rotated)

# S-box (SHA-256 initial hash values repurposed)
SBOX = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

def sbox_lookup(i):
    idx = i & 7
    shift = ((i >> 3) & 3) * 8
    return (SBOX[idx] >> shift) & 0xff

# Two interleaved rodata arrays (even indices → array1, odd → array2)
rodata1 = bytes.fromhex("39407691b717c97879013adf3a2adea11c2b04e0")
rodata2 = bytes.fromhex("bb19b025e37eaa786c4116e7aeea00c9c623940d")

flag = []
for i in range(40):  # flag length
    t = mba_transform(i)
    s = sbox_lookup(i)
    mem = rodata1[i // 2] if i % 2 == 0 else rodata2[i // 2]
    flag.append(chr(t ^ s ^ mem))

print(''.join(flag))
```

**关键洞察：** 真正的 flag 逻辑在信号处理器（SIGSEGV/SIGILL）中，而非主线程。线程 1 的类 AES 代码和 `ud2` 崩溃是有意的误导。`rdtsc` 时序检查检测调试器并破坏输出。通过从汇编中提取 MBA 逻辑并用 Python 重新实现来绕过——绝不要在调试器下运行该二进制。

**检测指标：**
- 多次 `pthread_create` 调用，使用不同的处理函数
- `signal(SIGSEGV, handler)` 或 `sigaction` 设置
- `ud2` 指令（故意非法指令）
- 用于时序检查的 `rdtsc` 指令
- SHA-256 常量（0x6a09e667...）被用作查找表而非哈希

---

## INT3 修补 + 核心转储暴力破解预言机 (Pwn2Win 2016)

无需逆向复杂的变换逻辑，而是在变换后将一个字节修补为 `0xCC`（INT3），启用核心转储，通过运行二进制并经由 `strings` 从核心转储中提取变换结果来逐字符暴力破解。

```bash
# Patch byte at transform output point to 0xCC
printf '\xcc' | dd of=binary bs=1 seek=$((0x400ebb)) conv=notrunc
ulimit -c unlimited
# Brute-force each position:
for c in $(seq 32 126); do
    echo -ne "$(printf '\\x%02x' $c)$known_suffix" | ./binary 2>/dev/null
    strings core | grep -q "$expected" && echo "Found: $c"
done
```

**关键洞察：** 使用 INT3/SIGTRAP 作为断点预言机——核心转储会在崩溃点捕获已计算的状态。避免了对变换的完整逆向工程。

---

## 信号处理器链 + LD_PRELOAD 预言机 (Nuit du Hack 2016)

二进制使用 Unix 信号进行流程控制：`main()` 向自身发送 SIGINT 1024 次，每个处理器检查一个密码字符，然后调用 `signal()` 安装下一个处理器。绕过方法：通过 LD_PRELOAD 注入一个自定义 `signal()`，在被调用时记录日志（表明字符正确），然后逐位置暴力破解。

```c
// LD_PRELOAD library:
#include <signal.h>
sighandler_t signal(int sig, sighandler_t handler) {
    write(2, "CORRECT\n", 8);  // signal() called = char was correct
    return SIG_DFL;
}
```

**关键洞察：** 信号处理器链式反逆向可以通过 LD_PRELOAD 钩住 `signal()` 来击败。调用 `signal()`（安装下一个处理器）充当确认当前字符的侧信道。

---

### printf 格式字符串 VM 反编译为 Z3 (SECCON 2017)

一个完全通过 `%hhn` 格式字符串实现的“虚拟机”。格式字符串 `%hhn` 将打印字符数（模 256）写入所指字节。一系列 `%Nc%hhn` 指令实现任意字节到内存的写入，实际上创建了一个字节码 VM。

**步骤 1：识别指令类型。**
统计唯一格式模式以确定指令集：
```bash
# Normalize numbers and count unique patterns
sed -e 's/[[:digit:]]\+/1/g' program.fs | sort | uniq -c | sort -nr
```

**步骤 2：编写反编译器。**
将格式模式转换为 C 风格伪代码。每个 `%N...%hhn` 对映射到一次内存写入：提取写入地址（来自参数指针）和值（来自字符计数）。

**步骤 3：识别算法。**
伪代码通常揭示关于字节的线性方程组。将内存地址映射到符号变量。

**步骤 4：生成 Z3 约束并求解。**
```python
from z3 import *

flag_len = 32  # adjust based on decompiled output
flag = [BitVec(f'f{i}', 8) for i in range(flag_len)]
s = Solver()

# Constrain to printable ASCII
for f in flag:
    s.add(f >= 0x20, f <= 0x7e)

# Add constraints from decompiled format string operations
# e.g., flag[3] + flag[7] == 0xAB (mod 256)
# These come from the write sequences: each %hhn accumulates
# character counts and writes the result to a target byte
s.add((flag[0] + flag[1]) & 0xFF == 0x9A)  # example constraint
s.add((flag[2] ^ flag[3]) & 0xFF == 0x3F)  # example constraint
# ... (add all constraints from decompilation)

if s.check() == sat:
    m = s.model()
    print(bytes([m[f].as_long() for f in flag]))
```

**详细反编译方法：**
1. 从每个 `%N...%hhn` 对中提取写入地址和值
2. 将内存地址映射到符号变量（flag 字节）
3. 根据写入序列构建方程组
4. 使用 Z3 求解

**关键洞察：** 格式字符串 `%hhn` 将打印字符数（模 256）写入所指字节。一系列 `%Nc%hhn` 指令实现任意字节到内存的写入，实际上创建了一个字节码 VM。反编译方法：(1) 从每个 `%N...%hhn` 对中提取写入地址和值，(2) 将内存地址映射到符号变量，(3) 根据写入序列构建方程组，(4) 使用 Z3 求解。

**参考：** SECCON 2017

---

## 四叉树递归图像格式解析器 (Google CTF Quals 2018)

**模式：** 挑战提供专有图像格式。逆向显示它是一个四叉树：画布被拆分为最大的包围二次幂正方形，该正方形递归拆分为四个象限，一个 1 字节命令指示四个象限中哪些需要继续细分。标记为“叶子”的象限后面跟三个字节的 RGB 颜色；其余递归。

```python
# Command byte: bits 3..0 = {top-left, top-right, bottom-left, bottom-right}
# Bit set ⇒ subdivide; bit clear ⇒ leaf (next 3 bytes = RGB)

def parse(stream, x, y, size):
    cmd = stream.read(1)[0]
    half = size // 2
    children = [
        (x,        y       ),
        (x + half, y       ),
        (x,        y + half),
        (x + half, y + half),
    ]
    for i, (cx, cy) in enumerate(children):
        if cmd & (1 << (3 - i)):
            parse(stream, cx, cy, half)
        else:
            rgb = stream.read(3)
            fill_rect(cx, cy, half, half, rgb)
```

沿着递归走到 `half == 1`（或直到看到“叶子”位），随着格式推送字节绘制画布。一旦象限位序匹配，flag 图像就会正确渲染。

**关键洞察：** CTF 挑战中的专有图像/压缩格式几乎总是四叉树、LZ77 变体或 Huffman 流。寻找具有短命令字节后跟更多命令或固定宽度叶子数据的递归结构。通过打印每次调用的递归深度和偏移来原型化解析器——深度不匹配是位序或叶子大小错误的第一信号。

**参考：** Google CTF Quals 2018 — writeup 10335
