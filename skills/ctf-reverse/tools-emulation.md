# CTF 逆向 - 模拟执行与侧信道工具

用于 CTF 挑战的模拟执行框架（Qiling、Triton）和侧信道测量工具（Intel Pin、LD_PRELOAD hook），适用于反调试、自修改代码或跨架构目标使普通 GDB/Frida 难以应对的场景。

关于核心动态分析工具（Frida、angr、lldb、x64dbg），参见 [tools-dynamic.md](tools-dynamic.md)。

## 目录
- [Qiling 框架（跨平台模拟执行）](#qiling-framework-cross-platform-emulation)
  - [Qiling 安装](#qiling-installation)
  - [基础用法](#basic-usage)
  - [通过模拟绕过反调试](#anti-debug-bypass-via-emulation)
  - [使用 Qiling 进行输入 fuzz](#input-fuzzing-with-qiling)
- [Triton（动态符号执行）](#triton-dynamic-symbolic-execution)
- [Intel Pin 指令计数侧信道（Hackover CTF 2015）](#intel-pin-instruction-counting-side-channel-hackover-ctf-2015)
  - [结合遗传算法的 Intel Pin 指令计数（hxp CTF 2017）](#intel-pin-instruction-counting-with-genetic-algorithm-hxp-ctf-2017)
- [仅操作码的轨迹重建（0CTF 2016）](#opcode-only-trace-reconstruction-0ctf-2016)
- [使用 LD_PRELOAD 冻结 time() 以实现确定性分析（EKOPARTY 2017）](#ld_preload-time-freeze-for-deterministic-analysis-ekoparty-2017)
  - [使用 LD_PRELOAD memcmp 侧信道进行逐字节暴力破解（Blaze CTF 2018）](#ld_preload-memcmp-side-channel-for-byte-by-byte-bruteforce-blaze-ctf-2018)

---

## Qiling 框架（跨平台模拟执行）

Qiling 在模拟二进制时提供操作系统级支持（系统调用、文件系统、注册表）。它基于 Unicorn 构建，但增加了 Unicorn 所缺少的操作系统层。

### Qiling 安装

```bash
pip install qiling
# Download rootfs for target OS:
git clone https://github.com/qilingframework/rootfs
```

### 基础用法

```python
from qiling import Qiling
from qiling.const import QL_VERBOSE

# Linux ELF emulation
ql = Qiling(["./binary", "arg1"], "rootfs/x8664_linux",
            verbose=QL_VERBOSE.DEFAULT)
ql.run()

# Windows PE emulation (no Windows needed!)
ql = Qiling(["rootfs/x86_windows/bin/binary.exe"], "rootfs/x86_windows")
ql.run()

# ARM/MIPS emulation (IoT firmware)
ql = Qiling(["rootfs/arm_linux/bin/binary"], "rootfs/arm_linux")
ql.run()
```

### 通过模拟绕过反调试

```python
from qiling import Qiling

ql = Qiling(["./binary"], "rootfs/x8664_linux")

# Hook ptrace syscall — return 0 (success)
def hook_ptrace(ql, ptrace_request, pid, addr, data):
    ql.log.info("ptrace bypassed")
    return 0

ql.os.set_syscall("ptrace", hook_ptrace)

# Hook specific address (e.g., anti-VM check)
def skip_check(ql):
    ql.arch.regs.rax = 0  # Force success
    ql.log.info(f"Skipped check at {ql.arch.regs.rip:#x}")

ql.hook_address(skip_check, 0x401234)

ql.run()
```

### 使用 Qiling 进行输入 fuzz

```python
# Emulate binary with different inputs to find flag
import string
from qiling import Qiling

def test_input(candidate):
    ql = Qiling(["./binary"], "rootfs/x8664_linux",
                verbose=QL_VERBOSE.DISABLED, stdin=candidate.encode())
    ql.run()
    return ql.os.stdout.read()

for ch in string.printable:
    output = test_input("flag{" + ch)
    if b"Correct" in output:
        print(f"Found: {ch}")
```

**相比 GDB/Frida 的优势：**
- 无调试器痕迹（默认绕过所有反调试）
- 无需硬件的跨平台支持（在 x86 宿主机上运行 ARM、MIPS、RISC-V）
- 可用 Python 编写脚本（迭代速度比 GDB 更快）
- 支持快照/恢复以进行暴力破解

**关键洞察：** Qiling 模拟整个操作系统层（系统调用、文件系统、注册表），而不仅仅是 CPU。这意味着像 `ptrace(TRACEME)` 这样的反调试检查无需修补就会自然返回成功，而且你可以在没有 QEMU 或真实硬件的情况下，于 x86 宿主机上分析 ARM/MIPS 二进制。

**使用时机：** 异构架构二进制、IoT 固件、重度反调试、对大量输入的自动化测试。

---

## Triton（动态符号执行）

完整 Triton 参考参见 [tools-advanced.md](tools-advanced.md#triton-dynamic-symbolic-execution)。快速用法：

```python
from triton import *

ctx = TritonContext(ARCH.X86_64)

# Symbolize input buffer
for i in range(32):
    ctx.symbolizeMemory(MemoryAccess(0x600000 + i, CPUSIZE.BYTE), f"flag_{i}")

# Process instructions and collect constraints
# At comparison point, solve for flag
model = ctx.getModel(ctx.getPathConstraintsAst())
flag = ''.join(chr(v.getValue()) for _, v in sorted(model.items()))
```

**关键洞察：** Triton 擅长处理 angr 路径爆炸问题突出的单路径 DSE（动态符号执行）。向它提供具体执行轨迹，将特定输入符号化，并在比较点求解约束。对于执行流程已知的线性代码路径，它比 angr 更快。

**最适合：** 单路径符号执行、反混淆、污点分析。对于线性代码路径比 angr 更快。

---

## Intel Pin 指令计数侧信道（Hackover CTF 2015）

**模式：** 使用 Intel Pin 的 `inscount0` 工具对二进制逐字符暴力破解输入。每个正确的字符都会使比较逻辑执行得更深（执行更多指令）。

```python
import string
from subprocess import Popen, PIPE

pin = './pin'
tool = './source/tools/ManualExamples/obj-intel64/inscount0.so'
binary = './target'

key = ''
while True:
    best_count, best_char = 0, ''
    for c in string.printable:
        cmd = [pin, '-injection', 'child', '-t', tool, '--', binary]
        p = Popen(cmd, stdout=PIPE, stdin=PIPE, stderr=PIPE)
        p.communicate((key + c + '\n').encode())
        with open('inscount.out') as f:
            count = int(f.read().split()[-1])
        if count > best_count:
            best_count, best_char = count, c
    key += best_char
    print(f"Found: {key}")
```

**关键洞察：** 经 movfuscator 混淆的二进制（用 `movfuscator` 编译）会把每条指令展开为一系列 `mov` 操作，使静态分析变得不切实际。然而，逐字符比较仍会产生可测量的指令计数差异。Pin 的 `inscount0.so` 统计执行的总指令数——每个位置上正确的字符会导致约 1000+ 条额外指令（在比较中继续推进）。这也适用于带有顺序输入检查的混淆二进制。

---

### 结合遗传算法的 Intel Pin 指令计数（hxp CTF 2017）

对于只有在每个字符检查通过后才解密下一段代码的自修改代码，标准的逐字符 Pin 计数会失效，因为搜索空间过大且字符之间可能相互作用。此时应改用遗传算法来更高效地探索输入空间。

```python
import subprocess
import random
import string

PIN_PATH = '/tmp/pin-3.5/pin'
TOOL_PATH = 'source/tools/ManualExamples/obj-intel64/inscount0.so'

def fitness(candidate):
    """Run binary under Pin and return instruction count as fitness."""
    proc = subprocess.Popen(
        [PIN_PATH, '-t', TOOL_PATH, '--', './binary'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout, stderr = proc.communicate(candidate.encode())
    # inscount0 writes count to stderr or inscount.out
    try:
        with open('inscount.out') as f:
            return int(f.read().split()[-1])
    except:
        return 0

def mutate(individual, rate=0.1):
    """Randomly mutate characters in the individual."""
    result = list(individual)
    for i in range(len(result)):
        if random.random() < rate:
            result[i] = random.choice(string.printable[:62])
    return result

# Genetic algorithm parameters
FLAG_LEN = 40
POP_SIZE = 100
SURVIVORS = 20

# Initialize random population
population = [random.choices(string.printable[:62], k=FLAG_LEN) for _ in range(POP_SIZE)]

for generation in range(10000):
    # Score each individual by instruction count
    scored = [(fitness(''.join(p)), p) for p in population]
    scored.sort(reverse=True)
    best_score, best_individual = scored[0]
    print(f"Gen {generation}: {best_score} {''.join(best_individual)}")

    # Keep top survivors, mutate to refill population
    survivors = [s[1] for s in scored[:SURVIVORS]]
    population = survivors + [mutate(random.choice(survivors)) for _ in range(POP_SIZE - SURVIVORS)]
```

**针对 Go 二进制（查表式 flag 校验）的修改版 Pin：**
当标准 `inscount` 失效时——因为计数器增量与正确性不相关（例如查表式比较）——可修改 Pin 的 icount 工具，仅统计成功分支地址处的执行次数。使用这个定向计数器逐字符暴力破解：
```cpp
// Modified inscount0.cpp — count only executions of a specific address
static ADDRINT target_addr = 0x401234;  // success-branch address
static UINT64 target_count = 0;

VOID CountAtTarget(ADDRINT ip) {
    if (ip == target_addr) target_count++;
}

VOID Instruction(INS ins, VOID *v) {
    INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CountAtTarget,
                   IARG_INST_PTR, IARG_END);
}
```

**关键洞察：** 当每个正确字符解锁一个新的代码段（自修改或多阶段解密）时，指令计数会随正确性单调增加。遗传算法比逐字符暴力破解更高效地探索输入空间，因为它可以同时发现多个正确字符。对于 40 字符的 flag，大约 30 分钟即可收敛。对于总指令计数不相关的查表式比较，则应改为针对特定分支地址计数。

**参考：** hxp CTF 2017

---

## 仅操作码的轨迹重建（0CTF 2016）

给定仅包含操作码（无寄存器/内存值）的执行轨迹，重建程序：按地址对轨迹排序/去重，切分为基本块，标注函数。排序算法尤其脆弱——分支决策会泄漏元素顺序。

**思路：**
1. 按地址对轨迹条目排序，去重以恢复代码布局
2. 识别基本块边界（跳转、调用、返回）
3. 根据轨迹顺序映射分支发生/未发生决策
4. 对于排序算法，分区比较会揭示所有输入元素的相对顺序

**关键洞察：** 不含数据值的执行轨迹仍会通过分支决策泄漏信息。快速排序的分区比较会揭示每一步中哪个元素更大/更小，从而仅凭分支方向即可完整恢复排序后的输入。

---

## 使用 LD_PRELOAD 冻结 time() 以实现确定性分析（EKOPARTY 2017）

通过 LD_PRELOAD 覆盖 `time()` 使其返回常量值，从而冻结任何以时间戳为种子的 PRNG。一旦二进制的加密变为确定性，即可在不理解 VM 或加密内部实现的情况下暴力破解每个输出字节。

```c
// freeze_time.c — compile: gcc -shared -fPIC -o freeze.so freeze_time.c
#include <time.h>

time_t time(time_t *t) {
    if (t) *t = 1234567890;
    return 1234567890;
}
```

```bash
# Build and use:
gcc -shared -fPIC -o freeze.so freeze_time.c
LD_PRELOAD=./freeze.so ./binary

# Byte-at-a-time oracle: run with frozen time, try each candidate byte,
# observe output — correct byte produces expected output character.
for byte in $(seq 0 255); do
    output=$(echo -n "$(printf '\x%02x' $byte)" | LD_PRELOAD=./freeze.so ./binary)
    # Check output against known/expected
done
```

如果还涉及 `srand()` 或 `rand()`，也一并覆盖 `rand()`：
```c
int rand(void) { return 42; }
```

**关键洞察：** LD_PRELOAD 函数拦截可冻结非确定性来源（time、rand）。一旦变为确定性，即使是复杂的 VM 也会变成可处理的逐字节预言机。

**参考：** EKOPARTY CTF 2017

---

### 使用 LD_PRELOAD memcmp 侧信道进行逐字节暴力破解（Blaze CTF 2018）

**模式：** 用一个 LD_PRELOAD 库替换 `memcmp`，使其返回匹配的字节数，而不是标准的 -1/0/1 结果。这会将任何基于 memcmp 的校验变成逐字节预言机。配合 GDB Python 脚本自动化，可对每个字符位置进行暴力破解。

```c
// memcmp_hook.c - compile: gcc -shared -fPIC -o hook.so memcmp_hook.c
int memcmp(const char *s1, const char *s2, int n) {
    int cnt = 0;
    for (int i = 0; i < n; ++i) {
        if (s1[i] == s2[i]) cnt++;
        else break;
    }
    return cnt;
}
```

```bash
# Use with GDB: LD_PRELOAD=./hook.so gdb ./binary
# Set breakpoint after memcmp, read return value to count matching bytes
# Iterate characters at each position to find the one that increases count
```

**关键洞察：** 通过 LD_PRELOAD 替换 memcmp 使其返回匹配数，可将任何基于比较的校验转换为逐字节预言机。结合 GDB 脚本，即可在不逆向校验算法的情况下自动暴力破解密码/flag 检查。

**检测：** 二进制使用 `memcmp` 或 `strcmp` 进行 flag 校验（可在 `ltrace` 输出或导入表中看到）。比较函数会以用户输入和一个计算得到/存储的期望值作为参数调用。

**参考：** Blaze CTF 2018
