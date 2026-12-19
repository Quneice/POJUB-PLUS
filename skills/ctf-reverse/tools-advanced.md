# CTF 逆向 - 高级工具与反混淆

面向商业加壳/保护工具、二进制差分、反混淆框架、模拟执行以及 angr 之外的符号执行的高级工具。

关于高级 GDB 脚本编写、Ghidra 自动化、打补丁框架以及 GDB 驱动的 CTF 技术，参见 [tools-advanced-2.md](tools-advanced-2.md)。

## 目录
- [VMProtect 分析](#vmprotect-analysis)
  - [识别](#recognition)
  - [思路](#approach)
  - [工具](#tools)
  - [CTF 策略](#ctf-strategy)
- [Themida / WinLicense 分析](#themida--winlicense-analysis)
  - [Themida 识别](#themida-recognition)
  - [CTF 应对思路](#approach-for-ctf)
- [二进制差分](#binary-diffing)
  - [BinDiff](#bindiff)
  - [Diaphora](#diaphora)
- [反混淆框架](#deobfuscation-frameworks)
  - [D-810（IDA）](#d-810-ida)
  - [GOOMBA（Ghidra）](#goomba-ghidra)
  - [Miasm](#miasm)
- [Qiling 框架（模拟执行）](#qiling-framework-emulation)
- [Triton（动态符号执行）](#triton-dynamic-symbolic-execution)
- [Manticore（符号执行）](#manticore-symbolic-execution)
- [Rizin / Cutter](#rizin--cutter)
- [RetDec（可重定向反编译器）](#retdec-retargetable-decompiler)
- [将自定义 VM 字节码提升为 LLVM IR（Google CTF 2017）](#custom-vm-bytecode-lifting-to-llvm-ir-google-ctf-2017)

---

## VMProtect 分析

VMProtect 将 x86/x64 代码虚拟化为由生成的 VM 解释执行的自定义字节码。它是 CTF 中最具挑战性的保护器之一。

### 识别

```bash
# VMProtect signatures
strings binary | grep -i "vmp\|vmprotect"
# PE sections: .vmp0, .vmp1 (VMProtect adds its own sections)
readelf -S binary | grep ".vmp"
# Large binary with entropy > 7.5 in certain sections
```

**关键指标：**
- 大量 `push` / `pop` 的函数序言（VM 入口会将所有寄存器压栈）
- 大型 switch-case 调度器（VM handler 循环）
- 嵌入在 VM handler 中的反调试检查
- 变异引擎：同一操作码在每次构建中拥有不同的 handler

### 思路

```text
1. Identify VM entry points — look for pushad/pushaq-like sequences
2. Find the handler table — large indirect jump (jmp [reg + offset])
3. Trace handler execution — each handler ends with jump to next
4. Identify handlers:
   - vAdd, vSub, vMul, vXor, vNot (arithmetic)
   - vPush, vPop (stack operations)
   - vLoad, vStore (memory access)
   - vJmp, vJcc (control flow)
   - vRet (VM exit — restores real registers)
5. Build disassembler for VM bytecode
6. Simplify / deobfuscate the lifted IL
```

### 工具

- **VMPAttack**（IDA 插件）：自动识别 VM handler
- **NoVmp**：通过 VTIL 实现反虚拟化（开源）
- **VMProtect devirtualizer scripts**：社区提供的 IDA/Binary Ninja 脚本
- **CTF 应对思路：** 通常追踪特定操作（加密、比较）比完全反虚拟化更容易

### CTF 策略

```python
# Trace VM execution dynamically to extract operations on flag
# Hook VM handler dispatch to log opcode + operands

import frida

script = """
var vm_dispatch = ptr('0x...');  // Address of handler table jump
Interceptor.attach(vm_dispatch, {
    onEnter(args) {
        // Log handler index and stack state
        var handler_idx = this.context.rax;  // or whichever register
        console.log('Handler:', handler_idx, 'RSP:', this.context.rsp);
    }
});
"""
```

**关键洞察：** 在 CTF 中很少需要完全反虚拟化。重点在于追踪对你的输入执行了哪些操作。对从 VM 内部调用的比较/加密函数进行 hook。

---

## Themida / WinLicense 分析

与 VMProtect 类似，但附加了额外的反调试层。

### Themida 识别
- 节区：`.themida`、`.winlice`
- 极强的反调试（内核级检查、驱动安装）
- 代码变异 + 虚拟化 + 加壳的组合

### CTF 应对思路
1. **转储脱壳后的代码：** 让它运行，在脱壳后转储进程内存
2. **绕过反调试：** 在 x64dbg 中使用带 Themida 专用预设的 ScyllaHide
3. **修复导入表：** 使用 Scylla 插件重建 IAT
4. **专注于转储的代码：** 一旦脱壳，就作为普通二进制进行分析

```bash
# x64dbg workflow for Themida:
1. Load binary
2. Enable ScyllaHide → Profile: Themida
3. Run to OEP (Original Entry Point) — may need several attempts
4. Dump with Scylla: OEP → IAT Autosearch → Get Imports → Dump
5. Fix dump: Scylla → Fix Dump
6. Analyze fixed dump in Ghidra/IDA
```

---

## 二进制差分

对于补丁分析、1-day 漏洞利用开发，以及提供两个版本二进制程序的 CTF 题目至关重要。

### BinDiff

```bash
# Export from IDA/Ghidra first, then diff
# IDA: File → BinExport → Export as BinExport2
# Ghidra: Use BinExport plugin

# Command line diffing
bindiff primary.BinExport secondary.BinExport
# Opens in BinDiff GUI — shows matched/unmatched functions
```

**关键指标：**
- 每对函数的相似度评分（0.0-1.0）
- 高亮显示发生变化的指令
- 未匹配的函数 = 新增/移除的代码

### Diaphora

BinDiff 的免费开源替代品，以 IDA 插件形式运行。

```bash
# In IDA:
# File → Script file → diaphora.py
# Export first binary, then open second and diff

# Ghidra version: diaphora_ghidra.py
```

**对 CTF 有用之处：** 当题目提供“打过补丁”和“原始”两个版本的二进制程序时，差分能揭示漏洞或隐藏功能。

---

## 反混淆框架

### D-810（IDA）

面向 IDA Pro 的基于模式的反混淆插件。非常适合处理 OLLVM 混淆的二进制程序。

```text
Capabilities:
- MBA simplification: (a ^ b) + 2*(a & b) → a + b
- Dead code elimination
- Opaque predicate removal
- Constant folding
- Control flow unflattening (partial)

Installation: Copy to IDA plugins directory
Usage: Edit → Plugins → D-810 → Select rules → Apply
```

### GOOMBA（Ghidra）

```text
GOOMBA (Ghidra-based Obfuscated Object Matching and Bytes Analysis):
- Integrates with Ghidra's P-Code
- Simplifies MBA expressions
- Pattern matching for known obfuscation

Installation: Copy .jar to Ghidra extensions
Usage: Code Browser → Analysis → GOOMBA
```

### Miasm

功能强大的逆向工程框架，支持符号执行和 IR 提升。

```python
from miasm.analysis.binary import Container
from miasm.analysis.machine import Machine
from miasm.expression.expression import *

# Load binary and lift to Miasm IR
cont = Container.from_stream(open("binary", "rb"))
machine = Machine(cont.arch)
mdis = machine.dis_engine(cont.bin_stream, loc_db=cont.loc_db)

# Disassemble function
asmcfg = mdis.dis_multiblock(entry_addr)

# Lift to IR
lifter = machine.lifter_model_call(loc_db=cont.loc_db)
ircfg = lifter.new_ircfg_from_asmcfg(asmcfg)

# Symbolic execution
from miasm.ir.symbexec import SymbolicExecutionEngine
sb = SymbolicExecutionEngine(lifter)
# Execute symbolically, then simplify expressions
```

**使用场景：** 反混淆表达式树、简化复杂算术、追踪混淆代码中的数据流。

---

## Qiling 框架（模拟执行）

基于 Unicorn 构建的跨平台模拟执行框架，提供操作系统级支持（系统调用、文件系统、注册表）。

```python
from qiling import Qiling
from qiling.const import QL_VERBOSE

# Emulate Linux ELF
ql = Qiling(["./binary"], "rootfs/x8664_linux",
            verbose=QL_VERBOSE.DEBUG)

# Hook specific address
@ql.hook_address
def hook_check(ql, address, size):
    if address == 0x401234:
        ql.arch.regs.rax = 0  # Bypass check
        ql.log.info("Anti-debug bypassed")

# Hook syscall
@ql.hook_syscall(name="ptrace")
def hook_ptrace(ql, request, pid, addr, data):
    return 0  # Always succeed

# Hook API (Windows)
@ql.set_api("IsDebuggerPresent", target=ql.os.user_defined_api)
def hook_isdebug(ql, address, params):
    return 0

ql.run()
```

**相比 Unicorn 的优势：**
- 操作系统模拟（文件 I/O、网络、注册表）
- 多平台（Linux、Windows、macOS、Android、UEFI）
- 内置调试器接口
- 用于加载库的 rootfs

**CTF 使用场景：**
- 模拟异构架构的二进制程序（ARM、MIPS、RISC-V）
- 一次性绕过所有反调试（无调试器痕迹）
- 无需硬件即可对嵌入式/IoT 固件进行 fuzz
- 无需修改代码即可追踪执行

---

## Triton（动态符号执行）

基于 Pin 的动态二进制分析框架，支持符号执行、污点分析和 AST 化简。

```python
from triton import *

ctx = TritonContext(ARCH.X86_64)

# Load binary sections
with open("binary", "rb") as f:
    binary = f.read()
ctx.setConcreteMemoryAreaValue(0x400000, binary)

# Symbolize input
for i in range(32):
    ctx.symbolizeMemory(MemoryAccess(INPUT_ADDR + i, CPUSIZE.BYTE), f"input_{i}")

# Emulate instructions
pc = ENTRY_POINT
while pc:
    inst = Instruction(pc, ctx.getConcreteMemoryAreaValue(pc, 16))
    ctx.processing(inst)

    # At comparison point, extract path constraint
    if pc == CMP_ADDR:
        ast = ctx.getPathConstraintsAst()
        model = ctx.getModel(ast)
        for k, v in sorted(model.items()):
            print(f"input[{k}] = {chr(v.getValue())}", end="")
        break

    pc = ctx.getConcreteRegisterValue(ctx.registers.rip)
```

**Triton 与 angr 对比：**
| 特性 | Triton | angr |
|---|---|---|
| 执行方式 | 具体执行 + 符号执行（DSE） | 完全符号执行 |
| 速度 | 更快（具体执行驱动） | 更慢（探索所有路径） |
| 路径爆炸 | 不易发生（只跟随一条路径） | 主要问题 |
| API | C++ / Python | Python |
| 最适合 | 单路径反混淆、污点追踪 | 多路径探索 |

**关键用法：** Triton 擅长反混淆——以具体方式运行程序，但跟踪符号状态，然后化简收集到的约束。

---

## Manticore（符号执行）

Trail of Bits 的符号执行工具。与 angr 类似，但原生支持 EVM（以太坊）。

```python
from manticore.native import Manticore

m = Manticore("./binary")

# Hook success/failure
@m.hook(0x401234)
def success(state):
    buf = state.solve_one_n_batched(state.input_symbols, 32)
    print("Flag:", bytes(buf))
    m.kill()

@m.hook(0x401256)
def fail(state):
    state.abandon()

m.run()
```

**最适合：** EVM/智能合约分析、较简单的 Linux 二进制程序。对于复杂的逆向任务，angr 通常更成熟。

---

## Rizin / Cutter

Rizin 是 radare2 的持续维护分支。Cutter 是其基于 Qt 的 GUI。

```bash
# Rizin CLI (r2-compatible commands)
rizin -d ./binary
> aaa                    # Analyze all
> afl                    # List functions
> pdf @ main             # Print disassembly
> VV                     # Visual graph mode

# Cutter GUI
cutter binary           # Open in GUI with decompiler
```

**Cutter 优势：**
- 内置 Ghidra 反编译器（通过 r2ghidra 插件）
- 在单一 GUI 中集成图形视图、十六进制编辑器和调试面板
- 集成 Python/JavaScript 脚本控制台
- 免费且开源

---

## RetDec（可重定向反编译器）

基于 LLVM 的反编译器，支持多种架构。免费且开源。

```bash
# Install
pip install retdec-decompiler
# Or use web: https://retdec.com/decompilation/

# CLI
retdec-decompiler binary
# Outputs: binary.c (decompiled C), binary.dsm (disassembly)

# Specific function
retdec-decompiler --select-ranges 0x401000-0x401100 binary
```

**优势：** 多架构支持（x86、ARM、MIPS、PowerPC、PIC32），免费，可生成可编译的 C 代码。适合 Ghidra 支持不佳的架构。

---

## 将自定义 VM 字节码提升为 LLVM IR（Google CTF 2017）

对于复杂的自定义 VM，可将 VM 字节码转译为 LLVM IR，利用 LLVM 的优化 pass 简化代码，然后反编译优化后的 IR。

```python
# Pipeline: VM bytecode → custom disassembler → LLVM IR → optimize → decompile
# 1. Write disassembler for the custom VM opcodes
# 2. Emit LLVM IR for each opcode:
#    INC reg  → %reg = add i32 %reg, 1
#    CDEC reg → conditional decrement
#    CALL fn  → call void @fn()
# 3. Use MCJIT or llc to optimize:
#    opt -O3 -S vm_lifted.ll -o vm_optimized.ll
# 4. Load optimized IR in IDA or decompile with RetDec
# Result: 1300 lines → 150 lines after inlining + constant folding
```

**关键洞察：** LLVM 的优化 pass（内联、常量折叠、死代码消除）能极大地简化提升后的 VM 字节码。一个拥有 26 个寄存器、3 个操作码、生成 1300 行 IL 的自定义 VM，在 `-O3` 之后缩减到约 150 行，从而揭示底层算法（例如 Collatz 序列计算）。
