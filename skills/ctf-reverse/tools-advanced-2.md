# 高级逆向工程工具（第二部分）

高级 GDB 脚本编写、Ghidra 自动化、二进制补丁框架，以及 CTF 专用的 GDB 驱动技术。接续 [tools-advanced.md](tools-advanced.md)。

## 目录
- [高级 GDB 技术](#advanced-gdb-techniques)
  - [Python 脚本](#python-scripting)
  - [使用 GDB 脚本进行暴力破解](#brute-force-with-gdb-script)
  - [条件断点](#conditional-breakpoints)
  - [监视点](#watchpoints)
  - [逆向调试（rr）](#reverse-debugging-rr)
  - [GDB Dashboard / GEF / pwndbg](#gdb-dashboard--gef--pwndbg)
- [高级 Ghidra 脚本](#advanced-ghidra-scripting)
- [打补丁策略](#patching-strategies)
  - [Binary Ninja 打补丁（Python API）](#binary-ninja-patching-python-api)
  - [LIEF（可执行格式插桩库）](#lief-library-for-instrumenting-executable-formats)
- [使用 ILP/LP 求解器通过 GDB 提取约束（BackdoorCTF 2017）](#gdb-constraint-extraction-with-ilplp-solver-backdoorctf-2017)
- [结合零标志监控的 GDB 位置编码输入（EKOPARTY 2017）](#gdb-position-encoded-input-with-zero-flag-monitoring-ekoparty-2017)
- [使用 LD_PRELOAD 转储仅可执行二进制（BackdoorCTF 2017）](#ld_preload-to-dump-execute-only-binary-backdoorctf-2017)
- [使用 PEDA current_inst 逐位提取 flag（CONFidence CTF 2019 Teaser）](#peda-current_inst-bit-by-bit-flag-scraper-confidence-ctf-2019-teaser)

---

## 高级 GDB 技术

### Python 脚本

```python
# ~/.gdbinit or source from GDB
import gdb

class TraceCompare(gdb.Breakpoint):
    """Log all comparison operations."""
    def __init__(self, addr):
        super().__init__(f"*{addr}", gdb.BP_BREAKPOINT)

    def stop(self):
        frame = gdb.selected_frame()
        rdi = int(frame.read_register("rdi"))
        rsi = int(frame.read_register("rsi"))
        rdx = int(frame.read_register("rdx"))
        # Read compared buffers
        inferior = gdb.selected_inferior()
        buf1 = inferior.read_memory(rdi, rdx).tobytes()
        buf2 = inferior.read_memory(rsi, rdx).tobytes()
        print(f"memcmp({buf1!r}, {buf2!r}, {rdx})")
        return False  # Don't stop, just log

# Usage in GDB:
# (gdb) source trace_cmp.py
# (gdb) python TraceCompare(0x401234)
```

### 使用 GDB 脚本进行暴力破解

```python
# Byte-by-byte brute force via GDB Python API
import gdb, string

def bruteforce_flag(check_addr, success_addr, fail_addr, flag_len):
    flag = []
    for pos in range(flag_len):
        for ch in string.printable:
            candidate = ''.join(flag) + ch + 'A' * (flag_len - pos - 1)
            gdb.execute('start', to_string=True)
            gdb.execute(f'b *{check_addr}', to_string=True)
            # Write candidate to stdin pipe
            # ... (setup input)
            gdb.execute('continue', to_string=True)
            rip = int(gdb.parse_and_eval('$rip'))
            if rip == success_addr:
                flag.append(ch)
                break
        gdb.execute('delete breakpoints', to_string=True)
    return ''.join(flag)
```

### 条件断点

```bash
# Break only when register has specific value
(gdb) b *0x401234 if $rax == 0x41
(gdb) b *0x401234 if *(char*)$rdi == 'f'

# Break on Nth hit
(gdb) b *0x401234
(gdb) ignore 1 99    # Skip first 99 hits, break on 100th

# Log without stopping
(gdb) b *0x401234
(gdb) commands
> silent
> printf "rax=%lx rdi=%lx\n", $rax, $rdi
> continue
> end
```

### 监视点

```bash
# Hardware watchpoint — break when memory changes
(gdb) watch *(int*)0x601050        # Break on write to address
(gdb) rwatch *(int*)0x601050       # Break on read
(gdb) awatch *(int*)0x601050       # Break on read or write

# Watch a variable by name (needs debug symbols)
(gdb) watch flag_buffer[0]

# Conditional watchpoint
(gdb) watch *(int*)0x601050 if *(int*)0x601050 == 0x42
```

### 逆向调试（rr）

```bash
# Record execution
rr record ./binary
# Replay with reverse execution support
rr replay

# In rr replay (GDB commands plus):
(gdb) reverse-continue     # Run backward to previous breakpoint
(gdb) reverse-stepi        # Step backward one instruction
(gdb) reverse-next         # Reverse next
(gdb) when                 # Show current event number

# Set checkpoint and return to it
(gdb) checkpoint
(gdb) restart 1           # Return to checkpoint 1
```

**关键用法：** 当你单步越过了关键时刻时，可以反向回退而无需重新启动。对于会破坏状态的反调试机制，这一点极其宝贵。

### GDB Dashboard / GEF / pwndbg

```bash
# pwndbg (most popular for CTF)
# https://github.com/pwndbg/pwndbg
git clone https://github.com/pwndbg/pwndbg && cd pwndbg && ./setup.sh

# Key pwndbg commands:
pwndbg> context           # Show registers, stack, code, backtrace
pwndbg> vmmap             # Memory map (like /proc/self/maps)
pwndbg> search -s "flag{" # Search memory for string
pwndbg> telescope $rsp 20 # Smart stack dump
pwndbg> cyclic 200        # Generate De Bruijn pattern
pwndbg> hexdump $rdi 64   # Pretty hex dump
pwndbg> got               # Show GOT entries
pwndbg> plt               # Show PLT entries

# GEF (alternative)
# https://github.com/hugsy/gef
bash -c "$(curl -fsSL https://gef.blah.cat/sh)"

# Key GEF commands:
gef> xinfo $rdi           # Detailed info about address
gef> checksec             # Binary security features
gef> heap chunks          # Heap chunk listing
gef> pattern create 100   # De Bruijn pattern
```

---

## 高级 Ghidra 脚本

```python
# Ghidra Python (Jython) — run via Script Manager or headless

# Batch rename functions matching a pattern
from ghidra.program.model.symbol import SourceType
fm = currentProgram.getFunctionManager()
for func in fm.getFunctions(True):
    if func.getName().startswith("FUN_"):
        # Check if function contains specific instruction pattern
        body = func.getBody()
        inst_iter = currentProgram.getListing().getInstructions(body, True)
        for inst in inst_iter:
            if inst.getMnemonicString() == "CPUID":
                func.setName("anti_vm_check_" + hex(func.getEntryPoint().getOffset()),
                            SourceType.USER_DEFINED)
                break

# Extract all XOR constants from a function
def extract_xor_constants(func):
    """Find all XOR operations and their immediate operands."""
    constants = []
    body = func.getBody()
    inst_iter = currentProgram.getListing().getInstructions(body, True)
    for inst in inst_iter:
        if inst.getMnemonicString() == "XOR":
            for i in range(inst.getNumOperands()):
                op = inst.getOpObjects(i)
                if op and hasattr(op[0], 'getValue'):
                    constants.append(int(op[0].getValue()))
    return constants

# Bulk decompile and search for pattern
from ghidra.app.decompiler import DecompInterface
decomp = DecompInterface()
decomp.openProgram(currentProgram)

for func in fm.getFunctions(True):
    result = decomp.decompileFunction(func, 30, monitor)
    if result.depiledFunction():
        code = result.getDecompiledFunction().getC()
        if "strcmp" in code or "memcmp" in code:
            print(f"Comparison in {func.getName()} at {func.getEntryPoint()}")
```

---

## 打补丁策略

### Binary Ninja 打补丁（Python API）

```python
import binaryninja as bn

bv = bn.open_view("binary")

# NOP out instruction
bv.write(0x401234, b"\x90" * 5)  # 5-byte NOP

# Patch conditional jump (JNZ → JZ)
bv.write(0x401234, b"\x74")  # 0x75 (JNZ) → 0x74 (JZ)

# Insert always-true (mov eax, 1; ret)
bv.write(0x401234, b"\xb8\x01\x00\x00\x00\xc3")

bv.save("patched")
```

### LIEF（可执行格式插桩库）

```python
import lief

# Parse and modify ELF/PE/Mach-O
binary = lief.parse("binary")

# Add a new section
section = lief.ELF.Section(".patch")
section.content = list(b"\xcc" * 0x100)
section.type = lief.ELF.Section.TYPE.PROGBITS
section.flags = lief.ELF.Section.FLAGS.EXECINSTR | lief.ELF.Section.FLAGS.ALLOC
binary.add(section)

# Modify entry point
binary.header.entrypoint = 0x401000

# Hook imported function
binary.patch_pltgot("strcmp", 0x401000)

binary.write("patched")
```

**LIEF 优势：** 跨格式支持（ELF、PE、Mach-O），提供 Python API，可添加 section/segment、修改头部、修补导入表。

---

## 使用 ILP/LP 求解器通过 GDB 提取约束（BackdoorCTF 2017）

当二进制程序对输入字节施加线性算术关系时，可通过 GDB 自动提取约束，并使用 ILP 求解器求解。

**技术：** 发送位置编码的输入（`input[i] = i`），这样当比较触发时，你就能确切知道涉及哪些位置，以及它们的和/差必须等于多少。从记录的比较中收集所有约束，然后提供给 PuLP 或 Gurobi。

```python
from pulp import *

n = 32  # flag length
prob = LpProblem("crackme", LpMinimize)
x = [LpVariable(f'x{i}', 32, 126, cat='Integer') for i in range(n)]
prob += 0  # dummy objective

# Constraints extracted via GDB automation (input[i]=i, monitor comparisons):
prob += x[3] + x[7] == 0xAB
prob += x[1] - x[5] == 0x0C
# ... add all extracted constraints ...

# Constrain to printable ASCII
for xi in x:
    prob += xi >= 32
    prob += xi <= 126

prob.solve(PULP_CBC_CMD(msg=0))
flag = ''.join(chr(int(value(xi))) for xi in x)
print("Flag:", flag)
```

**通过 GDB 自动化提取约束：**
```python
# In GDB Python: set input[i]=i, run, log every CMP instruction result
import gdb

class CmpLogger(gdb.Breakpoint):
    def stop(self):
        frame = gdb.selected_frame()
        # Read compared values, map back to input indices via position encoding
        return False
```

**关键洞察：** 当二进制程序对输入字节施加线性算术关系时，一旦通过 GDB 自动化提取出约束，ILP 求解器就能直接找到满足条件的赋值。

**参考：** BackdoorCTF 2017

---

## 结合零标志监控的 GDB 位置编码输入（EKOPARTY 2017）

发送满足 `input[i] = i`（位置编码）的输入。单步执行二进制程序并监控 CPU 零标志（ZF）。当涉及某个位置值的比较使 ZF 置位时，说明比较匹配——记录该位置的期望值。

```python
import gdb

# Script: single-step binary with position-encoded input, watch ZF
class ZFMonitor(gdb.Breakpoint):
    def stop(self):
        zf = (int(gdb.parse_and_eval('$eflags')) >> 6) & 1
        if zf:
            rip = int(gdb.parse_and_eval('$rip'))
            # Disassemble at rip to find the compared immediate
            disasm = gdb.execute(f'x/1i {rip-5}', to_string=True)
            print(f"ZF set at {rip:#x}: {disasm.strip()}")
        return False

# Run once with input b'\x00\x01\x02\x03...\x1f'
# ZF fires when comparison matches the position's own value -> that IS the key byte
```

无需手动逆向，一遍即可将每个输入字节映射到其所需的值。

**关键洞察：** 位置编码输入（`input[i]=i`）结合零标志监控，可一遍揭示完整的密钥/密码——当位置 i 的期望值恰好等于 i 本身时，零标志就会触发。

**参考：** EKOPARTY CTF 2017

---

## 使用 LD_PRELOAD 转储仅可执行二进制（BackdoorCTF 2017）

某个二进制程序仅具有执行权限（模式 `--x`，没有读位）。无法直接读取该文件，也无法用标准工具读取，但内核在执行时仍会将其映射到内存中。

通过 LD_PRELOAD 加载一个共享库，其构造函数在进程内部运行，并通过 `/proc/self/mem` 读取自身内存：

```c
// dump_xo.c — compile: gcc -shared -fPIC -o dump_xo.so dump_xo.c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((constructor)) void dump() {
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[256];
    unsigned long base = 0, end = 0;

    // Find the execute-only binary's mapping (r-xp or --xp)
    while (fgets(line, sizeof(line), maps)) {
        if (strstr(line, "binary_name")) {
            sscanf(line, "%lx-%lx", &base, &end);
            break;
        }
    }
    fclose(maps);

    FILE *mem = fopen("/proc/self/mem", "rb");
    fseek(mem, base, SEEK_SET);
    size_t size = end - base;
    void *buf = malloc(size);
    fread(buf, 1, size, mem);
    fclose(mem);

    FILE *out = fopen("/tmp/dumped_binary", "wb");
    fwrite(buf, 1, size, out);
    fclose(out);
}
// Usage: LD_PRELOAD=./dump_xo.so ./binary_xo
```

**关键洞察：** 仅可执行权限会阻止读取文件，但不会阻止执行。LD_PRELOAD 构造函数在进程内部运行，而 `/proc/self/mem` 无论文件权限如何都能访问已映射的内存。

**参考：** BackdoorCTF 2017

---

## 使用 PEDA current_inst 逐位提取 flag（CONFidence CTF 2019 Teaser）

**模式（Elementary）：** 一个大型混淆校验器为 flag 的每一位派发一次 `call functionN`。每次检查读取 `flag[offset] >> bit & 1`，调用不透明的 `functionN(that_bit)`，并将返回值与常量比较。与其反编译数百个包装函数，不如驱动 GDB+PEDA 单步执行调度器，直接读取 `edi`（参数）/ `eax`（返回值）：

```python
# peda.current_inst(rip) returns (addr, mnemonic_str); use it as a cheap
# disassembler to track the shift/add offsets passed to each checker.
def get_current_inst():
    return peda.current_inst(peda.getreg("rip"))[1]

peda.execute('file ./elementary')
peda.set_breakpoint(0x555555554000 + 0xCEB88)
peda.execute("run < _input")         # _input = 'A' * 103 (length only)

flag = ['0'] * 832                    # 104 bytes * 8 bits
while peda.getreg("rip") < 0x555555554000 + 0xD827F:
    offset = bit = 0
    while 'and' != get_current_inst()[:3]:
        cur = get_current_inst()
        if cur == 'mov    rax,QWORD PTR [rbp-0x18]':
            offset = 0; bit = 0
        elif cur.startswith('sar'):
            bit = int(cur.split(',')[1], 16)     # shift count -> bit index
        elif cur.startswith('add'):
            offset = int(cur.split(',')[1], 16)  # byte index in flag
        peda.execute('si')
    while 'call' not in get_current_inst(): peda.execute('si')
    tmp = peda.getreg('edi')
    peda.execute('ni')
    ret = peda.getreg('eax')
    # Oracle: if return == arg the checker voted "bit=0", else "bit=1"
    flag[offset * 8 + bit] = '0' if (ret != 0 and tmp == ret) else '1'
    peda.execute('set $eax=0')        # neutralise so loop continues
```

**关键洞察：** 任何形如 `f_i(bit_i) == const_i` 的校验器都是一个黑盒预言机——你无需理解 `f_i`。PEDA 的 `current_inst()` 加上 `si`/`ni` 可以构成一个约 30 行的 Python 提取器，一次运行就能收集所有位；解析前面的 `sar imm` / `add imm` 指令即可恢复 `(byte_offset, bit_index)`，而无需反汇编校验器的算术逻辑。

**参考：** CONFidence CTF 2019 Teaser — Elementary，writeup 13927
