# CTF Reverse - 反分析 CTF Writeup

CTF 特有的反分析技术：信号处理程序技巧、指令跟踪求逆、无调用函数链、父进程修补的子二进制转储。关于核心反分析分类（Linux/Windows 反调试、反 VM、反 DBI、代码完整性、反反汇编），参见 [anti-analysis.md](anti-analysis.md)。

## 目录
- [用于执行模式切换的 SIGILL 处理程序（Hack.lu 2015）](#sigill-handler-for-execution-mode-switching-hacklu-2015)
- [通过 strace 计数利用 SIGFPE 信号处理程序侧信道（PlaidCTF 2017）](#sigfpe-signal-handler-side-channel-via-strace-counting-plaidctf-2017)
- [使用 Keystone 和 Unicorn 进行指令跟踪求逆（MeePwn CTF 2017）](#instruction-trace-inversion-with-keystone-and-unicorn-meepwn-ctf-2017)
  - [通过栈帧操纵实现无调用函数链（THC CTF 2018）](#call-less-function-chaining-via-stack-frame-manipulation-thc-ctf-2018)
  - [通过 strace process_vm_writev 转储父进程修补的子二进制（Google CTF Quals 2018）](#parent-patched-child-binary-dump-via-strace-process_vm_writev-google-ctf-quals-2018)
- [通过构造函数断点转储 ConfuserEx 动态模块（Kaspersky 2018）](#confuserex-dynamic-module-dump-via-constructor-breakpoint-kaspersky-2018)

---

## 用于执行模式切换的 SIGILL 处理程序（Hack.lu 2015）

二进制可能安装 SIGILL（非法指令）处理程序，以在 x86 与 x86-64 执行模式之间切换，或实现自定义操作码分发：

1. **信号注册：** `signal(SIGILL, handler)` 为非法指令异常安装回调
2. **模式切换：** 处理程序修改保存的指令指针或段寄存器，以在 32 位与 64 位代码之间切换
3. **自定义操作码：** 无效的 x86 指令触发处理程序，处理程序将操作数字节解释为自定义 VM 操作码

```c
// Signal handler decodes "illegal" instructions as custom opcodes
void sigill_handler(int sig, siginfo_t *info, void *ucontext) {
    ucontext_t *ctx = (ucontext_t *)ucontext;
    unsigned char *pc = (unsigned char *)ctx->uc_mcontext.gregs[REG_RIP];
    // Decode custom opcode from bytes at PC
    // Advance PC past the custom instruction
    ctx->uc_mcontext.gregs[REG_RIP] += opcode_length;
}
```

**关键洞察：** 如果二进制在执行的早期就为 SIGILL/SIGSEGV/SIGTRAP 安装信号处理程序，应怀疑自定义指令分发。使用 `strace -e signal` 跟踪信号投递，或将 GDB 设为不拦截：`handle SIGILL nostop pass`。

---

## 通过 strace 计数利用 SIGFPE 信号处理程序侧信道（PlaidCTF 2017）

二进制使用 SIGFPE 信号处理程序进行控制流，使静态分析不可靠。通过 strace 统计 SIGFPE 信号数量进行暴力破解——正确的输入字符会产生更多信号。

```bash
# Count SIGFPE signals per input character guess
for c in {a..z} {A..Z} {0..9}; do
    count=$(echo -n "${c}AAAAAAA" | strace -e signal=SIGFPE ./binary 2>&1 | grep -c SIGFPE)
    echo "$c: $count"
done
# Character producing the most SIGFPEs is correct
# Repeat for each position, extending the known prefix
```

**关键洞察：** 信号处理程序（SIGFPE、SIGSEGV、SIGILL）会创建静态分析无法看到的隐式控制流。引发的信号数量与验证进度相关。通过 `strace -e signal=SIGFPE` 统计信号，可将不透明的基于信号的验证转化为可测量的侧信道，用于逐字符暴力破解。

---

## 使用 Keystone 和 Unicorn 进行指令跟踪求逆（MeePwn CTF 2017）

UPX 加壳的二进制对 flag 施加一系列纯算术变换（sub、add、xor、rol、ror）。没有内存副作用——纯寄存器算术。IDAPython 跟踪非跳转指令，然后对该序列求逆以恢复 flag。

**求逆规则：**
- 反转指令序列（最后一条指令最先）
- 交换逆操作对：`add ↔ sub`、`rol ↔ ror`，`xor` 自逆

```python
# IDAPython: collect non-jump instructions in the obfuscated routine
import idaapi, idc

def trace_transforms(start_ea, end_ea):
    instructions = []
    ea = start_ea
    while ea < end_ea:
        mnem = idc.print_insn_mnem(ea)
        if mnem not in ('jmp', 'je', 'jne', 'call', 'ret'):
            instructions.append((ea, mnem, idc.print_operands(ea)))
        ea = idc.next_head(ea)
    return instructions

transforms = trace_transforms(0x401000, 0x401200)

# Invert: reverse order, swap add/sub and rol/ror
inverse_map = {'add': 'sub', 'sub': 'add', 'rol': 'ror', 'ror': 'rol', 'xor': 'xor'}
inverted = [(mnem, op) for (_, mnem, op) in reversed(transforms)]
inverted = [(inverse_map.get(m, m), op) for m, op in inverted]
```

```python
# Assemble inverted instructions with Keystone, emulate with Unicorn
from keystone import *
from unicorn import *
from unicorn.x86_const import *

ks = Ks(KS_ARCH_X86, KS_MODE_64)
uc = Uc(UC_ARCH_X86, UC_MODE_64)

asm_src = '\n'.join(f'{mnem} {op}' for mnem, op in inverted)
encoding, _ = ks.asm(asm_src)

CODE_BASE = 0x400000
uc.mem_map(CODE_BASE, 0x10000)
uc.mem_write(CODE_BASE, bytes(encoding))

# Set initial register state to the observed output value
uc.reg_write(UC_X86_REG_RAX, known_output)
uc.emu_start(CODE_BASE, CODE_BASE + len(encoding))
flag_bytes = uc.reg_read(UC_X86_REG_RAX).to_bytes(8, 'little')
```

**PEB 反调试注记：** 如果二进制读取 `PEB.BeingDebugged` 并用它在两个比较目标值之间选择，则在 IDAPython 下跟踪到的指令可能使用调试模式目标值。在跟踪前将 `BeingDebugged` 打补丁为 0，或识别两个分支并使用非调试目标值。

**关键洞察：** 纯算术混淆（无内存写入）完全可以通过跟踪、反转指令序列并交换逆操作来逆向。PEB 反调试可能静默改变比较目标——务必验证走的是哪个分支。

**参考：** MeePwn CTF 2017

---

### 通过栈帧操纵实现无调用函数链（THC CTF 2018）

**模式：** 二进制通过在栈上构建函数指针链表来隐藏函数调用，然后修改保存的 RBP 和返回地址，使 `leave; ret` 指令在没有任何显式 `CALL` 指令的情况下沿着链表串联执行。由于 push/pop 不平衡且无法确定函数边界，IDA 反编译失败。

链中的每个函数：
1. 将操作数和下一个函数的地址压入栈
2. 将保存的 RBP 设置为指向下一个栈帧
3. 将返回地址设置为下一个函数
4. `leave` 从 RBP 恢复 RSP（移动到下一个栈帧），`ret` 跳转到下一个函数

```python
# Reversed processing chain (each function applied via leave/ret):
def reverse_processing(byte):
    res = byte | 0x80       # OR 0x80
    res = res ^ 0xCA        # XOR 0xCA
    res = (res + 66) & 0xFF # ADD 66
    res = res ^ 0xCA        # XOR 0xCA (repeated)
    res = (res + 66) & 0xFF
    res = res ^ 0xCA
    res = (res + 66) & 0xFF
    res = res ^ 0xFE        # XOR 0xFE (final)
    return res
# Apply in reverse order, then reverse the character sequence
```

**关键洞察：** 通过操纵保存的 RBP 指向下一个栈帧、保存的 RIP 指向下一个函数，`leave; ret` 可以在没有任何 `call` 指令的情况下串联执行各函数。跟踪 call/ret 平衡的反汇编器无法识别函数边界。为每个函数体单独打补丁，以便 IDA 处理它们。

**检测：** 二进制包含许多以 `leave; ret` 结尾的小代码块，但没有对应的 `call` 指令。栈中包含交错排列的函数指针和数据。IDA 显示 “stack frame is too big” 或无法创建函数。

**参考：** THC CTF 2018

---

### 通过 strace process_vm_writev 转储父进程修补的子二进制（Google CTF Quals 2018）

**模式（Keygenme）：** 二进制会 fork。子进程是充满 `int3`（`0xcc`）陷阱的 stub 代码。父进程使用 `ptrace` + `process_vm_writev`，在每个陷阱触发之前将真实指令写入子进程，然后继续单步执行。对子进程的静态分析只能看到垃圾数据；在单进程调试器中进行动态分析会漏掉父进程的写入。

**绕过——让 strace 来完成工作：**
```bash
# Record every process_vm_writev the parent performs, including full iov contents.
strace -f -e trace=process_vm_writev -e write=all -o trace.log ./keygenme

# Each entry looks like:
#   process_vm_writev(child_pid, [{iov_base="\x48\x89\xe5...", iov_len=12}], 1,
#                     [{iov_base=0x400c80, iov_len=12}], 1, 0) = 12
```

解析日志提取 `(remote_addr, bytes)` 对，并生成 IDA `patch_bytes` 脚本：
```python
import re, pathlib
patches = []
pattern = re.compile(
    r'process_vm_writev\(\d+, \[{iov_base="([^"]+)", iov_len=(\d+)}\].*?\[{iov_base=(0x[0-9a-f]+)',
)
for m in pattern.finditer(pathlib.Path('trace.log').read_text()):
    data = m.group(1).encode('latin1').decode('unicode_escape').encode('latin1')
    addr = int(m.group(3), 16)
    patches.append((addr, data))

with open('patch.py', 'w') as fh:
    for addr, data in patches:
        for i, b in enumerate(data):
            fh.write(f'patch_byte({addr + i:#x}, {b:#x})\n')
```

在 IDA 中加载 `patch.py`（File → Script file）以应用父进程写入的每一条指令，将满是陷阱的子进程变成一个完全可读的二进制。修补后的二进制中，加密例程只是一个普通循环——对不可逆部分做黑盒处理，并将最后的 `strcmp` 替换为对期望值的泄露。

**关键洞察：** 任何使用 ptracer 改写被跟踪者 text 段的反分析方案，对父进程上的 `strace` 都是透明的。`process_vm_writev` 调用同时携带目标地址和字节，因此一次 strace 运行就足以转储真实代码。同样的技巧也适用于使用 `ptrace(PTRACE_POKEDATA)` 或 `write()` 写入 `/proc/<pid>/mem` 的自修改加壳器。

**参考：** Google CTF Quals 2018 — writeup 10330

---

## 通过构造函数断点转储 ConfuserEx 动态模块（Kaspersky 2018）

**模式：** ConfuserEx（.NET 保护器）会加密方法体，并在运行时从 `<Module>` 构造函数解密它们。在 dnSpy 中在构造函数上设断点，单步直到动态模块在内存中完全构建，右键 → **Save Module** 转储解密后的程序集（token 保持完整）。对转储运行 `de4dot` 以重命名被混淆的符号。

```text
dnSpy:
  File → Open → target.exe
  Assembly Explorer → <Module> .cctor → F9 (breakpoint)
  F5 to run; wait until loaded
  Right-click assembly → Save Module → out.exe
$ de4dot out.exe        # symbol cleanup
```

**关键洞察：** ConfuserEx 保护的是磁盘上的代码，而非运行时表示。只要 .NET 保护器附带一个执行解密的编译后构造函数，构造函数执行后转储的模块就是明文二进制。配合 de4dot 以撤销后续的符号混淆。

**参考：** Kaspersky Industrial CTF 2018 — glardomos, writeup 12325
