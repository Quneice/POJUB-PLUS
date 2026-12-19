# CTF 逆向 - 动态分析工具

## 目录
- [Frida（动态插桩）](#frida-dynamic-instrumentation)
  - [安装](#installation)
  - [基础函数 hook](#basic-function-hooking)
  - [反调试绕过](#anti-debug-bypass)
  - [内存扫描与修补](#memory-scanning-and-patching)
  - [函数替换](#function-replacement)
  - [追踪与 Stalker](#tracing-and-stalker)
  - [r2frida（Radare2 + Frida 集成）](#r2frida-radare2--frida-integration)
  - [Android/iOS 上的 Frida](#frida-for-androidios)
  - [使用 Frida 记忆化加速递归函数（hxp CTF 2017）](#frida-memoization-for-recursive-function-speedup-hxp-ctf-2017)
- [angr（符号执行）](#angr-symbolic-execution)
  - [angr 安装](#angr-installation)
  - [基础路径探索](#basic-path-exploration)
  - [带约束的符号输入](#symbolic-input-with-constraints)
  - [hook 函数以简化分析](#hook-functions-to-simplify-analysis)
  - [从指定地址开始探索](#exploring-from-specific-address)
  - [常见模式与技巧](#common-patterns-and-tips)
  - [处理路径爆炸](#dealing-with-path-explosion)
  - [angr CFG 恢复](#angr-cfg-recovery)
- [lldb（LLVM 调试器）](#lldb-llvm-debugger)
  - [基础命令](#basic-commands)
  - [脚本编写（Python）](#scripting-python)
- [x64dbg（Windows 调试器）](#x64dbg-windows-debugger)
  - [主要特性](#key-features)
  - [脚本编写](#scripting)
  - [常见 CTF 工作流](#common-ctf-workflow)
- [利用 putchar() 的 GDB 寄存器侧信道（picoCTF 2018）](#gdb-register-side-channel-on-putchar-picoctf-2018)
- [使用 radare2 可视化面板追踪自定义 VM（OTW Advent 2018）](#radare2-visual-panels-for-custom-vm-tracing-otw-advent-2018)
- [利用 libSegFault.so 在崩溃时转储寄存器（OTW Advent 2018）](#libsegfaultso-register-dump-at-crash-otw-advent-2018)
- [r2pipe 二进制遍历 + DP 约束求解器（OTW Advent 2018）](#r2pipe-binary-walking--dp-constraint-solver-otw-advent-2018)
- [在 strcmp 处使用 GDB 命令恢复动态 XOR 密钥（TAMUctf 2019）](#gdb-commands-at-strcmp-to-recover-dynamic-xor-key-tamuctf-2019)

关于 Qiling/Triton 模拟执行以及 Intel Pin / LD_PRELOAD 侧信道技术，参见 [tools-emulation.md](tools-emulation.md)。

---

## Frida（动态插桩）

Frida 向运行中的进程注入 JavaScript，以进行实时 hook、追踪和修改。它是绕过反调试、运行时检查和移动端逆向的必备工具。

### 安装

```bash
pip install frida-tools frida
# Verify
frida --version
```

### 基础函数 hook

```javascript
// hook.js — intercept a function and log arguments/return value
Interceptor.attach(Module.findExportByName(null, "strcmp"), {
    onEnter: function(args) {
        this.arg0 = Memory.readUtf8String(args[0]);
        this.arg1 = Memory.readUtf8String(args[1]);
        console.log(`strcmp("${this.arg0}", "${this.arg1}")`);
    },
    onLeave: function(retval) {
        console.log(`  → ${retval}`);
    }
});
```

```bash
# Attach to running process
frida -p $(pidof binary) -l hook.js

# Spawn and instrument from start
frida -f ./binary -l hook.js --no-pause

# One-liner: hook strcmp and dump comparisons
frida -f ./binary --no-pause -e '
Interceptor.attach(Module.findExportByName(null, "strcmp"), {
    onEnter(args) {
        console.log("strcmp:", Memory.readUtf8String(args[0]), Memory.readUtf8String(args[1]));
    }
});
'
```

### 反调试绕过

```javascript
// Bypass ptrace(PTRACE_TRACEME) — returns 0 (success) without calling
Interceptor.attach(Module.findExportByName(null, "ptrace"), {
    onEnter: function(args) {
        this.request = args[0].toInt32();
    },
    onLeave: function(retval) {
        if (this.request === 0) { // PTRACE_TRACEME
            retval.replace(ptr(0));
            console.log("[*] ptrace(TRACEME) bypassed");
        }
    }
});

// Bypass IsDebuggerPresent (Windows)
var isDbg = Module.findExportByName("kernel32.dll", "IsDebuggerPresent");
Interceptor.attach(isDbg, {
    onLeave: function(retval) {
        retval.replace(ptr(0));
    }
});

// Bypass timing checks — hook clock_gettime to return constant
Interceptor.attach(Module.findExportByName(null, "clock_gettime"), {
    onLeave: function(retval) {
        // Force constant timestamp to defeat timing checks
        var ts = this.context.rsi || this.context.x1; // x86 or ARM
        Memory.writeU64(ts, 0);        // tv_sec
        Memory.writeU64(ts.add(8), 0); // tv_nsec
    }
});
```

### 内存扫描与修补

```javascript
// Scan for flag pattern in memory
Process.enumerateRanges('r--').forEach(function(range) {
    Memory.scan(range.base, range.size, "66 6c 61 67 7b", { // "flag{"
        onMatch: function(address, size) {
            console.log("[FLAG] Found at:", address, Memory.readUtf8String(address, 64));
        },
        onComplete: function() {}
    });
});

// Patch instruction (NOP out a check)
var addr = Module.findBaseAddress("binary").add(0x1234);
Memory.patchCode(addr, 2, function(code) {
    var writer = new X86Writer(code, { pc: addr });
    writer.putNop();
    writer.putNop();
    writer.flush();
});
```

### 函数替换

```javascript
// Replace a validation function to always return true
var checkFlag = Module.findExportByName(null, "check_flag");
Interceptor.replace(checkFlag, new NativeCallback(function(input) {
    console.log("[*] check_flag called with:", Memory.readUtf8String(input));
    return 1; // always valid
}, 'int', ['pointer']));
```

### 追踪与 Stalker

```javascript
// Trace all calls in a function (Stalker — instruction-level tracing)
var targetAddr = Module.findExportByName(null, "main");
Stalker.follow(Process.getCurrentThreadId(), {
    transform: function(iterator) {
        var instruction;
        while ((instruction = iterator.next()) !== null) {
            if (instruction.mnemonic === "call") {
                iterator.putCallout(function(context) {
                    console.log("CALL at", context.pc, "→", ptr(context.pc).readPointer());
                });
            }
            iterator.keep();
        }
    }
});
```

### r2frida（Radare2 + Frida 集成）

r2frida 通过 Frida 驱动实时进程，但将其以 r2 IO 插件的形式暴露，因此反汇编、跳转和原生 hook 都能在 r2 内部使用。动态的实时进程插桩——可与 r2ghidra（静态反编译器）和 ESIL（静态单函数模拟）对比。

核心 r2 自身不会注册 `frida://`：`r2 -L` 列出了 40 多个 IO 插件，其中没有 frida 条目，而 `r2 -q frida://0` 会以 `ERROR: Cannot open` 失败。请安装版本匹配的插件构建（在 r2 6.2.2 上配合 nowsecure/r2frida 6.2.2 的 `.deb` 观察到，`io_frida.so` 为 184 MB）：

```bash
# r2pm has no binstall dispatch on this build — extract the .deb manually
# (same ar x + tar xzf route as the r2ghidra .deb)
ar x r2frida_6.2.2_amd64.deb && tar xzf data.tar.gz
mkdir -p ~/.local/share/radare2/plugins
cp usr/local/share/radare2/plugins/io_frida.so ~/.local/share/radare2/plugins/
r2 -L | grep frida   # rw_  frida    io plugin for Frida ... frida://
```

对于 CTF 目标，通过该插件启动二进制程序（宿主机架构）并反汇编实时内存。当 `ptrace_scope=1` 时，附加到无关 pid 会失败；`frida://0` 附加到 r2 自身，因此不要将其用作示例：

```bash
r2 -q -c 's sym.compute; pd 5' 'frida:///abs/path/to/binary'
```

原生返回值 hook 使用 `:di*` 系列（下文已验证 `dif-1` 和 `dif0`；`difi` 需要显式参数，`dbc` 设置断点/继续 hook，`:dm` 列出内存映射）。Hook `compute`，使其调用者打印 `-1` 而不是真实结果：

```bash
r2 -q -c 's sym.compute; :dif-1 $$; :dc; :dc' 'frida:///abs/path/to/binary'
# Target: $$ was called, intercepting return value.
# -1
```

使用 `:dm` 查看内存映射——直接使用 `dm` 会报错 `dm requires the debugger or use om instead`。`:.` 命令会将 `.ts`/`.js`/`.c` 文件加载到 agent 中；它并不是完整的 Frida REPL（已验证：`Ptr` 未定义，因此应使用 `NativePointer`，且 `Module.findBaseAddress` 会抛出 `TypeError: not a function`）——把 JS 工作留在真正的 Frida 脚本中，而将 r2frida 用于反汇编加 `:di*` hook。

### Android/iOS 上的 Frida

```bash
# Android (requires rooted device or Frida server)
adb push frida-server /data/local/tmp/
adb shell "chmod 755 /data/local/tmp/frida-server && /data/local/tmp/frida-server &"

# Hook Android Java methods
frida -U -f com.example.app -l hook_android.js --no-pause
```

```javascript
// hook_android.js — hook Java method
Java.perform(function() {
    var MainActivity = Java.use("com.example.app.MainActivity");
    MainActivity.checkPassword.implementation = function(input) {
        console.log("[*] checkPassword called with:", input);
        var result = this.checkPassword(input);
        console.log("[*] Result:", result);
        return result;
    };
});
```

**关键洞察：** Frida 在静态分析失效的地方大放异彩——混淆代码、加壳二进制以及运行时生成的数据。Hook 比较函数（`strcmp`、`memcmp`、自定义校验函数）可在不逆向算法的情况下提取期望值。使用 `Interceptor.attach` 进行观察，使用 `Interceptor.replace` 进行修改。

**使用时机：** 反调试绕过、提取运行时计算的密钥、hook 加密函数以转储明文、移动应用分析、加壳二进制检查。

### 使用 Frida 记忆化加速递归函数（hxp CTF 2017）

用 Frida hook 递归函数，对结果做记忆化，并回放缓存值以跳过重复计算。类似 Fibonacci 的指数级复杂度递归题目在记忆化后瞬间完成。

```javascript
// memo_hook.js — memoize a recursive function to skip redundant calls
var memo = {};
var funcAddr = ptr("0x400abc");    // Address of the recursive function
var retAddr = ptr("0x400def");     // Address of the function's ret instruction

Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        this.key = args[0].toInt32();
        if (memo[this.key] !== undefined) {
            // Skip computation entirely: set return value and jump to ret
            this.context.rax = memo[this.key];
            this.context.rip = retAddr;
        }
    },
    onLeave: function(retval) {
        // Cache the result for future calls with the same argument
        memo[this.key] = retval.toInt32();
    }
});
```

```bash
# Usage
frida -f ./binary -l memo_hook.js --no-pause
```

对于多参数函数，构建组合键：
```javascript
Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        this.key = args[0].toInt32() + "," + args[1].toInt32();
        if (memo[this.key] !== undefined) {
            this.context.rax = memo[this.key];
            this.context.rip = retAddr;
        }
    },
    onLeave: function(retval) {
        memo[this.key] = retval.toInt32();
    }
});
```

**关键洞察：** Frida 的 `Interceptor` 既能读取也能修改寄存器状态，因此可以通过设置 `rax`（返回值）和 `rip`（指向 `ret` 指令）来完全跳过函数执行。这适用于任何相同参数产生相同结果的递归函数。指数时间递归计算（Fibonacci、Ackermann、树遍历）在记忆化后变为线性。

**参考：** hxp CTF 2017

---

## angr（符号执行）

angr 自动探索程序路径以寻找满足约束的输入。它能在几分钟内解决许多手动需要数小时的 flag 校验二进制。

### angr 安装

```bash
pip install angr
```

### 基础路径探索

```python
import angr
from angr import claripy

# Load binary
proj = angr.Project('./binary', auto_load_libs=False)

# Find address of "Correct!" print, avoid "Wrong!" print
# Get these from disassembly (objdump -d or Ghidra)
FIND_ADDR = 0x401234    # Address of success path
AVOID_ADDR = 0x401256   # Address of failure path

# Create simulation manager and explore
simgr = proj.factory.simgr()
simgr.explore(find=FIND_ADDR, avoid=AVOID_ADDR)

if simgr.found:
    found = simgr.found[0]
    # Get stdin that reaches the target
    print("Flag:", found.posix.dumps(0))  # fd 0 = stdin
```

### 带约束的符号输入

```python
import angr
from angr import claripy

proj = angr.Project('./binary', auto_load_libs=False)

# Create symbolic input (e.g., 32-byte flag)
flag_len = 32
flag_chars = [claripy.BVS(f'flag_{i}', 8) for i in range(flag_len)]
flag = claripy.Concat(*flag_chars + [claripy.BVV(b'\n')])

# Constrain to printable ASCII
state = proj.factory.entry_state(stdin=flag)
for c in flag_chars:
    state.solver.add(c >= 0x20)
    state.solver.add(c <= 0x7e)

# Constrain known prefix: "flag{"
state.solver.add(flag_chars[0] == ord('f'))
state.solver.add(flag_chars[1] == ord('l'))
state.solver.add(flag_chars[2] == ord('a'))
state.solver.add(flag_chars[3] == ord('g'))
state.solver.add(flag_chars[4] == ord('{'))
state.solver.add(flag_chars[flag_len-1] == ord('}'))

simgr = proj.factory.simgr(state)
simgr.explore(find=0x401234, avoid=0x401256)

if simgr.found:
    found = simgr.found[0]
    result = found.solver.eval(flag, cast_to=bytes)
    print("Flag:", result.decode())
```

### hook 函数以简化分析

```python
import angr

proj = angr.Project('./binary', auto_load_libs=False)

# Hook printf to avoid path explosion in I/O
@proj.hook(0x401100, length=5)  # Address of call to printf
def skip_printf(state):
    pass  # Do nothing, just skip

# Hook sleep/anti-debug functions
@proj.hook(0x401050, length=5)  # Address of call to sleep
def skip_sleep(state):
    pass

# Replace a function with a summary
class AlwaysSucceed(angr.SimProcedure):
    def run(self):
        return 1

proj.hook_symbol('check_license', AlwaysSucceed())
```

### 从指定地址开始探索

```python
# Start from middle of function (skip initialization)
state = proj.factory.blank_state(addr=0x401200)

# Set up registers/memory manually
state.regs.rdi = 0x600000  # Pointer to input buffer
state.memory.store(0x600000, b"AAAA" + b"\x00" * 28)

simgr = proj.factory.simgr(state)
simgr.explore(find=0x401300, avoid=0x401350)
```

### 常见模式与技巧

```python
# Pattern 1: argv-based input
state = proj.factory.entry_state(args=['./binary', flag_sym])

# Pattern 2: Multiple find/avoid addresses
simgr.explore(
    find=[0x401234, 0x401300],     # Any success path
    avoid=[0x401256, 0x401400]     # All failure paths
)

# Pattern 3: Find by output string (no address needed)
def is_successful(state):
    stdout = state.posix.dumps(1)  # fd 1 = stdout
    return b"Correct" in stdout

def should_avoid(state):
    stdout = state.posix.dumps(1)
    return b"Wrong" in stdout

simgr.explore(find=is_successful, avoid=should_avoid)

# Pattern 4: Timeout protection
simgr.explore(find=0x401234, avoid=0x401256, num_find=1)
# Or use exploration techniques:
simgr.use_technique(angr.exploration_techniques.DFS())  # Depth-first
simgr.use_technique(angr.exploration_techniques.LengthLimiter(max_length=500))
```

### 处理路径爆炸

```python
# Use DFS instead of BFS (default) for flag checkers
simgr.use_technique(angr.exploration_techniques.DFS())

# Limit symbolic memory operations
state.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY)
state.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS)

# Hook expensive functions (crypto, hashing) to avoid explosion
import hashlib
class SHA256Hook(angr.SimProcedure):
    def run(self, data, length, output):
        # Concretize input and compute hash
        concrete_data = self.state.solver.eval(
            self.state.memory.load(data, self.state.solver.eval(length)),
            cast_to=bytes
        )
        h = hashlib.sha256(concrete_data).digest()
        self.state.memory.store(output, h)

proj.hook_symbol('SHA256', SHA256Hook())
```

### angr CFG 恢复

```python
# Control flow graph for understanding structure
cfg = proj.analyses.CFGFast()
print(f"Functions found: {len(cfg.functions)}")

# Find main
for addr, func in cfg.functions.items():
    if func.name == 'main':
        print(f"main at {addr:#x}")
        break

# Cross-references
node = cfg.model.get_any_node(0x401234)
print("Predecessors:", [hex(p.addr) for p in cfg.model.get_predecessors(node)])
```

**关键洞察：** angr 最适合具有清晰成功/失败路径的 flag 校验二进制。对于复杂二进制，应 hook 开销大的函数（加密、I/O）并使用 DFS 探索。先采用最简单的方法（仅使用 find/avoid 地址），然后再添加约束。如果 angr 运行缓慢，将输入约束为可打印 ASCII 并添加已知前缀。

**使用时机：** 带分支逻辑的 flag 校验器、迷宫/寻路二进制、约束密集的检查、自动化二进制分析。对以下场景效果较差：重型加密、浮点运算、复杂堆操作。

---

## lldb（LLVM 调试器）

macOS/iOS 的主要调试器。也可在 Linux 上使用。对于 Swift/Objective-C 和 Apple 平台二进制是首选。

### 基础命令

```bash
lldb ./binary
(lldb) run                          # Run program
(lldb) b main                       # Breakpoint on main
(lldb) b 0x401234                   # Breakpoint at address
(lldb) breakpoint set -r "check.*"  # Regex breakpoint
(lldb) c                            # Continue
(lldb) si                           # Step instruction
(lldb) ni                           # Next instruction
(lldb) register read                # Show all registers
(lldb) register write rax 0         # Modify register
(lldb) memory read 0x401000 -c 32   # Read 32 bytes
(lldb) x/s $rsi                     # Examine string (GDB-style)
(lldb) dis -n main                  # Disassemble function
(lldb) image list                   # Loaded modules + base addresses
```

### 脚本编写（Python）

```python
# lldb Python scripting
import lldb

def hook_strcmp(debugger, command, result, internal_dict):
    target = debugger.GetSelectedTarget()
    process = target.GetProcess()
    thread = process.GetSelectedThread()
    frame = thread.GetSelectedFrame()
    arg0 = frame.FindRegister("rdi").GetValueAsUnsigned()
    arg1 = frame.FindRegister("rsi").GetValueAsUnsigned()
    s0 = process.ReadCStringFromMemory(arg0, 256, lldb.SBError())
    s1 = process.ReadCStringFromMemory(arg1, 256, lldb.SBError())
    print(f'strcmp("{s0}", "{s1}")')

# Register in lldb: command script add -f script.hook_strcmp hook_strcmp
```

**关键洞察：** 对于 macOS 二进制（Mach-O）、iOS 应用以及 GDB 不可用的情况，请使用 lldb。`image list` 可给出 PIE 二进制的 ASLR 偏移。其脚本 API 比 GDB 的结构化程度更高。

---

## x64dbg（Windows 调试器）

具有现代化 UI 的开源 Windows 调试器。是 Windows 逆向题中 OllyDbg/WinDbg 的替代品。

### 主要特性

```bash
# Launch
x64dbg.exe binary.exe         # 64-bit
x32dbg.exe binary.exe         # 32-bit

# Essential shortcuts
F2      → Toggle breakpoint
F7      → Step into
F8      → Step over
F9      → Run
Ctrl+G  → Go to address
Ctrl+F  → Find pattern in memory
```

### 脚本编写

```bash
# x64dbg command line
bp 0x401234                    # Breakpoint
SetBPX 0x401234, 0, "log {s:utf8@[esp+4]}"  # Log string arg on hit
run                            # Continue
StepOver                       # Step over
```

### 常见 CTF 工作流

1. 对于 GUI 破解题，在 `GetWindowTextA`/`MessageBoxA` 上设置断点
2. 从成功/失败消息处反向追踪
3. 对加壳二进制使用 **Scylla** 插件重建 IAT
4. 使用 **Snowman** 反编译插件快速获得伪 C 代码

**关键洞察：** x64dbg 内置模式扫描、硬件断点和条件日志。对于 Windows CTF 二进制，它在动态分析方面通常比 IDA/Ghidra 更快。可使用 **xAnalyzer** 插件自动标注函数参数。

---

## 利用 putchar() 的 GDB 寄存器侧信道（picoCTF 2018）

**模式：** 该二进制逐字符解密 flag，并调用 `putchar()`，每次打印之间伴有 `usleep()`。与其等待这些 sleep 结束，不如在 `putchar@plt` 上设置断点，并在每次命中时记录 `$rdi`（在 glibc x86-64 上字符就存放在那里）。GDB 日志循环可在数毫秒内转储完整 flag，不受人为延迟影响。

```gdb
# ~/.gdbinit for this challenge
set pagination off
set logging file flag.log
set logging overwrite on
set logging on

break putchar
commands
  silent
  printf "%c", $rdi
  continue
end

run
```

```bash
gdb -batch -x script.gdb ./crackme
cat flag.log
```

**关键洞察：** 只要程序用 `usleep`、`nanosleep` 或忙循环延迟来人为放慢输出，待打印的字符在 sleep 执行之前就已经位于寄存器中。在输出函数（`putchar`、`fputc`、`write` 且 `fd=1`）处设置断点，打印第一参数寄存器（x86-64 上为 `$rdi`，ARM 上为 `$r0`，RISC-V/MIPS 上为 `$a0`），再让 GDB 脚本批量提取数据。只要硬件断点可用，即使面对反调试二进制也同样有效。

**参考：** picoCTF 2018 — learn gdb，writeup 11784

---

## 使用 radare2 可视化面板追踪自定义 VM（OTW Advent 2018）

**模式：** 自定义 VM 二进制看起来难以理解，直到你能同时看到程序计数器、下一条操作码、栈和堆。radare2 的面板模式（`V!`）让你将四种视图固定在同一屏幕上，并在单步执行宿主机级指令的同时观察 VM 状态的变化。

```text
f sp @ rbp-0x160       # flag VM sp
f ip @ rbp-0x158       # flag VM ip
f stack @ rbp-0x150
f heap @ rbp-0x148

V!                       # enter panels
# panel 1: ?v [ip]; pd 1 @ [ip]    (next VM instruction)
# panel 2: pxQ 0x60 @ sp             (stack)
# panel 3: pxQ 0x60 @ heap           (heap)
# panel 4: afvd                      (local vars / registers)
```

在与 VM 操作码派发对应的宿主机级分支上设置条件断点，并使用 `ds` 单步执行。结合 `e io.cache=true` 可在分析期间对 VM 操作码进行非破坏性修补。

**关键洞察：** 一旦实时观察自定义 VM 的状态，几分钟内即可完成逆向。面板模式优于静态反编译，因为宿主机二进制通常缺乏对反编译器友好的结构；当你实时看到每次寄存器变化时，VM 就变得不言自明。

**参考：** OverTheWire Advent 2018 — Jackinthebox，writeup 12789

---

## 利用 libSegFault.so 在崩溃时转储寄存器（OTW Advent 2018）

**模式：** 你需要 shellcode 入口处的精确寄存器状态，但 gdb 不可用或被 hook 了。预加载 `libSegFault.so`（随 glibc 发布）并让程序崩溃：它会向 stderr 打印完整的寄存器转储、回溯和内存映射。

```bash
LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libSegFault.so ./target
# or 32-bit:
LD_PRELOAD=/lib32/libSegFault.so ./target

# Force the crash:
# segfault_handler dumps: RIP, RSP, RAX..R15, stack backtrace
```

阅读打印出的寄存器，找出哪些已经指向你的 shellcode（常见：`RAX` → 缓冲区，`RDI` → 零），并据此设计最小化的 shellcode。

**关键洞察：** libSegFault 作为标准调试基础设施的一部分安装在每个 glibc 系统上。它能把任何段错误变成一次免费的寄存器快照，即使在没有 `strace`/`gdb` 权限的加固主机上也是如此。

**参考：** OverTheWire Advent Bonanza 2018 — Day 22，writeup 12757

---

## r2pipe 二进制遍历 + DP 约束求解器（OTW Advent 2018）

**模式：** 一个 12 MB、包含 30 万+ 基本块的二进制会对 `argv[1]` 执行链式哈希检查。通过 `r2pipe` 遍历每个基本块，将每条指令分类为 hash/cmp/jmp/print，构建约束图，然后用针对输入位置的动态规划 + 回溯求解。

```python
import r2pipe
r = r2pipe.open('./huge_binary')
r.cmd('aaa')
for fn in r.cmdj('aflj'):
    for block in r.cmdj(f"pdfj @ {fn['offset']}")['ops']:
        op = block['type']
        if op == 'cmp':  constraints.append(parse_cmp(block))
        if op == 'call': targets.append(block['jump'])
# DP: memoize (position, accepted_set) -> char
```

**关键洞察：** 如果能将每个分支视为对输入字节的不等式，带有哈希链的大型二进制也是可解的。r2pipe 的 JSON 输出是机器可读的；对位置/值元组做 DP 可以在运行前剪除大部分分支。

**参考：** OverTheWire Advent Bonanza 2018 — Day 8，writeup 12771

---

## 在 strcmp 处使用 GDB 命令恢复动态 XOR 密钥（TAMUctf 2019）

**模式（Obfuscaxor）：** 该二进制使用 [obfy](https://github.com/fritzone/obfy) C++ 模板混淆器，将一个简单的 `enc(input)` XOR 循环掩埋在数千个不透明谓词之下。最终的检查仍然是 `strcmp(expected_ciphertext, enc(input))`——因此不必解开 obfy，只需在 `strcmp` 调用处下断点并转储两个操作数：

```gdb
disassemble verify_key
# ... 0x5555555560b9 <+96>: call   strcmp@plt
break *verify_key+96
commands
  silent
  printf "RDI (expected): "
  x/4xg $rdi
  printf "RSI (computed): "
  x/4xg $rsi
  continue
end
run
```

喂入已知明文（`AAAAAAAAA`）并记录 `computed_A[i]`。由于 `enc` 是逐字节的 XOR 密钥流，可直接通过与目标的差值恢复密钥字节：

```python
# input_char ^ key = computed_char, and we want: target_char ^ key = target_input
def to_ans(got_A, expected):
    return chr(got_A ^ ord('A') ^ expected)

# Sanity: flip just one byte of input and confirm only one computed byte moves.
```

对完整的 16 字节目标串联逐字节恢复，即可重建正确密钥（本题为 `p3Asujmn9CEeCB3A`）。

**关键洞察：** 当 `strcmp` 是最后一道关卡时，混淆器就无关紧要了——它的输出在已知调用点仍然必须等于一个固定字符串。GDB 的 `commands` 块将断点变成自动预言机：用 `AAAA...` 运行一次即可泄漏密钥流，再用任意目标字符串跑第二遍就能得到有效输入。这适用于任何在固定密钥下实际上是输入置换的带密钥变换。

**参考：** TAMUctf 2019 — Obfuscaxor，writeup 13574
