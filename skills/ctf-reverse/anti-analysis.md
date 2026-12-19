# CTF 逆向 - 反分析技术与绕过

全面收录 CTF 挑战中常见的反调试、反虚拟机、反 DBI 和完整性校验技术，并给出实用的绕过方法。

## 目录
- [Linux 反调试（进阶）](#linux-anti-debug-advanced)
  - [基于 ptrace](#ptrace-based)
  - [/proc 文件系统检查](#proc-filesystem-checks)
  - [基于时序的检测](#timing-based-detection)
  - [基于信号的反调试](#signal-based-anti-debug)
  - [系统调用级规避](#syscall-level-evasion)
  - [借助 cmovz 补丁器检查 Trap Flag 自检（Hack.lu 2018）](#trap-flag-self-check-with-cmovz-patcher-hacklu-2018)
  - [利用 SIGFPE 处理程序通过 mprotect 修改代码（Hack.lu 2018）](#sigfpe-handler-for-mprotect-code-mutation-hacklu-2018)
- [Windows 反调试（进阶）](#windows-anti-debug-advanced)
  - [PEB（进程环境块）检查](#peb-process-environment-block-checks)
  - [NtQueryInformationProcess](#ntqueryinformationprocess)
  - [堆标志](#heap-flags)
  - [TLS 回调](#tls-callbacks)
  - [硬件断点检测](#hardware-breakpoint-detection)
  - [软件断点检测（INT3 扫描）](#software-breakpoint-detection-int3-scanning)
  - [基于异常的反调试](#exception-based-anti-debug)
  - [NtSetInformationThread（线程隐藏）](#ntsetinformationthread-thread-hiding)
- [反虚拟机 / 反沙箱](#anti-vm--anti-sandbox)
  - [CPUID Hypervisor 位](#cpuid-hypervisor-bit)
  - [MAC 地址 / 硬件指纹识别](#mac-address--hardware-fingerprinting)
  - [基于时序的虚拟机检测](#timing-based-vm-detection)
  - [文件 / 注册表痕迹](#file--registry-artifacts)
  - [资源检查（CPU 数量、内存、磁盘）](#resource-checks-cpu-count-ram-disk)
- [反 DBI（动态二进制插桩）](#anti-dbi-dynamic-binary-instrumentation)
  - [Frida 检测](#frida-detection)
  - [Pin/DynamoRIO 检测](#pindynamorio-detection)
- [代码完整性 / 自哈希](#code-integrity--self-hashing)
- [反反汇编技术](#anti-disassembly-techniques)
  - [不透明谓词](#opaque-predicates)
  - [垃圾字节 / 重叠指令](#junk-bytes--overlapping-instructions)
  - [指令中间跳转](#jump-in-the-middle)
  - [函数分块 / 分散代码](#function-chunking--scattered-code)
  - [控制流平坦化（进阶）](#control-flow-flattening-advanced)
  - [混合布尔算术（MBA）识别与化简](#mixed-boolean-arithmetic-mba-identification--simplification)
- [综合绕过策略](#comprehensive-bypass-strategies)
  - [通用绕过检查清单](#universal-bypass-checklist)
  - [多层反调试（真实场景模式）](#layered-anti-debug-real-world-pattern)
  - [速查表：检查项与绕过](#quick-reference-check-to-bypass)

关于 CTF writeup 相关技巧（SIGILL 处理程序、SIGFPE strace 侧信道、指令跟踪反转、无调用函数链、父进程修补子进程二进制转储），参见 [anti-analysis-ctf.md](anti-analysis-ctf.md)。

---

## Linux 反调试（进阶）

### 基于 ptrace

**自 ptrace（最常见）：**
```c
if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) exit(1); // Already traced = debugger attached
```

**绕过方法：**
```bash
# 1. LD_PRELOAD (see patterns.md for full hook)
LD_PRELOAD=./hook.so ./binary

# 2. Patch with pwntools
python3 -c "
from pwn import *
elf = ELF('./binary', checksec=False)
elf.asm(elf.symbols.ptrace, 'xor eax, eax; ret')
elf.save('patched')
"

# 3. GDB: catch the syscall
gdb ./binary
(gdb) catch syscall ptrace
(gdb) run
# When it stops at ptrace:
(gdb) set $rax = 0
(gdb) continue

# 4. Kernel config (requires root)
echo 0 > /proc/sys/kernel/yama/ptrace_scope
```

**双重 ptrace 模式：**
```c
// Fork child to ptrace parent — blocks all other debuggers
pid_t child = fork();
if (child == 0) {
    ptrace(PTRACE_ATTACH, getppid(), 0, 0);
    // Child sits in waitpid loop, keeping parent traced
} else {
    // Parent continues with real logic
}
```
**绕过：** 杀掉看门狗子进程，然后附加调试器。

### /proc 文件系统检查

```c
// TracerPid check
FILE *f = fopen("/proc/self/status", "r");
// Looks for "TracerPid:\t0" — non-zero means debugger

// /proc/self/exe link check (some debuggers change this)
readlink("/proc/self/exe", buf, sizeof(buf));

// /proc/self/maps — check for debugger libraries
grep("frida", "/proc/self/maps");
```

**绕过方法：**
```bash
# 1. LD_PRELOAD fopen/fread to fake /proc contents
# 2. Mount namespace isolation
unshare -m bash -c 'mount --bind /dev/null /proc/self/status && ./binary'

# 3. GDB: set breakpoint at fopen, change filename argument
(gdb) b fopen
(gdb) run
(gdb) set {char[20]} $rdi = "/dev/null"
(gdb) continue
```

### 基于时序的检测

```c
// rdtsc (CPU timestamp counter)
uint64_t start = __rdtsc();
// ... code ...
uint64_t delta = __rdtsc() - start;
if (delta > THRESHOLD) exit(1);  // too slow = debugger

// clock_gettime
struct timespec ts1, ts2;
clock_gettime(CLOCK_MONOTONIC, &ts1);
// ... code ...
clock_gettime(CLOCK_MONOTONIC, &ts2);

// gettimeofday
struct timeval tv1, tv2;
gettimeofday(&tv1, NULL);
```

**绕过方法：**
```bash
# 1. Frida hook (see tools-dynamic.md for clock_gettime hook)

# 2. GDB: skip rdtsc by patching with constant
(gdb) set {unsigned char[2]} 0x401234 = {0x90, 0x90}  # NOP the rdtsc

# 3. Pin tool to fix TSC reads
# 4. faketime library
LD_PRELOAD=/usr/lib/faketime/libfaketime.so.1 FAKETIME="2024-01-01" ./binary
```

### 基于信号的反调试

```c
// SIGTRAP handler — INT3 under debugger is caught by debugger, not handler
signal(SIGTRAP, handler);
__asm__("int3");
// If handler runs: no debugger. If debugger catches: debugged.

// SIGALRM timeout — kill self if analysis takes too long
signal(SIGALRM, kill_handler);
alarm(5);

// SIGSEGV handler that does real work (see patterns.md for MBA pattern)
signal(SIGSEGV, real_logic_handler);
*(int*)0 = 0;  // deliberate crash → handler runs real code
```

**绕过方法：**
```bash
# GDB: pass signals to program instead of handling them
(gdb) handle SIGTRAP nostop pass
(gdb) handle SIGALRM ignore
(gdb) handle SIGSEGV nostop pass

# For alarm-based: patch alarm() to return immediately
```

### 系统调用级规避

```c
// Direct syscall instead of libc — bypasses LD_PRELOAD hooks
long ret;
asm volatile("syscall" : "=a"(ret) : "a"(101), "D"(0), "S"(0), "d"(0), "r"(0));
// Syscall 101 = ptrace on x86_64
```

**绕过：** 必须修改二进制本身，或使用 ptrace 在系统调用层拦截。
```bash
# GDB: catch syscall
(gdb) catch syscall 101
(gdb) commands
> set $rax = 0
> continue
> end
```

---

## Windows 反调试（进阶）

### PEB（进程环境块）检查

```c
// BeingDebugged flag (offset 0x2 in PEB)
bool debugged = NtCurrentPeb()->BeingDebugged;

// NtGlobalFlag (offset 0x68/0xBC in PEB)
// When debugger: FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS = 0x70
DWORD flags = *(DWORD*)((BYTE*)NtCurrentPeb() + 0xBC); // 64-bit offset
if (flags & 0x70) exit(1);
```

**绕过（x64dbg）：**
```text
# ScyllaHide plugin auto-patches PEB fields
# Manual: dump PEB, zero BeingDebugged and NtGlobalFlag
```

### NtQueryInformationProcess

```c
// ProcessDebugPort (0x7)
DWORD_PTR debugPort = 0;
NtQueryInformationProcess(GetCurrentProcess(), 7, &debugPort, sizeof(debugPort), NULL);
if (debugPort != 0) exit(1);

// ProcessDebugObjectHandle (0x1E)
HANDLE debugObj = NULL;
NTSTATUS status = NtQueryInformationProcess(GetCurrentProcess(), 0x1E, &debugObj, sizeof(debugObj), NULL);
if (status == 0) exit(1); // STATUS_SUCCESS means debugger present

// ProcessDebugFlags (0x1F) — returns inverse: 0 = debugger present
DWORD noDebug = 0;
NtQueryInformationProcess(GetCurrentProcess(), 0x1F, &noDebug, sizeof(noDebug), NULL);
if (noDebug == 0) exit(1);
```

**绕过：** Hook `NtQueryInformationProcess` 返回伪造值，或使用 ScyllaHide。

### 堆标志

```c
// Process heap has debug flags when debugger attached
PHEAP heap = (PHEAP)GetProcessHeap();
// Flags at offset 0x70 (64-bit): should be HEAP_GROWABLE (0x2)
// ForceFlags at offset 0x74: should be 0
if (heap->Flags != 0x2 || heap->ForceFlags != 0) exit(1);
```

### TLS 回调

**关键技术：** TLS（线程局部存储）回调在 `main()` / 入口点**之前**执行。

```c
// Registered in PE header's TLS directory
void NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved) {
    if (Reason == DLL_PROCESS_ATTACH) {
        if (IsDebuggerPresent()) {
            ExitProcess(1);  // Kills process before main runs
        }
    }
}

#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma data_seg(".CRT$XLB")
PIMAGE_TLS_CALLBACK callbacks[] = { TlsCallback, NULL };
```

**在 IDA/Ghidra 中检测：** 检查 PE 的 TLS Directory → AddressOfCallBacks。此处列出的函数会在 EP 之前运行。

**绕过：** 在 x64dbg 中为 TLS 回调设置断点（Options → Events → TLS Callbacks），或修补 TLS 目录项。

### 硬件断点检测

```c
// Read debug registers via GetThreadContext
CONTEXT ctx;
ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
GetThreadContext(GetCurrentThread(), &ctx);
if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) exit(1);

// Also via exception handler: deliberate exception, check DR regs in handler
```

**绕过：**
```bash
# x64dbg: use software breakpoints instead, or hook GetThreadContext
# Frida: hook GetThreadContext to zero DR registers
```

### 软件断点检测（INT3 扫描）

```c
// CRC / hash check over code section
unsigned char *code = (unsigned char*)function_addr;
uint32_t checksum = 0;
for (int i = 0; i < code_size; i++) {
    checksum += code[i];
    if (code[i] == 0xCC) exit(1);  // INT3 = software breakpoint
}
if (checksum != EXPECTED_CHECKSUM) exit(1);
```

**绕过：** 使用硬件断点（DR0-DR3）代替软件断点，或者 hook 扫描函数。

### 基于异常的反调试

```c
// UnhandledExceptionFilter — under debugger, filter is NOT called
SetUnhandledExceptionFilter(handler);
RaiseException(EXCEPTION_ACCESS_VIOLATION, 0, 0, NULL);
// If handler runs: no debugger
// If debugger catches: debugger present

// INT 2D — debugger single-step anomaly
__asm { int 2dh }  // Debugger silently consumes the exception
// If execution continues: debugger present
```

### NtSetInformationThread（线程隐藏）

```c
// Hide thread from debugger — stops all debug events
typedef NTSTATUS(NTAPI *pNtSIT)(HANDLE, ULONG, PVOID, ULONG);
pNtSIT NtSIT = (pNtSIT)GetProcAddress(GetModuleHandle("ntdll"), "NtSetInformationThread");
NtSIT(GetCurrentThread(), 0x11 /*ThreadHideFromDebugger*/, NULL, 0);
// After this, debugger won't see breakpoints or exceptions from this thread
```

**绕过：** Hook `NtSetInformationThread` 忽略 class 0x11，或修补该调用。

---

## 反虚拟机 / 反沙箱

### CPUID Hypervisor 位

```c
int regs[4];
__cpuid(regs, 1);
if (regs[2] & (1 << 31)) {  // ECX bit 31 = hypervisor present
    exit(1);
}

// Hypervisor brand string
__cpuid(regs, 0x40000000);
char brand[13] = {0};
memcpy(brand, &regs[1], 12);
// "VMwareVMware", "Microsoft Hv", "KVMKVMKVM", "XenVMMXenVMM"
```

**绕过：** 修补 `cpuid` 结果，或使用 `LD_PRELOAD` hook 包装函数。

### MAC 地址 / 硬件指纹识别

```text
Known VM MAC prefixes:
  VMware:     00:0C:29, 00:50:56
  VirtualBox: 08:00:27
  Hyper-V:    00:15:5D
  Parallels:  00:1C:42
  QEMU:       52:54:00
```

### 基于时序的虚拟机检测

```c
// VM exits on privileged instructions are measurably slower
uint64_t start = __rdtsc();
__cpuid(regs, 0);  // Forces VM exit
uint64_t delta = __rdtsc() - start;
if (delta > 500) { /* likely VM */ }
```

### 文件 / 注册表痕迹

```text
Files: C:\Windows\System32\drivers\vm*.sys, vbox*.dll, VBoxService.exe
Registry: HKLM\SOFTWARE\VMware, Inc.\VMware Tools
Services: VMTools, VBoxService
Processes: vmtoolsd.exe, VBoxTray.exe, qemu-ga.exe
Linux: /sys/class/dmi/id/product_name contains "VirtualBox"|"VMware"
       dmesg | grep -i "hypervisor detected"
```

### 资源检查（CPU 数量、内存、磁盘）

```c
// Sandboxes typically have minimal resources
SYSTEM_INFO si;
GetSystemInfo(&si);
if (si.dwNumberOfProcessors < 2) exit(1);

MEMORYSTATUSEX ms;
ms.dwLength = sizeof(ms);
GlobalMemoryStatusEx(&ms);
if (ms.ullTotalPhys < 2ULL * 1024 * 1024 * 1024) exit(1); // < 2GB RAM

// Disk size check (< 60GB = sandbox)
GetDiskFreeSpaceEx("C:\\", NULL, &total, NULL);
```

**绕过：** 使用配置了充足资源的虚拟机（4+ CPU、8GB+ 内存、100GB+ 磁盘）。

---

## 反 DBI（动态二进制插桩）

### Frida 检测

```c
// 1. Check /proc/self/maps for frida-agent
FILE *f = fopen("/proc/self/maps", "r");
while (fgets(line, sizeof(line), f)) {
    if (strstr(line, "frida") || strstr(line, "gadget")) exit(1);
}

// 2. Check for Frida's default port (27042)
int sock = socket(AF_INET, SOCK_STREAM, 0);
struct sockaddr_in addr = {.sin_family=AF_INET, .sin_port=htons(27042), .sin_addr.s_addr=inet_addr("127.0.0.1")};
if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) exit(1);

// 3. Check for inline hooks (function prologue modification)
// Compare first bytes of libc functions against expected values
unsigned char *strcmp_bytes = (unsigned char *)strcmp;
if (strcmp_bytes[0] == 0xE9 || strcmp_bytes[0] == 0xFF) exit(1); // JMP = hooked

// 4. Thread name check
// Frida creates threads with names like "gmain", "gdbus", "frida-*"
DIR *dir = opendir("/proc/self/task");
while ((entry = readdir(dir))) {
    char comm_path[256];
    snprintf(comm_path, sizeof(comm_path), "/proc/self/task/%s/comm", entry->d_name);
    // Read comm and check for "gmain", "gdbus"
}

// 5. Named pipe detection (Windows)
// Frida creates \\.\pipe\frida-* named pipes
```

**针对 Frida 检测的 Frida 绕过：**
```javascript
// Hook the detection functions themselves
Interceptor.attach(Module.findExportByName(null, "strstr"), {
    onEnter(args) {
        this.haystack = Memory.readUtf8String(args[0]);
        this.needle = Memory.readUtf8String(args[1]);
    },
    onLeave(retval) {
        if (this.needle && (this.needle.includes("frida") || this.needle.includes("gadget"))) {
            retval.replace(ptr(0)); // Not found
        }
    }
});

// Early Frida load (before anti-DBI runs)
// Use frida-gadget as early-init shared library
```

### Pin/DynamoRIO 检测

```c
// Check for instrumentation libraries in /proc/self/maps
// Pin: "pin-", "pinbin", "pinatrace"
// DynamoRIO: "dynamorio", "drcov", "drrun"

// Instruction count timing — DBI adds overhead
// Execute known instruction sequence, compare execution time
```

---

## 代码完整性 / 自哈希

```c
// CRC32 over .text section
uint32_t crc = compute_crc32(text_start, text_size);
if (crc != EXPECTED_CRC) exit(1);  // Code was modified (breakpoints, patches)

// MD5/SHA256 of function bodies
unsigned char hash[32];
SHA256(function_addr, function_size, hash);
if (memcmp(hash, expected_hash, 32) != 0) exit(1);
```

**绕过方法：**
1. **硬件断点**（不修改代码，DR0-DR3）
2. **修补比较逻辑**，使其总是成功
3. **Hook 哈希函数**，返回预期值
4. **模拟执行**而非调试（Unicorn/Qiling——不修改代码）
5. **快照 + 恢复：** 前后转储内存，通过 diff 找出校验逻辑

**循环中的自校验：**
```c
// Continuous integrity check in separate thread
void *watchdog(void *arg) {
    while (1) {
        if (compute_crc32(text_start, text_end - text_start) != saved_crc) {
            memset(flag_buffer, 0, flag_len);  // Destroy flag
            exit(1);
        }
        usleep(100000);
    }
}
```
**绕过：** 杀掉看门狗线程，或把它的 sleep 修补为无限休眠。

---

## 反反汇编技术

### 不透明谓词

```asm
; Condition that always evaluates the same way but looks data-dependent
mov eax, [some_memory]
imul eax, eax          ; x^2
and eax, 1             ; x^2 mod 2 is always 0 for any x
jnz fake_branch        ; Never taken, but disassembler doesn't know
; real code here
```

**识别：** 使用 Z3/SMT 可以证明分支总是/永远不会被采用。

### 垃圾字节 / 重叠指令

```asm
jmp real_code
db 0xE8           ; Looks like start of CALL to linear disassembler
real_code:
mov eax, 1        ; Real code — disassembler may misalign here
```

**修复：** 切换到图形模式反汇编（Ghidra/IDA 对此处理良好）。手动方法：取消定义，并从正确偏移处重新分析。

### 指令中间跳转

```asm
; Jumps into the middle of a multi-byte instruction
eb 01          ; jmp +1 (skip next byte)
e8             ; fake CALL opcode — disassembler tries to decode as call
90             ; real: NOP (landed here from jmp)
```

### 函数分块 / 分散代码

函数被拆分成不连续的块，通过无条件跳转连接。这种手法可以击败线性的函数边界检测。

**工具：** IDA 的 "Append function tail" 或 Ghidra 在每个块处的 "Create function"。

### 控制流平坦化（进阶）

超出基础 switch-case 的范畴（参见 patterns.md）：现代 OLLVM 变体使用：
- **虚假控制流：** 使用不透明谓词的伪造分支
- **指令替换：** `a + b` → `a - (-b)`，`a ^ b` → `(a | b) & ~(a & b)`
- **字符串加密：** 字符串在运行时解密，使用后清除

**反混淆工具：**
- **D-810**（IDA 插件）：基于模式的反混淆、MBA 化简
- **GOOMBA**（Ghidra）：针对 OLLVM 的自动化反混淆
- **Miasm**：用于反混淆的符号执行
- **Arybo** / **SiMBA**：MBA 表达式化简

```bash
# D-810: install in IDA plugins directory, Edit → Plugins → D-810
# Simplifies MBA expressions: (a | b) & ~(a & b) → a ^ b
# Removes opaque predicates via pattern matching
```

### 混合布尔算术（MBA）识别与化简

```python
# Common MBA patterns and their simplified forms:
# (x & y) + (x | y) == x + y
# (x ^ y) + 2*(x & y) == x + y
# (x | y) - (x & ~y) == y
# ~(~x & ~y) == x | y (De Morgan's)
# (x | y) & ~(x & y) == x ^ y

# SiMBA tool for automated simplification:
# pip install simba-simplifier
from simba import simplify_mba
expr = "(a | b) + (a & b) - (~a & b)"
print(simplify_mba(expr))  # → a
```

关于 CTF writeup 技巧，参见 [anti-analysis-ctf.md](anti-analysis-ctf.md)：用于模式切换的 SIGILL 处理程序（Hack.lu 2015）、SIGFPE strace 侧信道（PlaidCTF 2017）、指令跟踪反转（MeePwn 2017）、无调用函数链（THC 2018），以及通过 `process_vm_writev` 由父进程修补子进程二进制转储（Google CTF Quals 2018）。

---

## 综合绕过策略

### 通用绕过检查清单

1. **识别所有反分析检查** — 搜索：`ptrace`、`IsDebuggerPresent`、`rdtsc`、`cpuid`、`NtQuery`、`GetTickCount`、`CheckRemoteDebuggerPresent`、`/proc/self`、`SIGTRAP`、`alarm`
2. **静态修补** — 运行前用 pwntools 或 Ghidra 将检查 NOP/修补掉
3. **LD_PRELOAD**（Linux）— hook 返回伪造值的 libc 函数
4. **ScyllaHide**（Windows x64dbg）— 自动修补 PEB 并 hook NT 函数
5. **模拟执行**（Unicorn/Qiling）— 没有可供检测的调试器痕迹
6. **内核级绕过** — 修改 `/proc/sys/kernel/yama/ptrace_scope`，使用 `prctl`

### 多层反调试（真实场景模式）

许多 CTF 挑战会堆叠多重检查：
```text
1. TLS callback → IsDebuggerPresent (before main)
2. main() → ptrace(TRACEME)
3. Watchdog thread → timing check + /proc scan
4. Code section → self-CRC32 integrity
5. Signal handler → real logic in SIGSEGV handler
```

**思路：** 在修补前识别**所有**检查。逐一系统地修补或 hook。如果太多而无法逐个修补，就在模拟器中运行。

### 速查表：检查项与绕过

| 反调试检查 | 平台 | 绕过 |
|---|---|---|
| `ptrace(TRACEME)` | Linux | `LD_PRELOAD`、修补为 `ret 0`、`catch syscall` |
| `IsDebuggerPresent` | Windows | ScyllaHide、Frida hook、PEB 修补 |
| `NtQueryInformationProcess` | Windows | ScyllaHide、hook ntdll |
| `rdtsc` 时序 | 两者 | NOP rdtsc、Frida 时间 hook、Pin |
| `/proc/self/status` | Linux | 挂载命名空间、hook fopen |
| `alarm(N)` | Linux | 在 GDB 中 `handle SIGALRM ignore` |
| `SIGTRAP` 处理程序 | Linux | `handle SIGTRAP nostop pass` |
| `SIGFPE` 处理程序侧信道 | Linux | 对每个输入 `strace -e signal=SIGFPE` 计数 |
| TLS 回调 | Windows | 在 x64dbg 中在 TLS 处断点、修补 |
| DR 寄存器扫描 | Windows | 使用软件断点、hook GetThreadContext |
| INT3 扫描 / CRC | 两者 | 硬件断点、修补 CRC 比较 |
| Frida 检测 | 两者 | 提前加载 gadget、hook strstr |
| CPUID hypervisor | 两者 | 修补 CPUID 结果、裸机运行 |
| 线程隐藏 | Windows | Hook NtSetInformationThread |

---

### 借助 cmovz 补丁器检查 Trap Flag 自检（Hack.lu 2018）

**模式：** 二进制检查 `EFLAGS` 的方式是执行 `pushf; pop edx; and edx, 0x100`（只隔离单步 Trap Flag），并将结果用于 `cmovz`，因此只有在 TF 位为 0 时才会覆盖正确的指令。在 gdb 中单步执行会使 TF 保持置位，`cmovz` 永远不会触发，程序便会静默地走错代码路径而不崩溃。

```asm
check_debugger:
    pushf
    pop   edx
    and   edx, 0x100          ; Trap Flag only
    test  edx, edx
    cmovz eax, ebx            ; overwrite `eax` only when NOT single-stepping
    mov   [rip+target], eax
```

**使用硬件断点绕过：**
```gdb
(gdb) hbreak *0x56557267       # hardware BP, no INT3, no TF side effect
(gdb) run
(gdb) # inspect EAX at the hbreak — the patched value is now written
```

**关键洞察：** `pushf; pop reg; and reg, 0x100` 是在不触发陷阱的情况下检查 TF 的最干净方式。单步执行会改变可见的 EFLAGS，还可能扰动指令流水线，因此软件断点加上 `stepi` 都会污染这项检查。硬件断点（`hbreak`）会正常执行指令并在之后暂停，因此检查会在“未调试”模式下触发。对任何读取 EFLAGS、RFLAGS 或 DR6 的反调试逻辑，都可以套用相同的修复方法。

**参考：** Hack.lu CTF 2018 — Forgetful Commander，writeup 11858

---

### 利用 SIGFPE 处理程序通过 mprotect 修改代码（Hack.lu 2018）

**模式：** 二进制安装自定义 `SIGFPE` 处理程序（通过 `sys_sigaction`），并安排算术指令触发陷阱（例如 `div` 除以零）。处理程序在内核传递的上下文中运行，调用 `mprotect` 将 `.text` 页设为可写，并修改原本保持不变的代码。标准静态分析会漏掉这种修改，因为正常路径下 FPE 从不触发；标准动态分析也会漏掉，因为大多数调试器会在信号传递之前拦截 SIGFPE。

```c
// Handler installed at startup
void on_fpe(int sig, siginfo_t *info, void *uap) {
    ucontext_t *ctx = uap;
    void *page = (void *)((uintptr_t)ctx->uc_mcontext.gregs[REG_RIP] & ~0xfff);
    mprotect(page, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
    // Patch a constant used by the next check
    *((uint32_t *)(page + 0x42)) = 0xDEADBEEF;
}
```

**绕过：**
```bash
# Let SIGFPE reach the program, not the debugger
gdb ./challenge
(gdb) handle SIGFPE nostop noprint pass
(gdb) break *on_fpe
(gdb) run
```

**关键洞察：** 通过信号处理程序执行 `mprotect` 并修改代码的做法，以反编译器无法建模的方式跨越了边界。`SIGFPE` 尤其有效，因为它在正常执行期间很少被触发，因此这种修改会一直处于休眠状态，直到攻击者触发精心构造的输入。当你在二进制中看到 `sys_sigaction(SIGFPE,...)` 或 `signal(SIGFPE,...)`（同时该二进制还调用了 `mprotect`）时，用 `strace -e signal=SIGFPE` 跟踪处理程序，并通过对比首次 FPE 前后的 `.text` 页来标注被修改的区域。

**参考：** Hack.lu CTF 2018 — Cheat Console，writeup 11868
