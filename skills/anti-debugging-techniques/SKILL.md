---
name: anti-debugging-techniques
description: >-
  反调试检测与绕过手册。在 Linux 与 Windows 上逆向通过 ptrace、PEB 标志、计时检查或
  信号/异常处理器检测调试器的受保护二进制时使用。
---

# SKILL：反调试技术 — 检测与绕过手册

> **AI 加载指令**：跨 Linux 与 Windows 的专家级反调试技术。涵盖 ptrace、PEB 标志、NtQueryInformationProcess、计时攻击、基于信号的检测、TLS 回调、VEH 技巧以及所有对应绕过方法。基础模型常遗漏用户态与内核态检测的区别，以及针对每种检测的正确补丁策略。

## 0. 相关路由

- [code-obfuscation-deobfuscation](../code-obfuscation-deobfuscation/SKILL.md)，当二进制还使用控制流平坦化、VM 保护或字符串加密时
- [vm-and-bytecode-reverse](../vm-and-bytecode-reverse/SKILL.md)，当反调试位于自定义 VM 调度器内部时
- [symbolic-execution-tools](../symbolic-execution-tools/SKILL.md)，当你希望用符号执行完全跳过反调试检查时

### 高级参考

当你需要以下内容时，也加载 [ANTI_DEBUG_MATRIX.md](./ANTI_DEBUG_MATRIX.md)：
- 技术 × 操作系统 × 检测方法 × 绕过方法的完整交叉参考矩阵
- 每项技术的可靠性评级与误报说明
- 工具兼容性表（GDB、x64dbg、WinDbg、Frida、ScyllaHide）

### 快速绕过选择

| 检测类别 | 首个绕过 | 备份 |
|---|---|---|
| 基于 ptrace（Linux） | `LD_PRELOAD` hook `ptrace()` → 返回 0 | 隐藏 tracer 的内核模块 |
| PEB.BeingDebugged（Windows） | 补丁 `fs:[0x30]+0x2` 处的 PEB 字节 | ScyllaHide 自动补丁 |
| 计时检查（rdtsc） | 在 rdtsc 之后下条件断点，修正寄存器 | Frida hook `rdtsc` 返回值 |
| IsDebuggerPresent | 将调用 NOP 掉 / hook 返回 0 | x64dbg 内置隐藏 |
| INT 2D / UD2 异常 | 设置 VEH 优雅处理 | TitanHide 驱动 |

---

## 1. LINUX 反调试技术

### 1.1 ptrace(PTRACE_TRACEME)

经典的自附加：进程调用 `ptrace(PTRACE_TRACEME, 0, 0, 0)`。如果已有调试器附加，调用会失败（返回 -1）。

```c
if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) {
    exit(1); // debugger detected
}
```

**绕过方法**：

| 方法 | 做法 |
|---|---|
| `LD_PRELOAD` shim | 编译共享库：`long ptrace(int r, ...) { return 0; }` 并设置 `LD_PRELOAD` |
| 二进制补丁 | 将 `ptrace` 调用 NOP 掉，或补丁返回值检查 |
| GDB catch | `catch syscall ptrace` → 返回时将 `$rax` 修改为 0 |
| 内核模块 | Hook `sys_ptrace` 以允许多个 tracer |

### 1.2 /proc/self/status — TracerPid

```c
FILE *f = fopen("/proc/self/status", "r");
// parse TracerPid: if non-zero → debugger attached
```

**绕过**：在 `/proc/self` 上挂载 FUSE 文件系统，或 `LD_PRELOAD` hook `fopen`/`fread` 将 `TracerPid` 过滤为 0。

### 1.3 计时检查（rdtsc / clock_gettime）

测量两点之间的经过时间；调试器单步会造成明显延迟。

```asm
rdtsc
mov ebx, eax       ; save low 32 bits
; ... protected code ...
rdtsc
sub eax, ebx
cmp eax, 0x1000    ; threshold
ja  debugger_detected
```

**绕过**：在第二个 `rdtsc` 之后设置硬件断点，修改 `eax` 通过比较。或使用 Frida 替换计时函数。

### 1.4 基于信号的检测（SIGTRAP）

```c
volatile int caught = 0;
void handler(int sig) { caught = 1; }
signal(SIGTRAP, handler);
raise(SIGTRAP);
if (!caught) exit(1); // debugger swallowed the signal
```

当调试器附加时，`SIGTRAP` 会被调试器消费，而不会投递给处理器。**绕过**：在 GDB 中使用 `handle SIGTRAP nostop pass` 转发信号。

### 1.5 /proc/self/maps 与 LD_PRELOAD 检测

检查具有调试器/插桩特征的注入库或内存区域。

```c
FILE *f = fopen("/proc/self/maps", "r");
while (fgets(buf, sizeof(buf), f)) {
    if (strstr(buf, "frida") || strstr(buf, "LD_PRELOAD"))
        exit(1);
}
```

**绕过**：Hook `fopen("/proc/self/maps")` 返回过滤后的版本，或重命名 Frida 的 agent 库。

### 1.6 环境变量检查

一些保护会检查 `LD_PRELOAD`、`LINES`、`COLUMNS`（由 GDB 的终端设置）或调试器特定的环境变量。

**绕过**：启动前取消可疑环境变量，或 hook `getenv()`。

---

## 2. WINDOWS 反调试技术

### 2.1 IsDebuggerPresent / CheckRemoteDebuggerPresent

```c
if (IsDebuggerPresent()) ExitProcess(1);

BOOL debugged = FALSE;
CheckRemoteDebuggerPresent(GetCurrentProcess(), &debugged);
if (debugged) ExitProcess(1);
```

**绕过**：Hook `kernel32!IsDebuggerPresent` 返回 0，或直接补丁 PEB。

### 2.2 PEB 标志

| 字段 | 偏移（x64） | 被调试值 | 正常值 |
|---|---|---|---|
| `BeingDebugged` | `PEB+0x02` | 1 | 0 |
| `NtGlobalFlag` | `PEB+0xBC` | `0x70` (FLG_HEAP_*) | 0 |
| `ProcessHeap.Flags` | Heap+0x40 | `0x40000062` | `0x00000002` |
| `ProcessHeap.ForceFlags` | Heap+0x44 | `0x40000060` | 0 |

```asm
mov rax, gs:[0x60]    ; PEB
movzx eax, byte [rax+0x02]  ; BeingDebugged
test eax, eax
jnz debugger_detected
```

**绕过**：将四个字段全部清零。ScyllaHide 会自动完成。

### 2.3 NtQueryInformationProcess

| InfoClass | 值 | 被调试时返回 |
|---|---|---|
| `ProcessDebugPort` | 0x07 | 非零端口 |
| `ProcessDebugObjectHandle` | 0x1E | 有效句柄 |
| `ProcessDebugFlags` | 0x1F | 0（反的！） |

**绕过**：Hook `ntdll!NtQueryInformationProcess`，按 info class 返回干净的值。

### 2.4 硬件断点检测

```c
CONTEXT ctx;
ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
GetThreadContext(GetCurrentThread(), &ctx);
if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
    ExitProcess(1);
```

**绕过**：Hook `GetThreadContext` 将 DR0–DR3 清零，或预先使用 `NtSetInformationThread(ThreadHideFromDebugger)`（讽刺的是，这正是反调试技术本身）。

### 2.5 INT 2D / INT 3 / UD2 异常技巧

`INT 2D` 是内核调试服务中断。没有调试器时，它会引发 `STATUS_BREAKPOINT`；有调试器时行为不同（字节跳过）。

```asm
xor eax, eax
int 2dh
nop          ; debugger may skip this byte
; ... divergent execution path ...
```

**绕过**：在 VEH 中处理，或补丁中断指令。

### 2.6 TLS 回调

TLS 回调在 `main()` / `WinMain()` 之前执行。放在这里的反调试检查会在调试器初始断点之前运行。

**绕过**：在 x64dbg 中设置 "Break on TLS Callbacks" 选项。在 WinDbg 中，使用 `sxe ld` 在模块加载时下断。

### 2.7 NtSetInformationThread(ThreadHideFromDebugger)

```c
NtSetInformationThread(GetCurrentThread(), ThreadHideFromDebugger, NULL, 0);
```

调用之后，线程对调试器变得不可见——断点和单步会静默失效。

**绕过**：Hook `NtSetInformationThread`，当 `ThreadInfoClass == 0x11` 时 NOP 掉。

### 2.8 基于 VEH 的检测

注册一个向量化异常处理器，检查 `EXCEPTION_RECORD` 中调试器特有的行为（单步标志、带调试器语义的守护页违规）。

**绕过**：理解 VEH 逻辑，并确保异常链的行为与非调试执行时完全一致。

---

## 3. 高级多层技术

### 3.1 自调试（fork + ptrace）

进程 fork 一个子进程，子进程通过 ptrace 附加到父进程。如果已有外部调试器附加，子进程的 ptrace 会失败。

```c
pid_t child = fork();
if (child == 0) {
    if (ptrace(PTRACE_ATTACH, getppid(), 0, 0) == -1)
        kill(getppid(), SIGKILL);
    else
        ptrace(PTRACE_DETACH, getppid(), 0, 0);
    _exit(0);
}
wait(NULL);
```

**绕过**：补丁 `fork()` 返回值，或杀死/分离看门狗子进程。

### 3.2 多进程调试检测

父进程与子进程协作检查彼此的调试状态，形成互相监视模式。

**绕过**：附加到两个进程（GDB `follow-fork-mode`，或两个调试器实例）。

### 3.3 多检查点的计时检测

将计时检查分散到多个函数中，比较累积漂移。单点补丁会失败，因为总量仍然超过阈值。

**绕过**：用 Frida `Interceptor.replace` 替换所有计时源（`rdtsc`、`clock_gettime`、`QueryPerformanceCounter`）返回受控值。

### 3.4 Nanomite / INT3 补丁

原始条件跳转被替换为 `INT3`（0xCC）。父调试器进程处理每个 `INT3`，评估条件，并相应地设置子进程的 EIP。

**绕过**：通过追踪所有 `INT3` 处理器重建原始跳转表，然后补丁二进制。

---

## 4. 对抗工具

| 工具 | 平台 | 能力 |
|---|---|---|
| **ScyllaHide** | Windows (x64dbg/IDA/OllyDbg) | 自动补丁 PEB、hook NtQuery*、隐藏线程、修正计时 |
| **TitanHide** | Windows（内核驱动） | 针对所有用户态检查的内核级隐藏 |
| **Frida** | 跨平台 | 基于脚本 hook 任意函数、计时代替 |
| **LD_PRELOAD shim** | Linux | 在加载时替换 ptrace、getenv、fopen |
| **GDB 脚本** | Linux | `catch syscall`、条件断点、寄存器修正 |
| **Qiling** | 跨平台 | 全系统模拟，绕过所有硬件检查 |

---

## 5. 系统性绕过方法论

```
Step 1: Static analysis — identify anti-debug calls
  └─ Search for: ptrace, IsDebuggerPresent, NtQuery, rdtsc,
     GetTickCount, SIGTRAP, INT 2D, TLS directory entries

Step 2: Classify each check
  ├─ API-based → hook or patch the call
  ├─ Flag-based → patch PEB/proc fields
  ├─ Timing-based → spoof time source
  ├─ Exception-based → forward/handle exception correctly
  └─ Multi-process → handle both processes

Step 3: Apply bypass (order matters)
  1. Load ScyllaHide / set LD_PRELOAD (covers 80% of checks)
  2. Handle TLS callbacks (break before main)
  3. Patch remaining custom checks (Frida or binary patch)
  4. Verify: run with breakpoints, confirm no premature exit

Step 4: Validate bypass completeness
  └─ Set BP on ExitProcess/exit/_exit — if hit unexpectedly,
     a check was missed → trace back from exit call
```

---

## 6. 决策树

```
Binary exits/crashes under debugger?
│
├─ Crashes immediately before main?
│  └─ TLS callback anti-debug
│     └─ Enable TLS callback breaking in debugger
│
├─ Crashes at startup?
│  ├─ Linux: check for ptrace(TRACEME)
│  │  └─ LD_PRELOAD hook or NOP patch
│  └─ Windows: check IsDebuggerPresent / PEB
│     └─ ScyllaHide or manual PEB patch
│
├─ Crashes after some execution?
│  ├─ Consistent crash point → API-based check
│  │  ├─ NtQueryInformationProcess → hook return values
│  │  ├─ /proc/self/status → filter TracerPid
│  │  └─ Hardware BP detection → hook GetThreadContext
│  │
│  ├─ Variable crash point → timing-based check
│  │  └─ Hook rdtsc / QueryPerformanceCounter
│  │
│  └─ Crash on breakpoint hit → exception-based check
│     ├─ INT 2D / INT 3 trick → handle in VEH
│     └─ SIGTRAP handler → GDB: handle SIGTRAP pass
│
├─ Debugger loses control silently?
│  └─ ThreadHideFromDebugger
│     └─ Hook NtSetInformationThread
│
├─ Child process detects and kills parent?
│  └─ Self-debugging (fork+ptrace)
│     └─ Patch fork() or handle both processes
│
└─ All basic bypasses applied but still detected?
   └─ Multi-layer / custom checks
      ├─ Use Frida for comprehensive API hooking
      ├─ Full emulation with Qiling
      └─ Trace all calls to exit/abort to find remaining checks
```

---

## 7. CTF 与真实世界模式

### 常见 CTF 反调试模式

| 模式 | 频率 | 快速绕过 |
|---|---|---|
| 单个 `ptrace(TRACEME)` | 非常常见 | `LD_PRELOAD` 一行 |
| `IsDebuggerPresent` + `NtGlobalFlag` | 常见 | ScyllaHide |
| 循环中的 rdtsc 计时 | 中等 | 补丁比较阈值 |
| signal(SIGTRAP) + raise | 中等 | GDB 信号转发 |
| fork + ptrace 看门狗 | 罕见但棘手 | 杀死子进程或补丁 fork |
| Nanomite INT3 替换 | 罕见（高级） | 重建跳转表 |

### 真实世界保护

| 保护器 | 主要反调试 | 推荐工具 |
|---|---|---|
| VMProtect | PEB + 计时 + 驱动级 | TitanHide + ScyllaHide |
| Themida | 多层 PEB + SEH + 计时 | ScyllaHide + 手动补丁 |
| Enigma Protector | IsDebuggerPresent + CRC 检查 | x64dbg + ScyllaHide |
| UPX（自定义） | 通常无（仅加壳） | 标准脱壳 |
| 自定义（恶意软件） | 差异很大 | Frida + Qiling 用于分析 |

---

## 8. 快速参考 — 绕过速查表

### Linux 一行命令

```bash
# LD_PRELOAD anti-ptrace
echo 'long ptrace(int r, ...) { return 0; }' > /tmp/ap.c
gcc -shared -o /tmp/ap.so /tmp/ap.c
LD_PRELOAD=/tmp/ap.so ./target

# GDB: catch and bypass ptrace
(gdb) catch syscall ptrace
(gdb) commands
> set $rax = 0
> continue
> end
```

### Frida 反调试绕过（跨平台）

```javascript
// Hook IsDebuggerPresent (Windows)
Interceptor.replace(
  Module.getExportByName('kernel32.dll', 'IsDebuggerPresent'),
  new NativeCallback(() => 0, 'int', [])
);

// Hook ptrace (Linux)
Interceptor.replace(
  Module.getExportByName(null, 'ptrace'),
  new NativeCallback(() => 0, 'long', ['int', 'int', 'pointer', 'pointer'])
);

// Timing spoof
Interceptor.attach(Module.getExportByName(null, 'clock_gettime'), {
  onLeave(retval) {
    // manipulate timespec to hide debugger delay
  }
});
```

### x64dbg ScyllaHide 快速设置

1. 插件 → ScyllaHide → 选项
2. 勾选：PEB BeingDebugged、NtGlobalFlag、HeapFlags
3. 勾选：NtQueryInformationProcess（所有 class）
4. 勾选：NtSetInformationThread（HideFromDebugger）
5. 勾选：GetTickCount、QueryPerformanceCounter
6. 应用 → 重启调试会话
