# 反调试技术 × 操作系统 × 检测 × 绕过 — 综合矩阵

> **AI 加载指令**：当你需要反调试技术、其操作系统适用性、检测方法、绕过工具、可靠性评级与误报说明的完整交叉参考时加载本文件。假定主 [SKILL.md](./SKILL.md) 已加载以理解概念。

---

## 1. LINUX 反调试矩阵

| # | 技术 | 检测方法 | 可靠性 | 绕过方法 | 绕过工具 | 误报 |
|---|---|---|---|---|---|---|
| L1 | `ptrace(PTRACE_TRACEME)` | 自附加；若已被追踪则失败 | 高 | `LD_PRELOAD` shim、NOP 补丁、GDB `catch syscall` | GDB, gcc | 无 — 确定性 |
| L2 | `/proc/self/status` TracerPid | 读取 TracerPid 字段；非零 = 被追踪 | 高 | Hook `fopen`/`fread`、FUSE 挂载、补丁字符串 | Frida, LD_PRELOAD | 容器环境可能出现痕迹 |
| L3 | `/proc/self/maps` 扫描 | 搜索调试器/插桩库 | 中 | 通过 hook 过滤 maps 输出、重命名 agent 库 | Frida（重命名 gadget.so） | 安全工具可能触发 |
| L4 | `rdtsc` 计时 | 测量两点之间的周期计数差 | 中 | 在断点处修正寄存器、hook 计时源 | GDB 脚本, Frida | 高 CPU 负载可能导致误报 |
| L5 | `clock_gettime` 计时 | 类似 rdtsc，但经由系统调用 | 中 | Hook `clock_gettime`，返回受控值 | Frida, LD_PRELOAD | 系统负载波动 |
| L6 | `SIGTRAP` 处理器 | 安装处理器，触发 SIGTRAP；调试器会吞掉它 | 高 | GDB: `handle SIGTRAP nostop pass` | GDB | 无 |
| L7 | `SIGSTOP`/`SIGCONT` 自发发送 | 向自身发送 SIGSTOP，测量调试器是否介入 | 低 | 正确转发信号 | GDB 信号处理 | 罕见 |
| L8 | Fork + ptrace 看门狗 | 子进程附加到父进程；若存在调试器则失败 | 高 | 杀死子进程、补丁 fork、双附加 | GDB (follow-fork-mode) | 无 |
| L9 | `LD_PRELOAD` 环境变量检查 | `getenv("LD_PRELOAD")` | 低 | 取消环境变量、hook `getenv` | Shell, Frida | 合法的 LD_PRELOAD 使用 |
| L10 | 父 PID 检查 | `getppid()` — 期望是 init/shell，不是调试器 | 低 | 正常从 shell 运行、hook `getppid` | Frida | 终端复用器 |
| L11 | `/proc/self/exe` readlink | 检查二进制路径是否符合预期 | 低 | 符号链接或 hook `readlink` | Shell | 自定义安装路径 |
| L12 | 断点扫描（0xCC） | 扫描 `.text` 中的 `INT3` 字节 | 中 | 仅使用硬件断点 | x86 HW BP (DR0-DR3) | 数据中合法的 0xCC |
| L13 | `prctl(PR_SET_DUMPABLE, 0)` | 阻止启动后的 ptrace 附加 | 中 | Hook `prctl`，保持可 dump | LD_PRELOAD, Frida | 无 |
| L14 | `personality(ADDR_NO_RANDOMIZE)` | 检测 ASLR 是否被禁用（常见调试器设置） | 低 | 调试时保持 ASLR 启用 | GDB（不要禁用 ASLR） | 手动禁用 ASLR |

---

## 2. WINDOWS 反调试矩阵

| # | 技术 | 检测方法 | 可靠性 | 绕过方法 | 绕过工具 | 误报 |
|---|---|---|---|---|---|---|
| W1 | `IsDebuggerPresent` | 读取 `PEB.BeingDebugged` | 高 | 补丁 PEB 字节、hook API | ScyllaHide, x64dbg | 无 |
| W2 | `CheckRemoteDebuggerPresent` | 调用 `NtQueryInformationProcess(DebugPort)` | 高 | Hook 底层的 NtQIP | ScyllaHide | 无 |
| W3 | PEB.BeingDebugged | 直接读取 PEB（无 API 调用） | 高 | 将 PEB+0x02 处字节清零 | ScyllaHide, 手动补丁 | 无 |
| W4 | PEB.NtGlobalFlag (0x70) | 检查 `FLG_HEAP_ENABLE_*` 标志 | 高 | 将 PEB+0xBC 清零 | ScyllaHide | 无 |
| W5 | 堆标志 | `ProcessHeap.Flags` / `ForceFlags` | 高 | 补丁堆头 | ScyllaHide | 无 |
| W6 | `NtQueryInformationProcess` DebugPort | InfoClass 0x07 → 被调试时非零 | 高 | Hook NtQIP，返回 0 | ScyllaHide, Frida | 无 |
| W7 | `NtQueryInformationProcess` DebugObjectHandle | InfoClass 0x1E → 被调试时返回有效句柄 | 高 | Hook NtQIP，返回错误 | ScyllaHide | 无 |
| W8 | `NtQueryInformationProcess` DebugFlags | InfoClass 0x1F → 被调试时为 0（反的！） | 高 | Hook NtQIP，返回 1 | ScyllaHide | 无 |
| W9 | `OutputDebugString` 计时 | 测量 ODS 调用耗时（有调试器时更快） | 中 | Hook ODS 或修正耗时 | Frida | 系统负载 |
| W10 | INT 2D | 内核调试中断；字节跳过行为不同 | 高 | 在 VEH 中处理、NOP 补丁 | ScyllaHide, 手动 | 无 |
| W11 | INT 3 (0xCC) | 断点指令行为 | 中 | 单步越过、VEH | 调试器内置 | 无 |
| W12 | UD2 (#UD 异常) | 无效操作码异常处理不同 | 中 | 在 VEH 中处理 | 手动 | 无 |
| W13 | TLS 回调 | 代码在入口点之前运行 | 高 | 在 TLS 回调处下断 | x64dbg 选项, WinDbg | 无 |
| W14 | `NtSetInformationThread` HideFromDebugger | 线程对调试器不可见 | 高 | Hook NtSIT，将调用 NOP 掉 | ScyllaHide | 无 |
| W15 | DR 寄存器检查 | `GetThreadContext` 读取 DR0-DR3 | 高 | Hook GTC，清零 DRx | ScyllaHide | 无 |
| W16 | `NtQuerySystemInformation` SystemKernelDebuggerInformation | 检测内核调试器 | 高（内核） | TitanHide（内核驱动） | TitanHide | 无 |
| W17 | VEH 链检查 | 遍历 VEH 列表寻找调试器安装的处理器 | 低 | 不要从调试器安装 VEH | 手动 | 安全软件的 VEH |
| W18 | `CloseHandle(invalid)` | 有调试器：抛出异常；无调试器：返回错误 | 中 | 在 VEH 中处理异常 | ScyllaHide | 无 |
| W19 | `NtClose(invalid)` | 在 NT 层与 CloseHandle 技巧相同 | 中 | Hook NtClose | ScyllaHide | 无 |
| W20 | 基于 SEH 的检测 | 安装 SEH、触发异常、检查处理器是否被调用 | 中 | 确保正确的 SEH 分派 | 调试器设置 | 无 |
| W21 | `QueryPerformanceCounter` 计时 | 测量两点之间的 tick 数 | 中 | Hook QPC，伪造差值 | ScyllaHide, Frida | 系统负载 |
| W22 | `GetTickCount` / `GetTickCount64` 计时 | 毫秒级计时检查 | 中 | Hook 并伪造 | ScyllaHide | 系统负载 |
| W23 | `RDTSC` 指令 | 直接读取 CPU 时间戳计数器 | 中 | 补丁比较逻辑，或通过 #UD 上的 VEH 做 hook | Frida（替换代码块） | CPU 频率变化 |
| W24 | 父进程检查 | `NtQueryInformationProcess` → 检查父进程是否为 explorer.exe | 低 | 伪造父 PID 或 hook | Frida | 非标准启动器 |
| W25 | 窗口类枚举 | `FindWindow("OLLYDBG")`, `FindWindow("x64dbg")` | 低 | 重命名调试器窗口类 | 调试器插件 | 无 |
| W26 | 进程枚举 | 枚举进程查找已知调试器名称 | 低 | 重命名调试器可执行文件 | Shell | 无 |
| W27 | CRC / 完整性检查 | 哈希 `.text` 段，与存储值比较 | 中 | 补丁存储的哈希或 hook CRC 函数 | 手动, Frida | 合法的代码更新 |
| W28 | `BlockInput(TRUE)` | 在敏感操作期间锁定键盘/鼠标 | 低 | Hook `BlockInput` | ScyllaHide | 无 |

---

## 3. 工具兼容性矩阵

| 技术 | GDB | x64dbg + ScyllaHide | WinDbg | IDA Remote | Frida | Qiling |
|---|---|---|---|---|---|---|
| ptrace 自附加 | `catch syscall` | N/A | N/A | N/A | Hook | 模拟 |
| /proc/self/status | 手动 hook | N/A | N/A | N/A | Hook fopen | 模拟 |
| PEB.BeingDebugged | N/A | 自动补丁 | 手动 | 插件 | Hook | 模拟 |
| NtGlobalFlag | N/A | 自动补丁 | 手动 | 插件 | Hook | 模拟 |
| NtQueryInformationProcess | N/A | 自动 hook | 手动 | 插件 | Hook | 模拟 |
| IsDebuggerPresent | N/A | 自动 hook | `eb kernel32!IsDebuggerPresent` | 插件 | Hook | 模拟 |
| rdtsc 计时 | 寄存器修正 | 伪造 QPC | 手动 | N/A | 替换代码块 | 模拟 |
| INT 2D / INT 3 | 处理信号 | VEH/自动 | 处理异常 | N/A | 替换指令 | 模拟 |
| TLS 回调 | `starti` | 在 TLS 处下断 | `sxe ld` | 在入口处下断 | 提前注入 | 模拟 |
| ThreadHideFromDebugger | N/A | 自动 NOP | 手动 | 插件 | Hook NtSIT | 模拟 |
| DR 寄存器检查 | N/A | 自动清零 DRx | 手动 | N/A | Hook GTC | 模拟 |
| fork+ptrace 看门狗 | follow-fork-mode | N/A | N/A | N/A | Hook fork | 两者都模拟 |
| SIGTRAP 处理器 | `handle pass` | N/A | N/A | N/A | Hook 信号 | 模拟 |
| 断点扫描（0xCC） | 使用硬件断点 | 使用硬件断点 | 使用硬件断点 | N/A | 无需断点 | 模拟 |

---

## 4. 绕过优先级清单

按此顺序应用绕过，以最小投入获得最大覆盖：

```
Phase 1 — Automated tools (covers ~80%)
├─ Windows: Load ScyllaHide with all options checked
├─ Linux: Set LD_PRELOAD with ptrace + timing shims
└─ Verify: program runs past initial checks

Phase 2 — TLS / early execution (covers +10%)
├─ Break on TLS callbacks or _init functions
└─ Patch any pre-main checks found

Phase 3 — Custom checks (covers +8%)
├─ Trace exit/abort calls → backtrack to find check
├─ Frida hook remaining detection functions
└─ Patch binary for persistent bypass

Phase 4 — Multi-process / kernel (covers +2%)
├─ Handle fork+ptrace with dual-process debugging
├─ TitanHide for kernel-level debugger detection
└─ Qiling full emulation for heavily protected targets
```

---

## 5. 检测可靠性评级指南

| 评级 | 含义 | 示例 |
|---|---|---|
| **高** | 确定性检测，无误报 | PEB.BeingDebugged、ptrace 自附加 |
| **中** | 可靠但对环境敏感 | 计时检查（受 CPU 负载影响）、断点扫描 |
| **低** | 容易被伪造或误报多 | 进程名枚举、窗口类搜索、环境变量检查 |
