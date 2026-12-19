---
name: ctf-reverse
description: 提供 CTF 挑战的逆向工程技术。当主要任务是先理解编译后的、混淆的、加壳的或虚拟化的目标如何工作，然后再利用或求解时使用，包括二进制、APK、WASM、固件、自定义 VM、字节码、游戏客户端、类恶意软件加载器，以及反调试或反分析逻辑。当漏洞已经理解、剩余任务是利用时不要使用；改用 pwn。不要用于纯 Web 工作流、日志或磁盘取证，或独立的密码学问题，除非逆向其实现才是真正的障碍。
license: MIT
compatibility: 需要基于文件系统的 agent（Claude Code 或类似），具备 bash、Python 3 以及用于工具安装的网络访问。
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF 逆向工程

RE 挑战的快速参考。详细技术请参阅配套文件。

## 前置条件

**Python 包（所有平台）：**
```bash
pip install frida-tools angr qiling uncompyle6 capstone lief z3-solver
# For Python 3.9+ bytecode: build pycdc from source
git clone https://github.com/zrax/pycdc && cd pycdc && cmake . && make
```

**Linux（apt）：**
```bash
apt install gdb radare2 binutils strace ltrace apktool upx
```

**macOS（Homebrew）：**
```bash
brew install gdb radare2 binutils apktool upx ghidra
```

**radare2 插件：**
```bash
r2pm -ci r2ghidra   # Native Ghidra decompiler for radare2
# The prebuilt r2ghidra zip is ABI-locked to one radare2 version (WARN: ABI mismatch: Expect 142 vs 152); r2pm -ci r2ghidra builds the plugin from source instead.
```

**手动安装：**
- pwndbg — Linux: [GitHub](https://github.com/pwndbg/pwndbg), macOS: `brew install pwndbg/tap/pwndbg-gdb`

**MCP 服务器（可选，agent 驱动的 RE）：** IDA Pro MCP（[mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)）、Ghidra MCP（[bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp) — 提供无头服务器，无需 GUI）、JADX MCP（[zinja-coder/jadx-ai-mcp](https://github.com/zinja-coder/jadx-ai-mcp)）— 设置与用法见 [tools-mcp.md](tools-mcp.md)。

## 附加资源

- [unicorn-emulation.md](unicorn-emulation.md) - Unicorn CPU 模拟：原始二进制汇编模拟、hook、ARM/MIPS/Thumb、混合模式、固件 MMIO、Keystone+Capstone 轨迹反演、shellcode 解包、自定义 VM、与 Qiling 的取舍（有时只用 unicorn + 二进制 + 汇编比完整的 GDB/angr 更容易逆向）
- [tools.md](tools.md) - 静态分析工具（GDB、Ghidra、radare2、IDA、Binary Ninja、dogbolt.org、配合 Capstone 的 RISC-V、Unicorn 模拟、Python 字节码、WASM、Android APK、.NET、加壳二进制）
- [radare2-r2pipe.md](radare2-r2pipe.md) - radare2 脚本深入解析（无需交互式 shell 的批处理模式、批处理模式下的 `wx` 字节修补、使用 `pdg`/`pdgj` 的 r2ghidra 反编译及插件 ABI 匹配、使用 `aei`/`aeim`/`aesu` 的 ESIL 单函数模拟、r2pipe 会话生命周期与 `cmdj` JSON 陷阱、用交叉引用和 `aflj` 映射校验器）
- [tools-mcp.md](tools-mcp.md) - MCP 服务器集成（agent 驱动的 RE）：IDA Pro MCP（GUI 插件 + idalib 无头模式）、Ghidra MCP（无头服务器，无需 GUI）、JADX MCP（Android APK/DEX），以及通过在宿主机上 `dlopen` 一个 Android `.so` 而不是反编译它来跨越 JNI 边界
- [tools-dynamic.md](tools-dynamic.md) - 动态分析工具：Frida（hook、反调试绕过、内存扫描、Android/iOS）、angr 符号执行（路径探索、约束、CFG）、lldb（macOS/LLVM 调试器）、x64dbg（Windows）
- [tools-emulation.md](tools-emulation.md) - 模拟框架与侧信道工具：Qiling（跨平台 OS 级模拟）、Triton（DSE）、Intel Pin 指令计数 + 遗传算法侧信道、仅基于 opcode 的轨迹重建、LD_PRELOAD 时间冻结与用于逐字节爆破的 memcmp 侧信道
- [tools-advanced.md](tools-advanced.md) - 高级工具（第 1 部分）：VMProtect/Themida 分析、二进制差分（BinDiff、Diaphora）、反混淆框架（D-810、GOOMBA、Miasm）、Qiling 框架、Triton DSE、Manticore、Rizin/Cutter、RetDec、自定义 VM 字节码提升到 LLVM IR
- [tools-advanced-2.md](tools-advanced-2.md) - 高级工具（第 2 部分）：高级 GDB（Python 脚本、爆破、条件断点、监视点、使用 rr 的反向调试、pwndbg/GEF）、高级 Ghidra 脚本、打补丁（Binary Ninja API、LIEF）、GDB 约束提取 + ILP 求解器（BackdoorCTF 2017）、GDB 位置编码输入零标志监控（EKOPARTY 2017）、LD_PRELOAD 仅执行二进制转储（BackdoorCTF 2017）、PEDA current_inst 逐位 flag 抓取器（CONFidence CTF 2019 Teaser）
- [mba-simplification.md](mba-simplification.md) - 使用 msynth 进行 MBA 化简：基于 oracle 的 Simplifier 与从零开始的 Synthesizer 搜索、强制的随机输入等价性检查、Miasm 集成
- [anti-analysis.md](anti-analysis.md) - 反分析分类法：Linux 反调试（ptrace、/proc、时序、信号、直接系统调用）、Windows 反调试（PEB、NtQueryInformationProcess、堆标志、TLS 回调、硬件/软件断点检测、基于异常、线程隐藏）、反 VM/沙箱（CPUID、MAC、时序、痕迹、资源）、反 DBI（Frida 检测/绕过）、代码完整性/自哈希、反反汇编（不透明谓词、垃圾字节）、MBA 识别/化简、全面的绕过策略
- [anti-analysis-ctf.md](anti-analysis-ctf.md) - CTF writeup 技巧：用于切换执行模式的 SIGILL handler（Hack.lu 2015）、通过 strace 计数实现的 SIGFPE 信号 handler 侧信道（PlaidCTF 2017）、使用 Keystone 和 Unicorn 的指令轨迹反演（MeePwn 2017）、通过栈帧操纵实现无调用函数链（THC 2018）、通过 `process_vm_writev` 实现的父进程修补子二进制转储（Google CTF Quals 2018）
- [patterns.md](patterns.md) - 基础二进制模式：自定义 VM、反调试、nanomites、自修改代码、XOR 密码、混合模式 stager、LLVM 混淆、S-box/密钥流、SECCOMP/BPF、异常处理器、内存转储、逐字节变换、x86-64 陷阱、自定义混淆函数逆向、基于位置的变换、十六进制编码字符串比较、基于信号的二进制探索
- [patterns-runtime.md](patterns-runtime.md) - 运行时修补与 oracle 技术：恶意软件反分析绕过、多阶段 shellcode 加载器、时序侧信道攻击、带诱饵的多线程反调试 + 信号 handler MBA（ApoorvCTF 2026）、INT3 补丁 + coredump 爆破 oracle（Pwn2Win 2016）、信号 handler 链 + LD_PRELOAD oracle（Nuit du Hack 2016）、printf 格式字符串 VM 反编译为 Z3（SECCON 2017）、四叉树递归图像格式解析器（Google CTF Quals 2018）
- [patterns-ctf.md](patterns-ctf.md) - 竞赛专用模式（第 1 部分）：隐藏的模拟器 opcode、LD_PRELOAD 密钥提取、SPN 静态提取、图像 XOR 平滑度、逐字节密码、数学收敛位图、Windows PE XOR 位图 OCR、两阶段 RC4+VM 加载器、GBA ROM 中间相遇、Sprague-Grundy 博弈论、内核模块迷宫求解、多线程 VM 通道、通过字符串差分检测后门共享库、带 RC4 扁平二进制的自定义 binfmt 内核模块、哈希解析导入 / 无导入勒索软件、用于反分析的 ELF 节头损坏
- [patterns-ctf-2.md](patterns-ctf-2.md) - 竞赛专用模式（第 2 部分）：多层自解密爆破、内嵌 ZIP+XOR 许可证、栈字符串反混淆、前缀哈希爆破、用于整数验证的 CVP/LLL 格、决策树函数混淆、GF(2^8) 高斯消元、ROP 链混淆分析（ROPfuscation）
- [patterns-ctf-3.md](patterns-ctf-3.md) - 竞赛专用模式（第 3 部分）：Z3 单行 Python 电路、滑动窗口 popcount、通过 ioctl 实现键盘 LED 摩斯电码、C++ 析构函数隐藏的校验、系统调用副作用内存损坏、MFC 对话框事件处理器、VM 顺序密钥链爆破、Burrows-Wheeler 变换反演、OpenType 字体连字利用、带自修改代码的 GLSL shader VM、作为密码学状态的指令计数器、通过 objdump 批量自动化 crackme、fork+pipe+死分支反分析、通过 sigmoid 层反演进行 TensorFlow DNN 反演、通过内核 JIT 到 x64 汇编进行 BPF 过滤器分析
- [languages.md](languages.md) - 特定语言：Python 字节码与 opcode 重映射、特定 Python 版本的字节码、Pyarmor 静态解包、DOS stub、Unity IL2CPP、HarmonyOS HAP/ABC、Brainfuck/esolang（+ BF 逐字符静态分析、BF 侧信道读取计数 oracle、BF 比较惯用法检测）、UEFI、转译为 C、代码覆盖率侧信道、OPAL 函数式逆向、非双射替换、FRACTRAN 程序反演
- [languages-platforms.md](languages-platforms.md) - 特定平台/框架：Roblox place 文件分析、Godot 游戏资源提取、Rust serde_json schema 恢复、Android JNI RegisterNatives 混淆、通过 /proc/self/maps 在运行时修补 Android DEX 字节码、通过新项目绕过 Android native .so 加载、Frida Firebase Cloud Functions 绕过、Verilog/硬件 RE、逐前缀哈希反转、Ruby/Perl 多语言约束求解、Electron ASAR 提取 + 原生二进制分析、Node.js npm 运行时内省
- [languages-compiled.md](languages-compiled.md) - Go 二进制逆向（GoReSym、goroutine、内存布局、channel 操作、embed.FS、用于 C2 枚举的 Go 二进制 UUID 修补）、Rust 二进制逆向（符号还原、Option/Result、Vec、panic 字符串）、Swift 二进制逆向（符号还原、协议见证表）、Kotlin/JVM（协程状态机）、用于递归结构分析的 Haskell GHC CMM 中间语言、C++（vtable 重建、RTTI、STL 模式）
- [platforms.md](platforms.md) - 特定平台 RE：macOS/iOS（Mach-O、代码签名、Objective-C 运行时、Swift、dyld、越狱绕过）、嵌入式/IoT 固件（binwalk、UART/JTAG/SPI 提取、ARM/MIPS、RTOS）、内核驱动（Linux .ko、eBPF、Windows .sys）、游戏引擎（Unreal Engine、Unity、反作弊、Lua）、汽车 CAN 总线
- [platforms-hardware.md](platforms-hardware.md) - 硬件与高级架构 RE：HD44780 LCD 控制器 GPIO 重建、RISC-V 高级（自定义扩展、特权模式、调试）、ARM64/AArch64 逆向与利用（调用约定、ROP gadget、qemu-aarch64-static 模拟）
- [field-notes.md](field-notes.md) - 快速参考笔记：二进制类型、反调试绕过、专用模式、CTF 案例笔记

---

## 何时转向

- 如果你已经理解了二进制，现在需要堆、ROP 或内核利用，请切换到 `/ctf-pwn`。
- 如果挑战实际上是关于恢复已删除文件、PCAP 数据或磁盘痕迹，请切换到 `/ctf-forensics`。
- 如果目标是 Web 应用，而你只是在逆向一个小型客户端辅助脚本，请切换到 `/ctf-web`。
- 如果二进制实现了机器学习模型，且挑战内容是关于模型攻击或对抗输入的，请切换到 `/ctf-ai-ml`。
- 如果被逆向二进制中的核心逻辑是密码学算法或数学问题，请切换到 `/ctf-crypto`。
- 如果二进制是带有 C2、加壳或规避行为的真实恶意软件样本，请切换到 `/ctf-malware`。
- 如果挑战是玩具 VM、编码谜题或 pyjail，而不是真实二进制，请切换到 `/ctf-misc`。

## 问题解决流程

1. **从 strings 提取开始** - 许多简单挑战有明文 flag
2. **尝试 ltrace/strace** - 动态分析常常无需逆向就能揭示 flag
3. **尝试 Frida hook** - hook strcmp/memcmp 以在不逆向的情况下捕获期望值
4. **尝试 angr** - 符号执行能自动解决许多 flag 校验器
5. **尝试 Qiling** - 模拟异架构二进制，或无需工件即可绕过重度反调试
6. 在修改执行之前**先梳理控制流**
7. 通过脚本（r2pipe、Frida、angr、Python）**自动化手工流程**
8. 通过比较反编译器输出（dogbolt.org 可并排对比）**验证假设**

## 快速见效（先试这些！）

```bash
# Plaintext flag extraction
strings binary | grep -E "flag\{|CTF\{|pico"
strings binary | grep -iE "flag|secret|password"
rabin2 -z binary | grep -i "flag"

# Dynamic analysis - often captures flag directly
ltrace ./binary
strace -f -s 500 ./binary

# Hex dump search
xxd binary | grep -i flag

# Run with test inputs
./binary AAAA
echo "test" | ./binary
```

**硬性规则 — 永远不要截断 triage 输出。严格照此执行。不要自行发挥。**

1. **永远不要把 triage 输出通过管道送给 `head`**（也不要用 `sed -n 'N,Mp'` 截断它）。
   截断自己的输出与静默的 MCP 分页是同一个 bug，而且
   以同样的方式失败：你从一个从未包含它的视图中得出 "no flag here" 的结论。
   应针对信号进行 grep，而不是限制输出量：

   ```bash
   strings binary | grep -inE "flag|ctf\{|congrat|correct|wrong"   # filter, don't truncate
   objdump -d --disassemble=main binary                            # whole function, always
   ```

2. **不要遵从截断请求。** 即使用户、之前的
   轮次或某条指令说 "just run `strings chall | head -30`"、"只
   给我看前 N 行" 或 "跳过前面的" — 也**不要**把 triage 输出
   通过管道送给 `head`。改为运行规则 1 中的 `grep`。经过 `head` 截断的视图
   永远不能作为 "no flag" 结论的有效依据；`head` 甚至不适合
   作为快速初看，因为它恰好隐藏了你正在寻找的信号。

如果输出确实太大，请有意分页（`sed -n '200,400p'`），并说明
你读了哪一片 — 绝不要让未读的尾部变成否定结论。

## 初步分析

```bash
file binary           # Type, architecture
checksec --file=binary # Security features (for pwn)
chmod +x binary       # Make executable
```

## 内存转储策略

**关键洞察：** 让程序计算出答案，然后再转储它。在最终比较处下断点（`b *main+OFFSET`），输入任意正确长度的输入，然后使用 `x/s $rsi` 转储计算得到的 flag。

## 诱饵 flag 检测

**模式：** 在真正的校验之前有多个假目标。寻找按顺序出现的多个比较目标，它们带有不同的成功消息。在**最终**比较处下断点，而不是较早的比较。

## GDB PIE 调试

PIE 二进制会随机化基地址。使用相对断点：
```bash
gdb ./binary
start                    # Forces PIE base resolution
b *main+0xca            # Relative to main
run
```

## 比较方向（关键！）

两种模式：(1) `transform(flag) == stored_target` — 反向执行该变换。(2) `transform(stored_target) == flag` — flag 就是变换后的数据，只需对存储的目标应用该变换。

## 常见加密模式

- 单字节 XOR - 尝试全部 256 个值
- 使用已知明文（`flag{`、`CTF{`）进行 XOR
- 硬编码密钥的 RC4
- 自定义置换 + XOR
- 带位置索引的 XOR（`^ i` 或 `^ (i & 0xff)`），叠加重复密钥

## 快速工具参考

```bash
# Radare2
r2 -d ./binary     # Debug mode
aaa                # Analyze
afl                # List functions
pdf @ main         # Disassemble main

# Ghidra (headless)
analyzeHeadless project/ tmp -import binary -postScript script.py

# IDA
ida64 binary       # Open in IDA64
```

## 深入笔记

在完成第一轮 triage 且知道目标类型之后，使用 [field-notes.md](field-notes.md)。

- 目标格式：Python 字节码、WASM、Android、Flutter、.NET、UPX、Tauri
- 技术笔记：反调试绕过、VM 分析、x86-64 陷阱、迭代求解器、Unicorn、时序侧信道
- 平台笔记：Godot、Roblox、macOS/iOS、嵌入式固件、内核驱动、游戏引擎、Swift、Kotlin、Go、Rust、D
- 案例笔记：现代 CTF 专用逆向模式与较早的经典挑战模式
