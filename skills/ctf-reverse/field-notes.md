# 逆向工程现场笔记

为 [`SKILL.md`](SKILL.md) 提供支持的详细速记。请在初步排查（triage）之后再阅读本文件，而不是之前。

## 目录

- [二进制类型](#binary-types)
  - [Python .pyc](#python-pyc)
  - [WASM](#wasm)
  - [Android APK](#android-apk)
  - [Flutter APK（Dart AOT）](#flutter-apk-dart-aot)
  - [.NET](#net)
  - [加壳（UPX）](#packed-upx)
  - [Tauri 打包的桌面应用](#tauri-packed-desktop-apps)
- [反调试绕过](#anti-debugging-bypass)
- [专门模式](#specialized-patterns)
  - [S-Box / 密钥流模式](#s-box--keystream-patterns)
  - [自定义 VM 分析](#custom-vm-analysis)
  - [Python 字节码逆向](#python-bytecode-reversing)
  - [基于信号的二进制探索](#signal-based-binary-exploration)
  - [通过修补绕过恶意软件反分析](#malware-anti-analysis-bypass-via-patching)
  - [期望值表](#expected-values-tables)
  - [x86-64 陷阱](#x86-64-gotchas)
  - [迭代求解器模式](#iterative-solver-pattern)
  - [Unicorn 模拟（复杂状态）](#unicorn-emulation-complex-state)
  - [多阶段 Shellcode 加载器](#multi-stage-shellcode-loaders)
  - [时序侧信道攻击](#timing-side-channel-attack)
  - [Godot 游戏资源提取](#godot-game-asset-extraction)
  - [Roblox Place 文件分析](#roblox-place-file-analysis)
  - [未 strip 二进制的信息泄露](#unstripped-binary-information-leaks)
  - [自定义 mangle 函数逆向](#custom-mangle-function-reversing)
  - [Rust serde_json schema 恢复](#rust-serde_json-schema-recovery)
  - [基于位置的变换逆向](#position-based-transformation-reversing)
  - [十六进制编码字符串比较](#hex-encoded-string-comparison)
- [CTF 案例笔记](#ctf-case-notes)
  - [内嵌 ZIP + XOR 许可证解密](#embedded-zip--xor-license-decryption)
  - [栈字符串去混淆（.rodata XOR Blob）](#stack-string-deobfuscation-rodata-xor-blob)
  - [前缀哈希爆破](#prefix-hash-brute-force)
  - [数学收敛位图](#mathematical-convergence-bitmap)
  - [RISC-V 二进制分析](#risc-v-binary-analysis)
  - [Sprague-Grundy 博弈论二进制](#sprague-grundy-game-theory-binary)
  - [内核模块迷宫求解](#kernel-module-maze-solving)
  - [带通道的多线程 VM](#multi-threaded-vm-with-channels)
  - [用于带约束整数验证的 CVP/LLL 格](#cvplll-lattice-for-constrained-integer-validation)
  - [决策树函数混淆](#decision-tree-function-obfuscation)
  - [Android JNI RegisterNatives 混淆](#android-jni-registernatives-obfuscation)
  - [多层自解密二进制](#multi-layer-self-decrypting-binary)
  - [带自修改代码的 GLSL 着色器 VM](#glsl-shader-vm-with-self-modifying-code)
  - [用于恢复 flag 的 GF(2^8) 高斯消元](#gf28-gaussian-elimination-for-flag-recovery)
  - [用 Z3 求解单行 Python 布尔电路](#z3-for-single-line-python-boolean-circuit)
  - [滑动窗口 popcount 差分传播](#sliding-window-popcount-differential-propagation)
  - [Ruby/Perl 多语言文件约束求解](#rubyperl-polyglot-constraint-satisfaction)
  - [Verilog/硬件逆向](#veriloghardware-re)
  - [使用 RC4 平展二进制的自定义 binfmt 内核模块](#custom-binfmt-kernel-module-with-rc4-flat-binaries)
  - [哈希解析导入 / 无导入勒索软件](#hash-resolved-imports--no-import-ransomware)
  - [用于反分析的 ELF 节头破坏](#elf-section-header-corruption-for-anti-analysis)
  - [Brainfuck 逐字符静态分析](#brainfuck-character-by-character-static-analysis)
  - [通过读取次数预言机的 Brainfuck 侧信道](#brainfuck-side-channel-via-read-count-oracle)
  - [Brainfuck 比较惯用法检测](#brainfuck-comparison-idiom-detection)
  - [后门共享库检测](#backdoored-shared-library-detection)
  - [Go 二进制逆向](#go-binary-reversing)
  - [用于 C2 枚举的 Go 二进制 UUID 修补](#go-binary-uuid-patching-for-c2-enumeration)
  - [D 语言二进制逆向](#d-language-binary-reversing)
  - [Rust 二进制逆向](#rust-binary-reversing)
  - [Frida 动态插桩](#frida-dynamic-instrumentation)
  - [Frida 绕过 Firebase Cloud Functions](#frida-firebase-cloud-functions-bypass)
  - [angr 符号执行](#angr-symbolic-execution)
  - [Qiling 模拟](#qiling-emulation)
  - [VMProtect / Themida 分析](#vmprotect--themida-analysis)
  - [二进制差分](#binary-diffing)
  - [进阶 GDB（pwndbg, rr）](#advanced-gdb-pwndbg-rr)
  - [macOS / iOS 逆向](#macos--ios-reversing)
  - [嵌入式 / IoT 固件逆向](#embedded--iot-firmware-re)
  - [内核驱动逆向](#kernel-driver-reversing)
  - [游戏引擎逆向](#game-engine-reversing)
  - [Swift / Kotlin 二进制逆向](#swift--kotlin-binary-reversing)
  - [INT3 修补 + coredump 爆破预言机](#int3-patch--coredump-brute-force-oracle)
  - [信号处理程序链 + LD_PRELOAD 预言机](#signal-handler-chain--ld_preload-oracle)
  - [字体连字利用](#font-ligature-exploitation)
  - [作为密码学状态的指令计数器](#instruction-counter-as-cryptographic-state)
  - [Burrows-Wheeler 变换求逆](#burrows-wheeler-transform-inversion)
  - [FRACTRAN 程序求逆](#fractran-program-inversion)
  - [仅操作码跟踪重建](#opcode-only-trace-reconstruction)
  - [线程竞争有符号整数溢出](#thread-race-signed-integer-overflow)
  - [ESP32/Xtensa 固件逆向](#esp32xtensa-firmware-reversing)
  - [自定义 VM 字节码提升到 LLVM IR](#custom-vm-bytecode-lifting-to-llvm-ir)
  - [SIGFPE 信号处理程序侧信道](#sigfpe-signal-handler-side-channel)
  - [通过 objdump 批量自动化 crackme](#batch-crackme-automation-via-objdump)
  - [Android DEX 运行时字节码修补](#android-dex-runtime-bytecode-patching)
  - [Fork + Pipe + 死分支反分析](#fork--pipe--dead-branch-anti-analysis)

## 二进制类型

### Python .pyc
使用 `marshal.load()` + `dis.dis()` 进行反汇编。文件头：2.x 为 8 字节，3.0-3.6 为 12 字节，3.7+ 为 16 字节。参见 [languages.md](languages.md#python-bytecode-reversing-disdis-output)。

### WASM
```bash
wasm2c checker.wasm -o checker.c
gcc -O3 checker.c wasm-rt-impl.c -o checker

# WASM patching (game challenges):
wasm2wat main.wasm -o main.wat    # Binary → text
# Edit WAT: flip comparisons, change constants
wat2wasm main.wat -o patched.wasm # Text → binary
```

**WASM 游戏修补（Tac Tic Toe，Pragyan 2026）：** 如果证明生成与走子质量无关，可以修补 minimax（翻转 `i64.lt_s` → `i64.gt_s`，改变 bestScore 符号）让 AI 走得很差，而证明仍然有效。完整游戏修补模式（games-and-vms）请调用 `/ctf-misc`。

### Android APK
使用 `apktool d app.apk -o decoded/` 提取资源；使用 `jadx app.apk` 进行 Java 反编译。检查 `decoded/res/values/strings.xml` 中是否有 flag。参见 [tools.md](tools.md#android-apk)。

### Flutter APK（Dart AOT）
如果存在 `lib/arm64-v8a/libapp.so` + `libflutter.so`，使用 [Blutter](https://github.com/worawit/blutter)：`python3 blutter.py path/to/app/lib/arm64-v8a out_dir`。它会输出重构的 Dart 符号和 Frida 脚本。参见 [tools.md](tools.md#flutter-apk-blutter)。

### .NET
- dnSpy - 调试 + 反编译
- ILSpy - 反编译器

### 加壳（UPX）
```bash
upx -d packed -o unpacked
```
如果脱壳失败，先检查 UPX 元数据：确认 UPX 节名、头部字段和版本标记完整。如果元数据看起来被篡改或不确定，翻阅 GitHub 上的 UPX 源码来定位可能的修改点。

### Tauri 打包的桌面应用
Tauri 会在可执行文件中内嵌 Brotli 压缩的前端资源。通过查找 `index.html` 的交叉引用来定位资源索引表，转储 blob 并进行 Brotli 解压。参考：`tauri-codegen/src/embedded_assets.rs`。

## 反调试绕过

常见检查：
- `IsDebuggerPresent()` / PEB.BeingDebugged / NtQueryInformationProcess（Windows）
- `ptrace(PTRACE_TRACEME)` / `/proc/self/status` TracerPid（Linux）
- TLS 回调（在 main 之前运行——检查 PE TLS Directory）
- 时序检查（`rdtsc`、`clock_gettime`、`GetTickCount`）
- 硬件断点检测（通过 GetThreadContext 读取 DR0-DR3）
- INT3 扫描 / 代码自哈希（对 .text 节做 CRC）
- 基于信号：SIGTRAP 处理程序、SIGALRM 超时、用 SIGSEGV 执行真实逻辑
- Frida/DBI 检测：`/proc/self/maps` 扫描、端口 27042、inline hook 检查

绕过：在检查处设置断点，修改寄存器以跳过条件分支。pwntools 修补：`elf.asm(elf.symbols.ptrace, 'ret')` 将函数替换为立即返回。参见 [patterns.md](patterns.md#pwntools-binary-patching-crypto-cat)。

关于全面的反分析技术与绕过方法（30+ 种方法及代码），参见 [anti-analysis.md](anti-analysis.md)。

## 专门模式

### S-Box / 密钥流模式
**Xorshift32：** 移位 13、17、5  
**Xorshift64：** 移位 12、25、27  
**魔数常量：** `0x2545f4914f6cdd1d`、`0x9e3779b97f4a7c15`

### 自定义 VM 分析
1. 识别结构：寄存器、内存、IP
2. 逆向 `executeIns` 以获知各操作码含义
3. 编写将操作码映射为助记符的反汇编器
4. 通常直接爆破比完整逆向更简单
5. 查找通过命令行参数加载的字节码文件

VM 工作流、操作码表和状态机 BFS 参见 [patterns.md](patterns.md#custom-vm-reversing)。

**顺序密钥链爆破：** 当 VM 以小块验证输入（例如 3 字节 = 2^24 个候选），且每个块的输出密钥会输入下一个块时，使用 OpenMP 并行化逐块顺序爆破。用 `gcc -O3 -march=native -fopenmp` 编译求解器。参见 [patterns-ctf-3.md](patterns-ctf-3.md#vm-sequential-key-chain-brute-force-midnight-flag-2026)。

### Python 字节码逆向
带交错奇偶表的 XOR flag 检查器很常见。字节码分析技巧与逆向模式参见 [languages.md](languages.md#python-bytecode-reversing-disdis-output)。

### 基于信号的二进制探索
二进制使用 UNIX 信号作为二叉树导航；hook `sigaction`（通过 `LD_PRELOAD`），并通过发送信号进行 DFS。参见 [patterns.md](patterns.md#signal-based-binary-exploration)。

### 通过修补绕过恶意软件反分析
翻转 `JNZ`/`JZ`（0x75/0x74）、修改 sleep 值、在 Ghidra 中修补环境检查（`Ctrl+Shift+G`）。参见 [patterns-runtime.md](patterns-runtime.md#malware-anti-analysis-bypass-via-patching)。

### 期望值表
用 `objdump -s -j .rodata binary | less` 定位——留意比较指令附近，大小与 flag 长度一致。

### x86-64 陷阱
符号扩展与 32 位截断的陷阱。详情与代码示例参见 [patterns.md](patterns.md#x86-64-gotchas)。

### 迭代求解器模式
对每个位置逐个尝试每个字节（0-255），与期望输出比对。**统一变换捷径：** 如果一个输入字节只改变一个输出字节，构建 0..255 映射后求逆即可。完整实现参见 [patterns.md](patterns.md)。

### Unicorn 模拟（复杂状态）
`from unicorn import *` -- 映射内存段、设置栈、hook 以跟踪。**混合模式陷阱：** 64 位 stub 通过 `retf` 跳转到 32 位时，需要切换到 UC_MODE_32 并复制 GPR、EFLAGS 和 XMM 寄存器。参见 [tools.md](tools.md#unicorn-emulation)。

### 多阶段 Shellcode 加载器
带 XOR 解码循环的嵌套 shellcode；在 `call rax` 处断点，用 `set $rax=0` 绕过 ptrace，从 `mov` 指令中提取 flag。参见 [patterns-runtime.md](patterns-runtime.md#multi-stage-shellcode-loaders)。

### 时序侧信道攻击
验证耗时随正确字符不同而变化；测量每个候选的耗时，逐字节恢复 flag。参见 [patterns-runtime.md](patterns-runtime.md#timing-side-channel-attack)。

### Godot 游戏资源提取
使用 KeyDot 从可执行文件中提取加密密钥，然后用 gdsdecomp 提取 .pck 包。参见 [languages-platforms.md](languages-platforms.md#godot-game-asset-extraction)。

### Roblox Place 文件分析
查询 Asset Delivery API 获取版本历史；解析 `.rbxlbin` 块（INST/PROP/PRNT）以对比不同版本间的脚本源码。参见 [languages-platforms.md](languages-platforms.md#roblox-place-file-analysis)。

### 未 strip 二进制的信息泄露
**模式：** 调试信息和文件路径会泄露作者身份。快速检查：`strings binary | grep "/home/"`（主目录）、`file binary`（是否已 strip？）、`readelf -S binary | grep debug`（调试节）。

### 自定义 mangle 函数逆向
二进制每次 2 字节地以滚动状态对输入进行变换；从 `.rodata` 提取目标，编写逆函数。参见 [patterns.md](patterns.md#custom-mangle-function-reversing)。

### Rust serde_json schema 恢复
反汇编 serde `Visitor` 实现以恢复期望的 JSON schema；按顺序排列的字段名会揭示 flag。参见 [languages-platforms.md](languages-platforms.md#rust-serde_json-schema-recovery)。

### 基于位置的变换逆向
二进制加上/减去位置索引；通过逐索引抵消偏移来求逆。参见 [patterns.md](patterns.md#position-based-transformation-reversing)。

### 十六进制编码字符串比较
输入被转换为十六进制，然后与常量比较。用 `xxd -r -p` 解码。参见 [patterns.md](patterns.md#hex-encoded-string-comparison)。

## CTF 案例笔记

### 内嵌 ZIP + XOR 许可证解密
具有具名符号（`EMBEDDED_ZIP`、`ENCRYPTED_MESSAGE`）且位于 `.rodata` 的二进制 → 提取包含许可证的 ZIP，用许可证字节对加密消息做 XOR 以恢复 flag。无需执行。参见 [patterns-ctf-2.md](patterns-ctf-2.md#embedded-zip--xor-license-decryption-metactf-2026)。

### 栈字符串去混淆（.rodata XOR Blob）
二进制 mmap 一块 `.rodata` blob，进行 XOR 去混淆，并用它验证输入。使用 pyelftools 重新实现验证循环以提取 blob。留意 `0x9E3779B9`、`0x85EBCA6B` 常量和 `rol32()`。参见 [patterns-ctf-2.md](patterns-ctf-2.md#stack-string-deobfuscation-from-rodata-xor-blob-nullcon-2026)。

### 前缀哈希爆破
二进制对每个前缀独立求哈希。通过匹配前缀哈希逐个字符恢复。参见 [patterns-ctf-2.md](patterns-ctf-2.md#prefix-hash-brute-force-nullcon-2026)。

### 数学收敛位图
**模式：** 二进制根据牛顿法的收敛性对坐标对进行分类（例如 z^3-1=0）。通过/失败结果组成的网格可渲染出 ASCII 艺术 flag。关键点：该二进制是一个分类器，而不是检查器——逆向其数学过程并将其可视化。参见 [patterns-ctf.md](patterns-ctf.md#mathematical-convergence-bitmap-ehax-2026)。

### RISC-V 二进制分析
静态链接、已 strip 的 RISC-V ELF。使用 Capstone，配合 `CS_MODE_RISCVC | CS_MODE_RISCV64` 处理混合压缩指令。使用 `qemu-riscv64` 模拟。注意假 flag 以及使用递增密钥的 XOR 解密。参见 [tools.md](tools.md#risc-v-binary-analysis-ehax-2026)。

### Sprague-Grundy 博弈论二进制
游戏二进制使用 PRNG 进行有界 Nim 的必败位置走法。识别游戏框架（Grundy 值 = pile % (k+1)，异或决定局面），通过用户输入反馈跟踪 PRNG 状态演化。参见 [patterns-ctf.md](patterns-ctf.md#sprague-grundy-game-theory-binary-dicectf-2026)。

### 内核模块迷宫求解
Rust 内核模块通过设备 ioctl 实现迷宫。动态枚举命令，构建带诱饵规避的 DFS 求解器，并作为最小静态二进制部署（原始系统调用，无 libc）。参见 [patterns-ctf.md](patterns-ctf.md#kernel-module-maze-solving-dicectf-2026)。

### 带通道的多线程 VM
自定义 VM 有 16+ 个线程，通过 futex 通道通信。跨线程边界跟踪数据流，从 GDB 中提取常量，注意被反转的有效性逻辑，通过 BFS 状态空间搜索求解。参见 [patterns-ctf.md](patterns-ctf.md#multi-threaded-vm-with-channel-synchronization-dicectf-2026)。

### 用于带约束整数验证的 CVP/LLL 格
二进制通过带 64 位系数的矩阵乘法验证 flag；解必须是可打印 ASCII。在 SageMath 中使用 LLL 约化 + CVP 在约束范围内寻找最近格点。两阶段模式：阶段 1 恢复 AES 密钥，阶段 2 用另一个线性系统（模 2^32）解密自定义 VM 字节码。参见 [patterns-ctf-2.md](patterns-ctf-2.md#cvplll-lattice-for-constrained-integer-validation-htb-shadowlabyrinth)。

### 决策树函数混淆
~200+ 个自动生成的函数，通过多项式比较来路由输入。与其手动逆向每个函数，不如用 Ghidra headless 脚本化提取。从已知输出格式出发的约束传播会沿算术约束级联展开。参见 [patterns-ctf-2.md](patterns-ctf-2.md#decision-tree-function-obfuscation-htb-wondersms)。

### Android JNI RegisterNatives 混淆
`RegisterNatives` 在 `JNI_OnLoad` 中隐藏了哪个 C++ 函数处理每个 Java native 方法（没有标准的 `Java_com_pkg_Class_method` 符号）。通过跟踪 `JNI_OnLoad` → `RegisterNatives` → `fnPtr` 找到真正的处理函数。使用 APK 中的 x86_64 `.so` 可获得最佳的 Ghidra 反编译效果。参见 [languages-platforms.md](languages-platforms.md#android-jni-registernatives-obfuscation-htb-wondersms)。

### 多层自解密二进制
N 层二进制，每一层使用用户提供的密钥字节 + SHA-NI 解密下一层。使用预言机（正确密钥 → 符合期望模式的合法代码）。为提速，采用 JIT 执行并对每个候选 fork 以利用 COW 隔离。参见 [patterns-ctf-2.md](patterns-ctf-2.md#multi-layer-self-decrypting-binary-dicectf-2026)。

### 带自修改代码的 GLSL 着色器 VM
**模式：** WebGL2 fragment shader 在 256x256 RGBA 纹理（程序内存 + VRAM）上实现图灵完备 VM。自修改代码（STORE 操作码）会修补绘制指令。GPU 并行会导致写入冲突——在 Python 中顺序模拟以恢复完整输出。参见 [patterns-ctf-3.md](patterns-ctf-3.md#glsl-shader-vm-with-self-modifying-code-apoorvctf-2026)。

### 用于恢复 flag 的 GF(2^8) 高斯消元
**模式：** 二进制在 GF(2^8) 上使用 AES 多项式（0x11b）执行高斯消元。矩阵 + 增广向量位于 `.rodata`；解向量就是 flag。反汇编中留意常量 `0x1b`。加法是 XOR，乘法使用多项式约化。参见 [patterns-ctf-2.md](patterns-ctf-2.md#gf28-gaussian-elimination-for-flag-recovery-apoorvctf-2026)。

### 用 Z3 求解单行 Python 布尔电路
**模式：** 单行 Python（2000+ 个分号）通过海象运算符链以布尔电路验证按大端整数解析的 flag。混淆的异或写法为 `(a | b) & ~(a & b)`。按分号拆分，符号化翻译为 Z3，不到一秒即可求解。参见 [patterns-ctf-3.md](patterns-ctf-3.md#z3-for-single-line-python-boolean-circuit-bearcatctf-2026)。

### 滑动窗口 popcount 差分传播
**模式：** 二进制通过 16 位滑动窗口在每个位置的期望 popcount 来验证输入。popcount 差值可构成递推：`bit[i+16] = bit[i] + (data[i+1] - data[i])`。爆破约 4000-8000 个合法的初始 16 位窗口；每个窗口都决定整个比特序列。参见 [patterns-ctf-3.md](patterns-ctf-3.md#sliding-window-popcount-differential-propagation-bearcatctf-2026)。

### Ruby/Perl 多语言文件约束求解
**模式：** 单个文件同时是合法的 Ruby 和 Perl 代码，两者对密钥施加不同的约束。利用 `=begin`/`=end`（Ruby 块注释）与 `=begin`/`=cut`（Perl POD）的差异，让不同解释器执行不同代码。对两种语言的约束取交集以恢复唯一密钥。参见 [languages-platforms.md](languages-platforms.md#rubyperl-polyglot-constraint-satisfaction-bearcatctf-2026)。

### Verilog/硬件逆向
**模式：** Verilog HDL 源码实现的状态机，其隐藏条件受移位寄存器历史控制。分析 `always @(posedge clk)` 块和 `case` 语句以找出正确的输入序列。参见 [languages-platforms.md](languages-platforms.md#veriloghardware-reverse-engineering-srdnlenctf-2026)。

### 使用 RC4 平展二进制的自定义 binfmt 内核模块
**模式：** 内核模块为加密的平展二进制注册 binfmt 处理程序。逆向 `.ko` 以找出 RC4 密钥（位于 `movabs` 立即数中），解密平展二进制，并按模块 `vm_mmap` 调用中的固定虚拟地址导入。参见 [patterns-ctf.md](patterns-ctf.md#custom-binfmt-kernel-module-with-rc4-flat-binaries-bsidessf-2026)。

### 哈希解析导入 / 无导入勒索软件
**模式：** 没有任何可见导入的二进制在运行时通过符号名哈希解析 API。跳过哈希逆向——在 Docker 中通过 `LD_PRELOAD` hook OpenSSL 函数，直接捕获 AES 密钥。参见 [patterns-ctf.md](patterns-ctf.md#hash-resolved-imports--no-import-ransomware-bsidessf-2026)。

### 用于反分析的 ELF 节头破坏
**模式：** 被破坏的节头会让分析工具崩溃，但程序头完好，因此二进制仍能正常运行。将 `e_shoff` 修补为零，或使用 `readelf -l`（仅程序头）。flag 藏在被破坏节之后的魔数标记 + XOR 中。参见 [patterns-ctf.md](patterns-ctf.md#elf-section-header-corruption-for-anti-analysis-bsidessf-2026)。

### Brainfuck 逐字符静态分析
**模式：** 验证输入的 BF 程序中，`,`（读字符）后跟的 `+` 操作数量 = 期望的 ASCII 值。提取每个输入位置的递增次数，即可在不执行的情况下恢复期望输入。参见 [languages.md](languages.md#brainfuck-character-by-character-static-analysis-bsidessf-2026)。

### 通过读取次数预言机的 Brainfuck 侧信道
**模式：** BF 输入验证器在字符正确时会读取更多字节。统计每个候选的 `,` 操作次数——读取次数最高的即为正确字节。逐字符恢复。参见 [languages.md](languages.md#brainfuck-side-channel-via-read-count-oracle-bsidessf-2026)。

### Brainfuck 比较惯用法检测
**模式：** 编译后的 BF 使用固定惯用法进行相等性检查（`<[-<->] +<[>-<[-]]>[-<+>]`）。对解释器进行插桩以检测这些模式并提取比较操作数（期望的 flag 字节）。参见 [languages.md](languages.md#brainfuck-comparison-idiom-detection-bsidessf-2026)。

### 后门共享库检测
二进制在 GDB 中能运行，但正常运行时失败（suid）？检查 `ldd` 中是否有非标准的 libc 路径，然后用 `strings | diff` 对比可疑库与系统库，以找出注入的代码/密码。参见 [patterns-ctf.md](patterns-ctf.md#backdoored-shared-library-detection-via-string-diffing-hacklu-ctf-2012)。

### Go 二进制逆向
带 `go.buildid` 的大型静态二进制？使用 GoReSym 恢复函数名（即使对已 strip 的二进制也有效）。Go 字符串是 `{ptr, len}` 对——不是以 null 结尾的。查找 `main.main`、`runtime.gopanic`、通道操作（`runtime.chansend1`/`chanrecv1`）。使用 Ghidra golang-loader 插件效果最佳。参见 [languages-compiled.md](languages-compiled.md#go-binary-reversing)。

### 用于 C2 枚举的 Go 二进制 UUID 修补
**模式：** Go C2 客户端通过 `-ldflags -X` 嵌入 UUID。对 UUID 字节做二进制修补（保持相同长度），注册到 C2，通过 API 枚举客户端/文件。参见 [languages-compiled.md](languages-compiled.md#go-binary-uuid-patching-for-c2-client-enumeration-bsidessf-2026)。

### D 语言二进制逆向
D 语言二进制具有独特的符号修饰方式（非 C++ 风格）。模板较多，存在大量函数变体。查找符号中的 `_D` 前缀。参见 [languages-compiled.md](languages-compiled.md#d-language-binary-reversing-csaw-ctf-2016)。

### Rust 二进制逆向
带 `core::panicking` 字符串和 `_ZN` 修饰符号的二进制？使用 `rustfilt` 进行 demangle。panic 消息包含源码路径和行号——`strings binary | grep "panicked"` 是最快的方法。Option/Result 枚举使用判别字节（0=None/Err，1=Some/Ok）。参见 [languages-compiled.md](languages-compiled.md#rust-binary-reversing)。

### Frida 动态插桩
在不修改二进制的情况下 hook 运行时函数。用 `frida -f ./binary -l hook.js` 启动并注入插桩。Hook `strcmp`/`memcmp` 以捕获期望值，通过替换 `ptrace` 返回值绕过反调试，扫描内存中的 flag 模式，替换验证函数。参见 [tools-dynamic.md](tools-dynamic.md#frida-dynamic-instrumentation)。

### Frida 绕过 Firebase Cloud Functions
**模式：** Android 应用通过 Firebase Cloud Functions 进行验证。登录后的 Frida hook 构造合法 payload（UID + value + timestamp）并直接调用 Cloud Function，绕过二维码/支付验证。参见 [languages-platforms.md](languages-platforms.md#frida-firebase-cloud-functions-bypass-bsidessf-2026)。

### angr 符号执行
自动路径探索以寻找满足约束的输入。用 `angr.Project` 加载二进制，设置 find/avoid 地址，调用 `simgr.explore()`。将输入限制为可打印 ASCII 并设定已知前缀以加快求解。Hook 开销大的函数（加密、I/O）以防路径爆炸。参见 [tools-dynamic.md](tools-dynamic.md#angr-symbolic-execution)。

### Qiling 模拟
具有操作系统级支持（系统调用、文件系统）的跨平台二进制模拟。可在任意主机上模拟 Linux/Windows/ARM/MIPS 二进制。没有调试器痕迹——默认即可绕过所有反调试。通过 Python API hook 系统调用和地址。参见 [tools-emulation.md](tools-emulation.md#qiling-framework-cross-platform-emulation)。

### VMProtect / Themida 分析
VMProtect 将代码虚拟化为自定义字节码。识别 VM 入口（类似 pushad）、找到处理程序表（大型间接跳转），并动态跟踪处理程序。在 CTF 中，重点跟踪对输入的操作，而不是完整去虚拟化。Themida：配合 ScyllaHide + Scylla 在 OEP 处转储。参见 [tools-advanced.md](tools-advanced.md#vmprotect-analysis)。

### 二进制差分
BinDiff 和 Diaphora 可对比两个二进制以突出差异。当挑战提供修补版/原始版时必不可少。从 IDA/Ghidra 导出，做差分以找出漏洞或隐藏功能。参见 [tools-advanced.md](tools-advanced.md#binary-diffing)。

### 进阶 GDB（pwndbg, rr）
pwndbg：`context`、`vmmap`、`search -s "flag{"`、`telescope $rsp`。GEF 是替代品。通过 `rr record`/`rr replay` 进行逆向调试——反向单步执行。使用 Python 脚本实现爆破和自动化跟踪。参见 [tools-advanced-2.md](tools-advanced-2.md#advanced-gdb-techniques)。

### macOS / iOS 逆向
Mach-O 二进制：用 `otool -l` 查看加载命令，用 `class-dump` 导出 Objective-C 头文件。Swift：用 `swift demangle` 处理符号。iOS 应用：用 frida-ios-dump 解密 FairPlay DRM，用 Frida hook 绕过越狱检测。用 `codesign -f -s -` 重新签名修补后的二进制。参见 [platforms.md](platforms.md#macos--ios-reversing)。

### 嵌入式 / IoT 固件逆向
用 `binwalk -Me firmware.bin` 递归提取。硬件：通过 UART/JTAG/SPI flash 转储固件。文件系统：SquashFS（`unsquashfs`）、JFFS2、UBI。使用 QEMU 模拟：`qemu-arm -L /usr/arm-linux-gnueabihf/ ./binary`。参见 [platforms.md](platforms.md#embedded--iot-firmware-re)。

### 内核驱动逆向
Linux `.ko`：通过 `file_operations` 结构体找到 ioctl 处理函数，跟踪 `copy_from_user`/`copy_to_user`。使用 QEMU+GDB（`-s -S`）调试。eBPF：`bpftool prog dump xlated`。Windows `.sys`：查找 `DriverEntry` → `IoCreateDevice` → IRP 处理程序。参见 [platforms.md](platforms.md#kernel-driver-reversing)。

### 游戏引擎逆向
Unreal：用 UnrealPakTool 提取 .pak，用 FModel 逆向 Blueprint 字节码。Unity Mono：用 dnSpy 反编译 Assembly-CSharp.dll。反作弊（EAC、BattlEye、VAC）：识别系统，绕过特定检查。Lua 游戏：用 `luadec`/`unluac` 处理字节码。参见 [platforms.md](platforms.md#game-engine-reversing)。

### Swift / Kotlin 二进制逆向
Swift：用 `swift demangle` 处理符号，协议 witness table 用于分派，`__swift5_*` 节。Kotlin/JVM：协程编译为 `invokeSuspend` 中的状态机，`jadx` 开启 Kotlin 模式可获得最佳反编译效果。Kotlin/Native：LLVM 后端，反汇编中看起来像 C++。参见 [languages-compiled.md](languages-compiled.md#swift-binary-reversing)。

### INT3 修补 + coredump 爆破预言机
在变换输出之后修补 `0xCC`（INT3），启用 core dump，通过 `strings` 从 coredump 中提取已计算状态来逐字符爆破输入。避免完整逆向变换过程。参见 [patterns-runtime.md](patterns-runtime.md#int3-patch--coredump-brute-force-oracle-pwn2win-2016)。

### 信号处理程序链 + LD_PRELOAD 预言机
二进制使用信号处理程序链进行逐字符密码验证。通过 LD_PRELOAD hook `signal()`——安装下一个处理程序的调用即可确认当前字符正确。参见 [patterns-runtime.md](patterns-runtime.md#signal-handler-chain--ld_preload-oracle-nuit-du-hack-2016)。

### 字体连字利用
自定义 OpenType 字体将多字符连字序列映射到单个字形；逆向 GSUB 表以解码隐藏消息。参见 [patterns-ctf-3.md](patterns-ctf-3.md#opentype-font-ligature-exploitation-for-hidden-messages-hack-the-vote-2016)。

### 作为密码学状态的指令计数器
**模式：** 手写汇编使用一个专用寄存器（例如 `r12`）作为指令计数器，几乎每条指令之后都会递增。该计数器参与输入字节上的 XOR/ROL/乘法变换，使变换具有路径依赖性。配合 Unicorn 模拟逐字节爆破即可恢复 flag。参见 [patterns-ctf-3.md](patterns-ctf-3.md#instruction-counter-as-cryptographic-state-metactf-flash-2026)。

### Burrows-Wheeler 变换求逆
通过尝试所有可能的行索引，在无终止符字符的情况下对 BWT 求逆。可使用标准的 `bwtool` 或手动按列排序重建。参见 [patterns-ctf-3.md](patterns-ctf-3.md#burrows-wheeler-transform-inversion-without-terminator-asis-ctf-finals-2016)。

### FRACTRAN 程序求逆
使用迭代分数乘法的深奥语言。通过交换分数表中的分子/分母来求逆，反向运行输出。I/O 被编码为质因数分解的指数。参见 [languages.md](languages.md#fractran-program-inversion-boston-key-party-2016)。

### 仅操作码跟踪重建
仅包含操作码（无数据）的执行跟踪仍会通过分支决策泄露信息。排序算法的比较会揭示元素顺序。通过去重跟踪、拆分为基本块来重建。参见 [tools-emulation.md](tools-emulation.md#opcode-only-trace-reconstruction-0ctf-2016)。

### 线程竞争有符号整数溢出
存在线程不安全的技能锁的游戏二进制。技能选择与伤害计算之间产生竞争；`cdqe` 将 0xFFFFFFFF 符号扩展为 -1（有符号），导致减法时 HP 溢出。参见 [patterns-ctf-3.md](patterns-ctf-3.md#thread-race-condition-with-signed-integer-overflow-codegate-2017)。

### ESP32/Xtensa 固件逆向
IDA 不支持——使用 radare2 + ESP-IDF ROM 链接脚本（`esp32.rom.ld`）进行符号解析。与公开的 ESP-IDF HTTP 服务器示例交叉比对以识别应用逻辑。参见 [patterns-ctf-3.md](patterns-ctf-3.md#esp32xtensa-firmware-reversing-with-rom-symbol-map-insomnihack-2017)。

### 自定义 VM 字节码提升到 LLVM IR
将自定义 VM 字节码转译为 LLVM IR，然后使用 `opt -O3` 化简（内联、常量折叠、死代码消除）。可将 1300 行缩减到约 150 行，揭示底层算法。参见 [tools-advanced.md](tools-advanced.md#custom-vm-bytecode-lifting-to-llvm-ir-google-ctf-2017)。

### SIGFPE 信号处理程序侧信道
SIGFPE 信号处理程序会制造静态分析不可见的隐式控制流。对每个候选字符通过 `strace -e signal=SIGFPE` 计数 SIGFPE 信号——正确字符会产生更多信号。参见 [anti-analysis-ctf.md](anti-analysis-ctf.md#sigfpe-signal-handler-side-channel-via-strace-counting-plaidctf-2017)。

### 通过 objdump 批量自动化 crackme
结构完全相同的海量 crackme 挑战（数百个二进制）：编写脚本解析 `objdump` 输出，提取 CMP 立即数和加/减算术序列，然后在不执行的情况下用代数方法反推密钥。参见 [patterns-ctf-3.md](patterns-ctf-3.md#batch-crackme-automation-via-objdump-pattern-extraction-def-con-2017)。

### Android DEX 运行时字节码修补
Native JNI 库通过 `/proc/self/maps` + `mprotect` + XOR 在内存中修补 Dalvik 字节码。仅靠静态 APK 分析并不够——从 native `.so` 中提取 XOR 密钥和偏移以重建运行时 DEX。参见 [languages-platforms.md](languages-platforms.md#android-dex-runtime-bytecode-patching-via-procselfmaps-google-ctf-2017)。

### Fork + Pipe + 死分支反分析
Fork/pipe IPC：父进程写入数据后退出，子进程读取并继续。真正的验证隐藏在一个死分支中（恒假比较）。`strace` 会揭示 fork/pipe 模式；修补比较常量以到达隐藏代码。参见 [patterns-ctf-3.md](patterns-ctf-3.md#fork--pipe--dead-branch-anti-analysis-rctf-2017)。
