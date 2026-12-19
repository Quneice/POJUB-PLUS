# CTF 逆向 - 工具参考

## 目录
- [GDB](#gdb)
  - [基础命令](#basic-commands)
  - [PIE 二进制调试](#pie-binary-debugging)
  - [单行自动化](#one-liner-automation)
  - [内存检查](#memory-examination)
- [Radare2](#radare2)
  - [基础会话](#basic-session)
  - [r2pipe 自动化](#r2pipe-automation)
- [Ghidra](#ghidra)
  - [无头分析](#headless-analysis)
  - [用于解密的模拟器](#emulator-for-decryption)
  - [MCP 命令](#mcp-commands)
- [Unicorn 模拟](#unicorn-emulation)
  - [基础设置](#basic-setup)
  - [混合模式（64 到 32）切换](#mixed-mode-64-to-32-switch)
  - [寄存器跟踪 Hook](#register-tracing-hook)
  - [跟踪寄存器变化](#track-register-changes)
- [Python 字节码](#python-bytecode)
  - [反汇编](#disassembly)
  - [提取常量](#extract-constants)
  - [Pyarmor 静态解包（1shot）](#pyarmor-static-unpack-1shot)
- [WASM 分析](#wasm-analysis)
  - [反编译为 C](#decompile-to-c)
  - [常见模式](#common-patterns)
- [Android APK](#android-apk)
  - [提取](#extraction)
  - [关键位置](#key-locations)
  - [搜索](#search)
  - [Flutter APK（Blutter）](#flutter-apk-blutter)
  - [HarmonyOS HAP/ABC（abc-decompiler）](#harmonyos-hapabc-abc-decompiler)
- [.NET 分析](#net-analysis)
  - [工具](#tools)
  - [两阶段 XOR + AES-CBC 解码模式（Codegate 2013）](#two-stage-xor--aes-cbc-decode-pattern-codegate-2013)
  - [NativeAOT](#nativeaot)
- [加壳二进制](#packed-binaries)
  - [UPX](#upx)
  - [自定义加壳器](#custom-packers)
  - [PyInstaller](#pyinstaller)
- [LLVM IR](#llvm-ir)
  - [转换为汇编](#convert-to-assembly)
- [RISC-V 二进制分析（EHAX 2026）](#risc-v-binary-analysis-ehax-2026)
- [Binary Ninja](#binary-ninja)
- [与 dogbolt.org 的反编译器比较](#decompiler-comparison-with-dogboltorg)
- [实用命令](#useful-commands)
- [用 boolector SMT2 反演自定义哈希（OTW Advent 2018）](#boolector-smt2-for-custom-hash-reversal-otw-advent-2018)

关于动态插桩工具（Frida、angr、lldb、x64dbg），见 [tools-dynamic.md](tools-dynamic.md)。

---

## GDB

### 基础命令
```bash
gdb ./binary
run                      # Run program
start                    # Run to main
b *0x401234              # Breakpoint at address
b *main+0x100            # Relative breakpoint
c                        # Continue
si                       # Step instruction
ni                       # Next instruction (skip calls)
x/s $rsi                 # Examine string
x/20x $rsp               # Examine stack
info registers           # Show registers
set $eax=0               # Modify register
```

### PIE 二进制调试
```bash
gdb ./binary
start                    # Forces PIE base resolution
b *main+0xca            # Relative to main
b *main+0x198
run
```

### 单行自动化
```bash
gdb -ex 'start' -ex 'b *main+0x198' -ex 'run' ./binary
```

### 内存检查
```bash
x/s $rsi                 # String at RSI
x/38c $rsi               # 38 characters
x/20x $rsp               # 20 hex words from stack
x/10i $rip               # 10 instructions from RIP
```

---

## Radare2

### 基础会话
```bash
r2 -d ./binary           # Open in debug mode
aaa                      # Analyze all
afl                      # List functions
pdf @ main               # Disassemble main
db 0x401234              # Set breakpoint
dc                       # Continue
ood                      # Restart debugging
dr                       # Show registers
dr eax=0                 # Modify register
```

### r2pipe 自动化
```python
import r2pipe

r2 = r2pipe.open('./binary')        # add flags=['-d'] to open in debug mode
r2.cmd('aaa')
funcs = r2.cmdj('aflj') or []       # cmdj returns {} or None on failure, check it
for f in funcs:
    print(f"{f['addr']:#x}  {f['name']}")
r2.quit()
```

**核心洞察：** 纯静态分析时打开句柄不要传 `flags=['-d']` —— 一次 `cmdj('aflj')` 就会返回所有已分析的函数，并且 `cmdj` 在失败时返回 `{}` 或 `None` 而不是抛出异常，因此索引前先检查结果。

更深入的覆盖内容见 [radare2-r2pipe.md](radare2-r2pipe.md)：[使用 r2ghidra 原地反编译](radare2-r2pipe.md#decompiling-in-place-with-r2ghidra)、[用 ESIL 模拟单个函数](radare2-r2pipe.md#emulating-a-single-function-with-esil)，以及[在批处理模式下用 wx 进行字节修补](radare2-r2pipe.md#patching-bytes-with-wx-in-batch-mode)。

---

## Ghidra

### 无头分析
```bash
analyzeHeadless /path/to/project tmp -import binary -postScript script.py
```

### 用于解密的模拟器
```java
EmulatorHelper emu = new EmulatorHelper(currentProgram);
emu.writeRegister("RSP", 0x2fff0000);
emu.writeRegister("RBP", 0x2fff0000);

// Write encrypted data
emu.writeMemory(dataAddress, encryptedBytes);

// Set function arguments
emu.writeRegister("RDI", arg1);

// Run until return
emu.setBreakpoint(returnAddress);
emu.run(functionEntryAddress);

// Read result
byte[] decrypted = emu.readMemory(outputAddress, length);
```

### MCP 命令
- 侦察：`list_functions`, `list_imports`, `list_strings`
- 分析：`decompile_function`, `get_xrefs_to`
- 注解：`rename_function`, `rename_variable`

---

## Unicorn 模拟

### 基础设置
```python
from unicorn import *
from unicorn.x86_const import *

mu = Uc(UC_ARCH_X86, UC_MODE_64)

# Map code segment
mu.mem_map(0x400000, 0x10000)
mu.mem_write(0x400000, code_bytes)

# Map stack
mu.mem_map(0x7fff0000, 0x10000)
mu.reg_write(UC_X86_REG_RSP, 0x7fff0000 + 0xff00)

# Run
mu.emu_start(start_addr, end_addr)
```

### 混合模式（64 到 32）切换
```python
# When a 64-bit stub jumps into 32-bit code via retf/retfq:
# - retf pops 4-byte EIP + 2-byte CS (6 bytes)
# - retfq pops 8-byte RIP + 8-byte CS (16 bytes)

uc32 = Uc(UC_ARCH_X86, UC_MODE_32)
# Copy memory regions, then GPRs
reg_map = {
    UC_X86_REG_EAX: UC_X86_REG_RAX,
    UC_X86_REG_EBX: UC_X86_REG_RBX,
    UC_X86_REG_ECX: UC_X86_REG_RCX,
    UC_X86_REG_EDX: UC_X86_REG_RDX,
    UC_X86_REG_ESI: UC_X86_REG_RSI,
    UC_X86_REG_EDI: UC_X86_REG_RDI,
    UC_X86_REG_EBP: UC_X86_REG_RBP,
}
for e, r in reg_map.items():
    uc32.reg_write(e, mu.reg_read(r) & 0xffffffff)  # mu = 64-bit emulator from above
uc32.reg_write(UC_X86_REG_EFLAGS, mu.reg_read(UC_X86_REG_RFLAGS) & 0xffffffff)

# SSE-heavy blobs need XMM registers copied
for xr in [UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
           UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7]:
    uc32.reg_write(xr, mu.reg_read(xr))

# Run 32-bit, then copy regs/memory back to 64-bit
```

**提示：** 设置 `UC_IGNORE_REG_BREAK=1` 可屏蔽未实现寄存器的警告。

### 寄存器跟踪 Hook
```python
def hook_code(uc, address, size, user_data):
    if address == TARGET_ADDR:
        rsi = uc.reg_read(UC_X86_REG_RSI)
        print(f"0x{address:x}: rsi=0x{rsi:016x}")

mu.hook_add(UC_HOOK_CODE, hook_code)
```

### 跟踪寄存器变化
```python
prev_rsi = [None]
def hook_rsi_changes(uc, address, size, user_data):
    rsi = uc.reg_read(UC_X86_REG_RSI)
    if rsi != prev_rsi[0]:
        print(f"0x{address:x}: RSI changed to 0x{rsi:016x}")
        prev_rsi[0] = rsi

mu.hook_add(UC_HOOK_CODE, hook_rsi_changes)
```

---

## Python 字节码

### 反汇编
```python
import marshal, dis

with open('file.pyc', 'rb') as f:
    f.read(16)  # Skip header (varies by Python version)
    code = marshal.load(f)
    dis.dis(code)
```

### 提取常量
```python
for ins in dis.get_instructions(code):
    if ins.opname == 'LOAD_CONST':
        print(ins.argval)
```

### Pyarmor 静态解包（1shot）

仓库：`https://github.com/Lil-House/Pyarmor-Static-Unpack-1shot`

```bash
# Basic usage (recursive processing)
python /path/to/oneshot/shot.py /path/to/scripts

# Specify pyarmor runtime library explicitly
python /path/to/oneshot/shot.py /path/to/scripts -r /path/to/pyarmor_runtime.so

# Save outputs to another directory
python /path/to/oneshot/shot.py /path/to/scripts -o /path/to/output
```

说明：
- `oneshot/pyarmor-1shot` 必须在运行 `shot.py` 之前已存在。
- 支持的版本重点：Pyarmor 8.x-9.x（`PY` + 六位数字头部风格）。
- Pyarmor 7 及更早版本（`PYARMOR` 头部）不在支持范围内。
- 反汇编输出通常可靠；反编译源码仍属实验性。

---

## WASM 分析

### 反编译为 C
```bash
wasm2c checker.wasm -o checker.c
gcc -O3 checker.c wasm-rt-impl.c -o checker
```

### 常见模式
- `w2c_memory` - 线性内存数组
- `wasm_rt_trap(N)` - 运行时错误
- 函数导出：`flagChecker`, `validate`

---

## Android APK

### 提取
```bash
apktool d app.apk -o decoded/   # Best - decodes XML
jadx app.apk                     # Decompile to Java
unzip app.apk -d extracted/      # Simple extraction
```

### 关键位置
- `res/values/strings.xml` - 字符串资源
- `AndroidManifest.xml` - 应用元数据
- `classes.dex` - Dalvik 字节码
- `assets/`, `res/raw/` - 资源

### 搜索
```bash
grep -r "flag\|CTF" decoded/
strings decoded/classes*.dex | grep -i flag
```

### Flutter APK（Blutter）

```bash
# Run Blutter on arm64 build
python3 blutter.py path/to/app/lib/arm64-v8a out_dir
```

### HarmonyOS HAP/ABC（abc-decompiler）

仓库：`https://github.com/ohos-decompiler/abc-decompiler`

```bash
# Extract .hap first to obtain .abc files
unzip app.hap -d hap_extracted/
```

关键启动模式：
```bash
# Use CLI entrypoint (avoid java -jar GUI mode)
java -cp "./jadx-dev-all.jar" jadx.cli.JadxCLI [options] <input>
```

```bash
# Basic decompile
java -cp "./jadx-dev-all.jar" jadx.cli.JadxCLI -d "out" ".abc"

# Recommended for .abc
java -cp "./jadx-dev-all.jar" jadx.cli.JadxCLI -m simple --log-level ERROR -d "out_abc_simple" ".abc"
```

说明：
- 从 `-m simple --log-level ERROR` 开始。
- 如果 `auto` 失败，先用 `-m simple` 重试。
- 报错并不总是意味着完全失败；请检查 `out_xxx/sources/`。
- 每次运行使用全新的输出目录。

---

## .NET 分析

### 工具
- **dnSpy** - 调试 + 反编译（最佳）
- **ILSpy** - 反编译器
- **dotPeek** - JetBrains 反编译器

### NativeAOT
- 查找 `System.Private.CoreLib` 字符串
- 类型元数据存在但被重构
- 搜索带长度前缀的 UTF-16 模式

### 两阶段 XOR + AES-CBC 解码模式（Codegate 2013）

**模式：** .NET 二进制存储一个加密字节数组，该数组先经过 XOR 解码，再进行 AES-256-CBC 解密。同一个密钥值同时充当 AES 密钥和 IV。

**步骤：**
1. 从二进制中提取硬编码的字节数组和密钥字符串（dnSpy/ILSpy）
2. 对每个字节做 XOR（可能是多轮，例如先 `0x25` 再 `0x58`，等价于单次 `0x7D`）
3. 对 XOR 结果做 Base64 解码
4. 用 `RijndaelManaged` 进行 AES-256-CBC 解密，将提取的密钥同时用作 Key 和 IV

```python
from Crypto.Cipher import AES
from base64 import b64decode

# Step 1: XOR decode
data = bytearray(encrypted_bytes)
for i in range(len(data)):
    data[i] ^= 0x7D  # Combined XOR key (0x25 ^ 0x58)

# Step 2: Base64 decode
ct = b64decode(bytes(data))

# Step 3: AES-256-CBC decrypt (same value for key and IV)
key = b"9e2ea73295c7201c5ccd044477228527"  # Padded to 32 bytes
cipher = AES.new(key, AES.MODE_CBC, iv=key)
plaintext = cipher.decrypt(ct)
```

**核心洞察：** 当 .NET 反编译中出现 `RijndaelManaged` 时，检查 Key 和 IV 是否被设为相同的值 —— 这是常见的 CTF 模式。XOR 阶段通常只是真正加密之前的简单混淆层。

---

## 加壳二进制

### UPX
```bash
upx -d packed -o unpacked
strings binary | grep UPX     # Check for UPX signature
```

### 自定义加壳器
1. 在解包 stub 之后设置断点
2. 转储内存
3. 修复 PE/ELF 头部

### PyInstaller
```bash
python pyinstxtractor.py binary.exe
# Look in: binary.exe_extracted/
```

---

## LLVM IR

### 转换为汇编
```bash
llc task.ll --x86-asm-syntax=intel
gcc -c task.s -o file.o
```

---

## RISC-V 二进制分析（EHAX 2026）

**模式（iguessbro）：** 静态链接、已 strip 的 RISC-V ELF 二进制。无法在 x86 上原生运行。

**使用 Capstone 反汇编：**
```python
from capstone import *

with open('binary', 'rb') as f:
    code = f.read()

# RISC-V 64-bit with compressed instruction support
md = Cs(CS_ARCH_RISCV, CS_MODE_RISCVC | CS_MODE_RISCV64)
md.detail = True

# Disassemble from entry point (check ELF header for e_entry)
TEXT_OFFSET = 0x10000  # typical for static RISC-V
for insn in md.disasm(code[TEXT_OFFSET:], TEXT_OFFSET):
    print(f"0x{insn.address:x}:\t{insn.mnemonic}\t{insn.op_str}")
```

**常见 RISC-V 模式：**
- `li a0, N` → 加载立即数（参数设置）
- `mv a0, s0` → 寄存器移动
- `call offset` → 函数调用（auipc + jalr 组合）
- `beq/bne a0, zero, label` → 条件分支
- `sd/ld` → 64 位存储/加载
- `addiw` → 32 位加法（W 后缀 = 字操作）

**与 x86 的关键区别：**
- 没有 flags 寄存器 —— 比较直接内联在分支指令中
- 参数在 a0-a7（而不是 rdi/rsi/rdx）
- 返回值在 a0
- 保存寄存器 s0-s11（被调用者保存）
- 压缩指令（2 字节）与标准指令（4 字节）混合 —— 使用 `CS_MODE_RISCVC`

**RISC-V 中的反 RE 技巧：**
- 用字符串常量伪造 flag（检查 `"n0t_th3_r34l"` 模式）
- 时序反爆破（rdtime 指令）
- 使用递增密钥的 XOR 解密：`decrypted[i] = enc[i] ^ (key & 0xFF) ^ 0xA5; key += 7`

**模拟：** `qemu-riscv64 -L /usr/riscv64-linux-gnu/ ./binary`（需要交叉工具链 sysroot）

---

## Binary Ninja

交互式反汇编器/反编译器，社区增长迅速。

**反编译输出：** 高级中间语言（HLIL）、伪 C、伪 Rust、伪 Python。

```bash
# Open binary
binaryninja binary
```

```python
# Headless analysis (Python API)
import binaryninja
bv = binaryninja.open_view("binary")
for func in bv.functions:
    print(func.name, hex(func.start))
    print(func.hlil)  # High-Level IL
```

**社区插件：** 可通过 Plugin Manager（Ctrl+Shift+P → "Plugin Manager"）获取。

**免费版：** https://binary.ninja/free/ （基于云，功能受限）。

**相对 Ghidra 的优势：** 启动更快、IL 表示更清晰、用于脚本编写的 Python API 更好。

---

## 与 dogbolt.org 的反编译器比较

**dogbolt.org** 对同一个二进制同时运行多个反编译器，并排显示结果。

**支持的反编译器：** Hex-Rays（IDA）、Ghidra、Binary Ninja、angr、RetDec、Snowman、dewolf、Reko、Relyze。

**何时使用：**
- 反编译器输出令人困惑时 —— 与其它反编译器对比以厘清
- 某个反编译器处理不当的结构 —— 另一个可能处理正确
- 无需在本地安装所有工具即可快速分诊
- 通过交叉比对输出验证反编译器的正确性

```bash
# Upload via web interface: https://dogbolt.org/
# Or use the API:
curl -F "file=@binary" https://dogbolt.org/api/binaries/
```

**核心洞察：** 不同的反编译器擅长不同的结构。当某个反编译器输出难以阅读时，另一个往往能生成更清晰的伪代码。交叉比对可以捕获反编译器 bug。

---

## 实用命令

```bash
# File info
file binary
checksec --file=binary
rabin2 -I binary

# String extraction
strings binary | grep -iE "flag|secret"
rabin2 -z binary

# Sections
readelf -S binary
objdump -h binary

# Symbols
nm binary
readelf -s binary

# Disassembly
objdump -d binary
objdump -M intel -d binary
```

---

## 用 boolector SMT2 反演自定义哈希（OTW Advent 2018）

**模式：** 由位运算构建的自定义哈希函数可以被 SMT 求解器攻克。对于这类实例，boolector 的 QF_BV（位向量）逻辑明显快于 Z3。把哈希函数直接翻译成 SMT2，断言输出，然后求解输入。

```smt
(set-logic QF_BV)
(declare-fun input () (_ BitVec 64))
(assert (bvuge input #x0000000020202020))   ; printable lower bound
(assert (bvule input #x000000007e7e7e7e))   ; printable upper bound

; Emit the hash function as bvxor/bvrol/bvadd chains
(define-fun hash ((x (_ BitVec 64))) (_ BitVec 64) ...)
(assert (= (hash input) #xdeadbeefcafef00d))
(check-sat) (get-model)
```

```bash
boolector -m --output-format=smt2 hash.smt2
```

**核心洞察：** Z3 是默认选择，但对于位级哈希谜题，boolector 往往快 10-100 倍。从 IDA/r2 导出 SMT2，把每个基本块提升为 `bvxor`/`bvrol`/`bvadd`，让求解器找出原像。

**参考：** OverTheWire Advent 2018 — Jackinthebox，writeup 12789
