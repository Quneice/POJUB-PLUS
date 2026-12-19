---
name: code-obfuscation-deobfuscation
description: >-
  代码混淆分析与反混淆手册。当逆向分析受垃圾代码、不透明谓词、自修改代码、控制流平坦化、VM 保护或字符串加密保护的可执行文件时使用。
---

# SKILL: 代码混淆与反混淆 — 专家分析手册

> **AI LOAD INSTRUCTION**: 识别、分类和攻克原生二进制文件中代码混淆的专家技术。涵盖垃圾代码、不透明谓词、SMC、控制流平坦化、movfuscator、VM 保护器（VMProtect/Themida/Code Virtualizer）、字符串加密、导入隐藏以及反反汇编技巧。基础模型常常混淆加壳与混淆，并忽略静态反混淆与动态反混淆策略之间的区别。

## 0. 相关路由

- [anti-debugging-techniques](../anti-debugging-techniques/SKILL.md) 当被混淆的二进制文件还带有反调试层时
- [symbolic-execution-tools](../symbolic-execution-tools/SKILL.md) 当使用 angr/Z3 进行自动化反混淆时
- [vm-and-bytecode-reverse](../vm-and-bytecode-reverse/SKILL.md) 用于深入的 VM 保护器字节码分析

### 快速识别要点

| IDA/Ghidra 中的症状 | 可能的混淆方式 | 入手方向 |
|---|---|---|
| 扁平 CFG、单个巨大的 switch | 控制流平坦化 | 符号执行恢复 CFG |
| 只有 `mov` 指令 | movfuscator | demovfuscation / 基于跟踪的提升 |
| pushad/pushfd → VM 入口 | VM 保护器 | 提取 handler 表 |
| 执行代码前的 XOR 循环 | SMC / 字符串加密 | 动态分析，在解码后下断点 |
| 不可能成立的条件（不透明谓词） | 垃圾代码插入 | 基于模式移除 |
| 所有字符串不可读 | 字符串加密 | Hook 解密例程，或模拟执行 |
| IAT 中无导入 | 导入隐藏 | 跟踪 GetProcAddress / hash 解析 |

---

## 1. 垃圾代码与不透明谓词

### 1.1 垃圾代码插入

永远不影响程序输出的死代码，用于增加分析时间。

**识别**：
- 写入寄存器/内存后再也未被读取的指令
- 返回值被丢弃且无副作用的函数调用
- 边界不变、只计算无用结果的循环

**移除策略**：
1. 计算 def-use 链（IDA/Ghidra 数据流分析）
2. 将无下游使用的指令标记为死代码
3. 验证移除不会改变程序行为（跟踪对比）

### 1.2 不透明谓词

条件永远为真或永远为假、但并不明显的条件分支。

| 类型 | 示例 | 恒为 |
|---|---|---|
| 算术 | `x² ≥ 0` | 真 |
| 数论 | `x*(x+1) % 2 == 0` | 真（连续整数之积） |
| 基于指针 | 别名分析后 `ptr == ptr` | 真 |
| 基于哈希 | `CRC32(constant) == known_value` | 真 |

**反混淆**：
- 抽象解释：证明条件是常量
- 符号执行：Z3 证明 `∀x: predicate(x) = True`
- 模式匹配：识别已知的不透明谓词家族
- 动态：跟踪并观察该分支从不跳转 / 总是跳转

```python
import z3
x = z3.BitVec('x', 32)
s = z3.Solver()
s.add(x * (x + 1) % 2 != 0)
print(s.check())  # unsat → always true
```

---

## 2. 自修改代码（SMC）

运行时打补丁：加密代码在执行前一刻被解密。

### 2.1 XOR 解密循环（最常见）

```asm
lea esi, [encrypted_code]
mov ecx, code_length
mov al, xor_key
decrypt_loop:
    xor byte [esi], al
    inc esi
    loop decrypt_loop
    jmp encrypted_code  ; now decrypted
```

### 2.2 分析策略

```
1. Identify the decryption routine (look for XOR/ADD/SUB in loops writing to .text)
2. Set breakpoint AFTER the loop completes
3. At breakpoint: dump the decrypted memory region
4. Re-analyze the dumped code in IDA/Ghidra
5. For multi-layer: repeat for each decryption stage
```

### 2.3 通过模拟执行自动脱壳

```python
from unicorn import *
from unicorn.x86_const import *

mu = Uc(UC_ARCH_X86, UC_MODE_32)
mu.mem_map(0x400000, 0x10000)
mu.mem_write(0x400000, binary_code)
mu.emu_start(decrypt_entry, decrypt_end)
decrypted = mu.mem_read(code_start, code_length)
```

---

## 3. 控制流平坦化（CFF）

### 3.1 结构

原本顺序执行的代码块被转换为分发器循环：

```
Original:      A → B → C → D

Flattened:     ┌──────────────────┐
               │   dispatcher     │
               │   switch(state)  │◄─────┐
               ├──────────────────┤      │
               │ case 1: block A  │──────┤
               │ case 2: block B  │──────┤
               │ case 3: block C  │──────┤
               │ case 4: block D  │──────┘
               └──────────────────┘
```

每个代码块在跳回分发器之前设置 `state = next_state`。

### 3.2 恢复技术

| 技术 | 工具 | 有效性 |
|---|---|---|
| 符号执行 | angr, Triton, miasm | 高 — 能跟踪所有状态转换 |
| 基于跟踪的恢复 | Pin/DynamoRIO trace → 重建 CFG | 中 — 只覆盖已执行路径 |
| 模式匹配 | 自定义 IDA/Ghidra 脚本 | 中 — 适用于已知的平坦化器 |
| D-810（IDA 插件） | IDA Pro | 高 — 专为 CFF 设计 |

### 3.3 符号去平坦化（angr 方法）

```python
import angr, claripy

proj = angr.Project('./obfuscated')
cfg = proj.analyses.CFGFast()

# Find dispatcher block (highest in-degree basic block)
dispatcher = max(cfg.graph.nodes(), key=lambda n: cfg.graph.in_degree(n))

# For each case block, symbolically determine successor
for block in case_blocks:
    state = proj.factory.blank_state(addr=block.addr)
    # ... solve state variable to find real successor
```

---

## 4. MOVFUSCATOR

### 4.1 概念

所有计算都被归约为仅使用 `mov` 指令（通过内存映射的计算表实现图灵完备）。由 Christopher Domas 创建。

### 4.2 识别

- 函数仅包含 `mov` 指令（没有 add、sub、xor、jmp、call）
- 数据段中存在大型查找表
- 内存映射的标志寄存器

### 4.3 demovfuscation

| 方法 | 描述 |
|---|---|
| demovfuscator（工具） | 静态分析，从 mov 模式恢复原始操作 |
| 跟踪 + 污点分析 | 用 Pin/DynamoRIO 运行，污点标记输入，观察计算过程 |
| 符号执行 | 将整个函数视为约束系统 |

---

## 5. VM 保护（VMProtect / Themida / Code Virtualizer）

### 5.1 VM 架构

```
Protected code → bytecode compiler → custom bytecode
Runtime: VM entry (pushad/pushfd) → fetch → decode → execute → VM exit (popad/popfd)
```

### 5.2 VM 入口点识别

```asm
; Typical VMProtect entry
pushad                    ; save all registers
pushfd                    ; save flags
mov ebp, esp              ; VM stack frame
sub esp, VM_LOCALS_SIZE   ; allocate VM context
mov esi, bytecode_addr    ; bytecode instruction pointer
jmp vm_dispatcher         ; enter VM loop
```

### 5.3 Handler 表提取

```
1. Find dispatcher (large switch or indirect jump via table)
2. Each case/entry = one VM handler (implements one VM opcode)
3. Map handler addresses to operations by analyzing each handler:
   - Handler reads operand from bytecode stream (esi)
   - Performs operation on VM registers/stack
   - Advances bytecode pointer
   - Returns to dispatcher
```

### 5.4 去虚拟化方法

| 方法 | 描述 | 工具 |
|---|---|---|
| 手动 handler 映射 | 逆向每个 handler，构建 ISA 规范 | IDA + 脚本 |
| 跟踪记录 | 记录所有 handler 执行，重建程序 | REVEN, Pin |
| 符号提升 | 符号执行 handler，提升为 IR | Triton, miasm |
| 模式匹配 | 将 handler 模式匹配到已知 VM 家族 | 自定义脚本 |

### 5.5 VMProtect 特性

- 在分发器中使用不透明谓词
- Handler 变异：同一 opcode 在不同构建中使用不同 handler 代码
- 多层 VM（VM 中嵌套 VM）
- 集成反调试与完整性检查

---

## 6. 字符串加密

### 6.1 常见模式

| 模式 | 示例 | 恢复方法 |
|---|---|---|
| XOR 循环 | `for (i=0; i<len; i++) s[i] ^= key;` | Hook 或模拟执行 XOR 函数 |
| 栈字符串 | `mov [esp+0], 'H'; mov [esp+1], 'e'; ...` | 用 IDA FLIRT / Ghidra 脚本重组 |
| RC4 加密 | 加密数据块 + 二进制中的 RC4 密钥 | 提取密钥，离线解密 |
| AES 加密 | 加密数据块 + 运行时派生的 AES 密钥 | 在解密后 Hook |
| 自定义编码 | Base64 + XOR + 反转 | 跟踪解码函数，复现 |

### 6.2 自动化字符串解密

```python
# Ghidra script: find XOR decryption calls, emulate them
from ghidra.program.model.symbol import SourceType

decrypt_func = getFunction("decrypt_string")
refs = getReferencesTo(decrypt_func.getEntryPoint())

for ref in refs:
    call_addr = ref.getFromAddress()
    # extract arguments (encrypted buffer ptr, key, length)
    # emulate decryption, add comment with plaintext
```

---

## 7. 导入隐藏

### 7.1 GetProcAddress + Hash 查找

```c
FARPROC resolve(DWORD hash) {
    // Walk PEB → LDR → InMemoryOrderModuleList
    // For each DLL, walk export table
    // Hash each export name, compare with target hash
    // Return matching function pointer
}
```

### 7.2 恢复

1. 识别哈希算法（常见：CRC32、djb2、ROR13+ADD）
2. 计算所有已知 API 名称的哈希
3. 构建 hash → API 名称查找表
4. 在 IDA/Ghidra 中注释已解析的调用

### 7.3 常见哈希算法

| 名称 | 算法 | 使用者 |
|---|---|---|
| ROR13 | `hash = (hash >> 13 \| hash << 19) + char` | Metasploit shellcode |
| djb2 | `hash = hash * 33 + char` | 多种恶意软件 |
| CRC32 | 函数名的标准 CRC32 | 高级加壳器 |
| FNV-1a | `hash = (hash ^ char) * 0x01000193` | 现代恶意软件 |

---

## 8. 反反汇编技巧

### 8.1 技术

| 技巧 | 机制 | 修复 |
|---|---|---|
| 重叠指令 | `jmp $+2; db 0xE8`（伪造 call 前缀） | 从正确偏移手动重新分析 |
| 未对齐跳转 | 跳入多字节指令中间 | 强制 IDA 在目标处重新分析 |
| 条件跳转对 | `jz $+5; jnz $+3`（总是跳转，迷惑线性反汇编） | 转换为无条件 jmp |
| 返回地址操纵 | 用 `push addr; ret` 代替 `jmp addr` | 将 push+ret 识别为跳转 |
| 基于异常的控制流 | 触发异常，真实代码在 handler 中 | 分析异常 handler 链 |
| Call + add [esp] | `call $+5; add [esp], N; ret`（计算跳转） | 计算实际目标 |

### 8.2 IDA 修复方法

```
Right-click → Undefine (U)
Right-click → Code (C) at correct offset
Edit → Patch → Assemble (for permanent fix)
```

---

## 9. 决策树

```
Obfuscated binary — how to approach?
│
├─ Can you run it?
│  ├─ Yes → Dynamic analysis first
│  │  ├─ Set BP on interesting APIs (file, network, crypto)
│  │  ├─ Trace execution to understand real behavior
│  │  └─ Dump decrypted code/strings at runtime
│  │
│  └─ No (embedded/firmware/exotic arch) → Static only
│     └─ Identify obfuscation type from patterns below
│
├─ What does the code look like?
│  │
│  ├─ Giant flat switch/dispatcher loop?
│  │  ├─ State variable drives control flow → CFF
│  │  │  └─ Use D-810 or symbolic deflattening
│  │  └─ Bytecode fetch-decode-execute → VM protection
│  │     └─ Extract handlers, build disassembler
│  │
│  ├─ Only mov instructions?
│  │  └─ movfuscator → demovfuscator tool
│  │
│  ├─ XOR/ADD loop writing to .text section?
│  │  └─ SMC → breakpoint after decode, dump
│  │
│  ├─ Impossible conditions in branches?
│  │  └─ Opaque predicates → Z3 proving or pattern removal
│  │
│  ├─ Disassembly looks wrong / functions overlap?
│  │  └─ Anti-disassembly → manual re-analysis at correct offsets
│  │
│  ├─ No readable strings?
│  │  └─ String encryption → hook decrypt function or emulate
│  │
│  ├─ No imports in IAT?
│  │  └─ Import hiding → identify hash, build lookup table
│  │
│  └─ pushad/pushfd → complex code → popad/popfd?
│     └─ VM protector entry/exit → full VM analysis
│
└─ What tool to use?
   ├─ Known protector (VMProtect/Themida) → specific deprotection guide
   ├─ Custom obfuscation → combine: IDA scripting + Triton + manual
   ├─ CTF challenge → angr symbolic execution often fastest
   └─ Malware analysis → dynamic (debugger + API monitor) first
```

---

## 10. 工具箱

| 工具 | 用途 | 最适用场景 |
|---|---|---|
| IDA Pro + Hex-Rays | 反汇编、反编译、脚本化 | 全方位分析 |
| Ghidra | 免费替代品，支持脚本（Java/Python） | 预算有限的逆向 |
| D-810（IDA 插件） | 自动化 CFF 去平坦化 | OLLVM 风格混淆 |
| miasm | 基于 IR 的分析框架 | 符号反混淆 |
| Triton | 动态符号执行 | 不透明谓词求解、CFF |
| REVEN | 全系统跟踪记录与回放 | VM 保护器分析 |
| demovfuscator | movfuscator 逆转 | 纯 mov 二进制 |
| x64dbg + 插件 | 带脚本的动态分析 | Windows 逆向 |
| Unicorn Engine | CPU 模拟 | SMC 脱壳、shellcode |
| Capstone | 反汇编库 | 自定义工具 |
| IDA FLIRT | 函数签名匹配 | 在 stripped 二进制中识别库代码 |
| Binary Ninja | 带 MLIL/HLIL 的替代反汇编器 | 自动化分析 |
