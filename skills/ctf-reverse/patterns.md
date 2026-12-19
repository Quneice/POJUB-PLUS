# CTF 逆向 - 模式与技巧

## 目录
- [自定义 VM 逆向](#custom-vm-reversing)
  - [分析步骤](#analysis-steps)
  - [常见 VM 模式](#common-vm-patterns)
  - [基于 RVA 的 Opcode 分发](#rva-based-opcode-dispatching)
  - [状态机 VM（90K+ 状态）](#state-machine-vms-90k-states)
  - [通过模糊测试与指令集发现进行自定义 VM 逆向（hxp CTF 2017）](#custom-vm-reverse-engineering-via-fuzzing-and-instruction-set-discovery-hxp-ctf-2017)
- [反调试技术](#anti-debugging-techniques)
  - [常见检查](#common-checks)
  - [绕过技术](#bypass-technique)
  - [LD_PRELOAD 钩子](#ld_preload-hook)
  - [pwntools 二进制修补（Crypto-Cat）](#pwntools-binary-patching-crypto-cat)
- [Nanomites](#nanomites)
  - [Linux（基于信号）](#linux-signal-based)
  - [Windows（调试事件）](#windows-debug-events)
  - [分析](#analysis)
- [自修改代码](#self-modifying-code)
  - [模式：XOR 解密](#pattern-xor-decryption)
- [已知明文 XOR（Flag 前缀）](#known-plaintext-xor-flag-prefix)
  - [变体：带位置索引的 XOR](#variant-xor-with-position-index)
- [混合模式（x86-64 / x86）Stager](#mixed-mode-x86-64--x86-stagers)
- [LLVM (Low Level Virtual Machine) 混淆（控制流平坦化）](#llvm-low-level-virtual-machine-obfuscation-control-flow-flattening)
  - [模式](#pattern)
  - [反混淆](#de-obfuscation)
- [S-Box / 密钥流生成](#s-box--keystream-generation)
  - [Fisher-Yates 洗牌（Xorshift32）](#fisher-yates-shuffle-xorshift32)
  - [Xorshift64* 密钥流](#xorshift64-keystream)
  - [识别模式](#identifying-patterns)
- [SECCOMP/BPF 过滤器分析](#seccompbpf-filter-analysis)
  - [BPF 分析](#bpf-analysis)
- [异常处理器混淆](#exception-handler-obfuscation)
  - [RtlInstallFunctionTableCallback](#rtlinstallfunctiontablecallback)
  - [向量化异常处理器（VEH）](#vectored-exception-handlers-veh)
- [内存转储分析](#memory-dump-analysis)
  - [当二进制转储内存时](#when-binary-dumps-memory)
  - [已知明文攻击](#known-plaintext-attack)
- [逐字节统一变换](#byte-wise-uniform-transforms)
- [x86-64 陷阱](#x86-64-gotchas)
  - [符号扩展](#sign-extension)
  - [循环边界状态更新](#loop-boundary-state-updates)
- [自定义混淆函数逆向](#custom-mangle-function-reversing)
- [基于位置的变换逆向](#position-based-transformation-reversing)
- [十六进制编码字符串比较](#hex-encoded-string-comparison)
- [基于信号的二进制探索](#signal-based-binary-exploration)

关于恶意软件修补、多阶段 shellcode 加载器、时序/信号 oracle 以及 CTF 专用运行时攻击（INT3 coredump oracle、信号 handler 链、printf 格式字符串 VM、四叉树图像格式），请参阅 [patterns-runtime.md](patterns-runtime.md)。

---

## 自定义 VM 逆向

### 分析步骤
1. 识别 VM 结构：寄存器、内存、指令指针
2. 逆向 `executeIns`/`runvm` 函数以确定 opcode 含义
3. 编写反汇编器来解析字节码
4. 反编译反汇编结果以理解算法

### 常见 VM 模式
```c
switch (opcode) {
    case 1: *R[op1] *= op2; break;      // MUL
    case 2: *R[op1] -= op2; break;      // SUB
    case 3: *R[op1] = ~*R[op1]; break;  // NOT
    case 4: *R[op1] ^= mem[op2]; break; // XOR
    case 5: *R[op1] = *R[op2]; break;   // MOV
    case 7: if (R0) IP += op1; break;   // JNZ
    case 8: putc(R0); break;            // PRINT
    case 10: R0 = getc(); break;        // INPUT
}
```

### 基于 RVA 的 Opcode 分发
- opcode 是指向 handler 函数的 RVA
- handler 执行操作，读取下一个 RVA，然后跳转
- 沿着 RVA 链映射所有 handler

### 状态机 VM（90K+ 状态）
```java
// BFS for valid path
var agenda = new ArrayDeque<State>();
agenda.add(new State(0, ""));
while (!agenda.isEmpty()) {
    var current = agenda.remove();
    if (current.path.length() == TARGET_LENGTH) {
        println(current.path);
        continue;
    }
    for (var transition : machine.get(current.state).entrySet()) {
        agenda.add(new State(transition.getValue(),
                            current.path + (char)transition.getKey()));
    }
}
```

**关键洞察：** 当挑战在分发循环旁附带一段字节码 blob 时，就会出现自定义 VM。先逆向 opcode switch 表，然后编写反汇编器来提升字节码，再去尝试理解算法。

### 通过模糊测试与指令集发现进行自定义 VM 逆向（hxp CTF 2017）

当对分发循环的静态分析过于复杂时，逆向未知 VM 字节码的系统化黑盒方法：

**第 1 步：确定指令对齐。**
将字节码按各种位宽（6-11 位）转储为位串，以确定指令对齐。寻找暗示 opcode 边界的重复模式。

**第 2 步：用随机字节进行模糊测试。**
发送单条指令并观察对寄存器/内存的影响，以映射 opcode。将其缩减为最小程序：找到能产生每种可观察效果的最短输入。

**第 3 步：构建指令集。**
发现的 ISA 示例（变长 6-11 位）：
```text
000 xxxxxxxx  jmpz    001 xxxxxxxx  jmp     010 xxxxxxxx  call
011 xxxxxxxx  label   1000 xxxxxxx  loadram  1001 xxxxxxx  saveram
110 xxxxxxxx  loadi   11100 xxxxxx  shl      11101 xxxxxx  shr
111100 not    111101 and    111110 or    111111 setif
```

**第 4 步：构建汇编器/反汇编器。**
编写工具对发现的 ISA 进行汇编和反汇编，然后反汇编挑战的字节码以理解其算法。

**第 5 步：实现缺失的原语。**
如果该 ISA 缺少预期的操作，可以用可用的指令合成它们。示例：仅使用 AND/OR/NOT 实现 XTEA 解密（没有原生 XOR 或 ADD）：
```python
# XOR from AND/OR/NOT:  XOR(a, b) = (a OR b) AND NOT(a AND b)
# ADD via full-adder chains using AND/OR/NOT for carry propagation
def xor_from_primitives(a, b):
    return (a | b) & ~(a & b)

def add_from_primitives(a, b, bits=32):
    carry = 0
    result = 0
    for i in range(bits):
        ai = (a >> i) & 1
        bi = (b >> i) & 1
        sum_bit = xor_from_primitives(xor_from_primitives(ai, bi), carry)
        carry = (ai & bi) | (carry & xor_from_primitives(ai, bi))
        result |= (sum_bit << i)
    return result
```

**关键洞察：** 当对 VM 分发循环的静态分析过于复杂时，黑盒模糊测试可以更快地映射 ISA。发送单条指令并观察状态变化。变长指令集需要测试多个位宽。一旦 ISA 已知，即使只有最少的原语（AND/OR/NOT），也能实现复杂算法（XTEA）。

**参考：** hxp CTF 2017

---

## 反调试技术

### 常见检查
- `IsDebuggerPresent()`（Windows）
- `ptrace(PTRACE_TRACEME)`（Linux）
- `/proc/self/status` TracerPid
- 时序检查（`rdtsc`、`time()`）
- 注册表检查（Windows）

### 绕过技术
1. 识别调试检查之后的 `test` 指令
2. 在 `test` 处下断点
3. 修改寄存器以绕过条件跳转

```bash
# In radare2
db 0x401234          # Break at test
dc                   # Run
dr eax=0             # Clear flag
dc                   # Continue
```

### LD_PRELOAD 钩子
```c
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/ptrace.h>

long int ptrace(enum __ptrace_request req, ...) {
    long int (*orig)(enum __ptrace_request, pid_t, void*, void*);
    orig = dlsym(RTLD_NEXT, "ptrace");
    // Log or modify behavior
    return orig(req, pid, addr, data);
}
```

编译：`gcc -shared -fPIC -ldl hook.c -o hook.so`
运行：`LD_PRELOAD=./hook.so ./binary`

**关键洞察：** 反调试检查是大多数逆向挑战中的第一道障碍。寻找 `ptrace`、`IsDebuggerPresent`，或在 `main()` 早期寻找时序检查，并在尝试更深入分析之前对它们打补丁或 hook。

### pwntools 二进制修补（Crypto-Cat）
直接使用 pwntools 修补掉反调试调用 — 用 `ret` 指令替换该函数：
```python
from pwn import *

elf = ELF('./challenge', checksec=False)
elf.asm(elf.symbols.ptrace, 'ret')   # Replace ptrace() with immediate return
elf.save('patched')                   # Save patched binary
```

其他常见补丁：
```python
elf.asm(addr, 'nop')                  # NOP out an instruction
elf.asm(addr, 'xor eax, eax; ret')    # Return 0 (bypass checks)
elf.asm(addr, 'mov eax, 1; ret')      # Return 1 (force success)
```

---

## Nanomites

### Linux（基于信号）
- `SIGTRAP` (`int 3`) → 自定义操作
- `SIGILL` (`ud2`) → 自定义操作
- `SIGFPE` (`idiv 0`) → 自定义操作
- `SIGSEGV`（空指针解引用）→ 自定义操作

### Windows（调试事件）
- `EXCEPTION_DEBUG_EVENT` → 主处理器
- 父进程通过 `PTRACE_POKETEXT` 修改子进程
- 魔数标记：`0x1337BABE`、`0xDEADC0DE`

### 分析
1. 检查是否存在 `fork()` + `ptrace(PTRACE_TRACEME)`
2. 找到 `WaitForDebugEvent` 循环
3. 将 EAX 值映射到操作
4. 记录操作以重建算法

**关键洞察：** Nanomites 将真正的计算隐藏在只在调试器父进程下才会触发的信号/异常处理器中。如果二进制 fork 并且子进程调用 `ptrace(TRACEME)`，那么父进程才是真正的 CPU -- 记录它的 POKE 操作以重建算法。

---

## 自修改代码

### 模式：XOR 解密
```asm
lea     rax, next_block
mov     dl, [rcx]        ; Input char
xor_loop:
    xor     [rax+rbx], dl
    inc     rbx
    cmp     rbx, BLOCK_SIZE
    jnz     xor_loop
jmp     rax              ; Execute decrypted
```

**解法：** 块开头的已知 opcode 会揭示 XOR 密钥（flag 字符）。

**关键洞察：** 自修改代码用每个输入字符作为密钥解密下一个块。每个解密块开头的已知正确 opcode（例如函数序言）会揭示正确的密钥字节，从而逐个字符恢复 flag。

---

## 已知明文 XOR（Flag 前缀）

**模式：** 给出加密字节；已知 flag 格式（例如 `0xL4ugh{`）。

**方法：**
1. 假设是重复 XOR 密钥。
2. 使用已知前缀（以及任何提示短语）恢复密钥字节。
3. 尝试较小的密钥长度并验证输出是否可打印。

```python
enc = bytes.fromhex("...")  # ciphertext
known = b"0xL4ugh{say_yes_to_me"
for klen in range(2, 33):
    key = bytearray(klen)
    ok = True
    for i, b in enumerate(known):
        if i >= len(enc):
            break
        ki = i % klen
        v = enc[i] ^ b
        if key[ki] != 0 and key[ki] != v:
            ok = False
            break
        key[ki] = v
    if not ok:
        continue
    pt = bytes(enc[i] ^ key[i % klen] for i in range(len(enc)))
    if all(32 <= c < 127 for c in pt):
        print(klen, key, pt)
```

**注意：** 挑战提示常常原样出现在 flag 正文中（例如 "say_yes_to_me"）。

### 变体：带位置索引的 XOR
**模式：** `cipher[i] = plain[i] ^ key[i % k] ^ i`（或 `^ (i & 0xff)`）。

**症状：**
- 重复密钥 XOR 几乎符合已知前缀，但在后面的位置失效
- 使用已知前缀进行 XOR 得到的 "密钥" 每索引递增 +1

**修复：** 先移除索引，再用已知前缀恢复密钥。
```python
enc = bytes.fromhex("...")
known = b"0xL4ugh{say_yes_to_me"
for klen in range(2, 33):
    key = bytearray(klen)
    ok = True
    for i, b in enumerate(known):
        if i >= len(enc):
            break
        ki = i % klen
        v = (enc[i] ^ i) ^ b  # strip index XOR
        if key[ki] != 0 and key[ki] != v:
            ok = False
            break
        key[ki] = v
    if not ok:
        continue
    pt = bytes((enc[i] ^ i) ^ key[i % klen] for i in range(len(enc)))
    if all(32 <= c < 127 for c in pt):
        print(klen, key, pt)
```

---

## 混合模式（x86-64 / x86）Stager

**模式：** 64 位 ELF 通过远返回（`retf`/`retfq`）跳入 32 位 blob，通常发生在反调试之后。

**识别：**
- 字节 `0xCB`（retf）或 `0xCA`（retf imm16），有时前面有 `0x48`（retfq）
- 32 位反汇编在紧凑循环中显示 SSE 操作（`psubb`、`pxor`、`paddb`）
- 计算跳转到 32 位区域

**陷阱：**
- `retf` 弹出 **6 个字节**：4 字节 EIP + 2 字节 CS（不是 8）
- 32 位 blob 可能依赖继承的 **XMM 状态** 和 **EFLAGS**
- 切换模拟器时缺少 XMM/flags 传递会导致输出错误

**绕过/模拟提示：**
1. 创建一个 UC_MODE_32 模拟器，复制内存 + GPR、**EFLAGS** 和 **XMM 寄存器**
2. 运行 32 位块，然后将内存 + 寄存器复制回 64 位
3. 如果反调试使用 `fork/ptrace` + 打补丁，则模拟父进程以记录 POKE，并在子进程中应用它们

---

## LLVM (Low Level Virtual Machine) 混淆（控制流平坦化）

### 模式
```c
while (1) {
    if (i == 0xA57D3848) { /* block */ }
    if (i != 0xA5AA2438) break;
    i = 0x39ABA8E6;  // Next state
}
```

### 反混淆
1. 用 GDB 脚本在 `je` 指令处下断点
2. 记录状态变量的值
3. 映射状态转换
4. 重建真正的控制流

**关键洞察：** 控制流平坦化用单个分发器 switch 替换结构化的 if/else/循环。状态变量是关键 -- 在运行时跟踪其值，从而重建原始控制流图，而无需静态对抗混淆。

---

## S-Box / 密钥流生成

### Fisher-Yates 洗牌（Xorshift32）
```python
def gen_sbox():
    sbox = list(range(256))
    state = SEED
    for i in range(255, -1, -1):
        state = ((state << 13) ^ state) & 0xffffffff
        state = ((state >> 17) ^ state) & 0xffffffff
        state = ((state << 5) ^ state) & 0xffffffff
        j = state % (i + 1) if i > 0 else 0
        sbox[i], sbox[j] = sbox[j], sbox[i]
    return sbox
```

### Xorshift64* 密钥流
```python
def gen_keystream():
    ks = []
    state = SEED_64
    mul = 0x2545f4914f6cdd1d
    for _ in range(256):
        state ^= (state >> 12)
        state ^= (state << 25)
        state ^= (state >> 27)
        state = (state * mul) & 0xffffffffffffffff
        ks.append((state >> 56) & 0xff)
    return ks
```

### 识别模式
- Xorshift32：移位 13、17、5（无乘法常数）
- Xorshift64*：移位 12、25、27，然后乘以 `0x2545f4914f6cdd1d`
- 另一个常见常数：`0x9e3779b97f4a7c15`（黄金比例）

**关键洞察：** 通过 Fisher-Yates 洗牌模式（从 255 向下计数循环，与 PRNG 选择的索引交换）识别 S-box 生成，通过 xorshift 常数识别密钥流生成器。一旦识别出 PRNG 家族，算法就完全由其种子决定。

---

## SECCOMP/BPF 过滤器分析

```bash
seccomp-tools dump ./binary
```

### BPF 分析
- `A = sys_number` 后跟比较操作
- 内存操作为 `mem[N] = A`、`A = mem[N]`
- 映射为约束方程，用 z3 求解

```python
from z3 import *
flag = [BitVec(f'c{i}', 32) for i in range(14)]
s = Solver()
s.add(flag[0] >= 0x20, flag[0] < 0x7f)
# Add constraints from filter
if s.check() == sat:
    m = s.model()
    print(''.join(chr(m[c].as_long()) for c in flag))
```

**关键洞察：** SECCOMP（Secure Computing Mode）过滤器将 flag 校验编码为对系统调用参数进行操作的 BPF 字节码。用 `seccomp-tools` 转储过滤器，将比较和内存操作转换为 z3 约束，并求解 flag，而无需运行二进制。

---

## 异常处理器混淆

### RtlInstallFunctionTableCallback
- 动态异常处理器注册
- 处理器安装新处理器，修改代码
- 使用 x64dbg 并在异常处理器处下断点

### 向量化异常处理器（VEH）
- `AddVectoredExceptionHandler` 安装处理器
- 处理器解密异常地址处的代码
- 单步执行，转储解密后的代码

**关键洞察：** 基于异常处理器的混淆将真正的控制流隐藏在由故意故障触发的 SEH/VEH 处理器中。在异常处理器内部而不是在触发故障的指令处下断点，以跟踪实际执行路径。

---

## 内存转储分析

### 当二进制转储内存时
- 检查是否读取 `/proc/self/maps`
- 检查是否读取 `/proc/self/mem`
- 堆数据通常附加在转储末尾

### 已知明文攻击
```python
prologue = bytes([0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5])
encrypted = data[func_offset:func_offset+8]
partial_key = bytes(a ^ b for a, b in zip(encrypted, prologue))
```

**关键洞察：** 当二进制读取 `/proc/self/mem` 或 `/proc/self/maps` 时，它正在转储自己的内存 -- 可能是在加密之后。使用已知的函数序言（`endbr64; push rbp; mov rbp, rsp`）作为已知明文，从加密转储中恢复 XOR 密钥。

---

## 逐字节统一变换

**模式：** 输出缓冲区独立地依赖每个输入字节（无跨字节耦合）。

**检测：**
- 改变一个输入位置 → 只有一个输出位置变化
- 用单个字节填充输入 → 输出缓冲区变为常量

**求解：**
1. 对每个字节值 0..255，用重复的该字节运行程序
2. 记录输出字节 → 构建映射和逆映射
3. 对静态目标字节应用逆映射以恢复 flag

---

## x86-64 陷阱

### 符号扩展
```python
esi = 0xffffffc7  # NOT -57

# For XOR: low byte only
esi_xor = esi & 0xff  # 0xc7

# For addition: full 32-bit with overflow
r12 = (r13 + esi) & 0xffffffff
```

### 循环边界状态更新
汇编常常将状态更新拆分到循环边界两侧：
```asm
    jmp loop_middle        ; First iteration in middle!

loop_top:                   ; State for iterations 2+
    mov  r13, sbox[a & 0xf]
    ; Uses OLD 'a', not new!

loop_middle:
    ; Main computation
    inc  a
    jne  loop_top
```

**关键洞察：** 反编译器经常搞错 x86-64 符号扩展和循环边界状态更新。对于涉及 `movsx`/`cdqe` 的操作，始终将反编译输出与原始汇编进行对照验证，并检查循环变量在每次迭代中是在使用之前还是之后更新。

---

## 自定义混淆函数逆向

**模式（Flag Appraisal）：** 二进制每次用中间状态混淆 2 字节输入，然后与静态目标比较。

**方法：**
1. 从 `.rodata` 节提取静态目标字节
2. 理解混淆逻辑：使用运行中的状态值处理字节对
3. 编写逆函数（逆序处理，撤销每个操作）
4. 将目标字节输入逆函数 → 恢复 flag

**关键洞察：** 当二进制使用运行状态成对混淆输入并与静态目标比较时，从 `.rodata` 提取目标并编写逆函数。按逆序处理目标字节，逐个撤销操作，以恢复原始输入。

---

## 基于位置的变换逆向

**模式（PascalCTF 2026）：** 二进制通过加上/减去位置索引来变换输入。

**逆向：**
```python
expected = [...]  # Extract from .rodata
flag = ''
for i, b in enumerate(expected):
    if i % 2 == 0:
        flag += chr(b - i)   # Even: input = output - i
    else:
        flag += chr(b + i)   # Odd: input = output + i
```

---

## 十六进制编码字符串比较

**模式（Spider's Curse）：** 输入转换为十六进制，与十六进制常量比较。

**快速求解：** 从 strings/Ghidra 提取十六进制常量，然后解码：
```bash
echo "4d65746143..." | xxd -r -p
```

---

## 基于信号的二进制探索

**模式（Signal Signal Little Star）：** 二进制使用 UNIX 信号作为二叉树导航机制。

**识别：**
- 多个 `sigaction()` 调用，带有 `SA_SIGINFO`
- `sigaltstack()` 设置（备用信号栈）
- 处理器解码嵌入的 payload，安装下一对信号
- 两种类型：Node（安装子节点）与 Leaf（打印消息 + 退出）

**求解方法：**
1. 对 `sigaction` 使用 `LD_PRELOAD` hook 来记录信号安装
2. 通过发送信号在二叉树中进行 DFS
3. 在每个阶段观察安装了哪 2 个信号
4. 发送一个信号，检查程序是退出（叶子）还是再安装 2 个（节点）
5. 如果是错误的叶子，回溯并尝试兄弟节点

```c
// LD_PRELOAD interposer to log sigaction calls
int sigaction(int signum, const struct sigaction *act, ...) {
    if (act && (act->sa_flags & SA_SIGINFO))
        log("SET %d SA_SIGINFO=1\n", signum);
    return real_sigaction(signum, act, oldact);
}
```

关于恶意软件修补、多阶段 shellcode、时序/信号 oracle 以及 CTF writeup 技巧，请参阅 [patterns-runtime.md](patterns-runtime.md)。
