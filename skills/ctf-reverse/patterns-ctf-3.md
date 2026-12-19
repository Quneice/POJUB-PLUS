# CTF 逆向 - 竞赛特定模式（第 3 部分）

## 目录
- [Z3 求解单行 Python 布尔电路 (BearCatCTF 2026)](#z3-for-single-line-python-boolean-circuit-bearcatctf-2026)
- [滑动窗口 popcount 差分传播 (BearCatCTF 2026)](#sliding-window-popcount-differential-propagation-bearcatctf-2026)
- [通过 ioctl 从键盘 LED 获取摩尔斯电码 (PlaidCTF 2013)](#morse-code-from-keyboard-leds-via-ioctl-plaidctf-2013)
- [C++ 析构函数隐藏校验 (Defcamp 2015)](#c-destructor-hidden-validation-defcamp-2015)
- [系统调用副作用导致的内存破坏 (Hack.lu 2015)](#syscall-side-effect-memory-corruption-hacklu-2015)
- [MFC 对话框事件处理函数定位 (WhiteHat 2015)](#mfc-dialog-event-handler-location-whitehat-2015)
- [VM 顺序密钥链暴力破解 (Midnight Flag 2026)](#vm-sequential-key-chain-brute-force-midnight-flag-2026)
- [无终止符的 Burrows-Wheeler 变换求逆 (ASIS CTF Finals 2016)](#burrows-wheeler-transform-inversion-without-terminator-asis-ctf-finals-2016)
- [利用 OpenType 字体连字隐藏信息 (Hack The Vote 2016)](#opentype-font-ligature-exploitation-for-hidden-messages-hack-the-vote-2016)
- [带自修改代码的 GLSL 着色器 VM (ApoorvCTF 2026)](#glsl-shader-vm-with-self-modifying-code-apoorvctf-2026)
- [作为密码学状态的指令计数器 (MetaCTF Flash 2026)](#instruction-counter-as-cryptographic-state-metactf-flash-2026)
- [带符号整数溢出的线程竞态条件 (Codegate 2017)](#thread-race-condition-with-signed-integer-overflow-codegate-2017)
- [结合 ROM 符号映射表的 ESP32/Xtensa 固件逆向 (Insomni'hack 2017)](#esp32xtensa-firmware-reversing-with-rom-symbol-map-insomnihack-2017)
- [通过 objdump 模式提取实现批量 crackme 自动化 (DEF CON 2017)](#batch-crackme-automation-via-objdump-pattern-extraction-def-con-2017)
- [Fork + Pipe + 死分支反分析 (RCTF 2017)](#fork--pipe--dead-branch-anti-analysis-rctf-2017)
- [基于日期的密钥与时间锁二进制 (Hack.lu 2017)](#time-locked-binary-with-date-based-key-hacklu-2017)
- [图像像素中的 ARM 代码经 UnicornJS 执行 (Hack.lu 2017)](#arm-code-in-image-pixels-via-unicornjs-hacklu-2017)
- [x86 16 位 MBR psadbw 约束求解 (CSAW 2017)](#x86-16-bit-mbr-psadbw-constraint-solving-csaw-2017)
- [通过反转 Sigmoid 层反演 TensorFlow DNN (N1CTF 2018)](#tensorflow-dnn-inversion-by-inverting-sigmoid-layers-n1ctf-2018)
- [通过 JIT 编译为 x64 汇编分析 BPF 过滤器 (Midnight Sun CTF 2018)](#bpf-filter-analysis-via-jit-compilation-to-x64-assembly-midnight-sun-ctf-2018)
- [单字节 XOR ROM 去混淆扫描 (X-MAS CTF 2018)](#single-byte-xor-rom-deobfuscation-sweep-x-mas-ctf-2018)
- [WebKit Array.slice 越界 CVE-2016-4622 (Codegate 2019)](#webkit-arrayslice-oob-cve-2016-4622-codegate-2019)
- [带矩阵查找密码的多模数 CRT 密钥生成 (Pragyan CTF 2019)](#multi-modulus-crt-keygen-with-matrix-lookup-password-pragyan-ctf-2019)

---

## Z3 求解单行 Python 布尔电路 (BearCatCTF 2026)

**模式（Captain Morgan）：** 单行 Python（2000+ 个分号）通过海象运算符链将输入分解为大端整数来校验 flag，位运算构成布尔电路。

**识别特征：**
- 单行 Python，语句之间用分号分隔
- 海象运算符 `:=` 链：`(x := expr)`
- 混淆的 XOR：`(x | i) & ~(x & i)` 而不是 `x ^ i`
- 输入被视为单个大整数，通过移位分解

**Z3 解法：**
```python
from z3 import *

n_bytes = 29  # Flag length
ari = BitVec('ari', n_bytes * 8)

# Parse semicolon-separated statements
# Model walrus chains as LShR(ari, shift_amount)
# Evaluate boolean expressions symbolically
# Final assertion: result_var == 0

s = Solver()
s.add(bfu == 0)  # Final validation variable
if s.check() == sat:
    m = s.model()
    val = m[ari].as_long()
    flag = val.to_bytes(n_bytes, 'big').decode('ascii')
```

**关键洞察：** 单行 Python 混淆在输入位上构建了一个布尔电路。海象运算符链只是变量赋值——按分号拆分，并将每条语句符号化地转换为 Z3 表达式。混淆的 XOR `(a | b) & ~(a & b)` 其实就是 `a ^ b`。Z3 能在不到一秒内求解这类电路。查找 `__builtins__` 访问或 `ord()`/`chr()` 调用，以识别输入到整数的转换。

**检测：** 单行 Python，包含 1000+ 个分号、海象运算符、位运算，并在最后与 0 或 True 比较。

---

## 滑动窗口 popcount 差分传播 (BearCatCTF 2026)

**模式（Treasure Hunt 4）：** 二进制程序对输入位上每个 16 位滑动窗口的位置，通过期望的 popcount（置位比特数）来校验输入。

**差分传播：**
当窗口滑动 1 位时：
```text
popcount(window[i+1]) - popcount(window[i]) = bit[i+16] - bit[i]
```
因此：`bit[i+16] = bit[i] + (data[i+1] - data[i])`

```python
expected = [...]  # 337 expected popcount values
total_bits = 337 + 15  # = 352

# Brute-force the initial 16-bit window (must have popcount = expected[0])
for start_val in range(0x10000):
    if bin(start_val).count('1') != expected[0]:
        continue

    bits = [0] * total_bits
    for j in range(16):
        bits[j] = (start_val >> (15 - j)) & 1

    valid = True
    for i in range(len(expected) - 1):
        new_bit = bits[i] + (expected[i + 1] - expected[i])
        if new_bit not in (0, 1):
            valid = False
            break
        bits[i + 16] = new_bit

    if valid:
        # Convert bits to bytes
        flag_bytes = bytes(int(''.join(map(str, bits[i:i+8])), 2)
                          for i in range(0, total_bits, 8))
        if b'BCCTF' in flag_bytes or flag_bytes[:5].isascii():
            print(flag_bytes.decode(errors='replace'))
            break
```

**关键洞察：** 滑动窗口的 popcount 差分构成了递推关系：每个新比特由 16 位之前的比特加上 popcount 差值决定。只有前 16 位是自由的（受初始 popcount 约束）。暴力枚举约 4000–8000 个有效初始窗口——对每个窗口，整个比特序列都是确定的。运行时间不到一秒。

**检测：** 二进制程序对固定大小窗口计算 popcount/汉明重量。期望值数组长度约等于 input_bits - window_size + 1。数组中的值是小整数（0 到 window_size）。

---

---

## 通过 ioctl 从键盘 LED 获取摩尔斯电码 (PlaidCTF 2013)

**模式：** 二进制程序使用 `ioctl(fd, KDSETLED, value)` 让键盘 LED（Num/Caps/Scroll Lock）闪烁。闪烁时序模式编码摩尔斯电码。

```bash
# Step 1: Bypass ptrace anti-debug
# Patch ptrace call at offset with NOP (0x90)
python3 -c "
data = open('binary','rb').read()
data = data[:0x72b] + b'\x90'*5 + data[0x730:]  # NOP the ptrace call
open('patched','wb').write(data)
"

# Step 2: Run under strace, capture ioctl calls
strace -e ioctl ./patched 2>&1 | grep KDSETLED > leds.txt

# Step 3: Decode timing patterns
# Short blink (250ms) = dit (.), long blink (750ms) = dah (-)
# Inter-character pause = 3x, inter-word pause = 7x
```

```python
# Parse strace output to extract Morse
import re
morse_map = {'.-':'A', '-...':'B', '-.-.':'C', '-..':'D', '.':'E',
             '..-.':'F', '--.':'G', '....':'H', '..':'I', '.---':'J',
             '-.-':'K', '.-..':'L', '--':'M', '-.':'N', '---':'O',
             '.--.':'P', '--.-':'Q', '.-.':'R', '...':'S', '-':'T',
             '..-':'U', '...-':'V', '.--':'W', '-..-':'X', '-.--':'Y',
             '--..':'Z', '-----':'0', '.----':'1'}
# Map LED on-durations to dots/dashes, group by pauses
```

**关键洞察：** `KDSETLED` 控制 Linux 上的物理键盘 LED（`/dev/console`）。二进制程序必须具有控制台访问权限才能运行。使用 `strace -e ioctl` 捕获所有 LED 状态变化，无需物理观察。调用之间的时间间隔决定点（dit）与划（dah）。

---

## C++ 析构函数隐藏校验 (Defcamp 2015)

校验逻辑可能隐藏在 `main()` 返回后才执行的 C++ 析构函数中。`__cxa_atexit` 机制负责注册析构回调：

1. **定位析构函数：** 搜索 `__cxa_atexit` 调用，位于 `.init_array`/构造函数区段中
2. **静态分析：** 识别其析构函数执行 flag 校验的全局对象
3. **动态验证：** 在 `__cxa_finalize` 上设置断点，跟踪 main 之后的执行

```asm
# In IDA/Ghidra: look for atexit registrations
__cxa_atexit(destructor_func, object_ptr, dso_handle);

# Destructor contains actual validation:
# - Regex pattern matching on 4-byte blocks (8 sequential checks)
# - Arithmetic: v2 += -3 * s[i] + 36 + (s[i] ^ 0x2FCFBA)
# - Modular verification of accumulated sum
```

**关键洞察：** 当 `main()` 看起来很简单或不完整时，检查全局/静态 C++ 对象的析构函数。`.fini_array` 区段和 `__cxa_atexit` 注册项会暴露隐藏的 main 之后逻辑。

---

## 系统调用副作用导致的内存破坏 (Hack.lu 2015)

`rt_sigprocmask` 系统调用会向输出指针写入一个 `sigset_t` 结构。当输入解析传入的指针靠近安全关键变量时：

1. 某些输入字符（例如 `:` 到 `@` 范围，值 0x3A-0x40）会作为副作用触发 `rt_sigprocmask`
2. 该系统调用会将输出地址处的字节清零，而这些地址可能与相邻变量重叠
3. 在小端布局中，将相邻整数变量的最高有效字节（MSB）清零实际上会把它设为一个很小的值

```c
// Memory layout (no ASLR):
// 0x603390: input_buffer[4]
// 0x603394: security_check_var

// Input ':' triggers: rt_sigprocmask(SIG_BLOCK, NULL, (sigset_t*)0x603397, ...)
// This zeros bytes at 0x603397+, corrupting security_check_var's high bytes
```

**关键洞察：** 审计输入校验函数与系统调用的交互方式。十六进制转换例程中的字符到系统调用映射可能通过内核空间操作产生意外的内存写入。

---

## MFC 对话框事件处理函数定位 (WhiteHat 2015)

要定位 MFC（Microsoft Foundation Class）应用程序中的事件处理函数：

1. **在 SendMessageW 上设断点：** 在 `user32!SendMessageW` 上设置断点以拦截对话框消息
2. **筛选 WM_COMMAND：** 消息 ID 0x111 表示按钮点击和控件事件
3. **跟踪消息映射：** 沿着 MFC 消息分派路径 `CWnd::OnWndMsg` → `CCmdTarget::OnCmdMsg` → 处理函数 进行跟踪
4. **OnInitDialog：** 通常包含解密或校验初始化；由 WM_INITDIALOG (0x110) 触发

```asm
# WinDbg/x64dbg:
bp user32!SendMessageW ".if (poi(@esp+8)==0x111) {} .else {gc}"
# Or in IDA: find cross-references to AFX_MSGMAP_ENTRY structures
```

**关键洞察：** MFC 应用程序通过分派表路由消息。识别 `AFX_MSGMAP` 结构即可枚举所有已处理消息，无需运行时分析。

---

## VM 顺序密钥链暴力破解 (Midnight Flag 2026)

**模式（67）：** 自定义 VM 以 N 字节块校验输入。每个块的输出密钥作为下一个块的输入，从而阻止并行求解。单块搜索空间足够小，可暴力破解（3 字节块为 2^24）。

**识别迹象：**
- 带有 XOR 混淆操作码的字节码（所有字节与一个常量 XOR，产生看似 ASCII 的字节码）
- 迭代变换循环（xorshift + 乘法，重复 1000+ 次），使代数求逆不切实际
- CHECK 操作码，将累积状态与嵌入常量比较
- 包含重复字节码模式的大型 `.data` 区段

**求解方法：**
1. 解析字节码，提取 CHECK 值（每个块之后的期望密钥）
2. 按顺序对每个块暴力尝试输入字节，找到产生期望密钥的组合
3. 将 CHECK 值作为下一个块的密钥

```c
// OpenMP-parallelized per-block brute-force
uint32_t process(uint32_t val) {
    for (int i = 0; i < 1000; i++) {
        val ^= (val << 13);
        val ^= (val >> 17);
        val ^= (val << 5);
        val *= 0x2545f491;
    }
    return val;
}

int solve_block(uint32_t old_key, uint32_t expected_key, unsigned char *out) {
    int found = 0;
    #pragma omp parallel for shared(found)
    for (int v = 0; v < 0x1000000; v++) {
        if (found) continue;
        uint32_t input_val = ((v >> 16) << 16) | (v & 0xFF) | ((v >> 8 & 0xFF) << 8);
        uint32_t saved = input_val ^ old_key;
        uint32_t final_val = process(saved);
        if ((final_val ^ saved) == expected_key) {
            #pragma omp critical
            { if (!found) { out[0]=v>>16; out[1]=(v>>8)&0xFF; out[2]=v&0xFF; found=1; } }
        }
    }
    return found;
}
// Compile: gcc -O3 -march=native -fopenmp -o solve solve.c
```

**关键洞察：** 当变换被有意设计为不可逆（迭代哈希类函数）时，暴力破解就是预期解法。OpenMP 并行化至关重要——287 个块 × 16.7M 个候选，并行只需几分钟，单线程则需数小时。顺序密钥依赖意味着块必须按顺序求解，但每个单独块的搜索都是高度可并行的。

---

## 无终止符的 Burrows-Wheeler 变换求逆 (ASIS CTF Finals 2016)

对不含标准终止字符的二进制表示应用 BWT。需要通过尝试所有可能的原始字符串来暴力求逆。

```python
def bwt_inverse_bruteforce(bwt_string):
    """Invert BWT when no terminating character is present.
    Standard BWT inverse needs the terminator position.
    Without it, try all n possible rotations."""
    n = len(bwt_string)

    # Standard BWT inverse produces a table
    table = [''] * n
    for _ in range(n):
        table = sorted([bwt_string[i] + table[i] for i in range(n)])

    # Without terminator, all n rows are valid candidates
    # Filter by known constraints (e.g., starts with '1' for binary, matches XOR pattern)
    candidates = []
    for row in table:
        # Apply challenge-specific validation
        if is_valid_plaintext(row):
            candidates.append(row)

    return candidates

def bwt_with_xor_rounds(encrypted_hex, num_rounds):
    """Multi-round BWT with XOR key derived from round index"""
    data = bytes.fromhex(encrypted_hex)
    for round_idx in range(num_rounds - 1, -1, -1):
        # Each round: BWT on binary representation, then XOR with round-based key
        binary_str = ''.join(format(b, '08b') for b in data)
        candidates = bwt_inverse_bruteforce(binary_str)
        # Select candidate matching constraints (leading '1', trailing bit rule)
        data = select_valid_candidate(candidates, round_idx)
    return data
```

**关键洞察：** 标准 BWT 使用终止字符（如 '$'）标记原始字符串的位置。没有它时，BWT 求逆会生成 n 个候选（每个旋转一个）。使用领域特定约束（二进制格式、XOR 轮次结构、flag 前缀）来识别正确的候选。

---

## 利用 OpenType 字体连字隐藏信息 (Hack The Vote 2016)

带自定义 OpenType 连字的字体文件将可见字符映射到隐藏字形。GSUB（Glyph Substitution）表定义了这些映射。

```python
from fontTools.ttLib import TTFont

def decode_font_ligatures(font_path, encoded_text):
    """Extract ligature substitution table and decode message"""
    font = TTFont(font_path)

    # Extract GSUB table for ligature substitutions
    gsub = font['GSUB']

    # Navigate to ligature lookup
    ligature_map = {}
    for lookup in gsub.table.LookupList.Lookup:
        for subtable in lookup.SubTable:
            if hasattr(subtable, 'ligatures'):
                for glyph_name, ligatures in subtable.ligatures.items():
                    for lig in ligatures:
                        # Map: input sequence -> output glyph
                        input_seq = [glyph_name] + lig.Component
                        output = lig.LigGlyph
                        ligature_map[tuple(input_seq)] = output

    print("Ligature mappings found:")
    for inp, out in ligature_map.items():
        print(f"  {inp} -> {out}")

    # Alternative: convert TTF to XML for manual analysis
    # font.saveXML('font_dump.xml')
    # Search for <LigatureSubst> entries

# Command-line approach:
# pip install fonttools
# ttx font.otf  # converts to XML
# grep -A5 'LigatureSubst' font.ttx
```

**关键洞察：** 带 GSUB 连字表的自定义字体会创建一个密码：显示字符与其字形映射不同。`fonttools` 库的 `ttx` 命令可将字体转储为 XML，使连字替代表易于阅读。每个连字将一个输入字符序列映射到不同的输出字形。

---

## 带自修改代码的 GLSL 着色器 VM (ApoorvCTF 2026)

**模式（Draw Me）：** 一个 WebGL2 片元着色器在 256x256 RGBA 纹理上实现了图灵完备的 VM。该纹理既是程序内存，也是显示输出。

**纹理布局：**
- **第 0 行：** 寄存器（像素 0 = 指令指针，像素 1-32 = 通用寄存器）
- **第 1-127 行：** 程序内存（RGBA = opcode、arg1、arg2、arg3）
- **第 128-255 行：** VRAM（显示输出）

**操作码：** NOP(0)、SET(1)、ADD(2)、SUB(3)、XOR(4)、JMP(5)、JNZ(6)、VRAM-write(7)、STORE(8)、LOAD(9)。每帧 16 步。

**自修改代码：** 阶段 1（解密）使用 STORE 操作码对程序内存进行 XOR 修补，阶段 2（绘制）随后执行被修补后的程序。解密会在绘制代码运行之前用正确的像素颜色值覆盖 SET 指令。

**为何 GPU 渲染失败：** GPU 每帧并行运行所有像素，但着色器每帧每个像素只跟踪一个写入目标。每帧多次 VRAM 写入时只有最后一次保留——丢失 75%+ 的像素。类似地，并行解密期间 STORE 修补也会发生冲突。

**通过顺序模拟求解：**
```python
from PIL import Image
import numpy as np

img = Image.open('program.png').convert('RGBA')
state = np.array(img, dtype=np.int32).copy()
regs = [0] * 33

# Phase 1: Trace decryption — apply all STORE patches sequentially
x, y = start_x, start_y
while True:
    r, g, b, a = state[y][x]
    opcode = int(r)
    if opcode == 1: regs[g] = b & 255           # SET
    elif opcode == 4: regs[g] = regs[b] ^ regs[a]  # XOR
    elif opcode == 8:                              # STORE — patches program memory
        tx, ty = regs[g], regs[b]
        state[ty][tx] = [regs[a], regs[a+1], regs[a+2], regs[a+3]]
    elif opcode == 5: break                        # JMP to drawing phase
    x += 1
    if x > 255: x, y = 0, y + 1

# Phase 2: Execute drawing code — all VRAM writes preserved
vram = np.zeros((128, 256), dtype=np.uint8)
# ... trace with opcode 7 writing to vram[ty][tx] = color
Image.fromarray(vram, mode='L').save('output.png')
```

**关键洞察：** GLSL 着色器是图灵完备的，但 GPU 并行会导致写入冲突。自修改代码（STORE 修补）使问题更复杂——并行执行产生的修补会相互覆盖。用 Python 顺序模拟可恢复完整输出。program.png 文件本身就是字节码。

**检测：** WebGL/着色器挑战附带 PNG "程序" 文件，题目提示 "什么也渲染不出来" 或输出乱码。在 GLSL 源码中查找自定义操作码表。

---

## 作为密码学状态的指令计数器 (MetaCTF Flash 2026)

**模式（Who's Counting?）：** 手写汇编二进制使用一个专用寄存器（例如 `r12`）作为指令计数器，几乎每条指令之后都会自增。计数值参与对每个输入字节的 XOR、ROL 和乘法变换，使整个变换路径依赖于到达每个字节之前所执行的指令数量。

**识别特征：**
- 手写汇编（无编译器模式，寄存器使用不寻常）
- 一条仅在大多数指令之后自增的寄存器（`inc r12` 或 `add r12, 1`）
- 引用该计数器寄存器的变换（`xor rax, r12`、`rol al, cl`，其中 `cl` 来自计数器）
- 顺序处理字节的循环，状态向前传递

**求解方法：**
```python
# Byte-by-byte brute force with emulation
# Since each byte's transformation depends on the counter (which depends
# on all prior instructions), state is path-dependent.

from unicorn import *
from unicorn.x86_const import *

def try_byte(known_prefix, candidate_byte):
    """Emulate binary with known prefix + candidate, check output."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    # Map code, stack, data segments
    uc.mem_map(CODE_BASE, 0x10000)
    uc.mem_write(CODE_BASE, binary_code)
    uc.mem_map(STACK_BASE, 0x10000)
    uc.mem_map(DATA_BASE, 0x10000)

    # Write input: known_prefix + candidate
    test_input = known_prefix + bytes([candidate_byte])
    uc.mem_write(DATA_BASE, test_input + b'\x00' * (64 - len(test_input)))

    # Set up registers (rsp, rdi pointing to input, r12 = 0)
    uc.reg_write(UC_X86_REG_RSP, STACK_BASE + 0x8000)
    uc.reg_write(UC_X86_REG_R12, 0)  # instruction counter starts at 0

    try:
        uc.emu_start(CODE_BASE + ENTRY_OFFSET, CODE_BASE + EXIT_OFFSET)
        # Read transformed output, compare against expected
        output = uc.mem_read(OUTPUT_ADDR, len(test_input))
        return output[:len(test_input)] == expected[:len(test_input)]
    except:
        return False

# Recover flag byte by byte
flag = b''
for pos in range(FLAG_LEN):
    for b in range(256):
        if try_byte(flag, b):
            flag += bytes([b])
            print(f"Position {pos}: {chr(b)} -> {flag}")
            break
```

**关键洞察：** 当一个寄存器充当指令计数器并参与字节变换时，字节 N 的变换取决于处理字节 0 到 N-1 期间执行的确切指令数。这使得解析求逆不切实际，因为每个字节位置的计数值取决于经过所有先前字节的执行路径。结合完整模拟（Unicorn 或 GDB 脚本）的逐字节暴力破解是最可靠的方法——对每个位置尝试全部 256 个值，并保持正确前缀带来的状态。

**何时识别：** 二进制没有标准库调用，一致地使用不寻常寄存器，并出现一条只增的寄存器。每字节的变换涉及引用该计数器的操作（XOR、循环移位、乘法）。挑战名称暗示 "counting" 或 "instructions"。

**替代方法：**
- GDB 脚本：在每个字节变换后设置断点，比较输出
- 静态分析：手动统计指令以计算计数值，然后代数求逆变换（由于计数器累积，容易出错）

**参考：** MetaCTF Flash CTF 2026 "Who's Counting?"

---

## 带符号整数溢出的线程竞态条件 (Codegate 2017)

**模式（Hunting）：** 游戏二进制使用线程不安全的技能选择。攻击线程使用有符号比较检查 `skill_id <= 4`，然后短暂休眠后再施加伤害。在休眠期间切换到另一个技能。fireball 技能使用 `cdqe`（将 EAX 符号扩展为 RAX），把 `0xFFFFFFFF`（icesword 伤害）转换为有符号 64 位值 `-1`。对 boss 的 HP 执行减去 `-1` 的操作（HP 为 `0x7FFFFFFFFFFFFFFF`），会导致有符号溢出为负值，从而杀死 boss。

```python
# Race condition exploit:
# Thread A: select fireball (skill_id=2, passes <= 4 check)
# Thread A: sleeps for animation
# Main: switch to icesword (skill_id=5, damage=0xFFFFFFFF)
# Thread A: wakes, reads damage from icesword slot
# cdqe: 0xFFFFFFFF -> 0xFFFFFFFFFFFFFFFF (-1 signed)
# boss_hp -= (-1) -> boss_hp = 0x7FFFFFFFFFFFFFFF + 1 = negative -> dead

import time, threading
def race():
    select_skill(2)  # fireball - passes bounds check
    time.sleep(0.001)
    select_skill(5)  # icesword - race into damage calculation
```

**关键洞察：** `cdqe`（Convert Doubleword to Quadword Extension）将 32 位 EAX 符号扩展为 64 位 RAX。当攻击代码读取 32 位伤害值并对其进行符号扩展时，`0xFFFFFFFF` 变成 `-1`。减去负数相当于增加 HP，但如果 HP 已经是 `INT64_MAX`，加法就会溢出为负数，从而杀死目标。

---

## 结合 ROM 符号映射表的 ESP32/Xtensa 固件逆向 (Insomni'hack 2017)

**模式（Internet of Fail）：** ESP32 固件（Xtensa 架构）没有原生 IDA 支持。使用 radare2 和 ESP32 ROM 链接脚本（`esp32.rom.ld`）将函数地址映射到名称。与公开的 ESP32 HTTP 服务器源代码交叉引用，以识别密码校验逻辑，该逻辑由约 20 个作用于全局状态变量的条件 XOR 函数组成。

```bash
# Load ESP32 firmware in radare2
r2 -a xtensa -b 32 firmware.bin

# Apply ROM symbol map from ESP-IDF
# esp32.rom.ld maps addresses like:
# 0x40000000 = ets_printf
# 0x400013A0 = cache_Read_Enable
# Load as flags: . esp32.rom.ld.r2

# Identify HTTP request handler by cross-referencing
# with esp-idf/examples/protocols/http_server
# Look for URI handler registration patterns
```

**关键洞察：** ESP32 的 Xtensa 架构缺乏主流逆向工具支持，但 ESP-IDF SDK 提供了 ROM 链接脚本，将每个 ROM 函数地址映射到其名称。在 radare2 中将其作为符号加载即可立即解析数百个函数调用。与公开的 ESP-IDF 示例代码交叉引用，即使在 stripped 固件中也能识别应用层模式（HTTP 处理函数、WiFi 回调）。

---

## 通过 objdump 模式提取实现批量 crackme 自动化 (DEF CON 2017)

通过脚本化 `objdump` 提取比较值和算术运算，无需执行即可计算密钥，从而解决数百个结构相同的 crackme。

```bash
# Simple variant: extract CMP immediates directly
objdump -M intel -d $binary | grep -P "cmp\s+rdi" | \
    grep -oP "0x\w{1,2}" | xxd -r -p

# Complex variant: parse add/sub/cmp chains and reverse-compute
# Each binary: series of add/sub rdi,N then cmp rdi,target
# Reverse: start from target, undo operations in reverse order
python3 <<'EOF'
import subprocess, re, glob
for binary in sorted(glob.glob("crackmes/*")):
    asm = subprocess.check_output(["objdump", "-M", "intel", "-d", binary]).decode()
    ops = re.findall(r'(add|sub)\s+rdi,(0x\w+)', asm)
    target = int(re.search(r'cmp\s+rdi,(0x\w+)', asm).group(1), 16)
    # Reverse operations
    for op, val in reversed(ops):
        val = int(val, 16)
        target = (target - val) if op == 'add' else (target + val)
    print(chr(target & 0xff), end='')
EOF
```

**关键洞察：** 批量 crackme 挑战（数百到数千个二进制）结构相同，仅每二进制常量不同。编写脚本解析 `objdump` 反汇编以提取立即数和算术序列，然后代数反推密钥。无需执行或模拟。

---

## Fork + Pipe + 死分支反分析 (RCTF 2017)

二进制使用 fork/pipe IPC：父进程写入数据后退出，子进程从管道读取并继续。关键校验位于死分支（恒假比较）中，需要打补丁才能到达。

```bash
# Detection: fork() + pipe() + read()/write() in main
# The child process reads from pipe, needs to know its own PID

# Dead branch pattern:
# cmp DWORD PTR [ebp-0xc], 0x1  ; compares 0 with 1, always false
# je  real_flag_computation      ; never taken

# Patch: change comparison value from 0x1 to 0x0
# Find: 83 7d f4 01 → change to: 83 7d f4 00
python3 -c "
data = open('binary','rb').read()
data = data.replace(b'\x83\x7d\xf4\x01', b'\x83\x7d\xf4\x00')
open('binary_patched','wb').write(data)
"
```

**关键洞察：** Fork+pipe 建立父子关系，父进程提供数据后退出。死分支（始终为假的比较）隐藏了真正的校验逻辑。`strace` 可揭示 fork/pipe/read 模式；修改比较常量即可到达隐藏代码路径。

---

---

## 基于日期的密钥与时间锁二进制 (Hack.lu 2017)

二进制读取系统日期，仅特定日期（例如 2012 年 12 月 21 日）才正确执行。日期常量在二进制中以 Unix 时间戳或结构化日期比较的形式出现。

**检测：** 查找与落在可识别日期范围内的大整数常量的比较（Unix 时间戳：2012 ≈ 1.35B，2017 ≈ 1.5B）。文化意义也有帮助：末日日期、CTF 发布日期、历史事件。

```bash
# Set system clock to the required date
sudo date -s "2012-12-21 00:00:00"
./binary

# Or use faketime to avoid system-wide change
LD_PRELOAD=/usr/lib/faketime/libfaketime.so.1 FAKETIME="2012-12-21 00:00:00" ./binary

# Restore system time afterward
sudo ntpdate pool.ntp.org
```

**在 IDA/Ghidra 中：** 搜索 `time()` 或 `localtime()` 调用。需要关注的 `tm` 结构字段：`tm_year`（自 1900 年起的年数）、`tm_mon`（从 0 开始）、`tm_mday`。

**关键洞察：** 基于时间的密钥使用具有文化意义的日期。在逆向代码中始终检查日期比较，并在尝试更深入分析之前尝试设置系统时钟或使用 faketime。

**参考：** Hack.lu CTF 2017

---

## 图像像素中的 ARM 代码经 UnicornJS 执行 (Hack.lu 2017)

JavaScript 挑战将 ARM 字节码嵌入图像像素数据中。图像以 base64 编码存在于 HTML/JS 源码中。像素的 RGBA 值编码 ARM 指令。捆绑的 UnicornJS 库（JavaScript 实现的 ARM CPU 模拟器）提取并执行该字节码。

**识别流程：**
1. 在 JS 源码中找到 base64 数据块 → 解码 → PNG/BMP 文件
2. 识别 UnicornJS 导入（`unicorn.js`、`uc.js` 或类似）→ 确认 ARM 模拟
3. 像素提取循环：按光栅顺序拼接的 RGBA 字节构成 ARM 指令流
4. 将提取的字节输入 ARM 反汇编器

```python
from PIL import Image
import capstone

img = Image.open('decoded.png').convert('RGBA')
pixels = list(img.getdata())

# Extract ARM bytecode from pixel data (4 bytes per pixel: R, G, B, A)
arm_code = bytes([channel for pixel in pixels for channel in pixel])

# Disassemble as ARM Thumb or ARM32
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
for insn in md.disasm(arm_code, 0x0):
    print(f"0x{insn.address:04x}: {insn.mnemonic} {insn.op_str}")
```

**关键洞察：** 多层混淆：ARM 代码位于图像像素中，经 base64 编码，运行时通过 UnicornJS 模拟。先识别模拟器库以确定要逆向的 ISA——库名称会揭示架构。

**参考：** Hack.lu CTF 2017

---

## x86 16 位 MBR psadbw 约束求解 (CSAW 2017)

可引导 MBR 在 xmm 寄存器上使用 SSE2 `psadbw`（Packed Sum of Absolute Differences of Bytes）校验 flag。每次迭代掩码 2 个输入字节，对已知常量计算 `psadbw`，并将和与期望值比较。

**`psadbw` 语义：**
```asm
psadbw xmm0, xmm1
; For each of 8 byte pairs: sum += |xmm0[i] - xmm1[i]|
; Result stored as 16-bit integer in low qword of xmm0
```

这会生成绝对差之和方程：
```text
|a[0] - k[0]| + |a[1] - k[1]| + ... + |a[7] - k[7]| = C
```

**求解方法：**
```python
import numpy as np
from itertools import product

# For each 2-byte masked group, extract the constants and expected sum
# Equations are not purely linear (absolute value), but printable ASCII
# constrains each byte to [0x20, 0x7e], limiting brute-force space

def solve_psadbw_group(known_constants, expected_sum, printable_range=(0x20, 0x7e)):
    """Brute-force 2 unknown bytes given sum-of-abs-diff constraint."""
    solutions = []
    for a, b in product(range(*printable_range), repeat=2):
        pair = [a, b]
        sad = sum(abs(pair[i] - known_constants[i]) for i in range(len(pair)))
        if sad == expected_sum:
            solutions.append(bytes([a, b]))
    return solutions

# For ambiguous cases with multiple solutions: apply additional constraints
# (flag format prefix, character frequency, subsequent iterations)
```

**关键洞察：** `psadbw` 生成绝对差之和方程——并非纯线性，但当字节限制为可打印 ASCII 时可用约束暴力破解求解。每个 2 字节组相互独立，每组搜索空间保持在 95^2 = ~9000 个候选。

**参考：** CSAW CTF 2017

---

## 通过反转 Sigmoid 层反演 TensorFlow DNN (N1CTF 2018)

**模式：** 二进制实现了一个带 sigmoid 激活的 5 层深度神经网络。输入（flag 字符）在送入网络前被变换为 `1.0/char_value`。从二进制中提取权重和偏置，然后逐层计算逆：应用逆 sigmoid、减去偏置、乘以权重矩阵的逆。

```python
import numpy as np

def sigmoid_inv(x):
    return -np.log(1.0/x - 1.0)

# Invert layer by layer from output to input
v = target_output
for i in range(num_layers - 1, -1, -1):
    v = np.dot(sigmoid_inv(v) - biases[i], np.linalg.inv(weights[i]))

# Input was 1.0/char, so flag chars are the multiplicative inverse
flag = ''.join(chr(int(round(1.0 / v[j]))) for j in range(len(v)))
```

**关键洞察：** 带可逆激活函数（sigmoid、tanh）和方阵权重矩阵的神经网络可以在数学上逐层求逆。应用逆 sigmoid、减去偏置、乘以权重矩阵的逆。注意输入变换（如 1/x）也必须求逆。

**检测：** 使用 TensorFlow 或自定义 DNN 实现的二进制。查找 sigmoid/tanh 调用、矩阵乘法以及 `.rodata` 中硬编码的浮点数组（权重/偏置）。方阵权重矩阵（N x N）表明网络可逆。

**参考：** N1CTF 2018

---

## 通过 JIT 编译为 x64 汇编分析 BPF 过滤器 (Midnight Sun CTF 2018)

**模式：** 二进制创建原始套接字并附加 BPF（Berkeley Packet Filter）。当标准 BPF 反汇编器无法产生可读输出时，启用内核的 BPF JIT 编译器将 BPF 字节码转换为原生 x64 汇编，然后从 dmesg 读取编译后的代码。

```bash
# Enable BPF JIT compilation
echo 1 > /proc/sys/net/core/bpf_jit_enable

# Run the binary, then read JIT-compiled BPF from kernel log
dmesg | grep -A 100 "flen="

# Analysis revealed: expects DNS TXT query on UDP port 3333
dig @target -p 3333 'M4d!bKn3~l' TXT
```

**关键洞察：** Linux 可将 BPF 过滤器 JIT 编译为原生 x64 机器码。当标准 BPF 反汇编器失败或输出不可读时，启用 `bpf_jit_enable` 并从 dmesg 读取编译后的汇编。原生代码通常比 BPF 字节码更易理解。

**检测：** 使用 `setsockopt` 并指定 `SO_ATTACH_FILTER`、创建原始套接字（`socket(AF_PACKET, ...)`）或嵌入 `struct sock_fprog` 结构的二进制。BPF 程序表现为 `struct sock_filter` 数组（每项 8 字节：opcode、jt、jf、k）。

**参考：** Midnight Sun CTF 2018

---

## 单字节 XOR ROM 去混淆扫描 (X-MAS CTF 2018)

**模式：** 一个大型不透明数据块（GBA ROM、固件、游戏二进制）无法被 `binwalk`/`file` 识别。遍历全部 256 个单字节 XOR 密钥，对输出重新运行 `file` + `strings`；正确的密钥会显现可识别的 magic/签名。

```bash
for i in $(seq 0 255); do
  python3 -c "
import sys
k = $i
d = open('blob.bin','rb').read()
open(f'xor_{k}','wb').write(bytes(b^k for b in d))" 
  file "xor_$i" | grep -v data
done
strings "xor_0x42" | grep -i "POKEMON\|ELF\|MZ"
```

**关键洞察：** 暴力枚举 256 个 XOR 密钥只需几秒，可破解任何单字节 XOR 打包器。在假设是自定义算法之前始终运行这一扫描；在输出中寻找格式 magic（`ELF`、`PK`、`MZ`、`PDF-`、ROM 名称字符串）。

**参考：** X-MAS CTF 2018 — Unown Gift，writeup 12665

---

## WebKit Array.slice 越界 CVE-2016-4622 (Codegate 2019)

**模式：** 挑战提供 WebKit 二进制，其中 `isJSArray(thisObj) && length == toLength(...)` 边界检查在 `ArrayPrototype.cpp` 内被注释掉。`Array.prototype.slice` 随后读取越过后备存储，导致越界访问相邻 JS 对象。串联 Saelo 的 `addrof` / `fakeobj` 原语以在 JS 堆中获得任意读写，然后通过伪造的 `StructureID` 转向原生代码。

```javascript
let oob = new Array(8);
let victim = {a: 1};
let leak = oob.slice(-1, oob.length + 16)[0];  // reads past backing store
```

**关键洞察：** 任何修补掉安全检查的 JIT/引擎挑战几乎总是暴露经典的浏览器 CVE 原语。将 vendored 源码与上游 `ArrayPrototype.cpp`、`JSArray.cpp` 和 `JITOperations.cpp` 对比，查找被移除的 `if`/`assert` 语句——那就是漏洞所在。

**参考：** Codegate CTF 2019 — Butterfree，writeup 12902

---

## 带矩阵查找密码的多模数 CRT 密钥生成 (Pragyan CTF 2019)

**模式（Super Secure Vault）：** `main` 要求输入一个数字 `key`（<= 30 位），并针对五个独立的模方程进行校验，这些方程来自将硬编码的大数 `N = "27644437104591489104652716127"` 切分为 `[27644437, 10459, 1489, 1046527, 16127]`：

```
key mod 27644437 == 213
key mod 10459    == 229
key mod 1489     == 25
key mod 1046527  == 83
key mod 16127    == 135
```

五个模数两两互质，因此中国剩余定理可得出最小有效 `key = 3087629750608333480917556`。在 `scanf` 之后，`func2(password, key, N)` 将 `key + N + "80"` 拼接为 `v12`，然后针对 10000 字节的查找表校验每个密码字节：

```python
# Round 1: index = 100*(10*d0 + d1) + 10*d_mid + d_mid+1
# Round 2: index = 100*((10*d0+d1)**2 % 97) + ((10*d_mid+d_mid+1)**2 % 97)
password = b""
v8, v10 = 0, len(v12) // 2
while v8 < len(v12) // 2:
    idx = 100 * (10*v12[v8] + v12[v8+1]) + 10*v12[v10] + v12[v10+1]
    password += bytes([matrix[idx]]); v8 += 2; v10 += 2
v9, v11 = 0, len(v12) // 2
while v9 < len(v12) // 2:
    a = 10*v12[v9] + v12[v9+1]; b = 10*v12[v11] + v12[v11+1]
    password += bytes([matrix[100*(a*a % 97) + b*b % 97]])
    v9 += 2; v11 += 2
```

CRT（通过 `sympy.ntheory.modular.crt` 或手写 `mul_inv` 例程）加上从二进制中导出的 `matrix` 可复现 flag `pctf{R3v3rS1Ng_#s_h311_L0t_Of_Fun}`。

**关键洞察：** 五个互质模数在其乘积（~4.7e19）的模下唯一确定密钥，而该乘积适合 30 位输入——应选取最小代表值而非暴力破解，否则会在 100k+ 个同样有效但丑陋的密钥上浪费数小时。第二阶段看起来复杂，实际上只是静态表上的一对固定索引生成函数；导出一次该表后，两轮都变成直接的数组读取。

**参考：** Pragyan CTF 2019 — Super Secure Vault，writeup 13760

---

另见：[patterns-ctf.md](patterns-ctf.md) 第 1 部分，[patterns-ctf-2.md](patterns-ctf-2.md) 第 2 部分（多层自解密二进制、嵌入式 ZIP+XOR 许可、栈字符串去混淆、前缀哈希暴力破解、CVP/LLL 格、决策树混淆、GF(2^8) 高斯消元）。
