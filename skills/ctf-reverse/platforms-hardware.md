# CTF 逆向 - 硬件与高级架构逆向

HD44780 LCD GPIO 重建、RISC-V 高级扩展与调试、ARM64/AArch64 逆向与利用。

## 目录
- [HD44780 LCD 控制器 GPIO 重建（32C3 2015）](#hd44780-lcd-controller-gpio-reconstruction-32c3-2015)
- [RISC-V（高级）](#risc-v-advanced)
  - [自定义扩展](#custom-extensions)
  - [特权模式](#privileged-modes)
  - [RISC-V 调试](#risc-v-debugging)
- [ARM64/AArch64 逆向与利用](#arm64aarch64-reversing-and-exploitation)
- [MIPS64 Cavium OCTEON 协处理器 2 加密（SEC-T CTF 2017）](#mips64-cavium-octeon-coprocessor-2-crypto-sec-t-ctf-2017)
- [EFM32 ARM 微控制器 MMIO AES（SEC-T CTF 2017）](#efm32-arm-microcontroller-mmio-aes-sec-t-ctf-2017)
- [使用 QEMU + GDB 逆向 MBR/Bootloader（Square CTF 2017）](#mbrbootloader-reversing-with-qemu--gdb-square-ctf-2017)
- [在 bgb 调试器中分析 Game Boy ROM Z80（Square CTF 2017）](#game-boy-rom-z80-analysis-in-bgb-debugger-square-ctf-2017)
- [通过 ioctl + KVM_EXIT_HLT 块链进行 KVM Guest 分析（CSAW 2018）](#kvm-guest-analysis-via-ioctl--kvm_exit_hlt-block-chaining-csaw-2018)
- [Coreboot ROM XOR 对位翻转地址发现（Hack.lu 2018）](#coreboot-rom-xor-pair-bit-flip-address-discovery-hacklu-2018)

---

## HD44780 LCD 控制器 GPIO 重建（32C3 2015）

从原始 Raspberry Pi GPIO 记录中恢复 HD44780 LCD 上显示的文本：

1. **识别信号线：** 将 GPIO 引脚映射到 HD44780 信号（RS、CLK、D4-D7 用于 4 位模式）
2. **时钟边沿检测：** 在时钟下降沿（1->0 跳变）采样数据线
3. **半字节组装：** 将两个 4 位采样组合为一个 8 位命令/数据字节
4. **DRAM 地址映射：** HD44780 对多行显示使用不连续寻址：
   - 第 0 行：0x00-0x27
   - 第 1 行：0x40-0x67
   - 第 2 行：0x14-0x3B
   - 第 3 行：0x54-0x7B

```python
display = [' '] * 80  # 4 lines x 20 chars
cursor = 0

for timestamp, gpio_state in sorted(gpio_log):
    if falling_edge(gpio_state, CLK_PIN):
        nibble = extract_data_bits(gpio_state)
        byte = assemble_nibble(nibble)  # Two nibbles per byte
        if rs_high(gpio_state):  # RS=1: data write
            display[dram_to_position(cursor)] = chr(byte)
            cursor += 1
        else:  # RS=0: command (set cursor, clear, etc.)
            cursor = parse_command(byte)
```

**关键洞察：** GPIO 引脚到信号的映射很少被文档化；通过寻找跳变最多的引脚来识别 CLK，通过与数据模式的相关性（交替的命令/数据阶段）来识别 RS。

---

## RISC-V（高级）

除基础反汇编之外（见 [tools.md](tools.md#risc-v-binary-analysis-ehax-2026)）：

### 自定义扩展

```text
Bitmanip extensions (Zbb, Zbc, Zbs):
  clz, ctz, cpop         -> count leading/trailing zeros, popcount
  orc.b, rev8            -> byte-level bit manipulation
  andn, orn, xnor        -> negated logic operations
  clmul, clmulh, clmulr  -> carry-less multiplication (crypto)
  bset, bclr, binv, bext -> single-bit operations

Crypto extensions (Zk*):
  aes32esi, aes32dsmi     -> AES round operations
  sha256sig0, sha512sum0  -> SHA hash acceleration
  sm3p0, sm4ed            -> Chinese crypto standards
```

### 特权模式

```text
Machine mode (M):  Highest privilege, firmware/bootloader
Supervisor mode (S): OS kernel
User mode (U):      Applications

CSR registers to watch:
  mstatus/sstatus    -> privilege level, interrupt enable
  mtvec/stvec       -> trap handler address
  mepc/sepc         -> exception return address
  mcause/scause     -> trap cause
  satp              -> page table root (virtual memory)
```

### RISC-V 调试

```bash
# OpenOCD + GDB for hardware debugging
openocd -f interface/jlink.cfg -f target/riscv.cfg

# GDB for RISC-V
riscv64-unknown-elf-gdb binary
(gdb) target remote :3333

# QEMU with GDB server
qemu-riscv64 -g 1234 -L /usr/riscv64-linux-gnu/ ./binary
riscv64-linux-gnu-gdb -ex 'target remote :1234' ./binary
```

---

## ARM64/AArch64 逆向与利用

AArch64（ARM 64 位）出现在移动应用、云服务器（AWS Graviton）、Apple Silicon 和 CTF 挑战中。与 x86-64 的关键差异同时影响逆向和利用。

**设置与模拟：**

```bash
# Install cross-toolchain and emulator
apt install gcc-aarch64-linux-gnu gdb-multiarch qemu-user-static

# Run AArch64 binary on x86 host
qemu-aarch64-static -L /usr/aarch64-linux-gnu/ ./arm64_binary

# Debug with GDB
qemu-aarch64-static -g 12345 -L /usr/aarch64-linux-gnu/ ./arm64_binary &
gdb-multiarch -ex 'set arch aarch64' -ex 'target remote :1234' ./arm64_binary

# With library preloading (for challenges that ship libc)
qemu-aarch64-static -g 12345 -E LD_PRELOAD=./libc.so.6 -L ./lib ./arm64_binary
```

**AArch64 调用约定（与 x86-64 的关键差异）：**

```text
Registers:
  x0-x7    -- function arguments AND return values (x0 = first arg / return)
  x8       -- indirect result location (struct returns)
  x9-x15   -- caller-saved temporaries
  x19-x28  -- callee-saved (preserved across calls)
  x29 (fp) -- frame pointer
  x30 (lr) -- link register (return address, NOT on stack by default)
  sp       -- stack pointer (must be 16-byte aligned)
  xzr      -- zero register (reads as 0, writes discarded)

Key exploitation differences:
  - Return address in LR (x30), not on stack -- pushed only if function calls others
  - No RIP-relative addressing like x86 -- uses ADRP+ADD pairs for PC-relative loads
  - Fixed 4-byte instruction width -- no variable-length gadget tricks
  - NOP = 0xD503201F (not 0x90)
  - BLR x8 / BR x30 -- indirect calls/jumps use register operands
```

**Ghidra/IDA 中常见的 AArch64 模式：**

```text
# PC-relative address loading (equivalent to x86 LEA):
ADRP  x0, #0x411000      ; Load page address (4KB aligned)
ADD   x0, x0, #0x8       ; Add page offset -> x0 = 0x411008

# Function prologue:
STP   x29, x30, [sp, #-0x30]!  ; Push fp + lr, decrement sp
MOV   x29, sp                   ; Set frame pointer

# Function epilogue:
LDP   x29, x30, [sp], #0x30    ; Pop fp + lr, increment sp
RET                              ; Branch to x30 (lr)

# Switch/jump table:
ADR   x1, jump_table
LDRB  w2, [x1, x0]       ; Load offset byte
ADD   x1, x1, w2, SXTB   ; Sign-extend and add
BR    x1                   ; Indirect branch
```

**AArch64 上的 ROP：**

```python
from pwn import *

# AArch64 gadgets differ from x86:
# - "pop {x0}; ret" equivalent: LDP x0, x1, [sp], #0x10; RET
# - Prologue gadgets: LDP x29, x30, [sp, #0x20]; ... RET
# - system() call: x0 = pointer to "/bin/sh", BLR to system

context.arch = 'aarch64'
elf = ELF('./arm64_binary')

# Common gadget pattern in AArch64 libc:
# LDP X19, X20, [SP,#var_s10]
# LDP X29, X30, [SP+var_s0],#0x20
# RET
# Controls x19, x20, x29, x30 and advances sp by 0x20
```

**关键洞察：** AArch64 固定的指令宽度和基于寄存器的返回地址（`lr`/`x30`）使 ROP gadget 比 x86 更受限。寻找从栈弹出多个寄存器的 `LDP`（加载对）gadget。在函数序言/尾声保存/恢复被调用者保存寄存器的 `STP`/`LDP` 指令对是主要的 gadget 来源。

**何时识别：** `file` 显示 "ELF 64-bit LSB ... ARM aarch64"。Ghidra 会自动检测，但对于原始二进制可能需要手动选择处理器。在 x86 宿主机上使用 `qemu-aarch64-static` 进行模拟。

**工具：** radare2（`r2 -AA -a arm -b 64`）、Ghidra（自动检测）、`aarch64-linux-gnu-objdump -d`、Unicorn Engine（`UC_ARCH_ARM64`）

**参考：** Google CTF 2016 "Forced Puns"、Insomni'hack 2018 "onecall"

---

## MIPS64 Cavium OCTEON 协处理器 2 加密（SEC-T CTF 2017）

Cavium OCTEON 网络处理器通过 MIPS 协处理器 2（CP2）使用 `dmtc2`（移入 CP2）和 `dmfc2`（从 CP2 移出）指令实现硬件 AES 与 SHA256。它们在反汇编器中看起来像普通的寄存器移动，但会驱动硬件加密引擎。

**关键 CP2 寄存器布局（OCTEON）：**
```text
AES key registers:
  0x0104 – AES key quadword 0
  0x0105 – AES key quadword 1
  0x0106 – AES key quadword 2
  0x0107 – AES key quadword 3

SHA256 hash registers:
  0x400E–0x4012 – SHA256 intermediate hash words
  0x404F        – SHA256 control/result

dmtc2  rN, 0x0104   ; load 64 bits of AES key into CP2 register 0x104
dmtc2  rN, 0x0105   ; ...next quadword
```

**方法：**
1. 在 IDA/Ghidra 中反汇编 — 选择子位于 0x100-0x40FF 范围内的 `dmtc2`/`dmfc2` 表明是 OCTEON CP2
2. 交叉参考 Cavium OCTEON 硬件参考手册以了解寄存器语义
3. 跟踪密钥加载序列以恢复 AES 或 HMAC 密钥材料

**关键洞察：** MIPS 上的硬件加密加速器表现为 CP2 寄存器写入（`dmtc2`/`dmfc2`）。识别基址寄存器地址并交叉参考厂商文档。

**参考：** SEC-T CTF 2017

---

## EFM32 ARM 微控制器 MMIO AES（SEC-T CTF 2017）

Silicon Labs EFM32 Cortex-M 二进制 — 在 Thumb 模式下加载到 0x1000 的扁平二进制。

**IDA 设置：**
```text
Processor: ARM Little-endian (ARMv7-M)
Load address: 0x1000
Set T register = 1 (force Thumb mode decoding)
```

**AES 加速器 MMIO 布局（EFM32 AES 外设在 0x400E0000）：**
```text
0x400E0000 + 0x000  CTRL   – enable, decrypt mode
0x400E0000 + 0x004  CMD    – start/stop
0x400E0000 + 0x010  KEYLA  – key low word 0
0x400E0000 + 0x014  KEYLB  – key low word 1
0x400E0000 + 0x018  KEYLC  – key low word 2
0x400E0000 + 0x01C  KEYLD  – key low word 3
```

二进制加载两个独立的值，将它们 XOR，然后把结果写为 AES 密钥。用合成后的密钥以 ECB 模式解密嵌入的密文块。

```python
from Crypto.Cipher import AES

key_part_a = bytes.fromhex("...")  # extracted from IDA .data section
key_part_b = bytes.fromhex("...")  # second value
key = bytes(a ^ b for a, b in zip(key_part_a, key_part_b))

cipher = AES.new(key, AES.MODE_ECB)
plaintext = cipher.decrypt(ciphertext)
```

**关键洞察：** 微控制器上的硬件 AES 加速器表现为特定基地址处的 MMIO 寄存器写入 — 交叉参考厂商参考手册（Silicon Labs 外设的 EFM32 参考手册）。

**参考：** SEC-T CTF 2017

---

## 使用 QEMU + GDB 逆向 MBR/Bootloader（Square CTF 2017）

在启用 GDB stub 的情况下用 QEMU 启动软盘/磁盘镜像，然后附加 GDB，对 16 位实模式或 32 位保护模式的 bootloader 代码进行完整的源码级调试。

```bash
# Boot with GDB stub on port 1234; -S pauses execution at start
qemu-system-x86_64 -fda disk.img -s -S

# In another terminal, attach GDB
gdb -ex "set architecture i8086" \
    -ex "target remote :1234" \
    -ex "break *0x7c00" \
    -ex "continue"

# Common MBR entry point is 0x7c00 (BIOS loads MBR here)
# Step through bootloader, inspect registers and memory:
(gdb) x/20i $pc
(gdb) info registers
(gdb) x/16xb 0x7c00
```

要绕过密码检查：识别比较之后的条件跳转并在镜像文件中将其 NOP 掉，或者修补该比较使其总是成功。

```bash
# Find the comparison offset in the image and patch it
python3 -c "
data = open('disk.img', 'rb').read()
# Replace JNZ (0x75) with JMP-short-always or NOP
data = data[:offset] + b'\x90\x90' + data[offset+2:]
open('disk_patched.img', 'wb').write(data)
"
```

**关键洞察：** QEMU 的 `-s` 标志在端口 1234 上暴露 GDB stub，用于完整调试 MBR/bootloader 代码 — 工作流与用户态调试相同。

**参考：** Square CTF 2017

---

## 在 bgb 调试器中分析 Game Boy ROM Z80（Square CTF 2017）

Game Boy ROM 使用 Sharp SM83 (LR35902) CPU，一种 Z80/8080 混合体。将 ROM 加载到 **bgb** 模拟器中，它提供类似 GDB 的调试功能：断点、内存检查和寄存器显示。

**用于 flag 比较的关键指令：**
```asm
LD   A, [HL]    ; load byte from memory pointed to by HL into A
AND  [HL]       ; A = A & *HL  — compares player byte against memory value
CP   N          ; compare A with immediate N (sets Z flag if equal)
```

当输入校验期间触发 `and (hl)` 或 `cp (hl)` 时，期望的字节在内存视图的 `(hl)` 地址处可见。

**bgb 工作流：**
1. 加载 ROM：File → Open ROM
2. 右键点击反汇编 → "Run to cursor" 或设置断点（F2）
3. 当比较触发时，检查 Registers 面板（HL 值）和 Memory 面板（`*HL`）
4. 记录期望值，前进到下一个比较位置

**关键洞察：** Game Boy ROM 是 Z80/SM83 架构。bgb 调试器提供类似 GDB 的功能；关键比较使用 `(hl)` 间接寻址，因此在比较期间期望值直接在内存视图中可见。

**参考：** Square CTF 2017

---

## 通过 ioctl + KVM_EXIT_HLT 块链进行 KVM Guest 分析（CSAW 2018）

**模式：** 一个用户态进程承载基于 KVM 的 VM，其 guest "程序" 不过是一系列以 `HLT` 结尾的代码块。宿主 handler 读取 `KVM_EXIT_HLT`，检查 guest 寄存器，并通过在跳转表中查找 `rax`（位于 `0x2020A0`）来分派到下一个块。逆向整个程序的方法是：(1) 在 `strace -v` 下运行二进制以捕获 `KVM_GET_REGS`/`KVM_SET_REGS` 对，(2) 从 KVM 内存区域转储每个代码块，(3) 从宿主的 rax 索引表重建分派图。

```bash
# 1. Observe KVM ioctls + register snapshots
strace -v -e ioctl ./challenge 2>&1 | grep -E "KVM_RUN|KVM_(GET|SET)_REGS"

# 2. Dump guest code memory (offset + size from KVM_SET_USER_MEMORY_REGION ioctl)
gdb -batch -ex "attach $(pgrep challenge)" \
    -ex "dump binary memory guest.bin 0x400000 0x410000" \
    -ex "detach"

# 3. Disassemble each HLT-terminated block
objdump -D -b binary -m i386:x86-64 guest.bin | less
```

```python
# Rebuild the dispatch graph
import struct
with open("challenge", "rb") as f:
    data = f.read()
# Host table at 0x2020A0 maps rax → next block offset
table = struct.unpack_from("<128Q", data, 0x2020A0)
for rax, ptr in enumerate(table):
    if ptr:
        print(f"rax={rax:02x} → block {ptr:#x}")
```

**关键洞察：** KVM 支撑的挑战通过将控制流移入宿主进程（而非 guest）来隐藏它。guest 代码本身只是一堆不透明的块。对 KVM ioctl 使用 `strace` 可以替代调试器：每个 `KVM_EXIT_HLT` 都是一个 "基本块边界"，而宿主的响应才是真正的转换函数。任何时候你看到 CTF 二进制链接了 `-lkvm` 或打开 `/dev/kvm`，都请放弃常规的逆向流程，从 ioctl 跟踪开始。

**参考：** CSAW CTF Qualification Round 2018 — kvm，writeup 11206

---

## Coreboot ROM XOR 对位翻转地址发现（Hack.lu 2018）

**模式：** 固件镜像在启动时通过 XOR ROM 中的两个常数来加载其 flag 位置。挑战服务允许攻击者在 ROM 任意位置翻转单个位，并观察新的 flag 地址。计算预期地址 `X = C1 ^ C2`，与公布的地址比较，不同的那个位 — 在设计良好的挑战中总是恰好差一位 — 会告诉你哪个 ROM 字节 + 位对控制着重定向。

```python
# Two constants in ROM
C1 = 0xEF56BF92
C2 = 0xEF5A3F92
intended = C1 ^ C2          # 0xC8000 per the source
actual   = 0xC0000          # where the flag really lives in memory

diff = intended ^ actual    # 0x08000 → bit 15
# Find the ROM offset that, when a single bit is flipped, produces `actual`.
# The flip must land in either C1 or C2 so the XOR result has bit 15 cleared.
```

**关键洞察：** 两个 ROM 常数的 XOR 是平凡的线性操作：任一操作数中的任何位翻转都会将对应的位 XOR 进结果。遍历计算地址与观察地址之间的汉明距离，就能得到一个有界的候选补丁位置列表 — 通常只有一两个。固件中的地址对很可疑：它们经常通过 XOR、ADD 或 SUB 组合，每种算术关系都是定向单个位翻转攻击的候选目标。这也适用于 rowhammer：敏感的位是两个常数之间的*差分*，而不是常数本身。

**参考：** Hack.lu CTF 2018 — 1-bit-missile，writeups 11862, 11865
