---
tags:
  - arbitrary-write
  - seccomp-bypass
  - timing-side-channel
platform: pwnable.tw
points: 500
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "seccomp 规则管理中的堆写原语可覆盖 __free_hook，从而触发 BPF filter oracle 泄露内存内容。"
proof-of-concept: no
---

# SeccompTools — pwnable.tw（500 分）

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10408`
>
> Flag：`FLAG{u_r_master_of_secooooooomp!}`

## 题目概览

一个 seccomp BPF 规则编辑器/模拟器（x86-64、PIE、Full RELRO、NX、Stack Canary），基于 glibc 2.23 构建。程序允许用户创建自定义 BPF（Berkeley Packet Filter）seccomp 规则、反汇编它们、模拟它们，并将其安装到内核中。它通过 `fopen`/`fread` 从文件加载示例规则，并在安装前验证规则是否“允许 ORW”。加载示例后，`FILE *stream` 指针被保存在 BSS 中，随后会被 `fclose`。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT not writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
```

## 漏洞

### V1 — BPF_LEN 模拟器/内核差异（主要，可利用）

**根本原因：** 程序的 BPF 模拟器**没有**实现 `BPF_LD | BPF_LEN` 指令（操作码 `0x80`）。在模拟器中，执行该指令后 `A` 保持为 0。在真实的 Linux 内核 seccomp 中，`BPF_LEN` 会将 `sizeof(struct seccomp_data)` = **64** 加载到 `A` 中。

```text
Emulator:  BPF_LEN → A = 0  (unimplemented, A unchanged)
Kernel:    BPF_LEN → A = 64 (sizeof(struct seccomp_data))
```

这造成了一种**解析器差异（parser differential）**：可以构造一条规则，使其通过模拟器的 ORW 校验检查，却在内核中安装完全不同的策略。

```python
# Bypass the ORW check:
BPF_STMT(BPF_LD | BPF_LEN, 0)          # emulator: A=0, kernel: A=64
BPF_JUMP(BPF_JEQ, 64, bypass_to_real, 0)  # emulator: false→allow, kernel: true→real_filter
BPF_STMT(BPF_RET, SECCOMP_RET_ALLOW)    # emulator always reaches here
# ... actual malicious filter follows (kernel only) ...
```

**影响：** 允许安装 ORW 校验无法发现的任意 seccomp filter。

### V2 — SECCOMP_RET_ERRNO 使 `open()` 返回 0（可利用）

**根本原因：** 当 seccomp filter 返回 `SECCOMP_RET_ERRNO(0)` 以响应 `open` 系统调用时，内核会跳过该系统调用并返回 0（无错误）。由于 fd 0 = stdin，`fopen()` 会收到一个由 fd 0（stdin）支撑的 `FILE *`。随后从该流执行的 `fread()` 会读取用户输入而不是文件内容。

```c
// In the binary, loading an example rule:
stream = fopen("allow_orw.bpf", "rb");   // open() → blocked by seccomp → returns 0 (stdin)
fread(filter_buf, 1, filter_size, stream); // reads from stdin!
// filter_size comes from the first 2 bytes of the "file" (user-controlled)
```

**影响：** 用户通过发送的前 2 个字节控制 `filter_size`（最大 0xffff），而 `filter_buf` 位于固定的 BSS 偏移（`0x203080`）。发送大小 `0x1008` 会溢出 0x1000 字节的 `filter_buf`，并覆盖相邻的 `stream` 指针（位于 `filter_buf + 0x1000`）。

### V3 — 覆盖 BSS 中的 `stream` 指针 → FSOP（可利用）

**根本原因：** `FILE *stream` 指针位于 BSS 中 `filter_buf` 之后 0x1000 字节处。通过 V2 的溢出，攻击者将 `stream` 替换为指向同一缓冲区中伪造的 `_IO_FILE_plus` 结构体的指针。当程序调用 `fclose(stream)` 时，会沿伪造的 vtable 跳转到攻击者控制的代码。

```c
// After fread overflow:
// filter_buf[0x1000] now contains &fake_FILE (points back into filter_buf)
fclose(stream);  // → calls fake_vtable->__finish(fake_FILE)
```

**影响：** 当 `fclose` 通过伪造 vtable 分发调用时，可完全控制 RIP。

### V4 — 用于地址泄露的 Seccomp 侧信道 Oracle（可利用）

**根本原因：** BPF filter 可以检查 `seccomp_data` 字段，包括 `instruction_pointer`（系统调用指令所在的 libc 代码地址）以及系统调用参数（`args[0]`–`args[5]`，其中包含缓冲区地址）。通过在特定位被设置时返回 `SECCOMP_RET_ERRNO`、否则返回 `SECCOMP_RET_ALLOW`，攻击者即可构造一个侧信道 oracle。

```c
struct seccomp_data {
    int   nr;                  // offset 0x00: syscall number
    __u32 arch;                // offset 0x04
    __u64 instruction_pointer; // offset 0x08: libc address!
    __u64 args[6];             // offset 0x10: includes buffer addresses (PIE leak)
};
```

该 oracle 通过观察 `fread`（内部调用 `read`）是成功还是阻塞来工作：
- 如果 filter 返回 `ERRNO` 以响应某个 `read`，`fread` 会在循环中重试 → 程序看起来卡住（无输出）。
- 如果 filter 返回 `ALLOW`，`read` 成功 → 程序打印 "Done!"。

**影响：** 可逐位或逐字节泄露 PIE 基址（来自 `args[0]`，即 `read` 中的缓冲区地址）和 libc 基址（来自 `instruction_pointer`，即 `read` 系统调用的地址）。

## 利用流程（所有解法通用）

所有 16 份解法都遵循相同的三阶段结构：

### 阶段 1 — 通过 Seccomp Oracle 泄露地址

安装一个 BPF filter（通过 V1 绕过 ORW 检查），利用侧信道 oracle（V4）泄露以下信息：
- **PIE 基址**：来自 `seccomp_data.args[0]`（传给 `read` 的缓冲区地址）或 `seccomp_data.args[1]`
- **libc 基址**：来自 `seccomp_data.instruction_pointer`（执行 `read` 系统调用处的 libc 地址）

### 阶段 2 — 通过强制 stdin 读取溢出 BSS

安装一个新的 filter，使 `open()` 对特定示例文件返回 `ERRNO(0)`（V2）。触发“加载示例”代码路径 → `fopen` 返回一个由 stdin 支撑的 `FILE *` → `fread` 读取攻击者控制的数据 → 溢出 `filter_buf`（0x1000 字节）并覆盖 `stream` 指针（V3）。

### 阶段 3 — 通过伪造 FILE 结构体进行 FSOP

溢出后的缓冲区包含一个带有伪造 vtable 的伪造 `_IO_FILE_plus` 结构体。当 `fclose(stream)` 被调用时，会通过该伪造 vtable 分发调用，从而获得 RIP 控制权。

## 利用路径变体（阶段 3 的收尾方式）

### 路径 A — 通过 vtable 劫持调用 `system("/bin/sh")` 或 `system(";sh;")`（约 50%）

**使用者：** 解法 370、821、14、2972、3972、38838、408

将 `"/bin/sh"` 或 `";sh;"` 放入伪造 FILE 的 `_flags` 字段。将 vtable 的 `__finish` 或 `__close` 表项指向 `system`。当 `fclose` 调用 `vtable->__finish(fp)` 时，会执行 `system(fp)`，其中 `fp` 指向以 shell 命令字符串开头的内容。

部分解法使用 `_IO_str_overflow` 或 `_vtable_offset` 技巧来调用 `system`（经由 `_IO_str_jumps`），而不是直接伪造整个 vtable。

### 路径 B — `setcontext` + ORW ROP 链（约 40%）

**使用者：** 解法 exp.py（主解法）、8153、9251、22319、31599、34817、35282

将 vtable 的 `__finish` 指向 `setcontext+53`（glibc 2.23）。`setcontext` gadget 会从 `_IO_FILE` 结构体字段中加载寄存器（将 `rdi` 视为结构体指针），然后将栈迁移到攻击者控制的 ROP 链。该 ROP 链执行：

```python
open("/home/seccomp-tools/flag", O_RDONLY)
read(fd, buffer, 0x100)
write(1, buffer, 0x100)
```

之所以更倾向此方法，是因为 `execve` 可能被先前安装的 seccomp filter 阻止。

### 路径 C — `mprotect` + Shellcode（约 10%）

**使用者：** 解法 5586、8153

通过 FSOP 获得 RIP 控制后，使用 ROP 链调用 `mprotect(bss_page, 0x1000, RWX)`，随后跳转到嵌入 BSS 缓冲区中的 shellcode。该 shellcode 执行 ORW 读取 flag。

### 路径 D — 通过 FSOP 触发格式化字符串 → 两阶段泄露 + Shell

**使用者：** 解法 6748

不直接调用 `system`，而是伪造 FILE 结构体以触发 `printf`，使用格式字符串（`%21$p`）泄露栈/libc 地址。然后进行第二轮 FSOP，使用完全解析后的地址调用 `system`。

## Oracle 技术变体

| 技术 | 速度 | 使用者 |
|-----------|-------|---------|
| 逐位探测（每个地址 36-48 次迭代） | ~30-60s | 370, 1980, 5586, 8153, 9251, 35282, 38838 |
| 对 16 位块进行二分搜索（每块 log₂ 次探测） | ~15-30s | 31599, 34817, 408 |
| 逐字节，利用 `fread` 大小编码 | ~40-50s | exp.py（主解法）, 821 |
| 逐半字节，通过 `write` 大小侧信道 | ~60-90s | 3972 |
| 每字节 256 值暴力（线性扫描） | ~120s+ | 370, 2972 |

## 关键偏移（pwnable.tw 远程，glibc 2.23）

```python
# Binary
filter_buf_bss    = 0x203080   # BSS offset of the BPF filter buffer
stream_bss        = 0x204088   # BSS offset of FILE *stream (filter_buf + 0x1008)
allow_orw_bpf_str = 0x277c     # ".rodata" offset of "allow_orw.bpf" string
puts_plt          = 0xa70

# libc
system            = 0x45390
setcontext_53     = 0x47b75    # setcontext+53 (register load gadget)
__open_nocancel_7 = 0xf6460    # common instruction_pointer leak offset
main_arena        = 0x3c3b20
_IO_2_1_stderr_   = 0x3c4680
_IO_stdfile_1_lock = 0x3c5770

# ROP gadgets (libc)
pop_rdi           = 0x21102
pop_rsi           = 0x202e8
pop_rdx           = 0x1b92
pop_rax           = 0x33544
syscall_ret       = 0xbb7c5    # or 0x35426, 0x106c05
mprotect          = 0x100b80

# one_gadgets
one_gadgets       = [0x45216, 0x4526a, 0xef6c4, 0xf0567]
```

## `seccomp_data` 布局（用于 BPF Oracle）

```c
struct seccomp_data {
    0x00: int   nr;                   // syscall number
    0x04: __u32 arch;                 // AUDIT_ARCH_X86_64 = 0xC000003E
    0x08: __u64 instruction_pointer;  // → libc address (where syscall insn lives)
    0x10: __u64 args[0];              // → filename ptr for open, buf ptr for read
    0x18: __u64 args[1];              // → buf ptr (PIE leak via fread→read)
    0x20: __u64 args[2];              // → size (controllable via fread loop)
    0x28: __u64 args[3];
    0x30: __u64 args[4];
    0x38: __u64 args[5];
};
// sizeof(seccomp_data) = 64 = 0x40
// BPF accesses 32-bit words: data[0x08]=ip_low, data[0x0c]=ip_high, etc.
```

## 解题 write-up

| 文件 | 泄露技术 | 收尾方式 | 备注 |
|------|---------------|--------|-------|
| `370.md` | 通过 fread 大小编码进行逐字节扫描 | 通过 vtable 调用 `system(";sh;")` | 两份脚本；详细的 BPF 规则构造 |
| `821.md` | 逐字节 fread 大小 oracle | `_IO_str_overflow` → `system` | 详细的三步说明；seccomp filter 树优先级 |
| `14.md` | 逐位探测（48 次迭代） | `setcontext` + mprotect + shellcode | 使用 `seccomp-tools asm` 编译规则 |
| `1980.md` | 逐位探测 | 伪造 FILE vtable → `system` | 使用 `args[1]` 的堆泄露方法 |
| `2972.md` | 对 open args[0] 进行二分搜索 | FSOP vtable `system(";sh;")` | 使用 `seccomp-tools asm` 编译 |
| `3972.md` | 通过 write() 参数逐半字节 | 格式化字符串泄露 → `system` | 最具创意：使用多种 write() 触发方式 |
| `5586.md` | 通过 fread 内部读取逐字节 | `setcontext` → mprotect + ORW shellcode | 使用 read 大小编码的详细 BPF oracle |
| `6748.md` | 对 16 位块进行二分搜索 | `setcontext` → mprotect + shellcode | 优雅的利用，filter 数量最少 |
| `8153.md` | 通过 `fopen` 成功/失败进行逐位探测 | `setcontext` + ORW ROP | 最终阶段使用 `mprotect` + shellcode |
| `9251.md` | 二分搜索 open 参数 + seccomp 树 | `setcontext` → 栈迁移 → ORW ROP | 详细解释 seccomp filter 树优先级 |
| `22319.md` | 使用多种读取大小逐位探测 | 伪造 FILE `_IO_finish` → `setcontext` | 使用 pwntools 的 `FileStructure` |
| `31599.md` | 对 `instruction_pointer` 进行二分搜索 | `setcontext` + ORW ROP 链 | 干净的二分搜索；分别泄露 PIE 和 libc |
| `34817.md` | 通过 BPF `jge` 进行二分搜索 | `setcontext` + `openat` ORW ROP | 使用 `SECCOMP_ASSEMBLER.py` 辅助脚本 |
| `35282.md` | 通过 fread 大小 + 偏移逐位探测 | 伪造 FILE vtable → `one_gadget` / `system` | 泄露堆地址 + libc |
| `38838.md` | 对 16 位半字进行二分搜索 | `setcontext` + ORW ROP | 使用 `FileStructure`；干净的两阶段泄露 |
| `408.md` | 通过 read 大小/偏移编码逐位探测 | 伪造 FILE → `execve` | 最简单的 vtable 劫持 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的利用脚本：BPF oracle + House of Spirit + FSOP → ORW ROP |
| `IO_FILE.py` | 辅助脚本：`_IO_FILE_plus` 与 `_IO_jump_t` 结构体构造函数 |
| `SECCOMP_ASSEMBLER.py` | 辅助脚本：BPF 汇编 → 字节码编译器 |
| `desc.txt` | 题目描述 |
| `artifacts/` | 原始题目二进制与 libc |
| `solution/*.md` | 社区 write-up（16 份解法） |
