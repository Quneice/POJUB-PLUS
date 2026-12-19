---
tags:
  - format-string
  - fini-array-overwrite
  - stack-pivoting
platform: pwnable.tw
points: 400
arch: x86-64
libc: glibc-2.23
relro: full
canary: no
nx: yes
pie: no
references:
  - https://pwnable.tw/challenge/
description: "在 stdout 已关闭的情况下，通过对 stderr 进行 1 字节格式化字符串覆写来利用单次 printf 调用，并借助栈迁移使执行进入循环。"
proof-of-concept: no
---

# Printable — pwnable.tw（400 分）

[← 返回 pwnable.tw 挑战索引](README.md)

> 一切皆可打印
>
> `nc chall.pwnable.tw 10307`
>
> Flag: `FLAG{FILE_str34m_1s_pr1nt4bl3}`

## 挑战概览

一个极简的 x86-64 No-PIE 二进制，启用了 Full RELRO、NX，且没有栈 Canary 检查。程序读取 0x80 字节，然后将缓冲区作为格式化字符串传给 `printf` —— 但 `close(1)` 在格式化字符串执行*之前*就被调用，因此输出是盲的。`printf` 之后调用 `exit(0)` —— main 函数从不返回。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO          # GOT is read-only
  Stack:    No canary found     # canary exists but exit() is called, never checked
  NX:       NX enabled
  PIE:      No PIE (0x400000)
  libc:     glibc 2.23 (Ubuntu GLIBC 2.23-0ubuntu5)
```

反编译的 `main`：

```c
void main() {
    char buf[0x80];             // rbp-0x90
    init_proc();                // setvbuf(stdin/out/err, ...); alarm(60)
    memset(buf, 0, 0x80);
    printf("Input :");          // flushed to fd1 BEFORE close
    close(1);                   // stdout closed — printf output goes nowhere
    read(0, buf, 0x80);         // 0x80 bytes, no overflow
    printf(buf);                // FORMAT STRING BUG (blind — fd1 is closed)
    exit(0);                    // never returns through main
}
```

关键约束：
- **盲格式化字符串**：`close(1)` 意味着 `printf` 的输出无法刷新。此外，`vfprintf` 使用带有 0x2000 字节栈缓冲区的 `buffered_vfprintf` 辅助函数 —— 一旦缓冲区填满，向 fd1 的写入失败会导致 `printf` 中止，将 `%n` 写入限制在约 8192 个字符。
- **无返回**：调用了 `exit(0)`，因此 main 栈上没有可直接覆写的返回地址。
- **Full RELRO**：GOT 只读，`ret2dlresolve` 行不通。
- **无 PIE**：`.text` 和 `.bss` 地址固定（0x400000、0x601000）。

二进制文件的 `.bss` 中包含重定位复制（copy-relocated）的 libc FILE 指针：

```text
0x601020 : FILE *stdout   → &_IO_2_1_stdout_
0x601030 : FILE *stdin    → &_IO_2_1_stdin_
0x601040 : FILE *stderr   → &_IO_2_1_stderr_
```

## 漏洞

### V1 — 盲格式化字符串（主要，可利用）

```c
read(0, buf, 0x80);
printf(buf);                // attacker-controlled format string
```

缓冲区位于 `rsp`，因此在调用 `printf` 时，用户输入从 `%6$` 开始。0x80 字节的输入空间足以容纳格式化说明符以及最多 4 个内嵌指针（位于偏移 0x50–0x78）。

**关键栈参数：**
- `%23$` — 在第二次调用时（获得循环之后），某个恰好指向 printf 自身返回地址的栈指针。
- `%25$` / `%60$` — `__libc_start_main` 的返回地址 → libc 泄露的锚点。
- `%42$` — 指向 `_dl_fini` 状态的指针（具体来说，即 `link_map->l_addr`，它用于计算 `fini_array` 的位置）。可写。
- `%53$` — 一个可以重新定向到 printf 返回地址的栈指针。

## 利用路径

所有解法面临的基本挑战都相同：**获得 printf 循环**（因为单次格式化字符串是盲的且随后退出），然后**恢复输出**（因为 fd1 已关闭），接着**泄露 libc** 并**实现代码执行**。

---

### 路径 A — `_dl_fini` 劫持 → 通过伪造的 `fini_array` 循环 → stdout→stderr 交换 → 泄露 + ROP

**使用者：** 解法 8153 (exp.py)、31599、36233、36997、38641、35917、11177

**思路：** `exit()` 会调用 `_dl_fini()`，后者计算 `fini_array = link_map->l_addr + DT_FINI_ARRAY->d_un.d_ptr`。`link_map` 指针位于栈上的 `%42$` 位置。通过覆写 `l_addr`（或 fini_array 偏移），计算出的数组指针会偏移到可写的 `.bss` 中，我们在那里放置一个指回 `main` 的函数指针（位于 `0x400925`，即 `close(1)` 之后的位置）。

**步骤：**

1. **将 `fini_array` 重定向到 `.bss`：** 写入 `%42$` 以修改 `l_addr`，使 `fini_array + l_addr` 指向某个 `.bss` 地址（例如 `0x601000`）。同时将 `0x400925`（即 `read`+`printf` 序列）的地址写入那个 `.bss` 位置。

2. **交换 `stdout` → `stderr`：** 部分覆写 `stdout` 指针（位于 `0x601020`），使其指向 `_IO_2_1_stderr_` 而不是 `_IO_2_1_stdout_`。由于它们位于同一个 libc 页中，只有 1-2 个低字节不同。这需要猜测 libc ASLR 的一个半字节 → **1/16 概率**。

3. **当 `exit()` 执行时**，`_dl_fini` 会调用伪造的 fini_array 表项 → 跳回 `read(0,buf,0x80); printf(buf)` —— 现在我们拥有了 **printf 循环**，且输出发往 `stderr`（fd2 = socket）。

4. **泄露：** 使用 `%23$p`（或 `%57$p`、`%60$p`）泄露一个栈地址和一个 libc 地址。

5. **Shell：** 有多种子方案：
   - **`add rsp, 0x80; ret` gadget**：用该 libc gadget 覆写 printf 的返回地址。在缓冲区中恰当偏移处放置 `pop rdi; ret | "/bin/sh" | system`。
   - **One-gadget**：直接用 one-gadget 地址覆写 printf 的返回地址。
   - **栈迁移到 BSS + ROP**：通过反复的格式化字符串写入在 `.bss` 中构建 ROP 链，然后将 `rsp` 迁移到那里。

**概率：** 每次连接约 1/16（针对 `stdout→stderr` 交换的 libc 半字节猜测）。部分变体还加入栈熵猜测 → 1/256 或 1/4096。

---

### 路径 B — 顺序（非位置）格式化字符串 → 重定向栈指针 → 循环

**使用者：** 解法 821、2311（暴力版）、3498、7905、22319、15724

**思路：** glibc 的 `vfprintf` 会惰性处理**非位置**的 `%` 说明符（一次一个参数），但会切换到 `printf_positional`（预先缓存所有参数），只要它看到位置式的 `%N$` 说明符。通过在第一个位置式写入*之前*小心放置非位置式写入，我们可以**重定向一个栈指针，然后在同一次 printf 调用中通过它写入**。

**步骤：**

1. **第一个 payload（顺序技巧）：** 使用 25 个 `%c` 说明符将参数指针推进到第 26 个参数（即 `argv`，一个栈到栈的指针）。然后 `%hn` 将 `printf` 返回地址槽的低 16 位写入该指针，从而重定向它。接着使用位置式 `%53$hhn` 通过被重定向的指针写入，将 printf 返回地址的低字节从 `0x52` 改为 `0x25` → 重定向到 `0x400925`（即 `read`+`printf` 循环）。

2. **约束：** `%hn` 的值等于 `printf_ret & 0xffff`，它必须 < 0x2000（stdio 缓冲区上限）。这意味着栈页的半字节必须为 0 → **1/16**。栈的低 12 位也是随机的 → 额外 **1/256** 的猜测（由于返回地址按 16 字节对齐，低半字节固定 → 8 位熵）。

3. **后续 payload：** 进入循环后，使用位置式 `%53$hhn` 在每次迭代中持续覆写返回地址。交换 `stdout→stderr`（若尚未完成则为 1/16），泄露 libc/栈，然后将 ROP 链或 one-gadget 写入返回地址。

**概率：** 视变体而定，每次连接 1/4096 到 1/65536。

---

### 路径 C — `_dl_fini` 劫持 → BSS ROP 链（无需泄露）

**使用者：** 解法 2311（无暴力版）、2972、8153

**思路：** 不泄露 libc，而是完全使用 No-PIE 二进制自身的 gadget（`__libc_csu_init` 的 pop/call gadget）构建多阶段 ROP 链，以实现 `execve("/bin/sh", 0, 0)`。

**步骤：**

1. 通过路径 A 的 `fini_array` 劫持**获得 printf 循环**。

2. **将 ROP 链逐字节写入 `.bss`**，使用反复的格式化字符串迭代。每次迭代通过 `%hhn` 向指定 `.bss` 地址写入一个非零字节。

3. **迁移：** 用 `pop rsp; pop r13; pop r14; pop r15; ret`（`0x4009bd`）覆写 printf 的返回地址，目标指向 `.bss`。

4. **ROP 链使用 `__libc_csu_init` gadget** 调用 `read(0, bss, large)` 读取第二阶段 payload，然后部分覆写 GOT/栈中的 libc 地址以构造 `syscall` gadget，最后执行 `execve("/bin/sh", 0, 0)`。

**概率：** 在 1/16 的 `fini_array` 偏移对齐之后是确定性的，如果 `l_addr` 操作足够精确则完全确定。

---

### 路径 D — 一击制胜：通过 Atexit 将 `stdin@bss` 部分覆写为 One-Gadget

**使用者：** 解法 11177、6748

**思路：** `exit()` 的路径会经过 `__run_exit_handlers`，后者使用 `atexit` 函数列表。栈上的一个指针（可通过 `%42$` 访问）影响 atexit 数组的偏移。通过覆写该偏移使其指向 `stdout@bss`，然后将 `stdout@bss` 处的 libc 指针部分覆写为 one-gadget，`exit()` 就会直接跳转到 one-gadget。

**步骤：**

1. 覆写 atexit 偏移（通过 `%42$`），将退出处理器重定向到 `stdout@bss`（`0x601020`）。
2. 将 `stdout` 指针的低 3 字节部分覆写为 one-gadget 地址。
3. 暴力破解 libc 熵剩余的 12 位 → **1/4096**。

**概率：** 每次连接 1/4096。payload 更简单，一击完成。

---

### 路径 E — 伪造 FILE 结构体 → Vtable 劫持 → One-Gadget

**使用者：** 解法 3498

**思路：** 获得 printf 循环（通过路径 A 或 B）后，构造一个带有伪造 vtable 的假 `FILE` 结构体，放在 `.bss` 中。将 `stdout@bss` 重定向到该假结构体。vtable 的 `xsputn` 表项指向一个 `add byte ptr [rax], al` gadget，该 gadget 被 `printf` 的 `buffered_vfprintf` 路径反复调用，逐步将 `stdin@bss` 变换为 one-gadget 地址。

**步骤：**

1. 获得 printf 循环。
2. 在 `.bss` 中构建假 FILE 结构体，`flags = 0x8002`，vtable 指向各 gadget。
3. 将 `stdout` 切换为假结构体。
4. 调用 `add [rax], al` gadget 约 58 次，每次将 `al` 加到 `[rax]`（其中 `rax = stdin@bss`），慢慢将 libc 指针变形为 one-gadget。
5. 当指针匹配时，下一次 `printf` 触发 one-gadget。

**概率：** 取决于初始 libc 布局；可能还需要额外的半字节猜测。

## 关键地址（No-PIE 二进制）

```python
# Binary
main_read_printf = 0x400925    # read(0,buf,0x80); printf(buf) — loop target
fini_array       = 0x600db8    # .fini_array (read-only segment)
bss_start        = 0x601000    # writable .bss
stdout_bss       = 0x601020    # copy-relocated stdout
stdin_bss        = 0x601030    # copy-relocated stdin
stderr_bss       = 0x601040    # copy-relocated stderr

# Gadgets
pop_rdi          = 0x4009c3    # pop rdi; ret
pop_rsi_r15      = 0x4009c1    # pop rsi; pop r15; ret
pop_rsp_3        = 0x4009bd    # pop rsp; pop r13; pop r14; pop r15; ret (stack pivot)
csu_pop6         = 0x4009ba    # pop rbx; rbp; r12; r13; r14; r15; ret
csu_call         = 0x4009a0    # call [r12+rbx*8](r15, r14, r13)
ret              = 0x4009c4    # ret
```

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
_IO_2_1_stderr_      = 0x3c4540
_IO_2_1_stdout_      = 0x3c4620
__libc_start_main_ret = 0x20830
system               = 0x45390
bin_sh               = 0x18c177
one_gadgets          = [0x4526a, 0xef6c4, 0xf0567]
```

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 格式化字符串（盲） | `printf(buf)`（在 `close(1)` 之后） | 确定性 |
| Printf 循环 | `fini_array` 劫持或栈重定向 | 1/16（fini）或 1/4096（栈） |
| 恢复输出 | 部分覆写 `stdout@bss` → `_IO_2_1_stderr_` | 1/16（libc 半字节） |
| libc 泄露 | `%25$p` 或 `%60$p`（输出恢复之后） | 确定性 |
| 栈泄露 | `%23$p` 或 `%11$p` | 确定性 |
| 代码执行 | 在 printf 返回地址上使用 ROP 链 / one-gadget | 泄露后确定性 |

## 解法 Write-up

| 文件 | 主要路径 | 关键技术 | 概率 | 备注 |
|------|-------------|---------------|-------------|-------|
| `821.md` | B | 顺序格式化 → 栈重定向 → one-gadget | 1/4096 | 暴力猜测栈 |
| `1351.md` | A | `l_addr` 劫持 → stdout→stderr → 泄露 → one-gadget | 1/16 | 使用 link_map 指针 |
| `2311.md` | B + C | 顺序格式化 → BSS ROP（无泄露）+ 确定性变体 | 1/4096 或确定性 | 两个脚本：暴力 + 无暴力 |
| `2972.md` | A + C | `fini_array` → 通过 `__libc_csu_init` 的 BSS ROP | ~1/16 | `mprotect` + shellcode |
| `3148.md` | A | `fini_array` → 泄露 → 栈上的 one-gadget | 1/16 | 简洁；直接写入 one-gadget |
| `3498.md` | E | 伪造 FILE vtable → `add [rax], al` × N → one-gadget | 1/4096 | 最有创意的思路 |
| `3568.md` | A | stdout→stderr → 泄露 → fmt 写入 one-gadget | 1/16 | 中文 write-up |
| `6748.md` | D | Atexit → 部分覆写 stdin 为 one-gadget | 1/4096 | 暴力破解 libc 12 位 |
| `7905.md` | B | 顺序技巧 → 循环 → ROP | 1/65536 | 最详细的分析 |
| `8153.md` | A | `l_addr` + stdout 交换 → 泄露 + `add rsp` ROP | 1/16 | 干净的多阶段；详细的 write-up |
| `11177.md` | D | Atexit 偏移 → 部分覆写 | 1/4096 | 体积优化的 fmt 写入器 |
| `15724.md` | B | 栈重定向 → 泄露 → one-gadget | 1/16 | 一次同时泄露栈 + libc |
| `22319.md` | B | 栈迁移 → `__libc_csu_init` ROP → `syscall` | 1/4096 | 无需泄露 libc |
| `24887.md` | A | `fini_array` → 泄露 → fmt 写入 one-gadget | 1/16 | 使用 formatstring 库 |
| `31599.md` | A | `fini_array` → 泄露 → `add rsp` gadget + 内联 ROP | 1/16 | Exp.py 的思路 |
| `35917.md` | A | `_dl_fini` 分析 → `fini_array` 偏移 | 1/16 | 详细的反向工程 |
| `36233.md` | A | `fini_array` + stdout→stderr → 泄露 → `add rsp, 0x80` ROP | 1/16 | 详细的中文 write-up |
| `38641.md` | A | `fini_array` → stdout 交换 → 泄露 → `add rsp` + ROP | 1/16 | 干净的利用脚本 |

## 文件

| 文件 | 说明 |
|------|-------------|
| `exp.py` | 可用的利用脚本（路径 A：`fini_array` + stdout 交换 + ROP） |
| `desc.txt` | 挑战描述 |
| `solution/*.md` | 社区 write-up（47 个解法） |
