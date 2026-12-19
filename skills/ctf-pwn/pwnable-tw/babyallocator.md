---
tags:
  - stack-exhaustion
  - heap-overlap
  - arbitrary-write
platform: pwnable.tw
points: 500
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: no
references:
  - https://pwnable.tw/challenge/
description: "耗尽通过 mmap 分配的 split-stack 段会迫使 libgcc morestack 将动态栈分配与堆缓冲区重叠，从而实现返回地址覆盖。"
proof-of-concept: no
---

# BabyAllocator — pwnable.tw (500 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10404`
>
> Flag: `FLAG{Spl1t_st4ck_spl1t_h34p_th3n_spl1t_7h3_sh3ll}`

## 挑战概述

一个 stripped 的 x86-64 二进制，使用 GCC 的 **`-fsplit-stack`** 特性编译，链接 glibc 2.23。split-stack 机制使用 `__morestack` / `__morestack_allocate_stack_space`（位于 `libgcc/generic-morestack.c` 中），在当前段耗尽时通过 `mmap` 动态分配栈段。该二进制提供一个菜单驱动的 "allocator" 界面：

1. **在栈上分配** — `alloca()`，大小 `[0x80, 0xFFF]`，通过 `scanf("%15s")` 读取 15 字节的名称
2. **在堆上分配** — `malloc()`，大小 `> 0xFF`，读取 15 字节的名称
3. **写入数据** — 写入当前分配缓冲区
4. **新建分配器** — 递归调用菜单函数（压入新的栈帧，可能触发 `__morestack` 分配新的栈段）
5. **释放** — 从当前递归调用返回（弹回上一个栈帧/段）
6. **退出**

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO            # GOT not writable
  Stack:    No canary
  NX:       NX enabled
  PIE:      No PIE (base 0x3fe000/0x400000)
```

## 漏洞

### V1 — `scanf` 破坏 split-stack 段元数据（主要，可利用）

**根本原因：** split-stack 机制在每个 mmap 分配的栈页基址（最低地址）处存储段级元数据（`struct stack_segment`）。当调用 `__isoc99_scanf` 等 libc 函数时，它们**并未使用 `-fsplit-stack` 编译**，因此不知道 split-stack 段的边界。`scanf` 的大型局部变量（内部缓冲区、`_IO_FILE` 指针（指向 `stdin`/`stdout`））可能向下越过当前栈帧，**覆盖位于页基址的 `struct stack_segment` 头部**。

```c
// From gcc/libgcc/generic-morestack.c
struct stack_segment {
    struct stack_segment *next;    // +0x00
    struct stack_segment *prev;    // +0x08
    size_t size;                   // +0x10
    void *old_stack;               // +0x18
    void *old_stack_limit;         // +0x20
    struct dynamic_allocation_blocks *free_dynamic_allocation;  // +0x28
    ...
};

struct dynamic_allocation_blocks {
    struct dynamic_allocation_blocks *next;
    size_t size;
    void *block;   // <-- returned by __morestack_allocate_stack_space
};
```

**触发：** 通过仔细控制递归深度（选项 4）和 `alloca` 大小（选项 1），攻击者调整 `$rsp` 的位置，使得在调用 `scanf` 时（发生于下一次 `alloca` 期间），其内部局部变量正好落在 `stack_segment` 头部之上。关键破坏点：

- **`free_dynamic_allocation`**（`+0x28`）被覆盖为指向 `_IO_2_1_stdin_` 的指针（一个由 `scanf` 内部遗留在栈上的 libc 地址）。
- **`size`**（`+0x10`）被覆盖为一个大值，或者 **`prev`**/**`next`** 指针被破坏。

**影响：** 下一次调用 `__morestack_allocate_stack_space` 时，它会检查 `free_dynamic_allocation`。由于该指针现在指向 `stdin`，它会把 `stdin` 的字段解释为一个 `dynamic_allocation_blocks` 结构：
- `stdin->_flags` (0xfbad208b) → `.next`
- `stdin+0x08` 处的字节 → `.size`（某个大值）
- `stdin+0x10` 处的字节 → `.block`（位于 `_IO_2_1_stdin_+0x84..0x90` 附近的地址）

如果 `.size >= requested_size`，它就会返回 `.block` — 这赋予攻击者**对 libc 的 `_IO_2_1_stdin_` 结构及周边内存（包括 `__malloc_hook`、`__free_hook` 和 `_IO_2_1_stdout_`）的写原语**。

### V2 — `scanf` 破坏段的 `prev`/`next` 指针（备选破坏目标）

与 V1 相同的根本原因，但针对不同的字段。通过以不同方式调整栈对齐，`scanf` 的局部变量可以覆盖：

- **`prev`** — 导致 `release()` 弹到错误的段，可能是攻击者控制其内容的段
- **`next`** — 导致后续的段压栈使用伪造的段头
- **`size`** — 膨胀段大小，使随后的 `alloca` 返回一个越过段边界、指向更旧栈帧的指针

### V3 — 段大小破坏 → 栈帧重叠（备选）

如果 `scanf` 将某段的 `size` 字段覆盖为一个非常大的值，那么返回该段时，`alloca` 可以分配到真实段边界之外。这会与之前递归层级留下的**更旧的栈帧**重叠，使攻击者能够覆盖保存的返回地址 → ROP。

## 关键数据结构

### `struct stack_segment`（位于每个 mmap 分配的栈页基址）

| 偏移 | 字段 | 描述 |
|--------|-------|-------------|
| `+0x00` | `next` | 链表中的下一个段 |
| `+0x08` | `prev` | 上一个段 |
| `+0x10` | `size` | 该段的可用大小 |
| `+0x18` | `old_stack` | 段切换前保存的 RSP |
| `+0x20` | `old_stack_limit` | 保存的栈限制 |
| `+0x28` | `free_dynamic_allocation` | 动态分配块的链表 |

### `struct dynamic_allocation_blocks`（由 `free_dynamic_allocation` 指向）

| 偏移 | 字段 | 描述 |
|--------|-------|-------------|
| `+0x00` | `next` | 空闲链表中的下一个块 |
| `+0x08` | `size` | 该块的大小 |
| `+0x10` | `block` | 由 `__morestack_allocate_stack_space` 返回的指针 |

## 利用路径

---

### 路径 A — `free_dynamic_allocation` → `stdin` → 写入 `__malloc_hook` / FSOP

**使用者：** exp.py、解法 1351、1980、8153、31599、32010、35917、37983

**步骤：**

1. **深度递归**以将 RSP 压入 mmap 分配的栈段（3× `alloca(0xFFF)` + 多次 `recurse()`）。
2. **精确的 `alloca` 大小**调整 RSP 位置，使 `scanf` 的局部变量覆盖 `free_dynamic_allocation`，写入 `&_IO_2_1_stdin_`。
3. **`release()` + `alloca(large)`** — 被破坏的 `free_dynamic_allocation` 使 `__morestack_allocate_stack_space` 返回 `stdin+0x90`（或类似偏移），从而获得**对 libc 数据的写原语**。
4. **覆盖 `_IO_2_1_stdout_`**，构造一个 stdout FILE 结构，使其 `_IO_write_base` 指向某个 GOT 项 → stdout 刷新时泄露一个已解析的 libc 地址 → **libc 基址**。
5. **覆盖 `stdin` vtable** 指针，指向一个伪造的 vtable，其中 `__underflow` = `one_gadget`。
6. **触发 `scanf`**（递归 + 选项 1）→ `__uflow` 通过伪造的 vtable 分发 → **shell**。

**变体（31599、32010、35917）：** 不进行 vtable 劫持，而是覆盖 `__malloc_hook`，写入 `one_gadget` 或某个 `puts` gadget。通过 `malloc()`（选项 2，堆分配）触发。某些解法使用 `__malloc_hook → puts_gadget` 进行两阶段泄露，然后再将 `__malloc_hook → one_gadget`。

**可靠性：** 一旦找到正确的递归深度和 alloca 大小，就是确定性的。本地与远程的偏移校准有所不同（通常只需做一个小的常数调整）。

---

### 路径 B — 段 `size` / `prev` 破坏 → 栈帧重叠 → ROP

**使用者：** 解法 59、363、550、821、1194、1458、1980、2673、5586、6748、9251、10102、14523、26957

最常见的方法。该路径不针对 `free_dynamic_allocation`，而是破坏段元数据以在更早的栈帧中实现**栈缓冲区溢出**。

**步骤：**

1. **通过精心设计的递归和 `alloca` 模式创建相邻的栈段**。可选地穿插大的 `malloc`（堆）分配，以控制 mmap 布局并制造空隙。
2. **触发 `scanf` 破坏**段的 `size` 字段（膨胀）或 `prev` 指针（重定向）。
3. **通过反复 `release()` 返回被破坏的段**。膨胀的 `size` 意味着该帧中随后的 `alloca` 可以**越过真实段边界**写入更旧帧的栈。
4. **用 ROP 链覆盖**返回帧保存的 RBP/RIP。
5. **ROP 泄露 libc**（例如 `puts(GOT_entry)` 或 `write(1, GOT_entry, 8)`）→ 计算 libc 基址。
6. **第二阶段 ROP**：`read` 到 BSS → `system("/bin/sh")`，或 `mprotect` + `read` shellcode → 跳转到 shellcode，或直接 `one_gadget`。

**常用 ROP gadget（无 PIE 二进制）：**
```python
pop_rdi     = 0x40194e
pop_rsi     = 0x4016df
pop_rdx_rax = 0x4026c5  # pop rdx; pop rax; add rsp, 8; pop rbp; ret
mprotect    = 0x400e98   # PLT
read_plt    = 0x400e48
puts_plt    = 0x400e10
write_plt   = 0x400e18
```

**变体（821，"memory gap"）：** 创建栈 A–D，利用 mmap 分配的堆在段之间制造空隙，释放堆以留下空隙，在高地址处将新段分配到该空隙中，使用 `scanf` 破坏较低段的 `size`，然后向下溢出到更旧的帧。

**变体（14523，"fake prev"）：** 覆盖段 A 的 `prev` 指针，使其指向 A 与 B 之间的伪造段头。伪造段头的 `prev` 被部分覆盖（1/16 暴力破解）以指向段 D。沿着伪造链弹出会跳过若干段，落到 C 中，攻击者可以在那里覆盖返回地址。

**可靠性：** 大多数变体是确定性的。解法 14523 需要对 `prev` 的部分覆盖进行 1/16 暴力破解。

---

### 路径 C — TLS 破坏 → `_call_tls_dtors` 劫持

**使用者：** 解法 9251

一条奇特的路径，目标是紧邻栈段的线程本地存储（TLS）区域：

1. **通过深度递归将栈段定位到紧邻 `fs_base`**（TLS 段）的位置。
2. **破坏 `fs:[-0x108]`**（一个 `__call_tls_dtors` 链表指针），将其改为指向攻击者控制数据的栈地址。
3. **破坏 `fs:[0x30]`**（用于 `PTR_DEMANGLE` 的指针保护值），写入 `value ^ read_gadget_addr`。
4. **调用 `exit()`**（通过向大小提示输入无效数据触发）→ `_call_tls_dtors` → 去混淆后的函数指针 → `read` gadget → 从 socket 读取 ROP 链 → `puts(GOT)` → libc 泄露 → `system("/bin/sh")`。

**可靠性：** ~15/16（取决于某个特定位置上 libc 地址是否没有 0xf 半字节）。

---

### 路径 D — 堆喷射 + `__malloc_hook` 覆盖

**使用者：** 解法 8153

1. **喷射堆**：0xFF 次大型 `malloc(0x20000)` 分配，每次都用 `p64(target_gadget)` 填充，以在内存中创建 "gadget sled"。
2. **触发 `scanf` 破坏**，获得靠近 `stdin` 的写指针。
3. **通过写原语覆盖 `__malloc_hook`**，写入某个 `puts` gadget 的地址。
4. **以 `size = GOT_entry` 触发 malloc** → `puts(GOT_entry)` 泄露 libc。
5. **覆盖 `__malloc_hook`**，写入 `one_gadget` → 触发 `malloc` → shell。

**可靠性：** ~1/32（堆喷射命中正确页面的概率）。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| `scanf` 破坏段元数据 | V1：split-stack + libc 栈使用 | 在深度/大小正确时确定性 |
| 写入 `stdin`/`stdout`/hooks | V1 → `free_dynamic_allocation` = `&stdin` | 确定性 |
| 栈帧重叠（ROP） | V2/V3：被破坏的 `size`/`prev` | 确定性（大多数变体） |
| 通过 stdout FSOP 泄露 libc | 构造的 stdout `_IO_write_base` = GOT | 确定性 |
| 通过 `puts(GOT)` ROP 泄露 libc | 栈重叠 → ROP 链 | 确定性 |
| 代码执行 | `one_gadget` / `__malloc_hook` / ROP → `system` | 确定性 |
| TLS 劫持 | 紧邻 TLS 的栈被破坏 | ~15/16 |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
# Binary (No PIE)
pop_rdi         = 0x40194e
pop_rsi         = 0x4016df
pop_rdx_rax     = 0x4026c5   # pop rdx; pop rax; add rsp, 8; pop rbp; ret
pop_rsp_r13     = 0x401ee1
mprotect_plt    = 0x400e98
read_plt        = 0x400e48
puts_plt        = 0x400e10
write_plt       = 0x400e18
GOT_puts        = 0x603f40

# libc
one_gadgets     = [0x45216, 0x4526a, 0xef6c4, 0xf0567]
system          = 0x45390
__malloc_hook   = 0x3c3b10
__free_hook     = 0x3c57a8
stdin           = 0x3c38e0   # _IO_2_1_stdin_
stdout          = 0x3c4620   # _IO_2_1_stdout_
```

## 解法 Write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `59.md` | B | 暴力破解栈对齐 → ROP | "靠运气解出来的"；后来才理解 scanf 破坏 |
| `363.md` | B | mprotect + read shellcode → ROP | "我也不理解自己的解法" |
| `550.md` | B | `free_dynamic_allocation` → 栈地址 → ROP | 对核心漏洞的清晰解释 |
| `821.md` | B | memory gap 技巧 → 栈重叠 → ROP + one_gadget | 详尽的 mmap 布局操控 |
| `1194.md` | B | scanf 伪造 `heap_alloca` 缓冲区 → ROP | 使用 `ret2csu` 构建干净的 ROP |
| `1351.md` | B | 深度递归 → mprotect + shellcode | 简洁；干净的 gadget 链 |
| `1458.md` | A | `free_dynamic_allocation` → stdin → `__malloc_hook` | 两阶段：malloc_hook → 泄露，再 → one_gadget |
| `1980.md` | B | scanf 头部破坏 → alloca 到栈 → ROP | 记录了漏洞机制 |
| `2673.md` | B | 在 `[rbx+0x28]` 留下伪造栈地址 → ROP | 简短但有效 |
| `2972.md` | B | 251 次 recurse + release 模式 → ROP | 解释极少；大量试错 |
| `5586.md` | B | 57× 栈填充 + 多次 release → ROP | 使用 `ret2csu` 模式 |
| `6748.md` | B | 大量 recurse（0x10×alloca + 0x60 bare）+ releases → ROP | 试错式对齐 |
| `8153.md` | D | 堆喷射 0xFF × malloc(0x20000) + `__malloc_hook` | ~1/32 可靠性；基于喷射 |
| `9251.md` | C | TLS 破坏 → `_call_tls_dtors` → read gadget → ROP | 最奇特的路径；~15/16 可靠性 |
| `10102.md` | B | 覆盖段 `prev` → 伪造段链 → 栈重叠 | 对 `prev` 部分覆盖的 1/16 暴力破解 |
| `14523.md` | B | 通过堆空隙获得相邻 mmap 栈 → scanf `size` 破坏 | 详细的 8 次失败尝试记录 |
| `26957.md` | B | 用低地址覆盖段头 `+0x00` → alloca 溢出 | 简洁 |
| `31599.md` | A | `free_dynamic_allocation` → stdin → `__malloc_hook` → 泄露 + one_gadget | 干净的两阶段利用 |
| `32010.md` | A | stdin 写入 → stdout FSOP 泄露 → stdout vtable → one_gadget | 使用 vtable `call [rax+0x38]` 的 FSOP 方法 |
| `35917.md` | A | stdin+0x90 写入 → `__malloc_hook` → puts 泄露 → one_gadget | 详尽；包含 `realloc` 对齐技巧 |
| `37983.md` | B | 滥用 mmap 排序 → 相邻栈 → scanf → ROP | 仅限本地；包含用于 scanf 偏移分析的 IDA 脚本 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用利用脚本（路径 A：FSOP stdin/stdout vtable 劫持） |
| `desc.txt` | 挑战描述 |
| `artifacts/babyallocator` | 原始挑战二进制（x86-64，stripped，-fsplit-stack） |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `solution/*.md` | 社区 write-up（21 个解法） |
