---
tags:
  - double-free
  - fastbin-dup
  - one-gadget
platform: pwnable.tw
points: 350
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "花朵节点上的 double-free 漏洞可实现 fastbin duplication，从而在 __malloc_hook 上分配 chunk 并执行 one_gadget。"
proof-of-concept: no
---

# Secret Garden — pwnable.tw（350 分）

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10203`
>
> Flag：`FLAG{FastBiN_C0rruption_t0_BUrN_7H3_G4rd3n}`

## 题目概览

一个基于菜单的堆题目二进制（x86-64，Full RELRO、PIE、NX、Stack Canary），基于 glibc 2.23 构建。程序在堆上管理一个 "flower" 结构体数组——每朵花都有一个名字缓冲区（大小由用户通过 `malloc` 控制）、一个 24 字节的颜色字符串和一个使用中标志。菜单提供：(1) Raise a flower（种花），(2) Visit the garden（访问花园），(3) Remove a flower（移除花朵），(4) Clean the garden（清理花园），(5) Leave（离开）。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
```

## 程序结构

### Flower 结构体（0x28 字节，由 malloc 分配）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00` | `in_use` | `uint32_t`（1 = 存活，0 = 已移除） |
| `0x08` | `name` | `char *`（由 malloc 分配，大小由用户控制） |
| `0x10` | `color` | `char[24]`（内联，scanf `%23s`） |

### 全局状态

- `flower_array[100]` — BSS 中的 `flower *` 指针数组（最多 100 朵花）
- `flower_count` — 已种下的花朵总数

### 菜单操作

1. **Raise** — 用 `malloc(0x28)` 分配结构体，用 `malloc(size)` 分配名字，通过 `read()` 读取名字，通过 `scanf` 读取颜色，并设置 `in_use = 1`。
2. **Visit** — 遍历数组，对 `in_use != 0` 的花朵打印其名字和颜色。
3. **Remove** — `free(flower->name)`，并将 `flower->in_use = 0`。**不会将 name 指针置空，不会将数组槽位置空，也不会释放结构体。**
4. **Clean** — 遍历数组，对 `in_use == 0` 的花朵：`free(flower_struct)`，并将数组槽位置空。

## 漏洞

### V1 — 名字缓冲区上的 Use-After-Free / Double-Free（主要，可利用）

**根本原因：** "Remove" 操作释放了花朵的名字缓冲区，但没有清空 `name` 指针或数组槽位。`in_use` 标志被置为 0，但 flower 结构体仍然可访问。这导致：

- **Use-After-Free**：在 Remove 之后，"Visit" 仍会打印 name 指针指向的内容（此时已是包含堆元数据的已释放内存——fd/bk 指针）。
- **Double-Free**：对同一朵花执行两次 Remove → 名字缓冲区被释放两次，破坏 fastbin freelist。

```c
// Remove (simplified pseudocode)
void remove_flower(int idx) {
    if (flower_array[idx] != NULL) {
        free(flower_array[idx]->name);   // free name buffer
        flower_array[idx]->in_use = 0;   // mark as removed
        // BUG: name pointer NOT cleared
        // BUG: array slot NOT nulled
        // BUG: struct NOT freed
    }
}
```

**影响：** 通过 Visit 可泄露已释放名字缓冲区的 `fd` 指针（位于 fastbin 中）或 `fd`/`bk` 指针（位于 unsorted/small bin 中）。Double-free 可实现 fastbin duplication 以完成任意写。

### V2 — 名字缓冲区上的部分写入（辅助条件）

**根本原因：** 种花时，名字通过 `read(0, name_buf, size)` 读取。由于 `read()` 不会添加 NUL 终止符，且 `calloc`/`malloc` 分配的缓冲区可能残留堆元数据，写入的字节数少于分配大小时会保留原有数据（来自已释放 chunk 的 libc 指针）。

```c
// Raise (simplified)
flower->name = malloc(size);
read(0, flower->name, size);  // partial write preserves old fd/bk at offset 8+
```

**影响：** 分配到此前存放过 unsorted bin 指针的 chunk，只写入 8 字节 → 偏移 8 处残留的 libc `main_arena+0x58` 指针得以保留 → 通过 Visit 泄露。

## 利用路径

所有解法都利用了 V1（UAF/double-free），差异在于泄露策略和代码执行技术。

---

### 路径 A — Unsorted Bin 泄露 + Fastbin Dup → 覆盖 `__malloc_hook`

**使用者：** exp.py、解法 2311、2605、821（方法 2）、1351，以及大多数 write-up

这是最经典、最常见的做法。

**步骤：**

1. **通过 unsorted bin 泄露 libc：**
   - 种下花 A（大小 > 0x80，例如 0x100）和花 B（作为屏障，防止 top chunk 合并）。
   - Remove A → 名字缓冲区进入 unsorted bin → `fd`/`bk` = `main_arena+0x58`。
   - Clean → 将 A 的结构体释放进 fastbin，并将槽位置空。
   - 以相同大小 Raise A' → 结构体复用 fastbin，名字复用同一个 unsorted chunk。
   - 只写入 8 字节 → 偏移 8 处的 libc 指针保留。
   - Visit → 读出 `main_arena+0x58` → `libc_base = leak - 0x3c3b78`。

2. **Fastbin Duplication（double-free）：**
   - 以大小 0x60 种下 D 和 E（chunk 大小 0x70 → fastbin 索引 5）。
   - Remove D、Remove E、Remove D → fastbin：`D → E → D`（成环）。
   - 以 `p64(__malloc_hook - 0x23)` 作为名字 Raise → 覆盖 D 的 `fd`。
   - 再 Raise 两次以消耗 E 和 D。
   - 下一次 0x70 分配返回 `__malloc_hook - 0x23` 处的伪造 chunk。
     - `__malloc_hook - 0x1b` 处的字节是某个 libc 指针的最高有效字节 = `0x7f`，可作为合法的伪造 chunk 大小（0x70 fastbin 且设置了 IS_MMAPPED）。

3. **向 `__malloc_hook` 写入 one_gadget：**
   - 伪造 chunk 起始于 `__malloc_hook` 之前 0x23 字节处。
   - 写入 `\x00 * 0x13 + p64(one_gadget)` → 覆盖 `__malloc_hook`。

4. **触发：**
   - 对任意花朵 double-free → glibc 检测到破坏 → `malloc_printerr` → `abort` 回溯 → 调用 `malloc` → `__malloc_hook` 触发 → `execve("/bin/sh")`。
   - 备选：再调用一次 Raise（菜单 1）来触发 `malloc`。

**one_gadget 偏移（glibc 2.23）：**
```python
0x45216   # rax == NULL
0x4526a   # [rsp+0x30] == NULL
0xef6c4   # [rsp+0x50] == NULL  (most commonly used)
0xf0567   # [rsp+0x70] == NULL
```

**可靠性：** 堆布局确定。可靠性接近 100%。

---

### 路径 B — Fastbin Dup → 任意读（伪造 Flower 结构体）→ 栈 ROP

**使用者：** 解法 8、10、59、78、184、644、821（方法 1）

该方法先构建任意读原语，然后覆盖栈上的返回地址。

**步骤：**

1. **通过 fastbin 泄露堆地址：**
   - Raise 并 Remove 若干相同大小的花朵，填充 fastbin。
   - Raise 一朵新花，使其结构体与已释放的 name 重叠 → Visit 泄露 `fd` 指针 → 得到 heap 基址。

2. **泄露 libc：**
   - 可以通过 unsorted bin（同路径 A），或利用堆地址泄露 + 任意读到达堆上的 libc 指针。

3. **通过 `environ` 泄露栈地址：**
   - 使用 fastbin dup 制造重叠的 flower 结构体 + 名字缓冲区。
   - 伪造一个 flower 结构体，其中 `name` 指向 `libc.sym['environ']`。
   - Visit → 打印 `environ` 的内容 → 得到栈地址。

4. **Fastbin Dup 到栈上：**
   - 寻找一个栈地址，使 `[addr+8]` 处包含 `0x7f`（合法的 fastbin 大小字节）。通常在 `environ_value - 0x18b` 或类似偏移处。
   - Double-free 0x70 大小的 chunk，将伪造的 `fd` 指向该栈地址。
   - 最后一次分配返回位于栈上的缓冲区。
   - 写入 ROP 链（`pop rdi; ret` → `/bin/sh` → `system`），覆盖 `read()` 的返回地址（因为 name 缓冲区的 `read()` 调用返回到存在漏洞的栈帧中）。

**可靠性：** 确定性。不需要 one_gadget 约束条件。

---

### 路径 C — Fastbin Dup → `_IO_list_all` / `stdout` vtable 劫持

**使用者：** 解法 78（变体）、138、278、365、370（变体）、100、1172、1236

该方法针对 glibc 2.23 中的 FILE 流 vtable 机制。

**步骤：**

1. **libc + 堆地址泄露：** 同路径 A/B。

2. **Fastbin Dup 到 `_IO_list_all` 或 `stdout`：**
   - 目标为 `_IO_list_all - 0x23`（存在 `0x7f` 大小字节）或 `stdout + 0xd8 - 0x3b`（类似）。
   - Double-free 0x70 chunk，将伪造的 `fd` 指向目标地址。

3. **覆盖 `_IO_list_all`**，使其指向一个受控的堆区域，其中包含：
   - 精心构造的伪造 `_IO_FILE` 结构体，满足特定字段约束。
   - 伪造的 vtable，其中 `__overflow` / `xsputn` 函数指针 = `one_gadget` 或 `system`。

4. **通过 `exit(0)`（菜单 5）或 `abort` 触发：**
   - `exit` → `__run_exit_handlers` → `_IO_cleanup` → `_IO_flush_all_lockp` → 遍历 `_IO_list_all` → 调用 vtable 函数 → one_gadget/system。
   - 或者：任意 malloc 错误（double-free）→ `malloc_printerr` → `abort` → `_IO_flush_all_lockp` → 同一路径。

**可靠性：** 需要仔细构造结构体。在 glibc 2.23 上有效（此时尚未强制 vtable 检查）。

---

### 路径 D — Fastbin Dup → 覆盖 `main_arena` top chunk → `__free_hook`

**使用者：** 解法 550

一种不寻常的方法：覆盖 `main_arena.top` 以重定向后续分配。

**步骤：**

1. 通过 UAF **泄露 libc + 堆地址**。
2. **Fastbin dup 到 `main_arena`**（使用某个在正确位置带有合法大小字节的堆地址）。
3. **覆盖 `main_arena.top`** 为 `__free_hook - 0xb58`（该地址处的非零数据充当新 top chunk 的 size）。
4. **反复分配**，使 top chunk 向 `__free_hook` 方向推进。
5. **覆盖 `__free_hook`** 为 `system`。
6. **释放**包含 `"/bin/sh"` 的 chunk → `system("/bin/sh")`。

**可靠性：** 可行，但需要大量分配才能到达 `__free_hook`。较脆弱。

---

### 路径 E — Unsorted Bin Attack → `global_max_fast` → 大尺寸 Fastbin → `__free_hook`

**使用者：** 解法 821（方法 1）

1. 执行 **unsorted bin attack**，将 `main_arena+0x58` 写入 `global_max_fast`，使所有大小的 chunk 都被当作 fastbin 处理。
2. **释放一个大 chunk** → 它进入某个映射到有用地址的“fastbin”槽位。
3. **从该 fastbin 分配**，得到靠近 `__free_hook` 的 chunk。
4. **覆盖 `__free_hook`** 为 `system`。

**可靠性：** 设置复杂，较少使用。

---

### 路径 F — `__realloc_hook` + `__malloc_hook` 组合

**使用者：** 解法 2311、2605

路径 A 的变体，用于处理 one_gadget 约束不满足的情况：

1. 同样的 fastbin dup 到 `__malloc_hook - 0x23`。
2. 将 `one_gadget` 写入 `__realloc_hook`，将 `__libc_realloc + 20` 写入 `__malloc_hook`。
3. 调用 `malloc` 时 → `__malloc_hook` → `__libc_realloc(+20)` → `__realloc_hook` → `one_gadget`。
4. 额外的 `realloc` 栈帧会调整 `rsp` 对齐，从而满足 one_gadget 约束。

## 利用原语小结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| libc 泄露（unsorted bin 的 fd/bk） | V1：释放进 unsorted bin 后通过 UAF 读取 | 确定性 |
| 堆地址泄露（fastbin fd） | V1：释放进 fastbin 后通过 UAF 读取 | 确定性 |
| Fastbin duplication | V1：对同一名字缓冲区 double-free | 确定性 |
| 任意写（fastbin dup） | 伪造 fd → 在目标地址分配 | 确定性（需要合法大小字节） |
| 栈地址泄露 | 通过伪造 flower 结构体任意读 → `environ` | 获得任意读后为确定性 |
| 代码执行 | `__malloc_hook`、`__free_hook`、vtable 或栈 ROP | 确定性 |

## 关键偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
main_arena      = 0x3c3b20
main_arena_top  = 0x3c3b78   # main_arena + 0x58 (unsorted bin head)
__malloc_hook   = 0x3c3b10
__realloc_hook  = 0x3c3b08
__free_hook     = 0x3c57a8
_IO_list_all    = 0x3c4520
_IO_2_1_stdout  = 0x3c4620
environ         = 0x3c5f38   # (in some solutions: __libc_argv = 0x3c82f8)
system          = 0x45390
bin_sh          = 0x18c177
pop_rdi         = 0x21102    # pop rdi; ret
one_gadgets     = [0x45216, 0x4526a, 0xef6c4, 0xf0567]
```

## 解题 write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `8.md` | B | 通过 environ 泄露进行 fastbin dup → 栈 ROP | 完整的任意读链；泄露堆、libc、栈、canary |
| `10.md` | B | 通过 TLS/mmap 泄露进行 fastbin dup → 栈 ROP | 不寻常：通过 mmap 分配的 chunk 从 TLS 区域泄露 libc |
| `59.md` | B | fastbin dup → 栈 ROP | 简洁的做法；通过 environ 泄露 libc 和栈地址 |
| `60.md` | B | unsorted bin 分割 → 栈 ROP | 通过剩余 chunk 的元数据泄露 libc |
| `78.md` | C | fastbin dup → `_IO_2_1_stdout_` vtable | 将 stdout 的 vtable 指针覆盖为伪造 vtable |
| `100.md` | C | fastbin dup → `_IO_list_all` → exit 触发 | 构造伪造的 IO 流，通过 exit(0) 触发 |
| `138.md` | C | fastbin dup → `_IO_list_all` | Ruby 利用脚本；通过 IO_flush_all 到达 one_gadget |
| `184.md` | B | 通过 `__libc_argv` 泄露进行 fastbin dup → 栈 ROP | 从 __libc_argv 而非 environ 泄露栈地址 |
| `278.md` | C | fastbin dup → stdout vtable 劫持 | 将 stdout 的 vtable 覆盖为包含 one_gadget 的伪造 vtable |
| `331.md` | A | unsorted bin 泄露 → fastbin dup → `__malloc_hook` | 第一次兼作 libc+堆泄露，随后覆盖 malloc_hook |
| `365.md` | C | fastbin dup → `_IO_list_all` + 伪造 IO | 在堆上构造完整的伪造 FILE 结构体 |
| `370.md` | A | 通过 IO_list vtable 进行 fastbin dup → `__malloc_hook` | 变体：将 IO stdout 的 vtable 覆盖为 one_gadget |
| `550.md` | D | fastbin dup → 覆盖 `main_arena.top` → `__free_hook` | 不寻常：劫持 top chunk 以到达 __free_hook |
| `644.md` | B | 通过 environ 进行 fastbin dup → 栈 ROP | 经典做法：泄露栈地址，ROP 到 read() 返回地址 |
| `821.md` | E + A | unsorted bin attack → `global_max_fast` + fastbin → `__free_hook` | 同一篇 write-up 中包含三种不同的利用方法 |
| `1172.md` | A | fastbin dup → `__malloc_hook` | 简洁；标准做法 |
| `1236.md` | A | fastbin dup → `_IO_2_1_stdout_` vtable | 将 stdout 的 vtable 覆盖为 one_gadget |
| `1351.md` | C | fastbin dup → stdout vtable | Ruby；通过 vtable 到达 one_gadget |
| `2311.md` | F | fastbin dup → `__realloc_hook` + `__malloc_hook` 组合 | 利用 realloc 修正 rsp 对齐以满足 one_gadget |
| `2605.md` | A | fastbin dup → `__malloc_hook` | 标准做法，包含详细的堆操作说明 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的利用脚本（fastbin dup → `__malloc_hook` → one_gadget） |
| `desc.txt` | 题目描述 |
| `artifacts/` | 原始题目二进制与 libc |
| `solution/*.md` | 社区 write-up（128 份解法） |
