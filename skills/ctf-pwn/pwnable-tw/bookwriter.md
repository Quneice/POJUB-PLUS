---
tags:
  - out-of-bounds-write
  - information-leak
  - house-of-orange
  - io-file-exploit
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
description: "在书籍作者名称命名过程中的 off-by-null 写入会泄露堆地址，而覆盖 top chunk 大小会通过 _IO_flush_all_lockp 触发 House of Orange 的 _IO_FILE vtable 利用。"
proof-of-concept: no
---

# BookWriter — pwnable.tw (500 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10304`
>
> Flag: `FLAG{Th3r3_4r3_S0m3_m4gic_in_t0p}`

## 挑战概述

一个堆笔记二进制（x86-64，Full RELRO、NX、Stack Canary、禁用 PIE），基于 glibc 2.23 构建。程序管理一个 "author" 名称以及最多 8 页动态分配的文本。程序**没有 free/delete** 操作 — 将块放入空闲链表的唯一方式是通过 House of Orange 技术（破坏 top chunk 大小，诱使 `sysmalloc` 释放旧的 top）。

基于 BKP CTF 2017 的 "memo" 挑战，修复了 bug 并修改了控制流。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT not writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      No PIE (0x400000)    # .bss addresses are fixed
```

## 全局数据布局（BSS）

```text
0x602040  num_pages         (uint32_t, max 8)
0x602060  author[0x40]      (char, NO NUL terminator if fully filled)
0x6020A0  page_ptrs[8]      (char *[8])
0x6020E0  page_sizes[8]     (uint64_t[8])
```

注意 `page_ptrs[8]`（位于 `0x6020E0`）与 `page_sizes[0]` 重叠。这是 off-by-one 索引技巧的关键。

## 漏洞

### V1 — 基于 `strlen` 的大小更新，位于 `edit()`（主要，堆溢出）

**根本原因：** 在 `edit()` 调用 `read_n(page, page_size)` 之后，它通过 `page_size = strlen(page)` 更新存储的大小。如果页面内容中没有 NUL 字节，`strlen` 会越过块边界走入下一个块的元数据。

```c
// edit() pseudocode
void edit(int idx) {
    read_n(page_ptrs[idx], page_sizes[idx]);  // fill to exact capacity
    page_sizes[idx] = strlen(page_ptrs[idx]); // BUG: strlen walks into next chunk
}
```

**触发：** 分配一个大小为 N 的页面，并用 N 个非 NUL 字节填满它。`strlen` 会读到块数据之外，进入下一个块的 `size` 字段（非零），返回一个大于 N 的值。此时第二次 `edit()` 就能写入到这个被膨胀的大小，从而溢出到相邻块中。

**影响：** 覆盖 **top chunk 的 size** 字段。这实现了 House of Orange：将 top chunk 大小设置为满足 `sysmalloc` 页对齐检查的值，然后 `malloc` 一个大于被破坏 top chunk 的请求 → `sysmalloc` 对旧 top 调用 `_int_free()`，将其放入 unsorted bin。

### V2 — `add()` 中的 off-by-one 索引（页面计数溢出）

**根本原因：** `add()` 函数扫描 `page_ptrs[0..8]`（9 个元素）寻找空闲槽，但数组只有 8 个条目。`page_ptrs` 的索引 8 与 `page_sizes[0]` 重叠。

```c
// add() pseudocode
for (int i = 0; i <= 8; i++) {   // BUG: should be i < 8
    if (page_ptrs[i] == NULL) {
        page_ptrs[i] = malloc(size);
        page_sizes[i] = size;
        break;
    }
}
```

**触发：** 填满全部 8 个页面槽（索引 0-7）。下一次 `add()` 会把 `malloc` 的返回值写入 `page_ptrs[8]`，而它实际上是 `page_sizes[0]`。现在 `page_sizes[0]` 包含一个**堆指针**（一个非常大的值），使 `edit(0)` 成为巨大的任意堆写入。

**该技巧的前提：** 如果 `page_sizes[0]` 为 0（页面 0 以大小 0 分配），那么 `page_ptrs[0]` 对扫描而言看起来是 NULL，因此索引 0 处的 `add()` 会替换它，`page_sizes[0]` 会被设为新的 `malloc` 返回值。无论哪种情况，`page_sizes[0]` 都会变得巨大。

### V3 — 作者缓冲区信息泄露（堆泄露）

**根本原因：** 位于 `0x602060` 的作者缓冲区为 0x40 字节。如果完全填满（没有 NUL 终止符），`information()` 函数会用 `printf("%s", author)` 打印它，这会继续读取到 `page_ptrs[0]` — 一个堆地址。

```c
// set author
read_n(author, 0x40);  // no NUL terminator if 0x40 bytes sent

// information()
printf("Author : %s\n", author);  // leaks page_ptrs[0] after the 0x40 author bytes
```

**影响：** 通过越过作者缓冲区读取 `page_ptrs[0]` 来泄露堆基址。

### V4 — 没有 `free()` 操作

程序不提供 delete/free 函数。这意味着：
- 标准的 UAF/double-free 攻击无法进行。
- 将块放入空闲链表的**唯一**方式是 House of Orange（V1 → 破坏 top chunk → `sysmalloc` 释放旧 top）。

## 利用路径

全部 90 个解法都使用 **House of Orange** 技术。它们的区别在于具体的 FSOP 布局以及触发伪造 `_IO_FILE` 执行的机制。

---

### 路径 A — House of Orange → 通过 `_IO_list_all` unsorted bin 攻击进行 FSOP（标准做法）

**使用者：** 约 95% 的解法（138、185、194、1172、1177、1303、1351、1689、1829、1922、1980、10840、17006、18324、21260 等）

**步骤：**

1. **堆泄露（V3）：** 发送 0x40 个非 NUL 字节作为作者。调用 `information()` → 作者字符串泄露到 `page_ptrs[0]` → 堆基址。

2. **top chunk 破坏（V1）：** 分配一个与 top chunk 相邻的页面（例如大小 0x18 或 0x28）。编辑两次：第一次通过 `strlen` 增大存储的大小，第二次将 top chunk 的大小覆盖为精心选择的值（例如 `0xfc1`、`0xfe1`、`0x0fc1`、`0x0ed1`）。新大小必须满足：
   - `old_top + new_size` 页对齐
   - `new_size > MINSIZE`
   - `prev_inuse` 位已设置

3. **触发 `sysmalloc`（House of Orange）：** `add(0x1000, ...)` — 请求超过被破坏的 top chunk 大小 → `sysmalloc` 将旧 top 释放到 **unsorted bin** 并 mmap 一个新区域。

4. **libc 泄露：** 从被释放的旧 top（现在位于 unsorted bin 中）分配一个小块。剩余的 unsorted 块其 `fd`/`bk` 指向 `main_arena+88`。用 `view()` 读取它 → libc 基址。

5. **off-by-one 索引技巧（V2）：** 填满剩余的页面槽。第 9 次 `add()` 将一个堆指针写入 `page_sizes[0]` → `edit(0)` 变成巨大的堆写入。

6. **构造伪造 `_IO_FILE` + unsorted bin 攻击：** 使用巨大的 `edit(0)` 写入：
   - 一个伪造的 `_IO_FILE_plus` 结构，其中 `flags = "/bin/sh\x00"`、`_IO_buf_size = 0x61`（以落到 `smallbin[4]`）、`bk = &_IO_list_all - 0x10`。
   - vtable 指针指向一个受控堆区域，其中包含 `system`，位于 `__overflow` 偏移处。
   - `_IO_write_ptr > _IO_write_base` 且 `_mode <= 0` 以通过 `_IO_flush_all_lockp` 检查。

7. **触发：** 调用 `add()`，其大小使 `malloc` 遍历 unsorted bin。unsorted bin 攻击将 `main_arena+0x58` 写入 `_IO_list_all`。在排序过程中，伪造块落入 `smallbin[4]`，可通过 `_IO_list_all->_chain->_chain` 到达。当 `_IO_flush_all_lockp` 遍历该链时（通过 `exit()` 或 `malloc_printerr`），它调用 `_IO_OVERFLOW(fake_file)` → `system("/bin/sh")`。

**触发变体：**
- **`exit()`（菜单选项 5）：** exp.py 使用这种方式 — 更干净，无需 abort。
- **`malloc_printerr`：** 大多数解法触发 unsorted bin 破坏，导致调用 `abort()` → `_IO_flush_all_lockp`。在 glibc 2.23 中，`abort()` 会刷新 IO。某些 libc 构建（例如 pwnable.tw 的）在 abort 时不刷新，因此需要改用 `exit()`。

---

### 路径 B — House of Orange 配合扩展的 top chunk 操控

**使用者：** 解法 194、1297、1316、1395、1986

有些解法完全避开 off-by-one 索引技巧，而是反复扩大 top chunk 破坏范围以深入到堆的更深位置：

1. 如上执行 House of Orange。
2. 获得 unsorted bin 后，**再次扩展旧 top chunk 大小**，通过第二次 `strlen` 技巧重叠额外的块。
3. 利用重叠区域直接写入伪造 `_IO_FILE`，无需依赖索引 8 的别名。

此变体更复杂，但避免了对 V2 的依赖。

---

### 路径 C — House of Orange → Unsorted Bin 攻击 → 覆盖 `__malloc_hook`

**使用者：** 解法 1177、1303

一些解法不用 FSOP，而是使用 unsorted bin 攻击覆盖不同的目标：

1. 执行 House of Orange 并获得 libc 泄露。
2. 使用 unsorted bin 攻击用一个受控指针破坏 `__malloc_hook`（或附近位置）。
3. 放置一个 `one_gadget` 地址到 `__malloc_hook`。
4. 触发 `malloc` → `one_gadget` → shell。

这需要更小心的堆布局，因为 unsorted bin 攻击只写入 `main_arena+0x58`（而非任意值）。解法们将其与额外的破坏链接起来，以把 `one_gadget` 放进 `__malloc_hook`。

---

### 路径 D — 作者缓冲区作为伪造块 / vtable 宿主

**使用者：** 解法 138、194、1177

由于作者缓冲区位于固定的 BSS 地址（`0x602060`），一些解法：

1. 使用 `information()` 的 "change author" 功能将受控数据写入作者缓冲区。
2. 将伪造 `_IO_FILE` 的 vtable 指向 `0x602060`（作者缓冲区）。
3. 在作者缓冲区内的正确 vtable 偏移处放置 `system`。

这利用了无 PIE 特性，获得可预测的 vtable 地址，无需基于堆的相对计算。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 堆地址泄露 | V3：作者 `printf` 溢出到 `page_ptrs[0]` | 确定性 |
| top chunk 大小破坏 | V1：基于 `strlen` 的大小增长（在 `edit()` 中） | 确定性 |
| 将旧 top 释放到 unsorted bin | 通过 `sysmalloc` 的 House of Orange | 确定性（大小正确时） |
| libc 泄露 | 从 unsorted bin 块读取 `fd`/`bk` | 确定性 |
| 巨大堆写入 | V2：off-by-one 索引，`page_sizes[0]` = 堆指针 | 确定性 |
| 覆盖 `_IO_list_all` | unsorted bin 攻击（`bk->fd = main_arena+0x58`） | 确定性 |
| 代码执行 | FSOP：`_IO_OVERFLOW` → `system("/bin/sh")` | 确定性 |

## Top chunk 大小的关键约束

破坏 top chunk 大小时，必须满足（`sysmalloc` 检查）：

```text
1. (old_top + old_size) must be page-aligned (0x1000)
2. old_size > MINSIZE (0x20)
3. old_size has PREV_INUSE bit set (LSB = 1)
4. old_size < requested_size (so sysmalloc triggers)
```

不同解法中使用的常见值（取决于分配偏移）：

| 相对页的块偏移 | Top chunk 大小 | 备注 |
|------------------------|---------------|-------|
| `0x30`（大小 0x18+meta） | `0xfd1` | 最常见 |
| `0x30` | `0xfe1` | 备选对齐 |
| `0x20`（大小 0x18） | `0xfe1` | |
| `0x120` | `0xed1` | 在较大的初始分配之后 |
| `0x220` | `0xde1` | |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
main_arena_off  = 0x3c3b20    # main_arena (unsorted bin = main_arena + 0x58 + 0x10)
__malloc_hook   = 0x3c3b10
_IO_list_all    = 0x3c4520
system          = 0x45390
one_gadgets     = [0x45216, 0x4526a, 0xef6c4, 0xf0567]
# unsorted bin leak: leaked_ptr - 0x3c4188 = libc_base  (or - 0x3c3b78 depending on chunk)
```

## 解法 Write-up

| 文件 | 路径 | 关键技术 | 备注 |
|------|------|---------------|-------|
| `138.md` | A + D | FSOP，vtable 位于堆中，`_wide_data` 技巧 | Ruby；使用 author 存放 vtable 数据 |
| `185.md` | A | 通过 `_IO_list_all` 的 FSOP，size-0 索引技巧 | 干净的 Python2；引用 angelboy 博客 |
| `194.md` | B | 扩展 top chunk，不使用索引 8 技巧 | 大的初始分配用于第二次 top 破坏 |
| `1172.md` | A | 标准 FSOP，`page_sizes[0]` 技巧 | 简洁；对约束有良好注释 |
| `1177.md` | A + C | unsorted bin → 作者缓冲区作为伪造块 → `__malloc_hook` | 使用 BSS 地址作为伪造块的 fd/bk |
| `1297.md` | B | 反复扩展 top，重叠多个块 | 复杂的多阶段堆操控 |
| `1303.md` | A + C | FSOP + `one_gadget`（经由 `__malloc_hook`） | 使用 unsorted bin 破坏链 |
| `1316.md` | B | 大分配实现重叠，`_IO_str_jumps` vtable | 使用 `_IO_str_jumps-8` 绕过 vtable |
| `1351.md` | A | 标准 FSOP，前导 NUL 字节用于重置大小 | |
| `1689.md` | A | 通过直接堆重叠的 FSOP | 紧凑；内联构造 vtable |
| `1829.md` | A | 带自定义 `_wide_data` 的 FSOP | |
| `1922.md` | A | 标准 FSOP | 干净，良好的日志 |
| `1980.md` | A | FSOP，详细的 `_IO_FILE` 字段注释 | 教学型：标注每个结构字段 |
| `1986.md` | A | FSOP，指出 `scanf` 内部使用 malloc | 提示：`scanf` 内部会调用 malloc |
| `2121.md` | A | vtable 位于 heap+offset 的 FSOP | |
| `10840.md` | A | 干净的 Python3 利用脚本 | |
| `17006.md` | A | 紧凑的 FSOP | |
| `18324.md` | A | FSOP，指出可靠性问题 | |
| `21260.md` | A | FSOP，详细的 vtable 计算 | |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用利用脚本（自包含，无 pwntools） |
| `desc.txt` | 挑战描述 |
| `artifacts/bookwriter` | 挑战二进制（x86-64，stripped） |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `solution/*.md` | 社区 write-up（90 个解法） |
