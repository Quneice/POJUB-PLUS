---
tags:
  - use-after-free
  - information-leak
  - fastbin-dup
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
description: "牢房便笺管理中的 use-after-free 可泄露堆和 libc 指针，随后通过 fastbin duplication 覆盖 __malloc_hook。"
proof-of-concept: no
---

# Break Out — pwnable.tw (350 分)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10400`

## 挑战概述

这是一个针对 glibc 2.23（无 tcache）编译的监狱管理程序（x86-64、PIE、Full RELRO、NX、Stack Canary）。它从一个冒号分隔的文件中加载囚犯数据库，并提供命令来 `list` 囚犯、为囚犯写 `note`（使用 `realloc`）以及 `punish` 囚犯（释放便笺）。关键的防御机制是 `secure_read()`：它在启动时解析 `/proc/self/maps` 以构建可写区域的 whitelist，并且每次向便笺缓冲区 `read()` 都会根据这个 whitelist 进行校验——只允许写入 **[heap]** 区域。这意味着朴素的堆溢出永远无法直接触及 libc/GOT/hook。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
```

提供两个文件：`breakout`（主二进制）和 `prisoner`（数据库文件）。

## 关键数据结构

### 囚犯结构体（0x40 字节，链表）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00` | `risk` | `char *`（指向静态字符串） |
| `0x08` | `name` | `char *` |
| `0x10` | `nickname` | `char *` |
| `0x14` | `age` | `int32_t` |
| `0x18` | `cell` | `int32_t` |
| `0x20` | `sentence` | `char *` |
| `0x28` | `note_size` | `int32_t` |
| `0x2c` | `pad` | `int32_t` |
| `0x30` | `note` | `char *`（经 realloc 重新分配） |
| `0x38` | `next` | `struct prisoner *` |

囚犯以单链表存储。`note` 命令会调用 `realloc(prisoner->note, size)` 并通过 `secure_read` 写入。`punish` 命令调用 `free(prisoner->note)` 时**不清空指针**——典型的悬空指针。

### Whitelist（`secure_read` 防御机制）

启动时，`secure_self()` 解析 `/proc/self/maps`，并将 `[heap]` 区域的起始和结束地址存入 BSS 全局变量（`dst_whitelist`）。每次 `secure_read()` 调用都会校验目标缓冲区是否位于该范围内。这阻止了直接写入 libc、栈或 BSS。

## 漏洞

### V1 — `punish` 中的 Use-After-Free / 悬空指针

**根本原因：** `punish(cell)` 调用 `free(prisoner->note)`，但**没有**设置 `prisoner->note = NULL` 或 `prisoner->note_size = 0`。

**影响：**
- **UAF 读：** 释放之后，`list` 仍会打印便笺内容，从而泄露堆元数据（已释放 chunk 的 fd/bk 指针）。
- **经 realloc 重叠的 UAF 写：** 由于结构体指针数组和便笺缓冲区都在堆上，对某个囚犯便笺的 `realloc` 可能分配到与已释放囚犯结构体重叠的内存，从而完全控制另一个囚犯的字段（name、note 指针、next 指针、note_size）。

### V2 — 通过操纵 `next` 指针伪造囚犯

**根本原因：** 实现 V1 重叠之后，攻击者可以将某个囚犯的 `next` 指针设为包含受控数据的任意堆地址。`list` 命令会沿着链表遍历并打印假囚犯的字段，包括其 `note` 指针（用于读取）以及 `name`/`risk`（用于显示——即泄露原语）。

**影响：** 通过将 `next` 指向精心构造的假囚犯结构体：
- 将 `note` 设为任意地址 → `list` 会泄露其内容
- 将 `note_size` 设为受控值 → 随后的 `note` 命令会写入任意的 `note` 地址
- 这带来了**堆内的任意读/写**，再借助进一步的技巧可扩展到堆外。

## 利用路径

所有解法都从 V1（UAF）开始以取得堆控制权，之后在如何**绕过 `secure_read`** 以写入堆外这一点上各有不同。

---

### 路径 A — Unsorted Bin Attack → 覆盖 `dst_whitelist` → `__realloc_hook` = `system`

**使用者：** 解法 59、278、408、exp.py 变体

**步骤：**

1. **泄露堆基址：** 通过 `punish` 释放一个囚犯结构体，然后对另一个囚犯使用 `note` 分配到该已释放结构体中。`list` 会从重叠的结构体字段中透露堆指针。

2. **泄露 PIE 基址：** 使用伪造囚犯技术（V2）读取某个已知囚犯的 `risk` 字段——它指向二进制中某个固定偏移处的字符串（例如 `"High"`）→ 得到 PIE 基址。

3. **泄露 libc 基址：** 拿到 PIE 基址后，将假囚犯的 `note` 指向某个 GOT 表项（例如 `got["mprotect"]`）→ `list` 泄露已解析的地址 → 得到 libc 基址。

4. **通过 unsorted bin attack 绕过 `secure_read`：**
   - 伪造一个囚犯，其 `next` 指向 BSS 中 `dst_whitelist` 附近的位置。
   - 使用 unsorted bin attack（将 unsorted bin chunk 的 `bk` 覆盖为 `&dst_whitelist - 0x10`）写入一个 `main_arena` 地址覆盖 `dst_whitelist`。
   - 现在 `secure_read` 认为整个 libc 数据段都是可写的。

5. **覆盖 `__realloc_hook`：** 将假囚犯的 `note` 指向 `__realloc_hook`，写入 `system`（经由 `note`）。

6. **触发：** 让某个囚犯的便笺内容为 `"/bin/sh\0"`——对它的 `realloc` 调用会触发 `__realloc_hook(system)` → 获得 shell。

---

### 路径 B — House of Orange（经由 `_IO_list_all` 的 FSOP）

**使用者：** 解法 57、186、1303、1980、2233、2972、3025、3917、8153、9251

**步骤：**

1. **泄露堆 + libc：** 同路径 A 的第 1-3 步（UAF 重叠 → 伪造囚犯 → 读取指针）。

2. **在堆上伪造 unsorted bin chunk：** 利用假囚犯的 `note` 写入构造一个假的 unsorted bin chunk，其内容为：
   - `fd = 0`（使 unsorted bin 遍历崩溃）
   - `bk = &_IO_list_all - 0x10`（unsorted bin attack 的目标）
   - size 字段设为 `0x61`（匹配 smallbin[4]）
   - 前 8 字节为 `"/bin/sh\0"`

3. **构造假的 `_IO_FILE_plus` 结构体：** 嵌入在 chunk 头部之后：
   - `_IO_write_ptr > _IO_write_base`（触发 overflow 路径）
   - `_mode = 0` 或 `_mode = -1`
   - `vtable` → 指向堆上的假 vtable
   - 假 vtable 的 `__overflow` 槽位 → `system`

4. **触发：** 任何对 unsorted bin 进行排序的 `malloc`（或 `exit()`）→ glibc 遍历 `_IO_list_all` → 找到假 FILE → 调用 `vtable->__overflow(file)` → `system("/bin/sh")`。

**备注：** 这只要求能够写堆，因此完全绕过了 `secure_read`——无需破坏 whitelist。

---

### 路径 C — Fastbin Attack → 覆盖 `__malloc_hook`

**使用者：** 解法 6923、21490、31599、exp.py

**步骤：**

1. **泄露堆 + libc：** 使用同样的 UAF 技术。

2. **Fastbin 布置：** 通过操纵假囚犯的 note 指针制造重叠 chunk。释放一个 `0x70` 大小的 chunk，然后利用写原语将其 `fd` 指针覆盖为 `__malloc_hook - 0x23`（经典的 glibc 2.23 `0x7f` 假大小技巧）。

3. **沿 fastbin 分配：** 两次 `malloc(0x60)` 调用——第二次会返回位于 `__malloc_hook - 0x23` 的假 chunk。

4. **写入 hook：** 填充 0x13 字节到达 `__realloc_hook`，然后写入：
   - `__realloc_hook = one_gadget`（例如 `0xf0567`）
   - `__malloc_hook = __libc_realloc + 0xb`（`push rbp` 入口，它会调整栈使 `[rsp+0x70] == NULL`，满足 one_gadget 的约束）

5. **触发：** 下一次 `malloc` → `__malloc_hook` → `realloc(+0xb)` → `__realloc_hook` → one_gadget → shell。

**Whitelist 绕过：** 关键洞察在于 `realloc` 会先把旧内容复制到新 chunk。通过把 payload 预先放在旧便笺中（它在堆上，能通过 `secure_read`），再触发一次 `realloc` 分配到 `__malloc_hook` 大小的块，复制操作就会把 payload 写入 libc 内存——绕过了 `secure_read`，因为 `realloc` 内部的 `memcpy` 不经过 whitelist 检查。

---

### 路径 D — 覆盖 `_IO_file_jumps` / stdout vtable

**使用者：** 解法 363、786

**步骤：**

1. **泄露 libc：** 通过 UAF + 伪造囚犯读取。

2. **伪造囚犯**，其 `next` 指向 libc 中的 `_IO_file_jumps(stdout) - 0x30`。这样假囚犯的 `note_size`/`note` 字段就与 stdout vtable 指针区域重叠。

3. **覆盖 `stdout` 的 vtable 指针**，使其指向堆上受控的假 vtable，并将 `__xsputn` 或 `__overflow` 槽位设为 one_gadget 或 `system`。

4. **触发：** 任意 `puts`/`printf` 输出（例如 `list`）都会使用被破坏的 vtable → 获得 shell。

---

### 路径 E — Large Bin Attack → `_dl_open_hook` + ROP

**使用者：** 解法 8033

**步骤：**

1. **泄露所有地址：** 通过标准的 UAF 链泄露堆、PIE、libc 地址。

2. **Large bin attack：** 制造 large bin chunk，然后破坏某个 large bin chunk 的 `bk_nextsize`，使其指向 `_dl_open_hook - 0x10`。在下一次 large bin 插入时，`_dl_open_hook` 会被覆盖为一个堆地址。

3. **在堆上准备 ROP 链：** 使用 `setcontext+53` 作为栈转向 gadget，配合调用 `execve("/bin/sh", NULL, NULL)` 的 ROP 链。

4. **触发 `abort`：** 破坏 chunk 元数据导致 glibc 断言失败 → `abort()` → 使用 `_dl_open_hook` → 跳转到堆 → 栈转向 → ROP 链 → shell。

---

### 路径 F — `__free_hook`（经由 `note_size = malloc_size` 技巧）

**使用者：** 解法 3917

**步骤：**

1. **伪造囚犯**，其 `next` 指向 `__free_hook - 0x28`。在假囚犯布局中，`note_size` 字段与 `__free_hook` 的高字节重叠，而 `note` 字段与 `__free_hook` 重叠。

2. **将 `one_gadget` 写入 `__free_hook`**：对假牢房调用 `note`——此时会调用 `realloc`，其参数为 `size = note_size`（即 hook 地址的高位，被解释为整数）。这导致一次巨大分配 → 旧便笺被释放 → `__free_hook` 触发。

3. **另一种方式：** 通过 `note(cell, oneshot_low16, "A")` 逐 2 字节写入 one_gadget 地址，该调用执行 `realloc(note, low16)`——size 本身就是地址片段，会被写入 `note_size`，其位置与 `__free_hook` 重叠。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 堆指针泄露 | V1：UAF + `list` 读取已释放 chunk 元数据 | 确定性 |
| PIE 基址泄露 | V2：假囚犯的 `risk`/`name` → 二进制字符串指针 | 确定性 |
| libc 泄露 | V2：假囚犯的 `note` → GOT 表项，或 unsorted bin fd/bk | 确定性 |
| 任意堆读/写 | V2：带受控 `note`/`note_size` 的假囚犯 | 确定性 |
| Whitelist 绕过（House of Orange） | 路径 B：只需写堆，无需破坏 whitelist | 约 50%（堆对齐） |
| Whitelist 绕过（unsorted bin attack） | 路径 A：覆盖 BSS 中的 `dst_whitelist` | 确定性 |
| Whitelist 绕过（fastbin + realloc 复制） | 路径 C：`realloc` 的 memcpy 绕过 `secure_read` | 确定性 |
| 代码执行 | `__realloc_hook`/`__malloc_hook`/`__free_hook` 或 FSOP | 绕过之后确定性 |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
__malloc_hook  = 0x3c3b10
__realloc_hook = 0x3c3b08
__free_hook    = 0x3c57a8
_IO_list_all   = 0x3c4520
system         = 0x45390
one_gadgets    = [0x45216, 0x4526a, 0xef6c4, 0xf0567]
# realloc + 0xb (push rbp trampoline for one_gadget stack fix)
realloc_tramp  = 0x83b1b
# Binary offsets
str_High       = 0x1c28       # "High" string in .rodata
whitelist_bss  = 0x203030     # dst_whitelist pointer in .bss
got_mprotect   = 0x202ed8
```

## 解题 Write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `57.md` | B（House of Orange） | UAF → 伪造囚犯 → 伪造 unsorted bin → FSOP | 需要 libc 基址低位为负向对齐条件 |
| `59.md` | A（Unsorted bin） | UAF → 泄露全部 → unsorted bin 覆盖 whitelist → `__realloc_hook` | 详细的 bug 解释 |
| `186.md` | B（House of Orange） | 仅靠堆写入的简单 House of Orange | 循环重试以保证可靠性 |
| `278.md` | A（Unsorted bin） | Ruby exploit；UAF → 绕过 whitelist → `__realloc_hook = system` | 干净的结构体操纵 |
| `363.md` | D（stdout vtable） | 覆盖 stdout 的 `_IO_file_jumps` 指针 → one_gadget | 无需堆技巧 |
| `408.md` | A（Unsorted bin） | UAF → unsorted bin `bk` → whitelist → `__realloc_hook` | 针对 binmap 的堆整理 |
| `786.md` | D（stdout vtable） | 假囚犯 `next` → libc FILE vtable 区域 → one_gadget | 仅依赖应用逻辑 |
| `1303.md` | B（House of Orange） | 完整 FSOP，含详细的假 `_IO_FILE_plus` 布局 | 远程堆偏移问题 |
| `1980.md` | C（Fastbin） | UAF → 栈泄露 → PIE 泄露 → fastbin attack → one_gadget | 通过 `environ` 泄露 |
| `2121.md` | C（Fastbin） | 经典的 fastbin 到 `__malloc_hook - 0x23` | 标准 0x7f 技巧 |
| `2233.md` | B（House of Orange） | Unsorted bin → `_IO_list_all` → FSOP → `system("/bin/sh")` | |
| `2972.md` | B（House of Orange） | 紧凑的 House of Orange 实现 | |
| `3025.md` | B（House of Orange） | “ez challenge, hard to get shell in remote env” | 远程堆偏移问题 |
| `3917.md` | F（`__free_hook`） | 假囚犯 `next` → `__free_hook - 0x28` → 逐 2 字节写入 one_gadget | 有创意的 `note_size` 滥用 |
| `6923.md` | C（Fastbin） | UAF → 重叠 chunk → fastbin fd → `__malloc_hook` → one_gadget | |
| `8033.md` | E（Large bin） | Large bin attack → `_dl_open_hook` → `setcontext` 栈转向 → ROP | 最复杂的路径 |
| `8153.md` | B（House of Orange） | 使用 `_IO_list_all` 的 FSOP | 中文 write-up |
| `9251.md` | B（House of Orange） | UAF → 伪造囚犯 → House of Orange FSOP | |
| `13344.md` | B（House of Orange） | 通过假 FILE 的 FSOP；通过 `environ` 泄露全部 | 干净的 Python3 exploit |
| `21490.md` | C（Fastbin） | Fastbin + realloc 复制绕过 `secure_read` | `realloc` 的 `memcpy` 是关键 |
| `31599.md` | C（Fastbin） | UAF → fastbin → `__malloc_hook` → `realloc_tramp` + one_gadget | 标准的 hook 链 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的 exploit 脚本（fastbin + realloc hook 链） |
| `desc.txt` | 挑战描述 |
| `artifacts/breakout` | 挑战二进制（已 strip、PIE） |
| `artifacts/prisoner` | 囚犯数据库文件 |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `solution/*.md` | 社区 write-up（72 篇解法） |
