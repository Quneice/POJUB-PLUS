---
tags:
  - heap-buffer-overflow
  - unsorted-bin-attack
  - house-of-orange
platform: pwnable.tw
points: 500
arch: x86-64
libc: glibc-2.24
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "配方解析中的堆缓冲区溢出会破坏堆元数据以触发 House of Orange，并覆盖 glibc 2.24 中的 _IO_FILE 跳转表。"
proof-of-concept: no
---

# Food Store — pwnable.tw (500 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10406`
>
> Flag: `FLAG{C4ptur3_th3_Fl4g_c4ptuR3_the_f00d}`

## 挑战概览

一个菜单驱动的 "food store" 游戏二进制（x86-64，PIE、Full RELRO、NX、Stack Canary），运行在 Ubuntu 17.04 上，使用 glibc 2.24（无 tcache）。玩家管理配方、烹饪菜肴、在商店买卖食材、完成 NPC 委托，并赚取等级/能力值/金钱。seccomp 沙箱把系统调用限制为 `open`/`read`/`write`/`close`/`mmap`/`munmap`/`exit` —— 没有 `execve`。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO            # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
  Seccomp:  open/read/write/close/mmap/munmap/exit only
```

### 关键结构

```c
struct recipe {            // 0x90 bytes (malloc'd)
    char name[24];         // +0x00  (scanf "%23s")
    ingredient *ings[13];  // +0x18  (pointers to ingredient structs)
    recipe *next;          // +0x80  (singly-linked list)
};

struct ingredient {        // 0x30 bytes (calloc'd or custom)
    char name[32];         // +0x00
    int price;             // +0x20
    int quantity;          // +0x24
};

struct dish {              // 0x40 bytes (malloc'd when cooking)
    char name[24];         // +0x00
    int price;             // +0x18
    int energy;            // +0x1c
    dish *next;            // +0x20  (singly-linked list)
};
```

## 漏洞

### V1 — 未初始化的 `recipe->next` 指针（主要、可利用）

**根本原因：** 当 `add_recipe()` 通过 `malloc(0x90)` 分配一个新的 recipe 结构时，`next` 指针（位于偏移 `+0x80`）**从未被初始化**。如果该 chunk 之前被使用并释放过，那么残留的堆元数据（fd/bk 指针）或用户可控数据就会留在这片区域。

```c
// add_recipe (simplified)
recipe *r = malloc(sizeof(recipe));  // 0x90 bytes
scanf("%23s", r->name);             // name is written
// ... ingredient pointers are set ...
// r->next is NEVER set to NULL
recipe_head->next = r;              // inserted into linked list with stale next
```

**影响：** 通过精心安排分配与释放的顺序，使这个 0x90 字节的 chunk 在复用后 `+0x80` 处留有可控数据，攻击者就能让 `recipe->next` 指向任意地址。这带来：

- **伪造链表项**：`show_recipe()` 和 `remove_recipe()` 会遍历被破坏的链表，读取/释放攻击者控制的地址。
- **任意释放**：`remove_recipe()` 会释放位于攻击者所选地址的伪造 recipe chunk。
- **堆/libc/栈泄露**：伪造链表项中的 recipe 名称与食材数据会被打印，从而泄露指针。

### V2 — 重叠的分配大小（前置条件）

dish 结构为 0x40 字节，recipe 结构为 0x90 字节。通过先烹饪 dish 再释放，然后分配 recipe（或反之），可以安排不同大小的 chunk，使 recipe 的 `next` 字段与写入先前已释放的 dish 或 ingredient chunk 的数据重叠。

### V3 — 通过商店触发食材类型混淆（次要，金钱/能力值）

当制作一个自定义食材，然后购买同一个槽位时，自定义食材（价格随机且很高）会替换掉标准食材。用它烹饪配方会产出价值极高金钱和能量的 dish，从而实现后续分配所需的刷取。

## 利用路径

所有解法都需要大量 "游戏刷取" 来积累等级、能力值和金钱，以执行足够多的分配。flag 文件已被二进制预先打开为 fd 3，且 seccomp 阻止 `execve`，因此所有路径最终都以一条 ORW（open/read/write）ROP 链读取 flag 结束。

---

### 路径 A — 未初始化的 `next` → 堆/Libc 泄露 → `__free_hook` = `setcontext` → ORW ROP

**使用者：** 解法 370、8153、31599、37709

**步骤：**

1. **刷取：** 烹饪、进食、完成委托以到达等级 4+ 并积累足够金钱。
2. **堆泄露：** 安排分配/释放，使 recipe 未初始化的 `next` 指向一个含堆地址的空闲 chunk。`show_recipe()` 或烹饪菜单会把它作为 recipe 标题打印出来 → **堆基址**。
3. **libc 泄露：** 把某个伪造 recipe 的食材列表指向一个含 `main_arena` 指针的空闲 large/unsorted bin chunk。食材显示或 recipe 标题会泄露一个 libc 地址 → **libc 基址**。
4. **ORW ROP 布局：** 创建多个 recipe，其 24 字节名称各容纳 2 个 ROP gadget + 一个 `add rsp, 0x60; pop; pop; pop; ret` 滑动序列，把它们串联起来。
5. **覆盖 `__free_hook`：** 通过未初始化 next 技巧把 `__free_hook - 0x80` 链接进 recipe 列表。当 `remove_recipe()` "unlink" 这个伪造 recipe 时，会向 `__free_hook` 写入一个堆指针，随后用 `setcontext+0x35` 覆盖它。
6. **触发：** 释放一个 `+0xa0` 字段指向 ROP 链的 chunk。`setcontext` 迁移 rsp → ORW ROP 执行 → `read(3, buf, 0x100)` + `write(1, buf, 0x100)` → flag 输出到 stdout。

---

### 路径 B — 未初始化的 `next` → `_dl_open_hook` 劫持 → `gets` → ORW ROP

**使用者：** 解法 2311、22319、31599（替代方案）

1. **堆 + libc 泄露：** 同路径 A（未初始化的 `next` → bin 指针泄露）。
2. **Write-what-where：** 未初始化 next 原语能够把堆指针写入任何含零的地址。目标为 `_dl_open_hook`（`dlopen`/abort 期间使用的函数指针表）。
3. **触发 abort：** 释放一个非法/伪造的 chunk 地址 → glibc 检测到损坏 → 调用 `__libc_message` → `backtrace` → `_dl_open_hook->dlopen_mode()` → 受控调用。
4. **迁移 + `gets`：** 受控调用指向一个类似 `call [rax+0x48]` 的 gadget，且该偏移处是 `gets`。`gets()` 把一条 ORW ROP 链读到栈/堆上 → flag。

---

### 路径 C — 未初始化的 `next` → `__realloc_hook` = `leave; ret` → 栈迁移 → ORW ROP

**使用者：** 解法 8153、37709

1. 用同样的未初始化 next 技术**泄露堆 + libc**。
2. **把 `__realloc_hook - 0x80` 链接进 recipe 列表。** 利用 `remove_recipe()` unlink 把 `leave; ret` gadget 写入 `__realloc_hook`。
3. **准备 ROP payload** 于堆区域（recipe 名称 + `gets` 地址）。
4. **触发 `realloc(ptr, 0)`：** `remove_recipe` 内部调用 `realloc` → `__realloc_hook` 触发 → `leave; ret` 把 rsp 迁移到堆上含 `gets` 的 ROP 链。
5. **`gets` 读取最终的 ORW ROP** → `read(3, heap, 0x100)` + `write(1, heap, 0x100)` → flag。

---

### 路径 D — Unsorted Bin Attack → 破坏 `stdin->_IO_buf_end` → 栈覆盖 → ORW ROP

**使用者：** 解法 1351、755

1. 通过未初始化的 next **泄露堆 + libc**。
2. **Unsorted bin attack：** 把 unsorted bin 的 `bk` 破坏为指向 `stdin->_IO_buf_end - 0x10`。下一次从 unsorted bin 分配会把 `main_arena` 地址写到 `_IO_buf_end` 上，把 stdin 的内部缓冲区扩展到覆盖一大片可写区域。
3. **栈泄露：** 利用扩展后的 stdin 缓冲区，或通过伪造 recipe 读取 `__environ` 来泄露栈地址。
4. **通过 stdin 覆盖栈：** 下一次 `scanf` 会越过原缓冲区边界读取，直接写入栈上。把 `leave; ret` + ORW ROP 链注入返回地址区域。
5. **返回 → ROP → flag。**

---

### 路径 E — 通过对 Flag FILE 的 `fclose` 触发 FSOP → `_IO_str_overflow` → `setcontext` → ORW ROP

**使用者：** 解法 821、36997、2972

1. 通过未初始化的 next **泄露堆 + libc**。
2. **释放 flag FILE 结构：** 把伪造 recipe 列表指向预先打开的 flag 的 `FILE *`（位于堆上）。`remove_recipe()` 把它释放进 unsorted bin。
3. **在已释放的 FILE 上重新分配：** 使用 `make_ingredient`（商店菜单）分配与已释放 FILE 结构重叠的 chunk。伪造一个 `_IO_FILE_plus`，其中：
   - vtable 指向 `_IO_str_jumps - 0x10`（使 `__overflow` 槽位 → `setcontext+0x35`）
   - `_IO_buf_base` 设为含 ROP 链的堆地址
4. **触发 `fclose` 或 `exit`：** 程序退出时会调用 `fclose(f_flag)` → `_IO_OVERFLOW` 通过伪造 vtable 分派 → `setcontext` 迁移栈 → ORW ROP → flag。

---

### 路径 F — 把 `stdin->fd` 从 0 改为 3 → `scanf` 直接读取 Flag

**使用者：** 解法 408

1. 通过未初始化的 next + 食材类型混淆**泄露堆 + libc**。
2. **破坏 ingredient 指针：** 制作一个地址与 `stdin->fd - 0x24` 重叠的 ingredient（使该 ingredient 的 `quantity` 字段与 `stdin->fd` 别名）。
3. **递增 `stdin->fd`：** 访问商店触发 "restock" 操作，它递增 quantity 字段，把 fd 从 0 改为 3。
4. **`scanf("%23s")`（位于 `add_recipe` 中）** 现在从 fd 3（flag 文件）而非 stdin 读取 → flag 变成 recipe 名称 → 由 `show_recipe()` 打印。

**优雅之处：** 这条路径完全避免了 ROP —— 仅改变 `stdin->fd` 的一个字节，flag 就作为 recipe 标题出现。

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 未初始化的 `recipe->next` | V1：malloc 分配的 0x90 chunk 中的残留堆数据 | 确定性（配合精心的堆风水） |
| 链表中的任意地址 | V1 的应用：通过先前分配控制 `next` | 控制堆布局后 |
| 堆地址泄露 | 伪造链表项 → 作为 recipe 标题打印 | 确定性 |
| Libc 泄露 | 伪造 recipe 中的 unsorted/large bin fd/bk | 确定性 |
| 任意释放 | 对伪造链表项调用 `remove_recipe()` | 链表破坏后 |
| 代码执行 | `__free_hook`/`__realloc_hook`/`_dl_open_hook`/FSOP | 泄露后确定性 |
| 读取 Flag | ORW ROP（seccomp 阻止 execve） | 确定性 |

## 偏移（Ubuntu 17.04 libc 2.24-9ubuntu2.2）

```python
main_arena       = 0x3C1B00
__free_hook      = 0x3C3788
__realloc_hook   = 0x3C3778  # (also __memalign_hook - 0x10)
_dl_open_hook    = 0x3C6F48
setcontext       = 0x48045   # mov rsp, [rdi+0xa0]; ...; ret
pop_rdi          = 0x1FD7A
pop_rsi          = 0x1FCBD
pop_rdx          = 0x1B92
pop_rax          = 0x3A998
syscall_ret      = 0xBC765   # syscall; cmp rax, -0xfff; jae; ret
add_rsp_0x60_pop3 = 0xF8766  # add rsp, 0x60; pop rbx; pop rbp; pop r12; ret
leave_ret        = 0x424A5
```

## 解法 write-up

| 文件 | 主路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `370.md` | A | 未初始化 next → large bin 泄露 → `__realloc_hook` + `setcontext` → ORW | 用 ctypes 预测 RNG 以把握委托时机 |
| `821.md` | E | 未初始化 next → 释放 flag FILE → FSOP `_IO_str_overflow` → `setcontext` | 释放 `f_flag` FILE 结构，伪造 vtable |
| `2311.md` | B | 未初始化 next → `_dl_open_hook` → 触发 abort → `gets` → ORW | 把堆指针写入 `_dl_open_hook`，通过坏 free 触发 |
| `755.md` | D | 未初始化 next → unsorted bin attack → 破坏 `stdin->_IO_buf_end` → 栈 ROP | 扩展 stdin 缓冲区以覆盖栈 |
| `408.md` | F | 食材类型混淆 → 修改 `stdin->fd` 0→3 → scanf 读取 flag | 优雅：无 ROP，flag 成为 recipe 标题 |
| `1351.md` | D | 未初始化 next → unsorted bin attack → stdin 破坏 → 栈覆盖 | 与 755 类似，布局不同 |
| `8033.md` | A | 未初始化 next → `__free_hook` = `gets` → 栈迁移 → ORW | 覆盖 `__free_hook` 为 `gets`，然后读取 ROP |
| `8153.md` | A | 未初始化 next → `__free_hook` = `setcontext` → ORW | 路径 A 的干净实现 |
| `9251.md` | B + C | 未初始化 next → `_dl_open_hook` → `setcontext` → `gets` → ORW | 使用 `authdes_marshal` gadget 作为调用原语 |
| `22319.md` | B | 未初始化 next → `_dl_open_hook` → `setcontext+53` → `gets` → ORW | 从堆上的 `_IO_2_1_stderr_` 泄露 libc |
| `31599.md` | A | 未初始化 next → large bin 泄露 → 通过 unlink 的 `__free_hook` → `setcontext` → ORW | 详细，把 ORW 分散到多个 recipe 标题中 |
| `36134.md` | B | 未初始化 next → `_dl_open_hook` → `gets` → ORW | 制作自定义食材实现高价/高能力值利用 |
| `36997.md` | E | 未初始化 next → 释放 flag FILE → FSOP → `setcontext` → ORW | 用伪造 vtable 触发 `_IO_str_overflow` |
| `37709.md` | C | 未初始化 next → `__realloc_hook` = `leave; ret` → 堆迁移 → `gets` → ORW | 通过 `leave; ret` 在 `__realloc_hook` 中实现栈迁移 |
| `2972.md` | E | 未初始化 next → 释放 flag FILE → FSOP `_IO_str_overflow` → `setcontext` | 与 821 类似，堆喷射以重叠 FILE |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的利用脚本（基于 socket，针对 60s alarm 做流水线化） |
| `desc.txt` | 题目描述 |
| `artifacts/food_store` | 原始题目二进制 |
| `solution/*.md` | 社区 write-up（15 篇） |
