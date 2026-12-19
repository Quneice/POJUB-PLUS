---
tags:
  - off-by-null
  - heap-consolidation
  - fastbin-dup
platform: pwnable.tw
points: 400
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "创建 secret note 时的 off-by-null 字节可清除 prev_inuse 位，触发向堆中活动 chunk 的后向合并，从而覆盖 __malloc_hook。"
proof-of-concept: no
---

# Secret Of My Heart — pwnable.tw (400 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10302`
>
> Flag: `FLAG{It_just_4_s3cr3t_on_the_h34p}`

## 挑战概览

一个基于 glibc 2.23 的堆菜单程序（x86-64，Full RELRO、PIE、NX、Canary）。玩家可以添加、查看和删除 "secret"。每个 secret 的元数据结构体（0x30 字节）位于随机的 `mmap` 映射区域（以 `srand(time(0))` 作为种子）；其内容缓冲区通过 `malloc` 分配在主堆上。最大内容大小为 0x100，没有编辑原语。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO         # GOT not writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
```

## 关键数据结构

### Secret 结构体（0x30 字节，位于 mmap 区域）

```c
struct heart {            // 0x30 bytes, at mmap'd address
    size_t size;          // +0x00
    char   name[0x20];   // +0x08   read 0x20 bytes, NO NUL terminator
    char  *secret;        // +0x28   malloc(size), on main heap
};
```

secret 元数据数组位于一个随机的 `mmap` 地址，最多 100 个条目。`secret` 指针指向一个由 `malloc` 分配的堆 chunk，实际内容就存储在其中。

## 漏洞

### V1 — Off-by-One NULL 字节（Poison Null Byte）— 主要漏洞

**根本原因：** 创建 secret 时，内容通过 `read_n(buf, size)` 读取，然后在 `buf[bytes_read]` 处写入 NUL 终止符。如果恰好发送 `size` 字节（不带末尾换行），则 `bytes_read == size`，于是 NUL 字节被写到 `buf[size]` —— 超出已分配区域一个字节。

```c
// ADD function (decompiled)
chunk[5] = (size_t)malloc(size);
printf("secret of my heart :");
result = (_BYTE *)(chunk[5] + (int)read_F((void *)chunk[5], size));
*result = 0;   // <-- off-by-one NULL at buf[size]
```

**影响：** 当 `size == chunksize - 8`（例如 `size = 0xf8` → chunk `0x100`，或 `size = 0x88` → chunk `0x90`）时，NUL 字节会覆盖**下一个 chunk size 字段的最低字节**，清除其 `prev_inuse` 位（`0x101 → 0x100`）。这就是经典的 **poison null byte** 原语，可通过后向合并实现堆 chunk 重叠。

### V2 — Name 信息泄露（堆指针）

**根本原因：** `name` 字段通过 `read_F(name, 0x20)` 读取，该函数**不会**写入 NUL 终止符。`name[0x20]` 缓冲区之后紧跟着 `secret` 指针（一个堆地址）。`Show` 使用 `printf("Name : %s\n", name)`，会越过 0x20 字节一直读到堆指针。

```c
printf("Name : %s\n", (const char *)(unk_202018 + 48LL * idx + 8));
//                     name[0x20] || secret_ptr  ← leaked
```

**影响：** 用 0x20 个非 NUL 字节填满 name → `Show` 泄露 `secret` 堆指针 → 得到**堆基址**。

### V3 — 可预测的 mmap 地址（`srand(time(0))`）

**根本原因：** secret 元数据数组的地址由 `rand() & 0xfffff000` 派生，并以 `srand(time(0))` 作为种子。攻击者可以在同一时间本地调用 `srand(time(0))` 来预测该地址。

```c
srand(time(0));
do { addr = rand() & 0xfffff000; } while (addr <= 0x10000);
secrets = mmap(addr, ...);
```

**影响：** 获知 mmap 基址后，攻击者可以在元数据区域伪造 chunk，并针对该区域发起 fastbin 攻击（例如覆盖某个 secret 的 `secret` 指针以实现任意读/写）。

### V4 — 隐藏命令（0x1305）

在菜单选择中输入 `4869`（= `0x1305`）会打印 mmap 基址并退出。由于会终止连接，实际利用中并不实用，但可用于确认 mmap 地址。

## 利用路径

所有解法都使用 V1（poison null byte）实现 chunk 重叠。它们在具体的堆布局、泄露策略和最终劫持目标上各有不同。

---

### 路径 A — Poison Null Byte → Chunk 重叠 → Unsorted Bin 泄露 → Fastbin Dup → `__malloc_hook`

**使用者：** 约 80% 的解法（exp.py、8153、13204、25916、34817、37983、7905、18331 等）

这是主流方法：

1. **泄露堆基址（V2）：** 分配一个 name 填满 0x20 字节的 secret。`Show` 泄露相邻的 `secret` 指针 → 推导出堆基址。

2. **Poison null byte（V1）：** 依次分配 chunk A、B、C。释放 B，然后释放并重新分配 A，使其 `size = chunksize-8` 字节，以触发 off-by-one NULL，清除 C 的 size 字段中 B 的 `prev_inuse` 位。在填充区放置伪造的 `prev_size`，使 `free(C)` 触发后向合并，将 C 与 B 合并成一个大的空闲 chunk，从而**重叠覆盖**一个仍处于分配状态的小 chunk D（D 在释放前于 B 与 C 之间分配）。

3. **泄露 libc：** 重叠 chunk D 的数据现在与已释放的 unsorted bin 元数据重合。`Show(D)` 读取 `fd` 指针 → `main_arena + 0x58` → 减去偏移 → 得到 **libc 基址**。

4. **Fastbin dup / fastbin 攻击：** 利用重叠，修改某个已释放 fastbin chunk 的 `fd`，使其指向 `__malloc_hook - 0x23`（glibc 2.23 中经典的 0x7f size 技巧）。两次 `malloc(0x68)` 调用之后，第三次返回的指针会落在 `__malloc_hook` 附近。

5. **覆盖 `__malloc_hook`：**
   - **简单方式：** 将 `one_gadget` 直接写入 `__malloc_hook`。
   - **Realloc 技巧：** 将 `one_gadget` 写入 `__realloc_hook`，并将 `realloc + offset` 写入 `__malloc_hook`。当 malloc 触发时，它会跳转到 realloc，由 realloc 调整 `rsp`（通过额外的 `push` 指令），然后再 `call __realloc_hook`，从而满足 one_gadget 的 `[rsp+0x30]==NULL` 约束。

6. **触发：** 任何调用 `malloc` 的操作（例如添加新 secret，或通过 double-free 触发 `malloc_printerr`）→ one_gadget → shell。

**Realloc hook 技巧细节：**

```python
# user data starts at __malloc_hook - 0x13
payload = b'\x00' * 0x0b       # padding to reach __realloc_hook
payload += p64(one_gadget)      # __realloc_hook
payload += p64(realloc + 0xc)   # __malloc_hook
# Flow: malloc → jmp __malloc_hook (= realloc+0xc)
#       → push rbx; sub rsp,0x38; ... call __realloc_hook
#       → one_gadget with adjusted rsp
```

---

### 路径 B — Poison Null Byte + 可预测的 mmap（V3）→ Fastbin 指向 mmap 区域 → 任意读/写

**使用者：** 解法 370、8、59、821、1303、2277、3498、34817

该变体利用可预测的 mmap 地址在元数据区域伪造 chunk：

1. **预测 mmap 基址（V3）：** 在本地调用 `srand(time(0)); rand() & 0xfffff000`。

2. **泄露堆基址（V2）：** 与路径 A 相同。

3. **Poison null byte → 重叠：** 与路径 A 相同。

4. **针对 mmap 区域的 fastbin 攻击：** 将损坏的 fastbin `fd` 指向 mmap 元数据区域（其中包含 secret 结构体）。在 malloc 返回位于元数据区域的 chunk 后，覆盖某个 secret 结构体的 `secret` 指针，使其指向任意地址。

5. **任意读：** 将 `secret` 指向包含 unsorted bin `fd` 的堆地址 → `Show` 泄露 libc。

6. **任意写：** 将 `secret` 指向 `__malloc_hook`、`__free_hook` 或 `__environ` → 按需覆盖或泄露。

7. **劫持：**
   - `__free_hook = system` → 释放一个内容为 `"/bin/sh"` 的 secret。
   - `__malloc_hook = one_gadget` → 触发 malloc。

---

### 路径 C — Poison Null Byte → 通过 `__environ` 泄露栈 → 在栈上执行 ROP

**使用者：** 解法 8、59、3498

1. 与路径 A/B 相同的**重叠 + libc 泄露**。
2. **泄露栈地址：** 将某个 secret 的 `secret` 指针指向 `libc.__environ` → `Show` 泄露栈地址。
3. **针对栈的 fastbin 攻击：** 利用该栈地址，在 `read_n()` 返回地址附近找到一个 0x7f 字节，并在该处放置伪造的 fastbin chunk。
4. **ROP 链：** 覆写 `read_n()` 的返回地址为 `pop rdi; ret; "/bin/sh"; system`。

---

### 路径 D — House of Orange / FSOP（覆盖 `_IO_list_all`）

**使用者：** 解法 138、278、1006

该方法不针对 hook，而是破坏 `_IO_list_all` / `_IO_2_1_stdout_` 的 vtable：

1. **相同的重叠 + libc 泄露。**
2. **针对 `stdout` 的 fastbin 攻击：** 将 FILE 结构体的 vtable 指针覆盖为堆上的伪造 vtable，其中包含 `system` 或 `one_gadget`（放在 `xsputn` 槽位中）。
3. **触发：** 任意 `printf`/`puts` 调用都会调用被破坏的 vtable → shell。

另一种做法是将 `_IO_list_all` 破坏为指向堆上的伪造 FILE 结构体，并令其 overflow 处理函数为 `system`，然后触发 `malloc_printerr` → `_IO_flush_all_lockp` → shell。

---

### 路径 E — House of Einherjar（直接利用）

**使用者：** 解法 821、3498

该路径以不同方式使用 poison null byte —— 不采用标准的后向合并，而是精心构造 `prev_size`，使合并一路回溯到放置在 mmap 元数据区域或受控堆地址处的伪造 chunk，从而可以直接控制任意位置的分配。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| Off-by-one NULL 字节 | V1：add 中的 `buf[size] = 0` | 确定性 |
| 堆基址泄露 | V2：name[0x20] 未以 NUL 终止 | 确定性 |
| mmap 基址预测 | V3：`srand(time(0))` | 约 1 秒时间窗口 |
| Chunk 重叠 | V1 + 后向合并 | 确定性 |
| libc 泄露（unsorted bin fd） | 重叠 chunk 读取已释放的元数据 | 确定性 |
| Fastbin dup / poisoning | 重叠 → 同一 chunk 的双重视图 | 确定性 |
| 写入 `__malloc_hook` | 针对 `malloc_hook - 0x23` 的 fastbin 攻击 | 确定性 |
| 代码执行 | 使用 `one_gadget`，经由 `__malloc_hook` 或 `__free_hook` | 确定性 |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
__malloc_hook   = 0x3c3b10
__realloc_hook  = 0x3c3b08
__free_hook     = 0x3c57a8
__libc_realloc  = 0x83b10
main_arena + 88 = 0x3c3b78   # unsorted bin fd leak value
system          = 0x45390
environ         = 0x3c5f38
bin_sh          = 0x18c177
_IO_list_all    = 0x3c4520
stdout          = 0x3c4620

# Fake fastbin chunk for __malloc_hook
fake_chunk      = __malloc_hook - 0x23   # *(fake+8) = 0x7f from adjacent relocation

# one_gadgets
one_gadgets     = [0x4526a, 0xef6c4, 0xf0567]

# realloc trick offsets (realloc + N skips N bytes of push prologue)
realloc_offsets = [0x0, 0x2, 0x4, 0x6, 0xb, 0xc, 0xd]
# Winning combo: __malloc_hook = realloc+0xc, __realloc_hook = 0x4526a
```

## 解法文章

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `370.md` | B | mmap 预测 + fastbin 指向 mmap → vtable 攻击 | `_IO_2_1_stdout_` vtable 覆盖 |
| `8.md` | B + C | mmap 预测 + fastbin → environ → 栈 ROP | 完整链路：堆 → libc → 栈 |
| `59.md` | B + C | mmap 预测 + poison null → environ → 栈 ROP | 使用 numpy 预测 rand |
| `138.md` | D | 通过 `_IO_list_all` 实现 House of Orange / FSOP | Ruby 利用脚本；伪造 FILE 结构体 |
| `278.md` | D | Fastbin → stdout vtable 覆盖 | Ruby；破坏 `_IO_2_1_stdout_` |
| `550.md` | A | Poison null → 重叠 → unlink → libc → fastbin → `__free_hook` | 经典的 unlink + top chunk 技巧 |
| `821.md` | B + E | mmap 预测 + House of Einherjar → `__free_hook` | 配合 rand 服务器的双脚本方案 |
| `1006.md` | A | Poison null → 重叠 → fastbin dup → `__malloc_hook` | 先泄露堆的标准做法 |
| `1303.md` | B | mmap 预测 → fastbin 指向 mmap → `__malloc_hook` | 用于 srand/rand 的 C 辅助程序 |
| `2277.md` | B | mmap 预测 → fastbin 指向 mmap → `__free_hook` | 使用 unsorted bin attack |
| `3498.md` | B + E | mmap 预测 + Einherjar → fastbin → `__free_hook` | 详细的结构体分析 |
| `7905.md` | A | Poison null → 重叠 → unlink → libc 泄露 → fastbin → `__malloc_hook` | 结构清晰的利用脚本 |
| `8153.md` | A | Poison null → 重叠 → fastbin dup → `__malloc_hook` | Realloc hook 技巧 |
| `13204.md` | A | Poison null → 重叠 → `__malloc_hook` + one_gadget | 详细文章（中文） |
| `18331.md` | A | 标准 poison null → fastbin → `__malloc_hook` | 简明 |
| `25916.md` | A | Poison null → 重叠 → fastbin → `__malloc_hook` | double-free 触发 |
| `34817.md` | B + A | mmap 预测 + poison null → fastbin → `__malloc_hook` | Realloc 技巧 |
| `37983.md` | B + E | mmap 预测 + Einherjar → 分配到 mmap → `__malloc_hook` | Realloc 技巧，注释详尽 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的利用脚本（自包含，不依赖 pwntools） |
| `desc.txt` | 题目描述 |
| `artifacts/secret_of_my_heart` | 原始题目二进制（已 strip，PIE） |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `solution/*.md` | 社区解法文章（99 篇） |
