---
tags:
  - use-after-free
  - double-free
  - tcache-poisoning
  - io-file-exploit
platform: pwnable.tw
points: 350
arch: x86-64
libc: glibc-2.29
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "在仅有两个分配槽的情况下，利用 realloc(ptr, 0) 的双重释放，可通过 tcache poisoning 破坏 _IO_2_1_stdout_ 并劫持 __free_hook。"
proof-of-concept: no
---

# Re-alloc Revenge — pwnable.tw（350 分）

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10310`
>
> Flag: `FLAG{r3alloc_the_heap_r3alloc_the_file_Str34m_r3alloc_my_lif3}`

## 挑战概览

一个堆菜单二进制（x86-64、Full RELRO、PIE、NX、Canary、FORTIFY），链接 **glibc 2.29**（Ubuntu 2.29-0ubuntu2）。程序仅提供两个堆槽（`heap[0]`、`heap[1]`），分配上限为 `0x78` 字节，且**没有查看/打印功能**。所有分配底层都使用 `realloc()` —— 连“释放”操作也是 `realloc(ptr, 0)`。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO          # GOT not writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
  FORTIFY:  Enabled
```

## 程序逻辑

| 菜单 | 操作 | 行为 |
|------|--------|----------|
| 1 分配 | `allocate(idx, size, data)` | 要求 `heap[idx] == NULL`；`size <= 0x78`；`malloc(size)` + `read_input` |
| 2 重分配 | `reallocate(idx, size, data)` | 要求 `heap[idx] != NULL`；`size <= 0x78`；`realloc(ptr, size)` |
| 3 释放 | `rfree(idx)` | `realloc(heap[idx], 0)` 然后 `heap[idx] = NULL` |
| 4 退出 | | |

## 漏洞

### V1 — `realloc(ptr, 0)` 导致的 UAF / 悬空指针（主要）

**根本原因：** `reallocate` 函数（菜单选项 2）调用 `realloc(heap[idx], size)`。当 `size == 0` 时，glibc 的 `realloc` 行为等同于 `free(ptr)` 并返回 `NULL`。程序检查返回值 —— 由于是 `NULL`，就将其视为“失败”，并**不清除 `heap[idx]`**：

```c
// reallocate (simplified)
void *p = realloc(heap[idx], size);
if (p == NULL) {
    // "failure" path — heap[idx] NOT cleared
    return;
}
heap[idx] = p;  // only reached if realloc succeeded
```

相比之下，干净的 `rfree`（菜单选项 3）也调用 `realloc(ptr, 0)`，但会**无条件**将 `heap[idx] = 0`。

**影响：** 执行 `realloc(idx, 0)` 之后，`heap[idx]` 保留着指向已释放 chunk 的悬空指针。这使得：
- **UAF 写入**：`realloc(idx, original_size, data)` 会写入已释放的 chunk（修改其在 tcache 中的 `fd` 指针）。
- **双重释放**：再次执行 `realloc(idx, 0)` 会第二次释放同一个 chunk（需要先清除 tcache 的 `key` 字段以绕过 glibc 2.29 的双重释放检测）。

### V2 — `allocate` 中的 Off-by-One NULL（次要，前置条件）

`allocate` 函数中的 `read_input` 会在 `buf[nread]` 处追加一个 NUL 字节。当恰好发送 `size` 字节（不带换行）时，这会在 chunk 可用区域之外多写一个 `\x00` —— 一个**毒空字节（poison null byte）**，可以破坏下一个 chunk 的 size 字段。

## 关键限制

- **仅有 2 个槽**（`heap[0]`、`heap[1]`）—— 严重限制堆操作。需要创造性地使用 `realloc` 来调整大小、分割或合并 chunk。
- **最大 0x78** —— 所有分配都落在 tcache bin（0x20–0x80）内。要获得 libc 指针，必须设法让 chunk 进入 unsorted/smallbin。
- **无输出原语** —— 没有“view”或“print”函数。泄露必须来自 FSOP（覆写 `_IO_2_1_stdout_`）。
- **Full RELRO** —— GOT 只读。必须针对 hook（`__free_hook`、`__malloc_hook`、`__realloc_hook`）。
- **glibc 2.29** —— tcache 带有用于双重释放检测的 `key` 字段（通过 UAF 覆写它以绕过）。

## 关键技术：仅用 2 个槽实现 Tcache Poisoning

仅有 2 个槽时的基本 write-what-where 原语：

```python
alloc(0, 0x78)                      # allocate chunk P (tcache bin 0x80)
realloc(0, 0)                       # free P → tcache[0x80] = [P], heap[0] = P (dangling)
realloc(0, 0x78, p64(target_addr))  # UAF write: P.fd = target_addr
alloc(1, 0x78)                      # pop P from tcache; entries[0x80] = target_addr
realloc(1, 0x28)                    # shrink P to 0x30, remainder goes to different bin
free(1)                             # free P(0x30) → tcache[0x30]; heap[1] = NULL
alloc(1, 0x78, payload)             # pops target_addr from tcache[0x80] → write payload there
```

技巧在于：弹出 P 之后，在释放之前把它缩小到**不同的大小**，这样 tcache[0x80] 的头部就会一直指向 `target_addr`。

## 利用路径

全部 51 个解法共享相同的核心策略（V1 UAF → tcache poison → stdout 泄露 → hook 覆写），主要区别在于如何获取 libc 指针。

---

### 路径 A — 伪造大 chunk → Unsorted Bin → 部分覆写 stdout（最常见）

**使用者：** 解法 821、2972、3025、3148、6923、7905、8153、9074、9251、9448、15522、17006、20719、26250、31599、34817、exp.py

**步骤：**

1. **伪造大 chunk**（大小 `0x421`–`0x811`）：通过 `realloc` 调整大小，向相邻 chunk 写入伪造的 size 字段。伪造的 chunk 必须足够大以绕过 tcache（> 0x408 字节，或将 tcache 计数填满到 7）。

2. **释放伪造的 chunk**，使其进入 **unsorted bin**。这会将 `main_arena` 指针（libc 地址）写入 chunk 的 `fd`/`bk` 字段。

3. **部分覆写** `fd` 指针（低 2 字节），将其重定向到 `_IO_2_1_stdout_`（或 `stdout - 8`）。由于 libc 按页对齐，第 4 个半字节（第 12–15 位）是随机的 → **1/16 暴力破解**。

4. **在 stdout 处分配**，将其 `_flags` 覆写为 `0xfbad1800`，并将 `_IO_read_ptr`、`_IO_read_end`、`_IO_read_base` 清为零。接下来的 `puts()` 调用（菜单输出）就会泄露 libc 内存。

5. **根据泄露值计算 libc 基址**：`libc_base = leaked_ptr - 0x1e7570`。

6. **Tcache poison** 某个 bin 使其指向 `__free_hook - 8`（或 `__realloc_hook`）。写入 `"/bin/sh\0" + p64(system)`。

7. **触发**：`free(idx)` → `realloc(heap[idx], 0)` → `__realloc_hook(heap[idx], 0)` = `system("/bin/sh")`。

**变体 — 通过填满 tcache + `malloc_consolidate` 伪造 chunk：** 部分解法将指定大小 bin 的 tcache 填满到 7 项（使用反复的 `realloc(0)/realloc(size)` UAF），然后触发 `malloc_consolidate`：向菜单发送很长的输入（`"1" * 0x400`）。这会将 fastbin chunk 合并到 smallbin，从而无需伪造大 chunk 即可获得 libc 指针。

---

### 路径 B — Tcache `perthread_struct` Poisoning（1/16 或 1/256）

**使用者：** 解法 821、3480、6247、15522（1/256 变体）、34817

**步骤：**

1. **双重释放**：通过 UAF 获得一个可覆写 `fd` 的 tcache chunk。

2. **部分覆写 `fd`** 为 `\x10\x60`（或 `\x10\x90`、`\x10\xa0`，取决于堆布局），使其指向 **`tcache_perthread_struct`**（堆偏移约 0x10）。这是对堆 ASLR 半字节的 1/16 暴力破解。

3. **将 tcache 结构体作为普通 chunk 分配** → 完全控制所有 tcache bin 计数和表项指针。

4. **将所有计数设为 0xff**（或 0x07）→ 现在释放任何 chunk 都会绕过 tcache 而进入 unsorted bin（因为 tcache 看起来是“满的”）。

5. **释放 tcache 结构体本身** → 进入 unsorted bin → libc 指针落入该结构体中。

6. **部分覆写** unsorted bin 的 `fd` 使其指向 `_IO_2_1_stdout_` → FSOP 泄露（又需一次 1/16 暴力破解，因此该路径总共 1/256）。

7. 收尾与路径 A 相同：覆写 hook → shell。

---

### 路径 C — 通过反复 UAF 填满 Tcache + Smallbin 合并

**使用者：** 解法 9251、26250、34817

这是一种更干净的变体，完全避免伪造 chunk 大小：

1. **填满 tcache**：使用反复的 `realloc(0)` + `realloc(size)` UAF 循环，将某个大小 bin 的 tcache 填满到 7 项（每个循环释放同一个 chunk，但在两次释放之间 `key` 被清除）。

2. **触发 `malloc_consolidate`**：发送超长的菜单输入（`sla("choice: ", "1"*0x400)`）。Fastbin chunk 合并到 smallbin → 出现 libc 指针。

3. **UAF 编辑** smallbin 的 `fd` → 部分覆写为 stdout → FSOP 泄露。

4. 收尾相同：覆写 hook → shell。

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| UAF / 悬空指针 | V1：`realloc(ptr, 0)` 返回 NULL，槽未清除 | 确定性 |
| Tcache fd 覆写 | UAF + `realloc(idx, size, payload)` | 确定性 |
| 双重释放 | UAF + 清除 `key` 字段 + 再次 `realloc(idx, 0)` | 确定性 |
| Unsorted/smallbin 的 libc 指针 | 伪造大 chunk 或填满 tcache + 合并 | 确定性（堆布局） |
| Stdout FSOP 泄露 | 部分覆写 fd → `_IO_2_1_stdout_` | **1/16 暴力破解** |
| Tcache 结构体控制 | 部分覆写 fd → `tcache_perthread_struct` | **1/16 暴力破解** |
| 任意写 | 借助 2 槽缩小技巧的 tcache poisoning | 泄露后确定性 |
| 代码执行 | `__free_hook = system` 或 `__realloc_hook = system/one_gadget` | 任意写后确定性 |

## 偏移（glibc 2.29，Ubuntu 2.29-0ubuntu2）

```python
_IO_2_1_stdout_  = 0x1e5760
_IO_file_jumps   = 0x1e7570   # common leak delta
system           = 0x52fd0
__free_hook      = 0x1e75a8
__realloc_hook   = 0x1e4c28
__malloc_hook    = 0x1e4c30
main_arena_top   = 0x1e4ca0
one_gadgets      = [0xe21ce, 0xe21d1, 0xe21d4, 0xe237f, 0xe2383, 0x106ef8]
```

## Hook 目标对比

| 目标 | 触发方式 | 参数 |
|--------|--------------|----------|
| `__free_hook` | `rfree(idx)` → `realloc(heap[idx], 0)` 内部调用 `free()` | `heap[idx]`（设为 `"/bin/sh"`） |
| `__realloc_hook` | 任意 `realloc()` 调用 | `(heap[idx], size)` —— 第一个参数是指针 |
| `__malloc_hook` | `alloc(idx, size)` 触发 `malloc()` | `size` 参数（用处较小） |

多数解法针对 `__free_hook - 8`，写入 `"/bin/sh\0" + p64(system)`，然后 `free(idx)` 就会调用 `system("/bin/sh")`。部分解法则针对 `__realloc_hook` 并填入 one_gadget。

## 解法 Write-up

| 文件 | 路径 | 暴力破解 | 关键技术 |
|------|------|-----------|---------------|
| `exp.py` | A | 1/16 | 伪造 0x431 chunk → unsorted bin → 部分覆写 stdout |
| `821.md` | B | 1/16 | Tcache 结构体投毒 → unsorted bin → stdout |
| `1763.md` | A | 1/16 | 极简 tcache poison → stdout |
| `2972.md` | A | 1/16 | 伪造 0x4d1 chunk → 部分覆写 stdout |
| `3025.md` | A | 1/16 | 伪造 chunk + 部分写入 `__free_hook` |
| `3148.md` | A | 1/16 | 标准伪造 chunk + stdout FSOP |
| `3480.md` | B | 1/16 | Tcache 结构体 → unsorted bin → stdout；另有 1/256 变体 |
| `6247.md` | A | 1/16 | Chunk spray + 伪造 0x811 → 部分覆写 |
| `6249.md` | A | 1/16 | Tcache 结构体控制 + 伪造 unsorted chunk |
| `6923.md` | A | 1/16 | Tcache 结构体 + 覆写 `__free_hook` |
| `7905.md` | A | 1/16 | 带中文分析的详细 write-up；伪造 0x431、stdout FSOP |
| `8153.md` | A | 1/16 | 技巧总结 write-up；记录了 1/16 和 1/256 变体 |
| `9074.md` | A | 1/16 | 伪造 0x91/0x81 chunk 的腾挪 → unsorted bin |
| `9251.md` | A | 1/16 | tcache perthread struct + 覆写 stdout |
| `9448.md` | B | 1/256 | 双重暴力破解：堆 + libc 半字节 |
| `15522.md` | B | 1/256 | Tcache 结构体 + unsorted bin + 部分写入 |
| `20719.md` | A | 1/16 | 伪造 0xa1 chunk + 通过 UAF 填满 tcache |
| `26250.md` | C | 1/16 | 详细解答，使用 0xe7 的 stdout 偏移 |
| `31599.md` | A | 1/16 | 干净的解法，与 3025 相同的结构体 |
| `34817.md` | C | 1/16 | 填满 tcache + 通过超长菜单输入触发 `malloc_consolidate` |

## 文件

| 文件 | 说明 |
|------|-------------|
| `exp.py` | 可用的利用脚本（仅用 socket，无 pwntools，自动重试暴力破解） |
| `desc.txt` | 挑战描述 |
| `artifacts/` | 原始二进制和 libc |
| `solution/*.md` | 社区 write-up（51 个解法） |
