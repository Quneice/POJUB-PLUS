---
tags:
  - double-free
  - tcache-poisoning
  - arbitrary-write
platform: pwnable.tw
points: 200
arch: x86-64
libc: glibc-2.27
relro: full
canary: yes
nx: yes
pie: no
references:
  - https://pwnable.tw/challenge/
description: "tcache 内存中的 double-free 允许将任意内存地址链接到 tcache 链表中，在 __free_hook 上伪造 chunk 以执行 system。"
proof-of-concept: no
---

# Tcache Tear — pwnable.tw（200 分）

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10207`
>
> Flag: `FLAG{tc4ch3_1s_34sy_f0r_y0u}`

## 挑战概览

一个简单的堆 note 程序（x86-64、No PIE、Full RELRO、NX、Canary、FORTIFY），基于 **glibc 2.27**（启用 tcache）编译。该二进制提供四个操作：malloc+write、free、info（打印 name）和 exit。程序将 0x20 字节的 “Name” 存放在位于 `0x602060` 的 BSS 缓冲区中，然后进入菜单循环，全局只跟踪一个堆指针。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO            # GOT not writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      No PIE (0x400000)     # fixed addresses in BSS
  FORTIFY:  Enabled
```

### 菜单操作

| 选项 | 操作 |
|--------|--------|
| 1 — Malloc | `malloc(size)`，其中 `size <= 0xFF`，读取 `size` 字节到 chunk 中，将指针存储在 `0x602088` |
| 2 — Free | `free(ptr)` — 释放位于 `0x602088` 的 chunk，**不会**将指针置为 NULL |
| 3 — Info | 从位于 `0x602060` 的 Name 缓冲区打印 0x20 字节，通过 `write(1, name, 0x20)` 实现 |
| 4 — Exit | 调用 `exit(0)` |

### 关键 BSS 布局

```text
0x602040  stdout (pointer to _IO_2_1_stdout_)
0x602060  Name buffer (0x20 bytes, written once at start)
0x602080  [padding]
0x602088  last_malloc_ptr (the single tracked heap pointer)
```

## 漏洞

### V1 — Tcache Double-Free（主要漏洞，可利用）

**根本原因：** free 操作在释放后**不会**将位于 `0x602088` 的全局指针置为 NULL。glibc 2.27 的 tcache 没有 double-free 检测（没有 key/count 检查），因此同一个 chunk 可以被释放两次。

```c
// Pseudocode for free operation
void do_free() {
    free(*(void **)0x602088);  // frees chunk
    // pointer NOT zeroed — still points to freed chunk
}
```

**影响：** 经典的 tcache double-free → tcache poisoning。double-free 之后，同一个 chunk 会在 tcache freelist 中出现两次。将其重新分配回来可以让攻击者用任意地址覆盖其 `fd` 指针，从而使后续分配返回受控地址。

### V2 — 小尺寸下的堆溢出（可利用）

**根本原因：** malloc 操作会读取 `size` 字节的数据到 chunk 中，但当 `size < 0x10` 时，实际分配仍然是 `malloc(size)`（最小 chunk 大小为 0x20）。`read` 调用使用的是**用户提供的 size**，而不是实际的 chunk 大小。不过，初始的 name 缓冲区 `read` 和数据读取在某些代码路径下都允许写入超过名义大小的数据。

更关键的是，一些解法利用了这样的情况：调用 `malloc(0)` 或非常小的尺寸后再写入大 payload 能够奏效，是因为 `read(0, buf, size)` 在 size=0 时会立即返回，但位于 `0x602088` 的数据缓冲区仍然指向该 chunk——而后续操作（尤其是在 BSS 中伪造 fake chunk）依赖的是固定的 BSS 布局，而不是堆溢出本身。

**影响：** 允许写入大 payload（伪造的 chunk 头、填充），这是为在 BSS 中布置 unsorted bin chunk 所需。

### V3 — 固定 BSS 地址（Name 缓冲区作为 Fake Chunk）（使能条件）

**根本原因：** 没有 PIE 意味着位于 `0x602060` 的 Name 缓冲区和位于 `0x602088` 的指针处于**固定且已知的地址**。攻击者可以：
1. 在程序启动时将伪造的 chunk 元数据写入 Name 缓冲区
2. 利用 tcache poisoning 分配与 Name 缓冲区重叠的 chunk
3. 在 BSS 中伪造大（unsorted-bin 大小）chunk，以使 libc 指针被写入其中

```c
// At startup:
write(1, "Name:", 5);
read(0, name_buf, 0x20);  // name_buf = 0x602060
// Attacker writes: p64(0) + p64(0x501)  → fake chunk header
```

## 利用路径

所有解法都利用 V1（tcache double-free）实现 tcache poisoning。它们的差异在于**如何泄露 libc**以及**覆盖什么目标来实现代码执行**。

---

### 路径 A — Tcache Poisoning → BSS 中的 Fake Unsorted Bin Chunk → 泄露 libc → `__free_hook`

**使用者：** 大多数解法（exp.py、138、1177、1297、1316、1351、1763、10178、11631、11699、13060、14032、14334、14479、14826、15522、16609 等等）

这是主流做法（约占解法的 90%）。

**步骤：**

1. **在 Name 缓冲区中布置伪造的 chunk 头。** 在 "Name:" 提示处发送 `p64(0) + p64(0x501)`（或类似的大尺寸，如 `0x421`、`0x511`、`0x531`）。这会在 `0x602060` 处放置一个伪造的 chunk 头，其大小超过 tcache 最大值（glibc 2.27 为 0x408），确保它在被释放时进入 unsorted bin。

2. **通过 tcache poison 获取指向 BSS 的分配。** 对一个 tcache 大小的 chunk 使用 double-free：
   ```python
   malloc(0x80, "A")
   free()              # chunk goes to tcache
   free()              # same chunk in tcache again (double-free)
   malloc(0x80, p64(target_bss_addr))  # overwrite fd with BSS address
   malloc(0x80, "dummy")               # consume first copy
   malloc(0x80, payload)               # returns BSS address — write fake chunk body
   ```

3. **写入伪造的 chunk 主体和 next-chunk 头。** 放置在 BSS 地址处的 payload 必须包含：
   - 伪造的 chunk 主体（填充以填满声明的大小）
   - 一个有效的 "next chunk"，且 `PREV_INUSE` 置位（以通过 `free()` 的合并检查）
   - 覆盖 `last_malloc_ptr`（`0x602088`），使其指向 `0x602060+0x10` 处的 fake chunk

4. **释放 fake chunk。** 由于其大小超过 tcache 最大值，它会进入 **unsorted bin**。glibc 会将 `main_arena+96` 写入该 chunk 的 `fd` 和 `bk` 字段——这些字段现在与 Name 缓冲区重叠。

5. **通过 Info 泄露 libc。** 调用 Info（选项 3），它会从 Name 缓冲区打印 0x20 字节。`fd`/`bk` 指针（位于距 name 起始处偏移 `+0x10`）包含 `main_arena+96`。计算：`libc_base = leaked_value - 0x3ebca0`。

6. **通过 tcache poison 覆盖 `__free_hook`。** 对另一个不同的 tcache bin 再次使用 double-free：
   ```python
   malloc(0x50, "A"); free(); free()
   malloc(0x50, p64(libc + __free_hook))
   malloc(0x50, "dummy")
   malloc(0x50, p64(libc + system))  # or one_gadget
   ```

7. **触发 shell。**
   - `malloc(0x30, "/bin/sh\x00"); free()` → 调用 `system("/bin/sh")`，经由被 hook 的 `free`。
   - 或者将 `one_gadget` 写入 `__free_hook`/`__malloc_hook` 并触发。

**可靠性：** 100% 确定性——由于 BSS 地址固定，无需暴力破解 ASLR。

---

### 路径 B — Tcache Poisoning → `_IO_2_1_stdout_` FSOP 泄露 → `__free_hook`

**使用者：** 解法 11968、13424

该变体通过破坏 `stdout` 的 FILE 结构来泄露 libc，而不是伪造 unsorted bin chunk。

**步骤：**

1. **针对 `stdout` 指针的 tcache poison。** 使用 double-free 在 `0x602040`（BSS 中类似 GOT 的 `stdout` 指针）处分配一个 chunk。覆盖 `_IO_2_1_stdout_` 地址的低字节以重定向它，或毒化 tcache 直接在 `_IO_2_1_stdout_` 处分配。

2. **破坏 `_IO_2_1_stdout_` 的标志位和写指针。** 写入：
   ```python
   p64(0xFBAD1800) +  # _flags: _IO_MAGIC | _IO_IS_APPENDING | _IO_CURRENTLY_PUTTING
   p64(0) * 3 +       # _IO_read_ptr, _IO_read_end, _IO_read_base = 0
   b'\x00'             # partial overwrite of _IO_write_base → leak from lower address
   ```

3. **接收 libc 泄露。** 通过 stdout 的下一次 `write` 会泄露 libc 数据段中的内容，给出一个 libc 指针。

4. **收尾与路径 A 相同：** 令 `__free_hook = system`，然后 `free("/bin/sh")`。

**可靠性：** 如果 ASLR 随机化 `_IO_2_1_stdout_` 地址的半字节，可能需要部分字节暴力破解（约 1/16）。

---

### 路径 C — Tcache Poisoning → `printf`（经由 `__free_hook`）→ 格式化字符串 → `system`

**使用者：** 解法 13424

一种有创意的两阶段方法：

1. **部分覆盖 BSS 中的 `stderr` 指针**，使其指向 `__free_hook` 附近（需要对 ASLR 进行 1 字节暴力破解）。
2. 通过 tcache poisoning 将 `printf@plt` 写入 `__free_hook`。
3. **`malloc` 一个包含格式化字符串的 chunk**（`%23$lx`），然后 `free()` 它 → `printf("%23$lx")` 从栈中泄露一个 libc 返回地址。
4. **解析泄露值**，计算 `system` 地址，再次覆盖 `__free_hook` 为 `system`。
5. **`free("/bin/sh\x00")` → shell。**

**可靠性：** 约 1/16，源于 4 位 ASLR 暴力破解。

---

### 路径 D — 堆溢出 + Unsorted Bin Attack（变体）

**使用者：** 解法 1324

一些解法跳过针对 BSS 的 tcache poisoning，转而利用小尺寸分配产生的堆缓冲区溢出来破坏相邻 tcache chunk 的元数据，然后转入 unsorted bin 泄露。

**步骤：**
1. 分配不同大小的 chunk 以创建相邻的 tcache 条目。
2. 利用小分配造成的溢出破坏相邻已释放 chunk 的 `fd` 指针。
3. 将分配重定向到 BSS 或其他受控区域。
4. 继续进行 libc 泄露和 `__free_hook` 覆盖。

---

### 路径 E — Tcache 结构体操纵

**使用者：** 解法 138

这种高级方法会覆盖 **tcache_perthread_struct**（位于堆起始处的每线程 tcache 元数据），直接操纵 bin 计数和条目：

1. 通过 tcache-poison 在 tcache 结构体处分配。
2. 将某个 bin 的计数设为很高的值（让 tcache 认为它已 "满"）。
3. 之后该大小的释放会进入 fastbins/unsorted bin 而非 tcache → 泄露 `main_arena` 指针。
4. 进一步对 `_IO_2_1_stdout_` 使用 FSOP 技巧以泄露 libc。

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| Tcache double-free | V1：free 后未将指针置 NULL | 确定性 |
| Tcache poisoning（任意分配） | V1 + glibc 2.27 无 tcache 检查 | 确定性 |
| BSS 中的 Fake unsorted bin chunk | V3：No PIE + Name 缓冲区 | 确定性 |
| 通过 unsorted bin fd/bk 泄露 libc | 释放 fake chunk → Info | 确定性 |
| 通过 `_IO_2_1_stdout_` 泄露 libc | FSOP 部分覆盖 | 约 1/16 暴力破解 |
| 覆盖 `__free_hook` | Tcache poisoning 到 hook 地址 | 确定性 |
| 代码执行 | `free("/bin/sh")` → `system` | 确定性 |

## 偏移量（远程 libc，glibc 2.27）

```python
# libc-18292bd12d37bfaf58e8dded9db7f1f5da1192cb.so
main_arena  = 0x3EBC40    # main_arena+96 = 0x3EBCA0
__free_hook = 0x3ED8E8
__malloc_hook = 0x3EBC30
system      = 0x4F440
one_gadgets = [0x4F2C5, 0x4F322, 0x10A38C]

# BSS (No PIE)
name_buf    = 0x602060
last_ptr    = 0x602088
stdout_ptr  = 0x602040
```

## 解法 Write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `exp.py` | A | tcache dup → BSS 中 fake 0x421 chunk → 泄露 → `__free_hook` = one_gadget | 干净的参考 exploit |
| `138.md` | E | tcache 结构体操纵 → FSOP stdout 泄露 | Ruby；最复杂的方法 |
| `1177.md` | A | fake 0x701 chunk → unsorted bin 泄露 → `__free_hook` = system | 标准方法 |
| `1297.md` | A | BSS+0x98 处 fake 0x91 chunk → 泄露 → `__free_hook` = one_gadget | 紧凑 |
| `1316.md` | A | fake 0x431 chunk → cyclic 填充 → `__free_hook` = system | 注释详细 |
| `1324.md` | D | 堆溢出破坏 tcache fd → BSS fake chunk | 溢出变体 |
| `1351.md` | A | fake 0x501 chunk → one_gadget | 极简 |
| `1763.md` | A | fake 0x511 chunk → `__free_hook` = system | 极简 |
| `10178.md` | A | fake 0x501 chunk → `__free_hook` = system | 使用 ptrlib |
| `11631.md` | A | fake 0x501 chunk → `__free_hook` = one_gadget | 标准 |
| `11968.md` | B | stdout 覆盖 → FSOP libc 泄露 → `__free_hook` = system | 无需 fake chunk |
| `13060.md` | A | tcache dup → fake 0x421 chunk → one_gadget | 干净 |
| `13424.md` | C | stderr 暴力破解 → free_hook 中的 `printf@plt` → fmt string 泄露 → system | 两阶段；有创意 |
| `14032.md` | A | fake 0x111 chunk → one_gadget | 小 fake chunk |
| `14334.md` | A | 0x500 unsorted chunk → 详细逐步讲解 | 注释最佳的解法 |
| `14479.md` | A | fake 0x531 chunk → one_gadget | 带 flag 的标准解法 |
| `14826.md` | A | fake 0x461 chunk → `__free_hook` = system | 使用 `malloc(0, payload)` |
| `15522.md` | A | fake 0x501 chunk → one_gadget | 标准 |
| `16609.md` | A | fake 0x418 chunk → system | 结构良好 |

## 文件

| 文件 | 说明 |
|------|-------------|
| `exp.py` | 可用的 exploit 脚本（不依赖 pwntools） |
| `desc.txt` | 挑战描述 |
| `artifacts/tcache_tear` | 原始挑战二进制（已 stripped，x86-64） |
| `solution/*.md` | 社区 write-up（128 个解法） |
