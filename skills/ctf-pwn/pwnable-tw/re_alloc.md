---
tags:
  - use-after-free
  - tcache-poisoning
  - got-overwrite
platform: pwnable.tw
points: 200
arch: x86-64
libc: glibc-2.29
relro: partial
canary: yes
nx: yes
pie: no
references:
  - https://pwnable.tw/challenge/
description: "向 realloc 传入大小 0 会释放 chunk 却不清理指针，使得在 glibc 2.29 中可通过 tcache poisoning 用 system 覆写 GOT 表项。"
proof-of-concept: no
---

# Re-alloc — pwnable.tw（200 分）

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10106`

## 挑战概览

一个堆菜单挑战（x86-64、Partial RELRO、NX、Stack Canary、**无 PIE**、FORTIFY），针对 **glibc 2.29** 构建。程序对两个堆槽（`heap[0]` 和 `heap[1]`）提供分配、重新分配和释放操作，核心分配器使用 `realloc()`。关键洞察在于：在 glibc 2.29 中 `realloc(ptr, 0)` 等价于 `free(ptr)`，但程序**不会清除**堆表中的指针 —— 从而造成 Use-After-Free。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Partial RELRO        # GOT writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      No PIE (0x400000)
  FORTIFY:  Enabled
```

## 程序逻辑（伪代码）

```c
void *heap[2];  // global pointer table at 0x4040B0

void allocate() {
    int idx = read_long();           // idx must be 0 or 1
    if (heap[idx]) { puts("..."); return; }
    long size = read_long();
    heap[idx] = realloc(NULL, size); // equivalent to malloc(size)
    read_input(heap[idx], size);     // read_input has off-by-null
}

void reallocate() {
    int idx = read_long();
    if (!heap[idx]) { puts("..."); return; }
    long size = read_long();
    heap[idx] = realloc(heap[idx], size);  // size=0 → free, but ptr stays!
    if (heap[idx])
        read_input(heap[idx], size);
}

void rfree() {
    int idx = read_long();
    if (!heap[idx]) { puts("..."); return; }
    realloc(heap[idx], 0);   // free, BUT heap[idx] NOT cleared!
    heap[idx] = NULL;        // ... wait, it IS cleared here
}

// read_long uses __read_chk → atoll(buf) to parse integers
```

## 漏洞

### V1 — Reallocate 中通过 `realloc(ptr, 0)` 造成的 Use-After-Free

**根本原因：** 在 glibc 2.29 中，`realloc(ptr, 0)` 会释放 chunk 并返回 `NULL`。在 `reallocate()` 中，返回值（`NULL`）被存回 `heap[idx]`，将槽清零。然而 `rfree()` 也调用 `realloc(ptr, 0)` —— 关键区别在于 `reallocate()` **可以在同一个索引上再次调用**，因为释放之后 `heap[idx] = NULL`，而随后的 `realloc(NULL, new_size)` 等价于 `malloc(new_size)`。

UAF 产生于如下序列：
```python
alloc(0, 0x18, "AAAA")       // heap[0] = chunk_A
realloc(0, 0)                 // free(chunk_A), heap[0] = NULL
                              // chunk_A is now in tcache[0x20]
realloc(0, 0x18, payload)    // realloc(NULL, 0x18) = malloc(0x18)
                              // returns chunk_A (from tcache)
                              // heap[0] = chunk_A again
                              // payload overwrites tcache fd pointer
```

由于 `alloc` 会检查 `if (heap[idx])` 来防止重复分配，而 `realloc(0,0)` 会清空 `heap[idx]`，因此可以通过小心地腾挪槽位，在另一个槽仍然引用同一块内存时释放该 chunk，从而实现经典的 **tcache poisoning** UAF。

**影响：** 通过破坏 tcache fd 指针实现任意写 → 可写入任意地址（例如 GOT 表项）。

### V2 — `atoll` 的 GOT 可写（Partial RELRO + 无 PIE）

**根本原因：** 在 Partial RELRO 且无 PIE 的情况下，GOT 位于固定且已知的地址。`read_long()` 函数调用 `atoll()` 将用户输入的字符串转换为整数。通过将 `atoll@GOT` 覆写为 `printf@PLT`，之后每次调用 `read_long()` 都会变成 `printf(user_input)` —— 将整数输入变成**格式化字符串攻击**。

```text
Key GOT/PLT addresses (fixed, no PIE):
  atoll@GOT   = 0x404048
  printf@PLT  = 0x401070
  realloc@GOT = 0x404058
  heap table  = 0x4040B0
```

### V3 — `read_input` 中的 Off-by-Null（次要）

`read_input` 函数在 `buf[size]` 处写入空终止符，从而向已分配区域之外多写一个字节。主利用通常不需要这一点，但部分解题者注意到了它。

## 利用路径

所有解法都遵循两阶段策略：(1) 使用 tcache poisoning 覆写 GOT，(2) 借助 GOT 覆写实现泄露和 shell。

---

### 路径 A — Tcache Poison → `atoll@GOT = printf` → 格式化字符串泄露 → `atoll@GOT = system` → `system("/bin/sh")`

**使用者：** 约 90% 的解法（1006、1832、16991、17048、17704、18324、18331、18416、19131、21490、21778、22377、25572、26467、28302、exp.py）

**阶段 1：通过 Tcache Poisoning 覆写 `atoll@GOT`**

1. 在槽 0 分配一个 chunk，通过 `realloc(0, 0)` 释放它，然后执行 `realloc(0, same_size, p64(atoll_got))` 将 tcache fd 指针覆写为 `atoll@GOT`。
2. 在槽 1 分配以消费 tcache 中的原始 chunk。
3. 清理两个槽（重新分配到不同大小 + 释放，将 chunk 移到其他 bin）。
4. 现在该大小类对应的 tcache 下一个表项就是 `atoll@GOT`。
5. 再次分配 —— 从该 tcache 的第二次分配会返回指向 `atoll@GOT` 的指针。
6. 将 `printf@PLT`（0x401070）写入 `atoll@GOT`。

许多解法会对**两个不同的大小类**（例如 0x20 和 0x50 的 tcache bin）重复此操作，以便之后还有一次干净的第二次覆写可用。

**阶段 2：格式化字符串泄露**

当 `atoll@GOT` 指向 `printf` 后，每次调用 `read_long()` 都会执行 `printf(user_input)`：
```python
# Trigger printf as "atoll" — leak libc via format string
free("%3$p")       # printf("%3$p") leaks a stack value
# or
free("%21$p")      # leaks __libc_start_main return address
# or
free("%23$p")      # another common offset for libc leak
```

来自栈的常见泄露偏移：
- `%3$p` → `__read_chk` 返回地址（距 libc 基址偏移 `0x12e009`）
- `%21$p` / `%23$p` → `__libc_start_main+235`（距 libc 基址偏移 `0x26b6b`）
- `%9$s` + GOT 地址 → 通过 `%s` 格式实现任意读

**阶段 3：覆写 `atoll@GOT` 为 `system`**

泄露 libc 之后，再次覆写 `atoll@GOT` 为 `system()`：

```python
# Since atoll is now printf, we need to carefully craft inputs
# that make printf return the right values for idx/size
alloc("", "%88c", p64(libc.sym['system']))  # or similar trick
```

棘手之处在于：`printf` 现在是索引/大小的解析器，因此它的**返回值**（打印的字符数）会成为解析出的整数。解题者使用特定长度的格式化字符串来控制“index”和“size”的值。

**阶段 4：Shell**

```python
# Any call to read_long() with "/bin/sh" now calls system("/bin/sh")
free("/bin/sh")   # → system("/bin/sh")
```

---

### 路径 B — Tcache Poison → `realloc@GOT = printf` → 格式化字符串 → ROP

**使用者：** 解法 1006（变体）、27939

不覆写 `atoll@GOT`，而是覆写 `realloc@GOT` 为 `printf@PLT`。这样每次 `reallocate()` 调用都会变成格式化字符串攻击，但需要更复杂的控制流，因为 `realloc` 被调用时第一个参数是堆指针（作为格式化字符串）。

部分解法将 `realloc@GOT` 覆写为 `atoll@PLT`（使 realloc 根据堆地址处的 ASCII 内容返回一个指针），从而实现富有创意的 GOT 腾挪。

一个进阶变体（27939）利用这一点，通过 `leave; ret` gadget 迁移栈并执行完整的 ROP 链。

---

### 路径 C — Tcache Poison → GOT 覆写 → `__malloc_hook = one_gadget`

**使用者：** 解法 18331、18324

在初次完成 `atoll → printf` 覆写之后，使用 `%n` 格式化字符串写入将 `__malloc_hook` 覆写为 one_gadget 地址。这样可以避免需要第二次 tcache poison：

```python
# Use %hn writes to set __malloc_hook byte-by-byte
free("%{}c%{}$hn".format(low_2bytes, offset))   # write 2 bytes at a time
```

然后触发 `malloc` 跳转到 one_gadget。

---

### 路径 D — `atoll → printf` + `%n` 清空堆表 → 第二次 Tcache Poison

**使用者：** exp.py（提供的利用脚本）

1. 第一次 tcache poison：`atoll@GOT = printf@PLT`。
2. 使用 `printf("%9$n", ...)` 格式化字符串**清零** `heap[0]`/`heap[1]` 表项以及 tcache 元数据，重置分配器状态。
3. 执行**第二次** tcache poison（此时 `printf` 取代了 `atoll`，索引/大小使用原始字节）。
4. 覆写 `atoll@GOT` 为 `system`。
5. `free("/bin/sh")` → `system("/bin/sh")`。

这种方法更复杂，但完全确定性，因为它不依赖 `printf` 返回值的技巧。

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| Use-After-Free | V1：reallocate 中的 `realloc(ptr, 0)` | 确定性 |
| Tcache fd 投毒 | UAF → 覆写已释放 chunk 的 fd | 确定性 |
| 任意 GOT 写入 | Tcache 返回指向 GOT 的指针 | 确定性（无 PIE） |
| 格式化字符串（泄露） | `atoll@GOT = printf` → `printf(user_input)` | 确定性 |
| 格式化字符串（写入） | 通过 printf 进行 `%n` / `%hn` 写入 | 确定性 |
| 代码执行 | `atoll@GOT = system` → `system("/bin/sh")` | 确定性 |

## 关键地址（无 PIE）

```python
# Binary (fixed)
atoll_got    = 0x404048
printf_plt   = 0x401070
printf_got   = 0x404038
realloc_got  = 0x404058
alarm_got    = 0x404040
heap_table   = 0x4040B0   # heap[0], heap[1]

# Libc offsets (glibc 2.29, pwnable.tw)
__libc_start_main = 0x26B6B   # offset for %21$p leak
__read_chk_ret    = 0x12E009  # offset for %3$p leak
system            = 0x52FD0
__malloc_hook     = 0x1E4C30
__free_hook       = 0x1E6E48
one_gadgets       = [0xE6E73, 0xE6E76, 0xE6E79, 0x106EF8]
```

## 解法 Write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `1006.md` | A | tcache poison → printf → 通过 realloc GOT 的 one_gadget | 将 GOT 表用作格式化字符串缓冲区 |
| `1763.md` | — | “与 re-alloc-revenge 相同的利用” | 仅供参考 |
| `1832.md` | A | tcache poison → printf 泄露 → system | 干净的思路，使用 `%15$p` 泄露 |
| `16609.md` | A | 用于获得干净 tcache 状态的 prepare() 辅助函数 | 结构良好的辅助函数 |
| `16991.md` | A | 双 bin tcache poison + `%9$s` 读取 GOT | 通过 `%s` 直接读取 GOT 表项 |
| `17048.md` | B | 同时覆写 alarm/atoll/signal/realloc 的 GOT | 富有创意的多 GOT 覆写 |
| `17704.md` | A | `atoll → printf`、`%15$p` 泄露、覆写为 system | 紧凑；覆写 realloc GOT 以重获控制 |
| `18324.md` | A+C | 用 `%n` 格式化写入 `__malloc_hook` | 逐字节写入 one_gadget |
| `18331.md` | A | 简明的漏洞分析 + 利用 | 注意到了 off-by-null 和 UAF |
| `18416.md` | A | 两个大小类的 tcache poison | 针对 0x20 和 0x50 bin 的双重 tcache 攻击 |
| `19131.md` | A | 用 `%9$s` 读取 GOT，然后用 system | 通过格式化字符串直接泄露 GOT |
| `21490.md` | A | 标准做法 | 代码清晰 |
| `21778.md` | A | 提到“准备阶段”的难度 | 坦诚地说明是照搬 tcache 设置 |
| `22377.md` | A | 双 bin 投毒（0x30 + 0x60） | 在偏移 0x12e009 处用 `%3$p` 泄露 |
| `25572.md` | A | 栈泄露枚举循环 | 扫描所有栈偏移以寻找 libc |
| `26467.md` | A | `%p` 链式泄露，用 `%15c` 控制大小 | 极简做法 |
| `27939.md` | B | GOT 腾挪 + 栈迁移 + ROP 链 | 最复杂；通过 leave/ret 实现完整 ROP |
| `28302.md` | A | 格式化字符串覆写 GOT + `%n` | 详细的栈偏移分析 |
| `exp.py` | D | 用 `%n` 清空状态 → 第二次 tcache poison | 最稳健；完全确定性 |

## 文件

| 文件 | 说明 |
|------|-------------|
| `exp.py` | 可用的利用脚本（tcache poison + 格式化字符串 + 第二次投毒） |
| `desc.txt` | 挑战描述 |
| `artifacts/re-alloc` | 挑战二进制（x86-64，glibc 2.29） |
| `solution/*.md` | 社区 write-up（83 个解法） |
