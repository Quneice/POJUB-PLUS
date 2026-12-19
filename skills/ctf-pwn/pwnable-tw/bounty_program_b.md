---
tags:
  - heap-buffer-overflow
  - unsorted-bin-attack
  - tcache-poisoning
platform: pwnable.tw
points: 500
arch: x86-64
libc: glibc-2.27
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "单字节堆溢出可在 FORTIFY_SOURCE 约束下制造重叠堆 chunk 以伪造 tcache entry，并劫持 __free_hook。"
proof-of-concept: no
---

# Bounty Program β — pwnable.tw (500 分)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10410`
>
> Flag: `FLAG{STRt0k_1s_v3ry_d4ng3rouS_And_d0nt_f0rg3t_ch3ck_NuLl_p7r}`

## 挑战概述

这是一个针对 glibc 2.27 编译的漏洞赏金平台程序（x86-64、Full RELRO、PIE、NX、Canary、FORTIFY）。用户可以注册/登录、创建产品、提交带有描述的漏洞报告、管理漏洞类型以及评估 bug。一个 `wrapper` 程序会在执行主程序之前设置一个环境变量。它是“Bounty Program α”的修补后继版本——`malloc` 被替换为 `calloc`，基于 `strlen` 的密码泄露被移除，基于 `urandom` 的描述初始化被移除——但核心的 `strtok` UAF bug 仍然存在。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
  FORTIFY:  Enabled
```

## 关键数据结构

### 用户（0x58 字节）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00` | `password` | `char[16]` |
| `0x10` | `username` | `char[32]` |
| `0x30` | `bounty` | `void *` |
| `0x38` | **`contact`** | `char *`（写入原语的目标） |
| `0x40` | `uid` | `uint64_t` |
| `0x48` | `ref_cnt` | `uint64_t` |
| `0x50` | `next` | `struct User *` |

### 漏洞报告（0x140 字节）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x000` | `title` | `char[256]` |
| `0x100` | `user_ptr` | `struct User *` |
| `0x108` | `descrip_size` | `uint64_t` |
| `0x110` | `ID` | `uint32_t` |
| `0x118` | **`descrip_ptr`** | `char *` |
| `0x120` | `type_ptr` | `struct Type *` |
| `0x128` | `next` | `struct Report *` |
| `0x130` | `prev` | `struct Report *` |
| `0x138` | `evaluated` | `uint8_t` |

### 漏洞类型（0x10 字节）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00` | `name_ptr` | `char *` |
| `0x08` | `price` | `int` |
| `0x0c` | `ref_cnt` | `int` |

## 漏洞

### V1 — `strtok` UAF（经由 `calloc(NULL)`，主要漏洞，可利用）

**根本原因：** 在 `add_type()` 中，用户控制的 `size` 被传给 `calloc(1, size)`。传入 `-1`（或 `0xffffffff` / `0xffffffffffffffff`）会使 `calloc` 失败并返回 `NULL`。代码**没有**检查返回值。随后调用 `strtok(NULL, ",")`——由于第一个参数为 `NULL`，`strtok` 会复用其内部 `olds` 指针（来自之前某次 `strtok` 调用），从而操作**已释放的内存**。

```c
// add_type (simplified)
char *buf = calloc(1, user_size);  // returns NULL on huge size
// NO NULL CHECK
strtok(buf, ",");  // if buf==NULL, reuses olds from prior strtok
// iterates: strtok(NULL, ",") reads/writes through freed chunk
```

**影响：**
- **读原语：** `olds` 指针指向一个已释放的 chunk。如果该 chunk 在 free list（unsorted bin、smallbin、fastbin、tcache）中，它的 `fd`/`bk` 元数据会被当作“类型名”读取并打印回来 → 泄露**堆**和 **libc** 地址。
- **写原语：** `strtok` 会扫描分隔符 `,`（字节 `0x2c`）。如果已释放 chunk 的元数据中某个指针包含 `0x2c`（例如 `0x????2c??`），`strtok` 会**用 NUL 覆盖**该字节，从而改变指针。这会破坏堆元数据或结构体字段指针。

### V2 — 经 `strtok` NUL 写入破坏堆指针

**根本原因：** `strtok` 会用 `\x00` 替换分隔符字节。当 `olds` 指向一个包含 `0x2c` 的堆指针（这很常见——例如地址 `0x5555????2c10`）时，`0x2c` 字节被清零 → `0x5555????0010`。这实际上把指针改到了另一个堆位置。

**影响：** 结合堆布置（heap grooming），可带来：
- 破坏报告中的 `descrip_ptr`，使其与另一个结构体重叠
- 破坏 tcache/fastbin 的 `fd` 指针，实现任意分配
- 破坏用户的 `contact` 指针，通过 `change_contact()` 实现任意写

### V3 — 通过 Modify Report 造成描述指针重叠

**根本原因：** `modify_report()` 允许将描述大小改为更大的值，并调用 `realloc()`。如果新的描述与之前已释放的报告或类型 chunk 重叠，那么就可以通过该描述读写重叠的内存。

## 利用路径

所有解法都利用 V1（`strtok` UAF）进行泄露。它们在写原语和最终劫持方式上各有不同。

---

### 路径 A — `strtok` UAF → 泄露 libc/堆 → `__free_hook` + `setcontext` → ORW ROP

**使用者：** 解法 370、821、3148、5586、6247、8153、22319、31599、36134、36997

**步骤：**

1. **泄露 libc：** 调用 `add_type(large_size, ...)` 让一个 chunk 进入 unsorted bin。然后 `add_type(-1, ...)` 触发 `strtok` UAF——`olds` 指向已释放 chunk 的元数据 → 读回 `main_arena` 指针 → 计算 libc 基址。

2. **泄露堆：** 将较小的 chunk 释放到 fastbin/tcache，然后再次触发 `strtok` UAF → 读回堆的 `fd` 指针 → 计算堆基址。

3. **堆布置：** 精心安排分配，使某个报告的描述位于地址 `0x????2cXX`。使用 `strtok` 的 NUL 写入（V2）破坏已释放 chunk 的 `fd` 指针，将其重定向到与报告结构体或用户结构体重叠的位置。

4. **写原语：** 可采用以下任一方式：
   - 通过被破坏的 fastbin/tcache 分配，将用户的 `contact` 指针覆盖为 `__free_hook`，然后使用 `change_contact()` 将 `setcontext+53` 写入 `__free_hook`。
   - 破坏报告的 `descrip_ptr` 使其指向 `__free_hook`，并通过 `modify_report()` 写入。
   - 直接投毒 tcache fd，在 `__malloc_hook` 处分配。

5. **触发：** 调用 `free()` 释放一个前 8 字节指向 `SigreturnFrame` 或 ROP 链的 chunk。`setcontext+53` 会转向栈。该 ROP 链执行 `open("/home/bounty_program/flag") → read → write(1, ...)`。

**可靠性：** 约 50-100%，取决于堆基址对齐情况（部分解法要求 `heap_base & 0xf000 == 0xf000` 才能使用 `0x2c` 技巧，相当于 1/16 暴力尝试）。

---

### 路径 B — `strtok` UAF → tcache poisoning → `__malloc_hook` + 栈转向 → ORW

**使用者：** 解法 25916、34817、37983

**步骤：**

1. **泄露 libc + 堆：** 同路径 A，使用重复的 `add_type(-1)`。

2. **堆填充：** 分配较大的描述，使下一次分配对齐到 `0x????2cXX`，从而让 `strtok` 的 NUL 写入破坏某个 tcache chunk 的 `fd`，使其指向受控位置（例如 `__malloc_hook` 附近）。

3. **Tcache poisoning：** 被破坏的 `fd` 链现在包含一个位于 `__malloc_hook - 0x14` 附近的假 entry。沿 tcache 链连续分配，直到落在 `__malloc_hook` 上，然后用 `add_rsp_0x48` 或 `leave; ret` gadget 覆盖它。

4. **触发：** 下一次 `calloc`（经由 `remove_type`，并把精心构造的 size 作为 `rbp` 值）会触发 `__malloc_hook`。栈转向落到预先放置的 ROP 链上，执行 ORW。

**可靠性：** 在某些配置下高于路径 A，因为它避免了破坏用户结构体的复杂性。

---

### 路径 C — `strtok` UAF → 报告重叠 → 伪造报告 → `__malloc_hook` + `leave; ret`

**使用者：** 解法 370（exp.py）、9251、32010

**步骤：**

1. **泄露：** 与前面相同，用 strtok UAF 泄露 libc 和堆。

2. **堆布局：** 将某个报告的描述安排在可被 NUL 写入的地址。利用 strtok 的 NUL 写入使该描述指针与另一个报告的结构体内存重叠。

3. **伪造报告：** 通过重叠的描述写入，伪造一个 `descrip_ptr = __malloc_hook` 的假报告。对该假报告使用 `modify_report()`，将 `leave; ret` 写入 `__malloc_hook`。

4. **放置 ROP 链：** 通过某个漏洞报告的 title/description 将 ROP 链放到已知的堆地址。

5. **触发：** `remove_type(heap_rop_address, ...)` → `calloc(1, heap_rop_address)` → `__malloc_hook(heap_rop_address)` → `leave; ret` 转向 ROP 链 → ORW shellcode。

---

### 路径 D — `GLIBC_TUNABLES` + 禁用 tcache → Fastbin UAF → `__free_hook`

**使用者：** 解法 2972、3498、6923

**步骤：**

1. **禁用 tcache：** 利用 wrapper 设置 `GLIBC_TUNABLES=glibc.malloc.tcache_count=0`（或 `tcache_max=32`）。这会迫使所有分配走 fastbin/smallbin/unsorted bin，简化堆布置。

2. **泄露 + 重叠：** 同样使用 strtok UAF，但没有 tcache 后 free list 的行为更可预测。已释放的用户结构体直接进入 fastbin。

3. **释放 root 用户：** 分配一个与已释放用户结构体重叠的报告。修改该报告以将用户的 `contact` 字段破坏为 `__free_hook`。使用 `change_contact()` 写入 `setcontext+53`。

4. **通过 free 触发：** 释放一个 title 中含有 SROP frame / ROP payload 的报告 → `setcontext` 转向 → ORW。

---

### 路径 E — `strtok` UAF → 控制 `tcache_perthread_struct` → 任意分配

**使用者：** 解法 2972

**步骤：**

1. 在地址 `0x????2cXX` 处安排一个 tcache chunk，释放它，然后再释放一个同样大小的 chunk。

2. **strtok 的 NUL 写入** 将第一个 chunk 的 `fd` 指针改为指向堆顶的 `tcache_perthread_struct`。

3. **`strdup`**（内部调用）会消耗被投毒的 tcache 链，并在 `tcache_perthread_struct` 上分配，从而完全控制所有 tcache bin 的头指针。

4. **写入任意 tcache entry**，将后续分配重定向到 `__free_hook` 或 `__malloc_hook`。

## 与 Bounty Program α 的差异

| 特性 | Alpha | Beta |
|---------|-------|------|
| `malloc` vs `calloc` | `malloc` | `calloc`（清零内存） |
| 经 `strlen` 的密码哈希泄露 | 存在 | 已移除 |
| 描述中的 Urandom | 存在 | 已移除 |
| `change_contact`/`change_password` | `strlen` 检查 | 固定大小输入 |
| 核心 `strtok` bug | 存在 | **仍然存在** |
| `calloc(-1)` 返回 NULL | 不适用 | 可利用（无 NULL 检查） |

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| libc 泄露（main_arena） | V1：针对 unsorted bin chunk 的 strtok UAF | 确定性 |
| 堆泄露 | V1：针对 fastbin/tcache chunk 的 strtok UAF | 确定性 |
| 在 0x2c 处写入 NUL 字节 | V2：strtok 分隔符覆盖 | 需要指针中含 `0x2c`（约 1/16 堆 ASLR） |
| 任意写 | 被破坏的 contact/description 指针 | 对齐之后确定性 |
| 代码执行 | `__free_hook`/`__malloc_hook` + setcontext/leave;ret | 写入之后确定性 |
| Flag 读取（无 `execve`） | ORW ROP 链：open→read→write | 必需（seccomp 或沙箱） |

## 偏移（pwnable.tw `libc-2.27.so`）

```python
main_arena       = 0x3ebc40
unsorted_bin     = 0x3ebca0   # main_arena + 0x60
__malloc_hook    = 0x3ebc30
__free_hook      = 0x3c57a8   # (some solutions use 0x3ed8e8)
setcontext       = 0x520a5    # +53 offset for the usable gadget
leave_ret        = 0x54803
pop_rdi          = 0x2155f
pop_rsi          = 0x23e6a
pop_rdx          = 0x1b96
pop_rax          = 0x439c8
syscall_ret      = 0xd2975
```

## 解题 Write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `370.md` | A | strtok UAF → tcache drain → `__free_hook` + setcontext | 两种思路；使用 `evaluate` 操纵用户结构体 |
| `821.md` | A | strtok UAF → 描述重叠 → `__malloc_hook` + setcontext | 详细的结构体分析；用 `GLIBC_TUNABLES` 设置 tcache_count=0 |
| `2972.md` | E | strtok → 控制 tcache_perthread_struct | 4 位暴力尝试；用 `strdup` 从被投毒的 tcache 分配 |
| `3148.md` | D | strtok UAF → 伪造 unlink → `__free_hook` | 无需 GLIBC_TUNABLES；详细的堆布置 |
| `3498.md` | D | α 和 β 使用相同的 exploit；不使用环境变量 | `REMOTE`/`BETA` 标志切换 |
| `5586.md` | A | `GLIBC_TUNABLES=tcache_max=32` → fastbin UAF | 禁用 tcache 以简化 fastbin 操作 |
| `6247.md` | D | `GLIBC_TUNABLES=tcache_max=216` → fastbin → 覆盖 contact | 使用 register/delete 塑造堆 |
| `6923.md` | C | strtok → `__malloc_hook` + calloc 触发 | 精确的堆对齐；`mprotect` + shellcode |
| `8153.md` | A | strtok + α/β 通用 | 指出 β 只在 calloc 上不同；同样的 strtok bug |
| `9251.md` | C | 经 strtok NUL 写入实现双重释放 → `__malloc_hook` + `leave;ret` | 详细的 NPC/实体相邻技巧 |
| `22319.md` | A | strtok → `__free_hook` + setcontext → mprotect + shellcode | 代码清晰；堆基址暴力尝试 |
| `25916.md` | B | tcache poisoning → 在 `__malloc_hook` 附近分配 | 为 0x2c 对齐做堆填充 |
| `31599.md` | C | strtok → 描述重叠 → `__malloc_hook` + `leave;ret` | 通过 syscall 链完成 ORW |
| `32010.md` | A | strtok → 用户 contact → `__free_hook` + setcontext | 全面的堆遍历；用 fopen 读取 flag |
| `34817.md` | B | 1/16 暴力尝试；tcache fd 投毒 → `__free_hook` | 两个脚本（fastbin 版 + tcache 版） |
| `36134.md` | B | 经 strtok NUL 写入的 tcache poisoning → `__malloc_hook` | `add_rsp_0x48` gadget + `pop rsp` 转向；干净的解法 |
| `36997.md` | A | strtok → `0x2c` 覆盖 → `__malloc_hook` + `leave;ret` | 详细的 strtok 源码分析；1/16 |
| `37983.md` | A | 使用 `rand ^ 0xDADADADA` 类型混淆实现产品重叠 | 记录了 α/β 补丁之间的差异 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的 exploit 脚本（堆偏移暴力尝试 + ORW shellcode） |
| `desc.txt` | 挑战描述 |
| `artifacts/` | 原始挑战二进制（bounty_program_beta.tar.gz） |
| `solution/*.md` | 社区 write-up（22 篇解法） |
