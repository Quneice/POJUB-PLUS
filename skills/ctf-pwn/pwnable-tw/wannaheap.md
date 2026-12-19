---
tags:
  - off-by-null
  - heap-consolidation
  - arbitrary-write
platform: pwnable.tw
points: 400
arch: x86-64
libc: glibc-2.24
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "treap key 插入中的一个 off-by-null 字节会触发跨越活跃树节点的向后堆合并，从而在 glibc 2.24 中实现任意写。"
proof-of-concept: no
---

# WannaHeap — pwnable.tw（400 分）

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10305`
>
> Flag: `FLAG{I_w4nt_2_pl4y_w1th_f1l3_str34m}`

## 挑战概览

一个基于 treap（树堆）的键值存储二进制（x86-64、Full RELRO、PIE、NX、Stack Canary），运行于 **Ubuntu 17.04 + glibc 2.24**——这是首个引入 `_IO_vtable_check` 的 glibc 版本，并且值得注意的是**没有 tcache**。**seccomp** 沙箱拦截 `execve`，并将 `read` 限制为 `count <= 0x1337`、`mmap` 限制为非可执行页。未实现 `free`。flag 必须通过 ORW（open/read/write）读取。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
  seccomp:  ALLOW open/read(≤0x1337)/write/close/munmap/mmap(no EXEC)/rt_sigreturn/exit/exit_group
```

### 程序流程

1. **创建数据堆**：询问 `Size` → `calloc(size+1)` → 读取 `Content`。如果第一次的大小超过 `0x313370`，则会询问第二个大小。
2. **菜单**：`[A]llocate`（将 key+data 插入 treap）、`[R]ead`（按 key 查找、打印 data，然后 **`close(1)`**）、`[F]ree`（未实现）、`[E]xit`。
3. Seccomp 在数据堆创建**之后**才安装（因此初始的 `read` 不受限制）。

## 关键数据结构

### Treap 节点（0x28 字节，在自定义分配器中随机填充）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00` | `left_child` | `node *` |
| `0x08` | `right_child` | `node *` |
| `0x10` | `key` | `uint64_t` |
| `0x18` | `data_ptr` | `char *` (via `strdup`) |
| `0x20` | `priority` | `uint32_t` (from `/dev/urandom`) |

自定义分配器调用 `calloc(0x28 + rand()%535 + rand()%8560)`，并将节点放置在 chunk 内的随机偏移处（前后分别用 `0xda` 和 `0x42` 填充），使堆布局不可预测。

## 漏洞

### V1 — 相对于数据堆的任意 Null 字节写入（主要漏洞）

**根本原因：** 在 "Create data heap" 函数中，第一次通过 `scanf` 读取的尺寸 `S1` 会被记住。如果 `S1 > 0x313370`，程序会重新提示，直到给出有效的 `S2 ≤ 0x313370`。缓冲区按 `S2` 分配，但 null 终止符却写在偏移 `S1` 处：

```c
scanf("%lu", &size);
uVar1 = size;                        // remember S1
while (size > 0x313370) {
    scanf("%lu", &size);             // get S2
}
buf = calloc(1, size + 1);          // allocate with S2
read_n(buf, size);                   // read S2 bytes
*(char*)(buf + uVar1) = 0;          // NULL write at S1 offset!
```

**影响：** 由于 `calloc` 在尺寸较大（例如 `0x300000`）时会使用 `mmap`，其落点位于 **libc 下方固定偏移处**，因此 `S1` 可以定位 libc 可写段中的任意字节。关键目标是 `_IO_2_1_stdin_->_IO_buf_base`（位于 `stdin + 0x38`），其最低有效字节被清零为 `\x00`。

**触发方式：**
```python
S1 = mmap_gap + libc.sym['_IO_2_1_stdin_'] + 0x38 - 0x10
# Typical values: 0x6c28e8 or 0x6d58e8 depending on mmap_gap (0x301000 or 0x314000)
S2 = 0x300000  # or 0x313370
```

null 写入之后，`_IO_buf_base` 从 `stdin+0x83` → `stdin+0x00`（或根据对齐情况为 `stdin+0x40`），因此后续的 stdin 读取会**直接写入 FILE 结构**，包括 `_IO_buf_end`——随后可以将其扩展以覆盖 `main_arena` 乃至更远。

### V2 — `strdup` 中未初始化栈缓冲区的泄露

**根本原因：** 当 `Allocate` 读取 data 字段时，它使用 `read_n` 读入一个**从未清零的 0x18 字节栈缓冲区**。结果被传给 `strdup`，后者复制直到第一个 `\0`。

```c
char buf[0x18];  // uninitialized!
read_n(buf, 0x18);
node->data = strdup(buf);
```

**影响：** 在 treap 插入深度为 2 时，栈上的 `buf+8` 包含一个指向 `_IO_2_1_stdout_` 的残留指针（其最低有效字节为 `\x00`）。通过恰好发送 **9 字节**数据，第 9 个字节会覆盖该 `\x00`，导致 `strdup` 复制 stdout 指针剩余 5 个字节。通过 `[R]ead` 将其读回即可泄露 `stdout >> 8`，从而得到 `libc_base`。

```python
# Leak: send 9 bytes, read back, extract bytes [9:14]
stdout_partial = u64(b'\x00' + leaked_5_bytes + b'\x00\x00')
libc_base = stdout_partial - libc.sym['_IO_2_1_stdout_']
```

该泄露是概率性的（约 50%），因为 treap 的随机优先级决定哪个节点位于深度 2。解法会不断重试直至成功。

## 利用路径

所有解法都共有 V1（对 `stdin->_IO_buf_base` 的 null 字节写入）+ V2（通过未初始化栈泄露 libc）。它们的差异在于 FSOP / 代码执行策略。

---

### 路径 A — 通过 Unsorted Bin Attack 写 `_dl_open_hook` + `setcontext` → ORW ROP

**使用者：** 解法 194、821、1155、1763、1922、7905、8153、31599、exp.py

**步骤：**

1. **Null 字节写入** `stdin->_IO_buf_base` 的 LSB → stdin 缓冲区现在与 FILE 结构体重叠。
2. **泄露 libc**：通过 V2（分配两个节点，读回第二个）。
3. **扩展 `_IO_buf_end`**：null 写入之后的第一次 stdin 读取会覆盖 `_IO_buf_end`（位于 `stdin+0x40`），将其扩展以覆盖 `main_arena`。
4. **一次性覆盖所有内容**：单次大的 `send()` 重写：
   - `stdin` FILE 结构（修复 `_lock`，令 `vtable = _IO_file_jumps` 以通过 vtable 检查，扩展 `_IO_buf_end`）
   - `_IO_wide_data_0` 区域（嵌入一个 **fake unsorted bin chunk**，其中 `bk = _dl_open_hook - 0x10`）
   - `main_arena`（伪造 `bins[]` 指向 fake chunk；设置 `top = gadget(mov rdi,rax; call [rax+0x20])`；嵌入 `setcontext+53` 以及用于栈迁移的 ucontext frame）
5. **触发**：payload 中恰好在正确偏移处的字节是 `'A'` → 触发 `Allocate` → `calloc` → 遍历伪造的 unsorted bin → **unsorted bin attack** 将 `&main_arena+0x58` 写入 `_dl_open_hook`。
6. **崩溃路径**：`malloc` 检测到损坏 → `malloc_printerr` → `__libc_message(do_abort)` → `__backtrace` → `__libc_dlopen_mode("libgcc_s.so.1")` → `_dl_open` 看到 `_dl_open_hook != NULL` → 调用 `(*_dl_open_hook->dlopen_mode)()`。
7. `rax = _dl_open_hook = main_arena+0x58`，它指向 gadget `mov rdi, rax; call [rax+0x20]` → 调用 `setcontext+53`（`rdi` 受控）→ **栈迁移**到 ORW ROP 链。
8. **ROP**：`open("/home/wannaheap/flag") → read(1, buf, 0x100) → write(0, buf, 0x100)`。

**关键细节：** `Read` 会调用 `close(1)`，因此 `open` 返回 fd 1。输出必须发往 fd 0（socket），因为服务器上的 fd 2 是 `/dev/null`。

---

### 路径 B — `_IO_str_overflow` vtable 劫持 + `setcontext` → ORW ROP

**使用者：** 解法 369、2972、6247、36997

glibc 2.24 的 `_IO_vtable_check` 允许位于 `__libc_IO_vtables` 段内的 vtable。`_IO_str_jumps` 就在该范围内，因此将 FILE 的 vtable 指向 `_IO_str_jumps` 内部的某个偏移就能通过检查。`_IO_str_overflow` 会调用 `fp->_s._allocate_buffer(new_size)`——即位于 `fp+0xe0` 的函数指针。

**步骤：**

1. 与路径 A 相同（null 写入、泄露、扩展 `_IO_buf_end`）。
2. **伪造 stdout**：用精心构造的 FILE 覆盖 `_IO_2_1_stdout_`——设置 `vtable = _IO_str_jumps - 0x20`（使 `__xsputn` 槽映射到 `_IO_str_overflow`）、`_IO_buf_end = (target_rdi - 100) / 2`（控制 `new_size` 参数），以及 `fp->_s._allocate_buffer = setcontext+53`（位于 `fp+0xe0`）。
3. **触发**：payload 中的 `'E'` 字节触发 `Exit` → `puts("Goodbye")` → stdout 上的 `__xsputn` → `_IO_str_overflow` → `call [fp+0xe0]` = `setcontext+53`。
4. `setcontext` 将栈迁移到 ORW ROP 链。

---

### 路径 C — `_IO_wstr_finish` / `_IO_wfile_jumps` vtable 劫持 + 栈迁移 → ORW ROP

**使用者：** 解法 8153、36997（变体）

使用 `_IO_wfile_jumps`（同样位于合法的 vtable 段中）。`_IO_wstr_finish` 调用 `fp->_wide_data->_wide_vtable->__doallocate(fp)`——一条间接调用链，可以指向栈迁移 gadget。

**步骤：**

1-3. 与路径 A 相同。
4. **伪造 stdout**：设置 `vtable = _IO_wfile_jumps + offset`，让 `_wide_data` 指向一个受控区域，其中包含伪造的 wide vtable，里面有 `xchg rax, rsp; ret` 或 `call [rdi+0x18]` → `setcontext+53`。
5. **触发**：对 stdout 的 `puts` → wide vtable 分发 → 栈迁移 → ORW ROP。

---

### 路径 D — 通过操纵 stdin 写 `__free_hook` + `setcontext`（不使用 Unsorted Bin Attack）

**使用者：** 解法 186

**步骤：**

1-3. 与路径 A 相同。
4. 不使用 unsorted bin attack，而是直接控制 `stdin->_IO_markers`、`_IO_save_base`、`_IO_save_end` 和 `_IO_read_base`，以触发 libc 在 stdin 缓冲区管理期间内部的 `malloc()`、`free()` 和 `memcpy()` 调用。
5. 布置堆，使 `free()` 被调用在受控缓冲区上，然后覆盖 `__free_hook` 为 `setcontext+53 - 7`（避免触发 Exit 的 `0x45 = 'E'` 字节）。
6. 触发 `free()`（`rdi` 受控）→ `setcontext` → ORW ROP。

---

### 路径 E — 侧信道 Flag 泄露（逐字节）

**使用者：** 解法 369、1351

获得 ROP 后，不直接输出 flag，而是：
1. `open` + `read` 将 flag 读入内存。
2. 使用比较 gadget（`cmp byte ptr [rax], dl; ret`、`setbe al; ret`）将每个 flag 字节与猜测值进行比较。
3. 根据比较结果，或者从 socket `read`（挂起等待输入 = flag 字节 ≥ 猜测值），或者触发 EOF（flag 字节 < 猜测值）→ 二分查找。

这更慢，但即使直接向 socket `write` 不可靠也能工作。

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 对 libc 的任意 null 字节写入 | V1：数据堆创建时的尺寸不匹配 | 确定性（mmap 偏移固定） |
| stdin FILE 结构覆盖 | V1 → 清除 `_IO_buf_base` 的 LSB | 确定性 |
| libc 基址泄露 | V2：`strdup` 中未初始化的栈 | 每次连接约 50%（取决于 treap 深度） |
| 扩展 `_IO_buf_end` | 通过损坏的 stdin 缓冲区覆盖 | V1 之后确定性 |
| 覆盖 `main_arena` | 扩展后的 stdin 缓冲区到达 `main_arena` | 扩展之后确定性 |
| 代码执行 | FSOP（多种路径：`_dl_open_hook`、`_IO_str_overflow`、`_IO_wstr_finish`、`__free_hook`） | libc 泄露之后确定性 |
| ORW 读取 flag | ROP 链：`open→read→write(fd=0)` | 确定性 |

## 偏移量（libc 2.24-9ubuntu2.2，sha1 4e5dfd83...）

```python
_IO_2_1_stdin_   = 0x3c18c0
_IO_2_1_stdout_  = 0x3c2600
_IO_file_jumps   = 0x3be400
_IO_str_jumps    = 0x3be4c0
_IO_wfile_jumps  = 0x3bdec0
_dl_open_hook    = 0x3c62e0
main_arena       = 0x3c1b00
__malloc_hook    = 0x3c1af0
__free_hook      = 0x3c3788
_IO_stdfile_0_lock = 0x3c3770
setcontext       = 0x48010     # +53 = 0x48045
open / read / write = 0xf8660 / 0xf8880 / 0xf88e0

# Gadgets
mov_rdi_rax_call = 0x6ebbb     # mov rdi, rax; call [rax+0x20]
pop_rdi = 0x1fd7a
pop_rsi = 0x1fcbd
pop_rdx = 0x1b92
pop_rax = 0x3a998
pop_rdx_rsi = 0x116d69
syscall_ret = 0xbc765
ret = 0x937

# Null write target (varies by mmap gap)
# mmap_gap = 0x301000 → S1 = 0x6c28e8
# mmap_gap = 0x314000 → S1 = 0x6d58e8
```

## 解法 Write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `186.md` | D | stdin 操纵 → `__free_hook` + `setcontext` | 无 unsorted bin attack；无 FSOP vtable 劫持 |
| `194.md` | A | `_dl_open_hook` + `setcontext` → ORW | 干净的逐步讲解 |
| `369.md` | B + E | `_IO_str_overflow` + 侧信道二分查找 | 逐字节 flag 泄露 |
| `408.md` | A | `_dl_open_hook` vtable 检查绕过 | 紧凑的 exploit |
| `705.md` | B | 通过 `_dl_find_dso_for_object` + `leave; ret` 绕过 vtable 检查 | 不寻常的基于 RBP 的栈迁移 |
| `821.md` | A | `_dl_open_hook` + `setcontext` → ORW | 详细的结构体布局注释 |
| `1155.md` | A | `_dl_open_hook` → `setcontext+53` → ORW | 干净模块化的 exploit |
| `1351.md` | B + E | `_IO_str_overflow` + 侧信道 | 使用 `cmp`/`jb` gadget 的二分查找 |
| `1763.md` | A | `_dl_open_hook` + `setcontext` | 随机偏移处理 |
| `1922.md` | A | `_dl_open_hook` + 详细的堆布局 | 双语（中文/英文）writeup |
| `2972.md` | B | `_IO_str_overflow` + `setcontext` → ORW | 简洁；直接输出 flag |
| `3498.md` | A | `_dl_open_hook` + `setcontext` | 注释稀疏，但 exploit 可用 |
| `6247.md` | A | `_dl_open_hook` + `setcontext` | 完整结构体重建 |
| `7905.md` | A | `_dl_open_hook` + `setcontext` | 详尽的变量命名 |
| `8153.md` | C | `_IO_wstr_finish` + `xchg rax,rsp` 迁移 | 备选 vtable 路径 |
| `31599.md` | A | `_dl_open_hook` + 详细 writeup（中文） | 最全面的分析 |
| `36997.md` | C | `_IO_wfile_jumps` + `call [rdi+0x18]` → `setcontext` | 现代 FSOP 方法 |

## 文件

| 文件 | 说明 |
|------|-------------|
| `exp.py` | 可用的 exploit 脚本（`_dl_open_hook` 路径） |
| `desc.txt` | 挑战描述 |
| `artifacts/` | 原始二进制 |
| `solution/*.md` | 社区 write-up（39 个解法） |
