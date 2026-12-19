---
tags:
  - type-confusion
  - use-after-free
  - arbitrary-write
platform: pwnable.tw
points: 600
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: no
references:
  - https://pwnable.tw/challenge/
description: "多态 C++ 对象在没有虚析构函数的情况下销毁，导致悬垂指针被重用与类型混淆，从而实现任意内存写入。"
proof-of-concept: no
---

# Critical Heap++ — pwnable.tw (600 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10500`
>
> Flag: `FLAG{Cr1t1c4l_h34p_is_very_cr4zyyyyyyyyyy}`
>
> 注意：一个诱饵 flag `FLAG{Oh_y0u_f1nd_th3_s3cr3t_1n_loc4ltim3}` 可以在无需 shell 的情况下通过 `localtime()`/TZ 技巧读取。真正的 flag 需要拿到 shell → 运行 setuid 的 `get_flag` 二进制并输入口令 `"Crazy heap !!"`。

## 挑战概览

一个堆管理程序（x86-64，**Full RELRO**、Canary、NX、**无 PIE**，基址 `0x400000`），链接 glibc 2.23。它最多维护 10 个堆槽位（位于 `0x604040` 的 BSS 数组中，每项 `0x48` 字节），共三种类型：Normal、Clock 和 System。二进制中**没有任何显式的 `free()` 调用** —— 所有堆释放都间接地通过 libc 内部路径发生（`setenv`/`realloc`、`localtime`/`tzset`、`realpath`）。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      No PIE (0x400000)
```

### 堆类型

| 类型 | Magic | 能力 |
|------|-------|-------------|
| Normal (`1`) | `0x13371337` | 查看/修改内容（存在格式化字符串漏洞的 `printf`）、name 缓冲区 |
| Clock (`2`) | `0xdeadbeef` | 显示/更新时间（`localtime()` → 触发 `tzset()` → 释放旧的 TZ） |
| System (`3`) | `0x48694869` | `setenv`/`unsetenv`/`realpath`/`getenv` —— 与 libc 堆内部交互 |

### 菜单

`1.Create / 2.Show / 3.Rename / 4.Play / 5.Delete / 6.Exit`

## 漏洞

### V1 — `realpath(buf, buf)` 堆缓冲区溢出（主要、可利用）

**根本原因：** 在操作 System 堆时，选项 3（"Get real path"）调用 `realpath(path, path)`，其中 `path` 的源与目标为同一个堆缓冲区。当 `path` 是像 `"."` 这样的短相对路径时，`realpath` 会把它解析为完整绝对路径（例如 `"/home/critical_heap++/home"` —— 26 字节）并写回同一个小缓冲区，**溢出到下一个堆 chunk 的元数据中**。

```c
// Simplified from decompilation
char *path = entry->cwd;  // from get_current_dir_name(), can be "."
realpath(path, path);      // source == destination → overflow
```

**触发方式：** 设置 `PWD="."`：通过 `unsetenv("PWD")` + `setenv("PWD", ".")`，然后创建一个 System 堆（它会调用 `get_current_dir_name()` —— 返回 `strdup(".")`，条件是 `PWD` 匹配 `.`）。对它调用 `realpath`。

**影响：** 把相邻空闲 chunk 的 `size` 字段覆盖为 `0x656d`（ASCII `"me"`，来自 `/home/critical_heap++/ho**me**`）。这制造出一个远超其实际分配范围的巨大空闲 chunk，从而实现可控的重叠分配。

```c
// PoC demonstrating the overflow:
setenv("PWD", ".", 1);
char *c = get_current_dir_name();  // returns "." (malloc'd, tiny chunk)
// allocate victim right after
char *victim = malloc(1);          // victim chunk size = 0x21
realpath(c, c);                    // overflow! writes "/home/critical_heap++/home"
// victim chunk size is now 0x656d
```

### V2 — 通过 Normal 堆进行格式化字符串读取（可利用）

**根本原因：** `Play → Normal → 1.Show content` 调用 `__printf_chk(1, content)`，其中 content 由用户控制。虽然 FORTIFY 阻止了 `%n` 和位置参数 `%N$`，但顺序的 `%c`/`%p`/`%s` 仍可用于读取。

```c
// User controls content via "Change content"
__printf_chk(1, content);  // format string vuln — arbitrary read
```

**触发方式：** 将 content 设置为 `"%c"*11 + "%s" + p64(target_addr)`。`%s` 从目标地址读取（该地址经由 `read()` → `strncpy()` 路径被放到栈上）。

**影响：** 任意内存读取。用于泄露：
- **libc 基址**（由于无 PIE，读取 `atoi@GOT` 等固定地址上的 GOT 条目）
- **堆地址**（读取 name/content 缓冲区中的残留指针）
- **栈地址**（从 libc 读取 `environ` 指针）

### V3 — `localtime()`/`tzset()` 可控释放（前置条件）

**根本原因：** 当 `TZ` 环境变量变化时，`tzset()`（由 `localtime()` 调用）会释放旧的时区数据缓冲区并分配新缓冲区。通过控制 `TZ`，我们就能控制被释放 chunk 的大小。

```c
// Inside glibc tzset/localtime:
tz = getenv("TZ");
free(old_tz);                    // frees old TZ strdup
old_tz = tz ? __strdup(tz) : NULL;
```

**影响：** 通过以下方式制造特定大小的 fastbin chunk（尤其是 0x70）：
1. `setenv("TZ", "A"*0x60)` —— 为 TZ 数据分配 0x70 的 chunk
2. 更新 Clock 堆 → `localtime()` → `tzset()` 读取新 TZ → 释放旧的 0x70 chunk

### V4 — `setenv`/`realloc(environ)` 可控分配/释放（前置条件）

**根本原因：** glibc 的 `setenv` 会对内部 environ 数组执行 `realloc`。添加/移除环境变量会触发 `realloc`，释放旧缓冲区并分配新缓冲区，从而产生大小可控的 unsorted bin chunk。

**影响：** 与 V1 结合，可以实现精确的堆布局控制 —— 把空闲 chunk 放到 `realpath` 溢出能够触及的位置。

### V5 — Show 时的 name 缓冲区泄露（次要）

**根本原因：** `Show` 使用 `printf("%s", name)` 打印堆的 name。由于 `strdup` 可能把 name chunk 放在其他数据旁边，且 name 未必恰好在边界处以 NUL 结尾，因此相邻的堆元数据（包括空闲 chunk 中的 libc 指针）可能被泄露。

## 利用路径

### 路径 A — `realpath` 溢出 → Fastbin Attack → `__malloc_hook`（最常见）

**使用者：** 解法 11、59、370、678、755、1351、1912、1980、2972、3851、7905、34817、38838、exp.py

**步骤：**

1. **泄露 libc**：通过 V2（格式化字符串读取 GOT 条目）或 V5（name 缓冲区与空闲 chunk 相邻）。

2. **制造 0x70 的 fastbin chunk**：通过 V3，把 `TZ` 设为一个 0x60 字节的字符串，创建一个 Clock 堆，然后把 `TZ` 改为 `":"` 并更新时间 → `localtime()` → `tzset()` 释放旧的 0x70 TZ chunk。

3. **触发 V1（`realpath` 溢出）：** 准备 `PWD="."`，创建一个 System 堆以获得很小的 `cwd` 缓冲区，调用 `realpath` → 溢出到相邻的空闲 chunk，把它的 `size` 破坏为 `0x656d`。

4. **从被破坏的 chunk 中分配：** 这个 0x656d 大小的空闲 chunk 进入 unsorted bin。随后的 `malloc` 调用从中切块，最终产生一个**与 0x70 fastbin chunk 重叠**的 chunk。

5. **Fastbin 投毒：** 使用 `Rename` 把重叠的 0x70 chunk 的 `fd` 指针改写为 `__malloc_hook - 0x23`（该处存在一个 `0x7f` 字节可作为伪造的 chunk size）。

6. **从 fastbin 分配两次：** 第一次 `malloc(0x60)` 返回真正的 0x70 chunk，第二次返回位于 `__malloc_hook - 0x13` 的伪造 chunk。

7. **覆盖 `__malloc_hook`：** `Rename` 该伪造 chunk：`"\x00"*3 + p64(one_gadget)` 把 `one_gadget` 写入 `__malloc_hook`。

8. **触发：** 任何后续 `malloc`（例如 `Create` 一个新堆 → `strdup(name)`）都会调用 `__malloc_hook` → one_gadget → shell。

```python
# Core fastbin attack payload
rename(name_chunk, 'X'*offset + p64(0) + p64(0x71) + p64(__malloc_hook - 0x23))
# ... two mallocs of 0x60 ...
rename(fake_chunk, '\x00'*3 + p64(one_gadget))
```

### 路径 B — `realpath` 溢出 → Unsafe Unlink → BSS 覆盖 → FSOP/`stdout` 劫持

**使用者：** 解法 278、550、755

**步骤：**

1. **泄露 libc + 堆**：通过 V2（格式化字符串）。

2. **触发 V1**，破坏某个 unsorted bin chunk 的 size。

3. **从被破坏的 chunk 分配**，使其与一个 `environ` 数组缓冲区（来自 `setenv` → `realloc`）重叠。伪造 chunk 元数据（fd、bk、size），使之通过 unlink 的 `FD->bk == P && BK->fd == P` 检查，其中 `fd = 0x604088-0x18` 且 `bk = 0x604088-0x10`（指向 BSS 中的堆槽位数组）。

4. **触发 unsafe unlink**：调用 `setenv`，它会 `realloc` environ 数组 → 与伪造 chunk 合并 → unlink 把 `&heap_slots[N].name - 0x18` 写入 `heap_slots[N].name`。

5. **对槽位 N 使用 `Rename`**，覆盖 BSS 堆数组中的其他槽位。把某个槽位的 name 指向 BSS 中的 `stdout` FILE 指针。

6. **在堆上伪造 `_IO_FILE_plus` 结构**，令 `vtable.__xsputn = system`，flags 含 `"/bin/sh"`。

7. **覆盖 `stdout`**，使其指向伪造的 FILE 结构。下一次 `printf` 调用 → `system("sh")`。

### 路径 C — `realpath` 溢出 → 重叠 chunk → Unsorted Bin Attack → BSS 分配 → 栈迁移/ROP

**使用者：** 解法 550、755、821

**步骤：**

1. 通过 V2 泄露 libc + 堆 + 栈。
2. 触发 V1 溢出，制造重叠 chunk。
3. **破坏空闲 chunk 的 `bk`**，使其指向一个具有合法伪造 size 的 BSS 地址。
4. **从 unsorted bin 分配** —— `malloc` 把该 BSS 地址作为一个 chunk 返回。用 `Rename` 覆盖堆槽位的 `name` 指针。
5. **把某个槽位的 name 指向栈上的已保存 RBP**。用 `Rename` 写入一个栈迁移 gadget 或 ROP 链（`pop rdi; ret; "/bin/sh"; system`）。
6. 函数返回时，控制流被劫持。

### 路径 D — `realpath` 溢出 → `_IO_list_all` 覆盖 → 通过 `malloc` 中止触发 FSOP

**使用者：** exp.py、解法 38838

**步骤：**

1. 通过 V2 或 V5 泄露 libc + 堆。
2. **触发 V1** 并制造重叠 chunk，获得对 BSS 堆槽位的任意写。
3. **在堆上伪造 `_IO_FILE_plus`**：`flags = "/bin/sh\0"`，`_IO_write_base < _IO_write_ptr`（以满足 overflow 检查），`vtable` 指向一个 `__overflow = system` 的伪造 vtable。
4. **覆盖 `_IO_list_all`**，使其指向伪造的 FILE 结构。
5. **触发 `malloc` 中止**（例如 double-free 或损坏）→ `_IO_flush_all_lockp` → 遍历 `_IO_list_all` → 对伪造 FILE 调用 `__overflow` → `system("/bin/sh")`。

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 堆溢出（把下一个 chunk 的 size 破坏为 0x656d） | V1: `realpath(buf, buf)` | 确定性 |
| 任意内存读取 | V2: Normal 堆中的格式化字符串 | 确定性 |
| 可控释放（0x70 fastbin） | V3: `localtime()`/`tzset()` 切换 TZ | 确定性 |
| 可控分配/释放（unsorted bin） | V4: `setenv`/`realloc(environ)` | 确定性 |
| libc 泄露 | V2（读取 GOT）或 V5（堆相邻） | 确定性 |
| Fastbin 投毒 → `__malloc_hook` | 重叠 chunk + 覆盖 fd | 布局完成后确定性 |
| 代码执行 | `__malloc_hook` = one_gadget / FSOP | 确定性 |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
__malloc_hook  = 0x3c3b10
__free_hook    = 0x3c57a8
_IO_list_all   = 0x3c4520
system         = 0x45390
one_gadgets    = [0x45216, 0x4526a, 0xef6c4, 0xf0567]
# For fake fastbin chunk at __malloc_hook:
fake_fast_addr = __malloc_hook - 0x23   # or -0x13 (user data)
# BSS heap slots array
heap_slots     = 0x604040
```

## 拿到 Shell 之后：获取真正的 flag

shell 以 `uid=1000` 运行。真正的 flag 属于 `uid=1001`，权限为 `400`：
```text
-r-------- 1 1001 1001   43 .You_found_the_fl4g
-r-sr-xr-x 1 1001 1001 9232 get_flag          # setuid 1001
```

执行：`cd /home/critical_heap++ && ./get_flag` → 输入 `"Crazy heap !!"` → 打印真正的 flag。

## 解法 write-up

| 文件 | 主路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `11.md` | A | fmt 泄露 + 通过重叠 chunk 的 fastbin | Ruby 利用脚本 |
| `59.md` | A | `%s` GOT 泄露 + realpath 溢出 + fastbin attack | 干净的 Python2 |
| `278.md` | B | Unsafe unlink → BSS → `stdout` FSOP | 最复杂的思路；讲解详细 |
| `370.md` | A | `localtime` 释放 + realpath 溢出 + fastbin | 提到两个 flag（诱饵 + 真） |
| `550.md` | C | 两个重叠 environ 缓冲区 → unsorted bin attack → BSS → 栈迁移 | 非常详细的 8 步 write-up |
| `560.md` | A | Node 结构操作 → BSS 链接 → 任意写 | 使用 `tsearch` 树破坏 |
| `678.md` | A | Delete+重建泄露 + fastbin attack | 紧凑的利用脚本 |
| `755.md` | B+C | Unsafe unlink + 树修复 + BSS 覆盖 → ROP | 详细，含树节点修复 |
| `821.md` | A | 多次 realpath 触发 + environ 操作 | 用 environ realloc 制造 unsorted bin |
| `1351.md` | A | 各种 TZ 大小 → fastbin 大小 + realpath + fastbin attack | 有条理的堆布局 |
| `1912.md` | A | `localtime` 释放制造 fastbin + realpath 溢出 | 用 `%s` 的格式化字符串 + GOT 泄露 |
| `1980.md` | A | 大量 env 操作 + realpath + 通过 `__free_hook` 的 FSOP | 用 `gets` gadget 覆盖 `stdout` |
| `2972.md` | A | 标准 fastbin attack | 干净的 Python3 |
| `3851.md` | A | 通过 show 泄露堆/libc + fastbin attack | 冗长，含堆布局管理 |
| `7905.md` | A | 详细的中文 write-up；记录了诱饵 flag 陷阱 | 分析最透彻；完整格式化字符串 + fastbin |
| `8153.md` | — | 一行备注（"realpath overflow"） | 无利用代码 |
| `34817.md` | A | `PWD=../critical_heap++` 变体 | 用相对路径变体触发 realpath |
| `38838.md` | D | 通过 `_IO_list_all` + 伪造 vtable 的 FSOP | 用堆重叠 → BSS → 覆盖 `_IO_list_all` |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的利用脚本（通过 `_IO_list_all` 的 FSOP 路径） |
| `desc.txt` | 题目描述 |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `solution/*.md` | 社区 write-up（24 篇） |
