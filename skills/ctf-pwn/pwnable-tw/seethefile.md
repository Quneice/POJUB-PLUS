---
tags:
  - io-file-exploit
  - vtable-hijack
  - arbitrary-write
platform: pwnable.tw
points: 400
arch: i386
libc: glibc-2.23
relro: partial
canary: yes
nx: yes
pie: no
references:
  - https://pwnable.tw/challenge/
description: "关闭在 BSS 段中伪造的假 _IO_FILE 结构体会在 fclose 期间劫持文件 vtable 指针，将执行流重定向到 system。"
proof-of-concept: no
---

# seethefile — pwnable.tw (400 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10200`
>
> Flag: `FLAG{F1l3_Str34m_is_4w3s0m3}`

## 挑战概览

一个基于 glibc 2.23 的 32 位文件查看器程序（i386，No PIE，Partial RELRO，NX，Stack Canary）。程序提供菜单以打开、读取、打印和关闭文件。退出时会要求输入名字，并对全局 FILE 指针调用 `fclose(fp)`。无法直接打开 flag 文件（文件名过滤器会拦截 "flag"）。

```bash
checksec:
  Arch:     i386-32-little
  RELRO:    Partial RELRO        # GOT writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      No PIE (0x8048000)   # fixed addresses in .bss
```

### 二进制布局（BSS）

```python
0x804B080  filename[64]     — stores the filename from openfile()
0x804B0C0  magicbuf[400]    — fread() destination buffer
0x804B260  name[32]         — scanf("%s", name) destination on exit
0x804B280  fp               — global FILE* pointer
```

### 菜单函数（IDA 反编译）

```c
// main loop
while (1) {
    menu();
    scanf("%s", v8);          // stack buffer, reads menu choice
    switch (atoi(v8)) {
    case 1: openfile(); break;
    case 2: readfile(); break;
    case 3: writefile(); break;
    case 4: closefile(); break;
    case 5:
        printf("Leave your name :");
        scanf("%s", name);    // <-- V1: unbounded write to BSS
        printf("Thank you %s ,see you next time\n", name);
        if (fp) fclose(fp);   // <-- V2: fclose on attacker-controlled fp
        exit(0);
    }
}

void openfile() {
    scanf("%63s", filename);
    if (strstr(filename, "flag")) { puts("Danger !"); exit(0); }
    fp = fopen(filename, "r");
}

void readfile() {
    memset(magicbuf, 0, 400);
    fread(magicbuf, 399, 1, fp);
}

void writefile() {
    if (strstr(filename, "flag") || strstr(magicbuf, "FLAG") || strchr(magicbuf, '}'))
        { puts("you can't see it"); exit(1); }
    puts(magicbuf);
}

void closefile() {
    if (fp) fclose(fp);
    fp = 0;
}
```

## 漏洞

### V1 — BSS 上的 `scanf("%s", name)` 缓冲区溢出（主要漏洞）

**根本原因：** 退出处理程序使用 `scanf("%s", name)` 读取用户输入的名字，其中 `name` 是位于 `0x804B260` 的 32 字节 BSS 缓冲区。`scanf("%s")` **没有长度限制** —— 它会一直写入直到遇到空白字符。

```c
// Exit path in main
printf("Leave your name :");
scanf("%s", name);    // name = 0x804B260, 32 bytes
// ...
if (fp) fclose(fp);   // fp = 0x804B280 = name + 0x20
```

**影响：** 写入超过 32 字节会覆盖全局 `FILE *fp`（位于 `0x804B280`）。攻击者可以让 `fp` 指向任意地址 —— 包括它在 BSS 中紧邻其后的位置，那里溢出载荷继续放置了一个**伪造的 `_IO_FILE_plus` 结构体**。

### V2 — `fclose()` 作用于攻击者控制的 `FILE*`（FSOP）

**根本原因：** 溢出之后，`fclose(fp)` 会作用于攻击者伪造的 `FILE*`。在 glibc 2.23 中（没有 vtable 校验），`fclose` 会通过结构体的 vtable 指针进行分派。通过构造带有伪造 vtable 的假 `_IO_FILE_plus`，攻击者可以将某个虚调用（通常是 `_IO_FINISH` 或 `__close`）重定向到 `system()`。

glibc 2.23 `_IO_new_fclose` 的流程：

```c
int _IO_new_fclose(FILE *fp) {
    if (_IO_vtable_offset(fp) != 0)     // fp+0x46 must be 0
        return _IO_old_fclose(fp);
    if (fp->_flags & _IO_IS_FILEBUF)    // clear bit 0x2000 to skip
        _IO_un_link(fp);
    _IO_acquire_lock(fp);               // fp->_lock (fp+0x48) dereferenced
    // ...
    _IO_FINISH(fp);                     // *(*(fp+0x94) + 0x8)(fp)
    // ...
}
```

**伪造结构体的关键约束：**
- `fp+0x46`（`_vtable_offset`）必须为 `0` —— 以避开 `_IO_old_fclose` 路径
- `fp->_flags` 必须清除 `_IO_IS_FILEBUF`（0x2000）—— 从而跳过 `_IO_un_link` 和 `_IO_file_close_it`
- `fp+0x48`（`_lock`）必须指向已清零的可写内存 —— 加锁操作会解引用它
- `fp+0x94`（`vtable`）必须指向伪造的 vtable，其中偏移 `+0x8`（`__finish`）= `system`

当 `_IO_FINISH(fp)` 触发时，它会调用 `system(fp)`。由于 `fp` 指向伪造结构体的起始位置，将 `";/bin/sh;"` 放在开头即可让 `system` 执行它（`;` 前面的多余字符只会报错，无害）。

### V3 — 通过 `/proc/self/maps` 泄露信息

**根本原因：** 文件名过滤器只拦截 `"flag"`，而不拦截 `/proc/self/maps`。打开并读取该文件即可输出完整的内存映射，包括 libc 的基址。

```c
if (strstr(filename, "flag")) { ... }  // only blocks "flag"
// /proc/self/maps is allowed
```

**影响：** 可确定性地泄露 libc 基址。`writefile` 函数还会过滤读缓冲区中的 `"FLAG"` 和 `}`，但 `/proc/self/maps` 的输出不包含这些字符串。

## 关键数据结构

### `_IO_FILE`（glibc 2.23，i386 —— 0x94 字节 + vtable 指针）

| 偏移 | 字段 | 利用要点 |
|--------|-------|-------------------|
| `0x00` | `_flags` | 设置为 `0xFFFFDFFF`（清除 `_IO_IS_FILEBUF` 位 0x2000） |
| `0x04` | `_IO_read_ptr` | `";/bin/sh;"` 命令字符串的一部分 |
| `0x08` | `_IO_read_end` | shell 命令的延续 |
| `0x0C` | `_IO_read_base` | 可以为零或命令的延续 |
| `0x10`–`0x30` | I/O buffer pointers | 通常清零 |
| `0x34` | `_chain` | 可以为零 |
| `0x38` | `_fileno` | 可以为零 |
| `0x44` | `_cur_column` / `_vtable_offset` | **位于 +0x46 的 `_vtable_offset` 必须为 0** |
| `0x48` | `_lock` | **必须指向已清零的可写内存** |
| `0x4C` | `_offset` | 可以为 `0xFFFFFFFF` |
| `0x94` | `vtable` | **指向伪造的 vtable** |

### 伪造 Vtable（`_IO_jump_t`）

| 偏移 | 字段 | 值 |
|--------|-------|-------|
| `0x00` | `__dummy` | 0 |
| `0x04` | `__dummy2` | 0 |
| `0x08` | `__finish` | **`system`** ← 由 `_IO_FINISH(fp)` 调用 |
| `0x0C+` | 其余条目 | `system`（填充以提高可靠性） |

## 利用路径

全部 146 篇解法基本遵循相同思路，仅在伪造结构体的布局上有细微差异。

---

### 路径 A — `/proc/self/maps` 泄露 → FSOP `fclose` → `system("/bin/sh")`（标准）

**使用者：** 几乎所有解法（370、385、654、799、823、1395、1689、1922、2903、9418、9871、14605、16806、26585、28356、34604、36233、37983 等）

**步骤：**

1. **泄露 libc 基址：** 打开 `/proc/self/maps`，读取并输出到屏幕。解析 libc 的映射行以获取基址。部分解法需要读取两次（399 字节的 `fread` 缓冲区一次可能读不到 libc 那一行）。

2. **计算 `system` 地址：** `system = libc_base + 0x3A940`（针对题目的 glibc 2.23）。

3. **构造 FSOP 载荷：** 退出时，`scanf("%s", name)` 从 `0x804B260` 开始写入：

```text
+0x00: padding (32 bytes) — fills name[32]
+0x20: p32(fake_fp_addr)  — overwrites fp to point to fake struct
+0x24: fake _IO_FILE_plus  — starts here (or at +0x24)
  +0x00: flags = 0xFFFFDFFF (or similar, _IO_IS_FILEBUF cleared)
  +0x04: ";/bin/sh;" (system argument via fp pointer)
  ...
  +0x48: _lock → zeroed BSS (e.g. 0x804B0A0 or 0x804B260+offset)
  ...
  +0x94: vtable → fake_vtable_addr
fake_vtable:
  +0x08: system address
```

4. **触发：** `scanf` 返回后，`fclose(fp)` 处理伪造结构体，最终调用 `_IO_FINISH(fp)`，它解析为 `system(fp)`。由于 `fp` 指向以 `";/bin/sh;"` 开头的内存，shell 就此启动。

5. **获取 flag：** `echo 'Give me the flag' | /home/seethefile/get_flag`

**可靠性：** 约 100% 确定性。唯一的失败情况是 `system` 地址中包含空白字节（`\x09`、`\x0a`、`\x0b`、`\x0c`、`\x0d`、`\x20`），这会终止 `scanf("%s")`。这取决于 ASLR，可重试。

---

### 路径 A 变体 — 重定向 `__close` 而非 `__finish`

**使用者：** 解法 799、1236、1902

部分解法针对不同的 vtable 槽位。它们不通过 `_IO_FINISH`（vtable+0x08），而是安排伪造结构体，使 `_IO_SYSCLOSE` → `system` 经由 `__close` 槽位（vtable+0x44）触发。原理完全相同 —— 只是伪造 vtable 中的偏移不同。

---

### 路径 A 变体 — 通过伪造的 `fread` 实现格式化字符串

**使用者：** 解法 331、1006

一种颇具创意的两阶段方法：
1. 第一次退出：构造一个伪造的 FILE 结构体，使 `fread` → `printf`（把 vtable 的 read 槽位重定向到 printf）。这样可通过格式化字符串（`%6$x`）从栈上泄露一个 libc 地址。
2. 返回 `main`（将 vtable 的 finish/close 条目设置为 `main`）。
3. 第二次退出：此时已知 libc，构造带有 `system` 的真正 FSOP 载荷。

这样泄露时无需依赖 `/proc/self/maps`，但过程更复杂。

---

### 路径 A 变体 — `add_esp` Gadget → 栈迁移

**使用者：** 解法 1236

它不通过 vtable 直接调用 `system`，而是使用 libc 中的 `add esp, X; ret` gadget 将执行流迁移到 BSS 载荷区域，然后通过类 ROP 的序列串联调用 `system("/bin/sh")`。这种方法更复杂，但说明 vtable 劫持带来的是任意代码执行，而不只是一次性的 `system`。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| libc 基址泄露 | 通过 open/read/write 读取 `/proc/self/maps` | 确定性 |
| 堆基址泄露 | `/proc/self/maps`（附赠，不需要） | 确定性 |
| 栈地址泄露 | `/proc/self/stat`（第 28 字段） | 确定性 |
| BSS 溢出 → 覆盖 `fp` | 使用超过 32 字节的 `scanf("%s", name)` | 确定性 |
| BSS 中的伪造 `_IO_FILE_plus` | 载荷放置在 `name` 缓冲区之后 | 确定性 |
| 通过 vtable 劫持调用 `system` | `fclose(fake_fp)` → `_IO_FINISH` | 约 100%（若地址中含 scanf 终止字节则重试） |

## 偏移（pwnable.tw `libc_32.so.6`，glibc 2.23）

```python
system      = 0x3A940
exit        = 0x2E7B0
bin_sh      = 0x158E8B
_IO_file_jumps = <libc_base + offset>  # real vtable (for reference)
```

## BSS 地址（No PIE）

```python
filename    = 0x0804B080   # 64 bytes
magicbuf    = 0x0804B0C0   # 400 bytes
name        = 0x0804B260   # 32 bytes — overflow source
fp          = 0x0804B280   # FILE* — overflow target
# Fake struct typically at 0x804B284 or 0x804B290
```

## 解法文章

| 文件 | 变体 | 关键技术 | 备注 |
|------|---------|---------------|-------|
| `370.md` | 标准 | maps 泄露 → FSOP `__finish` → system | 简洁清晰 |
| `331.md` | 格式化字符串 | 伪造 fread→printf 泄露，然后 FSOP | 两阶段，避开 /proc |
| `385.md` | 标准 | maps 泄露 → FSOP → system | 使用 ELF 符号偏移 |
| `654.md` | 标准 | maps + 堆泄露 → FSOP | 更复杂的结构体布局 |
| `799.md` | 标准 | maps 泄露 → FSOP `__close` 路径 | 针对不同的 vtable 槽位 |
| `823.md` | 标准 | maps 泄露 → FSOP → get_flag | 自动化获取 flag |
| `1006.md` | 格式化字符串 | fread→printf 泄露，两次退出 | 有创意的 vtable 交换 |
| `1236.md` | 栈迁移 | maps 泄露 → add_esp gadget → ROP | 使用 gadget 而非直接调用 system |
| `1395.md` | 标准 | maps 泄露 → FSOP | 直接明了 |
| `1689.md` | 标准 | maps 泄露 → FSOP | 最小载荷 |
| `1902.md` | 标准 | maps 泄露 → FSOP | 针对 __close 的 vtable 偏移 |
| `1922.md` | 标准 | maps 泄露 → FSOP `__finish` | 结构体布局清晰 |
| `2903.md` | 标准 | maps 泄露 → FSOP | 注释详尽 |
| `9418.md` | 标准 | maps 泄露 → 配合 gdb 分析的 FSOP | 包含 FILE 结构体剖析 |
| `9871.md` | 标准 | maps 泄露 → FSOP | 还通过 /proc 泄露堆和栈 |
| `14605.md` | 标准 | maps 泄露 → FSOP | 还通过 /proc/self/stat 泄露栈 |
| `26585.md` | 标准 | maps 泄露 → FSOP | 使用 _IO_old_fclose 路径变体 |
| `28356.md` | 标准 | maps 泄露 → FSOP | 简单干净 |
| `34604.md` | 标准 | maps 泄露 → 带详细分析的 FSOP | 文档最完善；包含 glibc 源码剖析 |
| `36233.md` | 标准 | maps 泄露 → 带详细 vtable 文档的 FSOP | 包含 vtable 结构体布局与 fclose 源码 |
| `37983.md` | 标准 | maps 泄露 → _IO_old_fclose 变体 | 使用 fsop_fclose_old flat() 布局 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的利用脚本（纯 socket，不依赖 pwntools） |
| `desc.txt` | 题目描述 |
| `artifacts/seethefile` | 题目二进制（i386，No PIE） |
| `artifacts/libc_32.so.6` | 远程 libc（glibc 2.23，i386） |
| `solution/*.md` | 社区解法文章（146 篇） |
