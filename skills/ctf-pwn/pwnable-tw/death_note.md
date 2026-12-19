---
tags:
  - out-of-bounds-write
  - alpha-shellcode
  - got-overwrite
platform: pwnable.tw
points: 300
arch: i386
libc: static
relro: partial
canary: yes
nx: yes
pie: no
references:
  - https://pwnable.tw/challenge/
description: "note 选择中的负索引允许把地址写入 GOT 数组，将执行流重定向到存放在可执行堆上的可打印字母数字 shellcode。"
proof-of-concept: no
---

# Death Note — pwnable.tw (300 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10201`
>
> "把你的 shellcode 写在你的 Death Note 上。"

## 挑战概览

一个简单的 note 管理二进制（i386，无 PIE，Partial RELRO，**名义上启用了 NX，但由于缺少 `PT_GNU_STACK` 头，在旧远程内核上堆可执行** → `READ_IMPLIES_EXEC`）。程序允许用户在一个全局数组中添加、显示和删除 note。输入内容被过滤，只允许**可打印 ASCII** 字节（0x20–0x7e）。

```bash
checksec:
  Arch:     i386-32-little
  RELRO:    Partial RELRO        # GOT writable
  Stack:    Canary found
  NX:       NX enabled           # but heap is executable (READ_IMPLIES_EXEC)
  PIE:      No PIE
```

二进制**未 strip**，函数名可见：`add_note`、`show_note`、`del_note`、`read_input`、`read_int`、`is_printable`、`menu`、`main`。

## 二进制还原逻辑

```c
// Global note array at 0x804a060
char *note[11];  // note[0]..note[10]

void add_note() {
    char buf[0x50];
    printf("Index :");
    int idx = read_int();
    if (idx > 10) { puts("Out of bound!!"); exit(0); }  // BUG: no lower bound check
    printf("Name :");
    read_input(buf, 0x50);
    if (!is_printable(buf)) { puts("It must be printable"); exit(-1); }
    note[idx] = strdup(buf);    // heap alloc, stores pointer at note[idx]
    puts("Done !");
}

void show_note() {
    printf("Index :");
    int idx = read_int();
    if (idx > 10) { puts("Out of bound!!"); exit(0); }  // BUG: no lower bound check
    if (note[idx])
        printf("Name : %s\n", note[idx]);
}

void del_note() {
    printf("Index :");
    int idx = read_int();
    if (idx > 10) { puts("Out of bound!!"); exit(0); }  // BUG: no lower bound check
    free(note[idx]);            // calls free@plt → jmp *free@got
    note[idx] = 0;
}

int is_printable(char *s) {
    for (int i = 0; i < strlen(s); i++)
        if (s[i] <= 0x1f || s[i] == 0x7f) return 0;
    return 1;
}
```

## 漏洞

### V1 — 负索引越界写/读（主要、可利用）

**根本原因：** `add_note`、`show_note` 和 `del_note` 都检查 `if (idx > 10) exit(0)`，却**从不检查 `idx < 0`**。由于 `idx` 是有符号 `int`，且数组访问是 `note[idx]`（即 `*(note_base + idx*4)`），负索引会访问 `note` 数组**下方**的内存 —— 直接落在 GOT 上。

```asm
; add_note — the critical store
movl %edx, 0x804a060(,%eax,4)   ; note[idx] = strdup(buf)
; when idx = -19:  0x804a060 + (-19)*4 = 0x804a014 = free@got
```

**关键 GOT 地址与 `note` 基址（0x804a060）的对应关系：**

| GOT 条目 | 地址 | 索引 |
|-----------|---------|-------|
| `read@got` | `0x804a00c` | -21 |
| `printf@got` | `0x804a010` | -20 |
| `free@got` | `0x804a014` | **-19** |
| `strdup@got` | `0x804a018` | -18 |
| `__stack_chk_fail@got` | `0x804a01c` | -17 |
| `puts@got` | `0x804a020` | **-16** |
| `exit@got` | `0x804a024` | -15 |
| `strlen@got` | `0x804a028` | -14 |

**影响：** 在负索引处写入会用 `strdup()` 返回的堆指针覆盖某个 GOT 条目。由于堆可执行，该 GOT 条目现在指向堆上的攻击者可控 shellcode。

### V2 — 负索引越界读（泄露）

用负索引调用 `show_note` 会读取数组之前的 `note[idx]` —— 其中包含 GOT。由于首次调用后 GOT 条目中存放着已解析的 libc 函数指针，这会泄露 libc 地址。

```c
// show_note with idx = -21 reads note[-21] = read@got → leaks &read in libc
```

**影响：** 泄露 libc 基址以计算 `system()` 地址（部分利用变体使用）。

### V3 — 仅允许可打印字符的过滤约束

```c
int is_printable(char *s) {
    for (int i = 0; i < strlen(s); i++)
        if (s[i] <= 0x1f || s[i] == 0x7f) return 0;  // reject < 0x20 or == 0x7f
    return 1;
}
```

所有 shellcode 字节必须位于 `[0x20, 0x7e]` 范围。这意味着 `\xcd\x80`（`int 0x80`）、`\x31\xc0`（`xor eax,eax`）、`\x89\xe3`（`mov ebx,esp`）和 `\x0b`（`mov eax, 11`）这类字节都被**禁止**。shellcode 必须是**可打印/字母数字**或**自修改**的。

## 关键数据结构

### 内存布局（BSS）

```text
0x804a000  GOT start
0x804a00c  read@got
0x804a010  printf@got
0x804a014  free@got          ← index -19
0x804a018  strdup@got        ← index -18
0x804a01c  __stack_chk_fail@got
0x804a020  puts@got          ← index -16
0x804a024  exit@got          ← index -15
0x804a028  strlen@got        ← index -14
...
0x804a060  note[0]           ← base (index 0)
0x804a064  note[1]
...
0x804a088  note[10]
```

## 利用路径

所有解法都利用 V1（负索引覆盖 GOT）。它们的不同之处在于覆盖哪个 GOT 条目、shellcode 的编码策略，以及是否需要泄露。

---

### 路径 A — 覆盖 `free@got` → 可打印 shellcode（最常见）

**使用者：** 解法 184、1236、1303、1351、1395、1715、1780、1803、1852、1922、2121、14032、21260、22696、exp.py

**步骤：**

1. **`add_note(-19, shellcode)`**：`strdup(shellcode)` 把可打印 shellcode 复制到堆 chunk `H`，并把 `H` 写入 `note[-19]` = `free@got`。

2. **`del_note(-19)`**：调用 `free(note[-19])` → `free@plt` → `jmp *free@got` = `jmp H`。传给 `free()` 的参数正是 `H` 本身，因此 **EAX = H**（shellcode 在堆上的自身地址），给了 shellcode 一个基址寄存器。

3. shellcode 使用自修改代码在运行时生成 `int 0x80`（`\xcd\x80`），因为这些字节不可打印。

**可打印 `execve("/bin//sh")` 的 Shellcode 策略：**

- **自修补 XOR：** 用 `push eax; pop esi` 获取 shellcode 基址，然后执行 `xor word [esi+offset], cx`，其中 `cx` 经过精心构造，使一个可打印占位符异或后得到 `\xcd\x80`。来自 exp.py 的示例：
  ```asm
  push eax ; pop esi          ; esi = shellcode base (H)
  ; ... build cx = 0xc18c via printable sub chain ...
  xor word [esi+0x4b], cx     ; patches placeholder 0x4141 → 0x80cd = int 0x80
  ```

- **自修补 SUB：** 使用 `sub byte [eax+offset], dl`，配合可打印的 `dl` 值，逐步减到 `\xcd` 和 `\x80`。

- **栈迁移 + push：** 把 `esp` 迁移到堆（因为 EAX = 堆地址），通过算术把 `int 0x80` 操作码字节压入堆，然后顺序执行它们。

- **`inc eax` × 11：** 构造 `eax = 0xb`（execve 系统调用号），使用 11 条 `inc eax` 指令（操作码 `\x40`，可打印）。

**`execve` 的寄存器设置：**
```asm
; eax = 0xb (via inc eax * 11, or push 0x3b; pop eax; xor al, 0x30)
; ebx → "/bin//sh" (push 0x68732f2f; push 0x6e69622f; push esp; pop ebx)
; ecx = 0 (push edx; pop ecx, or inherited from caller)
; edx = 0 (inherited or push ecx; pop edx)
; int 0x80 (self-patched at runtime)
```

**可靠性：** 100% —— 不涉及 ASLR/随机性。地址固定，确定性。

---

### 路径 B — 覆盖 `puts@got` → Shellcode

**使用者：** 解法 184（第一个脚本）、1251、15134

**步骤：**

1. **`add_note(-16, shellcode)`**：用堆上的 shellcode 指针覆盖 `puts@got`。

2. 之后任意一次对 `puts()` 的调用（例如菜单打印或 "Done!"）都会跳到 shellcode。

**变体 —— 两阶段 shellcode：** 有些解法把 shellcode 拆到两次堆分配中（受大小限制），第一阶段跳转到第二阶段。

**注意：** 初始寄存器状态与路径 A 不同 —— EAX 不含 shellcode 地址，因此有些解法采用不同做法（例如通过 `pop` gadget 从栈上读取 EAX）。

---

### 路径 C — 覆盖 `strlen@got` → ROP/Stage2

**使用者：** 解法 2239、1006

**步骤：**

1. **`add_note(-14, shellcode_stub)`**：覆盖 `strlen@got`。由于 `is_printable()` 会对用户输入调用 `strlen()`，下一次 `add_note` 调用就会触发被覆盖的 `strlen@got`，此时用户输入缓冲区位于栈上。

2. 该 stub 自我修补或迁移栈，执行第二阶段的 `read_input()` 调用，把不受限制的 shellcode（无 printable 过滤）读入一个已知的可写/可执行地址。

3. 跳到第二阶段 shellcode → `execve("/bin/sh")`。

**优势：** 真正的 shellcode 完全绕过了 printable 过滤 —— 只有 stub 需要可打印。

---

### 路径 D — 泄露 libc + 覆盖 GOT → `system`

**使用者：** 解法 1384、1715（变体）

**步骤：**

1. **泄露 libc：** `show_note(-21)` 读取 `note[-21]` = `read@got` → 打印已解析的 `read` 地址 → 计算 libc 基址。

2. **计算 `system` 地址：** `libc_base + system_offset`。

3. **检查 `system` 地址（中间字节）是否可打印**。若否，重试或改用其他方法。

4. **用可打印 shellcode 覆盖 `free@got`**，该 shellcode 把另一个函数的 GOT 条目改为 `system`，然后以 `"/bin/sh"` 为参数调用它。

**变体 —— `__malloc_hook`：** 有些解法通过负索引覆盖 `__malloc_hook`（需要从 BSS 计算出正确的索引）并触发 `malloc`（经由 `strdup`，位于 `add_note` 中）。

---

### 路径 E — 字母数字编码器 Stub

**使用者：** 解法 1395（msfvenom）、15134

**步骤：**

1. 使用 `msfvenom -e x86/alpha_mixed BufferRegister=EDX` 或手工编写的字母数字解码 stub。

2. 该 stub 在运行时解码内联编码的 payload，生成任意 shellcode 字节。

3. 跳到解码后的 shellcode → `execve("/bin/sh")`。

**示例（msfvenom）：**
```bash
echo '\x83\xC4\x30\xC3' | msfvenom -a x86 --platform linux -p - -e x86/alpha_mixed BufferRegister=EDX
```

## Shellcode 编码技术总结

| 技术 | 如何生成 `int 0x80` | 可打印？ | 大小 |
|-----------|---------------------------|------------|------|
| XOR 自修补 | `xor word [esi+off], cx`，占位符 ⊕ cx = `\xcd\x80` | 是 | ~60-77 字节 |
| SUB 自修补 | `sub byte [eax+off], dl` 逐步递减可打印字节 | 是 | ~50-70 字节 |
| 栈迁移 + push | 把 ESP 迁移到堆，以计算出的 dword 压入 `\xcd\x80` | 是 | ~60-80 字节 |
| `inc eax` × 11 | 与 int 0x80 无关；通过 XOR/SUB 修补 | 是 | ~40-60 字节 |
| msfvenom alpha_mixed | 完整解码 stub | 字母数字 | ~80+ 字节 |
| 两阶段（read + jmp） | 第二阶段不受限制 | 仅 stub | ~30 + 不限 |

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| GOT 覆盖（写） | V1：add_note 中的负索引 | 确定性 |
| GOT 读取（泄露） | V2：show_note 中的负索引 | 确定性 |
| 堆上代码执行 | 缺少 PT_GNU_STACK → READ_IMPLIES_EXEC | 远程确定性 |
| 可打印 shellcode | 自修改 / 编码 | 确定性 |
| Shell | 通过 int 0x80 的 `execve("/bin/sh")` | 确定性 |

## 偏移

```python
# Binary addresses (no PIE)
note_base   = 0x0804a060
free_got    = 0x0804a014   # index -19
puts_got    = 0x0804a020   # index -16
strlen_got  = 0x0804a028   # index -14
read_got    = 0x0804a00c   # index -21

# Useful gadgets
pop_edi_pop_ebp_ret = 0x08048a8a
read_input          = 0x0804862b
```

## 解法 write-up

| 文件 | 主路径 | GOT 目标 | Shellcode 技术 | 备注 |
|------|-------------|------------|---------------------|-------|
| `184.md` | A/B | puts@got (-16) | 字母数字，带 jno 跳转的两阶段 | 两个 chunk，sc1→sc2 |
| `196.md` | 自定义 | N/A | 堆喷射 + 可打印 stub | 222 次暴力分配 |
| `1006.md` | C | strlen@got (-14) | Stub + ROP 读取 read_input 进行 stage2 | 绕过 printable 过滤 |
| `1236.md` | A | free@got (-19) | XOR 自修补 + `inc eax`×11 | 紧凑、直接 |
| `1251.md` | A | puts@got (-16) | 字母数字（pwntools asm） | 自修改 xor+xor |
| `1303.md` | A | free@got (-19) | 栈迁移到堆，push int 0x80 | 巧妙的栈迁移 |
| `1351.md` | A | free@got (-19) | 栈迁移 + xor ax 序列 | 使用 `push edi; pop esp` |
| `1384.md` | D | __malloc_hook | 通过 show 泄露 libc + 堆 shellcode | 用负索引 show 泄露 |
| `1395.md` | E | free@got (-19) | msfvenom alpha_mixed 编码器 | 一行 shellcode |
| `1715.md` | A | free@got (-19) | XOR 自修补，sub 链使 eax=0xb | 干净的模块化做法 |
| `1780.md` | A | free@got (-19) | XOR + sub byte，`jno` 条件流 | 把 /bin/sh 存到 note[0] |
| `1803.md` | A | free@got (-19) | 用 AND+SUB 链生成 `int 0x80` 字节 | Ruby 解题脚本 |
| `1852.md` | A | free@got (-19) | 通过 `pop esp` 栈迁移 | 把 `int 0x80` 压入堆 |
| `1922.md` | A | free@got (-19) | XOR `[ebx+off]` 自修补 | 通过 `al=0x80` 修补 2 字节 |
| `1980.md` | A | puts@got (-16) | 为 cd/80 的 SUB byte 链 | 单独存放 /bin/sh |
| `2121.md` | A | free@got (-19) | XOR + dec ecx 链自修补 | 使用 `esi+ecx*2` 寻址 |
| `2239.md` | C | strlen@got (-14) | Stub → 泄露堆 → ROP → 读取 stage2 | 最复杂，两阶段 |
| `10128.md` | A | free@got (-19) | DEC+XOR 字节自修补 | 把 /bin/sh 存到 note[0] |
| `14032.md` | A | free@got (-19) | 用 `[eax+off]` 的 XOR 自修补 | 紧凑，`\x61\x61` = `int 0x80` 修补 |
| `15134.md` | E | puts@got (-16) | 字母数字解码器（`sub` + `xor`） | 编码每个被禁止的字节 |
| `21260.md` | A | free@got (-19) | SUB 链：`sub [esi+off], eax` | 对 `cd80` 字双 sub |
| `22696.md` | A | free@got (-19) | 栈迁移 + XOR ax 链 | 含 NASM 源码 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的利用脚本（可打印自修补 execve shellcode） |
| `desc.txt` | 题目描述 |
| `artifacts/death_note` | 原始题目二进制（i386，未 strip） |
| `solution/*.md` | 社区 write-up（141 篇） |
