---
tags:
  - logic-flaw
  - file-descriptor-leak
  - command-injection
platform: pwnable.tw
points: 500
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "利用泄露的文件描述符和 bash 内部内建命令，可以逃逸受限执行模式并执行特权二进制。"
proof-of-concept: no
---

# Bash Revenge — pwnable.tw (500 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> 有一个存在若干漏洞（例如 CVE-2016-9401）的旧版本 bash。
> 你能为这个挑战开发一个 1-day exploit 吗？:p
>
> `nc chall.pwnable.tw 10407`
>
> Flag: `FLAG{us3_4ft3r_fr33_1n_bash_1s_p0w3rful}`

## 挑战概述

你连接到一个 x86-64 上的 `chroot` 监禁 bash 4.3.0(2) shell。该 jail **只包含 bash 及其库** — 没有 `cat`、`ls`、`id` 或任何其他二进制。flag 位于 `/flag`，归 root 所有且位于 chroot 之外。`127.0.0.1:1337` 上一个独立的 root xinetd 服务通过 `/bin/cat /flag` 提供 flag。Bash 编译时**不支持 `/dev/tcp`**，因此获取 flag 的唯一方式是在 bash 内获得**任意代码执行**，并使用原始 `socket()`/`connect()` 系统调用访问本地回环的 flag 服务。

```text
bin/bash:
  Arch:     amd64-64-little
  RELRO:    Partial RELRO        # GOT writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      No PIE (0x400000)    # Fixed addresses in .text/.bss/.got
  NOT stripped
  Uses bash's OWN internal allocator (lib/malloc/malloc.c), NOT glibc malloc

libc: Ubuntu 16.04 glibc 2.23-0ubuntu10
```

## 关键数据结构

### Bash 内部 malloc 块头

Bash 使用自己的 `malloc` 实现，具有自定义的块格式：

```c
union mhead {
  bits64_t mh_align;              // 8 bytes total
  struct {
    char     mi_alloc;            // 0xf7 = ISALLOC, 0x54 = ISFREE
    char     mi_index;            // bucket index in nextf[]
    u_bits16_t mi_magic2;         // must be 0x5555
    u_bits32_t mi_nbytes;         // size of user data
  } minfo;
};
// Trailing guard: u_bits32_t == mi_nbytes (size footer)
```

一个 0x30 字节分配（位于 bucket 3）的有效已分配块头是单个 qword **`0x30555503f7`**。

### SHELL_VAR 结构

```c
typedef struct variable {
  char *name;                        // +0x00
  char *value;                       // +0x08  → arbitrary read target
  char *exportstr;                   // +0x10
  sh_var_value_func_t *dynamic_value;// +0x18  → called on $VAR expansion
  sh_var_assign_func_t *assign_func; // +0x20  → called on VAR=value
  int attributes;                    // +0x28
  int context;                       // +0x2c
} SHELL_VAR;                         // sizeof = 0x30
```

## 漏洞

### V1 — CVE-2016-9401：`popd` 越界 free（主要，可利用）

**根本原因：** 在 `builtins/pushd.def` 中，`popd_builtin` 接受 `popd +-N`，其中 N 由 `legal_number` 解析，而它允许**负值**。边界检查只拒绝 `which > offset`，因此负的 `which` 可以通过：

```c
// pushd.def:popd_builtin
i = (direction == '+') ? directory_list_offset - which : which;
free(pushd_directory_list[i]);   // line 384 — OOB index
```

如果从未调用过 `pushd`，则 `pushd_directory_list == NULL`，因此：

```text
popd +-N  →  free( *(void**)(8 * N) )
```

这是**对存储在任意、攻击者选择的固定地址处的指针执行 `free()`**。由于 bash 是非 PIE 的，目标可以是任意固定的 `.bss`/`.data` 地址。

**影响：** 对可通过固定地址访问的任意指针执行任意 free。这是整个利用的唯一入口 — 每个解法都建立在该原语之上。

### V2 — 通过 `localbuf` 的 NUL 字节注入（使能因素）

**根本原因：** Bash 将原始命令输入读入全局 `char localbuf[128]`，该缓冲区位于固定地址 `0x6b7c40`。该缓冲区存储来自 `read()` 的原始字节，**包括 NUL 字节**，这些字节随后会被命令解析器忽略。

**影响：** 攻击者可以构造一条命令，其原始字节在已知地址包含一个**伪造的 malloc 块**（带有 NUL 字节元数据）。这一点至关重要，因为 bash 的字符串操作通常无法产生 NUL 字节，而分配器要求块头中包含特定的 magic 字节。

### V3 — 通过 `printf`/`echo -ne` 的 NUL 字节注入（使能因素）

**根本原因：** `printf` 和 `echo -ne` 会解释 `\x00` 转义序列并将 NUL 字节写入 stdout。Stdout 是**带缓冲的**，因此输出会累积在堆缓冲区中，相对于堆基址处于可预测的偏移。

**影响：** 任意二进制数据（包括 NUL 字节）都可以被写入堆上的 stdout 缓冲区，从而无需 `localbuf` 即可构造伪造块。

### V4 — 通过被释放的 BSS 指针泄露堆（使能因素）

**根本原因：** 若干全局 BSS 指针（`ps1_prompt`、`ps2_prompt`、`the_current_wd`、`dollar_vars[1]` 等）指向堆分配的字符串。通过 V1 释放它们会把字符串数据替换为空闲链表的 `next` 指针。再读回该变量（例如 `echo $PS2`、`echo $1`、`pwd`）就会泄露堆地址。

### V5 — `/proc/self/maps` 泄露（备选，仅限 "Bash Revenge"）

**根本原因：** 在 "Bash Revenge" 变体（端口 10407）中，`/proc` 可访问。`cat /proc/$$/maps` 直接泄露堆基址和 libc 基址。

## 利用路径

所有解法共享相同的核心流程：**V1（任意 free）→ 伪造块 → 回收为受控结构 → 任意读 + RIP 劫持 → ROP → shellcode → 连接 flag 服务的 socket**。它们的区别在于如何植入伪造块、回收什么结构以及如何实现代码执行。

---

### 路径 A — `localbuf` 伪造块 → 回收 SHELL_VAR → `setcontext` ROP

**使用者：** 解法 370（exp.py）、1428、2311、2972、3498、7905、8153、15989、36714

**步骤：**

1. **在 `localbuf` 中植入伪造块：** 发送一条原始命令，其偏移 `+0x30` 或 `+0x40` 处的字节构成有效的 bash-malloc 块头（`0x30555503f7`）+ 块体 + 大小尾。该块位于一个已知的固定地址。

2. **通过 V1 释放伪造块：** `popd +-(localbuf_offset/8)` 解引用存储在 `localbuf` 中的指针（在第 1 步植入）并释放它，将伪造块插入 bash 的空闲链表。

3. **用 SHELL_VAR 回收：** 触发变量赋值（例如 `A=B C=D`），它会分配一个 `SHELL_VAR` 结构，具体由 `new_shell_variable()` 完成。该分配复用被释放的伪造块，把结构放入 `localbuf` 中。

4. **任意读（libc 泄露）：** 覆盖 SHELL_VAR 的 `value` 指针（位于 `+0x08`），将其设为某个 GOT 项（例如 `read@got = 0x6b2288`）。运行 `echo $C` 打印该 GOT 值 → libc 基址。

5. **通过 `dynamic_value` 劫持 RIP：** 将 SHELL_VAR 的 `dynamic_value` 指针（位于 `+0x18`）设为 `gets` 或 `setcontext+53`。展开 `$VAR` 会调用 `dynamic_value(var_ptr)`，从而在 `rdi` 指向该结构的情况下控制 RIP。
   - **`gets` 阶段：** `dynamic_value = gets` → 读取一个 `setcontext` ucontext 帧 + ROP 链到 `localbuf`。
   - **`setcontext+53` 阶段：** 通过 ucontext 帧进行栈迁移，进入 ROP 链。

6. **ROP → shellcode：** `read(0, bss, N)` 然后 `mprotect(bss, 0x1000, RWX)` 然后跳转到 shellcode。

7. **Shellcode：** 原始系统调用：`socket(AF_INET, SOCK_STREAM, 0)` → `connect(fd, {127.0.0.1:1337}, 16)` → `read(fd, buf, 0x100)` → `write(1, buf, 0x100)`。

---

### 路径 B — `printf` stdout 缓冲区伪造块 → SHELL_VAR

**使用者：** 解法 821、1351、2311（bash 变体）、9251、22319、26957、28605、28652、31599、33090

**步骤：**

1. **泄露堆：** 通过 V1 释放一个 BSS 指针（例如 `ps1_prompt`、`ps2_prompt`、`the_current_wd`、`$1`），然后读回被释放的值以获得堆指针。

2. **在堆上植入伪造块：** 使用 `printf "\x00...\xf7\x03\x55\x55..."` 或 `echo -ne` 将伪造块写入 stdout 缓冲区中 `heap_base + 0x2808` 处（可预测的偏移）。

3. **释放伪造块：** 计算伪造块在堆上的地址，在已知位置植入指向它的指针，并通过 V1 释放。

4. **回收并利用 SHELL_VAR：** 与路径 A 步骤 3-7 相同，但受控内存在堆上而非 `localbuf` 中。

某些解法在循环中使用基于 `printf` 的覆盖：回收后，由于结构位于 stdout 缓冲区内部，`printf` 会直接覆盖 SHELL_VAR 字段。

---

### 路径 C — 数组元素 / JOB 结构劫持

**使用者：** 解法 1351、22319、35463、36714

**变体方法：** 不用（或额外配合）SHELL_VAR，而是用以下对象回收伪造块：

- **数组元素：** Bash 数组存储 `{int64_t index; char *value; ...}`。将数组元素与偏移 0 处为 `char *name` 的结构混淆，可以通过数组索引实现任意读。解法 1351 和 22319 使用 `arr[N]=value` 加精心构造的索引来触发 `assign_func` 或 `bind_array_var_internal`。

- **JOB 结构：** 后台作业（`cmd &`）分配带有函数指针（`j_cleanup`）的 JOB 结构。释放一个伪造块并让 JOB 结构回收它，可以在作业清理时获得 RIP 控制。解法 22319 和 35463 使用 `jobs` 内建命令通过命令字符串指针泄露，然后触发清理。

---

### 路径 D — `tilde_expansion_preexpansion_hook` / `longjmp` 劫持

**使用者：** 解法 2972、36714

**备选的 RIP 劫持方法：**

- **`tilde_expansion_preexpansion_hook`：** BSS 中的一个函数指针，在展开 `~` 时被调用。通过 printf 缓冲区中的伪造块技术覆盖它，然后用 `~AAAA...`（长波浪号展开）触发。RDI/RSI/RDX 部分受输入长度控制。

- **`top_level` longjmp 缓冲区：** 读取 `top_level` jmp_buf（位于 `0x6B90E0`），提取 glibc 指针保护（`PTR_MANGLE`）使用的 XOR 密钥，加密新的 RBP/RSP/RIP，覆盖缓冲区，并触发 `exit 0` → `longjmp(top_level)` → 栈迁移进入 ROP。

---

### 路径 E — 通过 `printf -v` / 空闲链表操控覆盖 GOT

**使用者：** 解法 1428

**步骤：**

1. 释放块以将它们加入空闲链表。
2. 使用 `printf -v varname` 分配并将受控数据写入空闲链表的 next 指针。
3. 链式分配，最终将受控值放入 GOT 项（例如 `dcgettext@got → add_ret_gadget`）。
4. 当 bash 调用该 GOT 函数时，会命中 gadget，它调用 `gets` 读取完整的 ROP 链。

---

### 路径 F — `/proc/self/maps` 直接泄露（仅 Bash Revenge）

**使用者：** 解法 1351（bash revenge 变体）

在端口 10407 上，`/proc` 已挂载：

```bash
cat /proc/$$/maps
```

这直接泄露堆基址和 libc 基址，完全跳过堆泄露步骤。其余利用遵循路径 B。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 固定地址处的任意 free | V1：CVE-2016-9401 `popd +-N` | 确定性 |
| 已知地址处的伪造块 | V2：`localbuf` 或 V3：`printf` stdout 缓冲区 | 确定性 |
| 堆地址泄露 | V4：释放 BSS 指针后读回 | 确定性 |
| libc 泄露 | 通过 SHELL_VAR `value` 指针读取 GOT | 确定性 |
| 栈泄露（可选） | 读取 `shell_environment` 或 `__environ` | 确定性 |
| RIP 控制 | SHELL_VAR `dynamic_value`/`assign_func` | 确定性 |
| 代码执行 | `setcontext+53` → ROP → `mprotect` → shellcode | 确定性 |
| Flag 渗出 | Shellcode：`socket`→`connect`→`read`→`write` | 确定性 |

## 偏移（libc 2.23-0ubuntu10，amd64）

```python
# bash binary (non-PIE)
localbuf       = 0x6b7c40
read_got       = 0x6b2288
snprintf_got   = 0x6b2030
stdin_bss      = 0x6b5110
ps1_prompt     = 0x6b86d8   # (varies by solution)
the_current_wd = 0x6b7ec0
dollar_vars    = 0x6b8920

# libc offsets
read           = 0xf7250
gets           = 0x6ed80
setcontext     = 0x47b75    # +53 for the register-loading gadget
mprotect       = 0x101770
pop_rdi        = 0x21102
pop_rsi        = 0x202e8
pop_rdx        = 0x1b92
pop_rax        = 0x33544
syscall_ret    = 0xbc375
```

## 解法 Write-up

| 文件 | 主要路径 | 堆泄露方法 | RIP 劫持 | 备注 |
|------|-------------|------------------|------------|-------|
| `370.md` | A | 释放 `the_current_wd` | `setcontext` + ROP | 两个脚本；回连 shellcode |
| `821.md` | B | 释放 `$1` + `printf` | `setcontext` + ROP | 禁用 history 以保持堆稳定 |
| `1351.md` | B + F | `/proc/self/maps`（revenge）/ 暴力堆（bash） | 通过数组赋值调用 `setcontext` | 两个端口各有一个变体 |
| `1428.md` | A | `localbuf` | `setcontext`（经由 `dynamic_value`） | 干净的 write-up；解释 NUL 字节技巧 |
| `2311.md` | A + E | `localbuf` | `gets` → `setcontext` | 格式详尽；也描述了 Bash (200pt) |
| `2972.md` | D | 通过 `printf -v` 泄露栈/堆 | `tilde_expansion_hook` | 使用嵌套函数控制栈深度 |
| `3148.md` | B | 释放 `ps1_prompt` | `setcontext` + ROP | 简洁；用 `echo -ne` 处理 NUL 字节 |
| `3498.md` | A | 释放 `the_current_wd` | 通过 `xchg edi,esp` 进行栈迁移 | 详尽的块元数据文档 |
| `6748.md` | B | 数组元素喷射 | `setcontext` + ROP | 使用 `printf` 缓冲区喷射 + 数组 free |
| `7905.md` | A | 释放 `dollar_vars` | `setcontext` + mmap + shellcode | 庞大的 BashInterface 类 |
| `8153.md` | A | `localbuf` + GOT 泄露 | `gets` → `setcontext` | 详尽的 writeup，附 Docker 复现 |
| `9251.md` | B | 释放 `$0` + `echo -ne` | 通过 JOB 清理调用 `setcontext` | 也尝试了数组类型混淆 |
| `15989.md` | B | 释放 `current_host_name` | 通过 JOB 结构调用 `setcontext` | 使用 `echo -ne` 写入堆 |
| `22319.md` | C | `export` 喷射 + free | `gets`（经由 JOB `j_cleanup`） | 通过 coproc + `jobs` 泄露 |
| `26957.md` | B | `popd` 堆泄露 | 通过 HIST 结构调用 `setcontext` | 使用 history 对象回收 |
| `28605.md` | B | 释放 `PS2` | `xchg edi,esp` 栈迁移 | 14 块堆喷射 |
| `28652.md` | B | `the_current_wd` | 通过 SHELL_VAR 调用 `setcontext` | 使用 `read -e -N 128` 为 `lbuf` 写入 NUL |
| `31599.md` | B | `export` 泄露 | 通过 SHELL_VAR 调用 `setcontext` | 基于数组的 free 获取堆块 |
| `33090.md` | B | `printf` 堆写入 | `setcontext` + `$leak1` | 使用 `printf -v` 技巧写入 NUL 数据 |
| `35463.md` | C | `C_ENV` 喷射 + free | 通过 JOB 调用 `gets` | 使用 coproc 的大量自动化 |
| `36714.md` | D | `pushd` + 变量分配 | 覆盖 `longjmp` 缓冲区 | 独特方法：加密新的 jmp_buf |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用利用脚本（localbuf 伪造块方法） |
| `desc.txt` | 挑战描述 |
| `artifacts/` | 原始挑战压缩包（`bash_revenge.tgz`） |
| `solution/*.md` | 社区 write-up（21 个解法） |
