---
tags:
  - heap-buffer-overflow
  - seccomp-bypass
  - rop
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
description: "msgpack 数据包反序列化中的堆破坏允许在 seccomp 限制下劫持执行流，构造 open-read-write 的 ROP 链。"
proof-of-concept: no
---

# HITCON FTP — pwnable.tw (500 分)

[← 返回 pwnable.tw 题目索引](README.md)

> 2019 年 HITCON CTF 决赛中无人找全所有漏洞。:'(
>
> `nc chall.pwnable.tw 10309`
>
> Flag: `FLAG{c4ptur3_th3_f0rtun3_by_h1tc0n_ftp}`

## 题目概览

一个自定义的类 TFTP 服务器（x86-64、Full RELRO、Canary、NX、PIE），运行在 UDP 之上，使用 msgpack 进行数据包序列化。服务器为每个连接分配一个 UDP 端口，把 msgpack 数组解析为命令（RRQ=1、WRQ=2、DATA=3、ACK=4、ERR=5、OACK=6），并支持带 CRC32 校验和块大小协商的文件读写。seccomp 沙箱把系统调用限制为文件 I/O、网络（socket/sendto/recvfrom/bind）、内存管理（mmap/mprotect/brk）以及 select。主循环运行在 `SIGALRM` 定时器（约 60 秒）之下；定时器触发时 `select()` 失败，`main()` 返回。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
  Seccomp:  Allowlist (open, read, write, close, stat, fstat, lseek,
            ioctl, openat, brk, mmap, mprotect, select, socket,
            sendto, recvfrom, bind, rt_sigreturn, exit, exit_group)
```

## 漏洞

### V1 — 通过未终止的文件名泄漏堆地址（信息泄漏）

**根因：** 请求结构体把 `filename` 存放在 0x100 字节的缓冲区中。当服务器收到包含 `"../"` 的文件名时，会拒绝该访问，并使用 `snprintf` 以完整文件名格式化错误消息。如果文件名恰好为 0x100 字节，`strncpy` 不会在末尾写入 NUL，于是结构体中相邻的 `FILE *fp` 指针会被拼接到错误响应中。

```c
// Simplified: filename is 0x100 bytes, FILE* follows immediately
struct Request {
    // ...
    char filename[0x100];   // +0x010
    FILE *fp;               // +0x110
    // ...
};
strncpy(req->filename, via.str.ptr, via.str.size);  // no NUL if size == 0x100
// error path:
snprintf(buf, ..., "file (%s) access violation", req->filename);
// leaks fp pointer bytes after the filename
```

**触发方式：** 先发送一个 WRQ 来初始化 `fp`，再发送一个以 `"../".ljust(0x100, "A")` 作为文件名的 RRQ。错误响应会在 'A' padding 之后附加 `FILE*` 堆指针。

**影响：** 泄漏一个堆地址。堆基址 = `leaked_ptr - 0x22ad0`。

### V2 — OACK 选项处理中的类型混淆（任意读）

**根因：** 处理 RRQ/WRQ 数据包时，服务器会检查 `array[3]` 是否为 `MSGPACK_OBJECT_MAP` —— 但**仅当 `array.size == 4` 时**。如果数组有 5 个或更多元素，该检查会被完全跳过，`array[3]` 无论是什么类型都会被解释为 `msgpack_object_kv` 表项组成的 map。

```c
// Simplified condition — note the short-circuit with ==4
if (via.array.size == 4 && via.array.ptr[3].type != MSGPACK_OBJECT_MAP)
    return error;
// When array.size >= 5, array[3] passes unchecked
```

通过把字符串或原始字节作为 `array[3]` 发送，攻击者可以控制被解释为 `msgpack_object_kv` 结构体的内存布局。构造一个 `key.type = MSGPACK_OBJECT_STR`、`key.ptr = target_address`、`val.type = MSGPACK_OBJECT_POSITIVE_INTEGER` 的伪造表项，即可让服务器读取 `target_address` 处的内存，并将其作为 OACK 选项 key 包含在响应中。

**触发方式：**
```python
fake_kv = p64(5) + p64(0x3f) + p64(target_addr) + p64(2) + p64(0x1337)
send([1, "flag", "octet", fake_kv, "pad"])  # array size=5, bypasses check
# Response: OACK with key = memory_at_target_addr (up to 63 bytes)
```

**影响：** 可在任意地址任意读取最多 63 字节。用于泄漏 libc（通过 `_IO_file_jumps` 或 GOT）、栈（通过 `environ`）、PIE 基址以及 canary。

### V3 — `check_crc32` / `msgpack_object_print_buffer` 中的栈缓冲区溢出（代码执行）

**根因：** CRC32 校验函数会调用 `msgpack_object_print_buffer(error_buf, payload_len, obj)`，其中 `error_buf` 是 0x204 字节的栈缓冲区，但 `payload_len` 由协商的 `blksize` 选项控制（最大 0xFFFF）。当 `blksize` 设得很大时，`snprintf` 会把 msgpack 数据对象的字符串表示写到远超缓冲区边界的位置，覆盖 canary、保存的 RBP 以及 `main()` 的返回地址。

```c
// check_crc32 — simplified
char error_buf[0x204];  // stack buffer
// obj_len comes from the DATA packet's payload length (controlled via blksize)
msgpack_object_print_buffer(error_buf, obj_len, data_obj);
// snprintf inside print_buffer writes string repr of data_obj to error_buf
// If obj_len > 0x204, this overflows the stack
```

**难点：** 由于内部使用 `snprintf`，无法直接写入 NUL 字节。解题者通过反向写入 payload 来绕过 —— 每次写入都利用 `snprintf` 自动添加的 NUL 终止符，在递减的偏移处放置零字节。

**影响：** 完整的栈缓冲区溢出。结合泄漏的 canary，可实现 ROP 链或栈迁移。

## 利用路径

全部 20 个解法都使用同一套三漏洞链（V1 → V2 → V3）。它们的区别在于泄漏链的具体细节以及最终的 payload 策略。

---

### 路径 A — 栈迁移到堆 → mprotect + Shellcode（最常见）

**使用者：** 解法 370、821、2972、5586、8153、31599、34306、35463、36997

1. **V1：** 通过超长的 `"../"` 文件名泄漏堆。
2. **V2：** 泄漏 libc（`_IO_file_jumps` 或堆上 FILE 结构体中的 `_IO_2_1_stderr_`）、栈（`environ`）、canary（stack+offset+1，跳过开头的 NUL），以及可选的 PIE 基址。
3. **V3：** 将 `blksize` 设为 0xFFFF。反复溢出 `check_crc32` 的栈缓冲区以反向写入：
   - 恢复 canary（写入字节 1-7，然后以 NUL 终止字节 0）
   - 用指向 `datain` 缓冲区（堆）或受控区域的指针覆盖保存的 RBP
   - 用 `leave; ret` gadget（栈迁移）覆盖返回地址
4. **把 ROP 链发送到 `datain` 缓冲区：** `pop rdi; heap_page; pop rsi; 0x1000; pop rdx; 7; mprotect; shellcode_addr`
5. **Shellcode：** `open("/home/hitcon_ftp/flag") → read(fd, buf, 0x100) → sendto(0, buf, len, 0, saved_sockaddr, 16)` —— 通过 UDP 把 flag 发回攻击者的地址（从堆上的请求结构体中提取）。
6. **等待约 60 秒** 让 SIGALRM 触发 → `select()` 失败 → `main()` 返回到 ROP 链中。

### 路径 B — 直接在栈上构造 ROP 链（无 Shellcode）

**使用者：** 解法 3578、6748、28605、28652、34817、36134

相同的泄漏链，但不做栈迁移：
1. 把完整 ROP 链直接写到 `main()` 的栈帧上，通过反复的 `check_crc32` 溢出。
2. ROP：`open(flag_path) → read(fd, buffer, N) → sendto(0, buffer, N, 0, sockaddr, 16)`，使用 libc gadget 和 syscall。
3. 某些变体调用二进制自身的 `send_err()` / `process_send()` 函数（位于 PIE+0x2855 或类似位置），通过已有的 TFTP 协议把 flag 发出去。

### 路径 C — `close(3) + open(flag)` → 复用现有 FILE（巧妙变体）

**使用者：** 解法 6748

1. ROP 链执行：`close(3)`（服务器当前打开的文件描述符），然后 `open("/home/hitcon_ftp/flag")`，这会复用 fd 3。
2. 接着调用二进制自身的 `process_send(request)` 函数，它从与 fd 3 关联的 FILE 读取 —— 此时已指向 flag 文件 —— 并通过正常的 TFTP 协议把数据发回去。

### 路径 D — 用 CRC32 爆破实现初始泄漏（不需要 V1）

**使用者：** 解法 9251、11177、33090、34817

不使用 V1 来泄漏堆：
1. 利用 `strlen()`（位于 `check_crc32` 中）—— CRC 是在缓冲区直到第一个 NUL 字节之前计算的。通过填充到已知的栈偏移并逐字节爆破（每字节 256 次尝试），攻击者可以检查 `CRC32(padding + guess_byte) == expected` 来推断栈上的值。
2. 爆破栈指针的 4-5 个字节（仅约 5×256 = 1280 个数据包）。这样就得到代码/PIE 基址。
3. 然后用 V2 完成剩余泄漏（libc、canary、堆），用 V3 完成溢出。

**缺点：** 较慢（约 1280 个往返 vs. V1 的 1 个），需要低延迟连接。一些解题者从日本 VPS 运行以避免超时。

### 路径 E — 通过 TLS/ld.so 泄漏 Canary（栈 Canary 泄漏的替代方案）

**使用者：** 解法 3498

不从栈上泄漏 canary：
1. 用 V2 读取 libc 中的 `_rtld_global` → 得到 `ld.so` 基址 → 读取 TLS 块 → 从 `tcbhead_t.stack_guard` 提取 canary（位于 TLS+0xba8 或类似偏移）。
2. 这样无需知道 canary 位置的精确栈布局。

### 路径 F — Auxv 遍历获取 PIE + Canary（exp.py 方案）

**使用者：** exp.py（本目录中的参考 exploit）

1. **V1：** 通过 msgpack ExtType 技巧泄漏堆（发送大量 map key 引发 realloc，然后从复用的内存中解析泄漏的 key）。
2. **V2：** 从请求结构体读取 `FILE*` → `_IO_file_jumps` → libc 基址。读取 `environ` → 栈。遍历 `envp[]` 直到 NUL → 找到 `auxv[]`。解析 `AT_PHDR` → PIE 基址。解析 `AT_RANDOM` → 读取 16 字节随机数据 → 提取 canary（前 8 字节，把最低字节掩为 0）。
3. **V3：** 构造 ROP 链镜像，在 NUL 字节处拆分成多个阶段。每个阶段作为一个 WRQ+DATA 对发送；`snprintf` 的 NUL 终止符负责处理零字节。ROP：`open(flag) → read(3, buf, 0x80) → send_data(request, buf, 0x80) → exit(0)`。

## 泄漏原语汇总

| 内容 | 方法 | 来源 |
|------|-----|--------|
| 堆基址 | V1：`"../"` 文件名溢出泄漏 `FILE*` | 除路径 D 外的所有解法 |
| 堆基址（备选） | V3：对栈指针做 CRC32 爆破 → V2 读取 | 路径 D 解法 |
| libc 基址 | V2：从堆或二进制读取 `_IO_file_jumps` / `_IO_2_1_stderr_` / GOT 表项 | 通用 |
| 栈地址 | V2：读取 `libc.environ` | 通用 |
| PIE 基址 | V2：从栈读取返回地址，或 V3：CRC32 爆破 | 多数解法 |
| 栈 canary | V2：读取 `stack_addr - offset + 1`（跳过 NUL 字节 0） | 多数解法 |
| Canary（备选） | V2：读取 TLS 的 `stack_guard`（经由 `_rtld_global` 链） | 解法 3498 |
| Canary（备选） | V2：读取 auxv 中的 `AT_RANDOM`，取前 8 字节 | exp.py |

## 执行触发方式

SIGALRM 处理程序**不会**调用 `exit()`。它会中断 `select()`，使其返回 `-1`（EINTR），主循环因此跳出，`main()` 返回 —— 返回到攻击者的 ROP 链中。所有解法都必须等待约 60 秒才会发生。

## 关键偏移（远程 libc，glibc 2.27）

```python
# libc gadgets
pop_rdi     = 0x2155f
pop_rsi     = 0x23e6a
pop_rdx     = 0x1b96
pop_rax     = 0x439c8
pop_rsp     = 0x3960
pop_rdx_r10 = 0x1306b4
syscall_ret = 0xd2975
leave_ret   = 0x54803

# libc symbols / offsets
_IO_file_jumps = 0x3e82a0
_IO_2_1_stderr = 0x3ec680
environ        = 0x3ee098
mprotect       = 0x11bae0

# Binary internals
request_delta  = 0x13b10   # from heap base to first request struct
send_data      = 0x257e    # PIE offset: function to send data via TFTP
send_err       = 0x2855    # PIE offset: function to send error via TFTP
flag_path_bss  = 0x20d160  # PIE offset: "/home/hitcon_ftp/flag" if stored via OACK
```

## Seccomp 策略

允许列表：`rt_sigreturn`、`exit_group`、`exit`、`open`、`read`、`write`、`close`、`stat`、`fstat`、`lseek`、`ioctl`、`openat`、`brk`、`mmap`、`mprotect`、`select`、`socket`、`sendto`、`recvfrom`、`bind`。其他全部 → KILL。

这会阻止 `execve`，因此所有 exploit 都必须使用 open/read + sendto 来外带 flag。

## 解法 write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `370.md` | A | 堆泄漏 → mprotect + shellcode（通过保存的 sockaddr sendto） | 干净，使用 pwntools 的 shellcraft |
| `821.md` | A | mprotect + 手写 shellcode | 详细的 DATA_HDR 常量，找到 datain 缓冲区 |
| `2972.md` | A | mprotect + jmp rsp shellcode | 在 mprotect 之后使用 `jmp rsp` gadget |
| `3498.md` | A + E | 通过 TLS 泄漏 canary（_rtld_global 链） | 替代的 canary 泄漏路径 |
| `3578.md` | B | 直接 ROP：open/read/sendto | 用二进制的 `send_err` 返回 flag |
| `5586.md` | A | mprotect + shellcode | 从堆上的请求结构体找到 sockaddr |
| `6748.md` | B + C | `close(3) + open(flag)` → 通过 `process_send` 复用 fd 3 | 优雅的 fd 劫持变体 |
| `8153.md` | A | leave;ret 迁移 → mprotect + sendto shellcode | 清晰的零字节处理 |
| `9251.md` | D | 对 libc_pthread 做 CRC32 爆破 → 堆扫描 | 爆破 libpthread 地址的 4 个字节 |
| `11177.md` | D | 对栈指针做 CRC32 爆破 | 爆破栈的 5 个字节，其余靠任意读 |
| `25916.md` | B | 直接 ROP：通过 syscall 执行 open/read/sendto | 使用原始 syscall gadget |
| `28605.md` | A | 堆泄漏 → mprotect + 汇编 sendto | 详细的漏洞解释 |
| `28652.md` | B | ROP：open → xchg_eax_edi → read → `send_err` | 调用二进制自身的发送函数 |
| `31599.md` | A | leave;ret 迁移 → open/read → `send_data` | 用 PIE 的 `send_data` 返回 flag |
| `33090.md` | D | 对 PIE 基址做 CRC32 爆破 | 跨多个栈偏移爆破 5 个字节 |
| `34306.md` | A | mprotect + 带类型的 shellcode | 在内存中修补 `process_new` 比较逻辑 |
| `34817.md` | D + B | CRC32 爆破 PIE → 任意读 → 直接 ROP | 最后调用 `send_err` |
| `35463.md` | A | mprotect + 带 sendto 的带类型 shellcode | 3 个 bug：bof、类型混淆、参数不匹配 |
| `36134.md` | B | 直接 ROP：open/read → `send_err` | 最干净的 ROP，复用二进制的错误发送路径 |
| `36997.md` | A | mprotect + shellcode，在 SC 中创建 UDP socket | shellcode 创建新 socket 来发送 flag |

## 文件

| 文件 | 说明 |
|------|-------------|
| `exp.py` | 参考 exploit（auxv 遍历 + 多阶段零字节安全的溢出） |
| `desc.txt` | 题目描述 |
| `artifacts/hitcon_ftp` | 题目二进制 |
| `solution/*.md` | 社区 write-up（20 篇解法） |
