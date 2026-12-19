---
name: binary-protection-bypass
description: >-
  二进制保护绕过手册。适用于识别并绕过 ELF 二进制中的 ASLR、PIE、NX/DEP、stack canary、RELRO、FORTIFY_SOURCE、CET 和 MTE 保护，以便实施利用。
---

# SKILL: 二进制保护绕过 — 专家攻击手册

> **AI 加载指令**：专家级二进制保护识别与绕过技术。涵盖 ASLR、PIE、NX、RELRO、canary、FORTIFY_SOURCE、stack clash、CET 影子栈以及 ARM MTE。每种保护均配套对应的绕过方法与所需原语。内容提炼自 ctf-wiki 缓解措施章节及真实世界利用案例。基础模型常混淆哪些保护阻止哪些攻击，并忽略多种保护叠加的组合效应。

## 0. 相关路由

- [stack-overflow-and-rop](../stack-overflow-and-rop/SKILL.md) — 使用 ROP 链绕过 NX，使用 ret2libc 绕过 ASLR
- [format-string-exploitation](../format-string-exploitation/SKILL.md) — 泄露 canary、PIE、libc 地址的主要方法
- [heap-exploitation](../heap-exploitation/SKILL.md) — 用于绕过 RELRO 的堆攻击（当 GOT 只读时）
- [arbitrary-write-to-rce](../arbitrary-write-to-rce/SKILL.md) — 当 GOT 受 RELRO 保护时应覆盖什么

### 进阶参考

加载 [PROTECTION_BYPASS_MATRIX.md](./PROTECTION_BYPASS_MATRIX.md) 获取完整的保护 × 绕过 × 原语矩阵。

---

## 1. 保护识别

```bash
$ checksec ./binary
[*] '/path/to/binary'
    Arch:     amd64-64-little
    RELRO:    Full RELRO          ← GOT read-only
    Stack:    Canary found        ← stack canary enabled
    NX:       NX enabled          ← stack not executable
    PIE:      PIE enabled         ← position-independent code
    FORTIFY:  Enabled             ← fortified libc functions
```

### 快速识别表

| 保护 | 检查命令 | 二进制指示 |
|---|---|---|
| ASLR | `cat /proc/sys/kernel/randomize_va_space` | OS 级（0=关闭, 1=部分, 2=完全） |
| PIE | `checksec` 或 `readelf -h` (Type: DYN) | 使用 `-pie` 编译的二进制 |
| NX | `checksec` 或 `readelf -l` (无 RWE 段) | `gcc -z noexecstack`（默认开启） |
| Canary | `checksec` 或查找 `__stack_chk_fail@plt` | `gcc -fstack-protector-all` |
| Partial RELRO | `readelf -l` (GNU_RELRO 段, `.got.plt` 可写) | `gcc -Wl,-z,relro` |
| Full RELRO | `readelf -l` + `.got` 段只读 | `gcc -Wl,-z,relro,-z,now` |
| FORTIFY | 存在 `__printf_chk`, `__memcpy_chk` 等 | `gcc -D_FORTIFY_SOURCE=2` |

---

## 2. ASLR 绕过

ASLR 在每次执行时随机化栈、堆、libc 和 mmap 区域的基址。

| 绕过方法 | 所需原语 | 备注 |
|---|---|---|
| 信息泄露 | 任意读原语（格式化字符串、OOB 读、UAF） | 泄露 libc/栈/堆地址 → 计算基址 |
| 部分覆盖 | 写原语（长度受限） | 覆盖最后 1-2 字节（页偏移固定） |
| 暴力破解（32 位） | 能够重连/重试 | 约 256–4096 次尝试（8-12 位熵） |
| Return-to-PLT | 栈溢出 | PLT 地址距二进制基址偏移固定（无 PIE 时） |
| ret2dlresolve | 栈溢出 + 写原语 | 无需知晓 libc 基址即可解析任意函数 |
| 格式化字符串泄露 | 格式化字符串漏洞 | 用 `%N$p` 读取栈/libc/堆地址 |
| 栈读取 | 逐字节（fork server） | 通过崩溃 oracle 逐字节读取栈 |

### ASLR 熵（x86-64 Linux）

| 区域 | 熵（位） | 位置数量 |
|---|---|---|
| 栈 | 22 | 约 4M |
| mmap / libc | 28 | 约 256M |
| 堆（brk） | 13 | 约 8K |
| PIE 二进制 | 28 | 约 256M |

---

## 3. PIE 绕过

PIE（Position Independent Executable）随机化二进制自身代码/数据的基址。

| 绕过方法 | 所需原语 | 备注 |
|---|---|---|
| 信息泄露 | 从栈读取返回地址 | PIE 基址 = leaked_addr - known_offset |
| 部分覆盖 | 一字节或两字节写入 | 页偏移最后 12 位固定 |
| 格式化字符串泄露 | 格式化字符串漏洞 | `%N$p`，其中 N 指向 .text 返回地址 |
| 相对寻址 | 了解二进制布局 | 若知晓相对偏移，只需一次泄露 |

### 部分覆盖细节

```
PIE binary loaded at: 0x555555554000 (example)
Function at offset 0x1234: 0x555555555234

Overwrite return address last 2 bytes: 0x?234 → 0x?XXX
Unknown: bits 12-15 (one nibble = 4 bits = 16 possibilities)
Success rate: 1/16 per attempt
```

---

## 4. NX / DEP 绕过

NX（No-eXecute）/ DEP（Data Execution Prevention）阻止在栈/堆上执行代码。

| 绕过方法 | 细节 |
|---|---|
| ROP（Return-Oriented Programming） | 串联以 `ret` 结尾的现有代码 gadget |
| ret2libc | 直接调用 libc 函数（system, execve） |
| ret2csu | 使用 `__libc_csu_init` gadget 进行受控函数调用 |
| ret2dlresolve | 伪造动态链接器结构以解析任意函数 |
| SROP | 使用 sigreturn 从伪造信号帧设置所有寄存器 |
| mprotect ROP | 串联 mprotect(addr, size, PROT_RWX) → 使页面可执行 → 跳转到 shellcode |
| JIT spray | 在 JIT 环境（V8 等）中通过 JIT 编译器生成可执行代码 |

### mprotect 链

```python
# Make stack executable, then jump to shellcode
rop = b'A' * offset
rop += p64(pop_rdi) + p64(stack_page)     # page-aligned address
rop += p64(pop_rsi) + p64(0x1000)         # size
rop += p64(pop_rdx) + p64(7)              # PROT_READ|PROT_WRITE|PROT_EXEC
rop += p64(mprotect_addr)
rop += p64(shellcode_addr)                 # jump to shellcode on now-executable stack
```

---

## 5. RELRO 绕过

| RELRO 级别 | GOT 状态 | 绕过 |
|---|---|---|
| 无 RELRO | GOT 完全可写 | 直接覆盖 GOT |
| Partial RELRO | `.got.plt` 可写（延迟绑定） | GOT 覆盖仍然有效 |
| Full RELRO | 所有 GOT 条目在加载时解析，GOT 只读 | 无法写 GOT → 转向其他结构 |

### Full RELRO 替代目标

| 目标 | 适用条件 | 方法 |
|---|---|---|
| `__malloc_hook` | glibc < 2.34 | 用 one_gadget 覆盖 |
| `__free_hook` | glibc < 2.34 | 用 `system` 覆盖，触发 `free("/bin/sh")` |
| `_IO_FILE vtable` | 任意 glibc | FSOP / vtable 劫持 |
| `__exit_funcs` | 任意 glibc | 覆盖退出处理器链表 |
| `TLS_dtor_list` | glibc ≥ 2.34 | 线程局部析构函数链表（需要 pointer guard） |
| `.fini_array` | 若可写 | 覆盖析构函数指针 |
| 栈返回地址 | 直接写栈 | 覆盖返回地址用于 ROP |

完整目标列表见 [arbitrary-write-to-rce](../arbitrary-write-to-rce/SKILL.md)。

---

## 6. CANARY 绕过

| 方法 | 条件 | 细节 |
|---|---|---|
| 格式化字符串泄露 | printf(user_input) | `%N$p` 从栈读取 canary |
| 暴力破解 | fork() 服务器（子进程 canary 不变） | 逐字节：256 × (canary_size-1) 次尝试 |
| 栈读取 | 部分覆盖 / 信息泄露 | 覆盖 canary 空字节，通过输出泄露 |
| 线程 canary 覆盖 | 溢出到达 TLS | Canary 位于 `fs:[0x28]`；溢出越过缓冲区到达 TLS → 用已知值覆盖 canary |
| canary 相对覆盖 | 溢出位于 canary 之后、返回地址之前 | 跳过 canary，仅覆盖返回地址（罕见布局） |
| 基于堆 | 漏洞在堆上而非栈上 | Canary 仅保护栈 |
| __stack_chk_fail GOT 覆盖 | Partial RELRO | 覆盖 `__stack_chk_fail@GOT` 指向无害函数 → canary 检查通过 |

### Canary 格式

```
x86:    0x00XXXXXX (4 bytes, leading null byte)
x86-64: 0x00XXXXXXXXXXXXXX (8 bytes, leading null byte)
```

前导的 `\x00` 可防止字符串操作意外读取 canary。

---

## 7. FORTIFY_SOURCE 绕过

`_FORTIFY_SOURCE=2` 增加缓冲区大小检查并限制格式化字符串操作。

| 加固函数 | 限制 | 绕过 |
|---|---|---|
| `__printf_chk` | 禁止带位置参数的 `%n`（`%N$n`） | 使用非位置 `%n` 或 `%hn` 链 |
| `__memcpy_chk` | 检查目标缓冲区大小 | 改用堆溢出而非栈溢出 |
| `__strcpy_chk` | 同上 | |
| `__read_chk` | 检查读取大小是否超过缓冲区 | |

### 启用 FORTIFY_SOURCE 时的格式化字符串

```python
# %1$n is blocked by __printf_chk
# But sequential (non-positional) %n may still work:
# Print exact byte count, then %hn — must be very precise
# Or: find unfortified printf in binary/libc via ROP
```

---

## 8. CET（控制流强制技术）

Intel CET 增加两种机制：

### 影子栈（Shadow Stack）

- 由硬件维护的返回地址副本
- 执行 `ret` 时，CPU 检查影子栈与实际栈是否匹配
- 不匹配 → `#CP` 故障（控制保护异常）

| 影响 | 细节 |
|---|---|
| ROP 被阻止 | `ret` 时检测到返回地址被覆盖 |
| JOP 可能可行 | `jmp [reg]` 不受影子栈检查 |
| COP 可能可行 | `call [reg]` 会压入影子栈，但目标由 IBT 校验 |

### 间接分支跟踪（IBT）

- 间接 `jmp`/`call` 必须落在 `ENDBR64` 指令上
- 落在非 ENDBR 位置 → `#CP` 故障

**绕过**： 
- 数据导向攻击（不改变控制流）
- 寻找可串联成有用操作的合法 ENDBR gadget
- 使用以 ENDBR 开头的 gadget 进行 JOP
- 针对 CFI 范围之外的结构（modprobe_path、函数指针数组）

---

## 9. MTE（Memory Tagging Extension, ARM）

ARM MTE 为内存指针和分配赋予 4 位 tag。Tag 不匹配 = 故障。

| 方面 | 细节 |
|---|---|
| Tag 位 | 指针中 4 位（第 56-59 位）= 16 种可能 tag |
| 粒度 | 16 字节（每个 16 字节粒度对应一个 tag） |
| 检查 | 加载/存储：指针 tag 必须与内存 tag 匹配 |
| 概率性 | 随机 tag → 攻击者猜中的概率为 1/16 |

### 绕过方法

| 方法 | 成功率 |
|---|---|
| 暴力破解 | 每次尝试 1/16（6.25%） |
| Tag oracle | 用于确定 tag 的侧信道（时序、错误消息） |
| 界内利用 | 停留在同一 tagged 区域内（使用相对偏移） |
| Tag 绕过 gadget | 若可访问则使用 `LDGM`/`STGM` 指令 |
| 推测执行 | Spectre 式绕过 tag 检查 |

---

## 10. 决策树

```
Binary analysis: checksec output
├── NX disabled?
│   └── Shellcode on stack/heap (simplest path)
│
├── NX enabled (standard modern binary)?
│   ├── Need code execution → ROP/ret2libc
│   │
│   ├── Canary enabled?
│   │   ├── fork server? → byte-by-byte brute-force
│   │   ├── Format string? → leak canary via %p
│   │   ├── Heap vuln? → canary doesn't protect heap
│   │   └── Partial RELRO? → overwrite __stack_chk_fail@GOT
│   │
│   ├── PIE enabled?
│   │   ├── Format string? → leak .text address → PIE base
│   │   ├── Partial overwrite → last 12 bits fixed (1/16 brute-force)
│   │   └── OOB read? → leak code pointer
│   │
│   ├── ASLR enabled?
│   │   ├── Info leak available → leak libc base
│   │   ├── No leak → ret2dlresolve or SROP
│   │   ├── 32-bit? → brute-force feasible (~4096 attempts)
│   │   └── Return-to-PLT (no libc base needed for PLT calls)
│   │
│   ├── RELRO level?
│   │   ├── None/Partial → GOT overwrite
│   │   └── Full → alternative targets:
│   │       ├── glibc < 2.34 → __malloc_hook / __free_hook
│   │       ├── glibc ≥ 2.34 → _IO_FILE / exit_funcs / TLS_dtor_list
│   │       ├── .fini_array (if writable)
│   │       └── Stack return address
│   │
│   └── FORTIFY_SOURCE?
│       ├── Blocks positional %n → use sequential %n or heap exploit
│       └── Blocks buffer overflows in fortified functions → use unfortified paths
│
├── CET (shadow stack)?
│   ├── ROP blocked → data-only attack or JOP
│   └── ENDBR-gadget chaining
│
└── MTE (ARM)?
    ├── 1/16 brute-force
    └── Stay in-bounds for relative corruption
```
