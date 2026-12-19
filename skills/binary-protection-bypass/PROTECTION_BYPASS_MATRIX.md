# 保护绕过矩阵 — 全面交叉参考

> **AI 加载指令**：加载本文以系统化查询哪种绕过技术适用于哪种保护，以及需要何种原语。前提是已加载 [SKILL.md](./SKILL.md) 获取单项保护的细节。

---

## 1. 保护 × 绕过 × 原语矩阵

### ASLR 绕过

| 绕过技术 | 所需原语 | 成功率 | 架构 | 备注 |
|---|---|---|---|---|
| 格式化字符串泄露 | `printf(user_input)` | 100%（确定性） | 任意 | `%p` 泄露栈/libc/堆地址 |
| OOB 读 | 数组越界 | 100% | 任意 | 读取相邻指针 |
| UAF 读 | Use-after-free | 100% | 任意 | 读取已释放 chunk 的 fd/bk → libc/堆 |
| 暴力破解 | 能够重试 | 约 1/4096（32 位） | 仅 x86 | 64 位上不可行（28 位熵） |
| 部分覆盖 | 1-2 字节写入 | 每个 nibble 1/16 | 任意 | 页偏移（12 位）固定 |
| ret2dlresolve | 栈溢出 + 可写区域 | 100% | 任意 | 无需 ASLR 知识 |
| SROP | 栈溢出 + sigreturn gadget | 100% | 任意 | 无需先验知识即可设置所有寄存器 |
| Return-to-PLT | 栈溢出 | 100% | 无 PIE | 无 PIE 时 PLT 地址固定 |
| 栈读取 | Fork server + 崩溃 oracle | 100% | 任意 | 在子进程中逐字节读取 |
| stdout FILE 滥用 | 写入 stdout 结构 | 100% | 任意 | 部分覆盖 `_IO_write_base` |

### PIE 绕过

| 绕过技术 | 所需原语 | 成功率 | 备注 |
|---|---|---|---|
| 泄露 .text 指针 | 从栈读取（返回地址） | 100% | PIE 基址 = addr - offset |
| 部分覆盖 | 1-2 字节溢出 | 1/16 | 最后 12 位固定 |
| BROP | Fork server、崩溃探测 | 约 100% | 无二进制时的盲发现 |
| 相对寻址 | 已知对象间偏移 | 100% | 二进制内部引用 |

### NX 绕过

| 绕过技术 | 所需原语 | Gadget 要求 | 备注 |
|---|---|---|---|
| ROP 链 | 栈溢出 | `pop reg; ret` gadget | 标准方法 |
| ret2libc | 栈溢出 | `pop rdi; ret`（64 位） | 调用 system/execve |
| ret2csu | 栈溢出 | `__libc_csu_init` | 无需 `pop rdx` 实现 3 个参数 |
| SROP | 栈溢出 | `syscall; ret` + sigreturn | 设置所有寄存器 |
| mprotect 链 | 栈溢出 + 已知地址 | `pop rdi/rsi/rdx; ret` | 使页面变为 RWX |
| JIT spray | 存在 JIT 引擎 | 无 | 在 JIT 页面植入代码 |

### Canary 绕过

| 绕过技术 | 所需原语 | 条件 | 备注 |
|---|---|---|---|
| 格式化字符串泄露 | `printf(user_input)` | canary 在栈上位于返回地址之前 | `%N$p` 读取 canary |
| 暴力破解 | Fork server | 子进程中 canary 相同 | 256 × 7 次尝试（64 位） |
| 栈读取 | 单字节写/读 | 覆盖空字节，读取错误 | 基于输出的 oracle |
| 线程 TLS 覆盖 | 大溢出 | 溢出到达 `fs:[0x28]` | 覆盖 canary 来源 |
| `__stack_chk_fail` GOT | Partial RELRO + 写 | GOT 可写 | 替换为 no-op |
| 完全避开栈 | 堆漏洞 | 堆上没有 canary | 堆利用路径 |

### RELRO 绕过

| RELRO 级别 | 可写目标 | 绕过 |
|---|---|---|
| 无 | `.got`, `.got.plt`, `.dynamic` | 直接覆盖 GOT |
| Partial | `.got.plt`（延迟绑定条目） | 覆盖延迟绑定函数的 GOT |
| Full | GOT 中无可写项 | `__malloc_hook`（2.34 之前）、`_IO_FILE`、`exit_funcs`、栈、`.fini_array` |

### Full RELRO 替代目标矩阵

| 目标 | glibc 版本 | 所需知识 | 覆盖大小 | 触发 |
|---|---|---|---|---|
| `__malloc_hook` | < 2.34 | libc 基址 | 8 字节 | 任意 malloc（带大格式串的 printf） |
| `__free_hook` | < 2.34 | libc 基址 | 8 字节 | 任意 free |
| `__realloc_hook` | < 2.34 | libc 基址 | 8 字节 | 任意 realloc |
| `_IO_list_all` | 任意 | libc 基址 | 8 字节 | exit / abort |
| `_IO_FILE vtable` | 任意（绕过方式各异） | libc 基址 + 堆 | 8 字节 + 伪造 vtable | I/O 操作或 exit |
| `__exit_funcs` | 任意 | libc 基址 + pointer guard | 8 字节（已编码） | exit() |
| `TLS_dtor_list` | ≥ 2.34 | TLS 地址 + pointer guard | 8 字节（已编码） | 线程退出 / exit() |
| `.fini_array` | 若可写 | 二进制基址 | 8 字节 | 程序正常退出 |
| `_dl_fini` link_map | 任意 | ld.so 基址 | 多个字段 | exit() |
| 栈返回地址 | 总是 | 栈地址 | 8 字节 | 函数返回 |

---

## 2. 组合保护场景

### 场景：NX + ASLR + Canary + Partial RELRO（典型 CTF）

```
1. Leak canary via format string or info disclosure
2. Leak libc address via format string or PLT leak (puts@GOT)
3. Craft ROP chain: pop_rdi → "/bin/sh" → system (ret2libc)
4. Overflow: [padding][canary][saved_rbp][ROP chain]
```

### 场景：NX + ASLR + Canary + Full RELRO + PIE

```
1. Format string (multi-shot): leak canary + PIE base + libc base
2. Cannot overwrite GOT (Full RELRO) → target __malloc_hook or _IO_FILE
3. Second format string or overflow: write target address
4. Trigger: call malloc (for __malloc_hook) or exit (for _IO_FILE)
```

### 场景：NX + ASLR + 无 Canary + 无 PIE + Partial RELRO（入门级 CTF）

```
1. No canary → direct overflow to return address
2. No PIE → binary addresses known → PLT/GOT addresses fixed
3. Leak libc: overflow → puts@plt(puts@GOT) → leak → main
4. Second overflow: system("/bin/sh") or one_gadget
```

### 场景：静态二进制 + NX + Canary + ASLR

```
1. No libc (static) → cannot ret2libc
2. Need canary bypass → leak via available primitive
3. SROP: sigreturn to set all registers → execve("/bin/sh", NULL, NULL)
4. Or: ret2dlresolve not applicable (static) → rely on ROP gadgets from large binary
```

---

## 3. 编译标志参考

| 保护 | 启用标志 | 禁用标志 |
|---|---|---|
| Canary | `-fstack-protector-all` | `-fno-stack-protector` |
| NX | 默认开启（`-z noexecstack`） | `-z execstack` |
| PIE | `-pie`（现代 gcc 默认开启） | `-no-pie` |
| Partial RELRO | `-Wl,-z,relro`（默认） | `-Wl,-z,norelro` |
| Full RELRO | `-Wl,-z,relro,-z,now` | 省略 `-z,now` |
| FORTIFY | `-D_FORTIFY_SOURCE=2 -O2` | 省略该标志 |
| ASLR | 内核：`echo 2 > /proc/sys/kernel/randomize_va_space` | `echo 0 > ...` |

### QEMU/GDB 测试标志

```bash
# Disable all protections for testing
gcc -fno-stack-protector -z execstack -no-pie -Wl,-z,norelro -o vuln vuln.c
# Disable ASLR for debugging
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space
# Or per-process:
setarch $(uname -m) -R ./vuln
```

---

## 4. 保护交互效应

| 保护 A | 保护 B | 组合效应 |
|---|---|---|
| ASLR | PIE | 代码与数据都被随机化 → 需要两次泄露（或相对偏移） |
| Full RELRO | glibc ≥ 2.34 | GOT 和 hook 都不可用 → 只能以 _IO_FILE 或 exit_funcs 为目标 |
| Canary | ASLR | 利用前必须同时泄露 canary 和 libc 基址 |
| NX | ASLR | 需要 ROP 链，但 gadget 地址未知 → 先泄露 |
| CET | Full RELRO | ROP 被阻止 + GOT 被阻止 → 数据导向攻击 |
| FORTIFY | Canary | 格式化字符串受限 + 栈溢出被检测 → 优先走堆路径 |

---

## 5. 快速查询："我有 X，我需要 Y"

| 我拥有 | 我需要 | 路径 |
|---|---|---|
| 仅格式化字符串 | RCE | 泄露 canary + libc → 覆盖 GOT(printf→system) 或 hook |
| 仅栈溢出（无泄露） | RCE | ret2dlresolve 或 SROP（无需 ASLR 知识） |
| 栈溢出 + 格式化字符串 | RCE | 泄露一切 → 经典 ROP 链 |
| 仅堆溢出 | RCE | 堆利用 → 泄露 libc → 覆盖 hook/_IO_FILE → 触发 |
| 仅 OOB 读 | 泄露 | 读 GOT 条目 → libc 基址；读栈 → canary + PIE |
| 任意写（无泄露） | RCE | 部分覆盖：改写 .got.plt 低字节重定向到 win 函数 |
| 任意写 + libc 泄露 | RCE | 将 one_gadget 写入 hook（2.34 之前）或 FSOP（任意版本） |
