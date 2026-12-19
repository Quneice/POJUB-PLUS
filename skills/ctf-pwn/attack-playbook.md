# Linux 用户态攻击手册

将本文件作为针对 Linux/glibc 目标的工作流程视图。它回答了*应该寻找什么*以及*应该追求哪种原语*；完整 payload、特定版本的绕过方法以及 CTF writeup 请参阅链接的技术笔记。

## 侦察

在选择利用路径之前，先枚举输入与权限边界：

- 参数与环境变量：`argv`、`getopt()`、`getenv()`、`LD_PRELOAD`、`PATH`。
- 文件：由攻击者选择的 `fopen()`/`read()` 路径以及诸如 `/etc/program.conf` 或 `~/.config/...` 的配置文件。
- 标准输入：`read()` 和 `fgets()` 循环。
- 网络套接字：`accept()`、`recv()` 和 `recvfrom()`。
- IPC：D-Bus、Unix 域套接字和共享内存。
- 权限边界：SUID/SGID 状态，以及进程是否会更改 UID/EUID。
- 事件路径：信号处理函数（`SIGUSR*`、`SIGALRM`、...）以及任何信号不安全的代码。
- 伪文件系统接口：从 `/proc` 或 `/sys` 读取的值。

记录哪些入口点会到达危险的分配、复制、格式化接收点（format sink）、解引用或特权操作。难以触发的 bug 通常比无法触达的更强原语更差。

来自 ELF 元数据、libc 构建和防护工具链的静态信号可以对候选原语进行排序，但它们本身并不能证明可利用性。当请求要求评估可利用性或安全影响时，在选择路线之前请先阅读 [static-signals.md](static-signals.md)。

## 泄漏选择

识别能够突破目标实际启用的缓解措施的最小泄漏：

| 秘密 | 有用的来源 |
| --- | --- |
| libc | unsorted/small/large-bin 的 `fd`/`bk`、栈返回路径、可写函数指针、堆/栈残留、FILE 结构 |
| 堆 | tcache/fastbin/largebin 元数据、栈残留、TLS |
| 栈 | 未初始化的栈、保存的帧、libc `__environ` |
| canary | 未初始化/越界读取的栈、TLS |
| 二进制 | 栈残留以及带二进制偏移的函数/数据指针 |
| 内存映射 | 针对 `/proc/self/maps` 的文件读取原语 |

获取泄漏的常见方式：

- 读取未初始化的堆或栈分配。
- 利用格式化字符串漏洞。
- 将 FILE 结构破坏转化为任意读取。
- 将溢出或任意分配转化为越界读取。
- 将写原语与之后会打印或复制其内容的对象结合。

如需识别 libc，请使用 [format-string.md](format-string.md#format-string-basics) 中链接的数据库。完整的格式化字符串机制请参阅 [format-string.md](format-string.md)。

## 控制流与写入目标

在检查二进制保护、libc 版本和写原语的强度之后再选择目标：

| 写入目标 | 典型条件 |
| --- | --- |
| 返回地址 | 可控的栈写入或溢出 |
| 二进制 GOT | Partial RELRO |
| libc GOT | 取决于版本；请对照目标 libc 验证 |
| malloc/free/realloc 钩子 | glibc < 2.34 |
| FILE vtable | 较旧的 glibc；现代目标通常需要 validated-vtable 绕过 |
| FILE wide vtable | 在现代 glibc 上可行 |
| 二进制函数指针 / `fini_array` | 特定于二进制的可写目标 |
| `l_addr` 加函数指针 | 特定于二进制的基础地址/指针组合 |

Payload 选择：

- 当 gadget 地址和栈控制可用时，使用 **ROP**。
- 当 sigreturn 触发器可以替代许多 gadget 需求时，使用 **SROP**。
- 当寄存器/栈约束可以满足时，使用 **One gadget**。
- 使用 **`system("/bin/sh")`**，当 `/bin/sh` 可以放入 `rdi` 且保持栈对齐时。

特定版本的现代 libc 链：[nobodyisnobody/docs](https://github.com/nobodyisnobody/docs/tree/main/code.execution.on.last.libc) 和 [n132/Libc-GOT-Hijacking](https://github.com/n132/Libc-GOT-Hijacking)。

## 技术路线选择

| 场景 | 经典深入解析 |
| --- | --- |
| 输入作为格式字符串进入 `printf`/`sprintf`/`syslog` | [format-string.md](format-string.md) |
| 破坏到达 `_IO_FILE`，尤其是在 Full RELRO 下 | [heap-fsop.md](heap-fsop.md) |
| 漏洞属于 tcache/fastbin/unsorted/largebin 或分配器元数据 | [heap-techniques.md](heap-techniques.md) |
| 需要栈迁移、ret2libc、syscall ROP 或 shellcode | [rop-and-shellcode.md](rop-and-shellcode.md) |
| 需要 SROP、现代 ROP、vDSO 或 seccomp 绕过 | [rop-advanced.md](rop-advanced.md) |
| 需要精确的栈/canary 行为或部分覆盖 | [overflow-basics.md](overflow-basics.md) |

## Payload 检查清单

- **栈迁移：** 使用可控的 `rbp` 加 `leave`，或 `mov rsp, <reg>`；只有在证明读/写/执行预期之后，才迁移到输入、BSS、堆或残留栈。
- **ROP：** 保持 16 字节栈对齐；使用 `ret` 作为填充、使用 `setcontext` 进行广泛的寄存器控制，并在有用时利用现有的 vtable/函数指针。
- **Shellcode：** 如果存在现成的 RWX 区域则优先使用；否则通过 ROP 调用 `mprotect`/`mmap`。对于过滤限制，考虑无空字节、字母数字、分阶段、自修改以及精心编码的 ModR/M 形式。
- **部分覆盖：** 当附近代码/数据仅在已知低位上存在差异时，只覆盖末尾字节；并考虑爆破概率。
- **Seccomp：** 枚举允许的系统调用，寻找等价调用，并在执行被阻止时使用 ORW。参见 [advanced.md](advanced.md#seccomp-advanced-techniques)。
- **TLS：** 破坏可以暴露 canary、tcache 状态、stack guard 或析构函数指针；参见 [heap-techniques.md](heap-techniques.md#heap-exploitation) 中的分配器笔记。
- **环境变量：** 检查它们是否会改变 libc/应用程序行为、禁用或影响缓存行为、填充 payload，或使布局可预测。
- **盲爆破：** 当不存在直接 oracle 时，利用可区分的崩溃/挂起/输出时序；在选择其他原语之前计划好尝试次数。
