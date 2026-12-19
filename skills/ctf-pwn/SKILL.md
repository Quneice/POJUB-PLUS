---
name: ctf-pwn
description: 提供 CTF 挑战的二进制利用技术。当你已有一个存在漏洞的原生目标或服务，并需要将内存破坏或底层原语转化为代码执行或权限提升时使用，例如缓冲区溢出、格式化字符串、堆漏洞、ROP、ret2libc、shellcode、内核利用、seccomp 绕过、沙箱逃逸或 Windows/Linux 利用链。当主要障碍是理解二进制程序的行为时不要使用；应先用逆向工程。不要用于纯 Web 漏洞、磁盘或数据包取证，或独立的密码学/数学挑战。
license: MIT
compatibility: 需要具备文件系统访问能力的 agent（Claude Code 或类似工具），并具备 bash、Python 3 以及用于安装工具的网络访问。
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF 二进制利用（Pwn）

二进制利用（pwn）CTF 挑战的快速参考。每项技术在此有一行摘要；完整细节请参阅支持文件。

## 前置条件

**Python 包（所有平台）：**
```bash
pip install "pwntools==4.15.0" "ROPgadget==7.7" "ropper==1.13.13"
# or via script: bash scripts/install_ctf_tools.sh python
```

**uv 替代方式：**
```bash
uv venv && uv pip install "pwntools==4.15.0" "ROPgadget==7.7" "ropper==1.13.13"
```

**Linux（apt）：**
```bash
apt install gdb binutils strace ltrace qemu-system-x86
```

**可选跨架构（ARM/MIPS — Debian/Ubuntu）：**
```bash
apt install qemu-user qemu-user-static gdb-multiarch binutils-multiarch libc6-armhf-cross libc6-arm64-cross libc6-mips-cross
```

**macOS（Homebrew）：**
```bash
brew install gdb binutils qemu
```

**Ruby gems（所有平台）：**
```bash
gem install one_gadget seccomp-tools
```

**手动安装：**
- pwndbg — Linux：[GitHub](https://github.com/pwndbg/pwndbg)，macOS：`brew install pwndbg/tap/pwndbg-gdb`
- checksec — 随 pwntools 附带（`checksec --file=binary`）

**MCP 服务器（可选）：** WinDbg MCP（[svnscha/mcp-windbg](https://github.com/svnscha/mcp-windbg)）用于 Windows 崩溃转储、实时断点驱动的利用以及内核/驱动调试；IDA Pro MCP / Ghidra MCP 用于反编译存在漏洞的函数——参见 [tools-mcp.md](tools-mcp.md)。

## 附加资源

- [overflow-basics.md](overflow-basics.md) - 栈/全局缓冲区溢出、ret2win、canary 绕过、forking 服务器上的 canary 逐字节暴力破解、结构体指针覆写、有符号整数绕过、隐藏 gadget、基于步长的越界读取泄露、通过未检查的 memcpy 长度导致的解析器栈溢出及被调用者保存寄存器恢复
- [rop-and-shellcode.md](rop-and-shellcode.md) - 核心 ROP 链（ret2libc、syscall ROP、rdx 控制、shell 交互）、ret2csu、坏字符 XOR 绕过、奇特的 x86 gadget（BEXTR/XLAT/STOSB/PEXT）、通过 xchg rax,esp 进行栈迁移、用于坏字符绕过的 sprintf() gadget 链、将 canary XOR 收尾序列用作 RDX 清零 gadget、通过 read() 返回值将 stub_execveat 系统调用作为 execve 替代方案
- [rop-advanced.md](rop-advanced.md) - 高级 ROP 技术：通过 leave;ret 双重栈迁移到 BSS、带 UTF-8 约束的 SROP（Sigreturn-Oriented Programming）、seccomp 绕过、用于 seccomp 绕过的 RETF 架构切换（x64→x32）、带输入反转的 shellcode、.fini_array 劫持、ret2vdso、pwntools 模板、用于 seccomp 绕过的 x32 ABI 系统调用别名、基于时间的盲 shellcode 渗出
- [format-string.md](format-string.md) - 格式化字符串利用（泄露、GOT 覆写、盲 pwn、过滤器绕过、canary 泄露、__free_hook、.rela.plt 修补、覆写保存的 EBP 以迁移到 .bss、覆写 argv[0] 以泄露栈破坏信息、用于多阶段利用的 .fini_array 循环、使用连续 %p 绕过 __printf_chk、单次调用泄露 + GOT 覆写、通过输入变换实现 ROT13 编码的格式化字符串利用）
- [advanced.md](advanced.md) - Seccomp 高级技术、UAF、JIT、晦涩的 GOT、通过进制转换实现的堆重叠、树数据结构的栈分配不足、ret2dlresolve、内核利用（基础）
- [heap-techniques.md](heap-techniques.md) - House of Apple 2（+ setcontext SUID 变体）、House of Einherjar、House of Orange/Spirit/Lore/Force、堆布置（heap grooming）、自定义分配器（nginx、talloc）、经典 unlink、musl libc 堆（meta 指针 + atexit 劫持）、tcache stashing unlink 攻击、unsafe unlink + top chunk 合并
- [heap-techniques-2.md](heap-techniques-2.md) - CTF writeup 中的堆变体：UAF vtable 指针编码 shell 参数、未初始化 chunk 残留指针泄露、tcache strcpy 空字节溢出 + 向后合并、相邻结构体函数指针溢出用于 libc 泄露 + GOT 覆写、隐藏菜单 tcache 投毒、tcache double-free + 伪造 _IO_FILE vtable stdout 劫持、tcache 到 fastbin 的提升跨 bin 攻击、6 位索引越界 + written_bytes 累加器、IS_MMAPED 位翻转用于对 calloc 分配的 chunk 进行 unsorted bin 泄露、通过仅覆写 LSB 堆指针绕过文件名正则约束的 fastbin、自定义分配器 unsafe unlink 到 GOT
- [heap-fsop.md](heap-fsop.md) - FILE 结构（_IO_FILE）利用：fastbin stdout vtable 两阶段劫持用于 PIE + Full RELRO、_IO_buf_base 空字节 stdin 劫持、glibc 2.24+ _IO_FILE vtable 验证绕过、针对 stdin _IO_buf_end 的 unsorted-bin 攻击、通过 mp_ 结构破坏 unsorted-bin、将 realloc(ptr, 0) 作为 free() 的 UAF、单字节引用计数器回绕 UAF
- [advanced-exploits.md](advanced-exploits.md) - 高级利用技术（第 1 部分）：VM 有符号比较、BF JIT shellcode、类型混淆、差一索引破坏、DNS 溢出、ASAN 影子内存、带编码约束的格式化字符串、自定义 canary 保留、有符号整数绕过、感知 canary 的部分溢出、CSV 注入、MD5 原像 gadget、VM GC UAF slab 复用、路径遍历清理器绕过、通过 openat/mmap/write 绕过 FSOP + seccomp
- [advanced-exploits-2.md](advanced-exploits-2.md) - 高级利用技术（第 2 部分）：通过自修改绕过字节码验证器、带 SQE 注入的 io_uring UAF、整数截断 int32->int16、GC 空引用级联破坏、通过多次 fgets 覆写 stdout FILE 实现无泄露 libc、有符号/无符号 char 下溢堆溢出、XOR 密钥流暴力破解写原语、tcache 指针解密堆泄露、通过伪造 chunk 大小提升 unsorted bin、FSOP stdout TLS 泄露、通过 `__call_tls_dtors` 劫持 TLS 析构函数、自定义影子栈指针溢出绕过、有符号 int 溢出负向越界堆写入、XSS 到二进制 pwn 的桥接
- [advanced-exploits-4.md](advanced-exploits-4.md) - 高级利用技术（第 4 部分）：Windows SEH 覆写 + pushad VirtualAlloc ROP、IAT 相对解析、分离进程的 shell 稳定性、SeDebugPrivilege SYSTEM 提权、带 Thumb shellcode 的 ARM 缓冲区溢出、Forth 解释器 system 字利用、用于多轮 tcache 投毒的 GF(2) 高斯消元、单比特翻转利用原语（mprotect + 迭代代码修补）、通过静物（still-life）进行 Game of Life shellcode 演化、通过菜单驱动的 strdup/free 顺序实现 UAF、通过将 system() 作为有效调用目标绕过 Windows CFG、神经网络输出作为函数指针索引越界、通过计数器溢出绕过 shellcode 唯一字节限制
- [advanced-exploits-3.md](advanced-exploits-3.md) - 高级利用技术（第 3 部分）：栈变量重叠 / 进位破坏越界、通过 8 位循环计数器实现 1 字节溢出、游戏 AI 算术平均值越界读、任意读写 GOT 覆写至 shell、通过 __environ + memcpy 溢出实现栈泄露、通过 uint16 跳转截断实现 JIT 沙箱逃逸、带多问题 ROP 的 DNS 压缩指针栈溢出、通过程序头操纵绕过 ELF 代码签名、游戏关卡格式有符号/无符号坐标不匹配、因缺少 O_CLOEXEC 导致文件描述符继承、元数据解析中的符号扩展整数下溢、使用只读原语构建 ROP 链、通过持久寄存器实现带时序侧信道的 4 字节 shellcode、作为任意读的 CRC 预言机、UTF-8 大小写转换缓冲区溢出
- [advanced-exploits-5.md](advanced-exploits-5.md) - 高级利用技术（第 5 部分）：数据解释类利用——Chip-8 模拟器越界内存用于 ret2libc、双精度浮点快速排序 canary 重新定位、布隆过滤器 abs(INT_MIN) 负索引越界写
- [sandbox-escape.md](sandbox-escape.md) - 自定义 VM 利用、FUSE/CUSE 设备、busybox/受限 shell、shell 技巧、process_vm_readv 沙箱绕过、命名管道文件大小绕过、CPU 模拟器 print 操作码 Python eval 注入（Python jail 技术交叉引用 ctf-misc/pyjails.md）
- [kernel.md](kernel.md) - Linux 内核利用基础：环境搭建、QEMU 调试、堆喷射结构（tty_struct、poll_list、user_key_payload、seq_operations）、内核栈溢出、canary 泄露、特权提升（ret2usr、内核 ROP）、modprobe_path 覆写、core_pattern 覆写、kmalloc 大小不匹配堆溢出 + struct file f_op 破坏
- [kernel-techniques.md](kernel-techniques.md) - 内核利用技术：tty_struct kROP（伪造 vtable + 栈迁移）、通过 ioctl 寄存器控制的 AAW、userfaultfd 竞争稳定化、SLUB 分配器内部机制（freelist 加固/混淆）、通过内核 panic 泄露、MADV_DONTNEED 竞争窗口延长（DiceCTF 2026）、跨缓存 CPU 拆分攻击（DiceCTF 2026）、PTE 重叠文件写入（DiceCTF 2026）、通过失败的文件打开绕过 addr_limit 以读写内核内存
- [kernel-bypass.md](kernel-bypass.md) - 内核保护绕过：KASLR/FGKASLR 绕过（__ksymtab）、KPTI 绕过（swapgs trampoline、信号处理程序、通过 ROP 的 modprobe_path/core_pattern）、SMEP/SMAP 绕过、GDB 内核模块调试、initramfs/virtio-9p 工作流、利用模板、利用投递
- [field-notes.md](field-notes.md) - 详细的 pwn 笔记：堆利用快速参考、附加利用笔记、实用命令
- [attack-playbook.md](attack-playbook.md) - Linux 用户态攻击手册：输入/权限边界侦察、按缓解措施选择泄露方式，以及原语排序工作流
- [static-signals.md](static-signals.md) - 用于可利用性评估的与利用相关的静态信号（libc 版本、seccomp 策略、RELRO/PIE/canary/NX 证据）
- [pwnable-tw/README.md](pwnable-tw/README.md) - 43 篇 pwnable.tw writeup（orw、start、calc、hacknote、babystack、tcache_tear、death_note、dubblesort、applestore、bookwriter 等），含每道题的环境、保护机制、根因缺陷和具体利用链
- [tools-mcp.md](tools-mcp.md) - pwn 的 MCP 服务器集成：WinDbg MCP 会话模型（`open_cdb_dump`/`open_cdb_remote`/`open_kd_session` + `session_id`）、崩溃转储分类、转储内 `flag{` 内存扫描、实时断点/硬件观察点/内存修补利用、`!dh -f` Windows 缓解措施检查（相当于 `checksec`）、使用 kd 进行内核态令牌窃取；用于利用开发的 IDA/Ghidra MCP（先反编译存在漏洞的函数，仅在需要精确 gadget 字节时才下到汇编）

---

## 何时转用其他技能

- 如果你还不理解二进制程序做什么，在尝试利用之前先切换到 `/ctf-reverse`。
- 如果服务实际上是受限 shell、编码谜题或沙箱语言挑战，切换到 `/ctf-misc`。
- 如果利用路径更多依赖 Web 端点、会话漏洞或上传原语，而非内存破坏，切换到 `/ctf-web`。
- 如果漏洞需要在利用前先攻破密码学原语，切换到 `/ctf-crypto`。

## 快速开始命令

```bash
# Binary analysis
checksec --file=binary
file binary
readelf -h binary

# Find gadgets
ROPgadget --binary binary | grep "pop rdi"
ropper -f binary --search "pop rdi"
one_gadget /lib/x86_64-linux-gnu/libc.so.6

# Debug
gdb -q binary -ex 'start' -ex 'checksec'

# Pattern for offset finding
python3 -c "from pwn import *; print(cyclic(200))"
python3 -c "from pwn import *; print(cyclic_find(0x61616168))"

# libc identification
./libc-database/find puts <leaked_addr_last_3_nibbles>
```

## 源码危险信号

- 线程/`pthread` -> 竞争条件
- `usleep()`/`sleep()` -> 时间窗口
- 多线程中的全局变量 -> TOCTOU

## 竞争条件利用

```bash
bash -c '{ echo "cmd1"; echo "cmd2"; sleep 1; } | nc host port'
```

## 常见漏洞

- 缓冲区溢出：`gets()`、`scanf("%s")`、`strcpy()`
- 格式化字符串：`printf(user_input)`
- 整数溢出、UAF、竞争条件

## 保护机制对利用策略的影响

| 保护机制 | 状态 | 影响 |
|-----------|--------|-------------|
| PIE | 已禁用 | 所有地址（GOT、PLT、函数）固定——直接覆写可行 |
| RELRO | 部分 | GOT 可写——可进行 GOT 覆写攻击 |
| RELRO | 完全 | GOT 只读——需要替代目标（hooks、vtables、返回地址） |
| NX | 已启用 | 无法在栈/堆上执行 shellcode——使用 ROP 或 ret2win |
| Canary | 存在 | 检测到栈破坏——需要泄露或避开栈溢出（使用堆） |

**快速决策树：**
- 部分 RELRO + 无 PIE -> GOT 覆写（最简单，使用固定地址）
- Full RELRO -> 以 `__free_hook`、`__malloc_hook`（glibc < 2.34）或返回地址为目标
- 存在栈 canary -> 优先考虑基于堆的攻击，或先泄露 canary

## 栈缓冲区溢出

1. 查找偏移：`cyclic 200` 然后 `cyclic -l <value>`
2. 检查保护：`checksec --file=binary`
3. 无 PIE + 无 canary = 直接 ROP
4. 通过格式化字符串或部分覆写泄露 canary
5. 在 forking 服务器上逐字节暴力破解 canary（最多 7*256 次尝试）

**带 magic value 的 ret2win：** 溢出 -> `ret`（对齐）-> `pop rdi; ret` -> magic -> win()。**栈对齐：** `movaps` 中出现 SIGSEGV = 添加额外的 `ret` gadget。**偏移：** 缓冲区位于 `rbp - N`，返回地址位于 `rbp + 8`，总计 = N + 8。**输入过滤：** 确保 payload 避开 `memmem()` 禁止的字符串。**Gadget：** `ROPgadget --binary binary | grep "pop rdi"`，或使用 pwntools `ROP()` 查找 CMP 立即数中的隐藏 gadget。完整利用代码参见 [overflow-basics.md](overflow-basics.md)。

## 解析器栈溢出（未检查的 memcpy）

**模式：** 自定义文件解析器（PCAP、图像、压缩包）分配了固定大小的栈缓冲区，但输入记录可能超出它。`memcpy` 在长度验证之前复制数据，溢出保存的寄存器和返回地址。必须恢复被调用者保存寄存器：将 `rbx` 指向可读内存（BSS），将循环计数器设为退出值，然后接 `ret` gadget + win 函数。参见 [overflow-basics.md](overflow-basics.md#parser-stack-overflow-via-unchecked-memcpy-length-metactf-flash-2026)。

## 结构体指针覆写（堆菜单挑战）

**模式：** 对包含数据缓冲区 + 指针的结构体进行菜单创建/修改/删除。用 GOT 地址将 name 溢出到指针字段，然后通过 modify 写入 win 地址。完整利用和 GOT 目标选择表参见 [overflow-basics.md](overflow-basics.md)。

## 有符号整数绕过

**模式：** `scanf("%d")` 未做符号检查；负数量 * 价格 = 负总额，绕过余额检查。参见 [overflow-basics.md](overflow-basics.md)。

## 感知 Canary 的部分溢出

**模式：** 溢出位于缓冲区与 canary 之间的 `valid` 标志。使用 `./` 作为无操作路径填充以达到精确长度。完整利用链参见 [overflow-basics.md](overflow-basics.md) 和 [advanced.md](advanced.md)。

## 全局缓冲区溢出（CSV 注入）

**模式：** 相邻的全局变量；通过额外的 CSV 分隔符溢出会改变文件名指针。完整利用参见 [overflow-basics.md](overflow-basics.md) 和 [advanced.md](advanced.md)。

## ROP 链构建

通过 `puts@PLT(puts@GOT)` 泄露 libc，返回 vuln，第二阶段使用 `system("/bin/sh")`。完整的两阶段 ret2libc 模式、泄露解析和返回目标选择参见 [rop-and-shellcode.md](rop-and-shellcode.md)。

**DynELF libc 发现：** `pwntools.DynELF(leak_func, pointer_in_libc)` 无需知道 libc 版本即可远程解析 libc 符号。参见 [rop-and-shellcode.md](rop-and-shellcode.md#dynelf-automated-libc-discovery-rc3-ctf-2016)。

**小缓冲区中的受限 shellcode：** 当缓冲区太小时，使用 `read()` shellcode stub（< 20 字节）拉取完整的第二阶段 shellcode。参见 [rop-and-shellcode.md](rop-and-shellcode.md#constrained-shellcode-in-small-buffers-tum-ctf-2016)。

**原始系统调用 ROP：** 当 `system()`/`execve()` 崩溃（CET/IBT）时，使用 libc 中的 `pop rax; ret` + `syscall; ret`。参见 [rop-and-shellcode.md](rop-and-shellcode.md)。

**ret2csu：** `__libc_csu_init` gadget 控制 `rdx`、`rsi`、`edi` 并调用任意 GOT 函数——无需 libc gadget 的通用 3 参数调用。参见 [rop-and-shellcode.md](rop-and-shellcode.md#ret2csu--__libc_csu_init-gadgets-crypto-cat)。

**坏字符 XOR 绕过：** 写入 `.data` 之前用密钥对 payload 数据做 XOR，然后用 ROP gadget 原地 XOR 还原。可避开空字节、换行符和其他被过滤的字符。参见 [rop-and-shellcode.md](rop-and-shellcode.md#bad-character-bypass-via-xor-encoding-in-rop-crypto-cat)。

**奇特 gadget（BEXTR/XLAT/STOSB/PEXT）：** 当标准 `mov` 写 gadget 不可用时，链接生僻 x86 指令实现逐字节内存写入。参见 [rop-and-shellcode.md](rop-and-shellcode.md#exotic-x86-gadgets--bextrxlatstosbpext-crypto-cat)。

**栈迁移（xchg rax,esp）：** 当溢出太小无法容纳完整 ROP 链时，将栈指针换到攻击者控制的堆/缓冲区。需要先用 `pop rax; ret` 加载迁移地址。参见 [rop-and-shellcode.md](rop-and-shellcode.md#stack-pivot-via-xchg-raxesp-crypto-cat)。

**rdx 控制：** 调用 `puts()` 后，rdx 被破坏为 1。使用 libc 中的 `pop rdx; pop rbx; ret`，或重新进入二进制的 read 设置 + 栈迁移。参见 [rop-and-shellcode.md](rop-and-shellcode.md)。

**将 canary XOR 收尾序列用作 rdx 清零 gadget：** 当不存在 `pop rdx; ret` 时，跳入 canary 检查收尾序列 `xor rdx, fs:28h`——canary 完好时它将 RDX 清零。参见 [rop-and-shellcode.md](rop-and-shellcode.md#stack-canary-xor-epilogue-as-rdx-zeroing-gadget-volgactf-2017)。

**stub_execveat 作为 execve 替代方案：** 当不存在 `pop rax; ret` 时，使用 `stub_execveat`（系统调用 322/0x142）代替 `execve`——精确发送 0x142 字节，使 `read()` 返回值设置 rax。参见 [rop-and-shellcode.md](rop-and-shellcode.md#stub_execveat-syscall-as-execve-alternative-asis-ctf-2018)。

**Shell 交互：** `execve` 之后，`sleep(1)` 然后 `sendline(b'cat /flag*')`。参见 [rop-and-shellcode.md](rop-and-shellcode.md)。

## 经过输入变换的格式化字符串

**ROT13 编码的格式化字符串：** 当输入在到达 `printf` 之前经过 ROT13/凯撒变换时，用逆变换预先编码格式化字符串 payload，使其完整到达。参见 [format-string.md](format-string.md#format-string-exploit-through-rot13-encoding-sunshinectf-2018)。

## 内核利用

**通过失败的文件打开绕过 addr_limit：** 当内核模块设置 `addr_limit = KERNEL_DS` 但在错误路径上未能恢复时，强制触发错误（例如让目标文件成为目录），即可从用户态 `read()`/`write()` 保留内核内存访问。参见 [kernel-techniques.md](kernel-techniques.md#kernel-addr_limit-bypass-via-failed-file-open-midnight-sun-ctf-2018)。

## 沙箱与模拟器逃逸

**CPU 模拟器 eval 注入：** 当模拟器的 print 操作码使用 `eval('"' + buf + '"')` 处理转义序列时，通过 ADD 操作码在模拟器内存中构建 `"+__import__("os").system("cmd")#`，以逃逸字符串并执行 Python。参见 [sandbox-escape.md](sandbox-escape.md#cpu-emulator-print-opcode-python-eval-injection-midnight-sun-ctf-2018)。

## 高级利用原语

**神经网络函数指针越界：** 当二进制使用 NN 输出作为函数指针数组的索引且没有边界检查时，重新训练权重/偏置以产生越界索引，从 biases 数组读取目标地址。参见 [advanced-exploits-4.md](advanced-exploits-4.md#neural-network-output-as-function-pointer-index-oob-swampctf-2018)。

**通过计数器溢出绕过 shellcode 唯一字节限制：** 当 shellcode 被限制为 N 个唯一字节时，喷射栈以破坏 `seen[256]` 计数器，然后重新执行 main（跳过 `memset`），使溢出后的计数器在第二轮允许任意字节。参见 [advanced-exploits-4.md](advanced-exploits-4.md#shellcode-unique-byte-limit-bypass-via-counter-overflow-blaze-ctf-2018)。

## 深入笔记

一旦确认挑战确实是重利用型，请使用 [field-notes.md](field-notes.md)。

- 堆与分配器笔记：House of Apple、tcache、unsafe unlink、talloc、UAF、FSOP
- 高级利用笔记：seccomp 绕过、ret2vdso、io_uring、整数截断、ASAN、时序预言机
- 沙箱与混合笔记：pyjail 交叉、busybox 逃逸、自定义 VM、shell 技巧、路径清理器
- 内核与 Windows 笔记：内核手册、SEH、CFG 绕过、特权提升
- 历史案例笔记：较旧但仍可复用的 CTF 利用模式
