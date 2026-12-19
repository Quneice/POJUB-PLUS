# Pwn 实战笔记

支撑 [`SKILL.md`](SKILL.md) 的详细 pwn 笔记。在确认题目确实需要漏洞利用后再阅读本文件。

## 目录

- [堆利用](#heap-exploitation)
- [其他漏洞利用笔记](#additional-exploit-notes)
  - [talloc 池头部伪造](#talloc-pool-header-forgery)
  - [JIT 编译利用](#jit-compilation-exploits)
  - [解释器中的类型混淆](#type-confusion-in-interpreters)
  - [差一索引 / 大小破坏](#off-by-one-index--size-corruption)
  - [双重 win() 调用](#double-win-call)
  - [通过 GOT 覆盖实现任意读/写到 Shell](#arbitrary-readwrite-to-shell-via-got-overwrite)
  - [通过 __environ 和 memcpy 溢出泄露栈](#stack-leak-via-__environ-and-memcpy-overflow)
  - [通过 uint16 跳转截断实现 JIT 沙箱逃逸](#jit-sandbox-escape-via-uint16-jump-truncation)
  - [DNS 压缩指针栈溢出](#dns-compression-pointer-stack-overflow)
  - [通过程序头绕过 ELF 代码签名](#elf-code-signing-bypass-via-program-headers)
  - [游戏关卡格式中有符号/无符号坐标不匹配](#game-level-format-signedunsigned-coordinate-mismatch)
  - [因缺少 O_CLOEXEC 导致的文件描述符继承](#file-descriptor-inheritance-via-missing-o_cloexec)
  - [元数据解析中的符号扩展整数下溢](#sign-extension-integer-underflow-in-metadata-parsing)
  - [利用只读原语构造 ROP 链](#rop-chain-construction-with-read-only-primitive)
  - [深奥语言 GOT 覆盖](#esoteric-language-got-overwrite)
  - [协议栈内存泄露](#protocol-stack-bleeding)
  - [计时攻击恢复 flag](#timing-attack-flag-recovery)
  - [DNS 记录缓冲区溢出](#dns-record-buffer-overflow)
  - [ASAN 影子内存利用](#asan-shadow-memory-exploitation)
  - [格式化字符串 .fini_array 循环实现多阶段利用](#format-string-fini_array-loop-for-multi-stage-exploitation)
  - [带 RWX .fini_array 劫持的格式化字符串](#format-string-with-rwx-fini_array-hijack)
  - [自定义 canary 保持](#custom-canary-preservation)
  - [MD5 原像 gadget 构造](#md5-preimage-gadget-construction)
  - [Python 沙箱逃逸](#python-sandbox-escape)
  - [VM 中 GC 触发的 UAF（Slab 复用）](#vm-gc-triggered-uaf-slab-reuse)
  - [GC 空引用级联破坏](#gc-null-reference-cascading-corruption)
  - [通过 Stride/Rate 泄露实现 OOB 读](#oob-read-via-striderate-leak)
  - [受 UTF-8 约束的 SROP](#srop-with-utf-8-constraints)
  - [VM 利用（自定义字节码）](#vm-exploitation-custom-bytecode)
  - [FUSE/CUSE 字符设备利用](#fusecuse-character-device-exploitation)
  - [Busybox/受限 Shell 提权](#busyboxrestricted-shell-escalation)
  - [process_vm_readv 沙箱绕过](#process_vm_readv-sandbox-bypass)
  - [命名管道 (mkfifo) 文件大小绕过](#named-pipe-mkfifo-file-size-bypass)
  - [Shell 技巧](#shell-tricks)
  - [通过 leave;ret 双重栈迁移至 BSS](#double-stack-pivot-to-bss-via-leaveret)
  - [利用 RETF 架构切换绕过 Seccomp](#retf-architecture-switch-for-seccomp-bypass)
  - [通过多次 fgets 覆盖 stdout FILE 实现无泄露 libc 利用](#leakless-libc-via-multi-fgets-stdout-file-overwrite)
  - [有符号/无符号字符下溢导致堆溢出](#signedunsigned-char-underflow-to-heap-overflow)
  - [通过 `__call_tls_dtors` 劫持 TLS 析构函数](#tls-destructor-hijack-via-__call_tls_dtors)
  - [有符号整数溢出导致负向 OOB 堆写](#signed-int-overflow-to-negative-oob-heap-write)
  - [通过指针溢出绕过自定义影子栈](#custom-shadow-stack-bypass-via-pointer-overflow)
  - [Windows SEH 覆盖 + VirtualAlloc ROP](#windows-seh-overwrite--virtualalloc-rop)
  - [SeDebugPrivilege 提权至 SYSTEM](#sedebugprivilege-to-system)
  - [mmap/munmap 大小不匹配 UAF](#mmapmunmap-size-mismatch-uaf)
  - [strcspn 间接空字节注入](#strcspn-indirect-null-byte-injection)
  - [利用 system() 作为合法调用目标绕过 Windows CFG](#windows-cfg-bypass-using-system-as-valid-call-target)
  - [带计时侧信道的 4 字节 shellcode](#4-byte-shellcode-with-timing-side-channel)
  - [CRC Oracle 作为任意读原语](#crc-oracle-as-arbitrary-read-primitive)
  - [UTF-8 大小写转换缓冲区溢出](#utf-8-case-conversion-buffer-overflow)
- [常用命令](#useful-commands)

## 堆利用

- tcache 投毒（glibc 2.26+）、fastbin dup / double free
- House of Force（旧版 glibc）、unsorted bin attack
- **House of Apple 2**（glibc 2.34+）：通过 `_IO_wfile_jumps` 进行 FSOP（File Stream Oriented Programming），适用于 `__free_hook`/`__malloc_hook` 被移除之后的情况。使用 `_flags = " sh"` 的伪造 FILE，vtable 链 → `system(fp)`。对于 SUID 二进制：使用 `setcontext()` 变体进行栈迁移 → `setuid(0)` → `system()`（当 uid != euid 时 dash 会丢弃权限）。见 [heap-techniques.md](heap-techniques.md#setcontext-variant-for-suid-binaries-midnight-flag-2026)。
- **Classic unlink**：破坏相邻 chunk 元数据，触发向后合并以获得 write-what-where 原语。仅限 2.26 之前的 glibc。见 [heap-techniques.md](heap-techniques.md#classic-heap-unlink-attack-crypto-cat)。
- **House of Force：** 将 top chunk 大小破坏为 `0xffffffffffffffff`，下一次 `malloc(target - top - 2*SIZE_SZ)` 将返回任意地址。仅限 2.29 之前的 glibc。见 [heap-techniques.md](heap-techniques.md#house-of-force-csaw-ctf-2016)。
- **House of Einherjar**：差一空字节清除 PREV_INUSE，通过自指向 unlink 进行向后合并。
- **Safe-linking**（glibc 2.32+）：tcache fd 被混淆为 `ptr ^ (chunk_addr >> 12)`。
- 检查 glibc 版本：`strings libc.so.6 | grep GLIBC`
- 已释放的 chunk 含有 libc 指针（fd/bk）-> 可通过错误消息或缺少空字符终止来泄露
- 堆风水（heap feng shui）：控制分配顺序/大小，制造空洞，将目标放置在溢出源旁边
- **Unsafe unlink + top chunk consolidation**：当 unlink 将自指针写入 BSS 后，构造一个延伸至 top chunk 的伪造 BSS chunk。`free()` 进行合并，将堆基址重定位到 BSS。后续 malloc 将返回 BSS 内存。见 [heap-techniques.md](heap-techniques.md#unsafe-unlink-to-bss--top-chunk-consolidation-seccon-2016)。

**House of Orange：** 破坏 top chunk 大小 → 大块 malloc 强制触发 sysmalloc → 旧的 top 在不调用 `free()` 的情况下被释放。可与 FSOP 串联。见 [heap-techniques.md](heap-techniques.md#house-of-orange)。

**House of Spirit：** 在目标区域伪造假 chunk，对其调用 `free()`，再重新分配即可获得写访问。要求伪造合法的大小以及下一个 chunk 的大小。见 [heap-techniques.md](heap-techniques.md#house-of-spirit)。

**House of Lore：** 破坏 smallbin 的 `bk` → 链接伪造 chunk → 第二次 malloc 返回攻击者控制的地址。见 [heap-techniques.md](heap-techniques.md#house-of-lore)。

**ret2dlresolve：** 伪造 Elf64_Sym/Rela，在无需泄露的情况下解析任意 libc 函数。`Ret2dlresolvePayload(elf, symbol="system", args=["/bin/sh"])`。要求 Partial RELRO。见 [advanced.md](advanced.md#ret2dlresolve)。

**tcache stashing unlink（glibc 2.29+）：** 在 tcache stashing 期间破坏 smallbin chunk 的 `bk` → 任意地址被链接进 tcache → 获得写原语。见 [heap-techniques.md](heap-techniques.md#tcache-stashing-unlink-attack)。

**UAF vtable 指针编码 shell 参数：** UAF 之后，heap spray 将 `system()` 放置在 +3 偏移处。对象地址的低字节包含 `0x6873`（"sh"），当通过被劫持的 vtable 调用 `system(this)` 时，该地址同时充当命令字符串参数。见 [heap-techniques-2.md](heap-techniques-2.md#uaf-vtable-pointer-encoding-shell-argument-bctf-2017)。

**Fastbin stdout vtable 两阶段劫持（PIE + Full RELRO）：** 利用 libc 的 stdout 区域中的 0x7f 字节作为伪造的 fastbin chunk 大小。两阶段：首先将 vtable 重定向到 `gets()`（rdi=stdout），随后 `gets()` 再次将 vtable 覆盖为 `system()` 并写入命令字符串。见 [heap-techniques.md](heap-fsop.md#fastbin-stdout-vtable-two-stage-hijack-for-pie--full-relro-asis-ctf-2017)。

关于 House of Apple 2 FSOP 链（+ setcontext SUID 变体）、House of Orange/Spirit/Lore/Force、tcache stashing unlink、自定义分配器利用（nginx pools、talloc）、classic unlink、musl libc 堆，见 [heap-techniques.md](heap-techniques.md)。关于 ret2dlresolve、通过进制转换实现堆重叠、树数据结构栈分配不足，见 [advanced.md](advanced.md)。

**用于 tcache 投毒的 GF(2) 高斯消元：** 当确定性 XOR 密码作为副作用破坏堆元数据时，将破坏建模为 GF(2) 上的线性代数。找到一组密码种子，其组合 XOR 能将 tcache 的 `fd` 从当前值变换为目标地址。见 [advanced-exploits-4.md](advanced-exploits-4.md#gf2-gaussian-elimination-for-multi-pass-tcache-poisoning-midnight-flag-2026)。

## 其他漏洞利用笔记

### talloc 池头部伪造
**模式：** talloc（Samba/CUPS 中的分层分配器）池头部伪造。构造带有受控 `end`/`object_count` 字段的伪造池头部，将下一次 `talloc()` 重定向到任意地址。泄露 GOT 获取 libc，向 `__free_hook` 写入 `system()`。见 [heap-techniques.md](heap-techniques.md#talloc-pool-header-forgery-for-arbitrary-readwrite-boston-key-party-2016)。

### JIT 编译利用
**模式：** 指令编码中的差一错误 -> 机器码未对齐。将 shellcode 作为减法运算的操作数字节嵌入，用 2 字节的 `jmp` 指令串联。见 [advanced.md](advanced.md)。

**BF JIT 不平衡括号：** 不平衡的 `]` 会从栈上弹出纸带地址（RWX）→ 用 `+`/`-` 将 shellcode 写入纸带，触发 `]` 跳转到该处。见 [advanced.md](advanced.md)。

### 解释器中的类型混淆
**模式：** 解释器设置了错误的类型标签 → 结构体字段被重新解释。一种变体中未使用的填充字节在另一种变体中变成活动的指针/数据。将 flag 字节作为类型值会触发 UNKNOWN_DATA 转储。见 [advanced.md](advanced.md)。

### 差一索引 / 大小破坏
**模式：** 数组索引 0 映射到 `entries[-1]`，与结构体元数据（大小字段）重叠。大小被破坏 → OOB 读泄露 canary/libc，随后 OOB 写放入 ROP 链。见 [advanced.md](advanced.md)。

### 双重 win() 调用
**模式：** `win()` 检查 `if (attempts++ > 0)` —— 需要调用两次。在栈上放两个返回地址：`p64(win) + p64(win)`。见 [advanced.md](advanced.md)。

### 通过 GOT 覆盖实现任意读/写到 Shell
**模式：** 二进制提供了显式的读/写原语。通过 GOT 读泄露 libc，将 `strtoll@GOT` 覆盖为 `system`，下一次调用即变为 `system(user_input)`。选择那些以用户可控字符串作为第一个参数的函数所在的 GOT 项作为目标。见 [advanced-exploits-3.md](advanced-exploits-3.md#arbitrary-readwrite-to-shell-via-got-overwrite-bsidessf-2026)。

### 通过 __environ 和 memcpy 溢出泄露栈
**模式：** 二进制带有只读原语和 `memcpy(stack_buf, user_addr, user_len)`。通过 GOT 泄露 libc，通过 `__environ` 泄露栈，在输入缓冲区中放置 ROP 地址，利用 memcpy 溢出将这些地址复制到返回地址上，发送 EOF 触发返回。见 [advanced-exploits-3.md](advanced-exploits-3.md#stack-leak-via-__environ-and-memcpy-overflow-bsidessf-2026)。

### 通过 uint16 跳转截断实现 JIT 沙箱逃逸
**模式：** JIT 编译器将条件跳转偏移截断为 uint16，当代码超过 64KB 时导致未对齐。将 2 字节的 shellcode 片段嵌入 `add` 立即数中，用 `jmp $+3` 串联执行。见 [advanced-exploits-3.md](advanced-exploits-3.md#jit-sandbox-escape-via-conditional-jump-uint16-truncation-bsidessf-2026)。

### DNS 压缩指针栈溢出
**模式：** 自定义 DNS 服务器不跟踪解压后的名称长度。压缩指针链重复访问数据，使栈缓冲区溢出。将 ROP 链拆分到多个 DNS question 条目中。见 [advanced-exploits-3.md](advanced-exploits-3.md#dns-compression-pointer-stack-overflow-with-multi-question-rop-bsidessf-2026)。

### 通过程序头绕过 ELF 代码签名
**模式：** 签名方案对节头/节内容做哈希，但不覆盖程序头。追加 shellcode，修改 LOAD 段的 `p_offset` 指向追加的数据——签名仍然有效，加载器会执行攻击者代码。见 [advanced-exploits-3.md](advanced-exploits-3.md#elf-code-signing-bypass-via-program-header-manipulation-bsidessf-2026)。

### 游戏关卡格式中有符号/无符号坐标不匹配
**模式：** 关卡编辑器解析有符号整数坐标，但使用无符号比较做边界检查——负坐标通过检查，在关卡数组之前写入方块 ID（任意字节），从而能够覆盖栈上的返回地址。通过隐藏的开发者模式泄露栈地址，将 shellcode 编码为方块 ID。见 [advanced-exploits-3.md](advanced-exploits-3.md#game-level-format-signedunsigned-coordinate-mismatch-bsidessf-2026)。

### 因缺少 O_CLOEXEC 导致的文件描述符继承
**模式：** 服务将 secret 读入 `memfd_create()` 创建的 FD，但没有设置 `MFD_CLOEXEC`，随后为执行用户命令调用 `system()`——子进程继承了该 FD。绕过 `strstr()` 关键字过滤，利用 shell 引号拆分（用 `p'r'oc` 代替 `proc`）来读取 `/proc/self/fd/N`。见 [advanced-exploits-3.md](advanced-exploits-3.md#file-descriptor-inheritance-via-missing-o_cloexec-bsidessf-2026)。

### 元数据解析中的符号扩展整数下溢
**模式：** 元数据解析器的 `to_int32` 将 >= 0x80000000 的无符号值转换为负有符号整数。当其被用作数组索引/偏移时，导致 OOB 内存访问。逐字节迭代以从内存中泄露 flag。见 [advanced-exploits-3.md](advanced-exploits-3.md#sign-extension-integer-underflow-in-metadata-parsing-bsidessf-2026)。

### 利用只读原语构造 ROP 链
**模式：** 二进制只有 `read()` 原语——没有写，也没有 win 函数。通过 GOT 泄露 libc，然后从 libc 中内容与所需 ROP gadget 地址相匹配的偏移处读取，将任意字节值“导入”栈上。读原语同时充当写原语。见 [advanced-exploits-3.md](advanced-exploits-3.md#rop-chain-construction-with-read-only-primitive-bsidessf-2026)。

### 深奥语言 GOT 覆盖
**模式：** Brainfuck/Pikalang 解释器拥有无边界纸带 = 相对于缓冲区基址的任意读/写。将指针移动到 GOT，逐字节用 `system()` 覆盖。见 [advanced.md](advanced.md)。

### 协议栈内存泄露
自定义网络协议根据长度字段回显数据，当长度超过实际数据时会泄露栈内存（Heartbleed 式）。见 [overflow-basics.md](overflow-basics.md#protocol-length-field-stack-bleeding-ekoparty-ctf-2016)。

### 计时攻击恢复 flag
校验时间会随正确字符的不同而变化；测量每个候选字节的耗时，逐个字符恢复 flag。见 [advanced-exploits.md](advanced-exploits.md#timing-attack-for-character-by-character-flag-recovery-rc3-ctf-2016)。

### DNS 记录缓冲区溢出
**模式：** 大量 AAAA 记录会使 DNS 响应解析器中的栈缓冲区溢出。搭建包含过量记录的 DNS 服务器，覆盖返回地址。见 [advanced.md](advanced.md)。

### ASAN 影子内存利用
**模式：** 带 AddressSanitizer 的二进制存在格式化字符串 + OOB 写。ASAN 可能使用“假栈”（50% 概率）。泄露 PIE，识别真栈与假栈，计算 OOB 写偏移以覆盖返回地址。见 [advanced.md](advanced.md)。

### 格式化字符串 .fini_array 循环实现多阶段利用
**模式：** 在 `printf()` 之后没有 GOT 函数被调用。将 `.fini_array[0]` 覆盖为 `main()` 以形成重执行循环。阶段 1：泄露 libc/栈。阶段 2：将 `printf@GOT` 改为 `system()`，将 `__stack_chk_fail@GOT` 改为 `main()`。阶段 3：破坏 canary 触发 `__stack_chk_fail` 重入，此时 `printf(input)` 变为 `system(input)`。见 [format-string.md](format-string.md#format-string-fini_array-loop-for-multi-stage-exploitation-codegate-2016)。

### 带 RWX .fini_array 劫持的格式化字符串
**模式（Encodinator）：** RWX 内存中的 Base85 编码输入被传入 `printf()`。将 shellcode 写入 RWX 区域，覆盖 `.fini_array[0]`（通过格式化字符串 `%hn` 写入）。使用收敛循环处理 base85 参数编号。见 [advanced.md](advanced.md)。

### 自定义 canary 保持
**模式：** 缓冲区溢出必须保留已知的 canary 值。在正确的偏移处写入精确的 canary 字节：`b'A' * 64 + b'BIRD' + b'X'`。见 [advanced.md](advanced.md)。

### MD5 原像 gadget 构造
**模式（Hashchain）：** 暴力搜索带 `eb 0c` 前缀（jmp +12）的 MD5 原像，以跳过中间字节；第 14-15 字节成为 2 字节 i386 指令。用 `31c0`（xor eax）、`cd80`（int 0x80）等 gadget 构建 syscall 链。C 代码和 v2 技术见 [advanced.md](advanced.md)。

### Python 沙箱逃逸
通过 f-string 绕过 AST，用 `b'flag.txt'` 绕过审计钩子（bytes 与 str 的区别），基于 MRO 恢复 `__builtins__`。见 [sandbox-escape.md](sandbox-escape.md)。

### VM 中 GC 触发的 UAF（Slab 复用）
**模式：** 自定义 VM 带有 NEWBUF/SLICE/GC 操作码。切片创建共享的 slab 引用；丢弃切片并对其 GC 会在父对象仍持有它的情况下释放 slab。分配函数对象以复用该 slab，通过 UAF 读泄露代码指针，用 win() 地址覆盖。见 [advanced.md](advanced.md)。

### GC 空引用级联破坏
**模式：** 标记-压缩 GC 沿空引用访问堆地址 0，创建出伪造对象。在压缩期间，memmove 通过相邻对象头部级联破坏 → OOB 访问 → libc 泄露 → FSOP。见 [advanced.md](advanced.md)。

### 通过 Stride/Rate 泄露实现 OOB 读
**模式：** 字符串处理函数使用用户可控的 stride 越过空字符终止符，逐字节泄露栈 canary 和返回地址。随后用泄露的值进行溢出。见 [overflow-basics.md](overflow-basics.md)。

### 受 UTF-8 约束的 SROP
**模式：** 当 payload 必须是合法 UTF-8（Rust 二进制、JSON 解析器）时，使用 SROP——只需 3 个 gadget。跨寄存器字段边界的多字节 UTF-8 序列可以“修复”高字节。见 [rop-advanced.md](rop-advanced.md)。

### VM 利用（自定义字节码）
**模式：** 自定义 VM 在 syscall 中存在 OOB 读/写。通过 XOR 编码的函数指针泄露 PIE，溢出改写指针为 `win() ^ KEY`。见 [sandbox-escape.md](sandbox-escape.md)。

### FUSE/CUSE 字符设备利用
寻找 `cuse_lowlevel_main()` / `fuse_main()`，以及带命令解析写处理器的后门。利用其执行 `chmod /etc/passwd` 然后修改以获取 root 访问。见 [sandbox-escape.md](sandbox-escape.md)。

### Busybox/受限 Shell 提权
通过字符设备寻找可写路径，以 `/etc/passwd` 或 `/etc/sudoers` 为目标，先修改权限再修改内容。见 [sandbox-escape.md](sandbox-escape.md)。

### process_vm_readv 沙箱绕过
**模式：** 沙箱通过 `process_vm_readv()` + `realpath()` 校验文件路径。在固定地址仅以 `PROT_READ` 映射内存，通过 `mmap(MAP_FIXED)` 实现——沙箱的 `process_vm_readv` 会静默失败，从而完全绕过路径校验。见 [sandbox-escape.md](sandbox-escape.md#process_vm_readv-failure-as-sandbox-escape-0ctf-2016)。

### 命名管道 (mkfifo) 文件大小绕过
**模式：** 二进制在读取前用 `stat()` 检查文件大小。命名管道报告 `st_size = 0`，但通过 `read()` 可传递任意数据。`mkfifo /tmp/pipe && cat payload > /tmp/pipe &` 然后将管道传给二进制。可结合 `ln -s /flag arena.c` 以在 ROP 中复用字符串。见 [sandbox-escape.md](sandbox-escape.md#named-pipe-mkfifo-for-file-size-check-bypass-nuit-du-hack-2016)。

### Shell 技巧
`exec<&3;sh>&3` 用于 fd 重定向，用 `$0` 代替 `sh`，用 `ls -la /proc/self/fd` 找到正确的 fd。见 [sandbox-escape.md](sandbox-escape.md)。

### 通过 leave;ret 双重栈迁移至 BSS
**模式：** 小溢出（仅 RBP + RIP）。覆盖 RBP → BSS 地址，RIP → `leave; ret` gadget。`leave` 设置 RSP = RBP（BSS）。BSS 上的第二阶段调用 `fgets(BSS+offset, large_size, stdin)` 加载完整的 ROP 链。见 [rop-advanced.md](rop-advanced.md#double-stack-pivot-to-bss-via-leaveret-midnightflag-2026)。

### 利用 RETF 架构切换绕过 Seccomp
**模式：** Seccomp 拦截 64 位系统调用（`open`、`execve`）。使用 `retf` gadget 加载 CS=0x23（IA-32e 兼容模式）。在 32 位模式下，`int 0x80` 使用不同的系统调用号（open=5、read=3、write=4），不在过滤器的覆盖范围内。需要 `mprotect` 使 BSS 可执行以运行 32 位 shellcode。见 [rop-advanced.md](rop-advanced.md#retf-architecture-switch-for-seccomp-bypass-midnightflag-2026)。

### 通过多次 fgets 覆盖 stdout FILE 实现无泄露 libc 利用
**模式：** 无法获得 libc 泄露。通过 ROP 串联多次 `fgets(addr, 7, stdin)` 调用，在 BSS 上构造伪造的 stdout FILE 结构体。将 `_IO_write_base` 设为 GOT 项，调用 `fflush(stdout)` → 泄露 GOT 内容 → 得到 libc 基址。7 字节写入避免了空字节破坏，因为 libc 指针的最高字节已经是 `\x00`。见 [advanced-exploits-2.md](advanced-exploits-2.md#leakless-libc-via-multi-fgets-stdout-file-overwrite-midnightflag-2026)。

### 有符号/无符号字符下溢导致堆溢出
**模式：** 大小字段以 `signed char` 存储，使用时转换为 `unsigned char`。`size = -112` → `(unsigned char)(-112) = 144`，导致 127 字节缓冲区溢出 17 字节。结合 XOR 密钥流暴力搜索实现字节级精确写入，伪造 chunk 大小以晋升到 unsorted bin（libc 泄露），通过 FSOP stdout 泄露 TLS，并覆盖 TLS 析构函数（`__call_tls_dtors`）实现 RCE。见 [advanced-exploits-2.md](advanced-exploits-2.md#signedunsigned-char-underflow-to-heap-overflow--tls-destructor-hijack-midnightflag-2026)。

### 通过 `__call_tls_dtors` 劫持 TLS 析构函数
**模式：** glibc 2.34+ 上 House of Apple 2 的替代方案。伪造 `__tls_dtor_list` 条目，其中的函数指针经过指针保护混淆：`encoded = rol(target ^ pointer_guard, 0x11)`。需要从 TLS 段泄露指针保护（通过 FSOP stdout 重定向）。每个节点在退出时调用 `PTR_DEMANGLE(func)(obj)`。见 [advanced-exploits-2.md](advanced-exploits-2.md#tls-destructor-overwrite-for-rce-via-__call_tls_dtors)。

### 有符号整数溢出导致负向 OOB 堆写
**模式（Canvas of Fear）：** 有符号 32 位整数中的索引公式 `y * width + x` 溢出为负值，通过边界检查并向后写入堆元数据。可用于破坏相邻 chunk 的大小/指针，通过 unsorted bin 泄露 libc，将数据指针重定向到 `environ` 以泄露栈，然后向 main 的返回地址写入 ROP 链。当二进制位于 Web API 之后时，可串联 XSS → Fetch API → 堆利用，并在 API 参数中注入 `\n`，通过 `sendline()` 实现命令拼接。完整利用链、XSS 桥接模式及 RGB 像素写原语见 [advanced-exploits-2.md](advanced-exploits-2.md#signed-int-overflow-to-negative-oob-heap-write--xss-to-binary-pwn-bridge-midnight-2026)。

### 通过指针溢出绕过自定义影子栈
**模式（Revenant）：** `.bss` 中的用户态影子栈使用了无边界指针。递归推进 `shadow_stack_ptr` 越过数组进入用户可控内存（例如 `username` 缓冲区），在那里写入 `win()`，然后溢出硬件栈的返回地址使其匹配。两项检查均通过。完整利用和 `.bss` 布局分析见 [advanced-exploits-2.md](advanced-exploits-2.md#custom-shadow-stack-bypass-via-pointer-overflow-midnight-2026)。

### Windows SEH 覆盖 + VirtualAlloc ROP
格式化字符串泄露可击败 ASLR。覆盖 SEH（Structured Exception Handler）并通过栈迁移转到 ROP 链。`pushad` 构造 VirtualAlloc 调用帧以绕过 DEP（Data Execution Prevention）。使用独立进程启动器以提高 shell 在线程式服务器上的稳定性。见 [advanced-exploits-4.md](advanced-exploits-4.md#windows-seh-overwrite--pushad-virtualalloc-rop-rainbowtwo-htb)。

### SeDebugPrivilege 提权至 SYSTEM
`SeDebugPrivilege` + Meterpreter `migrate -N winlogon.exe` -> SYSTEM。见 [advanced-exploits-4.md](advanced-exploits-4.md#sedebugprivilege-to-system-rainbowtwo-htb)。

### mmap/munmap 大小不匹配 UAF
通过 mmap(小)/munmap(大) 过度解除映射会破坏相邻映射。线程栈填充空缺，旧缓冲区指针变成写进栈的指针。这是无竞态的 UAF 变体。见 [advanced-exploits-4.md](advanced-exploits-4.md#mmapmunmap-size-mismatch-uaf-for-thread-stack-overlap-0ctf-2017)。

### strcspn 间接空字节注入
`strcspn(buf, "\r\n")` + 空字节写入会在注入的换行符处截断字符串。绕过 CGI 的空字节过滤以实现路径遍历。见 [advanced-exploits-4.md](advanced-exploits-4.md#strcspn-as-indirect-null-byte-injection-bsidessf-2017)。

### 利用 system() 作为合法调用目标绕过 Windows CFG
**模式：** Windows CFG 会校验间接调用目标，但 msvcrt 中的 `system()` 属于合法的 API 入口点，能够通过校验。将函数指针覆盖为 `system()`，在参数中用逗号代替空格以绕过输入过滤。见 [advanced-exploits-4.md](advanced-exploits-4.md#windows-cfg-bypass-using-system-as-valid-call-target-insomnihack-2017)。

### 带计时侧信道的 4 字节 shellcode
**模式：** 二进制在 4096 次迭代的循环中只执行用户 shellcode 的 4 个字节。被调用者保存寄存器（r12-r15）在各次迭代间保持不变，从而可以逐步构建状态。4096 次循环放大计时差异，实现可靠的侧信道测量。见 [advanced-exploits-3.md](advanced-exploits-3.md#4-byte-shellcode-with-timing-side-channel-via-persistent-registers-google-ctf-2017)。

### CRC Oracle 作为任意读原语
**模式：** CRC 在单字节上是双射的。溢出指针以控制 CRC 输入地址，预先计算所有 256 个单字节 CRC，然后反向查表即可读取任意内存的每个字节。串联读取以泄露 GOT、libc、栈和 canary。见 [advanced-exploits-3.md](advanced-exploits-3.md#crc-oracle-as-arbitrary-read-primitive-asis-ctf-2017)。

### UTF-8 大小写转换缓冲区溢出
**模式：** Unicode 大小写转换可能扩展字符的字节长度（例如 2 字节 UTF-8 在转大写后变为 4 字节）。如果缓冲区按输入长度分配，变长的输出就会溢出。影响 GLib `g_utf8_strup()`、ICU 及类似函数。见 [advanced-exploits-3.md](advanced-exploits-3.md#utf-8-case-conversion-buffer-overflow-hitb-ctf-2017)。

## 常用命令

`checksec`、`one_gadget`、`ropper`、`ROPgadget`、`seccomp-tools dump`、`strings libc | grep GLIBC`。完整命令列表和 pwntools 模板见 [rop-advanced.md](rop-advanced.md)。
