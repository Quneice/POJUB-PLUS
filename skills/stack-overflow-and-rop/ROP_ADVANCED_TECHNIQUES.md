# 高级 ROP 技术 — BROP、部分覆盖、JOP、COP

> **AI LOAD INSTRUCTION**：当你需要盲 ROP（Blind ROP）方法论、用于绕过 ASLR 的 ret2vdso、用于绕过 PIE 的部分覆盖，或替代的代码复用范式（JOP/COP）时加载本文件。假定主文件 [SKILL.md](./SKILL.md) 已加载，以获取基础 ROP、ret2csu、ret2dlresolve 和 SROP。

---

## 1. 盲 ROP（BROP）

在**无法访问二进制文件**的情况下利用远程栈溢出。需要一个会 fork 的服务（canary 和 ASLR 布局在崩溃间保持不变）。

### BROP 攻击阶段

| 阶段 | 目标 | 方法 |
|---|---|---|
| 1. 栈读取 | 确定缓冲区偏移 + canary | 逐字节暴力枚举（子进程崩溃 = 字节错误） |
| 2. 寻找 stop gadget | 不会导致崩溃的地址 | 扫描代码段寻找跳入有效代码的 `ret`（例如无限循环、`sleep`） |
| 3. 寻找 BROP gadget | `__libc_csu_init` gadget | 扫描 6-pop 模式：探测地址，若在 6 次 pop+ret 后崩溃 → BROP gadget |
| 4. 寻找 puts/write PLT | 用于泄露内存的函数 | 探测 PLT 条目：将 RDI 设为已知可读地址，调用候选函数，检查是否有输出 |
| 5. dump 二进制 | 泄露 .text、.got、.dynamic | 使用 puts(addr) 逐页从内存读取二进制 |
| 6. 标准 ROP | 用泄露的二进制构建利用 | 对 dump 出的二进制运行 ROPgadget，ret2libc |

### BROP Gadget 识别

`__libc_csu_init` 尾部弹出 6 个寄存器然后返回。探测：

```
[overflow][canary][saved_rbp][candidate_addr][A][A][A][A][A][A][stop_gadget]
                                              rbx rbp r12 r13 r14 r15
```

如果进程存活（到达 stop gadget）→ 候选地址是 6-pop gadget（高概率 = BROP gadget）。

### Trap Gadget 与 Stop Gadget

- **Stop gadget**：使进程挂起或可预测地响应（不崩溃）的地址
- **Trap gadget**：导致崩溃的地址（0x0、未映射页）—— 用作探测终止符

### PLT 识别

PLT 条目按固定 16 字节间隔排列。探测：将 RDI 设为已知可读地址，遍历 PLT 基址 + N*16，检查 socket 上是否出现输出 → 找到 puts/write。

---

## 2. ret2vdso（32 位 ASLR 绕过）

vDSO（virtual Dynamic Shared Object）是一个由内核映射的页，包含优化的系统调用桩。在 **32 位 Linux 内核 < 3.18** 上，vDSO 被映射到**固定地址**或熵较低的地址。

### 攻击方法

1. 在 vDSO 中定位 `sigreturn` gadget（固定地址或可暴力枚举的地址）
2. 通过 vDSO 的 sigreturn 使用 SROP 设置所有寄存器
3. 通过系统调用执行 `execve("/bin/sh", 0, 0)`

| 内核版本 | vDSO ASLR | 熵 |
|---|---|---|
| < 2.6.18（32 位） | 固定在 0xffffe000 | 无 |
| 2.6.18–3.17（32 位） | 1 页随机化 | ~8 位（256 个位置） |
| ≥ 3.18（32 位） | 完整 ASLR | 与 mmap 相同 |
| 64 位 | 始终随机化 | 完整 ASLR |

**现代相关性**：仅限于旧式 32 位系统。在 64 位上，vDSO 完全随机化。

---

## 3. 部分覆盖（PIE 绕过）

启用 PIE 时，代码基址随机化，但**低 12 位**（页内偏移）始终固定。仅覆盖返回地址的最低 1–2 个字节，即可将执行重定向到同一页内或相邻页。

### 技术

```
Original return address: 0x5555555551?? (last 12 bits = 0x1??, fixed)
Overwrite last 2 bytes:  0x555555551234 → redirect to offset 0x1234 in binary

If only last byte overwritten (no null terminator issue):
  Only 4 bits unknown (nibble brute-force = 16 attempts)
If last 2 bytes overwritten:
  Only 4 bits unknown (page alignment) = 16 attempts
```

### 何时使用

| 场景 | 技术 |
|---|---|
| PIE + 无信息泄露 | 部分覆盖返回地址的低字节 |
| PIE + 单字节溢出 | 覆盖保存的 RBP 低字节 → 帧错位 → 二次泄露 |
| PIE + 格式化字符串 | 先泄露完整 PIE 基址（优于部分覆盖） |

### 实践注意事项

- 地址中的空字节：64 位地址的高字节通常包含 `\x00`，这会使基于溢出的覆盖自然地写入空终止符
- 概率：部分覆盖的成功取决于未知的半字节（每次尝试 1/16）
- 如果进程以相同布局重启，可结合基于 fork 的暴力枚举

---

## 4. JOP — 面向跳转的编程（Jump-Oriented Programming）

ROP 的替代方案，使用间接 `jmp` 指令而非 `ret`。

### Dispatcher Gadget 模式

```nasm
; Dispatcher: advances a "virtual PC" table and jumps to next gadget
add rax, 8       ; advance table pointer
jmp [rax]        ; jump to next functional gadget
```

每个功能 gadget 以 `jmp [rax]`（或等价指令）结尾，以返回 dispatcher。

### JOP Gadget 类型

| 类型 | 示例 | 用途 |
|---|---|---|
| Dispatcher | `add rax, 8; jmp [rax]` | 序列控制 |
| Functional | `pop rdi; jmp [rax]` | 寄存器设置 |
| Initializer | 将 RAX 设为调度表地址 | 引导 |

### JOP 何时重要

- **CET/Shadow Stack**：Intel CET 用影子栈验证 `ret` —— ROP 返回会失败，但 `jmp` gadget 不受影子栈检查（不过 IBT 可能限制间接跳转）
- 有些二进制拥有大量 `jmp` gadget 但很少 `ret` gadget

---

## 5. COP — 面向调用的编程（Call-Oriented Programming）

使用间接 `call` 指令。每个 gadget 以 `call [reg]` 结尾以链式调用下一个。

```nasm
; Example COP gadget
mov rdi, rbx
call [rax + 0x10]   ; chains to next gadget via function pointer table
```

### COP vs ROP vs JOP 对比

| 方面 | ROP | JOP | COP |
|---|---|---|---|
| 链式机制 | `ret` | `jmp [reg]` | `call [reg]` |
| 栈消耗 | 是（RSP 前进） | 否（基于表） | 是（压入返回地址） |
| CET 影子栈 | 被阻止 | 不直接被阻止 | 部分被阻止（IBT） |
| Gadget 可用性 | 最常见 | 中等 | 最少见 |
| 复杂度 | 低 | 高（需要 dispatcher） | 高 |

---

## 6. 基于栈的 ORW（open-read-write）

当 `execve` 被 seccomp 阻止但允许 `open`/`read`/`write` 时，构建 ROP 链读取 flag 文件。

### ORW 的 x86-64 系统调用号

| 系统调用 | 编号 | 参数 |
|---|---|---|
| `open`（或 `openat`） | 2（257） | RDI=path、RSI=flags、RDX=mode |
| `read` | 0 | RDI=fd、RSI=buf、RDX=count |
| `write` | 1 | RDI=fd(1)、RSI=buf、RDX=count |

```python
# ORW ROP chain skeleton
rop = b''
# open("flag", O_RDONLY)
rop += p64(pop_rdi) + p64(flag_str_addr)
rop += p64(pop_rsi_r15) + p64(0) + p64(0)
rop += p64(pop_rax) + p64(2) + p64(syscall_ret)
# read(fd=3, buf, 0x100)
rop += p64(pop_rdi) + p64(3)
rop += p64(pop_rsi_r15) + p64(buf_addr) + p64(0)
rop += p64(pop_rdx) + p64(0x100)
rop += p64(pop_rax) + p64(0) + p64(syscall_ret)
# write(1, buf, 0x100)
rop += p64(pop_rdi) + p64(1)
rop += p64(pop_rsi_r15) + p64(buf_addr) + p64(0)
rop += p64(pop_rdx) + p64(0x100)
rop += p64(pop_rax) + p64(1) + p64(syscall_ret)
```

---

## 7. ret2csu 扩展模式

### 变体：使用 csu_init 间接调用 GOT

```python
csu_pop = elf_base + 0x40123a  # pop rbx..r15; ret
csu_call = elf_base + 0x401220 # mov rdx,r13; mov rsi,r14; mov edi,r15d; call [r12+rbx*8]

payload = b'A' * offset
payload += p64(csu_pop)
payload += p64(0)             # rbx = 0
payload += p64(1)             # rbp = 1 (skip loop)
payload += p64(elf.got['write'])  # r12 → call *GOT[write]
payload += p64(8)             # r13 → rdx = 8 (count)
payload += p64(elf.got['puts'])   # r14 → rsi = GOT[puts] (leak)
payload += p64(1)             # r15 → edi = 1 (stdout)
payload += p64(csu_call)
payload += b'A' * 56          # padding for 7 pops after call
payload += p64(main_addr)     # return to main
```

### ret2csu 何时失效

- **启用 PIE**：csu gadget 地址未知（需要先泄露）
- **静态二进制**：可能不存在 `__libc_csu_init` → 回退到 SROP
- **仅设置 `edi`**：r15d → edi（32 位零扩展），无法设置完整的 64 位 RDI → 若可用，使用补充的 `pop rdi`

---

## 8. 架构特定说明

### ARM ROP

| 方面 | ARM32 | AArch64 |
|---|---|---|
| 返回寄存器 | LR (R14) | LR (X30) |
| 关键 gadget | `pop {r0-r3, pc}` | `ldp x29, x30, [sp]; ret` |
| 系统调用 | `svc #0` | `svc #0` |
| NOP sled | `mov r0, r0` (0xe1a00000) | `nop` (0xd503201f) |
| Thumb 模式 | 混合 ARM/Thumb gadget | 不适用（仅 A64） |

### MIPS ROP

- 默认无 NX（许多 MIPS 设备上栈可执行）→ shellcode 通常可行
- 分支延迟槽：分支后的指令总会执行
- Gadget：`jalr $t9`，用 `$a0`–`$a3` 传递参数
- 缓存一致性：在写入和执行之间可能需要 `sleep(1)` 以刷新 I-cache

---

## 9. 工具链速查表

```bash
# Find specific gadgets
ROPgadget --binary ./pwn --only "pop|ret" | grep rdi
ropper -f ./pwn --search "pop rdi; ret"

# Auto-generate chain
ROPgadget --binary ./pwn --ropchain

# Find one_gadget constraints
one_gadget ./libc.so.6 -l 2  # level 2 = more results, looser constraints

# Verify gadget in GDB
gdb ./pwn -ex "x/3i 0x401234"

# pwntools template
pwn template --host remote.ctf --port 1337 ./pwn > exploit.py
```
