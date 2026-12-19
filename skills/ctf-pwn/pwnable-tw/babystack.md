---
tags:
  - information-leak
  - brute-force-oracle
  - stack-buffer-overflow
  - rop
platform: pwnable.tw
points: 250
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "一个使用 strncmp 的密码验证预言机能够逐字节恢复栈 canary 和随机密码，从而允许栈缓冲区溢出进入 ROP 链。"
proof-of-concept: no
---

# BabyStack — pwnable.tw (250 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10205`
>
> Flag: `FLAG{Its_juS7_a_st4ck0v3rfl0w}`

## 挑战概述

一个带完整保护机制的 stripped x86-64 PIE 二进制，链接 glibc 2.23。程序实现了一个简单的登录/登出菜单，密码为从 `/dev/urandom` 读取的 16 字节随机值。该密码还充当自定义的 "canary" — 它必须保持完整，程序才能执行 `return` 从 `main` 干净退出（通过对 mmap 备份执行 `memcmp` 来检查）。两个辅助函数（`Login` 和 `Copy`）共享同一栈帧位置，从而启用了基于 `strcpy` 的溢出。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT not writable
  Stack:    Canary found         # custom canary, not glibc __stack_chk
  NX:       NX enabled
  PIE:      PIE enabled
  FORTIFY:  Enabled
```

## 程序逻辑

### `main` 栈帧（`sub rsp, 0x60`）

| 相对 rbp 的偏移 | 字段 | 大小 |
|------------------|-------|------|
| `rbp-0x60` | `copy_dest` — Copy 通过 `strcpy` 写入此处 | 64 字节 |
| `rbp-0x20` | `password` — 来自 `/dev/urandom` 的 16 个随机字节 | 16 字节 |
| `rbp-0x10` | `choice` — 菜单输入缓冲区 | 16 字节 |
| `rbp+0x00` | 保存的 rbp | 8 字节 |
| `rbp+0x08` | **返回地址**（指向 `__libc_start_main`） | 8 字节 |

从 `copy_dest` 到返回地址的距离：**0x68 = 104 字节**。

### 菜单

```c
while (1) {
    __read_chk(0, choice, 16, 16);
    switch (choice[0]) {
        case '1':
            if (logged_in) logged_in = 0;   // logout
            else Login(password);            // authenticate
            break;
        case '2':
            if (logged_in) {
                if (memcmp(password, mmap_backup, 16) == 0) {
                    eax = 0; return;         // clean exit — triggers ret
                } else __stack_chk_fail();   // password tampered
            } else exit(0);
            break;
        case '3':
            if (logged_in) Copy(copy_dest);  // magic copy
            break;
    }
}
```

### `Login(passwd)` — `sub rsp, 0x90`，缓冲区位于 `Login_rbp-0x80`

```c
printf("Your passowrd :");
my_read(buf, 0x7f);                          // read up to 127 bytes
if (strncmp(buf, passwd, strlen(buf)) == 0)
    logged_in = 1;                            // "Login Success !"
```

### `Copy(dst)` — `sub rsp, 0x90`，缓冲区位于 `Copy_rbp-0x80`

```c
printf("Copy :");
my_read(buf, 0x3f);                          // read up to 63 bytes
strcpy(dst, buf);                             // dst = main's rbp-0x60
puts("It is magic copy !");
```

### `my_read(buf, n)`

```c
r = read(0, buf, n);
if (buf[r-1] == '\n') buf[r-1] = '\0';       // NUL-terminates ONLY if last byte is '\n'
```

**关键：** `Login` 和 `Copy` 由 `main` 在相同的调用深度调用 → 它们的局部缓冲区（`rbp-0x80`）占用**完全相同的栈内存**。

## 漏洞

### V1 — `strncmp` 配合 `strlen(input)` — 密码预言机 / 认证绕过

**根本原因：** `Login` 使用 `strncmp(buf, passwd, strlen(buf))` 将用户提供的缓冲区与密码进行比较。比较长度由攻击者控制。

```c
strncmp(buf, passwd, strlen(buf))
```

**认证绕过：** 发送 `\x00`（空字符串，`strlen == 0`）→ `strncmp(..., 0) == 0` → Login Success。这就在不知道密码的情况下设置了 `logged_in = 1`。

**逐字节预言机：** 发送 `known_prefix + guess_byte + \x00` 会使 `strncmp` 恰好比较 `len(prefix)+1` 个字节。"Login Success" 意味着猜测字节匹配 → 逐字节暴力破解 16 字节密码（每字节平均约 128 次尝试，总共约 2048 次查询）。

### V2 — 通过共享栈帧的 `strcpy` 溢出

**根本原因：** `Login` 和 `Copy` 共享同一个栈缓冲区位置。`Login` 最多可向缓冲区写入 127 字节，但 `Copy` 只通过 `my_read` 向其中读取 63 字节。当 `Copy` 随后调用 `strcpy(dst, buf)` 时，它从共享缓冲区复制 — 但 `strcpy` 只在 NUL 处停止。如果 `Login` 之前用非 NUL 数据填充了字节 63–126，那么 `strcpy` 会复制**远超 63 字节**的数据，溢出到 `main` 的密码槽、保存的 rbp 以及返回地址。

```text
Login fills: buf[0..126]  (127 bytes, no NUL at end if no '\n')
Copy reads:  buf[0..62]   (63 bytes, overwrites only first 63)
strcpy:      copies buf[0..NUL) → main's copy_dest (rbp-0x60)
             continues past 63 bytes using Login's leftover data
             → overwrites password (rbp-0x20) and return address (rbp+0x08)
```

**影响：** 完全控制 main 的返回地址（距 `copy_dest` 偏移 0x68）。密码槽（偏移 0x40）必须恢复为原值，才能在退出时通过 `memcmp` 检查。

### V3 — 栈上的 libc 指针残留

**根本原因：** 在 `Copy` 调用 `strcpy` 和 `puts` 之后，libc 内部函数调用会在栈帧上留下返回地址和其他 libc 指针。由于 `Login` 和 `Copy` 共享同一帧，后续的 `Login` 调用可以在缓冲区内的已知偏移处观察到这些残留的 libc 指针。

**影响：** 首先通过溢出用已知的非 NUL 字节（例如 `'C'*8`）覆盖密码槽，然后使用预言机暴力破解后续的 6 个字节，攻击者即可恢复出一个 libc 地址。泄露的值通常是 `_IO_file_setbuf+9` 或 `_IO_file_overflow+235`（距 libc 基址偏移 `0x78439` 或 `0x7a81b`）。

## 利用路径

所有解法共享相同的基础原语：V1（预言机）用于泄露，V2（strcpy 溢出）用于控制。它们的不同之处在于泄露什么以及用什么覆盖返回地址。

---

### 路径 A — 泄露密码 + 泄露 libc + One-Gadget（最常见）

**使用者：** 解法 8、370、821、3498、7905、25572、34817、38891 以及更多

1. **通过 `strncmp` 预言机暴力破解 16 字节密码**。如果任一字节为 `\x00`，重新连接（新的随机密码）。

2. **泄露 libc 地址：**
   - `Login` 传入 `\x00 + 'A'*63 + 'A'*8`（无换行）→ 填充超过 63 字节的缓冲区。首字节 `\x00` 绕过认证（`strlen == 0` → 成功，`logged_in = 1`）。
   - `Copy` 传入任意短输入 → `strcpy` 将整个缓冲区复制到 `main` 的 `copy_dest`。来自共享栈帧的残留 libc 指针覆盖了密码槽。
   - 切换登出（`'1'`），然后暴力破解新的 "密码" 字节 — 这些字节现在是 libc 指针。
   - `leaked - 0x78439 = libc_base`（或根据运行时为 `leaked - 0x7a81b`）。

3. **覆盖返回地址：**
   - `Login` 传入 `\x00 + 'A'*63 + password + 'B'*24 + p64(one_gadget)`（无换行）。
   - `Copy` → `strcpy` 溢出 `copy_dest`，在偏移 0x40 处恢复密码，并将 `one_gadget` 放到偏移 0x68（返回地址）。

4. **触发：** 发送 `'2'` → `memcmp` 通过（密码已恢复）→ `mov eax, 0; leave; ret` → 跳转到 one_gadget。由于 `eax == 0`（由 memcmp 返回设置），`rax == NULL` 约束得到满足。

**One-gadget 偏移（glibc 2.23）：**
```python
0x45216   # rax == NULL (preferred — satisfied by memcmp eax=0)
0x4526a   # [rsp+0x30] == NULL
0xef6c4   # [rsp+0x50] == NULL
0xf0567   # [rsp+0x70] == NULL
```

**可靠性：** 每个连接约 94%。仅当随机密码包含 NUL 字节时失败（约 6% 概率），因为 `strcpy` 在 NUL 处停止，无法将其恢复。

---

### 路径 B — 泄露密码 + 泄露 PIE 基址 + ROP 链

**使用者：** 解法 59、278、533、2605、9952、10128、13019

此变体额外泄露 PIE 基址，以使用二进制中的 gadget 构建 ROP 链：

1. **暴力破解密码**（与路径 A 相同）。

2. **泄露 PIE 基址：** 密码之后（`copy_dest` 中偏移 0x40），`main_rbp-0x10` 处的下一个栈槽包含 `__libc_csu_init`（PIE 地址 `0x1060`）。使用溢出 + 预言机读取密码之后的 6 字节 → `PIE_base = leaked - 0x1060`。

3. **第一次溢出 → ret 到 `read_n`：** 用二进制中的 `my_read` gadget（`PIE+0xca0`）覆盖返回地址。当 main 返回时，它会调用 `my_read`，参数为当时碰巧的 `rdi`/`rsi`，从而启用一次**更大的第二次栈溢出**，可携带任意字节（不受 `strcpy` 的 NUL 限制）。

4. **第二次溢出 → 完整 ROP：**
   - `pop rdi; ret` + GOT 项 + `puts@plt` → 运行时泄露 libc。
   - `pop rdi; ret` + `"/bin/sh"` + `system` → shell。
   - 或将栈迁移到 BSS，链接 `read` 以进行第三次 payload。

**优点：** 可以在 ROP 链中写入 NUL 字节（第二次溢出使用 `read`，而非 `strcpy`）。可以使用 `system("/bin/sh")` 而不是受 one-gadget 约束。

**缺点：** 需要 PIE 泄露（约多 2048 次预言机查询），需要两次返回 main 的循环（如果 main 重新启动，第二轮需要重新泄露密码），更复杂。

---

### 路径 C — 泄露密码 + Libc 泄露 + 通过 Choice 缓冲区调用 `system`

**使用者：** 解法 331、821（变体）

一种更简单的变体，避免 one-gadget 约束：

1. **密码 + libc 泄露**（与路径 A 相同）。
2. **用 `system` 覆盖返回地址。**
3. **用 `'2;sh;\x00'` 作为菜单选项触发** — 16 字节的 choice 缓冲区以 `'2'` 开头（触发退出路径），但同一缓冲区在 `choice+2` 处包含 `"sh"`。由于 `system` 接收的 `rdi` 指向栈上的 choice 缓冲区区域，因此它会执行 `system("sh")`。

**注意：** 这很脆弱 — `rdi` 必须指向包含 `"sh"` 的正确栈位置。某些解法使用 `"2;bash\x00"` 或 `"2;/bin/sh;"`。

---

### 路径 D — 通过增量写入实现 NUL 字节安全的 ROP

**使用者：** 解法 278、9952

包含 NUL 字节的地址无法通过 `strcpy` 一次性写入。此方法增量地写入 ROP 链：

1. 对于目标 ROP payload 中的每个 NUL 字节，在单独的 `Login+Copy` 循环中写入该 NUL **之后**的所有内容。每个循环将一个以 NUL 结尾的字符串放在不同的偏移处。
2. 从高到低处理 NUL 位置，多轮逐步构建完整 payload。
3. 最后恢复密码并触发返回。

这允许不受 NUL 字节限制的任意 ROP 链。

## 关键观察

### 栈布局 — Login/Copy 共享缓冲区

```text
             Login/Copy frame               main frame
             ┌──────────────┐          ┌──────────────────┐
rbp-0x80     │ buf[0..126]  │          │                  │
             │  (Login: 127)│          │ copy_dest[0..63] │ rbp-0x60
             │  (Copy:   63)│          │                  │
             │              │          │ password[0..15]  │ rbp-0x20
             │              │          │ choice[0..15]    │ rbp-0x10
             └──────────────┘          │ saved rbp        │ rbp+0x00
                                       │ return address   │ rbp+0x08
                                       └──────────────────┘
```

Login 的 `buf[0..62]` 映射到 `copy_dest[0..62]`（在 `strcpy` 之后）。
Login 的 `buf[63..78]` 映射到 `copy_dest[63..78]` = 密码槽及其之后。
Login 的 `buf[79..103]` 映射到保存的 rbp 和返回地址区域。

### 预言机交互协议

菜单通过 `__read_chk(0, choice, 16, 16)` 精确读取 16 字节。通过在一个 TCP 段中发送 `"1" + 15_pad_bytes + password_guess` 可以实现流水线化。Login 的 `my_read` 会贪婪地读取最多 127 字节，因此将主体填充到恰好 127 字节可为每次查询自行划定边界。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 密码预言机（逐字节） | V1：`strncmp` + `strlen(input)` | 确定性（约 2048 次查询） |
| 认证绕过（空字符串） | V1：`strlen("\x00") == 0` | 确定性 |
| 通过 `strcpy` 的栈溢出 | V2：共享帧 + `strcpy` 越过 63 字节 | 确定性（payload 中无 NUL） |
| libc 泄露（残留指针） | V3：共享帧 + 溢出 + 预言机 | 确定性 |
| PIE 泄露（可选） | V3：更深的溢出 + 预言机 | 确定性 |
| 返回地址覆盖 | V2：`copy_dest + 0x68 = ret addr` | 确定性 |
| `memcmp` 绕过 | 在 `copy_dest + 0x40` 处恢复密码 | 若密码含 NUL 则失败（约 6%） |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
# Libc leak offsets (residual pointer on stack)
_IO_file_setbuf_plus_9  = 0x78439    # common in direct process
_IO_file_overflow_plus_235 = 0x7a81b # common under fork-server/socat

# Gadgets
one_gadget_rax_null  = 0x45216   # rax == NULL (best — memcmp sets eax=0)
one_gadget_rsp30     = 0x4526a   # [rsp+0x30] == NULL
one_gadget_rsp50     = 0xef6c4   # [rsp+0x50] == NULL
one_gadget_rsp70     = 0xf0567   # [rsp+0x70] == NULL
system               = 0x45390
bin_sh               = 0x18c177
__libc_start_main    = 0x20740
puts                 = 0x6f690

# PIE offsets (if PIE leak used)
__libc_csu_init      = 0x1060
main                 = 0xecf
my_read              = 0xca0
puts_plt             = 0xae0
pop_rdi_ret          = 0x10c3
pop_rsi_r15_ret      = 0x10c1
```

## 解法 Write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `8.md` | A | 密码预言机 → libc 泄露 → one_gadget | 干净的 Python，注释详尽 |
| `59.md` | B | 密码 + PIE 预言机 → ret-to-read → ROP | 两阶段 ROP；栈迁移到 BSS |
| `278.md` | B + D | PIE 泄露 → 增量式 NUL 安全 ROP → puts 泄露 | Ruby；处理 ROP 链中的 NUL 字节 |
| `331.md` | C | 密码 → libc → 通过 choice 缓冲区调用 `system` | 使用 `"2;bash\x00"` 作为 choice 触发 system |
| `370.md` | A | 密码 → libc → one_gadget (0xf0567) | 也泄露 PIE 但使用 one_gadget |
| `533.md` | B | PIE 泄露 → ret-to-read → `execve` ROP | 通过 ROP 完成完整 `execve` 调用 |
| `821.md` | A | 流水线化预言机 → libc → `system` | 批量查询以提升速度 |
| `2605.md` | B | PIE + 栈泄露 → ret-to-read → one_gadget | 泄露栈地址用于迁移 |
| `3498.md` | A | 密码 → libc → one_gadget (0xf0567) | 简洁；使用 `flat()` 构造 payload |
| `7905.md` | A | 密码 → libc → one_gadget (0x45216) | 最详尽的 writeup；完整中文分析 |
| `9952.md` | B + D | PIE → 增量写入 → puts 泄露 → ROP | `build_rop` 处理无 NUL 写入 |
| `10128.md` | B | PIE + 栈 → ret-to-read → 栈迁移 | 使用 `pop rsp` gadget |
| `25572.md` | A | 密码 → libc → one_gadget | 详尽的 taintedbits.com writeup |
| `34817.md` | A | 密码 → libc（`_IO_file_setbuf+9`）→ one_gadget | 干净的 Python3 |
| `38891.md` | A | 密码 → libc → one_gadget (0x45216) | 极简代码 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用利用脚本（纯 socket，无 pwntools） |
| `desc.txt` | 挑战描述 |
| `artifacts/babystack` | 原始挑战二进制（stripped PIE ELF） |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `solution/*.md` | 社区 write-up（132 个解法） |
