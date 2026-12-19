---
tags:
  - canary-bypass
  - stack-buffer-overflow
  - ret2libc
platform: pwnable.tw
points: 300
arch: i386
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "向 scanf 发送非数字输入会跳过数组槽位赋值而不写入，在排序过程中绕过栈 canary，从而实现 ret2libc。"
proof-of-concept: no
---

# dubblesort — pwnable.tw (300 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10101`
>
> Flag: `FLAG{Dubo_duBo_dub0_s0rttttttt}`

## 挑战概览

一个 32 位冒泡排序程序（i386，Full RELRO、PIE、NX、Stack Canary、FORTIFY），基于 glibc 2.23 构建。它读取一个名字，询问要排序多少个无符号整数，把它们读入一个固定大小的栈缓冲区，进行冒泡排序，并打印结果。

```bash
checksec:
  Arch:     i386-32-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
  FORTIFY:  Enabled
```

## 程序逻辑（反编译）

```c
int main() {
    unsigned int canary = __readgsdword(0x14u);
    unsigned int count;                     // [esp+0x18]
    int array[24];                          // [esp+0x1c] — 0x60 bytes
    char name_buf[0x40];                    // [esp+0x3c] — overlaps array!
    // canary at [esp+0x7c] == array[24]

    printf("What your name :");
    read(0, name_buf, 0x40);               // V1: no NUL terminator
    printf("Hello %s,...");                 // leaks uninitialized stack data

    scanf("%u", &count);                    // no upper-bound check
    for (i = 0; i < count; i++) {           // V2: writes past array[24]
        printf("Enter the %d number : ");
        scanf("%u", &array[i]);             // V3: non-numeric input skips write
    }
    bubble_sort(array, count);
    // print sorted results...
}
```

**关键栈布局**（相对 `esp` 的偏移）：

| 偏移 | 内容 |
|--------|---------|
| `0x1c` | `array[0]` |
| `0x3c` | `name_buf`（与 `array[8]`..`array[23]` 重叠） |
| `0x7c` | 栈 canary = `array[24]` |
| `0x80`–`0x98` | 保存的寄存器 / 填充（7 个 dword） = `array[25]`..`array[31]` |
| `0x9c` | **保存的返回地址** = `array[32]` |
| `0xa0` | 返回目标的第一个参数 = `array[33]` |

## 漏洞

### V1 — 未初始化的 name 缓冲区泄露 libc 地址

**根本原因：** `read(0, name_buf, 0x40)` 不会对输入做 NUL 终止。位于 `esp+0x3c` 的 name 缓冲区与栈上的某片区域重叠，那里 `esp+0x54`（= `name_buf+0x18`，= `array[14]`）处放着一个 libc 数据段指针。该指针等于 `libc_base + 0x1b0000`（libc 的 `.got.plt` / RW 段起始处），它按页对齐，因此低字节始终是 `0x00`。

```c
read(0, &buf, 0x40u);                    // does NOT append NUL
__printf_chk(1, "Hello %s,...");          // %s reads until NUL → leaks past input
```

**触发方式：** 发送恰好 24–28 字节的填充（例如 `"A"*24` 加换行，或 `"A"*28`）。`\n` 或填充会覆盖 `0x00` 低字节。`printf("%s")` 于是穿过填充继续打印到该 libc 指针的高 3 个字节。

**影响：** 泄露 `libc_base + 0x1b0000` 的高 3 个字节。由于低字节已知（`0x00`），可以重建完整指针 → 计算 `libc_base`。

```python
# Typical leak code from solutions
r.send(b"A" * 24 + b"\n")
r.recvuntil(b"A" * 24 + b"\n")
libc_leak = u32(b"\x00" + r.recv(3))   # restore known 0x00 low byte
libc_base = libc_leak - 0x1b0000
```

**变体（28 字节泄露）：** 有些解法发送 28 字节（`"A"*28`），在 `name_buf+0x1c` 读取完整的 4 字节 dword。这会泄露另一个 libc 指针（`libc_base + 0x1ae244`，即 `__libc_start_main` 返回路径）。两种做法都可行。

### V2 — 无界数组写入（栈缓冲区溢出）

**根本原因：** `count` 变量没有上界检查。程序把 `count` 个无符号整数读入 `array[24]`，没有任何边界校验，因此可以越过 24 元素的缓冲区，写入 canary、保存的寄存器、返回地址乃至更远的地方。

```c
scanf("%u", &count);           // user controls count, no max check
for (i = 0; i < count; i++)
    scanf("%u", &array[i]);    // writes to array[0]..array[count-1]
```

**影响：** 直接的栈缓冲区溢出。当 `count >= 35` 时，攻击者可以覆盖：
- `array[24]` = 栈 canary
- `array[25]`–`array[31]` = 保存的寄存器 / 填充
- `array[32]` = **返回地址**
- `array[33]` = 被调用函数的第一个参数
- `array[34]` = 第二个参数 / 后续链

### V3 — `scanf("%u")` 通过非数字输入绕过 Canary

**根本原因：** 当 `scanf("%u", &dst)` 遇到不是合法无符号整数的输入（如 `"+"`、`"-"`、`"a"`、`"nope"`）时，它**不会写入**目标就返回。栈上原有的值（canary）得以保留。

```c
// When user inputs "+" for array[24]:
scanf("%u", &array[24]);  // scanf returns 0, array[24] unchanged
// The real canary at this position survives!
```

**影响：** 攻击者可以通过发送非数字字符串来跳过对 `array[24]` 处 canary 的覆盖。函数末尾的 canary 检查得以通过。

**注意：** `"+"` 和 `"-"` 是最干净的选择 —— 它们会从输入流中被消耗（不像 `"a"` 那样留在缓冲区里，可能导致后续 `scanf` 调用无限循环）。

### V4 — 冒泡排序对 payload 的约束

**不是漏洞**，但是关键的利用约束。所有数字写入后，数组会按升序进行冒泡排序（无符号比较）。payload 必须精心构造，使排序后各值落到正确的栈位置：

- `array[0]`–`array[23]`：必须 ≤ canary（用 `0` 或小值填充）
- `array[24]`：canary（通过 V3 保留，必须留在原位）
- `array[25]`–`array[31]`：必须 ≥ canary 且 ≤ `system` 地址
- `array[32]`：`system` 地址（返回地址）
- `array[33]`+：`"/bin/sh"` 地址（参数）

由于 `system` 和 `"/bin/sh"` 都位于 `0xf7xxxxxx` 范围，而 `canary` 是随机的，排序顺序通常是：`{zeros} < canary < system < bin_sh`。这在大约 97% 的情况下有效。约 3% 的失败情形是 `canary > bin_sh`，导致值排序错误。

## 利用路径 —— 通过栈溢出 + Canary 绕过实现 ret2libc

**使用者：** 全部 168 篇解法（一致思路，仅有细微差异）

**步骤：**

1. **泄露 libc 基址（V1）：** 发送 24–28 个 `'A'` 字节作为名字。`printf("%s")` 越过输入泄露栈上的 libc 数据段指针。掩码处理并减去 `0x1b0000` 得到 `libc_base`。

2. **计算地址：**
   ```python
   system  = libc_base + 0x3a940
   bin_sh  = libc_base + 0x158e8b
   ```

3. **请求 35 个数字（V2）：** 这样有足够多的槽位越过 canary 和返回地址。

4. **填充能通过冒泡排序的 payload：**
   - 索引 0–23：`0`（小值，会排到最底部）
   - 索引 24：`"+"` —— 通过 V3 绕过 canary
   - 索引 25–33：`system` 地址（9 份副本确保排序后覆盖索引 32 处的返回地址）
   - 索引 34：`"/bin/sh"` 地址（`system()` 的参数）

5. **排序后的栈布局：**
```text
   [0, 0, ..., 0, canary, system, system, ..., system, bin_sh]
    ^--- 24 ---^   ^24     ^--- indices 25..33 ---^     ^34
```
   main 返回 → `system("/bin/sh")` → shell。

**可靠性：** 每个连接约 97%（仅当随机 canary > `"/bin/sh"` 地址导致错误排序时失败）。

### 各解法的差异

| 差异 | 解法 | 描述 |
|-----------|-----------|-------------|
| **24 字节 name 泄露** | 约 60% | 发送 `"A"*24`，泄露 `\n` 后的 3 个字节，用 `\x00` 低字节重建。偏移 `0x1b0000`。 |
| **28 字节 name 泄露** | 约 30% | 发送 `"A"*28`，在另一偏移处泄露完整 4 字节 dword。偏移 `0x1ae244`。 |
| **用 `"+"` 跳过 Canary** | 约 80% | 最流行；能被 `scanf` 干净地消耗。 |
| **用 `"-"` 跳过 Canary** | 约 10% | 机制与 `"+"` 相同。 |
| **用 `"a"`/`"nope"` 跳过 Canary** | 约 10% | 可行，但可能在输入缓冲区留下字符。 |
| **两轮利用** | 解法 1384、13484 | 第一轮：溢出为 `main` 地址 + `"+"`，从排序输出中泄露 canary。第二轮：用已知 canary 精确放置。更复杂，无实际优势。 |
| **PIE 泄露** | 解法 1384、13060 | 28 字节 name 还会泄露 `name_buf+0x20` 处的二进制地址。用于计算 `main` 以进行两轮方法。 |
| **填充模式：9×system + bin_sh** | 约 70% | 最常见；复制 system 以覆盖索引 25–33。 |
| **填充模式：8×system + 2×bin_sh** | 约 20% | 额外加入 `bin_sh` 增加安全性。 |
| **大 count（40–50）** | 约 15% | 超额分配槽位；在 payload 之后使用 `0xFFFFFFFF` 或大值。 |

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| libc 数据段泄露 | V1：未初始化的 `name_buf` + `printf("%s")` | 确定性 |
| 越过 canary 的栈溢出 | V2：数组写入循环中无界的 `count` | 确定性 |
| Canary 保留 | V3：`scanf("%u")` 对非数字输入跳过写入 | 确定性 |
| ret2libc（`system("/bin/sh")`） | payload 通过升序冒泡排序 | 约 97%（依赖 canary） |

## 偏移（pwnable.tw `libc_32.so.6`，glibc 2.23 i386）

```python
# Leak offset (libc RW segment / .got.plt start)
libc_data_segment = 0x1b0000    # via 24-byte name leak
libc_start_main_ret = 0x1ae244  # via 28-byte name leak (alternative)

# Exploitation
system  = 0x3a940
bin_sh  = 0x158e8b    # "/bin/sh" string in libc
```

## 解法 write-up

| 文件 | 泄露方式 | Canary 绕过 | 备注 |
|------|-------------|---------------|-------|
| `138.md` | 24 字节，Ruby | `"+"` | Ruby pwnlib；转换为有符号以处理负地址 |
| `100.md` | 24 字节 `"A"*24+"Z"` | `"a"` | 暴力重试循环；payload 顺序未排序 |
| `1006.md` | 24 字节 | `"nope"` | 提到远程 3 字节泄露的限制 |
| `1172.md` | 24 字节 | `"+"`/无字节 | 简单做法，内联中文注释 |
| `1220.md` | 24 字节 | `"-"` | 干净精简的利用 |
| `1251.md` | 24 字节 | `"-"` | 精简；带本地/远程偏移调试开关 |
| `1269.md` | 25 字节 | `"+"` | 使用 pwntools `libc.symbols` |
| `1316.md` | 24 字节 | `"zz"` | 使用 `libc.search('/bin/sh')` |
| `1351.md` | 24 字节 | `"+"` | 明确记录了 `scanf` 的 "+-" 行为 |
| `1384.md` | **两轮** | 从排序输出读取 canary | 也泄露 PIE 基址；重新运行 main |
| `1428.md` | 23+`"B"` 字节 | `"+"` | 通过 `"B"` 标记泄露完整 4 字节 dword |
| `10115.md` | 28 字节 | `"+"` | 28 字节变体使用偏移 `0x1ae244` |
| `10302.md` | 25 字节 | `"-"` | 干净的 Python3 利用 |
| `11540.md` | 28 字节 | `"a"` | 暴力验证 canary；声称约 70% 成功率 |
| `12245.md` | 28 字节 | `"+"` | 中文 write-up，含详细栈分析 |
| `12973.md` | — | — | 一行总结：无限大小 + 非数字绕过 canary |
| `13060.md` | 28 字节 | `"-"` | 完整 pwntools 模板，含 `libc_base-1` 填充 |
| `13484.md` | **两轮** | 从排序输出读取 canary | 使用 magic gadget 而非 system |
| `14479.md` | 28 字节 | `"+"`/`"scanf bypass"` | 用 `0xf0000000` 值做杂乱填充；泄露包含二进制基址 |
| `15134.md` | 28 字节 | `"+"` | 干净，从 `readelf` 显式推导偏移 |
| `15273.md` | 24 字节 | `"+"` | 详细 write-up，解释全部三个 bug |
| `15724.md` | 详细栈分析 | `"+"` | 中文 write-up，含 `vmmap` / `readelf` 分析 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `exp.py` | 可用的利用脚本（纯 socket，无 pwntools） |
| `desc.txt` | 题目描述 |
| `artifacts/dubblesort` | 原始题目二进制（i386） |
| `artifacts/libc_32.so.6` | 远程 libc（glibc 2.23，i386） |
| `solution/*.md` | 社区 write-up（168 篇） |
