---
tags:
  - type-confusion
  - out-of-bounds-write
  - got-overwrite
platform: pwnable.tw
points: 600
arch: x86-64
libc: glibc-2.23
relro: partial
canary: no
nx: yes
pie: no
references:
  - https://pwnable.tw/challenge/
description: "围棋棋盘上的坐标编码混淆允许数组越界索引，从而实现任意 GOT 覆盖以劫持程序执行。"
proof-of-concept: no
---

# OmegaGo — pwnable.tw (600 分)

[← 返回 pwnable.tw 题目索引](README.md)

> `nc chall.pwnable.tw 10405`
>
> Flag: `FLAG{now_you_can_try_to_fight_with_AlphaGo~}`

## 题目概览

一个简化的围棋游戏（19x19 棋盘）二进制（x86-64、No PIE、Partial RELRO、NX、No Canary），链接到 glibc 2.23。玩家执黑子（`X`）与 AI 对手（`O`）对弈。游戏支持以下命令：坐标落子（例如 `D19`）、`regret`（撤销上一对落子）以及 `surrender`。棋盘状态以每格 2 位的位图形式存储在 BSS 中，一个**历史数组**记录着每一步对应的堆分配棋盘快照指针。

```bash
file ./omegago
  ELF 64-bit LSB executable, x86-64, dynamically linked, stripped

checksec:
  Arch:     amd64-64-little
  RELRO:    Partial RELRO        # GOT writable
  Stack:    No canary found
  NX:       NX enabled
  PIE:      No PIE (0x400000)
```

## 关键数据结构

### 棋盘位图（BSS `g_cur_state`，约 0x609FC0）

19x19 的棋盘以每格 2 位的位图编码（12 个 qword）：

| 2 位值 | 显示 | 含义 |
|-------------|---------|---------|
| `0b00` | `.` | 空 |
| `0b01` | `O` | 白子（AI） |
| `0b10` | `X` | 黑子（玩家） |
| `0b11` | `\x00` | （无效/泄漏标记） |

每个 qword 编码 32 个格子。棋盘共有 361 个格子 = 11.28 个 qword，实际存储为 12 个 qword（最后一个部分使用）。

### 历史数组（BSS `g_history`，约 0x609460）

一个固定大小的数组，元素是指向堆分配棋盘快照的指针。每一手（玩家 + AI 回应 = 2 个条目）都会压入一个新的快照指针。该数组容量为 **364 个条目**（182 对落子），但**没有边界检查**。

### AI 玩家对象（堆，0x10 字节）

AI 玩家是一个通过 `new` 分配的 C++ 对象（fastbin 0x20 chunk）。它的第一个字段是一个 **vtable 指针**。AI 落子时，会通过该 vtable 调用一个虚函数。

### 输入缓冲区（BSS `g_input`，0x60943C）

玩家的坐标输入通过 `scanf("%10s", g_input)` 读入位于 `0x60943C` 的固定 BSS 缓冲区。实际可用的地址（在 4 字节坐标前缀之后）是 `0x609440`。

## 漏洞

### V1 — 历史数组溢出（主要漏洞，可利用）

**根因：** 位于 `g_history`（约 0x609460）的历史数组只有容纳 364 个指针的空间，但代码从不检查索引是否超过该限制。通过利用围棋的**劫规则**（反复的提子循环），玩家可以在一局中产生远超 182 对的落子，使历史指针的写入越过数组，溢出到相邻的 **`g_cur_state` 棋盘位图** 中。

```text
BSS layout:
  0x609460: g_history[0..363]    (364 × 8 = 0xB60 bytes)
  0x609FC0: g_cur_state          (board bitmap, 12 qwords)
```

当 `history_count > 364` 时，新的历史条目会覆盖 `g_cur_state.bitmap[0]`、`bitmap[1]` 等。由于历史条目是**堆指针**，棋盘位图中现在包含堆地址，可以通过查看棋盘把它们**读回来**。

**影响：**
- **堆指针泄漏**：被覆盖的位图格会显示为棋盘字符，这些字符可以解码回 2 位表示并重新拼装出原始的指针值。
- **受控的指针操纵**：额外落一手会让指针产生可预测的偏移（例如每手 +0x80）。配合 `regret`，就形成了任意地址读原语。

### V2 — Regret 解引用被破坏的历史指针（可利用）

**根因：** `regret` 命令通过从 `g_history[last]` 加载棋盘来撤销上一手。如果历史已经溢出，且 `g_history[last]` 现在指向攻击者控制的地址（经由 V1），`regret` 就会把任意的堆/内存内容加载到显示的棋盘中。

```python
regret flow:
  1. Remove last 2 history entries
  2. Copy board from g_history[new_last] into g_cur_state
  3. Display the new board to the player
```

**影响：** 先修改被溢出的指针（通过再落一手使其偏移一个已知的偏移量），然后调用 `regret`，玩家就能**读取任意内存** —— 棋盘会把指针目标处的内存以 2 位编码的格子形式显示出来。

### V3 — 通过棋盘状态伪造 Fastbin（House of Spirit）

**根因：** 棋盘状态存储在堆上（作为历史快照的一部分）。由于玩家可以控制哪些格子是 `X`（0b10）、`O`（0b01）或 `.`（0b00），他们可以向棋盘编码任意 2 位模式。关键在于，在合适偏移处包含 `..X.....` 的棋盘状态会编码出值 `0x20` —— 一个合法的 fastbin chunk size 头。

通过在棋盘上合适的 qword 偏移处编码两个 `0x21` size 字段，再安排 `surrender` 释放一个落在此区域的指针，玩家就在堆上创建了一个**伪造的 fastbin chunk**。

**影响：** 下一次为 AI Player 对象执行的 `new` 分配（大小 0x10，fastbin 0x20）会返回这个伪造 chunk，它与玩家之后可以覆盖的棋盘状态重叠。

### V4 — 输入缓冲区充当 Vtable（代码执行）

**根因：** BSS 输入缓冲区 `g_input` 位于 `0x609440`（No PIE，固定地址），可以保存来自 `scanf` 的攻击者可控数据。如果 AI Player 对象的 vtable 指针被覆盖为指向 `0x609440`，下一次虚调用就会把 `*(0x609440)` 解引用为函数指针。

**影响：** 通过把 `0x609440` 编码进棋盘位图（用特定的落子位置在 2 位编码中产生该值），并让溢出到达 AI 对象的 vtable 字段，玩家就控制了虚函数指针。发送一手类似 `"D1\x00\x00" + p64(one_gadget)` 的落子会把 one_gadget 地址放到 `0x609440`，下一次 AI 虚调用就会跳到它 → shell。

## 利用路径

### 路径 A — 历史溢出 → 泄漏 → House of Spirit → Vtable 劫持（最常见）

**使用者：** 解法 59、821、2121、5586、6247、6748、8153、11954、14523、22319、34817

**步骤：**

1. **堆对齐：** 认输 1-2 次以对齐堆布局，使历史指针拥有有利的低字节（不含 `0b11` 位对，因为它在棋盘上无法表示）。

2. **溢出历史以进行泄漏：**
   - 使用劫规则循环（在固定位置交替提子）填满棋盘，生成约 365+ 个历史条目。
   - 当 history[364] 覆盖 `g_cur_state.bitmap[0]` 时，棋盘上会出现一个**堆指针** → **堆泄漏**。
   - 再落一手（例如 `D19`）使指针偏移 `+0x80`。
   - 调用 `regret` → 棋盘现在从 `*(shifted_pointer)` 加载，该地址指向包含 **libc 地址**（例如 `main_arena` 或 `_IO_wfile_jumps`）的区域 → **libc 泄漏**。

3. **创建伪造 Fastbin Chunk：**
   - 认输并重新开始。再认输 4-6 次以对齐堆。
   - 在新的一局中，落子以在棋盘上两个 qword 对齐的位置编码 `0x21` size 字段（例如 `R8` → 在正确的位位置编码出 0x20；`D12` → 第二个 size 字段）。
   - 再次溢出历史，利用溢出使某个历史指针指向伪造 chunk 区域。
   - 认输 → 伪造 chunk 被释放进 fastbin(0x20)。

4. **在伪造 Chunk 中分配 AI 对象：**
   - 开始新的一局。AI Player 的 `new` 调用会从 fastbin(0x20) 分配，落到之前释放的伪造 chunk 上。
   - 这个伪造 chunk 位于一块棋盘状态位图之内，玩家之后会覆盖它。

5. **覆盖 Vtable：**
   - 落子以把 `0x609440`（BSS 输入缓冲区地址）编码到与 AI 对象 vtable 字段重叠的 qword 偏移处。
   - 填满棋盘以触发溢出，把编码后的地址定位到 vtable 上。

6. **触发 One-Gadget：**
   - 发送带附加二进制数据的落子命令：`"F8\x00\x00" + p64(one_gadget)` 或类似内容。坐标部分被解析为一手棋，而尾部字节则把 one_gadget 地址写入位于 `0x609440` 的输入缓冲区。
   - AI 的下一次虚调用解引用 `g_input` → `one_gadget` → shell。

**可靠性：** 每次尝试约 50-80%。当堆地址包含 `0b11` 位对（棋盘上无法表示）时会失败。大多数解法在循环中重试。

---

### 路径 B — 历史溢出 → stdin 缓冲区操纵 → Vtable 劫持

**使用者：** 解法 2311

**变体：** 该做法不在棋盘上编码地址，而是操纵堆上的 **stdin 缓冲区**。通过在 `surrender` 提示时发送很长的填充输入（例如 `"surrender\0".rjust(0x2e0, '\n')`），解题者把受控数据写到 stdin 缓冲区的深处。该缓冲区位于堆上，距离堆基址有可预测的偏移。

1. 溢出历史以泄漏堆，并设置一个指向 stdin 缓冲区区域的指针。
2. 把伪造 chunk 头（`0x31` size）写入 stdin 缓冲区，通过填充的 `surrender`/`regret` 命令。
3. 通过安排历史溢出指针指向该伪造 chunk 来释放它。
4. AI 对象被分配在 stdin 缓冲区中。通过进一步向 stdin 写入来覆盖 vtable。
5. 使用 `setcontext+87` gadget 实现更可靠的 `execve("/bin/sh")`，而不是 one_gadget。

---

### 路径 C — 历史溢出 → House of Orange

**使用者：** 解法 26957

**变体：** 该做法不进行 fastbin 操纵，而是使用 **House of Orange** 技术：

1. 通过历史溢出 + regret 泄漏堆和 libc（同路径 A）。
2. 通过填充命令把伪造的 `0x1a1` 大小的 chunk 头写入 stdin 缓冲区。
3. 把伪造 chunk 释放进 unsorted bin（它太大，放不进 fastbin）。
4. 破坏 unsorted bin 以执行 unsorted bin attack，覆盖 `_IO_list_all`。
5. 伪造一个 `_IO_FILE` 结构体，其 vtable 指向 `system`，在下一次 `malloc` 错误路径时触发。

---

### 路径 D — 劫循环 + 填充策略（镜像围棋变体）

**使用者：** 解法 59、8153

**变体：** 这些解法使用 **"mirror Go"** 策略来高效填满棋盘。通过下在对称位置，AI 的回应是可预测的（它镜像玩家的落子）。这避免了复杂的劫设置，并能可靠地产生溢出所需的落子数。

预先计算好的落子序列保存在外部文件中（`mirror1`、`super_mirror`、`super_mirror2`），通过重放它们可以实现对棋盘状态和溢出次数的精确控制。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 历史数组溢出 | V1：历史索引没有边界检查 | 确定性 |
| 堆指针泄漏 | V1：被溢出的指针显示为棋盘 | 确定性 |
| libc 泄漏 | V1+V2：Regret 把任意内存加载到棋盘 | 确定性 |
| 伪造 fastbin chunk | V3：棋盘位图编码 0x21 chunk 头 | 确定性 |
| Vtable 劫持 | V4：AI 对象被分配到受控区域 | 成功对齐后 |
| 代码执行 | 通过 vtable 调用 one-gadget/setcontext | 控制 vtable 后确定性 |

## 编码约束

棋盘每格只能表示 2 位值 0、1、2。值 3（`0b11`）显示为 `\x00`，且**玩家无法放置**（玩家只能放 `X`=2，或通过 AI 镜像得到 `O`=1）。这意味着任何要在棋盘上编码的地址或值，其 2 位分解中都不能包含 `0b11` 位对。这是 exploit 不可靠的主要原因 —— 如果堆基址含有这样的位对，就必须重试。

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
# BSS addresses (No PIE)
g_input       = 0x60943C   # scanf input buffer
g_input_plus4 = 0x609440   # usable vtable target
g_history     = 0x609460   # history array start
g_cur_state   = 0x609FC0   # board bitmap start

# libc offsets
main_arena+88 = 0x3c3b78   # unsorted bin leak marker
one_gadgets   = [0xf0567, 0xf1247, 0x4527a]
system        = 0x45390
setcontext+87 = ...         # for setcontext-based exploits
```

## 解法 write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `59.md` | A（mirror） | 镜像围棋 + 伪造 fastbin + vtable | 使用外部落子文件；详细的游戏策略 |
| `821.md` | A | 劫溢出 + regret 泄漏 + fastbin | 干净的 write-up，附带编码辅助函数 |
| `2121.md` | A | 填满棋盘 + 泄漏 + fastbin | 简洁；直接填充的思路 |
| `2311.md` | B | stdin 缓冲区操纵 + setcontext | 棋盘编码的替代方案；也有 one_gadget 变体 |
| `2972.md` | A | 劫 + regret + 伪造 chunk | 详细的 bug 描述 |
| `5586.md` | A | 填充 + regret + House of Spirit | 两个 exploit 脚本（one_gadget + setcontext 变体） |
| `6247.md` | A | 按行填充 + 编码地址 | 简单干净的实现 |
| `6748.md` | A | 基于劫的溢出，使用 Pos 类 | 结构良好的面向对象方案 |
| `8153.md` | A（mirror） | 镜像围棋自动化 | 大量的 oracle/镜像策略；非常长的 exploit |
| `11954.md` | A | 直接填充 + stdin 填充 | 用 stdin 缓冲区存放伪造 chunk 头 |
| `14523.md` | A | 劫循环 + 编码 | 直接实现 |
| `22319.md` | A | 填充 + 溢出 + vtable | 清晰的逐步实现，附带注释 |
| `26957.md` | C | House of Orange | 使用 unsorted bin attack + 伪造 _IO_FILE |
| `34817.md` | A | 劫 + 填充 + vtable | 干净的最终 exploit，附带 DECODE 辅助函数 |

## 文件

| 文件 | 说明 |
|------|-------------|
| `exp.py` | 可用的 exploit 脚本 |
| `desc.txt` | 题目描述 |
| `flag.txt` | 捕获到的 flag |
| `artifacts/omegago` | 题目二进制（stripped ELF x86-64） |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `solution/*.md` | 社区 write-up（14 篇解法） |
