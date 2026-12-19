---
tags:
  - use-after-free
  - race-condition
  - vtable-hijack
platform: pwnable.tw
points: 600
arch: x86-64
libc: glibc-2.23
relro: partial
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "并发战斗线程之间的竞态条件在 Digimon 对象上产生 use-after-free，从而可以覆盖虚方法表指针。"
proof-of-concept: no
---

# Digimon — pwnable.tw (600 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10501`
>
> Flag: `FLAG{You_have_conquered_the_world_of_digimon!}`

## 挑战概览

一个多线程的 Digimon "游戏"二进制（x86-64，PIE、Partial RELRO、NX、Stack Canary），基于 glibc 2.23 构建。玩家在 20x20 的地图上移动，遭遇野生 digimon，与它们战斗/结为伙伴，管理伙伴名册，通过 `pthread` worker 执行任务，访问商店，还能招募一个隐藏 Boss（Toolmon）。游戏使用 `strtok` 解析来自 stdin 的命令。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Partial RELRO        # GOT writable
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
```

## 漏洞

### V1 — `strtok` 覆盖栈变量（主要、可利用）

**根本原因：** 主循环把命令读入一个 `0x68` 字节的栈缓冲区，使用的是 `read_line(buf, 0x68)`，当缓冲区填满时该函数**不会**写入 NUL 终止符。栈上紧挨着的是 `partner_index` 变量，被 `task` 命令所使用。

```c
// main_loop (simplified)
char command_buf[0x68];    // +0x00
// uint32_t partner_idx;   // +0x68  (immediately after buffer on stack)
// uint32_t task_type;     // +0x6c

memset(command_buf, 0, sizeof(command_buf));
read_line(command_buf, sizeof(command_buf));  // NO NUL terminator if full
strtok(command_buf, " ");                    // first token = command

if (!strncmp(command_buf, "task", 4)) {
    char *s1 = strtok(NULL, " ");   // partner index token
    arg1 = atoi(s1);                // parsed as partner index
    if (arg1 < num_partners && !partners[arg1].is_busy) {
        char *s2 = strtok(NULL, " ");  // <-- THIS strtok walks off buffer
        arg2 = atoi(s2);              //     and NUL-overwrites arg1
        add_task(arg1, arg2);          //     now arg1 == 0, not 32
    }
}
```

**触发方式：** 发送 `'task 32'.ljust(0x66, '_') + ' 3n   '`（0x6c 字节）。解析流程为：
1. `strtok` 找到 `"task"`，用 NUL 替换空格 → `"task\x0032..."`。
2. 第二次 `strtok` 找到 `"32"` → `arg1 = 32`。对 partner 32 的 busy 检查通过。
3. 第三次 `strtok` 越过 `arg1` 在栈上的位置，把它的低字节用 NUL 覆盖 → `arg1` 变为 **0**。
4. `add_task(0, task_type)` 执行 —— 任务被追加到 **partner 0**（它*确实*处于 busy 状态），绕过了 busy 检查。

**影响：** 对 partner 0 的 `task_queue[4]` 数组进行无界写入，溢出到**下一个堆分配的 Partner 结构**，写入字节为 `\x01`、`\x02` 或 `\x03`（任务类型值）。

```c
// enqueue_task — no bounds check on task_count
partner->task_queue[partner->task_count] = task;  // OOB write
partner->task_count++;
```

### V2 — Toolmon `scanf` 未初始化变量泄露（可利用）

**根本原因：** Toolmon 菜单使用 `scanf("%u", &action)` / `scanf("%u", &amount)` / `scanf("%u %u", &x, &y)`。如果用户输入 `"+"` 或 `"-"`，`scanf` 失败且不写入变量，于是回显**未初始化的栈数据**。

```c
// talk_toolmon
scanf("%u", &action);
printf("%u is not available, sir:(\n", action);  // leaks stack garbage
```

**影响：**
- **PIE 基址泄露**：在动作菜单输入 `"+"` → 泄露低 32 位；然后在 "how much money" 提示处输入 `"+"` → 泄露高 32 位。合并得到一个代码指针，减去已知偏移 → PIE 基址。
- **栈 cookie 泄露**：当 Toolmon 与商店 NPC 相邻时，NPC 选择函数会把 canary 留在栈上 Toolmon 菜单随后读取未初始化数据的位置。为坐标输入 `"+ +"` → 以 `(low32, high32)` 的形式泄露 canary。

### V3 — 物品索引越界读（次要、视情况）

**根本原因：** `use_item()` 检查 `item_id >= ITEM_COUNT`，但 `show_bag` 风格代码中的 "you don't have any" 错误路径在未做完整校验的情况下用该索引读取 `g_item_names`。

```c
printf("You don't have any %s!\n", g_item_names[item_idx]);
// if item_idx is large, reads OOB from .rodata/.data/.bss
```

**影响：** 从物品名数组进行任意越界读。如果索引到的内存恰好已映射，可以泄露 BSS/GOT 中的指针（不可靠，约 1/0x2000 概率）。

### V4 — `read_line` 缺少 NUL 终止符（前置条件）

```c
// read_line: reads up to max_len bytes, NO NUL termination
static uint32_t read_line(char *buf, uint32_t max_len) {
    // ... reads byte-by-byte, returns on '\n' or max_len
    // never appends '\0'
}
```

这是 V1 的根本前提 —— 由于没有 NUL 终止符标记用户输入的结尾，`strtok` 会越过缓冲区边界。

### V5 — 战斗状态中的 `sprintf` 栈缓冲区溢出（不可利用）

```c
static void print_battle_status(...) {
    char line_buf[24];
    sprintf(line_buf, "%.2lf / %.2lf", partner->hp, partner->max_hp);
    // Large trained stats can overflow the 24-byte buffer
}
```

**影响：** 溢出栈缓冲区，但写入的字节是浮点数字 —— 无法控制它们来绕过栈 canary。

### V6 — 进化中的竞态条件（不可利用）

同时通过任务线程训练和使用 Philosopher's Stone 道具会触发双重进化，使 `stage > 3`。这会导致对图像指针数组的越界读，使程序崩溃。

### V7 — Toolmon "Die for me" 过期索引（不可利用）

通过 "Die for me" 杀死 Toolmon 会用 `memmove` 压缩伙伴数组，但不会更新 `g_active_partner_index`。由此产生的越界索引不会指向任何有用的东西。

### V8 — 任务线程通过 `strncat` 的栈溢出（可利用、不实用）

```c
// task_worker
char notification_buf[1024];
strncat(notification_buf, line_buf, 0x100);  // repeated per task
```

如果 `task_count` 被（通过 V1）破坏为一个很大的值，线程会处理数百个任务，每个任务都在 1024 字节的栈缓冲区上 `strncat` 约 256 字节 → worker 线程中的栈缓冲区溢出。然而，这需要先泄露 canary，并等待所有任务完成（可能长达数小时）。

## 关键数据结构

### Partner 结构（0xa0 字节）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00` | `name` | `char[24]`（内联，来自物种数据库） |
| `0x18` | `species_id` | `uint16_t` |
| `0x1a` | `stage` | `uint8_t`（0=Rookie，3=Mega） |
| `0x1b` | `charge_count` | `uint8_t` |
| `0x20` | `speed` | `uint32_t` |
| `0x24` | `luck` | `uint32_t` |
| `0x28` | `max_hp` | `double` |
| `0x30` | `hp` | `double` |
| `0x38` | `atk` | `double` |
| `0x40` | `potential` | `double` |
| `0x50` | `notification` | `char *`（经 realloc） |
| `0x58` | **`nickname`** | `char *`（malloc(0x80)） |
| `0x60` | `pending_money` | `uint32_t` |
| `0x64` | `away`（busy 标志） | `uint8_t` |
| `0x68` | `mutex` | `pthread_mutex_t` |
| `0x90` | `task_thread` | `pthread_t *`（malloc(8)） |
| `0x98` | `task_count` | `uint32_t` |
| `0x9c` | `task_queue` | `uint8_t[4]` ← 溢出从此处开始 |

## 利用路径

所有已知解法共享同一个核心 bug（V1：strtok 溢出）。它们的不同之处在于泄露策略与 write-what-where 目标。

---

### 路径 A — 堆溢出 → Nickname 指针破坏 → 任意读写 → `__free_hook`/`__malloc_hook`

**使用者：** 解法 370（exp.py）、821、2311、3148、3498、7905、8153、15989、31599、34817

**前提条件：**
- 拥有 33 个伙伴（这样 partner index 32 = ASCII 空格，strtok 技巧需要它）
- 已购买 Naming Document（以便使用 `nick` 命令）

**步骤：**

1. **刷游戏：** 结交足够多的 digimon，训练以提升世界等级，集齐总共 33 个伙伴（包含 Toolmon）。

2. **触发堆溢出（V1）：** 反复发送 `'task 32'.ljust(0x66, '_') + ' 3'`。每次迭代都追加一个字节（`\x01`、`\x02` 或 `\x03`），写在 partner 0 的 `task_queue[4]` 之后，溢出到相邻的 Partner 结构（partner 1）。

3. **破坏 Partner 1 的 Nickname 指针：** 溢出会写入 `\x01`/`\x02`/`\x03` 字节穿过 partner 1 的 `name[24]` 字段（因为该 name 会被 `mons` 读回，所以能泄露一个堆指针），最终破坏 **`partner[1].nickname` 的低字节**（位于偏移 `+0x58`）。

4. **实现重叠：** 如果被破坏的 nickname 指针低字节对齐到指向另一个 Partner 结构，那么写 partner 1 的 nickname 就会写入那个结构的字段。这让你可以控制另一个伙伴的 `notification` 和 `nickname` 指针 → **任意读写**。

5. **泄露链：**
   - **堆：** 读取 partner 1 被溢出的 name 以获取原始 nickname 指针值。
   - **libc：** 把伪造的 nickname 指向一个包含 `pthread_t` 地址（mmap 区域）的已知堆偏移，或指向某个 GOT 条目（若已知 PIE 基址），或利用 notification-free 技巧把一个空闲 chunk 的 fd 指针送入 unsorted bin → libc main_arena。
   - **栈（可选）：** 从 libc 读取 `__environ` 获取栈地址。

6. **劫持控制流：**
   - **`__free_hook` = `system`**：把 `system` 写入 `__free_hook`，然后把某个伙伴的 nickname 设为 `"/bin/sh"` 并释放它（例如通过 "Die for me" 杀死 Toolmon，它会调用 `free(toolmon->nickname)` 再 `free(toolmon)`）。
   - **`__malloc_hook` = one_gadget**：把 one-gadget 写入 `__malloc_hook`，然后触发 `malloc`（例如 `nick <new_partner>` 会分配 0x80 字节）。
   - **栈上 ROP**：把 ROP 链（`pop rdi; ret; "/bin/sh"; system`）写到主线程栈上 `nick()` 的返回地址处。

**可靠性：** 每个连接约 50%，因为堆布局有随机性（nickname 低字节对齐必须落进另一个 Partner 结构）。大多数解法用循环重试。

---

### 路径 B — 堆溢出 + Toolmon `scanf` 泄露 → PIE/Canary → `__free_hook`

**使用者：** 解法 370（第二个脚本）、2311、9251

该变体在 V1 之外还使用 V2（Toolmon scanf 泄露）：

1. **泄露 PIE 基址**：通过 Toolmon 的 `scanf` 失败：动作输入 `"+"` → 打印未初始化的低 32 位栈值；金额输入 `"+"` → 打印高 32 位。合并后减去偏移 → PIE 基址。

2. **泄露栈 canary**（可选）：当 Toolmon 与商店相邻时与他对话 → NPC 选择函数把 canary 留在栈上 → Toolmon 的 `scanf("%u %u", &x, &y)` 输入 `"+ +"` 会把它当作坐标打印出来。

3. **已知 PIE 基址后**，直接把被破坏的 nickname 指向某个 GOT 条目，就能在无需堆扫描寻宝的情况下泄露 libc。

4. **与路径 A 相同的收尾**：`__free_hook = system` + 释放一个 `"/bin/sh"` nickname。

---

### 路径 C — 堆溢出 + 任务线程栈溢出

**使用者：** 解法 2311（记为主要路径）

1. **触发 V1**，把 partner 0 的 `task_count` 破坏为一个很大的值。
2. **大幅提升 partner 0 的 potential**（购买并使用大量 Potential Arousers），使每个训练任务的 HP 增长字符串足够长（约 133 字符），从而溢出任务线程中的 `notification_buf[1024]`，经由 `strncat`。
3. **泄露 canary**：通过 V2（Toolmon scanf）。
4. **写入 ROP payload** 到 partner 0 的 nickname 缓冲区。当线程的 `notification_buf` 溢出时，会覆盖线程的栈帧。nickname 内容（含 ROP 链）最终覆盖返回地址。
5. **恢复 canary 的 NUL 字节**：通过缩短 nickname。
6. **等待约 1 小时**，直到所有排队任务完成且线程返回 → ROP 触发 → shell。

**缺点：** 极慢（等待约 3500 秒）。作者指出与路径 A 相比不实用。

---

### 路径 D — 物品越界读（V3）+ 堆溢出

**使用者：** 解法 2311（提到的替代方案）、15989（注释掉的代码）

1. **泄露代码/堆指针**：通过 `item <large_index>` 从 `g_item_names` 越界读取。仅在目标内存已映射时有效（约 1/0x2000）。
2. **继续路径 A**，用泄露的指针跳过堆寻宝阶段。

**缺点：** 由于映射要求，非常不可靠。

## 利用原语总结

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 堆溢出（字节值 1-3） | V1：strtok + 任务队列越界 | 确定性 |
| Nickname 指针破坏 | V1 溢出到达 `+0x58` | 约 50% 对齐 |
| PIE 基址泄露 | V2：Toolmon scanf | 确定性（获得 Toolmon 后） |
| 栈 canary 泄露 | V2：Toolmon scanf + NPC 相邻 | 确定性 |
| 任意读写 | 被破坏的 nickname → 重叠结构 | 对齐成功后 |
| GOT/libc 泄露 | 对 GOT 或堆指针的任意读 | 任意读写后确定性 |
| 代码执行 | `__free_hook`/`__malloc_hook` 或栈 ROP | 任意读写后确定性 |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
environ     = 0x3c5f38
system      = 0x45390
__free_hook = 0x3c57a8
__malloc_hook = 0x3c3b10
bin_sh      = 0x18c177
pop_rdi     = 0x21102   # pop rdi; ret
one_gadgets = [0x4526a, 0xef6c4, 0xf0567]
```

## 解法 write-up

| 文件 | 主路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `370.md` | A + B | strtok → 堆寻宝 → 栈 ROP | 两个完整脚本；讲解详细 |
| `821.md` | A + B | strtok → `__free_hook` | 通过 scanf 泄露 PIE、泄露 canary、大量游戏自动化 |
| `2311.md` | A (+ C) | strtok → 堆重叠 → `__malloc_hook` | bug 分析最详细；也描述了线程溢出路径 |
| `3148.md` | A + B | strtok → `__free_hook` | 简明；通过 scanf 泄露 PIE；覆盖 free_hook → system |
| `3498.md` | A | strtok → 堆重叠 → `__free_hook` | 详细的数据结构分析；堆喷射 + 暴力 N |
| `7905.md` | A | strtok → 堆重叠 → `__malloc_hook` | 有条理；给所有伙伴起 nickname 以控制堆布局 |
| `8153.md` | A + B | strtok → `__free_hook` | 通过 scanf 泄露 PIE 基址；通过 GOT 泄露 libc |
| `9251.md` | A + B | strtok → `__malloc_hook`（+ 线程溢出） | 记录了线程溢出路径（等 1 小时）；通过图像缓存 + pthread 泄露 |
| `15989.md` | A | strtok → 堆扫描 → libc 泄露 → `__free_hook` | 简单做法；扫描堆寻找 libc 指针 |
| `31599.md` | A + B | strtok → 任意读写 → `__malloc_hook` | 大量游戏自动化，含 digimon 跟踪 |
| `34817.md` | A | strtok → 堆重叠 → libc 泄露 → `__malloc_hook` | 代码干净；使用 one_gadget |

## 文件

| 文件 | 描述 |
|------|-------------|
| `digimon.c` | 还原的 C 源码（逻辑等价，来自 Ghidra） |
| `exp.py` | 可用的利用脚本 |
| `desc.txt` | 题目描述 |
| `artifacts/digimon.tar.gz` | 原始题目二进制 |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `solution/*.md` | 社区 write-up（11 篇） |
