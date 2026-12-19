---
name: vm-and-bytecode-reverse
description: >-
  自定义 VM 与字节码逆向工程打法手册。适用于 CTF 题目
  或受保护软件实现带专有字节码、调度器循环或迷宫类挑战的
  自定义虚拟机场景。
---

# SKILL: VM 与字节码逆向工程 — 专家分析手册

> **AI LOAD INSTRUCTION**：用于逆向自定义虚拟机和字节码解释器的专家级技术。涵盖调度器识别、opcode 映射、自定义 ISA 重建、反汇编器/反编译器编写、迷宫挑战以及真实世界 VM 保护器分析。基础模型常常无法识别 fetch-decode-execute 模式，或试图将 VM 字节码当作原生代码分析。

## 0. 相关路由

- [code-obfuscation-deobfuscation](../code-obfuscation-deobfuscation/SKILL.md)，当 VM 是商业保护器（VMProtect/Themida）时
- [symbolic-execution-tools](../symbolic-execution-tools/SKILL.md)，当使用 angr 求解基于 VM 的挑战时
- [anti-debugging-techniques](../anti-debugging-techniques/SKILL.md)，当 VM 包含反调试检查时

### 快速识别

| 二进制模式 | 可能的 VM 类型 | 入手点 |
|---|---|---|
| `while(1) { switch(bytecode[pc]) }` | 基于 switch 的调度器 | 将每个 case 映射到一个操作 |
| 通过表进行间接跳转 `jmp [table + opcode*8]` | 基于表的调度器 | dump 跳转表，分析 handler |
| 针对字节值的嵌套 if-else 链 | if 链调度器 | 与 switch 相同，只是语法不同 |
| 以栈 push/pop 为主的操作 | 基于栈的 VM | 识别 push、pop、算术操作 |
| `reg[X] = ...` 数组操作 | 基于寄存器的 VM | 将寄存器索引映射到操作 |
| 2D 网格 + 方向输入 | 迷宫挑战 | 提取网格，应用 BFS/DFS |

---

## 1. 自定义 VM 识别

### 1.1 结构指标

```
VM Architecture Components:
┌─────────────────────────────────┐
│  Bytecode Program (data section)│
├─────────────────────────────────┤
│  Program Counter (pc/ip)        │
│  Register File / Stack          │
│  Memory / Data Area             │
├─────────────────────────────────┤
│  Dispatcher Loop                │
│  ├─ Fetch: opcode = code[pc]    │
│  ├─ Decode: lookup handler      │
│  └─ Execute: run handler        │
└─────────────────────────────────┘
```

### 1.2 IDA/Ghidra 特征

**Switch 调度器**（CTF 中最常见）：
```c
while (running) {
    unsigned char op = bytecode[pc++];
    switch (op) {
        case 0x00: /* nop */       break;
        case 0x01: /* push imm */  stack[sp++] = bytecode[pc++]; break;
        case 0x02: /* add */       stack[sp-2] += stack[sp-1]; sp--; break;
        // ...
        case 0xFF: /* halt */      running = 0; break;
    }
}
```

**表调度器**（更优化）：
```c
typedef void (*handler_t)(vm_ctx_t*);
handler_t handlers[256] = { handle_nop, handle_push, handle_add, ... };

while (running) {
    handlers[bytecode[pc++]](&ctx);
}
```

---

## 2. 分析方法论

### 步骤 1：找到调度器

查找：
- 循环中的大型 switch 语句（大量 case）
- 由数据缓冲区中的某个字节索引的函数指针数组
- 单个高圈复杂度的函数
- 对逐字节读取的数据缓冲区的交叉引用

### 步骤 2：将 opcode 映射到操作

对每个 case/handler，确定：

| 属性 | 如何识别 |
|---|---|
| Opcode 值 | case 编号或表索引 |
| 操作类型 | 寄存器/栈修改 |
| 操作数数量 | opcode 之后消耗多少字节 |
| 操作数类型 | 立即数、寄存器索引或内存地址 |
| 副作用 | 输出、内存写入、标志位修改 |

### 步骤 3：提取字节码程序

```python
# Typical extraction from binary
import struct

with open('challenge', 'rb') as f:
    f.seek(bytecode_offset)
    bytecode = f.read(bytecode_length)

# Or from IDA:
# bytecode = idc.get_bytes(bytecode_addr, bytecode_len)
```

### 步骤 4：编写自定义反汇编器

```python
OPCODES = {
    0x00: ("nop",  0),    # (mnemonic, operand_bytes)
    0x01: ("push", 1),    # push immediate byte
    0x02: ("pop",  0),
    0x03: ("add",  0),
    0x04: ("sub",  0),
    0x05: ("xor",  0),
    0x06: ("cmp",  0),
    0x07: ("jmp",  2),    # jump to 16-bit address
    0x08: ("je",   2),
    0x09: ("jne",  2),
    0x0A: ("mov",  2),    # mov reg, imm
    0x0B: ("load", 1),    # load from memory[operand]
    0x0C: ("store",1),    # store to memory[operand]
    0x0D: ("print",0),
    0x0E: ("read", 0),    # read input
    0xFF: ("halt", 0),
}

def disassemble(bytecode):
    pc = 0
    while pc < len(bytecode):
        op = bytecode[pc]
        if op not in OPCODES:
            print(f"  {pc:04x}: UNKNOWN {op:#04x}")
            pc += 1
            continue

        mnemonic, operand_size = OPCODES[op]
        operands = bytecode[pc+1:pc+1+operand_size]
        operand_str = ' '.join(f'{b:#04x}' for b in operands)
        print(f"  {pc:04x}: {mnemonic:8s} {operand_str}")
        pc += 1 + operand_size

disassemble(bytecode)
```

### 步骤 5：分析反汇编后的程序

借助自定义反汇编结果，应用标准逆向工程：
- 识别输入读取（read opcode）
- 追踪从输入到比较的数据流
- 确定成功/失败条件
- 提取检查逻辑（通常是对输入做 XOR/ADD 变换后与常量比较）

---

## 3. CTF 中的常见 VM 模式

### 3.1 基于栈的 VM

操作在栈上进行（类似 JVM 或 Python 字节码）。

| Opcode | 操作 | 栈效果 |
|---|---|---|
| PUSH imm | 压入立即数 | [...] → [..., imm] |
| POP | 丢弃栈顶 | [..., a] → [...] |
| ADD | 栈顶两数相加 | [..., a, b] → [..., a+b] |
| SUB | 相减 | [..., a, b] → [..., a-b] |
| MUL | 相乘 | [..., a, b] → [..., a*b] |
| XOR | 按位异或 | [..., a, b] → [..., a^b] |
| CMP | 比较 | [..., a, b] → [..., (a==b)] |
| JMP addr | 无条件跳转 | 无变化 |
| JZ addr | 栈顶为零则跳转 | [..., a] → [...] |
| PRINT | 将栈顶作为字符输出 | [..., a] → [...] |
| READ | 读取字符入栈 | [...] → [..., input] |
| HALT | 停止执行 | - |

### 3.2 基于寄存器的 VM

操作使用寄存器索引（类似 x86、ARM）。

| Opcode | 格式 | 操作 |
|---|---|---|
| MOV r, imm | `0x01 RR II II` | reg[R] = imm16 |
| MOV r1, r2 | `0x02 R1 R2` | reg[R1] = reg[R2] |
| ADD r1, r2 | `0x03 R1 R2` | reg[R1] += reg[R2] |
| SUB r1, r2 | `0x04 R1 R2` | reg[R1] -= reg[R2] |
| XOR r1, r2 | `0x05 R1 R2` | reg[R1] ^= reg[R2] |
| CMP r1, r2 | `0x06 R1 R2` | flags = compare(r1, r2) |
| JMP addr | `0x07 AA AA` | pc = addr |
| JE addr | `0x08 AA AA` | if equal: pc = addr |
| LOAD r, [addr] | `0x09 RR AA` | reg[R] = mem[addr] |
| STORE [addr], r | `0x0A AA RR` | mem[addr] = reg[R] |
| SYSCALL | `0x0B` | I/O operation based on reg[0] |
| HALT | `0xFF` | stop |

### 3.3 Brainfuck 类 / 深奥语言 VM

| BF 命令 | VM 等价操作 | 描述 |
|---|---|---|
| `>` | INC ptr | 数据指针右移 |
| `<` | DEC ptr | 数据指针左移 |
| `+` | INC [ptr] | 指针处字节加一 |
| `-` | DEC [ptr] | 指针处字节减一 |
| `.` | OUTPUT [ptr] | 输出指针处字节 |
| `,` | INPUT [ptr] | 向指针处输入一个字节 |
| `[` | JZ forward | 若字节为零则跳过 `]` |
| `]` | JNZ back | 若字节非零则跳回 `[` |

---

## 4. 迷宫挑战

### 4.1 识别

- 二进制读取方向输入（WASD、方向键、UDLR）
- 数据段中有 2D 数组（墙、路径、起点、终点）
- 用 x,y 坐标跟踪位置
- 在特定坐标满足胜利条件

### 4.2 地图提取

```python
# Extract maze grid from binary data section
MAZE_ADDR = 0x601060
WIDTH = 20
HEIGHT = 15

# From binary dump:
maze = []
for row in range(HEIGHT):
    line = ""
    for col in range(WIDTH):
        cell = bytecode[MAZE_ADDR + row * WIDTH + col - base_addr]
        if cell == 0: line += "."    # path
        elif cell == 1: line += "#"  # wall
        elif cell == 2: line += "S"  # start
        elif cell == 3: line += "E"  # end
        else: line += "?"
    maze.append(line)
    print(line)
```

### 4.3 自动化求解

```python
from collections import deque

def solve_maze(maze, start, end):
    """BFS solver returns direction string."""
    rows, cols = len(maze), len(maze[0])
    directions = {'U': (-1, 0), 'D': (1, 0), 'L': (0, -1), 'R': (0, 1)}
    queue = deque([(start, "")])
    visited = {start}

    while queue:
        (r, c), path = queue.popleft()
        if (r, c) == end:
            return path

        for name, (dr, dc) in directions.items():
            nr, nc = r + dr, c + dc
            if (0 <= nr < rows and 0 <= nc < cols and
                maze[nr][nc] != '#' and (nr, nc) not in visited):
                visited.add((nr, nc))
                queue.append(((nr, nc), path + name))

    return None

# Find start and end positions
for r, row in enumerate(maze):
    for c, cell in enumerate(row):
        if cell == 'S': start = (r, c)
        if cell == 'E': end = (r, c)

solution = solve_maze(maze, start, end)
print(f"Path: {solution}")
```

### 4.4 方向编码

不同挑战对方向的编码方式不同：

| 编码 | 上 | 下 | 左 | 右 |
|---|---|---|---|---|
| WASD | W | S | A | D |
| UDLR | U | D | L | R |
| 方向键 | ↑ (0x48) | ↓ (0x50) | ← (0x4B) | → (0x4D) |
| 数字 | 1 | 2 | 3 | 4 |
| 十六进制 opcode | 0x01 | 0x02 | 0x03 | 0x04 |

---

## 5. 真实世界 VM 保护器

### 5.1 VMProtect 分析方法

```
1. Find VM entry: search for pushad/pushfd sequence
2. Identify VM context structure (registers, flags, bytecode pointer)
3. Locate handler table (often obfuscated with opaque predicates)
4. For each handler:
   a. Remove junk code / opaque predicates
   b. Identify the core operation
   c. Document handler semantics
5. Trace bytecode execution (instruction-level trace)
6. Reconstruct original code from trace
```

### 5.2 Tigress 混淆器

具有可配置保护层的学术 VM 混淆器。

| 特性 | 应对方法 |
|---|---|
| 单调度 VM | 标准 handler 提取 |
| 拆分 handler | handler 分散在多个函数中 |
| 嵌套 VM | 外层 VM handler 调用内层 VM |
| 加密字节码 | 每次 fetch 前动态解密 |
| 多态 handler | 每次构建为同一操作生成不同代码 |

### 5.3 常见 VM 保护器模式

| 保护器 | 调度器风格 | 难度 |
|---|---|---|
| VMProtect | 表 + 不透明谓词 | 高 |
| Themida (Code Virtualizer) | 类 CISC、大型 handler 集 | 高 |
| Tigress | 可配置、学术 | 中高 |
| 自定义 CTF VM | 简单 switch | 低到中 |
| Movfuscator | 全 mov 计算 | 中 |

---

## 6. 工具

| 工具 | 用途 | 用法 |
|---|---|---|
| IDA Pro | 识别调度器、逆向 handler | F5 反编译、xref 分析 |
| Ghidra | 带 Sleigh 处理器模块的免费替代 | 为 VM ISA 编写自定义处理器 |
| angr | 穿过 VM 的符号执行 | 将整个 VM 视为约束系统 |
| Pin / DynamoRIO | 用于追踪的动态插桩 | 记录 opcode handler 执行序列 |
| REVEN | 全系统追踪记录 | 重放并分析 VM 执行 |
| Unicorn | 模拟 VM 执行 | 快速 handler 模拟 |
| Miasm | 基于 IR 的分析 | 将 VM handler 提升为 IR 进行分析 |
| 自定义 Python | 编写反汇编器/反编译器 | 针对每个挑战定制工具 |

### Ghidra Sleigh 处理器模块

对于反复出现的 VM 架构，编写 Sleigh 处理器规范：

```
define space ram      type=ram_space      size=2  default;
define space register type=register_space  size=1;

define register offset=0 size=1 [ R0 R1 R2 R3 FLAGS PC SP ];

define token opcode(8)
    op = (0,7)
;

:NOP    is op=0x00 { }
:PUSH   imm is op=0x01; imm { SP = SP - 1; *[ram]:1 SP = imm; }
:POP    is op=0x02 { SP = SP + 1; }
:ADD    is op=0x03 { local a = *[ram]:1 (SP+1); *[ram]:1 (SP+1) = a + *[ram]:1 SP; SP = SP + 1; }
```

---

## 7. 决策树

```
Binary contains custom bytecode interpreter?
│
├─ Can you identify the dispatcher?
│  ├─ Yes (switch/table/if-chain)
│  │  ├─ Few opcodes (< 20) → Simple CTF VM
│  │  │  ├─ Stack-based → map push/pop/arithmetic ops
│  │  │  ├─ Register-based → map mov/add/cmp ops
│  │  │  └─ Write disassembler → analyze program → solve
│  │  │
│  │  └─ Many opcodes (50+) → Commercial protector
│  │     ├─ Known protector → use specific deprotection tools
│  │     └─ Custom → trace execution, pattern-match handlers
│  │
│  └─ No clear dispatcher
│     ├─ All-mov instructions → movfuscator
│     ├─ Encrypted bytecode → find decryption, dump after decode
│     └─ Split/distributed handlers → trace execution to find them
│
├─ Is it a maze challenge?
│  ├─ Extract grid from data section
│  ├─ Identify direction encoding
│  ├─ BFS/DFS to find shortest path
│  └─ Convert path to expected input format
│
├─ Is there input validation in VM?
│  ├─ Small input space → brute-force via Unicorn emulation
│  ├─ Known format → constrained angr solve
│  └─ Complex check → write disassembler, analyze check logic
│
└─ Multiple VM layers (VM in VM)?
   ├─ Analyze outer VM first
   ├─ Extract inner bytecode
   ├─ Repeat analysis for inner VM
   └─ Consider: symbolic execution may handle nested VMs directly
```

---

## 8. CTF 求解工作流

```
1. Run the binary — understand I/O behavior
   └─ What input does it expect? What output on success/failure?

2. Open in IDA/Ghidra — find the main loop
   └─ Look for while/for loop with switch or indirect jump

3. Identify VM components:
   ├─ Bytecode location (where is the program data?)
   ├─ PC/IP variable (how is current position tracked?)
   ├─ Registers/stack (where is VM state stored?)
   └─ I/O handlers (which opcodes read input / write output?)

4. Map all opcodes (create the ISA specification)
   └─ For each case/handler: opcode number, operation, operands

5. Write disassembler in Python
   └─ Output readable assembly for the bytecode

6. Analyze the disassembled program:
   ├─ Find input reading
   ├─ Trace transformations applied to input
   ├─ Find comparison against expected values
   └─ Reverse the transformation to find valid input

7. Solve:
   ├─ If simple transforms (XOR, ADD) → reverse manually
   ├─ If complex → feed to Z3 as constraints
   └─ If maze → extract grid, run pathfinding
```
