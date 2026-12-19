# angr 实战手册 — 可直接使用的 CTF 脚本模式

> **AI LOAD INSTRUCTION**：当你需要针对常见 CTF 挑战模式的即插即用 angr 脚本模板时加载本文件。每个配方包含场景描述、完整脚本和适配说明。假定主文件 [SKILL.md](./SKILL.md) 已加载，以获取 angr 基础知识。

---

## 配方 1：按地址进行基本 find/avoid

**场景**：二进制在 0x401234 输出 "Correct"，在 0x401300 输出 "Wrong"。通过 stdin 输入。

```python
import angr

proj = angr.Project('./challenge', auto_load_libs=False)
state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)

simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    print(simgr.found[0].posix.dumps(0))  # fd 0 = stdin
```

---

## 配方 2：按 stdout 内容查找

**场景**：成功/失败消息不在固定地址（PIE 二进制或间接调用）。

```python
import angr

proj = angr.Project('./challenge', auto_load_libs=False)
state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)

simgr.explore(
    find=lambda s: b"Correct" in s.posix.dumps(1),
    avoid=lambda s: b"Wrong" in s.posix.dumps(1)
)

if simgr.found:
    print(simgr.found[0].posix.dumps(0))
```

---

## 配方 3：带可打印字符约束的符号化 stdin

**场景**：flag 为 32 个可打印字符，通过 scanf/fgets 读取。

```python
import angr
import claripy

proj = angr.Project('./challenge', auto_load_libs=False)

FLAG_LEN = 32
flag = claripy.BVS("flag", 8 * FLAG_LEN)

state = proj.factory.entry_state(stdin=flag)

for i in range(FLAG_LEN):
    byte = flag.get_byte(i)
    state.solver.add(byte >= 0x20)
    state.solver.add(byte <= 0x7e)

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    solution = simgr.found[0].solver.eval(flag, cast_to=bytes)
    print(f"Flag: {solution}")
```

---

## 配方 4：符号化 argv

**场景**：二进制将 flag 作为命令行参数 `./challenge FLAG`。

```python
import angr
import claripy

proj = angr.Project('./challenge', auto_load_libs=False)

flag = claripy.BVS("flag", 8 * 32)
state = proj.factory.full_init_state(
    args=['./challenge', flag],
    add_options=angr.options.unicorn
)

for i in range(32):
    b = flag.get_byte(i)
    state.solver.add(b >= 0x20, b <= 0x7e)

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    print(simgr.found[0].solver.eval(flag, cast_to=bytes))
```

---

## 配方 5：符号化文件输入

**场景**：二进制从文件读取 flag。

```python
import angr
import claripy

proj = angr.Project('./challenge', auto_load_libs=False)

flag = claripy.BVS("flag", 8 * 64)
sim_file = angr.SimFile("flag.txt", content=flag)

state = proj.factory.entry_state(fs={'/tmp/flag.txt': sim_file})

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    print(simgr.found[0].solver.eval(flag, cast_to=bytes))
```

---

## 配方 6：Hook scanf

**场景**：angr 默认 SimProcedure 无法正确处理的定制 scanf。

```python
import angr
import claripy

class MyScanf(angr.SimProcedure):
    def run(self, fmt, ptr):
        buf = claripy.BVS("scanf_input", 8 * 32)
        self.state.memory.store(ptr, buf)
        self.state.globals['scanf_buf'] = buf
        return 1

proj = angr.Project('./challenge', auto_load_libs=False)
proj.hook_symbol('__isoc99_scanf', MyScanf())

state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    found = simgr.found[0]
    buf = found.globals['scanf_buf']
    print(found.solver.eval(buf, cast_to=bytes))
```

---

## 配方 7：Hook strcmp 以泄露期望值

**场景**：二进制将输入与计算值比较。Hook strcmp 以提取期望字符串。

```python
import angr
import claripy

class LeakStrcmp(angr.SimProcedure):
    def run(self, s1, s2):
        # Read both strings up to null
        str1 = self.state.memory.load(s1, 64)
        str2 = self.state.memory.load(s2, 64)
        self.state.globals['cmp_s1'] = s1
        self.state.globals['cmp_s2'] = s2
        return claripy.If(str1 == str2, claripy.BVV(0, 32), claripy.BVV(1, 32))

proj = angr.Project('./challenge', auto_load_libs=False)
proj.hook_symbol('strcmp', LeakStrcmp())

state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234)

if simgr.found:
    found = simgr.found[0]
    s2_addr = found.solver.eval(found.globals['cmp_s2'])
    expected = found.memory.load(s2_addr, 32)
    print(found.solver.eval(expected, cast_to=bytes))
```

---

## 配方 8：从特定函数开始（跳过初始化）

**场景**：二进制较大，但已知检查函数。跳过它之前的所有内容。

```python
import angr
import claripy

proj = angr.Project('./challenge', auto_load_libs=False)

CHECK_FUNC = 0x401500
BUF_ADDR = 0x600000

flag = claripy.BVS("flag", 8 * 32)

state = proj.factory.blank_state(addr=CHECK_FUNC)
state.memory.store(BUF_ADDR, flag)
state.regs.rdi = BUF_ADDR  # first arg = buffer pointer (System V ABI)
state.regs.rsi = 32         # second arg = length

state.stack_push(0xDEADBEEF)  # fake return address

simgr = proj.factory.simulation_manager(state)
simgr.explore(
    find=lambda s: b"OK" in s.posix.dumps(1),
    avoid=lambda s: b"FAIL" in s.posix.dumps(1)
)

if simgr.found:
    print(simgr.found[0].solver.eval(flag, cast_to=bytes))
```

---

## 配方 9：Veritesting（在分支处合并路径）

**场景**：大量条件分支导致路径爆炸（例如逐字符检查）。

```python
import angr

proj = angr.Project('./challenge', auto_load_libs=False)
state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)

simgr.use_technique(angr.exploration_techniques.Veritesting())
simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    print(simgr.found[0].posix.dumps(0))
```

---

## 配方 10：Unicorn 具体执行加速

**场景**：大部分代码是具体的（无符号数据），只有一小部分需要符号推理。

```python
import angr

proj = angr.Project('./challenge', auto_load_libs=False)
state = proj.factory.entry_state(
    add_options=angr.options.unicorn  # enable Unicorn backend
)
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    print(simgr.found[0].posix.dumps(0))
```

---

## 配方 11：多阶段二进制（顺序检查）

**场景**：二进制有多个阶段，每个阶段验证 flag 的一部分。

```python
import angr
import claripy

proj = angr.Project('./challenge', auto_load_libs=False)

stages = [
    {"find": 0x401100, "avoid": [0x401150]},
    {"find": 0x401200, "avoid": [0x401250]},
    {"find": 0x401300, "avoid": [0x401350]},
]

flag = claripy.BVS("flag", 8 * 48)
state = proj.factory.entry_state(stdin=flag)

for i, stage in enumerate(stages):
    simgr = proj.factory.simulation_manager(state)
    simgr.explore(find=stage["find"], avoid=stage["avoid"])
    if simgr.found:
        state = simgr.found[0]
        partial = state.solver.eval(flag, cast_to=bytes)
        print(f"Stage {i+1}: {partial}")
    else:
        print(f"Stage {i+1} failed")
        break
```

---

## 配方 12：约束 Flag 格式（CTF{...}）

**场景**：已知 flag 格式：`flag{...}`，内容为字母数字。

```python
import angr
import claripy

proj = angr.Project('./challenge', auto_load_libs=False)

FLAG_LEN = 40
flag = claripy.BVS("flag", 8 * FLAG_LEN)
state = proj.factory.entry_state(stdin=flag)

prefix = b"flag{"
for i, c in enumerate(prefix):
    state.solver.add(flag.get_byte(i) == c)
state.solver.add(flag.get_byte(FLAG_LEN - 1) == ord('}'))

for i in range(len(prefix), FLAG_LEN - 1):
    b = flag.get_byte(i)
    state.solver.add(
        claripy.Or(
            claripy.And(b >= ord('0'), b <= ord('9')),
            claripy.And(b >= ord('a'), b <= ord('z')),
            claripy.And(b >= ord('A'), b <= ord('Z')),
            b == ord('_'), b == ord('-')
        )
    )

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    print(simgr.found[0].solver.eval(flag, cast_to=bytes))
```

---

## 配方 13：将 rand() 替换为具体值

**场景**：二进制使用 `rand()`，导致执行非确定性。

```python
import angr

class ConcreteRand(angr.SimProcedure):
    def run(self):
        return 42  # deterministic

proj = angr.Project('./challenge', auto_load_libs=False)
proj.hook_symbol('rand', ConcreteRand())
proj.hook_symbol('srand', angr.SIM_PROCEDURES['libc']['srand']())

state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234)

if simgr.found:
    print(simgr.found[0].posix.dumps(0))
```

---

## 配方 14：超时 + DFS 应对深层二进制

**场景**：二进制执行路径很深，BFS 耗尽内存。

```python
import angr
import signal

def timeout_handler(signum, frame):
    raise TimeoutError("angr timed out")

signal.signal(signal.SIGALRM, timeout_handler)
signal.alarm(300)  # 5-minute timeout

proj = angr.Project('./challenge', auto_load_libs=False)
state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)

simgr.use_technique(angr.exploration_techniques.DFS())

try:
    simgr.explore(find=0x401234, avoid=[0x401300])
    if simgr.found:
        print(simgr.found[0].posix.dumps(0))
except TimeoutError:
    print("Timed out — try narrowing search space")
```

---

## 配方 15：全局缓冲区处的符号化内存

**场景**：输入被读入已知地址的全局缓冲区，但途径复杂路径。

```python
import angr
import claripy

proj = angr.Project('./challenge', auto_load_libs=False)

GLOBAL_BUF = 0x604080
CHECK_START = 0x401200
FLAG_LEN = 24

flag = claripy.BVS("flag", 8 * FLAG_LEN)
state = proj.factory.blank_state(addr=CHECK_START)
state.memory.store(GLOBAL_BUF, flag)

for i in range(FLAG_LEN):
    b = flag.get_byte(i)
    state.solver.add(b >= 0x20, b <= 0x7e)

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401300, avoid=[0x401400])

if simgr.found:
    print(simgr.found[0].solver.eval(flag, cast_to=bytes))
```

---

## 适配清单

将任意配方适配到你的具体挑战时：

1. **更新地址**：`find=`、`avoid=`、函数地址、缓冲区地址
2. **匹配输入方式**：stdin、argv、文件或内存 —— 使用正确的配方
3. **设置正确的 flag 长度**：太短 = 找不到解；太长 = 速度慢
4. **添加格式约束**：已知前缀、字符集、空终止符
5. **Hook 有问题的函数**：任何导致路径爆炸或崩溃的函数
6. **选择探索技术**：BFS（默认）用于短路径，DFS 用于深层路径，Veritesting 用于多分支
7. **启用 Unicorn**：在大部分为具体路径时使用 `add_options=angr.options.unicorn` 加速
8. **检查架构**：确保 `auto_load_libs=False` 不会破坏所需功能
