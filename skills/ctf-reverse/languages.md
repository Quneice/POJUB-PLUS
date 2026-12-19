# CTF Reverse - 语言特定技术

## 目录
- [Python 字节码逆向（dis.dis 输出）](#python-bytecode-reversing-disdis-output)
  - [常见模式：带拆分下标的 XOR 校验](#common-pattern-xor-validation-with-split-indices)
  - [字节码分析技巧](#bytecode-analysis-tips)
- [Python Opcode 重映射](#python-opcode-remapping)
  - [识别](#identification)
  - [恢复](#recovery)
- [Pyarmor 8/9 静态脱壳（1shot）](#pyarmor-89-static-unpack-1shot)
- [DOS Stub 分析](#dos-stub-analysis)
- [Unity IL2CPP 游戏](#unity-il2cpp-games)
- [HarmonyOS HAP/ABC 逆向（abc-decompiler）](#harmonyos-hapabc-reverse-abc-decompiler)
- [Brainfuck/深奥语言](#brainfuckesolangs)
  - [Brainfuck 逐字符静态分析（BSidesSF 2026）](#brainfuck-character-by-character-static-analysis-bsidessf-2026)
  - [基于读取次数 Oracle 的 Brainfuck 侧信道（BSidesSF 2026）](#brainfuck-side-channel-via-read-count-oracle-bsidessf-2026)
  - [Brainfuck 比较惯用法检测（BSidesSF 2026）](#brainfuck-comparison-idiom-detection-bsidessf-2026)
- [UEFI 二进制分析](#uefi-binary-analysis)
- [转译为 C](#transpilation-to-c)
- [代码覆盖率侧信道攻击](#code-coverage-side-channel-attack)
- [函数式语言逆向（OPAL）](#functional-language-reversing-opal)
- [特定 Python 版本字节码（VuwCTF 2025）](#python-version-specific-bytecode-vuwctf-2025)
- [非双射替换密码逆向](#non-bijective-substitution-cipher-reversing)
- [FRACTRAN 程序求逆（Boston Key Party 2016）](#fractran-program-inversion-boston-key-party-2016)
- [GNU Make 图灵机模拟器（Hack.lu 2018）](#gnu-make-turing-machine-simulator-hacklu-2018)

关于平台/框架特定的技术（Android、Roblox、Godot、Electron、Node.js、Verilog、Ruby/Perl 多语言混合等），见 [languages-platforms.md](languages-platforms.md)。
Go 和 Rust 二进制逆向见 [languages-compiled.md](languages-compiled.md)。

---

## Python 字节码逆向（dis.dis 输出）

### 常见模式：带拆分下标的 XOR 校验

题目给出原始的 CPython 字节码（dis.dis 反汇编）。常见模式：
1. 检查 flag 长度
2. 用 key1 对偶数下标的字符做 XOR，与列表 p1 比较
3. 用 key2 对奇数下标的字符做 XOR，与列表 p2 比较

**逆向：**
```python
# Given: p1, p2 (expected values), key1, key2 (XOR keys)
flag = [''] * flag_length
for i in range(len(p1)):
    flag[2*i] = chr(p1[i] ^ key1)      # Even indices
    flag[2*i+1] = chr(p2[i] ^ key2)    # Odd indices
print(''.join(flag))
```

### 字节码分析技巧
- `LOAD_CONST` 后跟 `COMPARE_OP` 会暴露期望值
- `BINARY_XOR` 标识出变换操作
- 带常量的 `BUILD_TUPLE`/`BUILD_LIST` 即期望的输出数组
- 循环结构：`FOR_ITER` + `BINARY_SUBSCR` 表示遍历 flag 字符
- `CALL_FUNCTION` 作用于 `ord` 表示字符转整数

**关键洞察：** Python 字节码题目会在显式的栈操作中给出算法。重点关注 `LOAD_CONST` 的值（期望输出）、`BINARY_XOR`/`BINARY_ADD`（变换操作）和 `BUILD_TUPLE`（目标数组），即可在不运行字节码的情况下重建校验逻辑。

---

## Python Opcode 重映射

### 识别
反编译器因 opcode 错误而失败。

### 恢复
1. 在 PyInstaller 打包产物中找到被修改的 `opcode.pyc`
2. 与原始 Python opcode 对比
3. 构建映射：`{new_opcode: original_opcode}`
4. 修补目标的 .pyc
5. 正常反编译

**捷径（Hack.lu CTF 2013）：** 如果题目自带了修改过的 Python 解释器（例如自定义的 `./py` 可执行文件），就把 `uncompyle2`/`uncompyle6` 安装到该解释器的环境中，再用题目自己的运行时来反编译。被修改的解释器理解它自己的 opcode 映射，因此标准反编译工具无需手工恢复 opcode 即可工作。

**按 Python 版本选择工具：** `uncompyle6` 支持 Python 2.x–3.8。对于 Python 3.9+ 的字节码，请使用 [`pycdc`](https://github.com/zrax/pycdc)（从源码编译：`git clone && cmake . && make`）。

**关键洞察：** Opcode 重映射会破坏所有标准反编译器。最快的修复办法是在 PyInstaller 打包产物中找到被修改的 `opcode.pyc`，与标准 Python 的 opcode 做 diff，并在反编译之前把目标的 `.pyc` 修补回标准 opcode。

---

## Pyarmor 8/9 静态脱壳（1shot）

- 工具：`Lil-House/Pyarmor-Static-Unpack-1shot`
- 用于在不执行样本代码的情况下处理 Pyarmor 8.x/9.x 的加密脚本
- 快速特征检查：payload 通常以 `PY` 加六位数字开头（不支持 Pyarmor 7 及更早版本的 `PYARMOR` 格式）

工作流程：
1. 确保目标目录中包含加密脚本以及匹配的 `pyarmor_runtime` 库。
2. 运行 one-shot 脱壳以生成 `.1shot.` 输出（反汇编 + 实验性反编译）。
3. 以反汇编结果为准；当反编译源码与字节码不一致时，用字节码进行核对。

```bash
python /path/to/oneshot/shot.py /path/to/scripts
```

可选参数：
```bash
# Specify runtime explicitly
python /path/to/oneshot/shot.py /path/to/scripts -r /path/to/pyarmor_runtime.so

# Write outputs to another directory
python /path/to/oneshot/shot.py /path/to/scripts -o /path/to/output
```

说明：
- `oneshot/pyarmor-1shot` 可执行文件必须在运行 `shot.py` 之前存在。
- 对于 PyInstaller 打包产物或归档文件，应先解包，再用 1shot 处理。

**关键洞察：** Pyarmor 8/9 通过运行时解密来包裹脚本。1shot 工具无需执行即可静态脱壳，它直接处理加密后的字节码和 `pyarmor_runtime` 库。当实验性反编译源码看起来不一致时，应以反汇编输出为准。

---

## DOS Stub 分析

PE 文件可以在 DOS stub 中隐藏代码：
1. 在 Ghidra/IDA 中检查是否存在庞大的 DOS stub
2. 在 DOSBox 中运行
3. 将其作为 16 位 DOS 程序加载到 IDA
4. 查找 `int 16h`（键盘输入）

**关键洞察：** PE 文件可以在 DOS stub（位于 PE 头之前）中嵌入一个功能完整的 16 位 DOS 程序。如果该 stub 异常大，就把它作为 16 位 DOS 程序加载到 IDA，或在 DOSBox 中运行——题目逻辑可能完全存在于 stub 之中。

---

## Unity IL2CPP 游戏

- 使用 Il2CppDumper 导出符号
- 如果 Il2CppDumper 失败，考虑 `global-metadata.dat` 可能被加密；在主二进制中搜索字符串/xref，并检查元数据加载路径中是否存在自定义解密，然后再导出。
- 查找 `Start()` 函数
- 密钥派生：`key = SHA256(companyName + "\n" + productName)`
- 用派生出的密钥解密服务器响应

请注意，PC 平台的可执行文件大多是 GameAssembly.dll 或 *Assembly.dll，Android 平台则是 libil2cpp.so。

**关键洞察：** IL2CPP 会把 C# 编译为原生代码，但 Il2CppDumper 可以恢复方法名和偏移。如果 dumper 失败，`global-metadata.dat` 很可能被加密了——请跟踪原生二进制中的元数据加载路径，找到自定义解密后再导出。

---

## HarmonyOS HAP/ABC 逆向（abc-decompiler）

- 目标文件：`.hap` 包及其内嵌的 `.abc` 字节码
- 工具：`https://github.com/ohos-decompiler/abc-decompiler`
- 从 releases 下载 `jadx-dev-all.jar`

启动时的关键注意事项：
- `java -jar` 可能进入 GUI 模式
- CLI 模式下请始终使用：

```bash
java -cp "./jadx-dev-all.jar" jadx.cli.JadxCLI [options] <input>
```

最常用的命令：
```bash
# Basic decompile to directory
java -cp "./jadx-dev-all.jar" jadx.cli.JadxCLI -d "out" ".abc"

# Decompile .abc (recommended for this scenario)
java -cp "./jadx-dev-all.jar" jadx.cli.JadxCLI -m simple -d "out_hap" "modules.abc"
```

本题推荐参数：
- `-m simple`：减少高层重构，以避免 SSA/PHI 相关的失败
- `--log-level ERROR`：只保留严重错误
- 完整推荐命令：

```bash
java -cp "./jadx-dev-all.jar" jadx.cli.JadxCLI -m simple --log-level ERROR -d "out_abc_simple" "modules.abc"
```

参数速查：
- `-d` 输出目录
- `--help` 帮助

说明：
- `.hap` 是一个包：先将其解压（zip），再定位并分析 `.abc`
- 对包含空格或非 ASCII 字符的路径加引号
- 每次运行使用新的输出目录名，以避免残留旧结果
- 报错并不总是意味着完全失败；优先查看 `out_xxx/sources/`
- 如果 `auto` 失败，先切换到 `-m simple`

标准工作流程：
1. 以 `-m simple --log-level ERROR` 运行
2. 检查输出中的关键业务文件（例如 `pages/Index.java`）
3. 如需要更干净的结果，改用 `-m auto` 或 `-m restructure` 重试
4. 如果某些方法仍然失败，保留 `simple` 的输出，并通过其他路径继续分析逻辑

**关键洞察：** HarmonyOS 的 `.hap` 包是包含 `.abc` 字节码的 ZIP 归档。使用 abc-decompiler 的 CLI 模式（`jadx.cli.JadxCLI`）并加上 `-m simple` 可获得最可靠的反编译——直接运行时可能启动 GUI 模式而非处理文件。

---

## Brainfuck/深奥语言

- 检查是否由已知工具（BF-it）编译
- 理解纸带/内存模型
- 对单元格操作做静态分析

### Brainfuck 逐字符静态分析（BSidesSF 2026）

**模式（i-love-my-bf-part1）：** 逐字符校验输入的 BF 程序遵循一个可识别的模式：`,`（读取字符）后面跟着一串 `+` 操作，其数量恰好等于该字符期望的 ASCII 值。

**提取技巧：**
```python
import re

bf_code = open('challenge.bf', 'r').read()

# Split on comma (input read) — each segment handles one character
segments = bf_code.split(',')
expected = []

for seg in segments[1:]:  # Skip preamble before first comma
    # Count consecutive '+' operations before any branch/output
    plus_count = 0
    for ch in seg:
        if ch == '+':
            plus_count += 1
        elif ch in '-.[]><':
            break  # Stop at first non-increment operation
    if plus_count > 0:
        expected.append(chr(plus_count % 256))

flag = ''.join(expected)
print(f"Flag: {flag}")
```

**变体：**
- `-` 操作：字符值 = `256 - minus_count`
- 混用 `+`/`-`：由净增量决定值
- 字符之间重置单元格（`[-]`）：每个片段相互独立
- 基于循环的乘法：`[->>+++<<]` 表示乘以 3 —— 统计内层的操作次数

**检测：** 较大的 BF 文件，呈现重复的“`,` 后跟许多 `+` 或 `-` 字符、再接比较结构（`[-]` 或 `[->+<]` 模式）”的模式。

**关键洞察：** 检查输入的 BF 程序在结构上很简单——每个输入字节都与通过递增单元格构造出的常量进行比较。提取递增次数即可恢复期望的输入，无需运行程序。

**参考：** BSidesSF 2026 "i-love-my-bf-part1"

### 基于读取次数 Oracle 的 Brainfuck 侧信道（BSidesSF 2026）

**模式（i-love-my-bf-part2）：** 当 BF 程序逐字符校验输入时，正确的字符会让程序消耗更多的输入字节（从而推进到下一个位置继续检查）。通过统计每个候选输入会执行多少个 `,`（读取）操作，触发读取次数最多的那个字符就是正确字符。

```python
import itertools

def bytes_read_running_bf(bf_code, input_iter, braces):
    """Run BF and count how many input bytes were consumed."""
    tape = [0] * 30000
    ptr = ip = reads = 0
    input_list = list(input_iter)
    input_idx = 0
    while ip < len(bf_code):
        c = bf_code[ip]
        if c == ',':
            if input_idx < len(input_list):
                tape[ptr] = input_list[input_idx]
                input_idx += 1
                reads += 1
            else:
                return reads
        elif c == '.': pass
        elif c == '+': tape[ptr] = (tape[ptr] + 1) % 256
        elif c == '-': tape[ptr] = (tape[ptr] - 1) % 256
        elif c == '>': ptr += 1
        elif c == '<': ptr -= 1
        elif c == '[' and tape[ptr] == 0: ip = braces[ip]
        elif c == ']' and tape[ptr] != 0: ip = braces[ip]
        ip += 1
    return reads

# Recover flag character by character
PRINTABLE = list(range(32, 127))
flag = []
for pos in range(50):  # max flag length
    best_byte = None
    max_reads = 0
    baseline = bytes_read_running_bf(bf, flag + [PRINTABLE[0]], braces)
    for b in PRINTABLE[1:]:
        reads = bytes_read_running_bf(bf, flag + [b], braces)
        if reads > baseline:
            best_byte = b
            break
    if best_byte is None:
        break
    flag.append(best_byte)
print(bytes(flag).decode())
```

**关键洞察：** BF 输入校验程序是顺序执行的——它读取一个字符、检查它，只有匹配时才会读取下一个。导致更多读取次数的字符是正确的，因为程序越过了校验关卡去检查下一个位置。

**参考：** BSidesSF 2026 "i-love-my-bf-part2"

### Brainfuck 比较惯用法检测（BSidesSF 2026）

**模式（i-love-my-bf-part3）：** 由高层语言编译而来的 BF 程序会使用可识别的比较惯用法。相等性检查 `<[-<->] +<[>-<[-]]>[-<+>]` 会比较两个相邻的单元格。通过给 BF 解释器插桩，在执行过程中检测这一模式，就可以直接从纸带中提取比较的操作数（期望的 flag 字节）。

```python
EQ_PATTERN = "<[-<->] +<[>-<[-]]>[-<+>]"

def instrumented_bf_run(bf_code, dummy_input):
    """Run BF, detect equality comparisons, extract operands."""
    tape = [0] * 30000
    ptr = ip = 0
    comparisons = []

    while ip < len(bf_code):
        # Check if current position starts the eq pattern
        if bf_code[ip:ip+len(EQ_PATTERN)] == EQ_PATTERN:
            # The two cells being compared are at ptr-2 and ptr-1
            lhs = tape[ptr - 2]  # User input byte
            rhs = tape[ptr - 1]  # Expected byte
            comparisons.append((chr(lhs), chr(rhs)))
        # ... normal BF execution ...
        ip += 1

    return comparisons

# Expected bytes from comparisons reveal the flag
```

**关键洞察：** 编译后的 BF 程序会为相等比较、条件分支和循环等操作复用固定的惯用法。在 BF 源码中或在执行过程中对这些惯用法做模式匹配，就能在无需完全理解程序逻辑的情况下提取常量。

**常见 BF 惯用法：**
- `[-]` —— 清空单元格（置为 0）
- `[->+<]` —— 将单元格向右移动
- `<[-<->] +<[>-<[-]]>[-<+>]` —— 两个单元格的相等比较

**参考：** BSidesSF 2026 "i-love-my-bf-part3"

---

## UEFI 二进制分析

```bash
7z x firmware.bin -oextracted/
file extracted/* | grep "PE32+"
```

- Bootkit 会替换引导加载程序
- 自定义 VM 保护解密逻辑
- 将 VM 字节码提升（lift）为 C 代码

**关键洞察：** UEFI 二进制是 PE32+ 可执行文件。用 `7z` 解压固件，用 `file` 识别 PE 文件，再将其加载到 Ghidra/IDA 中。Bootkit 会替换引导加载程序，因此应重点关注 DXE 驱动和 Boot Services 协议中的题目逻辑。

---

## 转译为 C

对于重度混淆的代码：
```python
for opcode, args in instructions:
    if opcode == 'XOR':
        print(f"r{args[0]} ^= r{args[1]};")
    elif opcode == 'ADD':
        print(f"r{args[0]} += r{args[1]};")
```

使用 `-O3` 编译以启用常量折叠。

**关键洞察：** 把混淆的 VM 字节码转译为 C 并用 `-O3` 编译，可以让编译器的常量折叠和死代码消除自动简化算法。对于复杂的指令集，这比手工去混淆更快。

---

## 代码覆盖率侧信道攻击

**模式（Coverup，Nullcon 2026）：** PHP 题目在提供加密输出的同时，还提供了 XDebug 代码覆盖率数据。

**工作原理：**
- PHP 代码使用 `xdebug_start_code_coverage(XDEBUG_CC_UNUSED | XDEBUG_CC_DEAD_CODE | XDEBUG_CC_BRANCH_CHECK)`
- 加密过程使用依赖数据的分支：`if ($xored == chr(0)) ... if ($xored == chr(1)) ...`
- 覆盖率 JSON 揭示了加密过程中执行了哪些分支
- 这泄漏了出现过的 XOR 中间值集合

**利用：**
```python
import json

# Load coverage data
with open('coverage.json') as f:
    cov = json.load(f)

# Extract executed XOR values from branch coverage
executed_xored = set()
for line_no, hit_count in cov['encrypt.php']['lines'].items():
    if hit_count > 0:
        # Map line numbers to the chr(N) value in the if-statement
        executed_xored.add(extract_value_from_line(line_no))

# For each position, filter candidates
for pos in range(len(ciphertext)):
    candidates = []
    for key_byte in range(256):
        xored = plaintext_byte ^ key_byte  # or reverse S-box lookup
        if xored in executed_xored:
            candidates.append(key_byte)
    # Combined with known plaintext prefix, this uniquely determines key
```

**关键洞察：** 代码覆盖率是一个强大的 oracle——它告诉你走了哪些条件路径。任何带有数据依赖分支的加密都会通过覆盖率泄漏信息。

**缓解措施检测：** 查找无分支/常数时间的加密实现，这类实现可以抵御该攻击。

---

## 函数式语言逆向（OPAL）

**模式（Opalist，Nullcon 2026）：** 二进制由 OPAL（Optimized Applicative Language，一种纯函数式语言）编译而成。

**识别标志：**
- `.impl`（实现）和 `.sign`（签名）源文件
- `IMPLEMENTATION` / `SIGNATURE` 关键字
- 嵌套的 `IF..THEN..ELSE..FI` 结构
- 以 `f1`、`f2`、……`fN` 命名的函数（数字命名）
- 大量使用 `seq[nat]`、`string`、`denotation` 类型

**逆向思路：**
1. 纯函数在数学上可逆——把流水线中的每一步反过来
2. 识别变换链：`f_final(f_n(...f_2(f_1(input))...))`
3. 为每个函数构造其逆函数

**对 scramble 函数的聚合暴力搜索：**
当某个变换累积的状态依赖于原始（未知）值时：
```python
# Example: f8 adds cumulative offset based on parity of original bytes
# offset contribution per element depends on whether pre-scramble value is even/odd
# Total offset S = sum of contributions, but S mod 256 has only 256 possibilities

decoded = base64_decode(target)
for total_offset_S in range(256):
    candidate = [(b - total_offset_S) % 256 for b in decoded]
    # Verify: recompute S from candidate values
    recomputed_S = sum(contribution(i, candidate[i]) for i in range(len(candidate))) % 256
    if recomputed_S == total_offset_S:
        # Apply remaining inverse steps
        result = apply_inverse_substitution(candidate)
        if all(32 <= c < 127 for c in result):
            print(bytes(result))
```

**关键经验：** 当 scramble 函数存在先有鸡还是先有蛋的依赖关系（结果依赖未知的原始值）时，应对聚合效果做暴力搜索（通常 mod 256 只有 256 种可能），而不是枚举所有可能的状态（指数级）。

---

## 特定 Python 版本字节码（VuwCTF 2025）

**模式（A New Machine）：** 题目针对特定的 Python 版本（例如 3.14.0 alpha）。

**关键要求：** 必须编译该确切版本的 Python 才能反汇编字节码——alpha/beta 版本的 opcode 与稳定版不同。

```bash
# Build specific Python version
wget https://www.python.org/ftp/python/3.14.0/Python-3.14.0a4.tar.xz
tar xf Python-3.14.0a4.tar.xz
cd Python-3.14.0a4 && ./configure && make -j$(nproc)
./python -c "import dis, marshal; dis.dis(marshal.loads(open('challenge.pyc','rb').read()[16:]))"
```

**常见校验方式：** 将 flag 与 ASCII 值平方组成的元组进行比较：
```python
# Reverse: flag[i] = sqrt(expected_tuple[i])
import math
flag = ''.join(chr(int(math.isqrt(v))) for v in expected_values)
```

---

## 非双射替换密码逆向

**模式（Coverup，Nullcon 2026）：** S-box/替换表存在碰撞（多个输入映射到同一输出）。

**检测：**
```python
sbox = [...]  # substitution table
if len(set(sbox)) < len(sbox):
    print("Non-bijective! Collisions exist.")
```

**构建反向查找表：**
```python
from collections import defaultdict
rev_sub = defaultdict(list)
for i, v in enumerate(sbox):
    rev_sub[v].append(i)
# rev_sub[output] = [list of possible inputs]
```

**消歧策略：**
1. 已知明文格式（例如 `ENO{`、`flag{`）可确定已知位置上的密钥字节
2. 侧信道数据（代码覆盖率、时序）可排除不可能的候选
3. 可打印 ASCII 约束（32-126）可缩小候选空间
4. 重新加密候选并与已知密文核对

---

## FRACTRAN 程序求逆（Boston Key Party 2016）

FRACTRAN：一种深奥语言，其计算过程是按分数表反复做乘法。输入被编码为素因数分解（把 ASCII 值作为连续素数的指数）。求逆方法：交换每个分数的分子和分母，把“成功”输出反向通过反转后的程序运行。

```python
# Original: for each step, find first fraction where n*frac is integer
def fractran_step(n, fractions):
    for num, den in fractions:
        if (n * num) % den == 0:
            return (n * num) // den
    return None  # Halt

# Inversion: swap num/denom in fraction table
inverted = [(d, n) for n, d in fraction_table]
# Run target output through inverted program to recover input
```

**关键洞察：** FRACTRAN 程序可以通过交换分子和分母来求逆。素因数分解编码是理解 I/O 的关键——对结果做因数分解，提取连续素数的指数，再映射为 ASCII。

**检测：** 题目提到分数、素因数分解，或给出一列有理数。

---

## GNU Make 图灵机模拟器（Hack.lu 2018）

**模式：** 一个 `Makefile` 仅使用 Make 宏实现了一台图灵机。纸带是编码为 `+++-` 的一元数（每个 `+` 代表 1，每个 `-` 代表 0），状态转移表是 14 个以空白分隔的词（每个 9 bit），递归的 `$(eval)` 调用驱动状态机直至停机。逆向方法：解码转移表，并将其与 [bbchallenge.org](https://bbchallenge.org) 数据库中的已知 busy-beaver 机器进行匹配，或者用 Python 重新实现该解释器。

```make
# Example sink — 14 words of 9 bits each form the transition table
PROGRAM := 0 1A 1R 1 1B 1L 1 1C 1R 0 1D 1L 0 1A 1L 1 1E 1R 1 1A 1L \
           1 1A 1L 0 1E 1R 0 1F 1R 0 1F 1L 1 1E 1L 1 1H 1R 0 1C 1R
```

```python
# Python decoder for the table
def decode_transition(word):
    bits = int(word, 2)
    write = bits >> 7 & 1
    move  = "LR"[bits >> 6 & 1]
    state = chr(ord("A") + (bits & 0x3F))
    return write, move, state

# Simulate until HALT
tape = [0] * 4096
head = 2048
state = "A"
while state != "H":
    symbol = tape[head]
    idx = (ord(state) - ord("A")) * 2 + symbol
    write, move, state = decode_transition(PROGRAM[idx])
    tape[head] = write
    head += 1 if move == "R" else -1
print(sum(tape))   # Busy-beaver score → hashed for the flag
```

**关键洞察：** `Makefile` 通过递归的 `$(eval)` 和字符串替换是图灵完备的，因此任何只给出“一个 Makefile”的 CTF 题目都可能隐藏着一个完整的解释器。最快的逆向路径是把转移表作为文本提取出来、解码每个词，然后在本地模拟，或搜索公开的 busy-beaver 数据库——大多数手写的 BB 机器在前 6 个状态内就与已发表的机器一致。用 `make -n` 可以查看展开后的命令而不实际执行，用 `make -d` 可以观察递归 eval 图。

**参考：** Hackover CTF 2018 — Flagmaker，writeup 11503
