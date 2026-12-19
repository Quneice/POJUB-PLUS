---
tags:
  - use-after-free
  - type-confusion
  - got-overwrite
platform: pwnable.tw
points: 500
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "员工类结构体中的 use-after-free 漏洞允许破坏函数指针，从而将执行流劫持到 system。"
proof-of-concept: no
---

# Stupid Boss — pwnable.tw (500 pts)

[← 返回 pwnable.tw 挑战索引](README.md)

> `nc chall.pwnable.tw 10409`
>
> Flag: `FLAG{My_5+up1d_B0s5es_ar3_s0_dumb_th3y_Thlnk_J4v4_&_J4v45cripT_4r3_th3_s4m3}`

## 挑战概览

一个 C++11 的 "programmer RPG" 二进制（x86-64，PIE，Full RELRO，NX，Canary），基于 glibc 2.23 构建。玩家在类似石头剪刀布的游戏中与史莱姆战斗，以获得各语言的 EXP。当达到技能阈值时，"stupid bosses" 会分配两个项目（Trojan 和 Web），每个项目包含两个 `Language*` 槽位，可以查看和更改。题目提供了源码（`stupid.cpp`）。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
```

## 关键数据结构

### Language 子类布局（所有子类，64 字节）

| 偏移 | 字段 | 备注 |
|--------|-------|-------|
| `0x00` | `vptr` | 虚表指针（`info()` 是虚函数） |
| `0x08` | `LANG lang` | 枚举值 |
| `0x10` | `std::string name` | 32 字节（SSO） |
| `0x30` | `unsigned long ratio` | 由 `basic_info()` 原样打印为 `"Ratio: <ratio> %"` |
| `0x38` | `version` | **`char*`**（用于 `L_C` / `L_Javascript`）；**`double`**（用于 `L_Python` / `L_Java` / `L_Ruby`） |

`info()` 是虚函数（通过 vptr 分派）；`set_version()` **不是虚函数**（由 `set_lang()` 中的静态类型分派）。

### 项目

- **Trojan**：语言为 ASM、C、Python（Python 在 500 技能时解锁）
- **Web**：语言为 Ruby、Java、Javascript（Javascript 在 500 技能时解锁）

## 漏洞

### V1 — 通过 `compatible()` 的类型混淆（主要漏洞，可利用）

**根本原因：** `change_language()` 根据 `compatible()` 决定是*原地编辑*还是*替换*。当判定为 "compatible" 时，`set_lang()` 使用 `reinterpret_cast` 在**旧对象**上调用**新类型的**非虚函数 `set_version()` —— 而不改变 vptr 或内存布局。

```cpp
if (compatible(new_lang, lang_list[i]->get_lang())) {
    lang_list[i]->set_ratio(r);
    set_lang(&lang_list[i], new_lang, r, /*just_edit=*/true);  // reinterpret_cast!
} else {
    delete lang_list[i];
    set_lang(&lang_list[i], new_lang, r, /*just_edit=*/false); // new object
}
```

两个有缺陷的 `compatible()` 实现：

```cpp
// Web::compatible — "I hate my stupid Boss A" — SUBSTRING test
bool Web::compatible(LANG l1, LANG l2) {
    return strstr(LANG_NAME[l2].c_str(), LANG_NAME[l1].c_str());
}
// "Java" is a substring of "Javascript" => treating L_Javascript as L_Java is "compatible"

// Trojan::compatible — "Stupid Boss B thinks C and Python are pretty similar"
bool Trojan::compatible(LANG l1, LANG l2) {
    ...
    if (big == "Python" && small == "C") return true;
    ...
}
// C <-> Python confusion is explicitly allowed
```

**影响 —— 任意读（Trojan：C ↔ Python）：**
1. 初始为一个 `L_C` 对象（其 `char* version` 位于偏移 `0x38`）。
2. "变更"为 Python（compatible）→ 调用 `L_Python::set_version()` = `scanf("%lf", &version)` → 将一个 `double`（8 字节，编码目标地址）写到 `char*` 上。
3. vptr 仍然是 `L_C` 的 → `L_C::info()` 执行 `cout << "C standard version: " << (char*)version` → **打印任意地址处的字符串**。

```python
# Encode address as double, read back as C string
addr_as_double = struct.unpack('<d', p64(target_addr))[0]
set_python(ratio, repr(addr_as_double))
show()  # "C standard version: <bytes at target_addr>"
```

**影响 —— 任意写（Web：Javascript ↔ Java）：**
1. 初始为一个 `L_Javascript` 对象（其 `char* version` 位于偏移 `0x38`）。
2. "变更"为 Java（compatible，因为 `"Java" ⊂ "Javascript"`）→ 调用 `L_Java::set_version()` = `scanf("%lf", &version)` → 用编码为 double 的目标地址覆盖 `char*`。
3. "变更"回 Javascript → 调用 `L_Javascript::set_version()` = `read(0, version, 20)` → **向任意地址写入 20 字节**。

### V2 — `scanf` 未初始化变量泄露（可利用）

**根本原因：** `create()` 和 `change_language()` 通过 `scanf("%lu", &r)` 读取 ratio。如果输入不是数字（例如 `"+"`、`"-"`、`".5"`），`scanf` 会失败且不写入 `r`，使其保持**未初始化**。残留的栈值成为对象的 `ratio`，之后由 `basic_info()` 精确打印出来。

```cpp
unsigned long r;          // uninitialized
scanf("%lu", &r);         // "+" → conversion fails → r untouched
set_lang(&lang_list[i], lang, r, false);  // r = stale stack pointer
// Later: basic_info() prints "Ratio: <stale_value> %"
```

**影响：** 在 `create()` 期间（从调用栈深处调用：`main → fight_slime → boss → make_web → create`），未初始化的 `r` 保存着一个**残留的栈指针**。这个精确的指针会以十进制整数打印出来，给出毫无不确定性的精确栈地址泄露。

### V3 — `read()` 在无效地址上不崩溃（次要，使能条件）

**根本原因：** `L_Javascript::set_version()` 使用 `read(0, version, 20)`。如果 `version` 指向未映射的地址，`read()` 会返回 `-1`（EFAULT），但**不会**使进程崩溃。输入仍然留在 stdin 缓冲区中未被消耗。

**影响：** 可用作**地址探测 oracle** —— 发送探测载荷，检查输入是被消耗还是仍留在缓冲区（分别表示有效地址与无效地址）。当不使用 `scanf` 泄露（V2）时，这可以用于暴力枚举堆基址。

### V4 — 史莱姆战斗的可预测 RNG（使能条件）

**根本原因：** Minion 史莱姆使用 `srand(0x44444444 + 4444 * k)` 和确定性静态种子。King 史莱姆使用 `srand(time(NULL))`。

```cpp
// SlimeMinion::genNum()
static int seed = 0x44444444;
seed += 4444;
srand(seed);
for (int i = 0; i < 5; i++) number[i] = rand() % 5;

// SlimeKing::fight()
srand(time(NULL));
number = rand() % 5;
```

**影响：** 通过复现 glibc 的 `rand()`（借助 `ctypes.CDLL`），所有史莱姆的数字都可以预测并确定性地获胜，从而将刷到 4 种语言各 500 EXP 的过程自动化（约 15-30 场战斗）。

## 利用路径

### 路径 A — `scanf` 栈泄露 → 类型混淆读/写 → `__free_hook = system`（最常见）

**使用者：** 解法 370、821、2311、3148、7905、22319、5586、6748、18331，以及随题提供的 `exp.py`

1. **刷级：** 预测 RNG，不断获胜直到 Trojan 和 Web 两个项目都被创建。在 `create()` 期间，对 ratio 输入 `"+"` / `"-"` → V2 泄露一个栈指针。

2. **泄露栈指针：** 对项目调用 `show_info()`，会将泄露的栈地址打印为 `"Ratio: <decimal> %"`。

3. **任意读（Trojan）：** 在槽位中设置 `L_C`，然后以 `version = addr_as_double` "变更"为 Python → 通过 `show_info()` 读取目标地址处的 C 字符串。
   - 从泄露的栈区域读取一个 **PIE 指针**（通常是 `binary_base + 0x20d048`）。
   - 从二进制的 GOT 或 BSS 读取一个 **libc 指针**（例如 `GOT[read]`、`GOT[scanf]` 或 `stdin`）。

4. **任意写（Web）：** 在槽位中设置 `L_Javascript`，然后以 `version = addr_as_double` "变更"为 Java → 覆盖 `char*`。再"变更"回 Javascript → `read(0, version, 20)` 向目标地址写入 20 字节。

5. **获取 shell：** 将 `system` 写入 `__free_hook`。将 `"/bin/sh\0"` 放在一个已知的可写地址处。通过将某个 Javascript 槽位切换为不兼容的语言（Ruby），触发 `free("/bin/sh")`，过程为 `delete` → `~L_Javascript()` → `free(version)` → `system("/bin/sh")`。

   `~L_Javascript` 析构函数调用 `memset(version, 0, malloc_usable_size(version))`，然后才执行 `delete[] version`。为了防止 `/bin/sh` 被清零，伪造 chunk 被构造为让 `malloc_usable_size()` 返回 0（即下一个 chunk 的 `PREV_INUSE` 位 = 0）。

**可靠性：** 每次连接约 95%+（仅在泄露的栈值异常时失败）。

---

### 路径 B — `scanf` 泄露 → 类型混淆 → 经由 `__malloc_hook` / `__realloc_hook` 的 One-Gadget

**使用者：** 解法 821、6748、34817

泄露链与路径 A 相同，但不使用 `__free_hook + system`，而是将一个 `one_gadget` 地址写入 `__malloc_hook`（或使用 `__realloc_hook` + `realloc` 跳板技巧来处理栈对齐）。由后续任意 `new` / `malloc` 调用触发。

**注意事项：** `one_gadget` 的约束（`[rsp+X]==NULL`、`rax==NULL`）在 C++ `new`/`delete` 调用点常常无法满足。若干解法报告需要仔细选择触发点，或使用 `realloc` 跳板。

---

### 路径 C — `scanf` 泄露 → 类型混淆 → 栈 ROP

**使用者：** 解法 2311、18331

1. 与路径 A 一样泄露栈 + libc。
2. 从 libc 读取 `__environ` 以获取精确的栈帧指针。
3. 利用任意写，布置 ROP 链（`pop rdi; ret; "/bin/sh"; system`）于 `manage_project()` 或其他函数的返回地址处。
4. 从该函数返回 → ROP 触发 → shell。

---

### 路径 D — `stdout` Vtable 劫持（FSOP）

**使用者：** 解法 9251

1. 通过类型混淆读泄露 PIE 基址和 libc。
2. 将 `one_gadget` 写入 `stdout` vtable 的 `__xsputn` 槽位。
3. 后续任意 `cout <<` 都会触发被破坏的 vtable → shell。

**注意：** 仅在 glibc 2.23 上有效（无 vtable 校验）。

---

### 路径 E — 堆暴力枚举（无 `scanf` 泄露）

**使用者：** 解法 8153、9251、564（在发现 V2 之前）、1351

部分解题者没有发现 `scanf` 未初始化变量的技巧。他们改为：
1. 通过 Python→C 类型混淆泄露堆地址的约 16 位（打印 `double` 会使指针值丢失精度，但会暴露高位）。
2. 使用 V3（`read()` oracle）**暴力枚举剩余位**：将 `L_Javascript::version` 指向候选地址，检查 `read()` 成功还是失败。
3. 找到堆基址后，扫描堆中的 vtable 指针 → PIE 基址 → GOT → libc。

**可靠性：** 慢得多（数百次探测），有报告称成功率 1/1500；另一些通过优化（用长 ASM 字符串扩大堆、二分查找）约需 1 分钟。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 栈指针泄露 | V2：`scanf` 对 `"+"` 失败 | 确定性 |
| 任意读（C 字符串） | V1：C↔Python 类型混淆 | 确定性（泄露之后） |
| 任意写（20 字节） | V1：Java↔Javascript 类型混淆 | 确定性（泄露之后） |
| 地址 oracle | V3：`read()` EFAULT 不崩溃 | 确定性但较慢 |
| RNG 预测 | V4：复现 glibc `rand()` | 确定性 |
| 代码执行 | `__free_hook`/`__malloc_hook`/栈 ROP | 确定性（在任意读/写之后） |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
__free_hook  = 0x3c57a8
__malloc_hook = 0x3c3b10
system       = 0x45390
one_gadgets  = [0x45216, 0x4526a, 0xef6c4, 0xf0567]
stdin        = 0x3c48e0
environ      = 0x3c5f38
```

## 解法文章

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `370.md` | A | scanf 泄露 → C↔Python 读 → Java↔JS 写 → `__free_hook` | 两个完整脚本 |
| `821.md` | A + B | scanf 泄露 → 读栈/PIE/libc → `__malloc_hook` one_gadget | 用于预测的远程 rand 服务器 |
| `2311.md` | A + C | scanf `"++"` 泄露 → 从栈读取 libc → 将 one_gadget 写入栈 | 漏洞描述简明 |
| `3148.md` | A | scanf `"+"` 泄露 → 读取 GOT → `__free_hook` + system | 较乱但可用 |
| `564.md` | E | Python→C 部分堆泄露 → `read()` 暴力枚举 → 堆扫描 | 报告成功率 1/1500 |
| `7905.md` | A | scanf `"+"` 泄露 → 包含伪造 chunk 的全面文章 | 最详细的分析 |
| `8153.md` | E | 未使用 scanf 技巧；`read()` oracle 暴力枚举 + 堆扫描 | 自制的 IEEE754 转换器 |
| `9251.md` | E + D | 堆暴力枚举 → vtable 扫描 → `stdout` vtable 劫持 | 未使用 scanf 泄露 |
| `34817.md` | E + B | Python→C 泄露 → 堆暴力枚举 → PIE → `__malloc_hook` | 较长的二分查找方案 |
| `31599.md` | — | 称 "最糟糕的方式，成功率 1/1500" | 细节极少 |
| `375.md` | E | 通过 `read()` oracle 暴力枚举堆 → PIE → libc → `__free_hook` | 周期性堆喷射以加快扫描 |
| `1351.md` | E | `read()` oracle + 堆遍历 → vtable → PIE → `__free_hook` | 用 ASM 堆喷射扩大目标 |
| `10128.md` | A | scanf `"++"` → 堆搜索 → vtable → `__free_hook` | 对堆范围做二分查找 |
| `14523.md` | A | scanf `"+"` → 栈 → 通过 GOT 获取 PIE → libc → `__free_hook` | 思路清晰 |
| `18331.md` | A | scanf `"+"` → 栈 → `read()` 暴力枚举回退 | 未预测史莱姆（仅重试） |
| `22319.md` | A | scanf `"+"` → 栈 → PIE → libc → `__free_hook` | 未预测史莱姆 |
| `5586.md` | A | scanf `"+"` → 栈 → libc → `__free_hook` | 只打 King 史莱姆的策略 |
| `6748.md` | A + B | scanf `"+"` → 栈 → `__realloc_hook` + `realloc` 跳板 | 栈对齐技巧 |

## 文件

| 文件 | 描述 |
|------|-------------|
| `artifacts/stupid.cpp` | 题目源码（作者提供） |
| `artifacts/stupid` | 题目二进制（已 strip，PIE） |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `exp.py` | 可用的利用脚本（路径 A：scanf 泄露 + 类型混淆读/写 + `__free_hook`） |
| `desc.txt` | 题目描述 |
| `solution/*.md` | 社区解法文章（27 篇） |
