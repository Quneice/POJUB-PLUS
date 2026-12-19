---
tags:
  - type-confusion
  - use-after-free
  - vtable-hijack
platform: pwnable.tw
points: 400
arch: x86-64
libc: glibc-2.23
relro: full
canary: yes
nx: yes
pie: yes
references:
  - https://pwnable.tw/challenge/
description: "将不匹配的 C++ 派生类对象重新分配到已释放的槽位中会导致类型混淆，从而可将 vtable 重定向到 system。"
proof-of-concept: no
---

# Ghost Party — pwnable.tw (400 分)

[← 返回 pwnable.tw 题目索引](README.md)

> `nc chall.pwnable.tw 10401`
>
> Flag: `FLAG{D0n7_f0g07_7H3_c0pY_c0Ns7Ruc70R}`

## 题目概览

一个 C++ 幽灵管理程序（x86-64、PIE、Full RELRO、NX、Stack Canary），基于 glibc 2.23 编译，附带了源码（`ghostparty.cpp`）。玩家管理一个由多态幽灵对象组成的 `vector<Ghost*> ghostlist` —— 共有 10 个幽灵子类（Werewolf、Devil、Zombie、Skull、Mummy、Dullahan、Vampire、Yuki-onna、Kasa-obake、Alan）。每个子类都有自己的 vtable、虚方法（`speak`、`changemsg`、`ghostinfo`、析构函数）以及类特有字段（有些是裸 `char*` 指针，有些是 `std::string`）。

```bash
checksec:
  Arch:     amd64-64-little
  RELRO:    Full RELRO           # GOT read-only
  Stack:    Canary found
  NX:       NX enabled
  PIE:      PIE enabled
```

## 漏洞

### V1 — Vampire 缺少拷贝构造函数（主要漏洞，Use-After-Free / Double-Free）

**根因：** `Vampire` 类有一个裸 `char *blood` 成员，使用 `new char[]` 分配，但**没有用户定义的拷贝构造函数**。编译器生成的默认拷贝构造函数会对 `blood` 执行**浅拷贝**（只复制指针，不复制数据）。与此同时，`~Vampire()` 会调用 `delete[] blood`。

```cpp
class Vampire : public Ghost {
    // NO copy constructor defined!
    // Compiler generates: Vampire(const Vampire &v) { blood = v.blood; ... }
    ~Vampire() { delete[] blood; }  // frees the shared pointer
private:
    char *blood;
};
```

`smalllist<T>()` 函数的选项 3（“Join and hear what the ghost say”）会调用 `speaking(*ghost)`，而该函数**按值**传入幽灵对象：

```cpp
template <class T>
void speaking(T ghost) {   // pass-by-value → copy constructor called
    ghost.speak();
};                          // temporary destroyed → ~Vampire() → delete[] blood

// In smalllist(), option 3:
case 3:
    ghostlist.push_back(ghost);   // ghost added to list (original pointer)
    speaking(*ghost);             // *ghost copied → shallow copy of blood
    // ~Vampire temporary dies → delete[] blood → UAF on original's blood!
```

**影响：** 执行 `smalllist(vampire, 3)` 后，Vampire 的 `blood` 指针变成一个指向已释放堆内存的**悬垂指针**。读取 `blood`（经由 `ghostinfo()`）会泄漏堆/libc 数据。之后原 Vampire 的 `~Vampire()` 会对该 chunk 再次释放，形成 double-free。

### V2 — Alan 缺少针对 `lightsaber` 的析构处理（Use-After-Free）

**根因：** `Alan` 类把 `lightsaber` 存为 `char*`，而该指针赋值自临时 `std::string::c_str()` 的返回值。`std::string` 在 `addlightsaber()` 返回时被销毁，导致 `lightsaber` 成为悬垂指针。

```cpp
class Alan : public Ghost {
    void addlightsaber(string str) {
        lightsaber = (char*)str.c_str();  // points to temporary string's buffer
    }                                     // str destroyed → lightsaber dangles
    ~Alan() {};                           // no delete → no double-free, but UAF on read
private:
    char *lightsaber;
};
```

**影响：** 构造完成后，Alan 的 `lightsaber` 指针指向已释放的堆内存。通过 `ghostinfo()` 读取它会泄漏当前占用该 chunk 的数据 —— 通常是 `stdout`（`_IO_2_1_stdout_`）地址或堆元数据（fd/bk 指针），从而得到 **libc 或堆泄漏**。

### V3 — Devil/Zombie/Werewolf 有正确的拷贝构造函数（不受影响）

这些类定义了显式的拷贝构造函数，会对裸指针做深拷贝。它们作为对比，用来说明 Vampire 缺少拷贝构造函数的问题。

```cpp
class Devil : public Ghost {
    Devil(const Devil &copyghost) {
        // ...
        power = new char[strlen(copyghost.power)+1];  // deep copy
        strcpy(power, copyghost.power);
    };
};
```

## 关键数据结构

### Ghost 对象布局（基类，约 0x68 字节）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00` | `vtable` | `void**`（编译器生成） |
| `0x08` | `age` | `int` |
| `0x10` | `name` | `char*`（堆分配） |
| `0x18` | `type` | `std::string`（SSO 内联或堆） |
| `0x38` | `msg` | `std::string`（SSO 内联或堆） |

### Vampire 对象（继承 Ghost，约 0x70 的 chunk = 0x60 可用）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00`–`0x57` | Ghost 基类字段 | (vtable, age, name, type, msg) |
| `0x58` | `blood` | `char*` ← 存在漏洞的字段 |

### Werewolf 对象（约 0x70 的 chunk）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00`–`0x57` | Ghost 基类字段 | |
| `0x58` | `trans` | `int`（满月标志） |

### Alan 对象（约 0x70 的 chunk）

| 偏移 | 字段 | 类型 |
|--------|-------|------|
| `0x00`–`0x57` | Ghost 基类字段 | |
| `0x58` | `lightsaber` | `char*` ← 构造后即悬垂 |

## 利用路径

所有解法都利用 V1（Vampire 浅拷贝）和/或 V2（Alan 悬垂 lightsaber）完成初始泄漏，随后在代码执行策略上分道扬镳。

---

### 路径 A — Vampire UAF → 泄漏 + Fastbin Dup → 覆盖 `__malloc_hook`

**使用者：** 解法 185、821、1912、2972、34817 等众多解法

**步骤：**

1. **通过 Vampire 悬垂的 `blood` 泄漏 libc**：
   - 创建带大 `blood` 的 Vampire（例如 `0x100` 字节 → 落入 unsorted bin 尺寸）。使用选项 3 → `blood` 被释放。
   - 被释放 chunk 的 fd/bk 中存放着 main_arena 指针。`showinfo(vampire)` 打印的 `Blood:` 即为 libc 泄漏。

2. **通过 Vampire double-free 进行 Fastbin 重复分配**：
   - 创建 `blood` 大小为 0x60 的 Vampire（→ 0x70 chunk，fastbin）。使用选项 3 → blood 被释放（第一次释放）。
   - `rmghost(vampire)` → `~Vampire` 再次调用 `delete[] blood` → 对同一个 0x70 chunk 形成**double-free**。

3. **Fastbin 投毒** → 分配到 `__malloc_hook - 0x23`：
   - 分配一个新对象，其 0x70 大小的分配会从被破坏的 fastbin 中读取，把 `__malloc_hook - 0x23` 写入作为下一个 fd 指针。
   - 再进行两次 0x70 分配 → 第三次落到 `__malloc_hook - 0x23`。
   - 在偏移 +0x13 处写入 `one_gadget`（即 `__malloc_hook`）。

4. **触发 `malloc`** → `one_gadget` → shell。

**可靠性：** 确定性。Full RELRO 意味着 GOT 只读，因此 `__malloc_hook`/`__realloc_hook` 是 glibc 2.23 的标准目标。

---

### 路径 B — Vampire UAF → 通过 chunk 重叠劫持 vtable

**使用者：** 解法 59、568、786、6247、9251、31599、32858

**步骤：**

1. **通过 Vampire UAF + Werewolf 泄漏 PIE 基址**：
   - 创建 Vampire（选项 3），其 `blood` 大小为 0x60 → blood 被释放。
   - 创建 Werewolf（同为 0x60 大小）→ 复用刚释放的 blood chunk。
   - `showinfo(vampire)` 打印的 `Blood:` = Werewolf 的 vtable 指针 → **PIE 基址**。

2. **通过任意读泄漏堆/libc**：
   - `rmghost(vampire)` → `~Vampire` 删除 blood = **释放 Werewolf 对象**，而 `ghostlist[0]` 仍指向它（悬垂的 `Ghost*`）。
   - 创建一个 Mummy/Kasa/Dullahan，使其 `std::string` 数据与已释放的 Werewolf chunk 重叠 → 在 `ghostlist[0]` 处得到**伪造的 Ghost 对象**。
   - 设置 `fake.name = target_address`。`listghost()` 调用 `getname()`（非虚函数）→ 读取目标地址处的字符串 → **任意读**。
   - 读取 `GOT[__libc_start_main]` → libc 基址。读取全局 `ghostlist` → 堆基址。

3. **劫持 vtable** 实现代码执行：
   - 构造最终的伪造 Ghost 对象，其 `vtable` 指向堆上的伪造 vtable。
   - 伪造 vtable 的 `ghostinfo` 槽位（vtable+0x10）= `one_gadget`。
   - `showinfo(0)` 调用 `ghostlist[0]->ghostinfo()` → one_gadget → shell。

**可靠性：** 一旦泄漏出地址即为确定性。比路径 A 更复杂，但不需要 fastbin 操作。

---

### 路径 C — Alan UAF → libc 泄漏 + Vampire Double-Free → `__malloc_hook`

**使用者：** 解法 331、821、1351、6247

**步骤：**

1. **通过 Alan 悬垂的 `lightsaber` 泄漏 libc**：
   - 创建 Alan → `lightsaber` 指向堆上已释放的 `std::string` 缓冲区。
   - 该已释放 chunk 会被 libc 内部的内存分配复用。`showinfo(alan)` 打印的 `Lightsaber:` 即为占用该已释放 chunk 的指针值 → 通常是 libc 地址（`stdout`、main_arena）。
   - 另一种做法：创建第二个带大 lightsaber 字符串的 Alan，以获得 unsorted bin 落位。

2. **通过 Vampire 进行 double-free + fastbin 投毒**（同路径 A 步骤 2-4）。

3. **用 one_gadget 覆盖 `__malloc_hook`** → 触发 → shell。

---

### 路径 D — FILE 结构体攻击（`_IO_list_all` / stdout vtable）

**使用者：** 解法 278、331、1351、38838

**步骤：**

1. **通过 V1 或 V2 泄漏 libc + 堆**。

2. **Fastbin 投毒**，分配到与 `stdout` 或 `_IO_list_all` 重叠的 chunk：
   - 利用 `_IO_list_all` 或 `stdout` 附近的 0x7f 字节作为伪造 fastbin chunk 的 size。
   - 覆盖 `stdout` 的 vtable 指针 → 指向堆上的伪造 vtable。

3. **伪造 vtable**，令 `__overflow` 或 `xsputn` = `system` 或 `one_gadget`。
   - 当 `cout <<` 触发 `stdout` vtable 派发 → shell。

**可靠性：** 较脆弱；需要精心构造 FILE 结构体。

---

### 路径 E — Devil UAF → 泄漏 + vtable 重叠

**使用者：** 解法 59、32858

与路径 B 类似，但使用 Devil 的 `power`（也是裸 `char*`）实现基于 UAF 的重叠。Devil 拥有正确的拷贝构造函数，但 `speaking()` 中按值传参的行为在移除对象后仍为堆布局操控提供了机会。

## 利用原语汇总

| 原语 | 来源 | 可靠性 |
|-----------|--------|-------------|
| 悬垂 `blood` 指针（UAF 读） | V1：Vampire 浅拷贝 | 确定性 |
| `blood` chunk 的 double-free | V1：Vampire 析构 + 浅拷贝析构 | 确定性 |
| 悬垂 `lightsaber` 指针（UAF 读） | V2：Alan 对临时对象调用 c_str() | 确定性 |
| libc 泄漏（unsorted bin fd/bk） | 释放后通过悬垂指针读取 | 确定性 |
| PIE 泄漏（vtable 指针） | Vampire blood 与 Werewolf vtable 重叠 | 确定性 |
| 堆泄漏 | 从 fastbin chunk 读取 fd 指针 | 确定性 |
| 任意读 | 构造 `name` 受控的伪造 Ghost 对象 | 泄漏 PIE+堆之后 |
| 覆盖 `__malloc_hook` | Fastbin dup + 投毒（glibc 2.23） | 确定性 |
| vtable 劫持 | 堆上伪造 vtable → one_gadget | 确定性 |

## 偏移（pwnable.tw `libc_64.so.6`，glibc 2.23）

```python
# libc offsets
main_arena_88   = 0x3c3b78
__malloc_hook   = 0x3c3b10
__free_hook     = 0x3c57a8
system          = 0x45390
__libc_start_main = 0x20740
stdout          = 0x3c4620
_IO_list_all    = 0x3c5520
one_gadgets     = [0x45216, 0x4526a, 0xef6c4, 0xf0567]

# binary offsets (PIE-relative)
Werewolf_vtable = 0x210b98
ghostlist_vector = 0x211030
GOT_libc_start_main = 0x210e90
```

## 解法 write-up

| 文件 | 主要路径 | 关键技术 | 备注 |
|------|-------------|---------------|-------|
| `59.md` | B | Vampire UAF → vtable 重叠链 | 串联 3 个 vampire；通过 fastbin 重叠 vtable |
| `185.md` | A | Vampire UAF → fastbin dup → `__malloc_hook` | 干净的 fastbin dup 思路 |
| `278.md` | D | Vampire + fastbin → stdout vtable 劫持 | Ruby；覆盖 stdout vtable |
| `331.md` | D | Alan + Vampire → FILE 结构体 → system | 用 `system` 覆盖 stdout FILE 结构体 |
| `568.md` | B | Alan UAF → libc 泄漏 → vtable 劫持 | Ruby；用 Alan 泄漏，用 Vampire 劫持 |
| `786.md` | B | Vampire + Alan → vtable 劫持 | 利用悬垂 blood → vtable 派发 |
| `821.md` | A+C | Alan UAF → libc，Vampire dup → `__malloc_hook` | Alan lightsaber 泄漏 + fastbin dup |
| `1172.md` | B | Vampire UAF → PIE → 任意读 → vtable | 通过 Mummy 的完整伪造 Ghost 链 |
| `1351.md` | D | Alan + Vampire → `_IO_list_all` | FILE 结构体攻击 |
| `1912.md` | A | Vampire + Alan → fastbin → `__malloc_hook` | 堆 + libc 双重泄漏 |
| `2972.md` | A | Alan → 堆+libc → Vampire dup → `__malloc_hook` | 用 Alan 泄漏，用 Vampire 破坏 |
| `6247.md` | A+C | Alan → libc，Vampire dup → `__malloc_hook` | 简洁思路 |
| `8153.md` | A | Vampire → libc，double-free → `__malloc_hook` | 干净；使用 `__realloc_hook` 变体 |
| `9251.md` | B | Alan → libc+PIE，Vampire → vtable 劫持 | 完整泄漏链，伪造 vtable 派发 |
| `24887.md` | B+E | Devil UAF → PIE → Vampire vtable 喷射 | C++ exploit（!）；使用 pwntools C++ 绑定 |
| `31599.md` | B | Vampire → PIE，Kasa msg → 伪造 Ghost → 任意读 | 使用 Kasa-obake 构造伪造对象 |
| `32858.md` | B+E | Devil UAF → 堆+libc，Vampire → vtable | 向 blood chunk 喷射 one_gadget |
| `34817.md` | A | Vampire → unsorted bin libc → fastbin dup | 极简思路；“违反 rule of three” |
| `38838.md` | D | Alan → libc，Vampire → `_IO_list_all` fastbin | 通过 `_IO_list_all` 的 FileStructure 攻击 |

## 文件

| 文件 | 说明 |
|------|-------------|
| `artifacts/ghostparty.cpp` | 题目源码（由出题者提供） |
| `artifacts/ghostparty` | 题目二进制（x86-64、PIE、Full RELRO） |
| `artifacts/libc_64.so.6` | 远程 libc（glibc 2.23） |
| `exp.py` | 可用的 exploit 脚本（路径 B：通过伪造 Ghost 劫持 vtable） |
| `desc.txt` | 题目描述 |
| `solution/*.md` | 社区 write-up（51 篇解法） |
