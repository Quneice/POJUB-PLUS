# CTF 逆向 - Radare2 脚本与 r2pipe 自动化

用于 CTF 逆向工作的脚本化 radare2：批处理单行命令、字节修补、使用 r2ghidra 的原地反编译、ESIL 单函数模拟、JSON 输出解析，以及基于 xref 的校验器映射。当任务需要可重复自动化时（修补分支、爆破校验器或模拟解密例程）使用它，而不是交互式会话。关于交互式 GDB 工作流，请参阅 [tools.md](tools.md) 和 [tools-dynamic.md](tools-dynamic.md)；这里的一切均在 radare2 `6.2.2 +37863 abi:142`（linux-x86-64）、r2pipe `1.9.8`，以及用 `cc -O0` 构建的 PIE x86-64 ELF 上验证过。

## 何时使用脚本化 radare2

Radare2 是一个自动化后端，而不仅仅是交互式反汇编器：每条命令都通过 `-c` 无头运行，且 JSON 命令族（`aflj`、`pdfj`、`axtj`、...）将其分析转化为纯数据结构，这正是脚本化能够奏效的原因。当你想要 r2 的文本输出供人阅读时使用 `cmd()`，当你想要解析结果时使用 `cmdj()`。r2pipe 1.9.8 的 `cmd()` 尽管 docstring 如此声称，却不会 strip（`.cmd('?e hi')` 返回 `'hi\n'`），所以始终要自己调用 `.strip()`。

```python
import r2pipe

r2 = r2pipe.open('BINARY')
r2.cmd('aaa')             # '' - all INFO/WARN lines go to stderr
r2.cmd('afl~?').strip()   # '9' - cmd() does not strip, you must
fns = r2.cmdj('aflj')     # JSON in, plain python out - always cmdj(), never cmdJ()
r2.quit()                 # None
```

**关键洞察：** 带 `j` 后缀的命令就是脚本化的全部奥秘 — 文本命令用于肉眼查看，JSON 命令用于代码处理。

## 无交互式 shell 的批处理模式

当你需要从二进制得到一个答案（函数数量、一段字节窗口、一次反编译）而不想坐在提示符前时，使用 `-c` 单行命令。分析不是自动的：在你分析之前函数并不存在，所以直接运行 `afl` 在 stdout 上什么都不打印，却仍以 0 退出。`-A` 与 `aaa` 等价（`afl~?` 两种方式都给 `9`），`~?` 是行数计数的 grep 修饰符（不是 "help"），而重复的 `-c` 标志按顺序执行。

```bash
r2 -q -c 'afl' FILE 2>/dev/null                       # nothing on stdout, exit 0

r2 -q -A -c 'afl~?' FILE 2>/dev/null                  # -> 9
r2 -q -c 'aaa;afl~?' FILE 2>/dev/null | tail -1       # -> 9 (equivalent to -A)

r2 -q -A -c 'echo STEP1' -c 'afl~?' FILE 2>/dev/null  # STEP1, then 9
```

两个陷阱。第一，`-0c` / `-q0c` / `-q0qc` 都能解析，但文档所述的 NUL 字节在 6.2.2 的批处理模式下并不会发出，所以把 `-0c` 当作 `-c` 的别名：

```bash
r2 -q0c 'p8 32 @ entry0' FILE 2>/dev/null | radiff2 - FILE   # ERROR: Cannot open '-'
```

`radiff2` 完全没有 stdin 模式。第二，stderr 噪音是预期内的：r2 会在那里写入 `WARN: Relocs has not been applied...` 和分析 `INFO:` 行，这就是下面每个 r2 单行命令都追加 `2>/dev/null` 的原因。

**关键洞察：** 批处理模式就是一次 `-A` 加上 `2>/dev/null` — 在分析运行之前函数并不存在，而 stderr 中的嘈杂输出只是信息，不是错误。

## 在批处理模式下用 wx 修补字节

当需要强制分支、使检查失效或用 NOP 消掉反调试陷阱时，使用批处理修补。有效形式是 `r2 -w -q -c 'wx <hexbytes> @ <vaddr>' FILE`。每个标志都必须位于文件名之前：`r2 -q -c 'wx 90 @ 0x1162' FILE -w` 会打印 `ERROR: Cannot open '-w'`，以 1 退出，并且不修补任何内容。省略 `-w` 会静默失败 — 错误只会在 stderr 上显示为 ``ERROR: Cannot write. Use `omp`, `io.cache` or reopen the file in rw with `oo+` ``，且退出码仍为 0。

经验证可用的补丁：`sete al`（`0f 94 c0`）位于 `0x1169`，将其变为 `mov al, 1 ; nop`（`b0 01 90`），这会把目标的退出码从 0（任意输入）翻转为 1（任意输入）：

```bash
r2 -w -q -c 'wx b00190 @ 0x1169' t_true 2>/dev/null

# verify by re-reading the bytes - rabin2 -S prints only the section table and CANNOT confirm them
r2 -q -c 'p8 3 @ 0x1169' t_true 2>/dev/null      # -> b00190
xxd -s 0x1169 -l 3 t_true
radiff2 -q orig patched
```

符号目标需要分析：`r2 -w -q -c 'wx b00190 @ dbg.check+0x50' t` 会失败并报 `ERROR: Invalid tmpseek address 'dbg.check+0x50'`，加上 `-A` 即可修复。数值 vaddr 不需要 `-A`，纯算术（`@ 0x1119+0x50`）也无需它即可解析。永远不要信任 r2 的退出码：对于失败的命令和失败的写入，它都返回 0，只有缺少输入文件时才返回 1。在这个 PIE x86-64 ELF 上 `.text` 的 paddr == vaddr，但绝不能推广此结论 — 同一二进制上 `.init_array` 和 `.data` 的 paddr != vaddr。

**关键洞察：** 所有标志都在文件名之前，否则 `-w` 或补丁会被丢弃；唯一可信的确认方式是用 `p8`、`xxd` 或 `radiff2` 重新读取已修补的字节。

## 使用 r2ghidra 原地反编译

r2ghidra 与 radare2 版本 ABI 锁定，所以要先检查：预构建的 `r2ghidra-6.2.4-linux-x86-64.zip` 面向 ABI 152 加载，在 r2 6.2.2（`abi:142`）上会拒绝加载，并给出 `WARN: ABI mismatch: Expect 142 vs 152 from '.../core_ghidra.so'`，随后是常见的 `You need to install the plugin with r2pm -ci r2ghidra` 建议。不存在 `r2ghidra-6.2.2-*-linux-x86-64.zip` 资产（所有变体均 404）；6.2.2 标签只发布 macos/w64 zip、通用 zip、tar.xz 和 `r2ghidra_6.2.2_amd64.deb`，全部列在 [github.com/radareorg/r2ghidra/releases](https://github.com/radareorg/r2ghidra/releases)。选择与你自己的 r2 版本和 ABI 匹配的资产，而不是最新的。经验证的安装方式是版本匹配的 `.deb`，由于缺少 `dpkg-deb`，无需 root 即可解包 — 附带的 `.so` 是原生 C++（NEEDED: libr_core.so, libr_anal.so, libstdc++, libm, libc, no libjvm），因此此路径不需要 JDK：

```bash
ar x r2ghidra_6.2.2_amd64.deb
tar xJf data.tar.xz
cp usr/lib/radare2/6.2.2/core_ghidra.so ~/.local/share/radare2/plugins/
cp -r usr/lib/radare2/6.2.2/r2ghidra_sleigh/ ~/.local/share/radare2/plugins/
```

在 6.2.2 上，`r2pm -ci r2ghidra` 是可行的替代方案，但走的是源码路径 — `./preconfigure`、`./configure`、`make -C src` — 编译 ghidra-native C++ 需要数分钟。加载之后，执行 `aaa`：

```bash
r2 -q -A -c 'pdg @ sym.check' FILE 2>/dev/null
```

会打印伪代码。`pdg @ sym.check` 原样如下：

```c
bool sym.check(int64_t arg1)

{
    int64_t var_18h;
    uint32_t var_8h;
    int32_t var_4h;

    var_8h = 0;
    for (var_4h = 0; *(arg1 + var_4h) != '\0'; var_4h = var_4h + 1) {
        var_8h = var_8h + (*(arg1 + var_4h) ^ 0x5a);
    }
    return var_8h == 0x4d2;
}
```

同一二进制上的 `pdg @ main`：

```c
void main(int argc,char **argv)

{
    char **var_10h;
    int32_t var_4h;

    sym.check(argv[1]);
    return;
}
```

`pdgj @ sym.check` 返回 JSON，反编译器文本位于 `code` 键下：

```json
{"code":"\nbool sym.check(int64_t arg1)\n\n{...}\n","annotations":[{"start":1,"end":5,"type":"syntax_highlight","syntax_highlight":"datatype"},...]}
```

**关键洞察：** 使插件 ABI 与你的 r2 版本匹配 — 预构建的 6.2.4 zip 无法加载进 6.2.2，而版本匹配的 `.deb` 可以用 `ar` + `tar` 干净地解包。

## 使用 ESIL 模拟单个函数

ESIL 在进程内模拟单个函数，无需调试器也无需 unicorn — 足以运行一个自包含的变换循环并从临时缓冲区读出结果。对于只接触其参数和静态数据的小型解密/校验例程来说，这是最快的路径。用 `cc -O0 -o dec dec.c` 构建目标。执行 `aaa` 之后：`sym.decrypt = 0x1119`，`ret` 位于 `0x1163`，`obj.enc = 0x2020`（.rodata），`obj.plain = 0x4040`（.bss）。明文是 `ESIL emulation recovered the plaintext!!`。

```c
#include <stddef.h>
#include <stdint.h>

/* ciphertext: each byte is the plaintext char below ^ 0x5a */
static const uint8_t enc[40] = {
    0x1f, 0x09, 0x13, 0x16, 0x7a, 0x3f, 0x37, 0x2f, 0x36, 0x3b, 0x2e, 0x33,
    0x35, 0x34, 0x7a, 0x28, 0x3f, 0x39, 0x35, 0x2c, 0x3f, 0x28, 0x3f, 0x3e,
    0x7a, 0x2e, 0x32, 0x3f, 0x7a, 0x2a, 0x36, 0x3b, 0x33, 0x34, 0x2e, 0x3f,
    0x22, 0x2e, 0x7b, 0x7b,
};

uint8_t plain[40];

/* dst = src ^ 0x5a, n bytes   (SysV x86-64: rdi, rsi, rdx) */
void decrypt(uint8_t *dst, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; i++)
        dst[i] = src[i] ^ 0x5a;
}

int main(void)
{
    decrypt(plain, enc, sizeof enc);
    return 0;
}
```

经验证的会话按原样运行，在无 unicorn 且无调试器的情况下恢复了明文：

```text
$ r2 -q -A dec
[0x00001140]> s sym.decrypt
[0x00001119]> aei                     # init ESIL VM
[0x00001119]> aeim                    # init stack (no size arg)
[0x00001119]> aeip                    # PC = current seek = 0x1119
[0x00001119]> aer rdi=0x177800        # dst  -> scratch inside the stack map
[0x00001119]> aer rsi=obj.enc         # src  = 0x2020 (.rodata)
[0x00001119]> aer rdx=40              # n
[0x00001119]> aesu sym.decrypt+0x4a   # == 0x1163, the `ret`
[0x00001163]> ps @ 0x177800
ESIL emulation recovered the plaintext!!
```

`0x177800` 是 `rsp (0x178000) - 0x800`，位于映射 `mem.0x100000_0xf0000`（`0x100000-0x1effff`，rw）内部 — 一个临时目标，而不是真正的 `.bss` 全局变量。以下每条注意事项均已验证：

- 永远不要跳过 `aeim`。没有它时 `rsp = 0`，序言中的 `push rbp` 与帧存储会回绕到 `0xffff...`，帧读回为 0，第一次迭代时 `i < n` 为假，输出缓冲区保持全零，且不会打印任何错误。
- `aeim` 在 6.2.2 上不接受任何参数。它使用 `esil.stack.addr = 0x00100000`、`esil.stack.size = 0x000f0000`，并设置 `rsp = 0x178000`。传入 `aeim 0x1000` 会静默失败：它映射 `0x1000-0xf0fff`，遮蔽二进制自身的 LOAD 段，所有 ESIL 写入都被丢弃，而 `rip` 仍会到达 `ret`。
- 写入真正的 `.bss`/`.data` 全局变量（`aer rdi=0x4040`）需要在模拟之前设置 `e io.cache=true`。没有它写入会被静默丢弃，而且在运行之后再设置 `io.cache` 也无济于事。
- `aesu <addr>` 会在 `rip == addr` 处停止，而不执行该处的指令。要在 `ret` 处停下，绝不越过它：`aesu 0x1164` 会走一个垃圾返回地址，并覆盖第一个明文字节（`ESIL` 变成 `&SIL`）。
- `aei` 已经把 `rip` 设置为当前 seek，所以 `aeip` 在 6.2.2 上是无害的空操作 — 保留它作为文档化的惯用法即可。
- `aer` 和 `ar` 都能读写 ESIL 寄存器，且 r2 标志会在其中解析：`aer rsi=obj.enc` 得到 `0x00002020`。

**关键洞察：** `aei` + `aeim` + `aeip` + `aer` + `aesu <ret>` 就是全部配方；每一步被跳过或参数错误都会静默失败，而不是大声报错。

## r2pipe 会话生命周期

一个句柄就是一个完整的 radare2 进程，所以请提前规划会话的工作。`r2pipe.open(path)` 提供用于命令的 `.cmd()` 和用于关闭的 `.quit()`（返回 `None`）；`.cmd('aaa')` 返回 `''`，因为所有 INFO/WARN 行都进入 stderr。调试会话传入 `flags=['-d']` — 经验证可用，子进程是 `radare2 -d -q0 <bin>`，并且 `db`、`dc`、`dr rip`、`ds 2` 都能在其下工作：

```python
import r2pipe

r2 = r2pipe.open('BINARY', flags=['-d'])   # debug session; child is `radare2 -d -q0 <bin>`
r2.cmd('aaa')
r2.cmd('db 0x1119')                        # breakpoint
r2.cmd('dc')                               # continue
print(r2.cmd('dr rip').strip())            # strip() - cmd() never strips
print(r2.cmd('ds 2').strip())              # step
r2.quit()                                  # None
```

值得在规划时考虑的生命周期事实：

- 一个进程中的两个活跃句柄都保持存活且相互独立；退出其中一个不影响另一个继续工作。也已用两个真实线程验证过。这驳斥了常见的 "每进程一个 r2" 说法。
- 开销：5 次顺序 open+aaa+quit 周期测得 23.5 / 22.5 / 22.4 / 21.8 / 22.1 ms — 平均每周期 22.5 ms，约 45 周期/秒。请按句柄批量处理工作，而不是逐字节重新打开。
- 孤儿进程检查：`/usr/bin/r2` 是指向 `radare2` 的符号链接，所以应使用 `pgrep -x radare2`，而不是 `r2`。在 4 次运行中有 1 次在 `quit()` 之后立即残留一个被调试进程 PID，因此不要承诺零孤儿。
- 反模式：`dcs` 在 `-d` 会话上会进入无界的 SIGSEGV 循环，60 秒内产生 1.88M 行 / 80.7 MB。只使用 `db` + `dc` + `dr rip`。

**关键洞察：** 每个句柄的建立与拆除开销约为 22 ms，所以把全部分析放在单个会话内 — 并将调试循环限制在 `db`/`dc`/`dr`，防止 SIGSEGV 失控。

## 使用 cmdj 解析 r2 JSON 输出

在 r2pipe 1.9.8 上 `cmdj()` 与 `cmdJ()` 不同，所以始终选择 `cmdj()`。`cmdj()` 返回普通 dict；`cmdJ()` 通过 `collections.namedtuple("X", d.keys(), rename=True)` 解析，它会破坏 r2 的连字符键 — `aflj` 元素的 `is-pure` 变成属性 `_3`。使用 `isinstance` 和 `None` 检查来防护，而不是异常：`.cmdj('notacommand')` 返回 `{}` 而不抛出异常（源码为空输出替换为 `"{}"`），且 `.cmdj('pi')` 返回 `None`，同时向 stderr 写入 `r2pipe.cmdj.Error: Expecting value: line 1 column 1 (char 0)`。

```python
import r2pipe

r2 = r2pipe.open('BINARY')
r2.cmd('aaa')

fns = r2.cmdj('aflj')             # always cmdj() - never cmdJ() ('is-pure' -> '_3')
if not isinstance(fns, list):     # {} for an unknown command, None for non-JSON output
    fns = []
print(len(fns))

pdf = r2.cmdj('pdfj @ main')      # dict with 'name' and 'size'; 12 ops at main
if pdf is None:
    pdf = {}
r2.quit()
```

JSON 命令族（`aaa` 之前 / `aaa` 之后）：

| 命令 | 返回 | 需要 aaa | 备注 |
|---|---|---|---|
| `aflj` | list | 是 | 键 `addr`、`name`；分析前它是字符串 `'[]'` |
| `pdfj` | dict | 是 | 键 `name`、`size`；`@ main` 有 `len(ops) == 12`；分析前是空字符串 |
| `agj` | list | 是 | 键 `name`、`addr`；分析前是空字符串 |
| `izj` | list | — | 在此 ELF 上为空（0 条目）；文本字面量使用 `izzj`（74 条目，键 `vaddr`、`paddr`、`ordinal`、`size`） |
| `axtj` | list | 是 | 键 `from`、`type`；还需要 seek — 在 entry0 处它会静默返回 `[]` |
| `iiij` | list | 否 | 键 `ordinal`、`bind` |

非 JSON 输出为 `None`（`cmdj` 与 `cmdJ` 都是如此），空输出（`cdj`、`aE`）给出 `cmdj={}` / `cmdJ=None`。

**关键洞察：** 始终使用 `cmdj()`，绝不使用 `cmdJ()` — 并将 `{}` 和 `None` 视为 "无数据"，而不是用 `try/except` 包裹调用。

## 使用 xref 和 aflj 映射校验器

`axt` 的含义是 "指向某个地址的引用" — 即 CALLER，而不是 callee（一个常见错误假设；`axff @ <fn>` 给出一个函数的 callee，而 `axf @ <instr>` 给出单条指令的引用）。正是这种反向关系让你找到把输入喂给校验器的代码：

```bash
r2 -q -A -c 'axt @ sym.check' FILE 2>/dev/null
# dbg.main 0x118e [CALL:--x] call dbg.check

# address the call TARGET, not the call site: axtj @ 0x118e yields []
r2 -q -A -c 'axtj @ sym.check' FILE 2>/dev/null

r2 -q -A -c 'axff @ main' FILE 2>/dev/null        # callees of main
r2 -q -A -c 'axlq' FILE 2>/dev/null               # all xrefs; axlc counts them (28 on the test binary)
```

`axtj` 返回顶层的对象数组，所有数字都是十进制（`4494` == `0x118e`）：

```json
[{'from':4494,'type':'CALL','perm':'--x','opcode':'call sym.check','fcn_addr':4465,'fcn_name':'main','flag':'sym.main','realname':'main','refname':'sym.check'}]
```

会坑到脚本的映射细节：`aef` 在 6.2.2 上不是 xref 命令（它是 ESIL 的 "emulate function"，不打印任何内容）；空结果表现为 `[]` 的是 `axtj`，对 `axt` 则完全为空，而退出码无法区分它们，所以要解析 `[]`。对于批量枚举，只调用一次外部命令，让 JSON 完成工作：

```python
import json, subprocess
out = subprocess.run(
    ["r2", "-q", "-A", "-c", "aflj", "BINARY"],
    capture_output=True, text=True)
fns = json.loads(out.stdout)
for f in fns:
    print(f"{f['addr']:#08x}  {f['realsz']:>4}  {f['name']}")
print(f"-- {len(fns)} functions")
```

关于 `aflj` 输出：数字字段是十进制；顺序是分析顺序，而不是地址顺序，所以如果你要显示排序后的输出就自行排序；`aflj` 同时携带 `size` 和 `realsz`，而 `afl` 的大小列与 `realsz` 匹配（对于 tm_clones 对，`afl` 显示 34/51，而 `aflj` 显示 `size` 41/57 和 `realsz` 34/51）；`is-pure` 是字符串 `"false"`，而其他布尔值是真正的 JSON `false`/`true`。

**关键洞察：** `axt` 回答 "谁调用了它"，当校验器的输入来自单个调用者时，这正是需要回答的问题 — 然后通过 `aflj` 在单个批处理进程中批量枚举函数。

## 脚本安全配置与 stderr 噪音

两条约定让 r2 输出保持可解析。第一，每次调用都丢弃 stderr：r2 会在那里写入 `WARN: Relocs has not been applied...` 和分析 `INFO:` 行，所以在 shell 中使用 `2>/dev/null`（或使用 `capture_output=True` 的 `subprocess`）是默认做法。第二，显式关闭颜色 — `e scr.color=1` 在 `afl` 输出中产生 18 个 ANSI 转义，`e scr.color=0` 产生 0 个，而且虽然 r2pipe 已经运行 `-q0`（它默认将 `scr.color` 设为 0），自己设置它才是安全保证。对于长时间分析，`e anal.timeout` 会在 N 秒后停止分析（默认 `'0'` = 无超时），并且可以往返读写：

```bash
r2 -q -A -c 'afl' FILE 2>/dev/null

r2 -q -c 'e scr.color=0' -c 'afl' FILE 2>/dev/null            # 0 ANSI escapes (scr.color=1 -> 18)

r2 -q -c 'e anal.timeout=5' -c 'e anal.timeout' FILE 2>/dev/null   # -> '5'
```

**关键洞察：** 一旦丢弃 stderr 并固定 `scr.color=0`，每次嘈杂的 r2 调用都是脚本安全的 — `anal.timeout` 通常是你唯一需要调整的旋钮。
