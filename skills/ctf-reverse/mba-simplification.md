# CTF Reverse - 使用 msynth 进行 MBA 化简

## 使用 msynth 进行 MBA 化简

混合布尔算术（Mixed Boolean-Arithmetic，MBA）混淆会把简单运算（例如 `x + y`）改写成按位运算与算术运算交织在一起的复杂组合。反编译输出中典型的 MBA 形态如下：

```c
// MBA-obfuscated addition — spot the (x ^ y) + 2 * (x & y) pattern
out = (x ^ y) + 2 * (x & y);   // == x + y
```

**关键洞察：** `(x ^ y) + 2*(x & y) == x + y` —— XOR 部分不带进位地承载了求和位，与移位后的 AND 项则把进位补回来。检测启发式：如果反编译输出在同一组变量上混用了 `^`、`&`、`|` 与 `+`、`*` 以及小常数（尤其是 `* 2`），那么在证明并非如此之前，都应视为 MBA。

### 安装

```bash
uv pip install "msynth @ git+https://github.com/mrphrazer/msynth.git" z3-solver
uv pip install "miasm @ git+https://github.com/cea-sec/miasm.git@1dc5fa9"
```

> 注意：msynth 不在 PyPI 上（`uv pip install msynth` 会报 "not found in the package registry"）——请从 git URL 安装。将 miasm 固定到 commit `1dc5fa9`：PyPI 上的 miasm 发布版会导入早已废弃的 `imp` 模块，在 Python 3.12+ 上会出错。冒烟测试：`python -c "from msynth import Simplifier, Synthesizer"`。

### Simplifier 路径（Oracle 查表）

`Simplifier` 会在预先计算好的 I/O 等价类 oracle 中查找统一后的子表达式。该 oracle 并非现成附带的：msynth 代码仓库的 `database/` 目录中有一个 `3_variables_constants_7_nodes.txt.zip` 表达式表（1,293,020 种组合），你需要从中构建 oracle（10 分钟以上），或者获取 msynth README 中链接的预计算 `oracle.pickle`：

```bash
git clone https://github.com/mrphrazer/msynth.git
unzip -d msynth/database -q msynth/database/3_variables_constants_7_nodes.txt.zip
python msynth/scripts/gen_oracle.py msynth/database/3_variables_constants_7_nodes.txt oracle.pickle
```

```python
from pathlib import Path
from msynth import Simplifier, parse_infix_expr

simp = Simplifier(oracle_path=Path("oracle.pickle"))
out = simp.simplify(parse_infix_expr("(x ^ y) + 2*(x & y)"))
print(out)  # x + y
```
当 `oracle_path=None` 时，oracle 分支总是未命中，只会应用 SimBA 重写——对于轻度 MBA 仍然有用，但在困难输入上 oracle 承担了大部分工作。

### Synthesizer 路径（从零搜索）

在没有 oracle 的情况下，`Synthesizer(use_smir=True).simplify` 会通过 `iterated_local_search` 从零搜索候选重写。速度较慢（每个表达式数秒到数分钟）且具有随机性——在之前的冒烟测试中，一个困难的 MBA 运行了 61 s 仍未被化简，因此要预留时间并允许重试：

```python
from msynth import Synthesizer, parse_infix_expr

orig = parse_infix_expr("(x ^ y) + 2*(x & y)")
out = Synthesizer(use_smir=True).simplify(orig, num_samples=10, timeout=60)
print(out)  # x + y (observed in 0.9 s on this input)
```

### 等价性校验（必须做）

永远不要盲目相信化简器——综合搜索是随机的，一个错误的“化简”会悄无声息地破坏求解。在 N 个随机 64 位输入上分别求值等式两侧，断言结果相等，并将任何不一致视为综合失败（用更长的 timeout 重试，或回退到手工分析）：

```python
import random
import z3
from miasm.ir.translators.z3_ir import TranslatorZ3

def check_equivalent(a, b, n=2000, seed=0xC7F):
    """Random differential test over 64-bit inputs. Returns True iff all N agree."""
    rng = random.Random(seed)
    names = sorted({str(x) for x in a.get_r()} | {str(x) for x in b.get_r()})
    t = TranslatorZ3()
    za, zb = t.from_expr(a), t.from_expr(b)
    zvars = {v: z3.BitVec(v, 64) for v in names}
    for _ in range(n):
        sub = [(zvars[v], z3.BitVecVal(rng.getrandbits(64), 64)) for v in names]
        va = z3.simplify(z3.substitute(za, *sub)).as_long() & (1 << 64) - 1
        vb = z3.simplify(z3.substitute(zb, *sub)).as_long() & (1 << 64) - 1
        if va != vb:
            return False
    return True

assert check_equivalent(orig, out, n=2000), "synthesis failure: outputs differ"
```

### Miasm 集成

msynth 的表达式是 miasm 的 `Expr` 对象，因此结果可以直接接入基于 miasm 的工具，例如 `miasm/expression/simplifications.py`（`ExpressionSimplifier` / `expr_simp`），以进行进一步的化简或基于 SMT 的推理。

### 生态全景

- msynth — <https://github.com/mrphrazer/msynth>
- GAMBA："Automated MBA Deobfuscation"（<https://arxiv.org/abs/2209.06335>）及其后续工作（<https://arxiv.org/abs/2305.06763>）
- SiMBA（msynth 默认流水线中的化简器）以及 mba-blast/Arybo —— 仅在手头目标可以引用时再参考
