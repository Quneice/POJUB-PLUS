# CTF Misc - 游戏、虚拟机与约束求解 (第 4 部分)

从 2018 年及以后的 writeup 中提取的额外 CTF 时期挑战。更早的部分见 [games-and-vms.md](games-and-vms.md)、[games-and-vms-2.md](games-and-vms-2.md) 和 [games-and-vms-3.md](games-and-vms-3.md)。

## 目录
- [XSLT 作为图灵完备的 VM 用于二分查找 (35C3 2018)](#xslt-as-turing-complete-vm-for-binary-search-35c3-2018)
- [JavaScript MAX_SAFE_INTEGER 后继相等性 (35C3 2018)](#javascript-max_safe_integer-successor-equality-35c3-2018)
- [仅比较 DSL 中的二分查找预言机 (35C3 2018)](#binary-search-oracle-in-comparison-only-dsl-35c3-2018)
- [通过脚本引擎超时错误进行盲注 SQLi (35C3 2018)](#blind-sqli-via-script-engine-timeout-error-35c3-2018)
- [递推谜题的 OEIS 序列查找自动化 (X-MAS CTF 2018)](#oeis-sequence-lookup-automation-for-recurrence-puzzles-x-mas-ctf-2018)
- [基于格式字符串结构约束的二维码重排 (Square CTF 2018)](#qr-code-reassembly-from-format-string-structural-constraints-square-ctf-2018)
- [类斐波那契递推的矩阵快速幂 (Pwn2Win 2018)](#matrix-exponentiation-for-fibonacci-like-recurrence-pwn2win-2018)
- [青蛙跳跃计数的 Tribonacci 递推 (FireShell 2019)](#tribonacci-recurrence-for-frog-jump-counting-fireshell-2019)
- [Selenium + Tesseract 应对动态字体 CAPTCHA (Square CTF 2018)](#selenium--tesseract-for-dynamic-font-captcha-square-ctf-2018)
- [Brainfuck 解码 Piet 图片 URL —— 多层多语言编码 (RITSEC 2018)](#brainfuck-decodes-piet-image-url--multi-layer-polyglot-ritsec-2018)
- [通过 Bytebeat 合成器代码识别隐藏音频 (RITSEC 2018)](#bytebeat-synth-code-recognition-for-hidden-audio-ritsec-2018)

---

## XSLT 作为图灵完备的 VM 用于二分查找 (35C3 2018)

**模式：** 挑战只执行 XSLT 模板。`<xsl:choose>`、带递归的 `<xsl:call-template>` 以及 `<xsl:variable>` 构成了一个带栈的完整图灵完备运行时。编码一个二分查找预言机：`<drinks>` 元素保存栈，`<plate>` 元素是指令，`<course>` 块充当标签。

```xml
<xsl:template name="step">
  <xsl:param name="lo"/><xsl:param name="hi"/>
  <xsl:variable name="mid" select="($lo + $hi) div 2"/>
  <xsl:choose>
    <xsl:when test="$target = $mid">...found...</xsl:when>
    <xsl:when test="$target &lt; $mid">
      <xsl:call-template name="step">
        <xsl:with-param name="lo" select="$lo"/>
        <xsl:with-param name="hi" select="$mid"/>
      </xsl:call-template>
    </xsl:when>
    ...
  </xsl:choose>
</xsl:template>
```

**关键洞察：** 任何具有具名递归和条件判断的"纯模板"语言都是一台 VM。在尝试逃逸沙箱之前，先利用其原生构造搭建出原语（二分查找、位提取、状态累加器）。

**参考：** 35C3 CTF 2018 — Juggle, writeup 12803

---

## JavaScript MAX_SAFE_INTEGER 后继相等性 (35C3 2018)

**模式：** 挑战断言 `x !== x + 1`。对于 `x = Number.MAX_SAFE_INTEGER + 1 === 9007199254740992`，IEEE 754 舍入使 `x + 1 === x` 为真，因此断言通过，检查被绕过。

```js
let x = 9007199254740992; // 2^53
console.log(x === x + 1); // true
```

**关键洞察：** 任何将 `n` 与 `n + 1` 比较的数值不变量都会在浮点边界处失效。当 JS 检查似乎在假设算术行为时，用 `2^53`、`Infinity`、`NaN` 和 `-0 === 0` 的组合进行测试。

**参考：** 35C3 CTF 2018 — Number Error, writeup 12828

---

## 仅比较 DSL 中的二分查找预言机 (35C3 2018)

**模式：** 挑战 DSL 只暴露与秘密值的比较。通过从初始猜测中减去递减的 2 的幂（`2^30, 2^29, ..., 2^0`），每当比较报告"小于"时加上、报告"大于"时减去，即可将其转换为完整的预言机。

```python
guess = 0
for shift in range(30, -1, -1):
    guess += 1 << shift
    if oracle(guess) > 0:     # guess too high
        guess -= 1 << shift
```

**关键洞察：** 任何布尔比较器都能让你在 `O(log N)` 次查询内完成二分查找。同样的技巧可以将任何基于比较的泄露——正则匹配、计时信道、HTTP 状态码——坍缩为完整值。

**参考：** 35C3 CTF 2018 — Juggle, writeup 12803

---

## 通过脚本引擎超时错误进行盲注 SQLi (35C3 2018)

**模式：** 服务器对用户提供的片段执行 `eval`，并设有很紧的超时。将 payload 包装为 `if charAt(FLAG, pos) == '?' then pause(10000) end`——正确的字符会挂起直到超时触发错误；错误的字符立即返回。将超时视为一个真值位。

```lua
-- blind timing oracle in Lua eval sandbox
for c in printable do
    send(("if charAt(FLAG, %d) == '%s' then pause(10000) end"):format(i, c))
    if response_time > 5 then flag = flag .. c; break end
end
```

**关键洞察：** 带超时的脚本求值服务是有状态的预言机：任何长时间运行的表达式都能通过超时与立即返回之间的挂钟时间差泄露一个布尔值。

**参考：** 35C3 CTF 2018 — dev/null, writeups 12830, 12871

---

## 递推谜题的 OEIS 序列查找自动化 (X-MAS CTF 2018)

**模式：** 服务器要求给出数学序列的下一项。将查找自动化：查询 https://oeis.org/search?q=1,1,2,5,14, 用 pyquery 解析第一个结果，提取 `Next term`，再发回。将其包装在 MD5 验证码暴力破解之外，以应对受 PoW 保护的服务。

```python
import requests
from pyquery import PyQuery as pq
r = requests.get('https://oeis.org/search', params={'q': ','.join(map(str, seq))})
doc = pq(r.text)
next_term = doc('pre').eq(1).text().split(',')[len(seq)]
```

**关键洞察：** 任何整数序列谜题都能通过 OEIS 用一次 HTTP 请求解决。困难的部分是外层包装（验证码、PoW、socket 分帧）——将其自动化一次后，数学就不再是瓶颈。

**参考：** X-MAS CTF 2018 — A Weird List of Sequences, writeup 12683

---

## 基于格式字符串结构约束的二维码重排 (Square CTF 2018)

**模式：** 挑战提供被撕成 1 像素列的二维码。与其暴力枚举 `21!` 种排列，不如锚定二维码的不变量：三个定位图案、它们之间的时序图案、固定的深色模块，以及第 8 列处的 15 位格式字符串只有 32 个有效值（纠错级别 × 掩码图案）。按结构约束过滤切片，然后只对剩余少数进行排列。

```python
wanted_formats = load_32_valid_qr_formats()
for col in slices:
    if col[:7] in wanted_formats_column_8:
        candidate_cols.append(col)
for perm in itertools.permutations(candidate_cols):
    if decode_qr(np.stack(perm)):
        return perm
```

**关键洞察：** 特定格式的约束会坍缩排列空间。QR Version 1 只有 32 种可能的格式字符串；锚定它们以便在暴力破解之前进行剪枝。

**参考：** Square CTF 2018 — C3: Shredded, writeup 12331

---

## 类斐波那契递推的矩阵快速幂 (Pwn2Win 2018)

**模式：** 挑战要求给出第 `N` 项：递推为 `a_{n+1} = f(a_n, a_{n-1})`，其中 `N` 高达 `10^12`。朴素迭代不可行。将更新写成 2×2 矩阵乘积 `[a_{n+1}; a_n] = M * [a_n; a_{n-1}]`，并计算 `M^N`，用二进制快速幂达到 `O(log N)`。

```python
MOD = 10**9 + 7
def matmult(a, b):
    return ((a[0]*b[0] + a[1]*b[2]) % MOD, (a[0]*b[1] + a[1]*b[3]) % MOD,
            (a[2]*b[0] + a[3]*b[2]) % MOD, (a[2]*b[1] + a[3]*b[3]) % MOD)
def matpow(M, n):
    R = (1,0,0,1)
    while n:
        if n & 1: R = matmult(R, M)
        M = matmult(M, M); n >>= 1
    return R
```

**关键洞察：** 环上的任何线性递推都可归约为矩阵快速幂。只要挑战针对一个看似经典的序列（Fibonacci、Tribonacci、Lucas、线性 Pisano、RNG 计数器）给出了巨大的 `N`，就使用它。

**参考：** Pwn2Win CTF 2018 — Too Slow, writeup 12501

---

## 青蛙跳跃计数的 Tribonacci 递推 (FireShell 2019)

**模式：** 一个 proof-of-work 握手询问：如果青蛙可以跳 1、2 或 3 级台阶，它到达第 `N` 级台阶有多少种方式。这就是 `f(N) = f(N-1) + f(N-2) + f(N-3)`——Tribonacci 序列。按服务器的模数预计算；对于较大的 `N`，结合上面的矩阵快速幂。

```python
def tribonacci(N, MOD=13371337):
    a, b, c = 0, 0, 1
    for _ in range(N):
        a, b, c = b, c, (a + b + c) % MOD
    return a  # 0-indexed: after N steps a == f(N)
```

**关键洞察：** "用 {1..k} 的步长爬 N 级楼梯的方式数"永远是线性递推。预计算到服务器的最大 `N`，跨请求缓存，并在挑战文本提到"青蛙"时想到 tribonacci 恒等式。

**参考：** FireShell CTF 2019 — Frogs, writeup 12961

---

## Selenium + Tesseract 应对动态字体 CAPTCHA (Square CTF 2018)

**模式：** CAPTCHA 使用随机字形字体生成数学表达式，并每 5 秒重新渲染。通过 Selenium 进行全窗口截图并送入 Tesseract OCR；清理 Tesseract 的常见混淆（`x`→`*`、`{`→`(`），然后再 `eval()`。

```python
from selenium import webdriver
from selenium.webdriver.common.by import By
from PIL import Image
import pytesseract, io
d = webdriver.Chrome()
d.get(URL); d.execute_script("document.body.style.zoom='450%'")
img = Image.open(io.BytesIO(d.get_screenshot_as_png()))
expr = pytesseract.image_to_string(img).replace('x','*').replace('{','(').replace('}',')')
d.execute_script(f"document.getElementsByName('answer')[0].value={eval(expr)}")  # <!-- audit-ok -->
d.find_element(By.TAG_NAME, 'form').submit()
```

**关键洞察：** 动态 CAPTCHA 通常存活时间太短而无法手动求解，但对 1 秒一轮的 Selenium + Tesseract 循环来说轻而易举。当仅靠 OCR 失败时，配合 cmap 参考库使用（见 ctf-osint/web-and-dns.md）。

**参考：** Square CTF 2018 — C8, writeups 12160, 12178

---

## Brainfuck 解码 Piet 图片 URL —— 多层多语言编码 (RITSEC 2018)

**模式：** 识别三种最常见堆叠在一起的深奥语言：Brainfuck 源码输出一个 YouTube URL，视频缩略图的边框是 Piet 程序，执行后打印 flag。使用 `bf` → `yt-dlp` → 去除边框像素 → `npiet` 流水线。

```bash
bf puzzle.bf                          # prints youtube.com/watch?v=XXXX
yt-dlp -x --write-thumbnail "$URL"    # grabs JPG thumbnail
python crop_border.py thumb.jpg > piet.png
npiet piet.png                        # prints the flag
```

**关键洞察：** 多层深奥语言肉眼即可识别：Brainfuck 是 `+-<>.,[]`，Piet 是彩色块网格，Whitespace 不可见。如果挑战描述提到多种"奇怪"格式，按顺序串联解码器即可。

**参考：** RITSEC CTF 2018 — writeup 12224

---

## 通过 Bytebeat 合成器代码识别隐藏音频 (RITSEC 2018)

**模式：** 一段简短的类 C 单行代码就是 bytebeat——一种生成式音乐格式，其中 `t` 是单调递增的采样计数器。粘贴到在线解释器 (http://wry.me/bytebeat/) 中即可听到；生成的曲调是一首可辨认的歌曲，其标题就是 flag。

```c
/* Bytebeat example: output byte = low 8 bits of this expression */
(t * ((t >> 12 | t >> 8) & 63 & t >> 4))
```

**关键洞察：** 通过以下特征识别 bytebeat：(a) 一个 `t` 变量，(b) 移位与取模混合，(c) 8 位无符号整数大小的输出。`%`、`|`、`&`、`^`、`>>`、`<<` 作用于 `t` 是 bytebeat 的标志。无需解码——直接播放即可。

**参考：** RITSEC CTF 2018 — writeups 12261, 12268

---
