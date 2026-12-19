# CTF Misc - 游戏、虚拟机与约束求解（第 2 部分）

## 目录
- [Cookie 检查点游戏暴力破解（BYPASS CTF 2025）](#cookie-checkpoint-game-brute-forcing-bypass-ctf-2025)
- [Flask Session Cookie 游戏状态泄露（BYPASS CTF 2025）](#flask-session-cookie-game-state-leakage-bypass-ctf-2025)
- [WebSocket 游戏操纵 + 隐晦提示解码（BYPASS CTF 2025）](#websocket-game-manipulation--cryptic-hint-decoding-bypass-ctf-2025)
- [服务器仅时间验证绕过（BYPASS CTF 2025）](#server-time-only-validation-bypass-bypass-ctf-2025)
- [用于子串覆盖的 De Bruijn 序列（BearCatCTF 2026）](#de-bruijn-sequence-for-substring-coverage-bearcatctf-2026)
- [Brainfuck 解释器插桩（BearCatCTF 2026）](#brainfuck-interpreter-instrumentation-bearcatctf-2026)
- [WASM 线性内存操纵（BearCatCTF 2026）](#wasm-linear-memory-manipulation-bearcatctf-2026)
- [参考文献](#references)

---

## Cookie 检查点游戏暴力破解（BYPASS CTF 2025）

**模式（Signal from the Deck）：** 服务端游戏，选择瓷砖可增加分数。选错会重置游戏。分数通过 session cookie 跟踪。

**技术：** 每次猜测前保存 cookie，失败时恢复，以避免重置进度。

```python
import requests

URL = "https://target.example.com"

def solve():
    s = requests.Session()
    s.post(f"{URL}/api/new")

    while True:
        data = s.get(f"{URL}/api/signal").json()
        if data.get('done'):
            break

        checkpoint = s.cookies.get_dict()

        for tile_id in range(1, 10):
            r = s.post(f"{URL}/api/click", json={'clicked': tile_id})
            res = r.json()

            if res.get('correct'):
                if res.get('done'):
                    print(f"FLAG: {res.get('flag')}")
                    return
                break
            else:
                s.cookies.clear()
                s.cookies.update(checkpoint)
```

**关键洞察：** Session cookie 充当存档状态。在失败时保存并恢复 cookie，可实现确定性的暴力破解，而无需承担游戏重置的惩罚。

---

## Flask Session Cookie 游戏状态泄露（BYPASS CTF 2025）

**模式（Hungry, Not Stupid）：** Flask 游戏把正确答案存放在签名 session cookie 中。使用 `flask-unsign -d` 解码 cookie，无需实际游玩即可泄露服务器端游戏状态。

```bash
# Decode Flask session cookie (no secret needed for reading)
flask-unsign -d -c '<cookie_value>'
```

**解码状态示例：**
```json
{
  "all_food_pos": [{"x": 16, "y": 12}, {"x": 16, "y": 28}, {"x": 9, "y": 24}],
  "correct_food_pos": {"x": 16, "y": 28},
  "level": 0
}
```

**关键洞察：** Flask session cookie 默认只签名不加密。`flask-unsign -d` 无需密钥即可解码，从而暴露服务器端游戏状态（包括正确答案）。

**检测：** 形似 Base64 且用点号（`.`）分隔各段的 session cookie。Flask 使用 `itsdangerous` 签名格式。

---

## WebSocket 游戏操纵 + 隐晦提示解码（BYPASS CTF 2025）

**模式（Maze of the Unseen）：** 基于浏览器的迷宫游戏，带隐形墙。检查点通过 WebSocket 在服务端验证。隐晦提示编码了目标坐标。

**技术：**
1. 打开浏览器控制台，检查 WebSocket 消息和 `player` 对象
2. 解码隐晦提示（例如 "mosquito were not available" → MQTT → 端口 1883）
3. 通过控制台直接传送到目标坐标

```javascript
function teleport(x, y) {
    player.x = x;
    player.y = y;
    verifyProgress(Math.round(player.x), Math.round(player.y));
    console.log(`Teleported to x:${player.x}, y:${player.y}`);
}

// "mosquito" → MQTT (port 1883), "not available" → 404
teleport(1883, 404);
```

**常见隐晦提示映射：**
- "mosquito" → MQTT（Mosquitto broker，端口 1883）
- "not found" / "not available" → HTTP 404
- 端口号、协议默认值或 ASCII 值作为坐标

**关键洞察：** 基于浏览器的游戏会在 JS 控制台中暴露其状态。直接修改 `player.x`/`player.y` 或等价的属性，然后调用进度验证函数。

---

## 服务器仅时间验证绕过（BYPASS CTF 2025）

**模式（Level Devil）：** 需要穿越地图的横版卷轴游戏。服务器验证已经过足够的时间（map_length / speed），但不验证实际移动。

```python
import requests
import time

TARGET = "https://target.example.com"

s = requests.Session()
r = s.post(f"{TARGET}/api/start")
session_id = r.json().get('session_id')

# Wait for required traversal time (e.g., 4800px / 240px/s = 20s + margin)
time.sleep(25)

s.post(f"{TARGET}/api/collect_flag", json={'session_id': session_id})
r = s.post(f"{TARGET}/api/win", json={'session_id': session_id})
print(r.json().get('flag'))
```

**关键洞察：** 当服务器只验证经过时间（不验证玩家位置、输入或移动）时，先开启 session，休眠所需时长，然后提交胜利请求。始终检查游戏 API 是否有可直接调用的 start/win 端点。

---

## 用于子串覆盖的 De Bruijn 序列（BearCatCTF 2026）

**模式（Brown's Revenge）：** 服务器每轮生成随机的 n 位二进制码。输入必须包含该码作为子串。在字符数限制下用单个固定输入通过 20 轮以上。

```python
def de_bruijn(k, n):
    """Generate de Bruijn sequence B(k, n): cyclic sequence containing
    every k-ary string of length n exactly once as a substring."""
    a = [0] * k * n
    sequence = []
    def db(t, p):
        if t > n:
            if n % p == 0:
                sequence.extend(a[1:p+1])
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                db(t + 1, t)
    db(1, 1)
    return sequence

# For 12-bit binary codes: B(2, 12) has length 4096
seq = ''.join(map(str, de_bruijn(2, 12)))
payload = seq + seq[:11]  # Linearize: 4096 + 11 = 4107 chars
# Every possible 12-bit code appears as a substring
```

**关键洞察：** De Bruijn 序列 B(k, n) 包含字母表 k 上所有 k^n 个长度为 n 的可能字符串作为子串，循环长度为 k^n。要线性化（非循环），追加前 n-1 个字符。总长度 = k^n + n - 1。每轮都发送同一个字符串——它包含所有可能的码。

**检测：** 必须在长度受限的输入中查找任意 n 位模式作为子串。字符预算与 de Bruijn 长度（k^n + n - 1）吻合。

---

## Brainfuck 解释器插桩（BearCatCTF 2026）

**模式（Ghost Ship）：** 大型 Brainfuck 程序（10K+ 条指令）逐字符验证 flag。完整逆向不切实际。

**通过插桩进行逐字符暴力破解：**
1. 对 Brainfuck 解释器插桩，以跟踪纸带单元格的值
2. 找出一个"错误计数"单元格，每个错误字符会使其递增
3. 对每个位置尝试所有可打印 ASCII 字符——选出不会使错误计数器递增的字符

```python
def run_bf_instrumented(code, input_bytes, max_steps=500000):
    tape = [0] * 30000
    dp, ip, inp_idx = 0, 0, 0
    for _ in range(max_steps):
        if ip >= len(code): break
        c = code[ip]
        if c == '+': tape[dp] = (tape[dp] + 1) % 256
        elif c == '-': tape[dp] = (tape[dp] - 1) % 256
        elif c == '>': dp += 1
        elif c == '<': dp -= 1
        elif c == '.': pass  # output
        elif c == ',':
            tape[dp] = input_bytes[inp_idx] if inp_idx < len(input_bytes) else 0
            inp_idx += 1
        elif c == '[' and tape[dp] == 0:
            # skip to matching ]
            ...
        elif c == ']' and tape[dp] != 0:
            # jump back to matching [
            ...
        ip += 1
    return tape

# Brute-force: ~40 positions × 95 chars = 3800 runs
flag = []
for pos in range(40):
    for c in range(32, 127):
        candidate = flag + [c] + [ord('A')] * (39 - pos)
        tape = run_bf_instrumented(code, candidate)
        if tape[WRONG_COUNT_CELL] == 0:  # No errors up to this position
            flag.append(c)
            break
```

**关键洞察：** 逐字符验证输入的 Brainfuck 程序无需理解其逻辑即可暴力破解。对解释器插桩以观察纸带状态，找到跟踪验证进度的单元格，并优化逐字符搜索。约 3800 次运行可在几分钟内完成。

---

## WASM 线性内存操纵（BearCatCTF 2026）

**模式（Dubious Doubloon）：** 编译为 WebAssembly 的浏览器游戏，胜利条件依赖运气（例如连续 15 次硬币正面）。WASM 线性内存是扁平且无保护的。

**在 Node.js 中直接修改内存：**
```javascript
const { readFileSync } = require('fs');
const wasmBuffer = readFileSync('game.wasm');
const { instance } = await WebAssembly.instantiate(wasmBuffer, imports);
const mem = new DataView(instance.exports.memory.buffer);

// Patch game variables at known offsets
mem.setInt32(0x102918, 14, true);   // streak counter = 14 (need 15)
mem.setInt32(0x102898, 100, true);  // win chance = 100%

// One more flip → guaranteed win → flag decoded
const result = instance.exports.flipCoin();
```

**关键洞察：** 与 WAT 补丁（修改二进制文件）不同，内存操纵是在加载后修改运行时状态。所有 WASM 变量都位于固定偏移的扁平线性内存中。使用 `wasm-objdump -x game.wasm` 或搜索已知常量来查找变量偏移。无需理解完整游戏逻辑——只需把状态设为"即将获胜"。

**检测：** WASM 游戏要求统计上不可能完成的序列（连胜、满分）。游戏逻辑位于可在 Node.js 中加载的 `.wasm` 文件中。

---

## 参考文献
- BYPASS CTF 2025 "Signal from the Deck"：Cookie 检查点游戏暴力破解
- BYPASS CTF 2025 "Hungry, Not Stupid"：Flask cookie 游戏状态泄露
- BYPASS CTF 2025 "Maze of the Unseen"：WebSocket 传送 + 隐晦提示
- BYPASS CTF 2025 "Level Devil"：服务器仅时间验证绕过
- BearCatCTF 2026 "Brown's Revenge"：De Bruijn 序列子串覆盖
- BearCatCTF 2026 "Ghost Ship"：Brainfuck 插桩暴力破解
- BearCatCTF 2026 "Dubious Doubloon"：WASM 线性内存状态修改

---

另见：[games-and-vms.md](games-and-vms.md)，了解 WASM 补丁、Roblox 逆向、PyInstaller、Z3、K8s RBAC、浮点利用、自定义汇编沙箱逃逸以及多阶段密码学游戏。
