# CTF 取证 - 外设捕获分析

从数据包捕获中重建 USB、HID 和蓝牙外设流量。关于通用网络 PCAP 取证（DNS/TCP/ICMP/SMB/RADIUS/RC4），见 [network-advanced.md](network-advanced.md)。关于基础网络取证，见 [network.md](network.md)。

## 目录
- [USB HID 鼠标/笔绘图恢复（EHAX 2026）](#usb-hid-mousepen-drawing-recovery-ehax-2026)
- [USB HID 键盘捕获解码（EKOPARTY CTF 2016）](#usb-hid-keyboard-capture-decoding-ekoparty-ctf-2016)
- [USB 键盘 LED 摩尔斯电码外传（BITSCTF 2017）](#usb-keyboard-led-morse-code-exfiltration-bitsctf-2017)
- [USB HID 键盘方向键导航跟踪（HackIT 2017）](#usb-hid-keyboard-arrow-key-navigation-tracking-hackit-2017)
- [蓝牙 RFCOMM 数据包重组（HITCON 2018）](#bluetooth-rfcomm-packet-reassembly-hitcon-2018)
- [GBA USB URB_INTERRUPT 帧缓冲提取（hxp 2018）](#gba-usb-urb_interrupt-framebuffer-extraction-hxp-2018)

---

## USB HID 鼠标/笔绘图恢复（EHAX 2026）

**模式（Painter）：** PCAP 包含来自鼠标/笔设备的 USB HID 中断传输。绘图数据编码为带有多种绘制模式的相对移动。

**数据包格式（7 字节 HID 报告）：**
| 字节 | 字段 | 说明 |
|------|-------|-------|
| 0 | 按键状态 | 0x01 = 按下（可能恒定不变） |
| 1 | 模式/pad | 0=悬停，1=绘制模式 1，2=绘制模式 2 |
| 2-3 | dx (int16 LE) | 相对 X 移动 |
| 4-5 | dy (int16 LE) | 相对 Y 移动 |
| 6 | 滚轮 | 通常为 0 |

**提取与渲染：**
```python
import struct
from PIL import Image, ImageDraw

# Extract HID data
# tshark -r capture.pcap -Y "usb.transfer_type==1" -T fields -e usb.capdata

packets = []
with open('hid_data.txt') as f:
    for line in f:
        raw = bytes.fromhex(line.strip().replace(':', ''))
        if len(raw) >= 7:
            btn = raw[0]
            mode = raw[1]
            dx = struct.unpack('<h', raw[2:4])[0]
            dy = struct.unpack('<h', raw[4:6])[0]
            packets.append((btn, mode, dx, dy))

# Accumulate positions per mode
SCALE = 5
positions = {0: [], 1: [], 2: []}
x, y = 0, 0
for btn, mode, dx, dy in packets:
    x += dx
    y += dy
    positions[mode].append((x, y))

# Render each mode separately (different colors = different text layers)
for mode in [1, 2]:
    pts = positions[mode]
    if not pts:
        continue
    min_x = min(p[0] for p in pts) - 100
    min_y = min(p[1] for p in pts) - 100
    max_x = max(p[0] for p in pts) + 100
    max_y = max(p[1] for p in pts) + 100
    w = (max_x - min_x) * SCALE
    h = (max_y - min_y) * SCALE
    img = Image.new('RGB', (w, h), 'white')
    draw = ImageDraw.Draw(img)
    for i in range(1, len(pts)):
        x0 = (pts[i-1][0] - min_x) * SCALE
        y0 = (pts[i-1][1] - min_y) * SCALE
        x1 = (pts[i][0] - min_x) * SCALE
        y1 = (pts[i][1] - min_y) * SCALE
        # Skip long jumps (pen lifts)
        if abs(pts[i][0]-pts[i-1][0]) < 50 and abs(pts[i][1]-pts[i-1][1]) < 50:
            draw.line([(x0,y0),(x1,y1)], fill='black', width=3)
    img.save(f'mode_{mode}.png')
```

**关键技术：**
- **分离模式：** 不同的按键/模式值绘制不同的文本层——分别独立渲染每一层
- **跳过抬笔：** 较大的 dx/dy 跳变表示笔被抬起而非绘制——按距离阈值过滤
- **高分辨率：** 以 5-8 倍缩放并留出边距，使手写内容可读
- **时间渐变：** 按时间顺序给点着色（彩虹渐变）以追踪笔画方向
- **字符分割：** 按较大的 X 间隔对连续的同模式点分组，以分离出字符

**替代方案：AWK 提取 + SVG 渲染（更快的流水线）：**
```bash
# Extract capdata and convert to signed deltas in one pass
tshark -r pref.pcap -Y "usb.transfer_type==0x01 && usb.endpoint_address==0x81 && usb.capdata" \
  -T fields -e usb.capdata > capdata.txt

awk '
function hexval(c){ return index("0123456789abcdef",tolower(c))-1 }
function hex2dec(h, n,i){ n=0; for(i=1;i<=length(h);i++) n=n*16+hexval(substr(h,i,1)); return n }
function s16(u){ return (u>=32768)?u-65536:u }
{ d=$1; if(length(d)!=14) next
  btn=hex2dec(substr(d,3,2))
  x=s16(hex2dec(substr(d,7,2) substr(d,5,2)))
  y=s16(hex2dec(substr(d,11,2) substr(d,9,2)))
  print btn, x, y }' capdata.txt > deltas.txt
```
然后用 SVG（Python）渲染——按落笔状态（button=2）过滤，累加增量，翻转 Y 轴，在连续的落笔点之间绘制笔画。

**与键盘 HID 的区别：** 鼠标 HID 使用相对移动（需累加），键盘使用 keycode（直接映射）。鼠标绘图需要渲染；键盘需要键位映射查表。

---

## USB HID 键盘捕获解码（EKOPARTY CTF 2016）

USB 键盘捕获包含映射到按键的 HID 扫描码。解码捕获内容以重建输入的文本。

```python
# USB HID keyboard report format:
# Byte 0: Modifier keys (Shift, Ctrl, Alt)
# Byte 1: Reserved (0x00)
# Bytes 2-7: Up to 6 simultaneous key codes

# HID scan code to character mapping (partial)
HID_MAP = {
    0x04: 'a', 0x05: 'b', 0x06: 'c', 0x07: 'd', 0x08: 'e',
    0x09: 'f', 0x0a: 'g', 0x0b: 'h', 0x0c: 'i', 0x0d: 'j',
    0x0e: 'k', 0x0f: 'l', 0x10: 'm', 0x11: 'n', 0x12: 'o',
    0x13: 'p', 0x14: 'q', 0x15: 'r', 0x16: 's', 0x17: 't',
    0x18: 'u', 0x19: 'v', 0x1a: 'w', 0x1b: 'x', 0x1c: 'y',
    0x1d: 'z', 0x1e: '1', 0x1f: '2', 0x20: '3', 0x21: '4',
    0x22: '5', 0x23: '6', 0x24: '7', 0x25: '8', 0x26: '9',
    0x27: '0', 0x28: '\n', 0x2c: ' ', 0x2d: '-', 0x2e: '=',
    0x2f: '[', 0x30: ']', 0x33: ';', 0x34: "'", 0x36: ',',
    0x37: '.', 0x38: '/',
}

SHIFT_MAP = {
    'a': 'A', 'b': 'B', '1': '!', '2': '@', '3': '#', '4': '$',
    '5': '%', '6': '^', '7': '&', '8': '*', '9': '(', '0': ')',
    '-': '_', '=': '+', '[': '{', ']': '}', ';': ':', "'": '"',
    ',': '<', '.': '>', '/': '?',
}

def decode_hid_keyboard(capture_data):
    """Decode USB HID keyboard capture to text"""
    text = ""
    for report in capture_data:
        modifier = report[0]
        keycode = report[2]  # first key in report

        if keycode == 0:
            continue

        char = HID_MAP.get(keycode, '')
        if modifier & 0x22:  # Left or Right Shift
            char = SHIFT_MAP.get(char, char.upper())

        text += char
    return text

# Extract from Wireshark: tshark -r capture.pcapng -T fields -e usb.capdata
# Or from text dump: parse +XX/-XX format (+ = keydown, - = keyup)
```

**关键洞察：** USB HID 键盘发送 8 字节报告，其中字节 0 是修饰键（Shift/Ctrl/Alt），字节 2-7 是当前活动的按键扫描码。在 Wireshark 中用 `usb.transfer_type == 1` 过滤并提取 `usb.capdata`。忽略字节 2 为 0x00 的报告（按键释放）。

---

## USB 键盘 LED 摩尔斯电码外传（BITSCTF 2017）

**模式（Ghost in the Machine）：** 一份 USB 键盘流量的 pcap 中包含主机到设备的数据包，其值为交替的 `0x01`/`0x03`，用于控制 Caps Lock LED 状态。LED 状态变化之间的时间差编码了摩尔斯电码：持续时间 >300ms 表示划（dash），较短的持续时间表示点（dot）。解码该摩尔斯序列以恢复 flag。

```python
from scapy.all import rdpcap
import struct

packets = rdpcap('usb_capture.pcap')
signals = []

for p in packets:
    raw = bytes(p)
    # USB HID SET_REPORT to keyboard (host -> device)
    if len(raw) >= 35 and raw[30] in (0x01, 0x03):
        timestamp = p.time
        led_state = raw[30]  # 0x01 = LED off, 0x03 = LED on
        signals.append((timestamp, led_state))

# Convert timing to Morse
morse = ''
for i in range(0, len(signals) - 1, 2):
    duration = signals[i+1][0] - signals[i][0]
    if duration > 0.3:
        morse += '-'
    else:
        morse += '.'
    # Gap between signals indicates letter/word boundary
```

**关键洞察：** 通过 USB pcap 中捕获的键盘 LED 状态变化进行数据外传。LED 控制数据包使用 HID SET_REPORT 类请求。对开/关转换进行时序分析可揭示摩尔斯电码模式。工具：Wireshark USB 解析器，过滤 `usb.transfer_type == 0x02`（控制传输）以及 host→device 方向。

---

## USB HID 键盘方向键导航跟踪（HackIT 2017）

来自 Apple Keyboard 的 USB HID 键盘流量需要跟踪方向键导航。使用 USB HID usage 表解码 HID keycode。修饰字节 `0x02` = Shift（大写）。通过上/下方向键按键跟踪光标位置，以确定 flag 位于哪一行。

```bash
tshark -r capture.pcap -T fields -e usb.capdata | \
  python3 decode_hid.py  # Must track arrow keys for line position
```

需要跟踪的方向键 HID 码：
- `0x4F` = 右方向键
- `0x50` = 左方向键
- `0x51` = 下方向键（下一行）
- `0x52` = 上方向键（上一行）

```python
# Skeleton: track line position during HID decode
line = 0
lines = {0: ""}
for report in hid_reports:
    modifier = report[0]
    keycode = report[2]
    if keycode == 0x51:    # Down arrow
        line += 1; lines.setdefault(line, "")
    elif keycode == 0x52:  # Up arrow
        line -= 1; lines.setdefault(line, "")
    elif keycode in HID_MAP:
        char = HID_MAP[keycode]
        if modifier & 0x22:
            char = char.upper()
        lines[line] += char
# Flag is on a specific line determined by arrow navigation
```

**关键洞察：** USB 键盘捕获必须考虑光标移动键（方向键、退格）。跟踪光标所在行位置，以分别重建每一行输入的文本——flag 可能位于方向键导航到的非零行上。

---

## 蓝牙 RFCOMM 数据包重组（HITCON 2018）

**模式：** 一份 Lego EV3 蓝牙捕获包含 RFCOMM 帧，其载荷为 EV3 直接命令。数据包长 32–34 字节，具有 8 字节的 RFCOMM 头部，并携带一个 `order` 字节和一个 `group_number` 字节，二者共同用于重排为一段连贯的二进制数据。重组方法：(1) 在 Wireshark 中过滤 `btrfcomm`，(2) 先按 `group_number` 再按 `order` 对数据包排序，(3) 拼接头部之后的数据字段。

```python
# Python with pyshark
import pyshark
cap = pyshark.FileCapture("capture.pcap", display_filter="btrfcomm")
frames = []
for pkt in cap:
    raw = bytes.fromhex(pkt.btrfcomm.payload.replace(":", ""))
    # RFCOMM header size varies: 4 (UIH) or 5 (with length extension)
    hdr_len = 4 if raw[2] & 0x01 == 0 else 5
    body = raw[hdr_len:]
    order, group = body[0], body[1]
    frames.append((group, order, body[2:]))
frames.sort()
binary = b"".join(chunk for _, _, chunk in frames)
open("payload.bin", "wb").write(binary)
```

**关键洞察：** RFCOMM 是分层于 L2CAP 之上、类似 TCP 的串口仿真协议；当应用载荷超过 MTU 时它会对载荷分片。CTF 题目很喜欢把 flag 拆分到许多帧中，因为大多数 pcap 解题流程止步于 TCP/UDP 而跳过了蓝牙链路层。使用 Wireshark 过滤器 `btrfcomm.channel`、`btl2cap` 或 `btsnoop_hci` 隔离相关流，然后在拼接前按任何可用的 order/group 字节排序。类似的逻辑也适用于 USB 批量传输（`usb.transfer_type == 0x03`）以及 MIDI-over-BLE 流量。

**参考：** HITCON CTF 2018 — EV3 Basic，writeup 11902

---

## GBA USB URB_INTERRUPT 帧缓冲提取（hxp 2018）

**模式：** pcap 包含来自 Game Boy Advance 调试适配器的 USB `URB_INTERRUPT` 数据包。GBA 帧缓冲为 `240 × 160`、RGB565 格式（2 字节/像素 = 76 800 字节）。块类型 6 承载内存转储；将每个数据包的载荷拆分到帧缓冲网格中，并把 RGB565 转换为 8 位 RGB 元组。

```python
from PIL import Image
from scapy.all import rdpcap
pkts = [p for p in rdpcap('cap.pcap') if p.haslayer('Raw')]
img = Image.new('RGB', (240, 160))
for p in pkts:
    if p.Raw.load[3] == 0x06:        # type 6 = memory dump
        data = p.Raw.load[4:]
        for i in range(76800 // 2):
            rgb = int.from_bytes(data[2*i:2*i+2], 'little')
            r = (rgb & 0xF800) >> 8
            g = (rgb & 0x07E0) >> 3
            b = (rgb & 0x001F) << 3
            img.putpixel((i % 240, i // 240), (r, g, b))
img.save('screen.png')
```

**关键洞察：** 掌机调试协议通常将内存转储封装在带类型的块中。看到 GBA/NDS/PSP 的 USB 流量时，在解析其余部分之前先 grep 块类型 6（帧缓冲）或类型 7（音频）。

**参考：** hxp CTF 2018 — cheatquest of hxpschr 2，writeup 12591
