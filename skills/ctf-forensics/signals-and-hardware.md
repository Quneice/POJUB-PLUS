# CTF 取证 - 信号与硬件

## 目录
- [VGA 信号解码](#vga-signal-decoding)
- [HDMI TMDS 解码](#hdmi-tmds-decoding)
- [DisplayPort 8b/10b + LFSR 解码](#displayport-8b10b--lfsr-decoding)
- [旅行者号金唱片音频（0xFun 2026）](#voyager-golden-record-audio-0xfun-2026)
- [侧信道功耗分析（EHAX 2026）](#side-channel-power-analysis-ehax-2026)
- [Saleae Logic 2 UART 解码（EHAX 2026）](#saleae-logic-2-uart-decode-ehax-2026)
- [Flipper Zero .sub 文件（0xFun 2026）](#flipper-zero-sub-file-0xfun-2026)
- [键盘声学侧信道（ApoorvCTF 2026）](#keyboard-acoustic-side-channel-apoorvctf-2026)
- [CD 音频光盘镜像隐写（BSidesSF 2026）](#cd-audio-disc-image-steganography-bsidessf-2026)
- [从视频中提取 Caps-Lock LED 摩尔斯电码（STEM CTF 2018）](#caps-lock-led-morse-code-extraction-from-video-stem-ctf-2018)
- [Linux input_event 键盘记录器转储解析（Pwn2Win 2016）](#linux-input_event-keylogger-dump-parsing-pwn2win-2016)
- [I2C 总线协议解码（EKOPARTY CTF 2016）](#i2c-bus-protocol-decoding-ekoparty-ctf-2016)
- [IBM-29 穿孔卡 OCR（EKOPARTY CTF 2016）](#ibm-29-punched-card-ocr-ekoparty-ctf-2016)
- [从 WAV 音频解码串口 UART 数据（EasyCTF 2017）](#serial-uart-data-decoding-from-wav-audio-easyctf-2017)
- [USB MIDI Launchpad 流量重建（Sthack 2017）](#usb-midi-launchpad-traffic-reconstruction-sthack-2017)
- [Tektronix 逻辑分析仪 CSV 时钟边沿提取（35C3 2018）](#tektronix-logic-analyzer-csv-clock-edge-extraction-35c3-2018)

---

## VGA 信号解码

**帧结构：** 总计 800x525（640x480 有效区 + 消隐区）。每个采样 = 5 字节：R、G、B、HSync、VSync。颜色为 6 位（0-63）。

```python
import numpy as np
from PIL import Image

data = open('vga.bin', 'rb').read()

TOTAL_W, TOTAL_H = 800, 525
ACTIVE_W, ACTIVE_H = 640, 480
BYTES_PER_SAMPLE = 5  # R, G, B, hsync, vsync

# Parse raw samples
samples = np.frombuffer(data, dtype=np.uint8).reshape(-1, BYTES_PER_SAMPLE)
frame = samples.reshape(TOTAL_H, TOTAL_W, BYTES_PER_SAMPLE)

# Extract active region, scale 6-bit to 8-bit
active = frame[:ACTIVE_H, :ACTIVE_W, :3]  # RGB only
img_arr = (active.astype(np.uint16) * 4).clip(0, 255).astype(np.uint8)
Image.fromarray(img_arr).save('vga_output.png')
```

**关键经验：** 完整帧 > 可见区域——始终要裁剪消隐区。如果颜色看起来偏暗，检查是否为 6 位（乘以 4）。

---

## HDMI TMDS 解码

**结构：** 3 个通道（R、G、B），每个通道编码为 10 位 TMDS（Transition-Minimized Differential Signaling，最小化传输差分信号）符号。bit 9 = 反转标志，bit 8 = XOR/XNOR 模式。解码从最高位向下是确定性的。

```python
def tmds_decode(symbol_10bit):
    """Decode a 10-bit TMDS symbol to 8-bit pixel value."""
    bits = [(symbol_10bit >> i) & 1 for i in range(10)]
    # bits[9] = inversion flag, bits[8] = XOR/XNOR mode

    # Step 1: undo optional inversion (bit 9)
    if bits[9]:
        d = [1 - bits[i] for i in range(8)]
    else:
        d = [bits[i] for i in range(8)]

    # Step 2: undo XOR/XNOR chain (bit 8 selects mode)
    q = [d[0]]
    if bits[8]:
        for i in range(1, 8):
            q.append(d[i] ^ q[i-1])        # XOR mode
    else:
        for i in range(1, 8):
            q.append(d[i] ^ q[i-1] ^ 1)    # XNOR mode

    return sum(q[i] << i for i in range(8))

# Parse: read 10-bit symbols from binary, group into 3 channels
# Frame is 800x525 total, crop to 640x480 active
```

**识别：** 具有 10 位对齐结构的二进制数据。题目提及 HDMI、DVI 或 TMDS。

---

## DisplayPort 8b/10b + LFSR 解码

**结构：** 10 位的 8b/10b 符号先解码为 8 位数据，再经 LFSR 解扰。数据按 64 列的传输单元（Transport Unit）组织（60 个数据列 + 4 个开销列）。

```python
# Standard 8b/10b decode table (partial — full table has 256 entries)
# Use a prebuilt table: map 10-bit symbol -> 8-bit data
# Key: running disparity tracks DC balance

# LFSR descrambler (x^16 + x^5 + x^4 + x^3 + 1)
def lfsr_descramble(data):
    """DisplayPort LFSR descrambler. Resets on control symbols (BS/BE)."""
    lfsr = 0xFFFF  # Initial state
    result = []
    for byte in data:
        out = byte
        for bit_idx in range(8):
            feedback = (lfsr >> 15) & 1
            out ^= (feedback << bit_idx)
            new_bit = ((lfsr >> 15) ^ (lfsr >> 4) ^ (lfsr >> 3) ^ (lfsr >> 2)) & 1
            lfsr = ((lfsr << 1) | new_bit) & 0xFFFF
        result.append(out & 0xFF)
    return bytes(result)

# Transport Unit layout: 64 columns per TU
# Columns 0-59: pixel data (RGB)
# Columns 60-63: overhead (sync, stuffing)
# LFSR resets on control bytes (BS=0x1C, BE=0xFB)
```

**关键经验：** LFSR 加扰器会在控制字节处复位——识别这些字节以同步解扰。没有复位点，输出将是乱码。

---

## 旅行者号金唱片音频（0xFun 2026）

**模式（11 Lines of Contact）：** 以音频编码的模拟图像。同步脉冲（尖锐的负向尖峰）分隔扫描线。脉冲之间的幅度 = 像素亮度。

```python
import numpy as np
from scipy.io import wavfile
from PIL import Image

rate, audio = wavfile.read('golden_record.wav')
audio = audio.astype(np.float32)

# Find sync pulses (sharp negative spikes below threshold)
threshold = np.min(audio) * 0.7
sync_indices = np.where(audio < threshold)[0]

# Group consecutive sync samples into pulse starts
pulses = [sync_indices[0]]
for i in range(1, len(sync_indices)):
    if sync_indices[i] - sync_indices[i-1] > 100:
        pulses.append(sync_indices[i])

# Extract scan lines between pulses, resample to fixed width
WIDTH = 512
lines = []
for i in range(len(pulses) - 1):
    line = audio[pulses[i]:pulses[i+1]]
    resampled = np.interp(np.linspace(0, len(line)-1, WIDTH), np.arange(len(line)), line)
    lines.append(resampled)

# Normalize and save as image
img_arr = np.array(lines)
img_arr = ((img_arr - img_arr.min()) / (img_arr.max() - img_arr.min()) * 255).astype(np.uint8)
Image.fromarray(img_arr).save('voyager_image.png')
```

---

## 侧信道功耗分析（EHAX 2026）

**模式（Power Leak）：** 在密码运算过程中记录的功耗轨迹。正确的密钥猜测会在特定采样点产生可测量的不同功耗。

**数据格式：** 通常为多维数组：`[positions × guesses × traces × samples]`。例如 6 个数字位 × 10 种猜测（0-9）× 20 条轨迹 × 50 个采样点。

**攻击（差分功耗分析，Differential Power Analysis）：**
```python
import numpy as np
import hashlib

# Load power traces: shape = (positions, guesses, traces, samples)
data = np.load('power_traces.npy')  # or parse from CSV/JSON
n_positions, n_guesses, n_traces, n_samples = data.shape

# For each position, find the guess with maximum power at the leak point
key_digits = []
for pos in range(n_positions):
    # Average across traces for each guess
    avg_power = data[pos].mean(axis=1)  # shape: (guesses, samples)

    # Find the sample point with maximum power variance across guesses
    # This is the "leak point" where the correct guess stands out
    variance_per_sample = avg_power.var(axis=0)
    leak_sample = np.argmax(variance_per_sample)

    # The guess with maximum power at the leak point is correct
    best_guess = np.argmax(avg_power[:, leak_sample])
    key_digits.append(best_guess)

key = ''.join(str(d) for d in key_digits)
print(f"Recovered key: {key}")

# Flag may be SHA256 of the key
flag = hashlib.sha256(key.encode()).hexdigest()
```

**识别：** 题目提及 "power"、"side-channel"、"leakage"、"traces" 或 "measurements"。数据是带有 positions/guesses/traces/samples 维度的多维数值数组。

**关键洞察：** "泄漏点"（leak point）是正确猜测与错误猜测之间功耗差异最大的采样索引。先对轨迹求平均以降低噪声，再找出跨猜测方差最大的采样点。

---

## Saleae Logic 2 UART 解码（EHAX 2026）

**模式（Baby Serial）：** Saleae Logic 2 的 `.sal` 文件（ZIP 归档），内含数字通道捕获。数据以 UART 串口编码。

**文件结构：** `.sal` 是一个 ZIP，包含 `digital-0.bin` 到 `digital-7.bin` 以及 `meta.json`。通常只有通道 0 包含数据。

**二进制格式（digital-*.bin）：**
```text
<SALEAE> magic (8 bytes)
version: u32 = 2
type: u32 = 100 (digital)
initial_state: u32 (0 or 1)
... header fields ...
Delta-encoded transitions (variable-length integers)
```

**差分编码（Delta encoding）：** 每个值表示两次状态跳变之间的采样点数。信号在每个 delta 处于 HIGH 和 LOW 之间交替。

**从 delta 进行 UART 解码：**
```python
import numpy as np

# Parse deltas from binary (after header)
# Reconstruct signal timeline
times = np.cumsum(deltas)
states = []
state = initial_state
for d in deltas:
    states.append(state)
    state ^= 1  # toggle on each transition

# UART decode: detect start bit (HIGH→LOW), sample 8 data bits at bit centers
# Baud rate detection: most common delta ≈ samples_per_bit
# At 1MHz sample rate: 115200 baud ≈ 8.7 samples/bit

def uart_decode(transitions, sample_rate=1_000_000, baud=115200):
    bit_period = sample_rate / baud
    bytes_out = []
    i = 0
    while i < len(transitions):
        # Find start bit (falling edge)
        if transitions[i] == 0:  # LOW = start bit
            byte_val = 0
            for bit in range(8):
                sample_time = (1.5 + bit) * bit_period  # center of each bit
                # Sample signal at this offset from start bit
                bit_val = get_signal_at(sample_time)
                byte_val |= (bit_val << bit)  # LSB first
            bytes_out.append(byte_val)
        i += 1
    return bytes(bytes_out)
```

**常见陷阱：**
- **极性反转：** UART 空闲状态为 HIGH（mark）。如果 initial_state=1，编码可能是反相的——两种都试一下
- **波特率猜测：** 检查常见速率：9600、19200、38400、57600、115200、230400
- **输出格式：** 解码后的字节可能是 base64 编码的（其中包含 PNG 图像或文本）
- **Saleae 内部格式 ≠ 导出格式：** `.sal` 内部二进制使用的编码与 CSV/二进制导出不同。请直接解析原始的 delta 跳变

**快速方法：** 安装 Saleae Logic 2，打开 `.sal` 文件，添加带自动波特率检测的 UART 分析器，导出解码数据。

---

## Flipper Zero .sub 文件（0xFun 2026）

RAW_Data 二进制 -> 过滤噪声字节（0x80-0xFF）-> 展开批量变量引用 -> 与提示文本做 XOR。

**关键洞察：** Flipper Zero 的 `.sub` 文件包含原始 RF 信号数据。RAW_Data 字段以脉冲时序编码二进制。过滤掉噪声字节（0x80-0xFF），展开任何批量变量引用，并与题目中的提示文本做 XOR，即可恢复 flag。

---

## 键盘声学侧信道（ApoorvCTF 2026）

**模式（Author on the Run）：** 从按键敲击的音频录音中恢复输入的文本。参考音频提供带标签的样本（已知按键），flag 音频包含待分类的未知按键。

**步骤 1 — 通过能量峰值检测按键敲击：**
```python
import numpy as np
from scipy.signal import find_peaks
from scipy.io import wavfile

sr, audio = wavfile.read('flag.wav')
if audio.ndim > 1:
    audio = audio.mean(axis=1)

# Sliding window energy envelope (10ms window)
win = int(0.01 * sr)
energy = np.array([np.sum(audio[i:i+win]**2) for i in range(0, len(audio) - win, win)])

# Find peaks with minimum 175ms separation
min_dist = int(0.175 * sr / win)
peaks, _ = find_peaks(energy, height=0.03 * energy.max(), distance=min_dist)
```

**步骤 2 — 为每次按键提取 MFCC 特征：**
```python
import librosa

def extract_features(audio, sr, peak_sample, window_ms=10):
    win = int(window_ms / 1000 * sr)
    start = max(0, peak_sample - win // 2)
    segment = audio[start:start + win]
    mfccs = librosa.feature.mfcc(y=segment.astype(float), sr=sr, n_mfcc=20)
    return np.concatenate([mfccs.mean(axis=1), mfccs.std(axis=1)])  # 40-dim
```

**步骤 3 — 针对带标签的参考样本用 KNN 分类：**
```python
from sklearn.neighbors import KNeighborsClassifier

# Build reference from labeled audio (26 keys × 50 presses each)
X_ref, y_ref = [], []
for key_idx, key in enumerate('abcdefghijklmnopqrstuvwxyz'):
    for peak in reference_peaks[key_idx * 50:(key_idx + 1) * 50]:
        X_ref.append(extract_features(ref_audio, sr, peak))
        y_ref.append(key)

knn = KNeighborsClassifier(n_neighbors=5)
knn.fit(X_ref, y_ref)

# Classify flag keystrokes
flag = ''.join(knn.predict([extract_features(flag_audio, sr, p) for p in flag_peaks]))
```

**关键洞察：** 窗口大小至关重要——10ms 能捕获初始撞击瞬态，这对每个按键而言是最具区分度的。更大的窗口（20-30ms）会包含按键释放的噪声，从而降低分类准确率。应使用所有单独的参考样本而不是取平均，因为数据点越多 KNN 对差异的处理越好。

**检测：** 提供了两个音频文件（参考 + 目标），或题目提及 "typing"、"keyboard"、"acoustic"。

---

## CD 音频光盘镜像隐写（BSidesSF 2026）

**模式（cdimage）：** 以 CD 表面的凹坑/平面（pit/land）图案编码的视觉图像。`.cdda` 文件（原始 CD 数字音频）仅包含两种字节值（例如 `0x0d` 和 `0xa8`），分别表示反射的平面（land）与非反射的凹坑（pit）。当作螺旋渲染到光盘镜像上时，二进制图案会形成可读的文本或图像——类似 LightScribe，但使用的是数据层。

**关键组成部分：**
1. **CIRC 去交织** — CD 音频数据为纠错进行了交叉交织（Cross-Interleaved）。编码工具（例如 [arduinocelentano/cdimage](https://github.com/arduinocelentano/cdimage)）会预先交织数据以作补偿。解码时，在渲染前先逆向 CIRC 交织。
2. **螺旋几何** — 每磁道的字节数线性增加：`tr(n) = tr0 + n * dtr`，物理半径 `r(n) = r0 + n * dr`。默认参数：`tr0=22951.52`、`dtr=1.387`、`r0=24.5mm`。
3. **极坐标到笛卡尔坐标渲染** — 将字节值累加到极坐标网格 `(radius_pixel, angle_bin)` 中，再转换为圆形光盘镜像。

**去交织（CIRC 逆向）：**

```python
import numpy as np

def deinterleave_cdda(data):
    """Reverse CIRC pre-interleaving from cdimage tool."""
    D = 4
    delays = [
        -24*(3),          -24*(1*D+2)+1,    8-24*(2*D+3),    8-24*(3*D+2)+1,
        16-24*(4*D+3),    16-24*(5*D+2)+1,  2-24*(6*D+3),    2-24*(7*D+2)+1,
        10-24*(8*D+3),    10-24*(9*D+2)+1,  18-24*(10*D+3),  18-24*(11*D+2)+1,
        4-24*(16*D+1),    4-24*(17*D)+1,    12-24*(18*D+1),  12-24*(19*D)+1,
        20-24*(20*D+1),   20-24*(21*D)+1,   6-24*(22*D+1),   6-24*(23*D)+1,
        14-24*(24*D+1),   14-24*(25*D)+1,   22-24*(26*D+1),  22-24*(27*D)+1
    ]
    # Build per-output-index offset: output[g*24+i] came from input[g*24+i + offset[i]]
    offsets = [0] * 24
    for pinf in range(24):
        i = delays[pinf] % 24
        if i < 0:
            i += 24
        dg = (i - delays[pinf]) // 24
        offsets[i] = -(111 - dg) * 24 + (pinf - i)

    total = len(data)
    result = np.zeros(total, dtype=np.uint8)
    for i in range(24):
        out_pos = np.arange(i, total, 24, dtype=np.int64)
        in_pos = out_pos + offsets[i]
        valid = (in_pos >= 0) & (in_pos < total)
        result[in_pos[valid]] = data[out_pos[valid]]
    return result
```

**将去交织后的数据渲染为光盘镜像：**

```python
from PIL import Image

def render_cdda_disc(data, img_size=1024, tr0=22951.52052, dtr=1.3865961805,
                     r0=24.5, rcd=57.5, scale=0.115, n_angle_bins=8192,
                     bright_byte=0x0d):
    """Render de-interleaved CDDA data as a circular disc image."""
    center = img_size // 2
    dr = dtr * r0 / tr0
    polar_sum = np.zeros((img_size, n_angle_bins), dtype=np.float64)
    polar_count = np.zeros((img_size, n_angle_bins), dtype=np.float64)

    tr, r, pos, c_float = tr0, r0, 0, 0.0
    total = len(data)
    while c_float < (800 * 1024 * 1024 - tr) and pos < total:
        itr = int(tr)
        r_px = int(r / scale)
        if 0 <= r_px < img_size:
            end = min(pos + itr, total)
            chunk = data[pos:end]
            n_tb = len(chunk)
            if n_tb > 0:
                angles = (np.arange(n_tb, dtype=np.int64) * n_angle_bins // n_tb) % n_angle_bins
                is_bright = (chunk == bright_byte).astype(np.float64)
                np.add.at(polar_sum[r_px], angles, is_bright)
                np.add.at(polar_count[r_px], angles, 1.0)
        c_float += tr
        ic = pos + itr
        while int(c_float) > ic:
            ic += 1
        pos = ic
        tr += dtr
        r += dr

    density = np.where(polar_count > 0, polar_sum / polar_count, 0)
    ys, xs = np.mgrid[0:img_size, 0:img_size]
    dx, dy = (xs - center).astype(float), (ys - center).astype(float)
    r_arr = np.sqrt(dx * dx + dy * dy).astype(int)
    theta = np.arctan2(-dy, dx)
    theta[theta < 0] += 2 * np.pi
    a_idx = (theta / (2 * np.pi) * n_angle_bins).astype(int) % n_angle_bins
    output = density[np.clip(r_arr, 0, img_size - 1), a_idx]
    output[(r_arr < int(r0 / scale)) | (r_arr > int(rcd / scale))] = 0
    return Image.fromarray((output * 255).astype(np.uint8))

# Full pipeline
data = np.fromfile('flag.cdda', dtype=np.uint8)
deinterleaved = deinterleave_cdda(data)
img = render_cdda_disc(deinterleaved)
img.save('disc_output.png')
```

**关键洞察：** 如果不做 CIRC 去交织，径向结构（明/暗圆环）可见，但角度方向的细节（文字）完全被打乱。交织将每个字节分散到约 108 个组（约 2592 字节）中，在典型的磁道长度（约 30K-50K 字节/圈）下，这会使角度位置偏移最多 30 度——足以破坏任何可读图案。校准图像通过显示已知文本确认解码正确。

**校准流程：** 题目提供 `calibrate_img.cdda` 及其已知输出（`calibrate_img.png`，显示 "Calibrate: 0123456789abc..."）。在解码 flag 文件之前，用这对文件验证几何参数（tr0、dtr、r0、scale）。

**检测：** 题目提及 "album"、"CD rip"、"CDDA"，或提供仅有 2 种不同字节值的大型（约 800MB）文件。`file` 命令会报告 "ISO-8859 text with CR line terminators"，因为 `0x0d`（CR）正是这两个值之一。

---

## 从视频中提取 Caps-Lock LED 摩尔斯电码（STEM CTF 2018）

**模式：** 使用 OpenCV 逐帧分析，跟踪键盘上的 caps-lock LED 像素，从监控摄像头视频中提取摩尔斯电码。

```python
import cv2

vidcap = cv2.VideoCapture('SecurityCamera.mp4')
morse = []
while vidcap.isOpened():
    ret, frame = vidcap.read()
    if not ret: break
    r, g, b = frame[58, 686]  # caps-lock LED pixel coordinate
    is_on = r > 200 and g > 200 and b > 200
    morse.append(is_on)

# Convert on/off durations to dots, dashes, and spaces
# Short on = dot, long on = dash, medium off = letter space, long off = word space
durations = []
current = morse[0]
count = 0
for state in morse:
    if state == current:
        count += 1
    else:
        durations.append((current, count))
        current = state
        count = 1
durations.append((current, count))

# Calibrate thresholds from observed durations
# Typical: dot=2-4 frames, dash=6-10 frames, letter gap=4-6 frames, word gap=10+ frames
MORSE_MAP = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
    '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
    '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
    '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
    '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
    '--..': 'Z', '.----': '1', '..---': '2', '...--': '3',
    '....-': '4', '.....': '5', '-....': '6', '--...': '7',
    '---..': '8', '----.': '9', '-----': '0',
}
```

**关键洞察：** 键盘 LED（caps lock、num lock、scroll lock）可被程序控制，并且在监控画面中可见。跨视频帧跟踪某个特定像素坐标；开/关持续时间即编码摩尔斯电码（短=点，长=划）。

**检测：** 键盘视频中某个 LED 不规则闪烁。题目提及 "security camera"、"keyboard"、"blinking" 或 "Morse"。

---

## Linux input_event 键盘记录器转储解析（Pwn2Win 2016）

原始二进制转储，具有 24 字节的重复结构，对应 Linux 的 `struct input_event`（`struct timeval` + `__u16 type` + `__u16 code` + `__s32 value`）。筛选 `type == EV_KEY (1)` 且 `value == 1`（按键按下），通过 Linux 内核的 `input-event-codes.h` 映射 keycode。

```python
import struct
with open('dump.bin', 'rb') as f:
    while data := f.read(24):
        tv_sec, tv_usec, type_, code, value = struct.unpack('<QQHHi', data)
        if type_ == 1 and value == 1:  # EV_KEY, key press
            print(f"Key code: {code}")  # Map via input-event-codes.h
```

**关键洞察：** `/dev/input/event*` 捕获使用固定的 24 字节 `struct input_event` 格式。筛选 EV_KEY 类型且 value=1 即按键按下。使用 Linux 内核头文件 `input-event-codes.h` 映射编码。

**检测：** 二进制文件大小能被 24 整除。题目提及 keylogger、keyboard 或 input device。

---

## I2C 总线协议解码（EKOPARTY CTF 2016）

I2C（Inter-Integrated Circuit，集成电路总线）总线通信的逻辑分析仪捕获。解码 SDA（数据）和 SCL（时钟）信号以提取传输的字节。

```python
def decode_i2c(sda_signal, scl_signal):
    """Decode I2C protocol from logic analyzer capture
    Channel 0 = SDA (data), Channel 1 = SCL (clock)

    I2C framing:
    - START: SDA falls while SCL is high
    - STOP: SDA rises while SCL is high
    - Data: SDA sampled on SCL rising edge
    - ACK: 9th bit (low = ACK, high = NACK)
    """
    bytes_out = []
    current_byte = 0
    bit_count = 0
    in_frame = False

    for i in range(len(scl_signal) - 1):
        # Detect START condition
        if sda_signal[i] == 1 and sda_signal[i+1] == 0 and scl_signal[i] == 1:
            in_frame = True
            bit_count = 0
            current_byte = 0
            continue

        # Detect STOP condition
        if sda_signal[i] == 0 and sda_signal[i+1] == 1 and scl_signal[i] == 1:
            in_frame = False
            continue

        # Sample data on SCL rising edge
        if in_frame and scl_signal[i] == 0 and scl_signal[i+1] == 1:
            if bit_count < 8:
                current_byte = (current_byte << 1) | sda_signal[i+1]
                bit_count += 1
            elif bit_count == 8:
                bytes_out.append(current_byte)
                bit_count = 0
                current_byte = 0

    return bytes_out

# Tools: Saleae Logic 2, sigrok/PulseView, OLS (Open Logic Sniffer)
# Import: File > Open Logic Sniffer capture
# Decode: Analyzers > I2C > Set SDA/SCL channels
```

**关键洞察：** I2C 仅使用 2 根线（SDA + SCL）。START/STOP 条件发生在 SCL 为高电平时 SDA 发生变化时。数据位在 SCL 上升沿采样。每第 9 位为 ACK。使用逻辑分析仪软件（Saleae、sigrok）进行自动解码。

---

## IBM-29 穿孔卡 OCR（EKOPARTY CTF 2016）

通过检测标准 80 列 x 12 行网格中的孔洞位置，解码 IBM-29 打孔卡图像。

```python
from PIL import Image

# IBM-29 character encoding: column punch pattern -> character
IBM_029_MAP = {
    (12,): 'A', (12,1): 'A', (12,2): 'B', (12,3): 'C',  # etc.
    (11,): '-', (11,1): 'J', (11,2): 'K',  # etc.
    (0,): '0', (1,): '1', (2,): '2',  # zone 0 + digit
    # Full mapping: http://www.columbia.edu/cu/computinghistory/029.html
}

def decode_punched_card(image_path, cols=80, rows=12,
                        x_spacing=7, y_spacing=20, x_offset=10, y_offset=10):
    """Detect punches in card image and decode to text"""
    img = Image.open(image_path).convert('L')
    text = ""

    for col in range(cols):
        punches = []
        for row in range(rows):
            x = x_offset + col * x_spacing
            y = y_offset + row * y_spacing
            pixel = img.getpixel((x, y))
            if pixel > 200:  # white = punched hole
                punches.append(row)

        if punches:
            key = tuple(punches)
            text += IBM_029_MAP.get(key, '?')
        else:
            text += ' '

    return text

# Process multiple card images
for i in range(14):
    card_text = decode_punched_card(f'card_{i:02d}.png')
    print(f"Card {i}: {card_text}")
```

**关键洞察：** IBM 穿孔卡使用 12 行 x 80 列的网格。每个字符由一列中的 1-3 个孔编码。网格间距随读卡器/扫描仪分辨率而变化——通过测量已知参考孔之间的距离进行校准。白色/浅色像素表示穿孔。

---

## 从 WAV 音频解码串口 UART 数据（EasyCTF 2017）

音频文件可以包含以方波信号编码的串口（UART）数据。通过采样幅度电平并解析位时序来进行解码。

```python
import struct
import wave

# Parameters: 9600 baud, 1 start bit, 8 data bits, no parity, 2 stop bits
BAUD = 9600

with wave.open('signal.wav', 'rb') as w:
    sample_rate = w.getframerate()  # actual rate from the WAV header
    sampwidth = w.getsampwidth()
    n_channels = w.getnchannels()
    raw = w.readframes(w.getnframes())

fmt = {1: '<b', 2: '<h', 4: '<i'}[sampwidth]  # 8/16/32-bit PCM
samples = [struct.unpack(fmt, raw[i:i + sampwidth])[0]
           for i in range(0, len(raw), sampwidth * n_channels)]

samples_per_bit = sample_rate // BAUD  # exact: header rate, not a guess
THRESHOLD = 0  # above = mark (1), below = space (0)

# Find frames: start bit (0) + 8 data bits + stop bits (1,1).
# Resync on every frame: sample the center of each bit period.
output = []
i = 0
while i + 11 * samples_per_bit <= len(samples):
    if samples[i + samples_per_bit // 2] <= THRESHOLD:  # start bit
        byte_val = 0
        for j in range(8):  # data bits, LSB first
            center = i + (j + 1) * samples_per_bit + samples_per_bit // 2
            if samples[center] > THRESHOLD:
                byte_val |= 1 << j
        output.append(byte_val)
        i += 11 * samples_per_bit  # skip start + 8 data + 2 stop
    else:
        i += samples_per_bit  # no start bit here; advance one bit-period

print(bytes(output))
```

**关键洞察：** 音频中的 UART 串口数据表现为具有明确位时序的方波。需要确定的关键参数：波特率（每位采样点数）、帧格式（起始/停止位、校验位）以及位端序（UART 为 LSB 优先）。起始位（低电平）为每个字节帧提供同步。

**检测：** WAV 文件在 Audacity 中可见清晰的方波图案。有两种不同幅度电平且时序规律。题目提及 "serial"、"UART"、"baud" 或 "RS-232"。

---

## USB MIDI Launchpad 流量重建（Sthack 2017）

来自 MIDI 控制器设备（例如 Novation Launchpad）的 USB 流量将按键编码为 MIDI Note On/Off 消息，可重建为视觉图案。

```python
from scapy.all import rdpcap

pkts = rdpcap('capture.pcapng')
# Filter USB bulk transfer packets for MIDI data
# Launchpad MIDI: 0x90 = Note On, 0x80 = Note Off
# Format: [status, key, velocity]
# Key encodes (row, col): key = row*16 + col

characters = []
current_grid = [[0]*8 for _ in range(8)]

for pkt in pkts:
    data = bytes(pkt)
    # Find MIDI messages in USB payload
    if len(data) >= 4:
        status = data[-3]
        key = data[-2]
        velocity = data[-1]

        if status == 0x90 and velocity > 0:  # Note On
            row, col = key // 16, key % 16
            if 0 <= row < 8 and 0 <= col < 8:
                current_grid[row][col] = 1
        elif status == 0x80 or (status == 0x90 and velocity == 0):  # Note Off
            # All-off sequence = character separator
            if all(current_grid[r][c] == 0 for r in range(8) for c in range(8)):
                characters.append(current_grid)
                current_grid = [[0]*8 for _ in range(8)]
```

**关键洞察：** MIDI 设备使用标准化的消息格式。Novation Launchpad 将其 8x8 网格映射到 MIDI 音符，其中 `key = row*16 + col`。velocity > 0 的 Note On (0x90) 表示按键点亮，Note Off (0x80) 表示按键熄灭。一串全灭消息用于分隔在网格上显示的字符。

**检测：** USB PCAP 中包含 3 字节或 4 字节载荷的批量传输数据包。USB 设备描述符显示 MIDI 类（Audio class，子类 MIDI Streaming）。题目提及 "MIDI"、"Launchpad"、"music controller" 或 "grid"。

---

## Tektronix 逻辑分析仪 CSV 时钟边沿提取（35C3 2018）

**模式：** Tektronix 逻辑分析仪将多通道捕获导出为约 10 MB 的 CSV 文件，每个信号一列（CLK、R、G、B、...）。用 Python 解析该文件，检测 CLK 列上的上升沿，并在每个边沿对数据列采样以重建传输的图像/数据流。

```python
import csv
with open('capture.csv') as f:
    reader = csv.reader(f)
    prev_clk = 0
    bits = []
    for row in reader:
        try: clk = int(row[1])
        except ValueError: continue
        if prev_clk == 0 and clk == 1:          # rising edge
            bits.append((int(row[2]), int(row[3]), int(row[4])))
        prev_clk = clk
# Reshape bits into image and render with PIL
```

**关键洞察：** 逻辑分析仪的 CSV 总是按边沿采样。通过 50% 占空比识别时钟列，然后在每个上升沿同步采样数据列。适用于任何同步总线（RGB、SPI、I²C 时钟线）。

**参考：** 35C3 CTF 2018 — box of blink，writeup 12907
