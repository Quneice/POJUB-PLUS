# CTF Misc - 音频隐写与信号分析

面向 CTF 挑战的音频隐写与信号分析技术。涵盖从音频声道提取摩尔斯电码、频谱图分析、SSTV 解码及相关方法。

另见：[encodings-advanced.md](encodings-advanced.md) — 带多次按键键盘的 DTMF 音频解码、音符音程隐写
另见：[rf-sdr.md](rf-sdr.md) — 用于无线电/气隙信号的 RF/SDR IQ 信号处理

## 目录

- [前置条件](#prerequisites)
- [频谱图分析](#spectrogram-analysis)
- [SSTV 解码](#sstv-decoding)
- [音频声道中的摩尔斯电码](#morse-code-in-audio-channel)
- [未来技术](#future-techniques)

---

## 前置条件

```bash
pip install numpy
# Optional: scipy for signal processing (not required for Morse extraction below)
# System tools
apt install sox qsstv
```

---

## 频谱图分析

**模式：** 音频文件包含渲染在频域中的隐藏文本或图像。仅在频谱图视图中可见。

```bash
# Static spectrogram image
sox audio.wav -n spectrogram -o spec.png

# Higher resolution for narrow frequency features
sox audio.wav -n spectrogram -o spec.png -x 2048 -y 1025 -z 120

# With focused frequency range (e.g., 0-8kHz)
sox audio.wav -n spectrogram -o spec.png -y 513 -z 120
```

**关键洞察：** 隐藏数据常出现在人耳听不到、但全频谱录音能捕获的高频段（15–22 kHz）。使用 Audacity 的频谱图视图进行交互式探索 — 调整频率刻度以检查特定频段。寻找随时间渲染的文本形状、QR 码或二进制条形图案。

---

## SSTV 解码

**模式：** 音频文件是一段慢扫描电视（SSTV）传输 — 将图像编码为调频音频音调，常用于业余无线电和 CTF 挑战。

```bash
# Launch qsstv GUI — play audio through system output and use pulseaudio loopback
qsstv

# Alternative: pipe WAV file directly via virtual audio cable
# Use pavucontrol to route audio output to qsstv input
paplay audio.wav &
qsstv
```

**常见 SSTV 模式：** Martin (M1/M2)、Scottie (S1/S2)、Robot (36/72)。传输开头的 VIS（Vertical Interval Signaling，垂直间隔信令）码在大多数解码器中会自动识别模式。

**关键洞察：** SSTV 传输通常会重复 — 录制完整周期并确保音频干净、无削波。若解码失败，确认音频未被重采样；SSTV 时序对采样率变化很敏感。

---

## 音频声道中的摩尔斯电码

**模式：** 一个 WAV 文件中的摩尔斯电码（电报滴答声）以调幅音调编码在 **某一个特定的音频声道**（左、右或单声道）上，而其他声道可能包含掩护音频（音乐、噪声）或静音。flag 通过以下步骤恢复：

1. 分离所有音频声道
2. 识别哪个声道携带摩尔斯信号
3. 检测滴答包络并对点/划的持续时间分类
4. 利用间隔时序将点/划分组为字符
5. 通过标准摩尔斯字典解码

### 关键洞察

- **立体声 WAV 交织：** 样本存储为 `L0,R0,L1,R1,...` — 左声道 = 偶数索引（0::2），右声道 = 奇数索引（1::2）。单声道 WAV 没有交织。
- **自动检测摩尔斯声道：** 独立计算每个声道的 RMS 包络。摩尔斯声道具有很高的 **峰均比**（响亮的滴答与近乎静音的间隔交替产生突发式包络），而音乐/噪声声道的包络较为连续，比率较低（通常约 1.5–3×，而摩尔斯约为 8–20×）。选择 `max(env) / mean(env)` 最高的声道。
- **RMS 包络检测：** 对信号平方，与矩形窗（约 50ms）卷积，再取平方根。这会平滑掉载波频率振荡并揭示滴答/静音模式。
- **时序分类：** 点较短（约 100–150ms），划较长（约 250–350ms）。字符内间隔非常短（约 20–70ms），字符间间隔要长得多（约为字符内间隔的 10–50×）。双峰间隔分布使分类很稳健。
- **回退方案：** 如果自动检测的声道产生乱码输出，通过设置 `best_channel_idx = 0` 或 `1` 手动尝试每个声道。

### 完整的 Python 提取脚本

```python
import wave
import struct
import numpy as np

# ============================================================
# 1. Load WAV and separate all channels
# ============================================================
wav_path = "stego100.wav"  # change to your file
w = wave.open(wav_path)
sample_rate = w.getframerate()
n_channels = w.getnchannels()
n_frames = w.getnframes()

print(f"Sample rate: {sample_rate} Hz, Channels: {n_channels}, Frames: {n_frames}")

# Unpack to signed ints (handle 8/16/32-bit WAV)
sampwidth = w.getsampwidth()
type_char = {1: 'B', 2: 'h', 4: 'i'}[sampwidth]  # B=unsigned byte, h=short, i=int
raw = w.readframes(n_frames)
w.close()

# Endianness prefix goes first, then repeated type chars
samples = struct.unpack('<' + type_char * (len(raw) // sampwidth), raw)

# Separate channels
channels = []
for ch in range(n_channels):
    channels.append(np.array(samples[ch::n_channels], dtype=np.float64))

# ============================================================
# 2. Auto-detect which channel carries the Morse signal
# ============================================================
def compute_envelope(signal, window_ms=50):
    """RMS envelope of a signal using a sliding window."""
    half = int(window_ms / 1000 * sample_rate / 2)
    if half < 1:
        half = 1
    # Square the signal, then smooth with a boxcar window
    power = signal ** 2
    kernel = np.ones(2 * half + 1) / (2 * half + 1)
    envelope = np.sqrt(np.convolve(power, kernel, mode='same'))
    return envelope

# Compute envelope for each channel and pick the Morse channel
# Morse channel has high peak-to-mean ratio (bursty beeps + silence vs continuous audio)
envelopes = [compute_envelope(ch) for ch in channels]
ratios = [np.max(env) / max(np.mean(env[env > 0.1]), 0.01) for env in envelopes]
best_channel_idx = int(np.argmax(ratios))

print(f"Channel peak-to-mean ratios: {[f'{r:.1f}' for r in ratios]}")
print(f"Selected channel: {best_channel_idx} (Morse signal)")

signal = channels[best_channel_idx]
envelope = envelopes[best_channel_idx]

# ============================================================
# 3. Threshold and segment beeps / gaps
# ============================================================
# Threshold as fraction of max envelope (robust against varying levels)
threshold = np.max(envelope) * 0.15
is_beep = envelope > threshold

# Debounce: ignore dropouts shorter than 10ms
min_gap_samples = int(0.010 * sample_rate)
state = 0  # 0 = silence, 1 = beep
beeps = []     # list of (duration_ms)
gaps = []      # list of (duration_ms)
current_start = 0
last_end = None

for i in range(len(is_beep)):
    if state == 0 and is_beep[i]:
        state = 1
        current_start = i
        if last_end is not None:
            gap_ms = (i - last_end) / sample_rate * 1000
            if gap_ms > 10:  # ignore micro-gaps
                gaps.append(gap_ms)
    elif state == 1 and not is_beep[i]:
        # Check ahead — is this a brief dropout?
        look_ahead = min(min_gap_samples, len(is_beep) - i)
        if np.any(is_beep[i:i + look_ahead]):
            continue  # brief dropout, re-merge
        state = 0
        last_end = i
        beep_ms = (i - current_start) / sample_rate * 1000
        if beep_ms > 10:
            beeps.append(beep_ms)

# Catch trailing beep
if state == 1:
    beep_ms = (len(is_beep) - current_start) / sample_rate * 1000
    if beep_ms > 10:
        beeps.append(beep_ms)

print(f"Detected {len(beeps)} beeps, {len(gaps)} gaps")

# ============================================================
# 4. Classify beeps as dots/dashes and gaps as intra/inter-char
# ============================================================
# Adjust these thresholds based on your challenge's timing
DOT_MAX_MS = 200      # below = dot, above = dash
GAP_MAX_MS = 500      # below = intra-char, above = inter-char

# Diagnostic: print duration distributions
beep_arr = np.array(beeps)
gap_arr = np.array(gaps) if gaps else np.array([])
print(f"Beep durations (ms): min={beep_arr.min():.0f}, max={beep_arr.max():.0f}, "
      f"median={np.median(beep_arr):.0f}")
if len(gap_arr) > 0:
    print(f"Gap durations (ms):  min={gap_arr.min():.0f}, max={gap_arr.max():.0f}, "
          f"median={np.median(gap_arr):.0f}")

# Build Morse character groups
morse_chars = []
current_char = []

for i, beep_ms in enumerate(beeps):
    symbol = '.' if beep_ms < DOT_MAX_MS else '-'
    current_char.append(symbol)

    if i < len(gaps) and gaps[i] > GAP_MAX_MS:
        morse_chars.append(''.join(current_char))
        current_char = []

# Last character
if current_char:
    morse_chars.append(''.join(current_char))

print(f"Decoded {len(morse_chars)} Morse characters")

# ============================================================
# 5. Decode Morse to text
# ============================================================
MORSE = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
    '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
    '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
    '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
    '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
    '--..': 'Z',
    '-----': '0', '.----': '1', '..---': '2', '...--': '3',
    '....-': '4', '.....': '5', '-....': '6', '--...': '7',
    '---..': '8', '----.': '9',
}

decoded = ''
for seq in morse_chars:
    decoded += MORSE.get(seq, f'[{seq}]')

print(f"\nDecoded message: {decoded}")
print(f"Flag: flag{{{decoded}}}")
```

### 参数调优

如果解码输出为乱码或包含 `[bracketed]` 未知序列，请调整以下参数：

| 参数 | 默认值 | 何时调整 |
|-----------|---------|----------------|
| `DOT_MAX_MS` | 200ms | 如果你的挑战中点和划的持续时间不同 — 查看打印的滴答持续时间统计，并将阈值设为两个簇之间的中点 |
| `GAP_MAX_MS` | 500ms | 查看打印的间隔统计 — 将阈值设在短间隔簇（字符内）与长间隔簇（字符间）之间 |
| `window_ms`（包络） | 50ms | 越大 = 越平滑但会模糊短滴答；越小 = 保留边缘但噪声更多。若漏掉很短的触点，减小窗口 |
| `threshold` 乘数 | 0.15 × max | 若漏掉微弱滴答，降到 0.05；若噪声触发误报，提高到 0.3 |
| `min_gap_samples` | 10ms | 去抖丢失长度 — 若单个滴答被拆成多段，增大该值 |

**诊断提示：** 运行脚本并检查打印的滴答/间隔持续时间统计。滴答持续时间应形成两个清晰的簇（点 vs 划），间隔也应类似地聚类。如果不是，声道选择或阈值可能有误 — 通过设置 `best_channel_idx = 0` 或 `1` 手动强制使用其他声道。

### 变体

- **FSK（频移键控）摩尔斯：** 不是用幅度通断键控，而是用两个不同的音频音调表示点和划（例如 800Hz 为点，1200Hz 为划）。需要频谱图或带通滤波分析，而不是幅度包络检测。用 `sox` 频谱图识别两个音调频率，然后对每段应用 Goertzel 滤波或短时 FFT。
- **单声道 WAV：** 无需声道分离 — 直接处理单一信道。自动检测仍然有效（在唯一声道上计算峰均比）。
- **不同采样位宽：** 脚本通过 `get_sampwidth()` 处理 8 位、16 位和 32 位 PCM。非 PCM 格式（例如 float32 WAV）需要调整解包逻辑。
- **多个声道携带不同消息：** 对每个声道独立运行提取 — 有些挑战将 flag 的不同部分编码在不同声道上。
- **极性反转：** 如果滴答接近零而静音很响，则摩尔斯是以幅度凹陷（DIPS）编码的。使用 `signal = np.abs(signal)`（已包含在脚本中）或反转：`signal = -signal`。

### 参考

该技术曾被用于解决 **stego100**（NyanCat 主题音频隐写，约 2015 年代的 CTF），其中 flag 以摩尔斯电码隐藏在立体声 WAV 的左声道中，而右声道播放 Nyan Cat 歌曲。自动检测通过较高的峰均比正确识别出左声道（约 8.2，而音乐声道约 1.6）。

---

## 未来技术

记录在其他地方或待添加的技术：

- **LSB 音频隐写：** 在原始 PCM 样本中进行最低有效位编码 — 从每个样本提取 LSB 平面以恢复隐藏文本/文件。工具：`stegolsb`、`wavsteg`、`steganoWAV`。
- **相位编码：** 隐藏数据位于连续音频帧之间的相位差中。通过计算每个短时 FFT 窗口的相位谱来恢复。
- **回声隐藏：** 数据编码为不可察觉的回声延迟。通过倒谱分析恢复（倒谱峰值出现在回声延迟处）。
- **扩频：** 数据散布在噪声底以下的宽频带上。通过与已知扩频码相关来恢复。
- **SilentEye / DeepSound：** 通用音频隐写工具 — 当标准技术失败时可尝试。
- **DTMF（电话键盘）音：** 音频文件包含双音多频信令。解码为数字，然后应用多次按键键盘映射。见 [encodings-advanced.md](encodings-advanced.md#dtmf-audio-with-multi-tap-phone-keypad-decoding-h4ckc0n-2017)。
- **音符音程隐写：** 音符对通过音阶级数映射编码半字节。见 [encodings-advanced.md](encodings-advanced.md#music-note-interval-steganography-defcamp-2017)。
- **SSTV（慢扫描电视）：** 音频承载图像，常见于业余无线电挑战。见上文 [SSTV 解码](#sstv-decoding) 一节。
- **Bytebeat 合成识别：** 生成式音乐单行代码，其中歌曲名就是 flag。将代码作为音频播放并识别歌曲。见 [games-and-vms-4.md](games-and-vms-4.md)。
