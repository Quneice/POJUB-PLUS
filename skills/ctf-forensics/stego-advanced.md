# CTF 取证 - 高级隐写术

另请参阅：[stego-advanced-2.md](stego-advanced-2.md)，其中涵盖视频帧技术、JPEG XL TOC 置换、Arnold's Cat Map（阿诺德猫映射）、SSTV FM 解调、MJPEG 隐写、EXIF/Stegano 像素模式、PDF xref 隐蔽信道、ANSI 转义码隐写以及 ECB 图像恢复。

## 目录
- [FFT 频域隐写 (Pragyan 2026)](#fft-frequency-domain-steganography-pragyan-2026)
- [SSTV 诱饵 + LSB 音频隐写 (0xFun 2026)](#sstv-red-herring--lsb-audio-stego-0xfun-2026)
- [通过 SSTV 的 DotCode 条形码 (0xFun 2026)](#dotcode-barcode-via-sstv-0xfun-2026)
- [DTMF 音频解码](#dtmf-audio-decoding)
- [自定义频率 DTMF / 双音键盘编码 (EHAX 2026)](#custom-frequency-dtmf--dual-tone-keypad-encoding-ehax-2026)
- [多轨音频差分相减 (EHAX 2026)](#multi-track-audio-differential-subtraction-ehax-2026)
- [跨通道多位 LSB 隐写 (ApoorvCTF 2026)](#cross-channel-multi-bit-lsb-steganography-apoorvctf-2026)
- [音频 FFT 音符识别 (BYPASS CTF 2025)](#audio-fft-musical-note-identification-bypass-ctf-2025)
- [音频元数据八进制编码 (BYPASS CTF 2025)](#audio-metadata-octal-encoding-bypass-ctf-2025)
- [使用空白字符编码的嵌套 Tar 归档 (UTCTF 2026)](#nested-tar-archive-with-whitespace-encoding-utctf-2026)
- [DeepSound 音频隐写与密码破解 (INShAck 2018)](#deepsound-audio-steganography-with-password-cracking-inshack-2018)
- [音频波形二进制编码 (BackdoorCTF 2013)](#audio-waveform-binary-encoding-backdoorctf-2013)
- [音频频谱图隐藏 QR 码 (BaltCTF 2013)](#audio-spectrogram-hidden-qr-code-baltctf-2013)
- [字节反转 .docx ZIP 双向归档 (Security Fest CTF 2018)](#byte-reversed-docx-zip-bidirectional-archive-security-fest-ctf-2018)
- [MIDI Note-On/Note-Off 音高配对编码 (X-MAS CTF 2018)](#midi-note-onnote-off-pitch-pair-encoding-x-mas-ctf-2018)

---

## FFT 频域隐写 (Pragyan 2026)

**模式 (H@rDl4u6H)：** 图像通过 2D FFT 在频域中编码数据。

**解码流程：**
```python
import numpy as np
from PIL import Image

img = np.array(Image.open("image.png")).astype(float)
F = np.fft.fftshift(np.fft.fft2(img))
mag = np.log(1 + np.abs(F))

# Look for patterns: concentric rings, dots at specific positions
# Bright peak = 0 bit, Dark (no peak) = 1 bit
cy, cx = mag.shape[0]//2, mag.shape[1]//2
radii = [100 + 69*i for i in range(21)]  # Example spacing
angles = [0, 22.5, 45, 67.5, 90, 112.5, 135, 157.5]
THRESHOLD = 13.0

bits = []
for r in radii:
    byte_val = 0
    for a in angles:
        fx = cx + r * np.cos(np.radians(a))
        fy = cy - r * np.sin(np.radians(a))
        bit = 0 if mag[int(round(fy)), int(round(fx))] > THRESHOLD else 1
        byte_val = (byte_val << 1) | bit
    bits.append(byte_val)
```

**识别：** 题目提到 "transform"、关于 "frequency" 的诗，或者图像看起来空白/有噪点。首先尝试 FFT 可视化。

---

## SSTV 诱饵 + LSB 音频隐写 (0xFun 2026)

**模式 (Melodie)：** WAV 包含 SSTV 信号（Scottie 1），解码为 "SEEMS LIKE A DEADEND"。真正的 flag 位于音频样本的 2-bit LSB 中。

```bash
# Decode SSTV (red herring)
qsstv  # Will show decoy message

# Extract real flag from LSB
pip install stego-lsb
stegolsb wavsteg -r -i audio.wav -o out.bin -n 2 -b 1000
```

**经验：** 明显的信号可能是诱饵。即使发现了其他编码，也始终要检查 LSB。

---

## 通过 SSTV 的 DotCode 条形码 (0xFun 2026)

**模式 (Dots)：** SSTV 解码产生点阵图像。不是 QR——而是 DotCode 格式。

**识别：** 不是标准 QR 码的点阵图案。DotCode 是一种针对高速打印优化的 2D 条形码。

**工具：** Aspose 在线 DotCode 读取器（免费）。

---

## DTMF 音频解码

**模式 (Phone Home)：** 音频文件包含编码数据的电话拨号音。

```bash
# Decode DTMF tones
sox phonehome.wav -t raw -r 22050 -e signed-integer -b 16 -c 1 - | \
    multimon-ng -t raw -a DTMF -
```

**后处理：** 电话号码可能在分隔符 (#) 之后包含八进制编码的 ASCII：
```python
# Convert octal groups to ASCII
octal_groups = ["115", "145", "164", "141"]  # M, e, t, a
flag = ''.join(chr(int(g, 8)) for g in octal_groups)
```

---

## 自定义频率 DTMF / 双音键盘编码 (EHAX 2026)

**模式 (Quantum Message)：** 音频在非标准频率上包含双音序列，并以固定间隔（例如每秒）对齐。关于 "harmonic oscillators" 或物理学的提示指向自定义频率设计。

**识别：** 频谱图显示两组不同的频率，且与标准 DTMF (697-1633 Hz) 不匹配。寻找等间距排列的频率音调行/列。

**解码流程：**
```python
import numpy as np
from scipy.io import wavfile

rate, audio = wavfile.read('challenge.wav')

# 1. Generate spectrogram to identify frequency grid
# Use ffmpeg: ffmpeg -i challenge.wav -lavfi showspectrumpic=s=1920x1080 spec.png

# 2. Map frequencies to keypad (custom grid, NOT standard DTMF)
# Example: rows = [301, 902, 1503, 2104] Hz, cols = [2705, 3306, 3907] Hz
# Forms 4x3 keypad -> digits 0-9 + symbols

# 3. Extract tone pairs per time window
window_size = rate  # 1 second per symbol
for i in range(0, len(audio), window_size):
    segment = audio[i:i+window_size]
    freqs = np.fft.rfftfreq(len(segment), 1/rate)
    magnitude = np.abs(np.fft.rfft(segment))
    # Find two dominant peaks -> map to row/col -> digit

# 4. Convert digit sequence to ASCII
# Split digits into variable-length groups (ASCII range 32-126)
# E.g., "72101108108111" -> [72, 101, 108, 108, 111] -> "Hello"
def digits_to_ascii(digits):
    result, i = [], 0
    while i < len(digits):
        for length in [2, 3]:  # ASCII codes are 2-3 digits
            if i + length <= len(digits):
                val = int(digits[i:i+length])
                if 32 <= val <= 126:
                    result.append(chr(val))
                    i += length
                    break
        else:
            i += 1
    return ''.join(result)
```

**关键洞察：** 当音调与标准 DTMF 频率不符时，先生成频谱图以识别自定义频率网格。映射关系因题目而异。

---

## 多轨音频差分相减 (EHAX 2026)

**模式 (Penguin)：** MKV/视频文件包含两条几乎相同的音轨。隐藏数据以两条音轨之间的微小差异嵌入，单独听任一条都无法察觉。

**识别：**
- `ffprobe` 显示多个音频流（例如两条立体声 FLAC 音轨）
- 元数据可能包含诱饵 flag（例如在注释中）
- 音轨标签可能具有误导性（例如立体声被标记为 "5.1 surround"）
- `sox --info` / `sox -n stat` 显示两条音轨的 RMS、振幅和频率统计几乎相同

**提取流程：**
```bash
# 1. Extract both audio tracks
ffmpeg -i challenge.mkv -map 0:a:0 -c copy track0.flac
ffmpeg -i challenge.mkv -map 0:a:1 -c copy track1.flac

# 2. Convert to WAV for processing
ffmpeg -i track0.flac track0.wav
ffmpeg -i track1.flac track1.wav

# 3. Subtract: invert one track and mix (cancels shared content)
sox -m track0.wav "|sox track1.wav -p vol -1" diff.wav

# 4. Normalize the difference signal
sox diff.wav diff_norm.wav gain -n -3

# 5. Generate spectrogram to read the flag
sox diff_norm.wav -n spectrogram -o spectrogram.png -X 2000 -Y 1000 -z 100 -h

# 6. Optional: filter to isolate flag frequency range
sox diff_norm.wav filtered.wav sinc 5000-12000
sox filtered.wav -n spectrogram -o filtered_spec.png -X 2000 -Y 1000 -z 100 -h
```

**关键洞察：** 当两条音轨几乎相同时，将一条从另一条中减去（相位反转 + 混音）会抵消共有内容并分离出隐藏数据。flag 通常以文本形式编码在差分信号的频谱图中，在特定频段（例如 5-12 kHz）内可见。

**常见陷阱：**
- 元数据/注释中的诱饵 flag——务必验证
- 错误标注的声道配置（把立体声标为 5.1）
- flag 可能只在很窄的时间窗口内可见——使用高分辨率频谱图（`-X 2000+`）

---

## 跨通道多位 LSB 隐写 (ApoorvCTF 2026)

**模式 (Beneath the Armor)：** 标准 LSB 工具（zsteg、stegsolve）失败，因为每个 RGB 通道使用不同的位位置：红色通道 bit 0、绿色通道 bit 1、蓝色通道 bit 2。

```python
from PIL import Image

img = Image.open("challenge.png")
pixels = img.load()
bits = []
for y in range(img.height):
    for x in range(img.width):
        r, g, b = pixels[x, y][:3]
        bits.append((r >> 0) & 1)  # Red: bit 0
        bits.append((g >> 1) & 1)  # Green: bit 1
        bits.append((b >> 2) & 1)  # Blue: bit 2

# Pack 3 bits per pixel into bytes
data = bytearray()
for i in range(0, len(bits) - 7, 8):
    byte = 0
    for j in range(8):
        byte = (byte << 1) | bits[i + j]
    data.append(byte)
print(data.decode('ascii', errors='ignore'))
```

**关键洞察：** 当标准 LSB 工具一无所获时，数据可能对每个通道使用不同的位位置。提示词 "cycles" 或 "modular" 暗示在通道间循环使用位位置（0→1→2）。始终尝试非标准的位组合：R[0]G[1]B[2]、R[1]G[2]B[0]、R[2]G[0]B[1] 等。

**检测：** 在元数据暗示含隐藏数据的图像上，标准 `zsteg -a` 和 `stegsolve` 没有任何结果。

---

## 音频 FFT 音符识别 (BYPASS CTF 2025)

**模式 (Piano)：** 通过 FFT（快速傅里叶变换）识别主频率，映射到音符（A-G），然后将字母名称读成一个单词。

**技术：** 对音频执行 FFT，识别主频率，映射到音符。

```python
import numpy as np
from scipy.io import wavfile

rate, audio = wavfile.read('challenge.wav')
if audio.ndim > 1:
    audio = audio[:, 0]  # mono

# FFT to find dominant frequencies
freqs = np.fft.rfftfreq(len(audio), 1/rate)
magnitude = np.abs(np.fft.rfft(audio))

# Find top peaks
peak_indices = np.argsort(magnitude)[-20:]
peak_freqs = sorted(set(round(freqs[i]) for i in peak_indices if freqs[i] > 20))

# Musical note frequency mapping (A4 = 440 Hz)
NOTE_FREQS = {
    'C4': 261.63, 'D4': 293.66, 'E4': 329.63, 'F4': 349.23,
    'G4': 392.00, 'A4': 440.00, 'B4': 493.88,
    'C5': 523.25, 'D5': 587.33, 'E5': 659.25, 'F5': 698.46,
    'G5': 783.99, 'A5': 880.00, 'B5': 987.77,
}

def freq_to_note(freq):
    return min(NOTE_FREQS.items(), key=lambda x: abs(x[1] - freq))[0]

notes = [freq_to_note(f) for f in peak_freqs]
# Extract letter names: B, A, D, F, A, C, E → "BADFACE"
answer = ''.join(n[0] for n in notes)
print(f"Notes: {notes}")
print(f"Answer: {answer}")
```

**提取并检查音频元数据**，使用 `exiftool audio.mp3` 查找注释字段中的编码提示（例如用八进制分隔的值 → base64 → 解码后的提示）。

**关键洞察：** 音符名称 (A-G) 可以拼出单词。当题目涉及音乐/钢琴时，通过 FFT 识别主频率并将音符字母名称作为文本读取。

---

## 音频元数据八进制编码 (BYPASS CTF 2025)

**模式 (Piano metadata)：** 音频文件元数据（exiftool 注释字段）包含以下划线分隔的数字，表示八进制编码的 ASCII 值（仅数字 0-7）。

```python
# Extract and decode octal metadata
import subprocess, base64

# Get metadata comment
comment = "103_137_63_157_144_145_144_40_162_145_154_151_143"
octal_values = comment.split('_')
decoded = ''.join(chr(int(v, 8)) for v in octal_values)

# May decode to base64, requiring another layer
result = base64.b64decode(decoded).decode()
print(result)
```

**关键洞察：** 当元数据包含下划线分隔的数字时，尝试八进制（仅数字 0-7）、十进制或十六进制解释。多层编码（八进制 → base64 → 明文）很常见。

---

## 使用空白字符编码的嵌套 Tar 归档 (UTCTF 2026)

**模式 (Silent Archive)：** 深度嵌套的 tar 归档，其中数据编码在文件名或内容中的空白字符（空格、制表符、换行符）内。

**检测：** 归档解压后是另一个归档（tar 套 tar 链）。文件内容看起来为空，但包含不可见的空白字符。

**解码流程：**
```python
import tarfile
import os

# 1. Recursively extract nested tar archives
def extract_all(path, depth=0):
    if depth > 100:  # Guard against infinite nesting
        return
    if tarfile.is_tarfile(path):
        with tarfile.open(path) as tf:
            tf.extractall(f'layer_{depth}')
            for member in tf.getmembers():
                extract_all(f'layer_{depth}/{member.name}', depth + 1)

# 2. Collect whitespace from file names or content
whitespace_data = []
for root, dirs, files in os.walk('layer_0'):
    for f in files:
        path = os.path.join(root, f)
        with open(path, 'rb') as fh:
            content = fh.read()
            # Check for whitespace-only content
            if content.strip() == b'':
                for byte in content:
                    if byte == 0x20:  # space
                        whitespace_data.append('0')
                    elif byte == 0x09:  # tab
                        whitespace_data.append('1')

# 3. Convert binary from whitespace
bits = ''.join(whitespace_data)
message = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits)-7, 8))
print(message.decode(errors='replace'))
```

**空白字符编码变体：**
- 空格 = 0，制表符 = 1（二进制编码）
- 空白字符隐写：行尾的空格/制表符
- Unicode 文本中的零宽字符（U+200B、U+200C、U+FEFF）
- 单词之间的空格数量编码数据

**关键洞察：** "Silent" 或 "invisible" 提示指向空白字符编码。使用 `xxd` 或 `cat -A` 显示隐藏的空白字符。深度嵌套的归档是误导——数据在空白字符中，而不是嵌套深度中。

---

## DeepSound 音频隐写与密码破解 (INShAck 2018)

**模式：** 两阶段音频隐写：第 1 部分在 Audacity 频谱图中可见，第 2 部分用 DeepSound 工具隐藏（受密码保护）。使用 `deepsound2john.py` 提取哈希，用 John 破解，然后取回隐藏文件。

```bash
# Phase 1: Check spectrogram for visible text
sox audio.wav -n spectrogram -o spec.png

# Phase 2: Extract DeepSound password hash
python3 deepsound2john.py audio.wav > hash.txt

# Crack password
john --wordlist=rockyou.txt hash.txt

# Extract hidden file with DeepSound GUI or CLI using cracked password
```

**DeepSound 检测：**
```python
# DeepSound embeds a signature in WAV files
# Check for DeepSound header pattern in audio data
with open('audio.wav', 'rb') as f:
    data = f.read()
    # DeepSound uses specific byte patterns in the audio data section
    # deepsound2john.py from John the Ripper's bleeding-jumbo branch
    # handles detection and hash extraction automatically
```

**工具安装：**
```bash
# deepsound2john.py is part of John the Ripper bleeding-jumbo
git clone https://github.com/openwall/john.git
# Script located at: john/run/deepsound2john.py

# DeepSound GUI (Windows): http://jpinsoft.net/deepsound/
# For Linux: run under Wine or use the extracted hash + john approach
```

**关键洞察：** DeepSound 将文件嵌入 WAV 音频，并可选 AES 加密。密码哈希可用 John the Ripper bleeding-jumbo 分支中的 `deepsound2john.py` 提取。在音频题目中始终同时检查频谱图（视觉隐写）和 DeepSound（数据隐写）。

**检测：** WAV 文件看似正常，但 `deepsound2john.py` 能生成哈希。题目具有两部分结构，第一部分简单（频谱图），第二部分需要工具。题目提到 "layers"、"hidden" 或 "deep"。

---

## 音频波形二进制编码 (BackdoorCTF 2013)

**模式：** WAV 文件包含两种不同的波形形状，分别表示二进制 0 和 1。将 8 位分为一组组成字节并按 ASCII 解码。

```python
import wave, struct
wf = wave.open('audio.wav', 'rb')
frames = wf.readframes(wf.getnframes())
samples = struct.unpack(f'{len(frames)//2}h', frames)

# Identify two distinct wave patterns (e.g., positive peak vs flat)
# Segment audio into fixed-length windows, classify each as 0 or 1
bits = ''
window = len(samples) // num_bits
for i in range(num_bits):
    segment = samples[i*window:(i+1)*window]
    bits += '1' if max(segment) > threshold else '0'

# Decode binary to ASCII
flag = ''.join(chr(int(bits[i:i+8], 2)) for i in range(0, len(bits)-7, 8))
```

**关键洞察：** 在 Audacity 中打开并放大——两种视觉上不同的波形模式交替出现。每种模式表示一位。数出模式数量，按 8 位字节分组，按 ASCII 解码。

---

## 音频频谱图隐藏 QR 码 (BaltCTF 2013)

**模式：** 音频文件包含隐藏在频域中的视觉数据，仅在频谱图视图中可见。

```bash
# Generate spectrogram image
sox audio.mp3 -n spectrogram -o spec.png
# Or use Sonic Visualiser for interactive exploration

# Look for visual patterns in specific frequency bands (often 5-12 kHz)
# Extract/assemble QR code fragments from spectrogram
# Scan with: zbarimg assembled_qr.png
```

**关键洞察：** 使用 Sonic Visualiser（Layer → Add Spectrogram），可调整窗口大小和颜色映射。QR 码或文本通常出现在 2-15 kHz 频段。多个频谱图碎片可能需要先在图像编辑器中拼接后再扫描。

---

## 字节反转 .docx ZIP 双向归档 (Security Fest CTF 2018)

**模式 (Zion)：** 分发的文件是有效的 `.docx`（ZIP 归档）。正常解压只能看到一个诱饵文档。将整个文件逐字节反转，结果*也*是有效的 ZIP 归档——其中包含第二个 `word/media/*.png`，其内容就是 flag。

**提取：**
```bash
# Verify the forward archive
unzip -l doc.docx

# Reverse the byte stream and unpack the mirror archive
python3 -c "import sys;sys.stdout.buffer.write(open('doc.docx','rb').read()[::-1])" > mirror.zip
unzip -l mirror.zip
unzip mirror.zip 'word/media/*' -d mirror/
```

**为什么两个方向都成功：** ZIP 的中央目录位于归档末尾，本地文件头仅通过该目录中的偏移量来解析。通过在文件*开头*放置第二组本地文件头，并在反转后的最末尾放置匹配的中央目录，该文件在两种读取顺序下都满足 ZIP 规范。Python 的 `zipfile` 和 `unzip -l` 从尾部读取中央目录，因此它们乐于打开先呈现的任一端。

**关键洞察：** 当正向提取只得到诱饵时，始终测试容器文件的字节反转、位反转和字节交织。对正向和反转副本都运行 `binwalk`，以发现任一方向上隐藏的嵌入归档。该技巧可推广到任何解析器能容忍尾部垃圾数据的格式（ZIP、RAR、PDF、tar）。

**参考：** Security Fest CTF 2018 — writeup 10204

---

## MIDI Note-On/Note-Off 音高配对编码 (X-MAS CTF 2018)

**模式：** MIDI 文件播放不出可辨识的内容，但具有严格的 Note-On/Note-Off 交替模式。隐藏消息按每*一对*一个字节拆分：`ord(char) = note_on_pitch + note_off_pitch`。有时编码为高/低半字节：`ord(char) = (on << 4) | off`。

```python
import mido
mid = mido.MidiFile('hidden.mid')
ons, offs = [], []
for ev in mid.tracks[0]:
    if ev.type == 'note_on':   ons.append(ev.note)
    elif ev.type == 'note_off': offs.append(ev.note)
flag = ''.join(chr(o + f) for o, f in zip(ons, offs))
```

**关键洞察：** MIDI 音高值是 7 位的（0..127），因此任何字节都可以拆分到两个音符中。当 MIDI 听起来 "atonal" 但遵循严格的音符对交替时，在假设音频隐写之前，测试 `on + off`、`(on<<4)|off`、`off - on` 以及 XOR 组合。

**参考：** X-MAS CTF 2018 — A Christmas Carol, writeup 12667

---
