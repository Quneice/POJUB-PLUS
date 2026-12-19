# CTF Misc - RF / SDR / IQ 信号处理

使用同相/正交（IQ）数据进行软件定义无线电（SDR）信号处理的技术。

## IQ 文件格式
- **cf32**（complex float 32）：GNU Radio 标准，`np.fromfile(path, dtype=np.complex64)`
- **cs16**（complex signed 16-bit）：`np.fromfile(path, dtype=np.int16).reshape(-1,2)`，然后 `I + jQ`
- **cu8**（complex unsigned 8-bit）：RTL-SDR 原始格式

## 分析流水线
```python
import numpy as np
from scipy import signal

# 1. Load IQ data
iq = np.fromfile('signal.cf32', dtype=np.complex64)

# 2. Spectrum analysis - find occupied bands
fft_data = np.fft.fftshift(np.fft.fft(iq[:4096]))
freqs = np.fft.fftshift(np.fft.fftfreq(4096))
power_db = 20*np.log10(np.abs(fft_data)+1e-10)

# 3. Identify symbol rate via cyclostationary analysis
x2 = np.abs(iq_filtered)**2  # squared magnitude
fft_x2 = np.abs(np.fft.fft(x2, n=65536))
# Peak in fft_x2 = symbol rate (samples_per_symbol = 1/peak_freq)

# 4. Frequency shift to baseband
center_freq = 0.14  # normalized frequency of band center
t = np.arange(len(iq))
baseband = iq * np.exp(-2j * np.pi * center_freq * t)

# 5. Low-pass filter to isolate band
lpf = signal.firwin(101, bandwidth/2, fs=1.0)
filtered = signal.lfilter(lpf, 1.0, baseband)
```

## 带载波与定时恢复的 QAM-16 解调
QAM-16（正交幅度调制）——关键挑战是载波频率偏移导致星座图旋转（呈圆环而不是点）。

**判决导向载波恢复 + Mueller-Muller 定时：**
```python
# Loop parameters (2nd order PLL)
carrier_bw = 0.02  # wider BW = faster tracking, more noise
damping = 1.0
theta_n = carrier_bw / (damping + 1/(4*damping))
Kp = 2 * damping * theta_n      # proportional gain
Ki = theta_n ** 2                # integral gain

carrier_phase = 0.0
carrier_freq = 0.0

for each symbol sample:
    # De-rotate by current phase estimate
    symbol = raw_sample * np.exp(-1j * carrier_phase)

    # Find nearest constellation point (decision)
    nearest = min(constellation, key=lambda p: abs(symbol - p))

    # Phase error (decision-directed)
    error = np.imag(symbol * np.conj(nearest)) / (abs(nearest)**2 + 0.1)

    # Update 2nd order loop
    carrier_freq += Ki * error
    carrier_phase += Kp * error + carrier_freq
```

**Mueller-Muller 定时误差检测器：**
```python
timing_error = (Re(y[n]-y[n-1]) * Re(d[n-1]) - Re(d[n]-d[n-1]) * Re(y[n-1]))
             + (Im(y[n]-y[n-1]) * Im(d[n-1]) - Im(d[n]-d[n-1]) * Im(y[n-1]))
# y = received symbol, d = decision (nearest constellation point)
```

## RF CTF 题目的关键洞察
- **星座图中的圆环** = 恒定频率偏移（点以固定速率旋转，形成圆环）
- **螺旋** = 随时间漂移的频率偏移（随着幅度/AGC 也发生漂移，圆环半径随之变化）。如果你看到点描绘的是向外的弧线而不是闭合圆环，怀疑是频率 + 增益不稳定共同作用
- **网格上的团块** = 同步正确，只是噪声
- **4 重模糊性**：DD 载波恢复可能锁定在 0/90/180/270 旋转 —— 4 个都要试
- **带宽 vs 符号率**：BW = Rs x (1 + alpha)，其中 alpha 是滚降因子（0 到 1）
- **RC vs RRC**：TX 端的 "RC pulse shaping" 意味着接收端直接采样（无需匹配滤波）；"RRC" 意味着在 RX 端应用匹配 RRC 滤波器
- **位于 Rs 处的循环平稳峰值**即使不知道调制阶数也能确认符号率
- **AGC**：归一化信号功率以匹配星座功率：`scale = sqrt(target_power / measured_power)`
- **GNU Radio 的 QAM-16 默认映射**不是格雷码 —— 始终检查给出的星座映射图

## 常见成帧模式
- 链路空闲时重复的空闲/同步模式
- 起始定界符（通常是一个符号，如 0）
- 数据载荷（QAM-16 的 nibble 对：高 nibble 在前，低 nibble）
- 结束定界符（与起始相同，例如 0）
- 空闲模式本身可能包含定界符值 —— 通过上下文区分（它是否是 16 个符号重复模式的一部分？）
