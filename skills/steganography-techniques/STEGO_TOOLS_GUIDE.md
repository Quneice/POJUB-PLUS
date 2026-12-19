---
name: stego-tools-guide
description: >-
  隐写工具安装指南、使用模式以及用于图像、音频、文件和文本隐写分析的命令参考。
---

# 隐写工具指南

> [steganography-techniques](./SKILL.md) 的补充参考。包含各工具的安装和详细用法。

---

## 1. 多用途工具

### stegoveritas

自动化隐写分析 —— 一次性运行多个工具。

```bash
# Install
pip3 install stegoveritas
stegoveritas_install_deps

# Usage — full automated analysis
stegoveritas image.png
# Runs: exiftool, binwalk, zsteg, foremost, trailing data check
# Extracts: color planes, LSB data, embedded files
# Output: results/ directory with all findings

stegoveritas image.png -meta         # metadata only
stegoveritas image.png -imageTransform   # color plane extraction only
stegoveritas image.png -extractLSB   # LSB extraction only
```

### binwalk

固件/文件分析与提取。

```bash
# Install
sudo apt install binwalk
# or: pip3 install binwalk

# Scan for embedded files
binwalk file.png

# Extract embedded files
binwalk -e file.png                  # extract known types
binwalk --dd='.*' file.png           # extract everything
binwalk -Me file.png                 # recursive extraction

# Entropy analysis (detect encrypted/compressed regions)
binwalk -E file.png
```

### foremost

文件雕刻工具 —— 从原始数据中恢复文件。

```bash
# Install
sudo apt install foremost

# Carve files
foremost -i suspicious_file -o output_dir/
foremost -t all -i disk_image.raw -o carved/

# Specific file types
foremost -t pdf,jpg,zip -i data.bin -o output/
```

---

## 2. 图像工具

### zsteg

PNG/BMP LSB 隐写检测器。

```bash
# Install
gem install zsteg

# Auto-detect all LSB patterns
zsteg image.png

# Verbose scan with all methods
zsteg image.png -a

# Specific extraction
zsteg image.png -b 1                        # bit plane 1
zsteg image.png -E "b1,rgb,lsb,xy"          # specific pattern
zsteg image.png -E "b1,r,lsb,xy"            # red channel only
zsteg image.png -E "b2,bgr,msb,yx"          # MSB, BGR order

# Extract to file
zsteg image.png -E "b1,rgb,lsb,xy" > extracted.bin
```

### StegSolve

用于可视化位平面分析的 Java GUI。

```bash
# Install
wget http://www.caesum.com/handbook/Stegsolve.jar

# Run
java -jar Stegsolve.jar

# Key features:
# Analyse → File Format: check headers and structure
# Analyse → Data Extract: specify bit planes to extract
# Arrow keys: cycle through color planes (R0-R7, G0-G7, B0-B7, Alpha)
# XOR/AND/OR with second image for comparison
```

### steghide

带加密的 JPEG/WAV/BMP/AU 隐写工具。

```bash
# Install
sudo apt install steghide

# Check if data is embedded
steghide info image.jpg

# Extract (no password)
steghide extract -sf image.jpg

# Extract with password
steghide extract -sf image.jpg -p "password"

# Embed data (for testing)
steghide embed -cf cover.jpg -ef secret.txt -p "password"
```

### stegseek

快速的 steghide 口令破解器（比 stegcracker 快约 10000 倍）。

```bash
# Install
wget https://github.com/RickdeJager/stegseek/releases/latest/download/stegseek_amd64.deb
sudo dpkg -i stegseek_amd64.deb

# Crack passphrase
stegseek image.jpg /usr/share/wordlists/rockyou.txt

# Seed crack (try without wordlist)
stegseek --seed image.jpg
```

### jsteg

JPEG LSB 隐写。

```bash
# Install
go install github.com/lukechampine/jsteg@latest

# Extract
jsteg reveal image.jpg

# Embed (for testing)
jsteg hide cover.jpg secret.txt output.jpg
```

### pngcheck

PNG 结构校验器。

```bash
# Install
sudo apt install pngcheck

# Validate and show chunk info
pngcheck -v image.png

# Show text chunks
pngcheck -t image.png

# Full verbose with data
pngcheck -vtp7f image.png
```

### exiftool

元数据提取与操纵。

```bash
# Install
sudo apt install libimage-exiftool-perl

# All metadata
exiftool image.jpg

# Specific fields
exiftool -Comment image.jpg
exiftool -UserComment image.jpg
exiftool -GPSLatitude -GPSLongitude image.jpg

# Extract thumbnail
exiftool -b -ThumbnailImage image.jpg > thumbnail.jpg

# Verbose structure
exiftool -v3 image.jpg

# Strip all metadata
exiftool -all= image.jpg
```

---

## 3. 音频工具

### Sonic Visualiser

用于隐写分析的最佳频谱图查看器。

```bash
# Install
sudo apt install sonic-visualiser

# Usage:
# 1. Open audio file
# 2. Layer → Add Spectrogram
# 3. Adjust: Window=4096, Overlap=87.5%, Scale=dBV
# 4. Look for patterns (text, QR codes, images in frequency domain)
```

### multimon-ng

DTMF、POCSAG 及其他数字模式解码器。

```bash
# Install
sudo apt install multimon-ng

# DTMF decode
multimon-ng -t wav -a DTMF audio.wav

# Multiple decoders
multimon-ng -t wav -a DTMF -a MORSE_CW audio.wav

# From raw audio input
sox audio.wav -t raw -r 22050 -e signed -b 16 -c 1 - | multimon-ng -t raw -
```

### DeepSound

音频隐写工具（Windows）。

```bash
# GUI application — Windows only
# 1. Open carrier audio file
# 2. Click "Extract Secret Files"
# 3. Enter password if prompted

# Alternative for Linux: use WavSteg for WAV LSB analysis
```

---

## 4. 文本工具

### stegsnow

文本文件中的空白字符隐写。

```bash
# Install
sudo apt install stegsnow

# Extract hidden message
stegsnow -C message.txt

# Extract with password
stegsnow -C -p "password" message.txt

# Embed (for testing)
stegsnow -C -m "hidden message" -p "password" cover.txt stego.txt
```

---

## 5. 推荐分析工作流

### 快速分诊（任意文件）

```bash
file suspicious_file
exiftool suspicious_file
strings -n 8 suspicious_file | head -50
binwalk suspicious_file
xxd suspicious_file | head -20
```

### 图像深度分析

```bash
exiftool -v3 image.*
pngcheck -v image.png         # if PNG
steghide info image.jpg       # if JPEG
zsteg -a image.png            # if PNG/BMP
stegoveritas image.*          # comprehensive automated scan
binwalk -e image.*            # embedded file extraction
```

### 音频深度分析

```bash
exiftool audio.*
file audio.*
sox audio.wav -n spectrogram -o spectro.png
multimon-ng -t wav -a DTMF audio.wav
# Open in Sonic Visualiser for spectrogram inspection
# Check file size vs expected duration
```

### Steghide 口令恢复

```bash
# Fast: stegseek
stegseek image.jpg /usr/share/wordlists/rockyou.txt

# Slow fallback: stegcracker
stegcracker image.jpg /usr/share/wordlists/rockyou.txt

# Manual: try common passwords
for p in password flag secret admin test ""; do
    steghide extract -sf image.jpg -p "$p" 2>/dev/null && echo "Password: '$p'" && break
done
```
