---
name: ctf-forensics
description: 提供面向 CTF 挑战的数字取证与信号分析技术。适用于分析磁盘镜像、内存转储、事件日志、网络抓包、加密货币交易、隐写、PDF 分析、Windows 注册表、Volatility、PCAP、Docker 镜像、coredump、侧信道功耗轨迹、DTMF 音频频谱图、数据包时序分析、CD 音频光盘镜像，或恢复已删除文件与凭据。
license: MIT
compatibility: 需要基于文件系统的 agent（Claude Code 或类似工具），具备 bash、Python 3 以及用于安装工具的网络访问。
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF 取证与区块链

取证类 CTF 挑战的速查参考。每种技术在此给出一句话要点；完整细节请查看配套文件。

## 前置条件

**Python 包（所有平台）：**
```bash
pip install volatility3 Pillow numpy matplotlib scipy librosa scikit-learn opencv-python-headless pymongo impacket brotli exrex stegano heatshrink2
```

**Linux（apt）：**
```bash
apt install binwalk foremost libimage-exiftool-perl tshark sleuthkit \
  ffmpeg steghide testdisk john pcapfix
```

**macOS（Homebrew）：**
```bash
brew install binwalk exiftool wireshark sleuthkit ffmpeg \
  testdisk john-jumbo
```

**Ruby gems（所有平台）：**
```bash
gem install zsteg
```

## 附加资源

- [3d-printing.md](3d-printing.md) - 3D 打印取证（PrusaSlicer 二进制 G-code、QOIF、heatshrink）
- [windows.md](windows.md) - Windows 取证（注册表、SAM、事件日志、回收站、NTFS 备用数据流、USN 日志、PowerShell 历史、Defender MPLog、WMI 持久化、Amcache）
- [network.md](network.md) - 网络取证基础（tcpdump、TLS/SSL keylog 解密、从 coredump 提取 TLS 主密钥、Wireshark、PCAP、端口扫描、SMB3 解密、5G/NR 协议、WordPress 侦察、凭据、USB HID steno、BCD 编码、HTTP 文件上传外泄、通过时间戳排序重组分卷压缩包）
- [network-advanced.md](network-advanced.md) - 高级网络取证（数据包间隔时序编码、NTLMv2 hash 破解、TCP flag 隐蔽信道、DNS 末字节隐写、DNS 尾部字节二进制编码、带 XOR + ZIP 和 mDNS 密钥的多层 PCAP、Brotli 解压炸弹接缝分析、通过 LSARPC 的 SMB RID 回收、Timeroasting MS-SNTP hash 提取、dnscat2 重组、RADIUS 共享密钥破解、RC4 流识别、ICMP payload 字节轮转、ICMP ping 时延隐蔽信道）
- [peripheral-capture.md](peripheral-capture.md) - USB/HID/蓝牙外设流量重建（USB HID 鼠标/数位笔绘图恢复、USB HID 键盘抓包解码、USB 键盘 LED 摩尔斯码外泄、USB HID 键盘方向键导航追踪、蓝牙 RFCOMM 数据包重组）
- [disk-and-memory.md](disk-and-memory.md) - 核心磁盘/内存取证（Volatility、磁盘挂载/carving、VM/OVA/VMDK、VMware 快照、GIMP 原始内存转储目视检查、coredump、Windows KAPE 分诊、PowerShell 勒索软件、Android 取证、Docker 容器取证、云存储取证、BSON 重建、TrueCrypt/VeraCrypt 挂载）
- [disk-advanced.md](disk-advanced.md) - 高级磁盘与内存技术（已删除分区、ZFS 取证、GPT GUID 编码、VMDK 稀疏解析、内存转储字符串 carving、勒索软件密钥恢复、WordPerfect 宏 XOR、minidump ISO 9660 恢复、APFS 快照恢复、RAID 5 XOR 恢复、HFS+ 资源分支恢复、Kyoto Cabinet hash 数据库取证、SQLite 编辑历史重建）
- [disk-recovery.md](disk-recovery.md) - 磁盘恢复与提取模式（LUKS 主密钥恢复、PRNG 时间戳种子暴力破解、VBA 宏二进制恢复、FemtoZip 解压、XFS 文件系统重建、tar 重复条目提取、嵌套套娃文件系统提取、通过空字节交错反 carving、BTRFS 子卷/快照恢复、FAT16 空闲空间数据恢复、通过 Sleuth Kit fls/icat 恢复 FAT16 已删除文件、通过 fsck 恢复 ext2 孤儿 inode、损坏 ZIP 头修复）
- [steganography.md](steganography.md) - 通用隐写（二进制边框隐写、PDF 多层隐写、SVG 关键帧、PNG 重排、文件覆盖层、GIF 帧差摩尔斯码、GZSteg + spammimic、电子表格频率恢复、Kitty 终端图形协议解码、ANSI 转义序列隐写、自动立体图求解、双层字节+行交错、多流视频容器隐写、渐进式 PNG 分层 XOR 解密、曲面反射 QR 码重建）
- [stego-image.md](stego-image.md) - 图像专用隐写（JPEG 未使用 DQT 表 LSB、BMP 位平面 QR 提取、图像拼图重组、F5 JPEG DCT 比率检测、PNG 未使用调色板条目隐写、QR 码瓦片重建、基于种子的像素置换 + 多平面 QR、JPEG 缩略图像素到文本映射、带像素过滤的条件 LSB、JPEG 松弛空间、最近邻插值隐写、RGB 奇偶隐写）
- [stego-advanced.md](stego-advanced.md) - 高级隐写第 1 部分：音频与信号技术（FFT 频域、DTMF 音频、SSTV+LSB、DotCode 条形码、自定义频率双音键盘、多轨音频差分相减、跨通道多位 LSB、音频 FFT 音符、音频元数据八进制编码、嵌套 tar 空白编码、带密码破解的 DeepSound 音频隐写、音频波形二进制编码、音频频谱图隐藏 QR）
- [stego-advanced-2.md](stego-advanced-2.md) - 高级隐写第 2 部分：视频、图像变换与格式专用技术（视频帧累积、倒放音频、视频帧平均、JPEG XL TOC 置换隐写、Arnold 猫映射去置乱、高分辨率 SSTV 自定义 FM 解调、MJPEG FFD9 尾部字节隐写、EXIF zlib + Stegano 像素模式、PDF xref 隐蔽信道、ANSI 转义码隐写、逐像素 ECB 去重）
- [linux-forensics.md](linux-forensics.md) - Linux/应用取证（日志分析、Docker 镜像取证、攻击链、浏览器凭据、Firefox 历史、TFTP、TLS 弱 RSA、USB 音频、Git 目录恢复、KeePass v4 破解、Git reflog/fsck squash 恢复、浏览器产物分析（Chrome/Chromium/Firefox 历史、cookie、下载、本地存储、会话恢复）、通过字节暴力破解修复损坏 git blob、从 VBA 宏 Excel 单元格数据提取 ELF 二进制、通过 pyrasite 恢复 Python 内存中源码）
- [signals-and-hardware.md](signals-and-hardware.md) - 硬件信号解码（带解码代码）：VGA 帧解析、HDMI TMDS 符号解码、DisplayPort 8b/10b + LFSR 解扰器、Voyager Golden Record 音频、Saleae Logic 2 UART 解码、Flipper Zero .sub 文件、侧信道功耗分析（DPA）、键盘声学侧信道、CD 音频光盘镜像隐写（CIRC 去交织 + 螺旋渲染）、从视频提取大写锁定 LED 摩尔斯码、Linux input_event 键盘记录转储解析、从 WAV 音频解析串口 UART、USB MIDI Launchpad 网格重建

---

## 何时切换

- 如果恢复出加密数据块，而难点转向 RSA、AES 或格密码运算，请切换到 `/ctf-crypto`。
- 如果证据明确指向恶意软件暂存、beacon 配置提取或加壳样本，请切换到 `/ctf-malware`。
- 如果产物是 Web 应用备份或 API 转储，剩余问题是应用逻辑，请切换到 `/ctf-web`。
- 如果取证证据实际上是编码谜题、隐写技巧或冷门格式而非真正的取证，请切换到 `/ctf-misc`。
- 如果需要从取证发现中追踪基础设施、归因行为体或调查公开记录，请切换到 `/ctf-osint`。
- 如果恢复出的产物是需反汇编和分析的编译二进制或固件，请切换到 `/ctf-reverse`。

## 快速开始命令

```bash
# File analysis
file suspicious_file
exiftool suspicious_file     # Metadata
binwalk suspicious_file      # Embedded files
strings -n 8 suspicious_file
hexdump -C suspicious_file | head  # Check magic bytes

# Disk forensics
sudo mount -o loop,ro image.dd /mnt/evidence
fls -r image.dd              # List files
photorec image.dd            # Carve deleted files

# Memory forensics (Volatility 3)
vol -f memory.dmp windows.info
vol -f memory.dmp windows.pslist
vol -f memory.dmp windows.filescan
```

完整 Volatility 插件参考、VM 取证和 coredump 分析请参见 [disk-and-memory.md](disk-and-memory.md)。

## 日志分析

```bash
grep -iE "(flag|part|piece|fragment)" server.log     # Flag fragments
grep "FLAGPART" server.log | sed 's/.*FLAGPART: //' | uniq | tr -d '\n'  # Reconstruct
sort logfile.log | uniq -c | sort -rn | head         # Find anomalies
```

Linux 攻击链分析和 Docker 镜像取证请参见 [linux-forensics.md](linux-forensics.md)。

## Windows 事件日志（.evtx）

**关键事件 ID：**
- 1001 - 蓝屏检查/重启
- 1102 - 审计日志已清除
- 4720 - 用户账户已创建
- 4781 - 账户已重命名

**RDP 会话 ID（TerminalServices-LocalSessionManager）：**
- 21 - 会话登录成功
- 24 - 会话已断开
- 1149 - RDP 认证成功（RemoteConnectionManager，包含源 IP）

```python
import Evtx.Evtx as evtx
with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        print(record.xml())
```

完整事件 ID 表、注册表分析、SAM 解析、USN 日志和反取证检测请参见 [windows.md](windows.md)。

- **NTFS 备用数据流（ADS）：** 通过命名 NTFS 流附加到文件的隐藏数据。对 `dir`/资源管理器不可见。使用 `fls -r image.dd | grep ":"` 检测，使用 `icat` 提取。参见 [windows.md](windows.md#ntfs-alternate-data-streams)。

## 日志被清除时

如果攻击者清除了事件日志，可使用以下替代来源：
1. **USN 日志（$J）** - 文件操作时间线（MFT 引用、时间戳、原因）
2. **SAM 注册表** - 从键的 last_modified 时间戳推断账户创建
3. **PowerShell 历史** - ConsoleHost_history.txt（USN DATA_EXTEND = 命令时序）
4. **Defender MPLog** - 包含威胁检测和 ASR 事件的独立日志
5. **Prefetch** - 程序执行证据
6. **用户配置文件创建** - 首次登录时间（USN 日志中的 profile 目录）

详细解析代码和反取证检测清单请参见 [windows.md](windows.md)。

## 隐写

```bash
steghide extract -sf image.jpg -p ""
zsteg image.png              # PNG/BMP analysis
stegsolve                    # Visual analysis
```

- **二进制边框隐写：** 1px 图像边框中的黑/白像素按时钟方向编码比特
- **FFT 频域：** 图像数据隐藏在 2D FFT 幅度谱中；尝试 `np.fft.fft2` 可视化
- **DTMF 音频：** 电话按键音编码数据；使用 `multimon-ng -a DTMF` 解码
- **多层 PDF：** 检查隐藏注释、EOF 之后的数据、用关键词 XOR、ROT18 最后一层
- **SSTV + LSB：** SSTV 信号可能是干扰项；使用 `stegolsb` 检查音频采样的 2 位 LSB
- **SVG 关键帧：** 动画 `keyTimes`/`values` 属性通过填充色交替编码二进制/摩尔斯码
- **PNG 块重排：** 修复块顺序：IHDR → ancillary → IDAT（按原顺序）→ IEND
- **文件覆盖层：** 检查 IEND 之后是否存在 magic 字节被覆盖的追加归档
- **APNG 帧提取：** 动画 PNG 包含多个帧；使用 `apngdis` 提取或解析 `fdAT`/`fcTL` 块。参见 [steganography.md](steganography.md#apng-animated-png-frame-extraction-icectf-2016)。
- **PNG 高度/CRC 篡改：** 修改 IHDR 高度字段，暴力枚举直到 CRC 匹配以暴露隐藏行。参见 [steganography.md](steganography.md#png-heightcrc-manipulation-for-hidden-content-h4ckit-ctf-2016)。
- **像素坐标链隐写：** 链表遍历，其中 R=数据字节，G/B=下一像素坐标。参见 [stego-image.md](stego-image.md#pixel-coordinate-chain-steganography-h4ckit-ctf-2016)。
- **AVI 帧差分：** 对连续视频帧 XOR 以在像素差异中揭示隐藏数据。参见 [stego-image.md](stego-image.md#avi-frame-differential-pixel-steganography-h4ckit-ctf-2016)。

- **自定义频率 DTMF：** 非标准双音频率；先生成频谱图（`ffmpeg -i audio -lavfi showspectrumpic`），将自定义网格映射到键盘数字，解码变长 ASCII
- **JPEG DQT LSB：** 未使用的量化表（ID 2、3）携带 LSB 编码数据；通过 `Image.open().quantization` 访问，并从 64 个值中各提取第 0 位
- **多轨音频相减：** MKV/视频中有两条几乎相同的音轨；`sox -m a0.wav "|sox a1.wav -p vol -1" diff.wav` 抵消共同内容，flag 出现在差分信号的频谱图中（5-12 kHz 频段）
- **数据包间隔时序：** 具有两种不同间隔值的相同数据包（如 10ms/100ms）编码二进制；按接口过滤，计算包间差值，阈值化为比特

完整代码示例和解码流程请参见 [steganography.md](steganography.md)、[stego-advanced.md](stego-advanced.md) 和 [stego-advanced-2.md](stego-advanced-2.md)。

## PDF 分析

```bash
exiftool document.pdf        # Metadata (often hides flags!)
pdftotext document.pdf -     # Extract text
strings document.pdf | grep -i flag
binwalk document.pdf         # Embedded files
```

**高级 PDF 隐写（Nullcon 2026 rdctd）：** 六种技术——不可见文本分隔符、带转义花括号的 URI 注释、模糊图像上的 Wiener 反卷积、矢量矩形 QR 码、压缩对象流（`mutool clean -d`）、文档元数据字段。

完整 PDF 隐写技术及代码请参见 [steganography.md](steganography.md)。

## 磁盘 / VM / 内存取证

```bash
# Disk images
sudo mount -o loop,ro image.dd /mnt/evidence
fls -r image.dd && photorec image.dd

# VM images (OVA/VMDK)
tar -xvf machine.ova
7z x disk.vmdk -oextracted "Windows/System32/config/SAM" -r

# Memory (Volatility 3)
vol -f memory.dmp windows.pslist
vol -f memory.dmp windows.cmdline
vol -f memory.dmp windows.netscan
vol -f memory.dmp windows.dumpfiles --physaddr <addr>

# String carving
strings -a -n 6 memdump.bin | grep -E "FLAG|SSH_CLIENT|SESSION_KEY"

# Coredump
gdb -c core.dump  # info registers, x/100x $rsp, find "flag"
```

完整 Volatility 插件参考、VM 取证和 VMware 快照请参见 [disk-and-memory.md](disk-and-memory.md)。已删除分区恢复、ZFS 取证和勒索软件分析请参见 [disk-advanced.md](disk-advanced.md)。

## Windows 密码 Hash

```bash
# Extract with impacket, crack with hashcat -m 1000
python -c "from impacket.examples.secretsdump import *; SAMHashes('SAM', LocalOperations('SYSTEM').getBootKey()).dump()"
```

SAM 细节请参见 [windows.md](windows.md)，从 PCAP 破解 NTLMv2 请参见 [network-advanced.md](network-advanced.md)。

## 比特币追踪

- 使用 mempool.space API：`https://mempool.space/api/tx/<TXID>`
- **剥离链（Peel chain）：** 始终跟随较大的输出；整数金额表示剥离

## 不常见文件 Magic 字节

| Magic | 格式 | 扩展名 | 备注 |
|-------|--------|-----------|-------|
| `OggS` | Ogg 容器 | `.ogg` | 音频/视频 |
| `RIFF` | RIFF 容器 | `.wav`,`.avi` | 检查子格式 |
| `%PDF` | PDF | `.pdf` | 检查元数据与嵌入对象 |
| `GCDE` | PrusaSlicer 二进制 G-code | `.g`, `.bgcode` | 参见 3d-printing.md |

## 常见 Flag 位置

- PDF 元数据字段（Author、Title、Keywords）
- 图像 EXIF 数据
- 已删除文件（回收站 `$R` 文件）
- 注册表值
- 浏览器历史
- 日志文件片段
- 内存字符串

## WMI 持久化分析

**模式（Backchimney）：** 恶意软件使用 WMI 事件订阅实现持久化（MITRE T1546.003）。

```bash
# Tool: https://github.com/davidpany/WMI_Forensics (run against a copy of OBJECTS.DATA)
python WMI_Forensics/PyWMIPersistenceFinder.py OBJECTS.DATA
```

- 查找带 CommandLineEventConsumer 的 FilterToConsumerBindings
- 消费者命令中 Base64 编码的 PowerShell
- 基于系统事件（登录、定时器）触发的事件过滤器

WMI 仓库（OBJECTS.DATA）位置及相关反取证产物请参见 [windows.md](windows.md#anti-forensics-detection-checklist)。

## 网络取证速查

- **TFTP netascii：** 二进制传输会损坏；使用 `data.replace(b'\r\n', b'\n').replace(b'\r\x00', b'\r')` 修复
- **TLS keylog 解密：** 将 SSLKEYLOGFILE 或 RSA 私钥导入 Wireshark（Edit → Preferences → Protocols → TLS）
- **TLS 弱 RSA：** 提取证书、分解模数、使用 `rsatool` 生成私钥，并添加到 Wireshark
- **USB 音频：** 使用 `tshark -e usb.iso.data` 提取等时数据，作为原始 PCM 导入 Audacity
- **从 PCAP 提取 NTLMv2：** 从 NTLMSSP_AUTH 中提取 server challenge + NTProofStr + blob，进行暴力破解
- **WPA/WEP WiFi 解密：** `aircrack-ng -w wordlist capture.pcap` 破解 WPA 握手；WEP 在收集足够 IV 后可破解。参见 [network.md](network.md#wpawep-wifi-decryption-from-pcap-defcamp-ctf-2016)。
- **PCAP 修复：** `pcapfix -d corrupted.pcap` 修复损坏的 PCAP 头/校验和以便 Wireshark 加载。参见 [network.md](network.md#corrupted-pcap-repair-with-pcapfix-csaw-ctf-2016)。
- **USB HID 键盘解码：** 从 USB 抓包中提取 8 字节 HID 报告；字节 2 = keycode，字节 0 = 修饰键（Shift）。参见 [peripheral-capture.md](peripheral-capture.md#usb-hid-keyboard-capture-decoding-ekoparty-ctf-2016)。
- **dnscat2 重组：** 解码 hex/base32 子域标签，去掉 9 字节 dnscat2 头，对重传去重，重组 payload。参见 [network-advanced.md](network-advanced.md#dnscat2-traffic-reassembly-from-dns-pcap-bsidessf-2017)。
- **USB 键盘 LED 外泄：** 主机到设备的 HID SET_REPORT 数据包切换 Caps Lock LED。时序编码摩尔斯码。参见 [peripheral-capture.md](peripheral-capture.md#usb-keyboard-led-morse-code-exfiltration-bitsctf-2017)。

SMB3 解密、凭据提取请参见 [network.md](network.md)，完整 TLS/TFTP/USB 工作流请参见 [linux-forensics.md](linux-forensics.md)。

## 浏览器取证

- **Chrome/Edge：** 使用 DPAPI 主密钥通过 AES-GCM 解密 `Login Data` SQLite
- **Firefox：** 查询 `places.sqlite` -- `SELECT url FROM moz_places WHERE url LIKE '%flag%'`

完整浏览器凭据解密代码请参见 [linux-forensics.md](linux-forensics.md)。

## 其他技术速查

- **Docker 镜像取证：** 配置 JSON 即使在清理后仍保留所有 `RUN` 命令。`tar xf app.tar` 后检查 config blob。参见 [linux-forensics.md](linux-forensics.md)。
- **Linux 攻击链：** 检查 `auth.log`、`.bash_history`、近期二进制、PCAP。参见 [linux-forensics.md](linux-forensics.md)。
- **RAID 5 XOR 恢复：** 三盘 RAID 5 中的两块盘 → 逐字节 XOR 恢复第三块：`bytes(a ^ b for a, b in zip(disk1, disk3))`。参见 [disk-advanced.md](disk-advanced.md#raid-5-disk-recovery-via-xor-crypto-cat)。
- **GIMP 原始内存转储目视检查：** 当 Volatility 失败时，在 GIMP 中以显示器宽度（约 1920）将 `.dmp` 作为原始 RGB 数据打开；滚动查找用户桌面的帧缓冲截图。参见 [disk-and-memory.md](disk-and-memory.md#gimp-raw-memory-dump-visual-inspection-inshack-2018)。
- **Kyoto Cabinet hash 数据库取证：** 对于键被清零的 KC hash 数据库，通过插入顺序探测键并做二进制 diff 找出各键覆盖的 hash 槽位，从而恢复键顺序。参见 [disk-advanced.md](disk-advanced.md#kyoto-cabinet-hash-database-forensics-via-incremental-key-insertion-asis-ctf-2018)。
- **PowerShell 勒索软件：** 从 minidump 提取脚本，找到 AES 密钥，解密 SMTP 附件。参见 [disk-and-memory.md](disk-and-memory.md)。
- **Linux 勒索软件 + 内存转储：** 如果 Volatility 不可靠，通过原始内存候选扫描和 magic 字节验证恢复 AES 密钥；干净地重新提取 zip 以避免遗漏文件/误判。参见 [disk-advanced.md](disk-advanced.md)。
- **已删除分区：** `testdisk` 或 `kpartx -av`。参见 [disk-advanced.md](disk-advanced.md)。
- **ZFS 取证：** 重建 label、Fletcher4 校验和、PBKDF2 破解。参见 [disk-advanced.md](disk-advanced.md)。
- **BSON 重建：** 从原始字节重组 BSON（Binary JSON）文档；使用 `bson` Python 库解析。参见 [disk-and-memory.md](disk-and-memory.md#bson-binary-json-format-reconstruction-icectf-2016)。
- **TrueCrypt 挂载：** 使用已知密码通过 `veracrypt --mount` 或 `cryptsetup open --type tcrypt` 挂载 TrueCrypt/VeraCrypt 卷。参见 [disk-and-memory.md](disk-and-memory.md#truecrypt--veracrypt-volume-mounting-grehack-ctf-2016)。
- **硬件信号：** VGA/HDMI TMDS/DisplayPort、Voyager 音频、Saleae UART 解码、Flipper Zero。参见 [signals-and-hardware.md](signals-and-hardware.md)。
- **从视频提取 Caps Lock LED 摩尔斯码：** 使用 OpenCV 在监控摄像头帧中追踪 Caps Lock LED 像素；亮/灭时长编码摩尔斯码（短=点，长=划）。参见 [signals-and-hardware.md](signals-and-hardware.md#caps-lock-led-morse-code-extraction-from-video-stem-ctf-2018)。
- **I2C 协议解码：** 解码 I2C 总线抓包（SDA/SCL 线）以提取 EEPROM 或传感器通信数据。参见 [signals-and-hardware.md](signals-and-hardware.md#i2c-bus-protocol-decoding-ekoparty-ctf-2016)。
- **穿孔卡片 OCR：** 使用标准编码网格将孔位映射为字符，解码 IBM-29 穿孔卡片图像。参见 [signals-and-hardware.md](signals-and-hardware.md#ibm-29-punched-card-ocr-ekoparty-ctf-2016)。
- **USB HID 鼠标绘图：** 将每种绘制模式下的相对 HID 移动渲染为位图；分离模式、跳过抬笔、放大 5-8 倍。参见 [peripheral-capture.md](peripheral-capture.md#usb-hid-mousepen-drawing-recovery-ehax-2026)。
- **侧信道功耗分析：** 多维功耗轨迹（位置 × 猜测 × 轨迹 × 采样）。跨轨迹求平均，找到方差最大的采样点，在泄漏点选择功耗最大的猜测。参见 [signals-and-hardware.md](signals-and-hardware.md)。
- **数据包间隔时序：** PCAP 中二进制数据编码为包间延迟。两种间隔值 = 两种比特值。参见 [network-advanced.md](network-advanced.md)。
- **BMP 位平面 QR：** 使用 NumPy 提取每个 RGB 通道的位平面 0-2；隐藏 QR 常在位 1（而非位 0）。参见 [stego-image.md](stego-image.md#bmp-bitplane-qr-code-extraction--steghide-bypass-ctf-2025)。
- **图像拼图重组：** 以拼块边缘之间的像素差异进行边缘匹配，在网格中贪心放置。参见 [stego-image.md](stego-image.md#image-jigsaw-puzzle-reassembly-via-edge-matching-bypass-ctf-2025)。
- **带密码破解的 DeepSound 音频隐写：** 使用 `deepsound2john.py` 提取 hash，用 John 破解，从 WAV 取回隐藏文件；始终同时检查频谱图和 DeepSound。参见 [stego-advanced.md](stego-advanced.md#deepsound-audio-steganography-with-password-cracking-inshack-2018)。
- **从曲面反射重建 QR 码：** 从视频中玻璃球反射人工重建 QR；翻转、去畸变、使用已知明文前缀修正前部字节，高 ECC 纠正其余部分。参见 [steganography.md](steganography.md#qr-code-reconstruction-from-curved-glass-reflection-in-video-plaidctf-2018)。
- **音频 FFT 音符：** 主频 → 音名（A-G）拼出单词。参见 [stego-advanced.md](stego-advanced.md)。
- **音频元数据八进制：** Exiftool comment 中以下划线分隔的八进制数 → 解码为 ASCII/base64。参见 [stego-advanced.md](stego-advanced.md)。
- **G-code 可视化：** 侧投影（XZ/YZ）可揭示文本。参见 [3d-printing.md](3d-printing.md)。
- **Git 目录恢复：** 使用 `gitdumper.sh` 处理暴露的 `.git` 目录。参见 [linux-forensics.md](linux-forensics.md)。
- **KeePass v4 破解：** 标准 `keepass2john` 不支持 v4/Argon2；使用 `ivanmrsulja/keepass2john` fork 或 `keepass4brute`。使用 `cewl` 生成词表。参见 [linux-forensics.md](linux-forensics.md)。
- **跨通道多位 LSB：** 每个 RGB 通道使用不同比特位（R[0]、G[1]、B[2]）编码隐藏数据。参见 [stego-advanced.md](stego-advanced.md)。
- **F5 JPEG DCT 检测：** 使用 F5 时 ±1 与 ±2 AC 系数之比从约 3:1 降至约 1:1；稀疏图像需要辅助的 ±2/±3 指标。参见 [stego-image.md](stego-image.md#f5-jpeg-dct-coefficient-ratio-detection-apoorvctf-2026)。
- **PNG 未使用调色板隐写：** 未使用的 PLTE 条目（未被像素引用）在红色通道值中携带隐藏数据。参见 [stego-image.md](stego-image.md#png-unused-palette-entry-steganography-apoorvctf-2026)。
- **键盘声学侧信道：** 从按键音频提取 MFCC 特征 + 针对标注参考的 KNN 分类。10ms 窗口可捕捉撞击瞬态。参见 [signals-and-hardware.md](signals-and-hardware.md)。
- **TCP flag 隐蔽信道：** 6 个 TCP flag 位（FIN/SYN/RST/PSH/ACK/URG）= 值 0-63，编码 base64 字符。在固定目标端口上出现不合理的 flag 组合 = 隐蔽数据。参见 [network-advanced.md](network-advanced.md)。
- **Brotli 解压炸弹接缝：** 压缩炸弹具有重复块；flag 在接缝处打破模式。比较相邻块找出不连续处，仅解压该区域。参见 [network-advanced.md](network-advanced.md)。
- **Git reflog/fsck squash 恢复：** `git rebase --squash` 会留下孤儿对象，可通过 `git fsck --unreachable --no-reflogs` 恢复。参见 [linux-forensics.md](linux-forensics.md)。
- **DNS 尾部字节二进制：** DNS 问题结构后附加的额外字节（`0x30`/`0x31`）编码二进制位；8 位 MSB 优先分块 → ASCII。参见 [network-advanced.md](network-advanced.md)。
- **伪造 TLS + mDNS 密钥 + 可打印字符合并：** 伪装成 TLS 的 TCP 流隐藏 ZIP；XOR 密钥来自 mDNS TXT 记录；通过选择可打印字符合并两个解密数组。参见 [network-advanced.md](network-advanced.md)。
- **基于种子的像素置换隐写：** 确定性像素洗牌（已知种子的 Fisher-Yates）+ 从 Y 通道多平面交错提取 LSB → 隐藏 QR 码。参见 [stego-image.md](stego-image.md#seed-based-pixel-permutation--multi-bitplane-qr-l3m0nctf-2025)。
- **BTRFS 快照恢复：** 已删除文件仍存在于 BTRFS 快照/备用子卷中。`mount -o subvol=@backup` 可访问历史副本。参见 [disk-recovery.md](disk-recovery.md#btrfs-subvolumesnapshot-recovery-bsidessf-2026)。
- **JPEG XL TOC 置换：** JXL 的渐进式 TOC 置换控制部分解码时瓦片的收敛顺序。在递增偏移处截断，测量哪些瓦片最先收敛 → 收敛顺序编码 flag。参见 [stego-advanced-2.md](stego-advanced-2.md#jpeg-xl-toc-permutation-steganography-bsidessf-2026)。
- **Kitty 终端图形：** `ESC_G` 协议以 base64 分块嵌入 zlib 压缩的 RGB 图像数据。剥离转义序列、拼接、解压、重建。参见 [steganography.md](steganography.md#kitty-terminal-graphics-protocol-decoding-bsidessf-2026)。
- **ANSI 转义序列隐写：** Flag 文本穿插在 ANSI 颜色码和盲文点字之间。渲染时不可见；通过剥离转义序列和非 ASCII 字符提取。参见 [steganography.md](steganography.md#ansi-escape-sequence-steganography-in-terminal-art-bsidessf-2026)。
- **自动立体图求解：** 复制图层、差值混合、水平偏移约 100px 以显示隐藏的 3D 文本。参见 [steganography.md](steganography.md#autostereogram--magic-eye-solving-bsidessf-2026)。
- **双层字节+行交错：** 两个文件先字节交错，再扫描行交错。先分离偶/奇字节（得到有效图像），再分离偶/奇行。参见 [steganography.md](steganography.md#two-layer-byteline-interleaving-bsidessf-2026)。
- **SMB RID 回收：** Guest 认证 + 使用递增 RID 调用 LSARPC `LsaLookupSids`，可从 PCAP 枚举 AD 账户。参见 [network-advanced.md](network-advanced.md#smb-rid-recycling-via-lsarpc-midnight-2026)。
- **Timeroasting（MS-SNTP）：** 携带机器 RID 的 NTP 请求可从 DC 提取 HMAC-MD5 hash；使用 hashcat -m 31300 破解。参见 [network-advanced.md](network-advanced.md#timeroasting--ms-sntp-hash-extraction-midnight-2026)。
- **Android 取证：** 使用 `adb pull` 提取 APK，使用 `apktool` 分析，检查 `shared_prefs/` 和 `/data/data/<package>/` 中的 SQLite 数据库。参见 [disk-and-memory.md](disk-and-memory.md#android-forensics)。
- **Docker 容器取证：** `docker save` 导出分层 tar；已删除文件仍存在于较早的层中。`docker history --no-trunc` 可揭示构建密钥。参见 [disk-and-memory.md](disk-and-memory.md#container-forensics-docker)。
- **云存储取证：** S3/GCP/Azure 版本控制保留已删除对象。`list-object-versions` 可恢复已删除的 flag。参见 [disk-and-memory.md](disk-and-memory.md#cloud-storage-forensics-aws-s3--gcp--azure)。
- **APFS 快照恢复：** 写时复制文件系统在快照中保留历史文件状态；使用不同 XID 块偏移的 `icat` 跨事务 ID 读取 inode。参见 [disk-advanced.md](disk-advanced.md#apfs-snapshot-historical-file-recovery-srdnlenctf-2026)。
- **Windows KAPE 分诊：** 预收集的产物 ZIP；从 PowerShell 历史 → Amcache → MFT → 注册表 hive 开始。参见 [disk-and-memory.md](disk-and-memory.md#windows-kape-triage-analysis-utctf-2026)。
- **WordPerfect 宏 XOR：** `.wcm` 文件包含内嵌加密数据的宏；XOR 公式 `(a+b)-2*(a&b)` = 按位 XOR。参见 [disk-advanced.md](disk-advanced.md#wordperfect-macro-xor-extraction-srdnlenctf-2026)。
- **从 coredump 提取 TLS 主密钥：** 在 coredump 中搜索会话 ID（来自 Wireshark 握手）；其前 48 字节即主密钥。创建 Wireshark pre-master-secret 日志文件。参见 [network.md](network.md#tls-master-key-extraction-from-coredump-plaidctf-2014)。
- **损坏 git blob 修复：** 单字节损坏会改变 SHA-1；暴力枚举每个字节位置（256 × file_size），用 `git hash-object` 验证。参见 [linux-forensics.md](linux-forensics.md#corrupted-git-blob-repair-via-byte-brute-force-csaw-ctf-2015)。
- **从 PCAP 重组分卷归档：** 大小相同、以 MD5 hash 命名的 HTTP 传输文件是归档分片；按 Apache 目录列表时间戳排序，拼接，从 TCP 聊天流中提取密码。参见 [network.md](network.md#split-archive-reassembly-from-http-transfers-asis-ctf-finals-2013)。
- **视频帧累积：** 视频在不同位置闪现小图像；合成所有帧（逐像素取最大值）可揭示隐藏 QR 码或图像。参见 [stego-advanced-2.md](stego-advanced-2.md#video-frame-accumulation-for-hidden-image-asis-ctf-finals-2013)。
- **倒放音频：** 听起来像倒放语音的杂乱音频；`sox audio.wav reversed.wav reverse` 或 Audacity Effect → Reverse 可揭示隐藏消息。参见 [stego-advanced-2.md](stego-advanced-2.md#reversed-audio-hidden-message-asis-ctf-finals-2013)。
- **多流视频容器隐写：** 含有多个视频流的 MP4/MKV；默认流是干扰项，flag 在次要流中。用 `ffprobe -hide_banner file.mp4` 枚举，用 `ffmpeg -i file.mp4 -map 0:1 -frames:v 1 flag.jpg` 提取。参见 [steganography.md](steganography.md#multi-stream-video-container-steganography-bsidessf-2026)。
- **FAT16 空闲空间恢复：** Flag 隐藏在 FAT16 文件系统的未分配簇中。解析 FAT 表，枚举空闲簇（entry = 0x0000），读取数据区。参见 [disk-recovery.md](disk-recovery.md#fat16-free-space-data-recovery-bsidessf-2026)。
- **FAT16 已删除文件恢复（fls/icat）：** FAT 删除会把目录项首字节替换为 `0xE5`，但数据仍在。`fls -r -d image.img` 列出已删除条目，`icat image.img <inode>` 按 inode 恢复。参见 [disk-recovery.md](disk-recovery.md#fat16-deleted-file-recovery-via-sleuth-kit-metactf-flash-2026)。
- **Ext2 孤儿 inode 恢复：** 删除文件会留下孤儿 inode；`e2fsck -y disk.img` 将其重新连接到 `/lost+found`。也可使用 `debugfs` 的 `lsdel` 或 `icat`。参见 [disk-recovery.md](disk-recovery.md#ext2-orphaned-inode-recovery-via-fsck-bsidessf-2026)。
- **Linux input_event 键盘记录解析：** 24 字节 `struct input_event` 二进制转储；过滤 `type==1`（EV_KEY）、`value==1`（按下），通过 `input-event-codes.h` 映射键码。参见 [signals-and-hardware.md](signals-and-hardware.md#linux-input_event-keylogger-dump-parsing-pwn2win-2016)。
- **VBA 宏单元格数据转二进制：** 含有数值的 Excel 单元格；VBA `CByte((val-78)/3)` 转换为 ELF 字节。用 Python 重新实现，切勿运行宏。参见 [linux-forensics.md](linux-forensics.md#vba-macro-forensics---excel-cell-data-to-elf-binary-sharif-ctf-2016)。
- **RGB 奇偶隐写：** 对每个像素求 R+G+B；偶=白、奇=黑，渲染出隐藏的二值位图。参见 [stego-image.md](stego-image.md#rgb-parity-steganography-break-in-2016)。
- **隐藏 PDF 对象：** 未出现在 `/Kids` 数组中的未引用内容流对象。添加到 `/Kids`，递增 `/Count`，重新渲染。参见 [network-advanced.md](network-advanced.md#unreferenced-pdf-objects-with-hidden-pages-sharifctf-7-2016)。
- **Arnold 猫映射去置乱：** 方形图像上的周期混沌变换；迭代正向映射直到原图重现。周期是矩阵在 `GL(2, Z_N)` 中的阶。参见 [stego-advanced-2.md](stego-advanced-2.md#arnolds-cat-map-image-descrambling-nuit-du-hack-2017)。
- **Python 内存中源码恢复：** 将 `pyrasite-shell` 附加到运行中的 Python 进程，反编译 `__code__` 对象：使用 `uncompyle6.main.decompile`（Python <=3.8）或 `pycdc`（Python 3.9+），导出 `globals()` 查找密钥。参见 [linux-forensics.md](linux-forensics.md#python-in-memory-source-recovery-via-pyrasite-insomnihack-2017)。
- **HFS+ 资源分支恢复：** HFS+ Resource Fork 中的隐藏数据对 `binwalk`/`foremost` 不可见；使用 HFSExplorer + 010 Editor HFS 模板提取 extent 记录。参见 [disk-advanced.md](disk-advanced.md#hfs-resource-fork-hidden-binary-recovery-confidence-ctf-2017)。
- **从 WAV 音频解析串口 UART：** 音频中的方波编码 UART 串口数据；确定波特率，解析起始/停止位，解码 LSB 优先的字节帧。参见 [signals-and-hardware.md](signals-and-hardware.md#serial-uart-data-decoding-from-wav-audio-easyctf-2017)。
- **高分辨率 SSTV 解调：** 标准 SSTV 解码器在高采样率录音上会失败；通过 `arccos` + 微分进行手动 FM 解调。参见 [stego-advanced-2.md](stego-advanced-2.md#high-resolution-sstv-custom-fm-demodulation-plaidctf-2017)。
- **损坏 ZIP 头修复：** 修复 Local File Header（偏移 26）和 Central Directory（偏移 28）中的文件名长度字段；备用方案：在候选偏移处暴力尝试 raw deflate。参见 [disk-recovery.md](disk-recovery.md#corrupted-zip-repair-via-header-field-manipulation-plaidctf-2017)。
- **SQLite 编辑历史重建：** 回放 SQLite diff 表中的插入/删除差异，重建文档每个中间状态；flag 可能被输入后又删除。参见 [disk-advanced.md](disk-advanced.md#sqlite-edit-history-reconstruction-from-diff-table-google-ctf-2017)。
- **MJPEG FFD9 尾部字节隐写：** MJPEG 帧中 JPEG EOI 标记（FFD9）后的额外字节构成不可见隐蔽信道；按 FFD8 分割，提取 FFD9 之后的数据。参见 [stego-advanced-2.md](stego-advanced-2.md#mjpeg-extra-bytes-after-ffd9-steganography-polictf-2017)。
- **USB MIDI Launchpad 网格重建：** USB PCAP 中的 MIDI Note On/Off 映射到 8x8 Launchpad 网格（`key = row*16 + col`）；从按键序列重建视觉图案。参见 [signals-and-hardware.md](signals-and-hardware.md#usb-midi-launchpad-traffic-reconstruction-sthack-2017)。

## 通过 LSARPC 的 SMB RID 回收（Midnight 2026）

在 Guest 认证后分析带连续 RID 的 LSARPC `LsaLookupSids` 调用，从 PCAP 枚举 AD 账户。过滤条件：`dcerpc.cn_bind_to_str contains lsarpc`。

完整 RPC 调用序列和 Wireshark 过滤器请参见 [network-advanced.md](network-advanced.md#smb-rid-recycling-via-lsarpc-midnight-2026)。

## Timeroasting / MS-SNTP Hash 提取（Midnight 2026）

通过发送携带机器账户 RID 的 NTP 请求，从 MS-SNTP 响应中提取可破解的 HMAC-MD5 hash。使用 `hashcat -m 31300` 破解。

```bash
# Extract NTP payloads, convert to hashcat format, crack
tshark -r capture.pcapng -Y "ntp && ip.src == <DC_IP>" -T fields -e udp.payload
hashcat -m 31300 -a 0 -O hashes.txt rockyou.txt --username
```

payload 解析脚本和完整攻击链请参见 [network-advanced.md](network-advanced.md#timeroasting--ms-sntp-hash-extraction-midnight-2026)。

## PCAP 中的 HTTP 外泄

**快捷方法：** `tshark --export-objects http,/tmp/objects` 可立即提取上传的文件。检查 multipart POST 上传、异常 User-Agent 字符串以及外泄文件（带 flag 文本的图片）。参见 [network.md](network.md#http-file-upload-exfiltration-in-pcap-metactf-2026)。

## 常见编码

```bash
echo "base64string" | base64 -d
echo "hexstring" | xxd -r -p
# ROT13: tr 'A-Za-z' 'N-ZA-Mn-za-m'
```

**ROT18：** 字母 ROT13 + 数字 ROT5。多阶段取证中常见的最后一层。实现请参见 [linux-forensics.md](linux-forensics.md)。
