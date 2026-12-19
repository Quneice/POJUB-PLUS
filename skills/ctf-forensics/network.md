# CTF 取证 - 网络

## 目录
- [tcpdump 快速参考](#tcpdump-quick-reference)
- [通过 Keylog 文件解密 TLS/SSL](#tlsssl-decryption-via-keylog-file)
- [Wireshark 基础](#wireshark-basics)
- [端口扫描分析](#port-scan-analysis)
- [通过 MAC OUI 识别网关/设备](#gatewaydevice-via-mac-oui)
- [WordPress 侦察](#wordpress-reconnaissance)
- [后渗透流量](#post-exploitation-traffic)
- [凭证提取](#credential-extraction)
- [SMB3 加密流量](#smb3-encrypted-traffic)
- [5G/NR 协议分析](#5gnr-protocol-analysis)
- [邮件头部](#email-headers)
- [USB HID 速记/和弦 PCAP（UTCTF 2024）](#usb-hid-stenographychord-pcap-utctf-2024)
- [UDP 中的 BCD 编码（VuwCTF 2025）](#bcd-encoding-in-udp-vuwctf-2025)
- [PCAP 中的 HTTP 文件上传外传（MetaCTF 2026）](#http-file-upload-exfiltration-in-pcap-metactf-2026)
- [从 Coredump 中提取 TLS 主密钥（PlaidCTF 2014）](#tls-master-key-extraction-from-coredump-plaidctf-2014)
- [从 HTTP 传输中重组分卷归档（ASIS CTF Finals 2013）](#split-archive-reassembly-from-http-transfers-asis-ctf-finals-2013)
- [从 PCAP 解密 WPA/WEP WiFi（DefCamp CTF 2016）](#wpawep-wifi-decryption-from-pcap-defcamp-ctf-2016)
- [使用 pcapfix 修复损坏的 PCAP（CSAW CTF 2016）](#corrupted-pcap-repair-with-pcapfix-csaw-ctf-2016)
- [从 PCAP 解密 SAP Dialog 协议（GreHack CTF 2016）](#sap-dialog-protocol-decryption-from-pcap-grehack-ctf-2016)
- [通过二进制响应探测的 DNS 外传 Oracle（ASIS CTF Finals 2017）](#dns-exfiltration-oracle-via-binary-response-probing-asis-ctf-finals-2017)
- [ICMP Echo 载荷长度作为隐蔽信道（TokyoWesterns CTF 4th 2018）](#icmp-echo-payload-length-as-covert-channel-tokyowesterns-ctf-4th-2018)

---

## tcpdump 快速参考

用于快速网络取证初步分析的命令行数据包捕获工具。

```bash
# Basic capture on interface
sudo tcpdump -i eth0

# Capture to file
sudo tcpdump -i eth0 -w capture.pcap

# Filter by source IP
sudo tcpdump -i eth0 src 192.168.1.100

# Filter by destination port
sudo tcpdump -i eth0 dst port 80

# Combined filter with file output
sudo tcpdump -i eth0 -w packets.pcap 'src 172.22.206.250 and port 443'

# Read from file with verbose output
tcpdump -r capture.pcap -v

# Show packet contents in ASCII
tcpdump -r capture.pcap -A

# Show hex + ASCII dump
tcpdump -r capture.pcap -X

# Count total packets
tcpdump -r capture.pcap -q | wc -l
```

**常用过滤器：**
| 过滤器 | 描述 |
|--------|-------------|
| `host 10.0.0.1` | 发往/来自该 IP 的流量 |
| `net 192.168.1.0/24` | 整个子网 |
| `port 80` | HTTP 流量 |
| `tcp` / `udp` / `icmp` | 协议过滤 |
| `src host X and dst port Y` | 组合过滤 |

**关键洞察：** 在 Wireshark 不可用时，使用 tcpdump 进行快速的命令行初步分析。将其通过管道传给 `strings` 或 `grep` 以快速搜寻 flag：`tcpdump -r capture.pcap -A | grep -i flag`。

---

## 通过 Keylog 文件解密 TLS/SSL

要在 Wireshark 中解密 TLS 流量，需要提供预主密钥（pre-master secret）或 keylog 文件。

**方法 1 — SSLKEYLOGFILE（客户端密钥日志记录）：**

如果题目提供了 keylog 文件（或者你可以设置 `SSLKEYLOGFILE`）：
```bash
# Set environment variable before running the client
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl https://target/secret

# Import into Wireshark:
# Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename → /tmp/sslkeys.log
```

**Keylog 文件格式（NSS Key Log Format）：**
```text
CLIENT_RANDOM <32_bytes_client_random_hex> <48_bytes_master_secret_hex>
```

**方法 2 — RSA 私钥（若已知服务器密钥）：**

**注意：** 仅适用于 RSA 密钥交换。使用前向保密（ECDHE/DHE 密码套件）的会话无法用服务器私钥解密——请改用方法 1。使用弱 RSA 密钥的 CTF 题目通常采用 RSA 密钥交换。

```bash
# Wireshark: Edit → Preferences → Protocols → TLS → RSA keys list
# IP: 127.0.0.1, Port: 443, Protocol: http, Key File: server.key

# Or via tshark:
tshark -r capture.pcap -o "tls.keys_list:127.0.0.1,443,http,server.key" -Y http
```

**方法 3 — 弱 RSA 密钥分解（另见 linux-forensics.md）：**
```bash
# Extract certificate from PCAP
tshark -r capture.pcap -Y "tls.handshake.type==11" -T fields -e tls.handshake.certificate | head -1

# Factor weak modulus, generate private key with rsatool
python rsatool.py -p <p> -q <q> -e 65537 -o server.key

# Import key into Wireshark
```

**解密所需的 SSL 握手组件：**
1. `client_random` — 在 ClientHello 中发送
2. `server_random` — 在 ServerHello 中发送
3. 预主密钥（PMS）— 在 ClientKeyExchange 中用服务器的 RSA 公钥加密

**关键洞察：** 在题目附件中寻找 keylog 文件（`.log`、`sslkeys.txt`）。如果题目提供了私钥，直接使用即可。对于证书中的弱 RSA 密钥，分解模数即可推导出私钥。

---

## Wireshark 基础

```bash
# Filters
http.request.method == "POST"
tcp.stream eq 5
frame contains "flag"

# Export files
File → Export Objects → HTTP

# tshark
tshark -r capture.pcap -Y "http" -T fields -e http.file_data
tshark -r capture.pcap --export-objects http,/tmp/http_objects
```

---

## 端口扫描分析

```bash
# IP conversation statistics
tshark -r capture.pcap -q -z conv,ip

# Find open ports (SYN-ACK responses)
tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==1" \
  -T fields -e ip.src -e tcp.srcport | sort -u
```

---

## 通过 MAC OUI 识别网关/设备

```bash
# Extract MAC addresses
tshark -r capture.pcap -Y "arp" -T fields \
  -e arp.src.hw_mac -e arp.src.proto_ipv4 | sort -u

# Vendor lookup
curl -s "https://macvendors.com/query/88:bd:09"
```

---

## WordPress 侦察

**识别 WPScan：**
```bash
tshark -r capture.pcap -Y "http.user_agent contains \"WPScan\"" | head -1
```

**WordPress 版本：**
```bash
cat /tmp/http_objects/feed* | grep -i generator
```

**插件：**
```bash
tshark -r capture.pcap \
  -Y "http.response.code == 200 && http.request.uri contains \"wp-content/plugins\"" \
  -T fields -e http.request.uri | sort -u
```

**用户名（REST API）：**
```bash
cat /tmp/http_objects/*per_page* | jq '.[].name'
```

---

## 后渗透流量

**步骤 1：TCP 会话**
```bash
tshark -r capture.pcap -q -z conv,tcp
```

**步骤 2：已建立的连接（SYN-ACK）**
```bash
tshark -r capture.pcap -Y "tcp.flags.syn == 1 and tcp.flags.ack == 1" \
  -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport | sort -u
```

**步骤 3：跟随 TCP 流**
```bash
tshark -r capture.pcap -q -z "follow,tcp,ascii,<stream_number>"
```

**反向 shell 指示特征：**
- `bash: cannot set terminal process group`
- `bash: no job control in this shell`
- 类似 `www-data@hostname:/path$` 的 shell 提示符

---

## 凭证提取

**高价值文件：**
| 应用 | 文件 | 格式 |
|-------------|------|--------|
| WordPress | `wp-config.php` | `define('DB_PASSWORD', '...')` |
| Laravel | `.env` | `DB_PASSWORD=` |
| MySQL | `/etc/mysql/debian.cnf` | `password = ` |

```bash
# Search shell stream for credentials
tshark -r capture.pcap -q -z "follow,tcp,ascii,<stream>" | grep -i "password"
```

---

## SMB3 加密流量

**步骤 1：提取 NTLMv2 哈希**
```bash
tshark -r capture.pcap -Y "ntlmssp.messagetype == 0x00000003" -T fields \
  -e ntlmssp.ntlmv2_response.ntproofstr \
  -e ntlmssp.auth.username
```

**步骤 2：用 hashcat 破解**
```bash
hashcat -m 5600 ntlmv2_hash.txt wordlist.txt
```

**步骤 3：推导 SMB 3.1.1 会话密钥（Python）**
```python
from Cryptodome.Cipher import AES, ARC4
from Cryptodome.Hash import MD4
import hmac, hashlib

def SP800_108_Counter_KDF(Ki, Label, Context, L):
    n = (L // 256) + 1
    result = b''
    for i in range(1, n + 1):
        data = i.to_bytes(4, 'big') + Label + b'\x00' + Context + L.to_bytes(4, 'big')
        result += hmac.new(Ki, data, hashlib.sha256).digest()
    return result[:L // 8]

# Compute session key
nt_hash = MD4.new(password.encode('utf-16le')).digest()
response_key = hmac.new(nt_hash, (user.upper() + domain.upper()).encode('utf-16le'), hashlib.md5).digest()
key_exchange_key = hmac.new(response_key, ntproofstr, hashlib.md5).digest()
session_key = ARC4.new(key_exchange_key).encrypt(encrypted_session_key)

# Derive encryption keys
c2s_key = SP800_108_Counter_KDF(session_key, b"SMBC2SCipherKey\x00", preauth_hash, 128)
s2c_key = SP800_108_Counter_KDF(session_key, b"SMBS2CCipherKey\x00", preauth_hash, 128)
```

**步骤 4：解密（AES-128-GCM）**
```python
def decrypt_smb311(transform_data, key):
    signature = transform_data[4:20]
    nonce = transform_data[20:32]
    aad = transform_data[20:52]
    encrypted = transform_data[52:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(encrypted, signature)
```

---

## 5G/NR 协议分析

**Wireshark 配置：**
- 启用：NAS-5GS、RLC-NR、PDCP-NR、MAC-NR

**5G 中的 SMS（3GPP TS 23.040）：**

| IEI | 格式 |
|-----|--------|
| 0x0c | iMelody（铃声） |
| 0x0e | Large Animation（16×16） |
| 0x18 | WVG（矢量图形） |

**iMelody 转摩尔斯电码：**
- 类似 `c4c4c4r2` 的音符编码点/划

---

## 邮件头部

- 检查路由信息
- 寻找编码的附件（base64）
- MIME 边界可能隐藏数据

---

## USB HID 速记/和弦 PCAP（UTCTF 2024）

**模式（Gibberish）：** 同时按下多个按键的 USB 键盘 PCAP = 速记和弦输入。

**检测：** 中断传输中同时出现多个 USB HID 按键（一次 6 个以上）。这不是常规打字。

**解码流程：**
1. 从 PCAP 中提取 HID 报告
2. 检测同时按键状态（同一报告中出现多个 keycode）
3. 将和弦映射到 Plover 速记词典
4. 安装 Plover，使用其词典进行翻译

```bash
# Extract USB HID data
tshark -r capture.pcap -Y "usb.transfer_type == 1" -T fields -e usb.capdata
```

---

## UDP 中的 BCD 编码（VuwCTF 2025）

**模式（1.5x-engineer）：** "1.5x" 暗示了编码比例。

**BCD（Binary-Coded Decimal，二进制编码的十进制）：** 每个半字节（4 bit）编码一个十进制数字（0-9）。每字节可存两位数字，而 ASCII 十进制每字节仅存一位 → BCD 的密度是 ASCII 十进制的 2 倍。"1.5x" 这一名称指的是该题特有的分帧方式：3 个 BCD 字节编码 6 位数字，这 6 位数字又表示 2 个 ASCII 字节（3:2 比例）。

**解码：**
```python
def bcd_decode(data):
    result = ''
    for byte in data:
        high = (byte >> 4) & 0x0F
        low = byte & 0x0F
        result += f'{high}{low}'
    return result

# UDP sessions differentiated by first byte
# Session 1 = BCD-encoded ASCII metadata with flag
# Session 2 = encrypted DOCX
```

**经验：** 题目名称往往会暗示编码比例或技术手段。

---

## PCAP 中的 HTTP 文件上传外传（MetaCTF 2026）

**模式（Dead Drop）：** 小型 PCAP，其中的 TCP 流包含 HTTP 流量。外传数据通过 multipart 表单 POST 以文件形式上传。

**快速初步分析：**
```bash
# Count packets and protocols
tshark -r capture.pcap -q -z io,phs

# List HTTP requests
tshark -r capture.pcap -Y "http.request" -T fields -e http.request.method -e http.request.uri -e http.host

# Export all HTTP objects (files transferred)
tshark -r capture.pcap --export-objects http,/tmp/http_objects
ls -la /tmp/http_objects/

# Follow specific TCP streams
tshark -r capture.pcap -q -z "follow,tcp,ascii,0"
tshark -r capture.pcap -q -z "follow,tcp,ascii,1"
```

**提取流程：**
1. 导出 HTTP 对象——上传的文件会被自动提取
2. 检查是否存在 multipart form-data POST 请求（文件上传）
3. 寻找异常的 User-Agent 字符串（例如 `DeadDropBot/1.0`），这通常表明是自动化外传
4. 提取出的文件可能是图像（PNG/JPEG），其中以视觉方式渲染了 flag 文本——打开并检查

**外传的关键指示特征：**
- 向 `/upload` 端点发送 POST
- 非标准的 User-Agent 字符串
- 数据包数量很少但包含文件传输
- "死信箱"（dead drop）模式：攻击者将文件上传到 Web 服务器以便稍后取回

**经验：** 在深入的数据包分析之前，始终先用 `--export-objects` 提取传输的文件。flag 通常就在被外传的文件本身之中。

---

## 从 Coredump 中提取 TLS 主密钥（PlaidCTF 2014）

**模式：** 给定包含 HTTPS 流量的 PCAP 以及来自服务器/客户端进程的 coredump，从 OpenSSL 的内存会话结构中提取 TLS 主密钥以解密流量。

**提取流程：**

1. 在 Wireshark 的握手中找到 TLS Session ID（在 ClientHello/ServerHello 中以明文可见）
2. 在 coredump 中搜索该会话 ID 字节：
```bash
# Search for session ID in coredump
grep -c '\x19\xAB\x5E\xDC\x02\xF0\x97\xD5' corefile
hexdump -C corefile | grep --before=5 '19 ab 5e dc'
```

3. 在 OpenSSL 的 `ssl_session_st` 中，`master_key[48]` 紧邻存储在 `session_id[32]` 之前。读取匹配到会话 ID 位置之前的 48 个字节。

4. 创建 Wireshark 预主密钥日志文件：
```text
RSA Session-ID:<hex_session_id> Master-Key:<hex_master_key>
```

5. 在 Wireshark 中加载：Edit → Preferences → Protocols → TLS → (Pre-)Master-Secret log filename

**关键洞察：** OpenSSL 将 `master_key[48]` 直接存放在 `session_id[32]` 之前（位于 `ssl_session_st` 中）。在 coredump 中搜索（来自 TLS 握手的）会话 ID，然后读取其之前的 48 个字节。该方法适用于 coredump、内存转储以及 Volatility 内存提取结果。

---

## 从 HTTP 传输中重组分卷归档（ASIS CTF Finals 2013）

**模式：** PCAP 中包含多个以 MD5 哈希命名的 HTTP 文件传输，除一个较小的文件外其余大小均相同。这些文件是分卷归档（例如 7z）的分片，必须按顺序重组。另一条独立的 TCP 流包含一段带有归档密码的聊天对话。

**识别：**
- 多个大小一致的 HTTP 传输文件（例如 61440 字节）以及一个较小的末尾分片
- 第一个文件带有归档魔数（例如 `7z` 文件头 `37 7A BC AF 27 1C`）
- 使用掩护流量和多个端口来掩盖传输
- PCAP 中的 Apache 目录列表提供了文件修改时间戳

**重组流程：**

1. 提取所有 HTTP 对象并识别分片：
```bash
# Export HTTP objects
tshark -r capture.pcap --export-objects http,/tmp/http_objects
ls -la /tmp/http_objects/

# Check first file for archive magic number
xxd /tmp/http_objects/d33cf9e6230f3b8e5a0c91a0514ab476 | head -1
# 00000000: 377a bcaf 271c ...  → 7z archive header
```

2. 根据 PCAP 中 Apache 目录列表的时间戳确定分片顺序：
```bash
# Extract the directory listing page
tshark -r capture.pcap -Y "http.response and http.content_type contains html" \
  -T fields -e http.file_data | head -1
# Parse modification timestamps from the HTML table, sort chronologically
```

3. 按时间戳顺序拼接分片：
```bash
# Order files by modification timestamp (earliest first, smallest file last)
cat d33cf9e6230f3b8e5a0c91a0514ab476 \
    57f18f111f47eb9f7b5cdf5bd45144b0 \
    1e13be50f05092e2a4e79b321c8450d4 \
    ... \
    c68cc0718b8b85e62c8a671f7c81e80a > archive.7z
```

4. 从 TCP 会话流中提取密码：
```bash
# Follow TCP streams to find chat with key exchange
tshark -r capture.pcap -q -z "follow,tcp,ascii,0"
# Look for "secret key" / "part N" messages, concatenate all parts
```

5. 使用恢复的密码解压：
```bash
7z x archive.7z -p"M)m5s6S^[>@#Q3+10PD.KE#cyPsvqH"
```

**关键洞察：** 当 PCAP 中包含许多大小相同的文件传输时，应考虑分卷归档。分片顺序并非下载顺序——在 PCAP 中寻找 Apache/nginx 目录列表页面，其修改时间戳提供了正确的重组顺序。最小的文件是末尾分片。

---

## 从 PCAP 解密 WPA/WEP WiFi（DefCamp CTF 2016）

若通过暴力破解恢复或已知 WEP/WPA 密钥，则可以解密以 pcapng 格式捕获的 WiFi 流量。

```bash
# Step 1: Identify encrypted WiFi networks in capture
aircrack-ng capture.pcapng

# Step 2: Crack WEP key (PTW attack or brute force)
aircrack-ng -a 1 capture.pcapng                    # PTW attack (fast)
aircrack-ng -a 1 -w wordlist.txt capture.pcapng     # dictionary attack

# Step 3: Crack WPA/WPA2 key
aircrack-ng -a 2 -w rockyou.txt capture.pcapng

# Step 4: Decrypt traffic with recovered key
airdecap-ng -w "recovered_key" capture.pcapng       # WEP
airdecap-ng -p "passphrase" -e "SSID" capture.pcapng # WPA

# Step 5: Analyze decrypted traffic
# Output: capture-dec.pcapng (decrypted packets)
wireshark capture-dec.pcapng

# Alternative: decrypt directly in Wireshark
# Edit > Preferences > Protocols > IEEE 802.11
# Add decryption key (WEP/WPA-PWD/WPA-PSK)

# Look for: HTTP traffic, IPP (printing), FTP, unencrypted protocols
# Multiple password changes may require multiple decryption passes
```

**关键洞察：** WiFi CTF 题目往往在整段捕获中多次更换加密密钥。先解密，在解密出的流量中寻找关于下一个密码的提示，然后再解密下一段。检查 Internet Printing Protocol（IPP）流中的 job-name 字段是否包含 flag。

---

## 使用 pcapfix 修复损坏的 PCAP（CSAW CTF 2016）

损坏的数据包捕获文件可以修复，使其能在 Wireshark 中打开。

```bash
# Install pcapfix
# apt install pcapfix  (or brew install pcapfix)

# Repair corrupted pcap/pcapng file
pcapfix -d corrupted.pcap        # basic repair with verbose output
pcapfix -d corrupted.pcapng      # also handles pcapng format

# Output: fixed_corrupted.pcap (repaired file)

# Common corruption types pcapfix handles:
# - Broken file header (magic bytes)
# - Truncated packets
# - Invalid packet lengths
# - Missing packet headers
# - Wrong byte order
# - Damaged section headers (pcapng)

# If pcapfix fails, try manual repair:
python3 -c "
import struct
with open('corrupted.pcap', 'rb') as f:
    data = bytearray(f.read())

# Fix pcap magic bytes (0xa1b2c3d4 for microsecond, 0xa1b23c4d for nanosecond)
data[0:4] = struct.pack('<I', 0xa1b2c3d4)

# Fix version (2.4)
data[4:6] = struct.pack('<H', 2)
data[6:8] = struct.pack('<H', 4)

with open('fixed.pcap', 'wb') as f:
    f.write(data)
"

# Then open in Wireshark
wireshark fixed_corrupted.pcap
```

**关键洞察：** 损坏的 PCAP 在取证 CTF 题目中很常见。始终先尝试 `pcapfix`——它能自动处理大多数损坏情况。手动修复时，pcap 头为 24 字节：magic(4) + version(4) + timezone(4) + sigfigs(4) + snaplen(4) + linktype(4)。

---

## 从 PCAP 解密 SAP Dialog 协议（GreHack CTF 2016）

网络捕获中的 SAP Dialog 帧可以在 Windows 上使用 Cain and Abel 解密。

```bash
# SAP Dialog protocol uses weak obfuscation (not true encryption)
# Step 1: Open PCAP in Wireshark to identify SAP traffic
# Filter: sap or tcp.port == 3200

# Step 2: Use Cain and Abel (Windows tool) for decryption
# - Import PCAP into Cain's Sniffer tab
# - Select SAP Dialog entries
# - Right-click > View to decrypt frames
# - Search with Ctrl+F for keywords (flag, key, password)

# Alternative: Use SAP Dissector plugin for Wireshark
# - Install: apt install wireshark-plugin-sap (if available)
# - Or: https://github.com/SecureAuthCorp/SAP-Dissection-plug-in-for-Wireshark

# Manual approach using pysap:
# pip install pysap
from pysap import SAPDiag
# Parse SAP Dialog packets from PCAP
```

**关键洞察：** SAP Dialog 协议的“加密”只是简单的混淆，很容易逆向还原。Cain and Abel（Windows）内置了 SAP Dialog 解密功能。在 Linux 上可使用 pysap 或 SAP 的 Wireshark 解析器插件。

---

---

## 通过二进制响应探测的 DNS 外传 Oracle（ASIS CTF Finals 2017）

向带有二进制字符串前缀的子域发起 DNS 查询可充当 oracle：当前缀与 flag 比特匹配时服务器返回 NOERROR，否则返回 NXDOMAIN。逐步构建该二进制字符串——每次添加一个 bit 并测试哪个值会返回 NOERROR——以此逐 bit 重建 flag。

```python
import dns.resolver

flag_bits = ""
flag_len = 40  # adjust based on expected flag length in chars

for i in range(flag_len * 8):
    for bit in ['0', '1']:
        try:
            dns.resolver.resolve(f"{flag_bits}{bit}.target.com", 'A')
            flag_bits += bit
            break
        except dns.resolver.NXDOMAIN:
            continue

# Convert bit string to ASCII
flag = ''.join(chr(int(flag_bits[i:i+8], 2)) for i in range(0, len(flag_bits), 8))
print(flag)
```

**关键洞察：** DNS 的 NOERROR 与 NXDOMAIN 之差充当二进制 oracle，每次查询泄露一个 bit——适用于任何基于 DNS 的隐蔽信道。每次查询测试某个候选前缀是否正确，从而允许 O(n) 的重建，其中 n 为 flag 的比特数。

---

## ICMP Echo 载荷长度作为隐蔽信道（TokyoWesterns CTF 4th 2018）

**模式：** 一份 PCAP 包含一串 ICMP echo-request 数据包。载荷字节看起来是随机的，但每个载荷的*长度*是一个可打印 ASCII 字符——发送方对每个字符使用 `ping -s <len>` 将 flag 走私过任何内容级 IDS。内容检查发现不了任何东西；只有每个数据包的长度字段承载了数据。

**提取：**
```python
from scapy.all import rdpcap, ICMP

pkts = rdpcap('capture.pcap')
flag = ''.join(
    chr(len(p[ICMP].payload))
    for p in pkts
    if ICMP in p and p[ICMP].type == 8   # echo-request
)
print(flag)
```

**关键洞察：** 发送方可影响的任何元数据字段（数据包长度、TTL、IPID、TCP 窗口大小、DNS QNAME 长度、HTTP 请求顺序）都是潜在的隐蔽信道。在分析载荷内容之前，先绘制逐包元数据分布——直方图只落在可打印 ASCII 范围内的值是明显的线索。可结合 `tshark -T fields -e icmp.data_len` 从大型 PCAP 中快速提取。

**参考：** TokyoWesterns CTF 4th 2018 — writeup 10866

另见：[network-advanced.md](network-advanced.md)，其中包含高级网络取证技术（包间隔时间编码、USB HID 鼠标/笔绘图恢复、NTLMv2 哈希破解、TCP flag 隐蔽信道、DNS 隐写、带 XOR 的多层 PCAP、Brotli 解压炸弹接缝分析、SMB RID 回收、Timeroasting MS-SNTP）。
