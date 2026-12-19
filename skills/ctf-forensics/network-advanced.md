# CTF Forensics - 网络（高级）

关于 USB/HID/蓝牙外设捕获分析（鼠标/手写笔绘图恢复、键盘扫描码、LED 摩尔斯外传、RFCOMM 重组），请参见 [peripheral-capture.md](peripheral-capture.md)。基础网络取证请参见 [network.md](network.md)。

## 目录
- [基于数据包间隔计时的编码 (EHAX 2026)](#packet-interval-timing-based-encoding-ehax-2026)
- [从 PCAP 破解 NTLMv2 哈希 (Pragyan 2026)](#ntlmv2-hash-cracking-from-pcap-pragyan-2026)
- [TCP Flag 隐蔽信道 (BearCatCTF 2026)](#tcp-flag-covert-channel-bearcatctf-2026)
- [DNS 查询名末字节隐写 (UTCTF 2026)](#dns-query-name-last-byte-steganography-utctf-2026)
  - [DNS 尾部字节二进制编码 (UTCTF 2026)](#dns-trailing-byte-binary-encoding-utctf-2026)
- [多层 PCAP 与 XOR + ZIP (UTCTF 2026)](#multi-layer-pcap-with-xor--zip-utctf-2026)
- [Brotli 解压炸弹接缝分析 (BearCatCTF 2026)](#brotli-decompression-bomb-seam-analysis-bearcatctf-2026)
- [通过 LSARPC 进行 SMB RID 循环枚举 (Midnight 2026)](#smb-rid-recycling-via-lsarpc-midnight-2026)
- [Timeroasting / MS-SNTP 哈希提取 (Midnight 2026)](#timeroasting--ms-sntp-hash-extraction-midnight-2026)
- [带有字节旋转的 ICMP 负载隐写 (HackIM 2016)](#icmp-payload-steganography-with-byte-rotation-hackim-2016)
- [通过校验和验证重建数据包 (Break In 2016)](#packet-reconstruction-via-checksum-validation-break-in-2016)
- [从 DNS PCAP 重组 dnscat2 流量 (BSidesSF 2017)](#dnscat2-traffic-reassembly-from-dns-pcap-bsidessf-2017)
- [包含隐藏页面的未引用 PDF 对象 (SharifCTF 7 2016)](#unreferenced-pdf-objects-with-hidden-pages-sharifctf-7-2016)
- [通过提取的 PKCS12 密钥解密 RDP 会话 (HITB 2017)](#rdp-session-decryption-via-extracted-pkcs12-key-hitb-2017)
- [RADIUS 共享密钥破解 (UConn CyberSEED 2017)](#radius-shared-secret-cracking-uconn-cyberseed-2017)
- [在 Shellcode PCAP 中识别 RC4 流 (CODE BLUE 2017)](#rc4-stream-identification-in-shellcode-pcap-code-blue-2017)
- [ICMP Ping 时延隐蔽信道 (DefCamp 2018)](#icmp-ping-time-delay-covert-channel-defcamp-2018)

---

## 基于数据包间隔计时的编码 (EHAX 2026)

**模式（Breathing Void）：** 包含数百万个数据包的大型 PCAPNG，但只有一个接口上的几百个包携带数据。信号存在于相同数据包之间的**时间间隔**中，而非其内容。

**识别：** 题目提到 "breathing"、"void"、"silence" 或 timing。PCAP 有许多接口，但只有一个接口有有趣的流量。数据包完全相同，但以两种不同的间隔分布。

**解码流程：**
```python
from scapy.all import rdpcap

packets = rdpcap('challenge.pcapng')

# 1. Filter to the right interface (e.g., interface 2)
# tshark: tshark -r challenge.pcapng -Y "frame.interface_id == 2" -T fields -e frame.time_epoch

# 2. Compute inter-packet intervals
times = [float(pkt.time) for pkt in packets if pkt.sniffed_on == 'interface_2']
intervals = [times[i+1] - times[i] for i in range(len(times)-1)]

# 3. Identify binary mapping (two distinct interval values)
# E.g., 10ms → 0, 100ms → 1 (threshold at ~50ms)
threshold = 0.05  # 50ms
bits = [0 if dt < threshold else 1 for dt in intervals]

# 4. May need to prepend a leading 0 bit (first interval has no predecessor)
bits = [0] + bits

# 5. Convert bits to bytes (MSB-first)
data = bytes(int(''.join(str(b) for b in bits[i:i+8]), 2)
             for i in range(0, len(bits) - 7, 8))
print(data.decode(errors='replace'))
```

**关键洞察：** 当相同的数据包出现在单个接口上且实际只有两种间隔值时，几乎可以确定是通过计时进行的二进制编码。内容是噪声 — 信号在间隔中。先按接口过滤并统计唯一间隔值。

**规模提示：** 大型 PCAP（数百万个包）通常将信号藏在极小的一部分中。用 `tshark -q -z io,phs` 进行初筛，找出数据包最少的接口 — 它很可能就是数据载体。

---

## 从 PCAP 破解 NTLMv2 哈希 (Pragyan 2026)

**模式（$whoami）：** 数据包捕获中的 SMB2 认证。

**提取：** 从 NTLMSSP_AUTH 数据包中提取：server challenge、NTProofStr 和 blob。

**使用已知密码格式暴力破解：**
```python
import hashlib, hmac
from Crypto.Hash import MD4

def try_password(password, username, domain, server_challenge, blob, expected_proof):
    nt_hash = MD4.new(password.encode('utf-16-le')).digest()
    identity = (username.upper() + domain).encode('utf-16-le')
    ntlmv2_hash = hmac.new(nt_hash, identity, hashlib.md5).digest()
    proof = hmac.new(ntlmv2_hash, server_challenge + blob, hashlib.md5).digest()
    return proof == expected_proof
```

---

## TCP Flag 隐蔽信道 (BearCatCTF 2026)

**模式（pCapsized）：** 带有混乱 flag 组合的可疑 TCP 数据包（FIN+SYN、SYN+RST+PSH+URG 等）。6 个 TCP flag 位编码 base64 字符。

**解码：**
```python
from scapy.all import rdpcap, TCP

pkts = rdpcap('capture.pcap')
suspicious = [p for p in pkts if TCP in p and p[TCP].dport == 5748]

# Map 6-bit flag value to base64 alphabet
b64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
encoded = ''.join(b64[p[TCP].flags & 0x3F] for p in suspicious)

import base64
flag = base64.b64decode(encoded).decode()
```

**关键洞察：** TCP 有 6 个标准 flag 位（FIN、SYN、RST、PSH、ACK、URG）= 值 0-63，与 base64 字母表完全对应。在看似正常的数据包上出现不寻常的 flag 组合表明使用了隐蔽信道。按目的端口或源 IP 过滤以隔离信道。

**检测：** 具有无意义 flag 组合的数据包（例如同时 FIN+SYN）。一致的目的端口。数据包数量为 4 的倍数（base64 对齐）。

---

## DNS 查询名末字节隐写 (UTCTF 2026)

**模式（Last Byte Standing）：** 包含 DNS 查询的 PCAP，数据编码在每个查询名称的最后一个字节中。

**识别：** 大量针对不寻常或顺序子域名的 DNS 查询。有意义的数据并不在查询名称本身，而在每个名称的最后一个字节/字符中。

**解码流程：**
```python
from scapy.all import rdpcap, DNS, DNSQR

packets = rdpcap('last-byte-standing.pcap')

data = []
for pkt in packets:
    if pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname.decode(errors='replace').rstrip('.')
        if qname:
            data.append(qname[-1])  # Last character of query name

# Reconstruct message from last bytes
message = ''.join(data)
print(message)
# May need additional decoding (hex, base64, etc.)
```

**变体：**
- 每个子域名标签的最后一个字节（按 `.` 分割）
- 特定字符位置（第一个、第 N 个、最后一个）
- 跨多个查询的十六进制编码字节
- 作为 base32/base64 块的子域名标签（DNS tunneling）
- **DNS 问题结构之后的尾部字节**（见下文）

**关键洞察：** DNS 外传通常将数据隐藏在查询名称中。当查询看起来随机但遵循某种模式时，提取特定字符位置。"最后一个字节"模式简单但有效 — 每个查询为消息贡献一个字节。

**检测：** 对单个域名的大量 DNS 查询、没有合法用途的查询、顺序或模式化的子域名。

### DNS 尾部字节二进制编码 (UTCTF 2026)

**模式（Last Byte Standing 变体）：** 每个 DNS 查询数据包在标准 DNS 问题结构之后（在 null 终止符 + Type A + Class IN 字段之后）附加了一个额外字节。该额外字节是 `0x30`（'0'）或 `0x31`（'1'），每个数据包编码一位。

**解码流程：**
```python
from scapy.all import rdpcap, DNS, DNSQR, Raw

packets = rdpcap('challenge.pcap')

bits = []
for pkt in packets:
    if pkt.haslayer(DNSQR):
        # Get raw DNS payload
        raw = bytes(pkt[DNS])
        # Standard DNS question ends at: header(12) + qname + null(1) + type(2) + class(2)
        qname = pkt[DNSQR].qname
        expected_len = 12 + len(qname) + 1 + 2 + 2  # +1 for leading length byte
        if len(raw) > expected_len:
            trailing = raw[expected_len:]
            for b in trailing:
                bits.append(chr(b))  # '0' or '1'

# Convert bit string to ASCII (MSB-first, 8-bit chunks)
bitstring = ''.join(bits)
flag = ''.join(chr(int(bitstring[i:i+8], 2)) for i in range(0, len(bitstring) - 7, 8))
print(flag)
```

**关键洞察：** 数据并不隐藏在 DNS 查询名称中，而是隐藏在问题记录之后填充数据包的额外字节中。Wireshark 十六进制检查会揭示非标准的数据包长度。每个尾部字节代表 ASCII '0' 或 '1'，形成可解码为 flag 的二进制流。

**检测：** DNS 数据包比其查询名称预期的大小略大。十六进制转储在 Class IN 字段之后显示 `0x30`/`0x31` 字节（`00 01`）。所有数据包的查询域名一致。

---

## 多层 PCAP 与 XOR + ZIP (UTCTF 2026)

**模式（Half Awake）：** 包含多个隐藏数据的协议层的 PCAP。需要协议感知的提取、使用带内找到的密钥进行 XOR 解密，以及合并并行数据流。

**详细流程：**

1. **检查 HTTP 流**以寻找指令或提示（例如 "mDNS names are hints"、"Not every TCP blob is what it pretends to be"）
2. **识别伪协议流：** 标记为 TLS 的 TCP 流实际上可能包含原始 ZIP 文件（PK 魔数字节 `50 4b`）。检查可疑流的原始十六进制
3. **从 mDNS 提取 XOR 密钥：** 寻找包含 XOR 密钥的 mDNS TXT 记录（例如 `key.version.local`）
4. 使用 mDNS 密钥对提取的数据进行 **XOR 解密**
5. **合并并行数据集**，以可打印性作为选择器

```python
import string
from scapy.all import rdpcap, Raw, DNS, DNSRR

packets = rdpcap('half-awake.pcap')

# 1. Extract XOR key from mDNS TXT record
xor_key = None
for pkt in packets:
    if pkt.haslayer(DNSRR):
        rr = pkt[DNSRR]
        if b'key' in rr.rrname.lower():
            xor_key = int(rr.rdata, 16)  # e.g., 0xb7

# 2. Extract fake TLS stream (look for PK header in raw TCP data)
# Use Wireshark: tcp.stream eq N → Export raw bytes
# Or extract with scapy by filtering the right stream

# 3. XOR-decrypt two datasets from ZIP contents
def xor_decrypt(data, key):
    return bytes(b ^ key for b in data)

p1 = xor_decrypt(stage1_data, xor_key)
p2 = xor_decrypt(stage2_data, xor_key)

# 4. Merge using printability: take the printable character from each position
flag = ''.join(
    chr(p1[i]) if chr(p1[i]) in string.printable and chr(p1[i]).isprintable()
    else chr(p2[i])
    for i in range(len(p1))
)
print(flag)
```

**关键洞察：** 当 PCAP 包含两个等长的 XOR 解码字节数组，且单独任何一个都无法产生可读文本时，以可打印性作为选择器逐字符合并它们 — 取每个位置上可打印的 ASCII 字符。XOR 密钥通常隐藏于 mDNS TXT 记录之类的带内协议中，而不需要暴力破解。

**指示特征：**
- 带有元指令的 HTTP 流（"not every TCP blob is what it pretends to be"）
- 协议解析不匹配的 TCP 流（Wireshark 显示 TLS，但原始字节包含 PK/ZIP 头）
- 针对可疑服务名的 mDNS 查询（例如 `key.version.local`）
- 提取的归档中有两个长度相同的数据文件

---

## Brotli 解压炸弹接缝分析 (BearCatCTF 2026)

**模式（Cursed Map）：** 通过 HTTP 下载的文件解压后达到数 GB（解压炸弹）。flag 被夹在两半炸弹之间、压缩数据的接缝处。

**识别：** 压缩数据显示重复的块模式（例如 105 字节周期）。其中一个块打破了模式 — flag 就在这个不连续处。

```python
import brotli

with open('flag.txt.br', 'rb') as f:
    data = f.read()

# Find the repeating block size
block_size = 105  # Determined by comparing adjacent blocks
for i in range(0, len(data) - block_size, block_size):
    if data[i:i+block_size] != data[i+block_size:i+2*block_size]:
        seam_offset = i + block_size
        break

# Decompress only the anomalous block
dec = brotli.Decompressor()
result = dec.process(data[seam_offset:seam_offset+block_size])
# Flag is in the decompressed output
```

**关键洞察：** 解压炸弹使用高度重复的压缩数据。flag 打破了这种重复性，在压缩流中产生可检测的异常。比较相邻的固定大小块以找到不连续处，然后只解压该区域 — 无需解压整个数 GB 的输出。

**检测：** 压缩比极高的文件（MB → GB）、HTTP Content-Encoding: br，或文件被识别为 Brotli。工具在尝试解压时挂起或 OOM。

---

## 通过 LSARPC 进行 SMB RID 循环枚举 (Midnight 2026)

**模式（UntilTime）：** 包含 SMB2 认证及随后通过 `\pipe\lsarpc` 进行 RPC 调用的 PCAP。攻击者通过 LSARPC 函数遍历 RID（相对标识符）来枚举 Active Directory 账户。

**识别：** SMB2 会话建立包含多次认证尝试（null session、Guest、随机用户名），随后 RPC 绑定到 LSARPC，并重复调用 `LsaLookupSids`，RID 递增。

**Wireshark 分析：**
```bash
# Filter SMB2 authentication attempts from attacker IP
tshark -r capture.pcapng -Y "ip.src == 198.51.100.16 && smb2.cmd == 1"

# Look for LSARPC RPC calls
tshark -r capture.pcapng -Y "dcerpc.cn_bind_to_str contains lsarpc"
```

**RPC 调用序列：**
1. `LsaOpenPolicy` — 在目标上打开策略句柄
2. `LsaQueryInformationPolicy` — 提取域 SID（例如 `S-1-5-21-...`）
3. `LsaLookupSids` — 通过遍历 RID（1000、1001、1002、...）将 SID 解析为账户名

**关键洞察：** Guest 账户认证（通常默认启用）授予足够的访问权限，可通过 LSARPC 枚举域账户。攻击者通过在域 SID 后追加递增的 RID 构造 SID，并对每个 SID 调用 `LsaLookupSids`。有效账户返回其名称；无效 RID 返回错误。该技术被称为 **RID cycling** 或 **RID brute-forcing**。

**检测指标：**
- 多次带有连续 RID 的 `LsaLookupSids` 请求
- Guest 认证成功后建立 RPC 管道连接
- 来自单一来源的大量 LSARPC 流量

---

## Timeroasting / MS-SNTP 哈希提取 (Midnight 2026)

**模式（UntilTime）：** 通过 RID recycling 枚举有效的机器账户 RID 后，攻击者使用这些 RID 发送 NTP 请求，从域控制器的 MS-SNTP 响应中提取 HMAC-MD5 认证材料。

**背景：** Microsoft 的 MS-SNTP 在 Active Directory 环境中为标准 NTP 扩展了 Netlogon 认证。客户端将域 RID 放入 NTP 的 `Key Identifier` 字段（4 字节，小端）。域控制器以由机器账户 NTLM 哈希派生的 HMAC-MD5 签名响应 — 从而泄漏可破解的认证材料。

**Wireshark 提取：**
```bash
# Count attacker NTP requests (requests carry the RID but no HMAC — nothing to crack here)
tshark -r capture.pcapng -Y "ntp && ip.src == 198.51.100.16" | wc -l

# Extract DC responses for the parser below (48B salt + 4B KeyID + 16B HMAC = 68B payload)
# <DC_IP> = domain controller address (responses come FROM the DC)
tshark -r capture.pcapng -Y "ntp && ip.src == <DC_IP>" -T fields -e udp.payload
```

**将 Key Identifier 转换为 RID：**
```bash
# NTP Key Identifier is 4 bytes, little-endian
echo "<key_id_hex>" | sed 's/\(..\)/\1 /g' | awk '{print "0x"$4$3$2$1}' | xargs printf "%d\n"
```

**NTP 响应负载结构（68 字节）：**

| 偏移 | 长度 | 字段 |
|--------|--------|-------|
| 0-47 | 48 | Salt（NTP 头 + 扩展） |
| 48-51 | 4 | Key Identifier（RID，小端） |
| 52-67 | 16 | HMAC-MD5 crypto-checksum |

**为 Hashcat 重构哈希（mode 31300）：**
```python
import sys
from struct import unpack

def to_hashcat_form(hex_payload):
    data = bytes.fromhex(hex_payload.strip())
    salt = data[:48]
    rid = unpack('<I', data[-20:-16])[0]
    md5hash = data[-16:]
    return f"{rid}:$sntp-ms${md5hash.hex()}${salt.hex()}"

if len(sys.argv) != 2:
    print("Usage: python sntp_to_hashcat.py <hex_payload>")
    sys.exit(1)

print(to_hashcat_form(sys.argv[1]))
```

**使用 Hashcat 破解：**
```bash
# Mode 31300 = MS-SNTP (Timeroasting)
hashcat -m 31300 -a 0 -O hashes.txt rockyou.txt --username
```

**示例哈希格式：**
```text
1108:$sntp-ms$d7d0422d66705c6189c1d20aed76baa4$1c0111e900000000000a09314c4f434ced4c979d652b89f1e1b8428bffbfcd0aed4ca3bbb1338716ed4ca3bbb133cf3a
```

**关键洞察：** 来自域控制器的 MS-SNTP 响应会泄漏与机器账户 NTLM 哈希绑定的 HMAC-MD5 认证材料。与 Kerberoasting（针对服务账户）不同，Timeroasting 针对**机器账户**，其密码通常较弱或可预测（例如小写主机名）。任何有效的 RID 都能触发响应 — 除了能访问 DC 的 NTP 服务（UDP 123）的网络访问权限外，不需要任何特殊权限。

**完整攻击链：**
1. 以 Guest 身份认证 SMB
2. 通过 LSARPC RID recycling 枚举有效 RID
3. 使用发现的 RID 发送 MS-SNTP 请求
4. 从 NTP 响应中提取 HMAC-MD5 哈希
5. 使用 Hashcat mode 31300 离线破解

---

## 带有字节旋转的 ICMP 负载隐写 (HackIM 2016)

数据隐藏在 ICMP echo request/reply 负载中，采用字节级旋转编码：

```python
from scapy.all import rdpcap, ICMP

packets = rdpcap('challenge.pcap')
icmp_data = b''
for pkt in packets:
    if pkt.haslayer(ICMP) and pkt[ICMP].type == 8:  # Echo request
        icmp_data += bytes(pkt[ICMP].payload)

# Apply byte rotation (Caesar cipher on bytes)
SHIFT = 42
decoded = bytes((b - SHIFT) % 256 for b in icmp_data)

# Result may be base64-encoded
import base64
plaintext = base64.b64decode(decoded)
```

**关键洞察：** ICMP 负载常被关注 TCP/UDP 的分析人员忽略。检查 ICMP 数据包中非标准的负载大小或非零数据。常见编码层：字节旋转 -> base64 -> shell 命令。

---

## 通过校验和验证重建数据包 (Break In 2016)

通过使用协议校验和作为验证来重建损坏/不完整的数据包：

1. 通过数据包结构分析（Ethernet、IP、TCP 头）**识别缺失字节**
2. **暴力尝试缺失值**并根据以下内容验证：
   - IP 头校验和（16 位反码和）
   - TCP 校验和（包含伪首部）
3. 从重建的负载中**提取数据**

```python
import struct

def ip_checksum(header_bytes):
    """Compute IP header checksum"""
    words = struct.unpack('!' + 'H' * (len(header_bytes) // 2), header_bytes)
    s = sum(words)
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

# Brute-force missing byte to match expected checksum
for candidate in range(256):
    header = header_template[:missing_offset] + bytes([candidate]) + header_template[missing_offset+1:]
    if ip_checksum(header) == 0:  # Valid checksum sums to 0
        print(f"Missing byte: 0x{candidate:02x}")
```

**关键洞察：** 协议校验和约束了缺失数据。对于单个缺失字节，暴力破解是瞬时的。对于多个缺失字节，利用 TCP 序列号和 MAC/IP 头结构缩小搜索空间。

---

## 从 DNS PCAP 重组 dnscat2 流量 (BSidesSF 2017)

**模式（dnscap）：** 从 DNS pcap 中提取通过 dnscat2 隧道传输的数据。解码 DNS 查询中的 base32 子域名标签，从每个块中剥离 9 字节的 dnscat2 协议头，通过比较连续查询去重重传的数据包，然后重组负载（例如 PNG 图像）。

```python
from scapy.all import rdpcap, DNSQR

packets = rdpcap('capture.pcap')
domain = '.skullseclabs.org.'
prev = None
data = b''

for p in packets:
    if not p.haslayer(DNSQR):
        continue
    qname = p[DNSQR].qname.decode()
    if domain not in qname:
        continue
    # Strip domain, join hex-encoded labels
    labels = qname.replace(domain, '').split('.')
    chunk = bytes.fromhex(''.join(labels))
    chunk = chunk[9:]  # strip 9-byte dnscat2 header
    if chunk == prev:
        continue  # skip retransmission
    prev = chunk
    data += chunk

with open('extracted.png', 'wb') as f:
    f.write(data)
```

**关键洞察：** dnscat2 将数据编码在 DNS 查询子域名标签中（hex 或 base32）。每个查询携带 9 字节头（会话 ID、序列号、确认号）。重传很常见 — 通过比较连续负载去重。重组后的流可能包含可通过魔数识别的文件（PNG、文档）。

---

## 包含隐藏页面的未引用 PDF 对象 (SharifCTF 7 2016)

**模式（Strange PDF）：** PDF 包含未被页面树引用的对象。要揭示隐藏内容：(1) 使用 `qpdf --show-xref` 或文本编辑器检查原始 PDF 对象，(2) 识别未被引用的内容流对象，(3) 修改 Pages 对象中的 `/Kids` 数组以包含隐藏页面引用，(4) 递增 `/Count` 值，(5) 重新渲染 PDF 以显示包含 flag 数据的先前隐藏页面。

```bash
# List all objects in the PDF
qpdf --show-xref suspicious.pdf

# Find pages object and hidden content objects
strings suspicious.pdf | grep -E '/Type /Page|/Contents|/Kids'

# Manual fix: edit PDF to add hidden page references
# Change: /Kids [1 0 R]  ->  /Kids [1 0 R 5 0 R]
# Change: /Count 1  ->  /Count 2
# Rewrite xref table or use qpdf --linearize to fix offsets
qpdf --linearize modified.pdf fixed.pdf
```

**关键洞察：** PDF 查看器仅渲染可从 `/Pages` 树根到达的页面。未被引用的对象不可见，但仍存在于文件中。检查对象交叉引用：任何不在 `/Kids` 中的内容流对象都可能包含隐藏数据。`mutool clean -d` 和 `qpdf --show-object N` 有助于检查单个对象。

---

## 通过提取的 PKCS12 密钥解密 RDP 会话 (HITB 2017)

PCAP 包含通过 UDP 传输的 PKCS12（.p12/.pfx）文件。从 PKCS12 容器中提取私钥，然后将其加载到 Wireshark 中以解密 RDP 会话并恢复传输的数据。

```bash
# Extract private key from PKCS12 (no cert, no passphrase protection)
openssl pkcs12 -in cert.p12 -out key.pem -nocerts -nodes

# In Wireshark: Edit > Preferences > Protocols > TLS > RSA keys list
# Add entry: IP=<rdp_server_ip>, Port=3389, Protocol=tpkt, Key file=key.pem
```

**关键洞察：** 网络捕获中的 PKCS12 文件提供了在 Wireshark 中解密加密 RDP 会话所需的私钥。在 RDP 会话开始之前，查找 .p12/.pfx 文件传输（通常在 UDP 或 FTP 流中）。

---

## RADIUS 共享密钥破解 (UConn CyberSEED 2017)

使用 `radius2john.pl` 从 PCAP 中提取 RADIUS 认证器哈希，用 john 破解共享密钥，然后在 Wireshark 中输入破解出的密钥以解密混淆的密码字段。

```bash
# Extract hash for john
perl radius2john.pl capture.pcap > radius_hash.txt
john radius_hash.txt --wordlist=rockyou.txt

# Wireshark: Edit > Preferences > Protocols > RADIUS > Shared Secret = <cracked_secret>
# RADIUS Access-Request packets will now show decrypted User-Password fields
```

`radius2john.pl` 是 JohnTheRipper jumbo 包的一部分（`src/radius2john.pl`）。

**关键洞察：** RADIUS 使用 MD5(shared_secret + authenticator + password) 混淆密码 — 通过 john 破解共享密钥即可暴露捕获中的所有凭据。共享密钥通常是一个简短的字典单词。

---

## 在 Shellcode PCAP 中识别 RC4 流 (CODE BLUE 2017)

后门发送 32 字节的 `/dev/urandom` 作为 RC4 密钥，然后加密所有后续流量。通过 shellcode 中可见的特征性 256 字节 KSA（Key Scheduling Algorithm）表初始化模式识别 RC4。从 TCP 流的前 32 字节提取密钥并解密其余部分。

```python
from scapy.all import rdpcap, TCP

packets = rdpcap('capture.pcap')
stream = b''
for pkt in packets:
    if TCP in pkt and pkt[TCP].payload:
        stream += bytes(pkt[TCP].payload)

# First 32 bytes = RC4 key (from /dev/urandom)
key = stream[:32]
ciphertext = stream[32:]

# RC4 decryption
def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

plaintext = rc4(key, ciphertext)
```

**关键洞察：** shellcode 中的 RC4 可通过 256 字节置换表初始化循环（KSA）识别。密钥通常是加密数据开始前连接上传输的前 N 个字节。寻找固定长度的初始突发后跟加密流量。

---

另请参见：[network.md](network.md)，了解基础网络取证技术（tcpdump、TLS/SSL 解密、Wireshark、端口扫描、SMB3 解密、凭据提取、5G 协议）。

---

## ICMP Ping 时延隐蔽信道 (DefCamp 2018)

**模式：** 攻击者通过调制服务器的响应时间在 ICMP echo reply 内隐藏外传数据。延迟低于 200 ms 编码 "ignore"（帧），200–1000 ms 编码二进制 `0`，>1000 ms 编码二进制 `1`。通过将每个请求与其回复配对（匹配 `icmp.ident`/`icmp.seq`）并将时间差转换为比特来重建数据。

```python
from scapy.all import rdpcap, ICMP
pkts = rdpcap("broken_tv.pcap")
pairs = {}
for p in pkts:
    if ICMP in p and p[ICMP].type == 8:          # echo request
        pairs[p[ICMP].seq] = p.time
bits = []
for p in pkts:
    if ICMP in p and p[ICMP].type == 0:          # echo reply
        dt = p.time - pairs[p[ICMP].seq]
        if dt < 0.2:                             # <200 ms: filler
            continue
        bits.append("1" if dt > 1.0 else "0")
data = int("".join(bits), 2).to_bytes(len(bits)//8, "big")
print(data)
```

**关键洞察：** ICMP 计时隐蔽信道将连续的延迟分布划分为离散的区间。两个阈值比精确数值更重要：任何呈双峰（"快 vs 慢"）分布且伴有"填充"区域的模式，都能让接收方自同步时钟。通过绘制所有 ICMP 配对的 `reply_time - request_time` 直方图来检测该信道 — 正常流量形成单一高斯分布，隐蔽流量则显示清晰的峰值模式。

**参考：** DefCamp CTF Qualification 2018 — Broken TV，writeup 11415
