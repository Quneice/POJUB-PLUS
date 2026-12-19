# CTF Crypto - 现代密码攻击（第 3 部分）

自定义哈希逆转、CRC 暴力破解、带噪声 RSA 预言机、海绵碰撞、CBC/padding oracle 技巧、SPN 恢复、AES-CFB、三轮 XOR、Unicode 侧信道、SHA-256 基攻击、MAC 伪造、HMAC 位预言机。Blum-Goldwasser、哈希长度扩展、压缩预言机、OFB/HMAC-CRC/DES 弱密钥、SRP、平方攻击、AES-ECB/CBC 预言机、Rabin、PBKDF2 以及 MD5 多碰撞见 [modern-ciphers-2.md](modern-ciphers-2.md)。

## 目录
- [通过已知中间状态逆转自定义哈希状态 (BackdoorCTF 2016)](#custom-hash-state-reversal-via-known-intermediates-backdoorctf-2016)
- [小负载的 CRC32 暴力破解 (BackdoorCTF 2016)](#crc32-brute-force-for-small-payloads-backdoorctf-2016)
- [带事后纠错的带噪声 RSA LSB 预言机 (SharifCTF 7 2016)](#noisy-rsa-lsb-oracle-with-post-hoc-error-correction-sharifctf-7-2016)
- [通过部分状态的中间相遇进行海绵哈希碰撞 (BKP 2017)](#sponge-hash-collision-via-meet-in-the-middle-on-partial-state-bkp-2017)
- [CBC IV 伪造加块截断实现认证绕过 (0CTF 2017)](#cbc-iv-forgery--block-truncation-for-authentication-bypass-0ctf-2017)
- [Padding Oracle 到 CBC 位翻转命令注入 (BSidesSF 2017)](#padding-oracle-to-cbc-bitflip-command-injection-bsidessf-2017)
- [通过 S-box 交集进行 SPN 密码部分密钥恢复 (SharifCTF 7 2016)](#spn-cipher-partial-key-recovery-via-s-box-intersection-sharifctf-7-2016)
- [从时间戳种子的 PRNG 恢复 AES-CFB IV (SHA2017)](#aes-cfb-iv-recovery-from-timestamp-seeded-prng-sha2017)
- [三轮 XOR 协议密钥抵消 (HITB 2017)](#three-round-xor-protocol-key-cancellation-hitb-2017)
- [AES-CBC UnicodeDecodeError 侧信道预言机 (Kaspersky 2017)](#aes-cbc-unicodedecodeerror-side-channel-oracle-kaspersky-2017)
- [用于 XOR 聚合哈希绕过的 SHA-256 基攻击 (34C3 CTF 2017)](#sha-256-basis-attack-for-xor-aggregate-hash-bypass-34c3-ctf-2017)
- [通过带密钥轮换的 XOR 块抵消伪造自定义 MAC (PlaidCTF 2018)](#custom-mac-forgery-via-xor-block-cancellation-with-key-rotation-plaidctf-2018)
- [通过 XOR 加加法运算逐位恢复 HMAC 密钥 (Midnight Sun CTF 2018)](#bit-by-bit-hmac-key-recovery-via-xor-plus-addition-arithmetic-midnight-sun-ctf-2018)
- [从第 2 块已知明文恢复 CBC IV (RITSEC 2018)](#cbc-iv-recovery-from-block-2-known-plaintext-ritsec-2018)
- [基于字符匹配的迭代 SHA-256 计时预言机 (35C3 2018)](#iterated-sha-256-timing-oracle-on-character-match-35c3-2018)
- [从 PCAP 矩阵通过 GF(p) 线性系统恢复 AES 密钥 (35C3 Junior 2018)](#gfp-linear-system-aes-key-recovery-from-pcap-matrix-35c3-junior-2018)
- [带 UTF-8 高字节绕过的 SHA-1 长度扩展 (OTW Advent 2018)](#sha-1-length-extension-with-utf-8-high-byte-bypass-otw-advent-2018)
- [通过 CRT 跨会话立方根恢复 (X-MAS 2018)](#cross-session-cube-root-recovery-via-crt-x-mas-2018)
- [CBC 前一块字节翻转实现 Cookie 权限提升 (picoCTF 2018)](#cbc-previous-block-byte-flipping-for-cookie-privilege-escalation-picoctf-2018)

---

## 通过已知中间状态逆转自定义哈希状态 (BackdoorCTF 2016)

**模式（Collision Course）：** 自定义哈希以 4 字节块处理数据，使用 XOR 和旋转更新状态。如果中间状态被打印出来，就可以通过计算 `hash(block) = s(i) XOR ROL(s(i+1), 7)` 逆转每个块的哈希。然后暴力搜索与每个哈希值匹配的 4 字节可打印输入。

```python
def reverse_hash_states(states):
    """Given intermediate hash states, recover per-block hash values."""
    blocks = []
    for i in range(len(states) - 1):
        # state_update: s(i+1) = ROR(s(i) ^ hash(block), 7)
        # Therefore:    hash(block) = s(i) ^ ROL(s(i+1), 7)
        h = states[i] ^ rol32(states[i+1], 7)
        blocks.append(h)
    return blocks

def rol32(val, n):
    return ((val << n) | (val >> (32 - n))) & 0xFFFFFFFF

# Brute-force printable 4-byte blocks matching each hash
import itertools, string
for target_hash in block_hashes:
    for chars in itertools.product(string.printable, repeat=4):
        block = bytes(ord(c) for c in chars)
        if custom_hash(block) == target_hash:
            print(f"Found: {block}")
            break
```

**关键洞察：** 当自定义哈希函数泄露中间状态（每块之后）时，每个块都变成一个独立的 4 字节暴力问题（最坏约 2^32，对可打印 ASCII 降至约 10^8）。逆转状态更新方程可以分离出每个块的目标。每当迭代哈希暴露部分状态时，就会出现这种模式。

---

## 小负载的 CRC32 暴力破解 (BackdoorCTF 2016)

**模式（CRC）：** 加密的 ZIP 文件存储未压缩内容的 CRC32。对于非常小的文件（5 字节），暴力枚举所有可打印的 5 字符字符串，计算 CRC32，与存储值匹配。多个匹配很常见，但上下文可以消除歧义。

```python
import binascii, itertools, string, zipfile

# Extract CRC from ZIP without decrypting
with zipfile.ZipFile('encrypted.zip') as z:
    crc = z.infolist()[0].CRC

# Brute-force 5-byte printable content
for chars in itertools.product(string.printable[:95], repeat=5):
    candidate = ''.join(chars).encode()
    if binascii.crc32(candidate) & 0xFFFFFFFF == crc:
        print(f"Match: {candidate}")
```

**关键洞察：** ZIP 头部存储的 CRC32 并未加密 —— 即使对受密码保护的 ZIP 也始终可访问。对于小文件（≤ 6 字节可打印 ASCII），搜索空间可行。C 实现比 Python 快约 100 倍。5 字节以上负载预计会出现多个 CRC 碰撞；可结合语言分析或交叉比对多个加密文件来消除歧义。

---

## 带事后纠错的带噪声 RSA LSB 预言机 (SharifCTF 7 2016)

**模式：** 当预言机偶尔返回错误结果时，对 RSA LSB 预言机二分搜索的扩展。先运行标准 LSB 预言机攻击，然后检查解码出的字节。非 ASCII 或意外字符集值表明最后约 8 位内出现了预言机错误。尝试翻转邻近预言机位置的单比特；正确的翻转会修复整个剩余解密过程。

```python
def lsb_oracle_attack(ciphertext, e, n, oracle_fn, flips=None):
    """Recover plaintext from RSA LSB oracle, with optional error correction."""
    flips = flips or []
    lower, upper = 0, n
    mult = 1
    for i in range(n.bit_length()):
        ciphertext = (ciphertext * pow(2, e, n)) % n
        result = oracle_fn(ciphertext)
        if i in flips:
            result = not result  # correct known oracle error
        mid = (lower + upper) // 2
        if result == 0:
            upper = mid
        else:
            lower = mid
    return lower
```

**关键洞察：** 稀疏的预言机错误会在恢复的明文中产生局部损坏。通过检查字符有效性（例如期望十六进制数字），可以定位错误位置，并翻转该查询索引处的预言机结果来纠正。

---

## 通过部分状态的中间相遇进行海绵哈希碰撞 (BKP 2017)

**模式：** 自定义海绵哈希使用已知密钥的 AES，将 10 字节消息块 XOR 到 16 字节状态中。由于每块只有 16 字节状态中的 10 字节可控，直接求原像需要约 2^48 工作量。中间相遇可以降低复杂度：预计算 2^24 次前向 AES 加密并以最后 6 字节为键，然后搜索后向解密在这 6 字节上的匹配。

```python
from Crypto.Cipher import AES
import os

aes = AES.new(b'\x00' * 16, AES.MODE_ECB)
forward = {}

# Forward: compute AES(random_10_bytes || 0x00*6), key on last 6 bytes
for _ in range(2**24):
    block = os.urandom(10) + b'\x00' * 6
    enc = aes.encrypt(block)
    forward[enc[-6:]] = block

# Backward: compute AES_dec(target XOR random_c), check last 6 bytes
target_state = b'\x77\x40\x56\x0a\x1d\x64'  # target hash
for _ in range(2**24):   # same order as the forward table; 2^40 is 65536x the claim
    c_block = os.urandom(10) + target_state
    dec = aes.decrypt(c_block)
    if dec[-6:] in forward:
        a_block = forward[dec[-6:]]
        b_block = xor(aes.encrypt(a_block), dec)  # middle block
        break
```

**关键洞察：** 当海绵的速率小于状态大小时，不可控字节创造了中间相遇的机会。预计算一个方向，搜索另一个方向 —— 将 2^48 降为 2^24 空间 + 2^24 时间。

---

## CBC IV 伪造加块截断实现认证绕过 (0CTF 2017)

**模式：** 服务使用 AES-CBC 加密 `MD5(padded_name) || padded_name`。MD5 作为登录时的完整性校验。结合两种攻击：(1) IV 操纵：XOR IV 字节，将解密后的第一个块从源 MD5 改为目标 MD5。(2) 块截断：用 `pad(b"admin", 16) + 16_junk_bytes` 注册，然后剥离尾部密文块 —— AES-CBC 没有长度字段，所以只要 PKCS7 填充正确，更短的密文就能有效解密。

```python
from Crypto.Util.Padding import pad

# Forge IV to flip MD5 from registered user to "admin"
source_md5 = md5(pad(b"admin", 16) + b"A"*16)
target_md5 = md5(pad(b"admin", 16))
new_iv = bytes(a ^ b ^ c for a, b, c in zip(original_iv, source_md5, target_md5))

# Strip last 2 blocks (junk + PKCS padding block)
forged_token = new_iv + ciphertext[16:-32]
```

**关键洞察：** AES-CBC 解密没有内置的长度完整性。只要新的最后一块解密后是合法的 PKCS7 填充，从末尾截断密文块就是有效的。结合对块 0 的 IV 操纵，可以伪造任意的第一块内容。

---

## Padding Oracle 到 CBC 位翻转命令注入 (BSidesSF 2017)

**模式：** 加密命令通过 URL 参数传递。错误消息揭示填充有效性（padding oracle）。串联两种攻击：(1) padding oracle 恢复加密命令的明文。(2) CBC 位翻转修改某个密文块，将 shell 元字符（`;$(cmd)`）注入解密后的命令，仅凭密码学操纵实现 RCE。

```python
# Step 1: Padding oracle recovers plaintext
plaintext = padding_oracle_decrypt(ciphertext, oracle_fn)

# Step 2: CBC bitflip — modify block N-1 to change decrypted block N
target_block = 5
desired = b';$(cat *.txt)   '  # 16 bytes, pad with spaces
original = plaintext[target_block * 16:(target_block + 1) * 16]
ct = bytearray(bytes.fromhex(ciphertext))
for i in range(16):
    ct[(target_block - 1) * 16 + i] ^= original[i] ^ desired[i]
forged = ct.hex()
```

**关键洞察：** padding oracle 和 CBC 位翻转通常分开讲授。将它们串联可以把纯密码学弱点变成完整的命令注入：预言机恢复计算 XOR 掩码所需的明文，位翻转注入 payload。

---

## 通过 S-box 交集进行 SPN 密码部分密钥恢复 (SharifCTF 7 2016)

**模式：** 一个 3 轮替换-置换网络，块长 36 位，S-box 为 6 位。使用选择明文对攻击：对每一对 6 位子密钥（第 2 轮和第 3 轮），部分解密经过最后两轮，检查中间 S-box 输入是否匹配。在约 200 个明文-密文对上求候选密钥集合的交集，可唯一确定每个 6 位子密钥，将 108 位暴力搜索降为 6 个独立的 12 位搜索。

```python
def recover_subkeys(pairs, sbox, perm):
    """Recover 6-bit subkeys via intersection across plaintext-ciphertext pairs."""
    for sbox_pos in range(6):  # 6 S-boxes per round
        candidates = None
        for pt, ct in pairs:
            valid = set()
            for k2 in range(64):  # 6-bit subkey round 2
                for k3 in range(64):  # 6-bit subkey round 3
                    # Partial decrypt through rounds 3 and 2
                    intermediate = inv_sbox[ct_bits[sbox_pos] ^ k3]
                    intermediate = inv_perm(intermediate)
                    if inv_sbox[intermediate ^ k2] == expected_from_pt:
                        valid.add((k2, k3))
            candidates = valid if candidates is None else candidates & valid
        assert len(candidates) == 1  # unique key pair
```

**关键洞察：** SPN 结构允许分治密钥恢复。每个 S-box 位置可以独立攻击，多个明文-密文对的有效密钥候选交集会收敛到唯一解。

---

## 从时间戳种子的 PRNG 恢复 AES-CFB IV (SHA2017)

**模式：** 勒索软件使用 bash_history 中的硬编码密码以 AES-CFB 加密文件。IV 由 `random.choice()` 派生，其种子是加密时的 `int(time())`。文件的 mtime（由文件系统保留）等于当时使用的精确种子，使得无需私钥即可完全解密。

```python
import random, os, string, base64
from Crypto.Cipher import AES

password = b'hardcoded_password_from_bash_history'
img = 'encrypted_file.enc'

# File mtime IS the random seed used at encryption time
random.seed(int(os.stat(img).st_mtime))
iv = ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(16))

aes = AES.new(password, AES.MODE_CFB, iv.encode())
with open(img, 'rb') as f:
    ciphertext = base64.b64decode(f.read())
plaintext = aes.decrypt(ciphertext)
```

**关键洞察：** 加密时以 `time()` 为种子的 PRNG 会通过文件系统 mtime 泄露种子。始终检查 Python 版本兼容性 —— Python 2 和 Python 3 的 `random` 模块实现不同，相同种子会产生不同序列。`-it` 标志作用于 `cp`/`mv` 可能重置 mtime；应使用未修改的原始文件。

**参考：** SHA2017

---

## 三轮 XOR 协议密钥抵消 (HITB 2017)

**模式：** 自定义协议执行三消息 XOR 密钥交换：
1. 客户端发送 `c1 = msg XOR clientKey`
2. 服务器响应 `c2 = c1 XOR serverKey`
3. 客户端发送 `c3 = c2 XOR clientKey`

所有三个密文都可以在 PCAP 或网络抓包中观察。直接计算 `c1 XOR c2 XOR c3` 即可恢复原始 `msg`，因为所有密钥材料都抵消了：

```python
# c1 = msg ^ clientKey
# c2 = msg ^ clientKey ^ serverKey
# c3 = msg ^ serverKey
# c1 ^ c2 ^ c3 = msg ^ clientKey ^ msg ^ clientKey ^ serverKey ^ msg ^ serverKey
#              = msg   (all keys cancel via XOR)
plaintext = bytes(a ^ b ^ c for a, b, c in zip(c1, c2, c3))
```

**关键洞察：** 在三消息 XOR 密钥交换中，客户端两次应用其密钥，造成代数弱点：三个密文的 XOR 直接恢复原始消息，无需知道任一密钥。任何同一密钥被应用偶数次的协议都可被轻易攻破。

**参考：** HITB 2017

---

## AES-CBC UnicodeDecodeError 侧信道预言机 (Kaspersky 2017)

**模式：** 服务器解密 AES-CBC 密文并尝试对结果做 UTF-8 解码。非法 UTF-8 序列会抛出 `UnicodeDecodeError`（或等价错误）。此错误可与其他错误（例如应用层错误）区分，从而形成类似 padding oracle 的解密预言机。

**攻击：** 标准 CBC 位翻转预言机技术，以 UTF-8 有效性作为区分条件：
1. 对于位置 `i` 的每个目标明文字节（在块 `b` 中），修改字节 `i`（在块 `b-1` 中）
2. 遍历全部 256 个 XOR 值；当解密出的字节在上下文中产生合法 UTF-8 时，服务器返回非 `UnicodeDecodeError` 响应
3. 从通过检查的 XOR 值以及对 `c[b-1][i]` 的已知修改，恢复 `plaintext[b][i]`

```python
# CBC bit-flip oracle using UTF-8 validity
for guess in range(256):
    modified = bytearray(prev_block)
    modified[pos] = known_intermediate[pos] ^ guess  # produce desired output byte
    if not unicode_error(modified_block + target_block):
        plaintext_byte = guess  # valid UTF-8 at this position
        break
```

**关键洞察：** 任何能区分合法与非法明文内容的错误都可作为解密预言机 —— 不只限于 PKCS#7 填充错误。UTF-8 有效性、base64 可解码性、JSON 可解析性以及仅 ASCII 约束都是有效的预言机条件。唯一要求是服务器端存在可区分的响应。

**参考：** Kaspersky CTF 2017

---

## 用于 XOR 聚合哈希绕过的 SHA-256 基攻击 (34C3 CTF 2017)

**模式：** 找到 256 个文件，其 SHA-256 哈希构成 Z_2^256 的基。然后对于任意目标哈希，计算哪些基文件子集的 XOR 能产生所需的哈希差。这可攻破通过 `XOR(sha256(file_i)) == expected` 校验完整性的系统。

```python
# 1. Generate ~300 random valid Python files
# 2. Compute SHA-256 of each -> 256-bit vectors over GF(2)
# 3. Gaussian elimination to find 256 linearly independent vectors
# 4. Target: h_new XOR (XOR of sha256(basis_files)) = h_orig
# 5. Solve the linear system to find which basis files to include
from sympy import Matrix

M = Matrix([hash_to_bits(sha256(f)) for f in basis_files])
target = Matrix([hash_to_bits(sha256(malicious_zip))[i] ^ hash_to_bits(original_hash)[i] for i in range(256)])
# Solve M^T * x = target over GF(2) (solve_left => x*M = target => M^T*x = target)
solution = M.T.gauss_jordan_solve(target)  # reduce mod 2; or use rref iszerofunc
# For GF(2), reduce entries mod 2 after rref
```

<details><summary>Sage 替代方案（可选）</summary>

```python
# 1. Generate ~300 random valid Python files
# 2. Compute SHA-256 of each -> 256-bit vectors over GF(2)
# 3. Gaussian elimination to find 256 linearly independent vectors
# 4. Target: h_new XOR (XOR of sha256(basis_files)) = h_orig
# 5. Solve the linear system to find which basis files to include
from sage.all import GF, matrix
M = matrix(GF(2), [hash_to_bits(sha256(f)) for f in basis_files])
target = hash_to_bits(sha256(malicious_zip)) ^ hash_to_bits(original_hash)
solution = M.solve_left(target)
```

</details>

**关键洞察：** SHA-256 哈希是 GF(2) 上的 256 位向量。给定约 256 个随机哈希，它们几乎必然张成整个空间，意味着可以通过 XOR 组合产生任意目标 256 位值。这攻破了基于 XOR 的聚合哈希校验：如果系统检查 `XOR(sha256(file_i)) == expected`，你可以在保持聚合值不变的同时替换文件。该攻击并不寻找 SHA-256 碰撞 —— 它利用的是非线性的哈希输出在 XOR 聚合下的线性性。

**参考：** 34C3 CTF 2017

---

### 通过带密钥轮换的 XOR 块抵消伪造自定义 MAC (PlaidCTF 2018)

**模式：** 自定义 MAC 使用 AES-ECB，其密钥流每 128 个块重复一次。构造三个查询，使 2048 字节的填充块在查询之间通过 XOR 抵消，只留下目标命令的 MAC。（PlaidCTF 2018）

```python
mac1 = fmac("tag " + tag_cmd(cmdline))      # tag AAA...
mac2 = fmac("tag " + expand_cmd(cmdline))    # tag BBB...(2048) + cmd_padded
mac3 = fmac("tag " + expand_cmd(tag_cmd(cmdline)))  # tag BBB...(2048) + tagAAA_padded
forged_mac = mac1 ^ mac2 ^ mac3  # XOR cancellation = fmac(cmdline)
```

**关键洞察：** 当 MAC 的内部密钥流周期性重复时，安排消息块，使相同块处于相同密钥流位置，从而在多个查询之间通过 XOR 抵消。三个查询足以伪造任意目标命令的 MAC。

---

### 通过 XOR 加加法运算逐位恢复 HMAC 密钥 (Midnight Sun CTF 2018)

**模式：** 有缺陷的 HMAC 计算 `sha256((key XOR msg) + msg)`，其中 `+` 是按位加法（而非拼接）。发送 `msg=0` 得到 `sha256(key)`。对于位位置 `i`，发送 `msg=2^i`：如果密钥第 `i` 位为 1，XOR 将其清零而加法又将其恢复，得到相同的哈希。（Midnight Sun CTF 2018）

```python
from Crypto.Util.number import long_to_bytes

key_hash = get_digest(b'\x00')  # sha256(key + 0) = sha256(key)
key = 0
for i in range(key_bits):
    digest = get_digest(long_to_bytes(2**i))
    if digest == key_hash:
        key |= (1 << i)  # bit i is set in key
```

**关键洞察：** 当 XOR 与加法相互作用时，在消息中设置第 `i` 位会将其从密钥中 XOR 掉但又加回来。如果密钥第 `i` 位原本为 1，`XOR(1,1)=0` 且 `0+1=1`，恢复原值。如果密钥第 `i` 位为 0，`XOR(0,1)=1` 且 `1+1=0` 并产生进位，改变哈希。这形成了逐位预言机。

---

### 从第 2 块已知明文恢复 CBC IV (RITSEC 2018)

**模式：** 已知 AES-CBC 的完整密文、从第 2 块开始的已知明文，以及部分密钥。通过先用块 2（不依赖 IV）暴力猜测缺失的密钥字节来恢复缺失的 IV，然后将 plaintext[0] 与 `AES_decrypt(ct[0], K)` 做 XOR 得到 IV。

```python
import itertools, string
from Crypto.Cipher import AES

for tail in itertools.product(string.printable, repeat=2):
    K = base_key + ''.join(tail).encode()
    # Block 2 = AES_dec(ct[16:32]) XOR ct[0:16] -- IV-independent, so compare the
    # CBC plaintext, not the raw ECB decryption.
    raw = AES.new(K, AES.MODE_ECB).decrypt(ct[16:32])
    if bytes(a ^ b for a, b in zip(raw, ct[:16])) == plaintext[16:32]:
        IV = bytes(a ^ b for a, b in zip(AES.new(K, AES.MODE_ECB).decrypt(ct[:16]),
                                         plaintext[:16]))
        break
```

**关键洞察：** CBC 的块 2 解密使用 `prev_ct XOR raw_decrypt`，其中 `prev_ct` 来自密文本身 —— 与 IV 无关。先用它恢复密钥，再 XOR 回去得到 IV。

**参考：** RITSEC CTF 2018 — Who drew on my program, writeup 12269

---

### 基于字符匹配的迭代 SHA-256 计时预言机 (35C3 2018)

**模式：** 服务器逐字符校验密码，每匹配一个正确字符就额外触发一次迭代 9999 次的 `sha256`。因此正确字符会让服务器响应慢约 0.66 秒。通过测量响应时间暴力破解每个位置。

```python
for ch in string.printable:
    t = time.time()
    send(prefix + ch)
    dt = time.time() - t
    if dt > baseline + 0.3:
        prefix += ch; break
```

**关键洞察：** 任何使用重度哈希的提前退出或可变工作量校验器，都会通过总耗时逐位置泄露信息。测量基线时间与正确字符时间，而非绝对时间。

**参考：** 35C3 CTF 2018 — ultra secret, writeup 12820

---

### 从 PCAP 矩阵通过 GF(p) 线性系统恢复 AES 密钥 (35C3 Junior 2018)

**模式：** 服务通过网络发送 40 个明文/密文对。使用 tshark 从 pcap 中提取，构建 40×40 矩阵 `A` 和向量 `b`（位于 `GF(p)` 上），然后求解未知的 AES 轮密钥字节。

```python
from sympy import Matrix

A = Matrix(A_rows)
b_vec = Matrix(b)
# Solve A * key = b over GF(p) (manual elimination, records pivot rows only)
def solve_mod(A, b, mod):
    n = A.cols
    M = [[int(A[i,j] % mod) for j in range(n)] + [int(b[i] % mod)] for i in range(A.rows)]
    # forward elimination
    row = 0
    sol = [0]*n
    where = [-1]*n
    for col in range(n):
        sel = next((i for i in range(row, len(M)) if M[i][col] % mod != 0), None)
        if sel is None: continue
        M[row], M[sel] = M[sel], M[row]
        where[col]=row
        inv = pow(M[row][col], -1, mod)
        M[row]=[(x*inv)%mod for x in M[row]]
        for i in range(len(M)):
            if i!=row and M[i][col]!=0:
                f=M[i][col]
                M[i]=[(M[i][j]-f*M[row][j])%mod for j in range(n+1)]
        row+=1
    for i in range(n):
        if where[i]!=-1:
            sol[i]=M[where[i]][n]
    return Matrix(sol)

key = solve_mod(A, b_vec, p)
```

<details><summary>Sage 替代方案（可选）</summary>

```python
from sage.all import matrix, GF
A = matrix(GF(p), 40, A_rows)
key = A.solve_right(vector(GF(p), b))
```

</details>

使用 `tshark -r file.pcap -Y 'data.len>0' -T fields -e data` 导出数据包字节，解析成行，输入 Sage。

**关键洞察：** 任何协议只要泄露多个"对已知输入应用密钥"的样本，在变换为线性（或在子域上线性）时就可归结为线性代数。其余交给 Sage 的 `solve_right`。

**参考：** 35C3 Junior CTF 2018 — pretty-linear, writeups 12788, 12789

---

### 带 UTF-8 高字节绕过的 SHA-1 长度扩展 (OTW Advent 2018)

**模式：** 服务器检查所有附加到可长度扩展 SHA-1 MAC 末尾的字节都 `< 0x80`。标准的 `hashpumpy`/`hlextend` 输出包含 `0x80` 和填充字节，无法通过检查。用合法的多字节 UTF-8 序列（例如 `\xc2\x80` → U+0080）重写填充区域，这些序列能通过过滤但 SHA-1 处理结果相同。

```python
import hlextend
h = hlextend.new('sha1')
forged = h.extend(b';cat flag', b'A'*msg_len, key_len, old_mac)
# Replace any 0x80-0xFF bytes with UTF-8 two-byte equivalents
safe = forged.replace(b'\x80', b'\xc2\x80')
```

**关键洞察：** 仅 ASCII 的过滤器可以通过替换为字节值都低于 `0x80` 的多字节 Unicode 序列来绕过。任何位于 ASCII 校验器之后的长度扩展攻击，都可以借助 UTF-8 的创造力继续利用。

**参考：** OverTheWire Advent Bonanza 2018 — Day 16, writeup 12754

---

### 通过 CRT 跨会话立方根恢复 (X-MAS 2018)

**模式：** 服务在多个会话中暴露不同模数下的 `m^3 mod N_i`，但明文是同一个小的值。由于 `m^3 < N_1 * N_2 * N_3` 对于小 `m` 成立，中国剩余定理可将 `m^3` 恢复为整数，然后用 `iroot` 得到 `m`。

```python
from sympy.ntheory.modular import crt
from gmpy2 import iroot
m_cubed, _ = crt([N1, N2, N3], [c1, c2, c3])
m, exact = iroot(int(m_cubed), 3)
assert exact
```

**关键洞察：** 针对 `e = 3` 的 Håstad 广播攻击可推广到任何场景：只要看到足够多模数下的 `m^e mod N_i` 且 `m^e < prod(N_i)`。CRT 将它们合并；整数开根收尾。

**参考：** X-MAS CTF 2018 — Santa's list 2.0, writeup 12659

---

## CBC 前一块字节翻转实现 Cookie 权限提升 (picoCTF 2018)

**模式（Secured Logon）：** 服务器将 `{"username": "...", "admin": 0, ...}` 以 AES-CBC + base64 加密后作为 cookie 返回。没有 MAC。要将 `admin: 0` 提升为 `admin: 1`，先定位 `'0'`（位于某个明文块 `P_{n+1}` 中）的字节偏移，然后将*前一个*密文块 `C_n` 中对应字节与 `ord('0') ^ ord('1')` 做 XOR。攻击块 `C_n` 会解密为垃圾数据（可能破坏前面的 JSON 字段），但 `P_{n+1}` 中的目标字节会干净地翻转，因为 `P_{n+1} = AES_dec(C_{n+1}) XOR C_n`。

```python
from base64 import b64encode, b64decode

cookie = b64decode(stolen_cookie)              # IV || C1 || C2 || ... (or C0||... )
buf    = bytearray(cookie)

# Block layout for plaintext {'username': '', 'admin': 0, 'password': ''}:
#   block 1: "{'username': '',"      <- will decrypt to garbage after flip
#   block 2: " 'admin': 0, 'pa"      <- target byte 10 (the '0')
#   block 3: "ssword': ''}"

# To flip byte 10 of plaintext block 2, XOR byte 10 of ciphertext block 1.
# cookie is IV || C1 || C2 || ..., so C1 starts at index 16: 16 + 10 = 26
offset = 26
buf[offset] ^= ord('0') ^ ord('1')             # 0x30 ^ 0x31 = 0x01

forged_cookie = b64encode(bytes(buf)).decode()
```

**关键洞察：** 在 AES-CBC 中，`P_{n+1} = AES_dec(C_{n+1}) XOR C_n`。翻转第 `i` 个字节（在 `C_n` 中）会翻转第 `i` 个字节（在 `P_{n+1}` 中），对 `P_{n+1}` 无任何副作用，但会把 `P_n`（原本为 `AES_dec(C_n) XOR C_{n-1}`）变成伪随机垃圾。当服务器满足以下条件时可利用：(a) 使用 CBC 且无完整性校验，(b) 以足够宽松的方式解析 JSON/cookie 从而容忍损坏的前一块（未知键字段、被忽略的垃圾数据、宽松的 JSON 解析器），(c) 暴露目标字节的块边界偏移。对比 [AES-CBC IV 位翻转 (Google CTF 2016)](modern-ciphers-2.md#aes-cbc-iv-bit-flip-authentication-bypass-google-ctf-2016)，后者通过翻转 IV 针对块 0，并保持所有后续块完整。
