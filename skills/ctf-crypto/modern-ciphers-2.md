# CTF Crypto - 现代密码攻击（续）

基于哈希的攻击、协议层漏洞利用、ECB 预言机、Rabin/RSA 奇偶性攻击以及特殊密码算法的弱点。核心 AES/CBC/padding oracle 技术见 [modern-ciphers.md](modern-ciphers.md)。流密码攻击（LFSR、RC4、XOR）见 [stream-ciphers.md](stream-ciphers.md)。

## 目录
- [Blum-Goldwasser 位扩展预言机 (PlaidCTF 2013)](#blum-goldwasser-bit-extension-oracle-plaidctf-2013)
- [哈希长度扩展攻击 (PlaidCTF 2014)](#hash-length-extension-attack-plaidctf-2014)
- [压缩预言机 / CRIME 风格攻击 (BCTF 2015)](#compression-oracle--crime-style-attack-bctf-2015)
- [通过环检测逆转哈希函数时间 (BSidesSF 2025)](#hash-function-time-reversal-via-cycle-detection-bsidessf-2025)
- [可逆 RNG 后向解密的 OFB 模式 (BSidesSF 2026)](#ofb-mode-with-invertible-rng-backward-decryption-bsidessf-2026)
- [通过公钥哈希 XOR 的弱密钥派生 (BSidesSF 2026)](#weak-key-derivation-via-public-key-hash-xor-bsidessf-2026)
- [HMAC-CRC 线性攻击 (Boston Key Party 2016)](#hmac-crc-linearity-attack-boston-key-party-2016)
- [OFB 模式中的 DES 弱密钥 (Boston Key Party 2016)](#des-weak-keys-in-ofb-mode-boston-key-party-2016)
- [通过模运算绕过 SRP（Secure Remote Password）协议 (ASIS CTF Finals 2016)](#srp-secure-remote-password-protocol-bypass-via-modular-arithmetic-asis-ctf-finals-2016)
- [修改后的 AES S-Box 暴力恢复 (H4ckIT CTF 2016)](#modified-aes-s-box-brute-force-recovery-h4ckit-ctf-2016)
- [缩减轮 AES 的平方攻击 (0CTF 2016)](#square-attack-on-reduced-round-aes-0ctf-2016)
- [AES-ECB 逐字节选择明文攻击 (ABCTF 2016)](#aes-ecb-byte-at-a-time-chosen-plaintext-abctf-2016)
- [AES-ECB 剪切粘贴分组操纵 (NDH Quals 2016)](#aes-ecb-cut-and-paste-block-manipulation-ndh-quals-2016)
- [AES-CBC IV 位翻转认证绕过 (Google CTF 2016)](#aes-cbc-iv-bit-flip-authentication-bypass-google-ctf-2016)
- [Rabin 密码系统 LSB 奇偶性预言机 (PlaidCTF 2016)](#rabin-cryptosystem-lsb-parity-oracle-plaidctf-2016)
- [长密码的 PBKDF2 预哈希绕过 (BackdoorCTF 2016)](#pbkdf2-pre-hash-bypass-for-long-passwords-backdoorctf-2016)
- [通过 Fastcol 的 MD5 多碰撞 (BackdoorCTF 2016)](#md5-multi-collision-via-fastcol-backdoorctf-2016)
- [素数模数上的 GHASH 密钥恢复 (nullcon HackIM 2019)](#ghash-key-recovery-over-prime-modulus-nullcon-hackim-2019)
- [SHA-1 长度扩展加 AES-CBC Cookie 伪造 (BSidesSF 2019)](#sha-1-length-extension-plus-aes-cbc-cookie-forgery-bsidessf-2019)

自定义哈希逆转、CRC32 暴力破解、带噪声 RSA 预言机、海绵碰撞、CBC IV 伪造、padding oracle 位翻转、SPN S-box 交集、AES-CFB IV 恢复、三轮 XOR、Unicode 侧信道、SHA-256 基攻击以及 HMAC 密钥恢复见 [modern-ciphers-3.md](modern-ciphers-3.md)。

---

## Blum-Goldwasser 位扩展预言机 (PlaidCTF 2013)

**模式：** 利用 Blum-Goldwasser 风格加密的解密预言机，每次查询将密文长度扩展一位，通过奇偶性泄露明文。

**关键洞察：** 将密文扩展一位（L+1），把密文左移（`c << 1`），并提交修改后的 `y` 值。预言机会揭示每个解密块的最低有效位（奇偶性）。可以通过操纵平方序列 `y = pow(y, 2, N)` 来产生服务器未曾见过的合法扩展密文。

```python
# Iterative plaintext recovery via bit-extension
for i in range(msg_length):
    extended_c = original_c << 1        # Shift ciphertext left by 1
    new_y = pow(original_y, 2, N)       # Advance squaring sequence
    response = oracle(extended_c, new_y, msg_length + 1)
    leaked_bit = response & 1           # LSB reveals one plaintext bit
    plaintext_bits.append(leaked_bit)
    original_y = new_y
```

**适用场景：** 使用 Blum-Goldwasser 或 BBS（Blum Blum Shub）类加密，且存在接受可变长度密文的解密预言机。奇偶性泄露每次查询累积一位。

---

## 哈希长度扩展攻击 (PlaidCTF 2014)

**模式：** 服务器使用 MD5、SHA-1 或 SHA-256（Merkle-Damgard 结构）计算 `hash(SECRET || user_data)`。给定一个合法哈希与原始数据，在不知道密钥的情况下，可以附加任意数据并算出合法的哈希。

```bash
# Using HashPump (install: apt install hashpump)
hashpump --keylength 8 \
  --signature 'ef16c2bffbcf0b7567217f292f9c2a9a50885e01e002fa34db34c0bb916ed5c3' \
  --data 'original_data' \
  --additional ';admin=true'
# Outputs: new_signature and new_data (with padding bytes)
```

```python
# Python: hashpumpy
import hashpumpy
new_hash, new_data = hashpumpy.hashpump(
    original_hash, original_data, append_data, secret_length
)
```

**关键洞察：** Merkle-Damgard 哈希（MD5、SHA-1、SHA-256）按块处理数据，哈希输出本身就是内部状态。给定 `H(secret || msg)`，你可以计算 `H(secret || msg || padding || extension)` —— 无需知道 `secret` —— 只需从已知输出初始化哈希状态并继续哈希。只有 HMAC（`H(K XOR opad || H(K XOR ipad || msg))`）免疫此攻击。若密钥长度未知，可依次尝试 1-32。

*另见 [ctf-web/auth-infra.md — 哈希长度扩展攻击 (ASIS CTF 2017)](../ctf-web/auth-infra.md#hash-length-extension-attack-asis-ctf-2017)，同一原语应用于 Web 认证 token 绕过。*

---

## 压缩预言机 / CRIME 风格攻击 (BCTF 2015)

**模式：** 服务器在加密前先压缩明文（LZW、zlib 等）。通过观察选择明文引起的密文长度变化，逐字符泄露未知明文。

```python
import base64
import string

def oracle(plaintext):
    """Send chosen plaintext, get ciphertext length."""
    resp = send_to_server(plaintext)
    return len(base64.b64decode(resp))

# Baseline: empty input
base_len = oracle("")

# Recover secret byte-by-byte
known = ""
for pos in range(secret_length):
    for c in string.printable:
        candidate = known + c
        length = oracle(candidate)
        if length <= base_len + len(known):  # Compressed = match
            known += c
            break
```

**关键洞察：** 压缩算法（LZW、DEFLATE、zlib）使用反向引用来替换重复序列。如果加密前对 `SALT + user_input` 进行压缩，发送与 salt 部分匹配的输入会产生更短的密文（匹配部分被压缩）。这与 CRIME（TLS）、BREACH（HTTP）和 HEIST 攻击属于同一类。预言机是密文长度。

---

## 通过环检测逆转哈希函数时间 (BSidesSF 2025)

当系统使用迭代哈希作为"时间"函数（`state_t = H(state_{t-1})`）时，可以利用有限环结构逆转时间：

1. **检测环：** 使用 Floyd 龟兔算法或 Brent 算法找到环长度 L
2. **计算后退步数：** 要从时间 T 倒退到更早的时间 T_goal：向前迭代 `(L - (T - T_goal)) % L` 步

```python
import hashlib

def hash_step(state):
    return hashlib.md5(state).digest()[:8]  # Truncated hash

def find_cycle(start):
    """Brent's cycle detection: returns (cycle_length, start_of_cycle)"""
    power = lam = 1
    tortoise = start
    hare = hash_step(start)
    while tortoise != hare:
        if power == lam:
            tortoise = hare
            power *= 2
            lam = 0
        hare = hash_step(hare)
        lam += 1
    # lam = cycle length; find cycle start
    tortoise = hare = start
    for _ in range(lam):
        hare = hash_step(hare)
    mu = 0
    while tortoise != hare:
        tortoise = hash_step(tortoise)
        hare = hash_step(hare)
        mu += 1
    return lam, mu  # cycle_length, cycle_start_offset

# Reverse from T_known to T_goal
cycle_len, _ = find_cycle(known_state)
forward_steps = (cycle_len - (t_known - t_goal)) % cycle_len
state = known_state
for _ in range(forward_steps):
    state = hash_step(state)
# state is now the value at t_goal
```

**关键洞察：** 对于截断哈希（例如 MD5 截为 64 位），期望环长度约为 2^32，因此环检测可行。"后退" N 步等价于"前进" (cycle_length - N) 步。前提是目标状态位于主环上，而非尾部。

---

## 可逆 RNG 后向解密的 OFB 模式 (BSidesSF 2026)

**模式（randcrypt）：** 自定义分组密码使用 OFB（输出反馈）模式，并以自制 RNG 作为密钥流生成器。最后一个明文块已知（零填充），从而泄露一个 RNG 状态。如果 RNG 的状态转移函数可逆（双射），就可以反向运行 RNG 恢复所有先前状态，从末尾到开头解密整个密文。

```python
def rng_forward(state):
    """Custom RNG state transition (from challenge)."""
    # Example: linear congruential or reversible mixing
    return (state * A + B) % M

def rng_inverse(state):
    """Inverted RNG — recover previous state."""
    return ((state - B) * pow(A, -1, M)) % M

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# block_size: the challenge's block size (16 for AES, whatever the cipher uses)

# Last block is zero-padded → ciphertext XOR 0 = keystream = RNG state.
# Keystream is KS_0 = seed, KS_{i+1} = rng_forward(KS_i), and C_i = P_i ^ KS_i,
# so the LAST ciphertext block carries the LAST keystream block:
leaked_state = int.from_bytes(ciphertext_blocks[-1], 'big')

# Decrypt backwards: undo the RNG once to get KS_{n-2}, then KS_{n-3}, ... KS_0
state = leaked_state
plaintext_blocks = [xor_bytes(ciphertext_blocks[-1], state.to_bytes(block_size, 'big'))]
for i in range(len(ciphertext_blocks) - 2, -1, -1):
    state = rng_inverse(state)
    plaintext_blocks.insert(0, xor_bytes(ciphertext_blocks[i], state.to_bytes(block_size, 'big')))
```

**关键洞察：** OFB 模式将加密与明文解耦 —— 密钥流由初始状态确定。只要任意块的明文已知（填充、头部、魔数字节），对应的 RNG 状态就会泄露。可逆 RNG 随后会揭示所有状态。始终检查 RNG 转移函数是否存在数学逆函数。

**识别时机：** 使用非标准 PRNG 的自定义 OFB/CTR 模式。寻找：(1) 基于 XOR 的加密，(2) 双射的状态更新函数（无信息丢失），(3) 任意块位置存在可预测的明文。具有已知填充的文件（PKCS#7 零填充、空字符结尾字符串）是理想的泄露点。

---

## 通过公钥哈希 XOR 的弱密钥派生 (BSidesSF 2026)

**模式（ran-somewhere）：** 混合 RSA+AES 加密，其中 AES 密钥由 `SHA256(DER_encoded_public_key) XOR seed` 派生，seed 是硬编码或可预测的。由于公钥是公开的，无需 RSA 私钥即可完全恢复 AES 密钥。

```python
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
from hashlib import sha256

# Public key is available
pubkey = RSA.import_key(open("public.pem").read())
der_bytes = pubkey.export_key("DER")

# Seed from challenge (hardcoded/predictable)
seed = b'BSidesSFCTF2026!'

# Derive AES key the same way the encryptor did
key_hash = sha256(der_bytes).digest()
aes_key = bytes(a ^ b for a, b in zip(key_hash, seed.ljust(32, b'\x00')))

# Decrypt
ct = open("flag.enc", "rb").read()
iv, ct_body = ct[:16], ct[16:]
cipher = AES.new(aes_key, AES.MODE_CBC, iv)
plaintext = cipher.decrypt(ct_body)
```

**关键洞察：** 只结合公开信息（公钥、已知常量）的密钥派生，无论使用何种哈希函数，都不提供任何安全性。"混合"设计营造了虚假的安全感 —— 如果 AES 密钥不依赖于 RSA 私钥，RSA 什么也保护不了。

**识别时机：** 题目同时提供公钥和加密文件，但没有私钥或 RSA 密文。寻找对公钥做哈希、以公钥的模数/指数作为种子材料，或与常量做 XOR 的密钥派生代码。

---

## HMAC-CRC 线性攻击 (Boston Key Party 2016)

**模式：** 使用 CRC 作为哈希函数构造的 HMAC 完全失效，因为 CRC 在 GF(2) 上是线性的。通过 GF(2^64) 上的多项式运算，可以从单个消息-MAC 对直接恢复密钥。

```python
# CRC is linear: CRC(a XOR b) = CRC(a) XOR CRC(b)
# HMAC-CRC(key, msg) = CRC(key_opad || CRC(key_ipad || msg))
# Rewrite as polynomial in GF(2): K = known_terms * inverse(x^(128+M) + x^128) mod CRC_POLY
```

**关键洞察：** CRC 在 GF(2) 上的线性意味着 HMAC-CRC 不提供任何安全性。在信任 HMAC 之前，务必确认底层哈希函数是非线性的。

---

## OFB 模式中的 DES 弱密钥 (Boston Key Party 2016)

**模式：** DES 有 4 个弱密钥，满足 `E(E(P,K),K) = P`（加密自逆）。在 OFB（输出反馈）模式下，这导致密钥流以周期 2 循环：偶数块与 IV 异或，奇数块与 E(IV,K) 异或。问题退化为 16 字节的重复 XOR 密钥。

```python
# DES weak keys: 0x0000000000000000, 0xFFFFFFFFFFFFFFFF,
#                0xE1E1E1E1F0F0F0F0, 0x1E1E1E1E0F0F0F0F
# OFB with weak key: keystream = [IV, E(IV,K), IV, E(IV,K), ...]
# Recovery: try all 4 weak keys; or treat as 16-byte repeating XOR
```

**关键洞察：** DES 弱密钥使 OFB 密钥流以周期 2 循环。看到 DES+OFB 时，首先尝试那 4 个弱密钥。

---

## 缩减轮 AES 的平方攻击 (0CTF 2016)

**模式：** 4 轮 AES 易受平方（积分）攻击。选择 256 个仅在一个字节上不同的明文（"lambda 集合"）。经过 3 轮后，任意字节位置上的 XOR 和等于 0。猜测最后一轮密钥的一个字节并部分解密 —— 如果 XOR 和为 0，猜测正确。

```python
# For each byte position in the last round key:
for candidate in range(256):
    xor_sum = 0
    for ct in ciphertexts:
        xor_sum ^= inv_sub_bytes(ct[pos] ^ candidate)
    if xor_sum == 0:
        key_byte = candidate  # correct guess
# Reduces 2^128 key recovery to ~16 * 256 = 4096 operations
```

**关键洞察：** 积分密码分析利用在 AES 各轮中传播的"平衡"性质（XOR-sum = 0）。对 4 轮 AES 有效；5 轮及以上需要更复杂的变体。

---

## 通过模运算绕过 SRP（Secure Remote Password）协议 (ASIS CTF Finals 2016)

只检查 `A != 0` 和 `A != N` 的 SRP 实现可以通过发送 `A = 2*N` 来绕过，使服务器计算出零会话密钥。

```python
from hashlib import sha256
import hmac

# SRP protocol: server computes session key from A (client's public value)
# S = (A * v^u) ^ b mod N
# If A = 2*N: S = (2*N * v^u) ^ b mod N = 0 (since 2*N mod N = 0)

N = server_modulus
# Send A = 2*N (bypasses checks for A != 0 and A != N)
A_malicious = 2 * N

# Server computes S = 0, so session key K = SHA256(0)
K = sha256(b'\x00').digest()

# Now compute valid HMAC proof with known K
proof = hmac.new(K, salt, sha256).hexdigest()
```

**关键洞察：** SRP 实现必须校验 `A % N != 0`，而不仅仅是 `A != 0` 和 `A != N`。发送 `A = k*N`（k 为任意整数）会强制共享密钥为零，从而无需知道密码即可通过认证。

---

## 修改后的 AES S-Box 暴力恢复 (H4ckIT CTF 2016)

AES 实现使用了自定义 S-Box，由标准 S-Box 交换 3 个元素得到。暴力枚举所有 C(256,3) * 2 = 5,527,040 种可能排列。

```cpp
// Three elements swapped from standard AES S-Box
// Total permutations: C(256,3) * 2 = ~5.5 million (feasible to brute-force)
#include <openssl/aes.h>

void bruteforce_sbox(uint8_t ciphertext[], uint8_t key[], int ct_len) {
    uint8_t standard_sbox[256]; // standard AES S-Box
    // Try all 3-element swaps
    for (int i = 0; i < 256; i++)
        for (int j = i+1; j < 256; j++)
            for (int k = j+1; k < 256; k++) {
                // Swap pairs: (i,j), (i,k), (j,k)
                uint8_t sbox[256];
                memcpy(sbox, standard_sbox, 256);
                swap(sbox[i], sbox[j]); // try each 2-element swap from the triple
                // Decrypt and check for valid plaintext
                if (try_decrypt_with_sbox(sbox, ciphertext, key, ct_len))
                    return; // found it
            }
}
```

**关键洞察：** 当自定义 AES S-Box 与标准 S-Box 仅相差少量元素交换时，搜索空间小到足以暴力破解。对于 3 个交换元素：C(256,3) 个排列组乘以每组内部的交换组合。

---

## AES-ECB 逐字节选择明文攻击 (ABCTF 2016)

**模式（Encryption Service）：** 服务器以 AES-ECB 加密 `user_input || secret_suffix`。通过控制输入长度，逐字节恢复秘密后缀。

1. 发送长度递减的输入，将一个未知字节推入已知块位置
2. 对每个位置尝试全部 256 个字节值并比较加密块：

```python
from pwn import *
import cryptanalib as ca  # FeatherDuster's cryptanalib

def oracle(pt):
    """Send plaintext, receive ECB-encrypted ciphertext."""
    r = remote('target', 7765)
    r.recvuntil('Send me some hex-encoded data to encrypt:\n')
    r.sendline(pt.hex())
    r.recvuntil('Here you go:')
    ct = bytes.fromhex(r.recvline().strip().decode())
    r.close()
    return ct

# Automated byte-at-a-time recovery
flag = ca.ecb_cpa_decrypt(oracle, block_size=16, verbose=True)
print(flag)
```

**不依赖库的手动方法：**
```python
block_size = 16
known = b''

for i in range(len(secret)):
    # Pad so next unknown byte is at end of a block
    pad_len = block_size - 1 - (len(known) % block_size)
    pad = b'A' * pad_len

    # Get target block
    target_ct = oracle(pad)
    target_block_idx = (pad_len + len(known)) // block_size
    target_block = target_ct[target_block_idx*16:(target_block_idx+1)*16]

    # Try all 256 byte values
    for byte_val in range(256):
        test = pad + known + bytes([byte_val])
        test_ct = oracle(test)
        if test_ct[target_block_idx*16:(target_block_idx+1)*16] == target_block:
            known += bytes([byte_val])
            break
```

**关键洞察：** ECB 模式将相同的明文块加密为相同的密文块。通过控制前缀长度，攻击者逐个将未知字节移动到补全已知块前缀的位置。将目标密文块与全部 256 种可能比较，最多用 256 次查询即可恢复每个字节。总查询数约为 256 * secret_length。工具：FeatherDuster 的 `cryptanalib.ecb_cpa_decrypt()` 可完全自动化此过程。

---

## AES-ECB 剪切粘贴分组操纵 (NDH Quals 2016)

**模式（Toil33t）：** 服务器以 AES-ECB 模式加密 JSON 会话数据。像 `is_admin: false` 这样的字段跨越可预测的块边界。通过注册构造选择明文块，然后拼接密文块将 `false` 改为 `true`。

1. 检测 ECB 模式：使用重复的用户名注册（例如 'A' * 64），寻找相同的密文块
2. 改变用户名长度直到块数量变化，从而映射块边界
3. 通过独立改变用户名和邮箱长度确定字段顺序
4. 通过填充将包含 `true` 的目标块对齐到块边界并构造出来：

```python
# Align "true" at start of a block using space padding (JSON ignores whitespace)
# Original:  {"username": "AA", "is_admin": false, "email": ""}
# Target:    {"username": "AA", "is_admin":            true, "email": ""}
#                                              ^-- 16-byte block boundary

# Get the "            true" block from:
username = "AAA" + " " * 12 + "true"
# Extract block 2 of the resulting ciphertext

# Get prefix blocks from a short username
# Get suffix block from a padded username
# Concatenate: prefix_blocks + true_block + suffix_block
```

**关键洞察：** AES-ECB 独立加密每个 16 字节块，没有任何链接。相同的明文块产生相同的密文块，从而可以按块剪切粘贴。JSON 对额外空白的容忍使得块对齐不会破坏解析。该攻击需要：(a) 通过重复块检测 ECB，(b) 通过长度探测映射字段布局，(c) 构造并拼接块。

---

## AES-CBC IV 位翻转认证绕过 (Google CTF 2016)

**模式（Eucalypt Forest）：** 服务器以 AES-CBC 加密 JSON 会话 blob，并将 IV 和密文作为 cookie 返回。没有完整性校验（无 MAC/HMAC）。翻转 IV 中的位即可改变第一个明文块。

1. 使用与目标仅相差一位的用户名注册（例如 `` `dmin `` 而非 `admin` —— 翻转 'a' 的 LSB）
2. 确定与第一个块中目标字符对应的 IV 字节位置
3. 翻转该 IV 字节中的同一位 —— XOR 会直接传播到明文：

```python
import binascii
cookie = binascii.unhexlify(auth_cookie)
iv = bytearray(cookie[:16])
ciphertext = cookie[16:]

# Flip LSB of byte at position where 'a'/'`' appears in first block
# Position depends on JSON structure: {"username":"`dmin"}
# 'a' (0x61) vs '`' (0x60) differ only in bit 0
target_pos = 13  # position of first char of username in block
iv[target_pos] ^= 0x01

forged = binascii.hexlify(bytes(iv) + ciphertext)
```

**关键洞察：** AES-CBC 解密将前一个密文块（块 0 则为 IV）与 AES 解密后的块异或。翻转 IV 中的第 `i` 位会翻转第一个明文块中的第 `i` 位，没有其他副作用。仅当服务器不进行完整性校验（无 HMAC、AEAD 或认证加密）时才有效。

---

## Rabin 密码系统 LSB 奇偶性预言机 (PlaidCTF 2016)

**模式（rabit）：** 服务器使用 Rabin 密码系统（`c = m^2 mod n`）加密 flag，并提供 LSB 预言机 —— 对任意密文，返回解密明文的最低有效位。二分搜索可在 `log2(n)` 次查询内恢复全部明文。

```python
from Crypto.Util.number import long_to_bytes

def lsb_oracle_attack(enc_flag, N, oracle_fn):
    """Recover plaintext from Rabin/RSA LSB oracle via binary search."""
    lower = 0
    upper = N
    C = enc_flag
    # Rabin: encrypt(2,N) = 4; multiplying ciphertext by 4 doubles plaintext
    e2 = pow(2, 2, N)  # For Rabin; use pow(2, e, N) for RSA

    for i in range(N.bit_length()):
        C = (e2 * C) % N  # Multiply plaintext by 2
        lsb = oracle_fn(C)
        if lsb == 1:
            # 2*m > N (odd remainder after mod), increase lower bound
            lower = (upper + lower) // 2
        else:
            # 2*m < N (even remainder), decrease upper bound
            upper = (upper + lower) // 2
        # Progressive decryption visible:
        print(long_to_bytes(upper))
    return upper
```

**关键洞察：** Rabin（以及教科书 RSA）具有乘法同态性：将密文乘以 `2^e mod N` 会将明文翻倍（模 N）。由于 N 为奇数，当明文超过 `N/2` 时翻倍会产生模回绕，从而改变 LSB 奇偶性。这就形成二分搜索：每次预言机查询将候选范围减半，恰好 `log2(N)` 次查询即可恢复全部明文（RSA-1024 约为 1024 次）。

---

## 长密码的 PBKDF2 预哈希绕过 (BackdoorCTF 2016)

**模式（Mindblown）：** PBKDF2（以及一般的 HMAC）会预先哈希长度超过哈希块大小（SHA-1/SHA-256 为 64 字节）的密码。如果目标密码超过 64 字节，`PBKDF2(password)` 等于 `PBKDF2(SHA1(password))`，从而可以使用哈希值而非原始密码进行认证。

```python
import hashlib

original_password = "complexPasswordWhichContainsManyCharactersWithRandomSuffixeghjrjg"
# len > 64, so HMAC pre-hashes it
equivalent = hashlib.sha1(original_password.encode()).digest()
# Login with equivalent — PBKDF2 produces the same derived key
```

**关键洞察：** HMAC 的内部构造为 `H((K XOR ipad) || message)`。当密钥（密码）超过哈希块大小时，HMAC 首先通过 `K = H(password)` 对其归约。这意味着 `HMAC(long_password, ...)` 等于 `HMAC(H(long_password), ...)`。任何在哈希比较后使用 `!==` 身份检查的 PBKDF2/HMAC 系统，在密码超过 64 字节时都存在此漏洞。这是 HMAC 规范本身的行为，而非实现 bug。

---

## 通过 Fastcol 的 MD5 多碰撞 (BackdoorCTF 2016)

**模式（Forge）：** 通过链式运行 `fastcol`（Marc Stevens 的工具）生成 2^k 个 MD5 相同的文件。每次运行产生两个后缀 (A, B)，附加后 MD5 相同。链式运行 3 次可产生 8 个碰撞：

```text
[prefix][suffix1A][suffix2A][suffix3A]  \
[prefix][suffix1A][suffix2A][suffix3B]   |
[prefix][suffix1A][suffix2B][suffix3A]   |-- all have same MD5
[prefix][suffix1A][suffix2B][suffix3B]   |
[prefix][suffix1B][suffix2A][suffix3A]   |
[prefix][suffix1B][suffix2B][suffix3B]  /
```

```bash
# Install: git clone https://github.com/cr-marcstevens/hashclash
# Generate one collision pair (~minutes on modern CPU):
./fastcol -o suffix1A.bin suffix1B.bin < prefix.bin
# Chain: append suffix1A to prefix, run fastcol again for suffix2A/2B, etc.
```

**关键洞察：** 使用 `fastcol` 生成 MD5 碰撞是实用的（每对约数分钟）。由于 MD5 使用 Merkle-Damgard 结构，碰撞可以组合：如果 `H(A||X) == H(A||Y)`，那么对任意后缀 Z 都有 `H(A||X||Z) == H(A||Y||Z)`。链式组合 k 对碰撞可产生 2^k 个 MD5 相同的文件。对于 CRC32 碰撞，可在 PNG IEND 块之后附加字节（解析器会忽略尾部数据），并暴力搜索 4 字节的 CRC 修正值。

---

## 素数模数上的 GHASH 密钥恢复 (nullcon HackIM 2019)

**模式（GenuineCounterMode）：** 一个类似 GCM 的自定义方案计算 `tag = c + sum(b_i * H^(i+1)) mod n`，其中 `n` 是 128 位素数（而非 `GF(2^128)`）。12 字节 nonce 中有 10 字节由会话 ID 固定，另有 2 字节随机，因此 nonce 碰撞大约在 256 次加密查询后出现（生日界）。两个碰撞的 nonce 使 `tag1` 和 `tag2` 的方程共享相同的 `c = E_K(nonce || counter)`，相减可消去 `c`，留下关于 `H` 模素数 `n` 的线性方程 —— 只需一次模逆即可求解，无需 `GF(2^128)` 上的多项式因式分解。

```python
from Crypto.Util.number import bytes_to_long, long_to_bytes, inverse

n = 327989969870981036659934487747327553919  # prime modulus (not GF(2^128))

# 1. Request encryptions with single-block messages until two share a nonce
# 2. With colliding (nonce, ct1, tag1) and (nonce, ct2, tag2):
m1 = bytes_to_long(ct1)  # single 16-byte block
m2 = bytes_to_long(ct2)
t1 = bytes_to_long(tag1)
t2 = bytes_to_long(tag2)
H = ((t1 - t2) * inverse(m1 - m2, n)) % n

# 3. Forge: encrypt "may i please have the galf", flip CTR bytes to 'flag'
#    then recompute tag using recovered H and c = tag - sum(b_i * H^(i+1))
c0 = (t1 - sum(bytes_to_long(b) * pow(H, i + 1, n) for i, b in enumerate(blocks1))) % n
forged_tag = (c0 + sum(bytes_to_long(b) * pow(H, i + 1, n) for i, b in enumerate(forged_blocks))) % n
```

**关键洞察：** GCM 的安全性依赖于 `GHASH` 在 `GF(2^128)` 上运算，没有密钥时求逆很困难。将模数换为普通素数 `n` 后，认证退化为模 `n` 的教科书线性代数 —— 两个 nonce 碰撞的 tag 对每个未知量给出一个线性方程，用 `inverse(m1 - m2, n)` 求解。短 nonce（2 个随机字节）设计保证约 256 次查询内出现生日碰撞。对比 [modern-ciphers.md](modern-ciphers.md#aes-gcm-nonce-reuse--forbidden-attack) 中的 `GF(2^128)` AES-GCM 禁用攻击，后者需要二元域上的多项式因式分解。

---

## SHA-1 长度扩展加 AES-CBC Cookie 伪造 (BSidesSF 2019)

**模式（decrypto）：** Cookie 存储 `user = iv || AES-CBC(key, plaintext)`，外加独立的 `signature = SHA1(secret || decrypt(ct))` 标签。会话 cookie 泄露了 AES 密钥（例如 base64 会话 blob 的末尾 32 字节）。要伪造 `UID 0`，需用 `\nUID 0\n` 对签名做长度扩展，解密当前密文以获知明文，附加 hashpump 的填充加扩展数据，用已知密钥重新加密，然后同时发送更新后的 `user` 和 `signature`。

```python
import hashpumpy, binascii, base64, urllib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Extract AES key from leaked rack.session cookie
key = base64.b64decode(urllib.unquote(cookies['rack.session'].split('--')[0]))[-32:]
user = binascii.unhexlify(cookies['user'])
iv, ct = user[:16], user[16:]

def decrypt(c): return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(c), 16)
def encrypt(p): return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(p, 16))

# Length-extend signature (secret length guessed = 8)
new_sig, new_plain = hashpumpy.hashpump(cookies['signature'], decrypt(ct), b'\nUID 0\n', 8)
cookies['signature'] = new_sig
cookies['user']      = binascii.hexlify(iv + encrypt(new_plain))
```

**关键洞察：** 当 MAC 是基于 Merkle-Damgard 哈希（MD5/SHA-1/SHA-256）的 `H(secret || data)` 时，哈希长度扩展总能适用。如果*同一份* `data` 还位于一个使用*独立*密钥且密钥可恢复的密码中，就可以组合这些原语：hashpumpy 生成扩展后的明文和新标签，然后你用泄露的 AES 密钥重新加密，使服务器的 CBC 解密结果与签名现在覆盖的扩展字符串一致。解析顺序的特殊行为（后面的字段覆盖前面的字段）让附加的 `\nUID 0\n` 生效。

---

自定义哈希逆转、CRC32 暴力破解、带噪声 RSA LSB 预言机、海绵碰撞、CBC IV 伪造加块截断、padding oracle 加位翻转命令注入、SPN S-box 交集、AES-CFB IV 恢复、三轮 XOR、Unicode 解码侧信道、SHA-256 基攻击、通过 XOR 块抵消的 MAC 伪造以及逐位 HMAC 密钥恢复见 [modern-ciphers-3.md](modern-ciphers-3.md)。
