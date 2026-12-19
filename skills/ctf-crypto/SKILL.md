---
name: ctf-crypto
description: 提供针对 CTF 挑战的密码学攻击技术。适用于攻击加密、哈希、签名、ZKP、PRNG，或涉及 RSA、AES、ECC、格、LWE、CVP、数论、Coppersmith、Pollard、Wiener、padding oracle、GCM、密钥派生或流密码/分组密码弱点的数学密码学问题。
license: MIT
compatibility: 需要具备文件系统访问能力的 agent（Claude Code 或类似工具），并可使用 bash、Python 3 及互联网以安装工具。
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF 密码学

密码学 CTF 挑战的快速参考。每种技术在此有一句话简介；完整细节和代码见各支撑文件。

## 前置条件

**Python 包（全平台）：**
```bash
pip install pycryptodome z3-solver sympy gmpy2 hashpumpy fpylll py_ecc
# Coppersmith (optional): pip install coppersmith
# Alternative Coppersmith lib: git clone https://github.com/jvdsn/crypto-attacks ~/.ctf-tools/crypto-attacks && pip install -r ~/.ctf-tools/crypto-attacks/requirements.txt
```

**Linux (apt)：**
```bash
apt install hashcat
```

**macOS (Homebrew)：**
```bash
brew install hashcat
```

**手动安装：**
- SageMath（可选 — 仅用于旧版 Sage 回退片段（折叠区段））— Linux：`apt install sagemath`，macOS：`brew install --cask sage`
- RsaCtfTool — `git clone https://github.com/RsaCtfTool/RsaCtfTool`（自动化 RSA 攻击）
- crypto-attacks (Coppersmith) — `git clone https://github.com/jvdsn/crypto-attacks ~/.ctf-tools/crypto-attacks` + `pip install -r ~/.ctf-tools/crypto-attacks/requirements.txt`（`pip install coppersmith` 的替代方案）

> **注意：** `gmpy2` 需要 libgmp — Linux：`apt install libgmp-dev`，macOS：`brew install gmp`。

## 附加资源

- [classic-ciphers.md](classic-ciphers.md) - 古典密码：Vigenere（+ Kasiski 检验）、Atbash、替换轮、XOR 变体（+ 多字节频率分析）、确定性 OTP、级联 XOR、书本密码、OTP 密钥复用 / many-time pad、变长同音替换、网格置换密码密钥空间缩减、基于图像的 Caesar 移位密码、通过文件格式头恢复 XOR 密钥
- [modern-ciphers.md](modern-ciphers.md) - 现代密码攻击：AES（CFB-8、ECB 泄露）、CBC-MAC/OFB-MAC、padding oracle、S-box 碰撞、GF(2) 消元、LCG 部分输出恢复、复合模数上的仿射密码、使用派生密钥的 AES-GCM、AES-GCM nonce 复用（forbidden attack）、类 Ascon 减轮差分密码分析、自定义线性 MAC 伪造、CBC padding oracle（完整分组解密）、Bleichenbacher RSA PKCS#1 v1.5 padding oracle（ROBOT）、生日攻击 / 中间相遇、CRC32 碰撞签名伪造、通过逐字节置零 oracle 恢复 AES 密钥、通过错误消息解密 oracle 伪造 AES-CBC 密文
- [modern-ciphers-2.md](modern-ciphers-2.md) - 现代密码攻击（第 2 部分）：Blum-Goldwasser 比特扩展 oracle、哈希长度扩展、压缩 oracle（CRIME 风格）、通过循环检测反转哈希函数时间、OFB 模式可逆 RNG 反向解密、通过公钥哈希 XOR 的弱密钥派生、HMAC-CRC 线性攻击、OFB 模式下的 DES 弱密钥、SRP 协议绕过、修改版 AES S-Box 暴力破解、减轮 AES 的平方攻击、AES-ECB 逐字节选择明文、AES-ECB 剪切粘贴分组操控、AES-CBC IV 比特翻转认证绕过、Rabin LSB 奇偶 oracle、PBKDF2 预哈希绕过、通过 fastcol 的 MD5 多重碰撞
- [modern-ciphers-3.md](modern-ciphers-3.md) - 现代密码攻击（第 3 部分）：自定义哈希状态反转、小 payload 的 CRC32 暴力破解、带噪声 RSA LSB oracle 纠错、海绵哈希 MITM 碰撞、CBC IV 伪造 + 分组截断、padding oracle 到 CBC 比特翻转 RCE、SPN S-box 交集攻击、从时间戳种子的 PRNG 恢复 AES-CFB IV、三轮 XOR 协议密钥抵消、AES-CBC UnicodeDecodeError 侧信道 oracle、用于 XOR 聚合哈希绕过的 SHA-256 基攻击、通过 XOR 分组抵消伪造自定义 MAC、通过 XOR+加法算术恢复 HMAC 密钥
- [modern-ciphers-4.md](modern-ciphers-4.md) - 现代密码攻击（第 4 部分）：在 $2^{130}-5$ 上的 ChaCha20-Poly1305 nonce 复用 forbidden attack（RFC 8439，CTR $C_1\oplus C_2=P_1\oplus P_2$，通过 galois/sympy 的 Poly1305 $\sum c_i r^{n-i}$，2 条消息 $ad=""$ 向量）、partitioning-oracle / key-committing AEAD 分裂格、海绵通用性（SHA-3/Keccak $0x06$ vs $0x01$，Ascon/Gimli/Sparkle rate/capacity/rounds/pad 表 + 端序工作流）、eSTREAM Trivium 1152 轮预热与 cube attack 大纲（Grain）
- [stream-ciphers.md](stream-ciphers.md) - 流密码攻击：LFSR（Berlekamp-Massey、相关攻击、已知明文、Galois 与 Fibonacci、通过自相关的 Galois 抽头恢复）、RC4 第二字节偏差、XOR 连续字节相关性
- [rsa-attacks.md](rsa-attacks.md) - RSA 攻击：小 e（立方根）、公共模数、Wiener、Pollard p-1、Hastad 广播、带线性填充的 Hastad（Coppersmith）、Franklin-Reiter 相关消息（e=3）、Coppersmith 线性相关素数、Fermat/相邻素数、多素数、限制数字、Coppersmith 结构化素数、Manger oracle、多项式哈希
- [rsa-attacks-2.md](rsa-attacks-2.md) - RSA 攻击（专项）：RSA p=q 验证绕过、立方根 CRT gcd(e,phi)>1、从 phi(n) 倍数分解、乘法同态签名伪造、通过进制表示的弱密钥生成、gcd(e,phi)>1 的 RSA 指数约简、批量 GCD 共享素数分解、从 dp/dq/qinv 部分密钥恢复、RSA-CRT 故障攻击、同态解密 oracle 绕过、小素数 CRT 分解、Montgomery 约简计时攻击、Bleichenbacher 低指数签名伪造、e=1 及构造模数的 RSA 签名绕过
- [ecc-attacks.md](ecc-attacks.md) - ECC 攻击：小子群、无效曲线、Smart 攻击（异常曲线，含 Sage 代码）、故障注入、时钟群 DLP、Pohlig-Hellman、ECDSA nonce 复用、Ed25519 扭转侧信道、DSA nonce 复用、通过 k 生成中的 MD5 碰撞恢复 DSA 密钥、X25519 低阶点 + 全零检查
- [dh-attacks.md](dh-attacks.md) - 经典有限域 DH：平凡 g（0/1/p-1）、p-1 光滑时的 Pohlig-Hellman、小子群限制 / 通过 CRT 的 Lim-Lee 静态密钥恢复、静态与临时 + Logjam 降级分诊
- [zkp-and-advanced.md](zkp-and-advanced.md) - ZKP/图 3 着色、Z3 求解器指南、混淆电路、Shamir SSS、二元组约束求解、竞态条件、Groth16 损坏设置、DV-SNARG 伪造、用于置换恢复的 KZG 配对 oracle、Shamir SSS 复用多项式系数
- [prng.md](prng.md) - PRNG 攻击（基础）：MT19937、通过 GF(2) 魔法矩阵恢复 MT 浮点数以预测 token、LCG、GF(2) 矩阵 PRNG、通过 Z3 恢复 V8 XorShift128+ Math.random 状态、middle-square、确定性 RNG 爬山、随机模式 oracle、基于时间的种子、通过 ctypes 同步 C srand/rand、密码破解、logistic map 混沌 PRNG
- [prng-attacks.md](prng-attacks.md) - PRNG 攻击（CTF 时代，2017+）：MT 子集和种子恢复、MT19937 约束传播、通过 Z3 反转 Rule 86 元胞自动机、Java LCG 中间相遇部分取模、通过模逆的 LCG 反向步进、LFSR 位折叠 ASCII 奇偶性、Z3 求解时间计时 oracle、randcrack DSA k 预测、format-string PRNG 种子偏移、NTP 污染的 PRNG UUID XOR
- [historical.md](historical.md) - 历史密码（Lorenz SZ40/42、书本密码实现）
- [advanced-math.md](advanced-math.md) - 高级数学攻击（同源、Pohlig-Hellman、用于一般 DLP 的 baby-step giant-step（BSGS）、LLL、通过 LLL 的 Merkle-Hellman 背包、通过 Howgrave-Graham hg_matrix -> IntegerMatrix -> LLL -> sympy Poly 的 Coppersmith（beta=0.5、monic 检查、dim>100 时可选 flatter）、四元数 RSA、GF(2)[x] CRT、S-box 碰撞代码、LWE 格 CVP 攻击、非素数模数上的仿射密码、通过 GF(2) 线性代数的内省 CRC）
- [lattice-and-lwe.md](lattice-and-lwe.md) - 格攻击分诊与工作流：LLL/BKZ/Babai、来自部分或有偏 nonce 的 HNP、截断 LCG 状态恢复、LWE 嵌入与 CVP、Ring-LWE / Module-LWE 识别、NTRU 格 B=[[qI 0],[H I]]（negacyclic、BKZ、中心化 g）、GGH 嵌入 [[B 0],[c lambda]] 扫 lambda、Mersenne AJPS p=2^n-1 n=11213 w=10 6x6 s=5、BDD predicate/LadderLeak >100 签名 1-4 比特、正交格、子集和 / 背包，以及常见失败模式
- [post-quantum.md](post-quantum.md) - 后量子识别：ML-KEM（Kyber）k=2/3/4 q=3329 etau dv、ML-DSA、Falcon、Module-LWE 扁平化、FO 失败 oracle、NTT、Kannan/Bai-Galbraith/Arora-Ge/estimator 决策树、Mersenne AJPS 细节
- [exotic-crypto.md](exotic-crypto.md) - 奇异代数结构（辫群 DH / Alexander 多项式、单调函数求逆、热带半环 residuation、Paillier 密码系统、Hamming 码螺旋交织、ElGamal 通用重加密、FPE Feistel 暴力破解、二十面体对称群密码、Goldwasser-Micali 复制 oracle）
- [exotic-crypto-2.md](exotic-crypto-2.md) - 奇异代数结构（第 2 部分，2017+）：BB-84 QKD MITM、ElGamal 平凡 DLP（B=p-1）、通过同态倍增的 Paillier LSB oracle、差分隐私噪声抵消、同态加密比特提取、通过 Jordan 标准型的矩阵上 ElGamal、通过 Pollard 的 OSS 签名伪造、无私钥的 Cayley-Purser 解密、BIP39 部分助记词校验和暴力破解、Asmuth-Bloom CRT 阈值恢复、多项式素数 Rabin、LCG 周期检测、Vandermonde 多项式系数恢复

---

## 何时切换

- 如果真正的阻塞点是理解二进制、混淆客户端或奇怪 VM，切换到 `/ctf-reverse`。
- 如果挑战主要是在任何解密开始前进行数据包雕取、磁盘恢复或 stego 提取，切换到 `/ctf-forensics`。
- 如果任务只是在密码部分解决后针对有漏洞的网络服务实现 exploit，切换到 `/ctf-pwn` 或 `/ctf-web`。
- 如果密码学挑战涉及对抗性 ML、模型提取或基于神经网络的密码，切换到 `/ctf-ai-ml`。
- 如果挑战实际上是编码谜题、深奥密码或 polyglot 技巧而非真正密码分析，切换到 `/ctf-misc`。

## 快速开始命令

```bash
# Identify cipher type
python3 -c "from Crypto.Util.number import *; n=<N>; print(f'bits={n.bit_length()}')"

# RSA quick check
python3 -c "from sympy import factorint; print(factorint(<n>))"  # Small factors?
openssl rsa -pubin -in key.pub -text -noout  # Extract n, e from PEM

# Quick factorization tools
python3 RsaCtfTool.py -n <n> -e <e> --uncipher <c>

# XOR analysis
python3 -c "from pwn import xor; print(xor(bytes.fromhex('<hex>'), b'flag{'))"

# Hash identification
hashid '<hash>'
hashcat --identify '<hash>'

# Quick factorization (sympy, primary)
python3 -c "from sympy import factorint; print(factorint(<n>))"
# Sage alternative: sage -c "print(factor(<n>))"
```

## 古典密码

- **Caesar：** 频率分析或暴力破解 26 个密钥
- **Vigenere：** 利用 flag 格式前缀的已知明文攻击；从 `(ct - pt) mod 26` 推导密钥。密钥长度未知时使用 Kasiski 检验（重复序列距离的 GCD）
- **Atbash：** A<->Z 替换；在挑战名称中寻找 "Abashed" 提示
- **替换轮：** 暴力破解内/外字母映射的所有旋转
- **多字节 XOR：** 按密钥位置拆分密文，独立对每列进行频率分析；用英文字母频率打分（空格 = 0x20）
- **级联 XOR：** 暴力破解第一个字节（256 次尝试），其余确定性推出
- **XOR 旋转（2 的幂）：** 偶数/奇数位永不混合；只有 4 个候选状态
- **弱 XOR 验证：** 单字节 XOR 检查通过率 1/256；有足够预算时暴力破解
- **确定性 OTP：** 已知明文 XOR 恢复密钥流；匹配负载均衡后端
- **OTP 密钥复用（many-time pad）：** `C1 XOR C2 XOR known_P = unknown_P`；无已知明文时进行 crib dragging
- **同音（变长）：** 多字符密文组映射到单个明文字符。寻找具有相同子 n-gram 频率的 n-gram，替换为符号，按单表替换求解。见 [classic-ciphers.md](classic-ciphers.md#variable-length-homophonic-substitution-asis-ctf-finals-2013)。
- **网格置换密码：** 带独立行/列置换的 5x5 网格将密钥空间缩减到 5! x 5! = 14,400；毫秒级暴力破解。见 [classic-ciphers.md](classic-ciphers.md#grid-permutation-cipher-keyspace-reduction-bsidessf-2026)。
- **基于图像的 Caesar 移位：** 像素行/列按每条带偏移移位；比较原图与移位图，从移位量提取 ASCII 编码 flag。见 [classic-ciphers.md](classic-ciphers.md#image-based-caesar-shift-ciphers-bsidessf-2026)。
- **Polybius 方阵密码：** 5x5 网格将字母对映射到明文；数字/坐标编码位置。见 [classic-ciphers.md](classic-ciphers.md#polybius-square-cipher-qiwi-infosec-2016)。
- **通过文件格式头恢复 XOR 密钥：** 文件声称是 PDF/PNG/ZIP 但 `file` 报告 "data"。将前几个字节与预期魔数 XOR 推导重复密钥；利用尾部结构（`%%EOF`、IEND marker）扩展。见 [classic-ciphers.md](classic-ciphers.md#xor-key-recovery-via-file-format-headers-metactf-flash-2026)。

查看 [classic-ciphers.md](classic-ciphers.md) 获取完整代码示例。

## 现代密码攻击

- **AES-ECB：** 分组重排、逐字节选择明文后缀恢复（每字节 256 次查询，工具：FeatherDuster `ecb_cpa_decrypt`）；图像 ECB 保留视觉模式。ECB 剪切粘贴：拼接密文分组伪造 JSON 字段（例如 `is_admin: true`）。见 [modern-ciphers-2.md](modern-ciphers-2.md#aes-ecb-byte-at-a-time-chosen-plaintext-abctf-2016)。
- **AES-CBC：** 比特翻转修改明文；padding oracle 无需密钥解密。IV 比特翻转：翻转 IV 中的特定位以改变首个明文分组（要求无 MAC）。见 [modern-ciphers-2.md](modern-ciphers-2.md#aes-cbc-iv-bit-flip-authentication-bypass-google-ctf-2016)。
- **CBC IV 伪造 + 分组截断：** XOR IV 字节以改变解密后的分组 0；剥离尾部密文分组（CBC 无长度完整性）。当 MAC 嵌入密文时伪造认证 token。见 [modern-ciphers-3.md](modern-ciphers-3.md#cbc-iv-forgery--block-truncation-for-authentication-bypass-0ctf-2017)。
- **Padding oracle 到 CBC 比特翻转 RCE：** 串联 padding oracle（恢复明文）与 CBC 比特翻转（注入 shell 元字符），通过加密参数实现命令注入。见 [modern-ciphers-3.md](modern-ciphers-3.md#padding-oracle-to-cbc-bitflip-command-injection-bsidessf-2017)。
- **AES-CFB-8：** 静态 IV 配合 8 位反馈，在 16 个已知字节后可重建状态
- **CBC-MAC/OFB-MAC：** 用 XOR 密钥流伪造签名：`new_sig = old_sig XOR block_diff`
- **S-box 碰撞：** 非置换 S-box（`len(set(sbox)) < 256`）支持 4,097 次查询密钥恢复
- **GF(2) 消元：** 线性哈希函数（XOR + 旋转）通过 GF(2) 上的高斯消元求解
- **Padding oracle：** 通过修改前一分组并测试填充有效性进行逐字节解密
- **LFSR 流密码：** Berlekamp-Massey 从 2L 密钥流比特恢复反馈多项式；相关攻击破解带偏置组合函数的组合生成器
- **Galois LFSR 抽头恢复：** 将已知文件头（PNG/PDF/ZIP）与密文 XOR 得到密钥流；分成 N 位窗口，对 LSB=1 的转换计算 `(state >> 1) XOR next_state` 直接恢复抽头掩码。自相关滑动找到正确长度。见 [stream-ciphers.md](stream-ciphers.md#galois-lfsr-tap-recovery-via-autocorrelation-bsidessf-2026)。
- **OFB + 可逆 RNG：** 任意分组的已知明文都会泄露 RNG 状态；若状态转换是双射，反向运行 RNG 解密所有分组。见 [modern-ciphers-2.md](modern-ciphers-2.md#ofb-mode-with-invertible-rng-backward-decryption-bsidessf-2026)。
- **弱密钥派生（公钥哈希 XOR）：** 从 `SHA256(public_key) XOR seed` 派生的 AES 密钥无需私钥即可完全恢复；"hybrid" RSA+AES 不提供安全性。见 [modern-ciphers-2.md](modern-ciphers-2.md#weak-key-derivation-via-public-key-hash-xor-bsidessf-2026)。
- **HMAC-CRC 线性：** CRC 在 GF(2) 上是线性的，因此 HMAC-CRC 密钥可通过多项式算术从单个消息-MAC 对恢复。见 [modern-ciphers-2.md](modern-ciphers-2.md#hmac-crc-linearity-attack-boston-key-party-2016)。
- **OFB 中的 DES 弱密钥：** 4 个 DES 弱密钥使加密自逆；OFB 密钥流以周期 2 循环，退化为 16 字节重复 XOR。见 [modern-ciphers-2.md](modern-ciphers-2.md#des-weak-keys-in-ofb-mode-boston-key-party-2016)。
- **平方攻击（减轮 AES）：** 4 轮 AES 被积分密码分析攻破：256 明文 lambda 集，通过 XOR-sum = 0 区分器猜测最后一轮密钥字节。见 [modern-ciphers-2.md](modern-ciphers-2.md#square-attack-on-reduced-round-aes-0ctf-2016)。
- **AES-GCM nonce 复用（forbidden attack）：** 相同 nonce = CTR 密钥流复用 + 通过 GF(2^128) 多项式分解恢复 GHASH 认证密钥。工具：`nonce-disrespect`。见 [modern-ciphers.md](modern-ciphers.md#aes-gcm-nonce-reuse--forbidden-attack)。
- **SRP 协议绕过：** 发送 `A = 0` 或 `A = n` 强制共享密钥为 0，完全绕过密码验证。见 [modern-ciphers-2.md](modern-ciphers-2.md#srp-secure-remote-password-protocol-bypass-via-modular-arithmetic-asis-ctf-finals-2016)。
- **修改版 AES S-Box 暴力破解：** 只有 16 个唯一输出的自定义 S-Box 降低密钥熵；每轮可暴力破解的密钥字节变得可行。见 [modern-ciphers-2.md](modern-ciphers-2.md#modified-aes-s-box-brute-force-recovery-h4ckit-ctf-2016)。
- **Rabin LSB 奇偶 oracle：** Rabin 密文 `c = m^2 mod n` 配合 LSB oracle，可在 `log2(n)` 次查询中通过乘法同态（`c * 4 mod n` 使明文翻倍）二分恢复明文。见 [modern-ciphers-2.md](modern-ciphers-2.md#rabin-cryptosystem-lsb-parity-oracle-plaidctf-2016)。
- **带噪声 RSA LSB oracle 纠错：** 当 LSB oracle 有零星错误时，先运行标准攻击再检查输出字符集。在错误位置翻转 oracle 结果以纠正剩余解密。见 [modern-ciphers-3.md](modern-ciphers-3.md#noisy-rsa-lsb-oracle-with-post-hoc-error-correction-sharifctf-7-2016)。
- **PBKDF2 预哈希绕过：** HMAC 会预哈希超过 64 字节的密钥（SHA-1/SHA-256 分组大小）。当原始密码超过 64 字节时，用 `SHA1(password)` 代替 `password` 登录。见 [modern-ciphers-2.md](modern-ciphers-2.md#pbkdf2-pre-hash-bypass-for-long-passwords-backdoorctf-2016)。
- **MD5 多重碰撞（fastcol）：** 链式运行 `fastcol` 生成 2^k 个 MD5 相同的文件。Merkle-Damgard 组合：碰撞通过追加后缀传播。见 [modern-ciphers-2.md](modern-ciphers-2.md#md5-multi-collision-via-fastcol-backdoorctf-2016)。
- **自定义哈希状态反转：** 当迭代哈希泄露中间状态时，通过反演状态更新方程隔离每个分组的哈希值，然后独立暴力破解每个 4 字节分组。见 [modern-ciphers-3.md](modern-ciphers-3.md#custom-hash-state-reversal-via-known-intermediates-backdoorctf-2016)。
- **CRC32 暴力破解（小 payload）：** ZIP CRC32 头未加密；通过将所有可打印字符串与存储的 CRC32 比对，暴力破解小文件（≤ 6 字节）的内容。见 [modern-ciphers-3.md](modern-ciphers-3.md#crc32-brute-force-for-small-payloads-backdoorctf-2016)。
- **通过 XOR 分组抵消伪造自定义 MAC：** 当 MAC 密钥流周期性重复时，构造三个查询使填充分组通过 XOR 抵消，伪造任意目标命令的 MAC。见 [modern-ciphers-3.md](modern-ciphers-3.md#custom-mac-forgery-via-xor-block-cancellation-with-key-rotation-plaidctf-2018)。
- **HMAC 密钥恢复（XOR + 加法算术）：** 使用 `sha256((key XOR msg) + msg)` 的缺陷 HMAC 泄露密钥比特：`msg=0` 给出 `sha256(key)`，`msg=2^i` 当且仅当密钥比特 `i` 置位时匹配。见 [modern-ciphers-3.md](modern-ciphers-3.md#bit-by-bit-hmac-key-recovery-via-xor-plus-addition-arithmetic-midnight-sun-ctf-2018)。
- **AES-CBC 密文伪造（错误消息 oracle）：** 服务器在错误消息中泄露解密字节；发送零分组了解中间状态，与期望明文 XOR 逐分组伪造密文。见 [modern-ciphers.md](modern-ciphers.md#aes-cbc-ciphertext-forging-via-error-message-decryption-oracle-nuit-du-hack-ctf-2018)。

查看 [modern-ciphers.md](modern-ciphers.md) 和 [modern-ciphers-2.md](modern-ciphers-2.md) 获取完整代码示例。

## RSA 攻击

- **小 e 小消息：** 取 e 次根
- **公共模数：** 扩展 GCD 攻击
- **Wiener 攻击：** 小 d
- **Fermat 分解：** p 与 q 接近
- **Pollard p-1：** p-1 光滑
- **Hastad 广播：** 同一消息、多个 e=3 加密
- **连续素数：** q = next_prime(p)；找到 sqrt(N) 以下第一个素数
- **多素数：** 用 sympy 分解 N；从所有因子计算 phi
- **限制数字素数：** 从 LSB 按位分解并做模剪枝
- **Coppersmith 结构化素数：** 部分已知素数；通过 coppersmith 库 small_roots（详情中有 Sage 回退）
- **Manger oracle（简化）：** 阶段 1 倍增 + 阶段 2 二分查找；64 位密钥约 128 次查询
- **RSA-OAEP 上的 Manger（计时）：** Python `or` 短路在 Y != 0 时跳过昂贵的 PBKDF2，制造快/慢计时 oracle。完整 3 步攻击（1024 位 RSA 约 1024 次迭代）。用已知快/慢样本校准计时边界。
- **多项式哈希（平凡根）：** 多项式哈希有 `g(0) = 0`；构造后缀使 `msg = 0 (mod P)`，签名为 0
- **GF(2)[x] 中的多项式 CRT：** 收集约 20 个余数 `r = flag mod f`，筛选互素，CRT 合并
- **复合模数上的仿射：** 在每个素因子域中 CRT；按素数 Gauss-Jordan
- **RSA p=q 验证绕过：** 设 `p=q` 使服务器计算错误的 `phi=(p-1)^2` 而非 `p*(p-1)`；测试解密失败，泄露密文
- **RSA 立方根 CRT（gcd(e,phi)>1）：** 当所有素数 ≡ 1 mod e，通过 `nthroot_mod` 逐素数计算 e 次根，枚举 CRT 组合（小 k 时 3^k 可行）
- **从 phi(n) 倍数分解：** `phi(n)` 的任意倍数（如 `e*d-1`）可通过 Miller-Rabin 平方根技术分解；每次尝试成功率 ≥ 1/2
- **通过进制表示的弱密钥生成：** 素数 `p = kp*B + tp` 且 kp 较小，在 n 中形成混合基数结构；暴力破解 kp*kq（2^24）完成分解
- **gcd(e,phi)>1 的 RSA（指数约简）：** 约简 `e' = e/g`，计算 `d' = e'^(-1) mod phi`，部分解密到 `m^g`，然后在整数上取 g 次根
- **RSA 部分密钥恢复（dp/dq/qinv）：** 部分 PEM 泄露中的 CRT 指数允许 O(e) 素数恢复：迭代 k，检查 `(dp*e-1)/k+1` 是否为素数。见 [rsa-attacks-2.md](rsa-attacks-2.md#rsa-partial-key-recovery-from-dp-dq-qinv-0ctf-2016)。
- **RSA-CRT 故障攻击：** 单次故障 CRT 签名通过 `gcd(s^e - m, n)` 泄露因子（Bellcore 攻击）。见 [rsa-attacks-2.md](rsa-attacks-2.md#rsa-crt-fault-attack--bit-flip-recovery-csaw-ctf-2016)。
- **RSA 同态解密绕过：** 乘法同态允许先查询 oracle 解密 `c`：用 `c * r^e mod n`，然后将结果除以 `r`。见 [rsa-attacks-2.md](rsa-attacks-2.md#rsa-homomorphic-decryption-oracle-bypass-ectf-2016)。
- **RSA 小素数 CRT 分解：** 当 `n` 有许多小素因子时，用试除分解，按素数求解 `m mod p_i`，CRT 合并。见 [rsa-attacks-2.md](rsa-attacks-2.md#rsa-with-small-prime-factors-and-crt-decomposition-hack-the-vote-2016)。
- **带线性填充的 Hastad 广播（Coppersmith）：** 当 `e` 个接收方各自在加密前施加已知仿射变换 `a_i*m+b_i`，CRT + Coppersmith small_roots 恢复 `m`。见 [rsa-attacks.md](rsa-attacks.md#hastad-broadcast-attack-with-linear-padding----coppersmith-plaidctf-2017)。
- **RSA Montgomery 约简计时攻击：** Montgomery 乘法中泄露的额外减法计数通过统计相关性从 MSB 到 LSB 揭示私钥比特。见 [rsa-attacks-2.md](rsa-attacks-2.md#rsa-timing-attack-on-montgomery-reduction-def-con-2017)。
- **Bleichenbacher 低指数签名伪造：** e=3 时，通过计算具有正确填充前缀的值的立方根伪造 PKCS#1 v1.5 签名；尾部垃圾吸收余数。见 [rsa-attacks-2.md](rsa-attacks-2.md#bleichenbacher-low-exponent-rsa-signature-forgery-google-ctf-2017)。
- **Franklin-Reiter 相关消息攻击（e=3）：** `m+pad1` 和 `m+pad2` 的两个密文，填充差已知；`Zmod(n)` 中的多项式 GCD 直接恢复 `m`。见 [rsa-attacks.md](rsa-attacks.md#franklin-reiter-related-message-attack-on-rsa-e3-n1ctf-2018)。
- **RSA 签名绕过（e=1、构造模数）：** 验证器接受用户提供的 `(n, e)`；设 `e=1` 且 `n = sig - PKCS1_pad(msg)`，使 `pow(sig, 1, n)` 等于预期填充哈希。见 [rsa-attacks-2.md](rsa-attacks-2.md#rsa-signature-bypass-with-e1-and-crafted-modulus-backdoorctf-2018)。
- **线性相关素数上的 Coppersmith：** 当 `q ~ k*p` 且 `k` 已知，近似 `q ~ sqrt(k*n)` 并对误差项使用 Coppersmith `small_roots`。将 Fermat 分解推广到非相邻素数。见 [rsa-attacks.md](rsa-attacks.md#coppersmith-attack-on-linearly-related-rsa-primes-asis-ctf-2018)。

查看 [rsa-attacks.md](rsa-attacks.md) 和 [advanced-math.md](advanced-math.md) 获取完整代码示例。

## 椭圆曲线攻击

- **小子群：** 检查曲线阶的小因子；Pohlig-Hellman + CRT
- **无效曲线：** 若缺少验证，发送较弱曲线上的点
- **奇异曲线：** 判别式 = 0；DLP 映射到加法/乘法群
- **Smart 攻击：** 异常曲线（阶 = p）；p-adic lift 在 O(1) 内求解 DLP
- **Baby-step giant-step（BSGS）：** O(sqrt(n)) 时间/空间的一般 DLP。与 Pohlig-Hellman 结合用于光滑阶群（`p-1` 或曲线阶的所有因子都很小）。sympy/fpylll BSGS+Pohlig-Hellman（Sage 替代方案已折叠）。见 [advanced-math.md](advanced-math.md#baby-step-giant-step-for-general-dlp)。
- **故障注入：** 比较正确与故障输出；逐位恢复密钥
- **时钟群（x^2+y^2=1）：** 阶 = p+1（不是 p-1！）；p+1 光滑时用 Pohlig-Hellman
- **同源：** 通过模多项式遍历图；通过 LCA 寻路
- **ECDSA nonce 复用：** 两个签名中相同 `r` 通过模运算泄露 nonce `k` 和私钥 `d`。检查重复 `r` 值
- **辫群 DH：** Alexander 多项式在辫拼接下是乘性的 — Eve 从公钥计算共享密钥。见 [exotic-crypto.md](exotic-crypto.md#braid-group-dh--alexander-polynomial-multiplicativity-dicectf-2026)
- **Ed25519 扭转侧信道：** 当密钥派生使用 `key = master * uid mod l` 时，余因子 h=8 泄露秘密标量比特；查询 2 的幂，检查 y 坐标一致性
- **热带半环 residuation：** 热带（min-plus）DH 被攻破 — 残量 `b* = max(Mb[i] - M[i][j])` 直接从公开矩阵恢复共享密钥
- **FPE Feistel 暴力破解：** 带 16 位轮密钥的格式保留加密可被暴力破解；剩余仿射 GF(2) 混合层通过高斯消元求解。见 [exotic-crypto.md](exotic-crypto.md#format-preserving-encryption-feistel-brute-force-bsidessf-2026)
- **二十面体对称密码：** 十二面体面置换构成 120 阶群；通过 API 探测构建所有置换的查找表，匹配可见面模式。见 [exotic-crypto.md](exotic-crypto.md#icosahedral-symmetry-group-cipher-bsidessf-2026)
- **Goldwasser-Micali 复制 oracle：** GM 每个密文加密一个比特；将单个密文值重复 N 次作为 N 位密钥，强制密钥全零或全一，可通过哈希 oracle 区分。128 次查询恢复完整 AES 密钥。见 [exotic-crypto.md](exotic-crypto.md#goldwasser-micali-ciphertext-replication-oracle-bsidessf-2026)
- **DSA nonce 复用：** 两个 DSA 签名中相同 r 通过与 ECDSA nonce 复用相同的公式泄露私钥。见 [ecc-attacks.md](ecc-attacks.md#dsa-nonce-reuse-for-private-key-recovery-volgactf-2016)。
- **DSA 有限 k 暴力破解：** 当 nonce `k` 很小（如 20 位），暴力破解所有 `k` 值并检查哪个产生已知 `r`。见 [ecc-attacks.md](ecc-attacks.md#dsa-limited-k-value-brute-force-asis-ctf-finals-2016)。
- **ECC 共享素数 GCD：** 多条 ECC 曲线在模数中共享素因子；`gcd(n1, n2)` 揭示共享素数。见 [ecc-attacks.md](ecc-attacks.md#ecc-shared-prime-factor-via-gcd-asis-ctf-finals-2016)。
- **通过 k 生成中的 MD5 碰撞恢复 DSA 密钥：** 当 nonce `k` 由 `MD5(prefix+counter)` 派生，使用 `fastcoll` 制造 MD5 前缀碰撞迫使 nonce 复用，然后标准私钥恢复。见 [ecc-attacks.md](ecc-attacks.md#dsa-key-recovery-via-md5-collision-on-k-generation-confidence-ctf-2017)。
- **BB-84 QKD MITM：** 模拟的无认证经典信道的 BB-84 允许完整 MITM — 独立与双方协商密钥，向一侧强制常量值。见 [exotic-crypto-2.md](exotic-crypto-2.md#bb-84-quantum-key-distribution-mitm-attack-plaidctf-2017)。

查看 [ecc-attacks.md](ecc-attacks.md)、[advanced-math.md](advanced-math.md) 和 [exotic-crypto.md](exotic-crypto.md) 获取完整代码示例。

## Diffie-Hellman 攻击

- **平凡 g：** 先尝试 `g = 0, 1, p-1` 和对端值 `A = 0, 1, p-1, p`；未验证范围检查会给出已知常量密钥。见 [dh-attacks.md](dh-attacks.md#trivial-generator-values-g--0-1-p-1)。
- **Pohlig-Hellman：** 分解 `p-1`；光滑意味着通过每个子群的 BSGS + CRT 得到完整 DLP。见 [dh-attacks.md](dh-attacks.md#pohlig-hellman-when-p-1-is-smooth)。
- **小子群限制 / Lim-Lee：** 静态密钥 + 带小因子的复合 `p-1`；发送阶 `r` 元素，通过 MAC/解密 oracle 暴力破解 `b mod r`，跨 `r_i` CRT。见 [dh-attacks.md](dh-attacks.md#small-subgroup-confinement--lim-lee-static-key-recovery-via-crt)。
- **X25519 低阶：** 余因子 8 + clamping 意味着小阶 `u` 强制全零 `K`；`u = 0, 1` 始终探测。缺少全零检查 = 1-2 次查询攻破。见 [ecc-attacks.md](ecc-attacks.md#x25519-low-order-points--all-zero-check-rfc-7748)。

## 格 / LWE 攻击

- **快速分诊：** 如果挑战给出模线性方程加上隐藏量很小、稀疏、有偏或仅部分泄露的承诺，先作为格候选处理。见 [lattice-and-lwe.md](lattice-and-lwe.md#quick-triage-is-this-a-lattice-problem)。
- **LLL / BKZ / Babai：** fpylll LLL.reduction / BKZ.reduction / GSO.Mat.babai / CVP.closest_vector（详情中有 Sage Matrix(ZZ).LLL() / M.BKZ 回退）— 先用 LLL，当 LLL 几乎成功时转到 BKZ，用 Babai 做近似 CVP。见 [lattice-and-lwe.md](lattice-and-lwe.md#core-tools-lll-bkz-babai-cvp-svp-asis-ctf-finals-2015-ctfzone-2017)。
- **来自部分 nonce 泄露的 HNP：** 部分或有偏的 ECDSA/Schnorr nonce 通常归约为 Hidden Number Problem 格；规范化方程，隔离有界误差，约简，必要时暴力破解最后几比特。见 [lattice-and-lwe.md](lattice-and-lwe.md#hidden-number-problem-hnp-partial-nonce--biased-nonce-nullcon-hackim-2020-ledger-donjon-ctf-2020)。
- **截断 LCG 状态恢复：** 仿射递推的高位或低位泄露通常只是伪装的 HNP；将每个状态写作 `observed * 2^t + hidden` 并求解小隐藏修正。见 [lattice-and-lwe.md](lattice-and-lwe.md#lcg-and-truncated-output-as-a-lattice-problem-x-mas-ctf-2018-fwordctf-2020)。
- **通过 CVP 的 LWE（Babai）：** 从 `[q*I | 0; A^T | I]` 构造格，使用 fpylll GSO.Mat.babai 或 CVP.closest_vector 找到最近向量，投影到三元 {-1,0,1}。注意服务器描述与实际编码之间的端序不匹配。
- **Ring-LWE / Module-LWE 识别：** 多项式或 negacyclic 结构往往看起来很吓人，但很多 CTF 用极小的系数、有 bug 的表示或足够的泄露将其削弱，扁平化回普通 LWE。见 [lattice-and-lwe.md](lattice-and-lwe.md#ring-lwe--module-lwe-recognition-notes-plaidctf-2016-dicectf-2022)。
- **正交格：** 隐藏子集或隐藏子空间问题可能需要先恢复正交格，然后从补空间重建实际二进制或短基。见 [lattice-and-lwe.md](lattice-and-lwe.md#orthogonal-lattices-hssp--ahssp-style-recovery-zer0pts-ctf-2022)。
- **用于近似 GCD 的 LLL：** fpylll LLL.reduction（详情中有 Sage Matrix(ZZ).LLL() 回退）— 格中的短向量揭示隐藏因子
- **子集和 / 背包：** 二进制背包和低密度子集和实例仍是经典格领域；构建标准基并寻找末坐标为零的约简行。见 [lattice-and-lwe.md](lattice-and-lwe.md#subset-sum--knapsack-via-lattice-reduction-hitcon-ctf-2017-backdoorctf-2023)。
- **多层挑战：** 几何 → 子空间恢复 → LWE → AES-GCM 解密链

查看 [advanced-math.md](advanced-math.md) 获取 LWE 求解示例代码，查看 [lattice-and-lwe.md](lattice-and-lwe.md) 获取攻击选择、嵌入和失败模式分诊。

## ZKP 与约束求解

- **ZKP 作弊：** 对于不可能问题（K4 3 着色），寻找哈希碰撞或预测 PRNG 盐
- **图 3 着色：** `nx.coloring.greedy_color(G, strategy='saturation_largest_first')`
- **Z3 求解器：** BitVec 用于位级，Int 用于任意精度；BPF/SECCOMP 过滤器求解
- **混淆电路（free XOR）：** XOR 三个真值表项恢复全局 delta
- **二元组替换：** 使用带自动机约束的 OR-Tools CP-SAT 处理已知明文结构
- **三元组分解：** 位置 mod n 形成独立的单表密码
- **Shamir SSS（确定性系数）：** 一个 share + 种子 RNG = 关于秘密的一元方程
- **竞态条件（TOCTOU）：** 同步并发请求绕过 `counter < N` 检查
- **Groth16 损坏设置（delta==gamma）：** 轻易伪造：A=alpha, B=beta, C=-vk_x。始终先检查验证器常量
- **Groth16 证明重放：** 无约束 nullifier + 无跟踪 = 从设置交易无限重放
- **DV-SNARG 伪造：** 有验证器 oracle 访问时，从无约束对学习秘密 v 值，通过 CRS 项抵消伪造
- **Shamir SSS 复用多项式系数：** 当每个秘密字节使用相同随机系数时，share 相减抵消所有随机性，只剩明文差异。见 [zkp-and-advanced.md](zkp-and-advanced.md#shamir-secret-sharing-with-reused-polynomial-coefficients-polictf-2017)。

查看 [zkp-and-advanced.md](zkp-and-advanced.md) 获取完整代码示例和求解器模式。

## 现代密码攻击（补充）

- **复合模数上的仿射：** `c = A*x+b (mod M)`，M 为合数（如 65=5*13）。通过 one-hot 向量恢复选择明文，按素因子 CRT 求逆。见 [modern-ciphers.md](modern-ciphers.md#affine-cipher-over-composite-modulus-nullcon-2026)。
- **自定义线性 MAC 伪造：** 基于 XOR 的签名在秘密分组上线性。从约 5 个已知对恢复秘密，为目标伪造。见 [modern-ciphers.md](modern-ciphers.md#custom-linear-mac-forgery-nullcon-2026)。
- **Manger oracle（RSA 阈值）：** RSA 乘法 + 对 `m*s < 2^128` 二分查找。约 128 次查询恢复 AES 密钥。
- **通过逐字节置零 oracle 恢复 AES 密钥：** 密钥槽索引中的整数溢出允许选择性字节置零；一次暴力破解一个字节（每字节 256，总共 4096）。见 [modern-ciphers.md](modern-ciphers.md#aes-key-recovery-via-byte-by-byte-zeroing-oracle-confidence-ctf-2017)。

## 通过 GF(2) 线性代数的内省 CRC

自引用 CRC：找到 CRC 等于自身的 ASCII 字符串。CRC 在 GF(2) 上线性，因此约束变为可解的线性系统。自由变量选择在可打印 ASCII 范围内。见 [advanced-math.md](advanced-math.md#introspective-crc-via-gf2-linear-algebra-google-ctf-2017)。

## CBC Padding Oracle 攻击

服务器泄露填充有效/无效 → 无需密钥解密任意 CBC 密文。每个 16 字节分组约 4096 次查询。使用 PadBuster 或 `padding-oracle` Python 库。见 [modern-ciphers.md](modern-ciphers.md#cbc-padding-oracle-attack)。

## Bleichenbacher RSA Padding Oracle（ROBOT）

RSA PKCS#1 v1.5 填充验证 oracle → 自适应选择密文明文恢复。RSA-2048 约 10K 次查询。通过计时影响 TLS 实现。见 [modern-ciphers.md](modern-ciphers.md#bleichenbacher--pkcs1-v15-rsa-padding-oracle)。

## 生日攻击 / 中间相遇

n 位哈希碰撞约 2^(n/2) 次尝试。中间相遇将双重加密从 O(2^(2k)) 降至 O(2^k)。见 [modern-ciphers.md](modern-ciphers.md#birthday-attack--meet-in-the-middle)。

- **海绵哈希 MITM 碰撞：** 当海绵 rate < 状态大小时，不受控状态字节支持 MITM — 以不受控字节为键预计算前向加密，向后搜索匹配。将 2^48 降至 2^24。见 [modern-ciphers-3.md](modern-ciphers-3.md#sponge-hash-collision-via-meet-in-the-middle-on-partial-state-bkp-2017)。

## 基于 CRC32 碰撞的签名伪造（iCTF 2013）

CRC32 是线性的 — 追加 4 个选定字节强制任意目标 CRC32，无需秘密即可伪造 `CRC32(msg || secret)` 签名。见 [modern-ciphers.md](modern-ciphers.md#crc32-collision-based-signature-forgery-ictf-2013)。

## Blum-Goldwasser 比特扩展 Oracle（PlaidCTF 2013）

每次 oracle 查询将密文扩展一比特以通过奇偶性泄露明文。操控 BBS 平方序列产生有效扩展密文。见 [modern-ciphers-2.md](modern-ciphers-2.md#blum-goldwasser-bit-extension-oracle-plaidctf-2013)。

## 哈希长度扩展攻击

利用 Merkle-Damgard 哈希（`hash(SECRET || user_data)`）— 追加任意数据并计算有效哈希而无需知道秘密。使用 `hashpump` 或 `hashpumpy`。见 [modern-ciphers-2.md](modern-ciphers-2.md#hash-length-extension-attack-plaidctf-2014)。

## 压缩 Oracle（CRIME 风格）

加密前压缩通过密文长度变化泄露明文。发送选择明文；匹配的 n-gram 压缩更短。与 CRIME/BREACH 同类。见 [modern-ciphers-2.md](modern-ciphers-2.md#compression-oracle--crime-style-attack-bctf-2015)。

## RC4 第二字节偏差

RC4 的第二个输出字节偏向 `0x00`（概率 1/128 vs 1/256）。约 2048 个样本可区分 RC4 与随机。见 [stream-ciphers.md](stream-ciphers.md#rc4-second-byte-bias-distinguisher-hackover-ctf-2015)。

## RSA 乘法同态签名伪造

无填充 RSA：`S(a) * S(b) mod n = S(a*b) mod n`。如果 oracle 黑名单目标消息，签名其因子并相乘。见 [rsa-attacks-2.md](rsa-attacks-2.md#rsa-signature-forgery-via-multiplicative-homomorphism-mma-ctf-2015)。

## 常见模式

- **RSA 基础：** `phi = (p-1)*(q-1)`，`d = inverse(e, phi)`，`m = pow(c, d, n)`。完整示例见 [rsa-attacks.md](rsa-attacks.md)。
- **XOR：** `from pwn import xor; xor(ct, key)`。XOR 变体见 [classic-ciphers.md](classic-ciphers.md)。

## 通过 ctypes 预测 C srand/rand（L3akCTF 2024、MireaCTF）

**模式：** 二进制使用 `srand(time(NULL))` + `rand()` 生成密钥/XOR 掩码。Python 的 `random` 模块使用不同 PRNG。使用 `ctypes.CDLL('./libc.so.6')` 直接调用 C 的 `srand(int(time()))` 和 `rand()`，复现完全相同的序列。XOR 解密示例和计时提示见 [prng.md](prng.md#c-srandrand-synchronization-via-python-ctypes)。

## V8 XorShift128+（Math.random）状态恢复

**模式：** V8 JavaScript 引擎对 `Math.random()` 使用 xs128p PRNG。给定 `Math.floor(CONST * Math.random())` 的 5-10 个连续输出，用 Z3 QF_BV 求解器恢复内部状态 (state0, state1) 并预测未来值。值必须逆序（LIFO 缓存）。工具：`d0nutptr/v8_rand_buster`。见 [prng.md](prng.md#v8-xorshift128-state-recovery-mathrandom-prediction)。

## 从浮点输出恢复 MT 状态（PHD CTF Quals 2012）

**模式：** 服务器暴露 `random.random()` 浮点数。标准 untemper 需要 624 个 32 位整数，但浮点数每个只给出约 8 个可用比特。预计算的 GF(2) 魔法矩阵（`not_random` 库）从 3360+ 浮点观测恢复完整 MT 状态。用于预测密码重置 token、会话 ID 或从 `random.random()` 派生的 CSRF token。见 [prng.md](prng.md#mt-state-recovery-from-randomrandom-floats-via-gf2-matrix-phd-ctf-quals-2012)。

## 混沌 PRNG（Logistic Map）

- **Logistic map：** `x = r * x * (1 - x)`，`r ≈ 3.99-4.0`；通过暴力破解高精度小数恢复种子
- **密钥流：** 每次迭代 `struct.pack("<f", x)`；与密文 XOR

完整代码见 [prng.md](prng.md#logistic-map--chaotic-prng-seed-recovery-bypass-ctf-2025)。

## SPN S-box 交集攻击

分治 SPN 密钥恢复：独立攻击每个 S-box 位置，跨多个明密文对取有效密钥候选的交集。将指数密钥空间缩减为独立子密钥搜索。见 [modern-ciphers-3.md](modern-ciphers-3.md#spn-cipher-partial-key-recovery-via-s-box-intersection-sharifctf-7-2016)。

## 实用工具

- **Python：** `pip install pycryptodome z3-solver sympy gmpy2`
- **SageMath（可选回退）：** `sage -python script.py` — 仅用于折叠的 Sage 替代方案
- **RsaCtfTool：** `python RsaCtfTool.py -n <n> -e <e> --uncipher <c>` — 自动化 RSA 攻击套件（尝试 Wiener、Hastad、Fermat、Pollard 等）
- **quipqiup.com：** 自动化替换密码求解器（频率 + 词模式分析）
