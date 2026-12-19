# CTF Crypto - 经典 Diffie-Hellman 攻击

有限域 DH（`p, g`）密钥交换攻击。ECDH 无效曲线/小子群攻击见 [ecc-attacks.md](ecc-attacks.md#invalid-curve-attacks)。Pohlig-Hellman/BSGS 基础算法见 [advanced-math.md](advanced-math.md#baby-step-giant-step-for-general-dlp)。

## 目录
- [初步判断：这是经典 DH 吗？](#triage-is-this-classic-dh)
- [平凡生成元取值（g = 0, 1, p-1）](#trivial-generator-values-g--0-1-p-1)
- [p-1 光滑时的 Pohlig-Hellman](#pohlig-hellman-when-p-1-is-smooth)
- [小子群限制 / Lim-Lee（通过 CRT 恢复静态密钥）](#small-subgroup-confinement--lim-lee-static-key-recovery-via-crt)
- [静态 vs 临时密钥 + Logjam 降级说明](#static-vs-ephemeral--logjam-downgrade-notes)

## 初步判断：这是经典 DH 吗？

- 参数 `p`（大素数）、`g`（生成元），公开值 `A = g^a`、`B = g^b`，共享密钥 `S = g^(ab)`。
- 密钥派生通常是 `SHA256(S)` 或 `MD5(S)` 截断为 AES 密钥；oracle 为 MAC/加密/解密是否成功。
- 按顺序检查：(1) 平凡的 `g`，(2) `p-1` 光滑，(3) 静态密钥 + 含小因子的合数 `p-1`。

```python
from sympy import factorint
fac = factorint(p - 1)
print(fac)  # smooth (all < 40 bits) -> Pohlig-Hellman; else look for small-factor subgroup confinement
```

## 平凡生成元取值（g = 0, 1, p-1）

服务器接受受攻击者影响的 `g` 或对端公钥值而未做校验。

- `g = 0` -> 所有共享密钥均为 `0`。
- `g = 1` -> 所有共享密钥均为 `1`。
- `g = p-1`（`order 2`）-> 共享密钥为 `1`（私钥为偶数）或 `p-1`（私钥为奇数）：每次查询泄漏 1 bit，若结合可预测的奇偶性即可完全攻破。
- 对端发送 `A = 0, 1, p-1` 或 `p`（`= 0 mod p`）：共享密钥变为已知常量。

```python
# Probe: send A = p - 1, observe oracle with S = 1 vs S = p - 1
for guess_secret in (1, p - 1):
    key = derive(guess_secret)
    if oracle_accepts(key):
        parity = 0 if guess_secret == 1 else 1
        break  # private exponent mod 2 = parity
```

**检测：** `g` 为 `0/1/p-1`，或服务器跳过 `2 <= A <= p-2` 范围检查。在做任何格攻击/BSGS 之前，永远先试这三种情况。

## p-1 光滑时的 Pohlig-Hellman

与 [advanced-math.md](advanced-math.md#baby-step-giant-step-for-general-dlp) 中的基础算法相同：分解 `p-1`，对每个素数幂阶子群用 BSGS 解 DLP，再用 CRT 组合。CTF 常见模式是服务器每次连接重新生成弱 `p`：不断重试直到得到光滑的素数。

```python
def pohlig_hellman_dh(g, h, p):
    """Solve g^x = h mod p when p-1 is smooth.
    Hand-rolled BSGS per prime-power subgroup + sympy factorint/crt.
    (sympy.ntheory.discrete_log is NOT used: it raises "Log does not
    exist" on valid composite-order inputs, e.g. discrete_log(211, 2, 107).)
    """
    from math import isqrt
    from sympy import factorint
    from sympy.ntheory.modular import crt

    order = p - 1
    res, mod = [], []
    for prime, exp in factorint(order).items():
        pe = prime ** exp
        co = order // pe
        # BSGS on prime-power subgroup of order pe
        m = isqrt(pe) + 1
        base = pow(g, co, p)
        table, cur = {}, 1
        for j in range(m):
            table.setdefault(cur, j)
            cur = cur * base % p
        factor = pow(pow(base, -1, p), m, p)
        gamma = pow(h, co, p)
        xi = None
        for i in range(m):
            if gamma in table:
                xi = i * m + table[gamma]
                break
            gamma = gamma * factor % p
        res.append(xi)
        mod.append(pe)
    x, _ = crt(mod, res)
    return int(x % (p - 1))
```

## 小子群限制 / Lim-Lee（通过 CRT 恢复静态密钥）

**适用场景：** 服务器静态密钥 `b` 跨会话复用，`p-1 = q * h`，其中 `h` 含许多小因子。攻击者发送小阶元素 `r | h`，服务器计算 `S = element^b`，oracle（使用派生密钥做 MAC/解密/加密）可泄漏 `b mod r`，方法是暴力枚举 `r` 个候选值。对互素的 `r_i` 重复此过程，再用 CRT 恢复完整的 `b`。Lim-Lee 1997；RFC 2785。

```python
from sympy import factorint
from sympy.ntheory.modular import crt

def subgroup_generator(g, p, r):
    """Element of exact order r (r | p-1)."""
    assert (p - 1) % r == 0
    h = pow(g, (p - 1) // r, p)
    assert pow(h, r, p) == 1 and h != 1
    return h

def recover_mod_r(malicious_pub, r, oracle_derive_check):
    """Brute-force b mod r: try S_j = malicious_pub^j, check oracle."""
    for j in range(r):
        if oracle_derive_check(pow(malicious_pub, j, p)):
            return j
    return None

# Workflow: for each small prime factor r of (p-1)/q:
#   w = subgroup_generator(g, p, r)
#   send w as peer public key, server derives S = w^b
#   b_mod_r = recover_mod_r(w, r, lambda S: try_decrypt_or_verify(S))
# residues.append(b_mod_r); moduli.append(r)
# b, _ = crt(moduli, residues)  # if prod(moduli) > q, full key; else BSGS/Lambda remainder
```

**Oracle 形态：** 服务器返回 `HMAC(S, msg)` 标签、用 `KDF(S)` 加密已知明文，或对攻击者密文返回成功/失败。`r` 个候选值各自给出候选 `KDF(S_j)`；服务器接受的那个即对应 `b mod r`。

**缓解措施（识别特征）：** 安全素数 `p = 2q+1`（仅有阶为 2 的子群，泄漏 1 bit）、子群成员测试 `A^q == 1 mod p`、余因子清除、临时密钥（ECDHE/DHE 使信息收集仅限于单个会话）。

<details><summary>Sage 备用方案（可选）</summary>

```python
# Sage: subgroup element + Pohlig per factor is automatic via discrete_log on the subgroup
# w = g^((p-1)/r) mod p  (order r); b_mod_r = discrete_log(Mod(server_S, p), Mod(w, p))
```

</details>

## 静态 vs 临时密钥 + Logjam 降级说明

- **静态 DH：** 长期 `b` 被复用 -> Lim-Lee 可跨会话收集 `b mod r_i`。临时密钥（DHE/ECDHE）把攻击者限制为每个会话只能做一次限制攻击。
- **未认证的临时密钥：** MITM 将 `A, B` 双方都替换为小阶元素（如 `-1`）：双方从极小集合中派生出可预测的 `S`。
- **Logjam 初步判断（出口级加密）：** 服务器接受 512-bit `p`，或攻击者把协商降级到弱群。每个 `p` 只需预计算一次（NFS/DLP 预计算），之后每次连接求离散对数都很便宜。CTF 中的对应情形：题目固定了小 `p`（512-768 bit）或复用 RFC 5114 群；在做格攻击前先检查 `p.bit_length() <= 768` 以及 `openssl dhparam` 已知群复用。

**参考文献：** Lim-Lee 1997（Crypto '97，LNCS 1295）；RFC 2785（小子群对策）；RFC 7748 §6-7（全零检查、非贡献行为）；Adrian et al. Logjam 2015。
