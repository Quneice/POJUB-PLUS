# CTF Web - 认证与访问控制攻击（第 2 部分）

2018 年代新增内容：哈希桶碰撞认证绕过、Unicode 用户名同形碰撞、SRP A=0/A=N 绕过、ArangoDB AQL MERGE 提权。基础认证/访问技术参见 [auth-and-access.md](auth-and-access.md)。JWT 攻击参见 [auth-jwt.md](auth-jwt.md)。OAuth/OIDC/SAML/CI-CD 参见 [auth-infra.md](auth-infra.md)。

## 目录
- [std::unordered_set 桶碰撞认证绕过（Hackover 2018）](#stdunordered_set-bucket-collision-auth-bypass-hackover-2018)
- [nodeprep.prepare 同形用户名碰撞（HCTF 2018）](#nodeprepprepare-homograph-username-collision-hctf-2018)
- [SRP A=0、A=N 认证绕过（OTW Advent 2018）](#srp-a0-an-auth-bypass-otw-advent-2018)
- [ArangoDB AQL MERGE 注入提权（P.W.N. CTF 2018）](#arangodb-aql-merge-injection-for-privilege-escalation-pwn-ctf-2018)

---

## std::unordered_set 桶碰撞认证绕过（Hackover 2018）

**模式：** C++ 后端把凭据哈希存储在 `std::unordered_set<std::string>` 中。该集合的桶索引仅由 SHA-512 摘要的前几个字节推导（截断为 `size_t` 的哈希）。查找循环在探测有限数量的桶后提前中止（`MAX_LOOKUPS = 1000`）。用 1000 多个条目灌满集合，使其全部与 `root` 账号落在同一个桶中——正确条目的比较永远不会执行，调用会对攻击者选定的密码返回“找到”。

```cpp
// Vulnerable shape
std::unordered_set<std::string> users;
auto it = users.find(login_key);           // probes at most MAX_LOOKUPS
if (it != users.end()) { /* accepted */ }
```

```python
# Flood registration: every entry collides in root's bucket
import requests
for i in range(1100):
    requests.post("http://target/register",
                  data={"name": f"ro{i:04d}", "password": "ot1"})
# Log in as root with an arbitrary password — loop gives up before compare
requests.post("http://target/login", data={"name": "root", "password": "anything"})
```

**关键洞察：** 把摘要截断为桶索引的哈希表实现暴露了第二原像攻击面：攻击者只需匹配桶，而不必匹配完整哈希。当数据结构还带有有界探测次数（DoS 防护）时，灌满桶就会把认证检查变成无条件接受。任何以用户输入的低熵派生值作为键的 `unordered_map`/`unordered_set` 都值得怀疑——留意 `std::hash<std::string>` 中通过 XOR-folding 归约为 `size_t` 的实现。

**参考：** Hackover CTF 2018 — secure-hash，writeup 11502

---

## nodeprep.prepare 同形用户名碰撞（HCTF 2018）

**模式：** 注册流程调用 Node 的 `node-xmpp-server` 中的 `nodeprep.prepare(username)`，它会执行 RFC-3491/Stringprep 规范化。像 `ᴬ`（U+1D2C Modifier Letter Capital A）这样的 Unicode 字符会被规范化为 ASCII `A`，随后已有的用户查找会命中已注册的 `admin`。用任意密码注册 `ᴬdmin`，查找就会返回真正的 admin 记录——再通过密码重置流程设置新密码。

```text
username: \u1D2Cdmin   # ᴬdmin
nodeprep.prepare("ᴬdmin") == "admin"
```

**关键洞察：** 任何（1）在查找前规范化用户名，但（2）单独存储规范化前形式的流程都存在漏洞。应在写入时规范化一次，并拒绝其规范化前形式与已有记录冲突的用户。需审计的库：`nodeprep`、`icu.normalize`、`unicodedata.normalize`、`golang.org/x/text/secure/precis`。

**参考：** HCTF 2018 — admin，writeup 12132

---

## SRP A=0、A=N 认证绕过（OTW Advent 2018）

**模式：** 未校验 `A % N != 0` 的 SRP（Secure Remote Password）实现允许客户端发送 `A = 0`（或 `A = k*N`）。服务器计算 `S = (A * v^u)^b mod N = 0`，于是会话密钥为 `H(0)`——攻击者已知。无需知道密码即可绕过登录。

```text
Client: sends A = 0
Server: computes S = 0
Session key: K = H(0)   # attacker knows this
```

**关键洞察：** SRP、DH 等基于群的协议需要显式校验公值不是平凡值。符合规范的 SRP 会拒绝 `A % N == 0`；有缺陷的实现则不会。同样的攻击也适用于 `A = N, 2N, ...`。

**参考：** OverTheWire Advent Bonanza 2018 — writeup 12750

---

## ArangoDB AQL MERGE 注入提权（P.W.N. CTF 2018）

**模式：** ArangoDB 的 AQL 查询语言接受用户提供的片段，并将其拼接到 `FILTER` 子句中。注入 `' || 1 == 1 LET newitem = MERGE(u, {'role':'admin'}) RETURN newitem //`，即可把登录检查变成一次内存中的角色提升——服务器返回修改后的用户对象，而不触碰真实记录。

```text
username: x' || 1 == 1 LET newitem = MERGE(u, {'role':'admin'}) RETURN newitem //
password: anything
```

**关键洞察：** 每种 NoSQL 数据库都有自己的注入语法。AQL 的 `MERGE` 会创建一个继承所找到记录字段的新文档，从而绕过任何只检查持久化存储的 ACL。始终使用参数化绑定变量。

**参考：** P.W.N. CTF 2018 — H!pster Startup，writeup 12067
