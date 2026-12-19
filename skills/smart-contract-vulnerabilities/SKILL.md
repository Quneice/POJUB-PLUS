---
name: smart-contract-vulnerabilities
description: >-
  智能合约漏洞手册。在审计 Solidity/EVM 合约中的重入、整数溢出、访问控制、delegatecall、flash loan、签名重放以及 MEV 相关攻击模式时使用。
---

# SKILL：智能合约漏洞——专家攻击手册

> **AI 加载指令**：专家级智能合约审计技术。涵盖重入（单函数、跨函数、跨合约、只读）、整数溢出、访问控制、delegatecall、随机性操纵、flash loan、签名重放、抢跑/MEV 以及 CREATE2 利用。基础模型容易遗漏微妙的跨合约重入以及代理模式中的存储布局冲突。

## 0. 相关路由

- 当漏洞是 DeFi 协议利用（flash loan、预言机操纵、治理攻击）的一部分时，参见 [defi-attack-patterns](../defi-attack-patterns/SKILL.md)
- 当目标是反序列化区块链数据的链下基础设施时，参见 [deserialization-insecure](../deserialization-insecure/SKILL.md)

### 进阶参考

在需要以下内容时，也请加载 [SOLIDITY_VULN_PATTERNS.md](./SOLIDITY_VULN_PATTERNS.md)：
- 每类漏洞的易受攻击 vs 已修复 Solidity 代码并列对照
- 会引入漏洞的 gas 优化陷阱
- 带 slot 计算的代理模式存储冲突示例

---

## 1. 重入（REENTRANCY）

最具标志性的智能合约漏洞。外部调用会转移执行控制权；如果在调用之前没有更新状态，被调用者就能重入。

### 1.1 经典重入（单函数）

```
Victim.withdraw()
  ├── checks balance[msg.sender] > 0          ✓
  ├── msg.sender.call{value: balance}("")     ← external call
  │   └── Attacker.receive()
  │       └── Victim.withdraw()               ← re-enters before state update
  │           ├── checks balance[msg.sender]   ← still > 0!
  │           └── sends ETH again
  └── balance[msg.sender] = 0                 ← too late
```

### 1.2 跨函数重入

两个函数共享状态；攻击者在回调期间重入另一个函数：

| 步骤 | 执行 | 状态 |
|---|---|---|
| 1 | 调用 `withdraw()` → 外部调用 | 余额仍为正数 |
| 2 | 攻击者 fallback 调用 `transfer(attacker2)` | 余额在重置前被使用 |
| 3 | `transfer` 读取过期余额 → 转移资金 | attacker2 收到代币 |
| 4 | 原始 `withdraw` 完成，余额清零 | 损害已造成 |

### 1.3 跨合约重入

合约 A 调用合约 B，合约 B 再回调合约 A（或读取 A 过期状态的合约 C）。在多个合约共享状态的 DeFi 协议中尤其危险。

### 1.4 只读重入

被重入的函数是第三方合约用于价格计算的 `view` 函数。受害者合约本身没有状态修改，但过期的中间状态会误导读取者。

**真实案例**：Curve 池的 `get_virtual_price()` 在 `remove_liquidity()` 回调期间被读取 → 价格被抬高 → 在依赖它的借贷协议上获利。

### 缓解措施

| 模式 | 防护级别 |
|---|---|
| Checks-Effects-Interactions (CEI) | 核心防御；在外部调用之前更新状态 |
| `ReentrancyGuard`（OpenZeppelin） | 互斥锁；防止同一 tx 内重入 |
| 拉取支付（Pull payment）模式 | 消除状态变更函数中的外部调用 |
| 所有 public 函数使用 CEI + guard | 针对跨函数重入的纵深防御 |

---

## 2. 整数溢出 / 下溢

### Solidity 0.8 之前

算术运算会静默回绕：`uint8(255) + 1 == 0`，`uint8(0) - 1 == 255`。

| 攻击 | 示例 |
|---|---|
| 余额下溢 | 当 amount > balance 时执行 `balances[attacker] -= amount` → 产生巨额余额 |
| 供应量溢出 | `totalSupply + mintAmount` 回绕 → 绕过上限检查 |
| 时间锁绕过 | `lockTime[msg.sender] + extend` 回绕到过去 → 提前解锁 |

### Solidity 0.8 及之后

默认的带检查算术会在溢出时 revert。但 `unchecked{}` 块会重新引入风险：

```solidity
unchecked {
    // "gas optimization" — but if i can be influenced by user input, overflow returns
    for (uint i = start; i < end; i++) { ... }
}
```

### SafeMath 绕过场景

- 类型转换：在 SafeMath 检查之前发生 `uint256` → `uint128` 截断
- 汇编块：`mstore` / `add` 绕过 Solidity 层检查
- 除法前的中间乘法溢出：`(a * b) / c` 中的 `a * b` 发生溢出

---

## 3. 访问控制

### tx.origin vs msg.sender

| 属性 | `msg.sender` | `tx.origin` |
|---|---|---|
| 取值 | 直接调用者 | 发起该 tx 的 EOA |
| 用于认证是否安全 | 是 | **否**——钓鱼合约可以继承 tx.origin |

攻击：诱骗 owner 调用攻击者合约 → 攻击者合约带着 owner 的 `tx.origin` 调用受害者。

### 常见模式

| 问题 | 影响 |
|---|---|
| 关键函数缺少 `onlyOwner` | 任何人都能调用管理函数 |
| 未受保护的 `selfdestruct` | 任何人都能销毁合约、强制发送 ETH |
| 未受保护的 `delegatecall` | 攻击者在受害者上下文中执行任意代码 |
| 默认可见性（0.6.0 之前） | 函数默认为 `public` |
| 缺少零地址检查 | 所有权被转移给 `address(0)` |

---

## 4. 随机性操纵

链上随机性来源对矿工/验证者而言是可预测的：

| 来源 | 可预测性 |
|---|---|
| `block.timestamp` | 矿工有约 15 秒的操纵窗口 |
| `blockhash(block.number - 1)` | 执行时所有人都已知晓 |
| `blockhash(block.number)` | 始终返回 0（当前区块哈希未知） |
| `block.difficulty` / `block.prevrandao` | 合并后：已知的 beacon chain 值 |

**Commit-reveal 绕过**：如果 reveal 阶段不强制执行超时或保证金，攻击者可以选择不揭示不利的结果（选择性中止攻击）。

---

## 5. DELEGATECALL 漏洞

`delegatecall` 在调用者的存储上下文中执行被调用者的代码。存储 slot 布局必须完全一致。

### 存储布局冲突

```
Proxy (storage):         Implementation (code):
slot 0: owner            slot 0: someVariable
slot 1: implementation   slot 1: anotherVariable
```

实现合约写入 `someVariable`（slot 0）→ 覆盖代理的 `owner`。攻击者调用写入 slot 0 的实现函数 → 成为代理的 owner。

### 函数选择器冲突

4 字节函数选择器可能发生冲突。如果代理的 `admin()` 选择器与实现的 `transfer()` 冲突，在代理上调用 `admin()` 会执行 `transfer()` 逻辑。

工具：`cast selectors <bytecode>`（Foundry）用于枚举选择器。

---

## 6. 抢跑 / MEV

### 交易排序操纵

```
Victim submits DEX swap tx (visible in mempool)
├── Front-runner: buy token before victim (raise price)
├── Victim tx executes at worse price
└── Back-runner: sell token after victim (profit from spread)
= Sandwich attack
```

### 防护模式

| 防御 | 机制 |
|---|---|
| Commit-reveal | 在揭示前隐藏交易意图 |
| Flashbots / 私有 mempool | 将 tx 直接提交给区块构建者 |
| 滑点保护 | 设置 `minAmountOut` 以限制 MEV 提取 |
| 时间锁 | 延迟执行以降低可预测性 |

---

## 7. 签名重放

### 缺少 Nonce

复用有效签名以多次重复同一操作（例如转账）。

### 跨链重放

同一合约以相同地址部署在多条链上 → 签名在所有链上都有效。必须在签名消息中包含 `block.chainid`。

### EIP-712 实现错误

| 错误 | 后果 |
|---|---|
| 缺少携带 chainId 的 `DOMAIN_SEPARATOR` | 跨链重放 |
| 部署时缓存 domain separator | 在更改 chainId 的硬分叉后失效 |
| struct hash 中缺少 nonce | 签名重放 |
| 签名无效时 `ecrecover` 返回 `address(0)` | 通过 `== address(0)` 的 owner 检查 |

---

## 8. SELF-DESTRUCT 与强制发送 ETH

`selfdestruct(recipient)` 将合约中的全部 ETH 强制发送给接收方——绕过 `receive()` 和 `fallback()`，无法拒绝。

这会破坏依赖 `address(this).balance` 进行判断的合约逻辑（例如 `require(balance == expected)`）。

EIP-6780（Dencun）之后：`selfdestruct` 只发送 ETH；只有当其与创建操作处于同一 tx 时才会删除代码/存储。

---

## 9. CREATE2 与确定性地址利用

`CREATE2` 地址 = `keccak256(0xff ++ deployer ++ salt ++ keccak256(initCode))`。

| 攻击 | 方法 |
|---|---|
| 预充值利用 | 预测地址 → 在部署前发送代币/ETH → `selfdestruct` → 在同一地址重新部署不同代码 |
| 预授权利用 | 预测地址获得代币授权 → 部署恶意合约 → 转走被授权的代币 |
| 变形合约 | `CREATE2` → `selfdestruct` → `CREATE2`，salt 相同但 `initCode` 不同（EIP-6780 之前） |

---

## 10. FLASH LOAN 攻击模式

```
Single transaction:
├── Borrow large amount (no collateral)
├── Manipulate state (price oracle, governance, etc.)
├── Extract profit from manipulated state
├── Repay loan + fee
└── Keep profit
```

关键：整个序列必须原子化成功，否则整笔 tx 会 revert。

---

## 11. 短地址攻击

EVM 会用零填充 ABI 编码 calldata 中缺失的字节。如果以 19 字节地址调用 `transfer(address, uint256)`，则 uint256 金额会左移 8 位 → 乘以 256。

缓解：校验 calldata 长度；现代 Solidity 编译器会加入检查。

---

## 12. 工具

| 工具 | 用途 | 用法 |
|---|---|---|
| Slither | 静态分析、漏洞检测 | 在项目根目录执行 `slither .` |
| Mythril | 符号执行、路径探索 | `myth analyze contract.sol` |
| Echidna | 基于属性的 fuzzing | 定义不变量，fuzz 寻找违反情况 |
| Foundry (Forge) | 测试框架、fuzzing、gas 分析 | `forge test --fuzz-runs 10000` |
| Hardhat | 开发、测试、部署 | `npx hardhat test` |
| Certora | 形式化验证 | 编写 spec，证明/证伪属性 |
| 4naly3er | 自动化 gas 优化 + 漏洞报告 | CI 集成 |

---

## 13. 决策树

```
Auditing a smart contract?
├── Is it a proxy pattern?
│   ├── Yes → Check storage layout collision (Section 5)
│   │   ├── Compare slot assignments between proxy and implementation
│   │   ├── Check for function selector collision
│   │   └── Verify initializer cannot be called twice
│   └── No → Continue
├── Does it make external calls?
│   ├── Yes → Check reentrancy (Section 1)
│   │   ├── State updated before call? → CEI pattern OK
│   │   ├── ReentrancyGuard present? → Check all entry points
│   │   ├── Cross-function state sharing? → Cross-function reentrancy risk
│   │   └── View functions read during callback? → Read-only reentrancy
│   └── No → Continue
├── Does it handle tokens/ETH?
│   ├── Yes → Check integer overflow (Section 2)
│   │   ├── Solidity < 0.8? → All arithmetic suspect
│   │   ├── unchecked{} blocks? → Verify no user-influenced values
│   │   └── Casting between uint sizes? → Truncation risk
│   └── Also check self-destruct force-send (Section 8)
├── Does it use signatures?
│   ├── Yes → Check replay (Section 7)
│   │   ├── Nonce included? → Verify incremented
│   │   ├── ChainId included? → Cross-chain safe
│   │   └── ecrecover result checked for address(0)? → OK
│   └── No → Continue
├── Does it use on-chain randomness?
│   ├── Yes → Predictable (Section 4)
│   │   └── Recommend Chainlink VRF or commit-reveal with bond
│   └── No → Continue
├── Does it interact with DeFi protocols?
│   ├── Yes → Load [defi-attack-patterns](../defi-attack-patterns/SKILL.md)
│   │   ├── Flash loan vectors
│   │   ├── Oracle manipulation
│   │   └── MEV exposure
│   └── No → Continue
├── Does it use CREATE2?
│   ├── Yes → Check deterministic address exploitation (Section 9)
│   └── No → Continue
└── Run automated tools (Section 12)
    ├── Slither for static analysis
    ├── Mythril for symbolic execution
    └── Echidna for fuzzing invariants
```
