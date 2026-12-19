---
name: defi-attack-patterns
description: >-
  DeFi 攻击模式 playbook。当分析去中心化金融协议中的闪电贷攻击、价格预言机操纵、MEV 三明治攻击、治理漏洞利用、跨链桥漏洞以及代币标准边缘情况时使用。
---

# SKILL: DeFi 攻击模式——专家级攻击 playbook

> **AI LOAD INSTRUCTION**: 专家级 DeFi 漏洞利用技术。涵盖闪电贷机制、预言机操纵（现货 vs TWAP）、MEV 提取（三明治、JIT、清算）、精度损失攻击、治理漏洞利用、跨链桥漏洞以及代币标准陷阱。基础模型常常忽略闪电贷的单交易原子性约束，以及现货价格操纵与 TWAP 操纵之间的区别。

## 0. 相关路由

- [smart-contract-vulnerabilities](../smart-contract-vulnerabilities/SKILL.md) 底层的 Solidity 漏洞模式（重入、整数溢出、delegatecall）
- [deserialization-insecure](../deserialization-insecure/SKILL.md) 当目标为链下跨链桥 relayer 或索引器基础设施时

---

## 1. 闪电贷攻击

### 1.1 机制

闪电贷在单笔交易内提供无抵押借贷。整个 借入 → 使用 → 偿还 周期必须原子完成；如果偿还失败，交易会回滚，如同什么都没发生。

| 提供方 | 最大金额 | 费用 |
|---|---|---|
| Aave V3 | 每种资产的池流动性 | 0.05%（已批准借款人可为 0） |
| dYdX | 池流动性 | 0（使用内部余额操纵） |
| Uniswap V3 | 每个交易对的池流动性 | 0.3%（swap 费率档位） |
| Balancer | 池流动性 | 协议可配置 |

### 1.2 价格预言机操纵

```
1. Flash borrow 100,000 WETH
2. Swap 100,000 WETH → TOKEN on AMM_A
   → TOKEN spot price on AMM_A skyrockets
3. On Lending_Protocol (reads AMM_A spot price as oracle):
   → Deposit small TOKEN collateral (valued at inflated price)
   → Borrow large amount of WETH against it
4. Swap TOKEN back → WETH on AMM_A (restore price)
5. Repay flash loan (100,000 WETH + fee)
6. Keep borrowed WETH from Lending_Protocol minus collateral cost
```

**关键洞察**：使用 AMM 现货储备（`getReserves()`）作为价格预言机的协议存在漏洞。必须使用 TWAP 或外部预言机（Chainlink）。

### 1.3 通过重入耗尽流动性池

闪电借入 → 存入池 → 在回调期间触发重入 → 取出多于存入的资产 → 偿还贷款。

利用闪电贷资金与池记账逻辑中的重入相结合。

### 1.4 治理闪电借入

```
1. Flash borrow governance tokens
2. Create/vote on malicious proposal (if no snapshot or timelock)
3. Proposal passes instantly
4. Execute proposal (drain treasury, change admin, etc.)
5. Return governance tokens
```

防御：基于快照的投票（Compound Governor Bravo）、timelock、最短提案期。

---

## 2. 价格预言机操纵

### 2.1 现货价格 vs TWAP

| 预言机类型 | 操纵成本 | 时间窗口 |
|---|---|---|
| 现货价格（`getReserves()`） | 单笔大额 swap（可用闪电贷） | 同一交易 |
| TWAP（时间加权平均价格） | 持续多区块操纵 | 多个区块（成本高昂） |
| Chainlink aggregator | 攻陷 ≥ 多数预言机节点 | 实际上不可行 |

### 2.2 AMM 操纵流程

```
Normal state: Pool has 1000 ETH + 1,000,000 USDC → price = 1000 USDC/ETH

Attack:
├── Swap 9000 ETH into pool
│   Pool now: 10000 ETH + 100,000 USDC (constant product)
│   Spot price: 10 USDC/ETH (crashed 100x)
├── Dependent contract reads this price
│   → Liquidates positions at wrong price
│   → Or allows cheap borrowing against ETH collateral
├── Swap back: buy ETH with USDC
│   Price restores to ~1000 USDC/ETH
└── Net profit = value extracted from dependent contract - swap slippage - fees
```

### 2.3 Chainlink 预言机陈旧性

```solidity
(, int price, , uint updatedAt, ) = priceFeed.latestRoundData();
// Missing checks:
// 1. price > 0
// 2. updatedAt != 0
// 3. block.timestamp - updatedAt < HEARTBEAT
// 4. answeredInRound >= roundId
```

如果预言机数据过期（网络拥塞、L2 sequencer 宕机），价格可能是几小时前的 → 针对陈旧价格进行套利。

**L2 Sequencer 风险**：如果 Arbitrum/Optimism sequencer 宕机，Chainlink 价格会冻结。恢复时价格会跳变 → 以错误价格发生大规模清算。

---

## 3. MEV（最大可提取价值）

### 3.1 三明治攻击

```
Mempool observation: victim submits swap TOKEN_A → TOKEN_B with slippage 1%

Front-run:  Buy TOKEN_B (increase price)
Victim tx:  Swap executes at worse price (within slippage tolerance)
Back-run:   Sell TOKEN_B (profit from price impact)

Profit = victim's price impact - gas costs × 2
```

### 3.2 JIT（Just-In-Time）流动性

```
1. Observe large pending swap in mempool
2. Provide concentrated liquidity in the exact price range (Uniswap V3 tick)
3. Victim's swap executes → JIT LP earns majority of fees
4. Remove liquidity immediately after swap
5. Profit = fee earned - gas - impermanent loss (minimal for single block)
```

### 3.3 清算 MEV

```
1. Monitor lending protocols for positions approaching liquidation threshold
2. When price oracle updates → position becomes liquidatable
3. Front-run other liquidators → execute liquidation
4. Receive liquidation bonus (typically 5-15% of collateral)
5. Sell collateral for profit
```

### 3.4 MEV 防护机制

| 机制 | 工作原理 |
|---|---|
| Flashbots Protect | 将交易发送到私有 mempool；只有区块构建者能看到 |
| MEV Blocker | 通过具备 MEV 意识的中继路由的 RPC 端点 |
| Cow Protocol（批量拍卖） | 批量撮合消除了顺序优势 |
| 加密 mempool | 门限加密；仅在区块构建时解密 |
| MEV-Share | 用户捕获从其交易中提取的部分 MEV |

---

## 4. 精度损失利用

### 4.1 代币计算中的舍入错误

Solidity 没有浮点数。整数除法会截断：

```
shares = depositAmount * totalShares / totalAssets
```

如果 `totalAssets` 相对于 `depositAmount * totalShares` 非常大，结果会舍入为 0 → 存款人得不到份额，但池保留了存款。

### 4.2 首个存款人 / Vault 通胀攻击

```
1. Attacker deposits 1 wei → receives 1 share
2. Attacker donates 1,000,000 tokens directly to vault (not via deposit)
3. Vault state: 1,000,001 tokens, 1 share
4. Victim deposits 999,999 tokens:
   shares = 999,999 * 1 / 1,000,001 = 0 (integer truncation)
5. Victim gets 0 shares; attacker owns 100% of vault (now 2,000,000 tokens)
6. Attacker withdraws all
```

**防御措施：**
- 首次存款时铸造 dead shares（OpenZeppelin ERC4626 offset）
- 要求最低初始存款
- 使用带 virtual offset 的内部记账

### 4.3 通过精度截断的尘埃攻击

反复执行小额操作，每次截断损失 1 wei。在数千次操作中累积 → 实质性损失。

---

## 5. 治理攻击

### 5.1 闪电贷治理

借入治理代币 → 投票 → 归还。仅当协议在投票前不对余额做快照时才有效。

### 5.2 Timelock 绕过

| 向量 | 方法 |
|---|---|
| Timelock 设为 0 | 管理员可以立即执行提案 |
| `emergencyExecute` 函数 | 以“紧急情况”为由绕过 timelock |
| Guardian/多签覆盖 | 单点故障 |
| 攻击者取消提案 | 若达到阈值，抢先用取消操作前置 |

### 5.3 法定人数操纵

```
Protocol requires 10% quorum (10M tokens out of 100M supply)
├── Flash borrow 10M governance tokens
├── Create proposal: set admin = attacker
├── Vote with borrowed tokens → meets quorum
├── If no timelock: execute immediately
└── Return tokens
```

---

## 6. 跨链桥漏洞利用

### 6.1 常见跨链桥攻击向量

| 向量 | 示例 |
|---|---|
| 签名验证绕过 | Ronin Bridge（$624M）——5/9 验证者被攻陷 |
| 消息重放 | 在多个链上重放存款证明 |
| 伪造存款证明 | 为不存在的 L1 存款提交证明 |
| 验证者串通 | 跨链桥多数验证者被攻陷 |
| 智能合约漏洞 | Wormhole（$320M）——未初始化的 guardian set |
| 可升级代理漏洞利用 | 攻击者获得升级权限 → 替换 implementation |

### 6.2 跨链消息验证

```
Secure pattern:
├── Source chain: emit event with (destination, amount, nonce, chainId)
├── Relayer: submit proof (Merkle proof of event inclusion)
├── Destination chain: verify proof against known source block header
│   ├── Check nonce not replayed
│   ├── Check chainId matches
│   ├── Verify Merkle proof against trusted root
│   └── Mint/release tokens

Vulnerable pattern:
├── Relayer: submit (destination, amount) signed by N-of-M validators
└── If M is small or keys are compromised → forge signatures
```

---

## 7. 代币标准边缘情况

### 7.1 ERC-20 授权前置抢占

```
1. Alice approves Bob for 100 tokens
2. Alice wants to change approval to 50 tokens
3. Bob sees the approval change tx in mempool
4. Bob front-runs: transferFrom(Alice, Bob, 100) — uses old approval
5. Alice's approval change executes: approval = 50
6. Bob calls transferFrom(Alice, Bob, 50) — uses new approval
7. Bob extracted 150 tokens instead of 50
```

防御：先 `approve(0)`，再 `approve(newAmount)`。或使用 `increaseAllowance/decreaseAllowance`。

### 7.2 通过 Hook 的 ERC-777 重入

ERC-777 代币在完成转账前会在接收方调用 `tokensReceived()` hook → 经典重入向量。

```
transfer(attacker, amount)
├── _beforeTokenTransfer hook
├── Balance update
├── tokensReceived() callback to recipient  ← reentrancy window
│   └── attacker re-enters: transfer, swap, deposit, etc.
└── _afterTokenTransfer hook
```

### 7.3 转账扣费代币（Fee-on-Transfer）

每次转账都会扣除费用的代币。协议收到的少于 `amount`：

```solidity
// Vulnerable: assumes received == amount
token.transferFrom(msg.sender, address(this), amount);
deposits[msg.sender] += amount; // overcredits by fee amount

// Fixed: measure actual balance change
uint before = token.balanceOf(address(this));
token.transferFrom(msg.sender, address(this), amount);
uint received = token.balanceOf(address(this)) - before;
deposits[msg.sender] += received;
```

### 7.4 Rebasing 代币

会自动调整余额的代币（例如 Aave aTokens、stETH）。持有 rebasing 代币的协议如果缓存余额，可能出现记账不匹配。

---

## 8. 著名 DeFi 漏洞事件参考

| 漏洞事件 | 日期 | 损失 | 主要向量 |
|---|---|---|---|
| Ronin Bridge | Mar 2022 | $624M | 验证者密钥被攻陷 |
| Wormhole | Feb 2022 | $320M | 签名验证漏洞 |
| Beanstalk | Apr 2022 | $182M | 闪电贷治理 |
| Mango Markets | Oct 2022 | $114M | 预言机操纵 |
| Euler Finance | Mar 2023 | $197M | 捐赠攻击 + 清算逻辑 |
| Curve（重入） | Jul 2023 | $73M | Vyper 编译器重入漏洞 |

---

## 9. 决策树

```
Analyzing a DeFi protocol?
├── Does it use price oracles?
│   ├── Spot price (AMM reserves)? → Flash loan manipulation (Section 1.2)
│   │   └── Can oracle be manipulated in single tx? → HIGH RISK
│   ├── TWAP? → Multi-block manipulation needed → MEDIUM RISK
│   ├── Chainlink? → Check staleness handling (Section 2.3)
│   │   ├── Heartbeat check present? → OK
│   │   └── L2? → Check sequencer uptime oracle
│   └── Multiple oracles with fallback? → Evaluate each
├── Does it accept external tokens?
│   ├── Yes → Check fee-on-transfer handling (Section 7.3)
│   ├── ERC-777 tokens accepted? → Reentrancy via hooks (Section 7.2)
│   └── Rebasing tokens? → Accounting mismatch (Section 7.4)
├── Does it have governance?
│   ├── Yes → Flash loan governance possible? (Section 5.1)
│   │   ├── Snapshot-based voting? → Safer
│   │   └── Live balance voting? → Flash borrow attack
│   ├── Timelock present? → Check for bypass (Section 5.2)
│   └── Quorum threshold vs flash-loanable supply? (Section 5.3)
├── Is it a vault / yield aggregator?
│   ├── Yes → First depositor attack (Section 4.2)
│   │   └── Virtual offset or dead shares? → Mitigated
│   └── Precision loss in share calculation? (Section 4.1)
├── Is it a bridge?
│   ├── Yes → Load bridge vectors (Section 6)
│   │   ├── Validator set size and key management?
│   │   ├── Replay protection (nonce + chainId)?
│   │   └── Upgradeable? → Who holds upgrade key?
│   └── No → Continue
├── User-facing swap functionality?
│   ├── Yes → MEV exposure (Section 3)
│   │   ├── Slippage protection enforced?
│   │   └── Private mempool integration?
│   └── No → Continue
└── Load [smart-contract-vulnerabilities](../smart-contract-vulnerabilities/SKILL.md)
    for underlying Solidity-level bugs
```
