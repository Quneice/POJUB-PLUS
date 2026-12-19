# Solidity 漏洞模式——代码参考

> **加载触发条件**：当 agent 需要易受攻击 vs 已修复 Solidity 代码模式的并列对照、gas 优化引入的漏洞，或代理存储 slot 冲突计算时使用。假定已加载主 [SKILL.md](./SKILL.md) 以理解相关概念。

---

## 1. 重入——易受攻击 vs 已修复

### 1.1 经典重入

**存在漏洞：**
```solidity
function withdraw() public {
    uint bal = balances[msg.sender];
    require(bal > 0);
    (bool sent, ) = msg.sender.call{value: bal}("");
    require(sent, "Failed to send");
    balances[msg.sender] = 0; // state update AFTER external call
}
```

**已修复（Checks-Effects-Interactions）：**
```solidity
function withdraw() public {
    uint bal = balances[msg.sender];
    require(bal > 0);
    balances[msg.sender] = 0; // state update BEFORE external call
    (bool sent, ) = msg.sender.call{value: bal}("");
    require(sent, "Failed to send");
}
```

### 1.2 跨函数重入

**存在漏洞：**
```solidity
function withdraw() public {
    uint bal = balances[msg.sender];
    require(bal > 0);
    (bool sent, ) = msg.sender.call{value: bal}("");
    require(sent);
    balances[msg.sender] = 0;
}

function transfer(address to, uint amount) public {
    require(balances[msg.sender] >= amount);
    balances[msg.sender] -= amount;
    balances[to] += amount;
}
// Attacker: during withdraw callback, call transfer() with stale balance
```

**已修复：**
```solidity
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

contract Safe is ReentrancyGuard {
    function withdraw() public nonReentrant { ... }
    function transfer(address to, uint amount) public nonReentrant { ... }
}
```

### 1.3 只读重入

**存在漏洞的第三方合约：**
```solidity
function getPrice() external view returns (uint) {
    return pool.get_virtual_price(); // reads stale state during pool callback
}

function deposit(uint amount) external {
    uint price = getPrice(); // inflated during reentrancy window
    uint shares = amount * 1e18 / price;
    _mint(msg.sender, shares); // mints too few shares (or too many)
}
```

**攻击者合约：**
```solidity
function attack() external {
    pool.remove_liquidity(...); // triggers callback
}

receive() external payable {
    // During callback: pool state is intermediate
    // get_virtual_price() returns inflated value
    vulnerableProtocol.deposit{value: 1 ether}(1 ether);
}
```

---

## 2. 整数溢出 / 下溢

### 2.1 0.8 之前版本的余额下溢

**存在漏洞（Solidity < 0.8）：**
```solidity
pragma solidity ^0.7.0;

function transfer(address to, uint256 amount) public {
    require(balances[msg.sender] - amount >= 0); // always true for uint!
    balances[msg.sender] -= amount; // underflows to ~2^256
    balances[to] += amount;
}
```

**已修复：**
```solidity
pragma solidity ^0.7.0;
import "@openzeppelin/contracts/math/SafeMath.sol";

function transfer(address to, uint256 amount) public {
    balances[msg.sender] = balances[msg.sender].sub(amount); // reverts on underflow
    balances[to] = balances[to].add(amount);
}
```

### 2.2 通过溢出绕过时间锁

**存在漏洞：**
```solidity
function increaseLockTime(uint _seconds) public {
    lockTime[msg.sender] += _seconds; // overflow wraps to small value
}

function withdraw() public {
    require(block.timestamp > lockTime[msg.sender]);
    // ...
}
// Attack: increaseLockTime(type(uint256).max - lockTime + 1) → wraps to 0
```

### 2.3 不安全类型转换（0.8 之后的风险）

```solidity
function processAmount(uint256 amount) external {
    uint128 truncated = uint128(amount); // 0.8 does NOT revert on downcast!
    // amount = 2^128 + 1 → truncated = 1
    _transfer(msg.sender, truncated);
}
```

**已修复（Solidity ≥ 0.8.0）：**
```solidity
function processAmount(uint256 amount) external {
    require(amount <= type(uint128).max, "overflow");
    uint128 safe = uint128(amount);
    _transfer(msg.sender, safe);
}
```

---

## 3. 访问控制

### 3.1 tx.origin 钓鱼

**存在漏洞：**
```solidity
function transferOwnership(address newOwner) public {
    require(tx.origin == owner); // tx.origin = EOA, not immediate caller
    owner = newOwner;
}
```

**攻击合约：**
```solidity
contract PhishingAttack {
    VulnerableContract target;

    function attack() external {
        // If the owner calls this function (tricked via phishing link),
        // tx.origin == owner → passes the check
        target.transferOwnership(address(this));
    }
}
```

**已修复：**
```solidity
function transferOwnership(address newOwner) public {
    require(msg.sender == owner); // msg.sender = immediate caller
    owner = newOwner;
}
```

### 3.2 未受保护的 Selfdestruct

**存在漏洞：**
```solidity
function destroy() external {
    selfdestruct(payable(msg.sender)); // no access control
}
```

### 3.3 未受保护的 Initializer（代理模式）

**存在漏洞：**
```solidity
function initialize(address _owner) public {
    owner = _owner; // can be called by anyone, multiple times
}
```

**已修复：**
```solidity
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

function initialize(address _owner) public initializer {
    owner = _owner;
}
```

---

## 4. DELEGATECALL 存储冲突

### 4.1 代理与实现的 Slot 不匹配

```solidity
// Proxy contract
contract Proxy {
    address public implementation; // slot 0
    address public owner;          // slot 1

    fallback() external payable {
        (bool s, ) = implementation.delegatecall(msg.data);
        require(s);
    }
}

// Implementation contract
contract Implementation {
    uint public someValue;   // slot 0 — COLLIDES with Proxy.implementation!
    address public admin;    // slot 1 — COLLIDES with Proxy.owner!

    function setSomeValue(uint _val) public {
        someValue = _val; // overwrites Proxy.implementation address!
    }
}
```

**已修复（EIP-1967 存储槽）：**
```solidity
contract SafeProxy {
    // Implementation stored at keccak256("eip1967.proxy.implementation") - 1
    bytes32 private constant IMPL_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    function _implementation() internal view returns (address impl) {
        assembly { impl := sload(IMPL_SLOT) }
    }
}
```

### 4.2 透明代理中的函数选择器冲突

```
admin()          selector: 0xf851a440
collide_func()   selector: 0xf851a440  ← same 4 bytes by coincidence
```

检查工具：`cast sig "functionName(argTypes)"` 用于计算选择器。

---

## 5. 随机性操纵

**存在漏洞：**
```solidity
function roll() external payable {
    uint random = uint(keccak256(abi.encodePacked(
        block.timestamp,
        block.difficulty,
        msg.sender
    ))) % 6;
    if (random == 0) {
        payable(msg.sender).transfer(address(this).balance);
    }
}
```

**攻击合约：**
```solidity
contract AttackRoll {
    function attack(VulnerableRoll target) external payable {
        uint random = uint(keccak256(abi.encodePacked(
            block.timestamp,
            block.difficulty,
            address(this)
        ))) % 6;
        require(random == 0, "not winning, skip");
        target.roll{value: msg.value}();
    }
}
```

---

## 6. 签名重放

**存在漏洞：**
```solidity
function executeWithSig(address to, uint amount, bytes memory sig) external {
    bytes32 hash = keccak256(abi.encodePacked(to, amount));
    address signer = ECDSA.recover(hash, sig);
    require(signer == owner, "invalid sig");
    // no nonce → same signature can be replayed
    payable(to).transfer(amount);
}
```

**已修复：**
```solidity
mapping(uint256 => bool) public usedNonces;

function executeWithSig(
    address to, uint amount, uint256 nonce, bytes memory sig
) external {
    require(!usedNonces[nonce], "nonce used");
    bytes32 hash = keccak256(abi.encodePacked(to, amount, nonce, block.chainid, address(this)));
    address signer = ECDSA.recover(hash, sig);
    require(signer == owner, "invalid sig");
    usedNonces[nonce] = true;
    payable(to).transfer(amount);
}
```

---

## 7. SELF-DESTRUCT 强制发送 ETH

**存在漏洞（依赖余额的逻辑）：**
```solidity
function isGameComplete() public view returns (bool) {
    return address(this).balance == 10 ether; // exact balance check
}
```

**攻击：**
```solidity
contract ForceEth {
    function attack(address target) external payable {
        selfdestruct(payable(target));
        // forces ETH into target, bypassing receive/fallback
        // target.balance now != 10 ether → game logic broken
    }
}
```

**已修复：**
```solidity
uint public deposits; // track deposits explicitly, don't rely on balance

function isGameComplete() public view returns (bool) {
    return deposits == 10 ether;
}
```

---

## 8. FLASH LOAN 预言机操纵

**存在漏洞的价格预言机：**
```solidity
function getPrice(address token) public view returns (uint) {
    (uint reserve0, uint reserve1, ) = pair.getReserves();
    return reserve0 * 1e18 / reserve1; // spot price — manipulable in same tx
}
```

**攻击流程：**
```
1. Flash borrow 10,000 ETH
2. Swap ETH → Token on AMM (crashes token spot price)
3. Call lending protocol that uses spot price → borrow token at deflated price
4. Swap token back → ETH (restore price)
5. Repay flash loan + fee
6. Profit = borrowed tokens at deflated price - flash loan fee
```

**已修复（TWAP 预言机）：**
```solidity
function getPrice(address token) public view returns (uint) {
    // Use Uniswap V3 TWAP or Chainlink aggregator
    (, int256 price, , uint256 updatedAt, ) = chainlinkFeed.latestRoundData();
    require(block.timestamp - updatedAt < 3600, "stale price");
    return uint256(price);
}
```

---

## 9. 未检查返回值

**存在漏洞：**
```solidity
function withdraw(uint amount) external {
    payable(msg.sender).send(amount); // send() returns bool, not checked!
    balances[msg.sender] -= amount;   // balance decremented even if send failed
}
```

**已修复：**
```solidity
function withdraw(uint amount) external {
    (bool success, ) = payable(msg.sender).call{value: amount}("");
    require(success, "transfer failed");
    balances[msg.sender] -= amount;
}
```

---

## 10. 拒绝服务——意外的 Revert

**存在漏洞（推送模式）：**
```solidity
address[] public recipients;

function distribute() external {
    for (uint i = 0; i < recipients.length; i++) {
        // If one recipient is a contract that reverts, entire distribution fails
        payable(recipients[i]).transfer(1 ether);
    }
}
```

**已修复（拉取模式）：**
```solidity
mapping(address => uint) public pendingWithdrawals;

function distribute() external {
    for (uint i = 0; i < recipients.length; i++) {
        pendingWithdrawals[recipients[i]] += 1 ether;
    }
}

function withdraw() external {
    uint amount = pendingWithdrawals[msg.sender];
    pendingWithdrawals[msg.sender] = 0;
    payable(msg.sender).transfer(amount);
}
```

---

## 11. GAS 优化陷阱

意外引入漏洞的优化：

| 优化 | 引入的漏洞 |
|---|---|
| `unchecked{}` 循环计数器 | 用户可控的边界 → 溢出 |
| 为节省 gas 使用汇编 `sstore` | 绕过 Solidity 的溢出检查和可见性 |
| 打包存储（一个 slot 中放 `uint128, uint128`） | 错误的位掩码 → 值损坏 |
| 将 `immutable` 用于可变配置 | 无法更新 → 配置错误被固化 |
| 用 `selfdestruct` 获取 gas 退款 | 合约销毁成为攻击向量（Dencun 之前） |
| 跳过零地址检查 | 节省 gas 但所有权可能被销毁 |
