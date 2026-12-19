# 自适应难度与模型路由

当 `solve-challenge` skill 需要选择、降级、升级、搁置或停止某个 solver 时，使用本参考。

> **注意：** 下文引用的 `ctf_router.py` 辅助脚本是这些规则的确定性参考实现。如果它不存在，请手动应用评分、止损和层级门控规则——方法论才是事实来源，而不是脚本。

## 为什么路由以证据为基础

组织者标签和分值只是弱先验。它们可能具有误导性、针对不同受众校准，或者所对应的挑战存在意外捷径。反过来，简单标签也可能掩盖困难的实现细节。

路由器遵循三条规则：

1. 已验证的简单性会立即覆盖标签。
2. 困难层级要求观察到结构性复杂度。
3. 失败、耗时和重复猜测绝不会提升难度。

## 状态 Schema

为每个进行中的挑战维护一个小型 JSON 文件：

```json
{
  "declared_difficulty": "hard",
  "triage_complete": true,
  "signals": ["common_encoding", "direct_flag_path", "single_artifact"],
  "current_tier": "triage",
  "missing_required_input": false,
  "exact_blocker": false,
  "new_evidence_since_escalation": false,
  "solved": false,
  "metrics": {
    "substantive_actions": 3,
    "elapsed_minutes": 2,
    "consecutive_no_progress": 0,
    "independent_attack_families": 1,
    "remaining_unknowns": 1
  }
}
```

在仓库根目录运行路由器：

```bash
python3 solve-challenge/scripts/ctf_router.py challenge-state.json
```

输出包含：

- `difficulty`：基于证据的工作难度类别；
- `selected_tier`：下一个 solver 实际被允许使用的层级；
- `model` 与 `reasoning`：确切的 Codex 路由；
- `action`：`triage`、`route`、`continue`、`downgrade`、`pivot`、`escalate`、`need_input`、`park`、`stop` 或 `solved`；
- `budget`：所选层级的限制；
- `reasons`：决策背后可审计的信号。

## 已验证信号词表

只有当某个构件、源码路径、命令结果或服务响应确认了信号之后，才添加该信号。不要把猜测编码成信号。

### 简单性信号

| 信号 | 验证后使用条件 |
| --- | --- |
| `common_encoding` | 已识别出标准的可逆编码 |
| `default_credential` | 挑战提供/默认的凭据有效 |
| `direct_flag_path` | 到 flag 的剩余步骤是确定性的且简短 |
| `known_pattern` | 标准挑战模式与观察到的行为匹配 |
| `metadata_leak` | 元数据直接暴露所需的值或下一步 |
| `single_artifact` | 单个小构件包含完整问题 |
| `small_input` | 相关输入/搜索空间经过测量且较小 |
| `source_available` | 相关实现源码可用 |
| `verified_primitive` | 泄漏、oracle、读、写、密钥或控制原语有效 |

`direct_flag_path` 始终路由到 easy。已验证的原语与已知的廉价路径组合时也路由到 easy，无论组织者标签如何。

### 复杂性信号

| 信号 | 验证后使用条件 |
| --- | --- |
| `anti_debug` | 反调试改变了观察到的执行路径 |
| `custom_protocol` | 必须重建非标准协议 |
| `exploit_development` | 必须将真实的内存/控制原语武器化 |
| `full_mitigations` | 相关二进制防护已确认启用 |
| `large_artifact` | 测得的大小/结构显著增加分析工作 |
| `multiple_categories` | 解法明确需要多个领域交互 |
| `multi_stage` | 确认存在多个相互依赖的未知阶段 |
| `obfuscation` | 混淆阻碍了相关逻辑路径 |
| `race_condition` | 成功依赖于真实的时间/并发条件 |
| `requires_external_correlation` | 必须交叉印证多个外部事实 |
| `custom_crypto` | 非标准构造需要分析 |
| `lattice_required` | 格表述被证明合理且必要 |
| `kernel` | 挑战需要内核级推理/利用 |
| `novel_primitive` | 已知攻击类别无法覆盖已验证的机制 |

不要仅仅因为题目叙事听起来复杂就添加 `multi_stage`、`custom_crypto` 或 `novel_primitive`。

## 模型阶梯与预算

| 层级 | 模型 | 精力 | 时间 | 操作数 |
| --- | --- | --- | --- | --- |
| 快速探测 | `gpt-5.5` | medium | 4 分钟 | 6 |
| 简单 | `gpt-5.5` | medium | 6 分钟 | 10 |
| 中等 | `gpt-5.6-luna` | medium | 12 分钟 | 20 |
| 困难 | `gpt-5.6-luna` | high | 20 分钟 | 30 |
| 非常困难 | `gpt-5.6-luna` | xhigh | 20 分钟 | 25 |
| 极限 | `gpt-5.6-sol` | high | 30 分钟 | 35 |

到达第一个限制即停止。具有已知界限的确定性本地作业可以完成，但不要在它运行期间开始无关工作。

Sol high 处于锁定状态，直到一次富有成效的 Luna xhigh 轮次满足以下条件：

- 测试了至少两个独立的、有证据支撑的攻击类别；
- 自上一次升级以来产生了新的已验证证据；以及
- 将问题缩小到一个确切的阻塞点。

## Codex 执行

当 Codex 支持按模型指定的 subagent 时：

1. 让根 agent 保持为轻量级编排者。
2. 使用路由器指定的确切模型和精力生成恰好一个 solver。
3. 向它提供类别 skill、相关文件、案例文件、预算以及一个精确目标。
4. 等待其完成或触发停止条件。
5. 在路由到下一个层级之前，关闭该 solver 或让其空闲。

不要并发运行多个模型层级。更高级别的模型是针对精确阻塞点的谨慎升级，而不是对整道挑战的第二次意见。

## 进展与止损

进展指以下之一：

- 新的已验证事实；
- 有意义地排除一个合理假设；
- 可用的 exploit/crypto/forensic 原语；
- 测得的搜索空间缩减；
- 可复现的 flag 候选；
- 用确切的阻塞点替代宽泛的未知。

以下不算进展：

- 对同一输出的另一种解释；
- 在缺乏机制的情况下更改 payload 标点；
- 重新运行未改变的命令；
- 尝试没有证据支撑的攻击类别；
- 根据题目故事主题生成更多可能的 flag。

在连续三次无进展操作之后：

- 第一个攻击类别：执行一次有证据支撑的转向；
- 两个攻击类别都没有新的硬证据：搁置；
- 确切阻塞点加上新的已验证硬证据：只升级一个层级；
- 三个攻击类别之后到达 Sol：停止并返回 `DEAD_END` 以及确切的阻塞点。

## 升级数据包

在更换模型之前，将状态压缩到约 1,000 tokens，不包括路径和极小的代码片段：

```text
CTF CASE FILE
Challenge/category:
Goal and exact flag format:
Attempts remaining:
Artifacts/targets:

VERIFIED FACTS
- fact -> evidence

ATTACKS TESTED
- hypothesis -> test -> result -> conclusion

WORKING PRIMITIVES
- primitive -> reproduction

REJECTED IDEAS
- idea -> why it must not be retried without new evidence

CURRENT HYPOTHESES
1. evidence, confidence, cheapest next test
2. evidence, confidence, cheapest next test

EXACT BLOCKER
- one precise statement

FILES AND SCRIPTS
- path -> purpose

NEXT SOLVER TASK
- one bounded objective
```

当这个数据包可用时，绝不要把原始、重复的对话交给下一个 solver。

## 提交管理器

将候选表示为 JSON：

```json
{
  "attempts_remaining": 8,
  "reproducible": true,
  "format_valid": true,
  "independent_checks": 1,
  "user_approved": false
}
```

用以下命令评估：

```bash
python3 solve-challenge/scripts/ctf_router.py --submission candidate.json
```

规则：

- 每个候选都必须可复现且格式有效；
- 剩余尝试次数不超过十次时，需要一次独立的一致性检查；
- 剩余尝试次数不超过三次时，还需要用户明确批准；
- 被拒绝的 flag 会成为证据，必须准确记录；
- 在没有格式或推导证据的情况下，绝不提交表面上的排列组合。
