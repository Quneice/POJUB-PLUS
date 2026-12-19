# 蓝队执行

与 `SKILL.md` 的角色路由配合使用。目标：缩短真实攻击者的驻留时间，而不是把队列清零。

## 分诊循环

```
Ingest alert / hunt clue
  → enrich (asset, account, intel, history, process/network context)
  → prioritize (business impact, not the product's severity string)
  → single event or chain
  → expand same user / host / IP / token inside the time window
  → conclude: TP / benign TP / FP / insufficient evidence (escalate)
  → reversible containment (if needed)
  → eradicate and recover
  → detection and logging improvements
  → retro
```

不要把产品标注的 Critical 当作业务上的 Critical。先看资产与数据。

## 让人工盯原始告警之前的最低富化要求

缺失这些信息 → 退回；不要让人直接看原始告警：

- 资产归属人、业务重要性、是否生产环境
- 账户类型（人员 / 服务 / 共享 / 废弃）
- 同一实体在约 24 小时内的相似事件
- 是否命中情报（以及情报质量）
- 进程树、父进程、网络目的地、登录来源
- 是否与变更/发布窗口重叠

没有上下文的“Suspicious PowerShell”这类标题应退回检测工程，而不是进入案件。

## 调查扩展

允许且预期会涉及的相邻范围：

- 同一身份在 IdP、邮件、VPN、云控制台、代码平台上的活动
- 同一主机：进程、文件、注册表/配置、网络
- 同一出口 IP / API token / 会话
- 30–90 分钟的核心时间窗口；若驻留假设需要则延长
- 无日志的相邻系统：记录为覆盖缺口；不要假装它们不存在

编写查询时要让别人能够复现同样的结论。

关于主机内存与数据包证据，加载 [memory-forensics-volatility](../memory-forensics-volatility/SKILL.md) 和 [traffic-analysis-pcap](../traffic-analysis-pcap/SKILL.md)。

## 如何标注结论

| 标签 | 含义 | 动作 |
|---|---|---|
| True positive TP | 恶意或明确违反策略，且有证据 | 遏制 + 清除 + 改进检测 |
| Benign true positive | 规则在管理脚本 / 发布上正确触发 | 添加抑制或缩小范围；不要一怒之下删掉规则 |
| False positive FP | 规则语义错误 | 修复规则，记录 FP 画像 |
| Insufficient evidence | 尚无法确认或否认 | 升级或继续收集；写明缺失哪些日志 |
| Duplicate | 已在其他案件中处理 | 合并；不算新战果 |

不要因为“看起来像管理员”就关闭。管理员也会被盗号。

## 遏制

按从可逆到不可逆的优先级：

1. 隔离一块网卡 / 吊销一个会话 / 禁用一个密钥
2. 封锁一个哈希 / 一个出口 / 一条规则
3. 禁用一个账户
4. 网络分段、批量封锁
5. 重建、批量重置密码、擦除镜像

第 4 步及以上需要：审批人、影响半径、取证快照、回滚路径。

清除日志、格式化或覆盖关键文件不是遏制，而是销毁证据。

优先保全：

- 易失性证据（内存、会话、登录状态）
- 主机与身份时间线
- 原始告警与查询
- 恶意软件对象哈希与证据链

## 检测工程生命周期

```
Threat hypothesis → ATT&CK map → confirm telemetry exists
  → write the rule (strict first) → known-good / known-bad tests
  → retro 7–30 days for FP → owner and retirement condition
  → production → measure → tune / merge / retire
```

规则即代码：纳入 Git、经过评审、可回滚。不要手工修改没有历史记录的生产 SIEM 规则。

质量门禁（不通过 → 不得上线）：

- 映射到具体的 ATT&CK 技术，而不是产品功能名
- 至少一个预期的 TP 测试样例
- 存在 FP 画像
- 日志源健康依赖（源宕机应告警，而不是静默）
- 有负责人

仅在严格规则无法覆盖且存在抑制条件时才使用宽泛规则。

六个月未触发：先检查日志源、字段变更、时间解析、权限——然后才可以假定环境是干净的。

规则模板：[EVIDENCE_REPORT.md](./EVIDENCE_REPORT.md) § 检测规则模板。

## 狩猎

狩猎不是浏览 SIEM。一次狩猎需要：

- 假设（如果 X 存在，我们应该看到 Y）
- 数据源与时间窗口
- 查询
- 命中结果如何拆分
- 已覆盖 / 未覆盖，无论是否命中人工判断

来自红队或外部报告的路径首先转化为狩猎假设，然后转化为规则。

## 事件响应（文档驱动）

遵循已批准的 playbook。不要臆造阶段名称。常见骨架：

1. 准备（联系人、权限、证据位置）
2. 识别（是什么、影响谁）
3. 遏制（先采用可逆手段）
4. 清除
5. 恢复
6. 复盘（检测缺口、流程缺口、负责人、如何验证）

每一步都要有带时区的时间线。

没有改变检测或流程的复盘等于没有发生。

## 新日志源 / 中间件 / SaaS

在规则上线前，交付：

- 字段字典
- 哪些 ATT&CK 技术变得可检测
- 已知 FP
- 负责人
- 保留期
- 退役条件
- 源健康检查

没有字段字典 → 不要在新源上批量上规则。

## 指标

关注这些指标，而不是关闭率：

- FP 率以及分析师忽略的规则
- 重点 ATT&CK 覆盖度（已测试检测 / 重点技术）
- 数据源覆盖度
- 对照攻击者节奏的 MTTD / MTTR，而不是内部 SLA 的表面数字
- 遏制是否可逆，以及是否销毁了证据
- 复盘行动项关闭率

## 紫队循环

- 红队结果必须改写为检测缺口
- 蓝队狩猎假设必须改写为规则或日志需求
- 受控演练证明规则确实会触发——“逻辑上看起来会触发”不是证明
