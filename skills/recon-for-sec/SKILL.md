---
name: recon-for-sec
description: >-
  侦察与方法论的 P1 入口类别路由器。适用于测绘范围、从单个应用绘制攻击面、发现资产、
  识别技术指纹、构建端点清单，以及选择首个高价值安全测试路径的场景。
---

# 侦察与方法论路由器

这是面向新目标和未知攻击面的起始路由器。

## 适用场景

- 你刚收到一个新目标，尚不清楚首先该测试什么
- 你需要从应用出发绘制攻击面，然后进行资产发现、指纹识别和测试路径规划
- 你希望基于结构化方法论开展后续测试，而不是随机枚举 payload

## 技能地图

- [攻击面测绘](../attack-surface-mapping/SKILL.md) — 从一个 URL / 单个应用出发，绘制主机、API、密钥和对象图
- [侦察与方法论](../recon-and-methodology/SKILL.md)
- [不安全源码管理](../insecure-source-code-management/SKILL.md) — .git/.svn/.hg 暴露检测
- [依赖混淆](../dependency-confusion/SKILL.md) — 针对内部包名的供应链侦察

## 推荐流程

1. 确认在范围内的资产和目标类型
2. 从应用出发绘制攻击面：[attack-surface-mapping](../attack-surface-mapping/SKILL.md)
3. 将清单路由到 [api-sec](../api-sec/SKILL.md)、[auth-sec](../auth-sec/SKILL.md)、[injection-checking](../injection-checking/SKILL.md) 或 [business-logic-vulnerabilities](../business-logic-vulnerabilities/SKILL.md)