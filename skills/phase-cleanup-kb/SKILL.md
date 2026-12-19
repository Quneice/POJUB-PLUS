---
name: phase-cleanup-kb
description: 痕迹清理阶段知识库索引：按意图加载本阶段具体技能后再执行。
---

# 痕迹清理阶段知识库

只回收本平台/本次测试自己产生的东西；不碰目标日志/审计/取证数据，不伪造时间戳。

## 本阶段技能索引

- `pentest-cleanup`
- `cleanup-tunnels`
- `cleanup-files`
- `cleanup-persistence`
- `cleanup-config`

## 通用技能（本阶段可用）

- `playwright-cli`

## 使用方式

1. 根据当前 intent 的目标，从上面选择 1-2 个最相关的技能。
2. 调用 `Skill("技能名")` 加载完整方法、检查清单和命令示例，再开始执行。
3. 不要把本索引当成操作手册；具体 payload/命令以加载后的技能内容为准。
4. 严格执行阶段边界；越界线索写回 fact 交给规划者。
