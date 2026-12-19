---
name: phase-lateral-kb
description: 横向移动阶段知识库索引：按意图加载本阶段具体技能后再执行。
---

# 横向移动阶段知识库

只经已登记的 pivot/access 扩张内网可达面；先登记资产与路径，不做无关漏洞挖掘。

## 本阶段技能索引

- `pentest-lateral`
- `linux-lateral-movement`
- `windows-lateral-movement`
- `tunneling-and-pivoting`
- `ntlm-relay-coercion`
- `active-directory-acl-abuse`
- `active-directory-kerberos-attacks`
- `kubernetes-pentesting`
- `network-protocol-attacks`
- `reverse-shell-techniques`

## 通用技能（本阶段可用）

- `ctf-web`
- `playwright-cli`

## 使用方式

1. 根据当前 intent 的目标，从上面选择 1-2 个最相关的技能。
2. 调用 `Skill("技能名")` 加载完整方法、检查清单和命令示例，再开始执行。
3. 不要把本索引当成操作手册；具体 payload/命令以加载后的技能内容为准。
4. 严格执行阶段边界；越界线索写回 fact 交给规划者。
