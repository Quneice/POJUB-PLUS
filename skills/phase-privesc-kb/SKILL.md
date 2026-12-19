---
name: phase-privesc-kb
description: 权限提升阶段知识库索引：按意图加载本阶段具体技能后再执行。
---

# 权限提升阶段知识库

只在已有 active host_access 的主机上提升权限；不横向、不改目标业务配置、不删日志。

## 本阶段技能索引

- `pentest-privesc`
- `linux-privilege-escalation`
- `windows-privilege-escalation`
- `linux-security-bypass`
- `windows-av-evasion`
- `kernel-exploitation`
- `container-escape-techniques`
- `active-directory-certificate-services`
- `active-directory-kerberos-attacks`
- `active-directory-acl-abuse`
- `macos-security-bypass`
- `macos-process-injection`

## 通用技能（本阶段可用）

- `ctf-web`
- `playwright-cli`

## 使用方式

1. 根据当前 intent 的目标，从上面选择 1-2 个最相关的技能。
2. 调用 `Skill("技能名")` 加载完整方法、检查清单和命令示例，再开始执行。
3. 不要把本索引当成操作手册；具体 payload/命令以加载后的技能内容为准。
4. 严格执行阶段边界；越界线索写回 fact 交给规划者。
