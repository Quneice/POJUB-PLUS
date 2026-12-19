---
name: ctf-writeup
description: 为比赛交接和主办方评审生成单份标准化的提交式 CTF writeup。在解决 CTF 挑战后使用，以结构化格式记录解题步骤、所用工具和经验教训。
license: MIT
compatibility: 需要具备文件系统访问能力的 agent（Claude Code 或类似工具），以及 bash 和 Python 3。
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "true"
  argument-hint: "[challenge-name]"
  author: Lukasz Jagiello
---

# CTF Write-up 生成器

为已解决的挑战生成标准化的提交式 CTF writeup。

默认行为：

- 在比赛进行中，优先考虑速度、清晰度和可复现性
- 保持 writeup 足够简短，以便队友或主办方快速验证解法
- 始终生成 `submission` 风格的 writeup
- 优先提供一份从挑战数据到最终 flag 的完整解题脚本

## 工作流程

### 步骤 1：收集信息

从当前会话、挑战文件和用户输入中收集以下内容：

1. **挑战元数据** — 名称、CTF 赛事、类别、难度、分值、flag 格式
2. **解题产物** — exploit 脚本、payload、截图、命令输出
3. **时间线** — 执行的关键步骤、死胡同、转向

```bash
# Scan for exploit scripts and artifacts
find . -name '*.py' -o -name '*.sh' -o -name 'exploit*' -o -name 'solve*' | head -20
# Check for flags in output files
grep -rniE '(flag|ctf|eno|htb|pico)\{' . 2>/dev/null
```

### 步骤 2：生成 Write-up

使用下方的提交模板，将 writeup 文件写为 `writeup.md`（或 `writeup-<challenge-name>.md`）。

---

## 模板

### 提交格式

```markdown
---
title: "<Challenge Name>"
ctf: "<CTF Event Name>"
date: YYYY-MM-DD
category: web|pwn|crypto|reverse|forensics|osint|malware|misc|ai-ml
difficulty: easy|medium|hard
points: <number>
flag_format: "flag{...}"
author: "<your name or team>"
---

# <Challenge Name>

## Summary

<1-2 sentences: what the challenge was and the core technique. Keep it direct.>

## Solution

### Step 1: <Action>

<Explain the key observation in 3-8 short lines. Keep it direct.>

\`\`\`python
<one complete solving script from provided challenge data to printing the final flag>
\`\`\`

### Step 2: <Action> (optional)

<Only add this when a second short step genuinely helps readability, such as separating the core observation from final verification.>

### Step 3: <Action> (optional)

<Use only if the challenge really needs it. Keep the total number of steps small.>

## Flag

\`\`\`
flag{example_flag_here}
\`\`\`
```

指南：

- 总共优先使用 1-3 个简短步骤
- 将代码保持在最小完整解题脚本
- 不要将“恢复 secret”、“推导 key”和“解密 flag”拆成零散的片段
- 脚本应始于挑战数据并终于打印 flag
- 避免冗长的背景介绍
- 避免死胡同，除非它们解释了一次关键转向
- 避免多种替代解法；选择一条干净的路径
- 仅当用户明确要求脱敏时才隐去 flag

---

## 最佳实践清单

在最终确定 writeup 之前，验证：

- [ ] **元数据完整** — 标题、CTF、日期、类别、难度、分值、作者均已填写
- [ ] **flag 处理符合要求** — 除非用户要求脱敏，否则保留真实 flag
- [ ] **步骤可复现** — 读者可以跟随你的 writeup 复现解法
- [ ] **代码可运行** — exploit 脚本包含所有 import、正确的变量名和注释
- [ ] **无敏感数据** — 不含真实凭据、API key 或私有基础设施细节
- [ ] **篇幅保持简洁** — writeup 足够短，便于快速评审
- [ ] **注明工具和版本** — 如果行为依赖特定工具版本，请提及
- [ ] **恰当署名** — 致谢队友、参考的 writeup 或不可或缺的工具
- [ ] **语法与格式** — 标题层级一致，代码块带语言标识

## 质量指南

**应该：**
- 只解释到足以快速验证的程度
- 包含一条完整的解题路径，而不是多条替代路线
- 包含一份直达最终 flag 的完整脚本
- 展示实际输出（过长则截断）以证明方法有效
- 为代码块标注语言（`python`、`bash`、`sql` 等）
- 将主路径前置，让读者能快速验证

**不应该：**
- 未经解释地复制粘贴原始终端输出
- 粘贴多个零散片段，迫使读者自行拼凑最终解法
- 在最终 writeup 中留下占位文本
- 包含与解法无关的题外话
- 假定读者了解具体的挑战环境

## 挑战

$ARGUMENTS
