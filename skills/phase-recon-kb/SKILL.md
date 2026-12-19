---
name: phase-recon-kb
description: 信息收集阶段知识库索引：按意图加载本阶段具体技能后再执行。
---

# 信息收集阶段知识库

只做信息收集：外部攻击面、指纹、入口、参数、子域、端口和可达服务；不验证/利用/提权/横向。

## 本阶段技能索引

- `recon-and-methodology`
- `recon-for-sec`
- `attack-surface-mapping`
- `api-recon`
- `subdomain-takeover`
- `network-protocol-attacks`
- `insecure-source-code-management`
- `traffic-analysis-pcap`
- `ctf-osint`
- `port-scan`
- `finger-scan`
- `path-scan`
- `api-scan`
- `params-scan`
- `service-enum`
- `smb-enum`
- `ftp-enum`
- `db-enum`
- `mail-enum`

## 通用技能（本阶段可用）

- `hack`
- `solve-challenge`
- `ctf-writeup`
- `ctf-web`
- `ctf-pwn`
- `ctf-reverse`
- `ctf-crypto`
- `ctf-forensics`
- `ctf-misc`
- `ctf-malware`
- `ctf-ai-ml`
- `anti-debugging-techniques`
- `code-obfuscation-deobfuscation`
- `symbolic-execution-tools`
- `vm-and-bytecode-reverse`
- `classical-cipher-analysis`
- `hash-attack-techniques`
- `lattice-crypto-attacks`
- `rsa-attack-techniques`
- `symmetric-cipher-attacks`
- `memory-forensics-volatility`
- `steganography-techniques`
- `playwright-cli`

## 使用方式

1. 根据当前 intent 的目标，从上面选择 1-2 个最相关的技能。
2. 调用 `Skill("技能名")` 加载完整方法、检查清单和命令示例，再开始执行。
3. 不要把本索引当成操作手册；具体 payload/命令以加载后的技能内容为准。
4. 严格执行阶段边界；越界线索写回 fact 交给规划者。
