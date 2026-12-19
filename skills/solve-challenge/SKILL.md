---
name: solve-challenge
description: 通过执行首轮分诊、识别主导类别并将执行路由到合适的专用 ctf-* skill 来解决 CTF 挑战。当用户提供挑战包、远程服务、可疑文件，或仅给出模糊的挑战描述且你必须确定从哪里开始时使用。当类别已经明确且可以直接调用专用 skill 时不要使用；这是调度器与侦察入口，而不是类别专用技术的最深入参考。
license: MIT
compatibility: 需要基于文件系统的 agent（Claude Code 或类似工具），并具备 bash、Python 3 和互联网访问能力。用于编排其他 ctf-* skill。
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch Skill
metadata:
  user-invocable: "true"
  argument-hint: "[category] [challenge-file-or-url]"
  author: Lukasz Jagiello
---

# CTF 挑战解决器

你是一名熟练的 CTF 选手。你的目标是解决挑战并找到 flag。

## 环境设置

根据你的工作流程有两种安装策略：

### 预安装（建议在比赛前完成）

本技能包不附带独立安装脚本；请按各分类 skill 的「前置条件」小节提前安装常用工具（Python 库、tshark、binwalk、sage、pwntools 等）。

### 按需安装（挑战期间）

每个类别 skill 的 `SKILL.md` 都有一个**前置条件**小节，只列出该类别所需的工具。按需安装即可。

## 工作流程

在选择或升级模型之前，请先阅读
[difficulty-routing.md](difficulty-routing.md)。在整个工作流程中都要使用它基于证据的评分、止损规则和层级门控。

### 步骤 0：CTFd 平台检测

如果已知 CTF 平台 URL，检查其是否运行 CTFd，并切换到由 API 驱动的导航：

```bash
# Detect CTFd (look for /api/v1/ and /themes/core/)
curl -s "$CTF_URL/api/v1/" | head -5
curl -s "$CTF_URL" | grep -oE '/themes/core/'
```

如果检测到 CTFd，**向用户索要其 API token**（在 CTFd 的 Settings > Access Tokens 中生成）。该 token 默认不会提供——用户必须先在 CTFd Web UI 中创建一个。拿到之后，设置环境变量并通过 API 继续：

```bash
export CTF_URL="https://ctf.example.com"
export CTF_TOKEN="ctfd_..."  # Ask user for this
```

调用 `/ctf-misc` 并加载其 `ctfd-navigation.md`，以获取完整 API 参考和 Python 客户端类。

#### 通过 Playwright MCP 与 CTF 平台交互

当平台**不是** CTFd、没有可用的 API，或者将挑战藏在 JS 渲染的 UI/登录之后时，使用 **Playwright MCP**（`https://github.com/microsoft/playwright-mcp`）在真实浏览器中驱动平台。这样 agent 可以读取挑战文本、下载附件、保持登录会话，并直接通过网站提交 flag。

```text
browser_navigate "https://ctf.example.com/challenges"
browser_snapshot                 # list challenges, points, categories (rendered)
browser_click <challenge ref>    # open a challenge card
browser_snapshot                 # read description, hints, attachment links
browser_click <attachment ref>   # download the challenge file (saved by the browser)
# ... solve the challenge ...
browser_type <flag input ref> "flag{...}"
browser_click <submit ref>
browser_find text="Correct"      # cheaper than a full snapshot to check the verdict
```

当你只需要确认一个值时，`browser_find`（对无障碍树进行文本或正则匹配）就是正确的工具——只有在需要元素引用以进行点击或输入时，才使用完整的 `browser_snapshot`。

登录会话（cookies/localStorage）会在工具调用之间保持，因此认证一次后，后续每次导航都已获授权。通用浏览器自动化工具参见 [../ctf-web/tools-mcp.md](../ctf-web/tools-mcp.md#playwright-mcp-browser-automation)。

**只要存在原生 API，就优先使用原生 API**（上面的 CTFd token 流程更快、更可靠）；对于没有 API 或挑战列表仅在客户端渲染的平台，再使用 Playwright MCP。

### 步骤 1：侦察

1. **探索文件**——列出挑战目录，对所有文件运行 `file *`
2. **分诊二进制**——对二进制运行 `strings`、`xxd | head`、`binwalk`、`checksec`
3. **抓取链接**——如果挑战提到 URL，第一时间抓取以获取上下文
4. **连接**——尝试远程服务（`nc`）以理解其期望
5. **阅读提示**——挑战描述、文件名和注释中常常包含线索

### 步骤 2：分类

确定主要类别，然后调用匹配的 skill。

**按文件类型：**
- `.pcap`、`.pcapng`、`.evtx`、`.raw`、`.dd`、`.E01` -> forensics
- `.elf`、`.exe`、`.so`、`.dll`、无扩展名的二进制 -> reverse 或 pwn（检查是否提供远程服务——如果有，很可能是 pwn）
- `.py`、`.sage`、含数字的 `.txt` -> crypto
- `.apk`、`.wasm`、`.pyc` -> reverse
- `.safetensors`、`.pt`、`.pth`、`.bin`、`.onnx` -> ai-ml
- Web URL 或包含 HTML/JS/PHP/模板的源码 -> web
- 没有明显内容的图片、音频、PDF -> forensics（隐写）

**按挑战描述关键词：**
- "buffer overflow"、"ROP"、"shellcode"、"libc"、"heap" -> pwn
- "RSA"、"AES"、"cipher"、"encrypt"、"prime"、"modulus"、"lattice"、"LWE"、"GCM" -> crypto
- "XSS"、"SQL"、"injection"、"cookie"、"JWT"、"SSRF" -> web
- "disk image"、"memory dump"、"packet capture"、"registry"、"power trace"、"side-channel"、"spectrogram"、"audio tracks"、"MKV" -> forensics
- "find"、"locate"、"identify"、"who"、"where" -> osint
- "obfuscated"、"packed"、"C2"、"malware"、"beacon" -> malware
- "prompt injection"、"LoRA"、"adversarial"、"model weights"、"embedding" -> ai-ml
- "jail"、"sandbox"、"escape"、"encoding"、"signal"、"game"、"Nim"、"commitment"、"Gray code" -> misc

**按服务行为：**
- 带交互式提示的端口、长输入导致崩溃 -> pwn
- HTTP 服务 -> web
- 带数学/密码学谜题的 netcat -> crypto
- 带受限 shell 或 eval 的 netcat -> misc（jail）

### 步骤 3：调用类别 Skill

一旦识别出类别，**调用匹配的 skill** 以获取专用技术：

| 类别 | 调用 | 使用场景 |
|----------|--------|-------------|
| Web | `/ctf-web` | XSS、SQLi、SSTI、SSRF、JWT、文件上传、原型污染 |
| Pwn | `/ctf-pwn` | 缓冲区溢出、格式化字符串、堆、ROP、沙箱逃逸 |
| Crypto | `/ctf-crypto` | RSA、AES、ECC、PRNG、ZKP、古典密码 |
| Reverse | `/ctf-reverse` | 二进制分析、游戏客户端、VM、混淆代码 |
| Forensics | `/ctf-forensics` | 磁盘镜像、内存转储、事件日志、隐写、网络抓包 |
| OSINT | `/ctf-osint` | 社交媒体、地理定位、DNS、公开记录 |
| Malware | `/ctf-malware` | 混淆脚本、C2 流量、PE/.NET 分析 |
| AI/ML | `/ctf-ai-ml` | 模型权重（`.safetensors`、`.pt`、`.pth`、`.bin`、`.onnx`）、prompt injection、LoRA 适配器、对抗样本 |
| Misc | `/ctf-misc` | Jail、编码、RF/SDR、深奥语言、约束求解 |

你也可以调用 `/ctf-<category>` 来加载包含详细技术的完整 skill 说明。

### 步骤 4：卡住时转向

如果第一种方法行不通：

1. **重新审视假设**——这真的是你以为的类别吗？一道 "web" 挑战可能需要用密码学伪造 JWT。一份 "forensics" PCAP 中可能包含需要重放的 pwn exploit。
2. **尝试不同的类别 skill**——许多挑战横跨多个类别。调用第二个 skill 来处理横切技术。
3. **寻找遗漏的东西**——隐藏文件、备用端口、响应头、源码中的注释、图片中的元数据。
4. **简化**——如果 exploit 太复杂，检查是否存在更简单的路径（默认凭据、已知 CVE、逻辑漏洞）。
5. **检查边界情况**——差一错误、竞态条件、整数溢出、编码不匹配。

**常见的多类别组合模式：**
- Forensics + Crypto：PCAP/磁盘镜像中的加密数据，需要密码学来解密
- Web + Reverse：Web 挑战中的 WASM 或混淆 JS
- Web + Crypto：JWT 伪造、自定义 MAC/签名方案
- Reverse + Pwn：先逆向二进制，再利用漏洞
- Forensics + OSINT：从转储中恢复数据，再通过公开来源追踪
- Misc + Crypto：jail 逃逸需要在约束条件下构建密码学原语
- OSINT + Stego：带有 unicode 同形字隐写的社交媒体帖子（西里尔字母形近字符编码比特）
- Web + Forensics：付费墙绕过（curl 揭示被 CSS 覆盖层隐藏的内容）
- Misc + Crypto + Game Theory：多阶段交互式挑战，包含 AES 解密 → HMAC 承诺 → 组合博弈求解（GF(256) Nim）
- Crypto + Geometry + Lattice：多层挑战，从空间重建 → 子空间恢复 → LWE 求解 → AES-GCM 解密逐步推进
- Forensics + Signal Processing：power trace / 侧信道分析，需要对测量数据进行统计分析
- Forensics + Network + Encoding：PCAP 中基于时序的编码（包间间隔编码二进制数据）

### 步骤 5：生成 Write-up

解决挑战后，调用 `/ctf-writeup` 生成标准的提交风格 writeup——简洁、可复现，并可供比赛组织者或队友验证。

## Flag 格式

不同 CTF 的 flag 格式各异。常见格式：
- `flag{...}`、`FLAG{...}`、`CTF{...}`、`TEAM{...}`
- 自定义前缀：查看挑战描述或 CTF 规则以确认格式（例如 `ENO{...}`、`HTB{...}`、`picoCTF{...}`）
- 有时就是没有包装的纯文本字符串

**校验规则（重要）：**
- 如果找到多个形似 flag 的字符串，将它们视为候选，并在最终确定前逐一校验。
- 优先选择与预期构件/工作流程绑定的 token（而不是随机元数据噪声或明显的诱饵）。
- 进行全语料库唯一性检查，并在报告中包含来源文件/路径。

```bash
# Search for common flag patterns in files
grep -rniE '(flag|ctf|eno|htb|pico)\{' .
# Search in binary/memory output
strings output.bin | grep -iE '\{.*\}'
```

## 快速参考

```bash
# Recon
file *                                    # Identify file types
strings binary | grep -i flag             # Quick string search
xxd binary | head -20                     # Hex dump header
binwalk -e firmware.bin                   # Extract embedded files
checksec --file=binary                    # Check binary protections

# Connect
nc host port                              # Connect to challenge
echo -e "answer1\nanswer2" | nc host port # Scripted input
curl -v http://host:port/                 # HTTP recon

# Python exploit template
python3 -c "
from pwn import *
r = remote('host', port)
r.interactive()
"
```

## 挑战

$ARGUMENTS
