# CTF 逆向 - MCP 服务器集成

模型上下文协议（Model Context Protocol，MCP）服务器让 agent 可以直接驱动反汇编器/反编译器，
而无需从 GUI 中复制粘贴。对于逆向工程，真正重要的三个是 **IDA Pro MCP**、**Ghidra MCP** 和 **JADX MCP**（Android）。
本文件是权威的 MCP 参考 —— `ctf-pwn` 和 `ctf-malware` 交叉链接到这里来共享工具链，
并只记录它们各自的使用场景。

## 目录
- [黄金法则：伪代码优先，仅在失败时看汇编](#golden-rule-pseudocode-first-assembly-only-when-it-fails)
- [IDA Pro MCP（agent 驱动的反编译）](#ida-pro-mcp-agent-driven-decompilation)
- [Ghidra MCP（免费反编译器，自主 RE）](#ghidra-mcp-free-decompiler-autonomous-re)
  - [无头服务器的陷阱](#headless-server-traps-all-hit-on-a-real-run)
  - [反编译器存在体积上限](#the-decompiler-has-a-size-wall--check-function-size-before-calling-it)
  - [最大的坑：默认分析会静默丢弃调用参数](#the-big-one-default-analysis-silently-drops-call-arguments)
- [JADX MCP（Android APK / DEX）](#jadx-mcp-android-apk--dex)
  - [跨越 JNI 边界：运行 `.so`，不要逆向它](#crossing-the-jni-boundary-run-the-so-dont-reverse-it)
    - [当 harness 失败时 —— 而且它一定会失败](#when-the-harness-fails--and-it-will)
- [何时使用 MCP 与 CLI](#when-to-use-mcp-vs-cli)

关于 WinDbg MCP（Windows 崩溃转储、实时用户态调试、内核调试），
见 [../ctf-pwn/tools-mcp.md](../ctf-pwn/tools-mcp.md#windbg-mcp-windows-crash-dumps-live--kernel-debugging)。
较早的 Ghidra `MCP Commands` 快速列表见 [tools.md](tools.md#mcp-commands)。

---

## 黄金法则：伪代码优先，仅在失败时看汇编

**在接触反汇编之前，始终先调用反编译器。** IDA（Hex-Rays）和
Ghidra 都提供 `decompile`/`decompile_function` 工具，返回可读的
伪 C 代码。先读它 —— 它能把数百条指令压缩成几行
逻辑，让你一次就能理解，而且相比逐条步进汇编，
在 agent token 消耗上要便宜得多。

```text
# Preferred order for any function of interest
1. decompile <func>        # read the logic as pseudo-C   ← default
2. xrefs_to <target>       # follow data/call relationships
3. rename / set_comment    # persist understanding in the database
4. disassemble <func>      # ONLY if decompiler output is wrong/missing
```

**只有**在反编译器放弃或给出错误结果时，才退回到汇编（`disassemble_function` / `disasm`）：

- 重度混淆、不透明谓词或控制流平坦化
- 手写汇编 / 没有干净 C 表示的 shellcode
- 函数边界缺失或损坏（先定义函数，再重试）
- 反编译器隐藏的指令级细节（精确的 SIMD 操作、对齐、时序 gadget、系统调用号）

**核心洞察：** 反编译器是地图，反汇编是地形。从地图开始。一次 `decompile` 调用往往就能揭示
整个 flag 校验算法（XOR 循环、比较目标、自定义哈希），
让你跳过多达 90% 的手动汇编阅读。只有当地图为空白或错误时，才放大到指令级别。

---

## IDA Pro MCP（agent 驱动的反编译）

仓库：`https://github.com/mrexodia/ida-pro-mcp`（MIT）。作者是 x64dbg 的
维护者 —— 这是事实标准的 IDA MCP 服务器。它有**两种
模式**运行，且两种模式下的工具名不同：

- **GUI 插件** —— `ida-pro-mcp --install` 会添加一个插件，在目标于 IDA GUI 中打开时
  提供 HTTP MCP 端点（默认 `http://127.0.0.1:13337/mcp`）。经典的短名称：
  `list_functions`、`decompile_function`、`get_xrefs_to`、`rename_function`、`set_comment`。
- **idalib 无头模式** —— 独立的 `idalib-mcp` 服务器无需 GUI 即可驱动 IDA，
  并暴露**更丰富、基于会话**的工具集（`survey_binary`、`analyze_function`、
  `trace_data_flow`、查询 DSL、`make_signature`、`patch`）。
  这是自主求解时杠杆更高的模式；环境就绪时优先使用它。

**设置：**

```bash
pip install ida-pro-mcp
ida-pro-mcp --install          # GUI mode: open target in IDA, client connects to :13337
# Headless (no GUI) is the idalib-mcp server; it manages IDA sessions itself. Verify:
#   claude mcp list            # the idalib server should read "Connected"
```

**会话模型（idalib 无头模式）：** 每次调用都需要一个 `database` 会话 id，
它由 `idb_open` 返回 —— 先打开二进制，然后把该 id 贯穿所有后续调用。

```text
idb_open input_path=/path/to/chall   # opens + auto-analyzes + warms Hex-Rays
# -> {"success":true,"session":{"session_id":"f0bbe3af",...}}
#    the id you need is session.session_id, NOT a top-level "session" string
idb_list                             # enumerate open sessions (server_health probes one)
# pass database="f0bbe3af" to EVERY subsequent tool call
idb_save database=f0bbe3af           # persist annotations back to the .i64
```

两个值得了解的 `idb_open` 选项：

- **`idle_ttl_sec`（默认 600）** —— 无头 worker 在空闲 10 分钟后会自动退出，
  并带走会话。在耗时较长的挑战上应调高它，否则就要预期 `database=<id>` 在一次思考停顿后开始失败。
  worker 在退出前还会占用二进制旁边的 `.id0/.id1/.nam` 锁文件。
- **`mode`** —— `prefer_headless`（默认）、`force_headless`、`prefer_gui`
  （若存在正在运行的 IDA GUI 则接管）、`force_gui`。当你希望注解显示在已经打开的
  GUI 中时，使用 `prefer_gui`。

**核心工具（idalib 名称；括号内为 GUI 插件等效名称）：**

- 分诊：`survey_binary`（一次调用获得全二进制概览）、`list_funcs`
  （`list_functions`）、`list_strings`、`list_imports`、`list_globals`、`list_segments`
- 查询 DSL：`func_query`、`insn_query`、`xref_query`、`type_query`、
  `imports_query` —— 按名称正则 / 大小 / 类型信息过滤，支持分页
- 分析：`decompile`（`decompile_function`）、`analyze_function`（一次调用返回伪代码 +
  字符串 + 常量 + 调用者 + 被调用者 + xrefs + 基本块）、`disasm`
  （`disassemble_function`）、`basic_blocks`、`callgraph`、`callees`
- Xrefs 与数据流：`xrefs_to`（`get_xrefs_to`）、`xrefs_to_field`、
  `trace_data_flow`（自动多跳，`direction=forward|backward`、`max_depth`）
- 搜索：`find`（一次调用，多个目标；`type` = `string` | `immediate` |
  `data_ref` | `code_ref`）、`search_text`（渲染后的列表，`regex=true`、
  `code_only`、`start`/`end` 范围限定，`limit` 默认 30）、`find_bytes`、
  `find_regex`、`get_string`、`get_bytes`
- 注解：`rename`（`rename_function`）、`set_comments`（`set_comment`）、
  `append_comments`、`add_bookmark`、`set_type`、`declare_type`、
  `set_function_prototype`、`infer_types`
- 签名与打补丁：`make_signature`（最短唯一字节签名，重编译后仍有效 ——
  非常适合识别库函数）、`patch` / `patch_asm`（绕过反调试、强制跳转分支）、
  `make_data`、`define_func`

**`xrefs_to` 不接受字符串内容。** 它只解析**地址或
符号/函数名** —— 传入字符串的文本
会返回 `{"error":"Not found: '<text>'"}`。始终先用 `find` 把字符串解析为地址。
这个两步操作是这里浪费调用次数最常见的原因：

```text
find type=string targets=["Correct!","Wrong"] database=<sid>   # -> match addresses
xrefs_to addrs=["0x140009640"] database=<sid>                  # -> the checker
```

**找到 flag 校验器的最快路径（idalib）：**

```text
idb_open input_path=./chall                  # -> session.session_id, use as database=
survey_binary database=<sid>                 # ONE call: entry, top strings, top funcs by xref, imports
find type=string targets=["Correct","flag{"] database=<sid>    # string -> address
xrefs_to addrs=[<string_addr>] database=<sid>                  # address -> the checker
analyze_function addr=<check_fn> database=<sid>  # pseudo-C + constants + callers, one call
trace_data_flow addr=<input_buf> direction=forward database=<sid>  # input -> the compare
rename addr=<check_fn> name=verify database=<sid>
set_comments database=<sid> ...              # breadcrumbs; then idb_save
```

`survey_binary` 将导入分为 `crypto` / `network` / `file_io` / `process` /
`registry` / `other` 几类 —— 非空的 `crypto` 桶在你读一行伪代码之前就告诉你算法家族。
当字符串搜索一无所获时，`find type=immediate` 就是常量猎手（TEA delta `0x9E3779B9`、
MD5/SHA 初始字、自定义 XOR 密钥）；它匹配的是 IDA 记录的立即数操作数，
所以未命中意味着“不是立即数操作数”，而不是“不在二进制中”。

**Token 纪律** —— 对于大目标，这些默认值很重要：
超过 1 万个函数时使用 `survey_binary detail_level="minimal"`，
`analyze_function include_asm=false`（已是默认值 —— 保持关闭），
`decompile include_addresses=false` 以去掉每行的 `/*0xNNNN*/` 标记。
`find` 通过返回的 `cursor` 分页（`limit` 默认 1000，最大 10000）。

**核心洞察：** `survey_binary` 把整个分诊阶段（元数据、段、入口点、按 xref 数量排序的
字符串和函数、按类别划分的导入、调用图摘要）压缩为**一次**调用 —— 每个无头 IDA
会话都用它开头，而不是分别调用 `list_*`。随后 `analyze_function` 一次性返回伪代码
以及所有卫星信息（调用者、被调用者、常量、xrefs、基本块数量与圈复杂度），
而 `trace_data_flow` 会自动从输入缓冲区追到比较处。这三个工具替代了十几次 GUI 往返，
是 idalib 工具集相比经典 GUI 插件名称真正的提速所在 —— 只要记住 `find` → `xrefs_to`
这一跳，因为字符串通常就是入口，而 `xrefs_to` 无法从字符串开始。

---

## Ghidra MCP（免费反编译器，自主 RE）

仓库：`https://github.com/bethington/ghidra-mcp`（Apache-2.0）。当你没有 IDA
许可证时使用它。它的标志性特性是**独立无头服务器**：这里的 Ghidra MCP
*不*需要 GUI，因此 agent 可以从 shell 中启动整个栈。

它在一个 Ghidra 核心之上提供两个独立前端：

| 模式 | 需要 GUI？ | 运行方式 |
|---|---|---|
| **无头服务器**（`GhidraMCPHeadlessServer`） | 否 | 普通的 `java -cp ...`，HTTP 监听 **:8089** |
| GUI 插件 | 是 | CodeBrowser 扩展，**同样使用 :8089**，且必须点击 *Tools > GhidraMCP > Start MCP Server* |

两者都由同一个 `bridge-mcp-ghidra` Python 桥接程序作为前端，它是一个
MCP↔HTTP 多路复用器，暴露 **222 个 MCP 工具**。优先使用无头模式：它不需要
显示环境，几秒内启动，并可在命令行上直接接收目标。

**两种模式默认使用同一端口**，所以它们会互相冲突，而不会与其他东西冲突 ——
`DEFAULT_PORT = 8089` 在 `GhidraMCPHeadlessServer` 和 `GhidraMCPPlugin` *两者*中都是如此。
当端口被占用时，GUI 插件会依次尝试 `8089, 8090, …`，所以如果你让无头服务器保持运行，
GUI 会静默地落到另一个端口上，导致 `GHIDRA_MCP_URL` 指向错误的端口。一次只运行一个。
（LaurieWired 时代的旧笔记写的是 `:8080` —— 那个数字在这里不适用。）

**最低版本是硬性门槛。** `tools/setup/versioning.py` 会**精确比较 major.minor**
（`is_ghidra_version_compatible`），而 pom 锁定 `12.1.2` —— 因此必须安装
Ghidra **12.1.x**，11.x 静默地并不算“差不多”。用
`cat $GHIDRA_HOME/Ghidra/application.properties` 检查。

**设置 —— 不用 Maven，不用 Docker。** 从仓库的
[Releases 页面](https://github.com/bethington/ghidra-mcp/releases) 获取预构建产物
（作者经常提升版本号 —— 始终取最新版；不需要 `mvn`/Docker 构建）：
`GhidraMCP-<ver>.zip` 扩展（内含无头类）以及
`ghidra_mcp_bridge-<ver>-py3-none-any.whl` 桥接包。用 `uv tool install` 安装 wheel
（→ `~/.local/bin/bridge-mcp-ghidra`），再 `unzip` 扩展得到
`GhidraMCP/lib/GhidraMCP-<ver>.jar`。

**原生启动无头服务器**（仓库只记录了 Docker 方式；这里使用的 classpath 与其
`docker/entrypoint.sh` 构建的相同）：

```bash
GHIDRA_HOME=~/ghidra_12.1.x_PUBLIC        # major.minor must match the release's pin
CP=/path/to/GhidraMCP.jar                 # the unzipped GhidraMCP-<ver>.jar
for d in Framework Features Processors; do
  for j in "$GHIDRA_HOME"/Ghidra/$d/*/lib/*.jar; do CP="$CP:$j"; done
done
java -Xmx4G -Dghidra.home="$GHIDRA_HOME" -Dapplication.name=GhidraMCP \
     -cp "$CP" com.xebyte.headless.GhidraMCPHeadlessServer \
     --port 8089 --bind 127.0.0.1 --file /path/to/target.bin &

curl -s http://127.0.0.1:8089/check_connection   # "Connection OK - GhidraMCP Headless Server ..."
```

然后把 MCP 客户端指向桥接程序（无论哪种模式在运行，`GHIDRA_MCP_URL` 都是它找到
HTTP 服务器的方式）：

```jsonc
"ghidra-mcp": {
  "command": "/home/<you>/.local/bin/bridge-mcp-ghidra",
  "args": ["--transport", "stdio", "--no-lazy"],
  "env": { "GHIDRA_MCP_URL": "http://127.0.0.1:8089/" }
}
```

使用 `--no-lazy`：实测 `--lazy` 只暴露 **96** 个工具（默认的
`listing,function,program` 分组），而 `--no-lazy` 有 **222** 个。缺失的
126 个需要一次 `tools/list_changed` 往返，而客户端可能永远不会发起，
症状是工具“不存在”而不是报错。

**分析不是自动进行的。** 刚通过 `--file` 加载的程序会报告
`Function Count: 0`，直到你 `POST /run_analysis`（小型二进制约 3-12 秒）。
在此之前反编译不会返回任何有用结果。

### 无头服务器的陷阱（以下全部在真实运行中踩到过）

- **`/load_program` 需要 JSON 请求体 —— README 中表单编码的示例是错的。**
  `-d "file=/path"` 返回 `{"error":"file path required"}`；只有
  `-H 'Content-Type: application/json' -d '{"file":"/path"}'` 才能工作。
- **`/load_program` 会添加一个程序，但不会把它设为默认目标。**
  它返回 `{"success":true,"program":"hello"}`，然而 `/get_metadata` 和
  `/run_analysis` 仍然针对服务器启动时加载的二进制作答。解决办法不是重启：
  **每个工具都接受一个可选的 `program=<name>`** 选择器，正是它来消除歧义。

  ```bash
  curl -s -X POST -H 'Content-Type: application/json' \
       -d '{"file":"/bin/true"}' :8089/load_program      # -> {"program":"true"}
  curl -s ":8089/get_metadata"                           # -> Program Name: hello   (the original)
  curl -s ":8089/get_metadata?program=true"              # -> Program Name: true    (selected)
  ```

  传入一个不存在的名称可以枚举已加载的程序 —— 错误信息会列出它们：
  `{"error":"Program not found: __nope__ Available programs: true, hello"}`。
  **一旦加载了第二个程序，每次调用都要传 `program=`**，否则你会静默地分析错误的二进制。
- **`list_functions` 不接受 `limit`/`offset`** —— 它的 schema 是
  `list_functions(program)`，因此传入它们会被静默忽略（`limit=10` 和
  `limit=500` 返回完全相同的输出）。不过它**没有**被截断：它返回所有真实函数，
  在一个静态链接的二进制上验证为 2417/2417。需要分页时，
  `list_functions_enhanced(offset, limit, program)` 和
  `search_functions(name_pattern, offset, limit, program)` 都支持。
- **`Function Count` 在 `/get_metadata` 中比 `list_functions` 多 —— 这个
  差值来自 EXTERNAL 导入，而不是缺失的函数。** 不要因此去寻找“隐藏”函数：

  ```text
  hello  (dynamic ELF): Function Count 32, list_functions 23  -> 9 = the 9 EXTERNAL imports
  chall  (static ELF):  Function Count 2417, list_functions 2417 -> no externals, no gap
  ```

  在得出任何内容被隐藏的结论之前，用 `list_imports` 交叉核对
  （条目显示 `EXTERNAL:0000000N`）。
- **`program=` 只能作为查询参数使用 —— 放在 JSON 请求体中会被静默忽略。**
  这一条会*在不告诉你的情况下分析错误的二进制*：

  ```bash
  curl -X POST -H 'Content-Type: application/json' -d '{"program":"chall"}' \
       :8089/run_analysis          # -> {"success":true,...,"program":"hello"}   ← WRONG TARGET
  curl -X POST ":8089/run_analysis?program=chall"
                                   # -> {"success":true,"total_functions":2417,"program":"chall"}
  ```

  注意这与 `/load_program` 正好相反，后者对 `file` *要求*使用 JSON 请求体。
  该 API 并不一致，所以**始终读取响应中的 `"program"` 字段**，以确认你实际操作的
  是哪个二进制。
- **MCP 工具的 schema 与原始 HTTP 端点并不总是一致 —— 相信 MCP 一侧。**
  `disassemble_bytes` 通过 MCP 声明 `start_address`（必需），但 HTTP 端点却拒绝
  `?start_address=...`，并报 `start_address parameter required`。通过 MCP 客户端，
  *相同的*参数可以工作并返回结构化 JSON：

  ```text
  disassemble_bytes program="hello" start_address="0x001011a9" length=48
  # -> {"success":true,"bytes_disassembled":48,"instructions":[
  #      {"address":"001011a9","mnemonic":"ENDBR64",...}, ...],"truncated":false}
  ```

  所以 curl 用于分诊没问题，但当某个端点对 schema 中明确声明的参数提出异议时，
  在断定工具损坏之前先走 MCP。
- **`search_functions` 按子串匹配，而且诱饵排在最前面。**
  `name_pattern="main"` 会*先*返回 `__libc_start_main @ 00105000`，再返回
  `main @ 001011a9`。取了第一个命中，你反编译的就是一个 PLT stub ——
  `void __libc_start_main(void) { halt_baddata(); }` —— 看起来像反编译器坏了，
  实际上是自己的失误。当你确知名称时，**锚定精确名称**。
- **MinGW/PE 会给符号加 `_` 前缀** —— 与上面正好相反：用 `\bmain\b` grep 会*漏掉*
  `_main at 00401460`。所以先用宽松匹配找出候选，再有意识地选择精确符号。

### 反编译器存在体积上限 —— 调用前先检查函数大小

`decompile_function` 在大型函数上会返回
`{"error":"Decompilation did not complete. Reason: Exception while decompiling
<addr>: process: timeout"}`。Ghidra 会**一次性反编译整个函数**
（SSA 构建、数据流、类型传播、控制流结构化），且开销随规模超线性增长 ——
这里有一个 CTF 二进制，其 `main` 函数体为 `00401110 - 004092db`，即
**33 KB ≈ 8,300 条 AArch64 指令**，直接超过了默认超时。

在花费这次调用*之前*先检查大小：

```text
get_function_by_address address=0x00401110
# -> Body: 00401110 - 004092db      ← 0x81CB bytes; do not expect a fast decompile
```

静态链接、已 strip 且大量内联的二进制会经常出现这种情况。
在检查之前，**不要**假定这是 Ghidra 的边界错误并尝试“拆分”函数 ——
先验证，因为它往往确实是一个巨大的函数
（这里的函数以一个真实的 `ret` 结束，紧随其后的就是下一个函数序言）。

三种解决方式，从最省力开始：

1. **只读取你需要的窗口。** 有趣的代码通常就在字符串 xref 附近。
   `get_xrefs_to` 给出精确地址；反汇编它周围几百字节，而不是反编译 33 KB。
2. **提高 `timeout`**（`decompile_function(address, program, timeout)`）并在后台
   运行 —— 这*确实*有效：对那个 33 KB 函数设置 `timeout=1200` 完成了运行，
   返回了 **约 1 MB 的 C 代码**。预留 10-20 分钟，不要阻塞会话。预期会看到大量
   来自完全展开的内联加密代码的 `undefined1 auVar[16]` SIMD 临时变量，
   对于你真正关心的那几百字节，它往往比汇编还难读。
3. **对单个窗口使用 CLI 回退方案** —— `radare2`（`r2 -q -c "s <addr>; pd 50" bin`）
   瞬间完成。注意发行版主机上的普通 `objdump` 在跨架构目标上经常失败
   （在 AArch64 上会报 `can't disassemble for architecture UNKNOWN!`）；
   `r2` 无需额外的 binutils 包即可处理。

### 最大的坑：默认分析会静默丢弃调用参数

在 32 位 PE 上，开箱即用的分析器集合会反编译出无参数的调用 ——
每个字符串常量，*包括 flag*，都会消失：

```c
___main();  puts();  printf();  scanf();  printf();   // ← useless
```

有两个分析器默认关闭（可用 `GET /list_analyzers` 确认）：
`Stack.Create Param Variables` 和
`WindowsPE x86 Propagate External Parameters`。启用它们并重新分析：

```bash
for a in "WindowsPE x86 Propagate External Parameters" "Stack.Create Param Variables"; do
  curl -s -X POST --data-urlencode "name=$a" --data-urlencode "enabled=true" \
       http://127.0.0.1:8089/configure_analyzer
done
curl -s -X POST http://127.0.0.1:8089/run_analysis
```

```c
puts("Hello, World!");                    // ← same function, after the fix
printf("Input: ");
scanf(&DAT_0040507a,local_14);
printf("You entered: %d\n",local_14[0]);
```

**在得出二进制没有有趣字符串的结论之前先做这一步。** 无参数的反编译结果
并不是程序为空的证据 —— 它只是分析器配置错误，而且会把 flag 对你隐藏起来。

**如果无头服务器不可用**，回退到带 post-script 的 `analyzeHeadless` 进行批量反编译
（导入 + 完整分析一个小型 PE 约需 13 秒），或者对单个函数使用 `objdump -d` / `radare2`
—— 两者都比等待 GUI 更快。

**这里与 Burp 没有冲突。** [ctf-web](../ctf-web/tools-mcp.md) 把 Burp 代理放在 8080；
本服务器使用 8089，因此 Web 挑战和逆向挑战可以在同一个会话中运行。
如果你确实需要移动端口，可在 *CodeBrowser > Edit > Tool Options > GhidraMCP HTTP Server*
下修改 GUI 插件的端口，并相应设置 `GHIDRA_MCP_URL`。

**核心工具**（使用 `--no-lazy` 时暴露 222 个；以下这些是挑大梁的工具）：

- 侦察：`list_functions`, `list_methods`, `list_classes`, `list_imports`, `list_exports`, `list_segments`, `list_strings`, `list_data_items`, `list_namespaces`, `get_metadata`, `get_current_program_info`
- 搜索：`search_functions`（**`name_pattern`**, `offset`, `limit`）, `search_functions_enhanced`, `search_byte_patterns`, `find_similar_functions`
- 分析：`decompile_function`, `batch_decompile`, `force_decompile`, `disassemble_function`, `get_function_by_address`
- Xrefs：`get_xrefs_to`, `get_xrefs_from`, `get_function_xrefs`
- 注解：`rename_function`, `rename_function_by_address`, `rename_variable`, `rename_data`, `set_decompiler_comment`, `set_disassembly_comment`, `set_function_prototype`, `set_local_variable_type`
- 生命周期：`load_program`, `run_analysis`, `configure_analyzer`, `list_analyzers`

**一切都以地址为目标，而不是名称。** `decompile_function` 的签名是
`decompile_function(address, program, timeout)`，且 **`address` 必需** ——
没有按名称调用的形式，`?name=main` / `?function=main` 都会返回
`{"error":"Address or function name is required"}`。先把名称解析为地址：

```text
search_functions name_pattern="main" limit=20      # NOT query=/name= — the param is name_pattern
# -> main at 001011a9
decompile_function address="0x001011a9"
```

与其猜测参数名，不如阅读 schema —— 本服务器会拒绝那些显而易见的参数名
（`query`、`name`、`term`、`q` 在 `search_functions` 上全部失败）。

**旧版 GhidraMCP 构建中的四个工具名已不存在**，调用它们只会浪费轮次：
`decompile_function_by_address`（已并入 `decompile_function`）、
`search_functions_by_name`（现为 `search_functions`），以及
`get_current_function` / `get_current_address`（无头模式下没有 GUI 光标 ——
使用 `get_current_program_info`）。

**分页是按工具而定的，并非通用的。** `list_strings(offset, limit, filter,
program)` 支持分页和过滤；`list_functions(program)` 两者都不支持（见上面的
陷阱）。在假定列表完整之前先检查 schema，并优先使用
`list_strings filter=` 而不是全量转储。

**找到 flag 校验器的最快路径：**

```text
run_analysis                        # MUST run first — a fresh load has 0 functions
list_strings filter="flag"          # ← START HERE: filter is server-side, one call
list_strings filter="Correct"       # success/failure messages are the usual anchor
get_xrefs_to address=<string_addr>  # who reads that string -> the validator
decompile_function address=<caller_addr>      # pseudo-C first (golden rule)
search_functions name_pattern="check" limit=50  # if strings gave nothing; note: name_pattern
decompile_function address=<candidate>
rename_function FUN_00101xxx validate_flag
set_decompiler_comment <addr> "input[i] ^ 0x2a compared here"
```

**核心洞察：** `filter` 参数（位于 `list_strings` 上）是 Ghidra 工具集中杠杆最高的单个
调用，也是最常被忽略的一个 —— 它在服务端完成 `strings | grep` 步骤，得到的地址
直接喂给 `get_xrefs_to`，两次调用就能落到 flag 校验器上。在枚举函数之前，
先用字符串→xref→反编译这条链路。除此之外，Ghidra MCP 免费提供与 IDA MCP 相同的
agent 驱动工作流，而且 Ghidra 的反编译器有时比 Hex-Rays 更清晰地解读某些结构
（反之亦然）—— 如果某个 MCP 服务器产生令人困惑的伪代码，用另一个交叉核对，
这与 [tools.md](tools.md#decompiler-comparison-with-dogboltorg) 中的 dogbolt.org
思路一致。

---

## JADX MCP（Android APK / DEX）

仓库：`https://github.com/zinja-coder/jadx-ai-mcp`（Apache-2.0，已测试
v6.4.0+）。它以 JADX-GUI 插件（`jadx-ai-mcp`）加配套的 `jadx-mcp-server` 形式发布；
两者都要安装。

**设置：**

```bash
# 1. Drop the jadx-ai-mcp plugin jar into JADX-GUI (Plugins > install), open the APK
# 2. Run the companion server (uses uv / fastmcp) and point your MCP client at it:
uvx jadx-mcp-server        # or follow the repo README for manual launch
```

**两个进程，且两者都必须启动。** `jadx-mcp-server` 只是一个代理 —— 它转发到
JADX-GUI 内部插件在 **`127.0.0.1:8650`** 上的 HTTP 端点。
如果 JADX-GUI 已关闭（或插件未激活），每个工具都会返回
`Cannot connect to JADX plugin at http://127.0.0.1:8650. Ensure JADX-GUI is
running and the AI MCP plugin is active.` —— 仅有一个运行中的 `jadx_mcp_server`
进程什么也证明不了。开始工作前先用一次廉价的 `get_cache_stats` 调用检查。

**自己动手解除阻塞 —— 不要让用户去点 GUI。** 该插件是持久化安装的
（`jadx plugins --list` 会显示 `jadx-ai-mcp`），所以通常唯一缺少的就是一个已加载
APK 的 GUI 进程。从 shell 以无头风格启动它并等待端口，然后重新探测：

```bash
jadx plugins --list                                   # confirm jadx-ai-mcp is installed
nohup jadx-gui /path/to/app.apk >/tmp/jadx.log 2>&1 & # opens the APK directly
until curl -s --max-time 2 http://127.0.0.1:8650 >/dev/null; do sleep 2; done
echo "plugin endpoint up"                             # ~2-10s; then call get_cache_stats
```

`jadx-gui <file>` 将目标作为参数接收，因此 APK 在启动时就会被分析，无需点击。
确实会出现一个 GUI 窗口（需要 `$DISPLAY`），但你完全不必碰它。在命令行上传入 APK
也是让 `get_android_manifest` 及其同类工具返回数据而不是空项目的原因。

**核心工具（已针对 jadx-ai-mcp v6.4.0 验证 —— 诸如
`get_manifest`/`get_method_code`/`get_main_activity` 之类的早期短名称并不存在）：**

- 侦察：`get_all_classes`, `get_package_tree`, `search_classes_by_keyword`, `search_method_by_name`, `get_main_activity_class`, `get_android_manifest`, `get_manifest_component`
- 源码：`get_class_source`, `get_method_by_name`, `get_methods_of_class`, `get_fields_of_class`, `get_main_application_classes_names`, `get_main_application_classes_code`（转储所有 app 类 —— 调用前先看下面的 R 类警告）
- Smali/资源/字符串：`get_smali_of_class`, `get_strings`, `get_all_resource_file_names`, `get_resource_file`
- Xrefs：`get_xrefs_to_method`, `get_xrefs_to_field`, `get_xrefs_to_class`
- 重构：`rename_class`, `rename_method`, `rename_field`, `rename_variable`, `rename_package`
- 实时 JADX-GUI 上下文：`fetch_current_class`, `get_selected_text`
- 缓存：`get_cache_stats`（同时也是廉价的存活探测）, `clear_cache`（重命名后若返回过期的反编译源码则使用）
- 动态调试器（JADX 调试会话）：`debug_get_threads`, `debug_get_stack_frames`, `debug_get_variables`

**三个会让你丢掉一道题的陷阱：**

- **`get_main_application_classes_code` 不是廉价的分类工具 —— 先从
  `get_main_application_classes_names` 开始。** “main application classes” 集合
  包含自动生成的 `R` 和 `R.styleable` 类，其中有成千上万个资源 ID 常量。
  在一个*只有 3 个类*的 CTF 应用上，这个调用返回了 **161 KB**，直接超出了
  工具结果上限。而获取名称的调用只有几百字节，能立刻向你展示真正的目标：

  ```text
  get_main_application_classes_names
  # -> BuildConfig, FlagstaffHill, MainActivity, R, R.anim, R.attr, R.bool, ...
  #    Ignore R.* and BuildConfig. Two classes carry all the logic.
  get_class_source class_name="com.x.MainActivity"    # then fetch those by name
  ```

  规则：**过滤掉 `R`/`R.*`/`BuildConfig`，然后对每个剩余类调用
  `get_class_source`。** 只有当应用确实有很多真实类，*并且*你用
  `count`/`offset` 对其分页时，才动用批量转储。

- **`get_strings` 读取的是 `strings.xml` 资源 —— 而不是代码中的字符串常量。**
  硬编码在 Java 方法里的 flag 或密钥*永远*不会出现在那里。要找这些内容，
  请搜索代码作用域（见下文）。

  反过来也同样重要：**当反编译的 Java 代码读取
  `ctx.getString(R.string.foo)` 时，`get_strings` 正是正确的工具，而代码搜索
  什么也找不到。** 比较值通常被放在 `strings.xml` 里，以使其不出现在 DEX 中：

  ```java
  String password = ctx.getString(R.string.password);
  return input.equals(password) ? nativeCheck(input) : "NOPE";
  ```

  ```text
  get_strings count=400     # -> <string name="password">opossum</string>
  ```

  注意 `get_strings` 按*文件*分页，而不是按字符串分页，且每一项都是一个完整的
  `strings.xml`。诱饵条目（围绕真实 `password` 的一堆看似合理的动物名）是常见
  伎俩 —— 匹配 Java 代码请求的资源**名称**，而不是某个看起来像 flag 的字符串。

- **`get_smali_of_class` 是 JADX MCP 能达到的最深处 —— 它看不到原生代码。**
  当反编译的 Java 显示 `public static native String foo(...)`
  加上 `System.loadLibrary("bar")` 时，flag 逻辑位于
  `lib/*/libbar.so` 中，**没有任何 JADX 工具能看到它**。停止搜索 DEX，
  改用下面的原生工作流。

- **`get_method_by_name` 同时需要 `class_name` 和 `method_name`**（另可加
  可选的 `method_signature` 来区分重载）。不能用裸方法名调用它 ——
  先用 `search_method_by_name` 查明所属类，然后两个参数都传。

`search_classes_by_keyword` 是主力工具，能力远超普通的关键字匹配 ——
`search_in` 接受 `class`、`method`、`field`、`code`、`comment`（可逗号组合），
而 `package` 用于缩小范围：

```text
search_classes_by_keyword search_term="flag{" search_in="code"
search_classes_by_keyword search_term="decrypt" search_in="method,code" package="com.ctf.app"
```

此处同样适用分页（`count`，默认 20），`get_all_classes`、
`get_strings`、`get_main_application_classes_code`（`count`/`offset`）也是如此 ——
调大 `count` 或分页，否则你只会静默地分析应用的第一片。

**Android 猎旗循环：**

```text
get_cache_stats                                       # liveness probe (see setup)
get_android_manifest                                  # entry activity, exported components, package name
get_main_application_classes_names                    # cheap: the real classes (ignore R.*, BuildConfig)
get_class_source <MainActivity>                       # entry logic + System.loadLibrary calls
get_class_source <Validator>                          # the class the button handler calls
search_classes_by_keyword search_term="flag{" search_in="code"   # direct hit when the flag is in the DEX
search_method_by_name check                           # -> tells you the owning class
get_method_by_name class_name=<Cls> method_name=check # read decompiled Java (both args!)
get_xrefs_to_method <check>                           # every caller / trigger path
get_strings count=400                                 # strings.xml — where R.string.* values live
get_smali_of_class <Crypto>                           # smali only if Java decompile breaks
# if you hit `native` methods -> leave JADX, go to "Crossing the JNI boundary"
```

**核心洞察：** APK 的 Java 层通常只是一个*路由器* —— 它给出校验的名称，并告诉你
真正的比较值在哪里。把两三个非 `R` 类从头到尾读完（它们很小），反编译源码会把你
精确指向三个地方之一：DEX 中的常量（`search_classes_by_
keyword ... search_in="code"`）、资源（`get_strings`），或原生库
（`native` + `System.loadLibrary` → 下一节）。在读类之前猜测属于哪一种会浪费调用。
接着应用通常的伪代码优先规则：先 `get_class_source` / `get_method_by_name`
（反编译的 Java），再 `get_smali_of_class`（字节码）。JADX MCP 很适合与 Frida
搭配完成动态部分 —— 静态找到方法，然后 hook 它转储运行时值
（见 [tools-dynamic.md](tools-dynamic.md#frida-for-androidios)），或者在
JADX 调试会话已附加时使用内置的 `debug_get_variables`。

### 跨越 JNI 边界：运行 `.so`，不要逆向它

`public static native String fenugreek(String s)` + `System.loadLibrary("hellojni")`
意味着答案在 `lib/<abi>/libhellojni.so` 中。本能反应是把该 `.so` 加载到
Ghidra/IDA MCP 中反编译 —— 但对于一个 flag *生成*函数来说，这是慢路径。
**Android JNI 的 `.so` 就是普通的 ELF 共享对象；你可以在宿主机上 `dlopen` 它并
直接调用导出函数**，无需模拟器、无需设备，也完全无需 Android。几分钟即可完成，
而不是花一小时反编译自定义字符串加扰。

用 JNI 名称修饰规则
`Java_<package with . -> _>_<Class>_<method>` 把 Java 方法映射到它的符号，
然后确认它确实被导出（如果缺失，则应用使用了 `RegisterNatives` —— 见
[languages-platforms.md](languages-platforms.md#android-jni-registernatives-obfuscation-htb-wondersms)）：

```bash
unzip -q app.apk 'lib/*'                    # x86_64 first: it runs natively on a normal host
objdump -T lib/x86_64/libfoo.so | grep Java_
objdump -p lib/x86_64/libfoo.so | grep NEEDED     # bionic libs you must stub
```

该 harness 只伪造了刚好够用的 `JNIEnv` —— CTF 的 JNI 函数很少会触及字符串调用
之外的东西。基于真实 JDK 的 `jni.h` 构建它：

```c
/* jni_harness.c — gcc -o harness jni_harness.c -ldl \
     -I$JAVA_HOME/include -I$JAVA_HOME/include/linux
   ./harness ./libfoo.so Java_com_x_Y_method "input"                         */
#include <jni.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A jstring is an opaque pointer, so just use raw char*. Hand back a heap copy:
   native code often free()s this pointer instead of calling Release, which
   aborts on non-malloc'd memory. */
static const char *h_GetStringUTFChars(JNIEnv *e, jstring s, jboolean *copy) {
    if (copy) *copy = JNI_TRUE;
    return s ? strdup((const char *)s) : NULL;
}
static void    h_ReleaseStringUTFChars(JNIEnv *e, jstring s, const char *c) {}
static jstring h_NewStringUTF(JNIEnv *e, const char *b) { return (jstring)(b ? strdup(b) : NULL); }
static jsize   h_GetStringUTFLength(JNIEnv *e, jstring s) { return s ? (jsize)strlen((const char *)s) : 0; }
static jclass  h_FindClass(JNIEnv *e, const char *n) { return (jclass)0xdeadbeef; }
static jint    h_GetVersion(JNIEnv *e) { return JNI_VERSION_1_6; }

typedef jstring (*fn_t)(JNIEnv *, jclass, jstring);

int main(int argc, char **argv) {
    struct JNINativeInterface_ nif;              /* designated init: no slot counting */
    memset(&nif, 0, sizeof(nif));
    nif.GetVersion = h_GetVersion;               nif.FindClass = h_FindClass;
    nif.GetStringUTFChars = h_GetStringUTFChars; nif.NewStringUTF = h_NewStringUTF;
    nif.ReleaseStringUTFChars = h_ReleaseStringUTFChars;
    nif.GetStringUTFLength = h_GetStringUTFLength;
    nif.GetStringLength = h_GetStringUTFLength;

    struct JNIEnv_ env; env.functions = &nif;
    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    fn_t fn = (fn_t)dlsym(lib, argv[2]);
    if (!fn) { fprintf(stderr, "dlsym: %s\n", dlerror()); return 1; }
    jstring out = fn((JNIEnv *)&env, (jclass)0, (jstring)argv[3]);
    printf("%s\n", out ? (const char *)out : "(null)");
    return 0;
}
```

**按 C 编译，而不是 C++。** 在 C 中，`JNIEnv` 是 `struct JNIEnv_`，持有一个指向
普通结构体函数表的指针，你可以按*字段名*填充它；C++ 头文件把它变成一个带内联
方法的类，这个技巧就无法编译了。

**你会依次遇到的两个错误：**

1. `dlopen: libandroid.so: cannot open shared object file` —— 宿主机缺少的 bionic 库。
   为除 libc 之外的每个 `NEEDED` 条目生成空 stub：

   ```bash
   printf 'int __android_log_write(int p,const char*t,const char*m){return 0;}\n' > stub.c
   for l in liblog libandroid libm libdl; do gcc -shared -fPIC -o stubs/$l.so stub.c; done
   ```

2. `undefined symbol: __cxa_finalize, version LIBC` —— 真正的陷阱。Bionic 将其 libc
   符号导出在一个**字面名为 `LIBC` 的版本节点**下，所以一个朴素的 stub
   `libc.so` 无法满足 `Version References` 条目
   （`objdump -p lib.so` 显示 `required from libc.so: LIBC`）。构建一个转发到
   glibc *并且*声明该版本节点的 stub：

   ```bash
   printf 'LIBC { global: *; };\n' > libc.ver
   gcc -shared -fPIC -o stubs/libc.so bionic_libc.c -Wl,--version-script=libc.ver -ldl
   ```

   在 `bionic_libc.c` 中实现 `objdump -T ... | grep UND` 列出的那少数几个符号：
   空操作的 `__cxa_finalize`/`__cxa_atexit`、会 `abort()` 的 `__stack_chk_fail`、
   手写的 `strlen`/`strcmp`/`strdup`、`sprintf`（经由 `vsprintf` 实现），
   以及 `calloc`/`free`（通过 `dlsym(RTLD_NEXT, "calloc")` 转发），
   使堆指针保持由 glibc 持有。

```bash
LD_LIBRARY_PATH=$PWD/stubs ./harness ./lib/x86_64/libfoo.so \
    Java_com_hellocmu_picoctf_FlagstaffHill_fenugreek "opossum"
# picoCTF{pining.for.the.fjords}
```

**然后验证它是真正的变换，而不是内置常量** —— 用错误的输入重跑。
如果输出发生变化（或函数中止），则 flag 确实由你的输入推导而来，你恢复出的密码
是正确的。导出多个以香料命名的函数的库通常服务于同一个系列中的多道挑战；
在一个循环中把它们全部扫一遍。*错误输入*路径中的 abort 是 harness 的伪影
（失败分支释放了一个静态字符串），而不是答案错误 —— 如果正确输入能干净地
打印输出，就忽略它。

#### 当 harness 失败时 —— 而且它一定会失败

**harness 是一场五分钟的赌注，而不是逆向的替代品。** 它只在一种形态下能赢：
*你已经持有正确的输入，只想要输出。* 给它设定时限。一旦下面某个症状出现，
就停止修补 harness 并切换 —— 回退方案通常比让 harness 跑通更便宜。

正确的回退方案并不总是“反编译”。有三个层级，成本递增、保真度递增：

1. **宿主机 harness** —— 完全没有 Android 上下文。最快，也最脆弱。
2. **设备/模拟器上的 Frida** —— *真正的* `JNIEnv`、真实的应用状态、真实的
   包身份。可以修复下面所有“需要 Android 上下文”的失败，而且你仍然无需逆向算法。
   见 [tools-dynamic.md](tools-dynamic.md#frida-for-androidios)。
3. **静态反编译**（Ghidra/IDA MCP）或 angr —— 当你必须*恢复输入*而不是观察输出时
   唯一的选项。

| 症状 | 原因 | 去向 |
|---|---|---|
| `dlsym: undefined symbol: Java_...` | 使用了 `RegisterNatives`，不是标准名称修饰 | 反编译 `JNI_OnLoad` 找方法表（[详情](languages-platforms.md#android-jni-registernatives-obfuscation-htb-wondersms)） |
| APK 只包含 `lib/armeabi-v7a` + `lib/arm64-v8a` | 没有宿主机可执行的 ABI | `qemu-arm64 -L <arm sysroot>`，或反编译 |
| `call *%rcx` 紧跟在 `mov 0x<N>(%rdx),%rdx` 之后时发生 SIGSEGV | native 使用了一个你留为 NULL 的 `JNIEnv` 槽位 | 实现槽位 `N/8`（见下文） |
| 该槽位是 `GetObjectClass`/`GetFieldID`/`Call*Method` | 它会**回调进 Java** —— 在宿主机上无法伪造 | Frida（第 2 层） |
| 读取 `/proc/self/maps`、系统属性、包名、APK 签名 | 需要真实的应用身份 | Frida（第 2 层） |
| 无论输入是什么输出都是固定字符串 | 逻辑被 `JNI_OnLoad` 状态门控，而 `dlopen` 从未运行过它 | Frida，或手动调用 `JNI_OnLoad`，传入一个假的 `JavaVM` |
| 对你尝试的**每一个**输入都返回 `"try again"` / 中止 | 该函数是**校验器**；你并没有输入 | 反编译（第 3 层）—— harness 永远无法告诉你 |

**把段错误解码为槽位号。** JNI 分派会编译成固定的模式：解引用 `JNIEnv*` 得到
函数表，然后对其索引。本挑战的库中：

```asm
mov  (%rdx),%rdx          ; rdx = *env  -> function table
mov  0x548(%rdx),%rdx     ; 0x548 / 8 = 169  -> GetStringUTFChars
call *%rcx
```

所以 **`offset / 8` 就是 JNI 槽位索引** —— 在 `JNINativeInterface_` 布局
（位于 `jni.h` 中）中查找它，并把确切的那个字段加入 harness。
你最常遇到的字符串相关集群：`167` `NewStringUTF`、
`168` `GetStringUTFLength`、`169` `GetStringUTFChars`、`170`
`ReleaseStringUTFChars`。预先在目标函数中 grep
`mov 0x...(%rdx)`，可以在第一次崩溃*之前*告诉你需要实现哪些槽位。

**具体说说校验器之墙。** 在同一个库中，`sesame()` 根据辅助函数 `basil(input)`
分支，而假分支是死路。反汇编 `basil` 会看到一个包含六个静态单词的表
（`weatherwax, ogg, garlick, nitt, aching,
dismass`）、一段索引计算，以及一个 `"%s.%s.%s..."` 的 `sprintf` ——
也就是说密码是一个*计算出来的、点号连接短语*。再多次重跑 harness 也无法恢复它；
你必须阅读代码。与此同时，同一个库中的 `fenugreek()` 是纯生产者，一次调用就能
搞定。**同一个 `.so`，两个函数，两种不同的正确策略** —— 所以在选择工具之前
先对函数分类，不要让一个曾经奏效的 harness 说服你放弃反编译下一个函数。

---

## 何时使用 MCP 与 CLI

| 场景 | 使用 |
|-----------|-----|
| 大型二进制，需要以伪 C 阅读大量函数 | MCP（IDA/Ghidra） |
| 跟踪 xrefs、重命名、迭代式建立理解 | MCP |
| 快速分诊明文 flag / 字符串 | CLI（`strings`、`rabin2 -z`）—— 更快 |
| 对单个函数做一次性反汇编 | CLI（`objdump -d`）即可 |
| Android：理解类结构和 Java 逻辑 | MCP（JADX） |
| Android：flag 由 `native` 方法生成，位于 `lib/*.so` 中 | CLI JNI harness（[见上文](#crossing-the-jni-boundary-run-the-so-dont-reverse-it)）—— 运行它，不要反编译 |
| 对 flag 校验器做符号求解 | angr（见 [tools-dynamic.md](tools-dynamic.md#angr-symbolic-execution)） |
| 从混淆代码中提取运行时值 | Frida（见 [tools-dynamic.md](tools-dynamic.md)） |

**核心洞察：** MCP 擅长迭代式、理解密集的分析，即 agent 需要阅读反编译器输出并
跟踪各种关系。对于一次性侦察（`file`、`strings`、`checksec`），
[SKILL.md](SKILL.md#quick-wins-try-first) 中的 CLI 快速取胜技巧仍然更快 ——
等你越过分诊、真正在逆向逻辑时，再使用 MCP。
