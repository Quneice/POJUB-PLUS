# CTF Pwn - MCP 服务器集成

MCP 服务器可加速 pwn 工作流的两个方面：**理解**二进制（反编译存在漏洞的函数）和**调试**利用（检查崩溃状态、堆、寄存器）。关于通过 IDA/Ghidra MCP 进行静态反编译的权威参考是 [../ctf-reverse/tools-mcp.md](../ctf-reverse/tools-mcp.md)；本文件涵盖 pwn 特有的视角，以及用于 Windows 目标的 **WinDbg MCP**。

## 目录
- [WinDbg MCP（Windows 崩溃转储、实时与内核调试）](#windbg-mcp-windows-crash-dumps-live--kernel-debugging)
- [用于利用开发的 IDA / Ghidra MCP](#ida--ghidra-mcp-for-exploit-development)

---

## WinDbg MCP（Windows 崩溃转储、实时与内核调试）

仓库：`https://github.com/svnscha/mcp-windbg`（MIT）。它将 WinDbg 的 `cdb.exe`（用户态）和 `kd.exe`（内核态）桥接给 agent，使转储分类、实时断点驱动的利用以及内核调试都可以作为工具调用来运行。

**设置：**

```bash
# Needs the Windows SDK "Debugging Tools for Windows" (provides cdb.exe + kd.exe),
# usually C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\
uv tool install mcp-server-windbg     # or: pip install mcp-server-windbg
claude mcp add mcp-windbg -- mcp-windbg
```

### 会话模型——请先阅读

除 `list_dumps` 外，每个工具都是**按会话寻址**的。`open_*` 返回一个 `session_id`；后续每条命令都必须把它传回。打开一次，整个挑战期间复用，最后关闭。这是最常见的单一失败模式：调用 `run_cdb_command` 时没有 `session_id`（来自活跃的 `open_*`）。

**用户态（cdb.exe）**——转储，以及通过调试服务器连接的活动目标：

| 工具 | 用途 |
|---|---|
| `list_dumps(directory_path?, recursive?)` | 枚举 `.dmp` 文件；无需会话 |
| `open_cdb_dump(dump_path, symbols_path?, include_stack_trace?, include_modules?, include_threads?, timeout_seconds?)` | 加载转储 → `session_id`。自动运行 `.lastevent` + `!analyze -v` |
| `open_cdb_remote(connection_string, ...)` | 附加到 `cdb -server tcp:port=5005 <prog>` → `session_id` |
| `run_cdb_command(session_id, command, timeout_seconds?)` | 任意 cdb 命令 |
| `send_ctrl_break(session_id)` | 中断到*正在运行*的活动目标 |
| `close_cdb_session(session_id)` | 释放 |

**内核态（kd.exe）**——Windows 内核/驱动 pwn：

| 工具 | 用途 |
|---|---|
| `open_kd_session(connection_string, symbols_path?, ...)` | 附加并中断 → `session_id` |
| `run_kd_command(session_id, command, timeout_seconds?)` | 任意 kd 命令 |
| `send_ctrl_break(session_id)` | 中断到正在运行的内核 |
| `close_kd_session(session_id, resume=true)` | 释放。**`resume=false` 会使整个目标机器冻结** |

内核连接字符串：KDNET `net:port=50000,key=1.2.3.4`，命名管道 `com:pipe,port=\\.\pipe\com_1,baud=115200,reconnect,resets=0`，串口 `com:port=COM1,baud=115200`。

**符号是正确性问题，而非便利性选项。** 借助 `symbols_path="srv*C:\symbols*https://msdl.microsoft.com/download/symbols"` 参数调用 `open_*`。符号错误时 `!analyze -v` 不会大声失败——它会编造一个**看似合理但错误**的答案。在真实转储上的验证结果：`!analyze -v` 报告了 `PROCESS_NAME: ntdll.wrong.symbols.dll` 和伪造的 bugcheck 码，`k` 给出 `combase!CoTaskMemRealloc+0x31a7` / `notepad+0xaf59`。执行 `.symfix; .reload` 后，同一栈读取为 `combase!InitMainThreadWnd+0x57` / `notepad!wWinMain+0x11d`——完全是不同的函数。

**在信任任何一帧之前，务必校验自动分析结果：** 如果输出包含 `WRONG_SYMBOLS`、`MISSING_CRITICAL_SYMBOLS` 或 `***** OS symbols are WRONG`，请运行 `.symfix; .reload` 并重新执行 `k`，然后再分析崩溃原因。

### 崩溃转储分类循环

`open_cdb_dump` 已为你运行了 `.lastevent` + `!analyze -v`。设置 `include_stack_trace=true, include_modules=true` 可将 `kb` 和 `lm` 折叠进同一次首次调用，节省两次往返。

```text
open_cdb_dump crash.dmp  include_stack_trace=true include_modules=true
run_cdb_command <sid> ".symfix; .reload"     # FIRST — see the symbol warning above
run_cdb_command <sid> "r"                    # registers — did we control rip?
run_cdb_command <sid> "!exchain"             # SEH chain (SEH-overwrite target)
run_cdb_command <sid> "dds esp L40"          # stack — locate the cyclic pattern
run_cdb_command <sid> "!heap -p -a <addr>"   # heap block owner for UAF/overflow
run_cdb_command <sid> "~*k"                  # all thread stacks, not just the faulting one
run_cdb_command <sid> "!teb"                 # TEB: stack limits, last error, SEH head
```

`list_dumps` 需要显式提供 `directory_path`，除非机器配置了 `LocalDumps` 注册表路径——否则它只会报错。

**直接从转储中读取 flag。** 在进行任何利用之前，先扫描内存——许多 Windows 取证/pwn 混合题给出的转储中已经包含 flag。**不要在 x64 上按原始地址范围扫描。** 32 位范围永远够不到堆（堆位于 4 GB 以上，例如 `0x246ab1a1720`），而完整的 47 位用户空间范围 `L?0x7fffffffffff` 会直接让会话挂死。应枚举已提交区域并只搜索这些区域：

```text
run_cdb_command <sid> "!address -f:Heap -c:\"s -u %1 %2 \\\"flag{\\\"\""    # UTF-16
run_cdb_command <sid> "!address -f:Heap -c:\"s -a %1 %2 \\\"flag{\\\"\""    # ASCII
run_cdb_command <sid> "du <hit_addr>"                       # print the whole flag
run_cdb_command <sid> ".writemem C:\\out\\heap.bin <start> L<len>"  # carve for offline analysis
```

**先尝试 `s -u`**：Win32 以 UTF-16 存储命令行、环境块和大多数字符串数据，因此 `s -a` 常常一无所获，而 `s -u` 会立即命中。将 `-f:Heap` 换成 `-f:Stack`、`-f:Image` 或 `-f:MEM_PRIVATE` 可扩大扫描范围。在 `-c:` 中，占位符 `%1` 为起始、`%2` 为结束+1、`%3` 为大小；引号需要转义，且**不支持以分号分隔的命令**。

### 实时利用循环（多数人忽略的部分）

`open_cdb_remote` 将 MCP 变成一个完整的交互式调试器。在调试服务器下启动目标，然后驱动断点、修补内存并读取 flag——无需 GUI，无需手动单步。

```bash
cdb -server tcp:port=5005 chall.exe      # on the target box
```

```text
open_cdb_remote "tcp:Port=5005,Server=127.0.0.1"
run_cdb_command <sid> "bp chall!check_password"        # break on the gate
run_cdb_command <sid> "ba r4 <flag_buf>"               # HW watchpoint: who READS the flag?
run_cdb_command <sid> "bp chall!cmp \"du poi(esp+4); g\""  # scripted bp, auto-continues
run_cdb_command <sid> "g"  timeout_seconds=30          # run; bounded so it can't hang you
run_cdb_command <sid> "r rip=chall!print_flag"         # skip the check entirely
run_cdb_command <sid> "eb <addr> 90 90"                # NOP out a jz — patch, don't solve
run_cdb_command <sid> "!gflag +hpa"                    # page heap: overflow faults immediately
```

如果目标正在运行且命令停止响应，先调用 `send_ctrl_break`——当被调试程序自由运行时，实时会话无法执行命令。

### Windows 缓解措施检查（相当于 `checksec`）

Windows 上没有 `checksec`；`!dh` 就是它的替代。在选择策略之前先做这一步——它决定采用 ROP、ret2win 还是 SEH 覆写：

```text
run_cdb_command <sid> "lm"                  # module list + base addresses
run_cdb_command <sid> "!dh -f chall"        # read the "DLL characteristics" block
run_cdb_command <sid> "!address -f:PAGE_EXECUTE_READWRITE"   # RWX — where shellcode can live
```

`!dh -f` 按名称打印这些标志；以下是真正重要的：

| `!dh -f` 行 | 含义 |
|---|---|
| `Dynamic base` | 启用 ASLR |
| `High entropy VA supported` | 64 位 ASLR 熵 |
| `NX compatible` | 启用 DEP |
| `Guard` | **CFG**——间接调用会被验证 |

`/GS`（栈 cookie）**不是** DLL 特性标志，绝不会出现在这里——它位于 Load Configuration Directory 的 `SecurityCookie` 字段中。使用 `dt ntdll!_IMAGE_LOAD_CONFIG_DIRECTORY64 <imgbase>+<lcd_rva>` 单独确认，或直接在函数收尾序列中查找 `__security_cookie` 的 xor/比较。

存在 CFG 时会迫使你使用 `system()` 之类的*有效调用目标*，而非任意 gadget——参见 [advanced-exploits-4.md](advanced-exploits-4.md) 中的 CFG 绕过技术。

### 内核态循环（HEVD 风格驱动挑战）

Windows 内核 pwn 是反复出现的 CTF 类别，`open_kd_session` 是触达它的唯一途径。目标几乎总是窃取令牌：

```text
open_kd_session "net:port=50000,key=1.2.3.4" symbols_path="srv*C:\symbols*https://msdl.microsoft.com/download/symbols"
run_kd_command <sid> "lm m HEVD"                    # driver base → offsets for the ROP chain
run_kd_command <sid> "!drvobj HEVD 2"               # IOCTL dispatch routines = attack surface
run_kd_command <sid> "bp HEVD!TriggerStackOverflow"
run_kd_command <sid> "r cr4"                        # bit 20 set = SMEP on → must ROP in kernel
run_kd_command <sid> "!process 0 0 System"          # System EPROCESS (token source)
run_kd_command <sid> "dt nt!_EPROCESS <addr> Token ActiveProcessLinks UniqueProcessId"
run_kd_command <sid> "!pool <addr>"                 # pool chunk metadata for grooming
run_kd_command <sid> "!analyze -v"                  # after a BSOD: bugcheck code + faulting driver
close_kd_session <sid> resume=true
```

`dt nt!_EPROCESS ... Token` 既给出利用所需的精确 token 偏移，*又*验证窃取是否成功。内核内存读取很慢——应提高 `timeout_seconds`，而不是认定它已挂死。

**关键洞察：** MCP 的价值不在于“没有 GUI 的 WinDbg”——而在于断点、内存修补和内存扫描变得*可由 agent 驱动*。最快的 Windows CTF 路径通常根本不是干净的利用：扫描已提交区域查找 `flag{`、在 flag 缓冲区上设置硬件读观察点，或通过 `eb`/`r rip=` 绕过检查。在编写 ROP 链之前，先考虑这些手段——但要先修正符号，因为符号错误的 `!analyze -v` 会自信地把你指向错误的函数。对于本地交互式工作，x64dbg 仍是 GUI 替代方案（参见 [../ctf-reverse/tools-dynamic.md](../ctf-reverse/tools-dynamic.md#x64dbg-windows-debugger)）。

---

## 用于利用开发的 IDA / Ghidra MCP

使用 [../ctf-reverse/tools-mcp.md](../ctf-reverse/tools-mcp.md) 中的反编译器 MCP 服务器，在编写利用之前发现并理解漏洞——**先看伪代码，只有失败时才看汇编**（同样的黄金法则）。

**pwn 专用查询：**

```text
list_strings filter="flag"          # free win: the flag or its file path, in one call
decompile_function <handler>        # spot the unchecked memcpy/gets/scanf("%s")
get_function_xrefs name=read_input  # every path that reaches the vulnerable buffer (by name)
get_xrefs_to address=<buf_addr>     # ...or by hex address for a data buffer
decompile_function <win/backdoor>   # confirm a ret2win target + required args
list_methods offset=0 limit=100     # locate system/execve wrappers — page past 100!
disassemble_function address=<gadget_addr>  # ONLY when hunting exact bytes for gadgets
```

**MCP 在 pwn 中最有帮助的地方：**

- 定位漏洞：以伪 C 代码阅读处理程序，直接看到缺失的边界检查，而不是用肉眼端详汇编。
- 查找 ret2win / magic-value 函数及其精确的参数要求。
- 恢复结构体布局（IDA 中的 `set_function_prototype`、`declare_c_type`），使堆溢出偏移精确无误。
- 在确定利用策略之前确认 canary/flag 检查的比较方向（参见 [SKILL.md](SKILL.md#protection-implications-for-exploit-strategy)）。

**关键洞察：** 在 pwn 中你最终需要精确字节（gadget、偏移），所以你*会*下到汇编——但只有在反编译器告诉你*哪个*函数、*哪个*检查需要攻击之后。每个 pwn 目标都应从反编译输入处理程序开始；一旦知道目标并需要指令级精度，再转向 `disassemble_function` / ROPgadget。
