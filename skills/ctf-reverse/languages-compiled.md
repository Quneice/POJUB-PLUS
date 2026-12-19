# CTF 逆向 - 编译型语言逆向（Go、Rust）

## 目录
- [Go 二进制逆向](#go-binary-reversing)
  - [识别](#recognition)
  - [符号恢复](#symbol-recovery)
  - [Go 内存布局](#go-memory-layout)
  - [Goroutine 与并发分析](#goroutine-and-concurrency-analysis)
  - [反编译中的常见 Go 模式](#common-go-patterns-in-decompilation)
  - [Go 二进制逆向流程](#go-binary-reversing-workflow)
  - [用于 C2 客户端枚举的 Go 二进制 UUID 修补（BSidesSF 2026）](#go-binary-uuid-patching-for-c2-client-enumeration-bsidessf-2026)
- [Rust 二进制逆向](#rust-binary-reversing)
  - [Rust 识别](#rust-recognition)
  - [符号还原（demangle）](#symbol-demangling)
  - [反编译中的常见 Rust 模式](#common-rust-patterns-in-decompilation)
  - [Rust 专用分析工具](#rust-specific-analysis-tools)
  - [通过编译器 Bug #25860 实现 Rust 生命周期逃逸（Hack.lu 2018）](#rust-lifetime-escape-via-compiler-bug-25860-hacklu-2018)
  - [通过 Rust #[no_mangle] 覆盖 libc 以绕过 seccomp（Hack.lu 2018）](#rust-no_mangle-libc-override-for-seccomp-bypass-hacklu-2018)
  - [通过 IDAPython 提取 Rust xmmword 常量（Insomnihack 2019）](#rust-xmmword-constant-extraction-via-idapython-insomnihack-2019)
- [Nuitka 编译的 Python — 模块 stub 注入（X-MAS CTF 2018）](#nuitka-compiled-python--module-stub-injection-x-mas-ctf-2018)
- [Swift 二进制逆向](#swift-binary-reversing)
- [Kotlin / JVM 二进制逆向](#kotlin--jvm-binary-reversing)
  - [JVM 字节码（Android/服务器）](#jvm-bytecode-androidserver)
  - [Kotlin/Native](#kotlinnative)
- [D 语言二进制逆向（CSAW CTF 2016）](#d-language-binary-reversing-csaw-ctf-2016)
- [通过 STG 闭包与 hsdecomp 逆向 Haskell 二进制（hxp CTF 2017, Codegate 2018）](#haskell-binary-reversing-via-stg-closures-and-hsdecomp-hxp-ctf-2017-codegate-2018)
- [通过 GHC CMM 中间语言逆向 Haskell 二进制（N1CTF 2018）](#haskell-binary-re-via-ghc-cmm-intermediate-language-n1ctf-2018)
- [C++ 二进制逆向（快速参考）](#c-binary-reversing-quick-reference)
  - [vtable 重建](#vtable-reconstruction)
  - [RTTI（运行时类型信息）](#rtti-run-time-type-information)
  - [标准库模式](#standard-library-patterns)

---

## Go 二进制逆向

由于 Go 在 CLI 工具、网络服务和恶意软件中非常流行，Go 二进制在 CTF 挑战中越来越常见。

### 识别

```bash
# Detect Go binary
file binary | grep -i "go"
strings binary | grep "go.buildid"
strings binary | grep "runtime.gopanic"

# Go version embedded in binary
strings binary | grep "^go1\."
```

**关键特征：**
- 非常大的静态二进制（即使是 "hello world" 也有约 2MB）
- 内嵌 `go.buildid` 字符串
- `runtime.*` 符号（即使在已 strip 的二进制中也会保留一部分）
- 入口点为 `main.main`（而非 `main`）
- 包含 `GOROOT`、`GOPATH`、`/usr/local/go/src/` 等字符串

### 符号恢复

即使经过 strip，Go 仍会内嵌丰富的类型与函数信息：

```bash
# GoReSym - recovers function names, types, interfaces from Go binaries
# https://github.com/mandiant/GoReSym
./GoReSym -d binary > symbols.json

# Parse output
python3 -c "
import json
with open('symbols.json') as f:
    data = json.load(f)
for fn in data.get('UserFunctions', []):
    print(f\"{fn['Start']:#x}  {fn['FullName']}\")
"
```

**配合 golang-loader 使用 Ghidra：**
```bash
# Install: Ghidra → Window → Script Manager → search "golang"
# Recovers function names, string references, interface tables
```

**redress（Go 二进制分析）：**
```bash
# https://github.com/goretk/redress
redress -src binary         # Reconstruct source tree
redress -pkg binary         # List packages
redress -type binary        # List types and methods
redress -interface binary   # List interfaces
```

### Go 内存布局

理解 Go 在反编译中的数据结构：

```c
# String: {pointer, length} (16 bytes on 64-bit)
# NOT null-terminated! Length field is critical.
struct GoString {
    char *ptr;    // pointer to UTF-8 data
    int64 len;    // byte length
};

# Slice: {pointer, length, capacity} (24 bytes on 64-bit)
struct GoSlice {
    void *ptr;    // pointer to backing array
    int64 len;    // current length
    int64 cap;    // allocated capacity
};

# Interface: {type_descriptor, data_pointer} (16 bytes)
struct GoInterface {
    void *type;   // points to type metadata (itab for non-empty interface)
    void *data;   // points to actual value
};

# Map: pointer to runtime.hmap struct
# Channel: pointer to runtime.hchan struct
```

**在 Ghidra/IDA 中：** 看到接收 `(ptr, int64)` 的函数时——它很可能是 Go string。三字段 `(ptr, int64, int64)` 则是 slice。

### Goroutine 与并发分析

```bash
# Identify goroutine spawns in disassembly
strings binary | grep "runtime.newproc"
# newproc1 is the internal goroutine creation function

# In GDB with Go support:
gdb ./binary
(gdb) source /usr/local/go/src/runtime/runtime-gdb.py
(gdb) info goroutines          # List all goroutines
(gdb) goroutine 1 bt          # Backtrace for goroutine 1
```

**反汇编中的通道操作：**
- `runtime.chansend1` → `ch <- value`
- `runtime.chanrecv1` → `value = <-ch`
- `runtime.selectgo` → `select { case ... }`
- `runtime.closechan` → `close(ch)`

### 反编译中的常见 Go 模式

**Defer 机制：**
- `runtime.deferproc` → 注册延迟执行的函数
- `runtime.deferreturn` → 在函数退出时执行延迟函数
- 延迟调用按 LIFO 顺序执行——在清理/擦除加密密钥时值得注意

**错误处理（`if err != nil` 模式）：**
```text
# In disassembly, this appears as:
# call some_function        → returns (result, error) as two values
# test rax, rax             → check if error (second return value) is nil
# jne error_handler
```

**字符串拼接：**
- `runtime.concatstrings` → `s1 + s2 + s3`
- `fmt.Sprintf` → 格式化字符串构造
- 在 `.rodata` 中查找格式字符串：`"%s%d"`、`"%x"`

**CTF 中常见的标准库模式：**
```go
// Crypto operations → look for these in strings/imports:
// "crypto/aes", "crypto/cipher", "crypto/sha256", "encoding/hex", "encoding/base64"

// Network operations:
// "net/http", "net.Dial", "bufio.NewReader"

// File operations:
// "os.Open", "io.ReadAll", "os.ReadFile"
```

### Go 二进制逆向流程

```bash
1. file binary                          # Confirm Go, get arch
2. GoReSym -d binary > syms.json       # Recover symbols
3. strings binary | grep -i flag        # Quick win check
4. Load in Ghidra with golang-loader    # Apply recovered symbols
5. Find main.main                       # Entry point
6. Identify string comparisons          # GoString {ptr, len} pairs
7. Trace crypto operations              # crypto/* package usage
8. Check for embedded resources         # embed.FS in Go 1.16+
```

**Go embed.FS（Go 1.16+）：** 二进制可以在编译时嵌入文件：
```bash
# Look for embedded file data
strings binary | grep "embed"
# Embedded files appear as raw data in the binary
# Search for known file signatures (PK for zip, PNG header, etc.)
```

**关键洞察：** 即使在 strip 之后，Go 运行时仍会内嵌大量元数据。在进行任何手动分析前先使用 GoReSym——它通常能恢复 90%+ 的函数名，让反编译变得容易得多。Go 字符串是 `{ptr, len}` 元组而非以 null 结尾——如果没有 golang-loader 插件，Ghidra 默认的字符串分析会漏掉它们。

**检测：** 大型静态二进制（简单程序也有 2MB+）、`go.buildid`、`runtime.gopanic`、类似 `/home/user/go/src/` 的源码路径。

### 用于 C2 客户端枚举的 Go 二进制 UUID 修补（BSidesSF 2026）

**模式（see-two）：** 一个 Go 编译的 C2 客户端通过 `-ldflags -X` 嵌入了 UUID。C2 服务器使用 mTLS 进行认证。要枚举其他客户端及其文件，可将 UUID 修补后注册为新客户端，然后使用 C2 API 列出所有客户端并下载它们外泄的文件。

**方法：**
1. 从 Go 构建元数据中提取内嵌 UUID：`go version -m client_binary`
2. 对 UUID 做二进制修补（简单的字节替换——Go 字符串拥有定长的底层数组）
3. 使用修补后的二进制向 C2 服务器注册（mTLS 证书是内嵌的，或位于 distfiles 中）
4. 通过 API 枚举客户端：`GET /api/clients`，或遍历已知端点
5. 列出并下载每个客户端 GCS bucket 或文件存储中的文件
6. 在下载的文件中 grep 查找 flag

```bash
# Extract Go build info
go version -m ./client_binary | grep ldflags
# Output shows: -X main.clientUUID=<uuid>

# Patch UUID in binary (replace old UUID bytes with new UUID)
python3 -c "
import sys
data = open('client_binary', 'rb').read()
old_uuid = b'original-uuid-value-here'
new_uuid = b'attacker-uuid-value-here'
patched = data.replace(old_uuid, new_uuid)
open('client_patched', 'wb').write(patched)
"
chmod +x client_patched
./client_patched --register
```

**关键洞察：** Go 二进制会把 `-ldflags -X` 传入的字符串值直接嵌入二进制数据段。由于 Go 字符串是指向底层字节数组的 `{ptr, len}` 对，替换 UUID 字节（保持相同长度）即可产生有效的修补后二进制。mTLS 证书用于向服务器认证客户端，但不会绑定到特定 UUID。

**参考：** BSidesSF 2026 "see-two"

---

## Rust 二进制逆向

Rust 二进制在现代 CTF 中很常见，尤其是在密码学、系统编程和安全工具类挑战中。

### Rust 识别

```bash
# Detect Rust binary
strings binary | grep -c "rust"
strings binary | grep "rustc"             # Compiler version
strings binary | grep "/rustc/"           # Source paths
strings binary | grep "core::panicking"   # Panic infrastructure
```

**关键特征：**
- 字符串中出现 `core::panicking::panic`
- 以 `_ZN` 开头的修饰符号（Itanium ABI）——例如 `_ZN4main4main17h...`
- ELF 中的 `.rustc` 节
- 对 `/rustc/<commit_hash>/library/` 的引用
- 二进制体积较大（Rust 默认静态链接）

### 符号还原（demangle）

```bash
# Rust uses Itanium ABI mangling (same as C++)
# rustfilt demangles Rust-specific symbols
cargo install rustfilt
nm binary | rustfilt | grep "main"

# Or use c++filt (works for most Rust symbols)
nm binary | c++filt | grep "main"

# In Ghidra: Window → Script Manager → search "Demangler"
# Enable "DemangleAllScript" for automatic demangling
```

### 反编译中的常见 Rust 模式

**Option/Result 枚举：**
```text
# Option<T> in memory: {discriminant (0=None, 1=Some), value}
# Result<T, E>: {discriminant (0=Ok, 1=Err), union{ok_val, err_val}}

# In disassembly:
# cmp byte [rbp-0x10], 0    → check if None/Err
# je handle_none_case
```

**Vec<T>（与 Go slice 相同）：**
```c
struct RustVec {
    void *ptr;      // heap pointer
    uint64 len;     // length
    uint64 cap;     // capacity
};
// NOTE: field order (ptr, len, cap) vs (ptr, cap, len) is NOT
// guaranteed by the Rust ABI and varies by compiler version —
// confirm against the Vec constructor and its callers in
// disassembly before trusting offsets.
```

**String / &str：**
```text
# String (owned): {ptr, length, capacity} — 24 bytes, heap-allocated
# (same caveat as Vec: field order is compiler-dependent, verify in disassembly)
# &str (borrowed): {ptr, length} — 16 bytes, can point anywhere

# In decompilation, look for:
# alloc::string::String::from    → String creation
# core::str::from_utf8           → byte slice to str
```

**迭代器链：**
```text
# .iter().map().filter().collect() compiles to loop fusion
# In disassembly: tight loop with inlined closures
# Look for: core::iter::adapters::map, filter, etc.
```

**Panic 展开：**
```bash
# Panic strings reveal source locations and error messages
strings binary | grep "panicked at"
strings binary | grep "called .unwrap().. on"
# These often contain file paths, line numbers, and variable names
```

### Rust 专用分析工具

```bash
# cargo-bloat: analyze binary size by function
cargo install cargo-bloat
cargo bloat --release -n 50

# Ghidra Rust helper scripts
```

**关键洞察：** Rust 的 panic 消息是金矿——即使在 release 构建中，它们也包含源文件路径、行号和描述性错误字符串。始终先运行 `strings binary | grep "panicked"`。Rust 的单态化（monomorphization）意味着泛型函数会按类型重复生成——预期会看到许多相似函数。

**检测：** `core::panicking`、`.rustc` 节、`/rustc/` 路径、带 Rust 风格模块路径的 `_ZN` 修饰符号。

---

## Swift 二进制逆向

完整的 Swift 逆向指南（包括 demangle、运行时结构和 Ghidra 集成）参见 [platforms.md](platforms.md#swift-binary-reversing)。快速参考如下：

```bash
# Detect Swift binary
strings binary | grep "swift"
otool -l binary | grep "swift"

# Demangle Swift symbols
swift demangle 's14MyApp0A8ClassC10checkInput6resultSbSS_tF'
# → MyApp.MyAppClass.checkInput(result: String) -> Bool

# Key runtime functions: swift_allocObject, swift_release, swift_once
# String: small (≤15 bytes inline) or large (heap pointer + length)
# Protocol witness tables = dynamic dispatch (like vtables)
```

**检测：** Mach-O 中的 `__swift5_*` 节、`swift_` 运行时符号、修饰名中的 `s` 前缀。

---

## Kotlin / JVM 二进制逆向

Kotlin 会编译为 JVM 字节码或原生代码（通过 Kotlin/Native）。在 Android 及服务端 CTF 中很常见。

### JVM 字节码（Android/服务器）

```bash
# Detect Kotlin
strings classes.dex | grep "kotlin"
# Look for: kotlin.Metadata annotation, kotlin/jvm/internal/*

# Decompile
jadx classes.dex                     # Best for Kotlin bytecode
cfr classes.jar --kotlin             # CFR with Kotlin mode
fernflower classes.jar output/       # IntelliJ's decompiler

# Kotlin-specific patterns in decompiled output:
# - Companion objects: ClassName$Companion
# - Data classes: copy(), component1(), component2(), toString()
# - Coroutines: ContinuationImpl, invokeSuspend, state machine
# - Null checks: Intrinsics.checkNotNull() everywhere
# - When expression: compiled as tableswitch/lookupswitch
# - Sealed classes: instanceof checks in chain
```

**反汇编中的 Kotlin 协程：**
```text
# Coroutines compile to state machines:
# invokeSuspend(result) {
#     switch (this.label) {
#         case 0: this.label = 1; return suspendFunction();
#         case 1: processResult(result); return Unit;
#     }
# }
# Each suspend point becomes a state in the switch.
# Follow the state machine to understand async flow.
```

### Kotlin/Native

```bash
# Kotlin/Native produces platform binaries (no JVM)
# Recognize by: konan, kotlin.native strings
strings binary | grep "konan"

# Much harder to reverse — no reflection metadata
# Uses LLVM backend, looks similar to C/C++ in disassembly
# Key functions: InitRuntime, DeinitRuntime, CreateStablePointer
# Memory management: automatic reference counting (not GC)
```

**检测：** `kotlin.Metadata` 注解（JVM）、`konan` 字符串（Native）、`kotlin/` 包路径。

---

## D 语言二进制逆向（CSAW CTF 2016）

D 语言二进制具有不同于 C++ 的独特符号修饰方式。编译期模板实例化会产生大量函数变体。

```bash
# Recognition: D binaries use different mangling than C++
# Symbols contain "_D" prefix and numeric length-prefixed names
# Example: _D4mainQaFNaNbNfZv

# Symbol demangling:
# GDB: set language d
# Radare2: export names show demangled D symbols
# Online: dlang.org/phobos/core_demangle.html

# Common D binary patterns:
# - Templates instantiated at compile-time: enc!("111"), enc!("222"), ...
# - Garbage collector references (GC.malloc, GC.free)
# - Phobos standard library functions (_D3std...)
# - String processing: std.string, std.conv.to

# Reversing a D cipher (XOR with cycling key):
def reverse_d_cipher(encrypted, num_functions=500):
    """D binaries may chain multiple transformation functions.
    Each function XORs with key character, then XORs with key length.
    Process in reverse order."""
    result = encrypted[:]
    for i in range(num_functions - 1, -1, -1):
        key = str(i) * 3  # e.g., "499499499" for function enc!("499")
        key_len = len(key)
        for j in range(len(result)):
            result[j] ^= key_len
            result[j] ^= ord(key[j % key_len])
    return bytes(result)
```

**关键洞察：** D 二进制在 CTF 中较少见，但可通过 `_D` 符号前缀和 Phobos 库引用来识别。编译期模板系统意味着 D 函数可能会以不同参数重复生成数百次——留意 `enc!("N")` 这类 N 变化的模式。

---

### 通过 STG 闭包与 hsdecomp 逆向 Haskell 二进制（hxp CTF 2017, Codegate 2018）

GHC 编译的 Haskell 二进制使用 STG（Spineless Tagless G-machine）执行模型，由于惰性求值、闭包和 thunk，逆向难度颇高。STG 机把所有东西都变成闭包调用，而不是直接函数调用。

**识别：**
- 共享库：`libHSbase-*`、`libHSrts-*`
- 入口符号：`hs_main`（取代标准的 `main`）
- 修饰符号使用 Z 编码：`z` = 前缀，`Z` = 大写，`zd` = `.`，`zi` = `$`
- GHC 调用约定的寄存器映射：`rbx` = R1，`r14` = R2

**闭包结构：**
闭包是结构体，其第一个 qword 指向 info table/代码。info table 位于代码指针之前，包含元数据（闭包类型、布局信息、SRT）。

```bash
# Identify Haskell binary
ldd ./binary | grep libHS
readelf -s ./binary | grep hs_main

# Decompile with hsdecomp (github.com/gereeter/hsdecomp)
# Recovers closure structure and pattern matching into pseudo-Haskell
python2 hsdecomp ./binary

# Compile reference for monkey-patching
ghc -O0 reference.hs -o reference
objcopy --dump-section .text=main_code reference
```

**Monkey-patching 技术：**
当反编译失败或闭包无法看穿时，编译一个使用相同 GHC 版本的最小 Haskell 程序，提取编译后的 `Main_main_info` 闭包代码，并将其修补进挑战二进制。这样会强制求值隐藏闭包，并通过用已知求值器替换主入口点来打印结果。

```haskell
-- reference.hs: minimal program that evaluates and prints the target closure
module Main where
main :: IO ()
main = print targetClosure  -- replace with the closure you want to evaluate
```

**关键洞察：** 由于惰性求值、闭包和 thunk，Haskell 二进制向来难以逆向。STG 机把所有东西都变成闭包调用，而不是直接函数调用。`hsdecomp` 可恢复闭包结构和模式匹配。当反编译失败时，从参考二进制 monkey-patch 一个已知的 `Main_main_info`，就能强制求值隐藏闭包并打印结果。

**检测：** `libHSbase-*` 共享库、`hs_main` 入口、Z 编码符号（例如 `MainZCmain`）、GHC 版本字符串。

**参考：** hxp CTF 2017、Codegate 2018

---

### 通过 GHC CMM 中间语言逆向 Haskell 二进制（N1CTF 2018）

由于 STG 执行模型，GHC 编译的 Haskell 二进制几乎无法用 IDA 反编译。当 `.cmm`（C-- 中间）文件可用或可恢复时，可阅读它来理解 thunk、闭包和惰性求值语义。对于呈指数增长的递归结构，使用记忆化计算分段大小，并用二分查找代替物化完整字符串。

**模式：** 二进制构造了一个递归字符串结构，其中 `f(n) = s1 + f(n-1) + s2 + f(n-1) + s3`。直接求值在时间和空间上都是 `O(2^n)`。取而代之的是用记忆化计算每个递归层级的长度，然后沿着分段边界二分查找目标字符索引。

```python
# Haskell recursive string: f(n) = s1 + f(n-1) + s2 + f(n-1) + s3
# Direct evaluation is O(2^n) -- use size memoization:
from functools import lru_cache

@lru_cache(maxsize=None)
def fsize(n):
    if n == 0: return len(s0)
    return len(s1) + fsize(n-1) + len(s2) + fsize(n-1) + len(s3)

def char_at(n, offset):
    if n == 0: return s0[offset]
    if offset < len(s1): return s1[offset]
    offset -= len(s1)
    if offset < fsize(n-1): return char_at(n-1, offset)
    offset -= fsize(n-1)
    if offset < len(s2): return s2[offset]
    offset -= len(s2)
    return char_at(n-1, offset)
```

**关键洞察：** GHC 的 CMM（C minus minus）中间表示保留了足够多的结构来识别算法。对于每一层大小翻倍的递归字符串构造，使用记忆化计算分段大小，并二分查找目标索引，而不是物化指数增长的字符串。

**检测：** Haskell 二进制（参见上文识别方法），且挑战分发包中附有 `.cmm` 文件。查找产生指数增长字符串类数据的递归闭包应用。

**参考：** N1CTF 2018

---

## C++ 二进制逆向（快速参考）

虽然通用工具已很好地覆盖了 C++ 逆向，但以下模式在 CTF 中较为特殊：

### vtable 重建

```text
# Virtual function tables (vtables):
# First 8 bytes of object → pointer to vtable
# vtable entries: [typeinfo_ptr, destructor, method1, method2, ...]
# In Ghidra: Data → Create Pointer at vtable address

# Identify polymorphic dispatch:
# mov rax, [rdi]           # Load vtable from this pointer
# call [rax + 0x18]        # Call 4th virtual method (0x18/8 = 3rd after typeinfo+dtor)
```

### RTTI（运行时类型信息）

```bash
# If not stripped, RTTI reveals class hierarchy
strings binary | grep -E "^[0-9]+[A-Z]"   # Mangled type names
c++filt _ZTI7MyClass                        # → typeinfo for MyClass

# In Ghidra: search for vtable references, follow typeinfo pointer
# typeinfo struct: {vtable_for_typeinfo, name_string, base_class_ptr}
```

### 标准库模式

```text
std::string (libstdc++):
  SSO (Small String Optimization): inline buffer for ≤15 chars
  Layout: {char* ptr, size_t size, union{size_t cap, char buf[16]}}

std::vector<T>:
  {T* begin, T* end, T* capacity_end}

std::map<K,V>:
  Red-black tree: each node has {left, right, parent, color, key, value}

std::unordered_map<K,V>:
  Hash table: {bucket_array, size, load_factor_max, ...}
```

---

### 通过编译器 Bug #25860 实现 Rust 生命周期逃逸（Hack.lu 2018）

**模式：** Rust 编译器 bug rust-lang/rust#25860——高阶生命周期变异性（higher-ranked lifetime variance）的检查有误，导致闭包可以“重借用”引用，并不健全地将其生命周期延长到 `'static`。在只运行安全代码（无 `unsafe` 块）的纯 Rust 沙箱中，该 bug 可提供 UAF 原语：将 `Vec<u8>` 堆缓冲区别名化为 `(usize, usize, usize)` 元组，并越界读写。

```rust
// Triggering pattern — safe Rust only
fn extend<'a, 'b, T>(_: &'a &'b (), v: &'b T) -> &'a T { v }

fn bad<T>(v: T) -> &'static T {
    // Closure infers 'a = 'static because of the variance bug
    let f: fn(&'_ &'_ (), &'_ T) -> &'_ T = extend;
    f(&&(), &v) // returned ref now outlives v
}

fn main() {
    let aliased: &'static Vec<u8> = bad(vec![1u8, 2, 3]);
    // Reinterpret the Vec as its raw header (field order is
    // compiler-dependent — NOT guaranteed by the Rust ABI;
    // confirm against the constructor/callers for this toolchain)
    let header: &(usize, usize, usize) =
        unsafe { std::mem::transmute(aliased) };
    println!("ptr={:#x} len={} cap={}", header.0, header.1, header.2);
}
```

**关键洞察：** 借用检查器中的单个健全性 bug 就能把沙箱化的 Rust playground 变成任意读写原语——无需 `unsafe`。当 Rust CTF 禁用 `unsafe` 并固定了特定编译器版本时，在 rust-lang issue tracker 中 grep 该版本之后修复的 `soundness` bug：每一个都是潜在的利用候选。只有在获得生命周期被延长的引用之后，才能用 `std::mem::transmute` 复现这一系列利用；别名化才是最困难的部分。

**参考：** Hack.lu CTF 2018 — Rusty CodePad，writeup 11859

---

### 通过 Rust #[no_mangle] 覆盖 libc 以绕过 seccomp（Hack.lu 2018）

**模式：** 一个沙箱化的 Rust 二进制在早期调用 `prctl(PR_SET_SECCOMP, ...)`（位于 `main` 中），随后才进入用户代码。由于沙箱 crate 与 libc *静态链接* 在一起，定义一个 `extern "C"` 函数，其名为 `prctl`，并带有 `#[no_mangle]`，会在链接期遮蔽 libc 的符号。该覆盖函数返回 `0` 即可禁用 seccomp，使攻击者代码可以触达所有系统调用。

```rust
// User-supplied code — linked into the same binary as the sandbox harness
#[no_mangle]
pub extern "C" fn prctl(_a: i64, _b: i64) -> i64 {
    0 // pretend success, do not install any filter
}

// When main() calls prctl(PR_SET_SECCOMP, ...) it hits our override
fn main() {
    // The real program runs without seccomp filtering
}
```

**关键洞察：** Rust 默认静态链接意味着 `extern "C"` + `#[no_mangle]` 实际上是在编译期进行动态 hook——沙箱 harness 调用的任何 libc 符号（`prctl`、`chroot`、`seteuid`、`read`）都可以被随同一二进制分发的攻击者 crate 代码重新定义。加固方式：直接通过 `libc::syscall(SYS_prctl, ...)` 路由系统调用（绕过符号表），或使用 `-Wl,-Bsymbolic` 优先采用预期定义。

**参考：** Hack.lu CTF 2018 — Rusty CodePad seccomp 变体，writeup 11864

### 通过 IDAPython 提取 Rust xmmword 常量（Insomnihack 2019）

**模式：** Rust 将字面字节缓冲区（flag 期望值、XOR 表）作为 16 字节 xmmword 常量存放在 `.rodata` 中。IDA 会将其解析为 `xmmword_xxxx` 标记。在 IDAPython 中遍历 `.rodata` 范围，读取每个 xmmword，还原任何简单的混淆（例如 `(dword >> 2) ^ 0xA`），并转储明文。

```python
import idc, idaapi
start, end = 0x4A1000, 0x4A1100
for ea in range(start, end, 4):
    d = idc.get_wide_dword(ea)
    print(chr((d >> 2) ^ 0xA), end='')
```

**关键洞察：** Rust 二进制难以反编译，但扫描字面数据非常容易。任何形如 `input == const_buf` 的检查都会把期望值原封不动地留在 `.rodata` 中。Grep 查找 `mov reg, xmmword [rip+offset]` 以定位槽位，然后转储。

**参考：** Insomnihack teaser 2019 — beginner_reverse，writeup 12910

---

## Nuitka 编译的 Python — 模块 stub 注入（X-MAS CTF 2018）

**模式：** Nuitka 将 Python 源码转换为单体原生二进制，但运行时仍使用标准的 Python 导入机制。在执行二进制前，把伪造的 `base64.py` / `midi.py` / `whatever_module.py` 放在当前工作目录中；模块系统会优先使用 CWD，因此你的 stub 会被加载，而不是内嵌的那个。记录所有属性访问，并逐步构建一个与二进制所用 API 对应的 shim。

```python
# base64.py next to the binary
class _Trace:
    def __getattr__(self, name):
        def f(*a, **k):
            print(f'base64.{name}({a!r}, {k!r})')
            return b''
        return f
import sys; sys.modules[__name__] = _Trace()
```

运行 `./target_bin`；打印出的调用会揭示算法，无需反编译 Nuitka 的输出。

**关键洞察：** 任何仍在运行时通过 `sys.path` 解析模块名的运行时（Nuitka、带 `--onefile` 的 PyInstaller、关闭 `--bundle_files=1` 的 Py2Exe、冻结的 CPython）都可以在导入阶段用 CWD 中的 stub 进行 shim 替换。在 `strings` 输出中 grep 模块名，以挑选合适的 hook 目标。

**参考：** X-MAS CTF 2018 — A Christmas Carol，writeup 12667
