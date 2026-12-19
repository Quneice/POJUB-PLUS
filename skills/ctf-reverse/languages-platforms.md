# CTF Reverse - 平台与框架特定技术

## 目录
- [Roblox Place 文件分析](#roblox-place-file-analysis)
- [Godot 游戏资源提取](#godot-game-asset-extraction)
- [Rust serde_json 结构定义恢复](#rust-serde_json-schema-recovery)
- [Android JNI RegisterNatives 混淆（HTB WonderSMS）](#android-jni-registernatives-obfuscation-htb-wondersms)
- [通过 /proc/self/maps 在 Android DEX 运行时修补字节码（Google CTF 2017）](#android-dex-runtime-bytecode-patching-via-procselfmaps-google-ctf-2017)
- [在新项目中绕过 Android 原生 .so 加载（Codegate CTF 2018）](#android-native-so-loading-bypass-in-new-project-codegate-ctf-2018)
- [Frida 绕过 Firebase Cloud Functions（BSidesSF 2026）](#frida-firebase-cloud-functions-bypass-bsidessf-2026)
- [Verilog/硬件逆向工程（srdnlenCTF 2026）](#veriloghardware-reverse-engineering-srdnlenctf-2026)
- [逐前缀哈希逆向（Nullcon 2026）](#prefix-by-prefix-hash-reversal-nullcon-2026)
- [Ruby/Perl 多语言混合约束求解（BearCatCTF 2026）](#rubyperl-polyglot-constraint-satisfaction-bearcatctf-2026)
- [Electron 应用 + 原生二进制逆向（RootAccess2026）](#electron-app--native-binary-reversing-rootaccess2026)
- [Node.js npm 包运行时内省（RootAccess2026）](#nodejs-npm-package-runtime-introspection-rootaccess2026)
- [Frida 绕过 Android 证书固定（h1702ctf 2017）](#frida-android-certificate-pinning-bypass-h1702ctf-2017)
- [Android 反调试：TracerPid、su 二进制、系统属性（h1702ctf 2017）](#android-anti-debug-tracerpid-su-binary-system-properties-h1702ctf-2017)
- [基于 Android 日志的密钥提取（HackIT 2017）](#android-log-based-key-extraction-hackit-2017)
- [通过内存转储和 Smali 修补提取原生 JNI 密钥（HackIT 2017）](#native-jni-key-extraction-via-memory-dump-and-smali-patching-hackit-2017)
- [IBM AS/400 SAVF 文件 EBCDIC 解码（EKOPARTY 2017）](#ibm-as400-savf-file-ebcdic-decoding-ekoparty-2017)
- [Intel SGX Enclave 逆向工程（Pwn2Win 2017）](#intel-sgx-enclave-reverse-engineering-pwn2win-2017)
- [Glulx 交互式小说字节码矩阵校验（PlaidCTF 2018）](#glulx-interactive-fiction-bytecode-matrix-validation-plaidctf-2018)
- [通过 Android Smali 注入击败 LocalBroadcastManager（TAMUctf 2019）](#android-smali-injection-to-defeat-localbroadcastmanager-tamuctf-2019)

关于核心语言逆向（Python、BF/深奥语言、DOS、Unity、OPAL），见 [languages.md](languages.md)。
Go 和 Rust 二进制逆向见 [languages-compiled.md](languages-compiled.md)。

---

## Roblox Place 文件分析

**模式（MazeRunna，0xFun 2026）：** Roblox 游戏把 flag 藏在旧版本中；最新版本里是诱饵。

**通过 Asset Delivery API 获取版本历史：**
```bash
# Extract placeId and universeId from game page HTML
# Query each version (requires .ROBLOSECURITY cookie):
curl -H "Cookie: .ROBLOSECURITY=..." \
  "https://assetdelivery.roblox.com/v2/assetId/{placeId}/version/1"
# Download location URL → place_v1.rbxlbin
```

**二进制格式解析：** `.rbxlbin` 文件包含若干 chunk：
- **INST** —— 类桶和引用 ID
- **PROP** —— 每个实例的字段（包括 `Script.Source`）
- **PRNT** —— 父子关系（对象树）

解码 chunk 的载荷，遍历 PROP 条目找到 `Source` 字段，按版本导出 `Script.Source` / `LocalScript.Source`，然后做 diff。

**关键经验：** 始终检查版本历史。最新版本可能包含诱饵 flag，而真正的 flag 在某个旧版本中。对跨版本的脚本源码做 diff。

---

## Godot 游戏资源提取

**模式（Steal the Xmas）：** 加密的 Godot .pck 包。

**工具：**
- [gdsdecomp](https://github.com/GDRETools/gdsdecomp) —— 提取 Godot 包
- [KeyDot](https://github.com/Titoot/KeyDot) —— 从 Godot 可执行文件中提取加密密钥

**工作流程：**
1. 对游戏可执行文件运行 KeyDot → 提取加密密钥
2. 将密钥输入 gdsdecomp
3. 解包并在 Godot 编辑器中打开项目
4. 在脚本/资源中搜索 flag 数据

---

## Rust serde_json 结构定义恢复

**模式（Curly Crab，PascalCTF 2026）：** Rust 二进制从 stdin 读取 JSON，通过 serde_json 反序列化，并输出表示成功/失败的 emoji。

**思路：**
1. 反汇编 serde 生成的 `Visitor` 实现
2. 每个 visitor 的 `visit_map` / `visit_seq` 会揭示期望的键和类型
3. 在反序列化代码中查找字符串字面量（如 `"pascal"`、`"CTF"` 这样的字段名）
4. 根据 visitor 的调用层级重建嵌套的 JSON 结构
5. 根据 visitor 方法名识别值类型：`visit_str` = 字符串，`visit_u64` = 数字，`visit_bool` = 布尔值，`visit_seq` = 数组

```json
{"pascal":"CTF","CTF":2026,"crab":{"I_":true,"cr4bs":1337,"crabby":{"l0v3_":["rust"],"r3vv1ng_":42}}}
```

**关键洞察：** Flag 就是按结构定义顺序拼接起来的 JSON 键。按顺序读取字段名即可得到 flag。

---

## Android JNI RegisterNatives 混淆（HTB WonderSMS）

**模式：** Android 应用通过 `System.loadLibrary()` 加载原生库，但使用 `RegisterNatives`（位于 `JNI_OnLoad` 中），而不是标准的 JNI 命名约定（`Java_com_pkg_Class_method`）。这会隐藏每个 Java native 方法实际由哪个 C++ 函数处理。

**识别：**
```java
// In decompiled Java (jadx):
static { System.loadLibrary("audio"); }
private final native ProcessedMessage processMessage(SmsMessage msg);
```
标准 JNI 应该有一个符号 `Java_com_rloura_wondersms_SmsReceiver_processMessage`。如果该符号在 `.so` 中不存在，说明使用了 `RegisterNatives`。

**在 Ghidra 中寻找真正的处理函数：**
1. 定位 `JNI_OnLoad`（导出符号，通常一定存在）
2. 追踪到 `RegisterNatives(env, clazz, methods, count)` 调用
3. `methods` 数组包含 `{name, signature, fnPtr}` 结构体
4. 顺着 `fnPtr` 找到真正的原生函数

```c
// JNI_OnLoad registers functions manually:
static JNINativeMethod methods[] = {
    {"processMessage", "(Landroid/telephony/SmsMessage;)LProcessedMessage;", (void*)real_handler}
};
(*env)->RegisterNatives(env, clazz, methods, 1);
```

**分析时的架构选择：**
```bash
# x86_64 gives best Ghidra decompilation (most similar to desktop code)
# Extract from APK:
unzip WonderSMS.apk -d extracted/
ls extracted/lib/x86_64/  # Prefer this over arm64-v8a for static analysis
```

**关键洞察：** `RegisterNatives` 是一种刻意的混淆技术——它把 Java 方法名与原生符号名解耦，使得仅靠字符串搜索无法找到处理函数。在逆向符号被剥离的 Android 原生库时，应首先检查 `JNI_OnLoad`。

**检测：** Java 中声明了 native 方法 + `.so` 中没有匹配的 JNI 符号 + 存在 `JNI_OnLoad`。该库通常是被 strip 过的（没有调试符号）。

---

## 通过 /proc/self/maps 在 Android DEX 运行时修补字节码（Google CTF 2017）

原生 JNI 库会在运行时于内存中修补 Dalvik 字节码：读取 `/proc/self/maps` 找到已加载的 DEX，用 `mprotect` 将其改为可写，然后对特定字节码偏移做 XOR 修补。

```python
# Reconstruct the patched DEX offline:
# 1. Extract the embedded DEX from the APK
# 2. Find the XOR key and patch offsets in the native .so (IDA/Ghidra)
# 3. Apply the same patches to the static DEX
import struct

with open('classes.dex', 'rb') as f:
    dex = bytearray(f.read())

# Patch 144 bytes starting at offset found in .so
xor_key = 0x5A
for i in range(patch_offset, patch_offset + 144):
    dex[i] ^= xor_key

# 4. Recompute DEX checksum and SHA-1 hash
# 5. Decompile with jadx or baksmali
```

**关键洞察：** 原生库可以通过 `/proc/self/maps` + `mprotect` 在内存中修改 DEX 字节码，因此仅对 APK 做静态分析是不够的。必须从原生 `.so` 中提取 XOR 密钥和修补偏移，才能重建出真正的运行时 DEX。该方法仅适用于 Dalvik（API < 21），不适用于 ART。

---

### 在新项目中绕过 Android 原生 .so 加载（Codegate CTF 2018）

**模式：** 与其逆向复杂的 JNI 校验逻辑，不如新建一个 Android Studio 项目，使用相同的包名、类名和 native 方法签名，加载原始的 `.so` 库并直接调用 native 函数，从而完全绕过所有 Java 层检查（随机数校验、PIN 输入、root 检测等）。

```java
// Create new project with same package: com.example.puing.a2018codegate
package com.example.puing.a2018codegate;
public class Main4Activity extends AppCompatActivity {
    static { System.loadLibrary("hello-libs"); }
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String flag = stringFromJNI();  // call native directly, skip all Java validation
        Log.d("FLAG", flag);
    }
    public native String stringFromJNI();
}
```

**关键洞察：** JNI 函数名编码了包路径和类名。新建一个包名/类名/方法名与之匹配的 Android 项目，引入原始的 `.so`，直接调用 native 函数，就能完全绕过所有 Java 层的校验（随机数检查、PIN 输入、root 检测）。

**检测：** APK 带有原生 `.so` 库，flag 或机密在原生代码中计算并返回给 Java。Java 层在调用 native 方法之前有多重校验关卡（EditText 检查、随机数比较、设备检查）。

**参考：** Codegate CTF 2018

---

## Frida 绕过 Firebase Cloud Functions（BSidesSF 2026）

**模式（vinyl-drop，doremi）：** Android 应用通过 Firebase Cloud Functions 校验操作（二维码、购买等）。期望的 payload 格式包含 Firebase UID、一个数值和一个时间戳。使用 Frida 在登录后 hook 应用，构造合法的 payload 并直接调用 Cloud Function。

```javascript
// Frida hook to bypass QR validation
Java.perform(function() {
    var FirebaseFunctions = Java.use('com.google.firebase.functions.FirebaseFunctions');
    var FirebaseAuth = Java.use('com.google.firebase.auth.FirebaseAuth');

    // Get current user UID after login
    var auth = FirebaseAuth.getInstance();
    var uid = auth.getCurrentUser().getUid();

    // Construct valid payload: uid + amount + timestamp
    var unixMs = Java.use('java.lang.System').currentTimeMillis();
    var payload = uid + "+100+" + unixMs;

    // Call the Cloud Function directly
    var functions = FirebaseFunctions.getInstance();
    var data = Java.use('java.util.HashMap').$new();
    data.put("payload", payload);
    functions.getHttpsCallable("validateScanPayload").call(data);
});
```

**关键洞察：** Firebase AppCheck 和 Cloud Functions 依赖客户端构造合法的 payload。认证之后，Frida 可以 hook 应用来以任意参数调用任何 Cloud Function，绕过客户端校验（二维码扫描、支付处理等）。

**识别时机：** Android 应用带有 `google-services.json`、`build.gradle` 中有 Firebase 依赖、反编译代码中有 Cloud Function 调用。

**参考：** BSidesSF 2026 "vinyl-drop"

---

## Verilog/硬件逆向工程（srdnlenCTF 2026）

**模式（Rev Juice）：** 一台自动售货机的 Verilog HDL 源码，其中隐藏商品可通过特定的投币和选择序列解锁。

**思路：**
1. 分析 Verilog 模块以理解状态机和历史记录机制
2. 识别隐藏条件（例如仅当 `COINS_HISTORY` 数组在特定抽头位置具有特定值时，才启用商品 8）
3. 为每种动作类型构建时序模型（每个操作需要多少个时钟周期）
4. 从所需的历史值反推，构造出正确的输入序列

**构建时序模型：**
```python
# Map each action to its cycle count (determined from Verilog state machines)
TIMING = {
    "insert_coin": 3,       # 3 cycles per coin insertion
    "select_success": 7,    # 7 cycles for successful product selection
    "select_fail": 5,       # 5 cycles for failed selection attempt
    "cancel_with_coins": 4, # 4 cycles for cancel when coins > 0
    "cancel_at_zero": 2,    # 2 cycles for cancel when coins = 0
}

# COINS_HISTORY is a shift register updated each cycle
# History tap requirements (from Verilog conditions):
# H[0]=1, H[7]=4, H[28]=H[33]=H[38]=6
# H[63]=H[73]=2, H[80]=9
# (H[19]+H[21]+H[56]+H[69]) mod 32 = 0
```

**关键洞察：** 硬件题目需要理解精确的时序模型——每个操作占用特定数量的时钟周期，移位寄存器会在固定的抽头位置记录历史。从所需的抽头值反推，确定每个周期必须发生什么动作。解通常是一种特定的序列记号（例如 `I9C_SP6_CNL_I2C_SP2_I6C_SP6_SP6_SP5_CNL_I4C_SP1`）。

**检测：** 查找 `.v` 或 `.sv`（Verilog/SystemVerilog）文件、`always @(posedge clk)` 代码块、移位寄存器模式，以及带有基于历史值门控的隐藏条件的状态机 `case` 语句。

---

## 逐前缀哈希逆向（Nullcon 2026）

完整技术见 [patterns-ctf-2.md](patterns-ctf-2.md#prefix-hash-brute-force-nullcon-2026)。本节介绍与语言相关的注意事项。

**语言相关说明：**
- 哈希算法可能不常见（MD2、自定义）——不需要识别它，只需运行二进制来匹配输出
- 使用 `subprocess.run()` 并设置 `timeout=2` 来处理遇到错误输入会挂起的二进制
- 对于被 strip 的二进制，检查 `ltrace` 是否揭示了哈希函数名（例如 `MD2_Update`）

---

## Ruby/Perl 多语言混合约束求解（BearCatCTF 2026）

**模式（Polly's Key）：** 单个文件同时是合法的 Ruby 和 Perl 代码。两种语言对 50 字符的 key 施加不同的校验约束。同时满足两者才能解密 flag。

**多语言混合结构利用：**
- Ruby：`=begin`...`=end` 是块注释
- Perl：`=begin`...`=cut` 是 POD（Plain Old Documentation），`=end` 会被忽略
- 基于注释块边界的不同，每种语言中运行的代码不同

**典型约束：**
- **Ruby：** 字符集必须构成某种数学性质（例如全部 50 个可打印 ASCII 字符（`^` 除外）各使用恰好一次，且每个都满足 `XOR(val, (val-16) % 257)` 是模 257 的原根）
- **Perl：** 通过插入排序逆序数的顺序约束（硬编码的逆序表决定了确切的排列）

**求解思路：**
1. 找出合法的字符集（来自一种语言的数学约束）
2. 利用顺序约束（来自另一种语言）确定确切的排列
3. 计算 key 的哈希（例如 MD5）并解密

```python
# Determine character ordering from inversion counts
def reconstruct_from_inversions(chars, inv_counts):
    result = []
    remaining = sorted(chars)
    for i in range(len(chars) - 1, -1, -1):
        # inv_counts[i] = number of elements to the left that are greater
        idx = inv_counts[i]
        result.insert(idx, remaining.pop(i))
    return result
```

**关键洞察：** 多语言混合文件利用语言特定的注释/块语法，让不同的代码在每个解释器中运行。两种语言的约束交集可以唯一确定 key。用两种解释器分别运行该文件并比较行为，即可判断哪些代码在哪种语言中运行。

**检测：** 可被多个解释器运行的文件（`ruby file && perl file`）。题目提到 "polyglot"，或给出一个以 `.rb` 结尾但看起来也像 Perl 的文件。

---

## Electron 应用 + 原生二进制逆向（RootAccess2026）

**模式（Rootium Browser）：** Electron 桌面应用捆绑了一个原生 ELF/DLL 二进制来处理敏感操作（保险库、加密、认证）。Electron 层只是一个外壳；真正的 flag 逻辑在原生二进制中。

**提取工作流程：**
1. **解包 Electron ASAR 归档：**
```bash
# Install ASAR tool
npm install -g @electron/asar

# Extract the app.asar archive
asar extract resources/app.asar app_extracted/
ls app_extracted/
```

2. **定位原生二进制：** 搜索从 JavaScript 调用的 ELF/DLL 文件：
```bash
# Find native binaries
find app_extracted/ -name "*.node" -o -name "*.so" -o -name "*vault*" -o -name "*auth*"

# Check JS for child_process.spawn or ffi-napi calls
grep -r "spawn\|execFile\|ffi\|require.*native" app_extracted/
```

3. **逆向原生二进制**（XOR + 循环移位密码示例）：
```python
def decrypt_password(encrypted_bytes, key):
    """Common pattern: XOR with constant + bit rotation + key XOR."""
    result = []
    for i, byte in enumerate(encrypted_bytes):
        decrypted = ((byte ^ 0x42) >> 3) ^ key[i % len(key)]
        result.append(chr(decrypted))
    return ''.join(result)

def decrypt_flag(encrypted_flag, password):
    """Flag uses password as key with position-dependent rotation."""
    result = []
    for i, byte in enumerate(encrypted_flag):
        key_byte = ord(password[i % len(password)])
        decrypted = ((byte ^ 0x7E) >> (i % 8)) ^ key_byte
        result.append(chr(decrypted))
    return ''.join(result)
```

**关键洞察：** Electron 应用是用 JavaScript 包装原生代码。先用 `asar` 提取，然后聚焦于原生二进制。JS 层通常以明文包含密码校验流程，从而揭示原生二进制的期望。在 ELF 的 `.data` 或 `.rodata` 段中查找加密数据。

**检测：** `.asar` 文件（位于 `resources/` 目录）、Electron 框架文件、带 electron 依赖的 `package.json`。

---

## Node.js npm 包运行时内省（RootAccess2026）

**模式（RootAccess CLI）：** 混淆过的 npm 包，使用 RC4 编码、控制流平坦化，并将 flag 拆分到多个片段中。静态分析不切实际——改用运行时内省。

**动态分析思路：**
```javascript
#!/usr/bin/env node

// 1. Load obfuscated modules
const cryptoMod = require('target-package/dist/lib/crypto.js');
const vaultMod = require('target-package/dist/lib/vault.js');

// 2. Enumerate all exported properties
for (const mod of [cryptoMod, vaultMod]) {
    for (const key of Object.keys(mod)) {
        const obj = mod[key];
        console.log(`Export: ${key}`);
        // List all methods including hidden ones
        const props = Object.getOwnPropertyNames(obj);
        const proto = Object.getOwnPropertyNames(obj.prototype || {});
        console.log('  Own:', props);
        console.log('  Proto:', proto);
    }
}

// 3. Extract flag fragments
const Engine = cryptoMod.CryptoEngine;
const total = Engine.getTotalFragments();
let flag = '';
for (let i = 1; i <= total; i++) {
    flag += Engine.getFragment(i);
}
console.log('Flag:', flag);

// 4. Check for hidden methods (common: __getFullFlag__, _debug, _raw)
const hidden = Object.getOwnPropertyNames(Engine)
    .filter(p => p.startsWith('__') || p.startsWith('_'));
console.log('Hidden methods:', hidden);
```

**关键洞察：** 重度混淆的 JavaScript（控制流平坦化、RC4 字符串编码、死代码）使静态分析慢得难以承受。通过 `Object.getOwnPropertyNames()` 做运行时内省可以揭示所有方法，包括隐藏方法。模块自身的解密逻辑在加载时会自动运行——直接调用解码后的函数即可。

**检测：** npm 包的 `dist/` 目录经过压缩/混淆、题目要求“逆向该 CLI 工具”、`package.json` 中带有自定义命令。

---

## Frida 绕过 Android 证书固定（h1702ctf 2017）

APK 使用 OkHttp 的 `CertificatePinner` 实现 SSL pinning。与其搭建 MITM 代理或修补 APK，不如用 Frida 直接在已加载的类上调用 native JNI 方法。

```javascript
Java.perform(function() {
    var Requestor = Java.use("com.h1702ctf.ctfone.Requestor");
    console.log("hName: " + Requestor.hName());
    console.log("hVal: " + Requestor.hVal());
});
```

调用 `hName()` 和 `hVal()` 会返回绕过服务端检查所需的 HTTP 头名称和值——不需要绕过证书固定，因为机密就在类方法本身之中。

**关键洞察：** Frida 可以直接在已加载的类上调用 native JNI 方法——无需在网络层绕过证书固定，也无需完整逆向原生二进制。

**参考：** h1702ctf 2017

---

## Android 反调试：TracerPid、su 二进制、系统属性（h1702ctf 2017）

原生 ARM 代码实现了三项顺序执行的反分析检查：
1. 读取 `/proc/self/status`，查找非零的 `TracerPid`（表示有调试器附加）
2. 检查是否存在 `su` 二进制（root 检测）
3. 通过 `__system_property_get` 读取自定义系统属性

这些检查控制着某个必要寄存器值的计算。通过静态分析绕过：使用 IDA 的图形视图追踪控制流，找出通过全部三项检查的“happy path”，然后计算每个分支处寄存器必须满足的值。

**关键洞察：** 原生 Android 代码中的反调试检查（TracerPid、su、系统属性）可以通过静态图分析绕过，无需运行调试器即可找出正确的寄存器值。

**参考：** h1702ctf 2017

---

## 基于 Android 日志的密钥提取（HackIT 2017）

一个安全即时通讯应用通过 Android 的 `Log.d()` 记录密码学材料：
- Curve25519 基础协商值
- 每条消息的临时共享密钥
- 消息 ID 和移位计数器

AES-CBC 的 IV 由日志中的 ephemeral/shared 值导出；密钥由日志中的基础协商值和累积的移位计数器导出。用 `adb logcat` 收集所有日志条目，然后重建 AES-CBC 参数以解密截获的消息。

```bash
adb logcat | grep -E "(agreement|ephemeral|shared|key)" > crypto_log.txt
# Parse log entries to reconstruct: key = f(base_agreement, shift_counter)
#                                   iv  = f(ephemeral_shared)
```

**关键洞察：** 安全敏感应用中过度详细的日志会泄漏足够的状态，使得无需访问任何私钥即可重建加密参数。

**参考：** HackIT CTF 2017

---

## 通过内存转储和 Smali 修补提取原生 JNI 密钥（HackIT 2017）

一个 JNI 原生库使用存放在 `.data` 段中的 XOR 混淆密钥来处理请求签名。该密钥在运行时使用前才被去混淆。

**工作流程：**
1. 在已 root 的设备上，用 GDB stub 在 IDA 中加载该库
2. 在 XOR 解密例程之后设置断点
3. 转储包含已解密密钥的内存区域
4. 用 `baksmali` 反汇编 APK 的 DEX，找到构造签名 POST 请求的 smali 文件
5. 修补 smali 以更改被签名的参数，然后用 `apktool` 重新构建并重新安装

```bash
# Decompile APK
apktool d target.apk -o target_decompiled/
# Edit smali: change signed parameter from original to desired value
# Rebuild
apktool b target_decompiled/ -o target_patched.apk
# Sign and install
```

**关键洞察：** 对于 JNI 签名：在执行期间内存转储解密后的密钥区域，然后修补 smali 来对所需参数签名——避免完整逆向原生签名算法。

**参考：** HackIT CTF 2017

---

## IBM AS/400 SAVF 文件 EBCDIC 解码（EKOPARTY 2017）

IBM AS/400 SAVF（Save File）二进制文件使用 EBCDIC 编码而非 ASCII。flag 以 take-2-skip-2 模式与填充文本交错排列。

```python
import codecs

with open('savefile.savf', 'rb') as f:
    data = f.read()

# Convert EBCDIC to ASCII
ascii_data = data.decode('cp500')  # cp500 is IBM EBCDIC International

# Filter: keep uppercase letters and underscores (flag charset)
flag_chars = [c for c in ascii_data if c.isupper() or c == '_']
# Or apply take-2-skip-2 pattern after decoding
flag = ''.join(ascii_data[i] for i in range(0, len(ascii_data), 4)
               if ascii_data[i].isupper() or ascii_data[i] == '_')
```

**关键洞察：** EBCDIC 编码是 IBM 大型机原生的编码。解码后检查字符分布，以识别交错模式。过滤大写字母和下划线是应对 CTF flag 格式的一个有效捷径。

**参考：** EKOPARTY CTF 2017

---

## Intel SGX Enclave 逆向工程（Pwn2Win 2017）

Intel SGX enclave 的 `.so` 文件暴露了一个 ECALL 分发表。由于 SGX 代码是标准的 x86-64，enclave 逻辑（包括密钥派生）用 IDA 完全可以逆向。

**工作流程：**
1. 在 `.so` 中定位 ECALL 表——一个按 ECALL 编号索引的函数指针数组
2. 用 IDA 反编译各 ECALL，以识别远程证明（remote attestation）协议
3. 使用 `sgx_crypto_wrapper` 在 Python 中手动实现该证明协议
4. 密钥派生：在 P-256 上做 ECDH，随后用 CMAC-AES-128 派生出会话密钥（SK）
5. 使用派生出的 SK 解密经 AES-128-GCM 加密的 flag 数据块

```python
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import cmac, ciphers

# ECDH: derive shared secret from server's P-256 public key
private_key = ec.generate_private_key(ec.SECP256R1())
shared_secret = private_key.exchange(ec.ECDH(), server_pub_key)

# CMAC-AES-128 key derivation (per SGX attestation spec)
c = cmac.CMAC(ciphers.algorithms.AES(b'\x00' * 16))
c.update(shared_secret[:16])
sk = c.finalize()

# Decrypt flag with AES-128-GCM using derived SK
```

**关键洞察：** 给定 enclave 度量值后，SGX 远程证明的密钥派生是确定性的——在 Python 中重新实现该协议即可恢复出相同的会话密钥。

**参考：** Pwn2Win CTF 2017

---

## Glulx 交互式小说字节码矩阵校验（PlaidCTF 2018）

**模式：** 题目是一个 Glulx 交互式小说故事（`.ulx`/`.blorb`），接收玩家输入，在 VM 内通过矩阵乘法对其进行打乱，并将结果与硬编码的向量比较。一个隐藏的 `xyzzy` 风格命令可以进入调试房间，房间的侧边出口会揭示目标向量和常量矩阵。

**工作流程：**
1. 用 `glulxd`（Glulx 工具集）反汇编，或在 `glulxe`/`git` 解释器下运行，并在每条 VM 指令处转储内存。
2. 定位矩阵常量（寻找紧邻比较例程的对齐 32 位整数）以及比较所引用的目标向量。
3. 输入隐藏命令触发调试房间——Glulx 游戏通常响应 `xyzzy`、`plugh` 或仍然出现在字典表（`.DictTable`）中的开发者动词。
4. 在 Python 中求逆该变换：`input_vec = target_vec * matrix.inverse()`，在 `Z_{2^32}` 上运算（Glulx 的整数是无符号 32 位）。

```python
from sage.all import matrix, Zmod

M = matrix(Zmod(2**32), rows)       # rows[i] = extracted matrix row
target = vector(Zmod(2**32), output)
answer = M.solve_right(target)      # required player input as 32-bit words
print(bytes(answer.list()).decode())
```

**关键洞察：** 冒险游戏 VM 总是把原始故事文本保留在字典表和对象表中——在逆向校验逻辑之前，先在字节码中 grep 开发者动词（`xyzzy`、`debug`、`god`、`plugh`）以发现隐藏房间。Glulx 校验例程通常在 32 位整数上是线性的，因此用 Sage 矩阵求逆来求解比符号执行更快。

**参考：** PlaidCTF 2018 — writeup 10019

---

## 通过 Android Smali 注入击败 LocalBroadcastManager（TAMUctf 2019）

**模式（Local News）：** APK 注册了一个 `BroadcastReceiver`，注册方式是 `LocalBroadcastManager.getInstance(this).registerReceiver(...)`，它仅在由应用自身触发时才解码 flag。外部的 `adb shell am broadcast` 会被静默丢弃，因为本地广播永远不会离开该进程：

```bash
$ adb shell cmd package query-receivers --brief -a com.tamu.ctf.START
# No receivers found
```

将注册替换为 `Context.registerReceiver` 会导致应用强制关闭（manifest 不匹配）。取而代之，克隆 `onReceive` 函数体并将其内联到 `onCreate` 中，使去混淆器（例如 Paranoid 的 `Deobfuscator$app$Debug.getString(0)`）在启动时运行，明文 flag 便会落入 `logcat`。

反编译、修补、重新构建，用调试密钥库签名、安装并抓取 logcat：

```smali
# Inside MainActivity.smali, inserted before the final return of onCreate():
const/4 v1, 0x0
invoke-static {v1}, Lio/michaelrocks/paranoid/Deobfuscator$app$Debug;->getString(I)Ljava/lang/String;
move-result-object v1
invoke-static {v1, v1}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
```

```bash
apktool d app.apk -o app
# patch MainActivity.smali ...
apktool b app -o app/dist/app.apk
jarsigner -keystore ~/.android/debug.keystore -storepass android \
  app/dist/app.apk androiddebugkey
adb install -r app/dist/app.apk
adb logcat | grep -i flag
```

**关键洞察：** 通过 `LocalBroadcastManager` 注册的接收器无法从 `adb` 调用，因此“自己发送 intent”这一显而易见的技巧会失败，而对 Paranoid 字符串做静态去混淆又很痛苦。Smali 修补可以同时绕过这两个问题：把去混淆调用移到会自动运行的路径上，并把它的输出重定向到 `Log.d()`，从而把一个仅限本地进程内的接收器变成可通过 logcat 观测的原语。

**参考：** TAMUctf 2019 — Local News，writeup 13565
