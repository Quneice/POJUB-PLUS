# CTF 逆向 - 特定平台逆向

macOS/iOS、嵌入式/IoT 固件、内核驱动、汽车以及游戏引擎逆向工程。

## 目录
- [macOS / iOS 逆向](#macos--ios-reversing)
  - [Mach-O 二进制格式](#mach-o-binary-format)
  - [代码签名与 Entitlements](#code-signing--entitlements)
  - [Objective-C 运行时 RE](#objective-c-runtime-re)
  - [Swift 二进制逆向](#swift-binary-reversing)
  - [iOS 应用分析](#ios-app-analysis)
  - [dyld / 动态链接](#dyld--dynamic-linking)
- [嵌入式 / IoT 固件 RE](#embedded--iot-firmware-re)
  - [固件提取](#firmware-extraction)
  - [固件解包](#firmware-unpacking)
  - [特定架构笔记](#architecture-specific-notes)
  - [RTOS 分析](#rtos-analysis)
- [内核驱动逆向](#kernel-driver-reversing)
  - [Linux 内核模块](#linux-kernel-modules)
  - [eBPF 程序](#ebpf-programs)
  - [Windows 内核驱动](#windows-kernel-drivers)
- [游戏引擎逆向](#game-engine-reversing)
  - [Unreal Engine](#unreal-engine)
  - [Unity（IL2CPP 之外）](#unity-beyond-il2cpp)
  - [反作弊分析](#anti-cheat-analysis)
  - [Lua 脚本游戏](#lua-scripted-games)
- [汽车 / CAN 总线 RE](#automotive--can-bus-re)
- [通过 GLIBC 符号版本修补执行 RISC-V QEMU（Pwn2Win 2018）](#risc-v-qemu-execution-with-glibc-symbol-version-patching-pwn2win-2018)
- [将 APK 证书 SHA-256 作为 AES 密钥（ASIS Finals 2018）](#apk-certificate-sha-256-as-aes-key-asis-finals-2018)
- [Moxie ISA 自定义 Opcode 发现（SECCON 2018）](#moxie-isa-custom-opcode-discovery-seccon-2018)
- [Unity APK Assembly-CSharp.dll 运行时修补（SECCON 2018）](#unity-apk-assembly-csharpdll-runtime-patch-seccon-2018)
- [使用 Il2CppDumper 进行 Unity IL2CPP 元数据恢复（SECCON 2018）](#il2cppdumper-for-unity-il2cpp-metadata-recovery-seccon-2018)

---

## macOS / iOS 逆向

### Mach-O 二进制格式

```bash
# File identification
file binary                    # "Mach-O 64-bit executable arm64" or "x86_64"
otool -l binary               # Load commands (segments, dylibs, entry point)
otool -L binary               # Linked dynamic libraries

# Universal (fat) binaries — multiple architectures in one file
lipo -info universal_binary    # List architectures
lipo universal_binary -thin arm64 -output binary_arm64  # Extract one arch

# Segments and sections
otool -l binary | grep -A5 "segment\|section"
# Key segments: __TEXT (code), __DATA (globals), __LINKEDIT (symbols)
# Key sections: __text (instructions), __cstring (C strings), __objc_methname
```

**关键 Mach-O 概念：**
- Load command 驱动动态链接器（`dyld`）
- `LC_MAIN` → 入口点（取代 `LC_UNIXTHREAD`）
- `LC_LOAD_DYLIB` → 共享库依赖
- `LC_CODE_SIGNATURE` → 代码签名 blob
- `__DATA_CONST.__got` → 全局偏移表
- `__DATA.__la_symbol_ptr` → 延迟符号指针（类似 PLT）

### 代码签名与 Entitlements

```bash
# Check code signature
codesign -dvvv binary
codesign --verify binary

# Extract entitlements (capability permissions)
codesign -d --entitlements - binary
# Key entitlements: com.apple.security.app-sandbox, com.apple.security.network.client

# Remove code signature (for patching)
codesign --remove-signature binary

# Re-sign (ad-hoc, for testing)
codesign -f -s - binary
```

**CTF 相关性：** 修补后的二进制需要重新签名才能在 macOS 上运行。Ad-hoc 签名（`-s -`）可用于本地测试。

### Objective-C 运行时 RE

```bash
# Dump Objective-C class info
class-dump binary > classes.h
# Shows: @interface, @protocol, method signatures with types

# Runtime inspection with lldb
(lldb) expression -l objc -O -- [NSClassFromString(@"ClassName") new]
(lldb) expression -l objc -O -- [[ClassName alloc] init]

# Method swizzling detection (anti-tamper)
# Look for: method_exchangeImplementations, class_replaceMethod
```

**反汇编中的 Objective-C：**
```text
# objc_msgSend(receiver, selector, ...) is THE dispatch mechanism
# RDI = self (receiver), RSI = selector (char* method name)

# In Ghidra/IDA, look for:
objc_msgSend(obj, "checkPassword:", input)
# Selector strings are in __objc_methname section
# Cross-reference selectors to find implementations
```

**class-dump 替代工具：**
- `dsdump` — 更快，支持 Swift + Objective-C
- `otool -oV binary` — 转储 Objective-C 段
- Ghidra：在 Analysis Options 中启用 "Objective-C" 分析器

### Swift 二进制逆向

```bash
# Detect Swift
strings binary | grep "swift"
otool -l binary | grep "swift"   # __swift5_* sections

# Swift demangling
swift demangle 's14MyApp0A8ClassC10checkInput6resultSbSS_tF'
# → MyApp.MyAppClass.checkInput(result: String) -> Bool

# xcrun swift-demangle < mangled_names.txt
```

**反汇编中的 Swift：**
```text
# Swift uses value witness tables (VWT) for type operations
# Protocol witness tables (PWT) for dynamic dispatch (like vtables)

# Key runtime functions to watch:
swift_allocObject          → heap allocation
swift_release             → reference count decrement
swift_bridgeObjectRetain  → bridged (ObjC ↔ Swift) retain
swift_once                → lazy initialization (like dispatch_once)

# String layout:
# Small strings (≤15 bytes): inline in 16-byte buffer, tagged pointer
# Large strings: heap-allocated, pointer + length + flags

# Array<T>: pointer to ContiguousArrayStorage (header + elements)
# Dictionary<K,V>: hash table with open addressing
```

**Ghidra 处理 Swift：** 启用 "Swift" 语言模块。Swift 元数据节（`__swift5_types`、`__swift5_proto`）包含 Ghidra 可以解析的类型描述符。

### iOS 应用分析

```bash
# Extract IPA (iOS app package)
unzip app.ipa -d extracted/
ls extracted/Payload/*.app/

# Check if encrypted (App Store encryption / FairPlay DRM)
otool -l extracted/Payload/*.app/binary | grep -A4 "LC_ENCRYPTION_INFO"
# cryptid = 1 means encrypted, 0 means decrypted

# Decrypt with frida-ios-dump (requires jailbroken device)
# Or use Clutch / bfdecrypt on device
frida-ios-dump -H jailbroken_ip -p 22 "App Name"

# Analyze decrypted binary
class-dump decrypted_binary > headers.h
```

**越狱检测与绕过：**
```javascript
// Common jailbreak checks:
// 1. Check for Cydia/Sileo
// 2. Check /private/var/lib/apt
// 3. fork() succeeds (sandboxed apps can't fork)
// 4. Open /etc/apt, /bin/sh with write
// 5. Check for substrate/substitute libraries

// Frida bypass:
var paths = ["/Applications/Cydia.app", "/bin/sh", "/etc/apt",
             "/private/var/lib/apt", "/usr/bin/ssh"];
Interceptor.attach(Module.findExportByName(null, "access"), {
    onEnter(args) {
        this.path = Memory.readUtf8String(args[0]);
    },
    onLeave(retval) {
        if (paths.some(p => this.path && this.path.includes(p))) {
            retval.replace(-1);  // File not found
        }
    }
});
```

### dyld / 动态链接

```bash
# DYLD environment variables (for analysis, blocked in hardened runtime)
DYLD_PRINT_LIBRARIES=1 ./binary       # Print loaded dylibs
DYLD_INSERT_LIBRARIES=hook.dylib ./binary  # Inject dylib (like LD_PRELOAD)
# Note: SIP (System Integrity Protection) blocks this for system binaries

# Inspect dyld shared cache (contains all system frameworks)
dyld_shared_cache_util -list /System/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e
```

---

## 嵌入式 / IoT 固件 RE

### 固件提取

```bash
# binwalk — firmware analysis and extraction
binwalk firmware.bin                        # Identify embedded filesystems, compressed data
binwalk -e firmware.bin                     # Extract all identified components
binwalk -Me firmware.bin                    # Recursive extraction (matryoshka)
binwalk --dd='.*' firmware.bin              # Extract everything raw

# Manual extraction by signature
strings firmware.bin | head -50             # Look for version strings, filesystem markers
hexdump -C firmware.bin | grep "hsqs"       # SquashFS magic
hexdump -C firmware.bin | grep "UBI#"       # UBI magic
```

**硬件提取方法（物理接触）：**
```text
UART:  Serial console — often gives root shell or bootloader access
       Tools: USB-UART adapter, baudrate detection (usually 115200)
       Identify: 4 pins (GND, TX, RX, VCC), use multimeter

JTAG:  Direct CPU debug — read/write flash, halt CPU, set breakpoints
       Tools: OpenOCD, J-Link, Bus Pirate
       Identify: 10/14/20-pin header, use JTAGulator for auto-detection

SPI Flash: Direct chip read — dump entire firmware
           Tools: flashrom, CH341A programmer
           Identify: 8-pin SOIC chip (Winbond, Macronix, etc.)

eMMC:  Embedded MMC — common in routers, phones
       Tools: eMMC reader, direct solder to test pads
```

### 固件解包

```bash
# SquashFS (most common in routers)
unsquashfs -d output/ squashfs-root.sqfs
# If custom compression: try different compressors (-comp xz|lzma|lzo|gzip)

# JFFS2
jefferson -d output/ jffs2.img

# UBI/UBIFS
ubireader_extract_images firmware.ubi
ubireader_extract_files ubifs.img

# CPIO (initramfs)
cpio -idv < initramfs.cpio

# Device tree blob
dtc -I dtb -O dts -o output.dts device_tree.dtb

# Kernel extraction
binwalk -e firmware.bin
# Look for: zImage, uImage, vmlinux
# Extract vmlinux from compressed: vmlinux-to-elf tool
```

### 特定架构笔记

**ARM（IoT 中最常见）：**
```bash
# Cross-toolchain
apt install gcc-arm-linux-gnueabihf gdb-multiarch

# QEMU emulation
qemu-arm -L /usr/arm-linux-gnueabihf/ ./arm_binary
qemu-arm -g 1234 ./arm_binary    # Start GDB server on port 1234
gdb-multiarch -ex 'target remote :1234' ./arm_binary

# ARM vs Thumb: ARM instructions are 4 bytes, Thumb are 2 bytes
# LSB of function pointer indicates mode: 0=ARM, 1=Thumb
# Ghidra: Right-click → Processor Options → ARM/Thumb mode
```

**ARM64/AArch64：** 关于 AArch64 调用约定、ROP gadget 和 qemu-aarch64-static 模拟，请参阅 [platforms-hardware.md](platforms-hardware.md#arm64aarch64-reversing-and-exploitation)。

**MIPS（路由器、嵌入式）：**
```bash
# Big-endian vs little-endian — check ELF header or file command
file binary    # "MIPS, MIPS32 rel2 (MIPS-II), big-endian" or "little-endian"

# Emulation
qemu-mips -L /usr/mips-linux-gnu/ ./mips_binary         # Big-endian
qemu-mipsel -L /usr/mipsel-linux-gnu/ ./mipsel_binary   # Little-endian

# Key MIPS patterns:
# Branch delay slots — instruction AFTER branch always executes
# $gp (global pointer) — used for PIC, points to .got
# lui + addiu pair — loads 32-bit constant (upper 16 + lower 16)
```

**RISC-V：** 关于 Capstone 反汇编，请参阅主 [tools.md](tools.md#risc-v-binary-analysis-ehax-2026)；关于高级扩展与调试，请参阅 [platforms-hardware.md](platforms-hardware.md#risc-v-advanced)。

### RTOS 分析

```text
FreeRTOS:
  - Tasks (like threads): xTaskCreate → function pointer + stack
  - Strings: "IDLE", "Tmr Svc", task names
  - xQueueSend/xQueueReceive → inter-task communication
  - Look for vTaskDelay() for timing, xSemaphoreTake() for sync

Zephyr:
  - k_thread_create → kernel thread creation
  - k_msgq_put/k_msgq_get → message queues
  - CONFIG_* symbols reveal kernel configuration

Bare metal (no OS):
  - Interrupt vector table at address 0x0 or 0x08000000 (STM32)
  - main loop pattern: while(1) { read_input(); process(); output(); }
  - Peripheral registers at memory-mapped addresses (check datasheet)
```

---

## 内核驱动逆向

### Linux 内核模块

```bash
# Identify kernel module
file module.ko                      # "ELF 64-bit LSB relocatable"
modinfo module.ko                   # Module info (description, author, license)

# List module symbols
nm module.ko | grep -v " U "       # Exported symbols

# Strings for quick recon
strings module.ko | grep -i "flag\|secret\|ioctl\|device"

# Find ioctl handler
# Key pattern: .unlocked_ioctl = my_ioctl_handler in file_operations struct
# In Ghidra: find struct with function pointers, identify by position

# Load in Ghidra
# Language: x86:LE:64:default
# Base address: doesn't matter for .ko (relocatable)
# Look for init_module / cleanup_module entry points
```

**常见内核模块 CTF 模式：**
```c
// Device creation (creates /dev/challenge)
alloc_chrdev_region(&dev, 0, 1, "challenge");
cdev_init(&cdev, &fops);

// ioctl handler (main interface)
long my_ioctl(struct file *f, unsigned int cmd, unsigned long arg) {
    switch (cmd) {
        case CUSTOM_CMD_1: /* operation */ break;
        case CUSTOM_CMD_2: /* operation */ break;
    }
}

// copy_from_user / copy_to_user — data transfer with userspace
copy_from_user(kernel_buf, (void __user *)arg, size);
copy_to_user((void __user *)arg, kernel_buf, size);
```

**调试内核模块：**
```bash
# QEMU + GDB for kernel debugging
qemu-system-x86_64 -kernel bzImage -initrd initrd.cpio -s -S \
  -append "console=ttyS0 nokaslr" -nographic

# In another terminal
gdb vmlinux
(gdb) target remote :1234
(gdb) lx-symbols           # Load module symbols (requires scripts)
(gdb) add-symbol-file module.ko 0x<loaded_address>
```

### eBPF 程序

```bash
# Dump eBPF programs from running system
bpftool prog list
bpftool prog dump xlated id <N>    # Disassemble
bpftool prog dump jited id <N>     # JIT'd machine code

# eBPF bytecode analysis
# eBPF has 11 registers (r0-r10), 64-bit
# r0 = return value, r1-r5 = arguments, r10 = frame pointer
# Instructions are 8 bytes each

# Disassemble .o file containing eBPF
llvm-objdump -d ebpf_prog.o

# Key eBPF patterns:
# bpf_map_lookup_elem → read from map
# bpf_map_update_elem → write to map
# bpf_probe_read → read kernel memory
# bpf_trace_printk → debug output
```

### Windows 内核驱动

```bash
# .sys files are PE format — load in IDA/Ghidra as normal PE
# Entry point: DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)

# Key patterns:
# IoCreateDevice → creates device object
# IRP_MJ_DEVICE_CONTROL → ioctl handler
# MmMapIoSpace → memory-mapped I/O
# ObReferenceObjectByHandle → get kernel object from handle
# ZwCreateFile/ZwReadFile → kernel-mode file operations
```

---

## 游戏引擎逆向

### Unreal Engine

```bash
# Pak file extraction
# UnrealPakTool or quickbms with unreal_tournament_4.bms
unrealpak.exe extract GameName.pak -output extracted/

# UE4/UE5 asset formats:
# .uasset — serialized UObject (meshes, textures, blueprints)
# .umap — level/map data
# .ushaderbytecode — compiled shader
# FModel (https://fmodel.app/) — GUI asset viewer/extractor
```

**蓝图逆向：**
```text
Blueprints compile to bytecode in .uasset files.
- UAssetGUI / FModel to browse Blueprint assets
- Kismet bytecode → visual scripting logic
- Look for: K2_SetTimer, DoOnce, Branch, Custom Events
- Flag logic often in Blueprint event graphs, not C++
```

**UE4/UE5 C++ 逆向：**
```bash
# Key engine classes:
# UObject → base class for everything
# AActor → entities in the world
# UGameInstance → game state
# APlayerController → player input handling

# Reflection system — UCLASS(), UPROPERTY(), UFUNCTION() macros
# Generates metadata accessible at runtime
# In Ghidra: look for UClass::StaticClass() calls → type identification

# String handling: FString (UTF-16), FName (hashed identifier), FText (localized)
# In memory: FString = {TCHAR* Data, int32 ArrayNum, int32 ArrayMax}
```

### Unity（IL2CPP 之外）

IL2CPP 基础请参阅 [languages.md](languages.md#unity-il2cpp-games)。

**基于 Mono 的 Unity（非 IL2CPP）：**
```bash
# Managed assemblies in Data/Managed/ directory
# Assembly-CSharp.dll contains game logic
dnspy Assembly-CSharp.dll       # Full decompilation + debugging
ilspy Assembly-CSharp.dll       # Decompilation only

# Common Unity patterns:
# MonoBehaviour.Start() → initialization
# MonoBehaviour.Update() → per-frame logic
# PlayerPrefs.GetString("key") → stored data
# SceneManager.LoadScene("level") → scene transitions
```

**Unity 资源提取：**
```bash
# AssetStudio — extract textures, models, audio, scripts
# AssetRipper — comprehensive Unity asset extraction
# UABE (Unity Asset Bundle Extractor) — low-level asset editing

# Search for flags in:
# - Text assets (.txt, .json)
# - TextMesh / UI Text components
# - Shader source code
# - ScriptableObject assets
# - PlayerPrefs save files
```

### 反作弊分析

```text
For CTF challenges involving game anti-cheat:

EasyAntiCheat (EAC):
- Kernel driver (EasyAntiCheat_EOS.sys)
- User-mode module injected into game
- Integrity checks on game memory
- Bypass: kernel-level memory R/W (for research only)

BattlEye:
- BEService.exe → BEClient.dll injected
- Communication via encrypted channel
- Screenshot capture, process scanning
- Module: BEClient2.dll

Valve Anti-Cheat (VAC):
- User-mode only (no kernel driver)
- Module hashing, memory scanning
- Network-based detection (server-side)
- Delayed bans (not immediate)

CTF approach:
1. Identify which anti-cheat (strings, loaded modules)
2. For CTF: usually need to bypass specific check, not full anti-cheat
3. Memory patching: find game state in memory, modify values
4. Save file manipulation: often easier than runtime cheating
```

### Lua 脚本游戏

```bash
# Many games embed Lua for scripting
# Look for: lua51.dll, luajit.dll, .lua files in assets

# Luac bytecode decompilation
luadec bytecode.luac > decompiled.lua      # Lua 5.1-5.3
unluac bytecode.luac > decompiled.lua      # Alternative

# LuaJIT bytecode
luajit -bl bytecode.lua                     # Disassemble
# ljd (LuaJIT decompiler): python3 ljd bytecode.lua

# Embedded Lua: strings binary | grep "lua_\|luaL_\|LUA_"
# Hook lua_pcall to intercept script execution
```

---

## 汽车 / CAN 总线 RE

```bash
# CAN bus interface setup
sudo ip link set can0 type can bitrate 500000
sudo ip link set up can0

# Capture CAN traffic
candump can0                               # Live capture
candump -l can0                            # Log to file
cansniffer can0                            # Filter/highlight changes

# Replay CAN messages
canplayer -I logfile.log can0
cansend can0 7DF#0201000000000000          # Send single frame (OBD-II request)

# UDS (Unified Diagnostic Services) — common in automotive CTF
# Service 0x27: Security Access (seed-key authentication)
# Service 0x2E: Write Data By Identifier
# Service 0x31: Routine Control

# Decode CAN frames
# ID: 11-bit or 29-bit identifier
# DLC: Data Length Code (0-8 bytes)
# Data: up to 8 bytes payload
```

**CTF 汽车模式：**
- Seed-key 绕过：从 ECU 固件逆向密钥派生算法
- CAN 消息重放：捕获合法命令，重放以解锁功能
- 通过 UDS/KWP2000 从 ECU 提取固件

---

## 通过 GLIBC 符号版本修补执行 RISC-V QEMU（Pwn2Win 2018）

**模式：** 挑战二进制面向一个本地不可用的 RISC-V Debian 环境。提取 Debian 的 libc6 和动态链接器，然后在十六进制编辑器中修补二进制所需的 GLIBC 符号版本（例如 `GLIBC_2.25` → `GLIBC_2.27`），使可用的 libc 能为其提供服务。使用 `qemu-riscv64 -L <sysroot>` 运行。

```bash
ar x libc6_2.27-5_riscv64.deb && tar xf data.tar.xz
sed 's@GLIBC_2.25@GLIBC_2.27@g' -i binary
# Patch the symbol version hash too
objdump -p binary   # note old hash
# replace bytes with xxd / hexedit
qemu-riscv64 -L ./sysroot ./binary
```

**关键洞察：** `ld.so` 符号版本化由每个符号旁边的哈希标识符强制实施。同时修补字符串及其哈希即可绕过检查，而无需重建 libc；`objdump -p` 会显示要覆盖的哈希槽。

**参考：** Pwn2Win CTF 2018 — Too Slow，writeup 12501+

---

## 将 APK 证书 SHA-256 作为 AES 密钥（ASIS Finals 2018）

**模式：** Android 应用从 `SHA-256(packageInfo.signatures[0].toByteArray())` 派生其 AES 密钥，截断为 16 字节。由于签名证书嵌入在 APK 中，该密钥可以离线恢复 — 无需逆向原生代码。

```python
from hashlib import sha256
import base64, zipfile

cert = zipfile.ZipFile('app.apk').read('META-INF/CERT.RSA')
key  = base64.b64encode(sha256(cert).digest())[:16]
# Decrypt config resources with AES-ECB using this key
```

**关键洞察：** "从公开指纹得到确定性密钥" 是一种反复出现的 Android 反模式。审计 `getSignature`、`getPackageInfo` 以及 MessageDigest 的用法是否属于这种形态；修复方法是在服务器端存储真正的秘密。

**参考：** ASIS CTF Finals 2018 — Gunshop，writeup 12420

---

## Moxie ISA 自定义 Opcode 发现（SECCON 2018）

**模式：** 二进制是为 Moxie（一种冷门 CPU 架构）编译的。对 ELF 运行 `strings` 会显示一个帮助横幅，其中声明了自定义 opcode `SETRSEED (0x16)` 和 `GETRAND (0x17)`，并带有非标准的 xorshift32 实现。在 Python 中模拟这些 opcode 以恢复 PRNG 流，然后将密文与该序列 XOR。

```python
def xorshift32(s):
    s ^= (s << 13) & 0xffffffff
    s ^= (s >> 17)
    s ^= (s << 15) & 0xffffffff     # Note: *not* standard (<< 5)
    return s & 0xffffffff
```

**关键洞察：** 冷门 ISA 常常依赖小型的自定义扩展来内联实现密码学。在二进制中 grep 人类可读的 opcode 文档；它经常被留在帮助文本中供挑战作者自己调试。

**参考：** SECCON 2018 — Special Instructions，writeup 12001

---

## Unity APK Assembly-CSharp.dll 运行时修补（SECCON 2018）

**模式：** Unity 游戏将编译后的 C# 游戏逻辑放在 `assets/bin/Data/Managed/Assembly-CSharp.dll` 中。使用 dnSpy/ILSpy 反编译，修改 `Update()` 或 `Start()` 方法（例如移除隐藏 flag 的旋转动画），重新编译，用 `apktool` 重新打包 APK，用 `jarsigner` 重新签名，然后安装到模拟器。

```bash
apktool d game.apk -o game_src
# Replace game_src/assets/bin/Data/Managed/Assembly-CSharp.dll with patched version
apktool b game_src -o patched.apk
jarsigner -keystore debug.keystore -storepass android patched.apk androiddebugkey
adb install -r patched.apk
```

**关键洞察：** 一旦打开 DLL，Unity 游戏"只是 C#"而已。任何以错误角度渲染或被覆盖层遮挡的隐藏 flag，都可以通过删除动画代码来暴露。

**参考：** SECCON 2018 — block，writeup 12001

---

## 使用 Il2CppDumper 进行 Unity IL2CPP 元数据恢复（SECCON 2018）

**模式：** 现代 Unity 游戏编译为 IL2CPP（原生代码加元数据），而不是随附 `Assembly-CSharp.dll`。使用 `Il2CppDumper` 处理 `libil2cpp.so` 以及 `assets/bin/Data/Managed/Metadata/global-metadata.dat` 以恢复伪 C#，然后在输出中 grep 端点字符串、API 路径或密码学常量。

```bash
Il2CppDumper libil2cpp.so global-metadata.dat out/
grep -r "https://" out/  # find hardcoded endpoints
```

**关键洞察：** IL2CPP 看起来很晦涩，但元数据文件携带每个类型名、方法名和字符串字面量。这足以在完全不需要接触原生反汇编的情况下逆 CTF 级别的逻辑。

**参考：** SECCON 2018 — shooter，writeup 12001
