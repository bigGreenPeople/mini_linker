# Android ARM64 微型 Linker（`mini_linker`）运行与测试指南

本仓库是 [《如何从零手写一个 Android ARM64 微型 Linker？》](https://github.com/bigGreenPeople/hook_doc/blob/main/android-mini-linker.html) 的配套可编译 C 工程，演示如何在不调用系统 `dlopen()`、不登记全局 `solist` 的情况下，用精简纯 C 代码把 ARM64 `.so` 直接从内存加载运行，并在重定位期顺手劫持 `__android_log_print`。

---

## 1. 目录结构

| 文件 | 作用 |
| :--- | :--- |
| `mini_linker.h` | `MiniModule` 结构体与 `mini_dlopen_from_memory` / `mini_dlopen_file` / `mini_dlsym` / `mini_dlclose` / `mini_register_hook` 接口声明 |
| `mini_linker.c` | 微型 Linker 完整实现（ASLR 圈地、匿名映射 `PT_LOAD`、`.bss` 清零、解析 `.dynamic`、解码 `DT_RELR` / `.rela.dyn` / `.rela.plt`、刷 ARM64 I-Cache、锁 `RELRO`、`.gnu.hash` 符号查表与重定位期劫持） |
| `foo.c` / `bar.c` | 测试用目标动态库源码（编译为 `libdemo.so`，含内部调用 `bar_helper`、外部 `liblog.so` 调用、`.data` 内部指针 `g_tag`、`.bss` 变量 `g_count` 与 `.init_array` 构造函数） |
| `main.c` | 测试驱动：支持 `--mini`（自写无痕加载 + 劫持彩蛋）、`--dlopen`（系统原生 `dlopen()` 对照组）与 `--compare`（一键同屏对比 `dl_iterate_phdr` 与 `/proc/self/maps` 暴露差异） |
| `run_test.ps1` | **Windows PowerShell 一键编译 + 推送 + 真机双模式测试脚本**（自动搜索 NDK） |
| `build.sh` | macOS / Linux 一键编译脚本 |

---

## 2. 环境要求

1. **Android NDK**（建议 NDK r25+，用于验证现代 `DT_RELR` 压缩重定位；本机实测版本：`25.1.8937393`）
2. **ADB**（已安装且 `adb devices` 能识别设备）
3. **一台 ARM64 (`arm64-v8a`) Android 真机或模拟器**（无需 Root，直接在 `/data/local/tmp` 运行）

---

## 3. 快速一键运行（推荐）

### 方式 A：Windows（PowerShell 一键编译 + 真机测试）

先确认手机已通过 USB 连接并开启 USB 调试：

```powershell
git clone https://github.com/bigGreenPeople/mini_linker.git
cd mini_linker
.\run_test.ps1
```

如果 NDK 不在默认路径，可手动指定 `-NdkBin` 参数：

```powershell
.\run_test.ps1 -NdkBin "D:\sdk\ndk\25.1.8937393\toolchains\llvm\prebuilt\windows-x86_64\bin" -Api 31
```

测试完成后如需自动清理手机上的 `/data/local/tmp/mini_linker_test`：

```powershell
.\run_test.ps1 -CleanDevice
```

### 方式 B：macOS / Linux（Bash 手动编译 + 测试）

```bash
git clone https://github.com/bigGreenPeople/mini_linker.git
cd mini_linker
export NDK_TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"

# 1. 编译标准测试库 libdemo.so
"$NDK_TOOLCHAIN/aarch64-linux-android31-clang" -fPIC -shared -O2 foo.c bar.c -llog -o build/libdemo.so

# 2. 编译开启 DT_RELR 压缩重定位的测试库 libdemo_relr.so
"$NDK_TOOLCHAIN/aarch64-linux-android31-clang" -fPIC -shared -O2 -Wl,--pack-dyn-relocs=relr foo.c bar.c -llog -o build/libdemo_relr.so

# 3. 编译微型 Linker 测试主程序
"$NDK_TOOLCHAIN/aarch64-linux-android31-clang" -O2 main.c mini_linker.c -ldl -o build/mini_linker_demo

# 4. 推送至手机并运行对比测试（支持 --mini / --dlopen / --compare）
adb shell "mkdir -p /data/local/tmp/mini_linker_test"
adb push build/libdemo.so build/libdemo_relr.so build/mini_linker_demo /data/local/tmp/mini_linker_test/
adb shell "cd /data/local/tmp/mini_linker_test && chmod +x mini_linker_demo && ./mini_linker_demo --compare ./libdemo.so && ./mini_linker_demo --mini ./libdemo_relr.so"
```

> 单独运行对照组命令：
> - `./mini_linker_demo --mini ./libdemo.so`（默认：自写微型 Linker 无痕加载）
> - `./mini_linker_demo --dlopen ./libdemo.so`（对照：Android 系统原生 `dlopen()` 加载）
> - `./mini_linker_demo --compare ./libdemo.so`（同屏依次跑完两种模式并输出对比汇总表）

---

## 4. 预期测试结果（支持 `--mini` / `--dlopen` / `--compare` 同屏对照）

`./mini_linker_demo --compare ./libdemo.so` 会先运行自写 `mini_dlopen_file()` 并卸载干净，再运行系统原生 `dlopen()` 作为对照组，并输出直观对比表：

```text
[模式 A：自写 mini_dlopen_file() 纯内存无痕加载]
=== 0. 注册重定位期劫持彩蛋：__android_log_print -> my_hooked_log_print ===
=== 1. 使用 mini_dlopen_file() 加载 ./libdemo.so ===
[libdemo.so ctor] .init_array executed! g_count=100, g_tag=MiniDemo
load_bias = 0x7cf1e10000, map_size = 0x4000

=== 2. 使用自写 mini_dlsym() 查找 demo_add 并调用 ===
[🎯 彩蛋劫持命中!] 原函数=0x7a5f228a44 | prio=4 | tag="MiniDemo" | msg="demo_add(5) -> t=10, g_count=100"
demo_add(5) = 20 (期望 20)

=== 3. 验证 linker64 solist 与 /proc/self/maps 是否可见 ===
1) dl_iterate_phdr 查到 libdemo.so ? => NO (彻底隐身于 linker64 全局 solist!)
2) /proc/self/maps 查到 libdemo.so ? => NO (无文件路径映射，纯匿名内存!)

=== 4. mini_dlclose() 回收完毕 ===

--------------------------------------------------------------------

[模式 B：系统原生 dlopen() 标准加载（对照组）]
=== 1. 使用系统 dlopen("./libdemo.so", RTLD_NOW) 加载 ===
[libdemo.so ctor] .init_array executed! g_count=100, g_tag=MiniDemo
...
1) dl_iterate_phdr 查到 libdemo.so ? => YES (已暴露! name="/data/local/tmp/mini_linker_test/libdemo.so", base=0x...)
2) /proc/self/maps 查到 libdemo.so ? => YES (暴露 4 条映射! 首条: ...)

==================== 对比汇总 (libdemo.so) ====================
检测项                   | 自写 mini_dlopen       | 系统原生 dlopen
-------------------------+------------------------+------------------------
demo_add(5) 返回值       | 20                     | 20
重定位期日志劫持         | 命中 (已拦截)          | 未拦截 (原生 liblog)
dl_iterate_phdr (solist) | NO (彻底隐身)          | YES (已暴露)
/proc/self/maps 文件路径 | NO (纯匿名内存)        | YES (文件映射暴露)
===============================================================
```

| 验证项 | 预期现象 | 验证了哪部分代码？ |
| :--- | :--- | :--- |
| ① 构造函数触发 | 打印 `[libdemo.so ctor] .init_array executed! g_count=100, g_tag=MiniDemo` | `.init_array` 指针修正、`DT_RELR`/`.rela.dyn`（`r_addend`）修正 `g_tag`、`.bss` 清零与构造调用 |
| ② 符号查找成功 | `mini_dlsym(mod, "demo_add")` 返回非空并顺利执行 | 自写 `.gnu.hash` O(1) 符号查找与 ARM64 `__builtin___clear_cache` |
| ③ 业务计算正确 | `demo_add(5) = 20` | 内部函数 `bar_helper(5)` 调用 + `.data` 变量 `g_base=10` 读取 |
| ④ 彩蛋劫持命中 | `--mini` 拦截并打印 `tag` 与 `msg`；`--dlopen` 走原生 `liblog.so` | `resolve_symbol()` 重定位期拦截 `.rela.plt` 并保留原函数指针 |
| ⑤ `solist` &amp; `maps` 对比 | `--mini` 两项均为 `NO`；`--dlopen` 两项均为 `YES` | 纯内存匿名映射、绕过系统 `dlopen()` 与全局 `solist` 账本 |

> **名词速记（`r_addend` 与 `REL / RELA / RELR`）**：`Elf64_Rela.r_addend` 是重定位计算时的**加数/偏移补偿值**——对 `RELATIVE` 它是目标在 `.so` 内的相对偏移（如 `g_tag` 指向 `"MiniDemo"` 的 `.rodata` 偏移）；对 `ABS64/GLOB_DAT` 它是相对符号首地址的字节偏移（如 `&g_arr[3]` 的 `+12`）；对 `JUMP_SLOT` 通常为 `0`。32 位 `REL` 无该字段（加数藏于原内存值），64 位 `RELA` 显式携带它，Android 现代 `RELR` 则将其藏回原内存值并用位图极限压缩。

---

## 5. 进阶自检命令（用 `llvm-readelf` 核对编译产物）

想亲眼核对生成的 `.so` 里到底有没有 `PT_LOAD`、`PT_DYNAMIC`、`.rela.plt` 与 `DT_RELR`，可在电脑上运行：

```powershell
$readelf = "D:\sdk\ndk\25.1.8937393\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe"

# 1. 查看 Program Header Table (执行视图 4×PT_LOAD / PT_DYNAMIC / PT_GNU_RELRO)
& $readelf -l build\libdemo.so

# 2. 查看 .dynamic 总导航台（对比普通版 vs RELR 版里的 DT_RELR）
& $readelf -d build\libdemo_relr.so

# 3. 查看 .rela.dyn 与 .rela.plt 全部重定位条目
& $readelf -r build\libdemo.so
```

---

## 6. 清理与常见排错

* **清理手机上的临时测试目录**：
  ```powershell
  adb shell "rm -rf /data/local/tmp/mini_linker_test"
  ```
* **`adb devices` 看不到设备**：检查数据线是否支持传输、手机开发者选项是否开启“USB 调试”并点击“允许 USB 调试”。
* **报错 `Permission denied`**：Android 10+ 的 `/sdcard` 目录禁止执行二进制，务必推送到 `/data/local/tmp/` 并执行 `chmod +x mini_linker_demo`。
* **关闭彩蛋观察原生 `logcat` 输出**：注释掉 `main.c` 中的 `mini_register_hook(...)` 一行重新编译运行，再执行 `adb logcat -s MiniDemo` 即可看到 `libdemo.so` 原生调用系统 `liblog.so` 打印的日志。
