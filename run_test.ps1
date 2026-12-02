param(
    [string]$NdkBin = "",
    [int]$Api = 31,
    [switch]$CleanDevice
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildDir  = Join-Path $ScriptDir "build"
$RemoteDir = "/data/local/tmp/mini_linker_test"

# 1. 自动查找 Android NDK LLVM 工具链目录
if (-not $NdkBin) {
    $candidates = @(
        $env:ANDROID_NDK_HOME,
        $env:ANDROID_NDK_ROOT,
        (Join-Path $env:ANDROID_HOME "ndk"),
        (Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk"),
        "D:\sdk\ndk",
        "C:\Android\Sdk\ndk"
    )
    foreach ($root in $candidates) {
        if ($root -and (Test-Path $root)) {
            $found = Get-ChildItem -Path $root -Filter "aarch64-linux-android$Api-clang.cmd" -Recurse -ErrorAction SilentlyContinue |
                     Sort-Object FullName -Descending | Select-Object -First 1
            if (-not $found) {
                $found = Get-ChildItem -Path $root -Filter "aarch64-linux-android*-clang.cmd" -Recurse -ErrorAction SilentlyContinue |
                         Sort-Object FullName -Descending | Select-Object -First 1
            }
            if ($found) {
                $NdkBin = $found.DirectoryName
                break
            }
        }
    }
}

if (-not $NdkBin -or -not (Test-Path $NdkBin)) {
    throw "未找到 Android NDK 工具链目录，请通过 -NdkBin 指定（例如 D:\sdk\ndk\25.1.8937393\toolchains\llvm\prebuilt\windows-x86_64\bin）"
}

$Cc = Join-Path $NdkBin "aarch64-linux-android$Api-clang.cmd"
if (-not (Test-Path $Cc)) {
    $Cc = (Get-ChildItem -Path $NdkBin -Filter "aarch64-linux-android*-clang.cmd" | Sort-Object Name -Descending | Select-Object -First 1).FullName
}
$Readelf = Join-Path $NdkBin "llvm-readelf.exe"

Write-Host "[INFO] 使用编译器: $Cc" -ForegroundColor Cyan

# 2. 检查 ADB 设备连接
$devOut = (adb devices) -join "`n"
if ($devOut -notmatch "(?m)\S+\s+device\r?$") {
    throw "未检测到已连接的 Android 设备，请先运行 adb devices 确认连接。"
}
$abi = (adb shell getprop ro.product.cpu.abi).Trim()
if ($abi -ne "arm64-v8a") {
    Write-Warning "当前设备 ABI 为 $abi（本示例面向 arm64-v8a）"
}

# 3. 交叉编译：标准 libdemo.so + DT_RELR 版 libdemo_relr.so + mini_linker_demo
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

Write-Host "`n[1/4] 编译标准测试库 libdemo.so..." -ForegroundColor Yellow
& $Cc -fPIC -shared -O2 -Wall -Wextra (Join-Path $ScriptDir "foo.c") (Join-Path $ScriptDir "bar.c") -llog -o (Join-Path $BuildDir "libdemo.so")
if ($LASTEXITCODE -ne 0) { throw "libdemo.so 编译失败" }

Write-Host "[2/4] 编译 DT_RELR 压缩重定位测试库 libdemo_relr.so..." -ForegroundColor Yellow
& $Cc -fPIC -shared -O2 -Wall -Wextra "-Wl,--pack-dyn-relocs=relr" (Join-Path $ScriptDir "foo.c") (Join-Path $ScriptDir "bar.c") -llog -o (Join-Path $BuildDir "libdemo_relr.so")
if ($LASTEXITCODE -ne 0) { throw "libdemo_relr.so 编译失败" }

Write-Host "[3/4] 编译微型 Linker 主程序 mini_linker_demo..." -ForegroundColor Yellow
& $Cc -O2 -Wall -Wextra (Join-Path $ScriptDir "main.c") (Join-Path $ScriptDir "mini_linker.c") -ldl -o (Join-Path $BuildDir "mini_linker_demo")
if ($LASTEXITCODE -ne 0) { throw "mini_linker_demo 编译失败" }

if (Test-Path $Readelf) {
    Write-Host "`n[检查] libdemo_relr.so 中的 RELR / RELA / JMPREL 条目:" -ForegroundColor Cyan
    & $Readelf -d (Join-Path $BuildDir "libdemo_relr.so") | Select-String "RELR|RELA|JMPREL"
}

# 4. 推送至手机并执行两项真机测试
Write-Host "`n[4/4] 推送至手机 $RemoteDir 并运行真机测试..." -ForegroundColor Yellow
adb shell "mkdir -p $RemoteDir"
adb push (Join-Path $BuildDir "libdemo.so") "$RemoteDir/" | Out-Null
adb push (Join-Path $BuildDir "libdemo_relr.so") "$RemoteDir/" | Out-Null
adb push (Join-Path $BuildDir "mini_linker_demo") "$RemoteDir/" | Out-Null
adb shell "chmod +x $RemoteDir/mini_linker_demo"

Write-Host "`n================ 测试 A：标准 libdemo.so（自写 mini_dlopen vs 系统 dlopen 对比） ================" -ForegroundColor Green
adb shell "cd $RemoteDir && ./mini_linker_demo --compare ./libdemo.so"
if ($LASTEXITCODE -ne 0) { throw "测试 A 运行失败" }

Write-Host "`n================ 测试 B：DT_RELR 版 libdemo_relr.so（自写 mini_dlopen 无痕加载） ================" -ForegroundColor Green
adb shell "cd $RemoteDir && ./mini_linker_demo --mini ./libdemo_relr.so"
if ($LASTEXITCODE -ne 0) { throw "测试 B 运行失败" }

if ($CleanDevice) {
    Write-Host "`n[清理] 删除手机临时目录 $RemoteDir..." -ForegroundColor Cyan
    adb shell "rm -rf $RemoteDir"
}

Write-Host "`n✅ 全部真机测试通过！" -ForegroundColor Green
