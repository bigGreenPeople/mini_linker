#!/usr/bin/env bash
set -euo pipefail

# 请将 NDK_TOOLCHAIN 改成你本机的 Android NDK 工具链路径，例如：
# export NDK_TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC="${NDK_TOOLCHAIN:-}/aarch64-linux-android29-clang"

echo "[1/2] 编译测试动态库 libdemo.so (ARM64)..."
"$CC" -fPIC -shared -O2 foo.c bar.c -llog -o libdemo.so

echo "[2/2] 编译微型 Linker 测试程序 mini_linker_demo (ARM64)..."
"$CC" -O2 main.c mini_linker.c -ldl -o mini_linker_demo

echo "编译完成！推送至 Android 手机测试："
echo "  adb push libdemo.so mini_linker_demo /data/local/tmp/"
echo "  adb shell 'cd /data/local/tmp && chmod +x mini_linker_demo && ./mini_linker_demo ./libdemo.so'"
