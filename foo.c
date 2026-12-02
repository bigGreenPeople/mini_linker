#include <android/log.h>
#include <stdio.h>

extern int bar_helper(int x);

int g_base = 10;                  // → .data (磁盘有初值)
int g_count;                      // → .bss  (磁盘 0 字节，内存展开为 0)
const char *g_tag = "MiniDemo";   // → .data 里的内部指针 (触发 .rela.dyn / DT_RELR!)

__attribute__((constructor))
static void demo_ctor(void) {
    g_count = 100; // 验证 .init_array 构造函数确实被 mini_linker 执行了！
    printf("[libdemo.so ctor] .init_array executed! g_count=%d, g_tag=%s\n", g_count, g_tag);
}

int demo_add(int x) {
    int t = bar_helper(x); // ① 同库内部调用 (编译链接期填死 bl +0x2c)
    __android_log_print(ANDROID_LOG_INFO, g_tag, "demo_add(%d) -> t=%d, g_count=%d", x, t, g_count);
    g_count++;
    return t + g_base;     // 5 * 2 + 10 = 20
}
