#define _GNU_SOURCE
#include "mini_linker.h"

#include <link.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef int (*demo_add_t)(int);
typedef int (*android_log_vprint_t)(int prio, const char *tag, const char *fmt, va_list ap);

static void *g_orig_log_print = NULL;

// ★ 彩蛋回调函数：在重定位填 .got[0x3088] 时被直接写入，拦截 libdemo.so 的日志调用！
static int my_hooked_log_print(int prio, const char *tag, const char *fmt, ...) {
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    printf("[🎯 彩蛋劫持命中!] 原函数=%p | prio=%d | tag=\"%s\" | msg=\"%s\"\n",
           g_orig_log_print, prio, tag ? tag : "(null)", msg);
    return 0; // 已接管！如需继续输出到 logcat，也可以转发给原函数或 __android_log_write
}

static int check_phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    int *found = (int *)data;
    if (info->dlpi_name && strstr(info->dlpi_name, "libdemo.so")) {
        *found = 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *so_path = (argc > 1) ? argv[1] : "./libdemo.so";

    printf("=== 0. 注册重定位期劫持彩蛋：__android_log_print → my_hooked_log_print ===\n");
    mini_register_hook("__android_log_print", (void *)&my_hooked_log_print, &g_orig_log_print);

    printf("=== 1. 使用 mini_dlopen_file() 纯内存无痕加载 %s ===\n", so_path);
    MiniModule *mod = mini_dlopen_file(so_path);
    if (!mod) {
        fprintf(stderr, "mini_dlopen_file failed!\n");
        return 1;
    }
    printf("load_bias = 0x%lx, map_size = 0x%zx\n", (unsigned long)mod->load_bias, mod->map_size);

    printf("\n=== 2. 使用自写 mini_dlsym() 查找 demo_add 并调用 ===\n");
    demo_add_t fn = (demo_add_t)mini_dlsym(mod, "demo_add");
    if (!fn) {
        fprintf(stderr, "mini_dlsym(demo_add) failed!\n");
        mini_dlclose(mod);
        return 1;
    }
    int ret = fn(5);
    printf("demo_add(5) = %d (期望 20)\n", ret);

    printf("\n=== 3. 验证 linker64 全局 solist (dl_iterate_phdr) 是否可见 ===\n");
    int found_in_solist = 0;
    dl_iterate_phdr(check_phdr_cb, &found_in_solist);
    printf("dl_iterate_phdr 查到 libdemo.so ? => %s\n",
           found_in_solist ? "YES (已暴露)" : "NO (彻底隐身于 solist!)");

    mini_dlclose(mod);
    printf("\n=== 4. mini_dlclose() 回收完毕 ===\n");
    return 0;
}
