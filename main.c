#define _GNU_SOURCE
#include "mini_linker.h"

#include <dlfcn.h>
#include <link.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int (*demo_add_t)(int);

static void *g_orig_log_print = NULL;
static int   g_hook_hits      = 0;

/**
 * dl_iterate_phdr 回调上下文：记录目标库是否出现在 linker64 全局 solist 中
 */
typedef struct {
    const char *needle;            // 待匹配的 .so 文件名（如 "libdemo.so"）
    int         found;             // 1 表示在 solist 中查到，0 表示隐身
    uintptr_t   base;              // 命中条目的加载基址 dlpi_addr
    char        matched_name[256]; // 命中条目的完整名称 dlpi_name
} PhdrCheckCtx;

/**
 * 单次加载测试汇总结果：用于 --compare 模式输出对比表
 */
typedef struct {
    int ok;              // 1 表示完整跑通，0 表示中途失败
    int ret_val;         // 调用 demo_add(5) 的返回值（期望 20）
    int hook_hits;       // 本轮触发重定位期日志劫持彩蛋的次数
    int found_in_solist; // 1 表示 dl_iterate_phdr 暴露，0 表示隐身
    int maps_hits;       // /proc/self/maps 中命中目标文件名的映射行数（<0 表示读取失败）
} RunResult;

/**
 * 功能：重定位期劫持彩蛋回调——替换 libdemo.so 中对 __android_log_print 的调用
 * @param prio  [输入] Android 日志优先级（如 ANDROID_LOG_INFO = 4）
 * @param tag   [输入] 日志标签字符串（本例中由 .data 指针 g_tag 提供，为 "MiniDemo"）
 * @param fmt   [输入] printf 风格的格式化模板字符串
 * @param ...   [输入] 可变格式化参数列表
 * @return 0 表示已在本地接管并处理完毕
 */
static int my_hooked_log_print(int prio, const char *tag, const char *fmt, ...) {
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    g_hook_hits++;
    printf("[🎯 彩蛋劫持命中!] 原函数=%p | prio=%d | tag=\"%s\" | msg=\"%s\"\n",
           g_orig_log_print, prio, tag ? tag : "(null)", msg);
    return 0; // 已接管！如需继续输出到 logcat，也可以转发给原函数或 __android_log_write
}

/**
 * 功能：从完整或相对路径中提取文件名部分（basename），用于统一匹配 solist 与 maps
 * @param path  [输入] 动态库路径（如 "./libdemo.so" 或 "/data/local/tmp/libdemo_relr.so"）
 * @return 指向路径中最后一个 '/' 之后的子串指针；若不含 '/' 则直接返回原指针
 */
static const char *get_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

/**
 * 功能：dl_iterate_phdr() 枚举回调——检查当前已加载模块名是否包含目标 .so 文件名
 * @param info  [输入] linker64 传入的当前 soinfo 对应的 dl_phdr_info 元数据
 * @param size  [输入] info 结构体字节大小（未使用）
 * @param data  [输入/输出] 指向 PhdrCheckCtx 的用户上下文指针，命中时写入 found/base/matched_name
 * @return 恒返回 0，继续枚举链表中的后续模块
 */
static int check_phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    PhdrCheckCtx *ctx = (PhdrCheckCtx *)data;
    if (info->dlpi_name && strstr(info->dlpi_name, ctx->needle)) {
        ctx->found = 1;
        ctx->base  = (uintptr_t)info->dlpi_addr;
        snprintf(ctx->matched_name, sizeof(ctx->matched_name), "%s", info->dlpi_name);
    }
    return 0;
}

/**
 * 功能：扫描当前进程的 /proc/self/maps，统计包含目标 .so 文件路径的虚拟内存映射条数
 * @param needle       [输入] 待匹配的 .so 文件名（如 "libdemo.so"）
 * @param sample_line  [输出] 可选缓冲区，用于回传命中的第一条映射行内容（去除末尾换行）
 * @param sample_sz    [输入] sample_line 缓冲区字节长度
 * @return 命中的映射行数（>=0）；若无法打开 /proc/self/maps 则返回 -1
 */
static int check_proc_maps(const char *needle, char *sample_line, size_t sample_sz) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return -1;

    char line[512];
    int hits = 0;
    if (sample_line && sample_sz > 0) sample_line[0] = '\0';

    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, needle)) {
            if (hits == 0 && sample_line && sample_sz > 0) {
                size_t len = strlen(line);
                while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
                    line[--len] = '\0';
                }
                snprintf(sample_line, sample_sz, "%s", line);
            }
            hits++;
        }
    }
    fclose(fp);
    return hits;
}

/**
 * 功能：同时执行 dl_iterate_phdr() 与 /proc/self/maps 两项可见性自检并打印结果
 * @param needle  [输入] 目标 .so 的 basename（如 "libdemo.so"）
 * @param res     [输出] 将 solist 与 maps 检测结果写入 RunResult 供对比表使用
 */
static void print_visibility_check(const char *needle, RunResult *res) {
    PhdrCheckCtx phdr_ctx;
    memset(&phdr_ctx, 0, sizeof(phdr_ctx));
    phdr_ctx.needle = needle;
    dl_iterate_phdr(check_phdr_cb, &phdr_ctx);

    char sample_map[256];
    int maps_hits = check_proc_maps(needle, sample_map, sizeof(sample_map));

    res->found_in_solist = phdr_ctx.found;
    res->maps_hits       = maps_hits;

    if (phdr_ctx.found) {
        printf("1) dl_iterate_phdr 查到 %s ? => YES (已暴露! name=\"%s\", base=0x%lx)\n",
               needle, phdr_ctx.matched_name, (unsigned long)phdr_ctx.base);
    } else {
        printf("1) dl_iterate_phdr 查到 %s ? => NO (彻底隐身于 linker64 全局 solist!)\n", needle);
    }

    if (maps_hits < 0) {
        printf("2) /proc/self/maps 查到 %s ? => (无法读取 /proc/self/maps)\n", needle);
    } else if (maps_hits > 0) {
        printf("2) /proc/self/maps 查到 %s ? => YES (暴露 %d 条映射! 首条: %s)\n",
               needle, maps_hits, sample_map);
    } else {
        printf("2) /proc/self/maps 查到 %s ? => NO (无文件路径映射，纯匿名内存!)\n", needle);
    }
}

/**
 * 功能：模式 A —— 使用自写 mini_dlopen_file() 纯内存无痕加载目标 .so、测试劫持彩蛋与隐身效果
 * @param so_path  [输入] 待加载的测试动态库路径（如 "./libdemo.so"）
 * @return RunResult 汇总结构（ok=1 表示执行成功，包含返回值、劫持命中与隐身检测结果）
 */
static RunResult run_mini_mode(const char *so_path) {
    RunResult res;
    memset(&res, 0, sizeof(res));
    g_hook_hits = 0;
    const char *needle = get_basename(so_path);

    printf("\n[模式 A：自写 mini_dlopen_file() 纯内存无痕加载]\n");
    printf("=== 0. 注册重定位期劫持彩蛋：__android_log_print -> my_hooked_log_print ===\n");
    mini_clear_hooks();
    mini_register_hook("__android_log_print", (void *)&my_hooked_log_print, &g_orig_log_print);

    printf("=== 1. 使用 mini_dlopen_file() 加载 %s ===\n", so_path);
    MiniModule *mod = mini_dlopen_file(so_path);
    if (!mod) {
        fprintf(stderr, "mini_dlopen_file failed!\n");
        return res;
    }
    printf("load_bias = 0x%lx, map_size = 0x%zx\n", (unsigned long)mod->load_bias, mod->map_size);

    printf("\n=== 2. 使用自写 mini_dlsym() 查找 demo_add 并调用 ===\n");
    demo_add_t fn = (demo_add_t)mini_dlsym(mod, "demo_add");
    if (!fn) {
        fprintf(stderr, "mini_dlsym(demo_add) failed!\n");
        mini_dlclose(mod);
        return res;
    }
    res.ret_val   = fn(5);
    res.hook_hits = g_hook_hits;
    printf("demo_add(5) = %d (期望 20)\n", res.ret_val);

    printf("\n=== 3. 验证 linker64 solist 与 /proc/self/maps 是否可见 ===\n");
    print_visibility_check(needle, &res);

    mini_dlclose(mod);
    printf("\n=== 4. mini_dlclose() 回收完毕 ===\n");
    res.ok = 1;
    return res;
}

/**
 * 功能：模式 B（对照组）—— 使用 Android 系统原生 dlopen() + dlsym() 标准加载目标 .so 并检查暴露痕迹
 * @param so_path  [输入] 待加载的测试动态库路径（如 "./libdemo.so"）
 * @return RunResult 汇总结构（ok=1 表示执行成功，包含返回值与 solist/maps 暴露检测结果）
 */
static RunResult run_system_dlopen_mode(const char *so_path) {
    RunResult res;
    memset(&res, 0, sizeof(res));
    g_hook_hits = 0;
    const char *needle = get_basename(so_path);

    printf("\n[模式 B：系统原生 dlopen() 标准加载（对照组）]\n");
    printf("=== 1. 使用系统 dlopen(\"%s\", RTLD_NOW) 加载 ===\n", so_path);
    void *handle = dlopen(so_path, RTLD_NOW);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return res;
    }
    printf("system dlopen handle = %p\n", handle);

    printf("\n=== 2. 使用系统 dlsym() 查找 demo_add 并调用 ===\n");
    demo_add_t fn = (demo_add_t)dlsym(handle, "demo_add");
    if (!fn) {
        fprintf(stderr, "dlsym(demo_add) failed: %s\n", dlerror());
        dlclose(handle);
        return res;
    }
    res.ret_val   = fn(5);
    res.hook_hits = g_hook_hits;
    printf("demo_add(5) = %d (期望 20，日志直走原生 liblog.so，可用 adb logcat -s MiniDemo 查看)\n",
           res.ret_val);

    printf("\n=== 3. 验证 linker64 solist 与 /proc/self/maps 是否可见 ===\n");
    print_visibility_check(needle, &res);

    dlclose(handle);
    printf("\n=== 4. 系统 dlclose() 卸载完毕 ===\n");
    res.ok = 1;
    return res;
}

/**
 * 功能：打印命令行参数说明与运行示例
 * @param prog  [输入] 可执行程序名（通常为 argv[0]）
 */
static void print_usage(const char *prog) {
    printf("用法:\n");
    printf("  %s [选项] [so路径]\n\n", prog);
    printf("选项:\n");
    printf("  --mini,    -m   使用自写 mini_dlopen_file() 无痕加载（默认）\n");
    printf("  --dlopen,  -s   使用 Android 系统原生 dlopen() 加载（对照组）\n");
    printf("  --compare, -c   依次运行自写 mini_dlopen 与系统 dlopen 并打印对比表\n");
    printf("  --help,    -h   显示此帮助\n\n");
    printf("示例:\n");
    printf("  %s ./libdemo.so\n", prog);
    printf("  %s --dlopen ./libdemo.so\n", prog);
    printf("  %s --compare ./libdemo.so\n", prog);
}

/**
 * 功能：测试驱动入口——解析命令行模式（--mini / --dlopen / --compare）并执行对应加载验证
 * @param argc  [输入] 命令行参数个数
 * @param argv  [输入] 命令行参数数组（支持选项与 .so 路径任意顺序）
 * @return 0 全部成功；1 加载或符号查找失败；2 传入了未知命令行选项
 */
int main(int argc, char **argv) {
    enum { MODE_MINI, MODE_SYS_DLOPEN, MODE_COMPARE } mode = MODE_MINI;
    const char *so_path = "./libdemo.so";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mini") == 0 || strcmp(argv[i], "-m") == 0) {
            mode = MODE_MINI;
        } else if (strcmp(argv[i], "--dlopen") == 0 || strcmp(argv[i], "--sys") == 0 ||
                   strcmp(argv[i], "-s") == 0) {
            mode = MODE_SYS_DLOPEN;
        } else if (strcmp(argv[i], "--compare") == 0 || strcmp(argv[i], "-c") == 0) {
            mode = MODE_COMPARE;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "未知选项: %s\n\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        } else {
            so_path = argv[i];
        }
    }

    if (mode == MODE_MINI) {
        RunResult r = run_mini_mode(so_path);
        return r.ok ? 0 : 1;
    }

    if (mode == MODE_SYS_DLOPEN) {
        RunResult r = run_system_dlopen_mode(so_path);
        return r.ok ? 0 : 1;
    }

    // MODE_COMPARE: 先跑自写 mini_dlopen（卸载干净），再跑系统 dlopen，最后打印总对比表
    RunResult r_mini = run_mini_mode(so_path);
    printf("\n--------------------------------------------------------------------\n");
    RunResult r_sys = run_system_dlopen_mode(so_path);

    printf("\n==================== 对比汇总 (%s) ====================\n", get_basename(so_path));
    printf("%-24s | %-22s | %-22s\n", "检测项", "自写 mini_dlopen", "系统原生 dlopen");
    printf("-------------------------+------------------------+------------------------\n");
    printf("%-24s | %-22d | %-22d\n", "demo_add(5) 返回值", r_mini.ret_val, r_sys.ret_val);
    printf("%-24s | %-22s | %-22s\n", "重定位期日志劫持",
           r_mini.hook_hits > 0 ? "命中 (已拦截)" : "未命中",
           r_sys.hook_hits > 0 ? "命中" : "未拦截 (原生 liblog)");
    printf("%-24s | %-22s | %-22s\n", "dl_iterate_phdr (solist)",
           r_mini.found_in_solist ? "YES (暴露)" : "NO (彻底隐身)",
           r_sys.found_in_solist ? "YES (已暴露)" : "NO");
    printf("%-24s | %-22s | %-22s\n", "/proc/self/maps 文件路径",
           r_mini.maps_hits > 0 ? "YES (暴露)" : "NO (纯匿名内存)",
           r_sys.maps_hits > 0 ? "YES (文件映射暴露)" : "NO");
    printf("====================================================================\n");

    return (r_mini.ok && r_sys.ok) ? 0 : 1;
}
