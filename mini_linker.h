#pragma once

#include <stddef.h>
#include <stdint.h>
#include <elf.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MINI_MAX_DEPS  32
#define MINI_MAX_HOOKS 16

typedef struct MiniHookEntry {
    const char *symbol_name;      // 要拦截的外部符号名（如 "__android_log_print"）
    void       *replacement;      // 替换成的自定义函数指针
    void      **orig_out;         // 可选：回传查到的原函数真实地址，方便回调原函数
} MiniHookEntry;

typedef struct MiniModule {
    uintptr_t   load_bias;        // ASLR 基址 (内存起始地址 - min_vaddr)
    void       *map_base;         // mmap(PROT_NONE) 返回的连续虚拟地址起点
    size_t      map_size;         // 整个模块占用的连续虚拟内存跨度

    Elf64_Phdr *phdr;             // 内存中的 Program Header Table (load_bias + e_phoff)
    size_t      phnum;            // Program Header 条目数

    Elf64_Dyn  *dynamic;          // 内存中的 .dynamic 总导航台
    Elf64_Sym  *dynsym;           // .dynsym 动态符号表
    const char *dynstr;           // .dynstr 字符串池
    size_t      sym_count;        // 符号总数（由 DT_HASH 或 DT_GNU_HASH 推算）

    Elf64_Rela *rela_plt;         // .rela.plt (DT_JMPREL)
    size_t      rela_plt_count;
    Elf64_Rela *rela_dyn;         // .rela.dyn (DT_RELA)
    size_t      rela_dyn_count;
    uint64_t   *relr;             // .relr.dyn (DT_RELR, NDK r25+ 压缩重定位)
    size_t      relr_count;

    void      (*init_func)(void); // DT_INIT (旧式单构造函数，可选)
    void     (**init_array)(void);// .init_array (DT_INIT_ARRAY)
    size_t      init_array_count;
    void     (**fini_array)(void);// .fini_array (DT_FINI_ARRAY)
    size_t      fini_array_count;

    // DT_GNU_HASH 高速查找表指针（可选）
    uint32_t    gnu_nbucket;
    uint32_t    gnu_symoffset;
    uint32_t    gnu_bloom_size;
    uint32_t    gnu_bloom_shift;
    uint64_t   *gnu_bloom;
    uint32_t   *gnu_buckets;
    uint32_t   *gnu_chain;

    void       *deps[MINI_MAX_DEPS]; // 通过 DT_NEEDED 加载的依赖库句柄
    size_t      dep_count;
} MiniModule;

/**
 * @brief 彩蛋功能：在加载前注册“重定位期符号拦截规则”（填 .got 时直接换包，无需事后解锁 RELRO）
 * @param symbol_name  [输入] 要拦截的外部未定义符号名（精确匹配 .dynstr，如 "__android_log_print"）
 * @param replacement  [输入] 重定位时要填入 .got 的自定义替换函数地址
 * @param orig_out     [输出] 可选，用于回传在依赖库中查到的原函数真实地址（不需要可传 NULL）
 * @return 0 注册成功；-1 参数非法或已达 MINI_MAX_HOOKS 上限
 */
int mini_register_hook(const char *symbol_name, void *replacement, void **orig_out);

/**
 * @brief 清空已注册的所有重定位期符号拦截规则
 */
void mini_clear_hooks(void);

/**
 * @brief 从纯内存缓冲区加载 ARM64 共享库 .so（不落地路径、不走系统 dlopen、不进 solist）
 * @param elf_buf   [输入] 完整 .so 二进制字节流首地址（加载完成后调用方可立即释放）
 * @param elf_size  [输入] 原始 .so 字节总长度
 * @return 成功返回已初始化的 MiniModule* 句柄；失败返回 NULL
 */
MiniModule *mini_dlopen_from_memory(const uint8_t *elf_buf, size_t elf_size);

/**
 * @brief 便捷封装：先把磁盘 .so 读入堆缓冲区，再调用 mini_dlopen_from_memory() 并立刻释放缓冲区
 * @param path  [输入] 目标 .so 的磁盘文件路径（如 "./libdemo.so"）
 * @return 成功返回 MiniModule* 句柄；打开/读取或加载失败返回 NULL
 */
MiniModule *mini_dlopen_file(const char *path);

/**
 * @brief 在自加载模块中按符号名查找导出地址（优先走 .gnu.hash O(1) 查表，兜底线性扫描 .dynsym）
 * @param mod          [输入] mini_dlopen_from_memory() 或 mini_dlopen_file() 返回的模块句柄
 * @param symbol_name  [输入] 待查询的导出函数或全局变量名（如 "demo_add"）
 * @return 命中返回运行时虚拟地址 (load_bias + st_value)；未找到返回 NULL
 */
void *mini_dlsym(const MiniModule *mod, const char *symbol_name);

/**
 * @brief 安全卸载模块：逆序执行 .fini_array、释放 DT_NEEDED 依赖句柄并 munmap 回收全部内存
 * @param mod  [输入] 待销毁的模块句柄（传入 NULL 安全无操作；调用后指针失效）
 */
void mini_dlclose(MiniModule *mod);

#ifdef __cplusplus
}
#endif
