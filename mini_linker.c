#define _GNU_SOURCE
#include "mini_linker.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// 兼容较老 NDK 头文件中尚未定义 DT_RELR 常量的情况
#ifndef DT_RELR
#define DT_RELR    36
#define DT_RELRSZ  35
#define DT_RELRENT 37
#endif

#ifndef R_AARCH64_ABS64
#define R_AARCH64_ABS64     257
#define R_AARCH64_GLOB_DAT  1025
#define R_AARCH64_JUMP_SLOT 1026
#define R_AARCH64_RELATIVE  1027
#endif

static size_t g_page_size = 0;

static MiniHookEntry g_hooks[MINI_MAX_HOOKS];
static size_t        g_hook_count = 0;

/**
 * 功能：注册一条重定位期外部符号劫持规则（供 resolve_symbol 在填 .got 时查询）
 * @param symbol_name  [输入] 目标外部符号名（如 "__android_log_print"）
 * @param replacement  [输入] 替换函数指针
 * @param orig_out     [输出] 可选，用于回传依赖库中的原函数真实地址
 * @return 0 成功；-1 参数为空或超过 MINI_MAX_HOOKS
 */
int mini_register_hook(const char *symbol_name, void *replacement, void **orig_out) {
    if (!symbol_name || !replacement || g_hook_count >= MINI_MAX_HOOKS) return -1;
    g_hooks[g_hook_count].symbol_name = symbol_name;
    g_hooks[g_hook_count].replacement = replacement;
    g_hooks[g_hook_count].orig_out    = orig_out;
    g_hook_count++;
    return 0;
}

/**
 * 功能：清空全局重定位劫持表
 */
void mini_clear_hooks(void) {
    g_hook_count = 0;
}

/**
 * 功能：动态获取当前设备真实内存页大小（首次调用后缓存，兼容 4KB 与 Android 15 16KB 页）
 * @return 页大小字节数（如 4096 或 16384）
 */
static size_t get_page_size(void) {
    if (g_page_size == 0) {
        long ps = sysconf(_SC_PAGESIZE); // 兼容 4KB 与 Android 15 的 16KB 页！
        g_page_size = (ps > 0) ? (size_t)ps : 4096;
    }
    return g_page_size;
}

/**
 * 功能：将地址向下按当前设备页大小对齐（页首地址）
 * @param addr  [输入] 任意虚拟地址或偏移
 * @return 向下页对齐后的地址
 */
static inline uintptr_t page_start(uintptr_t addr) {
    return addr & ~(get_page_size() - 1);
}

/**
 * 功能：将地址向上按当前设备页大小对齐（页尾边界）
 * @param addr  [输入] 任意虚拟地址或偏移
 * @return 向上页对齐后的地址
 */
static inline uintptr_t page_end(uintptr_t addr) {
    size_t ps = get_page_size();
    return (addr + ps - 1) & ~(ps - 1);
}

/**
 * 功能：将 ELF Program Header 的权限位 (PF_R/PF_W/PF_X) 转换为 Linux mmap/mprotect 标志
 * @param p_flags  [输入] Elf64_Phdr.p_flags 权限掩码
 * @return 对应的 PROT_READ / PROT_WRITE / PROT_EXEC 组合掩码
 */
static int pflags_to_prot(uint32_t p_flags) {
    int prot = 0;
    if (p_flags & PF_R) prot |= PROT_READ;
    if (p_flags & PF_W) prot |= PROT_WRITE;
    if (p_flags & PF_X) prot |= PROT_EXEC;
    return prot;
}

// ============================================================
// Step 1: 校验 ELF Header 与 Program Header Table 边界
// ============================================================
/**
 * 功能：校验内存中的原始 ELF 文件头与 Program Header Table 边界（不依赖 Section Header）
 * @param buf       [输入] 完整 .so 原始字节流首地址
 * @param size      [输入] 原始字节流总长度
 * @param out_ehdr  [输出] 校验通过后回传 Elf64_Ehdr 文件头指针
 * @param out_phdr  [输出] 校验通过后回传 Program Header Table 首地址
 * @return 0 合法 ARM64 ET_DYN 共享库；-1 格式不符或长度越界
 */
static int verify_elf(const uint8_t *buf, size_t size,
                      const Elf64_Ehdr **out_ehdr,
                      const Elf64_Phdr **out_phdr) {
    if (!buf || size < sizeof(Elf64_Ehdr)) return -1;

    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)buf;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) return -1;       // \x7fELF
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) return -1;             // 64-bit
    if (ehdr->e_ident[EI_DATA] != ELFDATA2LSB) return -1;             // Little-Endian
    if (ehdr->e_type != ET_DYN) return -1;                            // 共享库 .so
    if (ehdr->e_machine != EM_AARCH64) return -1;                     // ARM64
    if (ehdr->e_phoff == 0 || ehdr->e_phnum == 0) return -1;
    if (ehdr->e_phentsize != sizeof(Elf64_Phdr)) return -1;
    if (ehdr->e_phoff + (size_t)ehdr->e_phnum * sizeof(Elf64_Phdr) > size) return -1;

    *out_ehdr = ehdr;
    *out_phdr = (const Elf64_Phdr *)(buf + ehdr->e_phoff);
    return 0;
}

/**
 * 功能：计算所有 PT_LOAD 段展开后的总连续虚拟跨度（对应 AOSP phdr_table_get_load_size）
 * @param phdr           [输入] Program Header Table 数组首地址
 * @param phnum          [输入] Program Header 条目数
 * @param out_min_vaddr  [输出] 可选，返回页对齐后的最小 p_vaddr（用于计算 load_bias）
 * @return 页对齐后的总虚拟地址跨度（字节）；若无 PT_LOAD 段返回 0
 */
static size_t calc_load_size(const Elf64_Phdr *phdr, size_t phnum, uintptr_t *out_min_vaddr) {
    uintptr_t min_vaddr = UINTPTR_MAX;
    uintptr_t max_vaddr = 0;
    int found = 0;

    for (size_t i = 0; i < phnum; i++) {
        if (phdr[i].p_type != PT_LOAD) continue; // 严格按 p_type 过滤，绝不硬编码下标！
        found = 1;
        if (phdr[i].p_vaddr < min_vaddr) min_vaddr = phdr[i].p_vaddr;
        uintptr_t seg_end = phdr[i].p_vaddr + phdr[i].p_memsz;
        if (seg_end > max_vaddr) max_vaddr = seg_end;
    }
    if (!found) return 0;

    min_vaddr = page_start(min_vaddr);
    max_vaddr = page_end(max_vaddr);
    if (out_min_vaddr) *out_min_vaddr = min_vaddr;
    return max_vaddr - min_vaddr;
}

// ============================================================
// Step 2: ASLR 圈地 + 纯内存匿名映射 PT_LOAD + .bss 清零
// ============================================================
/**
 * 功能：先用 PROT_NONE 整体圈定 ASLR 连续地址槽，再逐个将 PT_LOAD 段匿名映射为 RW- 并拷贝内容
 * @param mod   [输出] 模块句柄（写入 map_base、map_size、load_bias、phdr、phnum）
 * @param buf   [输入] 原始 .so 字节流首地址
 * @param size  [输入] 原始 .so 字节总长度（用于校验 p_offset + p_filesz 不越界）
 * @param ehdr  [输入] Step 1 校验得到的 ELF 文件头
 * @param phdr  [输入] Step 1 校验得到的 Program Header Table
 * @return 0 映射成功；-1 mmap 失败或段边界越界
 */
static int map_segments(MiniModule *mod, const uint8_t *buf, size_t size,
                        const Elf64_Ehdr *ehdr, const Elf64_Phdr *phdr) {
    uintptr_t min_vaddr = 0;
    size_t load_size = calc_load_size(phdr, ehdr->e_phnum, &min_vaddr);
    if (load_size == 0) return -1;

    // 2.1 先用 PROT_NONE 一次性圈出连续虚拟地址槽，确保段间相对偏移 100% 不变
    void *base = mmap(NULL, load_size, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return -1;

    mod->map_base  = base;
    mod->map_size  = load_size;
    mod->load_bias = (uintptr_t)base - min_vaddr;

    // 2.2 遍历 Program Header Table，只处理 p_type == PT_LOAD
    for (size_t i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD) continue;

        uintptr_t seg_start = page_start(mod->load_bias + phdr[i].p_vaddr);
        uintptr_t seg_end   = page_end(mod->load_bias + phdr[i].p_vaddr + phdr[i].p_memsz);
        size_t    seg_len   = seg_end - seg_start;

        // 映射期间统一先给 RW-（便于 memcpy 写入与后续重定位填空；第 5 步再按 p_flags + RELRO 设最终权限！）
        // 匿名映射出来的物理页由内核保证全 0，因此 p_memsz > p_filesz 的 .bss 区间天然清零！
        void *seg_mem = mmap((void *)seg_start, seg_len,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (seg_mem == MAP_FAILED) return -1;

        // 若该段在原始文件中有实际内容（p_filesz > 0；纯 .bss 段 p_filesz 为 0 无需拷贝）
        if (phdr[i].p_filesz > 0) {
            // 边界校验：防止畸形或截断的 .so 导致越界读取 buf 缓冲区
            if (phdr[i].p_offset + phdr[i].p_filesz > size) return -1;
            // 把原始机器码/只读数据/已初始化数据从文件偏移 p_offset 精确拷到内存运行地址 load_bias + p_vaddr
            // （注意目标必须用精确的 load_bias + p_vaddr 而非页对齐后的 seg_start；尾部多出的 .bss 保持全 0）
            memcpy((void *)(mod->load_bias + phdr[i].p_vaddr),
                   buf + phdr[i].p_offset,
                   phdr[i].p_filesz);
        }
    }

    // 记录已进入内存的 Program Header 位置（包在 PT_LOAD #0 中）
    mod->phdr  = (Elf64_Phdr *)(mod->load_bias + ehdr->e_phoff);
    mod->phnum = ehdr->e_phnum;
    return 0;
}

// ============================================================
// Step 3: 顺 PT_DYNAMIC 解析 .dynamic 并加载 DT_NEEDED 依赖库
// ============================================================
/**
 * 功能：解析 .gnu.hash 头部及桶/链指针，并推算 .dynsym 符号总数（供兜底扫描使用）
 * @param mod            [输出] 模块句柄（填充 gnu_nbucket/symoffset/bloom/buckets/chain/sym_count）
 * @param gnu_hash_addr  [输入] .gnu.hash 表在内存中的绝对虚拟地址 (load_bias + d_ptr)
 */
static void parse_gnu_hash(MiniModule *mod, uintptr_t gnu_hash_addr) {
    uint32_t *hdr = (uint32_t *)gnu_hash_addr;
    mod->gnu_nbucket     = hdr[0];
    mod->gnu_symoffset   = hdr[1];
    mod->gnu_bloom_size  = hdr[2];
    mod->gnu_bloom_shift = hdr[3];
    mod->gnu_bloom       = (uint64_t *)(hdr + 4);
    mod->gnu_buckets     = (uint32_t *)(mod->gnu_bloom + mod->gnu_bloom_size);
    mod->gnu_chain       = mod->gnu_buckets + mod->gnu_nbucket;

    // 从 .gnu.hash 推算 .dynsym 符号总数（备用线性扫描时可用）
    uint32_t max_sym = 0;
    for (uint32_t i = 0; i < mod->gnu_nbucket; i++) {
        if (mod->gnu_buckets[i] > max_sym) max_sym = mod->gnu_buckets[i];
    }
    if (max_sym >= mod->gnu_symoffset) {
        while ((mod->gnu_chain[max_sym - mod->gnu_symoffset] & 1u) == 0) {
            max_sym++;
        }
        mod->sym_count = max_sym + 1;
    }
}

/**
 * 功能：通过 PT_DYNAMIC 收齐全部动态链接表指针，并按 DT_NEEDED 载入外部系统依赖库
 * @param mod  [输入/输出] 已完成 PT_LOAD 映射的模块句柄（写入 dynamic、符号表、重定位表、构造数组及 deps[]）
 * @return 0 成功；-1 缺少核心表或依赖库 dlopen 失败
 */
static int parse_dynamic_and_deps(MiniModule *mod) {
    // 3.1 遍历 Program Header Table 找到 PT_DYNAMIC
    for (size_t i = 0; i < mod->phnum; i++) {
        if (mod->phdr[i].p_type == PT_DYNAMIC) {
            mod->dynamic = (Elf64_Dyn *)(mod->load_bias + mod->phdr[i].p_vaddr);
            break;
        }
    }
    if (!mod->dynamic) return -1;

    // 3.2 第一遍扫 .dynamic：收齐所有动态表的内存地址与大小
    size_t plt_relasz = 0, rela_sz = 0, relr_sz = 0;
    size_t init_sz = 0, fini_sz = 0;
    uintptr_t gnu_hash_addr = 0, sysv_hash_addr = 0;

    for (Elf64_Dyn *d = mod->dynamic; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_SYMTAB:       mod->dynsym     = (Elf64_Sym  *)(mod->load_bias + d->d_un.d_ptr); break;
            case DT_STRTAB:       mod->dynstr     = (const char *)(mod->load_bias + d->d_un.d_ptr); break;
            case DT_JMPREL:       mod->rela_plt   = (Elf64_Rela *)(mod->load_bias + d->d_un.d_ptr); break;
            case DT_PLTRELSZ:     plt_relasz      = d->d_un.d_val;                                  break;
            case DT_RELA:         mod->rela_dyn   = (Elf64_Rela *)(mod->load_bias + d->d_un.d_ptr); break;
            case DT_RELASZ:       rela_sz         = d->d_un.d_val;                                  break;
            case DT_RELR:         mod->relr       = (uint64_t   *)(mod->load_bias + d->d_un.d_ptr); break;
            case DT_RELRSZ:       relr_sz         = d->d_un.d_val;                                  break;
            case DT_INIT:         mod->init_func  = (void (*)(void))(mod->load_bias + d->d_un.d_ptr); break;
            case DT_INIT_ARRAY:   mod->init_array = (void (**)(void))(mod->load_bias + d->d_un.d_ptr); break;
            case DT_INIT_ARRAYSZ: init_sz         = d->d_un.d_val;                                  break;
            case DT_FINI_ARRAY:   mod->fini_array = (void (**)(void))(mod->load_bias + d->d_un.d_ptr); break;
            case DT_FINI_ARRAYSZ: fini_sz         = d->d_un.d_val;                                  break;
            case DT_GNU_HASH:     gnu_hash_addr   = mod->load_bias + d->d_un.d_ptr;                 break;
            case DT_HASH:         sysv_hash_addr  = mod->load_bias + d->d_un.d_ptr;                 break;
        }
    }
    if (!mod->dynsym || !mod->dynstr) return -1;

    mod->rela_plt_count   = plt_relasz / sizeof(Elf64_Rela);
    mod->rela_dyn_count   = rela_sz / sizeof(Elf64_Rela);
    mod->relr_count       = relr_sz / sizeof(uint64_t);
    mod->init_array_count = init_sz / sizeof(void *);
    mod->fini_array_count = fini_sz / sizeof(void *);

    if (gnu_hash_addr) {
        parse_gnu_hash(mod, gnu_hash_addr);
    } else if (sysv_hash_addr) {
        uint32_t *sysv = (uint32_t *)sysv_hash_addr;
        mod->sym_count = sysv[1]; // nchain 即 .dynsym 条目数
    }

    // 3.3 第二遍扫 .dynamic：按 DT_NEEDED 加载合法系统依赖库（如 libc.so / liblog.so）
    for (Elf64_Dyn *d = mod->dynamic; d->d_tag != DT_NULL; d++) {
        if (d->d_tag != DT_NEEDED) continue;
        if (mod->dep_count >= MINI_MAX_DEPS) return -1;
        const char *dep_name = mod->dynstr + d->d_un.d_val;
        void *handle = dlopen(dep_name, RTLD_NOW | RTLD_GLOBAL);
        if (!handle) {
            fprintf(stderr, "[mini_linker] failed to load dep %s: %s\n", dep_name, dlerror());
            return -1;
        }
        mod->deps[mod->dep_count++] = handle;
    }
    return 0;
}

// ============================================================
// Step 4: 重定位引擎 (.relr.dyn + .rela.dyn + .rela.plt)
// ============================================================
/**
 * 功能：按 .dynsym 下标解析符号运行时地址（若为外部符号且命中拦截表，则直接返回替换函数地址）
 * @param mod      [输入] 当前正在重定位的模块句柄
 * @param sym_idx  [输入] 重定位项 ELF64_R_SYM(r_info) 对应的 .dynsym 符号下标
 * @return 符号的运行时绝对虚拟地址（弱符号未定义返回 0）
 */
static uintptr_t resolve_symbol(const MiniModule *mod, uint32_t sym_idx) {
    const Elf64_Sym *sym = &mod->dynsym[sym_idx];
    const char *name = mod->dynstr + sym->st_name;

    // 4.1 若符号在本库内已定义（如 g_base），直接算 load_bias + st_value
    if (sym->st_shndx != SHN_UNDEF) {
        return mod->load_bias + sym->st_value;
    }

    // 4.2 先查出外部符号的真实地址（按 DT_NEEDED 顺序查依赖库，再兜底 RTLD_DEFAULT）
    uintptr_t real_addr = 0;
    for (size_t i = 0; i < mod->dep_count; i++) {
        void *addr = dlsym(mod->deps[i], name);
        if (addr) { real_addr = (uintptr_t)addr; break; }
    }
    if (real_addr == 0) {
        void *fallback = dlsym(RTLD_DEFAULT, name);
        if (fallback) real_addr = (uintptr_t)fallback;
    }

    // ★ 彩蛋：重定位期顺手劫持外部符号！出生填 .got 时直接换包，紧接着照常锁 RELRO！
    for (size_t i = 0; i < g_hook_count; i++) {
        if (strcmp(g_hooks[i].symbol_name, name) == 0) {
            if (g_hooks[i].orig_out) *g_hooks[i].orig_out = (void *)real_addr;
            return (uintptr_t)g_hooks[i].replacement;
        }
    }

    if (real_addr != 0) return real_addr;

    // 弱符号未定义允许返回 0
    if (ELF64_ST_BIND(sym->st_info) == STB_WEAK) return 0;

    fprintf(stderr, "[mini_linker] unresolved symbol: %s\n", name);
    return 0;
}

/**
 * 功能：解码现代 NDK r25+ 默认生成的 DT_RELR (.relr.dyn) 压缩相对重定位表
 * @param mod  [输入] 模块句柄（使用 relr、relr_count 与 load_bias）
 */
static void apply_relr(const MiniModule *mod) {
    if (!mod->relr || mod->relr_count == 0) return;

    uintptr_t *where = NULL;
    for (size_t i = 0; i < mod->relr_count; i++) {
        uint64_t entry = mod->relr[i];
        if ((entry & 1u) == 0) {
            // 偶数项：直接给出下一个待修正指针的相对偏移
            where = (uintptr_t *)(mod->load_bias + entry);
            *where++ += mod->load_bias;
        } else {
            // 奇数项：高 63 位是位图，每一位对应接下来连续 63 个 8 字节槽位
            for (int bit = 1; bit < 64; bit++) {
                if ((entry >> bit) & 1u) {
                    where[bit - 1] += mod->load_bias;
                }
            }
            where += 63;
        }
    }
}

/**
 * 功能：遍历并应用一张 Elf64_Rela 重定位表（支持 RELATIVE / GLOB_DAT / JUMP_SLOT / ABS64）
 * @param mod    [输入] 模块句柄（提供 load_bias 与外部依赖符号查询上下文）
 * @param table  [输入] 重定位表首地址（mod->rela_dyn 或 mod->rela_plt）
 * @param count  [输入] 表中的 Elf64_Rela 条目数
 * @return 0 全部修正成功；-1 存在未解析强符号或不支持的重定位类型
 */
static int apply_rela_table(const MiniModule *mod, const Elf64_Rela *table, size_t count) {
    for (size_t i = 0; i < count; i++) {
        uint32_t type    = ELF64_R_TYPE(table[i].r_info);
        uint32_t sym_idx = ELF64_R_SYM(table[i].r_info);
        uintptr_t *target = (uintptr_t *)(mod->load_bias + table[i].r_offset);

        switch (type) {
            case R_AARCH64_RELATIVE:
                // 本库内部绝对指针：无需查符号，直接 load_bias + r_addend
                *target = mod->load_bias + table[i].r_addend;
                break;

            case R_AARCH64_GLOB_DAT:
            case R_AARCH64_JUMP_SLOT: {
                // 填 .got 槽（全局变量 / 外部函数）
                uintptr_t sym_addr = resolve_symbol(mod, sym_idx);
                if (sym_addr == 0 && ELF64_ST_BIND(mod->dynsym[sym_idx].st_info) != STB_WEAK) {
                    return -1;
                }
                *target = sym_addr + table[i].r_addend;
                break;
            }

            case R_AARCH64_ABS64: {
                // 64 位绝对地址指针（直接改 .data 等处的指针变量）
                uintptr_t sym_addr = resolve_symbol(mod, sym_idx);
                if (sym_addr == 0 && ELF64_ST_BIND(mod->dynsym[sym_idx].st_info) != STB_WEAK) {
                    return -1;
                }
                *target = sym_addr + table[i].r_addend;
                break;
            }

            default:
                fprintf(stderr, "[mini_linker] unsupported reloc type: %u\n", type);
                return -1;
        }
    }
    return 0;
}

/**
 * 功能：按顺序执行三张重定位表（.relr.dyn -> .rela.dyn -> .rela.plt）
 * @param mod  [输入] 已完成 parse_dynamic_and_deps 的模块句柄
 * @return 0 全部重定位完成；-1 任意一项失败
 */
static int apply_relocations(const MiniModule *mod) {
    apply_relr(mod);
    if (apply_rela_table(mod, mod->rela_dyn, mod->rela_dyn_count) != 0) return -1;
    if (apply_rela_table(mod, mod->rela_plt, mod->rela_plt_count) != 0) return -1;
    return 0;
}

// ============================================================
// Step 5: 恢复各段真实权限 + 刷 ARM64 I-Cache + 锁 RELRO + 跑构造
// ============================================================
/**
 * 功能：恢复各 PT_LOAD 真实内存权限、刷 ARM64 I-Cache、锁死 PT_GNU_RELRO 并运行构造函数
 * @param mod  [输入] 已完成重定位的模块句柄
 * @return 0 成功；-1 mprotect 调用失败
 */
static int protect_and_init(const MiniModule *mod) {
    // 5.1 按每个 PT_LOAD 声明的 p_flags 恢复精确权限（如 .text 从 RW- 变为 R-X）
    for (size_t i = 0; i < mod->phnum; i++) {
        if (mod->phdr[i].p_type != PT_LOAD) continue;

        uintptr_t start = page_start(mod->load_bias + mod->phdr[i].p_vaddr);
        uintptr_t end   = page_end(mod->load_bias + mod->phdr[i].p_vaddr + mod->phdr[i].p_memsz);
        int prot = pflags_to_prot(mod->phdr[i].p_flags);

        if (mprotect((void *)start, end - start, prot) != 0) return -1;

        // ★ ARM64 铁律：通过 memcpy 写入了机器码，切为可执行后必须刷指令缓存！
        if (prot & PROT_EXEC) {
            __builtin___clear_cache((char *)start, (char *)end);
        }
    }

    // 5.2 按 PT_GNU_RELRO 将 .init_array / .dynamic / .got 彻底锁死为只读 R--
    for (size_t i = 0; i < mod->phnum; i++) {
        if (mod->phdr[i].p_type != PT_GNU_RELRO) continue;
        uintptr_t start = page_start(mod->load_bias + mod->phdr[i].p_vaddr);
        uintptr_t end   = page_end(mod->load_bias + mod->phdr[i].p_vaddr + mod->phdr[i].p_memsz);
        if (mprotect((void *)start, end - start, PROT_READ) != 0) return -1;
    }

    // 5.3 调用构造函数（先旧式 DT_INIT，再 .init_array）
    if (mod->init_func) {
        mod->init_func();
    }
    for (size_t i = 0; i < mod->init_array_count; i++) {
        uintptr_t fn = (uintptr_t)mod->init_array[i];
        if (fn != 0 && fn != (uintptr_t)-1) {
            mod->init_array[i]();
        }
    }
    return 0;
}

// ============================================================
// 对外主入口：mini_dlopen_from_memory / mini_dlopen_file
// ============================================================
/**
 * 功能：主入口——直接从纯内存缓冲区将 ARM64 .so 完整加载并初始化
 * @param elf_buf   [输入] 原始 .so 二进制字节流首地址
 * @param elf_size  [输入] 字节流总长度
 * @return 成功返回 MiniModule* 模块句柄；任意阶段失败自动清理并返回 NULL
 */
MiniModule *mini_dlopen_from_memory(const uint8_t *elf_buf, size_t elf_size) {
    const Elf64_Ehdr *ehdr = NULL;
    const Elf64_Phdr *phdr = NULL;
    if (verify_elf(elf_buf, elf_size, &ehdr, &phdr) != 0) return NULL;

    MiniModule *mod = (MiniModule *)calloc(1, sizeof(MiniModule));
    if (!mod) return NULL;

    if (map_segments(mod, elf_buf, elf_size, ehdr, phdr) != 0 ||
        parse_dynamic_and_deps(mod) != 0 ||
        apply_relocations(mod) != 0 ||
        protect_and_init(mod) != 0) {
        mini_dlclose(mod);
        return NULL;
    }
    return mod;
}

/**
 * 功能：便捷入口——将磁盘 .so 读入临时堆缓冲区，交由 mini_dlopen_from_memory 加载后立即释放缓冲区
 * @param path  [输入] 目标 .so 的文件路径
 * @return 成功返回 MiniModule* 模块句柄；失败返回 NULL
 */
MiniModule *mini_dlopen_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        return NULL;
    }

    uint8_t *buf = (uint8_t *)malloc((size_t)st.st_size);
    if (!buf) {
        close(fd);
        return NULL;
    }

    ssize_t total = 0;
    while (total < st.st_size) {
        ssize_t n = read(fd, buf + total, (size_t)(st.st_size - total));
        if (n <= 0) {
            free(buf);
            close(fd);
            return NULL;
        }
        total += n;
    }
    close(fd);

    // 读完立即释放磁盘缓冲区，目标库从此只活在匿名内存页里！
    MiniModule *mod = mini_dlopen_from_memory(buf, (size_t)st.st_size);
    free(buf);
    return mod;
}

// ============================================================
// Step 6: 自己实现 mini_dlsym（优先走 .gnu.hash，备选线性扫描）
// ============================================================
/**
 * 功能：计算 .gnu.hash 规范的 DJB 哈希值（种子 5381，h = h * 33 + c）
 * @param s  [输入] 以 '\0' 结尾的符号名字符串
 * @return 32 位哈希值
 */
static uint32_t gnu_hash_str(const char *s) {
    uint32_t h = 5381;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h = (h << 5) + h + *p;
    }
    return h;
}

/**
 * 功能：按符号名在自加载模块中查询运行时地址（优先 .gnu.hash，兜底线性扫描 .dynsym）
 * @param mod          [输入] MiniModule 模块句柄
 * @param symbol_name  [输入] 导出符号名（如 "demo_add"）
 * @return 找到返回符号运行时地址 (load_bias + st_value)；未找到返回 NULL
 */
void *mini_dlsym(const MiniModule *mod, const char *symbol_name) {
    if (!mod || !symbol_name || !mod->dynsym || !mod->dynstr) return NULL;

    // 6.1 优先走 O(1) 的 .gnu.hash 哈希桶查找（与 AOSP linker64 一致）
    if (mod->gnu_nbucket > 0 && mod->gnu_buckets && mod->gnu_chain) {
        uint32_t h = gnu_hash_str(symbol_name);
        uint32_t idx = mod->gnu_buckets[h % mod->gnu_nbucket];
        if (idx >= mod->gnu_symoffset) {
            for (;;) {
                const Elf64_Sym *sym = &mod->dynsym[idx];
                uint32_t chain_val = mod->gnu_chain[idx - mod->gnu_symoffset];
                if (((chain_val ^ h) & ~1u) == 0) {
                    if (sym->st_shndx != SHN_UNDEF &&
                        strcmp(mod->dynstr + sym->st_name, symbol_name) == 0) {
                        return (void *)(mod->load_bias + sym->st_value);
                    }
                }
                if (chain_val & 1u) break; // 最低位为 1 表示当前桶链结束
                idx++;
            }
        }
        return NULL;
    }

    // 6.2 兜底线性扫描 .dynsym
    for (size_t i = 0; i < mod->sym_count; i++) {
        const Elf64_Sym *sym = &mod->dynsym[i];
        if (sym->st_shndx != SHN_UNDEF &&
            strcmp(mod->dynstr + sym->st_name, symbol_name) == 0) {
            return (void *)(mod->load_bias + sym->st_value);
        }
    }
    return NULL;
}

/**
 * 功能：安全卸载模块——逆序执行 .fini_array、释放依赖库句柄、munmap 整块匿名内存并 free 句柄
 * @param mod  [输入] 待释放的 MiniModule 句柄（NULL 安全无操作）
 */
void mini_dlclose(MiniModule *mod) {
    if (!mod) return;

    // 逆序执行 .fini_array 析构函数
    if (mod->fini_array) {
        for (size_t i = mod->fini_array_count; i > 0; i--) {
            uintptr_t fn = (uintptr_t)mod->fini_array[i - 1];
            if (fn != 0 && fn != (uintptr_t)-1) {
                mod->fini_array[i - 1]();
            }
        }
    }
    for (size_t i = 0; i < mod->dep_count; i++) {
        if (mod->deps[i]) dlclose(mod->deps[i]);
    }
    if (mod->map_base && mod->map_size > 0) {
        munmap(mod->map_base, mod->map_size);
    }
    free(mod);
}
