/* selftest.h — 内置自检入口（设计文档 §9）：编译进二进制，selftest 子命令运行。
 * 全部用例在 mkdtemp 临时沙箱内执行，绝不触碰真实系统文件。 */
#ifndef CCS_SELFTEST_H
#define CCS_SELFTEST_H

#include <stdio.h>

int run_selftests(void); /* 0=全部通过，非 0=失败个数 */

/* ---- M4 selftest 拆分（审查 docs/review-v3-deep3-2026-12-06.md §三 M4） ----
 *  run_selftests_mode(mode) 按 mode 分流（run_selftests() 即 mode ALL）：
 *   CCS_ST_MODE_ALL     = 0：plain selftest，全量（CI 兼容，行为不变）；
 *   CCS_ST_MODE_RUNTIME = 1：selftest-runtime，只跑 runtime 组——不依赖
 *       源码树、可在 artifact 内运行；source 组逐组打印 SKIP-GROUP；
 *   CCS_ST_MODE_SOURCE  = 2：selftest-source，只跑 source 组——依赖完整
 *       源码树；runtime 组逐组打印 SKIP-GROUP。
 *  分桶（组 → runtime/source 及依据）见 tests/selftest.c 顶部
 *  “M4 runtime/source 分桶表”；平台分桶（Linux-only / POSIX-generic /
 *  host-independent / Windows-only）与本分桶正交，同时生效。
 *  source 组运行条件（run_selftests_mode 内判定）：原生构建、源码树
 *  在场（CWD 下 configs/cp-debian-baked.conf、
 *  configs/fix_tier_defaults.conf、configs/profiles/、
 *  configs/profiles/generic.conf 四标记齐全）且非 baked artifact
 *  （/zip/ccs-audit.conf 不存在，与 src/core/profile.c 同一判定）。
 *  APE 构建（__COSMOPOLITAN__）下 source 组一律跳过：APE 移除了
 *  ./configs/profiles CWD 回退，即使树在场也无法按 source 组预期
 *  加载出厂模板（仓库内 .com 全量实测在 m4_win_a/m5_win_b/m6_bake/
 *  m1_cli/b_profile 失败并在 b_profile 崩溃）；原生 make selftest
 *  保留全覆盖。任一条件不满足即整组 SKIP-GROUP，不执行、不计 FAIL。
 *  SKIP 汇总口径：总行 SKIP = 主组 g_skip + 全部子组 *_selftest_skips()
 *  之和；无 skip 计数器的组恒为 0（见 selftest.c 总行注释）。
 *  D4-P1-10：总行另计 SKIP-GROUP 组数（g_skip_group，本次实际打印的
 *  `^SKIP-GROUP` 行数）；树内原生全量跑应为 0 组，CI 对此断言。
 *  任一模式下无一组执行（g_groups_run==0）时 run_selftests_mode 返回
 *  非零并打印醒目警告，防“0 断言 exit 0”被误读为通过。
 *  子组 _WIN32 桩内打印 SKIP-GROUP 时须调
 *  ccs_selftest_note_skip_group() 记账（见各桩文件）。
 *  非支持平台（mode 2，OS_OTHER）：run_selftests_mode 启动时直接打印
 *  NOT-APPLICABLE 总行并返回 CCS_ST_RC_NOT_APPLICABLE（2），不再跑
 *  任何组（P2-4 deep9：零断言绝不返回 0 被误读为通过）。 */
#define CCS_ST_MODE_ALL 0
#define CCS_ST_MODE_RUNTIME 1
#define CCS_ST_MODE_SOURCE 2
int run_selftests_mode(int mode);
/* P2-4（deep9）：不支持平台早停的专用返回码——“不适用”不是“通过”，
 * 只看退出码的调用方也必须能区分。2 与用法错误同级，非失败个数。 */
#define CCS_ST_RC_NOT_APPLICABLE 2

/* D4-P1-10：SKIP-GROUP 行计数（定义见 tests/selftest.c）。子组 _WIN32 桩
 * 内打印 SKIP-GROUP 行后调用一次，使总行 SKIP-GROUP 组数与实际打印行数
 * 一致（桩只在 _WIN32 构建上编译进，POSIX 构建不受影响）。 */
void ccs_selftest_note_skip_group(void);

/* ---- GitHub Actions FAIL 注解登记（CI run #27/#28 教训） ----
 * CI 日志正文公开不可见（须 admin），annotations 是唯一公开通道；
 * 此前 FAIL 名只活在打印瞬间，连续两轮只能按 exit code 计数猜根因。
 * 各组 FAIL 产生点同步登记（实现 tests/selftest.c）；仅当
 * GITHUB_ACTIONS 环境变量存在时收集并在汇总后以 ::error:: 注解
 * 发射（全部 FAIL 名压缩进少数几条，防每步约 10 条上限截断），
 * 本地运行零分配、输出逐字不变。 */
void ccs_selftest_record_failf(const char *file, const char *func, int line,
                               const char *fmt, ...);
void ccs_selftest_fail_context(const char *ctx); /* NULL 清除 */

/* ---- spath() 返回值登记表（2026-12-09，ASan LSan 分片 B） ----
 * 各测试文件的 static spath() 返回 str_fmt() 分配的堆字符串，983 处调
 * 用点基本都不 free，默认 ASan 下 LSan 报 128 块 / 5786 字节泄漏（最大
 * 单项）。逐调用点加 free 改不动也容易漏，改为集中登记、退出前统一释放：
 *   spath_register(p)   各文件 spath() 返回前登记 p（NULL 入表是空操作）；
 *   spath_release(p)    已在调用点 free(spath 结果) 的位置改调本函数：
 *                       若 p 在表中则先摘除再 free，未在表中也照常 free
 *                       ——它是 free() 的安全代用品，避免退出清理时重复释放；
 *   spath_free_all()    run_selftests_mode() 返回前调一次，释放全部仍在
 *                       表中的 spath 结果；可重复调用（第二次是空操作）。
 * 登记表实现在 tests/selftest.c（单进程顺序跑组，无并发调用，无须加锁）。
 * 语义保证：spath() 仍返回可 free 的堆字符串；结果从不存入全局/长期结构，
 * 清理点在全部测试组跑完之后，之后不再使用任何 spath 结果。 */
void spath_register(char *p);
void spath_release(char *p);
void spath_free_all(void);

/* ---- 平台分桶（P1-4，Devin 审查 §P1-4） ----
 * 自检组按宿主依赖分桶（分桶表见 tests/selftest.c 的 k_linux_only_groups /
 * k_posix_generic_groups 与各测试文件头注释）：
 *  Linux-only：依赖 Linux 语义（/etc/passwd 与影子口令模型、utmp、
 *    systemd、Linux 检查项扫描、Linux 发行版 detect）。仅 OS_LINUX 跑。
 *  POSIX-generic：依赖 POSIX 文件/进程语义（沙箱内文件动词、fork/exec、
 *    信号、管道、配置解析）。Linux 与 BSD 宿主可跑，OS_OTHER 不跑。
 *  host-independent：纯函数（字符串/表/解析/脱敏），无系统调用依赖，
 *    任何宿主可跑。
 *  Windows-only：Windows 检查纯函数与引擎桩；在 POSIX 构建上与宿主无关，
 *    各模式都跑（_WIN32 构建走编译期 SKIP-GROUP 分支，不经本函数）。
 * ccs_selftest_platform_mode() 在 run_selftests 启动时做平台能力检测：
 *  0 = CCS_ST_RUN_ALL：Linux，全量跑；
 *  1 = CCS_ST_SKIP_LINUX_ONLY：BSD 等支持的非 Linux 平台，Linux-only 组跳过；
 *  2 = CCS_ST_UNSUPPORTED_HOST：OS_OTHER（如 macOS/Darwin），不支持平台——
 *      打印“selftest unsupported on this host”，Linux-only 与 POSIX-generic
 *      组整组跳过，只跑 host-independent 与 Windows-only 组，绝不直接崩溃；
 *  3 = CCS_ST_WINDOWS_SUBSET：Windows（仅 _WIN32 构建，编译期分支处理）。
 * ccs_selftest_print_skip_notice() 打印 mode 对应的提示 + SKIP-GROUP 行
 * （mode 0 不打印）。run_selftests 与回归自检共用同一函数：自检断言的
 * 就是 runner 实际打印的文本，不是副本。 */
#define CCS_ST_RUN_ALL 0
#define CCS_ST_SKIP_LINUX_ONLY 1
#define CCS_ST_UNSUPPORTED_HOST 2
#define CCS_ST_WINDOWS_SUBSET 3
int ccs_selftest_platform_mode(void);
void ccs_selftest_print_skip_notice(FILE *out, int mode);

/* ---- 沙箱父目录选择（deep9 分片 F，2026-12-11 容器非 root 实测） ----
 * txn 执行层对“用户可控命名空间”路径（/tmp/、/var/tmp/、$HOME/
 * 前缀，见 src/core/txn.c txn_path_is_user_controlled）强制不跟随
 * 符号链接——安全语义正确。非 root 自检沙箱若硬编码 /tmp，符号
 * 链接跟随类断言（fs_set 经链接改写目标等）必然 FAIL（uid 501
 * 容器实测 15 FAIL），与被测代码无关，是夹具前提问题。
 * ccs_test_sandbox_mkdtemp() 的父目录选择：
 *   root：恒 /tmp（与历史行为一致，root 不受上述限制）；
 *   非 root：可信 TMPDIR（绝对路径、非用户可控前缀、属主为 euid、
 *     非组/他人可写）→ 非用户可控且可写的 CWD（如容器 /work）→
 *     回落 /tmp。回落 /tmp 时符号链接跟随断言须用
 *     ccs_test_symlink_follow_blocked() 判定并等量 SKIP（前提
 *     缺失的诚实标注，不是掩盖失败：同一断言在可信父目录下真实
 *     执行并 PASS，容器 uid 501 已实测）。
 * 仅供含符号链接跟随断言的组使用；其余组维持 /tmp 模板不变，
 * 避免大面积改动与有意测 /tmp 语义的用例冲突。 */
#ifndef _WIN32
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

static inline int ccs_test_path_user_controlled(const char *p)
{
    const char *home;
    size_t hl;
    if (!p) return 0;
    if (strncmp(p, "/tmp/", 5) == 0) return 1;
    if (strncmp(p, "/var/tmp/", 9) == 0) return 1;
    home = getenv("HOME");
    if (home && *home) {
        hl = strlen(home);
        if (strncmp(p, home, hl) == 0 && p[hl] == '/') return 1;
    }
    return 0;
}

/* 沙箱在此路径下时，txn 是否会强制不跟随符号链接（非 root 且
 * 路径在用户可控命名空间）。 */
static inline int ccs_test_symlink_follow_blocked(const char *sandbox)
{
    return geteuid() != 0 && ccs_test_path_user_controlled(sandbox);
}

static inline int ccs_test_sandbox_mkdtemp(char *buf, size_t cap,
                                           const char *name)
{
    char parent[1024];
    const char *td;
    struct stat st;
    parent[0] = '\0';
    /* deep37 B-P2：尊重 TMPDIR 为沙箱根（root 亦然）——
     * 绝对路径、lstat 为目录非 symlink、可写、属主
     * euid 或 root、非组/他人可写（sticky 目录如 /tmp
     * 例外）；不满足回落旧口径。宿主 TMPDIR 指向慢盘/
     * noexec 时自检不再恒落 /tmp 误判。 */
    td = getenv("TMPDIR");
    if (td && td[0] == '/' &&
        lstat(td, &st) == 0 && S_ISDIR(st.st_mode) &&
        (st.st_uid == geteuid() || st.st_uid == 0) &&
        (!(st.st_mode & 0022) || (st.st_mode & S_ISVTX)) &&
        access(td, W_OK | X_OK) == 0)
        snprintf(parent, sizeof(parent), "%s", td);
    if (!parent[0] && geteuid() != 0) {
        if (getcwd(parent, sizeof(parent)) &&
            (ccs_test_path_user_controlled(parent) ||
             access(parent, W_OK | X_OK) != 0))
            parent[0] = '\0';
    }
    if (!parent[0]) snprintf(parent, sizeof(parent), "/tmp");
    if (snprintf(buf, cap, "%s/%s-XXXXXX", parent, name) >= (int)cap)
        return -1;
    if (!mkdtemp(buf)) return -1;
    /* deep37 B-P2：夹具显式 chmod 不受宿主 umask 影响 */
    chmod(buf, 0755);
    return 0;
}
#else /* _WIN32：同名 helper 的保守实现（集成修复：调用方 selftest.c/
 * parse/ape/fixture 未做平台守卫，F 片原守卫使 _WIN32 形态隐式声明；
 * M1_TEST_SRC 在 MinGW 构建被排除，此实现供 win32 语法门禁与将来
 * Windows 自检子集使用。语义保守：用户可控前缀判定与 POSIX 版一致，
 * symlink 跟随一律按“可能被拦”处理使相关断言 SKIP 而非误报；
 * 沙箱在 CWD 下以 _mkdir 独占创建。真机行为未验证（P0-1 残余）。 */
#include <stdlib.h>
#include <string.h>
#include <direct.h>

static inline int ccs_test_path_user_controlled(const char *p)
{
    const char *home;
    size_t hl;
    if (!p) return 0;
    if (strncmp(p, "/tmp/", 5) == 0) return 1;
    if (strncmp(p, "/var/tmp/", 9) == 0) return 1;
    home = getenv("HOME");
    if (home && *home) {
        hl = strlen(home);
        if (strncmp(p, home, hl) == 0 && p[hl] == '/') return 1;
    }
    return 0;
}

static inline int ccs_test_symlink_follow_blocked(const char *sandbox)
{
    return ccs_test_path_user_controlled(sandbox);
}

static inline int ccs_test_sandbox_mkdtemp(char *buf, size_t cap,
                                           const char *name)
{
    for (int i = 0; i < 1000; i++) {
        if (snprintf(buf, cap, "%s-%d", name, i) >= (int)cap) return -1;
        if (_mkdir(buf) == 0) return 0;
    }
    return -1;
}
#endif /* !_WIN32 */

#endif /* CCS_SELFTEST_H */
