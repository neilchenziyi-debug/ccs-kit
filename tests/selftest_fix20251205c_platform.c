/* selftest_fix20251205c_platform.c — 分片 C：P0-4（不支持的平台默认按
 * Linux 扫描）+ P1-4（APE selftest 在 macOS 上崩溃）回归自检
 * （Devin 审查 docs/review-v3-devin-2026-12-05.md §P0-4、§P1-4）。
 *
 * 背景：
 *  (P0-4) registry_all() 以 linux_merged() 为底座，仅 OS_WINDOWS 切
 *    Windows 表、BSD 切 BSD 表，OS_OTHER 直接落到 Linux 表；复审者在
 *    macOS 上实测 `scan --only users --json` 退出码 0 并输出 PASS
 *    （macOS 用户体系不等于 Linux /etc/passwd 模型），属误导性假信号。
 *    修复：registry_all() 在 OS_OTHER 上返空表（绝不回落 Linux 表，
 *    含 custom 在内一律为空——scan 门禁已先拒绝，注册表不留任何可跑的项）；
 *    cmd_scan 与 cmd_list_checks（默认路径）以
 *    registry_platform_supported() 显式 fail-closed（醒目错误 + 退出 1）。
 *    显式 --platform linux|windows|bsd|all 列的是指名 vendor 表（文档性质），
 *    不受门禁影响。
 *  (P1-4) 复审者在 macOS 上跑 APE selftest 得 segfault（退出码 139）：
 *    很多失败与 /tmp 是 symlink、Linux utmp/防火墙/POSIX 语义差异有关，
 *    但崩溃根因在真机上未定位。修复：run_selftests() 启动时做平台能力
 *    检测（ccs_selftest_platform_mode），并把自检组按宿主依赖分桶——
 *    Linux-only / POSIX-generic / host-independent / Windows-only
 *    （分桶表见 tests/selftest.c 的 k_linux_only_groups /
 *    k_posix_generic_groups 与本文件头注释；_WIN32 构建另有编译期
 *    SKIP-GROUP 分支）。非 Linux 宿主上 Linux-only 组整组 SKIP；
 *    不支持平台（OS_OTHER）上另打印“selftest unsupported on this host”，
 *    POSIX-generic 组也整组跳过，只跑 host-independent 与 Windows-only 组。
 *
 * 覆盖：
 *  (A) P0-4 注册表 fail-closed：注入 OS_OTHER → registry_all 返空表、
 *      registry_find 全 NULL、eng/registry_platform_supported() 为 0；
 *      注入 OS_LINUX / OS_FREEBSD / OS_WINDOWS → 各回对应表（与
 *      registry_platform_all 指名表逐项等长）且 supported 为 1；
 *      注入 OS_OTHER 时指名表（registry_platform_all）不受影响。
 *  (B) P1-4 门禁决策：注入各平台 → ccs_selftest_platform_mode() 返回
 *      0/1/2/3；ccs_selftest_print_skip_notice() 在 OS_OTHER 下输出
 *      “selftest unsupported on this host”+ SKIP-GROUP 行，在 BSD 下
 *      只提示 Linux-only 组跳过（不含 unsupported 字样、不含 POSIX-generic
 *      组），在 Linux 下不输出任何内容。断言的就是 runner 实际打印的
 *      同一函数，不是副本。
 *  (C) 注入点卫生：注入覆盖在 eng_probe_refresh() 后仍生效（覆盖是
 *      进程内状态，不是环境变量）；注入清除后恢复真实 uname 探测；
 *      设置 CCS_AUDIT_PLATFORM / CCS_AUDIT_OS 等环境变量不能改写
 *      平台判断（生产路径根本不读它们）；每个用例结束时清除注入，
 *      runner 末尾复核探测已回 Linux。
 *  (D) A5（deep8）：APE 在 Windows 宿主上的护栏——eng_has_windows_engine()
 *      在 POSIX/APE 构建恒为 0（_WIN32 构建恒为 1）；注入
 *      windows_host_no_engine 模拟 APE 在 Windows 上运行：os 仍为
 *      OS_OTHER 且 host_windows_no_engine=1，注册表返空表、门禁拒绝，
 *      指名表不受影响；注入 OS_WINDOWS 不带护栏旗标（原生构建语义）。
 *
 * 注入点生效范围（写清，与 src/engine/engine.h 注释一致）：
 *  eng_probe_inject_os()/eng_probe_inject_clear() 仅当编译时定义
 *  CCS_SELFTEST_BUILD 才存在（Makefile 给 src/engine/posix.o 与本文件
 *  的显式规则注入该宏，与 txn.o / selftest_compat.o 的先例一致；
 *  cosmo/bsd-native 构建全局带该宏；未定义该宏的构建里符号根本不存在）。
 *  生产路径绝不受环境变量/配置文件/命令行改写平台判断：注入点是进程内
 *  函数调用，无 CLI 标志、无环境变量、无配置项读取它；唯一调用方是
 *  tests/ 内的自检代码。eng_probe() 的真实路径仍是 uname。
 *
 * 不宣称的范围（诚实边界）：
 *  - 本机是 Linux，无法复现 macOS 崩溃本身；本组只验证“已加平台守卫
 *    并经模拟验证”，不宣称“已修复 macOS 崩溃”。
 *  - cmd_scan/cmd_list_checks 是 main.c 静态函数，进程内不可直接调用：
 *    本组覆盖的是它们调用的同一门禁函数（registry_platform_supported）
 *    与同一注册表行为（registry_all）；CLI 端到端见本文件末尾附录 smoke
 *    （协调员在真机/构建后跑）。
 *  - A5 的 APE 在 Windows 上真实执行未验证（本机无 Windows 真机/VM）：
 *    注入点只模拟 eng_probe() 在 Windows 宿主上的返回结果，不验证
 *    IsWindows() 本身的运行时探测（那条分支只在 __COSMOPOLITAN__
 *    构建里编译，Linux 自检走不到）；APE 在 Windows 上的实际拒绝
 *    信息须待 Windows 真机复核。
 *  - macOS 真机复核为待办：selftest 在 OS_OTHER 宿主上的实际表现
 *    （是否仍有其他组崩溃）须在 macOS 真机上跑 `./ccs-audit selftest`
 *    验证，本组只能证明门禁逻辑本身。
 *
 * 模式与 tests/selftest_fix20251205b_header.c 一致：mkdtemp 沙箱 +
 * 自有计数器；每个用例注入后必清（clear + eng_probe_refresh），
 * 绝不把注入态泄漏给后续自检组。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/engine/engine.h"
#include "../src/core/registry.h"
#include "../src/custom.h"
#include "selftest.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

/* 注入后恢复真实探测（每个用例结束时必调）。 */
static void restore_probe(void)
{
    eng_probe_inject_clear();
    eng_probe_refresh();
}

/* 把 FILE*（tmpfile）内容读成 NUL 结尾字符串（调用方 free）。 */
static char *read_tmpfile(FILE *f)
{
    long sz;
    char *buf;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) return NULL;
    sz = ftell(f);
    if (sz < 0) return NULL;
    rewind(f);
    buf = xmalloc((size_t)sz + 1);
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); return NULL; }
    buf[sz] = '\0';
    return buf;
}

/* notice 文本（tmpfile 捕获；调用方 free）。mode 由调用方先行注入决定。 */
static char *notice_text(int mode)
{
    FILE *f = tmpfile();
    char *s;
    if (!f) return NULL;
    ccs_selftest_print_skip_notice(f, mode);
    fflush(f);
    s = read_tmpfile(f);
    fclose(f);
    return s;
}

static int has_sub(const char *s, const char *needle)
{
    return s && needle && strstr(s, needle) != NULL;
}

/* ---- A 组：P0-4 注册表 fail-closed ---- */

static void test_registry_fail_closed_other(void)
{
    int n = -1;
    eng_probe_inject_os(OS_OTHER);
    CHECK(eng_probe()->os == OS_OTHER);
    CHECK(eng_platform_supported() == 0);
    CHECK(registry_platform_supported() == 0);
    CHECK(strcmp(eng_os_name(eng_probe()->os), "Other") == 0);
    /* 空表：含 custom 在内一律为空（scan 门禁已先拒绝）。 */
    CHECK(registry_all(&n) != NULL && n == 0);
    CHECK(registry_find("users") == NULL);
    CHECK(registry_find("bsd_cron_persistence") == NULL);
    CHECK(registry_find("win_password_policy") == NULL);
    restore_probe();
    CHECK(eng_probe()->os == OS_LINUX);
    CHECK(registry_platform_supported() == 1);
}

static void test_registry_linux(void)
{
    int n = -1, ln = -1, cn = -1;
    eng_probe_inject_os(OS_LINUX);
    CHECK(eng_platform_supported() == 1);
    CHECK(registry_platform_supported() == 1);
    CHECK(strcmp(eng_os_name(eng_probe()->os), "Linux") == 0);
    CHECK(registry_all(&n) != NULL && n > 100); /* Linux 表 119 项 + custom（B2 新增 required_software） */
    (void)registry_platform_all("linux", &ln);
    (void)custom_checks_items(&cn);
    CHECK(n == ln + cn); /* 与指名 Linux 表逐项等长（+ custom） */
    CHECK(registry_find("users") != NULL);
    CHECK(registry_find("bsd_cron_persistence") == NULL);
    CHECK(registry_find("win_password_policy") == NULL);
    restore_probe();
    CHECK(eng_probe()->os == OS_LINUX);
}

static void test_registry_bsd(void)
{
    int n = -1, bn = -1, cn = -1;
    eng_probe_inject_os(OS_FREEBSD);
    CHECK(eng_platform_supported() == 1);
    CHECK(registry_platform_supported() == 1);
    CHECK(strcmp(eng_os_name(eng_probe()->os), "FreeBSD") == 0);
    (void)registry_platform_all("bsd", &bn);
    (void)custom_checks_items(&cn);
    CHECK(bn == 10); /* 审查实测 BSD 10 项 */
    CHECK(registry_all(&n) != NULL && n == bn + cn);
    CHECK(registry_find("bsd_cron_persistence") != NULL);
    CHECK(registry_find("users") == NULL);
    CHECK(registry_find("win_password_policy") == NULL);
    restore_probe();
    CHECK(eng_probe()->os == OS_LINUX);
}

static void test_registry_windows(void)
{
    int n = -1, wn = -1, cn = -1;
    eng_probe_inject_os(OS_WINDOWS);
    CHECK(eng_platform_supported() == 1);
    CHECK(registry_platform_supported() == 1);
    CHECK(strcmp(eng_os_name(eng_probe()->os), "Windows") == 0);
    (void)registry_platform_all("windows", &wn);
    (void)custom_checks_items(&cn);
    CHECK(wn == 79); /* B2 新增 win_required_software 后 Windows 79 项 */
    CHECK(registry_all(&n) != NULL && n == wn + cn);
    CHECK(registry_find("win_password_policy") != NULL);
    CHECK(registry_find("users") == NULL);
    CHECK(registry_find("bsd_cron_persistence") == NULL);
    restore_probe();
    CHECK(eng_probe()->os == OS_LINUX);
}

/* 注入 OS_OTHER 时指名表不受影响（list-checks --platform 仍可列指名表）。 */
static void test_explicit_platform_tables_unaffected(void)
{
    int n = -1;
    const struct check_item *tab;
    int found_users = 0, found_bsd = 0, found_win = 0;
    eng_probe_inject_os(OS_OTHER);
    CHECK(registry_platform_supported() == 0);
    tab = registry_platform_all("linux", &n);
    CHECK(tab != NULL && n > 100);
    for (int i = 0; i < n; i++)
        if (strcmp(tab[i].id, "users") == 0) found_users = 1;
    CHECK(found_users == 1);
    tab = registry_platform_all("bsd", &n);
    CHECK(tab != NULL && n == 10);
    for (int i = 0; i < n; i++)
        if (strcmp(tab[i].id, "bsd_cron_persistence") == 0) found_bsd = 1;
    CHECK(found_bsd == 1);
    tab = registry_platform_all("windows", &n);
    CHECK(tab != NULL && n == 79);
    for (int i = 0; i < n; i++)
        if (strcmp(tab[i].id, "win_password_policy") == 0) found_win = 1;
    CHECK(found_win == 1);
    restore_probe();
    CHECK(eng_probe()->os == OS_LINUX);
}

/* ---- B 组：P1-4 门禁决策与提示文本 ---- */

static void test_gate_modes(void)
{
    eng_probe_inject_os(OS_OTHER);
    CHECK(ccs_selftest_platform_mode() == CCS_ST_UNSUPPORTED_HOST);
    eng_probe_inject_os(OS_FREEBSD);
    CHECK(ccs_selftest_platform_mode() == CCS_ST_SKIP_LINUX_ONLY);
    eng_probe_inject_os(OS_OPENBSD);
    CHECK(ccs_selftest_platform_mode() == CCS_ST_SKIP_LINUX_ONLY);
    eng_probe_inject_os(OS_NETBSD);
    CHECK(ccs_selftest_platform_mode() == CCS_ST_SKIP_LINUX_ONLY);
    eng_probe_inject_os(OS_LINUX);
    CHECK(ccs_selftest_platform_mode() == CCS_ST_RUN_ALL);
    eng_probe_inject_os(OS_WINDOWS);
    CHECK(ccs_selftest_platform_mode() == CCS_ST_WINDOWS_SUBSET);
    restore_probe();
    CHECK(ccs_selftest_platform_mode() == CCS_ST_RUN_ALL);
}

static void test_gate_notice_unsupported(void)
{
    char *s;
    int mode;
    eng_probe_inject_os(OS_OTHER);
    mode = ccs_selftest_platform_mode();
    CHECK(mode == CCS_ST_UNSUPPORTED_HOST);
    s = notice_text(mode);
    CHECK(s != NULL);
    if (s) {
        /* 明确提示（与 runner 同一函数输出的文本）。 */
        CHECK(has_sub(s, "selftest unsupported on this host"));
        CHECK(has_sub(s, "unsupported platform (Other)"));
        /* Linux-only 组整组 SKIP。 */
        CHECK(has_sub(s, "SKIP-GROUP test_vendor"));
        CHECK(has_sub(s, "SKIP-GROUP test_users_shadowfp"));
        CHECK(has_sub(s, "SKIP-GROUP linux2"));
        CHECK(has_sub(s, "SKIP-GROUP m2_forensics"));
        CHECK(has_sub(s, "SKIP-GROUP m1_detect"));
        /* POSIX-generic 组在不支持平台上也整组 SKIP。 */
        CHECK(has_sub(s, "SKIP-GROUP test_engine"));
        CHECK(has_sub(s, "SKIP-GROUP test_txn_fs"));
        CHECK(has_sub(s, "SKIP-GROUP m6_bake"));
        CHECK(has_sub(s, "SKIP-GROUP fix20251205_crit1"));
        free(s);
    }
    restore_probe();
    CHECK(ccs_selftest_platform_mode() == CCS_ST_RUN_ALL);
}

static void test_gate_notice_bsd(void)
{
    char *s;
    int mode;
    eng_probe_inject_os(OS_FREEBSD);
    mode = ccs_selftest_platform_mode();
    CHECK(mode == CCS_ST_SKIP_LINUX_ONLY);
    s = notice_text(mode);
    CHECK(s != NULL);
    if (s) {
        CHECK(has_sub(s, "Linux-only groups SKIPPED"));
        CHECK(has_sub(s, "SKIP-GROUP test_vendor"));
        CHECK(has_sub(s, "SKIP-GROUP test_users_shadowfp"));
        /* BSD 不是“不支持平台”：不得出现 unsupported 提示… */
        CHECK(!has_sub(s, "selftest unsupported on this host"));
        /* …且 POSIX-generic 组在 BSD 上继续跑，不得被 SKIP。
         * 注意 "SKIP-GROUP test_engine" 是 "SKIP-GROUP test_engine_fw"
         * 的前缀，须用 " (" 界定整词，否则误判。 */
        CHECK(!has_sub(s, "SKIP-GROUP test_engine ("));
        CHECK(!has_sub(s, "SKIP-GROUP test_txn_fs"));
        CHECK(!has_sub(s, "SKIP-GROUP m6_bake"));
        free(s);
    }
    restore_probe();
    CHECK(ccs_selftest_platform_mode() == CCS_ST_RUN_ALL);
}

static void test_gate_notice_linux(void)
{
    char *s;
    int mode;
    eng_probe_inject_os(OS_LINUX);
    mode = ccs_selftest_platform_mode();
    CHECK(mode == CCS_ST_RUN_ALL);
    s = notice_text(mode);
    CHECK(s != NULL);
    if (s) {
        CHECK(s[0] == '\0'); /* Linux 全量跑：不打印任何提示 */
        free(s);
    }
    restore_probe();
    CHECK(ccs_selftest_platform_mode() == CCS_ST_RUN_ALL);
}

static void test_os_names(void)
{
    CHECK(strcmp(eng_os_name(OS_LINUX), "Linux") == 0);
    CHECK(strcmp(eng_os_name(OS_WINDOWS), "Windows") == 0);
    CHECK(strcmp(eng_os_name(OS_FREEBSD), "FreeBSD") == 0);
    CHECK(strcmp(eng_os_name(OS_OPENBSD), "OpenBSD") == 0);
    CHECK(strcmp(eng_os_name(OS_NETBSD), "NetBSD") == 0);
    CHECK(strcmp(eng_os_name(OS_OTHER), "Other") == 0);
}

/* ---- C 组：注入点卫生（生产路径不受环境变量改写） ---- */

static void test_injection_hygiene(void)
{
    eng_probe_inject_os(OS_OTHER);
    CHECK(eng_probe()->os == OS_OTHER);
    /* 覆盖在 eng_probe_refresh() 后仍生效：覆盖是进程内状态，不是环境变量。 */
    eng_probe_refresh();
    CHECK(eng_probe()->os == OS_OTHER);
    restore_probe();
    CHECK(eng_probe()->os == OS_LINUX);
    /*  plausible 但不存在的环境变量改写不了平台判断（生产路径根本不读它们）。 */
    setenv("CCS_AUDIT_PLATFORM", "Other", 1);
    setenv("CCS_AUDIT_OS", "Darwin", 1);
    eng_probe_refresh();
    CHECK(eng_probe()->os == OS_LINUX);
    CHECK(eng_platform_supported() == 1);
    unsetenv("CCS_AUDIT_PLATFORM");
    unsetenv("CCS_AUDIT_OS");
    eng_probe_refresh();
    CHECK(eng_probe()->os == OS_LINUX);
}

/* ---- D 组：A5（deep8）APE 在 Windows 宿主上的护栏 ---- */

static void test_windows_host_no_engine(void)
{
    int n = -1;
    /* POSIX/APE 构建恒无原生 Windows 引擎（_WIN32 构建恒为 1，见 engine.h）。 */
#ifdef _WIN32
    CHECK(eng_has_windows_engine() == 1);
#else
    CHECK(eng_has_windows_engine() == 0);
#endif
    /* 模拟 APE 在 Windows 宿主上运行：os 仍为 OS_OTHER，护栏旗标为 1，
     * 注册表返空表、门禁拒绝，绝不静默跑 Linux/Windows 表。 */
    eng_probe_inject_windows_host_no_engine();
    CHECK(eng_probe()->os == OS_OTHER);
    CHECK(eng_probe()->host_windows_no_engine == 1);
    CHECK(eng_platform_supported() == 0);
    CHECK(registry_platform_supported() == 0);
    CHECK(registry_all(&n) != NULL && n == 0);
    CHECK(registry_find("win_password_policy") == NULL);
    CHECK(registry_find("users") == NULL);
    /* 指名表不受影响（list-checks --platform windows 仍可列指名表）。
     * 61 → 62：B2（deep8）新增 win_required_software。 */
    CHECK(registry_platform_all("windows", &n) != NULL && n == 79);
    restore_probe();
    CHECK(eng_probe()->os == OS_LINUX);
    CHECK(eng_probe()->host_windows_no_engine == 0);
    CHECK(registry_platform_supported() == 1);
    /* 原生 Windows 模拟（注入 OS_WINDOWS）不带护栏旗标：门禁放行。 */
    eng_probe_inject_os(OS_WINDOWS);
    CHECK(eng_probe()->host_windows_no_engine == 0);
    CHECK(registry_platform_supported() == 1);
    restore_probe();
    CHECK(eng_probe()->os == OS_LINUX);
}

int fix20251205c_platform_selftest_failures(void) { return g_fail; }
int fix20251205c_platform_selftest_skips(void) { return g_skip; }

void run_fix20251205c_platform_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20251205c-platform-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205c_platform: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_registry_fail_closed_other();
    test_registry_linux();
    test_registry_bsd();
    test_registry_windows();
    test_explicit_platform_tables_unaffected();
    test_gate_modes();
    test_gate_notice_unsupported();
    test_gate_notice_bsd();
    test_gate_notice_linux();
    test_os_names();
    test_injection_hygiene();
    test_windows_host_no_engine();
    /* 末尾复核：注入态不得泄漏给后续自检组（win11_c/d/e/f 在本组之后跑）。 */
    CHECK(eng_probe()->os == OS_LINUX);
    CHECK(registry_platform_supported() == 1);
    CHECK(ccs_selftest_platform_mode() == CCS_ST_RUN_ALL);
    printf("selftest_fix20251205c_platform: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205c_platform: 清理沙箱失败：%s\n", g_sandbox);
    restore_probe();
}

/* 附：CLI 端到端 smoke（协调员跑；cmd_scan/cmd_list_checks 为 main.c
 * 静态函数，进程内不可直接调用，端到端只能在 shell 层验证）：
 *  Linux 正常路径（本次改动后须全绿）：
 *    ./ccs-audit scan --only users
 *      退出 0（users 通过）或 2（users FAIL），stdout 含 checklist；
 *      不得出现“不支持的平台”。
 *    ./ccs-audit list-checks | head -3
 *      退出 0，列出 Linux 检查项（含 users）。
 *    ./ccs-audit list-checks --platform linux | grep -c users  → ≥1
 *    ./ccs-audit list-checks --platform all  → 退出 0，三平台都列出。
 *    ./ccs-audit selftest  → 退出 0；首行附近无
 *      “selftest unsupported on this host”，总计 FAIL 0。
 *  非 Linux 真机（macOS/Darwin 等 OS_OTHER 宿主，待办复核）：
 *    ./ccs-audit scan --only users --json
 *      退出 1，stderr 含“不支持的平台（Other）”，stdout 不输出 JSON，
 *      不得出现 users 的 PASS 行（复审原问题即在此）。
 *    ./ccs-audit list-checks
 *      退出 1，stderr 含“不支持的平台”。
 *    ./ccs-audit list-checks --platform linux
 *      退出 0（指名表不受门禁影响，仍可列出作对照）。
 *    ./ccs-audit selftest
 *      首行附近打印“selftest unsupported on this host”，
 *      随后为 SKIP-GROUP 行，退出 0 且不崩溃（不出现 segfault/139）。
 *  负向对照（手动）：把 src/core/registry.c 的 registry_all() 内
 *  OS_OTHER 返空表分支临时注释掉后重建，`make selftest` 里本组
 *  test_registry_fail_closed_other 应变红（registry_all 在 OS_OTHER
 *  下仍返 Linux 表）；恢复后重跑变绿。
 *
 * A5（deep8）Windows 宿主 APE smoke（待办：Windows 真机，目标平台
 * Windows Server 2022；本机无 Windows 真机/VM，无法执行）：
 *    ./ccs-audit-cp-win11.com scan --only win_password_policy
 *      退出 1，stderr 含“检测到 Windows 宿主，但本构建不含原生 Windows 引擎”，
 *      不得出现任何 PASS/FAIL 行（拒绝在取锁/读配置之前）。
 *    ./ccs-audit-cp-win11.com list-checks
 *      退出 1，stderr 含同样拒绝信息。
 *    ./ccs-audit-cp-win11.com list-checks --platform windows | grep -c win_password_policy  → ≥1
 *      （指名表不受门禁影响，仍可列出作对照）。
 *    make cp-artifact-win 构建时 stdout 须含“POSIX-only APE，不含原生 Windows 引擎”横幅，
 *    且 dist/manifest-win11.json 含 "windows_runtime_engine": "none (POSIX-only APE; ...)。"
 */
