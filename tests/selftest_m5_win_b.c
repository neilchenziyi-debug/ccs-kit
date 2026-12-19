/* selftest_m5_win_b.c — v3 M5-C Windows 宽度批 B 自检（设计 §3.7/§5.5）。
 * 暴露 void run_m5_win_b_selftests(void)（由 tests/selftest.c 的
 * run_selftests 接入）与 int m5_win_b_selftest_failures(void)。
 *
 * 覆盖 src/vendor/windows/checks_win_b.c 的 8 项批 B 检查：
 *   win_installed_apps / win_service_baseline / win_process_listeners /
 *   win_windows_update_scan / win_file_acl / win_firewall_rules /
 *   win_browser_policies / win_required_software（B2 新增）
 *
 *   1. 元数据：8 个 id 均在注册表内（windows_win_b_checks 8 项 +
 *      registry_platform_all("windows") 78 项含全部 8 个）、难度 3 DEEP +
 *      4 MID + 1 BASE（win_required_software）、CP 类别与 §3.7 首列一致、
 *      group/risk 与注册表一致、fix 序相对位置合理。
 *   2. 模板：win11=59 项（含 8 个批 B id）、windows-server=23 项（不含批 B
 *      id）、cp-win11 的 22 条 EV（含 13 条批 B 空值 EV）与 4 条
 *      audit-only override（forensics + 3 项 deep 批 B，任务二双锁）。
 *   3. fix_tier：profile_load_all 选中 cp-win11 后 3 项 deep audit-only
 *      （fix_enabled=0、tier=-2），4 项 mid 在 cp-core 下 fix_enabled=1；
 *      只选中 win11 时 3 项 deep 不带 override（逐 profile 作用域，M2
 *      全局生效教训的反例锁定）。
 *   4. 纯解析器正/反用例（fake Windows 文本）：apps（含 WINGET 行）、
 *      services、listeners（含 IPv6 [::1]:8080 / [::]:443）、update
 *      （PENDING=-1 COM 失败降级）、acls、fw rules，以及纯判定辅助
 *      （系统二进制名/路径、伪装判定、宽松属主、内置防火墙组）。
 *   5. Linux 宿主 scan/fix 门控：8 项 scan 返回 F_UNSUPPORTED、fix 返回 2
 *      （直接调用验证；非 Linux 宿主时本组计 SKIP）。
 *   6. 双开门行为：3 项 deep 的 [core] destructive 与对应 [windows.*]
 *      确认键缺省均为 0；任一门未开时 fix 返回 2、零动作；双开后在 Linux
 *      宿主上仍返回 2、零动作（Windows 门在前——排队内容本身无法在
 *      Linux 上执行，见第 8 组 txn 动词形状锁定与已知限制）。
 *   7. 行为决策表（fake 解析记录 + 导出纯谓词，镜像 scan/fix 的分类语义）：
 *      服务分层、监听关联、ACL 判定、防火墙 FAIL/WARN 分界、更新三态、
 *      软件基线、浏览器 EV/门缺省；以及场景基线未声明时只 INFO。
 *   8. 干运行行为（dry-run txn）：fix 会排队的动词形状逐项锁定
 *      （msiexec /x {GUID} /quiet /norestart、winget uninstall --id、
 *      SVC STOP/DISABLE、UsoClient StartScan、icacls 备份→改权顺序、
 *      Disable-NetFirewallRule、reg.exe 写 DWORD）；dry-run 提交不改系统；
 *      txn_queue_run_static 拒绝含 ';' / "$(" 的原串（UninstallString
 *      注入面的 txn 层锁）。
 *   9. 源码级守卫锁：fix 体内 Windows 门之后的排序/禁令在 Linux 上无法
 *      执行，故用函数体文本断言锁定（仅当源码在工作树内可读时执行，
 *      否则 SKIP）：ACL 先 /save 备份后 /remove:g 改权、update 只有
 *      StartScan 一个 q_argv 且无 Install、apps 不拼 UninstallString
 *      原串（无 txn_queue_run_static）、firewall 有 "if (!fail)
 *      continue;"、listeners fix 体内无任何排队调用。M7 须在真实
 *      Windows 11 镜像上把这些锁复核为行为。
 *
 * 已知限制（须 M7 真实 Windows 11 镜像复核）：
 *   - 各 scan/fix 的 Windows 真机语义在 Linux 宿主上无法执行——本组
 *     断言的是门控行为、纯解析器决定的判定语义、配置门缺省值与 txn
 *     动词语义；双开后的实际排队内容、COM/PS 通道行为、耗时均须 M7 复核。
 *   - winget 表头按 2+ 空格切列的解析器（win_b_parse_winget_lines）是
 *     checks_win_b.c 内的 static 函数，未导出：切不出 3 列的行静默丢弃
 *     只能读码确认，本文件只覆盖导出的 WINGET= 结构化行解析。
 *   - 浏览器策略键解析（reg_query_value_b 等）同样为 static：本文件只
 *     覆盖 EV/门缺省与 reg.exe 写 DWORD 的 txn 动词形状。
 *   - 变异自证见协调员汇报：①③ 为可观测谓词变异（行为转红），②④⑤
 *     为源码级锁变异（函数体变异转红），均已实际跑通。
 *
 * 仅 POSIX 构建编入（见 Makefile M1_TEST_SRC 与 tests/selftest.c 的
 * _WIN32 守卫）；运行目录为工作树根（与既有 selftest 相同假设），模板
 * 目录可用 CCS_AUDIT_PROFILES_DIR 覆盖，档位表可用
 * CCS_AUDIT_FIX_TIER_DEFAULTS 覆盖。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/cp_categories.h"
#include "../src/core/check_difficulty.h"
#include "../src/core/fix_tier.h"
#include "../src/core/profile.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/engine/winutil.h"
#include "../src/vendor/windows/checks_win_a.h"
#include "../src/vendor/windows/checks_win_b.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int m5_win_b_selftest_failures(void) { return g_fail; }
int m5_win_b_selftest_skips(void) { return g_skip; }

static const char *m5b_profiles_dir(void)
{
    const char *d = getenv("CCS_AUDIT_PROFILES_DIR");
    return (d && *d) ? d : "configs/profiles";
}

static const char *m5b_tiers_path(void)
{
    const char *p = getenv("CCS_AUDIT_FIX_TIER_DEFAULTS");
    return (p && *p) ? p : "configs/fix_tier_defaults.conf";
}

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m5_win_b: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* 8 项批 B id（注册表顺序，即 checks_win_b.c 表顺序）。 */
static const char *const WIN_B_IDS[8] = {
    "win_installed_apps", "win_service_baseline", "win_process_listeners",
    "win_windows_update_scan", "win_file_acl", "win_firewall_rules",
    "win_browser_policies", "win_required_software",
};

/* 3 项 deep（§3.2.1 deep 行）与 4 项 mid。 */
static const char *const WIN_B_DEEP[3] = {
    "win_installed_apps", "win_service_baseline", "win_file_acl",
};
static const char *const WIN_B_MID[4] = {
    "win_process_listeners", "win_windows_update_scan",
    "win_firewall_rules", "win_browser_policies",
};

/* Windows 平台表内按 id 取项（registry_find 只查当前平台表，Linux
 * 宿主上查不到 Windows 项，故此处直接查 windows 合并表）。 */
static const struct check_item *win_b_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}

/* ---- 源码级守卫锁辅助（第 9 组）：读整份 checks_win_b.c ---- */

static char *g_win_b_src = NULL;

static int src_load(void)
{
    if (g_win_b_src) return 1;
    FILE *f = fopen("src/vendor/windows/checks_win_b.c", "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 0; }
    g_win_b_src = xmalloc((size_t)sz + 1);
    size_t got = fread(g_win_b_src, 1, (size_t)sz, f);
    g_win_b_src[got] = '\0';
    fclose(f);
    return 1;
}

/* 函数体区间：从 func 标记起，到下一个顶层 "\nstatic " 为止（无则到文件尾）。 */
static int src_body_range(const char *func, const char **begin, const char **end)
{
    if (!g_win_b_src || !func) return 0;
    const char *b = strstr(g_win_b_src, func);
    if (!b) return 0;
    const char *e = strstr(b + 1, "\nstatic ");
    if (!e) e = g_win_b_src + strlen(g_win_b_src);
    if (begin) *begin = b;
    if (end) *end = e;
    return 1;
}

static int src_body_has(const char *func, const char *needle)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle) return 0;
    const char *p = strstr(b, needle);
    return p != NULL && p < e;
}

static int src_body_count(const char *func, const char *needle)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle || !*needle) return 0;
    int n = 0;
    const char *p = b;
    while (p < e && (p = strstr(p, needle)) != NULL && p < e) {
        n++;
        p += strlen(needle);
    }
    return n;
}

/* 有界子串查找：只在 [begin, end) 内找 needle。 */
static const char *bounded_strstr(const char *begin, const char *end,
                                  const char *needle)
{
    size_t nl = strlen(needle);
    if (nl == 0) return begin;
    for (const char *p = begin; p + (long)nl <= end; p++)
        if (strncmp(p, needle, nl) == 0) return p;
    return NULL;
}

/* 函数体内首个同时含 needle 与 line_must 的行的偏移（相对源码起始）；
 * line_must 为 NULL 时退化为首次出现；缺失返回 -1。 */
static long src_body_line_index(const char *func, const char *needle,
                                const char *line_must)
{
    const char *b = NULL, *e = NULL;
    if (!src_body_range(func, &b, &e) || !needle) return -1;
    const char *p = b;
    while (p < e) {
        const char *nl = strchr(p, '\n');
        const char *lend = (nl && nl < e) ? nl : e;
        const char *hit = bounded_strstr(p, lend, needle);
        if (hit && (!line_must || bounded_strstr(p, lend, line_must)))
            return (long)(hit - g_win_b_src);
        if (!nl) break;
        p = nl + 1;
    }
    return -1;
}

/* ---- 1. 元数据 ---- */

static void test_metadata(void)
{
    /* 注册表：批 B 表 8 项，且为同一批 id。 */
    CHECK(windows_win_b_checks_count == 8);
    for (int i = 0; i < 8; i++) {
        CHECK(strcmp(windows_win_b_checks[i].id, WIN_B_IDS[i]) == 0);
        CHECK(windows_win_b_checks[i].scan != NULL);
        CHECK(windows_win_b_checks[i].fix != NULL);
    }
    /* Windows 合并表 78 项（共享 win_* 20 + Server 角色 3 + 批 A 8 + 批 B 8 + 全补 23），
     * 含全部 8 个批 B id；id 全局唯一。 */
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    CHECK(all != NULL);
    CHECK(n == 79);
    for (int i = 0; i < 8; i++) {
        int in_win = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(all[j].id, WIN_B_IDS[i]) == 0) in_win = 1;
        CHECK(in_win);
    }
    CHECK(registry_check_unique_ids() == 0);
    /* registry_find 只查当前平台表：Linux 宿主上 Windows 项不可见
     *（上文已断言 windows 合并表含 8 个），这是引擎既定语义。 */
    if (eng_probe()->os == OS_LINUX)
        CHECK(registry_find("win_installed_apps") == NULL);
    else
        SKIP("非 Linux 宿主，registry_find 平台隔离断言不适用");

    /* 难度：3 DEEP + 4 MID（§3.2.1 矩阵；NULL/未知 id 一律 BASE）。 */
    for (int i = 0; i < 3; i++)
        CHECK(check_difficulty(WIN_B_DEEP[i]) == DIFF_DEEP);
    for (int i = 0; i < 4; i++)
        CHECK(check_difficulty(WIN_B_MID[i]) == DIFF_MID);
    CHECK(check_difficulty(NULL) == DIFF_BASE);

    /* CP 类别与设计 §3.7 首列一致（一个 id 多类别时取主类别，全名见
     * cp_categories.c）。 */
    static const char *const want_cat[8] = {
        "Policy violations: files and/or services",
        "Insecure services",
        "Malware",
        "Updates",
        "File sharing and permissions",
        "Firewall",
        "Access control and settings",
        "Policy violations: files and/or services",
    };
    for (int i = 0; i < 8; i++)
        CHECK(strcmp(cp_category_of(WIN_B_IDS[i]), want_cat[i]) == 0);

    /* group / risk 与注册表一致。 */
    static const char *const want_group[8] = {
        "files", "services", "services", "updates",
        "files", "network", "desktop", "files",
    };
    static const int want_risk[8] = {
        RISK_HIGH, RISK_HIGH, RISK_MED, RISK_MED,
        RISK_HIGH, RISK_MED, RISK_MED, RISK_HIGH,
    };
    for (int i = 0; i < 8; i++) {
        const struct check_item *it = win_b_item(WIN_B_IDS[i]);
        CHECK(it != NULL && strcmp(it->group, want_group[i]) == 0);
        CHECK(it != NULL && it->risk == want_risk[i]);
    }

    /* fix 序位置合理：8 项均在显式 FIX_ORDER 表内（>=0），且相对次序为
     * 服务（service_baseline、process_listeners）→ 更新
     * （windows_update_scan）→ 网络（firewall_rules）→ 桌面
     * （browser_policies）→ 文件（installed_apps、file_acl）；
     * 新增的 win_required_software 紧跟 win_required_services 之后、
     * 在 service_baseline 与 update_scan 之前（服务组内）。 */
    int idx[8];
    for (int i = 0; i < 8; i++) {
        idx[i] = registry_fix_order_index(WIN_B_IDS[i]);
        CHECK(idx[i] >= 0);
    }
    /* idx 下标：0 installed_apps, 1 service_baseline, 2 process_listeners,
     * 3 update_scan, 4 file_acl, 5 firewall_rules, 6 browser_policies,
     * 7 required_software */
    CHECK(idx[3] < idx[5]);
    CHECK(idx[5] < idx[6]);
    CHECK(idx[6] < idx[0]);
    CHECK(idx[0] < idx[4]);
    CHECK(idx[7] < idx[1]);
    CHECK(idx[7] < idx[3]);
}

/* ---- 2. 模板 ---- */

static int profile_has_enabled(const struct profile *pr, const char *id)
{
    for (int i = 0; i < pr->n_enabled; i++)
        if (strcmp(pr->enabled[i], id) == 0) return 1;
    return 0;
}

/* profile 的 EV 平行数组中取 (check, key) 的值；无此条目返回 NULL。 */
static const char *profile_ev_val(const struct profile *pr,
                                  const char *check, const char *key)
{
    for (int i = 0; i < pr->n_ev; i++)
        if (strcmp(pr->ev_check[i], check) == 0 &&
            strcmp(pr->ev_key[i], key) == 0)
            return pr->ev_val[i];
    return NULL;
}

/* profile 的 override 平行数组中取 check 的值；无此条目返回 NULL。 */
static const char *profile_ov_val(const struct profile *pr, const char *check)
{
    for (int i = 0; i < pr->n_ov; i++)
        if (strcmp(pr->ov_check[i], check) == 0) return pr->ov_val[i];
    return NULL;
}

static int load_win_templates(void)
{
    char path[PATH_MAX];
    cfg_reset();
    snprintf(path, sizeof(path), "%s/win11.conf", m5b_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/windows-server.conf", m5b_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/cp-win11.conf", m5b_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    if (profile_build_candidates() != 0) return 0;
    return 1;
}

static void test_templates(void)
{
    CHECK(load_win_templates());
    const struct profile *w11 = profile_find("win11");
    const struct profile *srv = profile_find("windows-server");
    const struct profile *cp = profile_find("cp-win11");
    CHECK(w11 != NULL && srv != NULL && cp != NULL);
    if (!w11 || !srv || !cp) return;

    /* 继承链与 fix_tier。 */
    CHECK(cp->inherits && strcmp(cp->inherits, "win11") == 0);
    CHECK(w11->fix_tier && strcmp(w11->fix_tier, "base") == 0);
    CHECK(cp->fix_tier && strcmp(cp->fix_tier, "cp-core") == 0);
    CHECK(srv->fix_tier && strcmp(srv->fix_tier, "base") == 0);

    /* 启用集：Windows 合并表 78 项；win11 = 共享 20 + 批 A 8 + 批 B 8 + 全补 23 = 59 项，
     * windows-server = 全集 78 项（deep12 B-P1-2）；cp-win11 不改启用集。 */
    int n = 0;
    CHECK(registry_platform_all("windows", &n) != NULL);
    CHECK(n == 79);
    CHECK(w11->n_enabled == 60);
    CHECK(srv->n_enabled == 76); /* deep15 P0-3 */
    /* 批 B 8 项进 win11/cp-win11；win_required_software 自 deep9
     * P2-41 起也进 windows-server，其余 7 项不进。 */
    for (int i = 0; i < 8; i++) {
        CHECK(profile_has_enabled(w11, WIN_B_IDS[i]));
        CHECK(profile_has_enabled(srv, WIN_B_IDS[i])); /* deep12 B-P1-2 全集 */
        CHECK(profile_has_enabled(cp, WIN_B_IDS[i]));
    }

    /* cp-win11 的 69 条 EV：25 条有值，44 条为空值声明（空 = 未声明）。
     * 批 B 13 条（全部场景驱动，留空）计入；此处只断言 13 条批 B EV
     * 与新增的 win_required_software EV。 */
    CHECK(cp->n_ev == 71); /* 89pts +2 EV */
    const char *v;
    v = profile_ev_val(cp, "win_installed_apps", "required_apps");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_installed_apps", "prohibited_apps");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_service_baseline", "allowed_services");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_service_baseline", "prohibited_services");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_process_listeners", "allowed_listeners");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_windows_update_scan", "max_days_since_last_scan");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_file_acl", "allowed_everyone_paths");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_file_acl", "repair_paths");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_firewall_rules", "allowed_rules");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_firewall_rules", "prohibited_rules");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_browser_policies", "allowed_extensions");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_browser_policies", "prohibited_extensions");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_browser_policies", "expected_default_browser");
    CHECK(v != NULL && strcmp(v, "") == 0);
    /* B2 新增：win_required_software 的 required_software EV 留空 = 未声明。 */
    v = profile_ev_val(cp, "win_required_software", "required_software");
    CHECK(v != NULL && strcmp(v, "") == 0);

    /* 任务二双锁：cp-win11 的 audit-only override 共 14 条——forensics
     *（M4-A 先例）+ 3 项 deep 批 B + 全补 10 条（B 片 1 + D 片 8 + F 片 1）；
     * 作用域只在 cp-win11，win11 底座无 override（M2 全局生效教训的反例锁定）。 */
    CHECK(cp->n_ov == 13); /* deep16 */
    CHECK(w11->n_ov == 0);
    for (int i = 0; i < 3; i++) {
        v = profile_ov_val(cp, WIN_B_DEEP[i]);
        CHECK(v != NULL && strcmp(v, "audit-only") == 0);
    }
    /* 4 项 mid 无 override（cp-core 档位下可修复，见第 3 组）。 */
    CHECK(profile_ov_val(cp, "win_process_listeners") == NULL);
    CHECK(profile_ov_val(cp, "win_browser_policies") == NULL);
    cfg_reset();
}

/* ---- 3. fix_tier ---- */

static void test_fix_tier(void)
{
    /* 显式选中 cp-win11（跳过 detect），档位表走出厂文件。 */
    CHECK(profile_load_all(m5b_tiers_path(), "cp-win11") == 0);
    CHECK(profile_selected_name() != NULL &&
          strcmp(profile_selected_name(), "cp-win11") == 0);
    /* 3 项 deep audit-only：fix_enabled=0、tier=-2（FIX_TIER_AUDIT_ONLY）。 */
    for (int i = 0; i < 3; i++) {
        CHECK(fix_tier_check_enabled(WIN_B_DEEP[i]) == 0);
        CHECK(fix_tier_check_tier(WIN_B_DEEP[i]) == FIX_TIER_AUDIT_ONLY);
    }
    /* 4 项 mid 在 cp-core 下 fix_enabled=1；未声明项缺省归属 base（tier 0）。 */
    for (int i = 0; i < 4; i++) {
        CHECK(fix_tier_check_enabled(WIN_B_MID[i]) == 1);
        CHECK(fix_tier_check_tier(WIN_B_MID[i]) == 0);
    }
    /* 生效 config 里的 override 落位（3 项 deep）。 */
    const char *v;
    for (int i = 0; i < 3; i++) {
        char *sec = str_fmt("checks.%s", WIN_B_DEEP[i]);
        v = cfg_get(sec, "fix_tier");
        CHECK(v != NULL && strcmp(v, "audit-only") == 0);
        free(sec);
    }
    /* 空值 EV 视同未声明。 */
    cfg_reset();

    /* 逐 profile 作用域：只选中 win11 底座时 3 项 deep 不带 override。
     * deep29 B-P2-11：危险项 base 默认关、cp-core 开放，win11
     * 底座（base）下 fix_enabled=0、归属 cp-core。 */
    CHECK(profile_load_all(m5b_tiers_path(), "win11") == 0);
    for (int i = 0; i < 3; i++) {
        CHECK(fix_tier_check_enabled(WIN_B_DEEP[i]) == 0);
        CHECK(fix_tier_check_tier(WIN_B_DEEP[i]) == 1);
    }
    cfg_reset();
}

/* ---- 4. 纯解析器 ---- */

static void test_parser_apps(void)
{
    const char *text =
        "APP=Google Chrome|VER=120.0.6099.71|PUB=Google LLC|UNINST=\"C:\\Program Files\\Google\\Chrome\\Application\\120.0.6099.71\\Installer\\setup.exe\" --uninstall|LOC=C:\\Program Files\\Google\\Chrome\\Application\r\n"
        "APP=7-Zip|VER=23.01|PUB=Igor Pavlov|UNINST=C:\\Program Files\\7-Zip\\Uninstall.exe|LOC=\n"
        "APP=BadTool|VER=1.0|PUB=|UNINST=MsiExec.exe /X{12345678-1234-1234-1234-123456789ABC}|LOC=C:\\Tools\n"
        "WINGET=Microsoft Edge|ID=Microsoft.Edge|VER=120.0.2210.61\n"
        "WINGET=Some App|ID=Vendor.SomeApp|VER=2.0\n"
        "app=Notepad++|VER=8.6|PUB=Don Ho|UNINST=C:\\Program Files\\Notepad++\\uninstall.exe|LOC=\n"
        "APP=|VER=1.0\n"
        "JUNK=not an app\n";
    struct win_b_app *apps = NULL;
    int n = 0;
    CHECK(win_b_parse_apps(text, &apps, &n) == 6 && n == 6);
    if (n == 6) {
        CHECK(strcmp(apps[0].name, "Google Chrome") == 0);
        CHECK(strcmp(apps[0].ver, "120.0.6099.71") == 0);
        CHECK(strcmp(apps[0].pub, "Google LLC") == 0);
        CHECK(contains(apps[0].uninst, "setup.exe"));
        CHECK(contains(apps[0].loc, "Chrome"));
        CHECK(strcmp(apps[0].winget_id, "") == 0 && apps[0].from_winget == 0);
        CHECK(strcmp(apps[1].name, "7-Zip") == 0);
        CHECK(strcmp(apps[1].ver, "23.01") == 0);
        CHECK(strcmp(apps[2].name, "BadTool") == 0);
        CHECK(strcmp(apps[2].pub, "") == 0); /* PUB 为空字段 */
        CHECK(contains(apps[2].uninst, "{12345678-1234-1234-1234-123456789ABC}"));
        CHECK(strcmp(apps[3].name, "Microsoft Edge") == 0);
        CHECK(apps[3].from_winget == 1);
        CHECK(strcmp(apps[3].winget_id, "Microsoft.Edge") == 0);
        /* 小写 app= 前缀亦命中（大小写不敏感），空名行与 JUNK 行被丢弃。 */
        CHECK(strcmp(apps[5].name, "Notepad++") == 0 && apps[5].from_winget == 0);
    }
    win_b_free_apps(apps, n);
    CHECK(win_b_parse_apps(NULL, NULL, NULL) == 0);
    CHECK(win_b_parse_apps("", NULL, NULL) == 0);
    CHECK(win_b_parse_apps("JUNK=1\n", NULL, NULL) == 0);
    win_b_free_apps(NULL, 0); /* 空指针释放须安全 */
}

static void test_parser_services(void)
{
    const char *text =
        "SVC=Spooler|DISP=Print Spooler|PATH=C:\\Windows\\System32\\spoolsv.exe|START=Auto|STATE=Running|STARTNAME=LocalSystem|SIG=SYS|MS=True\n"
        "SVC=EvilSvc|DISP=Evil|PATH=C:\\Users\\alice\\AppData\\Roaming\\evil.exe|START=Auto|STATE=Running|STARTNAME=alice|SIG=NotSigned|MS=False\n"
        "SVC=HelperSvc|DISP=Helper|PATH=C:\\Program Files\\Helper\\helper.exe|START=Manual|STATE=Stopped|STARTNAME=LocalService|SIG=NotSigned|MS=False\n"
        "SVC=svchost|DISP=Fake Host|PATH=C:\\Temp\\svchost.exe|START=Auto|STATE=Running|STARTNAME=LocalSystem|SIG=NotSigned|MS=False\n"
        "SVC=BareSvc\n";
    struct win_b_service *svcs = NULL;
    int n = 0;
    CHECK(win_b_parse_services(text, &svcs, &n) == 5 && n == 5);
    if (n == 5) {
        CHECK(strcmp(svcs[0].name, "Spooler") == 0);
        CHECK(strcmp(svcs[0].path, "C:\\Windows\\System32\\spoolsv.exe") == 0);
        CHECK(strcmp(svcs[0].start_mode, "Auto") == 0);
        CHECK(strcmp(svcs[0].state, "Running") == 0);
        CHECK(strcmp(svcs[0].sig, "SYS") == 0 && svcs[0].ms_signed == 1);
        CHECK(contains(svcs[1].path, "AppData"));
        CHECK(svcs[1].ms_signed == 0 && strcmp(svcs[1].sig, "NotSigned") == 0);
        CHECK(strcmp(svcs[2].start_mode, "Manual") == 0);
        CHECK(strcmp(svcs[3].name, "svchost") == 0);
        CHECK(contains(svcs[3].path, "Temp"));
        /* 字段缺失时的缺省：空串、未签名。 */
        CHECK(strcmp(svcs[4].name, "BareSvc") == 0);
        CHECK(strcmp(svcs[4].path, "") == 0);
        CHECK(svcs[4].ms_signed == 0 && strcmp(svcs[4].sig, "") == 0);
    }
    win_b_free_services(svcs, n);
    CHECK(win_b_parse_services(NULL, NULL, NULL) == 0);
    win_b_free_services(NULL, 0);
}

static void test_parser_listeners(void)
{
    const char *text =
        "LISTEN=0.0.0.0:445|PROTO=TCP|PID=1234|PROC=svchost|PATH=C:\\Windows\\System32\\svchost.exe|PPID=0|PPROC=|SIG=SYS|MS=True\n"
        "LISTEN=[::1]:8080|PROTO=TCP|PID=2345|PROC=evil|PATH=C:\\Users\\alice\\AppData\\evil.exe|PPID=2344|PPROC=explorer|SIG=NotSigned|MS=False\n"
        "LISTEN=[::]:443|PROTO=TCP|PID=3456|PROC=svchost|PATH=C:\\Windows\\System32\\svchost.exe|PPID=0|PPROC=|SIG=SYS|MS=True\n"
        "LISTEN=127.0.0.1:3389|PROTO=TCP|PID=4567|PROC=TermService|PATH=C:\\Windows\\System32\\svchost.exe|PPID=0|PPROC=|SIG=SYS|MS=True\n"
        "LISTEN=192.168.1.10:9000|PROTO=UDP|PID=5678|PROC=orphan|PATH=|PPID=-1|PPROC=|SIG=|MS=False\n"
        "LISTEN=10.0.0.5|PROTO=TCP|PID=6789|PROC=noport|PATH=C:\\Temp\\x.exe|PPID=1|PPROC=init|SIG=NotSigned|MS=False\n";
    struct win_b_listener *ls = NULL;
    int n = 0;
    CHECK(win_b_parse_listeners(text, &ls, &n) == 6 && n == 6);
    if (n == 6) {
        CHECK(strcmp(ls[0].local, "0.0.0.0") == 0 && ls[0].port == 445);
        CHECK(strcmp(ls[0].proto, "TCP") == 0 && ls[0].pid == 1234);
        /* IPv6：地址本身含 ':'，端口取最后一个 ':' 之后；括号去掉。 */
        CHECK(strcmp(ls[1].local, "::1") == 0 && ls[1].port == 8080);
        CHECK(contains(ls[1].path, "AppData"));
        CHECK(strcmp(ls[3].local, "127.0.0.1") == 0 && ls[3].port == 3389);
        /* 进程已退出：PATH 为空、PPID=-1、UDP 协议原样保留。 */
        CHECK(strcmp(ls[4].proto, "UDP") == 0 && ls[4].port == 9000);
        CHECK(strcmp(ls[4].path, "") == 0 && ls[4].ppid == -1);
        /* 无冒号的地址：端口 -1、local 为空（不误解析）。 */
        CHECK(ls[5].port == -1 && strcmp(ls[5].local, "") == 0);
    }
    win_b_free_listeners(ls, n);
    CHECK(win_b_parse_listeners(NULL, NULL, NULL) == 0);
    win_b_free_listeners(NULL, 0);
}

static void test_parser_update(void)
{
    struct win_b_update u;
    const char *t1 =
        "UPDATE=LASTSCAN_DAYS=5|INSTALL_DAYS=2|REBOOT=False|PENDING=3\n";
    CHECK(win_b_parse_update(t1, &u) == 0);
    CHECK(u.last_scan_days == 5);
    CHECK(u.reboot_pending == 0);
    CHECK(u.pending == 3);
    /* COM 搜索失败降级：PENDING=-1（数量未知）、最后扫描时间未知。 */
    const char *t2 =
        "UPDATE=LASTSCAN_DAYS=-1|INSTALL_DAYS=-1|REBOOT=True|PENDING=-1\n";
    CHECK(win_b_parse_update(t2, &u) == 0);
    CHECK(u.pending == -1);
    CHECK(u.last_scan_days == -1);
    CHECK(u.reboot_pending == 1);
    /* 多 UPDATE 行时取第一行（PS 只输出一行；重复行不以后者覆盖）。 */
    const char *t3 =
        "UPDATE=LASTSCAN_DAYS=40|INSTALL_DAYS=1|REBOOT=False|PENDING=0\n"
        "UPDATE=LASTSCAN_DAYS=1|INSTALL_DAYS=1|REBOOT=False|PENDING=0\n";
    CHECK(win_b_parse_update(t3, &u) == 0);
    CHECK(u.last_scan_days == 40);
    CHECK(win_b_parse_update("NOUPDATE=1\n", &u) == -1);
    CHECK(win_b_parse_update(NULL, &u) == -1);
    CHECK(win_b_parse_update("", &u) == -1);
}

static void test_parser_acls(void)
{
    /* 注意：线格式的布尔是 True/False（PS 脚本原文），不是 0/1。 */
    const char *text =
        "ACL=C:\\Users\\Public|OWNER=S-1-5-18|EW=True|GW=False|ER=True|AW=False\n"
        "ACL=C:\\ProgramData\\Share|OWNER=S-1-5-18|EW=False|GW=True|ER=False|AW=False\n"
        "ACL=C:\\Windows\\System32\\config|OWNER=S-1-1-0|EW=False|GW=False|ER=True|AW=True\n"
        "ACL=C:\\Windows\\Temp|OWNER=S-1-5-18|EW=False|GW=False|ER=False|AW=False\n"
        "ACL=C:\\NoFlags|OWNER=S-1-5-18\n";
    struct win_b_acl *acls = NULL;
    int n = 0;
    CHECK(win_b_parse_acls(text, &acls, &n) == 5 && n == 5);
    if (n == 5) {
        CHECK(strcmp(acls[0].path, "C:\\Users\\Public") == 0);
        CHECK(strcmp(acls[0].owner, "S-1-5-18") == 0);
        CHECK(acls[0].everyone_write == 1 && acls[0].everyone_read == 1);
        CHECK(acls[1].guests_write == 1);
        CHECK(strcmp(acls[2].owner, "S-1-1-0") == 0);
        CHECK(acls[2].anon_write == 1 && acls[2].everyone_read == 1);
        CHECK(acls[3].everyone_write == 0 && acls[3].guests_write == 0 &&
              acls[3].anon_write == 0 && acls[3].everyone_read == 0);
        /* 布尔字段缺失时缺省为 0（不误判 FAIL）。 */
        CHECK(acls[4].everyone_write == 0 && acls[4].guests_write == 0 &&
              acls[4].anon_write == 0 && acls[4].everyone_read == 0);
    }
    win_b_free_acls(acls, n);
    CHECK(win_b_parse_acls(NULL, NULL, NULL) == 0);
    win_b_free_acls(NULL, 0);
}

static void test_parser_fw_rules(void)
{
    const char *text =
        "RULE=CoreNet-1|DISP=Core Networking|DIR=Inbound|ACT=Allow|EN=True|PROF=Domain,Private,Public|PROG=|SVC=|PROTO=Any|PORT=|REMOTE=Any|GRP=Core Networking|EXISTS=True\n"
        "RULE=BadRule|DISP=Bad|DIR=Inbound|ACT=Allow|EN=True|PROF=Public|PROG=C:\\Temp\\bad.exe|SVC=|PROTO=TCP|PORT=4444|REMOTE=Any|GRP=Custom|EXISTS=False\n"
        "RULE=AppRule|DISP=My App|DIR=Inbound|ACT=Allow|EN=True|PROF=Private|PROG=C:\\Program Files\\MyApp\\app.exe|SVC=|PROTO=TCP|PORT=8080|REMOTE=Any|GRP=MyApp|EXISTS=True\n"
        "RULE=PortRule|DISP=Port Only|DIR=Inbound|ACT=Allow|EN=True|PROF=Public|PROG=|SVC=|PROTO=UDP|PORT=53|REMOTE=8.8.8.8|GRP=|EXISTS=True\n"
        "RULE=OffRule|DISP=Off|DIR=Inbound|ACT=Allow|EN=False|PROF=Public|PROG=C:\\Windows\\System32\\svchost.exe|SVC=|PROTO=TCP|PORT=80|REMOTE=Any|GRP=Core Networking\n";
    struct win_b_fw_rule *rules = NULL;
    int n = 0;
    CHECK(win_b_parse_fw_rules(text, &rules, &n) == 5 && n == 5);
    if (n == 5) {
        CHECK(strcmp(rules[0].name, "CoreNet-1") == 0);
        CHECK(strcmp(rules[0].group, "Core Networking") == 0);
        CHECK(contains(rules[1].program, "Temp"));
        CHECK(rules[1].prog_exists == 0 && strcmp(rules[1].localport, "4444") == 0);
        CHECK(contains(rules[2].program, "Program Files"));
        CHECK(rules[2].prog_exists == 1);
        CHECK(strcmp(rules[3].program, "") == 0);
        CHECK(strcmp(rules[3].remoteaddr, "8.8.8.8") == 0);
        /* EN=False → enabled 0；EXISTS 缺失时缺省为 1（程序存在或无程序）。 */
        CHECK(rules[4].enabled == 0 && rules[4].prog_exists == 1);
    }
    win_b_free_fw_rules(rules, n);
    CHECK(win_b_parse_fw_rules(NULL, NULL, NULL) == 0);
    win_b_free_fw_rules(NULL, 0);
}

/* ---- 纯判定辅助 ---- */

static void test_pure_system_names(void)
{
    /* 系统二进制名：去路径、去后缀、大小写不敏感。 */
    CHECK(win_b_is_system_binary_name("svchost") == 1);
    CHECK(win_b_is_system_binary_name("SVCHOST.EXE") == 1);
    CHECK(win_b_is_system_binary_name("C:\\Windows\\System32\\svchost.exe") == 1);
    CHECK(win_b_is_system_binary_name("csrss") == 1);
    /* 负对照：形似系统名（svch0st，0 代 o）不是系统名；实现只做精确名
     * 比对，编辑距离近似名不在本谓词内（M7 复核是否需距离判定）。 */
    CHECK(win_b_is_system_binary_name("svch0st.exe") == 0);
    CHECK(win_b_is_system_binary_name("notepad.exe") == 0);
    CHECK(win_b_is_system_binary_name("svchost.exe.bak") == 0);
    CHECK(win_b_is_system_binary_name("") == 0);
    CHECK(win_b_is_system_binary_name(NULL) == 0);

    /* 系统路径：System32 / SysWOW64 / %SystemRoot% 引用；裸名回落名判定。 */
    CHECK(win_b_path_is_system("C:\\Windows\\System32\\svchost.exe") == 1);
    CHECK(win_b_path_is_system("C:\\Windows\\SysWOW64\\foo.dll") == 1);
    CHECK(win_b_path_is_system("svchost.exe") == 1);
    CHECK(win_b_path_is_system("C:\\Users\\alice\\svchost.exe") == 0);
    /* 无尾随反斜杠的 "…\\System32" 本身不算系统路径（须为目录下文件）。 */
    CHECK(win_b_path_is_system("C:\\Windows\\System32") == 0);
    CHECK(win_b_path_is_system("") == 0);
    CHECK(win_b_path_is_system(NULL) == 0);

    /* 用户可写目录：Temp/AppData/Public/Downloads/Desktop/ProgramData。 */
    CHECK(win_b_path_in_user_writable("C:\\Temp\\x.exe") == 1);
    CHECK(win_b_path_in_user_writable("C:\\Users\\alice\\AppData\\Roaming\\x.exe") == 1);
    CHECK(win_b_path_in_user_writable("C:\\Users\\Public\\x.exe") == 1);
    CHECK(win_b_path_in_user_writable("D:\\Downloads\\evil.exe") == 1);
    /* Program Files 与 System32 不是用户可写目录（防火墙 WARN 行的
     * 分界线，变异 M-B3 的靶点）。 */
    CHECK(win_b_path_in_user_writable("C:\\Program Files\\MyApp\\app.exe") == 0);
    CHECK(win_b_path_in_user_writable("C:\\Windows\\System32\\x.exe") == 0);
    CHECK(win_b_path_in_user_writable(NULL) == 0);
}

static void test_pure_masquerade(void)
{
    /* 服务名即系统名：System32 下 + 签名正常才不算伪装。 */
    CHECK(win_b_service_is_masquerade("svchost",
          "C:\\Windows\\System32\\svchost.exe", 1) == 0);
    CHECK(win_b_service_is_masquerade("svchost",
          "C:\\Users\\alice\\svchost.exe", 0) == 1);
    CHECK(win_b_service_is_masquerade("svchost", NULL, 1) == 1);
    /* 二进制 basename 为系统名：System32 下但签名者非 Microsoft 仍算伪装。 */
    CHECK(win_b_service_is_masquerade("Spooler",
          "C:\\Windows\\System32\\spoolsv.exe", 1) == 0);
    CHECK(win_b_service_is_masquerade("Spooler",
          "C:\\Windows\\System32\\spoolsv.exe", 0) == 1);
    CHECK(win_b_service_is_masquerade("MySvc",
          "C:\\Temp\\svchost.exe", 0) == 1);
    /* 合法第三方服务：名与路径均非系统名。 */
    CHECK(win_b_service_is_masquerade("MySvc",
          "C:\\Program Files\\app\\app.exe", 1) == 0);
    /* 近似名 svch0st 不触发精确名判定（见上组注释）。 */
    CHECK(win_b_service_is_masquerade("svch0st",
          "C:\\Temp\\svch0st.exe", 0) == 0);
}

static void test_pure_owner_fwgroup(void)
{
    /* 宽松属主 SID：Everyone / Guests / 匿名登录。 */
    CHECK(win_b_owner_is_loose("S-1-1-0") == 1);
    CHECK(win_b_owner_is_loose("S-1-5-32-546") == 1);
    CHECK(win_b_owner_is_loose("S-1-5-7") == 1);
    CHECK(win_b_owner_is_loose("S-1-5-18") == 0);
    CHECK(win_b_owner_is_loose(NULL) == 0);

    /* 内置防火墙组：'@' 开头（FirewallAPI.dll 资源串）或内置组名表。 */
    CHECK(win_b_fw_group_builtin("@FirewallAPI.dll,-12345") == 1);
    CHECK(win_b_fw_group_builtin("Core Networking") == 1);
    CHECK(win_b_fw_group_builtin("Remote Desktop") == 1);
    CHECK(win_b_fw_group_builtin("Windows Defender") == 1);
    CHECK(win_b_fw_group_builtin("My Custom Group") == 0);
    CHECK(win_b_fw_group_builtin("") == 0);
    CHECK(win_b_fw_group_builtin(NULL) == 0);
}

/* ---- 5. Linux 宿主 scan/fix 门控 ---- */

static struct txn *mk_dry_txn(const char *item, struct txn_round **round_out)
{
    char *bd = spath("bk");
    FILE *devnull = fopen("/dev/null", "w");
    struct txn_round *r = txn_round_begin(bd, devnull ? devnull : stderr);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 1);
    if (round_out) *round_out = r;
    return t;
}

static void test_linux_gate(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，门控断言不适用");
        return;
    }
    for (int i = 0; i < 8; i++) {
        const struct check_item *it = win_b_item(WIN_B_IDS[i]);
        CHECK(it != NULL);
        if (!it) continue;
        /* scan：恰一条 F_UNSUPPORTED，不伪造 PASS/FAIL。 */
        struct findings f = {0};
        CHECK(it->scan(&f) == 0);
        CHECK(findings_status(&f) == F_UNSUPPORTED);
        CHECK(f.n == 1);
        if (i == 0 && f.n == 1)
            CHECK(contains(f.v[0].detail, "非 Windows 宿主"));
        findings_free(&f);
        /* fix：dry-run txn 下返回 2（跳过），零动作排队。 */
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn(WIN_B_IDS[i], &r);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
}

/* ---- 6. 双开门行为 ---- */

static void test_double_door(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，双开门断言不适用");
        return;
    }
    cfg_reset();
    /* 6 个确认键缺省均为 0（未开）。 */
    CHECK(cfg_get_bool("core", "destructive", 0) == 0);
    CHECK(cfg_get_bool("windows.apps", "uninstall_apps", 0) == 0);
    CHECK(cfg_get_bool("windows.services", "disable_services", 0) == 0);
    CHECK(cfg_get_bool("windows.acl", "repair_acl", 0) == 0);
    CHECK(cfg_get_bool("windows.firewall", "disable_rules", 0) == 0);
    CHECK(cfg_get_bool("windows.update", "trigger_scan", 0) == 0);

    /* 3 项 deep：确认键与 destructive 的四种组合在 Linux 上 fix 均返回
     * 2、零动作（Windows 门在前；双开后才排队的内容见第 8 组 txn 形状
     * 锁定，真实排队须 M7 在 Windows 上复核）。 */
    static const char *const confirm_sec[3] = {
        "windows.apps", "windows.services", "windows.acl",
    };
    static const char *const confirm_key[3] = {
        "uninstall_apps", "disable_services", "repair_acl",
    };
    for (int i = 0; i < 3; i++) {
        /* 全关。 */
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn(WIN_B_DEEP[i], &r);
        const struct check_item *it = win_b_item(WIN_B_DEEP[i]);
        CHECK(t != NULL && it != NULL);
        if (t && it) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
        /* 只开 destructive。 */
        cfg_set_sourced("core", "destructive", "1", CFG_SRC_CLI);
        r = NULL;
        t = mk_dry_txn(WIN_B_DEEP[i], &r);
        if (t && it) {
            CHECK(it->fix(t) == 2);
            txn_free(t);
        }
        if (r) txn_round_end(r);
        /* 只开确认键。 */
        cfg_set_sourced("core", "destructive", "0", CFG_SRC_CLI);
        cfg_set_sourced(confirm_sec[i], confirm_key[i], "1", CFG_SRC_CLI);
        r = NULL;
        t = mk_dry_txn(WIN_B_DEEP[i], &r);
        if (t && it) {
            CHECK(it->fix(t) == 2);
            txn_free(t);
        }
        if (r) txn_round_end(r);
        /* 双开：Linux 上仍返回 2、零动作（Windows 门优先于双开门）。 */
        cfg_set_sourced("core", "destructive", "1", CFG_SRC_CLI);
        r = NULL;
        t = mk_dry_txn(WIN_B_DEEP[i], &r);
        CHECK(t != NULL && it != NULL);
        if (t && it) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
        cfg_set_sourced("core", "destructive", "0", CFG_SRC_CLI);
        cfg_set_sourced(confirm_sec[i], confirm_key[i], "0", CFG_SRC_CLI);
    }

    /* firewall（mid，双开门）：关/开均返回 2、零动作。 */
    cfg_set_sourced("windows.firewall", "disable_rules", "1", CFG_SRC_CLI);
    cfg_set_sourced("core", "destructive", "1", CFG_SRC_CLI);
    {
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn("win_firewall_rules", &r);
        const struct check_item *it = win_b_item("win_firewall_rules");
        if (t && it) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
    cfg_reset();

    /* update：trigger_scan 单门（无 destructive 门），开/关均返回 2。 */
    cfg_set_sourced("windows.update", "trigger_scan", "1", CFG_SRC_CLI);
    {
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn("win_windows_update_scan", &r);
        const struct check_item *it = win_b_item("win_windows_update_scan");
        if (t && it) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
    cfg_reset();

    /* process_listeners：fix 恒返回 2（无任何门可开，M5-A 决定）。 */
    cfg_set_sourced("core", "destructive", "1", CFG_SRC_CLI);
    {
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn("win_process_listeners", &r);
        const struct check_item *it = win_b_item("win_process_listeners");
        if (t && it) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
    /* browser：无确认门，Linux 上同样返回 2、零动作。 */
    {
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn("win_browser_policies", &r);
        const struct check_item *it = win_b_item("win_browser_policies");
        if (t && it) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
    cfg_reset();
}

/* ---- 7. 行为决策表（fake 解析记录 + 导出纯谓词） ---- */

/* 大小写不敏感子串查找（测试本地辅助）。 */
static const char *m5b_find_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return NULL;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return p;
    }
    return NULL;
}

/* 服务二进制是否位于热点用户可写目录（scan 侧静态副本的测试镜像：
 * Temp/Tmp/AppData/Public/Downloads/Desktop；ProgramData 不在此列）。 */
static int m5b_svc_hot(const char *path)
{
    if (!path) return 0;
    static const char *const MARKS[] = {
        "\\Temp\\", "\\Tmp\\", "AppData\\", "Users\\Public",
        "\\Downloads\\", "\\Desktop\\", NULL
    };
    for (int i = 0; MARKS[i]; i++)
        if (m5b_find_ci(path, MARKS[i])) return 1;
    return 0;
}

/* 服务分层镜像：'P'=通过/跳过，'W'=WARN，'F'=FAIL。 */
static char m5b_svc_verdict(const struct win_b_service *s)
{
    if (win_b_service_is_masquerade(s->name, s->path, s->ms_signed)) return 'F';
    if (m5b_svc_hot(s->path)) return 'F';
    if (s->path[0] && !s->ms_signed &&
        strcasecmp(s->sig, "Valid") != 0 && strcasecmp(s->sig, "SYS") != 0) {
        if (strcasecmp(s->start_mode, "Auto") == 0) return 'F';
        return 'W';
    }
    if (win_b_path_in_user_writable(s->path) && !win_b_path_is_system(s->path))
        return 'W';
    return 'P';
}

/* 监听关联镜像：'L'=回环跳过，'S'=系统监听只计数，'W'=WARN，'F'=FAIL。 */
static char m5b_listener_verdict(const struct win_b_listener *l)
{
    if (strncmp(l->local, "127.", 4) == 0 || strcmp(l->local, "::1") == 0)
        return 'L';
    if (l->path[0] && win_b_path_is_system(l->path) && l->ms_signed) return 'S';
    if (!l->path[0]) return 'W';
    if (win_b_service_is_masquerade(l->proc, l->path, l->ms_signed)) return 'F';
    if (win_b_path_in_user_writable(l->path)) return 'F';
    if (l->ppid < 0 || !l->pproc[0]) return 'W';
    if (!l->ms_signed && strcasecmp(l->sig, "Valid") != 0) return 'W';
    return 'W';
}

/* ACL 判定镜像：'F'=FAIL，'P'=PASS。 */
static char m5b_acl_verdict(const struct win_b_acl *a)
{
    if (a->everyone_write || a->guests_write || a->anon_write ||
        win_b_owner_is_loose(a->owner))
        return 'F';
    if (a->everyone_read && m5b_find_ci(a->path, "System32\\config"))
        return 'F';
    return 'P';
}

/* 防火墙分界镜像：'D'=内置只计数，'F'=FAIL（可禁用），'W'=WARN（绝不自动禁用）。 */
static char m5b_fw_verdict(const struct win_b_fw_rule *r)
{
    if (win_b_fw_group_builtin(r->group)) return 'D';
    if (r->program[0] && !r->prog_exists) return 'F';
    if (r->program[0] &&
        (win_b_path_in_user_writable(r->program) ||
         (win_b_is_system_binary_name(r->program) &&
          !win_b_path_is_system(r->program))))
        return 'F';
    return 'W';
}

static void test_behavior_decisions(void)
{
    cfg_reset();
    /* 场景基线未声明时只 INFO：4 条批 B 场景键均为 NULL。 */
    CHECK(win_a_scenario_list("win_installed_apps", "required_apps") == NULL);
    CHECK(win_a_scenario_list("win_service_baseline", "allowed_services") == NULL);
    CHECK(win_a_scenario_list("win_process_listeners", "allowed_listeners") == NULL);
    CHECK(win_a_scenario_list("win_file_acl", "repair_paths") == NULL);

    /* 服务分层：系统服务通过、热点目录 FAIL、未签名自动 FAIL/手动 WARN、
     * 伪装名 FAIL、字段缺失行通过（不误判）。 */
    const char *stext =
        "SVC=Spooler|DISP=Print Spooler|PATH=C:\\Windows\\System32\\spoolsv.exe|START=Auto|STATE=Running|STARTNAME=LocalSystem|SIG=SYS|MS=True\n"
        "SVC=EvilSvc|DISP=Evil|PATH=C:\\Users\\alice\\AppData\\Roaming\\evil.exe|START=Auto|STATE=Running|STARTNAME=alice|SIG=NotSigned|MS=False\n"
        "SVC=HelperSvc|DISP=Helper|PATH=C:\\Program Files\\Helper\\helper.exe|START=Manual|STATE=Stopped|STARTNAME=LocalService|SIG=NotSigned|MS=False\n"
        "SVC=svchost|DISP=Fake Host|PATH=C:\\Temp\\svchost.exe|START=Auto|STATE=Running|STARTNAME=LocalSystem|SIG=NotSigned|MS=False\n"
        "SVC=svchost|DISP=Host Process|PATH=C:\\Windows\\System32\\svchost.exe|START=Auto|STATE=Running|STARTNAME=LocalSystem|SIG=SYS|MS=True\n"
        "SVC=BareSvc\n";
    struct win_b_service *svcs = NULL;
    int ns = 0;
    CHECK(win_b_parse_services(stext, &svcs, &ns) == 6 && ns == 6);
    if (ns == 6) {
        CHECK(m5b_svc_verdict(&svcs[0]) == 'P');
        CHECK(m5b_svc_verdict(&svcs[1]) == 'F');
        CHECK(m5b_svc_verdict(&svcs[2]) == 'W');
        CHECK(m5b_svc_verdict(&svcs[3]) == 'F');
        /* 合法 System32 svchost 服务通过（伪装判定的负对照）。 */
        CHECK(m5b_svc_verdict(&svcs[4]) == 'P');
        /* 字段缺失行通过（不误判）。 */
        CHECK(m5b_svc_verdict(&svcs[5]) == 'P');
    }
    win_b_free_services(svcs, ns);

    /* 监听关联：回环跳过、系统监听只计数、已退出 WARN、伪装/用户可写
     * FAIL、孤儿 WARN。 */
    const char *ltext =
        "LISTEN=0.0.0.0:445|PROTO=TCP|PID=1234|PROC=svchost|PATH=C:\\Windows\\System32\\svchost.exe|PPID=0|PPROC=|SIG=SYS|MS=True\n"
        "LISTEN=[::1]:8080|PROTO=TCP|PID=2345|PROC=evil|PATH=C:\\Users\\alice\\AppData\\evil.exe|PPID=2344|PPROC=explorer|SIG=NotSigned|MS=False\n"
        "LISTEN=[::]:443|PROTO=TCP|PID=3456|PROC=svchost|PATH=C:\\Windows\\System32\\svchost.exe|PPID=0|PPROC=|SIG=SYS|MS=True\n"
        "LISTEN=127.0.0.1:3389|PROTO=TCP|PID=4567|PROC=TermService|PATH=C:\\Windows\\System32\\svchost.exe|PPID=0|PPROC=|SIG=SYS|MS=True\n"
        "LISTEN=192.168.1.10:9000|PROTO=UDP|PID=5678|PROC=orphan|PATH=|PPID=-1|PPROC=|SIG=|MS=False\n"
        "LISTEN=0.0.0.0:9001|PROTO=TCP|PID=6789|PROC=evil|PATH=C:\\Users\\alice\\AppData\\evil.exe|PPID=100|PPROC=explorer|SIG=NotSigned|MS=False\n"
        "LISTEN=0.0.0.0:9002|PROTO=TCP|PID=7890|PROC=svchost|PATH=C:\\Temp\\svchost.exe|PPID=100|PPROC=explorer|SIG=NotSigned|MS=False\n"
        "LISTEN=0.0.0.0:9003|PROTO=TCP|PID=8901|PROC=orphan2|PATH=C:\\Program Files\\App\\app.exe|PPID=-1|PPROC=|SIG=Valid|MS=True\n";
    struct win_b_listener *ls = NULL;
    int nl = 0;
    CHECK(win_b_parse_listeners(ltext, &ls, &nl) == 8 && nl == 8);
    if (nl == 8) {
        CHECK(m5b_listener_verdict(&ls[0]) == 'S');
        CHECK(m5b_listener_verdict(&ls[1]) == 'L'); /* ::1 回环优先于可疑路径 */
        CHECK(m5b_listener_verdict(&ls[2]) == 'S'); /* [::] 不是回环 */
        CHECK(m5b_listener_verdict(&ls[3]) == 'L');
        CHECK(m5b_listener_verdict(&ls[4]) == 'W'); /* 已退出，只给线索 */
        CHECK(m5b_listener_verdict(&ls[5]) == 'F'); /* 用户可写目录 */
        CHECK(m5b_listener_verdict(&ls[6]) == 'F'); /* 伪装系统名 */
    }
    win_b_free_listeners(ls, nl);

    /* ACL 判定：Everyone/Guests/匿名写与宽松属主 FAIL；关键配置目录
     * Everyone 可读 FAIL；公共目录仅可读 PASS。 */
    const char *atext =
        "ACL=C:\\Users\\Public|OWNER=S-1-5-18|EW=True|GW=False|ER=True|AW=False\n"
        "ACL=C:\\ProgramData\\Share|OWNER=S-1-5-18|EW=False|GW=True|ER=False|AW=False\n"
        "ACL=C:\\Windows\\System32\\config|OWNER=S-1-1-0|EW=False|GW=False|ER=True|AW=True\n"
        "ACL=C:\\Windows\\Temp|OWNER=S-1-5-18|EW=False|GW=False|ER=False|AW=False\n"
        "ACL=C:\\Windows\\System32\\config|OWNER=S-1-5-18|EW=False|GW=False|ER=True|AW=False\n"
        "ACL=C:\\Users\\Public\\Docs|OWNER=S-1-5-18|EW=False|GW=False|ER=True|AW=False\n";
    struct win_b_acl *acls = NULL;
    int na = 0;
    CHECK(win_b_parse_acls(atext, &acls, &na) == 6 && na == 6);
    if (na == 6) {
        CHECK(m5b_acl_verdict(&acls[0]) == 'F');
        CHECK(m5b_acl_verdict(&acls[1]) == 'F');
        CHECK(m5b_acl_verdict(&acls[2]) == 'F');
        CHECK(m5b_acl_verdict(&acls[3]) == 'P');
        CHECK(m5b_acl_verdict(&acls[4]) == 'F'); /* 关键目录可读即 FAIL */
    }
    win_b_free_acls(acls, na);

    /* 防火墙分界：内置只计数、程序缺失 FAIL、用户可写 FAIL、其余 WARN
     *（WARN 级绝不自动禁用——变异 M-B3 的靶点）；场景禁止子串命中 FAIL。 */
    const char *ftext =
        "RULE=CoreNet-1|DISP=Core Networking|DIR=Inbound|ACT=Allow|EN=True|PROF=Domain,Private,Public|PROG=|SVC=|PROTO=Any|PORT=|REMOTE=Any|GRP=Core Networking|EXISTS=True\n"
        "RULE=BadRule|DISP=Bad|DIR=Inbound|ACT=Allow|EN=True|PROF=Public|PROG=C:\\Temp\\bad.exe|SVC=|PROTO=TCP|PORT=4444|REMOTE=Any|GRP=Custom|EXISTS=False\n"
        "RULE=AppRule|DISP=My App|DIR=Inbound|ACT=Allow|EN=True|PROF=Private|PROG=C:\\Program Files\\MyApp\\app.exe|SVC=|PROTO=TCP|PORT=8080|REMOTE=Any|GRP=MyApp|EXISTS=True\n"
        "RULE=PortRule|DISP=Port Only|DIR=Inbound|ACT=Allow|EN=True|PROF=Public|PROG=|SVC=|PROTO=UDP|PORT=53|REMOTE=8.8.8.8|GRP=|EXISTS=True\n";
    struct win_b_fw_rule *rules = NULL;
    int nf = 0;
    CHECK(win_b_parse_fw_rules(ftext, &rules, &nf) == 4 && nf == 4);
    if (nf == 4) {
        CHECK(m5b_fw_verdict(&rules[0]) == 'D');
        CHECK(m5b_fw_verdict(&rules[1]) == 'F');
        CHECK(m5b_fw_verdict(&rules[2]) == 'W');
        CHECK(m5b_fw_verdict(&rules[3]) == 'W');
        /* 场景禁止清单按唯一名/显示名/程序路径子串命中。 */
        CHECK(m5b_find_ci(rules[1].display, "Bad") != NULL);
    }
    win_b_free_fw_rules(rules, nf);

    /* 更新三态：超期 FAIL、待安装 FAIL、COM 失败 WARN、待重启 WARN。 */
    struct win_b_update u;
    CHECK(win_b_parse_update(
        "UPDATE=LASTSCAN_DAYS=40|INSTALL_DAYS=1|REBOOT=False|PENDING=0\n", &u) == 0);
    CHECK(u.last_scan_days > 30); /* 超过缺省上限 30 天 → FAIL */
    CHECK(win_b_parse_update(
        "UPDATE=LASTSCAN_DAYS=5|INSTALL_DAYS=2|REBOOT=False|PENDING=3\n", &u) == 0);
    CHECK(u.pending > 0); /* 有待安装更新 → FAIL（人工安装，工具绝不自动装） */
    CHECK(win_b_parse_update(
        "UPDATE=LASTSCAN_DAYS=5|INSTALL_DAYS=2|REBOOT=False|PENDING=-1\n", &u) == 0);
    CHECK(u.pending == -1); /* COM 失败 → WARN 降级，不假阴性 */
    CHECK(win_b_parse_update(
        "UPDATE=LASTSCAN_DAYS=5|INSTALL_DAYS=2|REBOOT=True|PENDING=0\n", &u) == 0);
    CHECK(u.reboot_pending == 1); /* 待重启 → WARN，工具绝不自动重启 */

    /* 软件基线：禁止子串命中、必需缺失、standalone 系统名 FAIL/其余 WARN。 */
    const char *apptext =
        "APP=Google Chrome|VER=120.0|PUB=Google LLC|UNINST=C:\\setup.exe|LOC=\n"
        "APP=BadTool|VER=1.0|PUB=|UNINST=MsiExec.exe /X{12345678-1234-1234-1234-123456789ABC}|LOC=\n";
    struct win_b_app *apps = NULL;
    int napp = 0;
    CHECK(win_b_parse_apps(apptext, &apps, &napp) == 2 && napp == 2);
    if (napp == 2) {
        CHECK(m5b_find_ci(apps[1].name, "BadTool") != NULL); /* 禁止命中 */
        CHECK(m5b_find_ci(apps[0].name, "BadTool") == NULL);
        CHECK(m5b_find_ci(apps[0].name, "Chrome") != NULL); /* 必需命中 */
        /* standalone：系统名 FAIL，其余 WARN（只报告/隔离，需确认）。 */
        CHECK(win_b_is_system_binary_name("C:\\Users\\alice\\Desktop\\svchost.exe") == 1);
        CHECK(win_b_is_system_binary_name("C:\\Users\\alice\\Desktop\\tool.exe") == 0);
    }
    win_b_free_apps(apps, napp);
    cfg_reset();
}

/* ---- 7b. 场景回落与平台隔离 ---- */

static void test_scenario_fallback(void)
{
    cfg_reset();
    /* 未声明时 4 条批 B 场景键均为 NULL（第 7 组已断言）；写 [scenario]
     * 后按逗号切分、trim 后逗号连接返回（条目内空格保留）。 */
    char *p = spath("scen-b.conf");
    wfile(p,
          "[scenario]\n"
          "required_apps = Google Chrome, 7-Zip\n"
          "repair_paths = C:\\Users\\Public, C:\\ProgramData\\Share\n"
          "allowed_listeners = 445, 3389\n"
          "expected_default_browser = MSEdgeHTM\n");
    CHECK(cfg_load(p) == 0);
    spath_release(p);
    char *l = win_a_scenario_list("win_installed_apps", "required_apps");
    CHECK(l != NULL && strcmp(l, "Google Chrome,7-Zip") == 0);
    free(l);
    l = win_a_scenario_list("win_file_acl", "repair_paths");
    CHECK(l != NULL && strcmp(l, "C:\\Users\\Public,C:\\ProgramData\\Share") == 0);
    free(l);
    l = win_a_scenario_list("win_process_listeners", "allowed_listeners");
    CHECK(l != NULL && strcmp(l, "445,3389") == 0);
    free(l);
    l = win_a_scenario_list("win_browser_policies", "expected_default_browser");
    CHECK(l != NULL && strcmp(l, "MSEdgeHTM") == 0);
    free(l);

    /* deep23：[scenario] 覆盖 EV，未声明才回落 EV。 */
    cfg_set_sourced("profile.effective",
                    "checks.win_installed_apps.expected_values.required_apps",
                    "Notepad++", CFG_SRC_CLI);
    l = win_a_scenario_list("win_installed_apps", "required_apps");
    CHECK(l != NULL && strcmp(l, "Google Chrome,7-Zip") == 0);
    free(l);
    cfg_set_sourced("profile.effective",
                    "checks.win_installed_apps.expected_values.required_apps",
                    "", CFG_SRC_CLI);
    l = win_a_scenario_list("win_installed_apps", "required_apps");
    CHECK(l != NULL && strcmp(l, "Google Chrome,7-Zip") == 0);
    free(l);

    /* 更新上限缺省 30 天（其次 [windows.update] max_days_since_scan）。 */
    CHECK(cfg_get_int("windows.update", "max_days_since_scan", 30) == 30);
    cfg_set_sourced("windows.update", "max_days_since_scan", "7", CFG_SRC_CLI);
    CHECK(cfg_get_int("windows.update", "max_days_since_scan", 30) == 7);
    cfg_reset();
}

/* ---- 7c. B2：win_required_software 必需软件正向验证 ---- */

static void test_win_required_software(void)
{
    /* 纯判定：canned PS 清单（win_b_parse_apps）+ 必需清单。 */
    const char *text =
        "APP=Google Chrome|VER=120.0.6099.71|PUB=Google LLC|UNINST=x|LOC=\n"
        "APP=7-Zip|VER=23.01|PUB=Igor Pavlov|UNINST=y|LOC=\n"
        "WINGET=Microsoft Edge|ID=Microsoft.Edge|VER=120.0.2210.61\n";
    struct win_b_app *apps = NULL;
    int na = 0;
    CHECK(win_b_parse_apps(text, &apps, &na) == 3 && na == 3);
    if (na == 3) {
        char *req1[] = { "Google Chrome", "7-Zip", "Microsoft Edge" };
        char **miss = NULL;
        /* deep9 P2-41 规范化精确匹配：完整显示名三项齐全 → 缺失 0。 */
        CHECK(win_b_required_software_missing(apps, na, req1, 3, &miss) == 0);
        CHECK(miss == NULL);
        /* 子串不再命中：Chrome != Google Chrome → 缺失 1。 */
        char *req_sub[] = { "Chrome" };
        CHECK(win_b_required_software_missing(apps, na, req_sub, 1, &miss) == 1);
        if (miss) { free(miss[0]); free(miss); miss = NULL; }
        char *req2[] = { "Google Chrome", "Wireshark", "7-zip" };
        /* 大小写不敏感：7-zip 命中 7-Zip；Wireshark 缺失。 */
        CHECK(win_b_required_software_missing(apps, na, req2, 3, &miss) == 1);
        if (miss) {
            CHECK(strcmp(miss[0], "Wireshark") == 0);
            free(miss[0]);
            free(miss);
        }
        /* NULL/空清单 → 缺失 0，不崩溃；空 apps 清单 → 全部缺失。 */
        CHECK(win_b_required_software_missing(apps, na, NULL, 0, NULL) == 0);
        CHECK(win_b_required_software_missing(NULL, 0, req2, 3, &miss) == 3);
        if (miss) {
            for (int i = 0; i < 3; i++) free(miss[i]);
            free(miss);
        }
    }
    win_b_free_apps(apps, na);

    /* 场景清单读取：deep23 [scenario] 覆盖 EV。 */
    cfg_reset();
    char *p = spath("scen-reqsw.conf");
    wfile(p, "[scenario]\nrequired_software = Google Chrome, 7-Zip\n");
    CHECK(cfg_load(p) == 0);
    spath_release(p);
    char *l = win_a_scenario_list("win_required_software", "required_software");
    CHECK(l != NULL && strcmp(l, "Google Chrome,7-Zip") == 0);
    free(l);
    cfg_set_sourced("profile.effective",
                    "checks.win_required_software.expected_values.required_software",
                    "Notepad++", CFG_SRC_CLI);
    l = win_a_scenario_list("win_required_software", "required_software");
    CHECK(l != NULL && strcmp(l, "Google Chrome,7-Zip") == 0);
    free(l);
    cfg_reset();

    /* fix_tier：cp-win11 下 fix_enabled=1（defaults 声明）、归属 base；
     * 难度 BASE（缺省，不列出）、类别 Policy violations。 */
    CHECK(check_difficulty("win_required_software") == DIFF_BASE);
    CHECK(strcmp(cp_category_of("win_required_software"),
                "Policy violations: files and/or services") == 0);
    CHECK(profile_load_all(m5b_tiers_path(), "cp-win11") == 0);
    CHECK(fix_tier_check_enabled("win_required_software") == 1);
    CHECK(fix_tier_check_tier("win_required_software") == 0);
    cfg_reset();
}

static void test_platform_isolation(void)
{
    /* 批 B 8 项只在 windows 合并表内，不进 linux 表（平台隔离）。 */
    int n = 0;
    const struct check_item *lin = registry_platform_all("linux", &n);
    CHECK(n > 0);
    for (int i = 0; i < 8; i++) {
        int found = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(lin[j].id, WIN_B_IDS[i]) == 0) found = 1;
        CHECK(!found);
    }
}

/* ---- 4b. 解析器边角 ---- */

static void test_parser_edges(void)
{
    /* 只有名的 APP 行：其余字段缺省为空串。 */
    struct win_b_app *apps = NULL;
    int n = 0;
    CHECK(win_b_parse_apps("APP=OnlyName\n", &apps, &n) == 1 && n == 1);
    if (n == 1) {
        CHECK(strcmp(apps[0].ver, "") == 0);
        CHECK(strcmp(apps[0].pub, "") == 0);
        CHECK(strcmp(apps[0].uninst, "") == 0);
    }
    win_b_free_apps(apps, n);
    /* WINGET 行无 ID 时 winget_id 为空（fix 侧不走 winget 卸载分支）。 */
    CHECK(win_b_parse_apps("WINGET=NoIdApp|VER=1.0\n", &apps, &n) == 1 && n == 1);
    if (n == 1) CHECK(strcmp(apps[0].winget_id, "") == 0 && apps[0].from_winget == 1);
    win_b_free_apps(apps, n);
    /* 只有名的 RULE 行：enabled 缺省 0、prog_exists 缺省 1。 */
    struct win_b_fw_rule *rules = NULL;
    int nf = 0;
    CHECK(win_b_parse_fw_rules("RULE=OnlyName\n", &rules, &nf) == 1 && nf == 1);
    if (nf == 1) {
        CHECK(rules[0].enabled == 0);
    }
    win_b_free_fw_rules(rules, nf);
}

/* ---- 8. 干运行行为（dry-run txn 动词形状） ---- */

static struct txn *mk_dry_txn_log(const char *item, struct txn_round **round_out,
                                  FILE *log)
{
    char *bd = spath("bk");
    struct txn_round *r = txn_round_begin(bd, log);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 1);
    if (round_out) *round_out = r;
    return t;
}

/* 读回整份日志文件（malloc'd，调用方 free）。 */
static char *read_log_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = xmalloc((size_t)sz + 1);
    size_t got = fread(buf, 1, (size_t)sz, f);
    buf[got] = '\0';
    fclose(f);
    return buf;
}

static void test_dry_run_verbs(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，dry-run 动词断言不适用");
        return;
    }
    /* msiexec 卸载形状：/x {GUID} /quiet /norestart（绝不重启）。 */
    {
        char *lp = spath("dry-msi.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_installed_apps", &r, log);
        CHECK(t != NULL);
        const char *av[6];
        av[0] = "msiexec.exe"; av[1] = "/x";
        av[2] = "{12345678-1234-1234-1234-123456789ABC}";
        av[3] = "/quiet"; av[4] = "/norestart"; av[5] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL &&
              contains(content, "msiexec.exe /x {12345678-1234-1234-1234-123456789ABC} /quiet /norestart"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* winget 卸载形状：--id 已知 id --silent（不拼 UninstallString 原串）。 */
    {
        char *lp = spath("dry-winget.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_installed_apps", &r, log);
        CHECK(t != NULL);
        const char *av[7];
        av[0] = "winget"; av[1] = "uninstall"; av[2] = "--id";
        av[3] = "Vendor.SomeApp"; av[4] = "--silent";
        av[5] = "--accept-source-agreements"; av[6] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL &&
              contains(content, "winget uninstall --id Vendor.SomeApp --silent"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* standalone exe 隔离：quarantine 不是删除，dry-run 提交后文件原地不动。 */
    {
        char *keep = spath("keep.exe");
        wfile(keep, "fake exe\n");
        struct stat st_before;
        CHECK(lstat(keep, &st_before) == 0);
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn("win_installed_apps", &r);
        CHECK(t != NULL);
        CHECK(txn_queue_quarantine(t, keep) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        struct stat st_after;
        CHECK(lstat(keep, &st_after) == 0);
        txn_free(t);
        if (r) txn_round_end(r);
        spath_release(keep);
    }
    /* 服务禁用形状：STOP + DISABLE（只对场景明确禁止的服务）。 */
    {
        char *lp = spath("dry-svc.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_service_baseline", &r, log);
        CHECK(t != NULL);
        CHECK(txn_queue_svc(t, ENGSVC_STOP, "EvilSvc") == 0);
        CHECK(txn_queue_svc(t, ENGSVC_DISABLE, "EvilSvc") == 0);
        CHECK(txn_action_count(t) == 2);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "停止服务 EvilSvc"));
        CHECK(content != NULL && contains(content, "禁用服务 EvilSvc"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* 更新扫描触发形状：只有 UsoClient StartScan（仅扫描，不安装、不重启）。 */
    {
        char *lp = spath("dry-update.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_windows_update_scan", &r, log);
        CHECK(t != NULL);
        const char *av[3];
        av[0] = "UsoClient.exe"; av[1] = "StartScan"; av[2] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "UsoClient.exe StartScan"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* ACL 修复顺序契约演示：备份步骤先于改权步骤提交（两步皆为
     * ONFAIL_ABORT，备份失败阻断后续改权；真实脚本见第 9 组源码锁）。 */
    {
        char *lp = spath("dry-acl.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_file_acl", &r, log);
        CHECK(t != NULL);
        const char *av1[5];
        av1[0] = "icacls.exe"; av1[1] = "C:\\Users\\Public";
        av1[2] = "/save"; av1[3] = "C:\\Temp\\ccs-acl-0.txt"; av1[4] = NULL;
        const char *av2[5];
        av2[0] = "icacls.exe"; av2[1] = "C:\\Users\\Public";
        av2[2] = "/remove:g"; av2[3] = "*S-1-1-0"; av2[4] = NULL; /* 仅示意其一主体 */
        struct txn_step st1, st2;
        memset(&st1, 0, sizeof(st1));
        memset(&st2, 0, sizeof(st2));
        st1.argv = av1; st1.onfail = ONFAIL_ABORT;
        st2.argv = av2; st2.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st1, 1, 1) == 0);
        CHECK(txn_queue_run_steps(t, &st2, 1, 1) == 0);
        CHECK(txn_action_count(t) == 2);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "icacls.exe"));
        if (content) {
            const char *save = strstr(content, "/save");
            const char *rm = strstr(content, "/remove:g");
            CHECK(save != NULL && rm != NULL && save < rm);
        } else {
            CHECK(0);
        }
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* 防火墙禁用形状：Disable-NetFirewallRule 经 -EncodedCommand 传输
     *（动态名不进 -Command 字符串）。 */
    {
        char *enc = win_ps_encoded_command("Disable-NetFirewallRule -Name 'BadRule'");
        CHECK(enc != NULL);
        char *lp = spath("dry-fw.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_firewall_rules", &r, log);
        CHECK(t != NULL);
        const char *av[8];
        av[0] = "powershell.exe"; av[1] = "-NoProfile";
        av[2] = "-NonInteractive"; av[3] = "-ExecutionPolicy";
        av[4] = "Bypass"; av[5] = "-EncodedCommand"; av[6] = enc; av[7] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "powershell.exe"));
        free(content);
        spath_release(lp);
        free(enc);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* 浏览器修策略键形状：reg.exe add 写 REG_DWORD=1。 */
    {
        char *lp = spath("dry-browser.log");
        FILE *log = fopen(lp, "w+");
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn_log("win_browser_policies", &r, log);
        CHECK(t != NULL);
        const char *av[11];
        av[0] = "reg.exe"; av[1] = "add";
        av[2] = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge";
        av[3] = "/v"; av[4] = "SmartScreenEnabled";
        av[5] = "/t"; av[6] = "REG_DWORD"; av[7] = "/d"; av[8] = "1";
        av[9] = "/f"; av[10] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
        CHECK(txn_action_count(t) == 1);
        CHECK(txn_commit(t) == 0);
        fclose(log);
        char *content = read_log_file(lp);
        CHECK(content != NULL && contains(content, "SmartScreenEnabled"));
        free(content);
        spath_release(lp);
        txn_free(t);
        if (r) txn_round_end(r);
    }
    /* 原串执行禁令（txn 层，P2-34）：静态串接口已删，UninstallString
     * 原串无入队路径；';' / "$(" 经 argv 只作字面参数。 */
    {
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn("win_installed_apps", &r);
        CHECK(t != NULL);
        const char *a1[] = {"C:\\evil\\setup.exe", "/S; calc.exe", NULL};
        const char *a2[] = {"C:\\evil\\setup.exe", "$(calc)", NULL};
        const char *a3[] = {"C:\\setup.exe", "/quiet", NULL};
        const char **avs[] = {a1, a2, a3};
        for (int i = 0; i < 3; i++) {
            struct txn_step st;
            memset(&st, 0, sizeof(st));
            st.argv = avs[i];
            st.onfail = ONFAIL_ABORT;
            /* deep50 B-P2-2: unknown exe path blocked */
            CHECK(txn_queue_run_steps(t, &st, 1, 1) != 0);
        }
        CHECK(txn_action_count(t) == 0);
        CHECK(txn_commit(t) == 0);
        txn_free(t);
        if (r) txn_round_end(r);
    }
}

/* ---- 9. 源码级守卫锁（Windows 门之后的排序/禁令） ---- */

static void test_source_locks(void)
{
    if (!src_load()) {
        SKIP("checks_win_b.c 在工作树外不可读，源码锁不适用");
        return;
    }
    /* ACL：先 /save 备份后 /remove:g 改权；备份失败抛错阻断后续改权。
     * （按含 Out-Null 的实际调用行定位：函数内注释也提到 /save，
     * 首次出现断言会被注释骗过，见 M-B2。） */
    CHECK(src_body_line_index("static int fix_win_file_acl", "/save", "Out-Null") >= 0);
    CHECK(src_body_line_index("static int fix_win_file_acl", "/remove:g", "Out-Null") >= 0);
    CHECK(src_body_line_index("static int fix_win_file_acl", "/save", "Out-Null") <
          src_body_line_index("static int fix_win_file_acl", "/remove:g", "Out-Null"));
    CHECK(src_body_has("static int fix_win_file_acl", "icacls backup failed"));
    /* update：只有 StartScan 一个 q_argv，无任何 Install 排队路径。 */
    CHECK(src_body_has("static int fix_win_windows_update_scan", "StartScan"));
    CHECK(!src_body_has("static int fix_win_windows_update_scan", "Install"));
    CHECK(!src_body_has("static int fix_win_windows_update_scan", "StartInstall"));
    CHECK(src_body_count("static int fix_win_windows_update_scan", "q_argv(t") == 1);
    CHECK(src_body_has("static int fix_win_windows_update_scan", "trigger_scan"));
    /* apps：只走结构化卸载（msiexec GUID / winget id），绝不拼原串。 */
    CHECK(src_body_has("static int fix_win_installed_apps", "msiexec"));
    CHECK(src_body_has("static int fix_win_installed_apps", "/norestart"));
    CHECK(src_body_has("static int fix_win_installed_apps", "winget"));
    CHECK(!src_body_has("static int fix_win_installed_apps", "txn_queue_run_static"));
    CHECK(!src_body_has("static int fix_win_installed_apps", "run_static"));
    /* firewall：只禁用 FAIL 规则（WARN 级跳过）。 */
    CHECK(src_body_has("static int fix_win_firewall_rules", "if (!fail) continue;"));
    CHECK(src_body_has("static int fix_win_firewall_rules", "Disable-NetFirewallRule"));
    /* listeners：fix 恒返回 2，体内无任何排队调用。 */
    CHECK(src_body_has("static int fix_win_process_listeners", "return 2;"));
    CHECK(!src_body_has("static int fix_win_process_listeners", "txn_queue"));
}

void run_m5_win_b_selftests(void)
{
    char tmpl[] = "/tmp/m5-win-b-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m5_win_b: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    test_metadata();
    test_templates();
    test_fix_tier();
    test_parser_apps();
    test_parser_services();
    test_parser_listeners();
    test_parser_update();
    test_parser_acls();
    test_parser_fw_rules();
    test_pure_system_names();
    test_pure_masquerade();
    test_pure_owner_fwgroup();
    test_linux_gate();
    test_double_door();
    test_behavior_decisions();
    test_scenario_fallback();
    test_win_required_software();
    test_platform_isolation();
    test_parser_edges();
    test_dry_run_verbs();
    test_source_locks();

    cfg_reset();
    free(g_win_b_src);
    g_win_b_src = NULL;
    printf("selftest_m5_win_b: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    rm_rf(g_sandbox);
}
