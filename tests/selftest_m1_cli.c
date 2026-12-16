/* selftest_m1_cli.c — M1 phase-2 CLI 接线自检。
 * 入口 void run_m1_cli_selftests(void)（协调员在 tests/selftest.c 接线，
 * 并把 m1_cli_selftest_failures() 计入 run_selftests() 的失败汇总；
 * Makefile 的 M1_TEST_SRC 接线亦由协调员负责）。
 * 覆盖：--profile 显式选择与未知 profile 失败、--show-config 输出、
 * enabled_checks 与显式 --only 的优先级、--disable 并集与 disabled 在
 * checklist 中的可见性、profile 生效 disabled_checks 接入 registry 过滤
 * 与 checklist、--override/--exclude/dismissed 的显示态与 fix 跳过、
 * --undismiss 解除、fix_enabled=0（audit-only / 档位未开放）跳过修复、
 * 未知 id 校验（六表）、无 profile 回落、零参数分诊判定（纯函数）。
 * 全部用例在 mkdtemp 沙箱内执行，只读写沙箱文件；模板目录经
 * CCS_AUDIT_PROFILES_DIR 指向沙箱。CLI 语义走 src/main.c 的真实入口
 * ccs_cli_load_config（load_config_or_die 的薄封装之上）与
 * ccs_cli_fix_skip / ccs_cli_merge_skip / ccs_zero_arg_should_fix，
 * 不是副本。cmd_scan 内“disabled 条目补录 + checklist 打印”的组装
 * 由二进制冒烟（见交接报告）覆盖，本文件测其依赖的报告层判定。
 * 本组建议接在 fixtier 组之后（最后）：每次加载都经 profile_load_all
 * 做 cfg_reset，不受此前组残留影响；且本组不留 custom 检查项。 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>

#include "../src/config.h"
#include "../src/report.h"
#include "../src/core/profile.h"
#include "../src/core/registry.h"
#include "../src/core/fix_tier.h"
#include "../src/util.h"

/* src/main.c 的非静态 CLI 辅助（本文件只声明、不另行实现）。 */
extern int ccs_cli_id_known(const char *id);
extern char **ccs_cli_merge_skip(char **skip, int nskip, char **disable, int ndisable, int *n_out);
extern int ccs_cli_fix_skip(const char *check_id, int findings_status, char *reason, size_t reason_n);
extern int ccs_zero_arg_should_fix(int json, int stdin_is_tty, const char *answer);
extern int ccs_cli_load_config(const char *config_path, const char *profile,
    char **only, int nonly, char **skip, int nskip,
    char **overridden, int n_over, char **excluded, int n_exc,
    char **disable, int n_dis, char **undismiss, int n_und,
    const char *custom_checks, int quiet, int json);

static int g_m1_pass = 0, g_m1_fail = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_m1_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_m1_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

int m1_cli_selftest_failures(void) { return g_m1_fail; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m1_cli: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

/* 整文件读成 NUL 结尾字符串（调用方 free；读失败返回 NULL）。 */
static char *read_whole_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    long sz;
    char *buf;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    buf = xmalloc((size_t)sz + 1);
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    buf[sz] = '\0';
    fclose(f);
    return buf;
}

static int file_contains(const char *path, const char *needle)
{
    char *c = read_whole_file(path);
    int hit = c && strstr(c, needle) != NULL;
    free(c);
    return hit;
}

static int list_contains(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (list[i] && strcmp(list[i], s) == 0) return 1;
    return 0;
}

/* ccs_cli_load_config 的薄封装：custom_checks=NULL，quiet=1（压住
 * “未找到配置文件”提示），json=0。 */
static int cli_load(const char *cfg, const char *prof,
                    char **only, int nonly, char **skip, int nskip,
                    char **ovr, int novr, char **exc, int nexc,
                    char **dis, int ndis, char **und, int nund)
{
    return ccs_cli_load_config(cfg, prof, only, nonly, skip, nskip,
        ovr, novr, exc, nexc, dis, ndis, und, nund, NULL, 1, 0);
}

/* ---- report 构造辅助（与 selftest_m1_report.c 同款） ---- */
static void add_item(struct report *r, const char *id, int status)
{
    const struct check_item *it = registry_find(id);
    struct findings f;
    if (!it) {
        fprintf(stderr, "selftest_m1_cli: registry_find(%s) failed\n", id);
        exit(1);
    }
    memset(&f, 0, sizeof(f));
    findings_add(&f, status, "自检夹具");
    report_add(r, it, &f);
    findings_free(&f);
}

static char *checklist_text(struct report *r)
{
    FILE *f = tmpfile();
    long sz;
    char *buf;
    if (!f) return NULL;
    report_print_checklist(f, r);
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    buf = xmalloc((size_t)sz + 1);
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    buf[sz] = '\0';
    fclose(f);
    return buf;
}

/* ---- 1. 零参数分诊判定（纯函数） ---- */
static void test_triage_decision(void)
{
    CHECK(ccs_zero_arg_should_fix(1, 1, "y") == 0); /* --json：只扫描，不提示 */
    CHECK(ccs_zero_arg_should_fix(0, 0, "y") == 0); /* 非 TTY：只扫描，不提示 */
    CHECK(ccs_zero_arg_should_fix(0, 1, "y") == 1);
    CHECK(ccs_zero_arg_should_fix(0, 1, "Y") == 1);
    CHECK(ccs_zero_arg_should_fix(0, 1, "n") == 0);
    CHECK(ccs_zero_arg_should_fix(0, 1, "") == 0);
    CHECK(ccs_zero_arg_should_fix(0, 1, NULL) == 0);
    CHECK(ccs_zero_arg_should_fix(0, 1, "yes") == 1); /* 首字符 y 即进入 */
}

/* ---- 2. --skip/--disable 合并 ---- */
static void test_merge_skip(void)
{
    char *skip[] = { "users" };
    char *dis[] = { "firewall", "users" };
    int n = -1;
    char **m = ccs_cli_merge_skip(skip, 1, dis, 2, &n);
    CHECK(n == 2);
    CHECK(list_contains(m, n, "users"));
    CHECK(list_contains(m, n, "firewall"));
    cfg_free_list(m, n);
    int n0 = -1;
    char **m0 = ccs_cli_merge_skip(NULL, 0, NULL, 0, &n0);
    CHECK(n0 == 0);
    CHECK(m0 == NULL);
}

/* ---- 3. id 存在性 ---- */
static void test_id_known(void)
{
    CHECK(ccs_cli_id_known("users") == 1);
    CHECK(ccs_cli_id_known("firewall") == 1);
    CHECK(ccs_cli_id_known("no-such-check-id") == 0);
    CHECK(ccs_cli_id_known("") == 0);
    CHECK(ccs_cli_id_known(NULL) == 0);
}

/* ---- 4. --profile 显式选择与未知 profile 失败（走 CLI 真实加载入口） ---- */
static void test_profile_explicit(void)
{
    char *tpl = spath("templates-a");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    CHECK(cli_load(NULL, "p-cli", NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "p-cli") == 0);
    CHECK(profile_selected_explicit() == 1);
    /* 显式指定不存在的 profile：加载失败（CLI 层返回 -1，主流程退出 1）。 */
    CHECK(cli_load(NULL, "no-such-profile", NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == -1);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- 5. --show-config 输出（走 CLI 加载入口再打印） ---- */
static void test_show_config(void)
{
    char *tpl = spath("templates-a");
    char *outp = spath("show-config-cli.txt");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    CHECK(cli_load(NULL, "p-cli", NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
    {
        FILE *f = fopen(outp, "w");
        if (!f) { fprintf(stderr, "selftest_m1_cli: cannot write %s\n", outp); exit(1); }
        profile_show_config(f);
        fclose(f);
    }
    CHECK(file_contains(outp, "schema_version: v3-m1"));
    CHECK(file_contains(outp, "selected_profile: p-cli"));
    CHECK(file_contains(outp, "selected_explicit: yes"));
    CHECK(file_contains(outp, "candidates:"));
    CHECK(file_contains(outp, "fix_tier: base"));
    CHECK(file_contains(outp, "effective_enabled_checks: users firewall"));
    CHECK(file_contains(outp, "builtin-template"));
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    spath_release(outp);
}

/* ---- 6. enabled_checks 与显式 --only 的优先级 ---- */
static void test_enabled_vs_only(void)
{
    char *tpl = spath("templates-a");
    const struct check_item *users = registry_find("users");
    const struct check_item *fw = registry_find("firewall");
    const struct check_item *pp = registry_find("passwd_policy");
    if (!users || !fw || !pp) {
        fprintf(stderr, "selftest_m1_cli: registry_find failed\n");
        exit(1);
    }
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    /* 无显式 --only：profile enabled_checks（users firewall）成为 only 集。 */
    CHECK(cli_load(NULL, "p-cli", NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
    CHECK(registry_is_selected(users) == 1);
    CHECK(registry_is_selected(fw) == 1);
    CHECK(registry_is_selected(pp) == 0);
    /* 显式 --only 优先于 enabled_checks。 */
    {
        char *only[] = { "passwd_policy" };
        CHECK(cli_load(NULL, "p-cli", only, 1, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
        CHECK(registry_is_selected(users) == 0);
        CHECK(registry_is_selected(fw) == 0);
        CHECK(registry_is_selected(pp) == 1);
    }
    unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- 7. --disable 并集与 disabled 在 checklist 中的可见性 ---- */
static void test_disable_union_checklist(void)
{
    char *tpl = spath("templates-a");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    /* --skip users + --disable firewall：两者都在 CLI disabled 集里。 */
    {
        char *skip[] = { "users" };
        char *dis[] = { "firewall" };
        CHECK(cli_load(NULL, "p-cli", NULL, 0, skip, 1, NULL, 0, NULL, 0, dis, 1, NULL, 0) == 0);
        CHECK(cp_display_status("users", F_PASS) == CP_DISABLED);
        CHECK(cp_display_status("firewall", F_FAIL) == CP_DISABLED);
        CHECK(cp_display_status("passwd_policy", F_FAIL) == CP_AUTO_FAIL);
        /* registry 侧：两者都不被选中。 */
        CHECK(registry_is_selected(registry_find("users")) == 0);
        CHECK(registry_is_selected(registry_find("firewall")) == 0);
    }
    /* checklist：disabled 条目（F_DISABLED 夹具 + disabled 集）计入 disabled 总计行；
     * 同一报告里的 FAIL 项照常列为需处理。 */
    {
        struct report *r = report_new();
        add_item(r, "users", F_DISABLED); /* 已禁用，未扫描的报告形态 */
        add_item(r, "passwd_policy", F_FAIL);
        char *txt = checklist_text(r);
        CHECK(txt && strstr(txt, "已禁用 1 项") != NULL);
        CHECK(txt && strstr(txt, "Password Policy") != NULL);
        CHECK(txt && strstr(txt, "本视图不是官方分数") != NULL);
        free(txt);
        report_free(r);
    }
    /* cp_set_cli_disabled 复位，避免污染后续组。 */
    cp_set_cli_disabled(NULL, 0);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- 7b. profile 生效 disabled_checks 接入 registry 过滤与 checklist ---- */
static void test_profile_disabled_checks(void)
{
    char *tpl = spath("templates-a");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    /* p-dis：无 enabled_checks（v2 全集行为），disabled_checks = firewall。
     * firewall 须不被选中且显示为 disabled；users 照常选中。 */
    CHECK(cli_load(NULL, "p-dis", NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
    CHECK(registry_is_selected(registry_find("users")) == 1);
    CHECK(registry_is_selected(registry_find("firewall")) == 0);
    CHECK(cp_display_status("firewall", F_FAIL) == CP_DISABLED);
    CHECK(cp_display_status("users", F_FAIL) == CP_AUTO_FAIL);
    {
        struct report *r = report_new();
        add_item(r, "firewall", F_DISABLED); /* 已禁用，未扫描的报告形态 */
        add_item(r, "users", F_FAIL);
        char *txt = checklist_text(r);
        CHECK(txt && strstr(txt, "已禁用 1 项") != NULL);
        free(txt);
        report_free(r);
    }
    cp_set_cli_disabled(NULL, 0);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- 8. 配置文件驱动：[core] disabled / [overrides] dismissed /
 * --override/--exclude 显示态与 fix 跳过、--undismiss 解除 ---- */
static void test_config_driven_overrides(void)
{
    char *tpl = spath("templates-a");
    char *cfg = spath("cli-overrides.conf");
    char reason[256];
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    /* users：dismissed（配置）+ audit-only；firewall：cp-core 档位未开放；
     * sysctl：overridden；umask：excluded；passwd_policy：[core] disabled。 */
    CHECK(cli_load(cfg, "p-cli", NULL, 0, NULL, 0,
                  (char *[]){"sysctl"}, 1, (char *[]){"umask"}, 1,
                  (char *[]){"firewall"}, 1, NULL, 0) == 0);
    CHECK(cp_display_status("passwd_policy", F_FAIL) == CP_DISABLED); /* [core] */
    CHECK(cp_display_status("firewall", F_FAIL) == CP_DISABLED);      /* CLI --disable */
    CHECK(cp_display_status("users", F_FAIL) == CP_DISMISSED);        /* 配置 dismissed */
    CHECK(cp_display_status("sysctl", F_FAIL) == CP_OVERRIDDEN);      /* CLI --override */
    CHECK(cp_display_status("umask", F_FAIL) == CP_EXCLUDED);         /* CLI --exclude */
    /* fix 门禁：overridden / excluded / dismissed / 已禁用 / audit-only /
     * 档位未开放均跳过。users 同时是 dismissed 与 audit-only：dismissed
     * 门禁先命中（M1 协调员裁定：dismissed 是人工裁决搁置，修复会推翻它）；
     * --undismiss 后才轮到 audit-only 门禁（见下）。firewall 同时是
     * --disable 与档位未开放（cp-core）：已禁用门禁先命中（审查 P1-2：
     * 显式禁用优先于档位原因）；grub 即使 override=cp-core 亦被
     * deep23 硬锁 audit-only（只查不改，不得重开）。 */
    CHECK(ccs_cli_fix_skip("sysctl", F_FAIL, reason, sizeof(reason)) == 1);
    CHECK(strstr(reason, "overridden") != NULL);
    CHECK(ccs_cli_fix_skip("umask", F_FAIL, reason, sizeof(reason)) == 1);
    CHECK(strstr(reason, "excluded") != NULL);
    CHECK(ccs_cli_fix_skip("users", F_FAIL, reason, sizeof(reason)) == 1);
    CHECK(strstr(reason, "dismissed") != NULL);
    CHECK(ccs_cli_fix_skip("firewall", F_FAIL, reason, sizeof(reason)) == 1);
    CHECK(strstr(reason, "已禁用") != NULL);
    CHECK(ccs_cli_fix_skip("passwd_policy", F_FAIL, reason, sizeof(reason)) == 1);
    CHECK(strstr(reason, "已禁用") != NULL);
    CHECK(ccs_cli_fix_skip("grub", F_FAIL, reason, sizeof(reason)) == 1);
    CHECK(strstr(reason, "audit-only") != NULL);
    /* 未被门禁的项：aslr_enabled（base 档位、无 override）可修复。 */
    CHECK(fix_tier_check_enabled("aslr_enabled") == 1);
    CHECK(ccs_cli_fix_skip("aslr_enabled", F_FAIL, reason, sizeof(reason)) == 0);
    /* --undismiss：本次运行内 users 不再显示为 dismissed，但 audit-only
     * 的 fix 门禁仍在（解除只影响显示态）。 */
    CHECK(cli_load(cfg, "p-cli", NULL, 0, NULL, 0,
                  (char *[]){"sysctl"}, 1, (char *[]){"umask"}, 1,
                  (char *[]){"firewall"}, 1, (char *[]){"users"}, 1) == 0);
    CHECK(cp_display_status("users", F_FAIL) == CP_AUTO_FAIL);
    CHECK(ccs_cli_fix_skip("users", F_FAIL, reason, sizeof(reason)) == 1);
    CHECK(strstr(reason, "audit-only") != NULL);
    /* CLI 集合复位，避免污染后续组。 */
    cp_set_cli_sets(NULL, 0, NULL, 0);
    cp_set_cli_disabled(NULL, 0);
    cp_set_cli_undismissed(NULL, 0);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    spath_release(cfg);
}

/* ---- 8b. Q21 门禁在 generic 回落画像下同样生效（审查 B P1） ----
 * generic 无 fix_tier_override；门禁须由出厂 fix_tier 默认值表兜底
 *（base 表 checks.persistence_cron.fix_enabled = 0）。走真实出厂
 * 模板（CCS_AUDIT_PROFILES_DIR 不设，取 ./configs/profiles 回退），
 * 故本组须在源码树根目录下运行（与 m3_debian 模板用例同一假设）。 */
static void test_q21_gate_under_generic(void)
{
    char reason[256];
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    CHECK(cli_load(NULL, "generic", NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
    CHECK(profile_selected_name() && strcmp(profile_selected_name(), "generic") == 0);
    CHECK(fix_tier_check_enabled("persistence_cron") == 0);
    /* 归属档位为 base（从不启用取最高声明档，见 fix_tier_evaluate）；
     * 门禁原因是“只审计”，不是“base 未开放”（提档也无用，见
     * ccs_cli_fix_skip 的 never-enabled 分支）。 */
    CHECK(fix_tier_check_tier("persistence_cron") == 0);
    CHECK(ccs_cli_fix_skip("persistence_cron", F_FAIL, reason, sizeof(reason)) == 1);
    CHECK(strstr(reason, "只审计") != NULL);
    /* 对照：普通项不受门禁影响。 */
    CHECK(ccs_cli_fix_skip("users", F_FAIL, reason, sizeof(reason)) == 0);
    cp_set_cli_sets(NULL, 0, NULL, 0);
    cp_set_cli_disabled(NULL, 0);
    cp_set_cli_undismissed(NULL, 0);
}

/* ---- 9. 未知 id 校验（六表） ---- */
static void test_unknown_id_validation(void)
{
    char *tpl = spath("templates-a");
    setenv("CCS_AUDIT_PROFILES_DIR", tpl, 1);
    CHECK(cli_load(NULL, "p-cli", (char *[]){"no-such-id"}, 1, NULL, 0,
                   NULL, 0, NULL, 0, NULL, 0, NULL, 0) == -1);
    CHECK(cli_load(NULL, "p-cli", NULL, 0, (char *[]){"no-such-id"}, 1,
                   NULL, 0, NULL, 0, NULL, 0, NULL, 0) == -1);
    CHECK(cli_load(NULL, "p-cli", NULL, 0, NULL, 0,
                   (char *[]){"no-such-id"}, 1, NULL, 0, NULL, 0, NULL, 0) == -1);
    CHECK(cli_load(NULL, "p-cli", NULL, 0, NULL, 0,
                   NULL, 0, (char *[]){"no-such-id"}, 1, NULL, 0, NULL, 0) == -1);
    CHECK(cli_load(NULL, "p-cli", NULL, 0, NULL, 0,
                   NULL, 0, NULL, 0, (char *[]){"no-such-id"}, 1, NULL, 0) == -1);
    CHECK(cli_load(NULL, "p-cli", NULL, 0, NULL, 0,
                   NULL, 0, NULL, 0, NULL, 0, (char *[]){"no-such-id"}, 1) == -1);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
}

/* ---- 10. 无 profile 回落：零匹配、无 generic → 行为与 v2 一致 ----
 * D5-P1-1：此前用 CCS_AUDIT_PROFILES_DIR 指空目录造“无画像”；env
 * 目录 + root 自动选择现已 fail-closed，改 chdir 到空沙箱目录且不
 * 置 env（无出厂模板目录、无 baked），同样零画像。 */
static void test_no_profile_fallback(void)
{
    char *tpl = spath("templates-b");
    char *outp = spath("show-config-none.txt");
    mkdir_p(tpl, 0755);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    char *saved_cwd = getcwd(NULL, 0);
    CHECK(saved_cwd != NULL);
    if (saved_cwd) CHECK(chdir(tpl) == 0);
    CHECK(cli_load(NULL, NULL, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
    CHECK(profile_selected_name() == NULL);
    /* enabled_checks 为空 → 全集行为（v2 一致）。 */
    CHECK(registry_is_selected(registry_find("users")) == 1);
    {
        FILE *f = fopen(outp, "w");
        if (!f) { fprintf(stderr, "selftest_m1_cli: cannot write %s\n", outp); exit(1); }
        profile_show_config(f);
        fclose(f);
    }
    CHECK(file_contains(outp, "selected_profile: (none)"));
    CHECK(file_contains(outp, "schema_version: v3-m1"));
    if (saved_cwd) { (void)!chdir(saved_cwd); free(saved_cwd); }
    spath_release(tpl);
    spath_release(outp);
}

void run_m1_cli_selftests(void)
{
    char tmpl[] = "/tmp/ccs-m1-cli-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m1_cli: mkdtemp failed\n");
        exit(1);
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    /* 模板目录 A：p-cli（enabled users firewall）与 p-audit（enabled users）、
     * p-dis（无 enabled，disabled firewall），detect 均指向不存在的文件
     *（显式选择时跳过探测，探测结果不影响本组）。 */
    {
        char *tpl = spath("templates-a");
        mkdir_p(tpl, 0755);
        char *tf = str_fmt("%s/a.conf", tpl);
        wfile(tf,
            "[profiles.p-cli]\n"
            "fix_tier = base\n"
            "enabled_checks = users firewall\n"
            "detect.0.on_file = /nonexistent-xyz-123\n"
            "detect.0.exists = true\n"
            "\n"
            "[profiles.p-audit]\n"
            "fix_tier = base\n"
            "enabled_checks = users\n"
            "detect.0.on_file = /nonexistent-xyz-123\n"
            "detect.0.exists = true\n"
            "\n"
            "[profiles.p-dis]\n"
            "fix_tier = base\n"
            "disabled_checks = firewall\n"
            "detect.0.on_file = /nonexistent-xyz-123\n"
            "detect.0.exists = true\n");
        free(tf);
        spath_release(tpl);
    }
    /* D4-P1-6 fail-closed：模板目录 A 的同级档位表（<模板目录>/../
     * fix_tier_defaults.conf）须显式声明第 8 组断言的 aslr_enabled；
     * 否则无表可读时它按未声明处理 fix_enabled=0。users/firewall/grub
     * 在第 8 组由 override/CLI 集合决定，不依赖本表。 */
    {
        char *dflt = spath("fix_tier_defaults.conf");
        wfile(dflt,
            "[fix_tier_defaults.base]\nincludes = none\n"
            "checks.aslr_enabled.fix_enabled = 1\n"
            "[fix_tier_defaults.cp-core]\nincludes = base\n"
            "[fix_tier_defaults.cp-aggressive]\nincludes = cp-core\n"
            "[fix_tier_defaults.full]\nincludes = cp-aggressive\n");
        spath_release(dflt);
    }
    /* 模板目录 B：仅一个永不命中的 profile、无 generic（测零匹配回落）。 */
    {
        char *tpl = spath("templates-b");
        mkdir_p(tpl, 0755);
        char *tf = str_fmt("%s/b.conf", tpl);
        wfile(tf,
            "[profiles.p-nomatch]\n"
            "fix_tier = base\n"
            "enabled_checks = users\n"
            "detect.0.on_file = /nonexistent-xyz-123\n"
            "detect.0.exists = true\n");
        free(tf);
        spath_release(tpl);
    }
    /* 显式配置文件：[core] disabled + [overrides] dismissed +
     * [checks.*] fix_tier_override（第 8 组用）。 */
    {
        char *cfg = spath("cli-overrides.conf");
        wfile(cfg,
            "[core]\n"
            "disabled_checks = passwd_policy\n"
            "\n"
            "[overrides]\n"
            "dismissed = users\n"
            "excluded =\n"
            "overridden =\n"
            "\n"
            "[checks.users]\n"
            "fix_tier_override = audit-only\n"
            "\n"
            "[checks.firewall]\n"
            "fix_tier_override = cp-core\n"
            "\n"
            "[checks.grub]\n"
            "fix_tier_override = cp-core\n");
        spath_release(cfg);
    }

    test_triage_decision();
    test_merge_skip();
    test_id_known();
    test_profile_explicit();
    test_show_config();
    test_enabled_vs_only();
    test_disable_union_checklist();
    test_profile_disabled_checks();
    test_config_driven_overrides();
    test_q21_gate_under_generic();
    test_unknown_id_validation();
    test_no_profile_fallback();

    printf("selftest_m1_cli: %d/%d PASS\n", g_m1_pass, g_m1_pass + g_m1_fail);
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    rm_rf(g_sandbox);
}
