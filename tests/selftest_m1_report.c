/* selftest_m1_report.c — M1 CP checklist 视图 + Override/Disable 报告模型自检。
 * 入口 void run_m1_report_selftests(void)（协调员在 tests/selftest.c 接线，
 * 并把 m1_report_selftest_failures() 计入 run_selftests() 的失败汇总）。
 * 覆盖：cp_category_of 对设计 §3.2/§3.6 样例 id 的映射与未知 id 兜底；
 * cp_display_status 六态优先级（含 CLI 集合与 check-id@指纹形式）；
 * report_print_checklist 聚合（手工构造 report + 手工 findings）。
 * 全部用例在 mkdtemp 沙箱内执行：临时配置文件写在沙箱目录内，用后把
 * [core] disabled_checks 与 [overrides] 三键清回空串，不污染后续自检组；
 * CLI 集合用后以 NULL 调用复位。绝不触碰真实系统文件与工作树配置。 */
#include "selftest_m1_report.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>

#include "../src/config.h"
#include "../src/report.h"
#include "../src/core/cp_categories.h"
#include "../src/core/registry.h"
#include "../src/util.h"

static int g_m1_pass = 0, g_m1_fail = 0;

#define CHECK(cond) do { \
    if (cond) { g_m1_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_m1_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

int m1_report_selftest_failures(void) { return g_m1_fail; }

/* ---- 沙箱配置辅助 ---- */
static char *g_cfgpath = NULL; /* str_fmt 分配，用后释放 */

/* 写一份临时配置并 cfg_load（cfg_load 是合并语义：同段同键覆写，
 * 故每份配置都显式列出本组关心的四个键，避免受此前自检组残留影响）。 */
static void load_cfg_text(const char *text)
{
    FILE *f = fopen(g_cfgpath, "w");
    if (!f) { fprintf(stderr, "selftest_m1_report: cannot write %s\n", g_cfgpath); exit(1); }
    fputs(text, f);
    fclose(f);
    if (cfg_load(g_cfgpath) != 0) {
        fprintf(stderr, "selftest_m1_report: cfg_load failed\n");
        exit(1);
    }
}

/* 把本组关心的四个键清回空串，避免污染后续自检组。 */
static void reset_cfg_keys(void)
{
    load_cfg_text("[core]\ndisabled_checks =\n"
                  "[overrides]\ndismissed =\nexcluded =\noverridden =\n");
}

/* ---- report 构造辅助 ---- */
static void add_item(struct report *r, const char *id, int status)
{
    const struct check_item *it = registry_find(id);
    struct findings f;
    if (!it) {
        fprintf(stderr, "selftest_m1_report: registry_find(%s) failed\n", id);
        exit(1);
    }
    memset(&f, 0, sizeof(f));
    findings_add(&f, status, "自检夹具");
    report_add(r, it, &f);
    findings_free(&f);
}

/* 把 checklist 输出读成 NUL 结尾字符串（调用方 free）。 */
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

/* 把 JSON 输出读成 NUL 结尾字符串（调用方 free）。 */
static char *json_text(struct report *r)
{
    FILE *f = tmpfile();
    long sz;
    char *buf;
    if (!f) return NULL;
    report_print_json(r, f);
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

/* ---- cp_category_of / cp_categories ---- */
static void test_categories(void)
{
    int n = 0;
    const char **cats = NULL;

    /* 设计 §3.2 Linux 样例 */
    CHECK(strcmp(cp_category_of("firewall"), "Firewall") == 0);
    CHECK(strcmp(cp_category_of("users"), "User Policy") == 0);
    CHECK(strcmp(cp_category_of("passwd_policy"), "Password Policy") == 0);
    CHECK(strcmp(cp_category_of("answer_files"), "Forensics Questions") == 0);
    CHECK(strcmp(cp_category_of("empty_passwd"), "Password Policy") == 0);
    CHECK(strcmp(cp_category_of("ssh_brute"), "Forensics Questions") == 0);
    CHECK(strcmp(cp_category_of("security_tools"), "Antivirus") == 0);
    CHECK(strcmp(cp_category_of("firewall_rules"), "Firewall") == 0);
    /* 设计 §3.6 Windows 样例（设计表 id） */
    CHECK(strcmp(cp_category_of("defender"), "Antivirus") == 0);
    CHECK(strcmp(cp_category_of("password_policy"), "Password Policy") == 0);
    CHECK(strcmp(cp_category_of("shares"), "File sharing and permissions") == 0);
    CHECK(strcmp(cp_category_of("danger_services"), "Insecure services") == 0);
    /* 注册表实际 id 与设计表名不一致的别名 */
    CHECK(strcmp(cp_category_of("win_defender_status"), "Antivirus") == 0);
    CHECK(strcmp(cp_category_of("win_password_policy"), "Password Policy") == 0);
    CHECK(strcmp(cp_category_of("empty_password_fields"), "Password Policy") == 0);
    CHECK(strcmp(cp_category_of("bsd_cron_persistence"), "Malware") == 0);
    CHECK(strcmp(cp_category_of("bsd_accounts_baseline"), "User Policy") == 0);
    /* M1 新增项 */
    CHECK(strcmp(cp_category_of("scenario_baseline"), "Miscellaneous") == 0);
    /* 未知 id 与空入参一律 Miscellaneous */
    CHECK(strcmp(cp_category_of("no_such_check_xyz"), "Miscellaneous") == 0);
    CHECK(strcmp(cp_category_of(NULL), "Miscellaneous") == 0);
    CHECK(strcmp(cp_category_of(""), "Miscellaneous") == 0);

    /* 13 类数组：数量与冻结顺序 */
    cats = cp_categories(&n);
    CHECK(n == CP_CATEGORIES_N && n == 13);
    CHECK(cats && strcmp(cats[0], "Access control and settings") == 0);
    CHECK(cats && strcmp(cats[8], "Firewall") == 0);
    CHECK(cats && strcmp(cats[11], "Forensics Questions") == 0);
    CHECK(cats && strcmp(cats[12], "Miscellaneous") == 0);
    CHECK(cp_categories(NULL) != NULL);
}

/* ---- cp_status_name ---- */
static void test_status_names(void)
{
    CHECK(strcmp(cp_status_name(CP_AUTO_PASS), "auto-pass") == 0);
    CHECK(strcmp(cp_status_name(CP_AUTO_FAIL), "auto-fail") == 0);
    CHECK(strcmp(cp_status_name(CP_OVERRIDDEN), "overridden") == 0);
    CHECK(strcmp(cp_status_name(CP_DISMISSED), "dismissed") == 0);
    CHECK(strcmp(cp_status_name(CP_EXCLUDED), "excluded") == 0);
    CHECK(strcmp(cp_status_name(CP_DISABLED), "disabled") == 0);
    CHECK(strcmp(cp_status_name(99), "?") == 0);
}

/* ---- cp_display_status 六态优先级 ---- */
static void test_display_status(void)
{
    /* 配置侧四表各放一例（互不重叠的 id）。 */
    load_cfg_text("[core]\ndisabled_checks = screen_lock\n"
                  "[overrides]\ndismissed = passwd_policy\nexcluded = firewall_rules\noverridden = users\n");

    /* 各态基本判定 */
    CHECK(cp_display_status("screen_lock", F_PASS) == CP_DISABLED);
    CHECK(cp_display_status("screen_lock", F_FAIL) == CP_DISABLED);
    CHECK(cp_display_status("passwd_policy", F_FAIL) == CP_DISMISSED);
    CHECK(cp_display_status("firewall_rules", F_FAIL) == CP_EXCLUDED);
    CHECK(cp_display_status("users", F_FAIL) == CP_OVERRIDDEN);
    /* findings 映射：FAIL→auto-fail，PASS/WARN→auto-pass */
    CHECK(cp_display_status("firewall", F_FAIL) == CP_AUTO_FAIL);
    CHECK(cp_display_status("firewall", F_PASS) == CP_AUTO_PASS);
    CHECK(cp_display_status("firewall", F_WARN) == CP_AUTO_PASS);
    /* F_DISABLED 直接映射为 disabled，与 id 是否在 disabled 集中无关 */
    CHECK(cp_display_status("firewall", F_DISABLED) == CP_DISABLED);
    /* F_UNSUPPORTED 视为需人工，不计 auto-pass */
    CHECK(cp_display_status("firewall", F_UNSUPPORTED) != CP_AUTO_PASS);
    /* 未知 id、无覆写时只按 findings 判定 */
    CHECK(cp_display_status("no_such_check_xyz", F_PASS) == CP_AUTO_PASS);
    CHECK(cp_display_status("no_such_check_xyz", F_FAIL) == CP_AUTO_FAIL);

    /* CLI 集合：overridden 压过 auto-fail；excluded 压过 overridden。 */
    {
        char *ovr[] = { "firewall" };
        char *exc[] = { "firewall" };
        cp_set_cli_sets(ovr, 1, NULL, 0);
        CHECK(cp_display_status("firewall", F_FAIL) == CP_OVERRIDDEN);
        cp_set_cli_sets(ovr, 1, exc, 1);
        CHECK(cp_display_status("firewall", F_FAIL) == CP_EXCLUDED);
        cp_set_cli_sets(NULL, 0, NULL, 0);
        CHECK(cp_display_status("firewall", F_FAIL) == CP_AUTO_FAIL);
    }
    /* CLI disabled（--skip/--disable）与配置 disabled_checks 取并集。 */
    {
        char *dis[] = { "firewall" };
        cp_set_cli_disabled(dis, 1);
        CHECK(cp_display_status("firewall", F_FAIL) == CP_DISABLED);
        cp_set_cli_disabled(NULL, 0);
        CHECK(cp_display_status("firewall", F_FAIL) == CP_AUTO_FAIL);
    }

    /* 同一 id 又在 disabled 又在 dismissed 时为 disabled；
     * dismissed 条目支持 check-id@指纹形式。 */
    load_cfg_text("[core]\ndisabled_checks = screen_lock\n"
                  "[overrides]\ndismissed = screen_lock passwd_policy@deadbeef\nexcluded =\noverridden =\n");
    CHECK(cp_display_status("screen_lock", F_FAIL) == CP_DISABLED);
    CHECK(cp_display_status("passwd_policy", F_FAIL) == CP_DISMISSED);
    /* @指纹条目不误伤其它 id */
    CHECK(cp_display_status("passwd_policy2", F_FAIL) == CP_AUTO_FAIL);

    reset_cfg_keys();
    cp_set_cli_sets(NULL, 0, NULL, 0);
    cp_set_cli_disabled(NULL, 0);
}

/* ---- report_print_checklist 聚合 ---- */
static void test_checklist(void)
{
    struct report *r;
    char *out;

    load_cfg_text("[core]\ndisabled_checks = apt_sources\n"
                  "[overrides]\ndismissed = passwd_policy\nexcluded =\noverridden =\n");

    /* 2 项 pass（Updates）+ 1 项 fail（User Policy）+ 1 项 disabled
     *（Updates，apt_sources）+ 1 项 dismissed（Password Policy）。 */
    r = report_new();
    add_item(r, "updates", F_PASS);
    add_item(r, "unattended_upgrades", F_PASS);
    add_item(r, "apt_sources", F_PASS);
    add_item(r, "users", F_FAIL);
    add_item(r, "passwd_policy", F_FAIL);
    out = checklist_text(r);
    CHECK(out != NULL);
    if (out) {
        /* Updates 全 pass：disabled 的 apt_sources 不计入通过率分母 */
        CHECK(strstr(out, "[x] Updates — 2/2 项通过") != NULL);
        CHECK(strstr(out, "2/3") == NULL);
        CHECK(strstr(out, "[!] User Policy — 1 项需处理") != NULL);
        CHECK(strstr(out, "[?] Password Policy — 1 项需人工") != NULL);
        CHECK(strstr(out, "已禁用 1 项（仍列出明细，见完整报告）") != NULL);
        CHECK(strstr(out, "本视图不是官方分数，仅为公开类别自检汇总") != NULL);
        /* 难度聚合（审查 P1）：4 项非 disabled 均为 base，2 项通过 */
        CHECK(strstr(out, "难度分布（不含已禁用项）：base 4 项（2 通过），mid 0 项（0 通过），deep 0 项（0 通过）") != NULL);
        /* 无参与项的类别不单列行 */
        CHECK(strstr(out, "[x] Firewall") == NULL);
        free(out);
    }
    report_free(r);

    /* F_UNSUPPORTED 计 manual 而非 fail：[?] 行，无 [!] 行。 */
    r = report_new();
    add_item(r, "ssh_brute", F_UNSUPPORTED);
    out = checklist_text(r);
    CHECK(out != NULL);
    if (out) {
        CHECK(strstr(out, "[?] Forensics Questions — 1 项需人工") != NULL);
        CHECK(strstr(out, "[!] Forensics Questions") == NULL);
        free(out);
    }
    report_free(r);

    /* F_WARN 计 manual 而非 pass（§3.11：未知不得当 PASS；审查 P1）：
     * scenario_baseline 全缺失（F_WARN）只出“需人工”，不得出“1/1 项通过”。 */
    r = report_new();
    add_item(r, "scenario_baseline", F_WARN);
    out = checklist_text(r);
    CHECK(out != NULL);
    if (out) {
        CHECK(strstr(out, "[?] Miscellaneous — 1 项需人工") != NULL);
        CHECK(strstr(out, "项通过") == NULL);
        free(out);
    }
    report_free(r);

    /* mid 难度项计入难度分布（samba_shares 为 DIFF_MID；审查 P1）。 */
    r = report_new();
    add_item(r, "updates", F_PASS);
    add_item(r, "samba_shares", F_PASS);
    add_item(r, "nfs_exports", F_FAIL);
    out = checklist_text(r);
    CHECK(out != NULL);
    if (out) {
        CHECK(strstr(out, "难度分布（不含已禁用项）：base 1 项（1 通过），mid 2 项（1 通过），deep 0 项（0 通过）") != NULL);
        free(out);
    }
    report_free(r);

    /* F_DISABLED 计 disabled 而非 pass（审查 P1）：1 项 pass + 1 项
     * disabled 时通过率为 1/1，文本汇总 DISABLED 1；JSON 里 sev 为
     * DISABLED，不膨胀 PASS。 */
    r = report_new();
    add_item(r, "updates", F_PASS);
    add_item(r, "apt_sources", F_DISABLED);
    {
        int np = -1, nf = -1, nw = -1, nu = -1, nd = -1;
        report_counts(r, &np, &nf, &nw, &nu, &nd);
        CHECK(np == 1 && nf == 0 && nw == 0 && nu == 0 && nd == 1);
    }
    out = checklist_text(r);
    CHECK(out != NULL);
    if (out) {
        CHECK(strstr(out, "[x] Updates — 1/1 项通过") != NULL);
        CHECK(strstr(out, "已禁用 1 项（仍列出明细，见完整报告）") != NULL);
        free(out);
    }
    {
        char *js = json_text(r);
        CHECK(js != NULL);
        if (js) {
            CHECK(strstr(js, "\"sev\": \"DISABLED\"") != NULL);
            /* PASS 只出现一次（updates）；disabled 项不得以 PASS 呈现 */
            int npass = 0;
            for (const char *p = js; (p = strstr(p, "\"sev\": \"PASS\"")) != NULL; p++, npass++)
                ;
            CHECK(npass == 1);
            free(js);
        }
    }
    report_free(r);

    /* 空报告：只有声明，无类别行、无 disabled 行。 */
    r = report_new();
    out = checklist_text(r);
    CHECK(out != NULL);
    if (out) {
        CHECK(strstr(out, "本视图不是官方分数，仅为公开类别自检汇总") != NULL);
        CHECK(strstr(out, "[x]") == NULL);
        CHECK(strstr(out, "已禁用") == NULL);
        free(out);
    }
    report_free(r);

    reset_cfg_keys();
    cp_set_cli_sets(NULL, 0, NULL, 0);
    cp_set_cli_disabled(NULL, 0);
}

void run_m1_report_selftests(void)
{
    char tmpl[] = "/tmp/ccs-m1-report-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m1_report: mkdtemp failed\n");
        exit(1);
    }
    g_cfgpath = str_fmt("%s/cfg.conf", tmpl);

    test_categories();
    test_status_names();
    test_display_status();
    test_checklist();

    printf("m1_report: PASS %d / FAIL %d\n", g_m1_pass, g_m1_fail);
    unlink(g_cfgpath);
    free(g_cfgpath);
    g_cfgpath = NULL;
    rmdir(tmpl);
}
