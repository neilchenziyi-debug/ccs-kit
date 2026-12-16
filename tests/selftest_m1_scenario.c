/* selftest_m1_scenario.c — M1 scenario_baseline 检查项自检。
 * 模式与 tests/selftest_linux3.c 一致：mkdtemp 沙箱 + CCS_AUDIT_ROOT
 * 指向 vx_scenario 假根，经 registry_find("scenario_baseline") 取项
 * 做 scan 断言。本项只读（fix 返回 2），scan 只读 [scenario] 配置，
 * 不触碰文件系统与真实服务；全部文件操作只发生在沙箱内。
 * 用例：
 *  A 全缺失：六项全未声明（显式置空）→ 总体 WARN、无 FAIL、7 条
 *    findings（6 条分项 TIP + 1 条汇总 TIP），fix 返回 2；
 *  B 逐项声明：每声明一项，对应项变 PASS、其 WARN 消失，其余仍 WARN，
 *    全程无 FAIL；
 *  C 全声明：六项齐全 → 总体 PASS、6 条全为 PASS；
 *  D 声明后清空：已声明键改回空值 → 该项回到 WARN、总体回 WARN。
 * 注意：cfg_load 是合并语义（同名键后载入者覆写），B/C/D 依次
 * set_cfg 依赖该语义；A 开头先把六键显式置空，避免受先前用例组
 * 载入的 [scenario] 配置影响。 */
#include "selftest_m1_scenario.h"
#include "selftest.h" /* spath_register/spath_release/spath_free_all */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/vendor/linux/checks.h"

static int g_pass = 0, g_fail = 0;
static char g_sandbox[PATH_MAX];
static int g_cfgseq = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m1_scenario: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_m1_scenario: cfg_load failed\n"); exit(1); }
    spath_release(p);
}

/* 把 [scenario] 六键全部显式置空（空值按 cfg_get_list 计为未声明）。 */
static void pin_all_empty(void)
{
    /* deep50 A-P2-1: truly undeclared (explicit empty
     * is now a declared zero baseline, see D) */
    set_cfg("[core]\ndestructive = false\n");
}

static int scan_status(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int s = findings_status(&f);
    findings_free(&f);
    return s;
}

/* 统计某状态的 findings 条数。 */
static int scan_count_status(const struct check_item *it, int status)
{
    struct findings f = {0};
    it->scan(&f);
    int c = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status) c++;
    findings_free(&f);
    return c;
}

static int scan_total(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int n = f.n;
    findings_free(&f);
    return n;
}

/* 是否存在某状态且 detail 含 needle 的 finding。 */
static int scan_has_status(const struct check_item *it, int status, const char *needle)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle)) found = 1;
    findings_free(&f);
    return found;
}

static const char *const KEYS[6] = {
    "authorized_users", "admins", "required_services",
    "required_software", "prohibited_items", "remote_access",
};

/* 逐项声明值（n 项计数与 PASS 文案“已声明：<key>（<n> 项）”对应）。 */
static const char *const VALUES[6] = {
    "alice bob", "alice", "ssh cron", "vim", "games", "ssh",
};
static const int COUNTS[6] = { 2, 1, 2, 1, 1, 1 };

int m1_scenario_selftest_failures(void) { return g_fail; }

void run_m1_scenario_selftests(void)
{
    char tmpl[] = "/tmp/ccs-selftest-m1sc-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m1_scenario: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    /* vendor_root 沙箱模式：假根 vx_scenario，scan 本项不读 FS，置根仅为隔离。 */
    char *vr = spath("vx_scenario");
    mkdir_p(vr, 0755);
    setenv("CCS_AUDIT_ROOT", vr, 1);
    spath_release(vr);

    const struct check_item *it = registry_find("scenario_baseline");
    CHECK(it != NULL);
    if (!it) {
        printf("selftest_m1_scenario: %d/%d PASS\n", g_pass, g_pass + g_fail);
        unsetenv("CCS_AUDIT_ROOT");
        rm_rf(g_sandbox);
        return;
    }
    CHECK(strcmp(it->id, "scenario_baseline") == 0);
    CHECK(strcmp(it->name, "场景基线") == 0);
    CHECK(strcmp(it->group, "system") == 0);
    CHECK(it->risk == RISK_LOW);
    CHECK(it->scan != NULL && it->fix != NULL);

    /* A：六项全缺失 → WARN、无 FAIL、7 条（6 分项 TIP + 1 汇总 TIP）。 */
    pin_all_empty();
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_count_status(it, F_FAIL) == 0);
    CHECK(scan_count_status(it, F_PASS) == 0);
    CHECK(scan_count_status(it, F_WARN) == 7);
    CHECK(scan_total(it) == 7);
    CHECK(scan_has_status(it, F_WARN, "TIP：未提供任何场景输入，本次仅执行通用安全基线"));
    for (int i = 0; i < 6; i++) {
        char *needle = str_fmt("TIP：未声明 %s，场景相关基线无法判定", KEYS[i]);
        CHECK(scan_has_status(it, F_WARN, needle));
        free(needle);
    }
    /* 只读项：fix 返回 2（跳过）。 */
    CHECK(it->fix(NULL) == 2);

    /* B：逐项声明 → 对应项变 PASS、其 WARN 消失，其余仍 WARN，
     * 全程无 FAIL。deep21 P1-2：remote_access 在 Linux 无
     * 消费方，声明后 WARN 明示不生效、不计 PASS。 */
    for (int i = 0; i < 6; i++) {
        char *cfg = str_fmt("[scenario]\n%s = %s\n", KEYS[i], VALUES[i]);
        set_cfg(cfg);
        free(cfg);
        if (i < 5) {
            char *pass = str_fmt("已声明：%s（%d 项", KEYS[i], COUNTS[i]);
            CHECK(scan_has_status(it, F_PASS, pass));
            free(pass);
        } else {
            CHECK(scan_has_status(it, F_WARN, "remote_access"));
            CHECK(scan_has_status(it, F_WARN, "无消费方"));
            CHECK(!scan_has_status(it, F_PASS, "remote_access"));
        }
        char *warn = str_fmt("TIP：未声明 %s，", KEYS[i]);
        CHECK(!scan_has_status(it, F_WARN, warn));
        free(warn);
        CHECK(scan_count_status(it, F_FAIL) == 0);
        CHECK(scan_count_status(it, F_PASS) == (i < 5 ? i + 1 : 5));
        /* deep29 A-P2-10：已声明后未声明 TIP 降 MANUAL */
        CHECK(scan_status(it) == F_MANUAL);
    }

    /* C：六项全声明 → 5 PASS + remote_access WARN（deep21）
     * + 弱密码未声明 TIP WARN（deep24）。 */
    CHECK(scan_status(it) == F_MANUAL);
    CHECK(scan_total(it) == 7);
    CHECK(scan_count_status(it, F_PASS) == 5);
    /* deep29：弱密码 TIP 降 MANUAL，只剩 remote_access WARN */
    CHECK(scan_count_status(it, F_WARN) == 1);
    CHECK(scan_count_status(it, F_MANUAL) == 1);
    CHECK(scan_count_status(it, F_FAIL) == 0);
    CHECK(!scan_has_status(it, F_WARN, "TIP：未提供任何场景输入"));

    /* D：deep50 A-P2-1 显式空 = 已声明零基线 PASS。 */
    set_cfg("[scenario]\nauthorized_users =\n");
    CHECK(scan_has_status(it, F_PASS, "已声明：authorized_users（显式空声明"));
    CHECK(scan_status(it) == F_MANUAL);
    CHECK(scan_count_status(it, F_FAIL) == 0);
    CHECK(scan_count_status(it, F_PASS) == 5);

    printf("selftest_m1_scenario: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    printf("\n");
    unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
}
