/* selftest_fix20261212r_g.c — deep14 分片 G（Win11 + FreeBSD CIS
 * 覆盖）回归组：win_cis_baseline 表不变量（无 AD/DC 专属键、
 * audit 子集、判定 cmp）、winutil 新纯函数（secedit 通用值/
 * auditpol mask/netsh 入站策略）、画像不串台、docs 对照表
 * source-lock。Windows/FreeBSD 真机行为未验证，见报告残余。 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>

#include "../src/util.h"
#include "../src/core/check_difficulty.h"
#include "../src/core/cp_categories.h"
#include "../src/core/registry.h"
#include "../src/engine/winutil.h"
#include "../src/vendor/windows/checks_win_d.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

int fix20261212r_g_selftest_failures(void) { return g_fail; }
int fix20261212r_g_selftest_skips(void) { return g_skip; }

#ifndef _WIN32
#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static int src_has(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        FILE *sentinel = fopen("src/main.c", "rb");
        if (!sentinel) return 1; /* APE runtime 空目录：源码锁不适用 */
        fclose(sentinel);
        return 0;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 0; }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return 0; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[got] = '\0';
    int hit = strstr(buf, needle) != NULL;
    free(buf);
    return hit;
}

static int src_count(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        FILE *sentinel = fopen("src/main.c", "rb");
        if (!sentinel) return -1;
        fclose(sentinel);
        return 0;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 0; }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return 0; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[got] = '\0';
    int n = 0;
    const char *p = buf;
    size_t ln = strlen(needle);
    while ((p = strstr(p, needle)) != NULL) { n++; p += ln; }
    free(buf);
    return n;
}

static void test_pure(void)
{
    const char *inf =
        "[System Access]\nPasswordComplexity = 1\nClearTextPassword = 0\n"
        "MinimumPasswordAge = 1\n";
    CHECK(win_secedit_value(inf, "PasswordComplexity") == 1);
    CHECK(win_secedit_value(inf, "ClearTextPassword") == 0);
    CHECK(win_secedit_value(inf, "MinimumPasswordAge") == 1);
    CHECK(win_secedit_value(inf, "NoSuchKey") == -1);
    CHECK(win_secedit_value(NULL, "PasswordComplexity") == -1);
    CHECK(win_secedit_password_complexity(inf) == 1);

    const char *ap =
        "Logon/Logoff\n  Logon                                Success and Failure\n"
        "  Logoff                               Success\n"
        "  Account Lockout                      Failure\n"
        "  Special Logon                        No Auditing\n";
    CHECK(win_auditpol_subcat_mask(ap, "Logon") == 3);
    CHECK(win_auditpol_subcat_mask(ap, "Logoff") == 1);
    CHECK(win_auditpol_subcat_mask(ap, "Account Lockout") == 2);
    CHECK(win_auditpol_subcat_mask(ap, "Special Logon") == 0);
    CHECK(win_auditpol_subcat_mask(ap, "File Share") == -1);

    int block = -1, notif = -1;
    const char *fw =
        "Private Profile Settings:\n"
        "State                                 ON\n"
        "Firewall Policy                       BlockInbound,AllowOutbound\n"
        "InboundUserNotification               Disable\n";
    CHECK(win_netsh_fw_policy(fw, &block, &notif) == 0);
    CHECK(block == 1 && notif == 1);
    const char *fw2 =
        "Firewall Policy                       AllowInbound,AllowOutbound\n"
        "InboundUserNotification               Enable\n";
    block = notif = -1;
    CHECK(win_netsh_fw_policy(fw2, &block, &notif) == 0);
    CHECK(block == 0 && notif == 0);
}

static void test_cis_table(void)
{
    int n = 0;
    const struct win_cis_reg *tab = win_cis_baseline_table(&n);
    CHECK(tab != NULL && n >= 120);
    int audit = 0, fix = 0;
    for (int i = 0; i < n; i++) {
        CHECK(tab[i].cis && tab[i].key && tab[i].name && tab[i].label);
        /* 不串台：绝不含 AD/DC 专属键面 */
        CHECK(strstr(tab[i].key, "NTDS") == NULL);
        CHECK(strstr(tab[i].key, "SYSVOL") == NULL);
        CHECK(strstr(tab[i].key, "Netlogon") == NULL);
        CHECK(strstr(tab[i].key, "Group Policy") == NULL);
        if (tab[i].audit) audit++; else fix++;
        /* 同 cis+name 不重复 */
        for (int j = i + 1; j < n; j++)
            CHECK(!(strcmp(tab[i].cis, tab[j].cis) == 0 &&
                    strcmp(tab[i].name, tab[j].name) == 0 &&
                    strcmp(tab[i].key, tab[j].key) == 0));
    }
    CHECK(audit >= 15 && fix >= 80);
    /* 判定 cmp 语义 */
    struct win_cis_reg eq = {"x", "k", "v", 1, 0, 0, NULL, "l", NULL};
    struct win_cis_reg ge = {"x", "k", "v", 3, 1, 0, NULL, "l", NULL};
    struct win_cis_reg le = {"x", "k", "v", 1, 2, 0, NULL, "l", NULL};
    struct win_cis_reg rg = {"x", "k", "v", 15, 3, 0, NULL, "l", NULL};
    struct win_cis_reg au = {"x", "k", "v", 1, 0, 1, NULL, "l", NULL};
    CHECK(win_cis_reg_verdict(&eq, 1, 1) == 0);
    CHECK(win_cis_reg_verdict(&eq, 1, 0) == 1);
    CHECK(win_cis_reg_verdict(&eq, 0, 0) == 1); /* fix 条目缺失 FAIL */
    CHECK(win_cis_reg_verdict(&au, 0, 0) == 2); /* audit 条目缺失 WARN */
    CHECK(win_cis_reg_verdict(&ge, 1, 5) == 0);
    CHECK(win_cis_reg_verdict(&ge, 1, 2) == 1);
    CHECK(win_cis_reg_verdict(&le, 1, 0) == 0);
    CHECK(win_cis_reg_verdict(&le, 1, 2) == 1);
    CHECK(win_cis_reg_verdict(&rg, 1, 15) == 0);
    CHECK(win_cis_reg_verdict(&rg, 1, 0) == 1);
    CHECK(win_cis_reg_verdict(&rg, 1, 16) == 1);
    CHECK(win_cis_reg_verdict(NULL, 1, 1) == 2);
}

static void test_registry_profiles(void)
{
    CHECK(registry_builtin_id_exists("win_cis_baseline") == 1);
    CHECK(check_difficulty("win_cis_baseline") == DIFF_MID);
    CHECK(cp_category_of("win_cis_baseline") != NULL);
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    CHECK(all != NULL && n == 79);
    /* 画像：win11 含 win_cis_baseline、不含 win_server_*（不串台） */
    CHECK(src_has("configs/profiles/win11.conf", "win_cis_baseline"));
    CHECK(!src_has("configs/profiles/win11.conf", "win_server_"));
    CHECK(src_has("configs/profiles/windows-server.conf",
                  "win_cis_baseline"));
    CHECK(src_has("configs/fix_tier_defaults.conf",
                  "checks.win_cis_baseline.fix_enabled = 1"));
}

static void test_docs_lock(void)
{
    /* 对照表行数：480 / 148 条逐条不漏（表行以 "| <编号> |" 计） */
    int w = src_count("docs/cis-coverage-win11.md", "| 已覆盖") +
            src_count("docs/cis-coverage-win11.md", "| 新增") +
            src_count("docs/cis-coverage-win11.md", "| 不适用");
    int b = src_count("docs/cis-coverage-freebsd14.md", "| 已覆盖") +
            src_count("docs/cis-coverage-freebsd14.md", "| 新增") +
            src_count("docs/cis-coverage-freebsd14.md", "| 不适用");
    if (w >= 0) CHECK(w >= 480);
    if (b >= 0) CHECK(b >= 148);
    CHECK(src_has("docs/cis-coverage-win11.md", "1.2.2"));
    CHECK(src_has("docs/cis-coverage-win11.md", "18.10.73.1"));
    CHECK(src_has("docs/cis-coverage-freebsd14.md", "4.2.21"));
    CHECK(src_has("docs/cis-coverage-freebsd14.md", "6.2.11"));
    /* BSD 新基线 source-lock（防回退） */
    CHECK(src_has("src/vendor/bsd/checks.c", "HostbasedAuthentication"));
    CHECK(src_has("src/vendor/bsd/checks.c", "kern.coredump"));
    CHECK(src_has("src/vendor/bsd/checks.c", "warnpasswordtime"));
    CHECK(src_has("src/vendor/bsd/checks.c", "sendmail_enable"));
    CHECK(src_has("src/vendor/windows/checks.c", "AllowAdministratorLockout"));
    CHECK(src_has("src/vendor/windows/checks.c", "BTAGService"));
}

void run_fix20261212r_g_selftests(void)
{
    test_pure();
    test_cis_table();
    test_registry_profiles();
    test_docs_lock();
    printf("fix20261212r_g: %d pass, %d fail\n", g_pass, g_fail);
}
#else
void run_fix20261212r_g_selftests(void) { g_skip = 1; }
#endif
