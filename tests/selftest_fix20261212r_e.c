/* selftest_fix20261212r_e.c — deep14 分片 E（CIS Server 2022
 * v5.1.0 覆盖补齐）回归组：6 项新检查行表、纯判定器（注册表行/
 * 审计子类别/用户权限持有者）、画像启用集与 audit-only 档位、
 * 对照表 405 条完整性 source-lock。Windows 真机行为未验证。 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>

#include "../src/core/registry.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

int fix20261212r_e_selftest_failures(void) { return g_fail; }
int fix20261212r_e_selftest_skips(void) { return g_skip; }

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
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return -1; }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[got] = '\0';
    int n = 0;
    const char *p = buf;
    size_t nl = strlen(needle);
    while ((p = strstr(p, needle)) != NULL) { n++; p += nl; }
    free(buf);
    return n;
}

static const char *const NEW_IDS[] = {
    "win_server_cis_security_options", "win_server_cis_network_policy",
    "win_server_cis_system_policy", "win_server_cis_components_policy",
    "win_server_cis_audit_full", "win_server_cis_user_rights", NULL
};

/* mode: 0 eq/1 ge/2 le_pos/3 range/4 set2/5 set3/6 sz/7 absent */
static void test_row_verdict(void)
{
    CHECK(win_server_cis_row_verdict(0, 1, 0, 0, 1, 1) == 0);
    CHECK(win_server_cis_row_verdict(0, 1, 0, 0, 1, 0) == 1);
    CHECK(win_server_cis_row_verdict(0, 1, 0, 0, 0, 1) == 1);
    CHECK(win_server_cis_row_verdict(1, 16384, 0, 0, 1, 16384) == 0);
    CHECK(win_server_cis_row_verdict(1, 16384, 0, 0, 1, 4096) == 1);
    CHECK(win_server_cis_row_verdict(1, 15, 0, 0, 1, 30) == 0);
    CHECK(win_server_cis_row_verdict(2, 30, 0, 0, 1, 30) == 0);
    CHECK(win_server_cis_row_verdict(2, 30, 0, 0, 1, 0) == 1);
    CHECK(win_server_cis_row_verdict(2, 30, 0, 0, 1, 31) == 1);
    CHECK(win_server_cis_row_verdict(3, 5, 14, 0, 1, 5) == 0);
    CHECK(win_server_cis_row_verdict(3, 5, 14, 0, 1, 14) == 0);
    CHECK(win_server_cis_row_verdict(3, 5, 14, 0, 1, 4) == 1);
    CHECK(win_server_cis_row_verdict(4, 1, 2, 0, 1, 2) == 0);
    CHECK(win_server_cis_row_verdict(4, 1, 2, 0, 1, 0) == 1);
    CHECK(win_server_cis_row_verdict(5, 3, 5, 11, 1, 11) == 0);
    CHECK(win_server_cis_row_verdict(5, 3, 5, 11, 1, 1) == 1);
    CHECK(win_server_cis_row_verdict(7, 0, 0, 0, 0, 0) == 0);
    CHECK(win_server_cis_row_verdict(7, 0, 0, 0, 1, 0) == 1);
}

static void test_audit_verdict(void)
{
    const char *txt =
        "System\n"
        "  Security State Change             Success and Failure\n"
        "  System Integrity                  Success\n"
        "Logon/Logoff\n"
        "  Account Lockout                   Failure\n"
        "  Logon                             No Auditing\n"
        "  Logoff                            Success and Failure\n";
    CHECK(win_server_cis_audit_verdict(txt, "Security State Change",
                                       1, 1) == 0);
    CHECK(win_server_cis_audit_verdict(txt, "System Integrity",
                                       1, 1) == 1);
    CHECK(win_server_cis_audit_verdict(txt, "System Integrity",
                                       1, 0) == 0);
    CHECK(win_server_cis_audit_verdict(txt, "Account Lockout",
                                       0, 1) == 0);
    CHECK(win_server_cis_audit_verdict(txt, "Account Lockout",
                                       1, 0) == 1);
    CHECK(win_server_cis_audit_verdict(txt, "Logon", 1, 1) == 1);
    /* Logon 不得误命中 Logoff 行 */
    CHECK(win_server_cis_audit_verdict(txt, "Logoff", 1, 1) == 0);
    CHECK(win_server_cis_audit_verdict(txt, "File Share", 1, 1) == -1);
    CHECK(win_server_cis_audit_verdict(NULL, "Logon", 1, 1) == -1);
}

static void test_rights_verdict(void)
{
    /* 子集语义：No One / 仅管理员 / 含备份操作员违规 */
    CHECK(win_server_cis_rights_verdict("", "", 0) == 0);
    CHECK(win_server_cis_rights_verdict("*S-1-5-32-544", "", 0) == 1);
    CHECK(win_server_cis_rights_verdict("*S-1-5-32-544",
                                        "S-1-5-32-544", 0) == 0);
    CHECK(win_server_cis_rights_verdict(
              "*S-1-5-32-544,*S-1-5-32-551", "S-1-5-32-544", 0) == 1);
    CHECK(win_server_cis_rights_verdict(
              "*S-1-5-19,*S-1-5-20", "S-1-5-19,S-1-5-20", 0) == 0);
    /* 含空格的服务名持有者 */
    CHECK(win_server_cis_rights_verdict(
              "*S-1-5-32-544,NT SERVICE\\WdiServiceHost",
              "S-1-5-32-544,NT SERVICE\\WdiServiceHost", 0) == 0);
    /* include 语义（Deny 类） */
    CHECK(win_server_cis_rights_verdict("*S-1-5-32-546",
                                        "S-1-5-32-546", 1) == 0);
    CHECK(win_server_cis_rights_verdict("", "S-1-5-32-546", 1) == 1);
    CHECK(win_server_cis_rights_verdict(
              "*S-1-5-32-546,*S-1-5-114",
              "S-1-5-32-546,S-1-5-114", 1) == 0);
    CHECK(win_server_cis_rights_verdict(
              "*S-1-5-32-546", "S-1-5-32-546,S-1-5-114", 1) == 1);
}

static void test_tables_registry(void)
{
    /* 行数锁死（同类全扫规模） */
    CHECK(win_server_cis_row_count("win_server_cis_security_options")
          == 46); /* deep17: +RestrictRemoteSAM DC MANUAL row */
    CHECK(win_server_cis_row_count("win_server_cis_network_policy")
          == 58); /* deep17: +EnableLLTDIO/EnableRspndr */
    CHECK(win_server_cis_row_count("win_server_cis_system_policy")
          == 77);
    CHECK(win_server_cis_row_count("win_server_cis_components_policy")
          == 90);
    CHECK(win_server_cis_row_count("win_server_cis_audit_full") == 34);
    CHECK(win_server_cis_row_count("win_server_cis_user_rights") == 48);
    CHECK(win_server_cis_row_count("bogus") == -1);
    /* 注册表：Windows 合并表 78 项，6 新项在内 */
    int n = 0;
    const struct check_item *all =
        registry_platform_all("windows", &n);
    CHECK(all != NULL && n == 79);
    for (int i = 0; NEW_IDS[i]; i++) {
        int found = 0;
        for (int j = 0; all && j < n; j++)
            if (strcmp(all[j].id, NEW_IDS[i]) == 0) found = 1;
        CHECK(found == 1);
        /* 只进 Server 画像链，不进 win11/cp-win11 */
        CHECK(src_has("configs/profiles/windows-server.conf",
                      NEW_IDS[i]) == 1);
        CHECK(src_has("configs/profiles/win11.conf", NEW_IDS[i]) == 0);
        CHECK(src_has("configs/profiles/cp-win11.conf",
                      NEW_IDS[i]) == 0);
        CHECK(src_has("configs/fix_tier_defaults.conf",
                      NEW_IDS[i]) == 1);
        CHECK(src_has("src/core/cp_categories.c", NEW_IDS[i]) == 1);
    }
    /* 用户权限 audit-only 档位 + fix 恒 2 source-lock */
    CHECK(src_has("configs/profiles/cp-winsrv.conf",
                  "cis_user_rights Deny Guests append auto") == 1);
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "fix_win_server_cis_rights") == 1);
    /* 备份先行 + MANUAL 明示 + 关键面不触碰 source-lock */
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "q_reg_backup(t, keys)") == 1);
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "MANUAL：audit-only") == 1);
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "/minpwage:1") == 1);
    /* 对照表 405 条逐条行 + 三状态计数 */
    int rows = src_count("docs/cis-coverage-server2022.md", "\n| ");
    CHECK(rows >= 405);
    CHECK(src_has("docs/cis-coverage-server2022.md",
                  "已覆盖：80 条") == 1);
    CHECK(src_has("docs/cis-coverage-server2022.md",
                  "新增：325 条") == 1);
    CHECK(src_has("docs/cis-coverage-server2022.md",
                  "合计：405 条") == 1);
    CHECK(src_has("docs/cis-coverage-server2022.md",
                  "| 19.7.46.2.1 |") == 1);
    CHECK(src_has("docs/cis-coverage-server2022.md",
                  "| 2.2.48 |") == 1);
}
#endif /* !_WIN32 */

void run_fix20261212r_e_selftests(void)
{
#ifndef _WIN32
    test_row_verdict();
    test_audit_verdict();
    test_rights_verdict();
    test_tables_registry();
#else
    g_skip++;
    printf("SKIP fix20261212r_e (Windows host)\n");
#endif
}
