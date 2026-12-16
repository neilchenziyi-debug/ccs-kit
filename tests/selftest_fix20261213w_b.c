/* selftest_fix20261213w_b.c — deep19 B Windows Server 诊断 +
 * collector 下午流程回归组（纯判定 helper + 表结构断言）。 */

#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>

#include "../src/vendor/windows/checks_server.h"
#include "../src/vendor/windows/checks_win_a.h"
#include "../src/vendor/windows/checks_win_b.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

int fix20261213w_b_selftest_failures(void) { return g_fail; }
int fix20261213w_b_selftest_skips(void) { return g_skip; }

#ifndef _WIN32
#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static void test_cis_target_desc(void)
{
    char buf[512];
    win_server_cis_target_desc(0, 1, 0, 0, NULL, 0, buf, sizeof(buf));
    CHECK(strstr(buf, "目标=1") != NULL);
    CHECK(strstr(buf, "REG_DWORD") != NULL);
    win_server_cis_target_desc(1, 16384, 0, 0, NULL, 0, buf, sizeof(buf));
    CHECK(strstr(buf, "16384") != NULL);
    win_server_cis_target_desc(2, 30, 0, 0, NULL, 0, buf, sizeof(buf));
    CHECK(strstr(buf, "1..30") != NULL);
    win_server_cis_target_desc(4, 0, 2, 0, NULL, 0, buf, sizeof(buf));
    CHECK(strstr(buf, "{0,2}") != NULL);
    win_server_cis_target_desc(5, 3, 5, 11, NULL, 0, buf, sizeof(buf));
    CHECK(strstr(buf, "{3,5,11}") != NULL);
    win_server_cis_target_desc(6, 0, 0, 0, "1", 0, buf, sizeof(buf));
    CHECK(strstr(buf, "REG_SZ") != NULL);
    win_server_cis_target_desc(7, 0, 0, 0, NULL, 0, buf, sizeof(buf));
    CHECK(strstr(buf, "不存在") != NULL);
    win_server_cis_target_desc(8, 0, 0, 0, "a|b", 0, buf, sizeof(buf));
    CHECK(strstr(buf, "REG_MULTI_SZ") != NULL);
    CHECK(strstr(buf, "a|b") != NULL);
    win_server_cis_target_desc(8, 0, 0, 0, NULL, 2, buf, sizeof(buf));
    CHECK(strstr(buf, "空集合") != NULL);
}

static void test_sid_names(void)
{
    CHECK(strcmp(win_server_sid_name("S-1-5-32-544"), "Administrators") == 0);
    CHECK(strcmp(win_server_sid_name("*S-1-5-32-546"), "Guests") == 0);
    CHECK(strcmp(win_server_sid_name("S-1-5-11"), "Authenticated Users") == 0);
    CHECK(strcmp(win_server_sid_name("S-1-5-32-548"), "Account Operators") == 0);
    CHECK(strcmp(win_server_sid_name("S-1-5-32-549"), "Server Operators") == 0);
    CHECK(strcmp(win_server_sid_name("S-1-5-32-550"), "Print Operators") == 0);
    const char *da = win_server_sid_name("S-1-5-21-1-2-3-512");
    CHECK(da && strstr(da, "Domain Admins") != NULL);
    const char *du = win_server_sid_name("S-1-5-21-1-2-3-513");
    CHECK(du && strstr(du, "Domain Users") != NULL);
    const char *krb = win_server_sid_name("S-1-5-21-1-2-3-502");
    CHECK(krb && strstr(krb, "krbtgt") != NULL);
    CHECK(win_server_sid_name("S-1-5-99-1") == NULL);
    CHECK(win_server_sid_name(NULL) == NULL);
    char buf[1024];
    win_server_sid_annotate("*S-1-5-32-544,*S-1-5-11", buf, sizeof(buf));
    CHECK(strstr(buf, "Administrators") != NULL);
    CHECK(strstr(buf, "Authenticated Users") != NULL);
    win_server_sid_annotate("", buf, sizeof(buf));
    CHECK(strcmp(buf, "No One") == 0);
}

static void test_priv_groups(void)
{
    CHECK(win_server_priv_group_count() == 10);
    const char *g = NULL;
    int strict = -1;
    int found_dns = 0, found_acct = 0, found_srv = 0, found_prn = 0;
    int found_gpo = 0, found_admins = 0;
    for (int i = 0; i < win_server_priv_group_count(); i++) {
        CHECK(win_server_priv_group_at(i, &g, &strict) == 0);
        if (strcmp(g, "DnsAdmins") == 0) { found_dns = 1; CHECK(strict == 1); }
        if (strcmp(g, "Account Operators") == 0) { found_acct = 1; CHECK(strict == 1); }
        if (strcmp(g, "Server Operators") == 0) { found_srv = 1; CHECK(strict == 1); }
        if (strcmp(g, "Print Operators") == 0) { found_prn = 1; CHECK(strict == 1); }
        if (strcmp(g, "Group Policy Creator Owners") == 0) found_gpo = 1;
        if (strcmp(g, "Administrators") == 0) found_admins = 1;
    }
    CHECK(found_dns && found_acct && found_srv && found_prn);
    CHECK(found_gpo && found_admins);
    CHECK(win_server_priv_group_at(99, &g, &strict) == -1);
    CHECK(win_server_priv_group_at(-1, &g, &strict) == -1);
    /* 本地特权组 SID 表扩全 */
    CHECK(win_a_group_sid("Account Operators") != NULL);
    CHECK(strcmp(win_a_group_sid("Account Operators"), "S-1-5-32-548") == 0);
    CHECK(strcmp(win_a_group_sid("Server Operators"), "S-1-5-32-549") == 0);
    CHECK(strcmp(win_a_group_sid("Print Operators"), "S-1-5-32-550") == 0);
}

static void test_credguard_target(void)
{
    /* CIS 18.9.5.5 MS 启用 / 18.9.5.6 DC 禁用 */
    CHECK(win_server_credguard_target(1) == 0);
    CHECK(win_server_credguard_target(0) == 1);
    CHECK(win_server_credguard_target(-1) == -1);
    /* CIS 行表：18.9.5.6 须 DC scope(1) 目标 0 audit-only */
    int n = win_server_cis_row_count("win_server_cis_system_policy");
    int found = 0;
    for (int i = 0; i < n; i++) {
        struct win_server_cis_reg_row row;
        if (win_server_cis_reg_row_at("win_server_cis_system_policy",
                                      i, &row) != 0)
            continue;
        if (strcmp(row.cis, "18.9.5.6") == 0) {
            found = 1;
            CHECK(row.scope == 1); /* CIS_DC */
            CHECK(row.target == 0);
            CHECK(row.audit == 1);
            CHECK(strcmp(row.name, "LsaCfgFlags") == 0);
        }
    }
    CHECK(found);
}

static void test_dns_dhcp(void)
{
    CHECK(win_server_dns_dynamic_update_verdict("Secure") == 0);
    CHECK(win_server_dns_dynamic_update_verdict("NonsecureAndSecure") == 1);
    CHECK(win_server_dns_dynamic_update_verdict("None") == 2);
    CHECK(win_server_dns_dynamic_update_verdict("Bogus") == -1);
    CHECK(win_server_dns_dynamic_update_verdict(NULL) == -1);
    /* SRV1 不误认 SRV10 */
    CHECK(win_server_dhcp_self_authorized("SRV10.corp.local\n", "SRV1") == 0);
    CHECK(win_server_dhcp_self_authorized("SRV1.corp.local\n", "SRV1") == 1);
    CHECK(win_server_dhcp_self_authorized("srv1\n", "SRV1") == 1);
    CHECK(win_server_dhcp_self_authorized("", "SRV1") == 0);
    CHECK(win_server_dhcp_self_authorized(NULL, "SRV1") == 0);
}

static void test_fw_port_covered(void)
{
    CHECK(win_server_fw_port_covered("53\n88\n", 53) == 1);
    CHECK(win_server_fw_port_covered("53\n88\n", 389) == 0);
    CHECK(win_server_fw_port_covered("Any\n", 3389) == 1);
    CHECK(win_server_fw_port_covered("49152-65535\n", 50000) == 1);
    CHECK(win_server_fw_port_covered("49152-65535\n", 389) == 0);
    CHECK(win_server_fw_port_covered("80,443\n", 443) == 1);
    CHECK(win_server_fw_port_covered("", 53) == 0);
    CHECK(win_server_fw_port_covered(NULL, 53) == 0);
    CHECK(win_server_fw_port_covered("53\n", 0) == 0);
}

static void test_icacls_wide(void)
{
    char grant[256];
    CHECK(win_server_parse_icacls_wide(
        "C:\\SYSVOL CONTOSO\\Domain Users:(OI)(CI)(M)\n", grant, sizeof(grant)) == 1);
    CHECK(win_server_parse_icacls_wide(
        "C:\\SYSVOL NT AUTHORITY\\Authenticated Users:(W)\n", grant, sizeof(grant)) == 1);
    CHECK(win_server_parse_icacls_wide(
        "C:\\SYSVOL Authenticated Users:(OI)(CI)(F)\n", grant, sizeof(grant)) == 1);
    CHECK(win_server_parse_icacls_wide(
        "C:\\SYSVOL CONTOSO\\Domain Users:(OI)(CI)(RX)\n", grant, sizeof(grant)) == 0);
    CHECK(win_server_parse_icacls_wide(
        "C:\\SYSVOL Everyone:(DENY)(F)\n", grant, sizeof(grant)) == 0);
    CHECK(win_server_parse_icacls_wide(
        "C:\\SYSVOL BUILTIN\\Administrators:(F)\n", grant, sizeof(grant)) == 0);
}

void run_fix20261213w_b_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    test_cis_target_desc();
    test_sid_names();
    test_priv_groups();
    test_credguard_target();
    test_dns_dhcp();
    test_fw_port_covered();
    test_icacls_wide();
    printf("fix20261213w_b: %d pass, %d fail\n", g_pass, g_fail);
}
#else
void run_fix20261213w_b_selftests(void)
{
    g_pass = g_fail = 0; g_skip = 1;
    printf("SKIP fix20261213w_b (Linux-only)\n");
}
#endif
