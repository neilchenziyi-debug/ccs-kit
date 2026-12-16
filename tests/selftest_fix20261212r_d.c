/* selftest_fix20261212r_d.c — deep14 分片 D（Windows Server 2022
 * 专属覆盖）回归组：cp-server2022 独立画像/artifact、AD/DC 域面
 * 10 项、SYSVOL 保护、DC 守卫、cp 旁路、平台识别。
 * 纯函数 + 注册表/画像断言 + source-lock；Windows 真机行为
 * （AD cmdlet/注册表/GPO）未验证，见报告残余。 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>

#include "../src/util.h"
#include "../src/core/check_difficulty.h"
#include "../src/core/cp_categories.h"
#include "../src/core/registry.h"
#include "../src/engine/winutil.h"
#include "../src/vendor/windows/checks.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

int fix20261212r_d_selftest_failures(void) { return g_fail; }
int fix20261212r_d_selftest_skips(void) { return g_skip; }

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

static const char *const NEW_IDS[] = {
    "win_server_dc_policy", "win_server_ldap_hardening",
    "win_server_sysvol_guard", "win_server_priv_groups",
    "win_server_fw_default_inbound", "win_server_audit_advanced",
    "win_server_prohibited_apps", "win_server_service_hardening",
    "win_server_domain_users", "win_server_dns_dhcp", NULL
};

/* 平台识别：Server 2022 vs Win11 vs Server 2019/2025 */
static void test_identity(void)
{
    CHECK(win_server2022_identity("Server", "20348",
          "Windows Server 2022 Datacenter") == 1);
    CHECK(win_server2022_identity("Server", "20348", NULL) == 1);
    CHECK(win_server2022_identity("Client", "22631",
          "Windows 11 Pro") == 0);
    /* ver 同为 10.0.20348 形态也不能把 Client 认成 Server */
    CHECK(win_server2022_identity("Client", "20348", NULL) == 0);
    CHECK(win_server2022_identity("Server", "17763",
          "Windows Server 2019") == 0);
    CHECK(win_server2022_identity("Server", "26100",
          "Windows Server 2025") == 0);
    CHECK(win_server2022_identity("Server", NULL,
          "Windows Server 2022 Standard") == 1);
    CHECK(win_server2022_identity(NULL, "20348", NULL) == -1);
    CHECK(win_server2022_identity("", "20348", NULL) == -1);
    CHECK(win_server2022_identity("Server", NULL, NULL) == -1);
    /* DC 判定：LanmanNT 才是 DC，角色已装不单独定案 */
    CHECK(win_server_dc_verdict("LanmanNT", NULL) == 1);
    CHECK(win_server_dc_verdict("ServerNT", "AD-Domain-Services") == 0);
    CHECK(win_server_dc_verdict("WinNT", NULL) == 0);
    CHECK(win_server_dc_verdict(NULL, "AD-Domain-Services") == -1);
    CHECK(win_server_dc_verdict("BogusNT", NULL) == -1);
    /* facts 保留 raw + is_dc（source-lock） */
    CHECK(src_has("src/core/facts.c", "windows.product_type_raw") == 1);
    CHECK(src_has("src/core/facts.c", "windows.is_dc") == 1);
}

/* SYSVOL/NETLOGON/NTDS 路径保护（deep12 P0 回归锁死） */
static void test_sysvol(void)
{
    CHECK(win_server_path_is_protected(
          "C:\\Windows\\SYSVOL\\domain\\Policies") == 1);
    CHECK(win_server_path_is_protected("C:\\Windows\\SYSVOL") == 1);
    CHECK(win_server_path_is_protected(
          "D:\\SYSVOL\\sysvol\\example.local\\scripts") == 1);
    CHECK(win_server_path_is_protected(
          "C:\\Windows\\NETLOGON") == 1);
    CHECK(win_server_path_is_protected("C:\\Windows\\NTDS\\ntds.dit") == 1);
    CHECK(win_server_path_is_protected("c:/windows/sysvol/domain") == 1);
    CHECK(win_server_path_is_protected("C:\\SYSVOL2\\data") == 0);
    CHECK(win_server_path_is_protected("C:\\Data\\mySYSVOL") == 0);
    CHECK(win_server_path_is_protected("C:\\Users\\Public") == 0);
    CHECK(win_server_path_is_protected(NULL) == 0);
    CHECK(win_server_path_is_protected("") == 0);
    /* 共享名级保护不回归 */
    CHECK(win_share_is_protected("SYSVOL") == 1);
    CHECK(win_share_is_protected("NETLOGON") == 1);
    /* file_acl scan/fix 双守卫 + sysvol fix 恒 2（source-lock） */
    CHECK(src_has("src/vendor/windows/checks_win_b.c",
                  "win_server_path_is_protected(acls[i].path)") == 1);
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "SYSVOL/NETLOGON 绝不删、绝不改 ACL") == 1);
}

/* DC 策略脚本：备份先行、只收紧、不写口令 */
static void test_dc_policy(void)
{
    const char *scan = win_server_dc_policy_scan_script();
    const char *fix = win_server_dc_policy_fix_script();
    CHECK(strstr(scan, "Get-ADDefaultDomainPasswordPolicy") != NULL);
    CHECK(strstr(scan, "DOMAINROLE=") != NULL);
    CHECK(strstr(scan, "MaxTicketAge") != NULL);
    CHECK(strstr(fix, "Export-Clixml") != NULL);
    CHECK(strstr(fix, "secedit.exe /export") != NULL);
    CHECK(strstr(fix, "Set-ADDefaultDomainPasswordPolicy") != NULL);
    CHECK(strstr(fix, "MinPasswordLength") != NULL);
    CHECK(strstr(fix, "Set-ADAccountPassword") == NULL);
    CHECK(strstr(fix, "ConvertTo-SecureString") == NULL);
    /* 备份在写入之前 */
    {
        const char *bak_at = strstr(fix, "Export-Clixml");
        const char *set_at = strstr(fix, "Set-ADDefaultDomainPasswordPolicy");
        CHECK(bak_at != NULL && set_at != NULL && bak_at < set_at);
    }
    long v = 0;
    CHECK(win_server_kv_long("DOMAINROLE=5\nMINLEN=14\n", "MINLEN", &v) == 0
          && v == 14);
    CHECK(win_server_kv_long("MINLEN=14x\n", "MINLEN", &v) != 0);
    CHECK(win_server_kv_long("MINLEN2=7\n", "MINLEN", &v) != 0);
    CHECK(win_server_kv_long(NULL, "MINLEN", &v) != 0);
    CHECK(win_server_kv_long("MINLEN=\n", "MINLEN", &v) != 0);
}

/* 特权组移除防锁死 */
static void test_priv(void)
{
    const char *members = "Administrator,alice,bob,mallory";
    const char *declared = "alice,bob";
    CHECK(win_server_priv_removal_safe(members, declared,
          "mallory", "alice") == 1);
    CHECK(win_server_priv_removal_safe(members, declared,
          "alice", "bob") == 0);            /* 已声明 */
    CHECK(win_server_priv_removal_safe(members, declared,
          "Administrator", "alice") == 0);  /* 内置 */
    CHECK(win_server_priv_removal_safe(members, declared,
          "mallory", "mallory") == 0);      /* 当前用户 */
    CHECK(win_server_priv_removal_safe(members, "carol,dave",
          "mallory", "alice") == 0);        /* 声明人不在组内 */
    CHECK(win_server_priv_removal_safe(members, NULL,
          "mallory", "alice") == 0);        /* 未声明 */
    CHECK(win_server_priv_removal_safe(members, declared,
          "nobody", "alice") == 0);         /* 不在组内 */
    CHECK(win_server_priv_removal_safe("DOMAIN\\alice,DOMAIN\\mallory",
          "alice", "DOMAIN\\mallory", "alice") == 1);
}

/* 禁用软件 / SNMP / 防火墙默认入站 / 关键服务 */
static void test_misc_pure(void)
{
    char cat[32];
    CHECK(win_server_prohibited_app_match("Steam", cat, sizeof(cat)) == 1
          && strcmp(cat, "game") == 0);
    CHECK(win_server_prohibited_app_match("TeamViewer 15", cat,
          sizeof(cat)) == 1 && strcmp(cat, "remote-control") == 0);
    CHECK(win_server_prohibited_app_match("Wireshark 4.2", cat,
          sizeof(cat)) == 1 && strcmp(cat, "hacking") == 0);
    CHECK(win_server_prohibited_app_match("uTorrent", cat, sizeof(cat)) == 1);
    CHECK(win_server_prohibited_app_match("Steamer Pro", cat,
          sizeof(cat)) == 0);               /* 词界 */
    CHECK(win_server_prohibited_app_match("Microsoft Edge", cat,
          sizeof(cat)) == 0);
    CHECK(win_server_prohibited_app_match(NULL, cat, sizeof(cat)) == 0);
    CHECK(win_server_snmp_community_bad("COMMUNITY=public\n") == 1);
    CHECK(win_server_snmp_community_bad("COMMUNITY=private\n") == 1);
    CHECK(win_server_snmp_community_bad("COMMUNITY=s3cret-xyz\n") == 0);
    CHECK(win_server_snmp_community_bad("COMMUNITY_NONE=1\n") == 0);
    const char *fw = "PROFILE=Domain|ENABLED=True|INBOUND=Block\n"
                     "PROFILE=Public|ENABLED=True|INBOUND=Allow\n";
    CHECK(win_server_fw_default_inbound(fw, "Domain") == 1);
    CHECK(win_server_fw_default_inbound(fw, "Public") == 0);
    CHECK(win_server_fw_default_inbound(fw, "Private") == -1);
    CHECK(win_server_critical_service("NTDS") == 1);
    CHECK(win_server_critical_service("KDC") == 1);
    CHECK(win_server_critical_service("DNS") == 0); /* 角色豁免面 */
    CHECK(win_server_critical_service("Spooler") == 0);
    CHECK(win_server_critical_service(NULL) == 0);
    /* auditpol 双开解析 */
    const char *ap = "Logon/Logoff\n  Logon  Success and Failure\n"
                     "  Logoff  Success\n  Account Lockout  No Auditing\n";
    CHECK(win_auditpol_subcat_both(ap, "Logon") == 1);
    CHECK(win_auditpol_subcat_both(ap, "Logoff") == 0);
    CHECK(win_auditpol_subcat_both(ap, "Account Lockout") == 0);
    CHECK(win_auditpol_subcat_both(ap, "Special Logon") == -1);
    CHECK(win_auditpol_subcat_setting(ap, "Logon") == 1);
    CHECK(win_auditpol_subcat_setting(ap, "Logoff") == 1);
}

/* 注册表/画像/artifact 分离 */
static void test_registry_profiles(void)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    CHECK(all != NULL && n == 79);
    for (int i = 0; NEW_IDS[i]; i++) {
        int found = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(all[j].id, NEW_IDS[i]) == 0) found = 1;
        CHECK(found == 1);
        CHECK(cp_category_of(NEW_IDS[i]) != NULL);
        CHECK(registry_fix_order_index(NEW_IDS[i]) >= 0);
    }
    CHECK(check_difficulty("win_server_dc_policy") == DIFF_DEEP);
    CHECK(check_difficulty("win_server_ldap_hardening") == DIFF_MID);
    /* Server 专属项只进 windows-server，不进 win11（不串台） */
    CHECK(src_has("configs/profiles/windows-server.conf",
                  "win_server_dc_policy") == 1);
    CHECK(src_has("configs/profiles/win11.conf",
                  "win_server_dc_policy") == 0);
    CHECK(src_has("configs/profiles/cp-win11.conf",
                  "cp_destructive") == 0);
    /* cp-server2022 独立画像：detect build=20348 + Server */
    CHECK(src_has("configs/profiles/cp-server2022.conf",
                  "inherits = cp-winsrv") == 1);
    CHECK(src_has("configs/profiles/cp-server2022.conf",
                  "windows.build") == 1);
    CHECK(src_has("configs/profiles/cp-server2022.conf",
                  "detect.2.expect = 20348") == 1);
    CHECK(src_has("configs/profiles/cp-server2022.conf",
                  "windows.product_type") == 1);
    /* baked 独立 + 白名单只含 Server 链 */
    CHECK(src_has("configs/cp-server2022-baked.conf",
                  "allowed_profiles = cp-server2022 cp-winsrv "
                  "windows-server") == 1);
    CHECK(src_has("configs/cp-server2022-baked.conf",
                  "cp-win11") == 0 ||
          src_has("configs/cp-server2022-baked.conf",
                  "allowed_profiles = cp-win11") == 0);
    CHECK(src_has("Makefile", "cp-artifact-server:") == 1);
    CHECK(src_has("Makefile", "cp-server2022-baked.conf") == 1);
    /* cp 旁路 EV 在 cp-winsrv（cp-server2022 继承） */
    CHECK(src_has("configs/profiles/cp-winsrv.conf",
                  "cp_destructive = true") == 1);
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "win_cp_destructive_allowed") == 1);
    /* DC 守卫 source-lock */
    CHECK(src_has("src/vendor/windows/checks.c",
                  "win_server_host_is_dc() == 1") == 1);
    CHECK(src_has("src/vendor/windows/checks_win_a.c",
                  "win_server_host_is_dc() == 1") == 1);
    /* AD 枚举口径 source-lock */
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "Get-ADUser") == 1);
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "Get-ADGroupMember") == 1);
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "LDAPServerIntegrity") == 1);
    CHECK(src_has("src/vendor/windows/checks_server.c",
                  "LdapEnforceChannelBinding") == 1);
}
#endif /* !_WIN32 */

void run_fix20261212r_d_selftests(void)
{
#ifndef _WIN32
    test_identity();
    test_sysvol();
    test_dc_policy();
    test_priv();
    test_misc_pure();
    test_registry_profiles();
#else
    g_skip++;
    printf("SKIP fix20261212r_d (Windows host)\n");
#endif
}
