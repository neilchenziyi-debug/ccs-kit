/* selftest_m1_templates.c — M1 出厂模板自检（v3 §3.1.1/§3.1.2/§3.14）。
 *
 * 覆盖 configs/profiles/ 下 10 个出厂模板与 configs/fix_tier_defaults.conf：
 * cfg_load 可解析、inherits 链、fix_tier、启用集与注册表全集一致、
 * detect 谓词、cp-* 场景提示、档位 includes 链与危险项归属。
 * 只用 cfg_load 直接读模板文件，不依赖 profile 加载器（那是对方的模块）。
 * 运行目录为工作树根（与既有 selftest 相同假设）；模板目录可用
 * CCS_AUDIT_PROFILES_DIR 覆盖，档位表可用 CCS_AUDIT_FIX_TIER_DEFAULTS 覆盖。
 *
 * 注意：本文件用自有计数器并打印小结；签名按任务要求为 void，
 * 接线方如需把失败数并入 selftest 总失败数，可把签名改为 int 并返回 m1_fail。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "../src/config.h"
#include "../src/core/registry.h"

static int m1_pass = 0, m1_fail = 0;

#define M1_CHECK(cond) do { \
    if (cond) { m1_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { m1_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static const char *m1_profiles_dir(void)
{
    const char *d = getenv("CCS_AUDIT_PROFILES_DIR");
    return (d && *d) ? d : "configs/profiles";
}

static const char *m1_tiers_path(void)
{
    const char *p = getenv("CCS_AUDIT_FIX_TIER_DEFAULTS");
    return (p && *p) ? p : "configs/fix_tier_defaults.conf";
}

static void m1_join(char *buf, size_t cap, const char *dir, const char *name)
{
    snprintf(buf, cap, "%s/%s", dir, name);
}

/* section/key 的值与期望字符串相等（缺失也算不相等）。 */
static int m1_str_is(const char *section, const char *key, const char *want)
{
    const char *v = cfg_get(section, key);
    return v != NULL && strcmp(v, want) == 0;
}

/* list 型键包含指定条目。 */
static int m1_list_has(const char *section, const char *key, const char *want)
{
    int n = 0, found = 0;
    char **list = cfg_get_list(section, key, &n);
    if (list) {
        int i;
        for (i = 0; i < n; i++)
            if (strcmp(list[i], want) == 0) { found = 1; break; }
        cfg_free_list(list, n);
    }
    return found;
}

/* list 型键的条目数。 */
static int m1_list_count(const char *section, const char *key)
{
    int n = 0;
    char **list = cfg_get_list(section, key, &n);
    if (list) cfg_free_list(list, n);
    return n;
}

/* 模板文件正文不得出现 expected_values 键（M1 只做骨架，完整期望值留给 M2-M5）。
 * 只检查非注释行：注释里提到键名（如“模板里不写 expected_values”）不算违规。
 * M2 例外：cp-debian.conf / cp-mint.conf 已填入 CP19 精确期望值（M2-D），
 * 不再受本条约束；其余模板仍不得含。 */
static int m1_file_has_no_expected_values(const char *path)
{
    FILE *f = fopen(path, "r");
    char line[4096];
    int clean = 0;
    if (!f) return 0;
    clean = 1;
    while (fgets(line, sizeof(line), f)) {
        const char *t = line;
        while (*t == ' ' || *t == '\t') t++;
        if (*t == '#' || *t == ';') continue;
        if (strstr(t, "expected_values")) { clean = 0; break; }
    }
    fclose(f);
    return clean;
}

static void test_m1_template_loads(void)
{
    static const char *const names[] = {
        "generic.conf", "general-linux.conf", "debian12.conf", "mint21.conf",
        "win11.conf", "windows-server.conf",
        "cp-mint.conf", "cp-debian.conf", "cp-win11.conf", "cp-winsrv.conf",
    };
    size_t i;
    char path[PATH_MAX];
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        m1_join(path, sizeof(path), m1_profiles_dir(), names[i]);
        M1_CHECK(cfg_load(path) == 0);
        /* M2 起 cp-debian/cp-mint 含 CP19 精确期望值，不再检查此条；
         * M3S-B 起 cp-winsrv 含角色检查期望值（allowed_iis_sites 等），
         * 同样豁免；M4-A 起 cp-win11 含宽度批 A 期望值
         *（max_password_age_days 等），同样豁免。 */
        if (strcmp(names[i], "cp-debian.conf") != 0 &&
            strcmp(names[i], "cp-mint.conf") != 0 &&
            strcmp(names[i], "cp-winsrv.conf") != 0 &&
            strcmp(names[i], "cp-win11.conf") != 0)
            M1_CHECK(m1_file_has_no_expected_values(path));
    }
    M1_CHECK(cfg_load(m1_tiers_path()) == 0);
}

static void test_m1_inherits_chain(void)
{
    M1_CHECK(m1_str_is("profiles.generic", "inherits", "none"));
    M1_CHECK(m1_str_is("profiles.general-linux", "inherits", "none"));
    M1_CHECK(m1_str_is("profiles.debian12", "inherits", "general-linux"));
    M1_CHECK(m1_str_is("profiles.mint21", "inherits", "debian12"));
    M1_CHECK(m1_str_is("profiles.cp-mint", "inherits", "mint21"));
    M1_CHECK(m1_str_is("profiles.cp-debian", "inherits", "debian12"));
    M1_CHECK(m1_str_is("profiles.win11", "inherits", "none"));
    M1_CHECK(m1_str_is("profiles.cp-win11", "inherits", "win11"));
    M1_CHECK(m1_str_is("profiles.windows-server", "inherits", "none"));
    M1_CHECK(m1_str_is("profiles.cp-winsrv", "inherits", "windows-server"));
}

static void test_m1_fix_tier(void)
{
    M1_CHECK(m1_str_is("profiles.generic", "fix_tier", "base"));
    M1_CHECK(m1_str_is("profiles.general-linux", "fix_tier", "base"));
    M1_CHECK(m1_str_is("profiles.debian12", "fix_tier", "base"));
    M1_CHECK(m1_str_is("profiles.mint21", "fix_tier", "base"));
    M1_CHECK(m1_str_is("profiles.win11", "fix_tier", "base"));
    M1_CHECK(m1_str_is("profiles.windows-server", "fix_tier", "base"));
    M1_CHECK(m1_str_is("profiles.cp-mint", "fix_tier", "cp-core"));
    M1_CHECK(m1_str_is("profiles.cp-debian", "fix_tier", "cp-core"));
    M1_CHECK(m1_str_is("profiles.cp-win11", "fix_tier", "cp-core"));
    M1_CHECK(m1_str_is("profiles.cp-winsrv", "fix_tier", "cp-core"));
}

/* 启用集：general-linux = registry 全集减 6 个 Mint 专属 id 与 6 个 Debian
 * 专属 id（Mint id 只在 mint21/cp-mint 启用，Debian id 只在 debian12/cp-debian
 * 启用，见 M2-D 与 M3-A）；mint21 原文件只列 6 个 Mint id，debian12 原文件
 * 只列 6 个 Debian id，合并集经 inherits 得全集。 */
static void test_m1_enabled_sets(void)
{
    static const char *const mint_only[] = {
        "mint_release_identity", "mintupdate_policy", "mint_sources_policy",
        "mint_snap_flatpak_policy", "cinnamon_security", "lightdm_slick_security", "mint_vsftpd_anon",
    };
    static const char *const debian_only[] = {
        "debian_release_identity", "debian_security_sources", "gdm3_security",
        "debian_desktop_session_policy", "debian_apparmor_enforce", "debian_network_stack",
    };
    int n = 0, i;
    const struct check_item *all;

    /* generic：enabled_checks 为空 = v2 默认全集。 */
    M1_CHECK(m1_list_count("profiles.generic", "enabled_checks") == 0);

    all = registry_platform_all("linux", &n);
    M1_CHECK(n > 0);
    M1_CHECK(m1_list_count("profiles.general-linux", "enabled_checks") == n - 13);
    for (i = 0; i < n; i++) {
        int is_mint = 0, is_debian = 0;
        size_t j;
        for (j = 0; j < sizeof(mint_only) / sizeof(mint_only[0]); j++)
            if (strcmp(all[i].id, mint_only[j]) == 0) is_mint = 1;
        for (j = 0; j < sizeof(debian_only) / sizeof(debian_only[0]); j++)
            if (strcmp(all[i].id, debian_only[j]) == 0) is_debian = 1;
        if (is_mint || is_debian)
            M1_CHECK(!m1_list_has("profiles.general-linux", "enabled_checks", all[i].id));
        else
            M1_CHECK(m1_list_has("profiles.general-linux", "enabled_checks", all[i].id));
    }
    /* mint21 原文件只列 7 个 Mint id（合并集经 inherits 为全集）。 */
    M1_CHECK(m1_list_count("profiles.mint21", "enabled_checks") == 7);
    for (i = 0; i < 7; i++)
        M1_CHECK(m1_list_has("profiles.mint21", "enabled_checks", mint_only[i]));
    /* debian12 原文件只列 6 个 Debian id（合并集经 inherits 为全集）。 */
    M1_CHECK(m1_list_count("profiles.debian12", "enabled_checks") == 6);
    for (i = 0; i < 6; i++)
        M1_CHECK(m1_list_has("profiles.debian12", "enabled_checks", debian_only[i]));

    all = registry_platform_all("windows", &n);
    M1_CHECK(n > 0);
    /* 全补：Windows 合并表 62 项（共享 win_* 20 + Server 角色 3 + 宽度批 A 8
     * + 宽度批 B 8（B2 新增 win_required_software）+ §3.7 新项 2 + v2 基线中低难度 11 + v2 基线高难度 8
     * + 新立 2）；win11 启用共享 20 项 + 批 A 8 项 + 批 B 8 项 + 全补 23 项
     * = 59 项
     * （n-3，角色检查不进 workstation 模板，设计 §3.7），windows-server
     * 启用全集 62 项（deep12 B-P1-2：win11 59 + 角色 3；旧 24 项
     * 使 38 项在 Server 静默缺席）。 */
    static const char *const server_only[] = {
        "win_server_role_baseline", "win_server_role_services",
        "win_server_role_hardening",
        /* deep14 Server 专属 10 项：只进 windows-server 链 */
        "win_server_dc_policy", "win_server_ldap_hardening",
        "win_server_sysvol_guard", "win_server_priv_groups",
        "win_server_fw_default_inbound", "win_server_audit_advanced",
        "win_server_prohibited_apps", "win_server_service_hardening",
        "win_server_domain_users", "win_server_dns_dhcp",
        /* deep14 E CIS Server 专属 6 项 */
        "win_server_cis_security_options", "win_server_cis_network_policy",
        "win_server_cis_system_policy", "win_server_cis_components_policy",
        "win_server_cis_audit_full", "win_server_cis_user_rights",
    };
    static const char *const win_a_only[] = {
        "win_forensics_files", "win_media_files", "win_group_membership",
        "win_account_password_state", "win_required_services",
        "win_startup_folder", "win_screen_lock", "win_optional_features",
    };
    /* M5-A 批 B 7 项只进 win11，不进 windows-server；B2 的 win_required_software 自 deep9 P2-41 起同时进 windows-server（Server 必需软件正向验证）。 */
    static const char *const win_b_only[] = {
        "win_installed_apps", "win_service_baseline", "win_process_listeners",
        "win_windows_update_scan", "win_file_acl", "win_firewall_rules",
        "win_browser_policies",
    };
    /* 全补 23 项只进 win11，不进 windows-server（§3.7 新项 2 + v2 基线
     * 中低难度 11 + v2 基线高难度 8 + 新立 2）。 */
    static const char *const win_full_only[] = {
        "win_scenario_baseline", "win_proxy_hosts_policy",
        "wdigest", "anon_access", "remote_registry", "autoplay",
        "smartscreen", "remote_assist", "ps_logging", "print_hardening",
        "firewall_logging", "eventlog_retention", "interactive_logon",
        "smb_signing", "lsass_ppl", "vbs_credguard", "asr_rules",
        "bitlocker_status", "user_rights", "winrm_hardening",
        "defender_hardening", "win_wmi_persistence", "win_ifeo_hijack",
    };
    M1_CHECK(m1_list_count("profiles.win11", "enabled_checks") == n - 19);
    M1_CHECK(m1_list_count("profiles.windows-server", "enabled_checks") == n - 3); /* deep15 P0-3 */
    for (i = 0; i < n; i++) {
        int is_role = 0, is_win_a = 0, is_win_b = 0, is_full = 0;
        size_t j;
        for (j = 0; j < sizeof(server_only) / sizeof(server_only[0]); j++)
            if (strcmp(all[i].id, server_only[j]) == 0) is_role = 1;
        for (j = 0; j < sizeof(win_a_only) / sizeof(win_a_only[0]); j++)
            if (strcmp(all[i].id, win_a_only[j]) == 0) is_win_a = 1;
        for (j = 0; j < sizeof(win_b_only) / sizeof(win_b_only[0]); j++)
            if (strcmp(all[i].id, win_b_only[j]) == 0) is_win_b = 1;
        for (j = 0; j < sizeof(win_full_only) / sizeof(win_full_only[0]); j++)
            if (strcmp(all[i].id, win_full_only[j]) == 0) is_full = 1;
        int srv_excluded = strcmp(all[i].id, "win_cis_baseline") == 0 ||
            strcmp(all[i].id, "win_audit_policy") == 0 ||
            strcmp(all[i].id, "user_rights") == 0;
        if (srv_excluded) {
            M1_CHECK(m1_list_has("profiles.win11", "enabled_checks", all[i].id));
            M1_CHECK(!m1_list_has("profiles.windows-server", "enabled_checks", all[i].id));
        } else if (is_role) {
            M1_CHECK(!m1_list_has("profiles.win11", "enabled_checks", all[i].id));
            M1_CHECK(m1_list_has("profiles.windows-server", "enabled_checks", all[i].id));
        } else if (is_win_a || is_win_b || is_full) {
            M1_CHECK(m1_list_has("profiles.win11", "enabled_checks", all[i].id));
            M1_CHECK(m1_list_has("profiles.windows-server", "enabled_checks", all[i].id));
        } else {
            M1_CHECK(m1_list_has("profiles.win11", "enabled_checks", all[i].id));
            M1_CHECK(m1_list_has("profiles.windows-server", "enabled_checks", all[i].id));
        }
    }
}

static void test_m1_detect(void)
{
    /* V1 同类全扫（2026-12-12）：general-linux 不再依赖外部 uname 命令，
     * 改用 eng_probe/uname(2) 派生的 os.name 事实（与 windows-server 同键）。 */
    M1_CHECK(m1_str_is("profiles.general-linux", "detect.0.fact", "os.name"));
    M1_CHECK(m1_str_is("profiles.general-linux", "detect.0.expect", "Linux"));
    M1_CHECK(cfg_get("profiles.general-linux", "detect.0.on_command") == NULL);

    M1_CHECK(m1_str_is("profiles.debian12", "detect.0.on_file", "/etc/debian_version"));
    M1_CHECK(m1_str_is("profiles.debian12", "detect.0.expect_regex", "^12\\."));

    M1_CHECK(m1_str_is("profiles.mint21", "detect.0.on_file", "/etc/linuxmint/info"));
    M1_CHECK(m1_str_is("profiles.mint21", "detect.0.exists", "true"));
    /* V1（2026-12-12 复审 §2.1）：mint21 须以同目标谓词覆写继承自
     * debian12 的 ^12\. 正则（真实 Mint 21 的 debian_version 为
     * bookworm/sid），只要求文件存在；删此覆写即 Mint 自动识别失效。
     * 行为级回归见 selftest_fix20261212m_a。 */
    M1_CHECK(m1_str_is("profiles.mint21", "detect.1.on_file", "/etc/debian_version"));
    M1_CHECK(m1_str_is("profiles.mint21", "detect.1.exists", "true"));
    M1_CHECK(cfg_get("profiles.mint21", "detect.1.expect_regex") == NULL);

    M1_CHECK(m1_str_is("profiles.win11", "detect.0.on_command", "cmd /c ver"));
    M1_CHECK(m1_str_is("profiles.win11", "detect.0.expect_contains", "10.0."));
    /* M3S 协调员补：win11 须加 product_type == Client 约束——真实 Server
     * 2022 的 ver 亦为 10.0.20348（含 10.0.2），否则 win11 与
     * windows-server 同时命中、链长打平判歧义、回落 generic。 */
    M1_CHECK(m1_str_is("profiles.win11", "detect.1.fact", "windows.product_type"));
    M1_CHECK(m1_str_is("profiles.win11", "detect.1.expect", "Client"));

    M1_CHECK(m1_str_is("profiles.windows-server", "detect.0.fact", "os.name"));
    M1_CHECK(m1_str_is("profiles.windows-server", "detect.0.expect", "Windows"));
    /* M3S：ver 近似值（any.0 expect_contains 10.0.1）已由 ProductType 事实
     * 谓词替代——Server 2022 的 10.0.20348 不含 10.0.1，旧谓词漏检 2022；
     * 版本串亦无法区分 Server 2025（26100）与 Win11 24H2（26100），故不设
     * ver 兜底；product_type 缺失时不命中、回落 generic。 */
    M1_CHECK(m1_str_is("profiles.windows-server", "detect.1.fact", "windows.product_type"));
    M1_CHECK(m1_str_is("profiles.windows-server", "detect.1.expect", "Server"));
    M1_CHECK(cfg_get("profiles.windows-server", "detect.any.0.on_command") == NULL);
}

static void test_m1_scenario_prompts(void)
{
    static const char *const cps[] = {
        "cp-mint", "cp-debian", "cp-win11", "cp-winsrv",
    };
    size_t i;
    char section[64];
    for (i = 0; i < sizeof(cps) / sizeof(cps[0]); i++) {
        snprintf(section, sizeof(section), "profiles.%s", cps[i]);
        M1_CHECK(cfg_get(section, "scenario_prompts.read_readme") != NULL);
        M1_CHECK(cfg_get(section, "scenario_prompts.check_forensics_first") != NULL);
    }
}

static void test_m1_fix_tier_defaults(void)
{
    /* includes 链：none → base → cp-core → cp-aggressive → full。 */
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "includes", "none"));
    M1_CHECK(m1_str_is("fix_tier_defaults.cp-core", "includes", "base"));
    M1_CHECK(m1_str_is("fix_tier_defaults.cp-aggressive", "includes", "cp-core"));
    M1_CHECK(m1_str_is("fix_tier_defaults.full", "includes", "cp-aggressive"));

    /* base 不开放 9 项危险加固修复（M3-C：apparmor/aide 已按注册表实有
     * id 改名 apparmor_status/aide_integrity，档位归属不变；旧名不得残留；
     * 审查补：persistence_cron 默认门 audit-only，base=0 且不在任何高档
     * 重开，故 full 也不含它）。 */
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.apparmor_status.fix_enabled", "0"));
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.auditd_rules.fix_enabled", "0"));
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.aide_integrity.fix_enabled", "0"));
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.lsass_ppl.fix_enabled", "0"));
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.vbs_credguard.fix_enabled", "0"));
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.asr_rules.fix_enabled", "0"));
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.services_strict.fix_enabled", "0"));
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.system_hardening.fix_enabled", "0"));
    M1_CHECK(m1_str_is("fix_tier_defaults.base", "checks.persistence_cron.fix_enabled", "0"));
    M1_CHECK(cfg_get("fix_tier_defaults.base", "checks.apparmor.fix_enabled") == NULL);
    M1_CHECK(cfg_get("fix_tier_defaults.base", "checks.aide.fix_enabled") == NULL);

    /* cp-aggressive 开放 services_strict / system_hardening。 */
    M1_CHECK(m1_str_is("fix_tier_defaults.cp-aggressive", "checks.services_strict.fix_enabled", "1"));
    M1_CHECK(m1_str_is("fix_tier_defaults.cp-aggressive", "checks.system_hardening.fix_enabled", "1"));

    /* full 开放其余 6 项危险加固修复。 */
    M1_CHECK(m1_str_is("fix_tier_defaults.full", "checks.apparmor_status.fix_enabled", "1"));
    M1_CHECK(m1_str_is("fix_tier_defaults.full", "checks.auditd_rules.fix_enabled", "1"));
    M1_CHECK(m1_str_is("fix_tier_defaults.full", "checks.aide_integrity.fix_enabled", "1"));
    M1_CHECK(m1_str_is("fix_tier_defaults.full", "checks.lsass_ppl.fix_enabled", "1"));
    M1_CHECK(m1_str_is("fix_tier_defaults.full", "checks.vbs_credguard.fix_enabled", "1"));
    M1_CHECK(m1_str_is("fix_tier_defaults.full", "checks.asr_rules.fix_enabled", "1"));
    M1_CHECK(cfg_get("fix_tier_defaults.full", "checks.apparmor.fix_enabled") == NULL);
    M1_CHECK(cfg_get("fix_tier_defaults.full", "checks.aide.fix_enabled") == NULL);
}

int m1_templates_selftest_failures(void) { return m1_fail; }

void run_m1_templates_selftests(void)
{
    test_m1_template_loads();
    test_m1_inherits_chain();
    test_m1_fix_tier();
    test_m1_enabled_sets();
    test_m1_detect();
    test_m1_scenario_prompts();
    test_m1_fix_tier_defaults();
    printf("m1-templates: %d PASS, %d FAIL\n", m1_pass, m1_fail);
}
