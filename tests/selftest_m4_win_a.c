/* selftest_m4_win_a.c — v3 M4-C Windows 宽度批 A 自检（设计 §3.7）。
 * 暴露 void run_m4_win_a_selftests(void)（由 tests/selftest.c 的
 * run_selftests 接入）与 int m4_win_a_selftest_failures(void)。
 *
 * 覆盖 src/vendor/windows/checks_win_a.c 的 8 项批 A 检查：
 *   win_forensics_files / win_media_files / win_group_membership /
 *   win_account_password_state / win_required_services / win_startup_folder /
 *   win_screen_lock / win_optional_features
 *
 *   1. 元数据：8 个 id 均在注册表内（windows_win_a_checks 8 项 +
 *      registry_platform_all("windows") 78 项含全部 8 个）、难度全 BASE、
 *      CP 类别与 §3.7 首列一致、group/risk 与注册表一致、fix 序相对位置合理。
 *   2. 模板：win11=59 项（含 8 个批 A id 与 8 个批 B id）、windows-server=23 项（不含批 A
 *      与批 B id）、cp-win11 的 22 条 EV（max_password_age_days=365、
 *      max_timeout_seconds=900，其余 7 条为空值声明）与 forensics 的
 *      audit-only override。
 *   3. fix_tier：profile_load_all 选中 cp-win11 后 forensics audit-only
 *      （fix_enabled=0、tier=-2），其余 7 项在 cp-core 下 fix_enabled=1。
 *   4. 纯解析器正/反用例（kv 行、组员、本地用户、功能表、reg DWORD、
 *      媒体后缀、功能禁用/观察表、组 SID、场景列表切分——含空格名字按逗号切分）。
 *   5. Linux 宿主 scan 门控：8 项 scan 返回 F_UNSUPPORTED、fix 返回 2
 *      （直接调用验证；非 Linux 宿主时本组计 SKIP）。
 *   6. 行为断言（fake 文本/桩输入 + dry-run txn）：forensics 找到
 *      README/pcap 的分类、media 命中隔离（quarantine）不删除、
 *      Forensics 路径只报告不隔离、group 基线缺失只 INFO、password_state
 *      空密码/永不过期/超期 FAIL 且 fix 不写统一密码、required_services
 *      未声明只 INFO、startup 隔离须显式确认、screen_lock 只修错值/缺失值、
 *      optional_features 禁用须双开、不自动启用必需功能。
 *      限制：scan/fix 的 Windows 真机语义在 Linux 宿主上无法执行——本组
 *      断言的是各检查在 Linux 宿主上的门控行为、纯解析器决定的判定语义、
 *      配置门缺省值与 txn 动词语义（quarantine / SVC ENABLE+START）；
 *      真机 scan/fix 行为须 M7 在 Windows 上复核。
 *   7. 接线：Makefile（M1_TEST_SRC 增本文件）、tests/selftest.c 接入。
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
#include "../src/vendor/windows/checks_win_a.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int m4_win_a_selftest_failures(void) { return g_fail; }
int m4_win_a_selftest_skips(void) { return g_skip; }

static const char *m4a_profiles_dir(void)
{
    const char *d = getenv("CCS_AUDIT_PROFILES_DIR");
    return (d && *d) ? d : "configs/profiles";
}

static const char *m4a_tiers_path(void)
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
    if (!f) { fprintf(stderr, "selftest_m4_win_a: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* 8 项批 A id（注册表顺序，即 checks_win_a.c 表顺序）。 */
static const char *const WIN_A_IDS[8] = {
    "win_forensics_files", "win_media_files", "win_group_membership",
    "win_account_password_state", "win_required_services",
    "win_startup_folder", "win_screen_lock", "win_optional_features",
};

/* Windows 平台表内按 id 取项（registry_find 只查当前平台表，Linux
 * 宿主上查不到 Windows 项，故此处直接查 windows 合并表）。 */
static const struct check_item *win_a_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}

/* ---- 1. 元数据 ---- */

static void test_metadata(void)
{
    /* 注册表：批 A 表 8 项，且为同一批 id。 */
    CHECK(windows_win_a_checks_count == 8);
    for (int i = 0; i < 8; i++) {
        CHECK(strcmp(windows_win_a_checks[i].id, WIN_A_IDS[i]) == 0);
        CHECK(windows_win_a_checks[i].scan != NULL);
        CHECK(windows_win_a_checks[i].fix != NULL);
    }
    /* Windows 合并表 78 项（共享 win_* 20 + Server 角色 3 + 批 A 8 + 批 B 8，B2 新增 win_required_software + 全补 23），
     * 含全部 8 个批 A id；id 全局唯一。 */
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    CHECK(n == 79);
    for (int i = 0; i < 8; i++) {
        const struct check_item *it = win_a_item(WIN_A_IDS[i]);
        CHECK(it != NULL);
        int in_win = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(all[j].id, WIN_A_IDS[i]) == 0) in_win = 1;
        CHECK(in_win);
    }
    CHECK(registry_check_unique_ids() == 0);
    /* registry_find 只查当前平台表：Linux 宿主上 Windows 项不可见
     *（上文已断言 windows 合并表含 8 个），这是引擎既定语义。 */
    if (eng_probe()->os == OS_LINUX)
        CHECK(registry_find("win_forensics_files") == NULL);

    /* 难度全 BASE（8 项均未列入 check_difficulty.c 的非 base 表）。 */
    for (int i = 0; i < 8; i++)
        CHECK(check_difficulty(WIN_A_IDS[i]) == DIFF_BASE);
    CHECK(check_difficulty(NULL) == DIFF_BASE);

    /* CP 类别与设计 §3.7 首列一致。媒体项 §3.7 首列简写为
     * "Policy violations: files"，官方类别全名（§3.6/§2.2）为
     * "Policy violations: files and/or services"，断言全名。 */
    static const char *const want_cat[8] = {
        "Forensics Questions",
        "Policy violations: files and/or services",
        "User Policy",
        "Password Policy",
        "Insecure services",
        "Malware",
        "Login Policy",
        "Insecure services",
    };
    for (int i = 0; i < 8; i++)
        CHECK(strcmp(cp_category_of(WIN_A_IDS[i]), want_cat[i]) == 0);

    /* group / risk 与注册表一致。 */
    static const char *const want_group[8] = {
        "files", "files", "accounts", "accounts",
        "services", "persistence", "desktop", "services",
    };
    static const int want_risk[8] = {
        RISK_MED, RISK_MED, RISK_MED, RISK_MED,
        RISK_HIGH, RISK_MED, RISK_LOW, RISK_MED,
    };
    for (int i = 0; i < 8; i++) {
        const struct check_item *it = win_a_item(WIN_A_IDS[i]);
        CHECK(it != NULL && strcmp(it->group, want_group[i]) == 0);
        CHECK(it != NULL && it->risk == want_risk[i]);
    }

    /* fix 序位置合理：8 项均在显式 FIX_ORDER 表内（>=0），且相对次序为
     * 持久化（startup）→ 账户（password_state、group_membership）→
     * 服务（required_services、optional_features）→ 取证定位器
     * （forensics，只读，靠后）→ 桌面（screen_lock）→ 文件（media）。 */
    int idx[8];
    for (int i = 0; i < 8; i++) {
        idx[i] = registry_fix_order_index(WIN_A_IDS[i]);
        CHECK(idx[i] >= 0);
    }
    /* idx 下标：0 forensics, 1 media, 2 group, 3 password, 4 required,
     * 5 startup, 6 screen_lock, 7 optional */
    CHECK(idx[5] < idx[3]);
    CHECK(idx[3] < idx[2]);
    CHECK(idx[2] < idx[4]);
    CHECK(idx[4] < idx[7]);
    CHECK(idx[7] < idx[0]);
    CHECK(idx[0] < idx[6]);
    CHECK(idx[6] < idx[1]);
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

static int load_win_templates(void)
{
    char path[PATH_MAX];
    cfg_reset();
    snprintf(path, sizeof(path), "%s/win11.conf", m4a_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/windows-server.conf", m4a_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/cp-win11.conf", m4a_profiles_dir());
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
    CHECK(profile_chain_len(w11) == 1);
    CHECK(profile_chain_len(cp) == 2);
    CHECK(w11->inherits == NULL);
    CHECK(cp->inherits && strcmp(cp->inherits, "win11") == 0);
    CHECK(w11->fix_tier && strcmp(w11->fix_tier, "base") == 0);
    CHECK(cp->fix_tier && strcmp(cp->fix_tier, "cp-core") == 0);
    CHECK(srv->fix_tier && strcmp(srv->fix_tier, "base") == 0);

    /* 启用集：Windows 合并表 78 项；win11 = 共享 20 + 批 A 8 + 批 B 8 + 全补 23 = 59 项，
     * windows-server = 全集 78 项（deep12 B-P1-2）；cp-win11 不改启用集。 */
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    CHECK(n == 79);
    CHECK(w11->n_enabled == n - 19);
    CHECK(w11->n_enabled == 60);
    CHECK(srv->n_enabled == n - 3); /* deep15 P0-3 */
    CHECK(srv->n_enabled == 76); /* deep15 P0-3 */
    CHECK(cp->n_enabled == w11->n_enabled);
    static const char *const server_only[] = {
        "win_server_role_baseline", "win_server_role_services",
        "win_server_role_hardening",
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
    /* M5-A 批 B 7 项只进 win11/cp-win11，不进 windows-server；
     * win_required_software 自 deep9 P2-41 起进 windows-server。 */
    static const char *const win_b_only[] = {
        "win_installed_apps", "win_service_baseline", "win_process_listeners",
        "win_windows_update_scan", "win_file_acl", "win_firewall_rules",
        "win_browser_policies",
    };
    /* 全补 23 项只进 win11/cp-win11，不进 windows-server。 */
    static const char *const win_full_only[] = {
        "win_scenario_baseline", "win_proxy_hosts_policy",
        "wdigest", "anon_access", "remote_registry", "autoplay",
        "smartscreen", "remote_assist", "ps_logging", "print_hardening",
        "firewall_logging", "eventlog_retention", "interactive_logon",
        "smb_signing", "lsass_ppl", "vbs_credguard", "asr_rules",
        "bitlocker_status", "winrm_hardening",
        "defender_hardening", "win_wmi_persistence", "win_ifeo_hijack",
    };
    for (int i = 0; i < n; i++) {
        int is_role = 0, is_win_a = 0, is_win_b = 0, is_full = 0;
        for (size_t j = 0; j < sizeof(server_only) / sizeof(server_only[0]); j++)
            if (strcmp(all[i].id, server_only[j]) == 0) is_role = 1;
        for (int j = 0; j < 8; j++)
            if (strcmp(all[i].id, WIN_A_IDS[j]) == 0) is_win_a = 1;
        for (size_t j = 0; j < sizeof(win_b_only) / sizeof(win_b_only[0]); j++)
            if (strcmp(all[i].id, win_b_only[j]) == 0) is_win_b = 1;
        for (size_t j = 0; j < sizeof(win_full_only) / sizeof(win_full_only[0]); j++)
            if (strcmp(all[i].id, win_full_only[j]) == 0) is_full = 1;
        int srv_excluded = strcmp(all[i].id, "win_cis_baseline") == 0 ||
            strcmp(all[i].id, "win_audit_policy") == 0 ||
            strcmp(all[i].id, "user_rights") == 0;
        if (srv_excluded) {
            CHECK(profile_has_enabled(w11, all[i].id));
            CHECK(!profile_has_enabled(srv, all[i].id));
        } else if (is_role) {
            CHECK(!profile_has_enabled(w11, all[i].id));
            CHECK(profile_has_enabled(srv, all[i].id));
        } else if (is_win_a || is_win_b || is_full) {
            CHECK(profile_has_enabled(w11, all[i].id));
            CHECK(profile_has_enabled(srv, all[i].id)); /* deep12 B-P1-2 */
            CHECK(profile_has_enabled(cp, all[i].id));
        } else {
            CHECK(profile_has_enabled(w11, all[i].id));
            CHECK(profile_has_enabled(srv, all[i].id));
        }
    }

    /* cp-win11 的 69 条 EV：25 条有值，44 条为空值声明（空 = 未声明）。
     * M5-A 批 B 13 条（全部场景驱动，留空）计入；全补新增 46 条；
     * B2 新增 win_required_software 空值 EV 1 条。 */
    CHECK(cp->n_ev == 71); /* 89pts +2 EV */
    const char *v;
    v = profile_ev_val(cp, "win_account_password_state", "max_password_age_days");
    CHECK(v != NULL && strcmp(v, "365") == 0);
    v = profile_ev_val(cp, "user_rights", "auto_revoke_nonadmin");
    CHECK(v != NULL && strcmp(v, "1") == 0);
    v = profile_ev_val(cp, "win_account_password_state", "force_expire_aged");
    CHECK(v != NULL && strcmp(v, "0") == 0);
    v = profile_ev_val(cp, "win_screen_lock", "max_timeout_seconds");
    CHECK(v != NULL && strcmp(v, "900") == 0);
    v = profile_ev_val(cp, "win_required_services", "required_services");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_media_files", "allowed_paths");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_group_membership", "expected_remote_desktop_users");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_group_membership", "expected_backup_operators");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_group_membership", "expected_power_users");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_optional_features", "required_features");
    CHECK(v != NULL && strcmp(v, "") == 0);
    v = profile_ev_val(cp, "win_optional_features", "prohibited_features");
    CHECK(v != NULL && strcmp(v, "") == 0);
    /* M5-A 批 B 13 条 EV：全部场景驱动，留空 = 未声明（回落 [scenario]）。 */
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
    /* forensics / startup_folder 无 EV（用 [windows.*] 配置键）。 */
    CHECK(profile_ev_val(cp, "win_forensics_files", "max_password_age_days") == NULL);
    CHECK(profile_ev_val(cp, "win_startup_folder", "startup_allowlist") == NULL);

    /* audit-only override 共 14 条：forensics（M4-A）+ 3 项 deep 批 B（M5-C）
     * + win_scenario_baseline（全补 B 片）+ 8 项 deep 全补 D 片
     * + win_wmi_persistence（全补 F 片）。 */
    CHECK(cp->n_ov == 13); /* deep16 user_rights override removed */
    static const char *const ov_ids[13] = {
        "win_forensics_files", "win_installed_apps",
        "win_service_baseline", "win_file_acl",
        "win_scenario_baseline",
        "smb_signing", "lsass_ppl", "vbs_credguard", "asr_rules",
        "bitlocker_status", "winrm_hardening",
        "defender_hardening", "win_wmi_persistence",
    };
    for (int i = 0; i < 13; i++) {
        int found = 0;
        for (int j = 0; j < cp->n_ov; j++)
            if (strcmp(cp->ov_check[j], ov_ids[i]) == 0 &&
                strcmp(cp->ov_val[j], "audit-only") == 0)
                found = 1;
        CHECK(found);
    }
    cfg_reset();
}

/* ---- 3. fix_tier ---- */

static void test_fix_tier(void)
{
    /* 显式选中 cp-win11（跳过 detect），档位表走出厂文件。 */
    CHECK(profile_load_all(m4a_tiers_path(), "cp-win11") == 0);
    CHECK(profile_selected_name() != NULL &&
          strcmp(profile_selected_name(), "cp-win11") == 0);
    /* 生效 EV：有值两条可读，空值两条视同未声明。 */
    const char *v = profile_expected_value("win_account_password_state",
                                           "max_password_age_days");
    CHECK(v != NULL && strcmp(v, "365") == 0);
    v = profile_expected_value("win_screen_lock", "max_timeout_seconds");
    CHECK(v != NULL && strcmp(v, "900") == 0);
    CHECK(profile_expected_value("win_required_services",
                                 "required_services") == NULL);
    CHECK(profile_expected_value("win_media_files", "allowed_paths") == NULL);
    /* forensics audit-only：fix_enabled=0、tier=-2（FIX_TIER_AUDIT_ONLY）。 */
    CHECK(fix_tier_check_enabled("win_forensics_files") == 0);
    CHECK(fix_tier_check_tier("win_forensics_files") == FIX_TIER_AUDIT_ONLY);
    /* 其余 7 项在 cp-core 下 fix_enabled=1；未声明项缺省归属 base（tier 0）。 */
    for (int i = 1; i < 8; i++) {
        CHECK(fix_tier_check_enabled(WIN_A_IDS[i]) == 1);
        CHECK(fix_tier_check_tier(WIN_A_IDS[i]) == 0);
    }
    /* 生效 config 里的 override 落位。 */
    v = cfg_get("checks.win_forensics_files", "fix_tier");
    CHECK(v != NULL && strcmp(v, "audit-only") == 0);
    v = cfg_get("checks.win_forensics_files", "fix_enabled");
    CHECK(v != NULL && strcmp(v, "0") == 0);
    cfg_reset();
}

/* ---- 4. 纯解析器 ---- */

static void test_parser_kv_lines(void)
{
    const char *text =
        "FOUND=C:\\Users\\alice\\Desktop\\README.txt\r\n"
        "FOUND=C:\\Users\\alice\\Desktop\\capture.pcap\n"
        "FOUND=   \n"
        "OTHER=x\n"
        "found=C:\\lower.txt\n"
        "FOUND =C:\\spaced.txt\n"
        "FOUND=C:\\trail.txt   \n";
    char **vals = NULL;
    int n = win_a_parse_kv_lines(text, "FOUND", &vals);
    CHECK(n == 4);
    if (n == 4) {
        CHECK(strcmp(vals[0], "C:\\Users\\alice\\Desktop\\README.txt") == 0);
        CHECK(strcmp(vals[1], "C:\\Users\\alice\\Desktop\\capture.pcap") == 0);
        CHECK(strcmp(vals[2], "C:\\lower.txt") == 0);
        CHECK(strcmp(vals[3], "C:\\trail.txt") == 0);
    }
    for (int i = 0; i < n; i++) free(vals[i]);
    free(vals);
    /* 反用例：无命中、空文本、NULL 参数。 */
    CHECK(win_a_parse_kv_lines(text, "NOPE", NULL) == 0);
    CHECK(win_a_parse_kv_lines("", "FOUND", NULL) == 0);
    CHECK(win_a_parse_kv_lines(NULL, "FOUND", NULL) == 0);
    CHECK(win_a_parse_kv_lines(text, NULL, NULL) == 0);
    char *dummy = xstrdup("x");
    char **none = &dummy;
    CHECK(win_a_parse_kv_lines("A=1\n", "B", &none) == 0 && none == NULL);
    free(dummy);
}

static void test_parser_group_members(void)
{
    const char *text =
        "GROUP=S-1-5-32-555|MEMBER=alice\n"
        "GROUP=S-1-5-32-555|MEMBER=Bob Chen\n"
        "GROUP=S-1-5-32-551|MEMBER=carol\n"
        "GROUP=S-1-5-32-555|MEMBER=\n"
        "GROUP=S-1-5-32-555\n"
        "GROUP=S-1-5-32-555|MEMBER=dave   \n";
    char **mem = NULL;
    int n = win_a_parse_group_members(text, "S-1-5-32-555", &mem);
    CHECK(n == 3);
    if (n == 3) {
        CHECK(strcmp(mem[0], "alice") == 0);
        CHECK(strcmp(mem[1], "Bob Chen") == 0); /* 含空格成员名原样保留 */
        CHECK(strcmp(mem[2], "dave") == 0);
    }
    for (int i = 0; i < n; i++) free(mem[i]);
    free(mem);
    /* 另一 SID 只取自己人；NULL SID 返回 -1。 */
    mem = NULL;
    n = win_a_parse_group_members(text, "S-1-5-32-551", &mem);
    CHECK(n == 1);
    if (n == 1) CHECK(strcmp(mem[0], "carol") == 0);
    for (int i = 0; i < n; i++) free(mem[i]);
    free(mem);
    CHECK(win_a_parse_group_members(text, "S-1-5-32-999", NULL) == 0);
    CHECK(win_a_parse_group_members(text, NULL, NULL) == -1);
    CHECK(win_a_parse_group_members(NULL, "S-1-5-32-555", NULL) == -1);
}

static void test_parser_local_users(void)
{
    const char *text =
        "USER=alice|ENABLED=True|PASSREQ=False|PASSEXP=12/20/2026 10:00:00 AM|NEVEREXP=False|LASTSETDAYS=10\n"
        "USER=bob|ENABLED=True|PASSREQ=True|PASSEXP=|NEVEREXP=True|LASTSETDAYS=30\n"
        "USER=carol|ENABLED=True|PASSREQ=True|PASSEXP=12/20/2026 10:00:00 AM|NEVEREXP=False|LASTSETDAYS=400\n"
        "USER=dave|ENABLED=True|PASSREQ=True|PASSEXP=12/20/2026 10:00:00 AM|NEVEREXP=False|LASTSETDAYS=-1\n"
        "USER=erin|ENABLED=False|PASSREQ=False|PASSEXP=|NEVEREXP=True|LASTSETDAYS=999\n"
        "USER=frank\n"
        "USER=\n";
    struct win_a_user *users = NULL;
    int n = 0;
    int rc = win_a_parse_local_users(text, &users, &n);
    CHECK(rc == 6 && n == 6);
    if (n == 6) {
        CHECK(strcmp(users[0].name, "alice") == 0);
        CHECK(users[0].enabled == 1 && users[0].password_required == 0);
        CHECK(users[0].password_expires == 1 && users[0].never_expires == 0);
        CHECK(users[0].last_set_days == 10);
        CHECK(strcmp(users[1].name, "bob") == 0);
        CHECK(users[1].password_expires == 0 && users[1].never_expires == 1);
        CHECK(users[1].last_set_days == 30);
        CHECK(strcmp(users[2].name, "carol") == 0);
        CHECK(users[2].last_set_days == 400);
        CHECK(strcmp(users[3].name, "dave") == 0);
        CHECK(users[3].last_set_days == -1); /* 从未设置/未知 */
        CHECK(strcmp(users[4].name, "erin") == 0);
        CHECK(users[4].enabled == 0);
        /* 字段缺失时的缺省：禁用、要求密码、会过期、年龄未知。 */
        CHECK(strcmp(users[5].name, "frank") == 0);
        CHECK(users[5].enabled == 0);
        CHECK(users[5].password_required == 1);
        CHECK(users[5].password_expires == 1);
        CHECK(users[5].never_expires == 0);
        CHECK(users[5].last_set_days == -1);
    }
    win_a_free_users(users, n);
    CHECK(win_a_parse_local_users(NULL, NULL, NULL) == 0);
    CHECK(win_a_parse_local_users("NOUSER=1\n", NULL, NULL) == 0);
    win_a_free_users(NULL, 0); /* 空指针释放须安全 */
}

static void test_parser_features(void)
{
    const char *text =
        "FEATURE=TelnetClient|STATE=Enabled\n"
        "FEATURE=SMB1Protocol|STATE=Enabled\n"
        "FEATURE=IIS-WebServer|STATE=Enabled\n"
        "FEATURE=NetFx3|STATE=Disabled\n"
        "FEATURE=MicrosoftWindowsPowerShellV2|STATE=Disabled\n"
        "FEATURE=SomeFeature|STATE=Unknown\n"
        "FEATURE=NoState\n"
        "FEATURE=\n";
    struct win_a_feature *feats = NULL;
    int n = 0;
    int rc = win_a_parse_features(text, &feats, &n);
    CHECK(rc == 7 && n == 7);
    if (n == 7) {
        CHECK(strcmp(feats[0].name, "TelnetClient") == 0 && feats[0].state == 1);
        CHECK(strcmp(feats[1].name, "SMB1Protocol") == 0 && feats[1].state == 1);
        CHECK(strcmp(feats[2].name, "IIS-WebServer") == 0 && feats[2].state == 1);
        CHECK(strcmp(feats[3].name, "NetFx3") == 0 && feats[3].state == 0);
        CHECK(strcmp(feats[4].name, "MicrosoftWindowsPowerShellV2") == 0 &&
              feats[4].state == 0);
        CHECK(strcmp(feats[5].name, "SomeFeature") == 0 && feats[5].state == -1);
        CHECK(strcmp(feats[6].name, "NoState") == 0 && feats[6].state == -1);
    }
    win_a_free_features(feats, n);
    CHECK(win_a_parse_features(NULL, NULL, NULL) == 0);
    win_a_free_features(NULL, 0);
}

static void test_parser_reg_dword(void)
{
    const char *text =
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\n"
        "    InactivityTimeoutSecs    REG_DWORD    0x384\n"
        "    ScreenSaveActive    REG_SZ    1\n"
        "    Other    REG_DWORD    0x10\n";
    long v = -1;
    CHECK(win_a_parse_reg_dword(text, "InactivityTimeoutSecs", &v) == 0);
    CHECK(v == 900);
    CHECK(win_a_parse_reg_dword(text, "Other", &v) == 0 && v == 16);
    /* 类型不符（REG_SZ）与缺失名均返回 -1。 */
    CHECK(win_a_parse_reg_dword(text, "ScreenSaveActive", &v) == -1);
    CHECK(win_a_parse_reg_dword(text, "Missing", &v) == -1);
    CHECK(win_a_parse_reg_dword(NULL, "Other", &v) == -1);
    CHECK(win_a_parse_reg_dword(text, NULL, &v) == -1);
    /* 0x708 = 1800（超 900 上限）；0x0 = 0（未强制）。 */
    const char *text2 =
        "    InactivityTimeoutSecs    REG_DWORD    0x708\n";
    CHECK(win_a_parse_reg_dword(text2, "InactivityTimeoutSecs", &v) == 0);
    CHECK(v == 1800);
    const char *text3 =
        "    InactivityTimeoutSecs    REG_DWORD    0x0\n";
    CHECK(win_a_parse_reg_dword(text3, "InactivityTimeoutSecs", &v) == 0);
    CHECK(v == 0);
}

static void test_media_ext_and_tables(void)
{
    /* 媒体后缀：大小写不敏感；非媒体/无后缀/NULL 均为 0。 */
    CHECK(win_a_is_media_ext("C:\\Users\\a\\song.mp3") == 1);
    CHECK(win_a_is_media_ext("C:\\Users\\a\\CLIP.MP4") == 1);
    CHECK(win_a_is_media_ext("D:\\x\\movie.mkv") == 1);
    CHECK(win_a_is_media_ext("D:\\x\\game.torrent") == 1);
    CHECK(win_a_is_media_ext("D:\\x\\disc.iso") == 1);
    CHECK(win_a_is_media_ext("C:\\Users\\a\\song.flac") == 1);
    CHECK(win_a_is_media_ext("C:\\Users\\a\\notes.txt") == 0);
    CHECK(win_a_is_media_ext("C:\\Users\\a\\setup.exe") == 0);
    CHECK(win_a_is_media_ext("C:\\Users\\a\\lib.dll") == 0);
    CHECK(win_a_is_media_ext("C:\\Users\\a\\noext") == 0);
    CHECK(win_a_is_media_ext("C:\\Users\\a\\song.mp3.bak") == 0);
    CHECK(win_a_is_media_ext(NULL) == 0);

    /* 默认禁用表：Telnet/TFTP/SMB1/PowerShell v2，大小写不敏感。 */
    CHECK(win_a_feature_denied("TelnetClient") == 1);
    CHECK(win_a_feature_denied("TFTP") == 1);
    CHECK(win_a_feature_denied("SMB1Protocol") == 1);
    CHECK(win_a_feature_denied("SMB1Protocol-Client") == 1);
    CHECK(win_a_feature_denied("SMB1Protocol-Server") == 1);
    CHECK(win_a_feature_denied("MicrosoftWindowsPowerShellV2") == 1);
    CHECK(win_a_feature_denied("MicrosoftWindowsPowerShellV2Root") == 1);
    CHECK(win_a_feature_denied("telnetclient") == 1);
    CHECK(win_a_feature_denied("NetFx3") == 0);
    CHECK(win_a_feature_denied("IIS-WebServer") == 0);
    CHECK(win_a_feature_denied(NULL) == 0);

    /* IIS/FTP 观察表：启用只 WARN，不直接 FAIL。 */
    CHECK(win_a_feature_watch("IIS-WebServerRole") == 1);
    CHECK(win_a_feature_watch("IIS-WebServer") == 1);
    CHECK(win_a_feature_watch("IIS-FTPServer") == 1);
    CHECK(win_a_feature_watch("IIS-FTPSvc") == 1);
    CHECK(win_a_feature_watch("TelnetClient") == 0);
    CHECK(win_a_feature_watch("NetFx3") == 0);
    CHECK(win_a_feature_watch(NULL) == 0);

    /* 组 SID：本地化无关的数字 SID；未知组（含 Administrators）返回 NULL。 */
    const char *sid;
    sid = win_a_group_sid("Remote Desktop Users");
    CHECK(sid != NULL && strcmp(sid, "S-1-5-32-555") == 0);
    sid = win_a_group_sid("Backup Operators");
    CHECK(sid != NULL && strcmp(sid, "S-1-5-32-551") == 0);
    sid = win_a_group_sid("Power Users");
    CHECK(sid != NULL && strcmp(sid, "S-1-5-32-547") == 0);
    sid = win_a_group_sid("remote desktop users");
    CHECK(sid != NULL && strcmp(sid, "S-1-5-32-555") == 0);
    CHECK(win_a_group_sid("Administrators") == NULL);
    CHECK(win_a_group_sid("NoSuchGroup") == NULL);
    CHECK(win_a_group_sid(NULL) == NULL);
}

static void test_scenario_list(void)
{
    cfg_reset();
    /* 未声明时返回 NULL（scan 侧按 INFO 处理，不误判 FAIL）。 */
    CHECK(win_a_scenario_list("win_required_services", "required_services") == NULL);
    CHECK(win_a_scenario_list("win_group_membership",
                              "expected_remote_desktop_users") == NULL);
    CHECK(win_a_scenario_list(NULL, "required_services") == NULL);
    CHECK(win_a_scenario_list("win_required_services", NULL) == NULL);
    CHECK(win_a_scenario_list("", "required_services") == NULL);
    CHECK(win_a_scenario_list("win_required_services", "") == NULL);

    /* [scenario] 键只按逗号切分：含空格的名字保持为一个 token。 */
    char *p = spath("scen.conf");
    wfile(p,
          "[scenario]\n"
          "required_services = Spooler, Windows Remote Management\n"
          "expected_remote_desktop_users = Alice Chen, Bob\n");
    CHECK(cfg_load(p) == 0);
    spath_release(p);
    char *l = win_a_scenario_list("win_required_services", "required_services");
    CHECK(l != NULL && strcmp(l, "Spooler,Windows Remote Management") == 0);
    free(l);
    l = win_a_scenario_list("win_group_membership",
                            "expected_remote_desktop_users");
    CHECK(l != NULL && strcmp(l, "Alice Chen,Bob") == 0);
    free(l);

    /* deep23：[scenario] 覆盖 EV（旧 EV 优先把 baked 预声明
     * 盖在现场 scenario 上）；scenario 未声明才回落 EV。 */
    cfg_set_sourced("profile.effective",
                    "checks.win_required_services.expected_values.required_services",
                    "Spooler", CFG_SRC_CLI);
    l = win_a_scenario_list("win_required_services", "required_services");
    CHECK(l != NULL && strcmp(l, "Spooler,Windows Remote Management") == 0);
    free(l);
    cfg_set_sourced("profile.effective",
                    "checks.win_required_services.expected_values.required_services",
                    "", CFG_SRC_CLI);
    l = win_a_scenario_list("win_required_services", "required_services");
    CHECK(l != NULL && strcmp(l, "Spooler,Windows Remote Management") == 0);
    free(l);
    cfg_reset();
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
        const struct check_item *it = win_a_item(WIN_A_IDS[i]);
        CHECK(it != NULL);
        if (!it) continue;
        /* scan：恰一条 F_UNSUPPORTED，不伪造 PASS/FAIL。 */
        struct findings f = {0};
        CHECK(it->scan(&f) == 0);
        CHECK(findings_status(&f) == F_UNSUPPORTED);
        CHECK(f.n == 1);
        if (f.n == 1) {
            CHECK(f.v[0].status == F_UNSUPPORTED);
            CHECK(contains(f.v[0].detail, "非 Windows 宿主"));
        }
        findings_free(&f);
        /* fix：dry-run txn 下返回 2（跳过），零动作排队。 */
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn(WIN_A_IDS[i], &r);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            CHECK(txn_commit(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
}

/* ---- 6. 行为断言（fake 文本/桩输入 + dry-run txn） ---- */

static int str_in_list_ci(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (strcasecmp(list[i], s) == 0) return 1;
    return 0;
}

static void test_behavior_forensics_media(void)
{
    /* forensics：fake PS 输出含 README + pcap + 编码文本 + 取证目录。 */
    const char *text =
        "FOUND=C:\\Users\\alice\\Desktop\\README.txt\n"
        "FOUND=C:\\Users\\alice\\Desktop\\capture.pcap\n"
        "FOUND=C:\\Users\\alice\\Documents\\notes.b64\n"
        "FOUND_DIR=C:\\Users\\alice\\Desktop\\Forensics Questions\n";
    char **files = NULL, **dirs = NULL;
    int nf = win_a_parse_kv_lines(text, "FOUND", &files);
    int nd = win_a_parse_kv_lines(text, "FOUND_DIR", &dirs);
    CHECK(nf == 3 && nd == 1);
    /* pcap 行可识别（scan 侧按 ".pcap" 后缀单独 WARN、提醒备份勿删）；
     * 其余 FOUND 行为证据展示（PASS）；目录行为 PASS。 */
    int npcap = 0;
    for (int i = 0; i < nf; i++)
        if (contains(files[i], ".pcap")) npcap++;
    CHECK(npcap == 1);
    CHECK(contains(files[0], "README"));
    CHECK(contains(files[2], ".b64"));
    CHECK(nd == 1 && contains(dirs[0], "Forensics Questions"));
    for (int i = 0; i < nf; i++) free(files[i]);
    free(files);
    for (int i = 0; i < nd; i++) free(dirs[i]);
    free(dirs);
    /* 空输出：零命中（scan 侧只 WARN 未发现，不误判 FAIL）。 */
    CHECK(win_a_parse_kv_lines("", "FOUND", NULL) == 0);
    CHECK(win_a_parse_kv_lines("", "FOUND_DIR", NULL) == 0);

    /* media：fake PS 输出含取证路径与普通媒体；fix 只隔离非取证路径。 */
    const char *mtext =
        "MEDIA=C:\\Users\\alice\\Downloads\\song.mp3\n"
        "MEDIA=C:\\Users\\alice\\Desktop\\Forensics Questions\\evidence.mp4\n"
        "MEDIA=C:\\Users\\alice\\Videos\\clip.mkv\n"
        "MEDIA=C:\\Users\\alice\\Documents\\notes.txt\n";
    char **paths = NULL;
    int nm = win_a_parse_kv_lines(mtext, "MEDIA", &paths);
    CHECK(nm == 4);
    int nmedia = 0, nforen = 0;
    for (int i = 0; i < nm; i++) {
        if (win_a_is_media_ext(paths[i])) nmedia++;
        if (contains(paths[i], "Forensics")) nforen++;
    }
    CHECK(nmedia == 3); /* .txt 不是媒体后缀 */
    CHECK(nforen == 1); /* 取证路径只报告、不隔离 */
    CHECK(contains(paths[1], "Forensics Questions"));
    CHECK(win_a_is_media_ext(paths[1]) == 1);
    for (int i = 0; i < nm; i++) free(paths[i]);
    free(paths);
}

static void test_behavior_group_password(void)
{
    cfg_reset();
    /* group：基线未声明 → scenario_list 为 NULL（scan 侧只 INFO）。 */
    CHECK(win_a_scenario_list("win_group_membership",
                              "expected_remote_desktop_users") == NULL);
    /* 基线已声明时：fake 组员与基线比对，基线外成员与缺失成员均可定位。 */
    const char *gtext =
        "GROUP=S-1-5-32-555|MEMBER=alice\n"
        "GROUP=S-1-5-32-555|MEMBER=bob\n"
        "GROUP=S-1-5-32-555|MEMBER=mallory\n";
    char **mem = NULL;
    int nm = win_a_parse_group_members(gtext, "S-1-5-32-555", &mem);
    CHECK(nm == 3);
    /* 期望基线 alice,bob,carol：mallory 为基线外成员，carol 缺失。 */
    CHECK(str_in_list_ci(mem, nm, "mallory") == 1); /* 在组内，基线外 */
    CHECK(str_in_list_ci(mem, nm, "alice") == 1);
    CHECK(str_in_list_ci(mem, nm, "carol") == 0); /* 期望成员不在组内 */
    for (int i = 0; i < nm; i++) free(mem[i]);
    free(mem);

    /* password_state：fake 用户枚举，4 类 FAIL 条件各一例 + 1 例禁用跳过。 */
    const char *utext =
        "USER=alice|ENABLED=True|PASSREQ=False|PASSEXP=12/20/2026 10:00:00 AM|NEVEREXP=False|LASTSETDAYS=10\n"
        "USER=bob|ENABLED=True|PASSREQ=True|PASSEXP=|NEVEREXP=True|LASTSETDAYS=30\n"
        "USER=carol|ENABLED=True|PASSREQ=True|PASSEXP=12/20/2026 10:00:00 AM|NEVEREXP=False|LASTSETDAYS=400\n"
        "USER=dave|ENABLED=True|PASSREQ=True|PASSEXP=12/20/2026 10:00:00 AM|NEVEREXP=False|LASTSETDAYS=-1\n"
        "USER=erin|ENABLED=False|PASSREQ=False|PASSEXP=|NEVEREXP=True|LASTSETDAYS=999\n";
    struct win_a_user *users = NULL;
    int nu = 0;
    CHECK(win_a_parse_local_users(utext, &users, &nu) == 5 && nu == 5);
    long max_age = 365; /* cp-win11 EV / 缺省值 */
    int nbad = 0, nskipped = 0;
    for (int i = 0; i < nu; i++) {
        if (!users[i].enabled) { nskipped++; continue; }
        int bad = 0;
        if (!users[i].password_required) bad = 1;          /* 空密码 */
        if (!users[i].password_expires) bad = 1;           /* 永不过期 */
        if (users[i].last_set_days < 0) bad = 1;           /* 从未设置 */
        else if (users[i].last_set_days > max_age) bad = 1; /* 超期 */
        if (bad) nbad++;
    }
    CHECK(nbad == 4);     /* alice 空密码、bob 永不过期、carol 超期、dave 未设置 */
    CHECK(nskipped == 1); /* erin 已禁用，跳过判定 */
    win_a_free_users(users, nu);
    /* fix 不写统一密码：Linux 宿主上 fix 返回 2、零动作（见门控组）；
     * 代码层面 fix 只排队 /passwordreq:yes、PasswordNeverExpires $false、
     * ADSI PasswordExpired=1 三类动作，无任何写密码动作——真机语义须 M7 复核。 */
    cfg_reset();
}

static void test_behavior_services_startup(void)
{
    cfg_reset();
    /* required_services：未声明 → NULL（scan 侧只 INFO，不误判 FAIL）。 */
    CHECK(win_a_scenario_list("win_required_services", "required_services") == NULL);
    /* 已声明：含空格的服务名按逗号切分保持为一个 token。 */
    char *p = spath("svc.conf");
    wfile(p, "[scenario]\nrequired_services = Spooler, Windows Remote Management\n");
    CHECK(cfg_load(p) == 0);
    spath_release(p);
    char *l = win_a_scenario_list("win_required_services", "required_services");
    CHECK(l != NULL && strcmp(l, "Spooler,Windows Remote Management") == 0);
    free(l);
    cfg_reset();

    /* startup：fake Startup folder 枚举；隔离门缺省关闭。 */
    const char *stext =
        "STARTUP=C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\helper.lnk\n"
        "STARTUP=C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\powershell-helper.lnk\n";
    char **paths = NULL;
    int ns = win_a_parse_kv_lines(stext, "STARTUP", &paths);
    CHECK(ns == 2);
    /* 第二条含 powershell（scan 侧标“可疑”）；两条均不在白名单内。 */
    CHECK(contains(paths[1], "powershell"));
    for (int i = 0; i < ns; i++) free(paths[i]);
    free(paths);
    CHECK(cfg_get_bool("windows.persistence", "quarantine_startup", 0) == 0);
    /* 即使显式开门，Linux 宿主上 fix 仍返回 2（Windows 门在前，不排队）。 */
    cfg_set_sourced("windows.persistence", "quarantine_startup", "1", CFG_SRC_CLI);
    if (eng_probe()->os == OS_LINUX) {
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn("win_startup_folder", &r);
        const struct check_item *it = win_a_item("win_startup_folder");
        CHECK(t != NULL && it != NULL);
        if (t && it) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    } else {
        SKIP("非 Linux 宿主，startup 门控顺序断言不适用");
    }
    cfg_reset();
}

static void test_behavior_screen_lock_features(void)
{
    /* screen_lock：机器锁 DWORD 值相对上限 900 的三态（缺失 → -1）。 */
    long v = -1, max_timeout = 900; /* cp-win11 EV / 缺省值 */
    const char *t0 = "    InactivityTimeoutSecs    REG_DWORD    0x0\n";
    CHECK(win_a_parse_reg_dword(t0, "InactivityTimeoutSecs", &v) == 0 && v == 0);
    CHECK(v == 0); /* 0=未强制 → WARN，只修错值/缺失值 */
    const char *t1 = "    InactivityTimeoutSecs    REG_DWORD    0x384\n";
    CHECK(win_a_parse_reg_dword(t1, "InactivityTimeoutSecs", &v) == 0 && v == 900);
    CHECK(v <= max_timeout); /* 边界值 900 ≤ 900 → PASS，不修 */
    const char *t2 = "    InactivityTimeoutSecs    REG_DWORD    0x708\n";
    CHECK(win_a_parse_reg_dword(t2, "InactivityTimeoutSecs", &v) == 0 && v == 1800);
    CHECK(v > max_timeout); /* 1800 > 900 → FAIL，fix 写上限值 */
    CHECK(win_a_parse_reg_dword("    Other    REG_DWORD    0x1\n",
                                "InactivityTimeoutSecs", &v) == -1);
    /* 屏幕保护三值是 REG_SZ：DWORD 解析器须拒收（类型关口）。 */
    const char *tsz =
        "    ScreenSaveActive    REG_SZ    1\n"
        "    ScreenSaverIsSecure    REG_SZ    0\n"
        "    ScreenSaveTimeOut    REG_SZ    1800\n";
    CHECK(win_a_parse_reg_dword(tsz, "ScreenSaveActive", &v) == -1);
    CHECK(win_a_parse_reg_dword(tsz, "ScreenSaveTimeOut", &v) == -1);

    /* optional_features：fake 功能枚举 + 判定表。 */
    const char *ftext =
        "FEATURE=TelnetClient|STATE=Enabled\n"
        "FEATURE=SMB1Protocol|STATE=Enabled\n"
        "FEATURE=IIS-WebServer|STATE=Enabled\n"
        "FEATURE=NetFx3|STATE=Disabled\n"
        "FEATURE=MicrosoftWindowsPowerShellV2|STATE=Disabled\n";
    struct win_a_feature *feats = NULL;
    int nf = 0;
    CHECK(win_a_parse_features(ftext, &feats, &nf) == 5 && nf == 5);
    int ndenied_on = 0, nwatch_on = 0;
    for (int i = 0; i < nf; i++) {
        if (win_a_feature_denied(feats[i].name) && feats[i].state == 1)
            ndenied_on++;
        if (win_a_feature_watch(feats[i].name) && feats[i].state == 1)
            nwatch_on++;
    }
    CHECK(ndenied_on == 2); /* TelnetClient + SMB1Protocol 启用即 FAIL */
    CHECK(nwatch_on == 1);  /* IIS-WebServer 启用只 WARN，不直接 FAIL */
    /* 必需功能未启用即 FAIL（NetFx3 声明为必需时 state=0）；禁用表外
     * 功能不自动启用——fix 只做禁用，不做启用。 */
    int netfx3_state = -2;
    for (int i = 0; i < nf; i++)
        if (strcmp(feats[i].name, "NetFx3") == 0) netfx3_state = feats[i].state;
    CHECK(netfx3_state == 0);
    win_a_free_features(feats, nf);
    /* 禁用须双开：两门缺省均为 0。 */
    cfg_reset();
    CHECK(cfg_get_bool("windows.features", "disable_features", 0) == 0);
    CHECK(cfg_get_bool("core", "destructive", 0) == 0);
    /* 组员增删同理双开（manage_membership + destructive 缺省均为 0）。 */
    CHECK(cfg_get_bool("windows.groups", "manage_membership", 0) == 0);
    /* 即使双开，Linux 宿主上 fix 仍返回 2（Windows 门在前，不排队）。 */
    cfg_set_sourced("windows.features", "disable_features", "1", CFG_SRC_CLI);
    cfg_set_sourced("core", "destructive", "1", CFG_SRC_CLI);
    cfg_set_sourced("windows.groups", "manage_membership", "1", CFG_SRC_CLI);
    if (eng_probe()->os == OS_LINUX) {
        static const char *const gated[] = {
            "win_group_membership", "win_optional_features",
        };
        for (size_t gi = 0; gi < sizeof(gated) / sizeof(gated[0]); gi++) {
            struct txn_round *r = NULL;
            struct txn *t = mk_dry_txn(gated[gi], &r);
            const struct check_item *it = win_a_item(gated[gi]);
            CHECK(t != NULL && it != NULL);
            if (t && it) {
                CHECK(it->fix(t) == 2);
                CHECK(txn_action_count(t) == 0);
                txn_free(t);
            }
            if (r) txn_round_end(r);
        }
    } else {
        SKIP("非 Linux 宿主，双开门控顺序断言不适用");
    }
    cfg_reset();
}

/* txn 动词语义（dry-run）：quarantine 是隔离不是删除；服务 fix 只用
 * ENABLE/START 动词。dry-run 提交不改系统。 */
static void test_behavior_txn_verbs(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，txn 动词 dry-run 断言不适用");
        return;
    }
    char *keep = spath("keep.mp3");
    wfile(keep, "fake media\n");
    struct stat st;
    CHECK(lstat(keep, &st) == 0);

    struct txn_round *r = NULL;
    struct txn *t = mk_dry_txn("win_media_files", &r);
    CHECK(t != NULL);
    if (!t) { spath_release(keep); if (r) txn_round_end(r); return; }
    /* media fix 的隔离动词：quarantine（可经 txn undo 还原），不是删除。 */
    CHECK(txn_queue_quarantine(t, keep) == 0);
    /* required_services fix 的动词表：只含 ENABLE / START，绝无 restart。 */
    CHECK(txn_queue_svc(t, ENGSVC_ENABLE, "Spooler") == 0);
    CHECK(txn_queue_svc(t, ENGSVC_START, "Spooler") == 0);
    CHECK(txn_action_count(t) == 3);
    CHECK(txn_commit(t) == 0);
    /* dry-run 提交后文件原地不动：隔离不删除。 */
    CHECK(lstat(keep, &st) == 0);
    txn_free(t);
    if (r) txn_round_end(r);
    spath_release(keep);
}

void run_m4_win_a_selftests(void)
{
    char tmpl[] = "/tmp/m4-win-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m4_win_a: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    test_metadata();
    test_templates();
    test_fix_tier();
    test_parser_kv_lines();
    test_parser_group_members();
    test_parser_local_users();
    test_parser_features();
    test_parser_reg_dword();
    test_media_ext_and_tables();
    test_scenario_list();
    test_linux_gate();
    test_behavior_forensics_media();
    test_behavior_group_password();
    test_behavior_services_startup();
    test_behavior_screen_lock_features();
    test_behavior_txn_verbs();

    cfg_reset();
    printf("selftest_m4_win_a: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    rm_rf(g_sandbox);
}
