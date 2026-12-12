/* schema.c — bake-in config 的 schema 校验（M6-A，设计文档 §4.3 第 1 条）。
 *
 * 校验覆盖（任一项失败即整体失败，pack 不得 bake）：
 *   1. 未知段 / 未知键（以 src/config.c 的 DEFAULT_CONFIG 模板键表 +
 *      profile/fix_tier/guesser/forensics 的代码侧键名为准）。
 *   2. 类型错误：bool 须为 true/false/yes/no/on/off/1/0；int 须为严格
 *      十进制整数；octal（umask）须为 1-4 位 0-7 数字。
 *   3. 值域越界：int 键按表取范围；enum 键只接受列出的值。
 *   4. 跨字段冲突：同一 profile 内 enabled_checks 与 disabled_checks
 *      交集；fix_tier_defaults includes 链必须严格逐级（跳级非法），
 *      默认表取值也须满足四档严格包含（低档启用、高档禁用即拒绝，
 *      M6-B B4）；inherits 目标未知或成环；detect 索引不连续/缺目标/缺匹配键。
 *   5. 未知 check id：disabled_checks / enabled_checks /
 *      disabled_checks / overrides 三表 / checks.<id>.* /
 *      fix_tier_defaults checks.<id>.fix_enabled 中的 id 须在
 *      linux+windows+bsd 三表并集内（与 profile.c check_id_known 同口径）。
 *      例外：fix_tier_defaults.conf 内已书面注明的前瞻声明
 *      lsass_ppl / vbs_credguard / asr_rules（Windows 项待对齐，
 *      fix_tier 求值时只警告跳过），仅在 fix_tier_defaults 段内放行。
 *   6. placeholder 残留：值含 TODO / CHANGEME / FIXME / <...> /
 *      独立 token xxx（不分大小写）即失败。
 *   7. 危险组合：自动删除（remove_unexpected_* 或 media_action=delete）
 *      且 [core] destructive=true 且 quarantine_enabled=false 时失败。
 *   8. 求值输出键不得手写：[checks.<id>] 的 fix_enabled / fix_tier /
 *      fix_tier_source 与 [profile.effective] 整段是 fix_tier_evaluate /
 *      profile 求值的输出，手写会被覆盖，属无效输入，拒绝。
 *
 * 注意：本模块只校验“待 bake 的单个文件”；builtin 模板与 baked 层
 * 合并后的跨层冲突由运行时的 profile_build_candidates /
 * fix_tier_evaluate 继续把关。
 */
#include "schema.h"
#include "config.h"
#include "registry.h"
#include "util.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- 错误累计 ---- */

static int g_schema_errs;
static const char *g_schema_path;

static void schema_err(const char *section, const char *key, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fprintf(stderr, "schema: %s: [%s] %s: %s\n",
            g_schema_path ? g_schema_path : "(config)",
            section ? section : "", key ? key : "", buf);
    g_schema_errs++;
}

/* ---- 小工具 ---- */

static int str_eq_ci(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++; b++;
    }
    return *a == *b;
}

/* 严格 bool：与 profile.c parse_bool_strict 同口径。 */
static int parse_bool_strict(const char *s, int *out)
{
    if (!s) return -1;
    if (strcmp(s, "true") == 0 || strcmp(s, "yes") == 0 ||
        strcmp(s, "on") == 0 || strcmp(s, "1") == 0) { *out = 1; return 0; }
    if (strcmp(s, "false") == 0 || strcmp(s, "no") == 0 ||
        strcmp(s, "off") == 0 || strcmp(s, "0") == 0) { *out = 0; return 0; }
    return -1;
}

/* 严格整数：全串须为十进制整数（可带符号），否则 -1。 */
static int parse_int_strict(const char *s, long *out)
{
    char *end = NULL;
    long v;
    if (!s || !*s) return -1;
    v = strtol(s, &end, 10);
    if (end == s || *end != '\0') return -1;
    if (out) *out = v;
    return 0;
}

/* 严格浮点：全串须为十进制浮点数，否则 -1。 */
static int parse_double_strict(const char *s, double *out)
{
    char *end = NULL;
    double v;
    if (!s || !*s) return -1;
    v = strtod(s, &end);
    if (end == s || *end != '\0') return -1;
    if (out) *out = v;
    return 0;
}

/* umask：1-4 位 0-7 数字。 */
static int is_octal_mask(const char *s)
{
    size_t i, n;
    if (!s || !*s) return 0;
    n = strlen(s);
    if (n > 4) return 0;
    for (i = 0; i < n; i++)
        if (s[i] < '0' || s[i] > '7') return 0;
    return 1;
}

/* check id 合法性：linux+windows+bsd 三表并集（与 profile.c 同口径）。 */
static int check_id_known(const char *id)
{
    static const char *const plats[3] = { "linux", "windows", "bsd" };
    int pi;
    if (!id || !*id) return 0;
    for (pi = 0; pi < 3; pi++) {
        int n = 0, i;
        const struct check_item *tab = registry_platform_all(plats[pi], &n);
        for (i = 0; i < n; i++)
            if (strcmp(tab[i].id, id) == 0) return 1;
    }
    return 0;
}

/* fix_tier_defaults.conf 已书面注明的前瞻声明（Windows 项待对齐）：
 * 仅在 fix_tier_defaults 段内放行未知 id 校验。 */
static int is_forward_tier_id(const char *id)
{
    return id && (strcmp(id, "lsass_ppl") == 0 ||
                  strcmp(id, "vbs_credguard") == 0 ||
                  strcmp(id, "asr_rules") == 0);
}

/* placeholder 残留：TODO / CHANGEME / FIXME / <...> / 独立 token xxx。 */
static int value_has_placeholder(const char *v)
{
    const char *p;
    if (!v) return 0;
    if (strstr(v, "TODO") || strstr(v, "CHANGEME") || strstr(v, "FIXME") ||
        strstr(v, "<...>"))
        return 1;
    /* 独立 token xxx（不分大小写）：词边界为非字母数字。 */
    for (p = v; *p; p++) {
        if ((p[0] == 'x' || p[0] == 'X') &&
            (p[1] == 'x' || p[1] == 'X') &&
            (p[2] == 'x' || p[2] == 'X')) {
            int before_ok = (p == v) || !isalnum((unsigned char)p[-1]);
            int after_ok = (p[3] == '\0') || !isalnum((unsigned char)p[3]);
            if (before_ok && after_ok) return 1;
        }
    }
    return 0;
}

/* ---- 固定段键表 ---- */
/* 类型：S=任意串（只查 placeholder），B=bool，I=带范围整数，
 * O=octal，E=枚举，L=任意列表，LI=check id 列表。 */

#define K_STR 0
#define K_BOOL 1
#define K_INT 2
#define K_OCTAL 3
#define K_ENUM 4
#define K_LIST 5
#define K_LIST_IDS 6

struct key_spec {
    const char *key;
    int type;
    long lo, hi;               /* K_INT 范围 */
    const char *const *enums;  /* K_ENUM 允许值表 */
    int n_enums;
    int ci;                    /* K_ENUM 是否大小写不敏感 */
};

static const char *const ENUM_TIERS[] = { "base", "cp-core", "cp-aggressive", "full" };
static const char *const ENUM_TIER_OVERRIDE[] = { "base", "cp-core", "cp-aggressive", "full", "audit-only" };
static const char *const ENUM_DIFFICULTY[] = { "base", "mid", "deep" };
static const char *const ENUM_FW_BACKEND[] = { "auto", "ufw", "nftables", "iptables" };
static const char *const ENUM_FW_POLICY[] = { "deny", "allow" };
static const char *const ENUM_UPDATE_MODE[] = { "ask", "manual", "off" };
static const char *const ENUM_MEDIA_ACTION[] = { "quarantine", "delete" };
static const char *const ENUM_ENCRYPT[] = { "YESCRYPT", "SHA512", "BCRYPT", "SHA256" };
static const char *const ENUM_INCLUDES[] = { "none", "base", "cp-core", "cp-aggressive", "full" };
/* P0-3：运行时 schema 校验模式（[core] schema_validation）。
 *   strict（默认）：校验失败即拒绝加载（scan/show-config 退出非 0）。
 *   warn（开发模式兼容开关）：校验失败只把每条错误打印到 stderr 并
 *     在 show-config 头部计警告数，不拒绝加载。
 * baked artifact 下 warn 不生效（profile_load_all 强制 strict，见
 * profile.c），baked 形态恒 fail-closed；开关值本身非法（如 maybe）
 * 时不认作 warn，同样按 strict 拒绝。 */
static const char *const ENUM_SCHEMA_VALIDATION[] = { "strict", "warn" };

/* 宏简写：键表条目。 */
#define KS(k) { (k), K_STR, 0, 0, NULL, 0, 0 }
#define KB(k) { (k), K_BOOL, 0, 0, NULL, 0, 0 }
#define KI(k, a, b) { (k), K_INT, (a), (b), NULL, 0, 0 }
#define KO(k) { (k), K_OCTAL, 0, 0, NULL, 0, 0 }
#define KE(k, e) { (k), K_ENUM, 0, 0, (e), (int)(sizeof(e) / sizeof((e)[0])), 0 }
#define KEC(k, e) { (k), K_ENUM, 0, 0, (e), (int)(sizeof(e) / sizeof((e)[0])), 1 }
#define KL(k) { (k), K_LIST, 0, 0, NULL, 0, 0 }
#define KLI(k) { (k), K_LIST_IDS, 0, 0, NULL, 0, 0 }

struct section_spec {
    const char *section;
    const struct key_spec *keys;
    int n_keys;
};

#define SEC(s, arr) { (s), (arr), (int)(sizeof(arr) / sizeof((arr)[0])) }

static const struct key_spec KEYS_CORE[] = {
    KB("destructive"), KB("quarantine_enabled"), KB("service_allowlist_mode"),
    /* M2（2026-12-06 深度审查）：递归删除双重确认门的第一道（配置侧），
     * 缺省 false；仅隔离关闭时由 txn 确认门消费。 */
    KB("allow_recursive_delete"),
    KS("local_deb_dir"), KS("output_dir"), KI("cmd_timeout_secs", 1, 3600),
    KLI("disabled_checks"), KS("custom_checks_file"), KB("custom_allow_cmd_empty"),
    KE("fix_tier", ENUM_TIERS),
    /* M6-B：baked 显式允许 ambient 参与最终生效配置（设计 §4.3 第 2 条；
     * 缺省 false；只认 baked 层自身的键，ambient 自写不算）与 baked
     * 显式授权一键修复（设计 §4.3 第 5 条；缺省 false，auto 门禁消费）。 */
    KB("allow_ambient_config"), KB("auto_fix_authorized"),
    /* 新发现 2 (d)：baked 画像层白名单（可选钉值）。K_LIST 自由列表
     * （画像名，非 check id，故不用 KLI——KLI 会按已知 check id 校验
     * 每个 token）；空值/缺省 = 不限制；只认 baked 或显式 --config 来源，
     * 模板/ambient 来源的同名键由 profile.c 忽略（见
     * profile_active_allowlist）。 */
    KL("allowed_profiles"),
    /* P0-3：运行时校验模式（strict 默认 / warn 开发兼容），见上文
     * ENUM_SCHEMA_VALIDATION 注释。 */
    KE("schema_validation", ENUM_SCHEMA_VALIDATION),
};
static const struct key_spec KEYS_LINUX_ACCOUNTS[] = {
    KL("expected_users"), KL("std_sys_users"), KL("desktop_autologin_users"),
    KB("remove_unexpected_users"), KL("known_passwords"), KL("expected_admins"),
    KL("admin_groups"), KL("required_group_members"), KL("powerful_groups"),
    KL("powerful_groups_members"), KL("hidden_users_whitelist"),
    KB("warn_weak_hashes"), KB("require_root_locked"), KL("force_password_reset_users"),
    KB("remove_unexpected_admins"),
};
static const struct key_spec KEYS_LINUX_PASSWORD[] = {
    KI("pass_max_days", 1, 9999), KI("pass_min_days", 0, 999),
    KI("pass_warn_age", 0, 999), KI("pass_min_len", 4, 64),
    KI("lockout_attempts", 1, 100), KI("lockout_unlock_time", 0, 86400),
    KS("default_new_password"), KI("pwhistory_remember", 0, 100),
    KI("inactive_days", 0, 9999), KEC("encrypt_method", ENUM_ENCRYPT),
};
static const struct key_spec KEYS_LINUX_SERVICES[] = {
    KL("deny_services"), KL("business_allowlist"), KL("allowlist_services"),
    KS("prohibited_hacking_re"), KS("prohibited_games_re"),
    KS("prohibited_p2p_re"), KS("prohibited_remote_re"),
    KL("prohibited_loose_names"), KL("expected_server_packages"),
    KL("autostart_baseline"), KL("autostart_whitelist"),
    KB("autostart_scan_user_homes"),
};
static const struct key_spec KEYS_LINUX_SSH[] = {
    KL("authorized_keys_whitelist"), KI("max_auth_tries", 1, 10),
    KB("sshd_use_t"), KI("ssh_max_failed", 1, 100000),
    KS("issue_must_not_contain"),
    /* sshd_<Param> 形键（sshd_PermitRootLogin 等）见下文前缀放行。 */
};
static const struct key_spec KEYS_LINUX_FIREWALL[] = {
    KL("rules"), KE("backend", ENUM_FW_BACKEND),
    KE("default_incoming", ENUM_FW_POLICY), KE("default_outgoing", ENUM_FW_POLICY),
    KL("allow_ports"),
};
static const struct key_spec KEYS_LINUX_SYSCTL[] = { KL("params") };
static const struct key_spec KEYS_LINUX_PERMISSIONS[] = { KL("file_modes") };
static const struct key_spec KEYS_LINUX_SETUID[] = { KL("allowed_suid") };
static const struct key_spec KEYS_LINUX_MODULES[] = { KL("disabled_filesystems") };
static const struct key_spec KEYS_LINUX_FILES[] = {
    KL("world_writable_scan_dirs"), KL("media_ext"), KL("media_image_ext"),
    KL("media_scan_dirs"), KL("media_exclude_dirs"), KL("media_exclude_paths"),
    KE("media_action", ENUM_MEDIA_ACTION), KL("suspicious_extensions"),
    KL("suspicious_names"), KI("suspicious_max_kb", 0, 1048576),
    KL("suspicious_scan_dirs"), KL("suspicious_exclude_dirs"),
    KL("orphan_scan_dirs"), KL("symlink_scan_dirs"), KL("answer_files"),
    KB("forensics_evidence_saved"),
};
static const struct key_spec KEYS_LINUX_SYSTEM[] = {
    KO("umask"), KL("dangerous_modules"), KL("kernel_cmdline"),
    KL("kernel_cmdline_danger"), KB("enable_fix_grub"),
    KB("enable_grub_add_params"), KB("enable_fix_fstab"),
    KL("mount_hard_points"), KL("mount_nodev_points"),
    KS("statoverride_whitelist_re"), KB("enable_dpkg_verify"), KO("default_umask"),
};
static const struct key_spec KEYS_LINUX_SHELL[] = { KI("tmout_seconds", 0, 86400) };
static const struct key_spec KEYS_LINUX_NETWORK[] = {
    KL("expected_listen_ports"), KL("listener_suspicious_procs"),
    KL("hosts_expected_lines"), KL("hosts_watch_domains"),
    KL("hosts_allow_extra_names"), KL("expected_dns"),
};
static const struct key_spec KEYS_LINUX_SECURITY[] = {
    KL("required_security_tools"), KB("enable_audit_rules"),
    KI("fail2ban_bantime", 0, 86400), KI("fail2ban_findtime", 0, 86400),
    KI("fail2ban_maxretry", 1, 100), KL("fail2ban_ignoreip"),
};
static const struct key_spec KEYS_LINUX_PERSISTENCE[] = {
    KS("persistence_re"), KS("persistence_re_exclude"),
};
static const struct key_spec KEYS_LINUX_UPDATES[] = {
    KB("update_check"), KE("update_mode", ENUM_UPDATE_MODE),
    KB("apt_flag_trusted"), KB("apt_flag_cdrom"), KB("apt_flag_debsrc"),
    KB("apt_require_security"),
};
static const struct key_spec KEYS_LINUX_APPS[] = {
    KS("chrome_policy_json"), KS("firefox_policy_json"),
    KB("apps_compare_homes"), KS("apps_baseline_user"),
    KS("default_browser_required"), KL("watch_runtimes"),
    KI("node_min_major", 0, 99), KI("python_min_minor", 0, 99),
};
static const struct key_spec KEYS_LINUX_DESKTOP[] = { KB("enable_fix_desktop_lock") };
static const struct key_spec KEYS_LINUX_MTA[] = { KB("allow_network") };
static const struct key_spec KEYS_LINUX_BLUETOOTH[] = { KB("disable") };
static const struct key_spec KEYS_LINUX_PARTITIONS[] = { KL("required") };
static const struct key_spec KEYS_LINUX_AV[] = {
    KI("max_sig_age_days", 0, 365), KB("required"),
};
static const struct key_spec KEYS_LINUX_MINT[] = {
    KL("allowed_sandbox_apps"), KL("prohibited_sandbox_apps"),
};
static const struct key_spec KEYS_LINUX_PASSWORD_AGE[] = { KI("max_days", 1, 9999) };
static const struct key_spec KEYS_WINDOWS_PASSWORD[] = {
    KI("pass_min_len", 4, 64), KI("pass_max_age_days", 1, 9999),
    KI("password_history", 0, 24), KI("lockout_threshold", 1, 999),
    KI("lockout_duration_min", 0, 99999), KI("lockout_window_min", 0, 99999),
};
static const struct key_spec KEYS_WINDOWS_ACCOUNTS[] = {
    KL("expected_users"), KL("expected_admins"),
    KB("remove_unexpected_users"), KB("remove_unexpected_admins"),
};
static const struct key_spec KEYS_WINDOWS_SERVICES[] = {
    KL("deny_services"), KL("business_allowlist"),
};
static const struct key_spec KEYS_WINDOWS_NETWORK[] = { KI("lm_compatibility_level", 0, 5) };
static const struct key_spec KEYS_WINDOWS_PERSISTENCE[] = {
    KL("allowed_tasks"), KL("runkey_allowlist"),
};
static const struct key_spec KEYS_WINDOWS_SHARES[] = { KL("allowed_shares") };
static const struct key_spec KEYS_WINDOWS_DEFENDER[] = { KL("exclusion_allowlist") };
static const struct key_spec KEYS_WINDOWS_ACL[] = { KB("repair_acl") };
static const struct key_spec KEYS_WINDOWS_APPS[] = { KB("uninstall_apps") };
static const struct key_spec KEYS_WINDOWS_FEATURES[] = { KB("disable_features") };
static const struct key_spec KEYS_WINDOWS_FIREWALL[] = { KB("disable_rules") };
static const struct key_spec KEYS_WINDOWS_GROUPS[] = { KB("manage_membership") };
static const struct key_spec KEYS_WINDOWS_MEDIA[] = { KL("allowlist"), KL("extensions") };
static const struct key_spec KEYS_WINDOWS_UPDATE[] = { KB("trigger_scan") };
static const struct key_spec KEYS_BSD_LOGIN[] = {
    KI("min_password_len", 4, 64), KI("max_password_days", 1, 9999),
};
static const struct key_spec KEYS_BSD_SSH[] = {
    KI("max_auth_tries", 1, 10), KL("authorized_keys_whitelist"),
};
static const struct key_spec KEYS_BSD_SERVICES[] = {
    KL("deny_services"), KL("business_allowlist"),
};
static const struct key_spec KEYS_BSD_SYSCTL[] = { KL("params") };
static const struct key_spec KEYS_BSD_PERMISSIONS[] = { KL("file_modes") };
static const struct key_spec KEYS_BSD_ACCOUNTS[] = {
    KL("expected_users"), KL("wheel_members"), KB("remove_unexpected_users"),
};
static const struct key_spec KEYS_OVERRIDES[] = {
    KLI("dismissed"), KLI("excluded"), KLI("overridden"),
};
static const struct key_spec KEYS_FORENSICS[] = { KL("autorun") };

static const struct section_spec FIXED_SECTIONS[] = {
    SEC("core", KEYS_CORE),
    SEC("linux.accounts", KEYS_LINUX_ACCOUNTS),
    SEC("linux.password", KEYS_LINUX_PASSWORD),
    SEC("linux.services", KEYS_LINUX_SERVICES),
    SEC("linux.ssh", KEYS_LINUX_SSH),
    SEC("linux.firewall", KEYS_LINUX_FIREWALL),
    SEC("linux.sysctl", KEYS_LINUX_SYSCTL),
    SEC("linux.permissions", KEYS_LINUX_PERMISSIONS),
    SEC("linux.setuid", KEYS_LINUX_SETUID),
    SEC("linux.modules", KEYS_LINUX_MODULES),
    SEC("linux.files", KEYS_LINUX_FILES),
    SEC("linux.system", KEYS_LINUX_SYSTEM),
    SEC("linux.shell", KEYS_LINUX_SHELL),
    SEC("linux.network", KEYS_LINUX_NETWORK),
    SEC("linux.security", KEYS_LINUX_SECURITY),
    SEC("linux.persistence", KEYS_LINUX_PERSISTENCE),
    SEC("linux.updates", KEYS_LINUX_UPDATES),
    SEC("linux.apps", KEYS_LINUX_APPS),
    SEC("linux.desktop", KEYS_LINUX_DESKTOP),
    SEC("linux.mta", KEYS_LINUX_MTA),
    SEC("linux.bluetooth", KEYS_LINUX_BLUETOOTH),
    SEC("linux.partitions", KEYS_LINUX_PARTITIONS),
    SEC("linux.av", KEYS_LINUX_AV),
    SEC("linux.mint", KEYS_LINUX_MINT),
    SEC("linux.password_age", KEYS_LINUX_PASSWORD_AGE),
    SEC("windows.password", KEYS_WINDOWS_PASSWORD),
    SEC("windows.accounts", KEYS_WINDOWS_ACCOUNTS),
    SEC("windows.services", KEYS_WINDOWS_SERVICES),
    SEC("windows.network", KEYS_WINDOWS_NETWORK),
    SEC("windows.persistence", KEYS_WINDOWS_PERSISTENCE),
    SEC("windows.shares", KEYS_WINDOWS_SHARES),
    SEC("windows.defender", KEYS_WINDOWS_DEFENDER),
    SEC("windows.acl", KEYS_WINDOWS_ACL),
    SEC("windows.apps", KEYS_WINDOWS_APPS),
    SEC("windows.features", KEYS_WINDOWS_FEATURES),
    SEC("windows.firewall", KEYS_WINDOWS_FIREWALL),
    SEC("windows.groups", KEYS_WINDOWS_GROUPS),
    SEC("windows.media", KEYS_WINDOWS_MEDIA),
    SEC("windows.update", KEYS_WINDOWS_UPDATE),
    SEC("bsd.login", KEYS_BSD_LOGIN),
    SEC("bsd.ssh", KEYS_BSD_SSH),
    SEC("bsd.services", KEYS_BSD_SERVICES),
    SEC("bsd.sysctl", KEYS_BSD_SYSCTL),
    SEC("bsd.permissions", KEYS_BSD_PERMISSIONS),
    SEC("bsd.accounts", KEYS_BSD_ACCOUNTS),
    SEC("overrides", KEYS_OVERRIDES),
    SEC("forensics", KEYS_FORENSICS),
};

static const struct section_spec *find_fixed_section(const char *section)
{
    size_t i;
    for (i = 0; i < sizeof(FIXED_SECTIONS) / sizeof(FIXED_SECTIONS[0]); i++)
        if (strcmp(FIXED_SECTIONS[i].section, section) == 0)
            return &FIXED_SECTIONS[i];
    return NULL;
}

static const struct key_spec *find_key(const struct section_spec *sec, const char *key)
{
    int i;
    if (!sec) return NULL;
    for (i = 0; i < sec->n_keys; i++)
        if (strcmp(sec->keys[i].key, key) == 0)
            return &sec->keys[i];
    return NULL;
}

/* 出厂模板 profile 名（inherits 目标除文件内定义外还可指向这些）。 */
static const char *const BUILTIN_PROFILES[] = {
    "generic", "general-linux", "debian12", "mint21",
    "win11", "windows-server",
    "cp-mint", "cp-debian", "cp-win11", "cp-winsrv",
};

/* Guesser pattern id（[guesser] <id>.weight / <id>.enabled）。 */
static const char *const GUESSER_PATTERNS[] = {
    "recent_modified_file", "planted_files_cluster", "unauthorized_user",
    "malicious_media", "backdoor_persistence", "decoded_message",
    "browser_download",
};

/* ---- 列表切分（空格/逗号分隔，与 cfg_get_list 同口径） ---- */

static void split_list(const char *v, char ***out, int *n_out)
{
    char *copy, *p;
    struct strvec sv = { 0 };
    *out = NULL;
    *n_out = 0;
    if (!v) return;
    copy = xstrdup(v);
    p = copy;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
        if (!*p) break;
        {
            char *start = p;
            while (*p && !isspace((unsigned char)*p) && *p != ',') p++;
            if (*p) *p++ = '\0';
            sv_push_dup(&sv, start);
        }
    }
    free(copy);
    *out = sv.v;
    *n_out = (int)sv.n;
}

/* ---- 逐条目校验（第一遍） ---- */

/* 段分类：0=固定段，1=profiles.<name>，2=checks.<id>，
 * 3=fix_tier_defaults.<tier>，4=自由段（scenario/forensics.custom），
 * 5=[guesser]，-1=未知段。name_out/tier_out/id_out 拷入调用方缓冲。 */
static int classify_section(const char *section, char *name_out, size_t name_cap)
{
    if (find_fixed_section(section)) return 0;
    if (strcmp(section, "scenario") == 0 || strcmp(section, "forensics.custom") == 0)
        return 4;
    if (strcmp(section, "guesser") == 0) return 5;
    if (strncmp(section, "profiles.", 9) == 0) {
        const char *name = section + 9;
        if (!*name || strchr(name, '.')) return -1;
        snprintf(name_out, name_cap, "%s", name);
        return 1;
    }
    if (strncmp(section, "checks.", 7) == 0) {
        const char *id = section + 7;
        if (!*id || strchr(id, '.')) return -1;
        snprintf(name_out, name_cap, "%s", id);
        return 2;
    }
    if (strncmp(section, "fix_tier_defaults.", 18) == 0) {
        const char *tier = section + 18;
        int i;
        if (!*tier || strchr(tier, '.')) return -1;
        for (i = 0; i < (int)(sizeof(ENUM_TIERS) / sizeof(ENUM_TIERS[0])); i++)
            if (strcmp(tier, ENUM_TIERS[i]) == 0) {
                snprintf(name_out, name_cap, "%s", tier);
                return 3;
            }
        return -1;
    }
    return -1;
}

/* detect 键解析：detect.<n>.<field> 或 detect.any.<n>.<field>。
 * 0=合法（any_out/idx_out/field_out 已填），-1=非法。 */
static int parse_detect_key(const char *key, int *any_out, int *idx_out,
                            const char **field_out)
{
    static const char *const fields[] = {
        "on_command", "on_file", "fact", "expect", "expect_regex",
        "expect_contains", "expect_exit", "exists",
    };
    const char *p = key + strlen("detect.");
    int any = 0;
    long idx = 0;
    char *end = NULL;
    size_t i;
    if (strncmp(p, "any.", 4) == 0) { any = 1; p += 4; }
    idx = strtol(p, &end, 10);
    if (end == p || idx < 0 || idx > 9999) return -1;
    if (*end != '.') return -1;
    p = end + 1;
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        if (strcmp(p, fields[i]) == 0) {
            *any_out = any;
            *idx_out = (int)idx;
            *field_out = fields[i];
            return 0;
        }
    return -1;
}

static void validate_value_typed(const char *section, const char *key,
                                 const struct key_spec *spec, const char *value)
{
    int i;
    if (!spec || spec->type == K_STR || spec->type == K_LIST) return;
    if (spec->type == K_BOOL) {
        int b = 0;
        if (parse_bool_strict(value, &b) != 0)
            schema_err(section, key, "布尔值非法：%s（须为 true/false/yes/no/on/off/1/0）", value);
    } else if (spec->type == K_INT) {
        long v = 0;
        if (parse_int_strict(value, &v) != 0)
            schema_err(section, key, "整数非法：%s", value);
        else if (v < spec->lo || v > spec->hi)
            schema_err(section, key, "整数越界：%ld（允许 %ld..%ld）", v, spec->lo, spec->hi);
    } else if (spec->type == K_OCTAL) {
        if (!is_octal_mask(value))
            schema_err(section, key, "umask 非法：%s（须为 1-4 位 0-7 数字，如 027）", value);
    } else if (spec->type == K_ENUM) {
        int ok = 0;
        for (i = 0; i < spec->n_enums; i++)
            if (spec->ci ? str_eq_ci(value, spec->enums[i])
                         : strcmp(value, spec->enums[i]) == 0) { ok = 1; break; }
        if (!ok) {
            char allowed[256] = "";
            for (i = 0; i < spec->n_enums; i++) {
                if (i) strncat(allowed, "/", sizeof(allowed) - strlen(allowed) - 1);
                strncat(allowed, spec->enums[i], sizeof(allowed) - strlen(allowed) - 1);
            }
            schema_err(section, key, "枚举值非法：%s（允许 %s）", value, allowed);
        }
    } else if (spec->type == K_LIST_IDS) {
        char **list = NULL;
        int n = 0;
        split_list(value, &list, &n);
        for (i = 0; i < n; i++)
            if (!check_id_known(list[i]))
                schema_err(section, key, "未知 check id：%s", list[i]);
        cfg_free_list(list, n);
    }
}

/* profile 段内键校验：返回 0=键形合法（并做值校验），-1=未知键。 */
static int validate_profile_key(const char *section, const char *key, const char *value)
{
    if (strcmp(key, "inherits") == 0) {
        if (!*value)
            schema_err(section, key, "inherits 不得为空（无父请写 none 或省略）");
        return 0;
    }
    if (strcmp(key, "fix_tier") == 0) {
        static const struct key_spec spec = KE("fix_tier", ENUM_TIERS);
        validate_value_typed(section, key, &spec, value);
        return 0;
    }
    if (strcmp(key, "enabled_checks") == 0 || strcmp(key, "disabled_checks") == 0) {
        static const struct key_spec spec = KLI("x");
        validate_value_typed(section, key, &spec, value);
        return 0;
    }
    if (strncmp(key, "checks.", 7) == 0) {
        const char *rest = key + 7;
        const char *dot = strchr(rest, '.');
        char id[128];
        if (!dot || dot == rest || (size_t)(dot - rest) >= sizeof(id))
            return -1;
        memcpy(id, rest, (size_t)(dot - rest));
        id[dot - rest] = '\0';
        if (!check_id_known(id)) {
            schema_err(section, key, "未知 check id：%s", id);
            return 0;
        }
        if (strncmp(dot, ".expected_values.", 17) == 0) {
            if (!dot[17])
                return -1;
            return 0; /* evkey 自由形态（带点键/路径键均合法） */
        }
        if (strcmp(dot, ".fix_tier_override") == 0) {
            static const struct key_spec spec = KE("fix_tier_override", ENUM_TIER_OVERRIDE);
            validate_value_typed(section, key, &spec, value);
            return 0;
        }
        return -1;
    }
    if (strncmp(key, "scenario_prompts.", 17) == 0) {
        if (!key[17])
            return -1;
        return 0;
    }
    if (strncmp(key, "detect.", 7) == 0) {
        int any = 0, idx = 0;
        const char *field = NULL;
        if (parse_detect_key(key, &any, &idx, &field) != 0)
            return -1;
        if (strcmp(field, "expect_exit") == 0) {
            long v = 0;
            if (parse_int_strict(value, &v) != 0)
                schema_err(section, key, "expect_exit 须为整数：%s", value);
        } else if (strcmp(field, "exists") == 0) {
            int b = 0;
            if (parse_bool_strict(value, &b) != 0)
                schema_err(section, key, "exists 须为布尔值：%s", value);
        }
        return 0;
    }
    return -1;
}

/* 顶层 [checks.<id>] 段内键校验。 */
static int validate_checks_section_key(const char *section, const char *key,
                                       const char *value, const char *id)
{
    if (!check_id_known(id)) {
        schema_err(section, key, "未知 check id：%s", id);
        return 0;
    }
    if (strcmp(key, "fix_tier_override") == 0) {
        static const struct key_spec spec = KE("fix_tier_override", ENUM_TIER_OVERRIDE);
        validate_value_typed(section, key, &spec, value);
        return 0;
    }
    if (strcmp(key, "difficulty") == 0) {
        static const struct key_spec spec = KE("difficulty", ENUM_DIFFICULTY);
        validate_value_typed(section, key, &spec, value);
        return 0;
    }
    if (strncmp(key, "expected_values.", 16) == 0) {
        if (!key[16])
            return -1;
        return 0;
    }
    if (strcmp(key, "fix_enabled") == 0 || strcmp(key, "fix_tier") == 0 ||
        strcmp(key, "fix_tier_source") == 0) {
        schema_err(section, key,
                   "求值输出键不得手写（由 fix_tier_evaluate 求值填入；"
                   "逐项档位请用 fix_tier_override 或 fix_tier_defaults 表）");
        return 0;
    }
    return -1;
}

/* [fix_tier_defaults.<tier>] 段内键校验。 */
static int validate_tier_defaults_key(const char *section, const char *key,
                                      const char *value)
{
    if (strcmp(key, "includes") == 0) {
        static const struct key_spec spec = KE("includes", ENUM_INCLUDES);
        validate_value_typed(section, key, &spec, value);
        return 0;
    }
    if (strncmp(key, "checks.", 7) == 0) {
        static const char prefix[] = "checks.";
        static const char suffix[] = ".fix_enabled";
        size_t klen = strlen(key), plen = sizeof(prefix) - 1, slen = sizeof(suffix) - 1;
        char id[128];
        if (klen <= plen + slen || strcmp(key + klen - slen, suffix) != 0 ||
            klen - plen - slen >= sizeof(id) ||
            memchr(key + plen, '.', klen - plen - slen) != NULL)
            return -1;
        memcpy(id, key + plen, klen - plen - slen);
        id[klen - plen - slen] = '\0';
        if (!check_id_known(id) && !is_forward_tier_id(id)) {
            schema_err(section, key, "未知 check id：%s", id);
            return 0;
        }
        {
            int b = 0;
            if (parse_bool_strict(value, &b) != 0)
                schema_err(section, key, "fix_enabled 须为布尔值：%s", value);
        }
        return 0;
    }
    return -1;
}

/* [guesser] 段内键校验：<pattern>.weight（0..2 浮点）/ <pattern>.enabled（bool）。 */
static int validate_guesser_key(const char *section, const char *key, const char *value)
{
    size_t i;
    const char *dot = strrchr(key, '.');
    char id[64];
    if (!dot || dot == key || (size_t)(dot - key) >= sizeof(id))
        return -1;
    memcpy(id, key, (size_t)(dot - key));
    id[dot - key] = '\0';
    for (i = 0; i < sizeof(GUESSER_PATTERNS) / sizeof(GUESSER_PATTERNS[0]); i++)
        if (strcmp(id, GUESSER_PATTERNS[i]) == 0) {
            if (strcmp(dot + 1, "weight") == 0) {
                double w = 0;
                if (parse_double_strict(value, &w) != 0)
                    schema_err(section, key, "weight 须为数字：%s", value);
                else if (w < 0.0 || w > 2.0)
                    schema_err(section, key, "weight 越界：%s（允许 0..2）", value);
                return 0;
            }
            if (strcmp(dot + 1, "enabled") == 0) {
                int b = 0;
                if (parse_bool_strict(value, &b) != 0)
                    schema_err(section, key, "enabled 须为布尔值：%s", value);
                return 0;
            }
            return -1;
        }
    schema_err(section, key, "未知 guesser pattern：%s", id);
    return 0;
}

/* ---- 第二遍：跨字段校验 ---- */

/* 收集文件内定义的 profile 名。 */
static char **collect_profiles(int *n_out)
{
    int nent = cfg_entry_count(), i, n = 0;
    char **names = NULL;
    *n_out = 0;
    for (i = 0; i < nent; i++) {
        const char *section = cfg_entry_section(i);
        char name[256];
        int j, found = 0;
        if (classify_section(section, name, sizeof(name)) != 1) continue;
        for (j = 0; j < n; j++)
            if (strcmp(names[j], name) == 0) { found = 1; break; }
        if (found) continue;
        names = xrealloc(names, (size_t)(n + 1) * sizeof(char *));
        names[n++] = xstrdup(name);
    }
    *n_out = n;
    return names;
}

static int profile_defined(char **names, int n, const char *name)
{
    int i;
    size_t j;
    if (!name) return 0;
    for (i = 0; i < n; i++)
        if (strcmp(names[i], name) == 0) return 1;
    for (j = 0; j < sizeof(BUILTIN_PROFILES) / sizeof(BUILTIN_PROFILES[0]); j++)
        if (strcmp(name, BUILTIN_PROFILES[j]) == 0) return 1;
    return 0;
}

/* inherits 环检测：沿父链走，回到已见节点即成环。
 * seen[0] 是 names[i]（不拥有），seen[1..] 为每轮 xstrdup 的父名，循环
 * 结束时统一释放；depth 上限 64 防止超长链死循环。 */
static void check_inherits_cycle(char **names, int n)
{
    /* 同一环只报一次：按环内节点排序后的签名去重。 */
    char *reported[64];
    int nrep = 0, i;
    for (i = 0; i < n; i++) {
        char *seen[65];
        int nseen = 0, depth = 0;
        char *cur = names[i];
        while (cur && depth < 64) {
            int j, dup = 0;
            char sec[300];
            const char *parent;
            for (j = 0; j < nseen; j++)
                if (strcmp(seen[j], cur) == 0) { dup = 1; break; }
            if (dup) {
                char *chain = xstrdup("");
                char *sig = NULL;
                int k, already = 0;
                for (k = 0; k < nseen; k++) {
                    char *next = str_fmt("%s%s -> ", chain, seen[k]);
                    free(chain);
                    chain = next;
                }
                /* 签名：环内节点排序后拼接；已报过的环不再重复。 */
                {
                    char *nodes[65];
                    int nn = 0, a, b;
                    for (k = 0; k < nseen; k++) nodes[nn++] = seen[k];
                    for (a = 0; a < nn; a++)
                        for (b = a + 1; b < nn; b++)
                            if (strcmp(nodes[a], nodes[b]) > 0) {
                                char *tmp = nodes[a];
                                nodes[a] = nodes[b];
                                nodes[b] = tmp;
                            }
                    sig = xstrdup("");
                    for (k = 0; k < nn; k++) {
                        char *next = str_fmt("%s%s,", sig, nodes[k]);
                        free(sig);
                        sig = next;
                    }
                }
                for (k = 0; k < nrep; k++)
                    if (strcmp(reported[k], sig) == 0) { already = 1; break; }
                if (!already) {
                    schema_err("profiles", "inherits", "继承成环：%s%s", chain, cur);
                    if (nrep < 64) reported[nrep++] = xstrdup(sig);
                }
                free(sig);
                free(chain);
                /* 成环时 cur 是本轮新 xstrdup 的父名，尚未存入 seen（seen
                 * 里只有与之同名的旧节点），下面的释放循环够不到它，在此释放。
                 * 首轮 cur 是借用的 names[i]，不可能成环，故此处 cur 必为堆串。 */
                free(cur);
                break;
            }
            seen[nseen++] = cur;
            snprintf(sec, sizeof(sec), "profiles.%s", cur);
            parent = cfg_get(sec, "inherits");
            if (!parent || strcmp(parent, "none") == 0) break;
            if (!profile_defined(names, n, parent)) break; /* 未知目标已在别处报错 */
            cur = xstrdup(parent);
            depth++;
        }
        /* 释放本轮临时分配的父名节点（seen[0] 是 names[i]，不释放）。 */
        for (depth = 1; depth < nseen; depth++) free(seen[depth]);
    }
    for (i = 0; i < nrep; i++) free(reported[i]);
}

/* detect 索引连续性与目标/匹配键完整性（逐 profile、detect / detect.any 各一组）。 */
struct detect_slot {
    int any;
    int idx;
    int has_target;
    int n_targets;
    int has_match;
};

static void check_detect_group(const char *profile, int any)
{
    struct detect_slot *slots = NULL;
    int nslots = 0, cap = 0, i, j, nent = cfg_entry_count();
    int max_idx = -1;
    char sec[300];
    snprintf(sec, sizeof(sec), "profiles.%s", profile);
    for (i = 0; i < nent; i++) {
        const char *section = cfg_entry_section(i);
        const char *key = cfg_entry_key(i);
        int ka = 0, idx = 0;
        const char *field = NULL;
        struct detect_slot *s = NULL;
        if (strcmp(section, sec) != 0) continue;
        if (strncmp(key, "detect.", 7) != 0) continue;
        if (parse_detect_key(key, &ka, &idx, &field) != 0) continue;
        if (ka != any) continue;
        for (j = 0; j < nslots; j++)
            if (slots[j].idx == idx) { s = &slots[j]; break; }
        if (!s) {
            if (nslots == cap) {
                cap = cap ? cap * 2 : 8;
                slots = xrealloc(slots, (size_t)cap * sizeof(struct detect_slot));
            }
            s = &slots[nslots++];
            memset(s, 0, sizeof(*s));
            s->any = any;
            s->idx = idx;
        }
        if (strcmp(field, "on_command") == 0 || strcmp(field, "on_file") == 0 ||
            strcmp(field, "fact") == 0) {
            s->has_target = 1;
            s->n_targets++;
        } else {
            s->has_match = 1;
        }
        if (idx > max_idx) max_idx = idx;
    }
    if (nslots == 0) { free(slots); return; }
    for (i = 0; i <= max_idx; i++) {
        struct detect_slot *s = NULL;
        char grp[32];
        for (j = 0; j < nslots; j++)
            if (slots[j].idx == i) { s = &slots[j]; break; }
        snprintf(grp, sizeof(grp), "detect%s", any ? ".any" : "");
        if (!s) {
            schema_err(sec, grp, "detect 索引不连续：缺 %d", i);
            continue;
        }
        if (!s->has_target)
            schema_err(sec, grp, "detect.%d 缺少 on_command/on_file/fact 目标", i);
        if (s->n_targets > 1)
            schema_err(sec, grp, "detect.%d 有多个目标", i);
        if (!s->has_match)
            schema_err(sec, grp,
                       "detect.%d 缺少匹配键（expect/expect_regex/expect_contains/expect_exit/exists）", i);
    }
    free(slots);
}

static void cross_field_checks(void)
{
    int nprof = 0, i, j;
    char **profiles = collect_profiles(&nprof);

    /* 同一 profile 内 enabled/disabled 交集 + inherits 目标 + detect。 */
    for (i = 0; i < nprof; i++) {
        char sec[300];
        int ne = 0, nd = 0;
        char **en = NULL, **dis = NULL;
        const char *parent;
        snprintf(sec, sizeof(sec), "profiles.%s", profiles[i]);
        en = cfg_get_list(sec, "enabled_checks", &ne);
        dis = cfg_get_list(sec, "disabled_checks", &nd);
        for (j = 0; j < ne; j++) {
            int k;
            for (k = 0; k < nd; k++)
                if (strcmp(en[j], dis[k]) == 0)
                    schema_err(sec, "enabled_checks",
                               "check id 同时在 enabled_checks 与 disabled_checks：%s", en[j]);
        }
        cfg_free_list(en, ne);
        cfg_free_list(dis, nd);
        parent = cfg_get(sec, "inherits");
        if (parent && strcmp(parent, "none") != 0 && !profile_defined(profiles, nprof, parent))
            schema_err(sec, "inherits", "父 profile 未知：%s", parent);
        check_detect_group(profiles[i], 0);
        check_detect_group(profiles[i], 1);
    }
    check_inherits_cycle(profiles, nprof);
    for (i = 0; i < nprof; i++) free(profiles[i]);
    free(profiles);

    /* fix_tier_defaults includes 链：必须严格逐级（base→none，
     * cp-core→base，cp-aggressive→cp-core，full→cp-aggressive）。 */
    for (i = 0; i < 4; i++) {
        char sec[64];
        const char *inc;
        snprintf(sec, sizeof(sec), "fix_tier_defaults.%s", ENUM_TIERS[i]);
        inc = cfg_get(sec, "includes");
        if (!inc) continue;
        if (i == 0) {
            if (strcmp(inc, "none") != 0)
                schema_err(sec, "includes", "base 的 includes 须为 none：%s", inc);
        } else if (strcmp(inc, ENUM_TIERS[i - 1]) != 0) {
            schema_err(sec, "includes",
                       "includes 须为严格上一级 %s（跳级非法）：%s", ENUM_TIERS[i - 1], inc);
        }
    }

    /* M6-B B4：默认表取值也必须满足四档严格包含（设计 §3.14）：
     * 本文件内某 check 在低档声明启用（1）、高档声明禁用（0）即破坏
     * 包含，拒绝 bake。闭包语义与 fix_tier_evaluate() §6 一致：某档
     * 无声明时沿 includes 链继承低档值、无数据按未启用（0）计；故
     * 只须检查“声明为 0 的档，其下位闭包值是否为 1”。本函数只校验
     * 待 bake 的单个文件；跨层合并后的冲突由运行时的
     * fix_tier_evaluate() 继续把关（见 schema.c 文件头注释）。 */
    {
        int nent = cfg_entry_count();
        int e, t;
        for (e = 0; e < nent; e++) {
            const char *section = cfg_entry_section(e);
            const char *key = cfg_entry_key(e);
            const char *value = cfg_entry_value(e);
            char tiername[32];
            char id[128];
            size_t slen;
            int b = 0, lo_eff = 0, u;
            if (strncmp(section, "fix_tier_defaults.", 18) != 0) continue;
            if (strncmp(key, "checks.", 7) != 0) continue;
            slen = strlen(key);
            if (slen <= 7 + 12 || strcmp(key + slen - 12, ".fix_enabled") != 0) continue;
            if (memchr(key + 7, '.', slen - 7 - 12) != NULL) continue;
            memcpy(id, key + 7, slen - 7 - 12);
            id[slen - 7 - 12] = '\0';
            if (parse_bool_strict(value, &b) != 0) continue; /* 类型错由逐键校验报 */
            if (b != 0) continue; /* 只查声明为 0 的档 */
            snprintf(tiername, sizeof(tiername), "%s", section + 18);
            for (t = 0; t < 4; t++)
                if (strcmp(tiername, ENUM_TIERS[t]) == 0) break;
            if (t >= 4) continue; /* 非法档名由 includes 校验报 */
            /* 下位闭包值 = 不高于 t-1 的最高声明档的值，无声明为 0。 */
            for (u = t - 1; u >= 0; u--) {
                char usec[64];
                char ukey[160];
                const char *uv;
                int ub = 0;
                snprintf(usec, sizeof(usec), "fix_tier_defaults.%s", ENUM_TIERS[u]);
                snprintf(ukey, sizeof(ukey), "checks.%s.fix_enabled", id);
                uv = cfg_get(usec, ukey);
                if (!uv) continue;
                if (parse_bool_strict(uv, &ub) != 0) break;
                lo_eff = ub;
                break;
            }
            if (lo_eff == 1)
                schema_err(section, key,
                           "破坏四档严格包含：检查项 \"%s\" 在低档启用、"
                           "%s 档禁用（%s ⊉ 低档）", id, ENUM_TIERS[t], ENUM_TIERS[t]);
        }
    }

    /* 危险组合：自动删除且未启用隔离。 */
    {
        int destructive = cfg_get_bool("core", "destructive", 0);
        int quarantine = cfg_get_bool("core", "quarantine_enabled", 1);
        int remove_users = cfg_get_bool("linux.accounts", "remove_unexpected_users", 0) ||
                           cfg_get_bool("linux.accounts", "remove_unexpected_admins", 0) ||
                           cfg_get_bool("windows.accounts", "remove_unexpected_users", 0) ||
                           cfg_get_bool("windows.accounts", "remove_unexpected_admins", 0) ||
                           cfg_get_bool("bsd.accounts", "remove_unexpected_users", 0);
        const char *media_action = cfg_get("linux.files", "media_action");
        int media_delete = media_action && strcmp(media_action, "delete") == 0;
        if (destructive && !quarantine && (remove_users || media_delete))
            schema_err("core", "destructive",
                       "危险组合：自动删除（remove_unexpected_* / media_action=delete）"
                       "已开启且 destructive=true，但 quarantine_enabled=false——"
                       "删除动作无隔离兜底，拒绝 bake");
    }
}

/* ---- 入口 ---- */

/* 共享校验核（schema_validate_loaded 与 schema_validate_runtime 共用）：
 *   merged=0（pack 路径）：校验单个待 bake 文件；[profile.effective] 与
 *     [checks.<id>] 求值输出键属手写非法输入，照常拒绝；通过时向 stdout
 *     打印一行通过信息，失败时末行写“拒绝 bake”。
 *   merged=1（P0-3 运行时路径）：校验 profile_load_all 分层加载完成
 *     后的合并生效配置。此时 store 内有两类求值输出条目，必须跳过，
 *     否则合法配置会被误杀：
 *       (a) [profile.effective] 整段——由 write_effective_profile 写入，
 *           重放步骤会丢弃任何手写同名段（profile.c (d)），故段内条目
 *           全是求值产物，无手写漏网；
 *       (b) [checks.<id>] 的 fix_enabled / fix_tier / fix_tier_source——
 *           由 fix_tier_evaluate 统一覆写（fix_tier.c §8），手写同名键
 *           已被求值覆盖，跳过不会漏掉手写非法输入；fix_tier_override
 *           是合法输入键，仍校验。
 *     其余条目与跨字段规则（固定段键表、未知段/键、类型/值域、档位表
 *     includes 链与四档包含、危险组合）与 pack 路径同口径；profiles.*
 *     段在生效重放时已被丢弃，故 inherits/detect 跨字段检查在合并
 *     store 上自然为空（该类检查由 pack 路径的单文件校验覆盖）。
 *     成功时不向 stdout 打印任何内容（scan --json 的 stdout 须保持
 *     纯净）；错误逐条打印到 stderr，失败时末行写“运行时拒绝加载”。
 * 返回 0=通过，-1=失败；*n_errors_out（可 NULL）得错误数，
 * *n_entries_out（可 NULL）得校验条目数。 */
static int schema_validate_loaded_impl(const char *path, int merged,
                                       int *n_errors_out, int *n_entries_out)
{
    int nent = cfg_entry_count(), i;
    g_schema_path = path;
    g_schema_errs = 0;

    for (i = 0; i < nent; i++) {
        const char *section = cfg_entry_section(i);
        const char *key = cfg_entry_key(i);
        const char *value = cfg_entry_value(i);
        char name[256] = "";
        int kind;
        /* P0-3 merged：求值输出段整段跳过（见本函数头注释 (a)）。 */
        if (merged && strcmp(section, "profile.effective") == 0)
            continue;
        kind = classify_section(section, name, sizeof(name));
        if (kind == -1) {
            if (strcmp(section, "profile.effective") == 0)
                schema_err(section, key,
                           "求值输出段不得手写（由 profile 求值填入）");
            else
                schema_err(section, key, "未知段：[%s]", section);
            continue;
        }
        if (value_has_placeholder(value)) {
            schema_err(section, key, "placeholder 残留：%s", value);
            continue; /* 占位值不再做类型校验，避免重复报错 */
        }
        if (kind == 0) {
            const struct section_spec *spec = find_fixed_section(section);
            const struct key_spec *ks = find_key(spec, key);
            if (!ks) {
                /* [linux.ssh] 的 sshd_<Param> 形键是自由形态（见 config.c 模板注释）。 */
                if (strcmp(section, "linux.ssh") == 0 && strncmp(key, "sshd_", 5) == 0)
                    continue;
                schema_err(section, key, "未知键：%s", key);
                continue;
            }
            validate_value_typed(section, key, ks, value);
        } else if (kind == 1) {
            if (validate_profile_key(section, key, value) != 0)
                schema_err(section, key, "未知键：%s", key);
        } else if (kind == 2) {
            /* P0-3 merged：求值输出键跳过（见本函数头注释 (b)）。 */
            if (merged && (strcmp(key, "fix_enabled") == 0 ||
                           strcmp(key, "fix_tier") == 0 ||
                           strcmp(key, "fix_tier_source") == 0))
                continue;
            if (validate_checks_section_key(section, key, value, name) != 0)
                schema_err(section, key, "未知键：%s", key);
        } else if (kind == 3) {
            if (validate_tier_defaults_key(section, key, value) != 0)
                schema_err(section, key, "未知键：%s", key);
        } else if (kind == 4) {
            continue; /* 自由段：键名自由，只查 placeholder（已查） */
        } else if (kind == 5) {
            if (validate_guesser_key(section, key, value) != 0)
                schema_err(section, key, "未知键：%s", key);
        }
    }

    cross_field_checks();

    if (n_errors_out) *n_errors_out = g_schema_errs;
    if (n_entries_out) *n_entries_out = nent;
    if (g_schema_errs != 0) {
        if (merged)
            /* merged 路径不写处置结论（strict 拒绝 / warn 仅告警由
             * 调用方 profile_load_all 按开关决定并打印，避免 warn
             * 模式下本行与调用方结论矛盾）。 */
            fprintf(stderr, "schema: %s: 校验失败，共 %d 个错误（schema %s）\n",
                    g_schema_path ? g_schema_path : "(config)",
                    g_schema_errs, CCS_SCHEMA_VERSION);
        else
            fprintf(stderr, "schema: %s: 校验失败，共 %d 个错误（schema %s），拒绝 bake\n",
                    g_schema_path ? g_schema_path : "(config)",
                    g_schema_errs, CCS_SCHEMA_VERSION);
        return -1;
    }
    if (!merged)
        printf("schema: %s: 校验通过（schema %s，共 %d 条目）\n",
               g_schema_path ? g_schema_path : "(config)", CCS_SCHEMA_VERSION, nent);
    return 0;
}

int schema_validate_loaded(const char *path)
{
    return schema_validate_loaded_impl(path, 0, NULL, NULL);
}

/* P0-3 运行时校验：对 profile_load_all() 分层加载完成后的合并生效
 * 配置做 schema 校验（merged=1 语义见 schema_validate_loaded_impl）。
 * 成功不向 stdout 打印；失败时每条错误已打印到 stderr，调用方按
 * [core] schema_validation 开关（strict 默认 / warn 开发兼容）决定
 * 拒绝还是仅告警。0=通过，-1=失败（*n_errors_out / *n_entries_out
 * 可 NULL）。 */
int schema_validate_runtime(const char *path, int *n_errors_out, int *n_entries_out)
{
    return schema_validate_loaded_impl(path, 1, n_errors_out, n_entries_out);
}

int schema_validate_file(const char *path)
{
    cfg_reset();
    if (cfg_load(path) != 0) {
        fprintf(stderr, "schema: %s: 配置解析失败，拒绝 bake\n", path);
        return -1;
    }
    return schema_validate_loaded(path);
}

/* 链上父模板 profiles-only 校验（M6-C，设计 §3.1.1/§4.3）：
 * pack 内嵌的继承链父模板在运行时经 /zip 回落加载，发生在 baked 层
 * 之后；若父模板内写了非 profiles 段（如 [core]），它会后于 baked 层
 * 加载并覆盖 baked 同名键（last-write-wins），静默破坏优先级链。
 * 出厂 profiles 目录下的模板本就只含 profiles 段，无影响。
 * 本函数只校验“待 bake 的链上父模板文件”，不校验 baked conf 本身
 *（队伍 config 可含 [core] 等段）与默认表。
 * 0=只含 profiles 段（空文件/纯注释亦通过），-1=含非 profiles 段
 *（错误打印到 stderr）或解析失败。 */
int schema_validate_profiles_only(const char *path)
{
    int nsec = 0, i;
    char **secs = NULL;
    cfg_reset();
    if (cfg_load(path) != 0) {
        fprintf(stderr, "schema: %s: 配置解析失败，拒绝 bake\n", path);
        return -1;
    }
    secs = cfg_list_sections(&nsec);
    for (i = 0; i < nsec; i++) {
        const char *name = secs[i] + 9;
        if (strncmp(secs[i], "profiles.", 9) != 0 || !*name ||
            strchr(name, '.') != NULL) {
            fprintf(stderr, "schema: %s: [%s] 非 profiles 段：链上父模板只允许含 "
                            "profiles 段（该段会在 baked 层之后加载并覆盖 baked 同名键），拒绝 bake\n",
                    path, secs[i]);
            cfg_free_list(secs, nsec);
            return -1;
        }
    }
    cfg_free_list(secs, nsec);
    return 0;
}
