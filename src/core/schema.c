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
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__has_include) && __has_include(<regex.h>)
#include <regex.h>
#else
#include "../compat.h" /* 平台缺 regex.h（如 MinGW）：compat 实现，与 detect.c 同口径 */
#define regcomp ccs_regcomp
#define regfree ccs_regfree
#define regex_t ccs_regex_t
#endif

/* ---- 错误累计 ---- */

static int g_schema_errs;
static int g_schema_warns;
/* deep22 P2-2：静默校验（只计数不逐条打印），供 --scenario 复验
 * 避免与 profile 加载期同一批错误重复打印两遍。 */
static int g_schema_quiet;
static const char *g_schema_path;

/* deep11：警告级问题（未知 EV/scenario/sshd 键、危险组合）不拒绝
 * 加载但必须可见；计数供自检与调用方读取。 */
int schema_last_warnings(void) { return g_schema_warns; }
int schema_last_errors(void) { return g_schema_errs; }
static void schema_warn(const char *section, const char *key, const char *fmt, ...) CCS_FMT_ATTR(3, 4);
static void schema_err(const char *section, const char *key, const char *fmt, ...) CCS_FMT_ATTR(3, 4);

static void schema_err(const char *section, const char *key, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (!g_schema_quiet)
    fprintf_term_line(stderr, "schema: %s: [%s] %s: %s\n",
            g_schema_path ? g_schema_path : "(config)",
            section ? section : "", key ? key : "", buf);
    g_schema_errs++;
}

static void schema_warn(const char *section, const char *key, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (!g_schema_quiet)
    fprintf_term_line(stderr, "schema: 警告：%s: [%s] %s: %s\n",
            g_schema_path ? g_schema_path : "(config)",
            section ? section : "", key ? key : "", buf);
    g_schema_warns++;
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

/* 严格 bool：ccs_parse_bool 取值集（与 profile.c 同口径）。 */
static int parse_bool_strict(const char *s, int *out)
{
    if (!s) return -1;
    /* V2：与 cfg_get_bool 同一共享取值集（大小写不敏感，含
     * with/without/enable/disable），此前大小写敏感与 cfg 不一致。 */
    return ccs_parse_bool(s, out) ? 0 : -1;
}

/* 严格整数：全串须为十进制整数（可带符号），否则 -1。 */
static int parse_int_strict(const char *s, long *out)
{
    char *end = NULL;
    long v;
    if (!s || !*s) return -1;
    errno = 0;
    v = strtol(s, &end, 10);
    if (errno == ERANGE) return -1; /* deep11 A-P2-2：饱和值不得放行 */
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
    errno = 0;
    v = strtod(s, &end);
    if (errno == ERANGE) return -1;
    if (end == s || *end != '\0') return -1;
    /* C-P2-5（deep10）：NaN/inf 拒绝——范围检查 w<0||w>2 对 NaN
     * 恒假，weight=nan 曾穿过 schema 进 guesser 产出非法 JSON。 */
    if (!isfinite(v)) return -1;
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

/* placeholder 残留（deep11 A-P2-7）：大小写不敏感 TODO/CHANGEME/
 * FIXME（词边界，TODO123 是合法弱口令数据不触发）、<...> 任意
 * 非空尖括号形态（如 <password>）、独立 token xxx/xxxx（x>=3）。
 * 数据键豁免在调用方（known_passwords 等）。 */
static int word_has_ci(const char *v, const char *word)
{
    size_t wl = strlen(word);
    for (const char *p = v; *p; p++) {
        size_t i = 0;
        while (i < wl && p[i] &&
               tolower((unsigned char)p[i]) == word[i]) i++;
        if (i != wl) continue;
        int before_ok = (p == v) || !isalnum((unsigned char)p[-1]);
        int after_ok = (p[wl] == '\0') || !isalnum((unsigned char)p[wl]);
        if (before_ok && after_ok) return 1;
    }
    return 0;
}

static int value_has_placeholder(const char *v)
{
    const char *p;
    if (!v) return 0;
    if (word_has_ci(v, "todo") || word_has_ci(v, "changeme") ||
        word_has_ci(v, "fixme") || word_has_ci(v, "placeholder"))
        return 1;
    for (p = v; *p; p++) {
        if (*p == '<') {
            const char *close = strchr(p, '>');
            if (close && close > p + 1) {
                int has_space = 0;
                for (const char *q = p + 1; q < close; q++)
                    if (isspace((unsigned char)*q)) has_space = 1;
                if (!has_space) return 1;
            }
        }
        if (*p == 'x' || *p == 'X') {
            size_t run = 0;
            while (p[run] == 'x' || p[run] == 'X') run++;
            int before_ok = (p == v) || !isalnum((unsigned char)p[-1]);
            int after_ok = (p[run] == '\0') || !isalnum((unsigned char)p[run]);
            if (run >= 3 && before_ok && after_ok) return 1;
            p += run - 1;
        }
    }
    return 0;
}

/* placeholder 豁免键（deep11 A-P2-7）：数据本身可含 TODO/xxx 字样。 */
static int placeholder_exempt(const char *section, const char *key)
{
    if (strcmp(section, "linux.accounts") == 0 &&
        strcmp(key, "known_passwords") == 0) return 1;
    if (strncmp(key, "scenario_prompts.", 17) == 0) return 1;
    if (strncmp(key, "detect.", 7) == 0 &&
        (strstr(key, ".expect_regex") != NULL)) return 1;
    if (strcmp(key, "legal_notice_text") == 0 ||
        strcmp(key, "legal_notice_caption") == 0) return 1;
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
/* deep11 A-P1-1：weak_password_mode 消费方只认 generate-unique，
 * 其余值静默当手动；枚举化使拼写错误在 schema 阶段暴露。空值=
 * 未声明（validate_value_typed 对枚举空值放行，见下）。 */
static const char *const ENUM_WEAK_PW_MODE[] = { "generate-unique", "manual" };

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
    KI("round_deadline_secs", 0, 86400), /* deep18 B 整轮 deadline，0=关 */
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
    KL("admin_groups"), KL("required_group_members"), KL("required_groups"),
    KL("powerful_groups"),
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
    KE("weak_password_mode", ENUM_WEAK_PW_MODE), /* deep11 A-P1-1 */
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
    KB("allow_root_authorized_keys"),
    KB("sshd_use_t"), KI("ssh_max_failed", 1, 100000),
    KS("issue_must_not_contain"),
    /* sshd_<Param> 形键（sshd_PermitRootLogin 等）见下文前缀放行。 */
};
static const struct key_spec KEYS_LINUX_FIREWALL[] = {
    KL("rules"), KE("backend", ENUM_FW_BACKEND),
    KE("default_incoming", ENUM_FW_POLICY), KE("default_outgoing", ENUM_FW_POLICY),
    KE("default_routed", ENUM_FW_POLICY),
    KL("allow_ports"), KB("require_ufw"), /* deep11 A-P1-1 */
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
    /* deep19 A P2-2：预算/缓存键注册（旧未注册，写了被警告/忽略） */
    KI("apt_budget_secs", 0, 86400), KI("apt_cache_max_mb", 0, 1048576),
};
static const struct key_spec KEYS_LINUX_APPS[] = {
    KS("chrome_policy_json"), KS("firefox_policy_json"),
    KB("apps_compare_homes"), KS("apps_baseline_user"),
    KS("default_browser_required"), KL("watch_runtimes"),
    KI("node_min_major", 0, 99), KI("python_min_minor", 0, 99),
    KB("chrome_clear_login_data"),
};
static const struct key_spec KEYS_LINUX_DESKTOP[] = {
    KB("enable_fix_desktop_lock"), KL("screen_lock_desktops"),
};
static const struct key_spec KEYS_LINUX_MTA[] = { KB("allow_network") };
static const struct key_spec KEYS_LINUX_BLUETOOTH[] = { KB("disable") };
static const struct key_spec KEYS_LINUX_PARTITIONS[] = { KL("required") };
static const struct key_spec KEYS_LINUX_AV[] = {
    KI("max_sig_age_days", 0, 365), KB("required"),
};
static const struct key_spec KEYS_LINUX_MINT[] = {
    KL("allowed_sandbox_apps"), KL("prohibited_sandbox_apps"),
};
static const struct key_spec KEYS_LINUX_PASSWORD_AGE[] = {
    KI("max_days", 1, 9999), KI("min_days", 0, 999),
    KI("warn_days", 0, 9999), KB("reset_last_change")
};
static const struct key_spec KEYS_WINDOWS_PASSWORD[] = {
    /* deep52 A-P2-4: net accounts /minpwlen cap is 14;
     * >14 never converged (scan judged tlen, fix clamped).
     * Linux pass_min_len keeps 64. */
    KI("pass_min_len", 4, 14), KI("pass_max_age_days", 1, 365),
    KI("password_history", 0, 24), KI("lockout_threshold", 1, 10),
    KI("lockout_duration_min", 0, 99999), KI("lockout_window_min", 0, 99999),
    KB("require_password_complexity"), KB("force_expire_aged"),
};
static const struct key_spec KEYS_WINDOWS_ACCOUNTS[] = {
    KL("expected_users"), KL("expected_admins"),
    KB("remove_unexpected_users"), KB("remove_unexpected_admins"),
    KB("create_expected_users"), KL("never_expire_allowlist"),
};
static const struct key_spec KEYS_WINDOWS_SERVICES[] = {
    KL("deny_services"), KL("business_allowlist"),
    KB("disable_services"), KI("remote_registry_startup_type", 0, 4),
};
static const struct key_spec KEYS_WINDOWS_NETWORK[] = {
    KI("lm_compatibility_level", 0, 5), KL("allowed_dns_servers"),
};
static const struct key_spec KEYS_WINDOWS_PERSISTENCE[] = {
    KL("allowed_tasks"), KL("runkey_allowlist"),
    KL("startup_allowlist"), KB("quarantine_startup"),
};
static const struct key_spec KEYS_WINDOWS_SHARES[] = { KL("allowed_shares") };
static const struct key_spec KEYS_WINDOWS_DEFENDER[] = {
    KL("exclusion_allowlist"), KB("confirm_remove_exclusions"),
    KB("enforce_asr_rules"), KB("harden_defender"),
    KI("expected_maps", 0, 2),
};
static const struct key_spec KEYS_WINDOWS_ACL[] = { KB("repair_acl") };
static const struct key_spec KEYS_WINDOWS_APPS[] = { KB("uninstall_apps") };
static const struct key_spec KEYS_WINDOWS_FEATURES[] = { KB("disable_features") };
static const struct key_spec KEYS_WINDOWS_FIREWALL[] = {
    KB("disable_rules"), KI("min_log_size_kb", 0, 1048576),
    KI("log_dropped", 0, 1), KS("log_filename"),
};
static const struct key_spec KEYS_WINDOWS_GROUPS[] = { KB("manage_membership") };
static const struct key_spec KEYS_WINDOWS_MEDIA[] = { KL("allowlist"), KL("extensions") };
static const struct key_spec KEYS_WINDOWS_UPDATE[] = {
    KB("trigger_scan"), KI("max_days_since_scan", 0, 3650),
    KB("deep_scan"),
};
/* deep11 A-P1-1 同类全扫：以下段/键为间接 helper（win_*_expected_int /
 * load_ev_list_or / win_c_allowed_list）实际消费、此前不在键表，
 * strict 运行时与 pack 双双拒绝合法配置。 */
static const struct key_spec KEYS_WINDOWS_HOSTS[] = { KL("allowed_hosts") };
static const struct key_spec KEYS_WINDOWS_PROXY[] = { KL("allowed_proxies") };
static const struct key_spec KEYS_WINDOWS_SCREENLOCK[] = {
    KI("max_timeout_seconds", 0, 86400),
};
static const struct key_spec KEYS_WINDOWS_LSA[] = {
    KB("enable_ppl"), KI("use_logon_credential", 0, 1),
    KI("restrict_anonymous", 0, 2), KI("restrict_anonymous_sam", 0, 1),
};
static const struct key_spec KEYS_WINDOWS_SMB[] = { KB("require_signing") };
static const struct key_spec KEYS_WINDOWS_DEVICEGUARD[] = { KB("enable_credguard") };
static const struct key_spec KEYS_WINDOWS_USERRIGHTS[] = {
    KB("revoke_rights"), KB("auto_revoke_nonadmin"),
};
static const struct key_spec KEYS_WINDOWS_WINRM[] = { KB("harden") };
static const struct key_spec KEYS_WINDOWS_EXPLORER[] = {
    KI("no_drive_type_autorun", 0, 255),
};
static const struct key_spec KEYS_WINDOWS_SMARTSCREEN[] = {
    KI("enable_smartscreen", 0, 1), KS("shell_smartscreen_level"),
};
static const struct key_spec KEYS_WINDOWS_REMOTE[] = {
    KI("allow_unsolicited", 0, 1), KI("allow_to_get_help", 0, 1),
};
static const struct key_spec KEYS_WINDOWS_POWERSHELL[] = {
    KI("enable_module_logging", 0, 1),
    KI("enable_script_block_logging", 0, 1),
};
static const struct key_spec KEYS_WINDOWS_PRINT[] = {
    KI("restrict_driver_install", 0, 1),
    KI("no_warning_no_elevation_install", 0, 1),
    KI("no_warning_no_elevation_update", 0, 1),
};
static const struct key_spec KEYS_WINDOWS_EVENTLOG[] = {
    KI("min_maxsize_kb", 0, 1048576),
    KI("min_retention_seconds", 0, 31536000),
};
static const struct key_spec KEYS_WINDOWS_LOGON[] = {
    KI("require_legal_notice", 0, 1), KS("legal_notice_caption"),
    KS("legal_notice_text"), KI("dont_display_last_username", 0, 1),
    KI("disable_cad", 0, 1),
};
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
    KB("remove_wheel_members"),
};
static const struct key_spec KEYS_OVERRIDES[] = {
    KLI("dismissed"), KLI("excluded"), KLI("overridden"),
};
static const struct key_spec KEYS_FORENSICS[] = { KL("autorun") };
static const struct key_spec KEYS_LINUX_CONFIRM[] = {
    KB("confirm_accounts_fix"), KB("confirm_services_fix"),
    KB("confirm_permissions_fix"), KB("confirm_files_fix"),
    KB("confirm_network_fix"), KB("confirm_software_fix"),
    KB("confirm_persistence_fix"), KB("confirm_quarantine_fix"),
};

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
    SEC("windows.hosts", KEYS_WINDOWS_HOSTS),
    SEC("windows.proxy", KEYS_WINDOWS_PROXY),
    SEC("windows.screenlock", KEYS_WINDOWS_SCREENLOCK),
    SEC("windows.lsa", KEYS_WINDOWS_LSA),
    SEC("windows.smb", KEYS_WINDOWS_SMB),
    SEC("windows.deviceguard", KEYS_WINDOWS_DEVICEGUARD),
    SEC("windows.userrights", KEYS_WINDOWS_USERRIGHTS),
    SEC("windows.winrm", KEYS_WINDOWS_WINRM),
    SEC("windows.explorer", KEYS_WINDOWS_EXPLORER),
    SEC("windows.smartscreen", KEYS_WINDOWS_SMARTSCREEN),
    SEC("windows.remote", KEYS_WINDOWS_REMOTE),
    SEC("windows.powershell", KEYS_WINDOWS_POWERSHELL),
    SEC("windows.print", KEYS_WINDOWS_PRINT),
    SEC("windows.eventlog", KEYS_WINDOWS_EVENTLOG),
    SEC("windows.logon", KEYS_WINDOWS_LOGON),
    SEC("bsd.login", KEYS_BSD_LOGIN),
    SEC("bsd.ssh", KEYS_BSD_SSH),
    SEC("bsd.services", KEYS_BSD_SERVICES),
    SEC("bsd.sysctl", KEYS_BSD_SYSCTL),
    SEC("bsd.permissions", KEYS_BSD_PERMISSIONS),
    SEC("bsd.accounts", KEYS_BSD_ACCOUNTS),
    SEC("overrides", KEYS_OVERRIDES),
    SEC("forensics", KEYS_FORENSICS),
    SEC("linux.confirm", KEYS_LINUX_CONFIRM),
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
    "cp-mint", "cp-debian", "cp-win11", "cp-winsrv", "cp-server2022",
};

/* Guesser pattern id（[guesser] <id>.weight / <id>.enabled）。 */
static const char *const GUESSER_PATTERNS[] = {
    "recent_modified_file", "planted_files_cluster", "unauthorized_user",
    "malicious_media", "backdoor_persistence", "decoded_message",
    "browser_download",
};


/* ---- deep11 A-P2-4 自由形态键注册表 ----
 * EV 键表由消费方字面量对账生成（profile_expected_value 与各
 * expected 与 scenario-list helper 的 (check,key) 对 + 出厂模板
 * 声明）；未知 EV 键警告（拼写错误曾静默无-op），不拒绝——未来
 * 新 EV 键先于注册表落地时只警告不误杀。开放形态：sysctl 参数名、
 * permissions 路径、user_rights expected_holders.<Privilege>。 */
struct ev_spec { const char *check; const char *key; };
static const struct ev_spec EV_REGISTRY[] = {
    { "anon_access", "restrict_anonymous" },
    { "anon_access", "restrict_anonymous_sam" },
    { "asr_rules", "exempt_rules" },
    { "asr_rules", "expected_block_rules" },
    { "autoplay", "no_drive_type_autorun" },
    { "bitlocker_status", "exempt_volumes" },
    { "cinnamon_security", "max_idle_delay_seconds" },
    { "cinnamon_security", "max_lock_delay_seconds" },
    { "debian_apparmor_enforce", "min_enforce_ratio_pct" },
    { "debian_desktop_session_policy", "max_idle_minutes" },
    { "debian_desktop_session_policy", "max_lock_delay_seconds" },
    { "debian_desktop_session_policy", "max_lock_timeout_minutes" },
    { "debian_release_identity", "expected_codename" },
    { "debian_release_identity", "expected_release" },
    { "debian_security_sources", "security_suite" },
    { "defender_hardening", "expected_maps" },
    { "eventlog_retention", "min_maxsize_kb" },
    { "eventlog_retention", "min_retention_seconds" },
    { "firewall", "require_ufw" },
    { "firewall_logging", "log_dropped" },
    { "firewall_logging", "log_filename" },
    { "firewall_logging", "min_log_size_kb" },
    { "interactive_logon", "disable_cad" },
    { "interactive_logon", "dont_display_last_username" },
    { "interactive_logon", "legal_notice_caption" },
    { "interactive_logon", "legal_notice_text" },
    { "interactive_logon", "require_legal_notice" },
    { "kernel_modules", "cp_kernel" },
    { "lightdm_slick_security", "allow_autologin_user" },
    { "lightdm_slick_security", "allow_guest" },
    { "linux_av_status", "av" },
    { "linux_av_status", "max_sig_age_days" },
    { "linux_av_status", "required" },
    { "media_files", "cp_media" },
    { "mint_release_identity", "expected_release" },
    { "mint_release_identity", "expected_ubuntu_codename" },
    { "mintupdate_policy", "max_autorefresh_hours" },
    { "mintupdate_policy", "max_refresh_age_days" },
    { "mintupdate_policy", "max_refresh_hours" },
    { "pam_lockout", "faillock_authfail" },
    { "pam_lockout", "faillock_authsucc" },
    { "pam_lockout", "faillock_preauth" },
    { "pam_pwhistory", "remember" },
    { "pam_unix_hardening", "nullok" },
    { "passwd_policy", "PASS_MIN_DAYS" },
    { "passwd_policy", "login_defs_scope" },
    { "passwd_policy", "minlen" },
    { "permissions", "/etc/shadow" },
    { "print_hardening", "no_warning_no_elevation_install" },
    { "print_hardening", "no_warning_no_elevation_update" },
    { "print_hardening", "restrict_driver_install" },
    { "ps_logging", "enable_module_logging" },
    { "ps_logging", "enable_script_block_logging" },
    { "pwquality_config", "credit_severity" },
    { "pwquality_config", "minlen" },
    { "pwquality_config", "require_module" },
    { "remote_assist", "allow_to_get_help" },
    { "remote_assist", "allow_unsolicited" },
    { "remote_registry", "startup_type" },
    { "required_services", "required_services" },
    { "default_browser", "default_browser" },
    { "screen_lock", "desktop" },
    { "hosts", "allowed_hosts" },
    { "prohibited_software", "allowed_packages" },
    { "prohibited_software", "cp_purge" },
    { "persistence_cron", "cp_backdoor" },
    { "persistence_shell", "cp_backdoor" },
    { "persistence_systemd", "cp_destructive" },
    /* deep16 A-P1-8：cp_* 七键 + deny_services_extra 登记，消假警告 */
    { "persistence_systemd", "cp_accounts" },
    { "persistence_systemd", "cp_services" },
    { "persistence_systemd", "cp_permissions" },
    { "persistence_systemd", "cp_files" },
    { "persistence_systemd", "cp_network" },
    { "persistence_systemd", "cp_software" },
    { "persistence_systemd", "cp_persistence" },
    { "services_deny", "deny_services_extra" },
    { "services_deny", "cp_purge_services" },
    { "mta_local_only", "postfix_harden" },
    { "required_software", "required_software" },
    { "samba_shares", "allowed_shares" },
    { "samba_shares", "required_shares" },
    { "scenario_baseline", "expected_users" },
    { "smartscreen", "enable_smartscreen" },
    { "smartscreen", "shell_smartscreen_level" },
    { "sshd", "scope" },
    { "su_wheel_restriction", "mode" },
    { "svc_config", "PermitRootLogin" },
    { "svc_config", "scope" },
    { "svc_config", "apache_harden" },
    { "sysctl", "net.ipv4.ip_forward" },
    { "sysctl", "net.ipv4.tcp_rfc1337" },
    { "sysctl", "net.ipv4.tcp_syncookies" },
    { "sysctl", "kernel.randomize_va_space" },
    { "unattended_upgrades", "Unattended-Upgrade" },
    { "unattended_upgrades", "Update-Package-Lists" },
    { "uid0", "cp_remove" },
    { "user_password_age", "max_days" },
    { "user_password_age", "reset_last_change" },
    { "user_password_age", "min_days" },
    { "user_rights", "auto_revoke_nonadmin" },
    { "user_rights", "exempt_holders" },
    { "user_rights", "expected_holders.SeDebugPrivilege" },
    { "user_rights", "expected_holders.SeImpersonatePrivilege" },
    { "wdigest", "use_logon_credential" },
    { "win_server_cis_user_rights", "auto_revoke_nonadmin" },
    { "win_server_cis_user_rights", "exempt_holders" },
    { "win_account_password_state", "force_expire_aged" },
    { "win_account_password_state", "max_password_age_days" },
    { "win_browser_policies", "allowed_extensions" },
    { "win_browser_policies", "expected_default_browser" },
    { "win_browser_policies", "prohibited_extensions" },
    { "win_defender_exclusions", "confirm_remove_exclusions" },
    { "win_defender_exclusions", "exclusion_allowlist" },
    { "win_file_acl", "allowed_everyone_paths" },
    { "win_file_acl", "repair_paths" },
    { "win_firewall_rules", "allowed_rules" },
    { "win_firewall_rules", "prohibited_rules" },
    { "win_group_membership", "expected_backup_operators" },
    { "win_group_membership", "expected_power_users" },
    { "win_group_membership", "expected_remote_desktop_users" },
    { "win_hosts_hijack", "allowed_hosts" },
    { "win_ifeo_hijack", "allowed_appinit_dlls" },
    { "win_ifeo_hijack", "allowed_debuggers" },
    { "win_installed_apps", "prohibited_apps" },
    { "win_installed_apps", "required_apps" },
    { "win_media_files", "allowed_paths" },
    { "win_optional_features", "prohibited_features" },
    { "win_optional_features", "required_features" },
    { "win_process_listeners", "allowed_listeners" },
    { "win_proxy_hosts_policy", "allowed_dns_servers" },
    { "win_proxy_hosts_policy", "allowed_proxies" },
    { "win_required_services", "required_services" },
    { "win_required_software", "required_software" },
    { "win_scenario_baseline", "admins" },
    { "win_scenario_baseline", "authorized_users" },
    { "win_scenario_baseline", "prohibited_items" },
    { "win_scenario_baseline", "rdp_requirement" },
    { "win_scenario_baseline", "required_services" },
    { "win_scenario_baseline", "required_shares" },
    { "win_scenario_baseline", "required_software" },
    { "win_screen_lock", "max_timeout_seconds" },
    { "win_server_role_baseline", "prohibited_roles" },
    { "win_server_role_baseline", "required_roles" },
    { "win_server_role_hardening", "allowed_app_pools" },
    { "win_server_role_hardening", "allowed_iis_sites" },
    { "win_scenario_baseline", "cp_destructive" },
    { "win_server_dc_policy", "confirm_dc_policy_fix" },
    { "win_server_dc_policy", "max_password_age_days" },
    { "win_server_dc_policy", "min_password_length" },
    { "win_server_dc_policy", "password_history" },
    { "win_server_domain_users", "confirm_domain_user_fix" },
    { "win_server_ldap_hardening", "confirm_ldap_fix" },
    { "win_server_priv_groups", "confirm_priv_group_fix" },
    { "win_service_baseline", "allowed_services" },
    { "win_service_baseline", "prohibited_services" },
    { "win_windows_update_scan", "max_days_since_last_scan" },
    { "winrm_hardening", "exempt_listeners" },
};

int schema_ev_known(const char *check, const char *key)
{
    if (!check || !key) return 0;
    if (strcmp(check, "sysctl") == 0)
        return strchr(key, '.') != NULL; /* 内核参数名 */
    if (strcmp(check, "permissions") == 0)
        return key[0] == '/'; /* 文件路径 */
    if (strcmp(check, "user_rights") == 0 &&
        strncmp(key, "expected_holders.", 17) == 0 && key[17])
        return 1;
    for (size_t i = 0; i < sizeof(EV_REGISTRY) / sizeof(EV_REGISTRY[0]); i++)
        if (strcmp(EV_REGISTRY[i].check, check) == 0 &&
            strcmp(EV_REGISTRY[i].key, key) == 0)
            return 1;
    return 0;
}

/* 数值型 EV 键：非空值须为严格整数（旧消费方多处接受数字前缀/
 * 溢出饱和，minlen=12abc 曾静默按 12 或缺省处理）。 */
static int ev_key_is_numeric(const char *key)
{
    static const char *const keys[] = {
        "minlen", "remember", "PASS_MIN_DAYS", "max_days", "max_password_age_days",
        "max_timeout_seconds", "max_days_since_last_scan",
        "expected_maps", "startup_type", "restrict_anonymous",
        "restrict_anonymous_sam", "use_logon_credential",
        "no_drive_type_autorun", "enable_smartscreen",
        "allow_unsolicited", "allow_to_get_help",
        "enable_module_logging", "enable_script_block_logging",
        "restrict_driver_install", "no_warning_no_elevation_install",
        "no_warning_no_elevation_update", "min_log_size_kb",
        "log_dropped", "min_maxsize_kb", "min_retention_seconds",
        "require_legal_notice", "dont_display_last_username",
        "disable_cad", "max_sig_age_days", "min_enforce_ratio_pct",
        "max_idle_minutes", "max_lock_delay_seconds",
        "max_lock_timeout_minutes", "max_idle_delay_seconds",
        "max_autorefresh_hours", "max_refresh_hours",
        "max_refresh_age_days", "Update-Package-Lists",
        "Unattended-Upgrade", NULL
    };
    for (int i = 0; keys[i]; i++)
        if (strcmp(key, keys[i]) == 0) return 1;
    return 0;
}

static int ev_key_is_bool(const char *key)
{
    static const char *const keys[] = {
        "require_ufw", "confirm_remove_exclusions", "cp_kernel",
        "cp_media", "required", "cp_backdoor", "cp_purge",
        "cp_purge_services", "postfix_harden", "apache_harden",
        "cp_destructive", "cp_accounts", "cp_services",
        "cp_permissions", "cp_files", "cp_network", "cp_software",
        "cp_persistence", "reset_last_change", "cp_remove",
        "require_module", NULL
    };
    for (int i = 0; keys[i]; i++)
        if (strcmp(key, keys[i]) == 0) return 1;
    return 0;
}

/* [scenario] 已知键（消费方对账：baseline 两表 + 各 scenario-list
 * helper 字面量 + required/prohibited 角色/功能/应用等）。未知键
 * 警告，拼写错误不再静默无-op。 */
/* 编辑距离（scenario 键拼写近似判定，键长有限全表 DP）。 */
static int schema_edit_distance(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la > 64 || lb > 64) return 100;
    int prev[65], cur[65];
    for (size_t j = 0; j <= lb; j++) prev[j] = (int)j;
    for (size_t i = 1; i <= la; i++) {
        cur[0] = (int)i;
        for (size_t j = 1; j <= lb; j++) {
            int cost = a[i - 1] == b[j - 1] ? 0 : 1;
            int d = prev[j] + 1;
            if (cur[j - 1] + 1 < d) d = cur[j - 1] + 1;
            if (prev[j - 1] + cost < d) d = prev[j - 1] + cost;
            cur[j] = d;
        }
        memcpy(prev, cur, (lb + 1) * sizeof(int));
    }
    return prev[lb];
}

static const char *const SCENARIO_KEYS[] = {
    "authorized_users", "admins", "required_services",
    "required_software", "prohibited_items", "remote_access",
    /* deep13 A：账户/scenario 驱动组任务与弱密码声明（checks.c/v1 消费） */
    "required_group_members", "required_groups", "weak_password_users",
    "root_authorized_keys",
    "required_shares", "rdp_requirement", "required_roles",
    "prohibited_roles", "required_features", "prohibited_features",
    "required_apps", "prohibited_apps", "allowed_services",
    "prohibited_services", "allowed_listeners", "allowed_everyone_paths",
    "repair_paths", "allowed_rules", "prohibited_rules",
    "allowed_extensions", "prohibited_extensions",
    "expected_default_browser", "expected_remote_desktop_users",
    "expected_backup_operators", "expected_power_users",
    /* deep33 A-P2-14：其余六个特权组期望成员键真登记，
     * 与 win_a_group_baseline_key 一一对应，不再误报未知键。 */
    "expected_account_operators", "expected_server_operators",
    "expected_print_operators",
    "expected_network_configuration_operators",
    "expected_hyperv_administrators",
    "expected_remote_management_users",
    "exempt_holders", "expected_block_rules", "exempt_rules",
    "exempt_volumes", "exempt_listeners", "allowed_debuggers",
    "allowed_appinit_dlls", "allowed_proxies", "allowed_dns_servers",
    "allowed_hosts", "allowed_shares", "allowed_paths",
    "exclusion_allowlist",
    "media_exempt_paths",
    "allowed_app_pools", "allowed_iis_sites",
    /* deep16 A-P1-3/A-P1-6：老化同意通道 + operator_user 真读 */
    "operator_user", "reset_last_change", "reset_last_change_users",
    /* deep21 P2-6：Postfix mta_local_only 豁免三键真消费
     * （checks_v2s.c），旧表缺登记误报未知键、操作员删声明
     * 会把邮件服务器改成本地收信。 */
    "allow_network", "external_mail", "mail_server",
    /* deep26 A-P1-6：必需 cron/at 用户声明（cron_at_permissions 消费） */
    "required_cron_users", "required_at_users",
    /* deep31 A-P2-9：LightDM guest/autologin scenario 通道
     * （checks_mint.c lightdm 消费，覆盖画像 EV 预声明） */
    "allow_autologin_user", "allow_guest",
    NULL
};

/* [linux.ssh] sshd_<Param> 已知参数（与 checks_v1 SSHD_PARAMS 同表）。 */
static const char *const SSHD_PARAM_NAMES[] = {
    "PermitRootLogin", "PasswordAuthentication",
    "KbdInteractiveAuthentication", "PermitEmptyPasswords",
    "X11Forwarding", "MaxAuthTries", "ClientAliveInterval",
    "ClientAliveCountMax", "AllowTcpForwarding",
    "HostbasedAuthentication", "IgnoreRhosts", "LoginGraceTime",
    "PermitUserEnvironment", "AllowAgentForwarding", "UsePAM",
    "UseDNS", "PermitTunnel", "GatewayPorts", "PrintMotd",
    "StrictModes", "GSSAPIAuthentication", "KerberosAuthentication",
    "LogLevel", "MaxStartups", "TCPKeepAlive", "MaxSessions",
    "Banner", "AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups",
    NULL
};

/* 画像名合法性（deep11 A-P2-6）：[A-Za-z0-9_-]+ 且不得为 none
 * （none 是 inherits 无父哨兵，同名画像永远无法被引用）。 */
int schema_profile_name_valid(const char *name)
{
    if (!name || !*name) return 0;
    if (strcmp(name, "none") == 0) return 0;
    for (const char *p = name; *p; p++) {
        int ok = (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
                 (*p >= '0' && *p <= '9') || *p == '_' || *p == '-';
        if (!ok) return 0;
    }
    return 1;
}

/* ---- 列表切分（空格/逗号分隔，与 cfg_get_list 同口径） ---- */

static void split_list(const char *v, char ***out, int *n_out)
{
    char *copy, *p;
    struct strvec sv = { 0 };
    *out = NULL;
    *n_out = 0;
    if (!v) return;
    /* deep25 B-P1-8：含逗号时只按逗号切分（保留含空格的
     * Windows 人名/组名 "John Smith"/"DOMAIN\\Domain Admins"），
     * 无逗号保留空白切分兼容 Linux 清单。 */
    if (strchr(v, ',')) {
        const char *p2 = v;
        for (;;) {
            while (*p2 == ' ' || *p2 == '\t') p2++;
            /* deep43 A-P2-14: quoted item keeps commas */
            if (*p2 == '"' || *p2 == '\'') {
                /* deep44 A-11 unified grammar */
                char q = *p2++;
                const char *e = p2;
                while (*e && !(*e == q &&
                       (q == '"' || e[1] == '\0' || e[1] == ',' ||
                        e[1] == ' ' || e[1] == '\t')))
                    e++;
                if (e > p2)
                    sv_push(&sv, xstrndup(p2, (size_t)(e - p2)));
                p2 = *e ? e + 1 : e;
                /* cz：闭引号后 junk 丢弃到逗号（逗号模式下
                 * 本段剩余含空格也属 junk），不变独立项 */
                if (*p2 && *p2 != ' ' && *p2 != '\t' && *p2 != ',')
                    while (*p2 && *p2 != ',') p2++;
                while (*p2 == ' ' || *p2 == '\t' || *p2 == ',') p2++;
                if (!*p2) break;
                continue;
            }
            const char *comma = strchr(p2, ',');
            size_t len = comma ? (size_t)(comma - p2) : strlen(p2);
            char *tok = xstrndup(p2, len);
            char *tr = trim(tok);
            if (*tr) sv_push_dup(&sv, tr);
            free(tok);
            if (!comma) break;
            p2 = comma + 1;
        }
        *out = sv.v;
        *n_out = (int)sv.n;
        return;
    }
    /* deep44 A-11: single quoted item without comma is
     * one token ("John Smith"), not whitespace-split */
    {
        const char *p2 = v;
        while (*p2 == ' ' || *p2 == '\t') p2++;
        if (*p2 == '"' || *p2 == '\'') {
            char q = *p2++;
            const char *e = p2;
            while (*e && !(*e == q &&
                   (q == '"' || e[1] == '\0' || e[1] == ',' ||
                    e[1] == ' ' || e[1] == '\t')))
                e++;
            if (e > p2)
                sv_push(&sv, xstrndup(p2, (size_t)(e - p2)));
            p2 = *e ? e + 1 : e;
            /* cz：首项闭引号后 junk 同样丢弃 */
            if (*p2 && *p2 != ' ' && *p2 != '\t' && *p2 != ',')
                while (*p2 && *p2 != ' ' && *p2 != '\t' && *p2 != ',') p2++;
            while (*p2) {
                while (*p2 == ' ' || *p2 == '\t' || *p2 == ',') p2++;
                if (!*p2) break;
                if (*p2 == '"' || *p2 == '\'') {
                    /* cz：第二起引号项与首项同 A-11 语法
                     * （单引号闭合须后随分隔符，O'Brien 不截断） */
                    char q2 = *p2++;
                    const char *e2 = p2;
                    while (*e2 && !(*e2 == q2 &&
                           (q2 == '"' || e2[1] == '\0' || e2[1] == ',' ||
                            e2[1] == ' ' || e2[1] == '\t')))
                        e2++;
                    if (e2 > p2) sv_push(&sv, xstrndup(p2, (size_t)(e2 - p2)));
                    p2 = *e2 ? e2 + 1 : e2;
                    if (*p2 && *p2 != ' ' && *p2 != '\t' && *p2 != ',')
                        while (*p2 && *p2 != ' ' && *p2 != '\t' && *p2 != ',') p2++;
                } else {
                    const char *st = p2;
                    while (*p2 && *p2 != ' ' && *p2 != '\t' && *p2 != ',') p2++;
                    sv_push(&sv, xstrndup(st, (size_t)(p2 - st)));
                }
            }
            *out = sv.v;
            *n_out = (int)sv.n;
            return;
        }
    }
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


/* ---- deep22 scenario 值校验（P1-1/P1-3/P2-3/P2-4/P2-11） ---- */

static int key_in_list(const char *const *list, const char *key)
{
    for (int i = 0; list[i]; i++)
        if (strcmp(list[i], key) == 0) return 1;
    return 0;
}

/* 占位词（none 类）：写了等于没声明，不得开删除/摘组门。 */
static int scenario_placeholder_token(const char *tok)
{
    static const char *const ph[] = {
        "none", "null", "na", "n/a", "n-a", "-", "*", "unknown",
        "tbd", "placeholder", NULL
    };
    for (int i = 0; ph[i]; i++)
        if (str_eq_ci(tok, ph[i])) return 1;
    return 0;
}

/* 账户/组标识符校验（safe_ident 类，分平台放宽 Windows 形态：
 * DOMAIN\user、user@domain、机器账户尾 $ 均合法；-、../root、
 * $(id)、alice;id、*、none 类占位非法）。 */
static int scenario_ident_valid(const char *tok)
{
    if (!tok || !*tok || strlen(tok) > 128) return 0;
    if (scenario_placeholder_token(tok)) return 0;
    if (strstr(tok, "..")) return 0;
    unsigned char c0 = (unsigned char)tok[0];
    /* deep44 A-11: non-ASCII (UTF-8) names are valid */
    if (!isalnum(c0) && c0 != '_' && c0 < 0x80) return 0;
    int nslash = 0, nat = 0;
    for (const char *p = tok; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c >= 0x80 || c == '.' || c == '_' ||
            c == '-' || c == '$' || c == '\'' || c == '(' ||
            c == ')')
            continue;
        /* deep25 B-P1-8：Windows 显示名含单空格（John Smith） */
        if (c == ' ' && p[1] && p[1] != ' ') continue;
        if (c == '\\') { nslash++; continue; }
        if (c == '@') { nat++; continue; }
        return 0;
    }
    if (nslash > 1 || nat > 1) return 0;
    size_t L = strlen(tok);
    if (tok[L - 1] == '\\' || tok[L - 1] == '@') return 0;
    return 1;
}

/* 服务名归一（与 checks_m2 ccs_svc_canonical 同表同口径的本地
 * 副本：schema 在 core 层不依赖 vendor/linux；改别名表须两边
 * 同步，deep22 P2-3）。输出小写规范名。 */
static void svc_canon_schema(const char *name, char *buf, size_t bufsz)
{
    static const struct { const char *alias, *canon; } A[] = {
        {"ftp", "vsftpd"}, {"ftp-server", "vsftpd"},
        {"apache", "apache2"}, {"httpd", "apache2"},
        {"dns", "bind9"}, {"named", "bind9"}, {"bind", "bind9"},
        {"dhcp", "isc-dhcp-server"}, {"dhcpd", "isc-dhcp-server"},
        {"mail", "postfix"}, {"smtp", "postfix"}, {"mail-server", "postfix"},
        {"sshd", "ssh"}, {"openssh", "ssh"}, {"openssh-server", "ssh"},
        {"ssh-server", "ssh"},
        {"gdm", "gdm3"}, {"nfs", "nfs-server"}, {"ldap", "slapd"},
        {"snmp", "snmpd"}, {"tftp", "tftpd-hpa"}, {"samba", "smbd"},
        {"web-server", "apache2"},
        {"nfs-kernel-server", "nfs-server"}, {"telnetd", "telnet"},
        {"inetutils-telnetd", "telnet"}, {NULL, NULL}
    };
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", name ? name : "");
    for (char *p = tmp; *p; p++) *p = (char)tolower((unsigned char)*p);
    static const char *const suffixes[] = {
        ".service", ".socket", ".timer", ".path", NULL };
    for (int i = 0; suffixes[i]; i++) {
        size_t tl = strlen(tmp), sl = strlen(suffixes[i]);
        if (tl > sl && strcmp(tmp + tl - sl, suffixes[i]) == 0) {
            tmp[tl - sl] = '\0';
            break;
        }
    }
    char *at = strchr(tmp, '@');
    if (at && at != tmp) *at = '\0';
    for (int i = 0; A[i].alias; i++)
        if (strcmp(tmp, A[i].alias) == 0) {
            snprintf(buf, bufsz, "%s", A[i].canon);
            return;
        }
    snprintf(buf, bufsz, "%s", tmp);
}

/* EV 清单读取：merged store 的 [profile.effective] 优先，
 * pack 单文件校验时回落原始 [checks.<id>] expected_values 段。 */
static char **ev_tokens(const char *check, const char *key, int *n_out)
{
    char kbuf[256], sbuf[160];
    snprintf(kbuf, sizeof(kbuf), "checks.%s.expected_values.%s", check, key);
    const char *v = cfg_get("profile.effective", kbuf);
    if (!v || !*v) {
        /* pack 单文件：EV 写在 [profiles.<name>] 段内同名键 */
        for (int i = 0; i < cfg_entry_count() && (!v || !*v); i++)
            if (strncmp(cfg_entry_section(i), "profiles.", 9) == 0 &&
                strcmp(cfg_entry_key(i), kbuf) == 0)
                v = cfg_entry_value(i);
    }
    if (!v || !*v) {
        snprintf(sbuf, sizeof(sbuf), "checks.%s", check);
        snprintf(kbuf, sizeof(kbuf), "expected_values.%s", key);
        v = cfg_get(sbuf, kbuf);
    }
    char **out = NULL;
    split_list(v, &out, n_out);
    return out;
}

static void free_tokens(char **v, int n)
{
    for (int i = 0; i < n; i++) free(v[i]);
    free(v);
}

/* [scenario] 已知键值校验。布尔键由调用方既有逻辑处理。 */
static void validate_scenario_value(const char *key, const char *value)
{
    static const char *const bool_keys[] = {
        "reset_last_change", "allow_network", "external_mail",
        "mail_server", "allow_guest", NULL
    };
    if (key_in_list(bool_keys, key)) return;
    char **tok = NULL;
    int n = 0;
    split_list(value, &tok, &n);
    /* deep22 P1-1：纯逗号/引号逗号等切分后 0 项 = 未声明，
     * 原文非空时明示（collector 成对门同判，防占位绕过）。 */
    if (n == 0) {
        if (value && *value)
            schema_warn("scenario", key,
                        "值 \"%s\" 切分后 0 项（纯分隔符/占位），"
                        "按未声明处理，请补真实声明或删掉整行", value);
        free_tokens(tok, n);
        return;
    }
    /* deep22 P2-11：超长单项/超大清单警告（截断成另一名字、
     * O(n^2) 交叉比对拖慢 scan 的自伤面）。 */
    if (n > 512)
        schema_warn("scenario", key,
                    "清单 %d 项过大（>512），交叉校验与 scan 将显著变慢，"
                    "请核对是否误粘贴", n);
    for (int i = 0; i < n; i++)
        if (strlen(tok[i]) > 128) {
            schema_warn("scenario", key,
                        "单项过长（%llu 字符 >128）：%.40s…，消费方缓冲"
                        "截断可能变成另一名字，请核对", (unsigned long long)strlen(tok[i]), tok[i]);
            break;
        }
    /* deep22 P1-3：账户类键标识符校验，非法整单拒绝（不开
     * 删除/摘组门；消费侧 declared_trusted 同判兜底 warn 模式）。 */
    static const char *const account_keys[] = {
        "authorized_users", "admins", "weak_password_users",
        "reset_last_change_users", "required_groups",
        "expected_remote_desktop_users", "expected_backup_operators",
        "expected_power_users", "expected_account_operators",
        "expected_server_operators", "expected_print_operators",
        "expected_network_configuration_operators",
        "expected_hyperv_administrators",
        "expected_remote_management_users", "exempt_holders", NULL
    };
    if (key_in_list(account_keys, key)) {
        for (int i = 0; i < n; i++)
            if (!scenario_ident_valid(tok[i]))
                schema_err("scenario", key,
                           "非法标识符 \"%s\"（占位/笔误名单不开删除/摘组门，"
                           "整单拒绝；请对照 ReadMe 写真实账户/组名）", tok[i]);
    } else if (strcmp(key, "required_group_members") == 0) {
        for (int i = 0; i < n; i++) {
            const char *colon = strchr(tok[i], ':');
            if (!colon || colon == tok[i] || !colon[1]) {
                schema_err("scenario", key,
                           "条目 \"%s\" 不是 user:group 形态，整单拒绝", tok[i]);
                continue;
            }
            char user[160];
            size_t ul = (size_t)(colon - tok[i]);
            if (ul >= sizeof(user)) ul = sizeof(user) - 1;
            memcpy(user, tok[i], ul);
            user[ul] = '\0';
            if (!scenario_ident_valid(user) ||
                !scenario_ident_valid(colon + 1))
                schema_err("scenario", key,
                           "条目 \"%s\" 的 user/group 含非法标识符，整单拒绝",
                           tok[i]);
        }
    } else if (strcmp(key, "operator_user") == 0) {
        /* deep43 A-P2-4: multi-value operator_user is an
         * error (was warn+take-first: second operator
         * silently unprotected); UPN local part is the
         * operator identity */
        if (n > 1)
            schema_err("scenario", key,
                       "operator_user 是单值键，写了 %d 项（\"%s\" 等），"
                       "整单拒绝；请只写一个操作用户", n, tok[0]);
        {
            char local[160];
            const char *at = strchr(tok[0], '@');
            const char *bs = strrchr(tok[0], '\\');
            const char *lp = bs ? bs + 1 : tok[0];
            size_t ll = at && at > lp ? (size_t)(at - lp)
                                      : strlen(lp);
            if (ll >= sizeof(local)) ll = sizeof(local) - 1;
            memcpy(local, lp, ll);
            local[ll] = '\0';
            if (!scenario_ident_valid(tok[0]) ||
                strcmp(local, "root") == 0)
                schema_err("scenario", key,
                           "operator_user \"%s\" 非法（须为非 root 真实操作用户），"
                           "整单拒绝", tok[0]);
        }
    } else if (strcmp(key, "allow_autologin_user") == 0) {
        if (n > 1)
            schema_err("scenario", key,
                       "allow_autologin_user 是单值键，写了 %d 项，整单拒绝", n);
        if (!scenario_ident_valid(tok[0]))
            schema_err("scenario", key,
                       "allow_autologin_user \"%s\" 非法标识符，整单拒绝", tok[0]);
    } else if (strcmp(key, "root_authorized_keys") == 0) {
        /* deep22 P2-4：枚举校验（exempted/yes 旧口径静默不豁免） */
        static const char *const ok_vals[] = {
            "exempt", "allow", "true", "deny", "false", NULL
        };
        for (int i = 0; i < n; i++) {
            int ok = 0;
            for (int j = 0; ok_vals[j]; j++)
                if (str_eq_ci(tok[i], ok_vals[j])) ok = 1;
            if (!ok)
                schema_err("scenario", key,
                           "root_authorized_keys 值 \"%s\" 无法识别"
                           "（合法值 exempt/allow/true=豁免，deny/false=不豁免），"
                           "整单拒绝", tok[i]);
        }
    } else if (strcmp(key, "expected_default_browser") == 0) {
        if (n > 1)
            schema_warn("scenario", key,
                        "expected_default_browser 是单值键，写了 %d 项将整体"
                        "匹配失败，请只写一个浏览器名/ProgId", n);
        if (strchr(tok[0], '/') || strchr(tok[0], '\\'))
            schema_warn("scenario", key,
                        "expected_default_browser \"%s\" 是路径形态，消费方按"
                        "浏览器名/ProgId 匹配，路径将不生效", tok[0]);
        /* deep31 A-P1-2：.desktop 后缀消费方归一剥离，不再
         * 静默匹配失败（写 chromium.desktop 与 chromium 等价）。 */
    } else if (strcmp(key, "rdp_requirement") == 0) {
        static const char *const ok_vals[] = {
            "enabled", "enable", "allow", "allowed", "required",
            "yes", "on", "1", "disabled", "disable", "deny",
            "denied", "no", "off", "0", NULL
        };
        int ok = 0;
        for (int j = 0; ok_vals[j]; j++)
            if (str_eq_ci(tok[0], ok_vals[j])) ok = 1;
        if (!ok)
            schema_warn("scenario", key,
                        "rdp_requirement 首项 \"%s\" 无法识别"
                        "（合法值 enabled/disabled），消费方按要求禁用判定",
                        tok[0]);
    }
    /* deep22 P2-3：包名/共享名大小写敏感面明示（Wireshark、
     * Data 类写法静默不生效、基线仍 PASS 的旧口径）。 */
    if (strcmp(key, "prohibited_items") == 0 ||
        strcmp(key, "required_software") == 0) {
        for (int i = 0; i < n; i++) {
            int upper = 0;
            for (const char *p = tok[i]; *p; p++)
                if (*p >= 'A' && *p <= 'Z') upper = 1;
            if (upper) {
                schema_warn("scenario", key,
                            "条目 \"%s\" 含大写字母：dpkg 包名全小写且精确"
                            "匹配，此条目在 Linux 不生效，请改小写", tok[i]);
                break;
            }
        }
    }
    if (strcmp(key, "required_shares") == 0 ||
        strcmp(key, "allowed_shares") == 0) {
        for (int i = 0; i < n; i++) {
            int upper = 0;
            for (const char *p = tok[i]; *p; p++)
                if (*p >= 'A' && *p <= 'Z') upper = 1;
            if (upper) {
                schema_warn("scenario", key,
                            "共享名 \"%s\" 含大写字母：与 smb.conf/实际共享名"
                            "大小写不一致时精确匹配不生效，请核对原文大小写",
                            tok[i]);
                break;
            }
        }
    }
    free_tokens(tok, n);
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
        if (!schema_profile_name_valid(name)) return -2;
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
    if (end == p || idx < 0 || idx > 255) return -1; /* deep11 A-P2-1/2：与 profile.c 同上限 255 */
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


/* BSD 列表元素校验（deep11 C-P2-7）：坏值不得直达 fix
 *（chmod 0、选项注入用户名、怪 sysctl 键等）。 */
static int bsd_elem_username(const char *s)
{
    if (!*s || strlen(s) > 32) return 0;
    if (!((s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) return 0;
    for (size_t i = 1; s[i]; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-')) return 0;
    }
    return 1;
}
static int bsd_elem_service(const char *s)
{
    if (!*s || strlen(s) > 64 || !isalnum((unsigned char)s[0])) return 0;
    if (strstr(s, "..")) return 0;
    for (size_t i = 1; s[i]; i++) {
        char c = s[i];
        if (!isalnum((unsigned char)c) && c != '_' && c != '-' && c != '.')
            return 0;
    }
    return 1;
}
static void validate_bsd_list(const char *section, const char *key,
                              const char *value)
{
    char **list = NULL;
    int n = 0;
    split_list(value, &list, &n);
    for (int i = 0; i < n; i++) {
        const char *e = list[i];
        int ok = 1;
        const char *what = "";
        if (strcmp(key, "expected_users") == 0 ||
            strcmp(key, "wheel_members") == 0) {
            ok = bsd_elem_username(e);
            what = "用户名须为 [a-z_][a-z0-9_-]*";
        } else if (strcmp(key, "deny_services") == 0 ||
                   strcmp(key, "business_allowlist") == 0) {
            ok = bsd_elem_service(e);
            what = "服务名形态非法";
        } else if (strcmp(key, "file_modes") == 0) {
            const char *colon = strrchr(e, ':');
            ok = colon && colon != e && e[0] == '/' && !strstr(e, "/../");
            if (ok) {
                const char *ms = colon + 1;
                size_t ml = strlen(ms);
                ok = ml >= 3 && ml <= 4;
                for (size_t k = 0; k < ml && ok; k++)
                    if (ms[k] < '0' || ms[k] > '7') ok = 0;
                if (ok) {
                    unsigned mode = (unsigned)strtoul(ms, NULL, 8);
                    if (mode == 0 || mode > 0777) ok = 0;
                }
            }
            what = "file_modes 须为 /abs/path:0NNN（mode 1..0777）";
        } else if (strcmp(key, "params") == 0) {
            const char *eq = strchr(e, '=');
            ok = eq && eq != e && eq[1] != '\0';
            if (ok) {
                for (const char *c = e; c < eq && ok; c++)
                    if (!((*c >= 'a' && *c <= 'z') ||
                          (*c >= '0' && *c <= '9') || *c == '.' || *c == '_'))
                        ok = 0;
            }
            what = "sysctl params 须为 key=value（key 为小写点分名）";
        } else if (strcmp(key, "authorized_keys_whitelist") == 0) {
            const char *b = e;
            if (strncmp(b, "MD5:", 4) == 0) b += 4;
            ok = strlen(b) >= 8;
            for (size_t k = 0; b[k] && ok; k++) {
                char c = b[k];
                if (!isalnum((unsigned char)c) && c != '+' && c != '/' &&
                    c != '=' && c != ':') ok = 0;
            }
            what = "白名单条目须为完整 key blob 或 MD5 指纹";
        } else {
            continue;
        }
        if (!ok)
            schema_err(section, key, "列表元素非法：%s（%s）", e, what);
    }
    cfg_free_list(list, n);
}

static void validate_value_typed(const char *section, const char *key,
                                 const struct key_spec *spec, const char *value)
{
    int i;
    if (!spec || spec->type == K_STR) return;
    if (spec->type == K_LIST) {
        if (strncmp(section, "bsd.", 4) == 0)
            validate_bsd_list(section, key, value);
        return;
    }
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
        if (!*value) return; /* 空值 = 未声明（与 EV 空声明同口径） */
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
            const char *evkey = dot + 17;
            if (!*evkey)
                return -1;
            /* deep11 A-P2-4：未知 EV 键警告（拼写静默无-op 的防线）；
             * 已知数值/布尔 EV 的坏值拒绝。空值 = 未声明，放行。 */
            if (!schema_ev_known(id, evkey))
                schema_warn(section, key,
                            "未知 expected_values 键 %s（检查项 %s 无此消费键，"
                            "拼写错误将静默无效）", evkey, id);
            else if (*value && ev_key_is_numeric(evkey)) {
                long v = 0;
                if (parse_int_strict(value, &v) != 0)
                    schema_err(section, key,
                               "expected_values.%s 须为严格整数：%s", evkey, value);
            } else if (*value && ev_key_is_bool(evkey)) {
                int b = 0;
                if (parse_bool_strict(value, &b) != 0)
                    schema_err(section, key,
                               "expected_values.%s 须为布尔值：%s", evkey, value);
            } else if (*value && strcmp(id, "sysctl") == 0) {
                long v = 0;
                if (parse_int_strict(value, &v) != 0)
                    schema_err(section, key,
                               "sysctl 期望值须为严格整数：%s", value);
            } else if (*value && strcmp(id, "permissions") == 0 &&
                       !is_octal_mask(value)) {
                schema_err(section, key,
                           "permissions 期望值须为八进制模式：%s", value);
            }
            return 0;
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
            if (parse_int_strict(value, &v) != 0 || v < 0 || v > 255)
                schema_err(section, key, "expect_exit 须为 0..255 整数：%s", value);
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
        /* deep11 A-P2-4：顶层 difficulty 无消费方（难度由
         * check_difficulty 硬编码表决定），手写静默无效，拒绝。 */
        schema_err(section, key,
                   "顶层 [checks.<id>] difficulty 无消费方（难度由内置表决定），"
                   "请删除");
        return 0;
    }
    if (strncmp(key, "expected_values.", 16) == 0) {
        if (!key[16])
            return -1;
        schema_err(section, key,
                   "顶层 [checks.<id>] expected_values 无消费方"
                   "（EV 只读 profile 内 checks.<id>.expected_values.*），请移入画像段");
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
            /* deep11 A-P2-2：与运行时 fix_tier.c 同口径，只认 0|1
             *（true 曾 pack 放行、运行时拒绝加载）。 */
            if (strcmp(value, "0") != 0 && strcmp(value, "1") != 0)
                schema_err(section, key, "fix_enabled 须为 0|1：%s", value);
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
static int cmp_strp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static char **collect_profiles(int *n_out)
{
    /* deep11 A-P2-1：收集后排序去重，替代逐个线性查找。 */
    int nent = cfg_entry_count(), i, n = 0, w = 0;
    char **names = NULL;
    *n_out = 0;
    for (i = 0; i < nent; i++) {
        const char *section = cfg_entry_section(i);
        char name[256];
        if (classify_section(section, name, sizeof(name)) != 1) continue;
        names = xrealloc(names, (size_t)(n + 1) * sizeof(char *));
        names[n++] = xstrdup(name);
    }
    if (n > 1) qsort(names, (size_t)n, sizeof(char *), cmp_strp);
    for (i = 0; i < n; i++) {
        if (w > 0 && strcmp(names[w - 1], names[i]) == 0) { free(names[i]); continue; }
        names[w++] = names[i];
    }
    *n_out = w;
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
            if (depth >= 63) {
                /* deep11 A-P2-1：继承链深度上限 64（与 zip 回落同口径），
                 * 超深链曾使 resolve 二次克隆长时间挂起。 */
                schema_err("profiles", "inherits",
                           "继承链过深（>64）：%s 起", names[i]);
                break;
            }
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
    const char *target_kind;   /* on_command/on_file/fact */
    const char *target;
    const char *expect;
    const char *expect_regex;
    const char *expect_contains;
    const char *exists;
    unsigned match_bits;       /* 2/4/8/16/32 与 profile.c 同 */
};

/* deep11 A-P2-3：detect 语义校验（与 detect.c 求值口径对齐）：
 * on_command 白名单、正则可编译、fact 键格式、期望非空、
 * exists=false 与 expect_regex 矛盾、匹配键与目标类型相符。
 * 旧实现只查键形，坏 detect pack 放行、运行时静默回落 generic。 */
static int detect_cmd_whitelisted(const char *target)
{
    char *copy = xstrdup(target);
    char *argv[34];
    int argc = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, " \t", &save); tok && argc < 34;
         tok = strtok_r(NULL, " \t", &save))
        argv[argc++] = tok;
    int ok = 0;
    if (argc == 3 && strcmp(argv[0], "cmd") == 0 &&
        strcmp(argv[1], "/c") == 0 && strcmp(argv[2], "ver") == 0)
        ok = 1;
    else if (argc >= 1 && (strcmp(argv[0], "uname") == 0 ||
                           strcmp(argv[0], "lsb_release") == 0))
        ok = 1;
    else if (argc >= 1 && strcmp(argv[0], "hostname") == 0) {
        if (argc == 1) ok = 1;
        else if (argc == 2 &&
                 (strcmp(argv[1], "-f") == 0 || strcmp(argv[1], "--fqdn") == 0 ||
                  strcmp(argv[1], "-s") == 0 || strcmp(argv[1], "--short") == 0 ||
                  strcmp(argv[1], "-d") == 0 || strcmp(argv[1], "--domain") == 0 ||
                  strcmp(argv[1], "--help") == 0))
            ok = 1;
    }
    free(copy);
    return ok;
}

static int detect_fact_key_valid(const char *key)
{
    if (!key || !*key || !strchr(key, '.')) return 0;
    if (key[0] == '.' || key[strlen(key) - 1] == '.') return 0;
    for (const char *p = key; *p; p++) {
        if (*p == '.' && p[1] == '.') return 0;
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '.'))
            return 0;
    }
    return 1;
}

static void check_detect_semantics(const char *sec, const char *grp,
                                   const struct detect_slot *sl)
{
    if (!sl->has_target || !sl->target) return;
    if (!*sl->target) {
        schema_err(sec, grp, "detect.%d 目标为空", sl->idx);
        return;
    }
    unsigned allowed = 0;
    if (strcmp(sl->target_kind, "on_command") == 0) {
        allowed = 2u | 4u | 8u | 16u;
        if (!detect_cmd_whitelisted(sl->target))
            schema_err(sec, grp,
                       "detect.%d on_command 不在只读白名单（uname/lsb_release/"
                       "hostname 只读/cmd /c ver）：%s", sl->idx, sl->target);
    } else if (strcmp(sl->target_kind, "on_file") == 0) {
        allowed = 4u | 32u;
        int b = 0;
        if (sl->exists && parse_bool_strict(sl->exists, &b) == 0 && b == 0 &&
            sl->expect_regex)
            schema_err(sec, grp,
                       "detect.%d exists=false 与 expect_regex 矛盾"
                       "（文件不存在时无内容可匹配）", sl->idx);
    } else { /* fact */
        allowed = 2u | 4u;
        if (!detect_fact_key_valid(sl->target))
            schema_err(sec, grp, "detect.%d fact 键格式非法：%s",
                       sl->idx, sl->target);
    }
    if (sl->match_bits & ~allowed)
        schema_err(sec, grp, "detect.%d 的匹配键与目标类型 %s 不符",
                   sl->idx, sl->target_kind);
    if (sl->expect && !*sl->expect)
        schema_err(sec, grp, "detect.%d expect 为空", sl->idx);
    if (sl->expect_contains && !*sl->expect_contains)
        schema_err(sec, grp, "detect.%d expect_contains 为空", sl->idx);
    if (sl->expect_regex) {
        if (!*sl->expect_regex) {
            schema_err(sec, grp, "detect.%d expect_regex 为空", sl->idx);
        } else {
            regex_t re;
            if (regcomp(&re, sl->expect_regex, REG_EXTENDED | REG_NEWLINE) != 0)
                schema_err(sec, grp, "detect.%d expect_regex 无法编译：%s",
                           sl->idx, sl->expect_regex);
            else
                regfree(&re);
        }
    }
}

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
            s->target_kind = field;
            s->target = cfg_entry_value(i);
        } else {
            s->has_match = 1;
            const char *val = cfg_entry_value(i);
            if (strcmp(field, "expect") == 0) { s->expect = val; s->match_bits |= 2u; }
            else if (strcmp(field, "expect_regex") == 0) { s->expect_regex = val; s->match_bits |= 4u; }
            else if (strcmp(field, "expect_contains") == 0) { s->expect_contains = val; s->match_bits |= 8u; }
            else if (strcmp(field, "expect_exit") == 0) { s->match_bits |= 16u; }
            else if (strcmp(field, "exists") == 0) { s->exists = val; s->match_bits |= 32u; }
        }
        if (idx > max_idx) max_idx = idx;
    }
    if (nslots == 0) { free(slots); return; }
    {
        char grp[32];
        int n_missing = 0, first_missing = -1;
        snprintf(grp, sizeof(grp), "detect%s", any ? ".any" : "");
        for (i = 0; i <= max_idx; i++) {
            struct detect_slot *s = NULL;
            for (j = 0; j < nslots; j++)
                if (slots[j].idx == i) { s = &slots[j]; break; }
            if (!s) {
                /* deep11 A-P2-1：缺失索引合并计数，不逐个刷屏。 */
                if (first_missing < 0) first_missing = i;
                n_missing++;
                continue;
            }
            if (!s->has_target)
                schema_err(sec, grp, "detect.%d 缺少 on_command/on_file/fact 目标", i);
            if (s->n_targets > 1)
                schema_err(sec, grp, "detect.%d 有多个目标", i);
            if (!s->has_match)
                schema_err(sec, grp,
                           "detect.%d 缺少匹配键（expect/expect_regex/expect_contains/expect_exit/exists）", i);
            check_detect_semantics(sec, grp, s);
        }
        if (n_missing > 0)
            schema_err(sec, grp, "detect 索引不连续：共缺 %d 个（首个缺 %d，最大索引 %d）",
                       n_missing, first_missing, max_idx);
    }
    free(slots);
}

static void cross_field_checks(void)
{
    /* deep16 A-P1-1：只写 admins 不声明 authorized_users 时，
     * users 删除门不开（admins 只管 sudo 组面）；提前警告，
     * 避免操作员以为声明 admins 即可删基线外用户。 */
    {
        int na = 0, nu = 0;
        char **adm = cfg_get_list("scenario", "admins", &na);
        char **aut = cfg_get_list("scenario", "authorized_users", &nu);
        if (na > 0 && nu == 0)
            schema_warn("scenario", "admins",
                        "只声明 admins 未声明 authorized_users：users "
                        "删除基线外用户已禁用，须补 authorized_users "
                        "完整清单（对照 ReadMe）后才可删除");
        /* deep21 P2-10：admins 不在 authorized_users 内警告
         * （靠并集兜底不报错，确认屏看不出名单矛盾）。 */
        if (na > 0 && nu > 0)
            for (int i = 0; i < na; i++) {
                int in = 0;
                for (int j = 0; j < nu; j++)
                    if (strcmp(adm[i], aut[j]) == 0) in = 1;
                if (!in)
                    schema_warn("scenario", "admins",
                                "管理员 %s 不在 authorized_users 清单内，"
                                "请核对两份名单（对照 ReadMe）", adm[i]);
            }
        cfg_free_list(adm, na);
        cfg_free_list(aut, nu);
    }
    /* deep21 P2-10 + deep22 P2-3：required 与 prohibited 矛盾
     * 警告。服务/软件面走别名归一（sshd=ssh=openssh-server、
     * 服务名与包名跨面同判）并纳入画像 EV 清单（EV required
     * 与 scenario prohibited 矛盾旧口径被豁免静默保留）；
     * 角色/功能/应用五对保持同名比对。 */
    {
        struct named_list { const char *label; char **v; int n; };
        struct named_list reqs[8];
        struct named_list pros[4];
        int nreq = 0, npro = 0;
        int n1 = 0, n2 = 0, n3 = 0, n4 = 0, n5 = 0, n6 = 0;
        reqs[nreq++] = (struct named_list){"required_services",
            cfg_get_list("scenario", "required_services", &n1), n1};
        reqs[nreq++] = (struct named_list){"required_software",
            cfg_get_list("scenario", "required_software", &n2), n2};
        /* deep23 覆盖口径：scenario 已声明 required 时 EV
         * required 已被覆盖、不再生效，不参与矛盾警告
         * （旧口径 scenario prohibited EV 项会误报矛盾）。 */
        if (n1 == 0)
            reqs[nreq++] = (struct named_list){"画像EV required_services",
                ev_tokens("required_services", "required_services", &n3), n3};
        reqs[nreq++] = (struct named_list){"画像EV allowed_packages",
            ev_tokens("prohibited_software", "allowed_packages", &n4), n4};
        if (n1 == 0)
            reqs[nreq++] = (struct named_list){"画像EV win required_services",
                ev_tokens("win_required_services", "required_services", &n5), n5};
        if (n2 == 0)
            reqs[nreq++] = (struct named_list){"画像EV win required_software",
                ev_tokens("win_required_software", "required_software", &n6), n6};
        int m1 = 0, m2 = 0;
        pros[npro++] = (struct named_list){"prohibited_services",
            cfg_get_list("scenario", "prohibited_services", &m1), m1};
        pros[npro++] = (struct named_list){"prohibited_items",
            cfg_get_list("scenario", "prohibited_items", &m2), m2};
        /* 同一规范名只警告一次，避免 scenario+EV 双报刷屏 */
        char warned[64][256];
        int nwarned = 0;
        for (int ri = 0; ri < nreq; ri++)
            for (int i = 0; i < reqs[ri].n; i++) {
                char rc[256];
                svc_canon_schema(reqs[ri].v[i], rc, sizeof(rc));
                if (!*rc) continue;
                for (int pi = 0; pi < npro; pi++)
                    for (int j = 0; j < pros[pi].n; j++) {
                        char pc[256];
                        svc_canon_schema(pros[pi].v[j], pc, sizeof(pc));
                        if (strcmp(rc, pc) != 0) continue;
                        int dup = 0;
                        for (int w = 0; w < nwarned; w++)
                            if (strcmp(warned[w], rc) == 0) dup = 1;
                        if (dup) continue;
                        if (nwarned < 64)
                            snprintf(warned[nwarned++], 256, "%s", rc);
                        schema_warn("scenario", pros[pi].label,
                                    "%s 的 %s 与 %s 的 %s 同物矛盾"
                                    "（别名归一同为 %s：一边要求保留、"
                                    "一边要求禁止，请对照 ReadMe 裁决）",
                                    reqs[ri].label, reqs[ri].v[i],
                                    pros[pi].label, pros[pi].v[j], rc);
                    }
            }
        for (int ri = 0; ri < nreq; ri++) cfg_free_list(reqs[ri].v, reqs[ri].n);
        for (int pi = 0; pi < npro; pi++) cfg_free_list(pros[pi].v, pros[pi].n);
        static const struct { const char *req, *pro; } pairs[] = {
            {"required_roles", "prohibited_roles"},
            {"required_features", "prohibited_features"},
            {"required_apps", "prohibited_apps"},
            {NULL, NULL}
        };
        for (int pi = 0; pairs[pi].req; pi++) {
            int nr = 0, np = 0;
            char **rl = cfg_get_list("scenario", pairs[pi].req, &nr);
            char **pl = cfg_get_list("scenario", pairs[pi].pro, &np);
            for (int i = 0; i < nr; i++)
                for (int j = 0; j < np; j++)
                    if (str_eq_ci(rl[i], pl[j]))
                        schema_warn("scenario", pairs[pi].pro,
                                    "%s 与 %s 同名矛盾：%s（一边要求保留、"
                                    "一边要求禁止，请对照 ReadMe 裁决）",
                                    pairs[pi].req, pairs[pi].pro, rl[i]);
            cfg_free_list(rl, nr);
            cfg_free_list(pl, np);
        }
    }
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
                           cfg_get_bool("bsd.accounts", "remove_unexpected_users", 0) ||
                           cfg_get_bool("bsd.accounts", "remove_wheel_members", 0);
        const char *media_action = cfg_get("linux.files", "media_action");
        int media_delete = media_action && strcmp(media_action, "delete") == 0;
        if (destructive && !quarantine && (remove_users || media_delete))
            schema_err("core", "destructive",
                       "危险组合：自动删除（remove_unexpected_* / media_action=delete）"
                       "已开启且 destructive=true，但 quarantine_enabled=false——"
                       "删除动作无隔离兜底，拒绝 bake");
        /* deep11 建议 2：其余危险组合至少警告（不拒绝，避免误杀
         * 有意配置，但 bake 时必须可见）。 */
        if (destructive && !quarantine &&
            cfg_get_bool("core", "allow_recursive_delete", 0))
            schema_warn("core", "allow_recursive_delete",
                        "危险组合：allow_recursive_delete=true + destructive=true + "
                        "quarantine_enabled=false，递归删除无隔离兜底");
        if (destructive && cfg_get_bool("core", "auto_fix_authorized", 0))
            schema_warn("core", "auto_fix_authorized",
                        "危险组合：auto_fix_authorized=true + destructive=true，"
                        "一键修复可执行破坏性动作");
        if (cfg_get_bool("core", "custom_allow_cmd_empty", 0))
            schema_warn("core", "custom_allow_cmd_empty",
                        "custom_allow_cmd_empty=true：自定义检查可执行任意 shell 命令");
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
    g_schema_warns = 0;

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
        if (kind == -2) {
            schema_err(section, key,
                       "非法 profile 名（须为 [A-Za-z0-9_-]+ 且不得为 none）：[%s]",
                       section);
            continue;
        }
        if (kind == -1) {
            if (strcmp(section, "profile.effective") == 0)
                schema_err(section, key,
                           "求值输出段不得手写（由 profile 求值填入）");
            else
                schema_err(section, key, "未知段：[%s]", section);
            continue;
        }
        if (!placeholder_exempt(section, key) && value_has_placeholder(value)) {
            schema_err(section, key, "placeholder 残留：%s", value);
            continue; /* 占位值不再做类型校验，避免重复报错 */
        }
        if (kind == 0) {
            const struct section_spec *spec = find_fixed_section(section);
            const struct key_spec *ks = find_key(spec, key);
            if (!ks) {
                /* [linux.ssh] sshd_<Param>：已知参数放行，未知警告
                 *（deep11 A-P2-4：拼写错误曾静默无-op）。 */
                if (strcmp(section, "linux.ssh") == 0 && strncmp(key, "sshd_", 5) == 0) {
                    int known = 0;
                    for (int pi = 0; SSHD_PARAM_NAMES[pi]; pi++)
                        if (strcmp(key + 5, SSHD_PARAM_NAMES[pi]) == 0) known = 1;
                    if (!known)
                        schema_warn(section, key,
                                    "未知 sshd 参数 %s（拼写错误将静默无效）", key + 5);
                    continue;
                }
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
            /* deep11 A-P2-4：[scenario] 未知键警告；[forensics.custom]
             * 步骤名须为 [A-Za-z0-9_-]+ 且命令非空。 */
            if (strcmp(section, "scenario") == 0) {
                int known = 0;
                const char *nearest = NULL;
                int nearest_d = 100;
                for (int pi = 0; SCENARIO_KEYS[pi]; pi++) {
                    if (strcmp(key, SCENARIO_KEYS[pi]) == 0) known = 1;
                    /* dg：大小写变体（AUTHORIZED_USERS）距离
                     * 按小写算，否则只警告、声明静默失效 */
                    char lk[128], lkk[128];
                    snprintf(lk, sizeof(lk), "%s", key);
                    snprintf(lkk, sizeof(lkk), "%s", SCENARIO_KEYS[pi]);
                    for (char *q = lk; *q; q++) *q = (char)tolower((unsigned char)*q);
                    for (char *q = lkk; *q; q++) *q = (char)tolower((unsigned char)*q);
                    int d = schema_edit_distance(lk, lkk);
                    if (d < nearest_d) { nearest_d = d; nearest = SCENARIO_KEYS[pi]; }
                }
                if (!known && nearest_d <= 2)
                    /* deep17 P2-12：近似拼写（如 authorized_user）
                     * 是删除门/必需清单静默失效的真实形态，拒绝
                     * 而非警告；远离已知键的未知键保留警告
                     *（前向兼容未来 scenario 键）。 */
                    schema_err(section, key,
                               "未知 scenario 键，疑似拼写错误（是否想写 %s？）",
                               nearest);
                else if (!known)
                    schema_warn(section, key,
                                "未知 scenario 键（无消费方，拼写错误将静默无效）");
                /* deep21 P2-10：布尔型 scenario 键值域校验（旧口径
                 * 非法布尔只在消费时警告并按 false，reset_last_change
                 * 写错静默不重置、mail_server 写错静默改本地收信）。 */
                if (known) {
                    static const char *const bool_keys[] = {
                        "reset_last_change", "allow_network",
                        "external_mail", "mail_server", "allow_guest", NULL
                    };
                    for (int bi = 0; bool_keys[bi]; bi++)
                        if (strcmp(key, bool_keys[bi]) == 0) {
                            int bv;
                            if (parse_bool_strict(value, &bv) != 0)
                                schema_err(section, key,
                                           "布尔值非法：%s（须 true/false/yes/no/on/off/1/0）",
                                           value);
                        }
                    /* deep22：值域校验（纯分隔符/标识符/枚举/
                     * 单值多 token/大小写/超长，见 helper） */
                    validate_scenario_value(key, value);
                }
            } else {
                int bad = !*key || !*value;
                for (const char *q = key; *q && !bad; q++) {
                    int ok = (*q >= 'A' && *q <= 'Z') || (*q >= 'a' && *q <= 'z') ||
                             (*q >= '0' && *q <= '9') || *q == '_' || *q == '-';
                    if (!ok) bad = 1;
                }
                if (bad)
                    schema_err(section, key,
                               "forensics.custom 步骤名须为 [A-Za-z0-9_-]+ 且命令非空");
            }
            continue;
        } else if (kind == 5) {
            if (validate_guesser_key(section, key, value) != 0)
                schema_err(section, key, "未知键：%s", key);
        }
    }

    cross_field_checks();

    if (n_errors_out) *n_errors_out = g_schema_errs;
    if (n_entries_out) *n_entries_out = nent;
    if (g_schema_errs != 0) {
        if (g_schema_quiet)
            ;
        else if (merged)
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

/* deep22 P2-2：quiet=1 只计数不逐条打印（--scenario 复验先静默
 * 计数，strict 拒绝时再 loud 重跑打印明细，warn 模式只报总数，
 * 不与 profile 加载期同一批错误重复两遍）。 */
int schema_validate_runtime_ex(const char *path, int *n_errors_out,
                               int *n_entries_out, int quiet)
{
    g_schema_quiet = quiet ? 1 : 0;
    int rc = schema_validate_loaded_impl(path, 1, n_errors_out, n_entries_out);
    g_schema_quiet = 0;
    return rc;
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
