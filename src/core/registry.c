#include "registry.h"
#include "../util.h"
#include "../custom.h"
#include "../engine/engine.h"
#include "../vendor/linux/checks.h"
#include "../vendor/bsd/checks.h"
#include "../vendor/windows/checks.h"
#include "../vendor/windows/checks_server.h"
#include "../vendor/windows/checks_win_a.h"
#include "../vendor/windows/checks_win_b.h"
#include "../vendor/windows/checks_win_c.h"
#include "../vendor/windows/checks_win_d.h"
#include "../vendor/windows/checks_win_e.h"
#include "../vendor/windows/checks_win_f.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif

/* deep29 B-P2-12：scan 中央包装——reg 采集失败（ACL/超时/
 * 截断/类型不符）统一追加 UNSUPPORTED 点名，不按缺失假判定。 */
static long long scan_monotonic_ms(void)
{
#ifdef _WIN32
    return (long long)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}
int ccs_scan_item(const struct check_item *it, struct findings *out)
{
    /* 速度打点（env CCS_TIMING=1）：每项 scan 毫秒打 stderr，
     * 零语义变化；真机定位慢项后才做原生读/快照优化。 */
    const char *timing = getenv("CCS_TIMING");
    int do_timing = timing && timing[0] == '1' && !timing[1];
    long long t0 = do_timing ? scan_monotonic_ms() : 0;
    win_reg_error_clear();
    int rc = it->scan(out);
    if (do_timing)
        fprintf(stderr, "[timing] scan %s %lldms\n", it->id,
                scan_monotonic_ms() - t0);
    char rbuf[1200];
    if (win_reg_error_take(rbuf, sizeof(rbuf)))
        findings_add(out, F_UNSUPPORTED,
                     "注册表采集失败（ACL 拒绝/超时/输出截断/类型不符），"
                     "相关判定不完整，请人工核对：%s", rbuf);
    /* do: empty findings must not read as PASS anywhere
     * (auto/rescan/supplement/triage all share this) */
    if (out->n == 0)
        findings_add(out, F_UNSUPPORTED,
                     "检查项未产生任何判定（scan 早退/漏报），请人工核对");
    return rc;
}
void findings_add(struct findings *f, int status, const char *fmt, ...)
{
    if (f->n == f->cap) {
        f->cap = f->cap ? f->cap * 2 : 8;
        f->v = xrealloc(f->v, (size_t)f->cap * sizeof(struct finding));
    }
    /* M4：按实际长度动态分配（两次 vsnprintf），不再固定 1024 字节静默截断证据。
     * 单条上限 1MiB，超过时显式标注"已截断"而不是悄悄丢尾部。 */
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) need = 0;
    const size_t LIM = 1u << 20;
    int truncated = (size_t)need > LIM;
    size_t len = truncated ? LIM : (size_t)need;
    char *buf = (char *)xmalloc(len + 64);
    vsnprintf(buf, len + 1, fmt, ap2);
    va_end(ap2);
    if (truncated) strcat(buf, "…[已截断：证据超过 1MiB]");
    f->v[f->n].status = status;
    f->v[f->n].detail = buf;
    f->n++;
}

void findings_free(struct findings *f)
{
    if (!f) return;
    for (int i = 0; i < f->n; i++) free(f->v[i].detail);
    free(f->v);
    f->v = NULL; f->n = f->cap = 0;
}

int findings_status(const struct findings *f)
{
    int has_fail = 0, has_unsup = 0, has_warn = 0, has_disabled = 0, has_manual = 0;
    for (int i = 0; i < f->n; i++) {
        if (f->v[i].status == F_FAIL) has_fail = 1;
        else if (f->v[i].status == F_UNSUPPORTED) has_unsup = 1;
        else if (f->v[i].status == F_WARN) has_warn = 1;
        else if (f->v[i].status == F_DISABLED) has_disabled = 1;
        else if (f->v[i].status == F_MANUAL) has_manual = 1;
    }
    if (has_fail) return F_FAIL;
    if (has_unsup) return F_UNSUPPORTED;
    if (has_manual) return F_MANUAL;
    if (has_warn) return F_WARN;
    if (has_disabled) return F_DISABLED;
    return F_PASS;
}

/* Linux 合并表（v1）：bash 注册表 59 槽位顺序优先，v2 独有项按原序随后。
 * 槽位中的 v2 项即 bash 对应项的覆盖落点：empty_passwd→empty_password_fields、
 * world_writable→world_writable_files+world_writable_dirs_sticky、
 * apparmor→apparmor_status、desktop→desktop_autologin+ctrl_alt_del_disabled。
 * 其余槽位由 checks.c（首版 16 项）与 checks_v1.c（新移植 39 项）提供。 */
static const char *const LINUX_BASH_ORDER[] = {
    "users", "admins", "group_members", "uid0", "hidden_users",
    "empty_password_fields",
    "passwd_policy", "pam_lockout", "nopasswd_sudo", "root_lock",
    "sysctl", "kernel_modules", "umask", "permissions", "setuid",
    "world_writable_files", "world_writable_dirs_sticky",
    "mounts", "grub", "media_files", "answer_files", "pkg_tamper",
    "accounts_hygiene", "system_hardening", "client_hygiene", "log_health",
    "web_root", "orphan_files", "services_deny", "services_strict",
    "listening_ports", "prohibited_software", "svc_config",
    "persistence_cron", "persistence_systemd", "persistence_shell",
    "authorized_keys", "updates", "unattended_upgrades", "apt_sources",
    "firewall", "firewall_rules", "hosts", "resolv", "sshd",
    "apparmor_status",
    "security_tools", "auditd_rules", "fail2ban", "ssh_brute",
    "chrome_policies", "firefox_policies", "user_apps", "default_browser",
    "runtimes",
    "desktop_autologin", "ctrl_alt_del_disabled",
    "screen_lock", "autostart", "suspicious_files", "symlinks",
    NULL
};

static const struct check_item *find_in(const struct check_item *tab, int n, const char *id)
{
    for (int i = 0; i < n; i++)
        if (strcmp(tab[i].id, id) == 0) return &tab[i];
    return NULL;
}

/* P2-5（deep9）：合并表动态扩容，永不静默截断。旧实现
 * g_combined[256] 满了就截断（检查项静默消失、scan 照常 exit 0），
 * g_windows_merged[64] 甚至无容量检查（62 项已逼近上限，再加 3 项
 * 即写越界），g_linux_merged[160] 靠 abort 兜底。三表统一走
 * registry_grow：容量不足时翻倍扩容（xrealloc 失败即 abort，
 * 与全程序 OOM 口径一致），截断/越界/abort 三种失效模式一并消除。
 * 返回的表指针在下一次扩容后可能失效——与旧静态表“每次
 * registry_all 重写同一缓冲”的寿命口径一致，调用方不得跨
 * registry_all 调用持有。 */
static void registry_grow(struct check_item **buf, int *cap, int need)
{
    if (need <= *cap) return;
    int ncap = *cap > 0 ? *cap : 64;
    while (ncap < need) ncap *= 2;
    *buf = xrealloc(*buf, (size_t)ncap * sizeof(struct check_item));
    *cap = ncap;
}

static struct check_item *g_linux_merged = NULL;
static int g_linux_merged_cap = 0;
static int g_linux_merged_n = -1;

static const struct check_item *linux_merged(int *n)
{
    if (g_linux_merged_n < 0) {
        int m = 0;
        for (int i = 0; LINUX_BASH_ORDER[i]; i++) {
            const struct check_item *it =
                find_in(linux_checks, linux_checks_count, LINUX_BASH_ORDER[i]);
            if (!it) it = find_in(linux_v1_checks, linux_v1_checks_count, LINUX_BASH_ORDER[i]);
            if (it) {
                registry_grow(&g_linux_merged, &g_linux_merged_cap, m + 1);
                g_linux_merged[m++] = *it;
            }
        }
        for (int i = 0; i < linux_checks_count; i++) {
            if (find_in(g_linux_merged, m, linux_checks[i].id)) continue;
            registry_grow(&g_linux_merged, &g_linux_merged_cap, m + 1);
            g_linux_merged[m++] = linux_checks[i];
        }
        for (int i = 0; i < linux_v1_checks_count; i++) {
            if (find_in(g_linux_merged, m, linux_v1_checks[i].id)) continue;
            registry_grow(&g_linux_merged, &g_linux_merged_cap, m + 1);
            g_linux_merged[m++] = linux_v1_checks[i];
        }
        for (int i = 0; i < linux_v2s_checks_count; i++) {
            if (find_in(g_linux_merged, m, linux_v2s_checks[i].id)) continue;
            registry_grow(&g_linux_merged, &g_linux_merged_cap, m + 1);
            g_linux_merged[m++] = linux_v2s_checks[i];
        }
        for (int i = 0; i < linux_m2_checks_count; i++) {
            if (find_in(g_linux_merged, m, linux_m2_checks[i].id)) continue;
            registry_grow(&g_linux_merged, &g_linux_merged_cap, m + 1);
            g_linux_merged[m++] = linux_m2_checks[i];
        }
        for (int i = 0; i < linux_mint_checks_count; i++) {
            if (find_in(g_linux_merged, m, linux_mint_checks[i].id)) continue;
            registry_grow(&g_linux_merged, &g_linux_merged_cap, m + 1);
            g_linux_merged[m++] = linux_mint_checks[i];
        }
        for (int i = 0; i < linux_debian_checks_count; i++) {
            if (find_in(g_linux_merged, m, linux_debian_checks[i].id)) continue;
            registry_grow(&g_linux_merged, &g_linux_merged_cap, m + 1);
            g_linux_merged[m++] = linux_debian_checks[i];
        }
        g_linux_merged_n = m;
    }
    if (n) *n = g_linux_merged_n;
    return g_linux_merged;
}

/* Windows 合并表（M3S-B，仿 linux_merged；M4-A 扩至 31 项；M5-A 扩至
 * 38 项；全补扩至 61 项）：共享 win_* 20 项 + Server 角色 3 项（win_server_role_*）
 * + 宽度批 A 8 项（win_forensics_files 等，checks_win_a.c）+ 宽度批 B
 * 7 项（win_installed_apps 等，checks_win_b.c）+ §3.7 新项 2 项
 * （win_scenario_baseline / win_proxy_hosts_policy，checks_win_c.c）
 * + v2 基线中低难度 11 项（checks_win_d.c）+ v2 基线高难度 8 项
 * （checks_win_e.c）+ 新立 2 项（checks_win_f.c）。升级残差 4 项
 * （win_hosts_hijack 等共享项，checks.c 内补残差，不新增 id）。
 * win11 画像只启用
 * 共享 20 项 + 批 A 8 项 + 批 B 7 项 + 全补 23 项 = 58 项，windows-server/cp-winsrv
 * 启用 23 项（共享 20 + 角色 3，不含批 A/批 B/全补项；批 A/B/全补是 workstation
 * 面，Server 适用性由 M5 复核）；过滤由 profile enabled 集决定
 * （见 main.c 的 only 集），表本身是并集。 */
static struct check_item *g_windows_merged = NULL;
static int g_windows_merged_cap = 0;
static int g_windows_merged_n = -1;

static const struct check_item *windows_merged(int *n)
{
    if (g_windows_merged_n < 0) {
        int m = 0;
        registry_grow(&g_windows_merged, &g_windows_merged_cap,
                      windows_checks_count + windows_server_checks_count +
                      windows_win_a_checks_count + windows_win_b_checks_count +
                      windows_win_c_checks_count + windows_win_d_checks_count +
                      windows_win_e_checks_count + windows_win_f_checks_count);
        for (int i = 0; i < windows_checks_count; i++)
            g_windows_merged[m++] = windows_checks[i];
        for (int i = 0; i < windows_server_checks_count; i++)
            g_windows_merged[m++] = windows_server_checks[i];
        for (int i = 0; i < windows_win_a_checks_count; i++)
            g_windows_merged[m++] = windows_win_a_checks[i];
        for (int i = 0; i < windows_win_b_checks_count; i++)
            g_windows_merged[m++] = windows_win_b_checks[i];
        for (int i = 0; i < windows_win_c_checks_count; i++)
            g_windows_merged[m++] = windows_win_c_checks[i];
        for (int i = 0; i < windows_win_d_checks_count; i++)
            g_windows_merged[m++] = windows_win_d_checks[i];
        for (int i = 0; i < windows_win_e_checks_count; i++)
            g_windows_merged[m++] = windows_win_e_checks[i];
        for (int i = 0; i < windows_win_f_checks_count; i++)
            g_windows_merged[m++] = windows_win_f_checks[i];
        g_windows_merged_n = m;
    }
    if (n) *n = g_windows_merged_n;
    return g_windows_merged;
}

const struct check_item *registry_platform_all(const char *plat, int *n)
{
    if (plat && strcmp(plat, "windows") == 0) return windows_merged(n);
    if (plat && strcmp(plat, "bsd") == 0) { if (n) *n = bsd_checks_count; return bsd_checks; }
    return linux_merged(n);
}

static struct check_item *g_combined = NULL;
static int g_combined_cap = 0;

/* 当前 combined 表容量（供自检断言容量 >= 实际项数、无截断）。 */
int registry_all_capacity(void)
{
    return g_combined_cap;
}

/* P0-4：当前宿主平台是否受支持（有对应 vendor 表）。OS_OTHER 无表。 */
int registry_platform_supported(void)
{
    return eng_platform_supported();
}

const struct check_item *registry_all(int *n)
{
    /* 按 eng_probe()->os 选 vendor 表，再拼入 custom_checks（group=custom）。
     * P0-4：OS_OTHER（无对应表，如 macOS/Darwin）返空表，绝不回落
     * Linux 表——回落会在不支持平台上产出误导性 PASS（见 registry.h）。 */
    const struct eng_platform *p = eng_probe();
    if (p->os == OS_OTHER) {
        registry_grow(&g_combined, &g_combined_cap, 1);
        if (n) *n = 0;
        return g_combined;
    }
    int bn = 0;
    const struct check_item *base = linux_merged(&bn);
    if (p->os == OS_WINDOWS) { base = windows_merged(&bn); }
    else if (p->os == OS_FREEBSD || p->os == OS_OPENBSD || p->os == OS_NETBSD) {
        /* BSD 三系统共用 10 项表，OS 差异在 vendor/engine 内按运行时
         * os 分派（deep11 C-P1-6）；NetBSD 为部分支持：服务回退
         * rc.conf 解析、pkg 审计 UNSUPPORTED，见 docs/bsd.md。 */
        base = bsd_checks; bn = bsd_checks_count;
    }
    int cn = 0;
    const struct check_item *cust = custom_checks_items(&cn);
    int total = bn + cn;
    registry_grow(&g_combined, &g_combined_cap, total > 0 ? total : 1);
    int m = 0;
    for (int i = 0; i < bn; i++) g_combined[m++] = base[i];
    for (int i = 0; i < cn; i++) g_combined[m++] = cust[i];
    if (n) *n = m;
    return g_combined;
}

const struct check_item *registry_find(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_all(&n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}

static char **g_only = NULL; static int g_nonly = 0;
static char **g_skip = NULL; static int g_nskip = 0;
static char **g_dis = NULL;  static int g_ndis = 0;

void registry_set_filters(char **only, int nonly, char **skip, int nskip,
                          char **disabled, int ndisabled)
{
    g_only = only; g_nonly = nonly;
    g_skip = skip; g_nskip = nskip;
    g_dis = disabled; g_ndis = ndisabled;
}

static int list_has(char **list, int n, const char *id)
{
    for (int i = 0; i < n; i++) if (list[i] && strcmp(list[i], id) == 0) return 1;
    return 0;
}

int registry_is_selected(const struct check_item *it)
{
    if (g_nonly > 0 && !list_has(g_only, g_nonly, it->id)) return 0;
    if (list_has(g_skip, g_nskip, it->id)) return 0;
    if (list_has(g_dis, g_ndis, it->id)) return 0;
    return 1;
}

/* 修复依赖序（返工 #3，依据外部审查转述的 bash 实际位置）：
 * persistence 保持最先；permissions 归环境组（约第 8 位）；
 * unattended_upgrades 在服务组之后；setuid 接近末尾。
 * 其余按设计 §2 分组序补齐（含 BSD/Windows/扩围项）。
 * 未列 id 走 group 兜底序（见下），显式序优先。 */
static const char *const FIX_ORDER[] = {
    /* 持久化守护（最先，否则被周期复写全白修） */
    "persistence_systemd", "persistence_cron", "persistence_shell",
    "bsd_cron_persistence", "bsd_rc_local",
    "win_schedtasks_persistence", "win_runkeys_persistence",
    "win_startup_folder",
    /* deep12 建议4：WMI/IFEO 持久化同属最先组（audit-only 默认
     * fix 恒返 2，入表保证放开 fix 时顺序正确） */
    "win_wmi_persistence", "win_ifeo_hijack",
    /* 环境组：permissions 约第 8 位 */
    "sysctl", "kernel_modules", "umask", "bsd_sysctl",
    "permissions", "bsd_core_perms", "cron_at_permissions",
    "aslr_enabled", "coredump_disabled", "usb_storage_disabled",
    "unused_fs_modules_disabled", "default_umask",
    /* deep20 P2-5：软件源修复提前到账户组之前——pam_lockout/
     * pwquality 装包走守卫，apt.conf.d 危险开关未清/源坏时
     * 第一遍被拦回滚、apt_sources 后修、补轮不重试初扫 FAIL，
     * 靠第二遍整跑才收敛。源修复不依赖账户面，提前安全。 */
    "apt_sources", "debian_security_sources", "mint_sources_policy", "mintupdate_policy",
    /* 账户组 */
    "passwd_policy", "pam_lockout", "pam_pwhistory", "pwquality_config",
    /* deep13：pam_unix_hardening 须在 pwquality 装包（pam-auth-update
     * 再生 common-auth 带回 nullok）之后剥 nullok+同步 profile；
     * 旧实现不在表内走 group 兜底（全表之后），且空密码守卫拦截。 */
    "pam_unix_hardening", "user_password_age",
    "users", "admins", "group_members", "uid0", "hidden_users", "root_lock",
    "accounts_hygiene", "nopasswd_sudo", "authorized_keys",
    "bsd_login_conf", "bsd_sshd_baseline", "bsd_accounts_baseline", "bsd_authorized_keys",
    "win_password_policy", "win_account_lockout", "win_guest_admin_accounts",
    "win_account_password_state",
    "win_account_baseline", "win_group_membership", "win_autologin",
    "win_server_dc_policy", "win_server_priv_groups",
    "win_server_cis_security_options", "win_server_cis_user_rights",
    "win_server_domain_users",
    "user_rights",
    "empty_password_fields", "legacy_plus_entries", "account_inactivity_lock",
    "password_hashing_algorithm", "home_directory_perms", "home_dotfiles_perms",
    "rhosts_absent", "desktop_autologin", "shell_timeout_tmout",
    "su_wheel_restriction", "sudoers_hardening",
    /* 软件源组已提前到账户组之前（deep20 P2-5，见上） */
    /* 服务组 */
    "services_deny", "services_strict", "required_services", "required_software", "svc_config",
    "mta_local_only", "mint_vsftpd_anon", "samba_shares",
    "listening_ports", "prohibited_software", "mint_snap_flatpak_policy", "web_root", "autostart",
    "bsd_rc_services", "win_dangerous_services", "rsyslog_enabled",
    "win_server_role_services", "win_required_services", "win_required_software", "win_optional_features",
    "win_server_service_hardening",
    "win_service_baseline", "win_process_listeners",
    /* 自动更新：服务组之后。deep13 B：软件源必须排在 updates 之前——
     * 旧序先 apt-get update/full-upgrade 后补 sources，缺
     * bookworm-updates/security 或含 cdrom 坏源时 update 直接失败
     * 整项回滚，源补好后升级也不再重跑（Debian 真机安全更新/
     * Chromium/OpenSSH 12 分全灭根因之一）。 */
    "updates", "unattended_upgrades", "linux_update_reboot", "win_auto_update",
    "win_windows_update_scan",
    /* 网络组 */
    "firewall", "firewall_rules", "hosts", "resolv", "debian_network_stack",
    "win_firewall_profiles", "win_server_fw_default_inbound",
    "win_server_ldap_hardening", "win_server_dns_dhcp",
    "win_server_cis_network_policy",
    "win_smbv1_lanman",
    "win_rdp_nla", "win_llmnr_netbios", "win_shares", "win_firewall_rules",
    /* 安全组 */
    "win_audit_policy", "win_uac", "win_cis_baseline", "win_defender_status", "win_defender_exclusions",
    "lsass_ppl", "vbs_credguard", "asr_rules", "defender_hardening",
    "ssh_host_key_perms", "sshd", "ssh_brute",
    "security_tools", "linux_av_status", "auditd_rules", "fail2ban",
    /* 日志组 */
    "auditd_config", "journald_persistent", "logrotate_config", "log_file_permissions",
    "win_eventlog_cleared", "win_server_role_hardening",
    "win_server_audit_advanced", "win_server_cis_audit_full",
    /* 系统余项 */
    "login_banners", "ctrl_alt_del_disabled", "time_synchronization",
    "malware_scanner_present", "aide_integrity", "apparmor_status", "debian_apparmor_enforce", "scenario_baseline", "mint_release_identity", "debian_release_identity",
    "system_hardening", "log_health", "orphan_files", "pkg_tamper",
    "bsd_pkg_audit", "bootloader_password", "grub", "single_user_auth",
    "win_server_role_baseline",
    "win_forensics_files",
    /* 应用/桌面组 */
    "client_hygiene", "chrome_policies", "firefox_policies", "user_apps",
    "default_browser", "runtimes", "screen_lock", "win_screen_lock", "win_browser_policies", "cinnamon_security", "lightdm_slick_security", "gdm3_security", "debian_desktop_session_policy",
    /* 文件组 */
    "mounts", "mount_options", "nfs_exports", "world_writable_files", "world_writable_dirs_sticky",
    "unowned_files", "media_files", "win_media_files", "win_installed_apps", "win_file_acl", "answer_files", "suspicious_files",
    "win_server_sysvol_guard", "win_server_prohibited_apps",
    "win_server_cis_system_policy", "win_server_cis_components_policy",
    "symlinks", "win_hosts_hijack",
    /* setuid 接近末尾 */
    "setuid",
};
static const int FIX_ORDER_N = (int)(sizeof(FIX_ORDER) / sizeof(FIX_ORDER[0]));

static int group_fallback_rank(const char *group)
{
    if (!group) return 8;
    if (strcmp(group, "persistence") == 0) return 0;
    if (strcmp(group, "system") == 0) return 1;
    if (strcmp(group, "accounts") == 0) return 2;
    if (strcmp(group, "services") == 0) return 3;
    if (strcmp(group, "network") == 0) return 4;
    if (strcmp(group, "ssh") == 0 || strcmp(group, "security") == 0) return 5;
    if (strcmp(group, "desktop") == 0 || strcmp(group, "logging") == 0) return 6;
    if (strcmp(group, "files") == 0) return 7;
    return 8; /* custom 及其余 */
}

static const char *const SCAN_PARALLEL_SAFE[] = {
    /* 纯文件读、无子进程、无全局缓存写入者；遍历类（media/
     * suspicious/ww/setuid）共用扫描缓存，待缓存加锁后再入表。 */
    "hosts", "resolv", "login_banners", "screen_lock", "default_browser",
    "firefox_policies", "user_apps",
    NULL
};
int registry_scan_parallel_safe(const char *id)
{
    if (!id) return 0;
    for (int i = 0; SCAN_PARALLEL_SAFE[i]; i++)
        if (strcmp(SCAN_PARALLEL_SAFE[i], id) == 0) return 1;
    return 0;
}

int registry_fix_order_index(const char *id)
{
    for (int i = 0; i < FIX_ORDER_N; i++)
        if (strcmp(FIX_ORDER[i], id) == 0) return i;
    /* group 兜底：按 id 反查注册项的 group（显式序优先，故基数在显式表之后） */
    int n = 0;
    const struct check_item *all = registry_all(&n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0)
            return 500 + group_fallback_rank(all[i].group) * 10;
    return 1000;
}

int ccs_second_round_eligible(const char *id, int init_status,
                              int now_status, int attempted)
{
    if (!id) return 0;
    if (now_status != F_FAIL && now_status != F_UNSUPPORTED) return 0;
    static const char *const KEEPALIVE[] = {
        "required_services", "group_members", "user_password_age",
        "passwd_policy", "pam_lockout", "pam_unix_hardening",
        "pam_pwhistory", "win_required_services",
        "win_server_role_services", "win_dangerous_services",
        /* deep29 A-P2-12：初扫 PASS 被后序 apt/服务动作打坏的
         * 面同入补轮（firewall 封 required 端口、services_deny
         * 停 required、required_software 装包改默认浏览器、
         * lightdm 配置被包升级覆盖） */
        "firewall", "firewall_rules", "services_deny",
        "required_software", "default_browser",
        "lightdm_slick_security", "desktop_autologin",
        "svc_config", "mint_vsftpd_anon", "users", "admins",
        NULL
    };
    for (int i = 0; KEEPALIVE[i]; i++)
        if (strcmp(id, KEEPALIVE[i]) == 0) return 1;
    if (attempted) return 0;
    return init_status != F_FAIL && init_status != F_UNSUPPORTED;
}

const char *risk_name(int r)
{
    switch (r) {
    case RISK_LOW: return "low";
    case RISK_MED: return "med";
    case RISK_HIGH: return "high";
    }
    return "?";
}

const char *status_name(int s)
{
    switch (s) {
    case F_PASS: return "PASS";
    case F_FAIL: return "FAIL";
    case F_WARN: return "WARN";
    case F_UNSUPPORTED: return "UNSUPPORTED";
    case F_DISABLED: return "DISABLED";
    case F_MANUAL: return "MANUAL";
    }
    return "?";
}


/* 全局 id 唯一守卫：同表重复、跨平台重复都会让后到者被 linux_merged/--only 静默遮蔽。
 * 返回重复条数并逐条向 stderr 报告；调用方（main 启动、selftest）fail-fast。
 * linux_checks 与 linux_v1_checks 之间的同 id 是"已移植/覆盖"关系，不计入。 */
static int dup_within(const struct check_item *t, int n, const char *name)
{
    int bad = 0;
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (strcmp(t[i].id, t[j].id) == 0) {
                fprintf(stderr, "registry: 表 %s 内 id 重复：%s\n", name, t[i].id);
                bad++;
            }
    return bad;
}

static int dup_across(const struct check_item *a, int na, const char *an,
                      const struct check_item *b, int nb, const char *bn)
{
    int bad = 0;
    for (int i = 0; i < na; i++)
        for (int j = 0; j < nb; j++)
            if (strcmp(a[i].id, b[j].id) == 0) {
                fprintf(stderr, "registry: id \"%s\" 同时出现在 %s 与 %s\n", a[i].id, an, bn);
                bad++;
            }
    return bad;
}

int registry_check_unique_ids(void)
{
    int bad = 0;
    bad += dup_within(linux_checks, linux_checks_count, "linux");
    bad += dup_within(linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_within(linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_within(linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_within(linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_within(linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(linux_v2s_checks, linux_v2s_checks_count, "linux-v2s", linux_checks, linux_checks_count, "linux");
    bad += dup_across(linux_v2s_checks, linux_v2s_checks_count, "linux-v2s", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(linux_m2_checks, linux_m2_checks_count, "linux-m2", linux_checks, linux_checks_count, "linux");
    bad += dup_across(linux_m2_checks, linux_m2_checks_count, "linux-m2", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(linux_m2_checks, linux_m2_checks_count, "linux-m2", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(linux_mint_checks, linux_mint_checks_count, "linux-mint", linux_checks, linux_checks_count, "linux");
    bad += dup_across(linux_mint_checks, linux_mint_checks_count, "linux-mint", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(linux_mint_checks, linux_mint_checks_count, "linux-mint", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(linux_mint_checks, linux_mint_checks_count, "linux-mint", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(linux_debian_checks, linux_debian_checks_count, "linux-debian", linux_checks, linux_checks_count, "linux");
    bad += dup_across(linux_debian_checks, linux_debian_checks_count, "linux-debian", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(linux_debian_checks, linux_debian_checks_count, "linux-debian", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(linux_debian_checks, linux_debian_checks_count, "linux-debian", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(linux_debian_checks, linux_debian_checks_count, "linux-debian", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_checks, windows_checks_count, "windows", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(bsd_checks, bsd_checks_count, "bsd", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(windows_checks, windows_checks_count, "windows", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(bsd_checks, bsd_checks_count, "bsd", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(windows_checks, windows_checks_count, "windows", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(bsd_checks, bsd_checks_count, "bsd", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_checks, windows_checks_count, "windows", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(bsd_checks, bsd_checks_count, "bsd", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_within(windows_checks, windows_checks_count, "windows");
    bad += dup_within(bsd_checks, bsd_checks_count, "bsd");
    bad += dup_across(windows_checks, windows_checks_count, "windows", linux_checks, linux_checks_count, "linux");
    bad += dup_across(windows_checks, windows_checks_count, "windows", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(bsd_checks, bsd_checks_count, "bsd", linux_checks, linux_checks_count, "linux");
    bad += dup_across(bsd_checks, bsd_checks_count, "bsd", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(bsd_checks, bsd_checks_count, "bsd", windows_checks, windows_checks_count, "windows");
    /* M3S-B：Server 角色表与各表互斥（id 全局唯一，防静默遮蔽） */
    bad += dup_within(windows_server_checks, windows_server_checks_count, "windows-server");
    bad += dup_across(windows_server_checks, windows_server_checks_count, "windows-server", windows_checks, windows_checks_count, "windows");
    bad += dup_across(windows_server_checks, windows_server_checks_count, "windows-server", linux_checks, linux_checks_count, "linux");
    bad += dup_across(windows_server_checks, windows_server_checks_count, "windows-server", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(windows_server_checks, windows_server_checks_count, "windows-server", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(windows_server_checks, windows_server_checks_count, "windows-server", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(windows_server_checks, windows_server_checks_count, "windows-server", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_server_checks, windows_server_checks_count, "windows-server", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(windows_server_checks, windows_server_checks_count, "windows-server", bsd_checks, bsd_checks_count, "bsd");
    /* M4-A：宽度批 A 表与各表互斥（id 全局唯一，防静默遮蔽） */
    bad += dup_within(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", windows_checks, windows_checks_count, "windows");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", windows_server_checks, windows_server_checks_count, "windows-server");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", linux_checks, linux_checks_count, "linux");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(windows_win_a_checks, windows_win_a_checks_count, "windows-win-a", bsd_checks, bsd_checks_count, "bsd");
    /* M5-A：宽度批 B 表与各表互斥（id 全局唯一，防静默遮蔽） */
    bad += dup_within(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", windows_checks, windows_checks_count, "windows");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", windows_server_checks, windows_server_checks_count, "windows-server");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", windows_win_a_checks, windows_win_a_checks_count, "windows-win-a");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", linux_checks, linux_checks_count, "linux");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(windows_win_b_checks, windows_win_b_checks_count, "windows-win-b", bsd_checks, bsd_checks_count, "bsd");
    /* 全补 §3.7 新项 2 项（checks_win_c.c）表与各表互斥 */
    bad += dup_within(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", windows_checks, windows_checks_count, "windows");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", windows_server_checks, windows_server_checks_count, "windows-server");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", windows_win_a_checks, windows_win_a_checks_count, "windows-win-a");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", windows_win_b_checks, windows_win_b_checks_count, "windows-win-b");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", windows_win_d_checks, windows_win_d_checks_count, "windows-win-d");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", windows_win_e_checks, windows_win_e_checks_count, "windows-win-e");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", windows_win_f_checks, windows_win_f_checks_count, "windows-win-f");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", linux_checks, linux_checks_count, "linux");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(windows_win_c_checks, windows_win_c_checks_count, "windows-win-c", bsd_checks, bsd_checks_count, "bsd");
    /* 全补 v2 基线中低难度 11 项（checks_win_d.c）表与各表互斥 */
    bad += dup_within(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", windows_checks, windows_checks_count, "windows");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", windows_server_checks, windows_server_checks_count, "windows-server");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", windows_win_a_checks, windows_win_a_checks_count, "windows-win-a");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", windows_win_b_checks, windows_win_b_checks_count, "windows-win-b");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", windows_win_e_checks, windows_win_e_checks_count, "windows-win-e");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", windows_win_f_checks, windows_win_f_checks_count, "windows-win-f");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", linux_checks, linux_checks_count, "linux");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(windows_win_d_checks, windows_win_d_checks_count, "windows-win-d", bsd_checks, bsd_checks_count, "bsd");
    /* 全补 v2 基线高难度 8 项（checks_win_e.c）表与各表互斥 */
    bad += dup_within(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", windows_checks, windows_checks_count, "windows");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", windows_server_checks, windows_server_checks_count, "windows-server");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", windows_win_a_checks, windows_win_a_checks_count, "windows-win-a");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", windows_win_b_checks, windows_win_b_checks_count, "windows-win-b");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", windows_win_f_checks, windows_win_f_checks_count, "windows-win-f");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", linux_checks, linux_checks_count, "linux");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(windows_win_e_checks, windows_win_e_checks_count, "windows-win-e", bsd_checks, bsd_checks_count, "bsd");
    /* 全补新立 2 项（checks_win_f.c）表与各表互斥 */
    bad += dup_within(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", windows_checks, windows_checks_count, "windows");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", windows_server_checks, windows_server_checks_count, "windows-server");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", windows_win_a_checks, windows_win_a_checks_count, "windows-win-a");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", windows_win_b_checks, windows_win_b_checks_count, "windows-win-b");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", linux_checks, linux_checks_count, "linux");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", linux_v1_checks, linux_v1_checks_count, "linux-v1");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", linux_v2s_checks, linux_v2s_checks_count, "linux-v2s");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", linux_m2_checks, linux_m2_checks_count, "linux-m2");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", linux_mint_checks, linux_mint_checks_count, "linux-mint");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", linux_debian_checks, linux_debian_checks_count, "linux-debian");
    bad += dup_across(windows_win_f_checks, windows_win_f_checks_count, "windows-win-f", bsd_checks, bsd_checks_count, "bsd");
    return bad;
}

/* 内置检查表（linux/linux-v1/windows/bsd）里是否已有该 id：custom id 不得与之冲突。 */
int registry_builtin_id_exists(const char *id)
{
    for (int i = 0; i < linux_checks_count; i++) if (strcmp(linux_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < linux_v1_checks_count; i++) if (strcmp(linux_v1_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < linux_v2s_checks_count; i++) if (strcmp(linux_v2s_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < linux_m2_checks_count; i++) if (strcmp(linux_m2_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < linux_mint_checks_count; i++) if (strcmp(linux_mint_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < linux_debian_checks_count; i++) if (strcmp(linux_debian_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < windows_checks_count; i++) if (strcmp(windows_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < windows_server_checks_count; i++) if (strcmp(windows_server_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < windows_win_a_checks_count; i++) if (strcmp(windows_win_a_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < windows_win_b_checks_count; i++) if (strcmp(windows_win_b_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < windows_win_c_checks_count; i++) if (strcmp(windows_win_c_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < windows_win_d_checks_count; i++) if (strcmp(windows_win_d_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < windows_win_e_checks_count; i++) if (strcmp(windows_win_e_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < windows_win_f_checks_count; i++) if (strcmp(windows_win_f_checks[i].id, id) == 0) return 1;
    for (int i = 0; i < bsd_checks_count; i++) if (strcmp(bsd_checks[i].id, id) == 0) return 1;
    return 0;
}
