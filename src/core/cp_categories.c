/* cp_categories.c — CP 公开类别映射（v3 设计文档 §2.2/§3.2/§3.6，M1 冻结契约）。
 *
 * 来源说明（静态查表，线性查找；映射是展示层元数据，不改变 check id）：
 *  - 13 个公开类别与顺序：设计 §2.2（CP18 Rules Book 公开类别表）。
 *  - Linux 69 项：设计 §3.2 的表；一个 id 可覆盖多个类别时取表中列的主类别。
 *  - Windows 41 项：设计 §3.6 的表；同理（sched_tasks/run_keys 在 Malware 行
 *    与 Policy violations 行各出现一次，主类别取 Malware——Policy violations
 *    行已注明“仅持久化维度”）。
 *  - BSD：设计文档无 BSD 映射表，按 id 语义就近映射（accounts 类进
 *    User Policy/Password Policy、服务类进 Insecure services、其余进
 *    Miscellaneous，逐项见下表注释）。
 *  - 设计表 id 与 v2 注册表实际 id 不一致处（如设计 empty_passwd 对应注册表
 *    empty_password_fields、apparmor 对应 apparmor_status、world_writable
 *    对应 world_writable_files/world_writable_dirs_sticky、desktop 对应
 *    desktop_autologin），两边都列入表中；注册表 v2s 扩围项（设计表未列）
 *    按 id 语义就近映射，见“Linux 注册表实际 id（设计表之外）”一节。
 *  - scenario_baseline（M1 另一子模块加入 Linux 表的新增项）：Miscellaneous。
 * 未知 id 一律返回 "Miscellaneous"。
 */
#include "cp_categories.h"

#include <string.h>

/* 13 个官方公开类别（设计 §2.2，顺序冻结）。
 * 数组本身非常量（以匹配 cp_categories 的 const char ** 返回类型），
 * 但元素指向的字符串字面量是 const；调用方不得修改数组元素。 */
static const char *g_categories[CP_CATEGORIES_N] = {
    "Access control and settings",
    "Insecure services",
    "Policy violations: files and/or services",
    "Antivirus",
    "File sharing and permissions",
    "Login Policy",
    "Malware",
    "Password Policy",
    "Firewall",
    "Updates",
    "User Policy",
    "Forensics Questions",
    "Miscellaneous",
};

/* 类别名简写（仅本文件用，避免表内字面量拼写漂移）。 */
#define CAT_ACCESS  "Access control and settings"
#define CAT_INSEC   "Insecure services"
#define CAT_POLICY  "Policy violations: files and/or services"
#define CAT_AV      "Antivirus"
#define CAT_SHARE   "File sharing and permissions"
#define CAT_LOGIN   "Login Policy"
#define CAT_MALWARE "Malware"
#define CAT_PASSWD  "Password Policy"
#define CAT_FW      "Firewall"
#define CAT_UPDATES "Updates"
#define CAT_USER    "User Policy"
#define CAT_FOREN   "Forensics Questions"
#define CAT_MISC    "Miscellaneous"

struct cp_cat_entry { const char *id; const char *cat; };

static const struct cp_cat_entry g_map[] = {
    /* ---- Linux 69 项（设计 §3.2；一个 id 多类别时取表中列的主类别） ---- */
    /* User Policy */
    { "users", CAT_USER },
    { "admins", CAT_USER },
    { "group_members", CAT_USER },
    { "hidden_users", CAT_USER },
    { "accounts_hygiene", CAT_USER },
    /* Password Policy */
    { "empty_passwd", CAT_PASSWD },
    { "passwd_policy", CAT_PASSWD },
    { "user_password_age", CAT_PASSWD },
    /* Login Policy */
    { "pam_lockout", CAT_LOGIN },
    { "desktop", CAT_LOGIN },
    { "screen_lock", CAT_LOGIN },
    { "cinnamon_security", CAT_LOGIN },
    { "lightdm_slick_security", CAT_LOGIN },
    { "fail2ban", CAT_LOGIN },
    /* Access control and settings */
    { "uid0", CAT_ACCESS },
    { "nopasswd_sudo", CAT_ACCESS },
    { "root_lock", CAT_ACCESS },
    { "sysctl", CAT_ACCESS },
    { "kernel_modules", CAT_ACCESS },
    { "umask", CAT_ACCESS },
    { "setuid", CAT_ACCESS },
    { "mounts", CAT_ACCESS },
    { "grub", CAT_ACCESS },
    { "system_hardening", CAT_ACCESS },
    { "acl_caps_dpkg", CAT_ACCESS },
    { "client_hygiene", CAT_ACCESS },
    { "user_data_hygiene", CAT_ACCESS },
    { "chrome_policies", CAT_ACCESS },
    { "firefox_policies", CAT_ACCESS },
    { "sshd", CAT_ACCESS },
    { "apparmor", CAT_ACCESS },
    { "authorized_keys", CAT_ACCESS },
    /* File sharing and permissions */
    { "permissions", CAT_SHARE },
    { "samba_shares", CAT_SHARE },
    { "nfs_exports", CAT_SHARE },
    { "world_writable", CAT_SHARE },
    { "symlinks", CAT_SHARE },
    /* Insecure services */
    { "services_deny", CAT_INSEC },
    { "services_strict", CAT_INSEC },
    { "required_services", CAT_INSEC },
    { "listening_ports", CAT_INSEC },
    { "svc_config", CAT_INSEC },
    { "bluetooth", CAT_INSEC },
    /* Malware */
    { "malicious_processes", CAT_MALWARE },
    { "persistence_cron", CAT_MALWARE },
    { "persistence_systemd", CAT_MALWARE },
    { "persistence_shell", CAT_MALWARE },
    { "web_root", CAT_MALWARE },
    { "orphan_files", CAT_MALWARE },
    { "autostart", CAT_MALWARE },
    { "suspicious_files", CAT_MALWARE },
    /* Policy violations: files and/or services */
    { "legacy_cleanup", CAT_POLICY },
    { "media_files", CAT_POLICY },
    { "user_apps", CAT_POLICY },
    { "default_browser", CAT_POLICY },
    { "prohibited_software", CAT_POLICY },
    { "required_software", CAT_POLICY }, /* B2：必需软件正向验证（与禁止软件同属 Policy violations） */
    { "mint_snap_flatpak_policy", CAT_POLICY },
    { "suite_minimal", CAT_POLICY },
    /* Firewall */
    { "firewall", CAT_FW },
    { "firewall_rules", CAT_FW },
    /* Updates */
    { "updates", CAT_UPDATES },
    { "unattended_upgrades", CAT_UPDATES },
    { "linux_update_reboot", CAT_UPDATES },
    { "apt_sources", CAT_UPDATES },
    { "mintupdate_policy", CAT_UPDATES },
    { "mint_sources_policy", CAT_UPDATES },
    { "mint_vsftpd_anon", CAT_INSEC },
    { "runtimes", CAT_UPDATES },
    /* Antivirus */
    { "security_tools", CAT_AV },
    { "linux_av_status", CAT_AV },
    /* Forensics Questions */
    { "answer_files", CAT_FOREN },
    { "ssh_brute", CAT_FOREN },
    /* Miscellaneous */
    { "partitions", CAT_MISC },
    { "banners", CAT_MISC },
    { "pkg_tamper", CAT_MISC },
    { "log_health", CAT_MISC },
    { "time_sync", CAT_MISC },
    { "hosts", CAT_MISC },
    { "resolv", CAT_MISC },
    { "auditd_rules", CAT_MISC },
    { "aide", CAT_MISC },

    /* ---- Linux 注册表实际 id（设计 §3.2 表之外；按 id 语义就近映射） ----
     * 含设计表名与注册表实际 id 不一致的别名（empty_passwd→
     * empty_password_fields 等）与 v2s 扩围项。 */
    { "empty_password_fields", CAT_PASSWD },      /* 设计 empty_passwd 的实际 id */
    { "world_writable_files", CAT_SHARE },        /* 设计 world_writable 的实际 id */
    { "world_writable_dirs_sticky", CAT_SHARE },  /* 设计 world_writable 的实际 id */
    { "apparmor_status", CAT_ACCESS },            /* 设计 apparmor 的实际 id */
    { "desktop_autologin", CAT_LOGIN },           /* 设计 desktop 的实际 id（自动登录面） */
    { "ctrl_alt_del_disabled", CAT_ACCESS },      /* 设计 desktop 的实际 id（系统加固面） */
    { "auditd_config", CAT_MISC },                /* 同 auditd_rules */
    { "cron_at_permissions", CAT_SHARE },         /* cron/at 文件权限 */
    { "coredump_disabled", CAT_ACCESS },
    { "aslr_enabled", CAT_ACCESS },
    { "usb_storage_disabled", CAT_ACCESS },
    { "unused_fs_modules_disabled", CAT_ACCESS },
    { "mount_options", CAT_ACCESS },              /* 同 mounts */
    { "pam_pwhistory", CAT_PASSWD },
    { "pwquality_config", CAT_PASSWD },
    { "default_umask", CAT_ACCESS },              /* 同 umask */
    { "unowned_files", CAT_MISC },                /* 同 orphan_files */
    { "legacy_plus_entries", CAT_USER },          /* passwd/group 旧式条目 */
    { "home_directory_perms", CAT_SHARE },
    { "home_dotfiles_perms", CAT_SHARE },
    { "rhosts_absent", CAT_ACCESS },
    { "ssh_host_key_perms", CAT_ACCESS },
    { "login_banners", CAT_MISC },                /* 同 banners */
    { "malware_scanner_present", CAT_AV },
    { "bootloader_password", CAT_ACCESS },        /* 同 grub */
    { "single_user_auth", CAT_LOGIN },
    { "journald_persistent", CAT_MISC },          /* 同 log_health */
    { "logrotate_config", CAT_MISC },
    { "rsyslog_enabled", CAT_MISC },
    { "log_file_permissions", CAT_SHARE },
    { "time_synchronization", CAT_MISC },         /* 同 time_sync */
    { "aide_integrity", CAT_MISC },               /* 同 aide */
    { "account_inactivity_lock", CAT_LOGIN },
    { "shell_timeout_tmout", CAT_LOGIN },
    { "su_wheel_restriction", CAT_ACCESS },
    { "sudoers_hardening", CAT_ACCESS },
    { "password_hashing_algorithm", CAT_PASSWD },
    { "mta_local_only", CAT_INSEC },              /* 邮件服务监听面 */
    { "login_screen_hardening", CAT_LOGIN },
    { "legacy_components", CAT_POLICY },          /* 同 legacy_cleanup */
    { "bluetooth_service", CAT_INSEC },           /* 同 bluetooth */
    { "pam_unix_hardening", CAT_PASSWD },
    { "separate_partitions", CAT_MISC },          /* 同 partitions */
    { "duplicate_ids", CAT_USER },                /* 重复 UID/账户 */
    { "cis_file_access", CAT_SHARE },             /* CIS 文件访问面权限 */

    /* ---- Windows 41 项（设计 §3.6；一个 id 多类别时取表中列的主类别） ---- */
    /* User Policy */
    { "local_accounts", CAT_USER },
    { "win_expected_users", CAT_USER },
    /* Password Policy */
    { "password_policy", CAT_PASSWD },
    /* Login Policy */
    { "interactive_logon", CAT_LOGIN },
    { "win_autologon", CAT_LOGIN },
    /* Access control and settings */
    { "uac", CAT_ACCESS },
    { "smb_hardening", CAT_ACCESS },
    { "smb_signing", CAT_ACCESS },
    { "wdigest", CAT_ACCESS },
    { "lsass_ppl", CAT_ACCESS },
    { "anon_access", CAT_ACCESS },
    { "remote_registry", CAT_ACCESS },
    { "autoplay", CAT_ACCESS },
    { "smartscreen", CAT_ACCESS },
    { "remote_assist", CAT_ACCESS },
    { "ps_logging", CAT_ACCESS },
    { "print_hardening", CAT_ACCESS },
    { "winrm_hardening", CAT_ACCESS },
    { "vbs_credguard", CAT_ACCESS },
    { "user_rights", CAT_ACCESS },
    /* Antivirus */
    { "defender", CAT_AV },
    { "win_defender_exclusions", CAT_AV },
    { "defender_hardening", CAT_AV },
    { "asr_rules", CAT_AV },
    /* Malware（sched_tasks/run_keys 在 Policy violations 行亦出现，
     * 主类别取 Malware，见文件头注释） */
    { "sched_tasks", CAT_MALWARE },
    { "run_keys", CAT_MALWARE },
    { "win_eventlog_clears", CAT_MALWARE },
    /* Insecure services */
    { "danger_services", CAT_INSEC },
    /* Firewall */
    { "firewall_profiles", CAT_FW },
    { "firewall_logging", CAT_FW },
    /* File sharing and permissions */
    { "shares", CAT_SHARE },
    /* Updates */
    { "auto_updates", CAT_UPDATES },
    { "update_schedule", CAT_UPDATES },
    /* Miscellaneous */
    { "bitlocker_status", CAT_MISC },
    { "win_name_resolution", CAT_MISC },
    { "win_hosts", CAT_MISC },
    { "rdp_hardening", CAT_MISC },
    { "netbt_nodetype", CAT_MISC },

    /* ---- Windows 注册表实际 id（设计 §3.6 表之外；按 id 语义就近映射） ---- */
    { "win_password_policy", CAT_PASSWD },        /* 设计 password_policy 的实际 id */
    { "win_account_lockout", CAT_LOGIN },
    { "win_guest_admin_accounts", CAT_USER },
    { "win_dangerous_services", CAT_INSEC },      /* 设计 danger_services 的实际 id */
    { "win_firewall_profiles", CAT_FW },          /* 设计 firewall_profiles 的实际 id */
    { "win_audit_policy", CAT_ACCESS },
    { "win_uac", CAT_ACCESS },                    /* 设计 uac 的实际 id */
    { "win_smbv1_lanman", CAT_ACCESS },           /* SMBv1/LanMan 加固，同 smb_hardening */
    { "win_rdp_nla", CAT_MISC },                  /* 同 rdp_hardening */
    { "win_auto_update", CAT_UPDATES },           /* 设计 auto_updates 的实际 id */
    { "win_schedtasks_persistence", CAT_MALWARE },/* 设计 sched_tasks 的实际 id */
    { "win_runkeys_persistence", CAT_MALWARE },   /* 设计 run_keys 的实际 id */
    { "win_shares", CAT_SHARE },                  /* 设计 shares 的实际 id */
    { "win_defender_status", CAT_AV },            /* 设计 defender 的实际 id */
    { "win_llmnr_netbios", CAT_MISC },            /* 同 win_name_resolution/netbt_nodetype */
    { "win_hosts_hijack", CAT_MISC },             /* 设计 win_hosts 的实际 id */
    { "win_autologin", CAT_LOGIN },               /* 设计 win_autologon 的实际 id */
    { "win_account_baseline", CAT_USER },
    { "win_eventlog_cleared", CAT_MALWARE },      /* 设计 win_eventlog_clears 的实际 id */

    /* ---- M3S-B Windows Server 角色项（设计 §3.8；主类别取任务书定稿） ---- */
    { "win_server_role_baseline", CAT_MISC },     /* 设计 §3.8 / 任务书：Miscellaneous */
    { "win_server_role_services", CAT_INSEC },    /* 任务书：Insecure services（/ Miscellaneous） */
    { "win_server_role_hardening", CAT_MALWARE }, /* deep 面核心为 WMI/服务链持久化 */
    /* deep14 Server 专属 10 项 */
    { "win_server_dc_policy", CAT_PASSWD },
    { "win_server_ldap_hardening", CAT_ACCESS },
    { "win_server_sysvol_guard", CAT_SHARE },
    { "win_server_priv_groups", CAT_USER },
    { "win_server_fw_default_inbound", CAT_FW },
    { "win_server_audit_advanced", CAT_ACCESS },
    { "win_server_prohibited_apps", CAT_POLICY },
    { "win_server_service_hardening", CAT_INSEC },
    { "win_server_domain_users", CAT_USER },
    { "win_server_dns_dhcp", CAT_INSEC },
    /* deep14 E CIS Server 2022 覆盖补齐 6 项 */
    { "win_server_cis_security_options", CAT_ACCESS },
    { "win_server_cis_network_policy", CAT_ACCESS },
    { "win_server_cis_system_policy", CAT_ACCESS },
    { "win_server_cis_components_policy", CAT_POLICY },
    { "win_server_cis_audit_full", CAT_ACCESS },
    { "win_server_cis_user_rights", CAT_ACCESS },

    /* ---- M4-A Windows 宽度批 A 8 项（设计 §3.7；一个 id 多类别时取表中列的主类别） ---- */
    { "win_forensics_files", CAT_FOREN },         /* 设计 §3.7：Forensics Questions */
    { "win_media_files", CAT_POLICY },            /* 设计 §3.7：Policy violations: files */
    { "win_group_membership", CAT_USER },         /* 设计 §3.7：User Policy / Access control，主类别取 User Policy */
    { "win_account_password_state", CAT_PASSWD }, /* 设计 §3.7：Password Policy / User Policy，主类别取 Password Policy */
    { "win_required_services", CAT_INSEC },       /* 设计 §3.7：Insecure services / Miscellaneous，主类别取 Insecure services */
    { "win_startup_folder", CAT_MALWARE },        /* 设计 §3.7：Malware / Policy violations，主类别取 Malware */
    { "win_screen_lock", CAT_LOGIN },             /* 设计 §3.7：Login Policy */
    { "win_optional_features", CAT_INSEC },       /* 设计 §3.7：Insecure services / Access control，主类别取 Insecure services */

    /* ---- M5-A Windows 宽度批 B 7 项（设计 §3.7；一个 id 多类别时取表中列的主类别） ---- */
    { "win_installed_apps", CAT_POLICY },         /* 设计 §3.7：Policy violations / Malware，主类别取 Policy violations */
    { "win_required_software", CAT_POLICY },       /* B2：场景必需软件正向验证，与 win_installed_apps 同属 Policy violations */
    { "win_service_baseline", CAT_INSEC },        /* 设计 §3.7：Insecure services / Malware，主类别取 Insecure services */
    { "win_process_listeners", CAT_MALWARE },     /* 设计 §3.7：Malware / Insecure services，主类别取 Malware */
    { "win_windows_update_scan", CAT_UPDATES },   /* 设计 §3.7：Updates */
    { "win_file_acl", CAT_SHARE },                /* 设计 §3.7：File sharing and permissions */
    { "win_firewall_rules", CAT_FW },             /* 设计 §3.7：Firewall */
    { "win_browser_policies", CAT_ACCESS },       /* 设计 §3.7：Access control */

    /* ---- 全补 §3.7 新项 2 项 ---- */
    { "win_scenario_baseline", CAT_MISC },        /* 场景输入齐备性汇总（只读） */
    { "win_proxy_hosts_policy", CAT_MISC },       /* 代理/hosts/DNS 联动（/ Access control） */
    /* ---- 全补 v2 基线中低难度 11 项 ---- */
    { "wdigest", CAT_ACCESS },                    /* WDigest 明文凭据缓存 */
    { "anon_access", CAT_ACCESS },                /* 匿名访问限制 */
    { "remote_registry", CAT_ACCESS },            /* RemoteRegistry 服务 */
    { "autoplay", CAT_ACCESS },                   /* 自动播放限制 */
    { "smartscreen", CAT_ACCESS },                /* SmartScreen */
    { "remote_assist", CAT_ACCESS },              /* 远程协助 */
    { "ps_logging", CAT_ACCESS },                 /* PowerShell 日志 */
    { "print_hardening", CAT_ACCESS },            /* 打印驱动安装限制 */
    { "firewall_logging", CAT_FW },               /* 防火墙日志 */
    { "eventlog_retention", CAT_ACCESS },         /* 事件日志保留（/ Miscellaneous） */
    { "interactive_logon", CAT_LOGIN },           /* 交互式登录提示 */
    /* ---- 全补新立 2 项（新增立项） ---- */
    { "win_wmi_persistence", CAT_MALWARE },       /* WMI 事件订阅持久化 */
    { "win_ifeo_hijack", CAT_MALWARE },           /* IFEO 调试器劫持 / AppInit 注入 */
    { "win_cis_baseline", CAT_ACCESS },          /* CIS 注册表策略基线 */

    /* ---- BSD 10 项（设计文档无 BSD 映射表；按 id 语义就近映射） ----
     * accounts 类进 User Policy/Password Policy，服务类进 Insecure services，
     * 其余进 Miscellaneous；逐项见注释。 */
    { "bsd_login_conf", CAT_PASSWD },             /* login.conf 口令策略面 */
    { "bsd_sshd_baseline", CAT_ACCESS },          /* 同 Linux sshd */
    { "bsd_rc_services", CAT_INSEC },             /* rc 服务基线 */
    { "bsd_sysctl", CAT_ACCESS },                 /* 同 Linux sysctl */
    { "bsd_pkg_audit", CAT_MISC },                /* 同 pkg_tamper */
    { "bsd_core_perms", CAT_SHARE },              /* 核心文件权限 */
    { "bsd_accounts_baseline", CAT_USER },        /* 账户基线 */
    { "bsd_authorized_keys", CAT_ACCESS },        /* 同 authorized_keys */
    { "bsd_cron_persistence", CAT_MALWARE },      /* 同 persistence_cron */
    { "bsd_rc_local", CAT_MALWARE },              /* rc.local 持久化 */

    /* ---- M1 新增项 ---- */
    { "scenario_baseline", CAT_MISC },            /* 设计 §3.3：场景输入齐备性汇总 */
    { "mint_release_identity", CAT_MISC },

    /* ---- M3 Debian 差异项（设计 §3.5；多类别时取表中列的主类别） ---- */
    { "debian_release_identity", CAT_MISC },
    { "debian_security_sources", CAT_UPDATES },
    { "gdm3_security", CAT_LOGIN },
    { "debian_desktop_session_policy", CAT_LOGIN },
    { "debian_apparmor_enforce", CAT_ACCESS },
    { "debian_network_stack", CAT_MISC },        /* 设计表主类别 Miscellaneous（/ Firewall） */
};

static const int g_map_n = (int)(sizeof(g_map) / sizeof(g_map[0]));

const char *cp_category_of(const char *check_id)
{
    if (!check_id || !*check_id) return CAT_MISC;
    for (int i = 0; i < g_map_n; i++)
        if (strcmp(g_map[i].id, check_id) == 0) return g_map[i].cat;
    return CAT_MISC;
}

const char **cp_categories(int *n)
{
    if (n) *n = CP_CATEGORIES_N;
    return g_categories;
}
