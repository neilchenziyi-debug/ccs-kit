/* check_difficulty.c — 检查项难度元数据映射表（见同名头文件）。
 *
 * 只列非 base 项；其余一律 base。deep 项按 §5.5：首次落地默认 audit-only，
 * 须附独立终审与变异自证；本表只记录难度归属，不决定 fix 开放（fix 开放
 * 由 fix_tier 求值决定）。
 */
#include "check_difficulty.h"

#include <string.h>

struct diff_entry { const char *id; int diff; };

static const struct diff_entry g_diff[] = {
    /* M2 §3.3：共享解析类（mid） */
    { "samba_shares", DIFF_MID },
    { "nfs_exports", DIFF_MID },
    /* M2 §3.4：Mint 解析类（mid） */
    { "mint_sources_policy", DIFF_MID },
    { "mint_vsftpd_anon", DIFF_MID },
    { "mint_snap_flatpak_policy", DIFF_MID },
    /* M3 §3.5：Debian 解析类（mid） */
    { "debian_security_sources", DIFF_MID },
    { "debian_apparmor_enforce", DIFF_MID },
    /* M3S-B §3.8：Server 角色加固审计为 deep（§5.5 默认 audit-only）；
     * role_baseline / role_services 为 base（缺省，不列出）。 */
    { "win_server_role_hardening", DIFF_DEEP },
    /* deep14：域策略/特权组/SYSVOL/禁用软件为 deep（误报面与
     * blast radius 大，fix 均有确认门或 audit-only） */
    { "win_server_dc_policy", DIFF_DEEP },
    { "win_server_priv_groups", DIFF_DEEP },
    { "win_server_sysvol_guard", DIFF_DEEP },
    { "win_server_prohibited_apps", DIFF_DEEP },
    { "win_server_domain_users", DIFF_DEEP },
    { "win_server_ldap_hardening", DIFF_MID },
    { "win_server_dns_dhcp", DIFF_MID },
    /* M4-A §3.7：宽度批 A 8 项全部 BASE（缺省，不列出），无 deep 项：
     * win_forensics_files、win_media_files、win_group_membership、
     * win_account_password_state、win_required_services、
     * win_startup_folder、win_screen_lock、win_optional_features。 */
    /* M5-A §3.7/§3.2.1：宽度批 B 7 项。DEEP 3 项（§3.2.1 deep 行）：
     * installed_apps（伪装系统名二进制）、service_baseline（伪装名
     * 服务）、file_acl（share ACL 与文件系统 ACL 叠加过宽），首次落地
     * 默认 audit-only（§5.5）；MID 4 项（§3.2.1 mid 行）：
     * process_listeners（进程/监听/父进程/签名关联）、
     * windows_update_scan（待安装更新+重启待定+最后扫描时间组合语义）、
     * firewall_rules（非授权 allow rule/端口/程序例外偏离场景）、
     * browser_policies（高风险浏览器扩展/插件 + 多浏览器策略组合）。
     * §5.2 的“高”指实现难度（场景语义与副作用），与本表矩阵深度正交。 */
    { "win_installed_apps", DIFF_DEEP },
    { "win_service_baseline", DIFF_DEEP },
    { "win_file_acl", DIFF_DEEP },
    { "win_process_listeners", DIFF_MID },
    { "win_windows_update_scan", DIFF_MID },
    { "win_firewall_rules", DIFF_MID },
    { "win_browser_policies", DIFF_MID },
    /* 全补 §3.7 新项 2 项：win_scenario_baseline 为 BASE（缺省，不列出，
     * 只读汇总）；win_proxy_hosts_policy 为 MID（代理+hosts+DNS 三方联动
     * 判定，见 checks_win_c.c）。 */
    { "win_proxy_hosts_policy", DIFF_MID },
    /* 全补 v2 基线中低难度 11 项：MID 3 项（print_hardening 驱动安装/
     * 非提升警告组合、firewall_logging 丢包日志语义、eventlog_retention
     * 保留时长组合）；其余 8 项 BASE（缺省，不列出）：wdigest、anon_access、
     * remote_registry、autoplay、smartscreen、remote_assist、ps_logging、
     * interactive_logon。 */
    { "print_hardening", DIFF_MID },
    { "firewall_logging", DIFF_MID },
    { "eventlog_retention", DIFF_MID },
    /* 全补 v2 基线高难度 8 项：全部 DEEP（§5.5：宽误报面 + 大修复 blast
     * radius；bitlocker_status 因无安全自动修复路径而永久 audit-only）。 */
    { "smb_signing", DIFF_DEEP },
    { "lsass_ppl", DIFF_DEEP },
    { "vbs_credguard", DIFF_DEEP },
    { "asr_rules", DIFF_DEEP },
    { "bitlocker_status", DIFF_DEEP },
    { "user_rights", DIFF_DEEP },
    { "winrm_hardening", DIFF_DEEP },
    { "defender_hardening", DIFF_DEEP },
    /* 全补新立 2 项（新增立项）：win_wmi_persistence 为 DEEP（WMI 三元组
     * 持久化，§5.5 审计面）；win_ifeo_hijack 为 MID（IFEO 调试器劫持 +
     * AppInit 注入，见 checks_win_f.c）。 */
    { "win_wmi_persistence", DIFF_DEEP },
    { "win_ifeo_hijack", DIFF_MID },
    /* deep14 G：CIS 注册表策略基线表驱动（audit 子集分档） */
    { "win_cis_baseline", DIFF_MID },
};

int check_difficulty(const char *id)
{
    if (!id) return DIFF_BASE;
    for (size_t i = 0; i < sizeof(g_diff) / sizeof(g_diff[0]); i++)
        if (strcmp(g_diff[i].id, id) == 0) return g_diff[i].diff;
    return DIFF_BASE;
}
