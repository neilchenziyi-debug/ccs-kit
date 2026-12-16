/* checks.h — Windows vendor 检查项表（设计文档 §4：首版 13 项拆为 14 项
 * + M5 候选 6 项 = 20 项；密码/锁定在设计中为一条，实施拆为
 * win_password_policy / win_account_lockout 两项以便逐项选修；
 * M5 候选最后一项 win_eventlog_cleared 于 2026-11-18 补齐）。 */
#ifndef CCS_WINDOWS_CHECKS_H
#define CCS_WINDOWS_CHECKS_H

#include <stddef.h>
#include "../../core/registry.h"

extern const struct check_item windows_checks[];
extern const int windows_checks_count;

/* ---- A 片纯函数（无系统接触，供自检直接断言；见 checks.c） ---- */

/* hosts 行是否劫持：存在 watchlist 命中且未被豁免的具体主机名
 * （U3 按名豁免：同行其他名命中豁免清单不能掩盖劫持名；域名
 * 边界匹配，大小写不敏感）。line 为 NULL 返回 0；allowed 为
 * NULL/空时无豁免。 */
int win_hosts_is_hijack(const char *line, char **allowed, int n_allowed);

/* fix 改写一行 hosts：只移除未豁免 watchlist 主机名，保留 IP、
 * 合法/豁免名与注释。无劫持名返回 NULL；移除后无名残留返回
 * 空串（整行删除）；否则 malloc'd 改写行，调用方释放。 */
char *win_hosts_rewrite_line(const char *line, char **allowed, int n_allowed);

/* autologin 删除前记录文本（只含存在性，不含凭据值）：auto_logon
 * 1=AutoAdminLogon=1、0=其他值、-1=未设置。返回 malloc'd 串，调用方释放。 */
char *win_autologin_record_text(int auto_logon, int default_user_present,
                                int default_password_present);

/* EV 布尔串：显式真值 "1"/"true"/"yes"/"on"（大小写不敏感）为 1，
 * 其余（含 NULL/空串）为 0。 */
int win_parse_ev_bool(const char *s);

/* NodeType 证据片段：present=值已读到；未设置或无法读取时按系统默认
 * H-node 计。返回 malloc'd 串，调用方释放。 */
char *win_nodetype_evidence(int present, long value);

/* LLMNR/NetBIOS 两面证据合并：两面都 FAIL 时以“；”并列；仅一面
 * FAIL 时返回该面证据；两面都通过时返回 NULL。返回 malloc'd 串，
 * 调用方释放。 */
char *win_llmnr_merge_detail(const char *llmnr_detail, const char *netbios_detail);

/* ---- deep10 D 分片纯函数（供自检直接断言；见 checks.c） ---- */

/* 持久化命令分类（D-13 收窄）：0=干净（含 OneDrive/Teams/Discord/
 * Spotify 等合法 AppData 自启、Startup 文件夹路径本身），
 * 1=可疑（强标记：Temp/Public 落点、-EncodedCommand、下载 cradle、
 * mshta/bitsadmin 等，合法路径也不能豁免强标记），
 * 2=弱信号（AppData/ProgramData 落点的未知程序，仅 WARN 不删）。 */
int win_persistence_classify(const char *data);
/* deep25 纯函数（供自检）：管理员成员编码行类别
 * 1=组 0=用户 -1=未知；任务 State 禁用；共享 ACL 过宽；
 * Winlogon Shell/Userinit 坏值。 */
int win_admin_member_class(const char *encoded, char *name_out,
                           size_t name_sz);
int win_task_state_disabled(const char *state);
int win_share_acl_broad(const char *acl);
int win_winlogon_shell_bad(const char *data);
int win_winlogon_userinit_bad(const char *data);

/* 内置 Administrator 禁用安全性（D-16）：members_text 为每行
 * "名|Enabled(True/False/unknown)|SID" 的管理员成员表；
 * 存在 builtin_name 之外、Enabled=True 且 SID 非 RID500 的成员
 * 返回 1（可安全禁用），否则 0（WARN 不自动禁）。 */
int win_admin_disable_safe(const char *members_text, const char *builtin_name);
int win_expected_admin_usable(const char *members_text,
                              char **expected, int nexp);

/* 密码复杂度 fix 的静态 PowerShell 脚本（D-01，secedit 路径）：
 * 返回静态串（勿释放），含 PasswordComplexity = 1 与
 * secedit /configure /areas SECURITYPOLICY。 */
const char *win_password_complexity_fix_script(void);

/* 锁定阈值判定（D-19）：1=PASS（5..10），0=FAIL（<5 含未设置/
 * 1..4，AK penalty；>10 过高），-1=无法解析。v 为 net accounts
 * 字段数值（-3=None）。 */
int win_lockout_threshold_verdict(long v);

/* AUOptions 判定（D-40）：1=PASS（3/4/5 自动下载），
 * 0=WARN（2=仅通知不自动，或其他异常值）。 */
int win_auoptions_verdict(long v);

/* ---- deep12 B 片纯函数（供自检断言；见 checks.c） ---- */

/* 共享是否系统必需/默认保护（B-P0-1）：SYSVOL/NETLOGON（AD 必需，
 * 删除中断组策略与登录脚本分发）、print$（打印服务器）、IPC$、
 * ADMIN$ 与单字母盘符管理共享（C$ 等）一律保护：scan 不判 FAIL、
 * fix 永不排队删除。name 为 NULL 返回 0。 */
int win_share_is_protected(const char *name);

/* RDP 有效拒绝判定（B-P1-6）：组策略键 fDenyTSConnections 已设置时
 * 以策略键为准（gpedit/AK 操作面，策略优先于 Control 键）；策略键
 * 缺失时以 Control 键为准；两键均缺失按系统默认拒绝。返回
 * 1=有效拒绝连接，0=有效允许连接。 */
int win_rdp_effective_deny(long control, int has_control,
                           long policy, int has_policy);

/* RDP 场景要求模式（B-P1-3/B-P1-6）：declared 为 scenario_baseline
 * EV / [scenario] rdp_requirement 声明串（可为 NULL）；
 * rds_installed 为 RDS 角色已安装事实。返回 0=要求禁用（缺省）、
 * 1=要求保留远程桌面（声明 enabled/allow/required/yes，或 RDS
 * 角色已安装且未声明禁用）、2=冲突（声明禁用但 RDS 角色已安装，
 * fix 不得关远程桌面，须人工裁决）、-1=声明无法识别（按禁用
 * 缺省判定但 scan 须 WARN 提示声明无效）。 */
int win_rdp_requirement_mode(const char *declared, int rds_installed);

/* UAC ConsentPromptBehaviorAdmin 判定（B-P2-3）：1（安全桌面输
 * 凭据，比 2 更严）与 2（安全桌面确认）均 PASS；其余 FAIL。
 * 返回 1=PASS，0=FAIL。 */
int win_uac_consent_verdict(long v);

#endif /* CCS_WINDOWS_CHECKS_H */

int ccs_win_svc_stop_rank(const char *name);
