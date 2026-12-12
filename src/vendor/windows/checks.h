/* checks.h — Windows vendor 检查项表（设计文档 §4：首版 13 项拆为 14 项
 * + M5 候选 6 项 = 20 项；密码/锁定在设计中为一条，实施拆为
 * win_password_policy / win_account_lockout 两项以便逐项选修；
 * M5 候选最后一项 win_eventlog_cleared 于 2026-11-18 补齐）。 */
#ifndef CCS_WINDOWS_CHECKS_H
#define CCS_WINDOWS_CHECKS_H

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

#endif /* CCS_WINDOWS_CHECKS_H */
