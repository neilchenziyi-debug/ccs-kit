/* checks_win_c.h — Windows 宽度批 C 检查表（v3 cp-win11 全补 B 片，设计 §3.7）。
 *
 * 2 项（id 冻结，见 src/vendor/windows/checks_win_c.c）：
 *   win_scenario_baseline   场景基线齐备性汇总（Miscellaneous / User Policy / base / audit-only / 只读）
 *   win_proxy_hosts_policy  WinHTTP/IE 代理 + hosts 与 DNS 联动审计
 *                           （Miscellaneous / Access control / mid / cp-core）
 *
 * 事实：语义全部由 reg.exe / netsh.exe / PowerShell 静态脚本直探与
 * hosts 文件直读决定；场景输入复用 win_a_scenario_list（EV 优先、
 * [scenario] 回落），代理白名单另以 [windows.proxy] /
 * [windows.network] 配置段为回落（见 checks_win_c.c 文件头）。
 * 非 Windows 宿主：各 scan 首行即诚实降级为 F_UNSUPPORTED，
 * 各 fix 返回 2（跳过），不伪造 PASS/FAIL。
 *
 * 本头文件暴露纯函数，供自检直接断言（与 winutil / checks_win_a.h
 * 的纯解析器同一模式）：reg SZ 解析、netsh 代理输出解析、DNS 行
 * 解析、hosts 行解析、代理值解析、白名单判定、hosts 联动判定、
 * DNS 异常判定、 verdict 判定。它们均无系统接触，任何平台可跑。 */
#ifndef CCS_WINDOWS_CHECKS_WIN_C_H
#define CCS_WINDOWS_CHECKS_WIN_C_H

#include <stddef.h>

#include "../../core/registry.h"

extern const struct check_item windows_win_c_checks[];
extern const int windows_win_c_checks_count;

/* 场景基线键表（win_scenario_baseline 的汇总维度，顺序即报告顺序）：
 * 授权用户、管理员、必需服务、必需软件、必需共享、RDP 要求、禁止项。
 * 键的取值一律走 win_a_scenario_list（EV 优先、[scenario] 回落）。 */
extern const char *const win_c_baseline_keys[];
extern const int win_c_baseline_keys_n;

/* ---- 纯文本解析器（无系统接触；各 scan 的检测语义） ---- */

/* reg.exe query 单值输出取 REG_SZ/REG_EXPAND_SZ：值行
 * "    <名>    REG_SZ    <值>"。找到且类型匹配时返回 0 并把值拷入
 * out（outsz 含 NUL；值超长时截断仍返回 0）；否则返回 -1。
 * name 为 NULL 或 text 为 NULL 时返回 -1。 */
int win_c_parse_reg_sz(const char *text, const char *name,
                       char *out, size_t outsz);

/* netsh winhttp show proxy 输出解析：含 "Proxy Server(s) : <值>"
 * 行时返回 1 并填 server_out（bypass_out 填 "Bypass List" 行的值，
 * 无该行时置空串）；含 "Direct access (no proxy server)" 时返回 0
 *（两 out 均置空串）；两者皆无时返回 -1。server_out/bypass_out
 * 为 NULL 时跳过对应输出。 */
int win_c_parse_netsh_proxy(const char *text,
                            char *server_out, size_t server_sz,
                            char *bypass_out, size_t bypass_sz);

/* Get-DnsClientServerAddress 结构化输出取 DNS 服务器："DNS=<ip>" 行。
 * 返回 IP 个数（ips_out 为 malloc'd 数组，调用方逐项 free 后 free
 * 数组；无命中返回 0 且 *ips_out 置 NULL）。 */
int win_c_parse_dns_servers(const char *text, char ***ips_out);

/* hosts 文件行解析：一行一映射，"IP 主机名 [主机名...]"（行内 '#'
 * 后为注释；空行/注释行跳过；首 token 非 IP 形跳过该行）。
 * 每主机名产一行记录（line 为原行 trim 后文本，供 detail 举证）。
 * 返回记录个数（rows_out 为 malloc'd 数组，调用方调
 * win_c_free_hosts_rows 释放；无命中返回 0）。 */
struct win_c_hosts_row {
    char *ip;
    char *host;
    char *line;
};
int win_c_parse_hosts_rows(const char *text, struct win_c_hosts_row **rows_out,
                           int *n_out);
void win_c_free_hosts_rows(struct win_c_hosts_row *v, int n);

/* 代理值解析：ProxyServer / netsh server 形态。
 *   "host:port" / "host" / "http=host:port;https=host2:port2" /
 *   "[::1]:8080" / "http://host:port"
 * 返回条目个数（entries_out 为 malloc'd 数组，调用方调
 * win_c_free_proxy_entries 释放；空串/NULL 返回 0）。
 * proto 为 "" 表示无协议前缀的裸地址；port 为 -1 表示未带端口。 */
struct win_c_proxy_entry {
    char *proto;
    char *host;
    long port;
};
int win_c_parse_proxy_entries(const char *server,
                              struct win_c_proxy_entry **entries_out,
                              int *n_out);
void win_c_free_proxy_entries(struct win_c_proxy_entry *v, int n);

/* ---- 纯判定辅助（数据表驱动，无系统接触） ---- */

/* 代理值是否在场景白名单内（allowed_csv 为逗号清单）：
 * 任一白名单 token 与观测值全文、任一 "proto=host:port" 段、
 * 任一 host 或 host:port 大小写不敏感相等即放行。
 * server/allowed_csv 任一为 NULL/空时返回 0。 */
int win_c_proxy_allowed(const char *server, const char *allowed_csv);

/* PAC（AutoConfigURL）是否在场景白名单内：URL 的 host 与白名单
 * 任一 token 的 host（或全文）大小写不敏感相等即放行；URL 本身
 * 出现在白名单全文中亦放行。url/allowed_csv 任一为 NULL/空返回 0。 */
int win_c_pac_allowed(const char *url, const char *allowed_csv);

/* hosts 主机名是否命中劫持观察名单（与 vendor/windows/checks.c 的
 * HOSTS_WATCHLIST 同源：microsoft.com / windowsupdate.com /
 * virustotal.com / 主流 AV 域名；子串匹配，大小写不敏感）。
 * host 为 NULL 返回 0。 */
int win_c_hosts_row_hijack(const char *host);

/* 代理 + hosts 联动判定（本项唯一 FAIL 证据）：
 *   (a) 任一 hosts 行的主机名 == 代理任一条目的 host（代理名本身
 *       被 hosts 重定向）；或
 *   (b) 任一劫持观察名单行（win_c_hosts_row_hijack）的 IP ==
 *       代理任一条目的 IP 字面量（知名域名被重定向到代理 IP）。
 * 命中返回 1 并把命中行文本拷入 *link_row_out（malloc'd，调用方释放，
 * 传 NULL 时不输出）；未命中返回 0。server/rows 任一无效返回 0。
 * 注意：单独的 hosts 劫持行（不与代理值关联）不在此判定，
 * 留给 win_hosts_hijack，本项不重复判 FAIL。 */
int win_c_proxy_hosts_linked(const char *server,
                             const struct win_c_hosts_row *rows, int n,
                             char **link_row_out);

/* DNS 服务器是否异常（仅作联动佐证，单独异常永不判 FAIL）：
 * 在白名单（allowed_csv）内返回 0；环回/私网/链路本地/唯一本地
 * 地址返回 1；公网知名解析器（8.8.8.8 / 1.1.1.1 / 9.9.9.9 /
 * 208.67.222.222 等，含 v6 形态）返回 0；其余未声明公网地址返回 1。
 * ip 为 NULL/空返回 0（未知不作异常认定）。 */
int win_c_dns_anomalous(const char *ip, const char *allowed_csv);

/* 代理值 verdict（纯判定）：proxy_enabled=0 → F_PASS；
 * proxy_allowed=1 → F_PASS；hosts_linked=1 → F_FAIL；
 * 其余 → F_WARN（dns_anomalous 只影响 detail 文案，不升级等级）。
 * 返回 F_PASS / F_WARN / F_FAIL 之一。 */
int win_c_proxy_verdict(int proxy_enabled, int proxy_allowed,
                        int hosts_linked, int dns_anomalous);

/* 场景基线汇总 verdict（纯判定）：counts[i] 为第 i 个基线键的
 * 已声明项数（-1 = 未声明，0 = 声明为空）；n 为键数。
 * 全部已声明返回 F_PASS；任一缺失返回 F_WARN；永不返回 F_FAIL。
 * missing_out 收缺失键个数（可为 NULL）。 */
int win_c_baseline_verdict(const long *counts, int n, int *missing_out);

#endif /* CCS_WINDOWS_CHECKS_WIN_C_H */
