/* checks_server.h — Windows Server 角色检查表（v3 M3S-B，设计 §3.8）。
 *
 * 3 项（id 冻结，见 src/vendor/windows/checks_server.c）：
 *   win_server_role_baseline   角色基线（base / audit-only / 只读）
 *   win_server_role_services   角色必需服务正向验证（base / cp-core）
 *   win_server_role_hardening  角色链与服务器特有面（deep / audit-only）
 *
 * 事实来源：M3S-A 的 windows.roles / windows.features（只在 OS_WINDOWS
 * 时采集，非 Windows 宿主一律缺席）；3 项检查共用按扫描缓存的事实集
 * （facts_collect_cached），不各自重新探测。角色事实缺失时 3 项一律
 * F_UNSUPPORTED（不适用），不猜测、不误判。
 *
 * 本头文件另暴露少量纯函数，供 win_dangerous_services 的正向保护豁免
 * 与自检直接断言（与 winutil 的纯解析器同一模式）：角色→服务映射、
 * 角色清单按名匹配、场景角色清单、豁免判定、sc/qc·IIS·WMI·事件日志·
 * icacls 文本解析器。它们均无系统接触，任何平台可跑。 */
#ifndef CCS_WINDOWS_CHECKS_SERVER_H
#define CCS_WINDOWS_CHECKS_SERVER_H

#include <stddef.h>

#include "../../core/registry.h"

extern const struct check_item windows_server_checks[];
extern const int windows_server_checks_count;

/* 角色→必需服务映射（公开知识，代码数据表，可扩展）：
 *   DNS → DNS；DHCP → DHCPServer；Web-Server → W3SVC, WAS；
 *   FS-FileServer → LanmanServer；
 *   AD-Domain-Services → NTDS, KDC, Netlogon, DNS。
 * 返回指向静态存储的服务名数组（调用方不得修改/释放），*n_out 置个数；
 * 未知角色返回 NULL 且 *n_out 置 0。 */
const char *const *win_server_role_services(const char *role, int *n_out);

/* 角色名是否在逗号清单中：按名精确匹配（逗号边界），不是子串匹配
 *（"DN" 不命中 "DNS"）。roles_csv 为 NULL/空时返回 0。 */
int win_server_role_installed(const char *roles_csv, const char *role);

/* 仅逗号分隔的清单匹配（条目本身可含空格，如 IIS 站点名
 * "Default Web Site"）：按逗号切分、trim 后整条比对，大小写不敏感。
 * 与 win_server_role_installed 的逗号/空白分隔不同——站点/池名含空格，
 * 不能按空白切分。 */
int win_server_list_has(const char *list_csv, const char *name);

/* 场景角色清单：EV checks.win_server_role_baseline.expected_values.<key>
 * 优先，其次 [scenario] <key>（cfg_get_list 语义）；key 为
 * "required_roles" 或 "prohibited_roles"。返回 malloc'd 逗号串
 * （调用方释放），未声明时返回 NULL。 */
char *win_server_scenario_roles(const char *key);

/* 正向保护豁免判定（供 win_dangerous_services 调用）：服务属于某已安装
 * 角色的必需服务，且场景未禁止该角色时返回 1，并在 role_out（可为 NULL）
 * 回填该角色名；否则返回 0。场景 required_roles 已声明时仅当角色在其中
 * 才豁免；未声明时仅当角色不在 prohibited_roles 中才豁免。角色事实缺失
 * 时返回 0（不豁免）。 */
int win_server_service_exempt(const char *svc, char *role_out, size_t role_sz);

/* 服务是否属已安装角色的必需服务（deep12 B-P1-8 纯函数）：roles_csv/
 * feats_csv 为 windows.roles / windows.features 逗号串，逐角色查
 * ROLE_SVC_MAP 映射比对服务名（LanmanServer↔FS-FileServer 等），
 * 不再把服务名与角色名直比。任一为 NULL 按空处理；命中返回 1。 */
int win_server_service_protected_by_role(const char *svc,
                                         const char *roles_csv,
                                         const char *feats_csv);

/* RDS 角色是否已安装（deep12 B-P1-6）：windows.roles/features 含
 * Remote-Desktop-Services / RDS-RD-Server / RDS-Gateway /
 * RDS-Connection-Broker / RDS-Web-Access 任一即 1；事实缺失返回 0。 */
int win_server_rds_installed(void);

/* ---- 纯文本解析器（无系统接触； hardening 各面的检测语义） ---- */

/* sc.exe qc <svc> 输出取 BINARY_PATH_NAME：成功返回 0 并填 path_out
 *（去引号、去参数，只留可执行文件路径）；未找到返回 -1。 */
int win_server_parse_sc_qc_path(const char *text, char *path_out, size_t sz);

/* 路径是否位于系统/程序目录下（%SystemRoot%\System32、SysWOW64、
 * %ProgramFiles%、%ProgramFiles(x86)%；sysroot 为 NULL 时用 C:\Windows
 * 与 C:\Program Files* 缺省比对）。大小写不敏感；返回 1/0。 */
int win_server_path_is_system(const char *path, const char *sysroot);

/* IIS 站点/应用池枚举文本取名字：行格式 SITE=<名>|... / POOL=<名>|...；
 * 返回名字个数（names_out 为 malloc'd 数组，调用方逐项 free 后 free 数组；
 * 无命中返回 0 且 *names_out 置 NULL）。kind 为 "SITE" 或 "POOL"。 */
int win_server_parse_iis_names(const char *text, const char *kind,
                               char ***names_out);

/* WMI 事件订阅枚举文本：统计 __FilterToConsumerBinding 行数（n_bindings）
 * 与含可疑命令行的消费者数（n_suspicious，bad_out 回填首个可疑消费者
 * 的类名/命令行摘要）；text 为 NULL 返回 -1。 */
int win_server_parse_wmi2(const char *text, int *n_bindings,
                          int *n_suspicious, int *n_orphan_suspicious,
                          char *bad_out, size_t bad_sz);
int win_server_parse_wmi(const char *text, int *n_bindings, int *n_suspicious,
                         char *bad_out, size_t bad_sz);

/* wevtutil.exe el 输出是否列出指定日志名：按行精确匹配（去首尾空白后
 * 全行相等，大小写不敏感）；返回 1/0。 */
int win_server_log_listed(const char *text, const char *log);

/* icacls.exe 输出是否含过宽授权：向 Everyone / BUILTIN\Users /
 * NT AUTHORITY\Authenticated Users 授予 (F)/(M) 的行；命中返回 1 并在
 * grant_out 回填该行摘要，未命中返回 0。 */
int win_server_parse_icacls_wide(const char *text, char *grant_out,
                                 size_t grant_sz);

#endif /* CCS_WINDOWS_CHECKS_SERVER_H */
