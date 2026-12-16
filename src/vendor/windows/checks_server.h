/* checks_server.h — Windows Server 角色检查表（v3 M3S-B，设计 §3.8）。
 *
 * 13 项（id 冻结，见 src/vendor/windows/checks_server.c）：
 *   win_server_role_baseline   角色基线（base / audit-only / 只读）
 *   win_server_role_services   角色必需服务正向验证（base / cp-core）
 *   win_server_role_hardening  角色链与服务器特有面（deep / audit-only）
 *   deep14 Server 2022 专属 10 项（只进 windows-server/cp-winsrv/
 *   cp-server2022 启用集，绝不进 win11/cp-win11 工作站画像）：
 *   win_server_dc_policy / win_server_ldap_hardening /
 *   win_server_sysvol_guard / win_server_priv_groups /
 *   win_server_fw_default_inbound / win_server_audit_advanced /
 *   win_server_prohibited_apps / win_server_service_hardening /
 *   win_server_domain_users / win_server_dns_dhcp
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

/* ---- deep14 Server 2022 纯函数（无系统接触，供自检断言） ---- */

/* Server 2022 身份判定：1=是（product_type=Server 且 build=20348，
 * 或 Server 且 caption 含 "Server 2022"），0=不是（Client 任意
 * build——含与 Server 2022 同为 10.0.20348 的 ver 形态、Server
 * 其他 build 如 17763/26100），-1=信息不足不猜（product_type
 * 缺失时仅凭 build/caption 不判定）。 */
int win_server2022_identity(const char *product_type, const char *build,
                            const char *caption);

/* DC 判定（纯函数）：product_type_raw=LanmanNT 返回 1，
 * ServerNT/WinNT 返回 0；原值缺失/未知返回 -1（roles 含
 * AD-Domain-Services 只说明角色已装、未必已提升为 DC，不据此
 * 判定——roles_csv 参数保留作未来交叉证据，现不单独定案）。 */
int win_server_dc_verdict(const char *product_type_raw,
                          const char *roles_csv);

/* 本机 DC 探测：reg query ProductOptions\ProductType（缓存）；
 * 1=DC，0=非 DC，-1=无法判定（非 Windows/工具失败）。本地账户
 * API（Get-LocalUser/net user 本地语义）在 DC 上语义不同，
 * 工作站式账户检查据此守卫。 */
int win_server_host_is_dc(void);

/* 路径是否为 AD 保护路径（SYSVOL/NETLOGON/NTDS 目录段，段边界
 * 精确匹配、大小写不敏感、/ 与 \\ 均作分隔符）：命中路径绝不
 * 删除、绝不改 ACL（deep12 P0 教训的路径级锁死；共享名级保护
 * 见 checks.h win_share_is_protected）。NULL/空返回 0。 */
int win_server_path_is_protected(const char *path);

/* KEY=value 行取值（行首锚定、键精确匹配）：成功返回 0 并填
 * *out（严格整数，尾随垃圾返回 -1）；未找到返回 -1。 */
int win_server_kv_long(const char *text, const char *key, long *out);

/* DC 域密码策略 scan/fix 静态 PowerShell 脚本（供自检断言）：
 * scan 只读输出 KEY=value；fix 先备份当前策略（Export-Clixml +
 * secedit /export 到 %TEMP% 时间戳文件）再只收紧不达标项，
 * 幂等、绝不写任何账户口令。返回静态串（勿释放）。 */
const char *win_server_dc_policy_scan_script(void);
const char *win_server_dc_policy_fix_script(void);

/* 禁用软件内置清单匹配（游戏/P2P/远程控制/hacking/媒体）：
 * display_name 命中返回 1 并在 cat_out 回填类别，否则 0。
 * 词界匹配（"Steam" 不命中 "Steamer"）。场景 required_software
 * 豁免由调用方处理。 */
int win_server_prohibited_app_match(const char *display_name,
                                    char *cat_out, size_t cat_sz);

/* 特权组移除防锁死判定：candidate 可安全移出 Domain Admins
 * 返回 1。条件全满足才 1：candidate 在 members_csv 中、未被
 * declared_csv 声明、不是内置 Administrator、不是当前用户、
 * 且 declared 中至少一人确实在组内（防把组清空锁死）。
 * 成员名可带 DOMAIN\\ 前缀，按裸名比对。 */
int win_server_priv_removal_safe(const char *members_csv,
                                 const char *declared_csv,
                                 const char *candidate,
                                 const char *current_user);

/* SNMP 社区串文本（每行 COMMUNITY=<名>）是否含 public/private
 * 默认社区串：含返回 1。 */
int win_server_snmp_community_bad(const char *text);

/* 防火墙 profile 文本（每行 PROFILE=<名>|INBOUND=<动作>）中
 * 指定 profile 的默认入站动作：1=Block，0=其他，-1=未找到。 */
int win_server_fw_default_inbound(const char *text, const char *profile);
int win_server_fw_profile_enabled(const char *text, const char *profile);

/* 关键服务（AD DS/DNS/DHCP/文件/RDS/IIS 等角色必需）：命中
 * 返回 1，任何禁用类 fix 必须跳过（防配置 deny 清单误伤）。 */
int win_server_critical_service(const char *svc);

/* deep18 B P1-10 角色服务拉起资格（纯函数）：required_roles
 * 已声明时只有声明内角色可拉起；未声明时非 prohibited 角色
 * 可拉起，prohibited 绝不拉起。AD-Domain-Services 另须
 * is_dc==1（已提升为 DC）——角色已装未提升时拉起
 * NTDS/KDC/Netlogon/DFSR 会失败或误启域服务。csv 可 NULL。 */
int win_server_role_fix_eligible(const char *role,
                                 const char *required_csv,
                                 const char *prohibited_csv,
                                 int is_dc);

/* 服务是否在 scenario required_services 声明内（EV
 * win_scenario_baseline.required_services 优先，其次
 * [scenario] required_services）：命中返回 1。禁用类检查
 * 据此豁免（场景必需服务绝不停）。 */
int win_server_service_required(const char *svc);

/* deep14 cp 旁路（见 checks_server.c）：cp 画像 EV
 * win_scenario_baseline.cp_destructive=true 时可逆/场景驱动类
 * fix 放行；win_cp_gate(confirm)=cp 旁路或 confirm+destructive
 * 双开；win_cp_destructive_gate=cp 旁路或 destructive。 */
int win_cp_destructive_allowed(void);
int win_cp_gate(int confirm_bool);
int win_cp_destructive_gate(void);

/* ---- deep14 E CIS Server 2022 覆盖补齐纯函数 ---- */
/* 注册表行判定：mode 见 checks_server.c enum cis_mode（0 eq/1 ge/
 * 2 le_pos/3 range/4 set2/5 set3/6 sz/7 absent/8 multi）；
 * 返回 0 达标 1 不达标。multi 行不走本函数（见下）。 */
int win_server_cis_row_verdict(int mode, long target, long target2,
                               long target3, int present, long value);
/* auditpol 全文子类别成功/失败判定：0 满足 1 不满足 -1 未找到 */
int win_server_cis_audit_verdict(const char *text, const char *subcat,
                                 int need_success, int need_failure);
/* 用户权限持有者判定：mode 0 子集 / 1 包含；0 达标 1 不达标 */
int win_server_cis_rights_verdict(const char *holders_csv,
                                  const char *allowed_csv, int mode);
/* 新检查行数（未知 id 返回 -1） */
int win_server_cis_row_count(const char *check_id);
/* deep17 P0-2 REG_MULTI_SZ 集合判定：kind 0 精确集合 /
 * 1 空或单项 / 2 空；expected_pipe 以 '|' 连接。0 达标 1 不达标 */
int win_server_cis_multi_verdict(const char *expected_pipe, int kind,
                                 int present, const char *actual);
struct win_server_cis_reg_row {
    const char *cis, *key, *name, *sz;
    long target;
    int audit, mode, scope;
    long target2, target3;
    const char *scenario_tag;
    int multi_kind;
};
int win_server_cis_reg_row_at(const char *check_id, int idx,
                              struct win_server_cis_reg_row *out);

/* ---- deep19 纯判定 helper ---- */
void win_server_cis_target_desc(int mode, long t, long t2, long t3,
                                const char *sz, int multi_kind,
                                char *buf, size_t bufsz);
const char *win_server_sid_name(const char *sid);
void win_server_sid_annotate(const char *csv, char *buf, size_t bufsz);
int win_server_priv_group_count(void);
int win_server_priv_group_at(int idx, const char **group, int *strict);
int win_server_credguard_target(int is_dc);
int win_server_dhcp_self_authorized(const char *dns_names_text,
                                    const char *hostname);
int win_server_dns_dynamic_update_verdict(const char *value);
int win_server_fw_port_covered(const char *ports_text, int port);
/* deep20 P2-13 结构化覆盖：PORT/PROTO/PROFILE/REMOTE/PROGRAM
 * 五维全过才算覆盖（限定型规则判未覆盖，fix 降 MANUAL）。 */
int win_server_fw_port_covered2(const char *rules_text, int port,
                                const char *proto);
/* 防火墙启用/默认 Block 前必需入站放行清点（P1-5）：按已装角色/
 * DC 身份/scenario required_services 推导必需端口，查启用中入站
 * allow 规则覆盖；返回缺失端口数（missing_out 填 "53/DNS ..." 清单），
 * 0=全覆盖，-1=无法清点（规则查询失败）。 */
int win_server_fw_missing_required_ports(char *missing_out, size_t sz);

#endif /* CCS_WINDOWS_CHECKS_SERVER_H */
