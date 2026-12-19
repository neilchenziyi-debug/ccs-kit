/* checks_win_e.h — Windows 宽度批 D 检查表（v3 cp-win11 全补 D 片，设计 §3.6/§3.7）。
 *
 * 8 项（id 冻结，设计口径 id，与 cp_categories.c / fix_tier_defaults.conf /
 * src/main.c 修复后验证列表已有的同名引用一致，见 src/vendor/windows/checks_win_e.c）：
 *   smb_signing       SMB 签名（Access control / deep / audit-only 默认）
 *   lsass_ppl         LSA 保护 / RunAsPPL（Access control / deep / audit-only 默认）
 *   vbs_credguard     VBS / Credential Guard（Access control / deep / audit-only 默认）
 *   asr_rules         Defender ASR 规则（Antivirus / deep / audit-only 默认）
 *   bitlocker_status  BitLocker 状态（Miscellaneous / deep / audit-only，永不自动加密）
 *   user_rights       secedit 用户权限分配（Access control / deep / audit-only 默认）
 *   winrm_hardening   WinRM 加固（Access control / deep / audit-only 默认）
 *   defender_hardening Defender hardening 面（Antivirus / deep / audit-only 默认）
 *
 * 难度（接线数据见 D 片汇报；check_difficulty.c 由协调员中央接线）：
 * 8 项全部 DEEP。理由逐项见 checks_win_e.c 各节首注释与 D 片汇报 §5.5
 * 独立终审小结：8 项的共同点不是“查不到”，而是判定语义涉跨证据关联
 * （策略键 × 监听器、权限 × 主体、规则集 × 逐规则状态、卷 × 豁免），
 * 误报面宽（legacy 设备/旧驱动/企业代理/服务账户合法持权/场景远管/
 * 企业 Defender 托管），修复爆炸半径大（改 LSA/VBS/权限分配/加密状态
 * 均可致启动失败、驱动不兼容、服务中断或不可逆锁定）。deep 项首次落地
 * 默认 audit-only（§5.5）：fix 须 [core] destructive 与对应
 * [windows.*] 确认键双开，否则返回 2；bitlocker_status 无任何 fix
 * 路径（fix 恒返回 2，绝不自动加密）。
 *
 * 判定通则（本批统一，fail-closed）：
 * - 未显式配置（策略键/值缺失）→ WARN，不判 PASS、亦不判 FAIL（取默认
 *   不等于显式安全，但亦不等于显式违规；与批 B 的缺失键 WARN 口径一致）。
 * - 显式配置为不安全值 → FAIL；显式配置为安全值 → PASS。
 * - 唯一例外：user_rights 中某权限在 secedit 导出里根本不存在＝无人持有
 *   该权限 → 该权限 PASS（不存在即未授予）；asr_rules 中期望规则缺席
 *   （从未配置过）→ WARN（期望集是本工具的推荐集，非逐规则强制令）。
 * - 通道不可用时 F_UNSUPPORTED/WARN + 降级说明，不假阴性。
 *
 * 事实：本批 8 项的语义全部由 reg.exe / secedit.exe / PowerShell 静态
 * 脚本直探决定，不消费 windows.* 事实键，故不调用 facts_collect。
 * 非 Windows 宿主：各 scan 首行即诚实降级为 F_UNSUPPORTED，
 * 各 fix 返回 2（跳过），不伪造 PASS/FAIL。
 *
 * 本头文件暴露纯函数，供自检直接断言（与 checks_win_b.h 同一模式）：
 * 结构化输出解析器与逐项判定谓词。它们均无系统接触，任何平台可跑。
 * 通用解析辅助（win_a_parse_kv_lines、win_a_scenario_list、
 * win_a_parse_reg_dword）复用 checks_win_a.h，不重复实现。
 * 判定谓词返回值统一：0=PASS（安全）、1=FAIL（显式不安全）、
 * 2=WARN（未配置/未知/需人工确认）。 */
#ifndef CCS_WINDOWS_CHECKS_WIN_E_H
#define CCS_WINDOWS_CHECKS_WIN_E_H

#include <stddef.h>

#include "../../core/registry.h"

extern const struct check_item windows_win_e_checks[];
extern const int windows_win_e_checks_count;

/* ---- 纯判定谓词（数据表驱动，无系统接触；返回值 0=PASS / 1=FAIL / 2=WARN） ---- */

/* SMB 签名四值判定：srv_req/srv_en/cli_req/cli_en 各为 -1（缺失）/0/1。
 * 任一 RequireSecuritySignature != 1 → FAIL；两边 Require 均为 1 但
 * 任一 EnableSecuritySignature != 1 → WARN（要求签名却未启用协商，
 * 配置自相矛盾）；四值全为 1 → PASS。 */
int win_e_smb_signing_verdict(int srv_req, int srv_en, int cli_req,
                              int cli_en);

/* LSA 保护判定：runasppl 为 -1（两处均缺失）/0/1/2；两处来源为
 * HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL 与
 * HKLM\SOFTWARE\Policies\Microsoft\Windows\System\RunAsPPL，
 * 任一处为 1 或 2 即算启用（调用方先取两处的最大有效值传入，
 * 见 win_e_lsa_ppl_combine）。1=带 UEFI 锁启用，2=不带锁启用
 * （仅 Win11 22H2+ 生效），0=显式关闭 → FAIL，缺失 → WARN。 */
int win_e_lsa_ppl_verdict(long runasppl);
/* 合并两处 RunAsPPL 读值：任一处为 1/2 取其一（2 优先于 1？不——
 * 任一启用即启用，返回两者中“更启用”的一个：2 与 1 均启用，返回 2
 * 仅作报告区分）；任一处为 0 且另一处缺失 → 0；两处均缺失 → -1。
 * a/b 各为 -1/0/1/2。 */
long win_e_lsa_ppl_combine(long a, long b);

/* VBS / Credential Guard 判定：vbs 为 -1（缺失）/0/1
 * （EnableVirtualizationBasedSecurity），rpsf 为
 * RequirePlatformSecurityFeatures（-1 缺失），lsa 为 LsaCfgFlags
 * （-1 缺失 / 0 关闭 / 1 带 UEFI 锁启用 / 2 不带锁启用）。
 * PASS 当且仅当 vbs==1 且 lsa∈{1,2}；vbs==0 或（vbs==1 且 lsa==0）
 * → FAIL；其余（任一关键值缺失）→ WARN。rpsf 只作报告用，不入判定
 * （Secure Boot/DMA 要求属固件面，缺失不否定 CG 已启用）。 */
int win_e_credguard_verdict(int vbs, long rpsf, long lsa);

/* ---- ASR 规则（结构化行解析 + 规则集判定） ---- */

/* ASR 规则记录：行格式（reg.exe query 输出解析）
 *   "    <GUID>    REG_SZ    <0/1/2/6>"
 * （值名即规则 GUID，数据为状态串；状态亦可为 REG_DWORD 0x 形，
 * 解析器同样接受）。guid 恒为小写化后的 GUID 串。 */
struct win_e_asr_rule {
    char *guid;  /* 小写 GUID */
    long state;  /* 0=禁用，1=拦截，2=审核，6=警告；其他值原样保留 */
};
int win_e_parse_asr_rules(const char *text, struct win_e_asr_rule **rules_out,
                          int *n_out);
void win_e_free_asr_rules(struct win_e_asr_rule *v, int n);

/* GUID 是否在 Microsoft 公开的 ASR 规则目录内（19 条，大小写不敏感）；
 * standard：是否为 3 条 Standard protection 规则之一（Microsoft 建议
 * 人人启用的子集：可疑签名驱动、LSASS 凭据窃取、WMI 持久化）。 */
int win_e_asr_guid_known(const char *guid);
int win_e_asr_guid_standard(const char *guid);
/* 规则简称（报告用；未知 GUID 返回 NULL）。返回静态串，调用方不释放。 */
const char *win_e_asr_rule_name(const char *guid);
/* 单规则状态判定：1=拦截 → PASS；0=显式禁用 → FAIL；2=审核/6=警告/
 * 其他 → WARN。 */
int win_e_asr_state_verdict(long state);
/* 期望规则缺席（从未配置）→ WARN；本函数即该语义的显式命名，
 * 供 scan 与自检共用（缺席不等于显式禁用，不判 FAIL）。 */
int win_e_asr_missing_verdict(void);

/* 逗号清单是否含某项（大小写不敏感，精确匹配）。导出供自检：EV 豁免
 * 清单（BitLocker 卷、ASR 规则等）的匹配语义即此函数。 */
int win_e_csv_has(const char *csv, const char *name);

/* ---- BitLocker（结构化行解析 + 按卷判定） ---- */

/* BitLocker 卷记录：行格式（Get-BitLockerVolume 结构化输出）
 *   VOL=<挂载点>|TYPE=<OperatingSystem/FixedData/RemovableData>|
 *   PROT=<On/Off/Unknown>|LOCK=<Locked/Unlocked>|PCT=<0-100>|
 *   METHOD=<XtsAes256/XtsAes128/...>
 * PCT 缺失时为 -1。 */
struct win_e_bitlocker_vol {
    char *mount;   /* 如 C: */
    char *type;    /* OperatingSystem / FixedData / RemovableData / 其他 */
    char *prot;    /* On / Off / Unknown */
    char *lock;    /* Locked / Unlocked */
    long pct;      /* 加密百分比，-1=未知 */
    char *method;  /* 加密方法，可为空 */
};
int win_e_parse_bitlocker(const char *text, struct win_e_bitlocker_vol **vols_out,
                          int *n_out);
void win_e_free_bitlocker(struct win_e_bitlocker_vol *v, int n);

/* 卷类型是否属“固定卷”（操作系统卷/固定数据卷）：此类卷未加密即 FAIL。
 * RemovableData（可移动卷）与未知类型不在此列。 */
int win_e_bitlocker_is_fixed_type(const char *type);
/* 单卷判定：exempt=1（已列入场景豁免清单）时恒返回 WARN（只提示，
 * 不判 FAIL）；否则固定卷 PROT!=On → FAIL，可移动卷 PROT!=On → WARN，
 * PROT==On → PASS，PROT 未知 → WARN。 */
int win_e_bitlocker_vol_verdict(const struct win_e_bitlocker_vol *v, int exempt);

/* ---- 用户权限分配（secedit 导出解析 + 持有者判定） ---- */

/* secedit /export 的 [Privilege Rights] 段记录：行格式
 *   SeDebugPrivilege = *S-1-5-32-544,*S-1-5-32-551
 * 持有者逐项 trim；'*' 前缀（SID 形）原样保留。 */
struct win_e_privilege {
    char *name;      /* 如 SeDebugPrivilege */
    char **holders;  /* 持有者串数组 */
    int n_holders;
};
int win_e_parse_secedit_privileges(const char *text,
                                   struct win_e_privilege **privs_out,
                                   int *n_out);
void win_e_free_privileges(struct win_e_privilege *v, int n);

/* 权限是否在本批审计集内（10 项高风险权限，见 .c 内 WIN_E_PRIVILEGES）。 */
int win_e_privilege_audited(const char *name);
/* 持有者是否为该权限的默认允许持有者（SID 或 well-known 名，
 * 大小写不敏感；'*' 前缀可有可无）。name 须为审计集内权限，
 * 否则返回 0。 */
int win_e_holder_allowed(const char *privilege, const char *holder);
/* 该权限的允许持有者清单：EV
 * checks.user_rights.expected_values.expected_holders.<Privilege>
 * 有值时取 EV（逗号串，调用方释放），否则返回内置默认表的逗号串
 * （调用方释放；审计集外权限返回 NULL）。 */
char *win_e_expected_holders(const char *privilege);
/* secedit 导出文件为 UTF-16LE（含 BOM），须经本函数转为 UTF-8 后解析。
 * 无 BOM 时前 128 字节内含 NUL 即视为无 BOM 的 UTF-16LE，否则按 ANSI
 * 原样；UTF-16BE 不产生于 secedit，fail-closed 返回空串；代理对正确
 * 配对，孤代理/奇数尾字节记为 '?'。返回 malloc'd 串，调用方释放。 */
char *win_e_utf16le_to_utf8(const unsigned char *buf, size_t len);

/* 持有者是否列入全局豁免（EV checks.user_rights.expected_values.
 * exempt_holders，逗号串；未声明返回 0）。 */
int win_e_holder_exempt(const char *holder);

/* user_rights fix 收窄（deep10 D-32）：给定当前持有者与允许/豁免清单，
 * 返回保留持有者逗号串（malloc'd；无违规时返回 NULL 表示不改写该权限）。
 * 只移除违规持有者，合法/豁免持有者原样保留，不重置为默认表。 */
char *win_e_filter_holders(char **holders, int n_holders,
                           const char *allowed_csv,
                           const char *exempt_csv);

/* 基线外持有者自动收回（cp 画像 EV auto_revoke_nonadmin=1 或
 * [windows.userrights] auto_revoke_nonadmin=true 时开门）：只摘
 * 已解析为本地普通用户的持有者；管理员/组/服务账户/系统虚拟
 * SID/域账户/operator/未知主体不自动摘。ctx 清单为 ';' 分隔、
 * '|' 分字段：admins=名|类|SID，users/groups=名|SID，
 * services=登录账户名。 */
struct win_e_holder_ctx {
    char *admins;
    char *users;
    char *groups;
    char *services;
    char *computer;
};
int win_e_auto_revoke_enabled(const char *check_id);
int win_e_collect_holder_ctx(struct win_e_holder_ctx *ctx);
const char *win_e_holder_ctx_error(void);
int win_e_holder_scenario_revocable(const char *holder);
void win_e_free_holder_ctx(struct win_e_holder_ctx *ctx);
int win_e_holder_auto_revocable(const char *holder,
                                const struct win_e_holder_ctx *ctx,
                                const char *operator_name);

/* ---- WinRM（结构化行解析 + 策略/监听器判定） ---- */

/* WinRM 监听器记录：行格式（Get-WSManInstance 结构化输出）
 *   LISTENER=<地址>|TRANSPORT=<HTTP/HTTPS>|PORT=<5985/5986>|ENABLED=<True/False>
 * 地址可为 *（全部地址）。 */
struct win_e_winrm_listener {
    char *address;
    char *transport; /* HTTP / HTTPS / 其他 */
    long port;       /* -1=未知 */
    int enabled;     /* 1=启用，0=禁用 */
};
int win_e_parse_winrm_listeners(const char *text,
                                struct win_e_winrm_listener **ls_out,
                                int *n_out);
void win_e_free_winrm_listeners(struct win_e_winrm_listener *v, int n);

/* 单策略键判定：present=0（键缺失）→ WARN；present=1 且 value==0 →
 * PASS（已显式关闭）；present=1 且 value!=0 → FAIL（已显式放开）。 */
int win_e_winrm_policy_verdict(long value, int present);
/* 单监听器判定：未启用 → PASS；启用且 TRANSPORT==HTTP → FAIL（明文
 * 监听器）；启用且 TRANSPORT==HTTPS → PASS；启用且传输未知 → WARN。 */
int win_e_winrm_listener_verdict(const struct win_e_winrm_listener *l);

/* ---- Defender hardening（结构化行解析 + 逐维判定） ---- */

/* Defender hardening 状态：行格式（Get-MpPreference + TamperProtection
 * 注册表值结构化输出）
 *   DEF=MAPS=<0/1/2|-1>|BATFS=<True/False>|NETPROT=<0/1/2|-1>|
 *   PUA=<0/1/2|-1>|SCRIPT=<True/False>|TAMPER=<0/1|-1>
 * MAPS/NETPROT/PUA/TAMPER 为 -1 表示值缺失/未知；BATFS/SCRIPT 为
 * DisableBlockAtFirstSeen / DisableScriptScanning 的布尔值。 */
struct win_e_defender {
    long maps;              /* MAPSReporting：0=关，1=基本，2=高级 */
    int block_at_first_seen_disabled; /* DisableBlockAtFirstSeen */
    long netprot;           /* EnableNetworkProtection：0=关，1=拦截，2=审核 */
    long pua;               /* PUAProtection：0=关，1=拦截，2=审核 */
    int script_disabled;    /* DisableScriptScanning */
    long tamper;            /* TamperProtection：0=关，1=开，-1=未知 */
};
int win_e_parse_defender(const char *text, struct win_e_defender *out);

/* 逐维判定（返回值 0=PASS / 1=FAIL / 2=WARN）：
 * tamper：1→PASS，0→FAIL，-1/其他→WARN。
 * maps：1/2→PASS，0→FAIL，-1/其他→WARN。
 * block_first（DisableBlockAtFirstSeen）：False(0)→PASS，True(1)→FAIL，
 * 未知(-1)→WARN。
 * netprot/pua：1→PASS，0→FAIL，2/-1/其他→WARN。
 * script（DisableScriptScanning）：False(0)→PASS，True(1)→FAIL，未知(-1)→WARN。 */
int win_e_def_tamper_verdict(long v);
int win_e_def_maps_verdict(long v);
int win_e_def_block_first_verdict(int disabled);
int win_e_def_netprot_verdict(long v);
int win_e_def_pua_verdict(long v);
int win_e_def_script_verdict(int disabled);

#endif /* CCS_WINDOWS_CHECKS_WIN_E_H */
