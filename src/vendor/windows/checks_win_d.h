/* checks_win_d.h — Windows 宽度批 C 检查表（v3 cp-win11 全补 C 片，设计 §3.7/§1.2）。
 *
 * 11 项（id 冻结，见 src/vendor/windows/checks_win_d.c；全部 base 或 mid，无 deep）：
 *   wdigest            WDigest 明文凭据缓存（Access control / base / cp-core）
 *   anon_access        匿名访问限制（Access control / base / cp-core）
 *   remote_registry    RemoteRegistry 服务独立面（Access control / base / cp-core）
 *   autoplay           自动播放策略（Access control / base / cp-core）
 *   smartscreen        系统级 SmartScreen 策略（Access control / base / cp-core）
 *   remote_assist      远程协助策略（Access control / base / cp-core）
 *   ps_logging         PowerShell 模块/脚本块日志（Access control / base / cp-core）
 *   print_hardening    PrintNightmare 策略面（Access control / mid / cp-core，只修策略键）
 *   firewall_logging   防火墙日志配置（Firewall / mid / cp-core）
 *   eventlog_retention 事件日志保留策略/最大尺寸（Access control / mid / cp-core）
 *   interactive_logon  交互式登录策略（Login Policy / base / cp-core）
 *
 * fix_tier 说明（设计 §5.3）：11 项全部定为 cp-core。逐项理由见 .c 文件头与
 * 汇报：没有一项属于 §5.3 第 3 类“通用加固面”（LSASS PPL / VBS-CredGuard /
 * ASR / BitLocker 之类）；全部修复均为可逆的单用途注册表/策略键写入或
 * netsh 日志配置，不停服务（print_hardening 明确不碰 Spooler 服务；
 * remote_registry 的停服+禁用与已是 cp-core 的 win_dangerous_services
 * deny-list 动作为同一动作，不扩大破坏面）。若协调员对其中某项另有裁定，
 * 以 fix_tier_override 单项覆盖为准，本文件不自设档位。
 *
 * 事实：本批 11 项的语义全部由 reg.exe / sc.exe / netsh.exe 直探决定，
 * 不消费 windows.* 事实键，故不调用 facts_collect。
 * 非 Windows 宿主：各 scan 首行即诚实降级为 F_UNSUPPORTED，
 * 各 fix 返回 2（跳过），不伪造 PASS/FAIL。
 *
 * 本头文件暴露纯函数，供自检直接断言（与 win_a / win_b 的纯解析器同一
 * 模式）：reg 输出解析、sc 输出解析、netsh 防火墙日志解析与各判定求值
 * 器。它们均无系统接触，任何平台可跑。 */
#ifndef CCS_WINDOWS_CHECKS_WIN_D_H
#define CCS_WINDOWS_CHECKS_WIN_D_H

#include <stddef.h>

#include "../../core/registry.h"

extern const struct check_item windows_win_d_checks[];
extern const int windows_win_d_checks_count;

/* ---- 纯文本解析器（无系统接触；各 scan 的检测语义） ---- */

/* reg.exe query 单值输出取 DWORD：值行 "    <名>    REG_DWORD    0x1"。
 * 找到且类型为 REG_DWORD 时返回 0 并填 *out；否则返回 -1。 */
int win_d_parse_reg_dword(const char *text, const char *name, long *out);

/* reg.exe query 单值输出取 REG_SZ/REG_EXPAND_SZ：找到且类型相符时返回 0
 * 并填 out（截断保 NUL）；否则返回 -1。 */
int win_d_parse_reg_sz(const char *text, const char *name, char *out, size_t sz);

/* sc.exe query/qc 输出解析：query_text 取 STATE 行（4=RUNNING 为运行中），
 * qc_text 取 START_TYPE 行（2=AUTO，3=DEMAND，4=DISABLED）。两段都解析成功
 * 返回 0；任一段缺失/无法解析返回 -1。任一 text 为 NULL 返回 -1。 */
struct win_d_service {
    int running;    /* 1=运行中，0=已停止 */
    int start_type; /* sc START_TYPE 数值：2=AUTO，3=DEMAND，4=DISABLED */
};
int win_d_parse_sc_status(const char *query_text, const char *qc_text,
                          struct win_d_service *out);

/* netsh advfirewall show allprofiles logging 输出解析：按
 * "Domain/Private/Public Profile Settings:" 分段，每段内取
 * File Name / Max File Size(KB) / Log Dropped Packets(Yes/No) /
 * Log Successful Connections(Yes/No)。返回解析到的 profile 段数
 * （0–3，out 为调用方提供的数组，max_n 为容量）；text 为 NULL 返回 -1。
 * 未给出的字段保留哨兵：filename 为 ""，maxsize_kb/log_dropped/log_success
 * 为 -1（未知）。 */
struct win_d_fw_log {
    char profile[16];   /* "domain" / "private" / "public" */
    char filename[260]; /* 日志路径，""=未给出 */
    long maxsize_kb;    /* -1=未知 */
    int log_dropped;    /* 1=Yes，0=No，-1=未知 */
    int log_success;    /* 1=Yes，0=No，-1=未知 */
};
int win_d_parse_fw_logging(const char *text, struct win_d_fw_log *out, int max_n);

/* sc START_TYPE 数值 → sc.exe config 的 start= 参数名
 * （2→"auto"，3→"demand"，4→"disabled"）；其他值返回 NULL。 */
const char *win_d_start_type_name(int start_type);

/* ---- 纯判定求值器（返回值：0=PASS，1=FAIL，2=WARN/无法判定） ---- */

/* 通用 DWORD 期望值判定：缺失（present=0）→ WARN；等于期望值 → PASS；
 * 否则 → FAIL。 */
int win_d_eval_dword(long actual, int present, long expected);

/* wdigest：UseLogonCredential=1 → FAIL（启用明文缓存）；=0 → PASS；
 * 缺失 → WARN（现代 Windows 默认关闭，无法断言 FAIL，须人工确认）。 */
int win_d_wdigest_eval(long v, int present);

/* autoplay：NoDriveTypeAutoRun=255（0xFF，全部禁用）→ PASS；已给出但
 * 不是 255 → FAIL；缺失 → FAIL（系统默认放行自动播放）。 */
int win_d_autoplay_eval(long v, int present);

/* smartscreen：EnableSmartScreen>=1 → PASS；=0 → FAIL；
 * 缺失 → WARN（策略键未托管，功能默认开启但未强制，须人工确认）。 */
int win_d_smartscreen_eval(long v, int present);

/* remote_assist：fAllowUnsolicited / fAllowToGetHelp 任一已给出且为 1
 * → FAIL；任一缺失 → WARN；两值均为 0 → PASS。 */
int win_d_remote_assist_eval(long unsol, int has_unsol, long help, int has_help);

/* ps_logging：模块日志与脚本块日志任一已给出且为 0 → FAIL；
 * 任一缺失 → WARN；两值均为 1 → PASS。 */
int win_d_ps_logging_eval(long mod, int has_mod, long sb, int has_sb);
/* ModuleNames 是否已配置（deep10 D-28）：有=0 PASS，无=2 WARN。 */
int win_d_ps_module_names_eval(int has_names);

/* anon_access：RestrictAnonymous / RestrictAnonymousSAM 任一缺失 → FAIL
 * （系统默认 0=放行）；已给出且 < 期望值 → FAIL；均 >= 期望值 → PASS。 */
int win_d_anon_eval(long ra, int has_ra, long sam, int has_sam,
                    long exp_ra, long exp_sam);

/* remote_registry：运行中或启动类型不是 DISABLED(4) → FAIL；
 * 已停止且启动类型为 DISABLED → PASS。 */
int win_d_remote_registry_eval(int running, int start_type);

/* print_hardening 策略键判定：RestrictDriverInstallationToAdministrators
 * 期望 1，NoWarningNoElevationOnInstall/Update 期望 0。已给出但不符
 * → FAIL；任一缺失 → WARN（默认语义因版本而异，须人工确认）；全符 → PASS。
 * 注意：本求值器只判策略键，Spooler 服务状态另由 scan 以 WARN 报告，
 * 不进 FAIL（停服务须场景确认）。 */
int win_d_print_policy_eval(long restrict_install, int has_restrict,
                            long no_install, int has_no_install,
                            long no_update, int has_no_update);

/* firewall_logging 单 profile 判定：日志路径为空、MaxFileSize 未知或
 * < min_kb、LogDroppedPackets 不是 Yes → FAIL；否则 PASS。
 * LogSuccessfulConnections 不参与判定（仅作 INFO 展示）。 */
int win_d_fw_log_eval(const struct win_d_fw_log *e, long min_kb);

/* eventlog_retention 单日志判定：MaxSize 或 Retention 任一缺失 → WARN；
 * MaxSize < min_kb*1024 字节，或 Retention 为 0（随满覆盖）或
 * < min_secs（0xFFFFFFFF=永不覆盖，视为无限）→ FAIL；否则 PASS。 */
int win_d_eventlog_eval(long maxsize_bytes, int has_max,
                        long retention, int has_ret,
                        long min_maxsize_kb, long min_retention_secs);

/* interactive_logon 法律声明判定：require_notice=0 → PASS（不要求）；
 * 要求时 caption 或 text 为空 → FAIL；EV 给出精确期望文本且不符 → FAIL；
 * 否则 PASS。exp_caption/exp_text 为 NULL 或 "" 表示只要求非空。 */
int win_d_legal_notice_eval(const char *caption, const char *text,
                            int require_notice,
                            const char *exp_caption, const char *exp_text);

/* deep14 G：CIS 注册表策略基线表（win_cis_baseline）。
 * cmp：0 等于 / 1 ≥ / 2 ≤ / 3 在 1..want / 4 为 {1,2}；audit=1 只报告不写；
 * want_sz 非空为 REG_SZ 条目。表以 cis=NULL 结尾。 */
struct win_cis_reg {
    const char *cis;
    const char *key;
    const char *name;
    long want;
    int cmp;
    int audit;
    const char *want_sz;
    const char *label;
    /* deep16 B-P1-3：场景面标签（winrm/print/credssp/rpc/smb）。scenario
     * required_services/required_software/required_roles 声明对应依赖时该行
     * 降 MANUAL 不自动写；未声明照常自动修。NULL=无场景面。 */
    const char *scenario_tag;
};
const struct win_cis_reg *win_cis_baseline_table(int *n_out);
int win_cis_reg_verdict(const struct win_cis_reg *e, int has, long cur);

#endif /* CCS_WINDOWS_CHECKS_WIN_D_H */
