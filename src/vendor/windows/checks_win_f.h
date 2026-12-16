/* checks_win_f.h — Windows 新立 2 项检查（v3 cp-win11 全补 F 片，设计 §3.2.1 deep 矩阵
 * forensics D1/D2 检测转正；§3.4 第 3 条 56→58 的 2 项另行立项）。
 *
 * 2 项（id 冻结，见 src/vendor/windows/checks_win_f.c）：
 *   win_wmi_persistence  WMI 事件订阅持久化（Malware / deep / audit-only 默认）
 *   win_ifeo_hijack      IFEO 调试器劫持 + AppInit_DLLs 注入（Malware / deep 转 mid / cp-core）
 *
 * 立项说明（协调员已定；设计原先未点名这两项，见 §3.7/§3.2.1 与覆盖率复核 §3.4）：
 * 两项均把 M5-B forensics D1 已实现并自检过的 deep 检测（WMI 三元组、
 * IFEO/AppInit）转正为独立检查项：同一检测语义，一处在 forensics 子命令
 * 输出候选底稿，一处进 list-checks/profile 启用集——这是口径决定（复核
 * §3.4 第 6 条），不是重复实现。与现有检查无重叠：win_schedtasks_persistence
 * 管计划任务、win_runkeys_persistence 管 Run 键、win_startup_folder 管启动
 * 文件夹，WMI 是第三种持久化机制；win_service_baseline 管服务基线，不读
 * IFEO/AppInit 键。Winlogon Shell/Userinit 与 Run 键变体（RunOnce/Policies）
 * 仍留在 forensics D1，不进本片（避免与 runkeys 检查语义重叠）。
 *
 * 难度（check_difficulty.c 由协调员接线）：win_wmi_persistence 为 DEEP
 * （§3.2.1 持久化行 deep 第 2 项：WMI event subscription，首次落地先审计）；
 * win_ifeo_hijack 为 MID（§3.2.1 持久化行 deep 第 3 项的 registry Run 键变体/
 * IFEO/AppInit 面中可精确判定、可安全修复的一半；fileless 链仍留在 forensics，
 * 不进本项）。deep 项首次落地默认 audit-only（§5.5）：WMI fix 恒返 2；
 * IFEO fix 为 cp-core（只删判 FAIL 的项，白名单不动，先 reg export 备份）。
 *
 * 事实：本片 2 项的语义全部由 reg.exe / PowerShell 静态脚本直探决定，
 * 不消费 windows.* 事实键，故不调用 facts_collect。
 * 非 Windows 宿主：各 scan 首行即诚实降级为 F_UNSUPPORTED，
 * 各 fix 返回 2（跳过），不伪造 PASS/FAIL。
 *
 * 本头文件暴露纯函数，供自检直接断言（与 checks_win_a.h/checks_win_b.h
 * 同一模式）：WMI/IFEO/AppInit 结构化输出解析器与纯判定辅助。它们均无
 * 系统接触，任何平台可跑。通用解析辅助（win_a_parse_kv_lines、
 * win_a_scenario_list、win_a_parse_reg_dword）复用 checks_win_a.h，
 * 不重复实现。 */
#ifndef CCS_WINDOWS_CHECKS_WIN_F_H
#define CCS_WINDOWS_CHECKS_WIN_F_H

#include <stddef.h>

#include "../../core/registry.h"

extern const struct check_item windows_win_f_checks[];
extern const int windows_win_f_checks_count;

/* ---- 纯文本解析器（无系统接触；各 scan 的检测语义） ---- */

/* WMI 订阅记录：一个条目对应一条 Binding（或一条孤儿记录）。
 * 夹具式行（与 forensics fr_win_wmi_text (a) 同格式）：
 *   Filter: Name=<名> Query=<WQL>
 *   Consumer: Name=<名> [Class=<CIM 类>] CommandLine=<命令行模板>
 *   Binding: Filter=<名> Consumer=<名>
 * Format-List 行（与 forensics (b) 同格式，真机 Get-CimInstance
 * root/subscription | Format-List 输出；Binding 的 Filter/Consumer 值为
 * __EventFilter.Name="<名>" 形式的对象引用）：
 *   Name : <名> / Query : <WQL> / Class : <CIM 类> /
 *   CommandLineTemplate : <模板> / ScriptText : <脚本> /
 *   Filter : <引用> / Consumer : <引用>
 * complete：1=Filter+Consumer+Binding 三者齐全（构成订阅）；0=孤儿
 * （无 Binding 的 Filter/Consumer，或 Binding 引用了不存在的部件）。
 * 孤儿条目只有 filter 或只有 consumer 一侧有值（另一侧为 NULL）；
 * query/cmd/consumer_class 无值时为空串（非 NULL）。 */
struct win_f_wmi_sub {
    char *filter;         /* Filter 名；孤儿 consumer 时为 NULL */
    char *consumer;       /* Consumer 名；孤儿 filter 时为 NULL */
    char *query;          /* Filter 的 WQL；无 filter 时为空串 */
    char *cmd;            /* Consumer 命令行模板（ActiveScript 时为 ScriptText）；无 consumer 时为空串 */
    char *consumer_class; /* Consumer CIM 类；未知时为空串 */
    int complete;         /* 1=三元组齐全，0=孤儿 */
};
int win_f_parse_wmi(const char *text, struct win_f_wmi_sub **subs_out,
                    int *n_out);
void win_f_free_wmi_subs(struct win_f_wmi_sub *v, int n);

/* IFEO 调试器劫持记录：行格式（与 forensics fr_win_ifeo_text 同格式）
 * (a) reg query /s 输出：子键头行
 *     HKEY_...\Image File Execution Options\<映像>
 *     + 缩进值行 "Debugger    REG_SZ    <命令>"
 * (b) 紧凑单行：
 *     ImageFileExecutionOptions\<映像>\Debugger    REG_SZ    <命令>
 * debugger 为空串表示该映像无 Debugger 值（本解析器只收有 Debugger
 * 值行的条目；无值子键不产生条目）。
 * 返回记录个数（out 为 malloc'd 数组，调用方调 win_f_free_ifeo 释放；
 * 无命中返回 0）。 */
struct win_f_ifeo {
    char *image;    /* 被劫持的目标映像名，如 notepad.exe；未知时为 "unknown" */
    char *debugger; /* Debugger 值（命令）；可含参数；SilentProcessExit 条目为 MonitorProcess */
    int wow64;      /* 1=来自 WOW6432Node 32 位面（deep10 D-17） */
    unsigned long global_flag; /* DWORD；have_global_flag 区分未读到 */
    int have_global_flag; /* IFEO GlobalFlag 值；-1=未读到（0x200=静默退出监控） */
};
int win_f_parse_ifeo(const char *text, struct win_f_ifeo **out, int *n_out);
void win_f_free_ifeo(struct win_f_ifeo *v, int n);

/* AppInit_DLLs 记录：行式（与 forensics fr_win_appinit_text 同格式）
 *   AppInit_DLLs    REG_SZ    <dll 列表，空格分隔>
 *   LoadAppInit_DLLs    REG_DWORD    0x1
 * dlls：DLL 列表原文（无 AppInit_DLLs 行时为空串）；load：1=启用、
 * 0=未启用、-1=未读到；have_dlls/have_load：对应行是否出现过。
 * 成功解析返回 0 并填 *out；text 或 out 为 NULL 返回 -1。 */
struct win_f_appinit {
    char *dlls;     /* DLL 列表原文；无行时为空串 */
    long load;      /* 1=启用，0=未启用，-1=未读到 */
    int have_dlls;  /* 1=读到 AppInit_DLLs 行 */
    int have_load;  /* 1=读到 LoadAppInit_DLLs 行 */
    long require_signed; /* RequireSignedAppInit_DLLs：1/0/-1 未读到（D-34） */
    int have_require_signed;
};
int win_f_parse_appinit(const char *text, struct win_f_appinit *out);
void win_f_free_appinit(struct win_f_appinit *v);

/* ---- 纯判定辅助（数据表驱动，无系统接触） ---- */

/* WMI 订阅是否为系统自带（公开知识的内置订阅；M7 真机复核扩充）：
 * BVTFilter/BVTConsumer（WMI 内置验证订阅）、SCM Event Log Consumer
 * （服务控制管理器事件日志消费），或 NTEventLogEventConsumer 类且命令
 * 行模板为空（只记日志，不执行代码）。任一参数为 NULL 按空串处理；
 * 全部判据都不命中返回 0。 */
int win_f_wmi_is_system_sub(const char *filter, const char *consumer,
                            const char *consumer_class, const char *cmd);

/* WMI 订阅是否可疑（FAIL 判据）：三元组齐全、Filter/Consumer 均非空、
 * 命令行模板非空、且非系统自带订阅。孤儿（complete=0）或空命令行模板
 * 的完整订阅返回 0（scan 中另行 WARN，不判 FAIL）。s 为 NULL 返回 0。 */
int win_f_wmi_sub_is_suspicious(const struct win_f_wmi_sub *s);

/* Debugger 命令是否指向系统调试器：路径在 %SystemRoot%\System32 或
 * SysWOW64 下，或裸名为 vsjitdebugger.exe/ntsd.exe/cdb.exe/
 * windbg.exe/windbgx.exe。cmd 为 NULL/空返回 1（无值可判，不 flag）。 */
int win_f_debugger_is_system(const char *cmd);

/* Debugger 命令是否在场景白名单内（EV checks.win_ifeo_hijack.
 * expected_values.allowed_debuggers，逗号串）：全命令精确匹配、
 * 首 token（可执行体路径）精确匹配、或 basename 匹配，大小写不敏感。
 * allowed_csv 为 NULL/空返回 0。 */
int win_f_debugger_is_allowed(const char *cmd, const char *allowed_csv);

/* IFEO 条目是否可疑（FAIL 判据）：Debugger 值非空、非系统调试器、
 * 且不在场景白名单内。e 为 NULL 返回 0。 */
int win_f_ifeo_is_suspicious(const struct win_f_ifeo *e,
                             const char *allowed_csv);

/* AppInit_DLLs 列表中有几个非白名单 DLL（FAIL 计数）：DLL 列表按
 * 空格/逗号/分号切分（双引号内空格保留）；逐个与 allowed_csv
 * （EV checks.win_ifeo_hijack.expected_values.allowed_appinit_dlls，
 * 逗号串）做全路径精确匹配或 basename 匹配，大小写不敏感。
 * 注意：与 IFEO 不同，AppInit DLL 没有“系统目录豁免”——任务指定的
 * 判定就是“非空且含非白名单 DLL 即 FAIL”，系统目录 DLL 同样须进
 * 白名单才放行（见 checks_win_f.c 注释与 F 片汇报 §5.5 备注）。
 * dlls 为 NULL/空返回 0。 */
/* SilentProcessExit 解析（deep10 D-17）：reg query /s 输出中
 * SilentProcessExit\\<映像> 子键的 MonitorProcess 值，条目复用
 * win_f_ifeo（debugger=MonitorProcess 命令）。 */
int win_f_parse_silent_exit(const char *text, struct win_f_ifeo **out,
                            int *n_out);

/* AppInit fix 过滤（deep10 D-34）：只保留白名单 DLL，返回 malloc'd
 * 空格分隔串（全被移除时为空串）；白名单 DLL 不连带清掉。 */
char *win_f_filter_appinit_dlls(const char *dlls, const char *allowed_csv);

int win_f_count_suspicious_appinit_dlls(const char *dlls,
                                        const char *allowed_csv);

#endif /* CCS_WINDOWS_CHECKS_WIN_F_H */
