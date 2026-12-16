/* checks_win_a.h — Windows 宽度批 A 检查表（v3 M4-A，设计 §3.7）。
 *
 * 8 项（id 冻结，见 src/vendor/windows/checks_win_a.c）：
 *   win_forensics_files        取证入口/证据文件定位（Forensics Questions / base / audit-only / 只读）
 *   win_media_files            违规媒体文件清点（Policy violations: files / base / cp-core）
 *   win_group_membership       特权组成员基线（User Policy / base / cp-core）
 *   win_account_password_state 账户密码状态（Password Policy / base / cp-core）
 *   win_required_services      场景必需服务正向验证（Insecure services / base / cp-core）
 *   win_startup_folder         Startup folder 持久化清点（Malware / base / cp-core）
 *   win_screen_lock            屏幕保护锁屏策略（Login Policy / base / cp-core）
 *   win_optional_features      可选功能基线（Insecure services / base / cp-core）
 *
 * 事实：本批 8 项的语义全部由 reg.exe / sc.exe / net.exe /
 * PowerShell 静态脚本直探决定，不消费 windows.* 事实键，故不调用
 * facts_collect；需要事实的检查仍须走 facts_collect_cached()
 *（M3S-B），不得每项各调一次 facts_collect。
 * 非 Windows 宿主：各 scan 首行即诚实降级为 F_UNSUPPORTED，
 * 各 fix 返回 2（跳过），不伪造 PASS/FAIL。
 *
 * 本头文件暴露纯函数，供自检直接断言（与 winutil / checks_server.h
 * 的纯解析器同一模式）：PS 结构化输出解析器、媒体后缀判定、
 * 拒绝功能表、组 SID 映射、reg 输出解析。它们均无系统接触，
 * 任何平台可跑。 */
#ifndef CCS_WINDOWS_CHECKS_WIN_A_H
#define CCS_WINDOWS_CHECKS_WIN_A_H

#include "../../util.h"

#include <stddef.h>

#include "../../core/registry.h"

extern const struct check_item windows_win_a_checks[];
extern const int windows_win_a_checks_count;

/* ---- 纯文本解析器（无系统接触；各 scan 的检测语义） ---- */

/* 通用 "KEY=<值>" 行解析：返回 KEY 行的值个数（vals_out 为 malloc'd
 * 数组，调用方逐项 free 后 free 数组；无命中返回 0 且 *vals_out 置 NULL）。
 * key 为 "MEDIA" / "FOUND" / "STARTUP" 等前缀（不含 '='）。 */
int win_a_parse_kv_lines(const char *text, const char *key, char ***vals_out);

/* 组员枚举文本取成员：行格式 GROUP=<sid>|MEMBER=<名>（sid 为
 * "S-1-5-32-555" 等数字 SID 串）；只收指定 group_sid 的成员行。
 * 返回成员个数（members_out 同上；无命中返回 0）。group_sid 为 NULL
 * 时返回 -1。 */
int win_a_parse_group_members(const char *text, const char *group_sid,
                              char ***members_out);

/* 本地用户枚举文本取账户记录：行格式
 *   USER=<名>|ENABLED=<True/False>|PASSREQ=<True/False>|
 *   PASSEXP=<日期串|空>|NEVEREXP=<True/False>|LASTSETDAYS=<天数|-1>
 * PASSEXP 是 Get-LocalUser.PasswordExpires 的日期/空值（非布尔，
 * deep10 D-10）；password_expires 由 NEVEREXP 派生。
 * LASTSETDAYS 为密码年龄（天），-1 表示从未设置/未知。
 * 返回记录个数（users_out 为 malloc'd 数组，调用方调
 * win_a_free_users 释放；无命中返回 0）。 */
struct win_a_user {
    char *name;
    int enabled;           /* 1=启用，0=禁用 */
    int password_required; /* 1=要求密码，0=可空密码 */
    int password_expires;  /* 1=会过期，0=永不过期 */
    int never_expires;     /* 1=PasswordNeverExpires，0=否 */
    long last_set_days;    /* 密码年龄（天），-1=未知 */
};
int win_a_parse_local_users(const char *text, struct win_a_user **users_out,
                            int *n_out);
void win_a_free_users(struct win_a_user *v, int n);

/* 可选功能枚举文本取功能记录：行格式
 *   FEATURE=<名>|STATE=<Enabled/Disabled/...>
 * state：1=Enabled，0=Disabled（含 DisabledWithPayloadRemoved），
 * 2=EnablePending，3=DisablePending，-1=其他/未知（deep10 D-15）。
 * 返回记录个数（feats_out 为 malloc'd 数组，调用方调
 * win_a_free_features 释放；无命中返回 0）。 */
struct win_a_feature {
    char *name;
    int state; /* 1/0/2/3/-1，见 win_a_feature_state */
};
int win_a_parse_features(const char *text, struct win_a_feature **feats_out,
                         int *n_out);
void win_a_free_features(struct win_a_feature *v, int n);

/* reg.exe query 单值输出取 DWORD：值行 "    <名>    REG_DWORD    0x1"。
 * 找到且类型为 REG_DWORD 时返回 0 并填 *out；否则返回 -1。 */
int win_a_parse_reg_dword(const char *text, const char *name, long *out);

/* reg.exe query 输出取单值（deep10 D-07 同类全扫）：name 为空串或
 * "(Default)" 时匹配默认值行（真实输出显示 "(Default)"，本地化系统
 * 为本地化名称，故按"行首 token 后跟 REG_* 类型"识别，不比对字面名）；
 * name 含空格时按整名前缀 + 空白 + REG_* 类型匹配（D-22 同类）。
 * 成功返回 0 并填 type_out/data_out（可为 NULL 跳过）；
 * 数据超缓冲截断返回 1（deep28 B-P2-1，调用方不得把截断
 * 值当完整原值回滚）；未找到 -1。 */
int win_a_parse_reg_value(const char *text, const char *name,
                          char *type_out, size_t tsz,
                          char *data_out, size_t dsz);

/* 可选功能状态串 → state（deep10 D-15）：Enabled=1；
 * Disabled/DisabledWithPayloadRemoved=0（载荷已移除仍是禁用）；
 * EnablePending=2、DisablePending=3（待重启生效，判定方按方向处理）；
 * 其余/NULL=-1。 */
int win_a_feature_state(const char *state);

/* Pending 状态判定（deep11 E-P2-7）：state 2/3 且 want_disabled
 * （禁用表/禁止=1、必需=0）时返回 2=FAIL（方向错误且待重启）、
 * 1=WARN（方向正确但待重启生效）；非 Pending 返回 0（走常规判定）。
 * fix 不在 Pending 态反向排 DISM，须重启后复扫。 */
int win_a_feature_pending_verdict(int state, int want_disabled);

/* 屏幕保护超时判定（deep10 D-27）：0=不触发（FAIL 级，返回 1）；
 * 1..max=PASS（0）；>max=FAIL（1）；<0 缺失=WARN（2）。 */
int win_a_screensave_timeout_verdict(long timeout, long max_timeout);

/* ---- 纯判定辅助（数据表驱动，无系统接触） ---- */

/* 路径后缀是否为默认违规媒体后缀（音频/视频/种子/镜像）：
 * .mp3 .flac .wav .ogg .m4a .aac .wma .mp4 .mkv .avi .mov .wmv .flv
 * .webm .mpg .mpeg .3gp .torrent .iso。大小写不敏感；path 为 NULL 返回 0。
 * 注意：已安装游戏的清点（注册表卸载项/开始菜单）属 M5 win_installed_apps，
 * 本项只按后缀清点文件。 */
int win_a_is_media_ext(const char *path);

/* 路径是否位于 <盘>:\Windows\ 或 <盘>:\Program Files[(x86)]\
 * （锚定首分量；C:\evil\Windows\ 不算）。 */
int win_a_path_is_system_dir(const char *path);
int win_a_startup_ignored(const char *path);

/* 功能名是否在默认禁用表（TelnetClient、TFTP、SMB1Protocol 家族、
 * PowerShell v2 引擎）：启用即 FAIL，与场景声明无关。name 为 NULL 返回 0。 */
int win_a_feature_denied(const char *name);

/* 功能名是否在 IIS/FTP 观察表（IIS-WebServerRole、IIS-FTPServer、
 * IIS-FTPSvc）：启用且未声明为场景必需时 WARN，人工确认。 */
int win_a_feature_watch(const char *name);

/* 特权组名 → 数字 SID（本地化无关，PS 按 SID 枚举）：
 * "Remote Desktop Users" → S-1-5-32-555、
 * "Backup Operators" → S-1-5-32-551、"Power Users" → S-1-5-32-547。
 * 未知组名返回 NULL（Administrators 不在本批：由
 * win_guest_admin_accounts 负责）。 */
const char *win_a_group_sid(const char *group);

/* 场景期望清单：EV checks.<check_id>.expected_values.<key> 优先，
 * 其次 [scenario] <key>（cfg_get_list 语义）；key 可含 '.'（如
 * "expected_remote_desktop_users"）。返回 malloc'd 逗号串（调用方释放）；
 * deep43 A-P1-2 三态：未声明 NULL、显式空声明 ""（零基线，
 * 不回落默认/EV）、有值逗号串。 */
char *win_a_scenario_list(const char *check_id, const char *key);
/* deep27 B-P1-3/P1-5：scenario 来源门（baked/模板不计可信，
 * 与 Linux ccs_scenario_* 同口径）+ 已注入判定。 */
int win_scenario_key_present_trusted(const char *key);
int win_scenario_any_declared(void);
/* deep27 B-P2-2 + deep28 B-P1-1：reg.exe 查询结果分类。
 * 0=成功，-1=键/值不存在，-2=采集失败。classify 双查
 * out/err（reg 错误走 stderr）且认中英文缺失/拒绝文案；
 * classify_key 文案不可判时结构化探针（查键/父键存在性，
 * 与本地化文案无关）区分缺失与采集失败。 */
int win_reg_query_classify(int rc, const char *out, const char *err);
int win_reg_query_classify_key(int rc, const char *out, const char *err,
                               const char *key);
/* deep28 B-P1-8：HKCU 归属核对。scenario operator_user 已
 * 声明且与运行账户 USERNAME 不一致时返回 1 并填两名。 */
int win_hkcu_operator_mismatch(char *cur, size_t csz, char *op, size_t osz);
/* deep29 B-P2-12：reg 采集失败中央记录（首个点名+计数），
 * scan 包装/fix partial 统一取走；缺失(-1)不记录。 */
void win_reg_error_clear(void);
void win_reg_error_note(const char *key, const char *name, const char *why);
int win_reg_error_take(char *buf, size_t n);
/* deep27 B-P2-3：CIS scenario 别名整词匹配纯函数（entry 为
 * 单个声明词，words 为别名表；子串不命中，如 fingerprint
 * 不命中 print）。 */
int win_cis_alias_match(const char *entry, const char *const *words);
void win_csv_tokens(const char *csv, struct strvec *out);

#endif /* CCS_WINDOWS_CHECKS_WIN_A_H */
