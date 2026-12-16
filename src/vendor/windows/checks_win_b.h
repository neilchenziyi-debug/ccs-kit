/* checks_win_b.h — Windows 宽度批 B 检查表（v3 M5-A，设计 §3.7）。
 *
 * 7 项（id 冻结，见 src/vendor/windows/checks_win_b.c）：
 *   win_installed_apps      已安装软件清点（Policy violations / Malware / deep / audit-only 默认）
 *   win_service_baseline    非 Microsoft/第三方服务基线（Insecure services / Malware / deep / audit-only 默认）
 *   win_process_listeners   进程-监听关联（Malware / Insecure services / mid / 只读优先，fix 恒返回 2）
 *   win_windows_update_scan 待安装更新/重启待定/最后扫描时间（Updates / mid / 扫描可交互触发，安装/重启绝不默认）
 *   win_file_acl            公共目录/共享根/关键配置目录 ACL 审计（File sharing and permissions / deep / audit-only 默认）
 *   win_firewall_rules      非默认 allow 规则清点（Firewall / mid / cp-core，禁用需确认）
 *   win_browser_policies    浏览器策略/扩展/默认浏览器/下载保护（Access control / mid / cp-core，修策略键）
 *
 * 难度（check_difficulty.c）：installed_apps、service_baseline、file_acl
 * 为 DEEP（§3.2.1 deep 行：伪装系统名二进制 / 伪装名服务 / share+文件
 * 系统 ACL 叠加过宽）；其余 4 项为 MID（§3.2.1 mid 行：第三方服务按
 * 路径/签名/启动类型分层、非授权 allow rule、浏览器扩展风险、更新
 * 组合语义）。deep 项首次落地默认 audit-only（§5.5）：fix 须
 * [core] destructive 与对应 [windows.*] 确认键双开，否则返回 2；
 * 伪装类发现与 standalone exe 隔离之外的动作一律不自动执行。
 *
 * 事实：只有 win_service_baseline 消费 windows.* 事实键
 * （facts_collect_cached() 取 windows.roles/features，角色相关服务
 * 不自动禁用）；其余 6 项的语义全部由 reg.exe / sc.exe / net.exe /
 * PowerShell 静态脚本直探决定，不调用 facts_collect。
 * 非 Windows 宿主：各 scan 首行即诚实降级为 F_UNSUPPORTED，
 * 各 fix 返回 2（跳过），不伪造 PASS/FAIL。
 *
 * 本头文件暴露纯函数，供自检直接断言（与 checks_win_a.h 同一模式）：
 * PS 结构化输出解析器与伪装/路径判定。它们均无系统接触，任何平台可跑。
 * 通用解析辅助（win_a_parse_kv_lines、win_a_scenario_list、
 * win_a_parse_reg_dword）复用 checks_win_a.h，不重复实现。 */
#ifndef CCS_WINDOWS_CHECKS_WIN_B_H
#define CCS_WINDOWS_CHECKS_WIN_B_H

#include <stddef.h>

#include "../../core/registry.h"

extern const struct check_item windows_win_b_checks[];
extern const int windows_win_b_checks_count;

/* ---- 纯文本解析器（无系统接触；各 scan 的检测语义） ---- */

/* 已安装软件记录：行格式
 *   APP=<名>|VER=<版本>|PUB=<发行者>|UNINST=<卸载串>|LOC=<安装位置>
 * （注册表卸载项；UNINST/LOC 可为空）或 winget 增强行
 *   WINGET=<名>|ID=<winget id>|VER=<版本>
 * from_winget：1=winget 行，0=注册表行。
 * 返回记录个数（apps_out 为 malloc'd 数组，调用方调
 * win_b_free_apps 释放；无命中返回 0）。 */
struct win_b_app {
    char *name;
    char *ver;
    char *pub;
    char *uninst;
    char *loc;
    char *winget_id; /* winget 行的 id；注册表行时为空串 */
    int from_winget; /* 1=winget 增强输入，0=注册表卸载项 */
};
int win_b_parse_apps(const char *text, struct win_b_app **apps_out,
                     int *n_out);
void win_b_free_apps(struct win_b_app *v, int n);

/* 必需软件正向判定（纯函数；供 win_required_software scan 与自检共用）：
 * deep9 P2-41 后为规范化精确匹配（不再子串）：名称 trim/折叠空白/
 * 大小写不敏感，且剥离 DisplayName 尾部的括号限定与版本号
 * （"Notepad++ (64-bit x64)"→"Notepad++"）后与 required 全等才算
 * 命中——"Chrome" 不再命中 "Google Chrome"，场景须写完整显示名。
 * required 可写 "名称@C:\\期望安装路径前缀"：此时还须 InstallLocation
 * 以该前缀开头（大小写不敏感、斜杠归一），路径不符/为空按缺失计
 * （Answer Key 的默认安装位置惩罚项靠此判定）。返回缺失项数，
 * missing_out 为 malloc'd 缺失名数组（调用方逐项 free 后 free 数组，
 * 可为 NULL）。 */
int win_b_required_software_missing(const struct win_b_app *apps, int na,
                                    char **required, int nreq,
                                    char ***missing_out);

/* 已命中必需项中 InstallLocation 为空（无法校验默认安装位置）的
 * 个数（deep9 P2-41：InstallLocation 采而不用之修——scan 对此
 * 报 WARN 人工复核，不静默 PASS）。纯函数。 */
int win_b_required_software_unverified_loc(const struct win_b_app *apps,
                                           int na, char **required,
                                           int nreq);

/* winget upgrade 输出解析（deep9 P2-40 W26/C-W04）：返回可升级
 * 包数；输出含 "No available upgrade found"/"No installed package
 * found" 类无升级文案返回 0；无表头/分隔行（无法解析）返回 -1，
 * 调用方降级 WARN 人工核查，不假阴性。纯文本解析。 */
int win_b_parse_winget_upgrade_count(const char *text);

/* Apache httpd.conf 文本判定（deep9 P2-40 C-W29 Windows 侧）：
 * 返回 1=存在生效的 "ServerSignature Off"（忽略注释行、大小写）；
 * 0=有 ServerSignature 但非 Off；-1=无该指令（默认 On）。纯函数。 */
int win_b_apache_serversignature_off(const char *conf_text);

/* 服务基线记录：行格式
 *   SVC=<名>|DISP=<显示名>|PATH=<二进制路径>|START=<Auto/Manual/Disabled/...>|
 *   STATE=<Running/Stopped/...>|STARTNAME=<运行账户>|SIG=<Valid/NotSigned/...>|MS=<True/False>
 * SIG 为 Get-AuthenticodeSignature 状态（SYS=System32 内置路径未验签，
 * ERR=验签失败）；MS 为签名者是否含 Microsoft。
 * 返回记录个数（svcs_out 为 malloc'd 数组，调用方调
 * win_b_free_services 释放；无命中返回 0）。 */
struct win_b_service {
    char *name;
    char *display;
    char *path;       /* 二进制路径（已去引号/参数），可为空 */
    char *start_mode; /* Auto/Manual/Disabled/Boot/System/... */
    char *state;      /* Running/Stopped/... */
    char *start_name; /* 运行账户 */
    char *sig;        /* Valid/NotSigned/HashMismatch/UnknownError/ERR/SYS/... */
    int ms_signed;    /* 1=签名者含 Microsoft，0=否 */
};
int win_b_parse_services(const char *text, struct win_b_service **svcs_out,
                         int *n_out);
void win_b_free_services(struct win_b_service *v, int n);

/* 监听记录：行格式
 *   LISTEN=<地址>:<端口>|PROTO=<TCP/UDP>|PID=<pid>|PROC=<进程名>|
 *   PATH=<进程路径>|PPID=<父 pid>|PPROC=<父进程名>|
 *   SIG=<Valid/NotSigned/...>|MS=<True/False>
 * PPID 为 -1 表示父进程已退出/未知；PATH 可为空（进程已退出）。
 * 返回记录个数（ls_out 为 malloc'd 数组，调用方调
 * win_b_free_listeners 释放；无命中返回 0）。 */
struct win_b_listener {
    char *local; /* 监听地址（含端口前的部分，如 0.0.0.0 / :: / 127.0.0.1） */
    long port;
    char *proto; /* TCP/UDP */
    long pid;
    char *proc;  /* 进程名 */
    char *path;  /* 进程路径，可为空 */
    long ppid;   /* -1=父进程已退出/未知 */
    char *pproc; /* 父进程名，可为空 */
    char *sig;
    int ms_signed;
};
int win_b_parse_listeners(const char *text, struct win_b_listener **ls_out,
                          int *n_out);
void win_b_free_listeners(struct win_b_listener *v, int n);

/* 更新状态行：行格式
 *   UPDATE=LASTSCAN_DAYS=<天数|-1>|INSTALL_DAYS=<天数|-1>|
 *   REBOOT=<True/False>|PENDING=<个数|-1>
 * LASTSCAN_DAYS/INSTALL_DAYS 为 -1 表示注册表无最后成功时间；
 * PENDING 为 -1 表示 COM 搜索失败（数量未知）。
 * 成功解析返回 0 并填 *out；无 UPDATE 行返回 -1。 */
struct win_b_update {
    long last_scan_days; /* -1=未知 */
    long install_days;   /* -1=未知 */
    int reboot_pending;  /* 1=待重启，0=否 */
    long pending;        /* -1=未知 */
};
int win_b_parse_update(const char *text, struct win_b_update *out);

/* ACL 记录：行格式
 *   ACL=<路径>|OWNER=<owner SID>|EW=<0/1>|GW=<0/1>|ER=<0/1>|AW=<0/1>
 * EW/GW/AW：Everyone/Guests/匿名登录对该路径有写入类权限
 * （Modify/FullControl/Write）；ER：Everyone 有读取类权限。
 * 返回记录个数（acls_out 为 malloc'd 数组，调用方调
 * win_b_free_acls 释放；无命中返回 0）。 */
struct win_b_acl {
    char *path;
    char *owner; /* owner SID，如 S-1-5-18 / S-1-1-0 */
    int everyone_write;
    int guests_write;
    int everyone_read;
    int anon_write;
};
int win_b_parse_acls(const char *text, struct win_b_acl **acls_out,
                     int *n_out);
void win_b_free_acls(struct win_b_acl *v, int n);

/* 防火墙规则记录：行格式
 *   RULE=<唯一名>|DISP=<显示名>|DIR=<Inbound/Outbound>|ACT=<Allow/Block>|
 *   EN=<0/1>|PROF=<Domain,Private,Public...>|PROG=<程序路径>|
 *   SVC=<服务名>|PROTO=<TCP/UDP/Any>|PORT=<本地端口>|REMOTE=<远端地址>|
 *   GRP=<规则组>|EXISTS=<0/1>
 * PROG/SVC/PORT/REMOTE/GRP 可为空；EXISTS 为 PROG 文件是否存在
 * （PROG 为空时为 1）。
 * 返回记录个数（rules_out 为 malloc'd 数组，调用方调
 * win_b_free_fw_rules 释放；无命中返回 0）。 */
struct win_b_fw_rule {
    char *name;    /* 唯一名（Disable-NetFirewallRule -Name 用） */
    char *display;
    char *dir;
    char *action;
    int enabled;
    char *profile;
    char *program;
    char *service;
    char *proto;
    char *localport;
    char *remoteaddr;
    char *group;
    char *owner;       /* deep44 A-14 */
    char *policystore; /* deep44 A-14 */
    int prog_exists; /* 1=程序文件存在或无程序，0=程序文件缺失 */
};
int win_b_parse_fw_rules(const char *text, struct win_b_fw_rule **rules_out,
                         int *n_out);
void win_b_free_fw_rules(struct win_b_fw_rule *v, int n);

/* ---- 纯判定辅助（数据表驱动，无系统接触） ---- */

/* 名（不含路径/后缀）是否为 Windows 系统二进制名
 * （svchost/csrss/lsass/smss/winlogon/services/explorer/dllhost/
 * spoolsv/conhost/fontdrvhost/dwm/taskhostw/...）。大小写不敏感；
 * 传入完整路径时先取 basename 再去后缀。name 为 NULL 返回 0。 */
int win_b_is_system_binary_name(const char *name);

/* 路径是否在 %SystemRoot%\System32（或 SysWOW64）下；无反斜杠的
 * 裸名（如 "svchost.exe"）且为系统二进制名时亦视为系统路径。
 * path 为 NULL 返回 0。 */
int win_b_path_is_system(const char *path);

/* 路径是否在用户可写目录下（\Temp\、AppData、Users\Public、
 * Downloads、Desktop、ProgramData、\Users\<name>\ 下非 Program
 * Files/System32 位置）。path 为 NULL 返回 0。 */
int win_b_path_in_user_writable(const char *path);

/* 服务是否疑似伪装（§3.2.1 deep 语义）：服务名或二进制 basename
 * 为系统二进制名，但二进制路径不在 System32 下；或二进制
 * basename 为系统二进制名而签名者非 Microsoft。
 * path 为空时只按服务名判（名==系统名且路径缺失→可疑）。
 * 返回 1=疑似伪装，0=否。 */
int win_b_service_is_masquerade(const char *svc_name, const char *path,
                                int ms_signed);

/* owner SID 是否为宽松主体（Everyone S-1-1-0 / Guests
 * S-1-5-32-546 / 匿名登录 S-1-5-7）。sid 为 NULL 返回 0。 */
int win_b_owner_is_loose(const char *sid);

/* 防火墙规则组是否为 Windows 内置组（组名以 '@' 开头，或在
 * 内置组名表内）。group 为 NULL 返回 0。 */
int win_b_fw_group_builtin(const char *group);

/* 服务 PathName → 可执行路径（deep10 D-18）：去引号；未加引号含空格
 * 时取到 .exe/.sys/.dll/.com 后缀边界（C:\Program Files\Vendor\svc.exe
 * 不截成 C:\Program）；%SystemRoot%/%windir% 前缀按 sysroot 展开
 * （sysroot 为 NULL 时保留 %SystemRoot% 形）。成功返回 0。 */
int win_b_parse_service_path(const char *pathname, const char *sysroot,
                             char *out, size_t sz);

/* 默认禁止软件名级匹配（deep10 D-44，AK #28-#31）：WildTangent、
 * WinDirStat、Wireshark（名称级，规范化精确/前缀词边界，不子串误伤
 * 如 "Wireshark Helper" 命中、"NotWireshark" 不命中）。 */
int win_b_default_prohibited_app(const char *name);

/* 应用是否判禁止（deep12 B-P1-4，scan/fix 共用）：required 优先于
 * prohibited 与默认禁止清单；csv 为逗号串可为 NULL。 */
int win_b_app_is_prohibited(const char *name, const char *required_csv,
                            const char *prohibited_csv);

/* MSI 产品 GUID 形态校验（deep12 B-P2-8）：{8-4-4-4-12} 十六进制。 */
int win_b_msi_guid_is_valid(const char *guid);

/* 监听端点是否系统/临时端点（deep10 D-26）：PID 4（System，SMB
 * 445/139 等内核监听）或 UDP 且端口 >=49152（临时客户端端点，
 * 非服务端监听）。返回 1 时 scan 只计数不告警。 */
int win_b_listener_is_system_or_ephemeral(long pid, const char *proto,
                                          long port);

/* deep40 A-P1-2: browser ProgId/name normalization, one
 * table both directions (chrome == ChromeHTML). */
const char *win_b_browser_canonical(const char *v, char *buf,
                                    size_t bufsz);
int win_b_browser_match(const char *progid, const char *expected);

#endif /* CCS_WINDOWS_CHECKS_WIN_B_H */
