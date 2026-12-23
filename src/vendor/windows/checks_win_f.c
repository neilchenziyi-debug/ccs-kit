/* checks_win_f.c — Windows 新立 2 项检查（v3 cp-win11 全补 F 片，56→58 的 2 项另行立项）。
 *
 *   win_wmi_persistence  WMI 事件订阅持久化（Malware / deep / audit-only 默认）
 *   win_ifeo_hijack      IFEO 调试器劫持 + AppInit_DLLs 注入（Malware / mid / cp-core）
 *
 * 来源：M5-B forensics D1 已实现并自检过的 deep 检测转正（WMI 三元组、
 * IFEO/AppInit）；检测语义与 forensics fr_win_wmi_text/fr_win_ifeo_text/
 * fr_win_appinit_text 对齐，同一检测在 forensics 子命令与检查表两处
 * 出现是口径决定（覆盖率复核 §3.4 第 3、6 条），设计原先未点名这两项，
 * 本片为“新增立项”，不是设计 §3.7 点名项。
 *
 * 1) win_wmi_persistence（DEEP，fix 默认 audit-only）：
 *    枚举 ROOT\subscription 下 __EventFilter + __EventConsumer +
 *    __FilterToConsumerBinding 三元组。判定：三元组齐全、命令行模板非空、
 *    且非系统自带订阅即 FAIL（detail 列出 Filter/Consumer/Binding 三者
 *    与命令）；孤儿记录（缺任一部件）只 WARN、不判 FAIL（未构成订阅，
 *    与 forensics WMI-ORPHAN 语义一致）；空命令行模板的完整订阅只 WARN
 *    （未构成有效执行载荷）。系统自带订阅白名单为内置小表（BVTFilter/
 *    BVTConsumer、SCM Event Log Consumer、空模板的 NTEventLogEventConsumer），
 *    M7 真机复核扩充。fix 恒返 2（audit-only）：删除 WMI 订阅高风险
 *    （误删企业监控/安全代理订阅会断监控；三元组删除顺序错误会留孤儿），
 *    须 §5.5 终审后才可放开。与 win_schedtasks_persistence（计划任务）、
 *    win_runkeys_persistence（Run 键）无重叠：WMI 是第三种持久化机制。
 * 2) win_ifeo_hijack（MID，fix_tier cp-core）：
 *    IFEO：reg query /s 枚举 HKLM\...\Image File Execution Options 下各
 *    子键的 Debugger 值；Debugger 指向非系统二进制且不在场景白名单内
 *    即 FAIL。系统调试器 = 路径在 %SystemRoot%\System32/SysWOW64 下，
 *    或裸名为 vsjitdebugger.exe/ntsd.exe/cdb.exe/windbg.exe/windbgx.exe
 *    （与 forensics“系统目录外才 SUSPECT”一致；注意 forensics 用
 *    \windows\system32 子串，本项另要求路径以 Windows/SystemRoot 开头，
 *    堵住 C:\Users\evil\system32\fake.exe 这类假 System32 分量）。
 *    AppInit：AppInit_DLLs 非空且含非白名单 DLL 即 FAIL（任务指定判定；
 *    与 forensics 的差别：forensics 只在 LoadAppInit_DLLs=1 时报警，
 *    本项 Load=0 也判 FAIL——残留条目翻转为 1 即生效，属 dormant 风险，
 *    Load 值写进 detail 供人工研判；且 AppInit DLL 没有“系统目录豁免”，
 *    系统目录 DLL 同样须进 EV 白名单才放行，见头文件注释）。
 *    EV：checks.win_ifeo_hijack.expected_values.allowed_debuggers /
 *    allowed_appinit_dlls（EV 优先，其次 [scenario] 同名键）。
 *    fix（cp-core）：只删判 FAIL 的项，白名单不动；每项先 reg export
 *    备份到 %TEMP%\ccs-ifeo-<随机>.reg / ccs-appinit-<随机>.reg（96 位
 *    随机后缀，D4-P1-7；回滚：reg import 该文件，随机名见修复日志的
 *    base64 步骤），脚本内写前判存在（已存在即 throw，/y 只消提示，
 *    不再无条件覆盖）、写后判重解析点；再删 Debugger 值 / 清空
 *    AppInit_DLLs；备份失败时 throw 阻断后续删除（ONFAIL_ABORT）。
 *    删除是 destructive 动作，须 [core] destructive 单开门（与批 A/B
 *    同语义；本项无专用 [windows.ifeo] 确认键，协调员接线时如需可追加）。
 *    未在真机验证。
 *    与 win_startup_folder（启动文件夹）、win_service_baseline（服务
 *    基线）均无重叠：本项只读 IFEO 与 Windows\AppInit 键。
 *    Winlogon Shell/Userinit 与 Run 键变体（RunOnce/Policies）仍只在
 *    forensics D1，不进本片（避免与 runkeys 检查语义重叠）。
 *
 * 通则（与 vendor/windows/checks_win_b.c 对齐）：
 * - 本文件绝不 include windows.h，只用 engine/config/txn 接口，
 *   因此可在 Linux 上做语法检查；Windows 真机运行验证未做（M7 验收）。
 * - scan 只读：PowerShell 只走 -EncodedCommand 静态脚本（动态值不进
 *   -Command 字符串）；reg.exe 直传 argv；fix 只向 txn 排队动作，
 *   destructive 动作一律走 txn/确认/备份，绝不直接删除任何东西。
 * - PowerShell 输出考虑非英文系统：脚本首行统一置 $OutputEncoding
 *   与 [Console]::OutputEncoding 为 UTF-8；Format-List 后接
 *   Out-String -Width 4096，避免长 WQL/命令行被截断（forensics 真机
 *   分支未加 -Width，本项已加，见 M7 复核项）。
 * - 非 Windows 宿主：各 scan 首行即 F_UNSUPPORTED，各 fix 返回 2，
 *   不伪造 PASS/FAIL（Linux 宿主上不尝试执行任何 Windows 工具）。
 * - 场景白名单缺失时不误判：IFEO 无白名单声明时只按“系统调试器”豁免；
 *   AppInit 无白名单声明时非空即 FAIL（任务指定判定；空=未声明时若
 *   DLLs 为空仍为 PASS）。
 * - 每项都有明确降级路径：通道不可用时 F_UNSUPPORTED/WARN + 降级
 *   说明，不假阴性（见各 scan 的通道失败分支）。
 *
 * 本片消费的配置/期望值：
 *   EV win_ifeo_hijack.allowed_debuggers（逗号串，缺省空=未声明）
 *   EV win_ifeo_hijack.allowed_appinit_dlls（逗号串，缺省空=未声明）
 *   [core] destructive（bool，缺省 0：IFEO fix 确认门）
 *   win_wmi_persistence 无 EV（系统自带订阅白名单为内置小表）
 */
#include "checks_win_f.h"
#include "checks_server.h"
#include "../../config.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../engine/winutil.h"
#include "../../util.h"
#include "checks_win_a.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define WIN_F_IFEO_KEY "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"
#define WIN_F_IFEO_KEY_WOW "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"
#define WIN_F_SILENT_KEY "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit"
#define WIN_F_WINDOWS_KEY "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows"
#define WIN_F_WINDOWS_KEY_WOW "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows"

/* ---------- 通用辅助（与 vendor/windows/checks_win_b.c 同口径的小副本） ---------- */

static char **split_lines(const char *content, int *n_out)
{
    struct strvec sv = {0};
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (!nl) { sv_push_dup(&sv, p); break; }
        size_t len = (size_t)(nl - p);
        while (len > 0 && p[len - 1] == '\r') len--;
        sv_push(&sv, xstrndup(p, len));
        p = nl + 1;
    }
    *n_out = (int)sv.n;
    return sv.v;
}

static void free_lines(char **v, int n)
{
    for (int i = 0; i < n; i++) free(v[i]);
    free(v);
}

/* 逗号分隔的清单：拆成 trim 后的 token（空 token 跳过；条目本身可含空格）。 */
static void csv_tokens(const char *csv, struct strvec *out)
{
    /* deep44 A-11 unified grammar (schema/ps1 same):
     * quoted item = one token (commas/spaces kept);
     * closing quote must be followed by comma/space/end
     * (apostrophe in O'Brien kept); junk after closing
     * quote until comma discarded; unclosed quote takes
     * the rest; unquoted items split on commas only. */
    if (!csv) return;
    const char *p = csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            const char *e = p;
            while (*e) {
                if (*e == q &&
                    (q == '"' || e[1] == '\0' || e[1] == ',' ||
                     e[1] == ' ' || e[1] == '\t'))
                    break;
                e++;
            }
            if (e > p) sv_push(out, xstrndup(p, (size_t)(e - p)));
            p = *e ? e + 1 : e;
            while (*p && *p != ',') p++; /* discard junk */
            continue;
        }
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        if (len > 0) sv_push(out, xstrndup(p, len));
        p = e ? e + 1 : p + len;
    }
}

static EngResult run_av(const char *const *argv)
{
    return eng_shell_argv((const char **)argv);
}

/* 运行静态 PowerShell 脚本（-EncodedCommand + -ExecutionPolicy Bypass，
 * 无 profile；动态值不得直接拼进 script，须先经 ps_sq_escape 转义）。 */
static EngResult run_ps_static(const char *script)
{
    /* deep12 B-P2-2：注入 ccsE 转义函数供 pipe 字段拼接使用 */
    /* deep44 A-7: non-terminating errors must not
     * become empty-set fake PASS */
    char *full = str_fmt("$ErrorActionPreference='Stop';%s%s",
                         WIN_PS_PIPE_ESCAPE_FN, script);
    char *enc = win_ps_encoded_command(full);
    free(full);
    if (!enc) {
        EngResult r;
        r.rc = -1; r.out = xstrdup(""); r.err = xstrdup("encoded command failed"); r.truncated = 0;
        return r;
    }
    const char *av[8];
    av[0] = "powershell.exe";
    av[1] = "-NoProfile";
    av[2] = "-NonInteractive";
    av[3] = "-ExecutionPolicy";
    av[4] = "Bypass";
    av[5] = "-EncodedCommand";
    av[6] = enc;
    av[7] = NULL;
    EngResult r = eng_shell_argv(av);
    free(enc);
    return r;
}

/* ---- fix 排队辅助（txn_queue_run_steps 深拷贝 argv，排队后可释放） ---- */
static void q_argv(struct txn *t, const char *const *argv, int required, int onfail)
{
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = (const char **)argv;
    st.onfail = (unsigned char)onfail;
    txn_queue_run_steps(t, &st, 1, required);
}

static void q_ps(struct txn *t, const char *script, int required)
{
    /* deep45 A-9: non-terminating cmdlet errors must
     * fail the step, not exit 0 as fake success */
    char *full = str_fmt("$ErrorActionPreference='Stop';%s",
                         script);
    char *enc = win_ps_encoded_command(full);
    free(full);
    if (!enc) return;
    const char *av[8];
    av[0] = "powershell.exe";
    av[1] = "-NoProfile";
    av[2] = "-NonInteractive";
    av[3] = "-ExecutionPolicy";
    av[4] = "Bypass";
    av[5] = "-EncodedCommand";
    av[6] = enc;
    av[7] = NULL;
    q_argv(t, av, required, ONFAIL_ABORT);
    free(enc);
}

/* PowerShell 单引号字符串转义（' → ''），返回 malloc'd */
static char *ps_sq_escape(const char *s)
{
    struct sbuf sb;
    sb_init(&sb);
    for (const char *p = s; *p; p++) {
        if (*p == '\'') sb_add(&sb, "''");
        else sb_addn(&sb, p, 1);
    }
    return sb.buf ? sb.buf : xstrdup("");
}

/* ---- scan 探测辅助 ---- */
/* 非 Windows 宿主诚实降级：本片各 scan 首行调用，fix 首行返回 2。 */
static int win_f_is_windows(void)
{
    return eng_probe()->os == OS_WINDOWS;
}

static void win_f_unsupported(struct findings *out, const char *what)
{
    findings_add(out, F_UNSUPPORTED,
                 "非 Windows 宿主（%s 只在 Windows 上采集），本项不适用", what);
}

/* PowerShell 脚本公共首行：统一 UTF-8 输出编码，缓解非英文系统
 * 重定向后控制台编码导致的非 ASCII 路径/用户名乱码。 */
#define WIN_F_PS_PREAMBLE \
    "$OutputEncoding=[System.Text.Encoding]::UTF8;" \
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"

/* ---------- WMI 解析内部记录（可增长数组，无固定上限） ---------- */

struct win_f_filter_rec { char *name; char *query; int bound; };
struct win_f_consumer_rec { char *name; char *cmd; char *class; int bound; };
struct win_f_binding_rec { char *filter; char *consumer; char *consumer_class; };

/* 对象引用取值：__EventFilter.Name="<名>" / Name=<名> / 纯名三种形态。
 * （与 forensics fr_wmi_extract_name 同语义，静态副本。） */
static void win_f_extract_ref_name(const char *v, char *out, size_t n)
{
    out[0] = '\0';
    if (!v) return;
    const char *q = strstr(v, "Name=\"");
    if (q) {
        q += 6;
        const char *e = strchr(q, '"');
        size_t len = e ? (size_t)(e - q) : strlen(q);
        if (len >= n) len = n - 1;
        memcpy(out, q, len);
        out[len] = '\0';
        return;
    }
    q = strstr(v, "Name=");
    if (q) {
        q += 5;
        const char *e = q;
        while (*e && *e != ',' && *e != ' ' && *e != '"') e++;
        size_t len = (size_t)(e - q);
        if (len >= n) len = n - 1;
        memcpy(out, q, len);
        out[len] = '\0';
        return;
    }
    while (*v == ' ' || *v == '\t') v++;
    size_t len = strlen(v);
    while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t' || v[len - 1] == '\r')) len--;
    if (len >= n) len = n - 1;
    memcpy(out, v, len);
    out[len] = '\0';
}

/* dt: class from ref like CommandLineEventConsumer.Name="X" */
static void win_f_extract_ref_class(const char *v, char *out, size_t n)
{
    out[0] = '\0';
    if (!v) return;
    const char *dot = strstr(v, ".Name=");
    if (!dot) return;
    const char *st = dot;
    while (st > v && (isalnum((unsigned char)st[-1]) || st[-1] == '_'))
        st--;
    size_t len = (size_t)(dot - st);
    if (len >= n) len = n - 1;
    memcpy(out, st, len);
    out[len] = '\0';
    /* generic base class in refs carries no identity */
    if (strncmp(out, "__", 2) == 0) out[0] = '\0';
}

/* 行内 "KEY=<token>" 取值：token 止于空白（Name=/Class=/Filter= 等）。 */
static void win_f_token_after(const char *line, const char *key, char *out, size_t n)
{
    out[0] = '\0';
    if (!line || !key) return;
    const char *p = strstr(line, key);
    if (!p) return;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    const char *e = p;
    while (*e && *e != ' ' && *e != '\t' && *e != '\r') e++;
    size_t len = (size_t)(e - p);
    if (len >= n) len = n - 1;
    memcpy(out, p, len);
    out[len] = '\0';
}

/* 行内 "KEY=<行尾>" 取值：值取到行尾并 trim（Query=/CommandLine= 等，值内可含空格）。 */
static void win_f_rest_after(const char *line, const char *key, char *out, size_t n)
{
    out[0] = '\0';
    if (!line || !key) return;
    const char *p = strstr(line, key);
    if (!p) return;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    size_t len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\r')) len--;
    if (len >= n) len = n - 1;
    memcpy(out, p, len);
    out[len] = '\0';
}

static int win_f_add_filter(struct win_f_filter_rec **v, int *n, int *cap,
                            const char *name, const char *query)
{
    if (!name || !*name) return 0;
    for (int i = 0; i < *n; i++)
        if (strcmp((*v)[i].name, name) == 0) return 0;
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *v = xrealloc(*v, (size_t)*cap * sizeof(struct win_f_filter_rec));
    }
    (*v)[*n].name = xstrdup(name);
    (*v)[*n].query = xstrdup(query ? query : "");
    (*v)[*n].bound = 0;
    (*n)++;
    return 1;
}

static int win_f_add_consumer(struct win_f_consumer_rec **v, int *n, int *cap,
                              const char *name, const char *cmd, const char *class)
{
    if (!name || !*name) return 0;
    for (int i = 0; i < *n; i++)
        if (strcmp((*v)[i].name, name) == 0 &&
            strcasecmp((*v)[i].class, class ? class : "") == 0) return 0;
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *v = xrealloc(*v, (size_t)*cap * sizeof(struct win_f_consumer_rec));
    }
    (*v)[*n].name = xstrdup(name);
    (*v)[*n].cmd = xstrdup(cmd ? cmd : "");
    (*v)[*n].class = xstrdup(class ? class : "");
    (*v)[*n].bound = 0;
    (*n)++;
    return 1;
}

static void win_f_add_binding(struct win_f_binding_rec **v, int *n, int *cap,
                              const char *filter, const char *consumer,
                              const char *consumer_class)
{
    if (!filter || !*filter || !consumer || !*consumer) return;
    for (int i = 0; i < *n; i++)
        if (strcmp((*v)[i].filter, filter) == 0 &&
            strcmp((*v)[i].consumer, consumer) == 0 &&
            strcasecmp((*v)[i].consumer_class,
                       consumer_class ? consumer_class : "") == 0) return;
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *v = xrealloc(*v, (size_t)*cap * sizeof(struct win_f_binding_rec));
    }
    (*v)[*n].filter = xstrdup(filter);
    (*v)[*n].consumer = xstrdup(consumer);
    (*v)[*n].consumer_class = xstrdup(consumer_class ? consumer_class : "");
    (*n)++;
}

/* ---------- 纯文本解析器（无系统接触；供 scan 与自检共用） ---------- */

int win_f_parse_wmi(const char *text, struct win_f_wmi_sub **subs_out,
                    int *n_out)
{
    if (subs_out) *subs_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_f_filter_rec *filters = NULL;
    struct win_f_consumer_rec *consumers = NULL;
    struct win_f_binding_rec *bindings = NULL;
    int nf = 0, nc = 0, nb = 0, cf = 0, cc = 0, cb = 0;
    char pending_name[128] = "";
    char pending_class[128] = "";
    char pending_cmd[512] = "";
    char pending_bfilter[128] = "";
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        if (strncasecmp(t, "Filter:", 7) == 0) {
            /* 夹具式：Filter: Name=X Query=...（无 Query= 时只记名） */
            char nm[128] = "", q[512] = "";
            win_f_token_after(t, "Name=", nm, sizeof(nm));
            win_f_rest_after(t, "Query=", q, sizeof(q));
            win_f_add_filter(&filters, &nf, &cf, nm, q);
        } else if (strncasecmp(t, "Filter :", 8) == 0) {
            /* Format-List Binding 块：Filter : <引用> */
            win_f_extract_ref_name(t + 8, pending_bfilter, sizeof(pending_bfilter));
        } else if (strncasecmp(t, "Binding:", 8) == 0) {
            /* 夹具式：Binding: Filter=X Consumer=Y（X/Y 可为对象引用） */
            char fn[128] = "", cn[128] = "";
            const char *fv = strstr(t, "Filter=");
            const char *cv = strstr(t, "Consumer=");
            if (fv && cv) {
                char fra[256] = "", cra[256] = "";
                win_f_token_after(t, "Filter=", fra, sizeof(fra));
                win_f_extract_ref_name(fra, fn, sizeof(fn));
                win_f_rest_after(t, "Consumer=", cra, sizeof(cra));
                win_f_extract_ref_name(cra, cn, sizeof(cn));
                char ccl[128] = "";
                win_f_extract_ref_class(cra, ccl, sizeof(ccl));
                win_f_add_binding(&bindings, &nb, &cb, fn, cn, ccl);
            }
        } else if (strncasecmp(t, "Consumer:", 9) == 0) {
            /* 夹具式：Consumer: Name=X [Class=...] CommandLine=... */
            char nm[128] = "", cl[128] = "", cmd[512] = "";
            win_f_token_after(t, "Name=", nm, sizeof(nm));
            win_f_token_after(t, "Class=", cl, sizeof(cl));
            if (strstr(t, "CommandLine="))
                win_f_rest_after(t, "CommandLine=", cmd, sizeof(cmd));
            else if (strstr(t, "CommandLineTemplate="))
                win_f_rest_after(t, "CommandLineTemplate=", cmd, sizeof(cmd));
            else if (strstr(t, "ScriptText="))
                win_f_rest_after(t, "ScriptText=", cmd, sizeof(cmd));
            else if (strstr(t, "ExecutablePath="))
                win_f_rest_after(t, "ExecutablePath=", cmd, sizeof(cmd));
            win_f_add_consumer(&consumers, &nc, &cc, nm, cmd, cl);
        } else if (strncasecmp(t, "Consumer :", 10) == 0) {
            /* Format-List Binding 块：Consumer : <引用>，补全一条 Binding */
            if (pending_bfilter[0]) {
                char cn[128] = "", ccl[128] = "";
                win_f_extract_ref_name(t + 10, cn, sizeof(cn));
                win_f_extract_ref_class(t + 10, ccl, sizeof(ccl));
                win_f_add_binding(&bindings, &nb, &cb, pending_bfilter, cn, ccl);
                pending_bfilter[0] = '\0';
            }
        } else if (strncasecmp(t, "Name :", 6) == 0) {
            /* 新块开始：先 flush 旧 consumer 块（deep12 B-P2-1：
             * 载荷全空的 consumer 此前不入表，binding 永不完整只
             * WARN；有 Class 行的块必为 consumer，空载荷也入表） */
            if (pending_name[0] && pending_class[0])
                win_f_add_consumer(&consumers, &nc, &cc, pending_name,
                                   pending_cmd, pending_class);
            char *v = trim(t + 6);
            snprintf(pending_name, sizeof(pending_name), "%s", v);
            pending_class[0] = '\0';
            pending_cmd[0] = '\0';
        } else if (strncasecmp(t, "Class :", 7) == 0) {
            char *v = trim(t + 7);
            snprintf(pending_class, sizeof(pending_class), "%s", v);
        } else if (strncasecmp(t, "Query :", 7) == 0) {
            char *v = trim(t + 7);
            win_f_add_filter(&filters, &nf, &cf, pending_name, v);
            pending_name[0] = '\0';
            pending_class[0] = '\0';
        } else if (strncasecmp(t, "CommandLineTemplate :", 20) == 0 ||
                   strncasecmp(t, "CommandLine :", 14) == 0 ||
                   strncasecmp(t, "ExecutablePath :", 16) == 0 ||
                   strncasecmp(t, "ScriptText :", 12) == 0 ||
                   strncasecmp(t, "ScriptFilename :", 16) == 0 ||
                   strncasecmp(t, "Filename :", 10) == 0 ||
                   strncasecmp(t, "ToLine :", 8) == 0) {
            /* 载荷字段（deep12 B-P2-1 补 Filename/ScriptFilename/
             * ToLine：LogFile/SMTP/ActiveScript 载荷此前不采集，
             * consumer 不入表、binding 不完整只 WARN）。首个非空
             * 载荷记入 pending_cmd，块结束时 flush。 */
            const char *v = strchr(t, ':') + 1;
            char *tv = trim((char *)v);
            if (*tv && !pending_cmd[0])
                snprintf(pending_cmd, sizeof(pending_cmd), "%s", tv);
        }
    }
    /* EOF flush 最后一个 consumer 块 */
    if (pending_name[0] && pending_class[0])
        win_f_add_consumer(&consumers, &nc, &cc, pending_name,
                           pending_cmd, pending_class);
    free_lines(lines, nl);
    /* 组装：每条 Binding 一条订阅；再把未绑定的 Filter/Consumer
     * 各补一条孤儿订阅（complete=0）。 */
    struct win_f_wmi_sub *subs = NULL;
    int n = 0, cap = 0;
    for (int i = 0; i < nb; i++) {
        struct win_f_filter_rec *f = NULL;
        struct win_f_consumer_rec *c = NULL;
        for (int k = 0; k < nf; k++)
            if (strcmp(filters[k].name, bindings[i].filter) == 0) f = &filters[k];
        for (int k = 0; k < nc; k++) {
            if (strcmp(consumers[k].name, bindings[i].consumer) != 0)
                continue;
            if (bindings[i].consumer_class[0]) {
                if (strcasecmp(consumers[k].class,
                               bindings[i].consumer_class) == 0)
                    c = &consumers[k];
            } else if (!c || (c->cmd[0] == '\0' && consumers[k].cmd[0]))
                c = &consumers[k]; /* prefer payload-bearing */
        }
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            subs = xrealloc(subs, (size_t)cap * sizeof(struct win_f_wmi_sub));
        }
        subs[n].filter = xstrdup(bindings[i].filter);
        subs[n].consumer = xstrdup(bindings[i].consumer);
        subs[n].query = xstrdup(f ? f->query : "");
        subs[n].cmd = xstrdup(c ? c->cmd : "");
        subs[n].consumer_class = xstrdup(c ? c->class : "");
        subs[n].complete = (f && c) ? 1 : 0;
        if (f) f->bound = 1;
        if (c) c->bound = 1;
        n++;
    }
    for (int k = 0; k < nf; k++) {
        if (filters[k].bound) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            subs = xrealloc(subs, (size_t)cap * sizeof(struct win_f_wmi_sub));
        }
        subs[n].filter = xstrdup(filters[k].name);
        subs[n].consumer = NULL;
        subs[n].query = xstrdup(filters[k].query);
        subs[n].cmd = xstrdup("");
        subs[n].consumer_class = xstrdup("");
        subs[n].complete = 0;
        n++;
    }
    for (int k = 0; k < nc; k++) {
        if (consumers[k].bound) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            subs = xrealloc(subs, (size_t)cap * sizeof(struct win_f_wmi_sub));
        }
        subs[n].filter = NULL;
        subs[n].consumer = xstrdup(consumers[k].name);
        subs[n].query = xstrdup("");
        subs[n].cmd = xstrdup(consumers[k].cmd);
        subs[n].consumer_class = xstrdup(consumers[k].class);
        subs[n].complete = 0;
        n++;
    }
    for (int i = 0; i < nf; i++) { free(filters[i].name); free(filters[i].query); }
    free(filters);
    for (int i = 0; i < nc; i++) { free(consumers[i].name); free(consumers[i].cmd); free(consumers[i].class); }
    free(consumers);
    for (int i = 0; i < nb; i++) { free(bindings[i].filter); free(bindings[i].consumer); free(bindings[i].consumer_class); }
    free(bindings);
    if (subs_out) *subs_out = subs;
    else win_f_free_wmi_subs(subs, n);
    if (n_out) *n_out = n;
    return n;
}

void win_f_free_wmi_subs(struct win_f_wmi_sub *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].filter); free(v[i].consumer); free(v[i].query);
        free(v[i].cmd); free(v[i].consumer_class);
    }
    free(v);
}

int win_f_parse_ifeo(const char *text, struct win_f_ifeo **out, int *n_out)
{
    if (out) *out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_f_ifeo *arr = NULL;
    int n = 0, cap = 0;
    char cur_image[256] = "";
    int cur_wow = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        const char *ifeo = NULL;
        size_t ifeo_len = 0;
        const char *s1 = strstr(t, "Image File Execution Options");
        const char *s2 = strstr(t, "ImageFileExecutionOptions");
        if (s1) {
            ifeo = s1;
            ifeo_len = strlen("Image File Execution Options");
        } else if (s2) {
            ifeo = s2;
            ifeo_len = strlen("ImageFileExecutionOptions");
        }
        int is_header = ifeo && strstr(t, "Debugger") == NULL &&
                        strstr(t, "GlobalFlag") == NULL;
        if (is_header) {
            const char *img = ifeo + ifeo_len;
            if (*img == '\\') img++;
            /* 子键头后可能还有更深分量，只取映像名一段 */
            char tmp[256];
            snprintf(tmp, sizeof(tmp), "%s", img);
            char *bs = strchr(tmp, '\\');
            if (bs) *bs = '\0';
            snprintf(cur_image, sizeof(cur_image), "%s", tmp);
            cur_wow = strstr(t, "WOW6432Node") != NULL;
            continue;
        }
        /* 值行须锚定行首值名（防值数据里含 Debugger 子串误判） */
        int is_dbg = strncasecmp(t, "Debugger", 8) == 0 &&
                     (t[8] == ' ' || t[8] == '\t');
        int is_gf = strncasecmp(t, "GlobalFlag", 10) == 0 &&
                    (t[10] == ' ' || t[10] == '\t');
        if (!is_dbg && !is_gf) {
            /* 紧凑单行式：...\<映像>\Debugger REG_SZ <命令> */
            if (!ifeo || strstr(t, "\\Debugger") == NULL) continue;
            is_dbg = 1;
        }
        const char *reg = strstr(t, "REG_SZ");
        size_t reg_len = 6;
        if (!reg) {
            reg = strstr(t, "REG_EXPAND_SZ");
            reg_len = 13;
        }
        unsigned long gf = 0;
        int have_gf = 0;
        const char *val = "";
        if (is_gf) {
            const char *rd = strstr(t, "REG_DWORD");
            if (!rd) continue;
            char *end = NULL;
            gf = strtoul(trim((char *)rd + 9), &end, 0);
            if (end == trim((char *)rd + 9)) continue;
            have_gf = 1;
        } else {
            if (!reg) continue;
            val = trim((char *)reg + reg_len);
        }
        char image[256] = "";
        if (cur_image[0]) {
            snprintf(image, sizeof(image), "%s", cur_image);
        } else if (ifeo) {
            const char *img = ifeo + ifeo_len;
            if (*img == '\\') img++;
            const char *e = strstr(img, "\\Debugger");
            size_t ll = e ? (size_t)(e - img) : strlen(img);
            if (ll >= sizeof(image)) ll = sizeof(image) - 1;
            memcpy(image, img, ll);
            image[ll] = '\0';
        }
        if (!image[0]) snprintf(image, sizeof(image), "unknown");
        int wow = cur_wow || strstr(t, "WOW6432Node") != NULL;
        /* 同映像+同面合并（Debugger 与 GlobalFlag 两行合成一条） */
        int idx = -1;
        for (int j = 0; j < n; j++)
            if (strcasecmp(arr[j].image, image) == 0 && arr[j].wow64 == wow)
                idx = j;
        if (idx < 0) {
            if (n == cap) {
                cap = cap ? cap * 2 : 8;
                arr = xrealloc(arr, (size_t)cap * sizeof(struct win_f_ifeo));
            }
            idx = n++;
            arr[idx].image = xstrdup(image);
            arr[idx].debugger = xstrdup("");
            arr[idx].wow64 = wow;
            arr[idx].have_global_flag = 0;
        }
        if (is_gf) {
            arr[idx].global_flag = gf;
            arr[idx].have_global_flag = have_gf;
        } else if (!arr[idx].debugger[0]) {
            free(arr[idx].debugger);
            arr[idx].debugger = xstrdup(val);
        }
    }
    free_lines(lines, nl);
    if (out) *out = arr;
    else win_f_free_ifeo(arr, n);
    if (n_out) *n_out = n;
    return n;
}

int win_f_parse_silent_exit(const char *text, struct win_f_ifeo **out,
                            int *n_out)
{
    if (out) *out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_f_ifeo *arr = NULL;
    int n = 0, cap = 0;
    char cur_image[256] = "";
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        const char *k = strstr(t, "SilentProcessExit");
        if (k && strstr(t, "MonitorProcess") == NULL) {
            const char *img = k + strlen("SilentProcessExit");
            if (*img == '\\') img++;
            char tmp[256];
            snprintf(tmp, sizeof(tmp), "%s", img);
            char *bs = strchr(tmp, '\\');
            if (bs) *bs = '\0';
            if (tmp[0]) snprintf(cur_image, sizeof(cur_image), "%s", tmp);
            continue;
        }
        if (strncasecmp(t, "MonitorProcess", 14) != 0 ||
            (t[14] != ' ' && t[14] != '\t'))
            continue;
        const char *reg = strstr(t, "REG_SZ");
        size_t reg_len = 6;
        if (!reg) {
            reg = strstr(t, "REG_EXPAND_SZ");
            reg_len = 13;
        }
        if (!reg) continue;
        const char *val = trim((char *)reg + reg_len);
        if (!*val) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_f_ifeo));
        }
        arr[n].image = xstrdup(cur_image[0] ? cur_image : "unknown");
        arr[n].debugger = xstrdup(val);
        arr[n].wow64 = 0;
        arr[n].global_flag = 0;
        arr[n].have_global_flag = 0;
        n++;
    }
    free_lines(lines, nl);
    if (out) *out = arr;
    else win_f_free_ifeo(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_f_free_ifeo(struct win_f_ifeo *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) { free(v[i].image); free(v[i].debugger); }
    free(v);
}

int win_f_parse_appinit(const char *text, struct win_f_appinit *out)
{
    if (!out) return -1;
    out->dlls = xstrdup("");
    out->load = -1;
    out->have_dlls = 0;
    out->have_load = 0;
    out->require_signed = -1;
    out->have_require_signed = 0;
    if (!text) return -1;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        /* 值名锚定行首：RequireSignedAppInit_DLLs / LoadAppInit_DLLs
         * 都含 "AppInit_DLLs" 子串，子串定位会误吞（D-34） */
        if (strncasecmp(t, "RequireSignedAppInit_DLLs", 25) == 0 &&
            strstr(t, "REG_DWORD")) {
            const char *reg = strstr(t, "REG_DWORD");
            const char *v = trim((char *)reg + 9);
            char *end = NULL;
            long lv = strtol(v, &end, 0);
            out->require_signed = (end == v) ? -1 : (lv != 0 ? 1 : 0);
            out->have_require_signed = 1;
        } else if (strncasecmp(t, "LoadAppInit_DLLs", 16) == 0 &&
                   strstr(t, "REG_DWORD")) {
            const char *reg = strstr(t, "REG_DWORD");
            const char *v = trim((char *)reg + 9);
            char *end = NULL;
            long lv = strtol(v, &end, 0);
            out->load = (end == v) ? -1 : (lv != 0 ? 1 : 0);
            out->have_load = 1;
        } else if (strncasecmp(t, "AppInit_DLLs", 12) == 0 &&
                   (t[12] == ' ' || t[12] == '\t') && strstr(t, "REG_")) {
            const char *reg = strstr(t, "REG_SZ");
            size_t reg_len = 6;
            if (!reg) {
                reg = strstr(t, "REG_EXPAND_SZ");
                reg_len = 13;
            }
            if (!reg) continue;
            const char *v = trim((char *)reg + reg_len);
            free(out->dlls);
            out->dlls = xstrdup(v);
            out->have_dlls = 1;
        }
    }
    free_lines(lines, nl);
    return 0;
}

void win_f_free_appinit(struct win_f_appinit *v)
{
    if (!v) return;
    free(v->dlls);
    v->dlls = NULL;
    v->load = -1;
    v->have_dlls = 0;
    v->have_load = 0;
}

/* ---------- 纯判定辅助（数据表驱动，无系统接触） ---------- */

/* 取 basename（去路径，不去后缀；末尾引号/空白一并剥掉）。 */
static void win_f_base_name(const char *path, char *out, size_t sz)
{
    if (out && sz) out[0] = '\0';
    if (!path || !out || sz == 0) return;
    const char *b = path;
    for (const char *p = path; *p; p++)
        if (*p == '\\' || *p == '/') b = p + 1;
    size_t len = strlen(b);
    while (len > 0 && (b[len - 1] == '"' || b[len - 1] == ' ' || b[len - 1] == '\t')) len--;
    if (len >= sz) len = sz - 1;
    memcpy(out, b, len);
    out[len] = '\0';
}

/* 取命令首 token（引号感知：前导 " 内的整段为一个 token）。 */
static void win_f_first_token(const char *cmd, char *out, size_t sz)
{
    if (out && sz) out[0] = '\0';
    if (!cmd || !out || sz == 0) return;
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    const char *e;
    if (*cmd == '"') {
        cmd++;
        e = strchr(cmd, '"');
        if (!e) e = cmd + strlen(cmd);
    } else {
        e = cmd;
        while (*e && *e != ' ' && *e != '\t') e++;
    }
    size_t len = (size_t)(e - cmd);
    if (len >= sz) len = sz - 1;
    memcpy(out, cmd, len);
    out[len] = '\0';
}

/* 逗号清单中是否有某路径（全路径精确匹配或 basename 匹配，大小写不敏感）。 */
static int win_f_csv_match_path(const char *csv, const char *value)
{
    if (!csv || !*csv || !value || !*value) return 0;
    char vbase[512];
    win_f_base_name(value, vbase, sizeof(vbase));
    struct strvec tv = {0};
    csv_tokens(csv, &tv);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++) {
        if (strcasecmp(tv.v[i], value) == 0) found = 1;
        else if (!strchr(tv.v[i], '\\') && !strchr(tv.v[i], '/')) {
            /* ds: basename match only for bare-name entries;
             * full-path entry must match full path */
            char ebase[512];
            win_f_base_name(tv.v[i], ebase, sizeof(ebase));
            if (vbase[0] && ebase[0] && strcasecmp(vbase, ebase) == 0) found = 1;
        }
    }
    sv_free(&tv);
    return found;
}

int win_f_wmi_is_system_sub(const char *filter, const char *consumer,
                            const char *consumer_class, const char *cmd)
{
    if (!filter) filter = "";
    if (!consumer) consumer = "";
    if (!consumer_class) consumer_class = "";
    if (!cmd) cmd = "";
    /* deep12 B-P2-1：豁免验身份不验名字——旧实现按 consumer 名
     * 豁免，同名冒充（SCM Event Log Consumer + CommandLine 载荷、
     * BVTFilter/BVTConsumer + 任意 cmd）全部 PASS。现要求
     * class 与载荷形态同时符合系统订阅：
     * - NTEventLogEventConsumer 且载荷为空（SCM 真身形态）；
     * - BVT 对：class=CommandLineEventConsumer 且 cmd 锚定系统
     *   System32\\wbem\\ 下（BVT 真身形态；收紧后最坏 audit-only
     *   误 FAIL，不再 false PASS）。 */
    if (strcasecmp(consumer_class, "NTEventLogEventConsumer") == 0 && !*cmd)
        return 1;
    if (strcasecmp(filter, "BVTFilter") == 0 &&
        strcasecmp(consumer, "BVTConsumer") == 0 &&
        strcasecmp(consumer_class, "CommandLineEventConsumer") == 0) {
        char low[512];
        size_t li = 0;
        while (cmd[li] == ' ' || cmd[li] == '\t' || cmd[li] == '"') cmd++;
        for (; cmd[li] && li < sizeof(low) - 1; li++) {
            char c = cmd[li] == '/' ? '\\' : cmd[li];
            low[li] = (char)tolower((unsigned char)c);
        }
        low[li] = '\0';
        if (low[0] && low[1] == ':' && low[2] == '\\' &&
            strncmp(low + 3, "windows\\system32\\wbem\\", 22) == 0)
            return 1;
        if (strncmp(low, "%systemroot%\\system32\\wbem\\", 27) == 0)
            return 1;
    }
    return 0;
}

int win_f_wmi_sub_is_suspicious(const struct win_f_wmi_sub *s)
{
    if (!s || !s->complete) return 0;
    if (!s->filter || !*s->filter || !s->consumer || !*s->consumer) return 0;
    if (!s->cmd || !*s->cmd) return 0;
    return !win_f_wmi_is_system_sub(s->filter, s->consumer,
                                    s->consumer_class, s->cmd);
}

int win_f_debugger_is_system(const char *cmd)
{
    if (!cmd || !*cmd) return 1;
    char first[512];
    win_f_first_token(cmd, first, sizeof(first));
    char *p = first;
    while (*p == ' ' || *p == '\t' || *p == '"') p++;
    char low[512];
    size_t li = 0;
    for (; p[li] && li < sizeof(low) - 1; li++) {
        char c = p[li] == '/' ? '\\' : p[li];
        low[li] = (char)tolower((unsigned char)c);
    }
    low[li] = '\0';
    while (li && (low[li - 1] == '"' || low[li - 1] == ' ')) low[--li] = '\0';
    /* deep12 B-P1-5：豁免验身份不验目录——basename 必须是已知
     * 调试器且路径锚定系统目录。旧实现按目录豁免，System32\\
     * cmd.exe /c evil、rundll32.exe evil.dll、mshta.exe http://...
     * 与相对 system32\\cmd.exe 全部 PASS。 */
    static const char *const DEBUGGERS[] = {
        "vsjitdebugger.exe", "ntsd.exe", "cdb.exe",
        "windbg.exe", "windbgx.exe", NULL
    };
    const char *base = strrchr(low, '\\');
    base = base ? base + 1 : low;
    int known = 0;
    for (int i = 0; DEBUGGERS[i]; i++)
        if (strcmp(base, DEBUGGERS[i]) == 0) known = 1;
    if (!known) return 0;
    if (base == low) return 0; /* ds: bare name resolution uncertain, no exempt */
    /* 目录部分须恰为系统目录（相对 system32\\ 不豁免：解析目录
     * 不确定；C:\\evil\\windows\\system32\\ 不豁免） */
    size_t dirlen = (size_t)(base - low);
    static const char *const SYS_DIRS[] = {
        "%systemroot%\\system32\\", "%systemroot%\\syswow64\\",
        "%windir%\\system32\\", "%windir%\\syswow64\\", NULL
    };
    for (int i = 0; SYS_DIRS[i]; i++)
        if (dirlen == strlen(SYS_DIRS[i]) &&
            strncmp(low, SYS_DIRS[i], dirlen) == 0)
            return 1;
    if (dirlen == 20 && isalpha((unsigned char)low[0]) &&
        low[1] == ':' && low[2] == '\\' &&
        (strncmp(low + 3, "windows\\system32\\", 17) == 0 ||
         strncmp(low + 3, "windows\\syswow64\\", 17) == 0))
        return 1;
    /* Debugging Tools / Windows Kits 默认安装目录（windbg/cdb） */
    if (low[0] && low[1] == ':' &&
        (strstr(low, ":\\program files\\windows kits\\") ||
         strstr(low, ":\\program files (x86)\\windows kits\\") ||
         strstr(low, ":\\program files\\debugging tools for windows") ||
         strstr(low, ":\\program files (x86)\\debugging tools for windows")))
        return 1;
    return 0;
}

int win_f_debugger_is_allowed(const char *cmd, const char *allowed_csv)
{
    if (!cmd || !*cmd || !allowed_csv || !*allowed_csv) return 0;
    /* 全命令精确匹配（去首尾空白） */
    char *tcmd = xstrdup(cmd);
    char *t = trim(tcmd);
    int found = 0;
    struct strvec tv = {0};
    csv_tokens(allowed_csv, &tv);
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(tv.v[i], t) == 0) found = 1;
    sv_free(&tv);
    free(tcmd);
    if (found) return 1;
    /* 首 token（可执行体路径）精确匹配或 basename 匹配 */
    char first[512];
    win_f_first_token(cmd, first, sizeof(first));
    if (!first[0]) return 0;
    return win_f_csv_match_path(allowed_csv, first);
}

int win_f_ifeo_is_suspicious(const struct win_f_ifeo *e,
                             const char *allowed_csv)
{
    if (!e || !e->debugger || !*e->debugger) return 0;
    if (win_f_debugger_is_system(e->debugger)) return 0;
    if (win_f_debugger_is_allowed(e->debugger, allowed_csv)) return 0;
    return 1;
}

int win_f_count_suspicious_appinit_dlls(const char *dlls,
                                        const char *allowed_csv)
{
    if (!dlls || !*dlls) return 0;
    int n = 0;
    const char *p = dlls;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == ';') p++;
        if (!*p) break;
        char tok[1024];
        size_t len = 0;
        if (*p == '"') {
            p++;
            while (*p && *p != '"' && len < sizeof(tok) - 1) tok[len++] = *p++;
            if (*p == '"') p++;
        } else {
            while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != ';' &&
                   len < sizeof(tok) - 1)
                tok[len++] = *p++;
        }
        tok[len] = '\0';
        if (len > 0 && !win_f_csv_match_path(allowed_csv, tok)) n++;
    }
    return n;
}

char *win_f_filter_appinit_dlls(const char *dlls, const char *allowed_csv)
{
    struct sbuf sb;
    sb_init(&sb);
    if (dlls && *dlls) {
        const char *p = dlls;
        int kept = 0;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == ',' || *p == ';') p++;
            if (!*p) break;
            char tok[1024];
            size_t len = 0;
            if (*p == '"') {
                p++;
                while (*p && *p != '"' && len < sizeof(tok) - 1) tok[len++] = *p++;
                if (*p == '"') p++;
            } else {
                while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != ';' &&
                       len < sizeof(tok) - 1)
                    tok[len++] = *p++;
            }
            tok[len] = '\0';
            if (len > 0 && win_f_csv_match_path(allowed_csv, tok)) {
                if (kept) sb_add(&sb, " ");
                sb_add(&sb, tok);
                kept++;
            }
        }
    }
    return sb.buf ? sb.buf : xstrdup("");
}

/* ================= 1. win_wmi_persistence WMI 事件订阅持久化 =================
 * 设计 §3.2.1（持久化行 deep 第 2 项：WMI event subscription）+ forensics
 * D1 转正。deep 项，audit-only 默认（§5.5）：fix 恒返 2。
 * 通道：三条 Get-CimInstance（root/subscription）| Format-List |
 * Out-String -Width 4096，拼成一个缓冲再解析，避免孤儿误报（与
 * forensics 真机分支同法；另加 -Width 防长 WQL/命令行截断）。
 * 降级：CIM 枚举失败→F_UNSUPPORTED；无订阅→PASS。 */
static const char *const WIN_F_WMI_PS =
    WIN_F_PS_PREAMBLE
    "Get-CimInstance -Namespace root/subscription -ClassName __EventFilter "
    "-ErrorAction Stop | Format-List Name,Query | Out-String -Width 4096;"
    "Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer "
    "-ErrorAction Stop | Format-List Name,"
    "@{n='Class';e={$_.CimClass.CimClassName}},CommandLineTemplate,ScriptText,ExecutablePath,Filename,ScriptFilename,ToLine "
    "| Out-String -Width 4096;"
    "Get-CimInstance -Namespace root/subscription "
    "-ClassName __FilterToConsumerBinding "
    "-ErrorAction Stop | Format-List Filter,Consumer | Out-String -Width 4096;";

static int scan_win_wmi_persistence(struct findings *out)
{
    if (!win_f_is_windows()) {
        win_f_unsupported(out, "WMI 事件订阅枚举");
        return 0;
    }
    EngResult r = run_ps_static(WIN_F_WMI_PS);
    if (r.rc != 0 || !r.out || r.truncated) {
        eng_result_free(&r);
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举 WMI 事件订阅（Get-CimInstance root/subscription 执行失败："
                     "WMI/CIM 不可用、权限不足或命名空间不存在），请人工执行 "
                     "Get-CimInstance -Namespace root/subscription 核查");
        return 0;
    }
    struct win_f_wmi_sub *subs = NULL;
    int n = win_f_parse_wmi(r.out, &subs, NULL);
    eng_result_free(&r);
    int nbad = 0, nsys = 0, norph = 0, nempty = 0;
    for (int i = 0; i < n; i++) {
        if (subs[i].complete && win_f_wmi_sub_is_suspicious(&subs[i])) {
            findings_add(out, F_FAIL,
                         "WMI 事件订阅持久化：Filter=%s Consumer=%s Binding=%s→%s 命令=%s"
                         "（ROOT\\subscription 三元组齐全；非系统自带订阅；"
                         "本项默认只审计，删除须人工确认）",
                         subs[i].filter, subs[i].consumer,
                         subs[i].filter, subs[i].consumer, subs[i].cmd);
            nbad++;
        } else if (subs[i].complete &&
                   win_f_wmi_is_system_sub(subs[i].filter, subs[i].consumer,
                                           subs[i].consumer_class, subs[i].cmd)) {
            findings_add(out, F_PASS,
                         "系统自带 WMI 订阅：Filter=%s Consumer=%s（不告警）",
                         subs[i].filter, subs[i].consumer);
            nsys++;
        } else if (subs[i].complete) {
            /* 完整但命令行模板为空：未构成有效执行载荷 */
            findings_add(out, F_WARN,
                         "WMI 订阅命令行模板为空：Filter=%s Consumer=%s"
                         "（未构成有效执行载荷，仅提示）",
                         subs[i].filter, subs[i].consumer);
            nempty++;
        } else if (!subs[i].filter) {
            findings_add(out, F_WARN,
                         "WMI 孤儿 Consumer=%s（无 Binding，未构成订阅，仅报告）",
                         subs[i].consumer);
            norph++;
        } else if (!subs[i].consumer) {
            findings_add(out, F_WARN,
                         "WMI 孤儿 Filter=%s（无 Binding，未构成订阅，仅报告）",
                         subs[i].filter);
            norph++;
        } else {
            findings_add(out, F_WARN,
                         "WMI 不完整 Binding：Filter=%s Consumer=%s"
                         "（引用了不存在的 Filter 或 Consumer 记录，未构成订阅，仅报告）",
                         subs[i].filter, subs[i].consumer);
            norph++;
        }
    }
    findings_add(out, F_PASS,
                 "WMI 事件订阅枚举：%d 条记录（完整三元组 %d，其中可疑 %d、"
                 "系统自带 %d、空模板 %d；孤儿/不完整 %d 条）",
                 n, nbad + nsys + nempty, nbad, nsys, nempty, norph);
    win_f_free_wmi_subs(subs, n);
    return 0;
}

static int fix_win_wmi_persistence(struct txn *t)
{
    (void)t;
    if (!win_f_is_windows()) return 2;
    /* deep audit-only 默认（§5.5）：删除 WMI 订阅高风险（误删企业监控/
     * 安全代理订阅会断监控；三元组删除顺序错误会留孤儿），须独立终审
     * 后才可放开。当前不排队任何动作。 */
    return 2;
}

/* ================= 2. win_ifeo_hijack IFEO 调试器劫持 + AppInit 注入 =================
 * 设计 §3.2.1（持久化行 deep 第 3 项的 IFEO/AppInit 面）+ forensics D1
 * 转正。MID 项，cp-core 档位：fix 只删判 FAIL 的项，白名单不动，
 * 每项先 reg export 备份（回滚：reg import 备份文件），再删 Debugger
 * 值 / 清空 AppInit_DLLs；删除须 [core] destructive 单开门。
 * 通道：reg.exe query IFEO 键 /s + Windows 键 /v AppInit_DLLs、/v
 * LoadAppInit_DLLs。降级：IFEO 键不存在→PASS（无劫持项）；枚举失败→
 * F_UNSUPPORTED；AppInit 不可读→WARN 后仅按 IFEO 判定。 */

/* reg.exe query /s 取 IFEO 全树文本：成功返回 0 并填 *out；失败返回 -1。 */
static int collect_reg_s_text(const char *key, char **out)
{
    if (out) *out = NULL;
    const char *av[5];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key;
    av[3] = "/s"; av[4] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    if (out) *out = r.out;
    else free(r.out);
    free(r.err);
    return 0;
}

/* IFEO 键是否存在（无 /s 的单键查询）：存在返回 1。 */
static int reg_key_exists(const char *key)
{
    const char *av[4];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key; av[3] = NULL;
    EngResult r = run_av(av);
    int ok = (r.rc == 0);
    eng_result_free(&r);
    return ok;
}

/* 两次 /v 查询的输出拼接（AppInit_DLLs + LoadAppInit_DLLs）：至少一次
 * 成功返回 0 并填 *out；两次都失败返回 -1（键不可读）。 */
static int collect_appinit_text_key(const char *key, char **out)
{
    if (out) *out = NULL;
    struct sbuf sb;
    sb_init(&sb);
    int ok = 0;
    const char *av1[6];
    av1[0] = "reg.exe"; av1[1] = "query"; av1[2] = key;
    av1[3] = "/v"; av1[4] = "AppInit_DLLs"; av1[5] = NULL;
    EngResult r1 = run_av(av1);
    if (r1.rc == 0 && r1.out && !r1.truncated) { sb_add(&sb, r1.out); ok = 1; }
    eng_result_free(&r1);
    const char *av2[6];
    av2[0] = "reg.exe"; av2[1] = "query"; av2[2] = key;
    av2[3] = "/v"; av2[4] = "LoadAppInit_DLLs"; av2[5] = NULL;
    EngResult r2 = run_av(av2);
    if (r2.rc == 0 && r2.out && !r2.truncated) { sb_add(&sb, r2.out); ok = 1; }
    eng_result_free(&r2);
    const char *av3[6];
    av3[0] = "reg.exe"; av3[1] = "query"; av3[2] = key;
    av3[3] = "/v"; av3[4] = "RequireSignedAppInit_DLLs"; av3[5] = NULL;
    EngResult r3 = run_av(av3);
    if (r3.rc == 0 && r3.out && !r3.truncated) sb_add(&sb, r3.out);
    eng_result_free(&r3);
    if (!ok) { sb_free(&sb); return -1; }
    if (out) *out = sb.buf ? sb.buf : xstrdup("");
    else sb_free(&sb);
    return 0;
}

/* LoadAppInit_DLLs 显示串：1=已启用，0=未启用（条目残留），-1/未读到=未知。 */
static void appinit_load_str(const struct win_f_appinit *ai, char *out, size_t sz)
{
    if (out && sz) out[0] = '\0';
    if (!ai || !ai->have_load || ai->load < 0) {
        if (out && sz) snprintf(out, sz, "未知");
        return;
    }
    if (out && sz)
        snprintf(out, sz, "%s", ai->load == 1 ? "1（已启用）" : "0（未启用，条目残留）");
}

static int scan_win_ifeo_hijack(struct findings *out)
{
    if (!win_f_is_windows()) {
        win_f_unsupported(out, "IFEO/AppInit 枚举");
        return 0;
    }
    char *allowed_dbg = win_a_scenario_list("win_ifeo_hijack", "allowed_debuggers");
    char *allowed_dlls = win_a_scenario_list("win_ifeo_hijack", "allowed_appinit_dlls");
    int nbad = 0;
    /* ---- IFEO 双面（64 位 + WOW6432Node，deep10 D-17） ---- */
    static const char *const IFEO_KEYS[2] = { WIN_F_IFEO_KEY, WIN_F_IFEO_KEY_WOW };
    for (int face = 0; face < 2; face++) {
        char *ifeo_text = NULL;
        if (collect_reg_s_text(IFEO_KEYS[face], &ifeo_text) == 0) {
            struct win_f_ifeo *ents = NULL;
            int ne = win_f_parse_ifeo(ifeo_text, &ents, NULL);
            free(ifeo_text);
            int ndbg = 0;
            for (int i = 0; i < ne; i++) {
                if (ents[i].debugger && *ents[i].debugger) {
                    ndbg++;
                    if (win_f_ifeo_is_suspicious(&ents[i], allowed_dbg)) {
                        findings_add(out, F_FAIL,
                                     "IFEO 调试器劫持%s：%s Debugger=%s（非系统调试器且不在场景白名单；"
                                     "执行该程序将被重定向到调试器命令）",
                                     face ? "（WOW6432Node）" : "",
                                     ents[i].image, ents[i].debugger);
                        nbad++;
                    } else {
                        findings_add(out, F_PASS,
                                     "IFEO 调试器在系统目录/场景白名单内%s：%s Debugger=%s",
                                     face ? "（WOW6432Node）" : "",
                                     ents[i].image, ents[i].debugger);
                    }
                }
                if (ents[i].have_global_flag &&
                    (ents[i].global_flag & 0x200UL)) {
                    findings_add(out, F_WARN,
                                 "IFEO GlobalFlag 含静默退出监控位（0x200）%s：%s "
                                 "GlobalFlag=0x%lx（进程静默退出时将触发 MonitorProcess，"
                                 "请与 SilentProcessExit 键一并核查）",
                                 face ? "（WOW6432Node）" : "",
                                 ents[i].image, ents[i].global_flag);
                }
            }
            if (ndbg == 0)
                findings_add(out, F_PASS, "INFO：IFEO%s 下无 Debugger 值（无劫持项）",
                             face ? "（WOW6432Node）" : "");
            win_f_free_ifeo(ents, ne);
        } else if (reg_key_exists(IFEO_KEYS[face])) {
            findings_add(out, F_UNSUPPORTED,
                         "无法枚举 IFEO 子键%s（reg query /s 执行失败），请人工核查",
                         face ? "（WOW6432Node）" : "");
        } else {
            findings_add(out, F_PASS, "INFO：IFEO 注册表键%s不存在，无劫持项",
                         face ? "（WOW6432Node）" : "");
        }
    }
    /* ---- SilentProcessExit（MonitorProcess 劫持面，D-17） ---- */
    {
        char *sil_text = NULL;
        if (collect_reg_s_text(WIN_F_SILENT_KEY, &sil_text) == 0) {
            struct win_f_ifeo *ents = NULL;
            int ne = win_f_parse_silent_exit(sil_text, &ents, NULL);
            free(sil_text);
            for (int i = 0; i < ne; i++) {
                if (win_f_ifeo_is_suspicious(&ents[i], allowed_dbg)) {
                    findings_add(out, F_FAIL,
                                 "SilentProcessExit 监控劫持：%s MonitorProcess=%s"
                                 "（非系统程序且不在场景白名单）",
                                 ents[i].image, ents[i].debugger);
                    nbad++;
                } else {
                    findings_add(out, F_PASS,
                                 "SilentProcessExit MonitorProcess 在系统目录/白名单内："
                                 "%s MonitorProcess=%s",
                                 ents[i].image, ents[i].debugger);
                }
            }
            if (ne == 0)
                findings_add(out, F_PASS,
                             "INFO：SilentProcessExit 下无 MonitorProcess 值");
            win_f_free_ifeo(ents, ne);
        } else if (!reg_key_exists(WIN_F_SILENT_KEY)) {
            findings_add(out, F_PASS,
                         "INFO：SilentProcessExit 注册表键不存在，无监控劫持项");
        } else {
            findings_add(out, F_UNSUPPORTED,
                         "无法枚举 SilentProcessExit 子键，请人工核查");
        }
    }
    /* ---- AppInit ---- */
    static const char *const WIN_KEYS[2] = { WIN_F_WINDOWS_KEY, WIN_F_WINDOWS_KEY_WOW };
    for (int face = 0; face < 2; face++) {
        char *app_text = NULL;
        if (collect_appinit_text_key(WIN_KEYS[face], &app_text) == 0) {
            struct win_f_appinit ai;
            memset(&ai, 0, sizeof(ai));
            if (win_f_parse_appinit(app_text, &ai) == 0) {
                char loadbuf[64];
                appinit_load_str(&ai, loadbuf, sizeof(loadbuf));
                if (ai.dlls && *ai.dlls) {
                    int nbad_dlls = win_f_count_suspicious_appinit_dlls(ai.dlls, allowed_dlls);
                    if (nbad_dlls > 0) {
                        findings_add(out, F_FAIL,
                                     "AppInit_DLLs 注入%s：%s（LoadAppInit_DLLs=%s；其中 %d 个 DLL "
                                     "不在场景白名单内，将随 user32.dll 注入全部进程）",
                                     face ? "（WOW6432Node）" : "",
                                     ai.dlls, loadbuf, nbad_dlls);
                        nbad++;
                    } else {
                        findings_add(out, F_PASS,
                                     "AppInit_DLLs 全部在场景白名单内%s：%s（LoadAppInit_DLLs=%s）",
                                     face ? "（WOW6432Node）" : "",
                                     ai.dlls, loadbuf);
                    }
                    if (ai.load == 1 && ai.require_signed != 1)
                        findings_add(out, F_WARN,
                                     "AppInit 已启用但 RequireSignedAppInit_DLLs 未要求签名%s"
                                     "（未签名 DLL 也可注入）",
                                     face ? "（WOW6432Node）" : "");
                } else {
                    findings_add(out, F_PASS, "INFO：AppInit_DLLs%s 为空（未配置注入 DLL）",
                                 face ? "（WOW6432Node）" : "");
                }
            }
            win_f_free_appinit(&ai);
            free(app_text);
        } else if (face == 0) {
            findings_add(out, F_WARN,
                         "无法读取 AppInit 配置（Windows 键不可读），仅按 IFEO 判定；"
                         "请人工核查 AppInit_DLLs/LoadAppInit_DLLs");
        } else {
            findings_add(out, F_PASS,
                         "INFO：WOW6432Node Windows 键不可读/不存在，无 32 位 AppInit 配置");
        }
    }
    findings_add(out, F_PASS, "IFEO/AppInit 枚举完成：判 FAIL %d 项", nbad);
    free(allowed_dbg);
    free(allowed_dlls);
    return 0;
}

static int fix_win_ifeo_hijack(struct txn *t)
{
    if (!win_f_is_windows()) return 2;
    /* destructive 动作级门：删除注册表值/清空注入列表须经确认门
     * （与批 A/B 的 destructive 门同语义；本项无专用 [windows.ifeo]
     * 确认键，协调员接线时如需可追加）。 */
    if (!win_cp_destructive_gate()) return 2;
    char *allowed_dbg = win_a_scenario_list("win_ifeo_hijack", "allowed_debuggers");
    char *allowed_dlls = win_a_scenario_list("win_ifeo_hijack", "allowed_appinit_dlls");
    int queued = 0;
    /* IFEO：先 reg export 备份整子键，再删 Debugger 值；只处理判 FAIL 的项。
     * 备份失败时 throw 阻断后续删除（q_ps 为 ONFAIL_ABORT）。
     * D4-P1-7：备份名改 96 位随机后缀，不再是可预测的 -<seq>；脚本内写前
     * 判存在、写后判重解析点。随机源失败即整项失败。未在真机验证。 */
    /* IFEO 双面 + SilentProcessExit：先 reg export 备份整子键，再删
     * 判 FAIL 的 Debugger/MonitorProcess 值。 */
    static const char *const IFEO_KEYS[2] = { WIN_F_IFEO_KEY, WIN_F_IFEO_KEY_WOW };
    for (int face = 0; face < 2; face++) {
        char *ifeo_text = NULL;
        if (collect_reg_s_text(IFEO_KEYS[face], &ifeo_text) == 0) {
            struct win_f_ifeo *ents = NULL;
            int ne = win_f_parse_ifeo(ifeo_text, &ents, NULL);
            free(ifeo_text);
            for (int i = 0; i < ne; i++) {
                if (!ents[i].debugger || !*ents[i].debugger) continue;
                if (!win_f_ifeo_is_suspicious(&ents[i], allowed_dbg)) continue;
                char *key = str_fmt("%s\\%s", IFEO_KEYS[face], ents[i].image);
                char *esc = ps_sq_escape(key);
                char rnd[25];
                if (ccs_random_hex(rnd, 24) != 0) {
                    free(esc); free(key);
                    win_f_free_ifeo(ents, ne);
                    free(allowed_dbg); free(allowed_dlls);
                    return 1;
                }
                char *script = str_fmt(
                    "$k='%s';$b=\"$env:TEMP\\ccs-ifeo-%s.reg\";"
                    "if(Test-Path $b){throw 'reg export backup path already exists: '+$b};"
                    "reg.exe export $k $b /y | Out-Null;"
                    "if($LASTEXITCODE -ne 0){throw 'reg export failed: '+$k};"
                    "if(([System.IO.File]::GetAttributes($b) -band [System.IO.FileAttributes]::ReparsePoint)){throw 'reg export backup is a reparse point: '+$b};"
                    "reg.exe delete $k /v Debugger /f | Out-Null;"
                    "if($LASTEXITCODE -ne 0){throw 'reg delete Debugger failed: '+$k}",
                    esc, rnd);
                free(esc); free(key);
                q_ps(t, script, 1);
                free(script);
                queued = 1;
            }
            win_f_free_ifeo(ents, ne);
        } else if (reg_key_exists(IFEO_KEYS[face])) {
            /* dt: any face collect failure = partial */
            ccs_fix_skip_reason_set(
                "partial: IFEO registry face unreadable (MANUAL)");
            if (face == 0 && !queued) {
                free(allowed_dbg); free(allowed_dlls);
                return 1;
            }
        }
    }
    {
        char *sil_text = NULL;
        if (collect_reg_s_text(WIN_F_SILENT_KEY, &sil_text) == 0) {
            struct win_f_ifeo *ents = NULL;
            int ne = win_f_parse_silent_exit(sil_text, &ents, NULL);
            free(sil_text);
            for (int i = 0; i < ne; i++) {
                if (!win_f_ifeo_is_suspicious(&ents[i], allowed_dbg)) continue;
                char *key = str_fmt("%s\\%s", WIN_F_SILENT_KEY, ents[i].image);
                char *esc = ps_sq_escape(key);
                char rnd[25];
                if (ccs_random_hex(rnd, 24) != 0) {
                    free(esc); free(key);
                    win_f_free_ifeo(ents, ne);
                    free(allowed_dbg); free(allowed_dlls);
                    return 1;
                }
                char *script = str_fmt(
                    "$k='%s';$b=\"$env:TEMP\\ccs-silentexit-%s.reg\";"
                    "if(Test-Path $b){throw 'reg export backup path already exists: '+$b};"
                    "reg.exe export $k $b /y | Out-Null;"
                    "if($LASTEXITCODE -ne 0){throw 'reg export failed: '+$k};"
                    "if(([System.IO.File]::GetAttributes($b) -band [System.IO.FileAttributes]::ReparsePoint)){throw 'reg export backup is a reparse point: '+$b};"
                    "reg.exe delete $k /v MonitorProcess /f | Out-Null;"
                    "if($LASTEXITCODE -ne 0){throw 'reg delete MonitorProcess failed: '+$k}",
                    esc, rnd);
                free(esc); free(key);
                q_ps(t, script, 1);
                free(script);
                queued = 1;
            }
            win_f_free_ifeo(ents, ne);
        } else if (reg_key_exists(WIN_F_SILENT_KEY)) {
            ccs_fix_skip_reason_set(
                "partial: SilentProcessExit registry unreadable (MANUAL)");
        }
    }
    /* AppInit 双面：备份后写回仅白名单 DLL（不清白名单，D-34）。 */
    static const char *const WIN_KEYS[2] = { WIN_F_WINDOWS_KEY, WIN_F_WINDOWS_KEY_WOW };
    for (int face = 0; face < 2; face++) {
        char *app_text = NULL;
        if (collect_appinit_text_key(WIN_KEYS[face], &app_text) == 0) {
            struct win_f_appinit ai;
            memset(&ai, 0, sizeof(ai));
            if (win_f_parse_appinit(app_text, &ai) == 0 && ai.dlls && *ai.dlls &&
                win_f_count_suspicious_appinit_dlls(ai.dlls, allowed_dlls) > 0) {
                char *kept = win_f_filter_appinit_dlls(ai.dlls, allowed_dlls);
                char *esc = ps_sq_escape(WIN_KEYS[face]);
                char *esc_kept = ps_sq_escape(kept);
                char rnd[25];
                if (ccs_random_hex(rnd, 24) != 0) {
                    free(esc); free(esc_kept); free(kept);
                    win_f_free_appinit(&ai);
                    free(app_text);
                    free(allowed_dbg); free(allowed_dlls);
                    return 1;
                }
                char *script = str_fmt(
                    "$k='%s';$b=\"$env:TEMP\\ccs-appinit-%s.reg\";"
                    "if(Test-Path $b){throw 'reg export backup path already exists: '+$b};"
                    "reg.exe export $k $b /y | Out-Null;"
                    "if($LASTEXITCODE -ne 0){throw 'reg export failed: '+$k};"
                    "if(([System.IO.File]::GetAttributes($b) -band [System.IO.FileAttributes]::ReparsePoint)){throw 'reg export backup is a reparse point: '+$b};"
                    "reg.exe add $k /v AppInit_DLLs /t REG_SZ /d '%s' /f | Out-Null;"
                    "if($LASTEXITCODE -ne 0){throw 'reg write AppInit_DLLs failed: '+$k}",
                    esc, rnd, esc_kept);
                free(esc); free(esc_kept); free(kept);
                q_ps(t, script, 1);
                free(script);
                queued = 1;
            }
            win_f_free_appinit(&ai);
            free(app_text);
        } else if (reg_key_exists(WIN_KEYS[face])) {
            ccs_fix_skip_reason_set(
                "partial: AppInit registry face unreadable (MANUAL)");
        }
    }
    free(allowed_dbg);
    free(allowed_dlls);
    return queued ? 0 : 2;
}

/* ================= 注册表 ================= */
const struct check_item windows_win_f_checks[] = {
    {"win_wmi_persistence", "WMI 事件订阅持久化", "persistence", RISK_HIGH, scan_win_wmi_persistence, fix_win_wmi_persistence},
    {"win_ifeo_hijack",     "IFEO 调试器劫持与 AppInit 注入", "persistence", RISK_HIGH, scan_win_ifeo_hijack,     fix_win_ifeo_hijack},
};
const int windows_win_f_checks_count = (int)(sizeof(windows_win_f_checks) / sizeof(windows_win_f_checks[0]));
