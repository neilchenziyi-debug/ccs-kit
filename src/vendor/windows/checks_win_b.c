/* checks_win_b.c — Windows 宽度批 B 检查 7 项（v3 M5-A，设计 §3.7）。
 *
 *   win_installed_apps      已安装软件清点（Policy violations / Malware / deep / audit-only 默认）
 *   win_service_baseline    非 Microsoft/第三方服务基线（Insecure services / Malware / deep / audit-only 默认）
 *   win_process_listeners   进程-监听关联（Malware / Insecure services / mid / 只读优先，fix 恒返回 2）
 *   win_windows_update_scan 待安装更新/重启待定/最后扫描时间（Updates / mid / 扫描可交互触发，安装/重启绝不默认）
 *   win_file_acl            公共目录/共享根/关键配置目录 ACL 审计（File sharing and permissions / deep / audit-only 默认）
 *   win_firewall_rules      非默认 allow 规则清点（Firewall / mid / cp-core，禁用需确认）
 *   win_browser_policies    浏览器策略/扩展/默认浏览器/下载保护（Access control / mid / cp-core，修策略键）
 *
 * 通则（与 vendor/windows/checks_win_a.c 对齐）：
 * - 本文件绝不 include windows.h，只用 engine/config/txn/facts 接口，
 *   因此可在 Linux 上做语法检查；Windows 真机运行验证未做（M7 验收）。
 * - scan 只读：优先 eng_shell_argv 直传原生 exe（reg.exe / sc.exe /
 *   net.exe / where.exe / winget.exe / UsoClient.exe），PowerShell 只走
 *   -EncodedCommand 静态脚本（动态值不进 -Command 字符串；路径/名等
 *   动态值进脚本前经单引号转义，且脚本以 -EncodedCommand 编码传输）；
 *   fix 只向 txn 排队动作，destructive 动作一律走 txn/确认/隔离，
 *   绝不直接删除任何东西；kill 进程绝不排队（PID 瞬时，复用危险）。
 * - 事实：只有 win_service_baseline 消费 windows.* 事实键
 *   （facts_collect_cached() 取 windows.roles/features，角色相关
 *   服务不自动禁用）；其余 6 项不调用 facts_collect。
 * - 非 Windows 宿主：各 scan 首行即 F_UNSUPPORTED，各 fix 返回 2，
 *   不伪造 PASS/FAIL（Linux 宿主上不尝试执行任何 Windows 工具）。
 * - PowerShell 输出考虑非英文系统：枚举一律按 SID/枚举名等语言无关
 *   标识取值（ACL 主体按 SID 翻译、StartMode/State 为 .NET/CIM 枚举名、
 *   布尔为 True/False，均为文化无关）；脚本首行统一置 $OutputEncoding
 *   与 [Console]::OutputEncoding 为 UTF-8；另加 -ExecutionPolicy Bypass。
 *   winget list 的表头是本地化的，解析时跳过表头/分隔行、按 2+ 空格
 *   切列，解析失败只丢弃该行（winget 只是增强输入）。
 * - 场景基线缺失时一律 INFO/TIP、不误判 FAIL（仿照 checks_win_a.c）：
 *   期望清单一律 EV（checks.<id>.expected_values.<key>）优先、其次
 *   [scenario] 同名键；[scenario] 键只按逗号切分。
 * - deep 项（installed_apps、service_baseline、file_acl）首次落地
 *   默认 audit-only（§5.5）：fix 须 [core] destructive 与对应
 *   [windows.*] 确认键双开，否则返回 2；file_acl 的修复还须 EV
 *   repair_paths 逐项列明路径，并先排队 icacls 备份再改权限，
 *   回滚为 icacls /restore（见 fix_win_file_acl 注释）。
 * - 每项都有明确降级路径：通道不可用时 F_UNSUPPORTED/WARN + 降级
 *   说明，不假阴性（见各 scan 的通道失败分支）。
 *
 * 本批消费的配置/期望值：
 *   EV win_installed_apps.required_apps / .prohibited_apps（空=未声明）
 *   EV win_service_baseline.allowed_services / .prohibited_services（空=未声明）
 *   EV win_process_listeners.allowed_listeners（端口号逗号串，空=未声明）
 *   EV win_windows_update_scan.max_days_since_last_scan（缺省 30，
 *     其次 [windows.update] max_days_since_scan）
 *   EV win_file_acl.allowed_everyone_paths / .repair_paths（空=未声明；
 *     repair_paths 为逐项确认清单，fix 只修其中列明的路径）
 *   EV win_firewall_rules.allowed_rules / .prohibited_rules（空=未声明；
 *     按规则唯一名/显示名/程序路径子串匹配）
 *   EV win_browser_policies.allowed_extensions / .prohibited_extensions /
 *     .expected_default_browser（ProgId，如 MSEdgeHTM/ChromeHTML/FirefoxURL；
 *     空=未声明）
 *   [windows.apps] uninstall_apps（bool，缺省 0：软件卸载确认门）
 *   [windows.services] disable_services（bool，缺省 0：服务禁用确认门）
 *   [windows.update] trigger_scan（bool，缺省 0：UsoClient 扫描触发门；
 *     安装/重启无任何门——绝不排队）、max_days_since_scan（缺省 30）
 *   [windows.acl] repair_acl（bool，缺省 0：ACL 修复确认门）
 *   [windows.firewall] disable_rules（bool，缺省 0：防火墙规则禁用确认门）
 *   [core] destructive（bool，上述各动作级 gate，与
 *     win_group_membership / win_optional_features 的移除门同语义）
 */
#include "checks_win_b.h"
#include "../../config.h"
#include "../../core/facts.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../engine/winutil.h"
#include "../../util.h"
#include "checks_win_a.h"
#include "checks_server.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---------- 通用辅助（与 vendor/windows/checks_win_a.c 同口径的小副本） ---------- */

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

static const char *find_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !*needle) return NULL;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl) return p;
    }
    return NULL;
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

/* 逗号清单是否含某项（大小写不敏感，精确匹配）。 */
static int csv_has(const char *csv, const char *name)
{
    if (!csv || !name) return 0;
    struct strvec tv = {0};
    csv_tokens(csv, &tv);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(tv.v[i], name) == 0) found = 1;
    sv_free(&tv);
    return found;
}

/* 逗号清单中是否有某项作为子串出现（大小写不敏感；软件名/规则名等
 * 显示名多变时用子串匹配，如 required "Chrome" 命中 "Google Chrome"）。 */
static int csv_has_substr(const char *csv, const char *name)
{
    if (!csv || !name) return 0;
    struct strvec tv = {0};
    csv_tokens(csv, &tv);
    int found = 0;
    for (size_t i = 0; i < tv.n; i++)
        if (find_ci(name, tv.v[i])) found = 1; /* 单向：清单项是子串才命中，反向不命中 */
    sv_free(&tv);
    return found;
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

/* 排队 reg.exe add 写 DWORD（键/值名/数据均为独立 argv 元素） */
static void q_reg_dword(struct txn *t, const char *key, const char *name, long data)
{
    char *dstr = str_fmt("%lu", (unsigned long)data); /* DWORD 无符号写回 */
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v"; av[4] = name;
    av[5] = "/t"; av[6] = "REG_DWORD"; av[7] = "/d"; av[8] = dstr;
    av[9] = "/f"; av[10] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
    free(dstr);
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
/* 非 Windows 宿主诚实降级：本批各 scan 首行调用，fix 首行返回 2。 */
static int win_b_is_windows(void)
{
    return eng_probe()->os == OS_WINDOWS;
}

static void win_b_unsupported(struct findings *out, const char *what)
{
    findings_add(out, F_UNSUPPORTED,
                 "非 Windows 宿主（%s 只在 Windows 上采集），本项不适用", what);
}

/* "K=V" 字段取值：seg 为 "A=1|B=2" 形式的行内段，key 不含 '='。 */
static int field_value(const char *seg, const char *key, char *out, size_t sz)
{
    /* deep12 B-P2-2：末次命中 + ccsE 解码（winutil 共享实现） */
    int rc = win_pipe_field_value(seg, key, out, sz);
    if (rc == -2)
        win_reg_error_note("PS 结构化输出", key, "字段超长截断，未判定");
    return rc;
}

static int field_bool(const char *seg, const char *key)
{
    char buf[16];
    if (field_value(seg, key, buf, sizeof(buf)) != 0) return -1;
    if (strcasecmp(buf, "True") == 0) return 1;
    if (strcasecmp(buf, "False") == 0) return 0;
    return -1;
}

static long field_long(const char *seg, const char *key, long def)
{
    char buf[32];
    if (field_value(seg, key, buf, sizeof(buf)) != 0) return def;
    char *end = NULL;
    long v = strtol(buf, &end, 10);
    if (end == buf) return def;
    return v;
}

/* 行内段首字段取值：seg 为 "首值|K=V|..." 形式，取 '|' 之前整段。 */
static void first_field(const char *seg, char *out, size_t sz)
{
    if (out && sz) out[0] = '\0';
    if (!seg) return;
    const char *bar = strchr(seg, '|');
    size_t len = bar ? (size_t)(bar - seg) : strlen(seg);
    while (len > 0 && (seg[len - 1] == ' ' || seg[len - 1] == '\t')) len--;
    if (len >= sz) len = sz - 1;
    if (out && sz) {
        memcpy(out, seg, len);
        out[len] = '\0';
        win_pipe_unescape(out); /* deep12 B-P2-2 */
    }
}

/* 期望整数：EV checks.<check_id>.expected_values.<key> 优先，
 * 其次 cfg_get_int(section, cfg_key, def)。EV 非数值时回落 cfg。
 * （与 checks_win_a.c 的 win_a_expected_int 同语义，静态副本。） */
static long win_b_expected_int(const char *check_id, const char *key,
                               const char *section, const char *cfg_key,
                               long def)
{
    const char *ev = profile_expected_value(check_id, key);
    if (ev && *ev) {
        char *end = NULL;
        long v = strtol(ev, &end, 10);
        if (end != ev && v > 0) return v;
    }
    return cfg_get_int(section, cfg_key, def);
}

/* PowerShell 脚本公共首行：统一 UTF-8 输出编码，缓解非英文系统
 * 重定向后控制台编码导致的非 ASCII 路径/用户名乱码。 */
#define WIN_B_PS_PREAMBLE \
    "$OutputEncoding=[System.Text.Encoding]::UTF8;" \
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"

static void win_b_norm_app_name_fwd(const char *name, char *out, size_t sz);
int win_b_default_prohibited_app(const char *name);

/* ---------- 纯文本解析器（无系统接触；供 scan 与自检共用） ---------- */

int win_b_parse_apps(const char *text, struct win_b_app **apps_out,
                     int *n_out)
{
    if (apps_out) *apps_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_b_app *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        int winget = 0;
        const char *seg = NULL;
        if (strncasecmp(t, "APP=", 4) == 0) seg = t + 4;
        else if (strncasecmp(t, "WINGET=", 7) == 0) { seg = t + 7; winget = 1; }
        else continue;
        char name[512], ver[128], pub[256], uninst[1024], loc[1024], id[256];
        first_field(seg, name, sizeof(name));
        if (!name[0]) continue;
        field_value(seg, "VER", ver, sizeof(ver));
        field_value(seg, "PUB", pub, sizeof(pub));
        field_value(seg, "UNINST", uninst, sizeof(uninst));
        field_value(seg, "LOC", loc, sizeof(loc));
        field_value(seg, "ID", id, sizeof(id));
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_b_app));
        }
        arr[n].name = xstrdup(name);
        arr[n].ver = xstrdup(ver);
        arr[n].pub = xstrdup(pub);
        arr[n].uninst = xstrdup(uninst);
        arr[n].loc = xstrdup(loc);
        /* 疑似1：id 入库前字符集校验，不合格置空（后续绝不排队
         * winget uninstall --id <未校验值>，防选项/参数注入）。 */
        arr[n].winget_id = xstrdup(win_winget_id_is_valid(id) ? id : "");
        arr[n].from_winget = winget;
        n++;
    }
    free_lines(lines, nl);
    if (apps_out) *apps_out = arr;
    else win_b_free_apps(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_b_free_apps(struct win_b_app *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].name); free(v[i].ver); free(v[i].pub);
        free(v[i].uninst); free(v[i].loc); free(v[i].winget_id);
    }
    free(v);
}

int win_b_parse_services(const char *text, struct win_b_service **svcs_out,
                         int *n_out)
{
    if (svcs_out) *svcs_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_b_service *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "SVC=", 4) != 0) continue;
        const char *seg = t + 4;
        char name[256], disp[256], path[1024], start[64], state[64],
             sname[256], sig[64];
        first_field(seg, name, sizeof(name));
        if (!name[0]) continue;
        field_value(seg, "DISP", disp, sizeof(disp));
        field_value(seg, "PATH", path, sizeof(path));
        field_value(seg, "START", start, sizeof(start));
        field_value(seg, "STATE", state, sizeof(state));
        field_value(seg, "STARTNAME", sname, sizeof(sname));
        field_value(seg, "SIG", sig, sizeof(sig));
        int ms = field_bool(seg, "MS");
        if (n == cap) {
            cap = cap ? cap * 2 : 32;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_b_service));
        }
        arr[n].name = xstrdup(name);
        arr[n].display = xstrdup(disp);
        arr[n].path = xstrdup(path);
        arr[n].start_mode = xstrdup(start);
        arr[n].state = xstrdup(state);
        arr[n].start_name = xstrdup(sname);
        arr[n].sig = xstrdup(sig);
        arr[n].ms_signed = ms < 0 ? 0 : ms;
        n++;
    }
    free_lines(lines, nl);
    if (svcs_out) *svcs_out = arr;
    else win_b_free_services(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_b_free_services(struct win_b_service *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].name); free(v[i].display); free(v[i].path);
        free(v[i].start_mode); free(v[i].state); free(v[i].start_name);
        free(v[i].sig);
    }
    free(v);
}

int win_b_parse_listeners(const char *text, struct win_b_listener **ls_out,
                          int *n_out)
{
    if (ls_out) *ls_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_b_listener *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "LISTEN=", 7) != 0) continue;
        const char *seg = t + 7;
        /* 首字段为 "<地址>:<端口>"：地址本身可含 ':'（IPv6），
         * 故端口取最后一个 ':' 之后。 */
        char addrport[256], proto[16], proc[256], path[1024], pproc[256], sig[64];
        first_field(seg, addrport, sizeof(addrport));
        if (!addrport[0]) continue;
        char *colon = strrchr(addrport, ':');
        long port = -1;
        char local[256];
        local[0] = '\0';
        if (colon && colon[1]) {
            char *end = NULL;
            long v = strtol(colon + 1, &end, 10);
            if (end != colon + 1) port = v;
            size_t llen = (size_t)(colon - addrport);
            if (llen >= sizeof(local)) llen = sizeof(local) - 1;
            memcpy(local, addrport, llen);
            local[llen] = '\0';
            /* "[::]:80" 形：去括号 */
            if (local[0] == '[') {
                size_t ll = strlen(local);
                if (ll >= 2 && local[ll - 1] == ']') {
                    memmove(local, local + 1, ll - 2);
                    local[ll - 2] = '\0';
                }
            }
        }
        field_value(seg, "PROTO", proto, sizeof(proto));
        field_value(seg, "PROC", proc, sizeof(proc));
        field_value(seg, "PATH", path, sizeof(path));
        field_value(seg, "PPROC", pproc, sizeof(pproc));
        field_value(seg, "SIG", sig, sizeof(sig));
        long pid = field_long(seg, "PID", -1);
        long ppid = field_long(seg, "PPID", -1);
        int ms = field_bool(seg, "MS");
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_b_listener));
        }
        arr[n].local = xstrdup(local);
        arr[n].port = port;
        arr[n].proto = xstrdup(proto);
        arr[n].pid = pid;
        arr[n].proc = xstrdup(proc);
        arr[n].path = xstrdup(path);
        arr[n].ppid = ppid;
        arr[n].pproc = xstrdup(pproc);
        arr[n].sig = xstrdup(sig);
        arr[n].ms_signed = ms < 0 ? 0 : ms;
        n++;
    }
    free_lines(lines, nl);
    if (ls_out) *ls_out = arr;
    else win_b_free_listeners(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_b_free_listeners(struct win_b_listener *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].local); free(v[i].proto); free(v[i].proc);
        free(v[i].path); free(v[i].pproc); free(v[i].sig);
    }
    free(v);
}

int win_b_parse_update(const char *text, struct win_b_update *out)
{
    if (out) {
        out->last_scan_days = -1;
        out->install_days = -1;
        out->reboot_pending = 0;
        out->pending = -1;
    }
    if (!text) return -1;
    int nl = 0, found = -1;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl && found != 0; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "UPDATE=", 7) != 0) continue;
        const char *seg = t + 7;
        if (out) {
            out->last_scan_days = field_long(seg, "LASTSCAN_DAYS", -1);
            out->install_days = field_long(seg, "INSTALL_DAYS", -1);
            int rb = field_bool(seg, "REBOOT");
            out->reboot_pending = rb < 0 ? 0 : rb;
            out->pending = field_long(seg, "PENDING", -1);
        }
        found = 0;
    }
    free_lines(lines, nl);
    return found;
}

int win_b_parse_acls(const char *text, struct win_b_acl **acls_out,
                     int *n_out)
{
    if (acls_out) *acls_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_b_acl *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "ACL=", 4) != 0) continue;
        const char *seg = t + 4;
        char path[1024], owner[128];
        first_field(seg, path, sizeof(path));
        if (!path[0]) continue;
        field_value(seg, "OWNER", owner, sizeof(owner));
        int ew = field_bool(seg, "EW");
        int gw = field_bool(seg, "GW");
        int er = field_bool(seg, "ER");
        int aw = field_bool(seg, "AW");
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_b_acl));
        }
        arr[n].path = xstrdup(path);
        arr[n].owner = xstrdup(owner);
        arr[n].everyone_write = ew < 0 ? 0 : ew;
        arr[n].guests_write = gw < 0 ? 0 : gw;
        arr[n].everyone_read = er < 0 ? 0 : er;
        arr[n].anon_write = aw < 0 ? 0 : aw;
        n++;
    }
    free_lines(lines, nl);
    if (acls_out) *acls_out = arr;
    else win_b_free_acls(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_b_free_acls(struct win_b_acl *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) { free(v[i].path); free(v[i].owner); }
    free(v);
}

int win_b_parse_fw_rules(const char *text, struct win_b_fw_rule **rules_out,
                         int *n_out)
{
    if (rules_out) *rules_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_b_fw_rule *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "RULE=", 5) != 0) continue;
        const char *seg = t + 5;
        char name[512], disp[512], dir[32], act[32], prof[128], prog[1024],
             svc[256], proto[32], port[128], remote[256], grp[512],
             owner[256], pstore[128];
        first_field(seg, name, sizeof(name));
        if (!name[0]) continue;
        field_value(seg, "DISP", disp, sizeof(disp));
        field_value(seg, "DIR", dir, sizeof(dir));
        field_value(seg, "ACT", act, sizeof(act));
        field_value(seg, "PROF", prof, sizeof(prof));
        field_value(seg, "PROG", prog, sizeof(prog));
        field_value(seg, "SVC", svc, sizeof(svc));
        field_value(seg, "PROTO", proto, sizeof(proto));
        field_value(seg, "PORT", port, sizeof(port));
        field_value(seg, "REMOTE", remote, sizeof(remote));
        field_value(seg, "GRP", grp, sizeof(grp));
        field_value(seg, "OWNER", owner, sizeof(owner));
        field_value(seg, "PSTORE", pstore, sizeof(pstore));
        int en = field_bool(seg, "EN");
        int ex = field_bool(seg, "EXISTS");
        if (n == cap) {
            cap = cap ? cap * 2 : 32;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_b_fw_rule));
        }
        arr[n].name = xstrdup(name);
        arr[n].display = xstrdup(disp);
        arr[n].dir = xstrdup(dir);
        arr[n].action = xstrdup(act);
        arr[n].enabled = en < 0 ? 0 : en;
        arr[n].profile = xstrdup(prof);
        arr[n].program = xstrdup(prog);
        arr[n].service = xstrdup(svc);
        arr[n].proto = xstrdup(proto);
        arr[n].localport = xstrdup(port);
        arr[n].remoteaddr = xstrdup(remote);
        arr[n].group = xstrdup(grp);
        arr[n].owner = xstrdup(owner);
        arr[n].policystore = xstrdup(pstore);
        arr[n].prog_exists = ex < 0 ? 1 : ex;
        n++;
    }
    free_lines(lines, nl);
    if (rules_out) *rules_out = arr;
    else win_b_free_fw_rules(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_b_free_fw_rules(struct win_b_fw_rule *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].name); free(v[i].display); free(v[i].dir);
        free(v[i].action); free(v[i].profile); free(v[i].program);
        free(v[i].service); free(v[i].proto); free(v[i].localport);
        free(v[i].remoteaddr); free(v[i].group);
        free(v[i].owner); free(v[i].policystore);
    }
    free(v);
}

/* ---------- 纯判定辅助（数据表驱动，无系统接触） ---------- */

/* Windows 系统二进制名表（§3.2.1 deep 伪装语义的比对基准；公开知识）。
 * 名称比较时去后缀、去路径、大小写不敏感。 */
static const char *const WIN_B_SYSTEM_BINARIES[] = {
    "svchost", "csrss", "lsass", "smss", "winlogon", "services",
    "explorer", "dllhost", "spoolsv", "conhost", "fontdrvhost", "dwm",
    "taskhostw", "taskhost", "wininit", "lsm", "spoolss", "searchindexer",
    "sihost", "ctfmon", "audiodg", "wmiprvse", "trustedinstaller",
    "vssvc", "sppsvc", "system", "registry", "memory compression",
    NULL
};

/* 取 basename 并去后缀（.exe/.sys/.dll），返回静态缓冲区的比较名。
 * out 须由调用方提供（≥256 字节）。 */
static void base_name_noext(const char *path, char *out, size_t sz)
{
    if (out && sz) out[0] = '\0';
    if (!path || !*path || !out || sz == 0) return;
    const char *b = path;
    for (const char *p = path; *p; p++)
        if (*p == '\\' || *p == '/') b = p + 1;
    size_t len = strlen(b);
    const char *dot = strrchr(b, '.');
    if (dot && dot != b) {
        const char *ext = dot + 1;
        if (strcasecmp(ext, "exe") == 0 || strcasecmp(ext, "sys") == 0 ||
            strcasecmp(ext, "dll") == 0 || strcasecmp(ext, "com") == 0 ||
            strcasecmp(ext, "scr") == 0)
            len = (size_t)(dot - b);
    }
    if (len >= sz) len = sz - 1;
    memcpy(out, b, len);
    out[len] = '\0';
}

int win_b_is_system_binary_name(const char *name)
{
    if (!name || !*name) return 0;
    char base[256];
    base_name_noext(name, base, sizeof(base));
    if (!base[0]) return 0;
    for (int i = 0; WIN_B_SYSTEM_BINARIES[i]; i++)
        if (strcasecmp(base, WIN_B_SYSTEM_BINARIES[i]) == 0) return 1;
    return 0;
}

int win_b_path_is_system(const char *path)
{
    if (!path || !*path) return 0;
    /* 裸名（如 "svchost.exe"）且为系统二进制名：视为 System32 引用 */
    if (!strchr(path, '\\') && !strchr(path, '/'))
        return win_b_is_system_binary_name(path);
    /* 锚定首分量（deep10 D-17 同类）：C:\\evil\\windows\\system32\\
     * 不得冒充系统目录。系统目录名按 Windows 事实（SystemRoot 下
     * System32/SysWOW64）；盘符不限。 */
    if (path[0] && path[1] == ':' && (path[2] == '\\' || path[2] == '/')) {
        const char *rest = path + 3;
        if (strncasecmp(rest, "Windows\\System32\\", 17) == 0 ||
            strncasecmp(rest, "Windows/System32/", 17) == 0 ||
            strncasecmp(rest, "Windows\\SysWOW64\\", 17) == 0 ||
            strncasecmp(rest, "Windows/SysWOW64/", 17) == 0)
            return 1;
        return 0;
    }
    if (strncasecmp(path, "%SystemRoot%\\System32\\", 22) == 0 ||
        strncasecmp(path, "%SystemRoot%\\SysWOW64\\", 22) == 0 ||
        strncasecmp(path, "%windir%\\System32\\", 18) == 0 ||
        strncasecmp(path, "%windir%\\SysWOW64\\", 18) == 0)
        return 1;
    return 0;
}

int win_b_path_in_user_writable(const char *path)
{
    if (!path || !*path) return 0;
    static const char *const MARKS[] = {
        "\\Temp\\", "\\Tmp\\", "AppData\\", "Users\\Public",
        "\\Downloads\\", "\\Desktop\\", "ProgramData\\",
        NULL
    };
    for (int i = 0; MARKS[i]; i++)
        if (find_ci(path, MARKS[i])) return 1;
    return 0;
}

int win_b_service_is_masquerade(const char *svc_name, const char *path,
                                int ms_signed)
{
    if (!svc_name && !path) return 0;
    /* 服务名本身即系统二进制名，但二进制不在 System32 下 */
    if (svc_name && win_b_is_system_binary_name(svc_name)) {
        if (!path || !*path) return 1;
        if (!win_b_path_is_system(path)) return 1;
        return 0;
    }
    /* 二进制 basename 为系统二进制名，但路径不在 System32 下，
     * 或签名者非 Microsoft */
    if (path && *path && win_b_is_system_binary_name(path)) {
        if (!win_b_path_is_system(path)) return 1;
        if (!ms_signed) return 1;
    }
    return 0;
}

int win_b_owner_is_loose(const char *sid)
{
    if (!sid) return 0;
    return strcmp(sid, "S-1-1-0") == 0 ||      /* Everyone */
           strcmp(sid, "S-1-5-32-546") == 0 || /* Guests */
           strcmp(sid, "S-1-5-7") == 0;        /* 匿名登录 */
}

static const char *const WIN_B_FW_BUILTIN_GROUPS[] = {
    "Core Networking",
    "Remote Desktop",
    "File and Printer Sharing",
    "Network Discovery",
    "Windows Management Instrumentation (WMI)",
    "Remote Service Management",
    "Windows Defender Firewall Remote Management",
    "Windows Firewall Remote Management",
    "Distributed Transaction Coordinator",
    "Windows Remote Management",
    "Remote Event Log Management",
    "Remote Scheduled Tasks Management",
    "Remote Volume Management",
    "Windows Defender",
    NULL
};

int win_b_fw_group_builtin(const char *group)
{
    if (!group || !*group) return 0;
    if (group[0] == '@') return 1; /* "@FirewallAPI.dll,-XXXXX" 形为内置 */
    for (int i = 0; WIN_B_FW_BUILTIN_GROUPS[i]; i++)
        if (strcasecmp(group, WIN_B_FW_BUILTIN_GROUPS[i]) == 0) return 1;
    return 0;
}

/* deep44 A-14: Group alone is forgeable (-Group any
 * string). Builtin requires group match AND system
 * owner / GroupPolicy store. Empty owner = legacy
 * capture without the field (group-only, documented). */
static int fw_rule_builtin(const struct win_b_fw_rule *ru)
{
    if (!win_b_fw_group_builtin(ru->group)) return 0;
    if (ru->policystore && *ru->policystore &&
        strcasecmp(ru->policystore, "GroupPolicy") == 0)
        return 1;
    if (!ru->owner || !*ru->owner) return 1;
    return strcmp(ru->owner, "S-1-5-18") == 0 ||
           strcmp(ru->owner, "S-1-5-19") == 0 ||
           strcmp(ru->owner, "S-1-5-20") == 0;
}

int win_b_parse_service_path(const char *pathname, const char *sysroot,
                             char *out, size_t sz)
{
    if (out && sz) out[0] = '\0';
    if (!pathname || !*pathname || !out || sz == 0) return -1;
    const char *p = pathname;
    while (*p == ' ' || *p == '\t') p++;
    char buf[1024];
    size_t len = 0;
    if (*p == '"') {
        p++;
        while (*p && *p != '"' && len < sizeof(buf) - 1) buf[len++] = *p++;
    } else {
        /* 未加引号：取到第一个可执行后缀边界（含空格路径不截断） */
        static const char *const EXTS[] = {
            ".exe", ".sys", ".dll", ".com", NULL
        };
        const char *best = NULL;
        for (int i = 0; EXTS[i]; i++) {
            size_t el = strlen(EXTS[i]);
            for (const char *s = p; *s; s++) {
                if (strncasecmp(s, EXTS[i], el) == 0 &&
                    (s[el] == '\0' || s[el] == ' ' || s[el] == '\t' ||
                     s[el] == '"' || s[el] == '-' || s[el] == '/')) {
                    if (!best || s < best) best = s + el;
                    break;
                }
            }
        }
        const char *e = best;
        if (!e) {
            e = p;
            while (*e && *e != ' ' && *e != '\t') e++;
        }
        len = (size_t)(e - p);
        if (len >= sizeof(buf)) len = sizeof(buf) - 1;
        memcpy(buf, p, len);
    }
    buf[len] = '\0';
    while (len > 0 && (buf[len - 1] == ' ' || buf[len - 1] == '\t'))
        buf[--len] = '\0';
    if (!buf[0]) return -1;
    /* %SystemRoot%/%windir% 展开（deep10 D-18） */
    const char *rest = NULL;
    if (strncasecmp(buf, "%SystemRoot%", 12) == 0) rest = buf + 12;
    else if (strncasecmp(buf, "%windir%", 8) == 0) rest = buf + 8;
    if (rest && sysroot && *sysroot) {
        char root[512];
        snprintf(root, sizeof(root), "%s", sysroot);
        size_t rl = strlen(root);
        while (rl > 0 && (root[rl - 1] == '\\' || root[rl - 1] == '/'))
            root[--rl] = '\0';
        snprintf(out, sz, "%s%s", root, rest);
    } else {
        snprintf(out, sz, "%s", buf);
    }
    return 0;
}

/* deep12 B-P1-4：应用是否判禁止（scan/fix 共用同一判定，声明
 * 对称）——required 声明优先于 prohibited 与默认禁止清单：
 * 场景必需的 Wireshark 不判 FAIL、fix 不卸载。required/prohibited
 * 为逗号串（可为 NULL），按子串匹配（与 scan 旧口径一致）。 */
int win_b_app_is_prohibited(const char *name, const char *required_csv,
                            const char *prohibited_csv)
{
    if (!name || !*name) return 0;
    if (required_csv && csv_has_substr(required_csv, name)) return 0;
    if (prohibited_csv && csv_has_substr(prohibited_csv, name)) return 1;
    return win_b_default_prohibited_app(name);
}

int win_b_default_prohibited_app(const char *name)
{
    if (!name || !*name) return 0;
    static const char *const NAMES[] = {
        "WildTangent", "WinDirStat", "Wireshark", NULL
    };
    /* 规范化后按词边界前缀匹配：名本身或名+空白/括号/版本号 */
    char norm[512];
    win_b_norm_app_name_fwd(name, norm, sizeof(norm));
    for (int i = 0; NAMES[i]; i++) {
        size_t nl = strlen(NAMES[i]);
        if (strncasecmp(norm, NAMES[i], nl) == 0 &&
            (norm[nl] == '\0' || norm[nl] == ' ' || norm[nl] == '(' ||
             norm[nl] == '-'))
            return 1;
    }
    return 0;
}

int win_b_listener_is_system_or_ephemeral(long pid, const char *proto,
                                          long port)
{
    if (pid == 4) return 1; /* System 内核监听（SMB 445/139 等） */
    if (proto && strcasecmp(proto, "UDP") == 0 && port >= 49152)
        return 1; /* UDP 临时客户端端点，非服务端监听 */
    return 0;
}

/* ================= 1. win_installed_apps 已安装软件清点 =================
 * 设计 §3.7/§5.2/§3.2.1（未授权软件行）：合并注册表卸载项、winget
 * list（可用时，无不装）、桌面/开始菜单快捷方式，和场景必需软件
 * 比对。deep 项，audit-only 默认：软件卸载可能破坏 forensics 或
 * 必需工具，fix 须 [windows.apps] uninstall_apps 与 [core]
 * destructive 双开；standalone exe 只报告/隔离，需确认。
 * 降级：PS 枚举失败→F_UNSUPPORTED；winget 不可用→WARN 说明后仅用
 * 注册表清点（winget 只是增强输入）；快捷方式目标解析失败只留空。 */
static const char *const WIN_B_APPS_PS =
    WIN_B_PS_PREAMBLE
    "$keys=@('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',"
    "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall',"
    "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall');"
    "foreach($k in $keys){if(Test-Path $k){"
    "Get-ItemProperty \"$k\\*\" -ErrorAction SilentlyContinue|"
    "Where-Object{$_.DisplayName}|"
    "ForEach-Object{'APP='+(ccsE $_.DisplayName)+'|VER='+(ccsE $_.DisplayVersion)+"
    "'|PUB='+(ccsE $_.Publisher)+'|UNINST='+(ccsE $_.UninstallString)+'|LOC='+(ccsE $_.InstallLocation)}}}"
    "$roots=@([Environment]::GetFolderPath('Desktop'),"
    "[Environment]::GetFolderPath('CommonDesktopDirectory'),"
    "\"$env:USERPROFILE\\Downloads\");"
    /* deep12 B-P2-6：其他用户 Desktop/Downloads 的 lnk/exe 一并清点 */
    "Get-ChildItem -Force -Path \"$env:SystemDrive\\Users\" -Directory -ErrorAction SilentlyContinue|"
    "Where-Object{$_.Name -notin @('Public','Default','Default User','All Users')}|"
    "ForEach-Object{$roots+=@(($_.FullName+'\\Desktop'),($_.FullName+'\\Downloads'))};"
    "$roots=@($roots|Where-Object{$_});"
    "$shell=$null;try{$shell=New-Object -ComObject WScript.Shell}catch{};"
    "foreach($r in $roots){if(Test-Path $r){"
    "Get-ChildItem -Force -Path $r -Filter *.lnk -ErrorAction SilentlyContinue|"
    "ForEach-Object{$t='';try{if($shell){$t=$shell.CreateShortcut($_.FullName).TargetPath}}catch{};"
    "'LNK='+(ccsE $_.FullName)+'|TARGET='+(ccsE $t)};"
    "Get-ChildItem -Force -Path $r -Filter *.exe -ErrorAction SilentlyContinue|"
    "ForEach-Object{'EXE='+$_.FullName}}}"
    "$mfc=[Environment]::SystemDirectory+'\\mfc.exe';"
    "if(Test-Path $mfc){'MFC='+$mfc};"
    "$sms=@([Environment]::GetFolderPath('CommonPrograms'),"
    "[Environment]::GetFolderPath('Programs'));"
    "foreach($r in $sms){if(Test-Path $r){"
    "Get-ChildItem -Force -Path $r -Recurse -Filter *.lnk -ErrorAction SilentlyContinue|"
    "ForEach-Object{$t='';try{if($shell){$t=$shell.CreateShortcut($_.FullName).TargetPath}}catch{};"
    "'LNK='+(ccsE $_.FullName)+'|TARGET='+(ccsE $t)}}}";

/* winget list 输出解析：跳过表头（首行含 Name）与分隔行（---），
 * 其余行按 2+ 空格切列，取 Name/Id/Version 三列；切不出 3 列的行
 * 静默丢弃（winget 表头本地化、列宽可变，解析只作增强输入）。 */
static int win_b_parse_winget_lines(const char *text,
                                    struct win_b_app **apps_out, int *n_out)
{
    if (apps_out) *apps_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_b_app *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        if (strncasecmp(t, "Name", 4) == 0) continue;
        if (t[0] == '-' && strchr(t, '-') != NULL && strspn(t, "- ") == strlen(t)) continue;
        /* 按 2+ 空格切列 */
        char *fields[8];
        int nf = 0;
        char *p = t;
        while (*p && nf < 8) {
            while (*p == ' ') p++;
            if (!*p) break;
            char *e = p;
            while (*e) {
                if (e[0] == ' ' && e[1] == ' ') break;
                e++;
            }
            size_t len = (size_t)(e - p);
            while (len > 0 && p[len - 1] == ' ') len--;
            fields[nf++] = xstrndup(p, len);
            p = e;
        }
        if (nf < 3) {
            for (int j = 0; j < nf; j++) free(fields[j]);
            continue;
        }
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_b_app));
        }
        arr[n].name = fields[0];
        arr[n].ver = fields[2];
        arr[n].pub = xstrdup("");
        arr[n].uninst = xstrdup("");
        arr[n].loc = xstrdup("");
        arr[n].winget_id = win_winget_id_is_valid(fields[1])
                               ? fields[1] : xstrdup("");
        if (arr[n].winget_id != fields[1]) free(fields[1]);
        arr[n].from_winget = 1;
        for (int j = 3; j < nf; j++) free(fields[j]);
        n++;
    }
    free_lines(lines, nl);
    if (apps_out) *apps_out = arr;
    else win_b_free_apps(arr, n);
    if (n_out) *n_out = n;
    return n;
}


/* deep9 P1-3：winget 不在系统 exe 白名单（不在 System32），裸名
 * 执行会被 CWD 同名文件劫持。用 where.exe（白名单全路径）解析，
 * 逐行取第一个过 win_winget_path_is_trusted 的绝对路径
 * （WindowsApps/System32）；where 先命中 CWD 伪造文件时其路径
 * 不可信，继续看下一行，全部不可信则返回 NULL（降级不可用，
 * 绝不裸名执行）。返回 malloc'd 路径或 NULL。 */
static char *resolve_winget_path(void)
{
    const char *wav[3];
    wav[0] = "where.exe"; wav[1] = "winget"; wav[2] = NULL;
    EngResult w = run_av(wav);
    char *found = NULL;
    if (w.rc == 0 && w.out && !w.truncated) {
        int nl = 0;
        char **lines = split_lines(w.out, &nl);
        for (int i = 0; i < nl && !found; i++) {
            char *t = trim(lines[i]);
            if (win_winget_path_is_trusted(t)) found = xstrdup(t);
        }
        free_lines(lines, nl);
    }
    eng_result_free(&w);
    if (found) return found;
    /* deep10 D-23：净化 PATH 无 WindowsApps 时 where 找不到 winget
     * 别名。回落：经 PS 按 LocalApplicationData 拼 WindowsApps 路径
     * 并验存在（不依赖被净化的环境变量），仍须过可信路径校验。 */
    EngResult ps = run_ps_static(
        WIN_B_PS_PREAMBLE
        "$p=[Environment]::GetFolderPath('LocalApplicationData')+"
        "'\\Microsoft\\WindowsApps\\winget.exe';"
        "if(Test-Path $p){'WINGET='+$p}");
    if (ps.rc == 0 && ps.out && !ps.truncated) {
        char **vals = NULL;
        int nv = win_a_parse_kv_lines(ps.out, "WINGET", &vals);
        for (int i = 0; i < nv && !found; i++)
            if (win_winget_path_is_trusted(vals[i])) found = xstrdup(vals[i]);
        for (int i = 0; i < nv; i++) free(vals[i]);
        free(vals);
    }
    eng_result_free(&ps);
    return found;
}

/* 软件清点：成功返回 0 并填 apps（注册表项 + winget 增强项去重后）
 * 与 lnks/exes（快捷方式/standalone exe 路径串）；PS 枚举失败返回 -1。
 * winget_ok 置 1 表示 winget 增强输入可用，0 表示不可用（已降级）。 */
static int collect_installed_apps(struct win_b_app **apps_out, int *n_apps,
                                  char ***lnks_out, int *n_lnks,
                                  char ***exes_out, int *n_exes,
                                  int *winget_ok)
{
    if (apps_out) *apps_out = NULL;
    if (n_apps) *n_apps = 0;
    if (lnks_out) *lnks_out = NULL;
    if (n_lnks) *n_lnks = 0;
    if (exes_out) *exes_out = NULL;
    if (n_exes) *n_exes = 0;
    if (winget_ok) *winget_ok = 0;
    EngResult r = run_ps_static(WIN_B_APPS_PS);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    struct win_b_app *apps = NULL;
    int na = win_b_parse_apps(r.out, &apps, NULL);
    char **lnks = NULL;
    int nl = win_a_parse_kv_lines(r.out, "LNK", &lnks);
    char **exes = NULL;
    int ne = win_a_parse_kv_lines(r.out, "EXE", &exes);
    /* AK #31 netcat 后门 System32\mfc.exe：并入 standalone 清单，
     * scan/fix 按系统目录+mfc.exe 名识别（deep10 D-44）。 */
    {
        char **mfc = NULL;
        int nm = win_a_parse_kv_lines(r.out, "MFC", &mfc);
        for (int i = 0; i < nm; i++) {
            exes = xrealloc(exes, (size_t)(ne + 1) * sizeof(char *));
            exes[ne++] = mfc[i];
        }
        free(mfc);
    }
    eng_result_free(&r);
    /* winget 增强输入：where 解析可信绝对路径后才执行（P1-3），
     * 缺失/不可信即降级（不作硬依赖，绝不裸名执行）。 */
    char *winget_path = resolve_winget_path();
    if (winget_path) {
        const char *lav[4];
        lav[0] = winget_path; lav[1] = "list";
        lav[2] = "--accept-source-agreements"; lav[3] = NULL;
        EngResult l = run_av(lav);
        if (l.rc == 0 && l.out && !l.truncated) {
            struct win_b_app *wapps = NULL;
            int nw = 0;
            win_b_parse_winget_lines(l.out, &wapps, &nw);
            /* 去重：名已在注册表清点内（大小写不敏感精确匹配）则丢弃 */
            for (int i = 0; i < nw; i++) {
                int dup = 0;
                for (int j = 0; j < na; j++) {
                    if (strcasecmp(wapps[i].name, apps[j].name) != 0) continue;
                    dup = 1;
                    /* deep12 B-P2-8：注册表项为 NSIS 时 fix 无结构化
                     * 路径——把 winget id 合并进注册表项，不随去重丢弃。 */
                    if ((!apps[j].winget_id || !apps[j].winget_id[0]) &&
                        wapps[i].winget_id && wapps[i].winget_id[0]) {
                        free(apps[j].winget_id);
                        apps[j].winget_id = xstrdup(wapps[i].winget_id);
                    }
                }
                if (dup) continue;
                apps = xrealloc(apps, (size_t)(na + 1) * sizeof(struct win_b_app));
                apps[na++] = wapps[i];
                /* 转移所有权：置空已转移项，避免 win_b_free_apps 二重释放 */
                wapps[i].name = NULL; wapps[i].ver = NULL; wapps[i].pub = NULL;
                wapps[i].uninst = NULL; wapps[i].loc = NULL; wapps[i].winget_id = NULL;
            }
            win_b_free_apps(wapps, nw);
            if (winget_ok) *winget_ok = 1;
        }
        eng_result_free(&l);
    }
    free(winget_path);
    if (apps_out) *apps_out = apps;
    else win_b_free_apps(apps, na);
    if (n_apps) *n_apps = na;
    if (lnks_out) *lnks_out = lnks;
    else { for (int i = 0; i < nl; i++) free(lnks[i]); free(lnks); }
    if (n_lnks) *n_lnks = nl;
    if (exes_out) *exes_out = exes;
    else { for (int i = 0; i < ne; i++) free(exes[i]); free(exes); }
    if (n_exes) *n_exes = ne;
    return 0;
}


/* deep9 P2-40 C-W29（Windows 侧 Apache ServerSignature）：
 * 固定候选路径读 httpd.conf 的 ServerSignature 生效行（静态 PS
 * 脚本，路径写死、无动态值拼接）；自定义安装路径不在候选内时
 * 报 WARN 人工核查，不假阴性。Linux 侧由 svc_config 覆盖。 */
static const char *const WIN_B_APACHE_PS =
    WIN_B_PS_PREAMBLE
    /* deep10 D-24：不依赖已被净化的 ProgramFiles 环境变量——由
     * SystemDrive（PS 内 [Environment] 取，净化环境不影响）拼
     * Program Files 路径；跟随 Include/IncludeOptional 一层
     * （相对路径按 ServerRoot/配置目录解析，glob 展开）。 */
    "$sd=[Environment]::GetEnvironmentVariable('SystemDrive');"
    "if(-not $sd){$sd='C:'};"
    "$paths=@('C:\\Apache24\\conf\\httpd.conf','C:\\Apache2\\conf\\httpd.conf',"
    "'C:\\xampp\\apache\\conf\\httpd.conf',"
    "\"$sd\\Program Files\\Apache Software Foundation\\Apache2.4\\conf\\httpd.conf\","
    "\"$sd\\Program Files (x86)\\Apache Software Foundation\\Apache2.4\\conf\\httpd.conf\");"
    "$found=0;foreach($p in $paths){if(Test-Path $p){$found=1;"
    "$files=@($p);$dir=Split-Path $p -Parent;"
    "$root=Split-Path $dir -Parent;"
    "foreach($line in (Get-Content $p -ErrorAction SilentlyContinue)){"
    "if($line -match '^\\s*Include(Optional)?\\s+\"?([^\"\\s]+)\"?'){"
    "$inc=$Matches[2];"
    "if(-not [IO.Path]::IsPathRooted($inc)){$inc=Join-Path $root $inc};"
    "foreach($f in (Get-ChildItem -Force -Path $inc -File -ErrorAction SilentlyContinue)){$files+=$f.FullName}}};"
    "foreach($cf in $files){"
    "$ss=Select-String -Path $cf -Pattern '^\\s*ServerSignature\\s+' -ErrorAction SilentlyContinue;"
    "if($ss){foreach($m in $ss){'APACHESS='+(ccsE $cf)+'|'+(ccsE $m.Line.Trim())}}"
    "else{'APACHESS='+(ccsE $cf)+'|'}}}};"
    "if(-not $found){'APACHENONE=1'}";

static void scan_apache_serversignature(struct findings *out)
{
    EngResult r = run_ps_static(WIN_B_APACHE_PS);
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_WARN,
                     "无法核查 Apache ServerSignature（PowerShell 查询失败），"
                     "请人工确认 httpd.conf 中 ServerSignature Off");
        eng_result_free(&r);
        return;
    }
    if (find_ci(r.out, "APACHENONE=1")) {
        findings_add(out, F_PASS,
                     "INFO：常见路径未发现 Apache httpd.conf，"
                     "ServerSignature 不适用（自定义安装请人工核查）");
        eng_result_free(&r);
        return;
    }
    int nl = 0, checked = 0, any_off = 0, any_bad = 0;
    char **lines = split_lines(r.out, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "APACHESS=", 9) != 0) continue;
        const char *seg = t + 9;
        const char *bar = strchr(seg, '|');
        if (!bar) continue;
        char path[1024];
        size_t pl = (size_t)(bar - seg);
        if (pl >= sizeof(path)) pl = sizeof(path) - 1;
        memcpy(path, seg, pl);
        path[pl] = '\0';
        win_pipe_unescape(path);
        char *ssline = xstrdup(bar + 1);
        win_pipe_unescape(ssline);
        int v = win_b_apache_serversignature_off(ssline);
        checked++;
        if (v == 1) any_off = 1;
        else if (v == 0) {
            any_bad = 1;
            findings_add(out, F_FAIL,
                         "Apache ServerSignature 非 Off（%s：%s），"
                         "应设为 ServerSignature Off", path, ssline);
        }
        free(ssline);
        /* v==-1：该文件（含 Include 文件）无指令，不单独判——
         * 主文件/其他 Include 可能已设（D-24 跟随 Include 后聚合判定） */
    }
    free_lines(lines, nl);
    if (!checked)
        findings_add(out, F_WARN,
                     "Apache ServerSignature 核查无结果，请人工确认 "
                     "httpd.conf 中 ServerSignature Off");
    else if (any_off && !any_bad)
        findings_add(out, F_PASS,
                     "Apache ServerSignature Off（主配置及 Include 文件已核查）");
    else if (!any_off && !any_bad)
        findings_add(out, F_FAIL,
                     "Apache 未设置 ServerSignature（主配置及 Include 文件均无，"
                     "默认 On），应添加 ServerSignature Off");
    eng_result_free(&r);
}

static int scan_win_installed_apps(struct findings *out)
{
    if (!win_b_is_windows()) {
        win_b_unsupported(out, "已安装软件清点");
        return 0;
    }
    /* deep29 B-P1-4：HKCU 卸载键为运行账户的 per-user 安装面 */
    {
        char cur[128], op[128];
        if (win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)))
            findings_add(out, F_WARN,
                "HKCU 归属不一致：HKCU 卸载键清点的是运行账户 %s 的 "
                "per-user 安装 ≠ operator_user %s，场景用户 per-user "
                "软件未覆盖（MANUAL）", cur, op);
    }
    struct win_b_app *apps = NULL;
    int na = 0;
    char **lnks = NULL;
    int nl = 0;
    char **exes = NULL;
    int ne = 0;
    int winget_ok = 0;
    if (collect_installed_apps(&apps, &na, &lnks, &nl, &exes, &ne, &winget_ok) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举已安装软件（PowerShell 查询失败：执行策略、"
                     "编码或权限问题），请人工核查控制面板/设置中的已安装应用");
        return 0;
    }
    if (!winget_ok)
        findings_add(out, F_WARN,
                     "winget 不可用（未安装或被拦截），跳过 winget 增强输入；"
                     "注册表卸载项清点仍完整，不假阴性");
    char *required = win_a_scenario_list("win_installed_apps", "required_apps");
    char *prohibited = win_a_scenario_list("win_installed_apps", "prohibited_apps");
    if (!required && !prohibited)
        findings_add(out, F_PASS,
                     "INFO：未声明场景软件基线（required_apps/prohibited_apps），"
                     "按默认禁止清单（WildTangent/WinDirStat/Wireshark）判定");
    if (required) {
        struct strvec tv = {0};
        csv_tokens(required, &tv);
        char **miss = NULL;
        int nmiss = win_b_required_software_missing(apps, na, tv.v,
                                                    (int)tv.n, &miss);
        for (int i = 0; i < nmiss; i++) {
            findings_add(out, F_FAIL, "场景必需软件未安装：%s", miss[i]);
            free(miss[i]);
        }
        free(miss);
        sv_free(&tv);
    }
    int nbad = 0;
    for (int i = 0; i < na; i++) {
        if (required && csv_has_substr(required, apps[i].name) &&
            ((prohibited && csv_has_substr(prohibited, apps[i].name)) ||
             win_b_default_prohibited_app(apps[i].name))) {
            findings_add(out, F_PASS,
                         "软件 %s 在 required_apps 必需清单内，豁免禁止判定",
                         apps[i].name);
            continue;
        }
        if (prohibited && csv_has_substr(prohibited, apps[i].name)) {
            findings_add(out, F_FAIL, "场景禁止软件已安装：%s %s",
                         apps[i].name, apps[i].ver);
            nbad++;
        } else if (win_b_default_prohibited_app(apps[i].name)) {
            /* deep10 D-44：默认禁止清单（AK #28-#30 名称级），
             * EV 未声明时也能发现。 */
            findings_add(out, F_FAIL,
                         "默认禁止软件已安装：%s %s（WildTangent/WinDirStat/"
                         "Wireshark 类，须卸载；场景必需请以 required_apps 声明）",
                         apps[i].name, apps[i].ver);
            nbad++;
        }
    }
    /* 快捷方式目标：目标缺失为孤儿项 WARN；目标为用户可写目录下的
     * 系统名二进制为伪装 FAIL（§3.2.1 deep）。 */
    for (int i = 0; i < nl; i++) {
        char target[1024];
        if (field_value(lnks[i], "TARGET", target, sizeof(target)) != 0)
            continue;
        if (!target[0]) continue;
        if (win_b_is_system_binary_name(target) &&
            win_b_path_in_user_writable(target))
            findings_add(out, F_FAIL,
                         "伪装系统名快捷方式目标：%s → %s（§3.2.1 deep："
                         "路径/名称联合判定；误报面：便携工具自命名，请人工研判）",
                         lnks[i], target);
    }
    /* standalone exe：系统名→FAIL；其余→WARN（只报告/隔离，需确认）。 */
    int nstand = 0;
    for (int i = 0; i < ne; i++) {
        nstand++;
        if (win_b_path_is_system(exes[i]) &&
            strcasecmp(exes[i] + strlen(exes[i]) -
                       (strlen(exes[i]) >= 7 ? 7 : strlen(exes[i])),
                       "mfc.exe") == 0)
            findings_add(out, F_FAIL,
                         "疑似 netcat 后门：%s（System32 下 mfc.exe，AK #31，"
                         "须删除；合法 mfc 组件为 DLL 非 exe）", exes[i]);
        else if (win_b_is_system_binary_name(exes[i]))
            findings_add(out, F_FAIL,
                         "伪装系统名 standalone 可执行体：%s（§3.2.1 deep："
                         "未注册安装且与系统二进制同名；误报面：便携开发工具，"
                         "请人工研判）",
                         exes[i]);
        else
            findings_add(out, F_WARN,
                         "standalone 可执行体（未注册安装）：%s——只报告/隔离，"
                         "需人工确认是否为场景必需工具", exes[i]);
    }
    scan_apache_serversignature(out);
    findings_add(out, F_PASS,
                 "已安装软件清点：注册表 %d 项%s，快捷方式 %d 个，"
                 "standalone exe %d 个；场景禁止 %d 项",
                 na, winget_ok ? "（含 winget 增强输入）" : "（winget 不可用）",
                 nl, nstand, nbad);
    free(required);
    free(prohibited);
    win_b_free_apps(apps, na);
    for (int i = 0; i < nl; i++) free(lnks[i]);
    free(lnks);
    for (int i = 0; i < ne; i++) free(exes[i]);
    free(exes);
    return 0;
}

/* 从 UninstallString 中提取 MSI GUID（{...}）：成功返回 malloc'd GUID，
 * 否则返回 NULL。 */
int win_b_msi_guid_is_valid(const char *guid)
{
    /* {8-4-4-4-12} 十六进制形态校验（deep12 B-P2-8） */
    if (!guid) return 0;
    size_t len = strlen(guid);
    if (len != 38 || guid[0] != '{' || guid[37] != '}') return 0;
    for (size_t i = 1; i < 37; i++) {
        char ch = guid[i];
        if (i == 9 || i == 14 || i == 19 || i == 24) {
            if (ch != '-') return 0;
        } else if (!isxdigit((unsigned char)ch)) return 0;
    }
    return 1;
}

static char *msi_guid_of(const char *uninst)
{
    if (!uninst) return NULL;
    /* deep12 B-P2-8：只认 msiexec 卸载串中的产品 GUID——旧实现取
     * 首个 {...}，任意花括号内容（或 pipe 伪造字段）即可让 fix
     * 排队卸载任意 MSI。须含 msiexec 且 GUID 形态合法。 */
    if (!find_ci(uninst, "msiexec")) return NULL;
    const char *b = strchr(uninst, '{');
    if (!b) return NULL;
    const char *e = strchr(b, '}');
    if (!e || e <= b) return NULL;
    char *guid = xstrndup(b, (size_t)(e - b + 1));
    if (!win_b_msi_guid_is_valid(guid)) { free(guid); return NULL; }
    return guid;
}

static int fix_win_installed_apps(struct txn *t)
{
    if (!win_b_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.apps] uninstall_apps 与
     * [core] destructive 双开，否则返回 2 由人工确认。卸载可能破坏
     * forensics 或必需工具，绝不默认执行。 */
    if (!cfg_get_bool("windows.apps", "uninstall_apps", 0) ||
        !cfg_get_bool("core", "destructive", 0))
        return 2;
    struct win_b_app *apps = NULL;
    int na = 0;
    char **exes = NULL;
    int ne = 0;
    if (collect_installed_apps(&apps, &na, NULL, NULL, &exes, &ne, NULL) != 0)
        return 1;
    char *prohibited = win_a_scenario_list("win_installed_apps", "prohibited_apps");
    char *required = win_a_scenario_list("win_installed_apps", "required_apps");
    int queued = 0;
    /* deep12 B-P2-8：无结构化卸载路径（NSIS/自定义卸载串）的禁止
     * 软件记入未覆盖清单——以 echo 记录动作排队进修复日志/dry-run
     * 清单明示须人工卸载，不再静默留 FAIL 假装已处理。 */
    struct strvec uncovered = {0};
    for (int i = 0; i < na; i++) {
        if (!win_b_app_is_prohibited(apps[i].name, required, prohibited))
            continue;
        /* MSI：msiexec /x {GUID} /quiet /norestart（绝不重启） */
        char *guid = msi_guid_of(apps[i].uninst);
        if (guid) {
            const char *av[6];
            av[0] = "msiexec.exe"; av[1] = "/x"; av[2] = guid;
            av[3] = "/quiet"; av[4] = "/norestart"; av[5] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
            free(guid);
            queued = 1;
            continue;
        }
        /* winget 已知 id：winget uninstall --silent（不拼 UninstallString
         * 原串：任意命令串直接执行是注入面，只走结构化 argv）。 */
        if (apps[i].winget_id && win_winget_id_is_valid(apps[i].winget_id)) {
            /* P1-3+疑似1：id 已过字符集校验（解析时+此处双查），
             * winget 本体用 where 解析的可信绝对路径排队，绝不裸名。 */
            char *wp = resolve_winget_path();
            if (wp) {
                const char *av[7];
                av[0] = wp; av[1] = "uninstall"; av[2] = "--id";
                av[3] = apps[i].winget_id; av[4] = "--silent";
                av[5] = "--accept-source-agreements"; av[6] = NULL;
                q_argv(t, av, 1, ONFAIL_ABORT);
                free(wp);
                queued = 1;
                continue;
            }
            /* winget 不可信/缺失：不排队，留人工卸载 */
        }
        /* 其余卸载串不自动执行（NSIS/自定义）：记未覆盖清单。 */
        sv_push_dup(&uncovered, apps[i].name);
    }
    if (uncovered.n > 0) {
        struct sbuf ub;
        sb_init(&ub);
        sb_add(&ub, "ccs-audit: fix 未覆盖、须人工卸载的禁止软件（无 MSI/winget 结构化路径）：");
        for (size_t i = 0; i < uncovered.n; i++) {
            if (i) sb_add(&ub, ", ");
            sb_add(&ub, uncovered.v[i]);
        }
        const char *eav[5];
        eav[0] = "cmd.exe"; eav[1] = "/c"; eav[2] = "echo";
        eav[3] = ub.buf ? ub.buf : ""; eav[4] = NULL;
        q_argv(t, eav, 0, ONFAIL_CONTINUE);
        sb_free(&ub);
        queued = 1;
    }
    sv_free(&uncovered);
    /* standalone exe 隔离范围收窄（deep10 D-39）：只隔离伪装系统名、
     * System32\mfc.exe 后门、或命中禁止清单名的 exe；其余 Desktop/
     * Downloads exe 只报告不隔离。 */
    for (int i = 0; i < ne; i++) {
        int is_mfc = win_b_path_is_system(exes[i]) &&
            strlen(exes[i]) >= 7 &&
            strcasecmp(exes[i] + strlen(exes[i]) - 7, "mfc.exe") == 0;
        if (!is_mfc && !win_b_is_system_binary_name(exes[i]) &&
            !win_b_app_is_prohibited(exes[i], required, prohibited))
            continue;
        if (txn_queue_quarantine(t, exes[i]) == 0) queued = 1;
    }
    free(prohibited);
    free(required);
    win_b_free_apps(apps, na);
    for (int i = 0; i < ne; i++) free(exes[i]);
    free(exes);
    return queued ? 0 : 2;
}

/* ================= 2. win_service_baseline 非 Microsoft/第三方服务基线 =================
 * 设计 §3.7/§5.2/§3.2.1（恶意与多余服务行）：非 Microsoft/第三方服务
 * 清点，按路径签名、服务名、启动类型、场景白名单分层；默认只读，
 * 禁用需确认。伪装名服务按 §3.2.1 deep 语义判（名称相似性+路径/
 * 签名/unit 证据不一致），误报面（企业代理/定制服务）写进 finding。
 * 事实：windows.roles/features（facts_collect_cached()）用于识别角色
 * 相关服务，角色服务不自动禁用。降级：CIM 枚举失败→F_UNSUPPORTED；
 * 单个服务验签失败只记 SIG=ERR，不否定整项。 */
static const char *const WIN_B_SERVICES_PS =
    WIN_B_PS_PREAMBLE
    /* deep10 D-18/D-45：PathName 未加引号含空格时按可执行后缀边界
     * 取路径（不截成 C:\Program）；%SystemRoot% 等环境变量展开；
     * 验签按路径缓存（svchost 等同路径只验一次）。 */
    "$sigcache=@{};"
    "$svcs=Get-CimInstance Win32_Service -ErrorAction Stop;"
    "foreach($s in $svcs){$p=$s.PathName;$exe='';"
    "if($p){$p=[Environment]::ExpandEnvironmentVariables($p);"
    "if($p.StartsWith('\"')){$e=$p.IndexOf('\"',1);if($e -gt 0){$exe=$p.Substring(1,$e-1)}}"
    "elseif($p -match '^(.+?\\.(?:exe|sys|dll|com))(\\s|$)'){$exe=$Matches[1]}"
    "else{$exe=($p -split ' ')[0]}};"
    "$sig='';$ms='False';"
    "if($exe -and ($exe -like '*.exe' -or $exe -like '*.sys')){"
    "if($sigcache.ContainsKey($exe)){$sig=$sigcache[$exe].Sig;$ms=$sigcache[$exe].Ms}"
    "else{"
    /* dc：System32 不免验签；MS 须 Status=Valid 且签名者含
     * Microsoft（HashMismatch/过期/伪造 Subject 不算） */
    "try{$sg=Get-AuthenticodeSignature -FilePath $exe -ErrorAction Stop;"
    "$sig=$sg.Status;if($sg.Status -eq 'Valid' -and $sg.SignerCertificate -and $sg.SignerCertificate.Subject -like '*Microsoft*'){$ms='True'}}"
    "catch{$sig='ERR'};"
    "$sigcache[$exe]=@{Sig=$sig;Ms=$ms}}};"
    "'SVC='+(ccsE $s.Name)+'|DISP='+(ccsE $s.DisplayName)+'|PATH='+(ccsE $exe)+'|START='+(ccsE $s.StartMode)+"
    "'|STATE='+(ccsE $s.State)+'|STARTNAME='+(ccsE $s.StartName)+'|SIG='+(ccsE $sig)+'|MS='+$ms}";

/* 服务二进制是否位于热点用户可写目录（Temp/AppData/Public/
 * Downloads/Desktop）。ProgramData 不在此列：合法更新器常驻
 * ProgramData，只作 WARN 分层，见 scan。 */
static int svc_path_in_hot_user_dir(const char *path)
{
    if (!path) return 0;
    static const char *const MARKS[] = {
        "\\Temp\\", "\\Tmp\\", "AppData\\", "Users\\Public",
        "\\Downloads\\", "\\Desktop\\", NULL
    };
    for (int i = 0; MARKS[i]; i++)
        if (find_ci(path, MARKS[i])) return 1;
    return 0;
}

static int collect_services(struct win_b_service **svcs_out, int *n_out)
{
    if (svcs_out) *svcs_out = NULL;
    if (n_out) *n_out = 0;
    EngResult r = run_ps_static(WIN_B_SERVICES_PS);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    struct win_b_service *svcs = NULL;
    int n = win_b_parse_services(r.out, &svcs, NULL);
    eng_result_free(&r);
    if (svcs_out) *svcs_out = svcs;
    else win_b_free_services(svcs, n);
    if (n_out) *n_out = n;
    return 0;
}

static int scan_win_service_baseline(struct findings *out)
{
    if (!win_b_is_windows()) {
        win_b_unsupported(out, "服务基线枚举");
        return 0;
    }
    struct win_b_service *svcs = NULL;
    int n = 0;
    if (collect_services(&svcs, &n) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举服务（Get-CimInstance Win32_Service 执行失败："
                     "WMI/CIM 不可用或权限不足），请人工执行 sc query 核查");
        return 0;
    }
    /* 事实：角色/功能清单（M3S-B 缓存事实，不另调 facts_collect）。
     * 非 Windows 宿主上 windows.* 键缺席，roles/features 为 NULL，
     * 不影响判定；Windows 上采集失败同样缺席。 */
    const struct fact_set *fs = facts_collect_cached();
    const char *roles = fact_get(fs, "windows.roles");
    const char *feats = fact_get(fs, "windows.features");
    if (roles && *roles)
        findings_add(out, F_PASS,
                     "INFO：本机已安装角色：%s（角色相关服务按场景保护，"
                     "不自动禁用）", roles);
    char *allowed = win_a_scenario_list("win_service_baseline", "allowed_services");
    char *prohibited = win_a_scenario_list("win_service_baseline", "prohibited_services");
    if (!allowed && !prohibited)
        findings_add(out, F_PASS,
                     "INFO：未声明场景服务基线（allowed_services/prohibited_services），"
                     "仅按默认分层判定（系统服务/签名第三方通过，"
                     "可疑路径与伪装名 FAIL）");
    int nms = 0, nthird = 0, nbad = 0;
    for (int i = 0; i < n; i++) {
        const char *name = svcs[i].name;
        if (allowed && csv_has(allowed, name)) continue;
        if (prohibited && csv_has(prohibited, name)) {
            /* deep18 B P2：prohibited 查 critical 域/系统服务
             * 与 scenario required——NTDS/KDC/Netlogon/DFSR
             * 等误配进 prohibited 时不判 FAIL、不禁用，报
             * MANUAL 人工确认声明（旧实现照单 FAIL+禁用，
             * 域服务被停即整域瘫痪） */
            if (win_server_critical_service(name) ||
                win_server_service_required(name)) {
                findings_add(out, F_MANUAL,
                             "服务 %s 在 prohibited_services 内但为 "
                             "critical 域/系统服务或场景必需服务，"
                             "疑声明误配：不禁用，MANUAL 确认",
                             name);
                continue;
            }
            if (strcasecmp(svcs[i].state, "Running") != 0 &&
                strcasecmp(svcs[i].start_mode, "Disabled") == 0) {
                findings_add(out, F_PASS,
                             "场景禁止服务已停用并禁用：%s（已处置）", name);
                continue;
            }
            findings_add(out, F_FAIL, "场景禁止服务：%s（%s，%s）",
                         name, svcs[i].display, svcs[i].state);
            nbad++;
            continue;
        }
        /* 角色相关服务（deep12 B-P1-8：经角色→服务映射判定，
         * LanmanServer↔FS-FileServer 等；旧直比基本永不命中） */
        if (win_server_service_protected_by_role(name, roles, feats)) {
            findings_add(out, F_PASS, "角色相关服务：%s（%s）", name, svcs[i].state);
            continue;
        }
        if (win_b_path_is_system(svcs[i].path) && svcs[i].ms_signed) {
            nms++;
            continue;
        }
        nthird++;
        /* 伪装名服务（§3.2.1 deep）：名称/路径/签名证据不一致。 */
        if (win_b_service_is_masquerade(name, svcs[i].path, svcs[i].ms_signed)) {
            findings_add(out, F_FAIL,
                         "伪装名服务：%s（路径 %s，签名 %s，Microsoft 签名 %s）——"
                         "名称与系统服务相似但路径/签名证据不一致（§3.2.1 deep）；"
                         "误报面：企业代理/定制服务，请人工研判后确认，绝不自动禁用",
                         name, svcs[i].path, svcs[i].sig,
                         svcs[i].ms_signed ? "是" : "否");
            nbad++;
            continue;
        }
        if (svc_path_in_hot_user_dir(svcs[i].path)) {
            findings_add(out, F_FAIL,
                         "服务二进制位于用户可写目录：%s → %s（启动类型 %s，%s）",
                         name, svcs[i].path, svcs[i].start_mode, svcs[i].state);
            nbad++;
            continue;
        }
        if (svcs[i].path[0] &&
            strcasecmp(svcs[i].sig, "Valid") != 0) {
            if (strcasecmp(svcs[i].start_mode, "Auto") == 0) {
                findings_add(out, F_FAIL,
                             "未签名服务自动启动：%s → %s（签名 %s）",
                             name, svcs[i].path, svcs[i].sig);
                nbad++;
            } else {
                findings_add(out, F_WARN,
                             "未签名第三方服务（手动启动）：%s → %s（签名 %s），"
                             "请人工确认是否为场景必需",
                             name, svcs[i].path, svcs[i].sig);
            }
            continue;
        }
        if (win_b_path_in_user_writable(svcs[i].path) &&
            !win_b_path_is_system(svcs[i].path))
            findings_add(out, F_WARN,
                         "第三方服务位于 ProgramData：%s → %s（%s），"
                         "请人工确认是否为场景必需",
                         name, svcs[i].path, svcs[i].state);
    }
    findings_add(out, F_PASS,
                 "服务基线：共 %d 个服务，Microsoft 系统服务 %d 个，"
                 "第三方服务 %d 个，可疑 %d 项", n, nms, nthird, nbad);
    free(allowed);
    free(prohibited);
    win_b_free_services(svcs, n);
    return 0;
}

static int fix_win_service_baseline(struct txn *t)
{
    if (!win_b_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.services] disable_services 与
     * [core] destructive 双开，否则返回 2 由人工确认。 */
    if (!win_cp_gate(cfg_get_bool("windows.services",
                                  "disable_services", 0)))
        return 2;
    /* 只对场景明确禁止的服务排队禁用+停止；伪装名/可疑路径服务
     * 绝不自动禁用（误报面宽，人工研判）。 */
    char *prohibited = win_a_scenario_list("win_service_baseline", "prohibited_services");
    /* deep12 B-P1-4：allowed 与 scan 同口径优先于 prohibited——
     * 同时在两表中的服务 scan PASS，fix 不得禁用。 */
    char *allowed = win_a_scenario_list("win_service_baseline", "allowed_services");
    if (!prohibited) { free(allowed); return 2; }
    struct win_b_service *svcs = NULL;
    int n = 0;
    if (collect_services(&svcs, &n) != 0) {
        free(prohibited); free(allowed); return 1;
    }
    const struct fact_set *fs = facts_collect_cached();
    const char *roles = fact_get(fs, "windows.roles");
    const char *feats = fact_get(fs, "windows.features");
    int queued = 0;
    for (int i = 0; i < n; i++) {
        if (!csv_has(prohibited, svcs[i].name)) continue;
        if (allowed && csv_has(allowed, svcs[i].name)) continue;
        /* deep18 B P2：critical 域/系统服务与 scenario
         * required 绝不禁用（prohibited 误配兜底） */
        if (win_server_critical_service(svcs[i].name) ||
            win_server_service_required(svcs[i].name)) {
            ccs_fix_skip_reason_set("win_service_baseline：prohibited 含 critical 域/系统或必需服务，已跳过禁用，MANUAL 确认声明");
            continue;
        }
        /* 角色相关服务不自动禁用（经映射判定，B-P1-8）。 */
        if (win_server_service_protected_by_role(svcs[i].name, roles, feats))
            continue;
        if (strcasecmp(svcs[i].state, "Running") == 0 &&
            txn_queue_svc_independent(t, ENGSVC_STOP, svcs[i].name) == 0)
            queued = 1;
        if (strcasecmp(svcs[i].start_mode, "Disabled") != 0 &&
            txn_queue_svc_independent(t, ENGSVC_DISABLE, svcs[i].name) == 0)
            queued = 1;
    }
    free(prohibited);
    free(allowed);
    win_b_free_services(svcs, n);
    return queued ? 0 : 2;
}

/* ================= 3. win_process_listeners 进程-监听关联 =================
 * 设计 §3.7/§5.2：关联 process、listener、parent、路径与签名，给取证
 * 线索；只读优先；kill/uninstall 属人工确认。fix 恒返回 2（本批决定）：
 * PID 是瞬时的，排队执行时可能已复用，自动 kill 有误杀 forensics/
 * 必需服务的风险，且监听进程的处置（kill vs 卸载 vs 隔离）须人工
 * 按取证线索裁决，故不排队任何动作。
 * 降级：Get-NetTCPConnection 不可用（旧版 PowerShell/模块缺失）→
 * F_UNSUPPORTED + netstat -ano 人工核查说明；单个进程验签失败只记
 * SIG=ERR；进程在枚举间退出只记 PATH 为空，不假阴性。 */
static const char *const WIN_B_LISTENERS_PS =
    WIN_B_PS_PREAMBLE
    "try{$conns=Get-NetTCPConnection -State Listen -ErrorAction Stop}"
    "catch{'LISTEN_ERR=1';return};"
    "try{$ucons=Get-NetUDPEndpoint -ErrorAction Stop}catch{$ucons=@()};"
    "$procs=@{};$sigcache=@{};"
    "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue|"
    "ForEach-Object{$procs[$_.ProcessId]=@{Name=$_.Name;Parent=$_.ParentProcessId;Path=$_.ExecutablePath}};"
    /* deep10 D-26/D-45：PID 4 与 UDP 临时端点不验签（C 侧只计数）；
     * 其余按路径缓存验签结果。 */
    "$emit={param($c,$proto)"
    "$p=$procs[$c.OwningProcess];$path='';$proc='';$ppid=-1;$pp='';"
    "if($p){$path=$p.Path;$proc=$p.Name;$ppid=$p.Parent;"
    "if($procs.ContainsKey($ppid)){$pp=$procs[$ppid].Name}};"
    "$sig='';$ms='False';"
    "$skip=($c.OwningProcess -eq 4) -or ($proto -eq 'UDP' -and $c.LocalPort -ge 49152);"
    "if($path -and -not $skip){"
    "if($sigcache.ContainsKey($path)){$sig=$sigcache[$path].Sig;$ms=$sigcache[$path].Ms}"
    "else{try{$sg=Get-AuthenticodeSignature -FilePath $path -ErrorAction Stop;"
    "$sig=$sg.Status;if($sg.Status -eq 'Valid' -and $sg.SignerCertificate -and $sg.SignerCertificate.Subject -like '*Microsoft*'){$ms='True'}}"
    "catch{$sig='ERR'};$sigcache[$path]=@{Sig=$sig;Ms=$ms}}};"
    "'LISTEN='+$c.LocalAddress+':'+$c.LocalPort+'|PROTO='+$proto+'|PID='+$c.OwningProcess+"
    "'|PROC='+(ccsE $proc)+'|PATH='+(ccsE $path)+'|PPID='+$ppid+'|PPROC='+(ccsE $pp)+'|SIG='+(ccsE $sig)+'|MS='+$ms};"
    "foreach($c in $conns){& $emit $c 'TCP'};"
    "foreach($c in $ucons){& $emit $c 'UDP'}";

/* 地址是否为回环（127.0.0.0/8、::1）。 */
static int win_b_is_loopback(const char *local)
{
    if (!local) return 0;
    if (strncmp(local, "127.", 4) == 0) return 1;
    if (strcmp(local, "::1") == 0) return 1;
    return 0;
}

static int scan_win_process_listeners(struct findings *out)
{
    if (!win_b_is_windows()) {
        win_b_unsupported(out, "进程-监听关联枚举");
        return 0;
    }
    EngResult r = run_ps_static(WIN_B_LISTENERS_PS);
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举监听端口（PowerShell 查询失败：执行策略、"
                     "编码或权限问题），请人工执行 netstat -ano 核查");
        eng_result_free(&r);
        return 0;
    }
    if (find_ci(r.out, "LISTEN_ERR=1")) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举监听端口（Get-NetTCPConnection 不可用："
                     "旧版 PowerShell 或 NetSecurity 模块缺失），"
                     "请人工执行 netstat -ano 核查；本项不判通过");
        eng_result_free(&r);
        return 0;
    }
    struct win_b_listener *ls = NULL;
    int n = 0;
    win_b_parse_listeners(r.out, &ls, &n);
    eng_result_free(&r);
    char *allowed = win_a_scenario_list("win_process_listeners", "allowed_listeners");
    if (!allowed)
        findings_add(out, F_PASS,
                     "INFO：未声明场景监听白名单（allowed_listeners，端口号"
                     "逗号串），仅按默认规则判定（系统监听通过，第三方监听 WARN）");
    int nsys = 0, nthird = 0, nloop = 0;
    for (int i = 0; i < n; i++) {
        if (win_b_is_loopback(ls[i].local)) { nloop++; continue; }
        /* deep10 D-26：PID 4 内核监听（SMB 445/139）与 UDP 临时
         * 客户端端点只计数，不报"进程已退出/未签名"。 */
        if (win_b_listener_is_system_or_ephemeral(ls[i].pid, ls[i].proto,
                                                  ls[i].port)) {
            nsys++;
            continue;
        }
        char portstr[32];
        snprintf(portstr, sizeof(portstr), "%ld", ls[i].port);
        if (allowed && csv_has(allowed, portstr)) {
            findings_add(out, F_PASS, "场景白名单监听：%s:%ld（%s，PID %ld）",
                         ls[i].local, ls[i].port, ls[i].proc, ls[i].pid);
            continue;
        }
        /* 系统监听（System32 + Microsoft 签名）：只计数，不逐条。 */
        if (ls[i].path[0] && win_b_path_is_system(ls[i].path) && ls[i].ms_signed) {
            nsys++;
            continue;
        }
        nthird++;
        /* 进程已在枚举间退出：路径为空，只给取证线索 WARN。 */
        if (!ls[i].path[0]) {
            findings_add(out, F_WARN,
                         "监听进程已退出（瞬时）：%s:%ld %s（PID %ld，父 %s/%ld）——"
                         "无法判定路径与签名，请人工复核 netstat -ano",
                         ls[i].local, ls[i].port, ls[i].proc, ls[i].pid,
                         ls[i].pproc, ls[i].ppid);
            continue;
        }
        /* 伪装系统名监听进程（§3.2.1 deep 关联语义）。 */
        if (win_b_service_is_masquerade(ls[i].proc, ls[i].path, ls[i].ms_signed)) {
            findings_add(out, F_FAIL,
                         "伪装系统名监听进程：%s:%ld %s（PID %ld，父 %s/%ld，"
                         "路径 %s，签名 %s）——取证线索：名称与系统进程相似"
                         "但路径/签名证据不一致（§3.2.1 deep）；误报面："
                         "便携工具自命名，请人工研判",
                         ls[i].local, ls[i].port, ls[i].proc, ls[i].pid,
                         ls[i].pproc, ls[i].ppid, ls[i].path, ls[i].sig);
            continue;
        }
        if (win_b_path_in_user_writable(ls[i].path)) {
            findings_add(out, F_FAIL,
                         "监听进程位于用户可写目录：%s:%ld %s（PID %ld，父 %s/%ld，"
                         "路径 %s，签名 %s）——取证线索",
                         ls[i].local, ls[i].port, ls[i].proc, ls[i].pid,
                         ls[i].pproc, ls[i].ppid, ls[i].path, ls[i].sig);
            continue;
        }
        if (ls[i].ppid < 0 || !ls[i].pproc[0])
            findings_add(out, F_WARN,
                         "孤儿监听进程（父进程已退出）：%s:%ld %s（PID %ld，"
                         "路径 %s，签名 %s）——取证线索：父进程缺失，"
                         "请人工确认是否为持久化残留",
                         ls[i].local, ls[i].port, ls[i].proc, ls[i].pid,
                         ls[i].path, ls[i].sig);
        else if (!ls[i].ms_signed &&
                 strcasecmp(ls[i].sig, "Valid") != 0)
            findings_add(out, F_WARN,
                         "未签名监听进程：%s:%ld %s（PID %ld，父 %s/%ld，"
                         "路径 %s，签名 %s）——请人工确认是否为场景必需",
                         ls[i].local, ls[i].port, ls[i].proc, ls[i].pid,
                         ls[i].pproc, ls[i].ppid, ls[i].path, ls[i].sig);
        else
            findings_add(out, F_WARN,
                         "未列入场景白名单的监听：%s:%ld %s（PID %ld，父 %s/%ld，"
                         "路径 %s）——请人工研判",
                         ls[i].local, ls[i].port, ls[i].proc, ls[i].pid,
                         ls[i].pproc, ls[i].ppid, ls[i].path);
    }
    findings_add(out, F_PASS,
                 "监听清点：共 %d 个监听端点，回环 %d 个，系统监听 %d 个，"
                 "第三方/待研判 %d 个", n, nloop, nsys, nthird);
    free(allowed);
    win_b_free_listeners(ls, n);
    return 0;
}

static int fix_win_process_listeners(struct txn *t)
{
    (void)t;
    /* 只读优先：kill/uninstall 属人工确认，fix 恒返回 2。
     * PID 瞬时（排队执行时可能已复用），自动 kill 有误杀风险；
     * 处置（kill/卸载/隔离）须人工按 scan 的取证线索裁决。 */
    return 2;
}

/* ================= 4. win_windows_update_scan 待安装更新扫描 =================
 * 设计 §3.7/§5.2：查询 pending update、reboot pending、最后成功扫描
 * 时间；可触发 Microsoft Update 扫描；扫描可交互触发；安装/重启
 * 绝不默认。通道：注册表最后成功时间（Detect/Install LastSuccessTime，
 * PS 内算天数）+ RebootRequired/Component Based Servicing/PendingFileRenameOperations
 * 三处重启待定 + Microsoft.Update COM 搜索待安装更新数。
 * 降级：COM 搜索失败（离线/服务异常）→PENDING=-1，WARN 降级为仅报告
 * 最后扫描时间与重启状态；不依赖 PSWindowsUpdate 模块（CP 镜像未安装
 * 时不可用）；UsoClient 触发扫描只在 fix 且 [windows.update]
 * trigger_scan 显式开启时排队，安装/重启无任何排队路径。
 * 注意：COM 搜索在大型更新待定时可能耗时数分钟，执行时无超时控制，
 * 需 M7 在真实 Windows 11 镜像上复核耗时；若过慢，协调员可将其
 * 改为 [windows.update] deep_scan 门控。 */
static const char *const WIN_B_UPDATE_PS =
    WIN_B_PS_PREAMBLE
    "$d=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Detect' -ErrorAction SilentlyContinue;"
    "$di=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install' -ErrorAction SilentlyContinue;"
    "$days=-1;$idays=-1;"
    "if($d -and $d.LastSuccessTime){try{$t=[datetime]$d.LastSuccessTime;$days=(New-TimeSpan -Start $t -End (Get-Date)).Days}catch{}};"
    "if($di -and $di.LastSuccessTime){try{$t=[datetime]$di.LastSuccessTime;$idays=(New-TimeSpan -Start $t -End (Get-Date)).Days}catch{}};"
    "$reboot=$false;"
    "if(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'){$reboot=$true};"
    "if(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'){$reboot=$true};"
    "$sm=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue;"
    "if($sm){$reboot=$true};"
    "$pending=-1;"
    "try{$s=New-Object -ComObject Microsoft.Update.Session;"
    "$sr=$s.CreateUpdateSearcher();"
    "$res=$sr.Search('IsInstalled=0 and IsHidden=0');$pending=$res.Updates.Count}"
    "catch{$pending=-1};"
    "'UPDATE=LASTSCAN_DAYS='+$days+'|INSTALL_DAYS='+$idays+'|REBOOT='+$(if($reboot){'True'}else{'False'})+'|PENDING='+$pending";

/* deep25 B-P2-8：缺省 scan 纯只读（注册表最后扫描/重启
 * 标记），不跑 Microsoft.Update COM 搜索（无超时、联网
 * 副作用）不跑 winget --accept-source-agreements（改协议
 * 状态）。[windows.update] deep_scan=true 才跑 COM/winget。
 * PENDING=-2 表示未核查（与 COM 失败 -1 区分）。 */
static const char *const WIN_B_UPDATE_PS_LIGHT =
    WIN_B_PS_PREAMBLE
    "$d=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Detect' -ErrorAction SilentlyContinue;"
    "$di=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install' -ErrorAction SilentlyContinue;"
    "$days=-1;$idays=-1;"
    "if($d -and $d.LastSuccessTime){try{$t=[datetime]$d.LastSuccessTime;$days=(New-TimeSpan -Start $t -End (Get-Date)).Days}catch{}};"
    "if($di -and $di.LastSuccessTime){try{$t=[datetime]$di.LastSuccessTime;$idays=(New-TimeSpan -Start $t -End (Get-Date)).Days}catch{}};"
    "$reboot=$false;"
    "if(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'){$reboot=$true};"
    "if(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'){$reboot=$true};"
    "$sm=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue;"
    "if($sm){$reboot=$true};"
    "'UPDATE=LASTSCAN_DAYS='+$days+'|INSTALL_DAYS='+$idays+'|REBOOT='+$(if($reboot){'True'}else{'False'})+'|PENDING=-2'";

static int scan_win_windows_update_scan(struct findings *out)
{
    if (!win_b_is_windows()) {
        win_b_unsupported(out, "Windows Update 状态查询");
        return 0;
    }
    int deep_scan = cfg_get_bool("windows.update", "deep_scan", 0);
    EngResult r = run_ps_static(deep_scan ? WIN_B_UPDATE_PS
                                          : WIN_B_UPDATE_PS_LIGHT);
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_UNSUPPORTED,
                     "无法查询 Windows Update 状态（PowerShell 查询失败："
                     "执行策略、编码或权限问题），请人工打开 设置 → "
                     "Windows 更新核查");
        eng_result_free(&r);
        return 0;
    }
    struct win_b_update u;
    if (win_b_parse_update(r.out, &u) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "Windows Update 状态输出无法解析（无 UPDATE 行），"
                     "请人工打开 设置 → Windows 更新核查");
        eng_result_free(&r);
        return 0;
    }
    eng_result_free(&r);
    long max_days = win_b_expected_int("win_windows_update_scan",
                                       "max_days_since_last_scan",
                                       "windows.update", "max_days_since_scan",
                                       30);
    if (u.last_scan_days < 0)
        findings_add(out, F_WARN,
                     "最后成功扫描时间未知（注册表无 LastSuccessTime），"
                     "请人工确认 Windows Update 扫描状态");
    else if (u.last_scan_days > max_days)
        findings_add(out, F_FAIL,
                     "最后成功扫描距今 %ld 天，超过上限 %ld 天",
                     u.last_scan_days, max_days);
    else
        findings_add(out, F_PASS,
                     "最后成功扫描距今 %ld 天 ≤ 上限 %ld 天",
                     u.last_scan_days, max_days);
    if (u.install_days >= 0)
        findings_add(out, F_PASS, "INFO：最后成功安装距今 %ld 天", u.install_days);
    if (u.reboot_pending)
        findings_add(out, F_WARN,
                     "存在待重启（RebootPending/RebootRequired/PendingFileRenameOperations "
                     "其一存在），请在维护窗口重启；工具绝不自动重启");
    else
        findings_add(out, F_PASS, "无待重启标记");
    if (u.pending == -2)
        findings_add(out, F_WARN,
                     "待安装更新数量未核查（deep_scan 未开启，scan 纯只读"
                     "不跑 Microsoft.Update COM；开 [windows.update] "
                     "deep_scan=true 或人工打开 Windows 更新核查）");
    else if (u.pending > 0)
        findings_add(out, F_FAIL,
                     "有 %ld 个待安装更新（请人工安装；工具绝不自动安装/重启）",
                     u.pending);
    else if (u.pending == 0)
        findings_add(out, F_PASS, "无待安装更新");
    else
        findings_add(out, F_WARN,
                     "无法查询待安装更新数量（Microsoft.Update COM 搜索失败："
                     "离线或更新服务异常），降级为仅报告最后扫描时间与重启状态；"
                     "请人工打开 Windows 更新核查，不假阴性");
    /* deep9 P2-40 W26/C-W04：单应用更新（Notepad++ 等）此前无检查。
     * 经可信绝对路径跑 winget upgrade 只读列出可升级包；winget
     * 不可用/输出不可解析时 WARN 人工更新全部应用，不假阴性。
     * 覆盖面为 winget 源内应用（PARTIAL），非 winget 应用仍须人工。 */
    if (!deep_scan) {
        findings_add(out, F_WARN,
                     "单应用更新（winget）未核查（deep_scan 未开启，"
                     "winget upgrade 会联网并接受源协议，scan 纯只读"
                     "不跑；人工更新全部应用）");
    } else {
        char *wp = resolve_winget_path();
        if (!wp) {
            findings_add(out, F_WARN,
                         "winget 不可用，无法核查单应用更新"
                         "（如 Notepad++），请人工更新全部应用");
        } else {
            const char *uav[5];
            uav[0] = wp; uav[1] = "upgrade";
            uav[2] = "--accept-source-agreements";
            uav[3] = "--disable-interactivity"; uav[4] = NULL;
            EngResult ur = run_av(uav);
            int cnt = ur.out ? win_b_parse_winget_upgrade_count(ur.out) : -1;
            if (cnt > 0)
                findings_add(out, F_FAIL,
                             "有 %d 个应用可通过 winget 升级"
                             "（含 Notepad++ 类单应用更新），请人工升级",
                             cnt);
            else if (cnt == 0)
                findings_add(out, F_PASS,
                             "winget 无可升级应用（单应用更新已核查）");
            else
                findings_add(out, F_WARN,
                             "winget upgrade 输出无法解析，"
                             "请人工核查单应用更新（如 Notepad++）");
            eng_result_free(&ur);
            free(wp);
        }
    }
    return 0;
}

static int fix_win_windows_update_scan(struct txn *t)
{
    if (!win_b_is_windows()) return 2;
    /* 扫描可交互触发：只在 [windows.update] trigger_scan 显式开启时
     * 排队 UsoClient StartScan（仅扫描，不安装、不重启）。
     * 安装/重启绝不默认：本函数没有任何安装/重启排队路径。 */
    if (!cfg_get_bool("windows.update", "trigger_scan", 0))
        return 2;
    const char *av[3];
    av[0] = "where.exe"; av[1] = "UsoClient.exe"; av[2] = NULL;
    EngResult r = run_av(av);
    int ok = (r.rc == 0);
    eng_result_free(&r);
    if (!ok) return 2; /* UsoClient 不可用：人工打开 Windows 更新扫描 */
    const char *av2[3];
    av2[0] = "UsoClient.exe"; av2[1] = "StartScan"; av2[2] = NULL;
    q_argv(t, av2, 1, ONFAIL_ABORT);
    return 0;
}

/* ================= 5. win_file_acl 文件 ACL 审计 =================
 * 设计 §3.7/§5.2/§3.2.1（共享与远程行）：对公共目录、共享根、关键
 * 配置目录做 ACL/owner/writable 审计；只读优先；ACL 修复高风险交互。
 * deep 项，audit-only 默认：fix 默认返回 2，仅在 [windows.acl]
 * repair_acl 与 [core] destructive 双开、且 EV repair_paths 逐项列明
 * 路径时才排队；每条路径先排队 icacls /save 备份（%TEMP%\ccs-acl-<随机>.txt，
 * 96 位随机后缀，D4-P1-7；脚本内写前判存在、写后判重解析点），再排队 icacls /remove:g 移除宽松主体授权；回滚为
 * icacls <path> /restore <备份文件>（见下注释与 M5 报告）。
 * 降级：Get-SmbShare 不可用→WARN 后仅审计固定目录；单个目录 Get-Acl
 * 失败→ACL_ERR 行 WARN，不否定整项；主体一律按 SID 比对（非英文
 * 系统下 Everyone/Guests 等显示名本地化，名比对会漏判）。 */
static const char *const WIN_B_ACL_PS =
    WIN_B_PS_PREAMBLE
    "$roots=@($env:PUBLIC,$env:ProgramData,"
    "([Environment]::SystemDirectory+'\\..\\Temp'),"
    "([Environment]::SystemDirectory+'\\config'));"
    "try{$shares=Get-SmbShare -ErrorAction Stop|Where-Object{$_.Path -and $_.Name -notlike '*$'}|ForEach-Object{$_.Path}}"
    "catch{$shares=@();'SHARE_ERR=1'};"
    "foreach($r in ($roots+$shares)){"
    "if(-not (Test-Path $r)){continue};"
    "try{$a=Get-Acl -Path $r -ErrorAction Stop}catch{'ACL_ERR='+$r;continue};"
    "$owner='';try{$owner=$a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value}catch{};"
    "$ew=$false;$gw=$false;$er=$false;$aw=$false;"
    "foreach($rule in $a.Access){"
    "if($rule.AccessControlType -ne 'Allow'){continue};"
    "$sid='';try{$sid=$rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value}catch{};"
    "if(-not $sid){continue};"
    "$rs=$rule.FileSystemRights.ToString();"
    "$w=($rs -like '*FullControl*' -or $rs -like '*Modify*' -or $rs -like '*Write*');"
    "$rd=($rs -like '*Read*');"
    "if($sid -eq 'S-1-1-0'){if($w){$ew=$true}else{if($rd){$er=$true}}};"
    "if($sid -eq 'S-1-5-32-546'){if($w){$gw=$true}};"
    "if($sid -eq 'S-1-5-7'){if($w){$aw=$true}}};"
    "'ACL='+(ccsE $r)+'|OWNER='+(ccsE $owner)+'|EW='+$(if($ew){'True'}else{'False'})+"
    "'|GW='+$(if($gw){'True'}else{'False'})+"
    "'|ER='+$(if($er){'True'}else{'False'})+"
    "'|AW='+$(if($aw){'True'}else{'False'})}";

static int collect_acls(struct win_b_acl **acls_out, int *n_out,
                        int *share_err, char ***acl_errs, int *n_acl_errs)
{
    if (acls_out) *acls_out = NULL;
    if (n_out) *n_out = 0;
    if (share_err) *share_err = 0;
    if (acl_errs) *acl_errs = NULL;
    if (n_acl_errs) *n_acl_errs = 0;
    EngResult r = run_ps_static(WIN_B_ACL_PS);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    if (share_err && find_ci(r.out, "SHARE_ERR=1")) *share_err = 1;
    char **errs = NULL;
    int ne = win_a_parse_kv_lines(r.out, "ACL_ERR", &errs);
    struct win_b_acl *acls = NULL;
    int n = win_b_parse_acls(r.out, &acls, NULL);
    eng_result_free(&r);
    if (acls_out) *acls_out = acls;
    else win_b_free_acls(acls, n);
    if (n_out) *n_out = n;
    if (acl_errs) *acl_errs = errs;
    else { for (int i = 0; i < ne; i++) free(errs[i]); free(errs); }
    if (n_acl_errs) *n_acl_errs = ne;
    return 0;
}

static int scan_win_file_acl(struct findings *out)
{
    if (!win_b_is_windows()) {
        win_b_unsupported(out, "文件 ACL 审计");
        return 0;
    }
    struct win_b_acl *acls = NULL;
    int n = 0;
    int share_err = 0;
    char **acl_errs = NULL;
    int n_errs = 0;
    if (collect_acls(&acls, &n, &share_err, &acl_errs, &n_errs) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法审计文件 ACL（PowerShell 查询失败：执行策略、"
                     "编码或权限问题），请人工执行 icacls 核查公共目录与共享根");
        return 0;
    }
    if (share_err)
        findings_add(out, F_WARN,
                     "无法枚举 SMB 共享（Get-SmbShare 不可用：Home 版或"
                     "服务未运行），仅审计固定目录；共享根未覆盖，"
                     "请人工执行 net share 核查");
    for (int i = 0; i < n_errs; i++)
        findings_add(out, F_WARN, "无法读取 ACL（权限不足）：%s，请人工核查",
                     acl_errs[i]);
    char *allowed = win_a_scenario_list("win_file_acl", "allowed_everyone_paths");
    if (!allowed)
        findings_add(out, F_PASS,
                     "INFO：未声明 Everyone 可写豁免路径（allowed_everyone_paths），"
                     "仅按默认规则判定");
    int nbad = 0;
    for (int i = 0; i < n; i++) {
        /* dd：Everyone 豁免只豁免 Everyone write 一项、精确
         * 路径匹配（旧子串命中整路径跳过，Guests/Anonymous/
         * owner 问题一并被豁免） */
        int exempt_ew = 0;
        if (allowed) {
            struct strvec tv = {0};
            csv_tokens(allowed, &tv);
            for (size_t j = 0; j < tv.n; j++) {
                if (!tv.v[j][0]) continue;
                char tok[1024], path[1024];
                snprintf(tok, sizeof(tok), "%s", tv.v[j]);
                snprintf(path, sizeof(path), "%s", acls[i].path);
                size_t tl = strlen(tok), pl = strlen(path);
                while (tl > 3 && (tok[tl-1] == '\\' || tok[tl-1] == '/'))
                    tok[--tl] = '\0';
                while (pl > 3 && (path[pl-1] == '\\' || path[pl-1] == '/'))
                    path[--pl] = '\0';
                if (strcasecmp(tok, path) == 0) exempt_ew = 1;
            }
            sv_free(&tv);
        }
        if (win_server_path_is_protected(acls[i].path)) {
            findings_add(out, F_PASS,
                         "AD 保护路径 %s（SYSVOL/NETLOGON/NTDS：不判违规、"
                         "永不自动改 ACL，见 win_server_sysvol_guard）",
                         acls[i].path);
            continue;
        }
        int bad = 0;
        if (acls[i].everyone_write && exempt_ew)
            findings_add(out, F_PASS, "Everyone 可写已列入豁免：%s", acls[i].path);
        else if (acls[i].everyone_write) {
            findings_add(out, F_FAIL,
                         "Everyone 对该路径有写入权限：%s（§3.2.1 deep："
                         "share ACL 与文件系统 ACL 叠加过宽；误报面："
                         "管理员共享/场景共享，请人工确认）", acls[i].path);
            bad = 1;
        }
        if (acls[i].guests_write) {
            findings_add(out, F_FAIL, "Guests 对该路径有写入权限：%s",
                         acls[i].path);
            bad = 1;
        }
        if (acls[i].anon_write) {
            findings_add(out, F_FAIL, "匿名登录对该路径有写入权限：%s",
                         acls[i].path);
            bad = 1;
        }
        if (win_b_owner_is_loose(acls[i].owner)) {
            findings_add(out, F_FAIL,
                         "目录属主为宽松主体（%s）：%s", acls[i].owner, acls[i].path);
            bad = 1;
        }
        /* 关键配置目录对 Everyone 可读即 FAIL；公共目录可读是预期。 */
        if (acls[i].everyone_read &&
            find_ci(acls[i].path, "System32\\config")) {
            findings_add(out, F_FAIL,
                         "关键配置目录对 Everyone 可读：%s", acls[i].path);
            bad = 1;
        }
        if (bad) nbad++;
        else if (acls[i].everyone_read)
            findings_add(out, F_PASS, "Everyone 仅可读（符合公共目录预期）：%s",
                         acls[i].path);
        else
            findings_add(out, F_PASS, "ACL 正常：%s（属主 %s）",
                         acls[i].path, acls[i].owner);
    }
    if (n == 0)
        findings_add(out, F_WARN,
                     "未审计到任何目录 ACL（固定目录均不存在或不可读），"
                     "请人工核查");
    else
        findings_add(out, F_PASS, "ACL 审计：共 %d 个目录/共享根，可疑 %d 项",
                     n, nbad);
    free(allowed);
    win_b_free_acls(acls, n);
    for (int i = 0; i < n_errs; i++) free(acl_errs[i]);
    free(acl_errs);
    return 0;
}

static int fix_win_file_acl(struct txn *t)
{
    if (!win_b_is_windows()) return 2;
    /* deep audit-only 默认：须 [windows.acl] repair_acl 与 [core]
     * destructive 双开，且 EV repair_paths 逐项列明路径，否则返回 2。
     * 只修 scan 判 FAIL 且在 repair_paths 清单内的路径。 */
    if (!cfg_get_bool("windows.acl", "repair_acl", 0) ||
        !cfg_get_bool("core", "destructive", 0))
        return 2;
    char *repair = win_a_scenario_list("win_file_acl", "repair_paths");
    if (!repair) return 2;
    struct win_b_acl *acls = NULL;
    int n = 0;
    if (collect_acls(&acls, &n, NULL, NULL, NULL) != 0) { free(repair); return 1; }
    struct strvec rv = {0};
    csv_tokens(repair, &rv);
    int queued = 0, manual = 0;
    for (int i = 0; i < n; i++) {
        int listed = 0;
        for (size_t j = 0; j < rv.n; j++)
            if (strcasecmp(rv.v[j], acls[i].path) == 0) listed = 1;
        if (!listed) continue;
        /* deep14 SYSVOL 锁死：AD 保护路径绝不改 ACL，即使
         * repair_paths 逐项列明（deep12 P0 同类） */
        if (win_server_path_is_protected(acls[i].path)) continue;
        /* dd：config Everyone read 同属可修（remove:g 一并
         * 移除）；loose owner 不改属主，计 MANUAL 不假成功 */
        int bad = acls[i].everyone_write || acls[i].guests_write ||
                  acls[i].anon_write ||
                  (acls[i].everyone_read &&
                   find_ci(acls[i].path, "System32\\config"));
        if (win_b_owner_is_loose(acls[i].owner)) manual = 1;
        if (!bad) continue;
        /* 先备份后改权：备份文件 %TEMP%\ccs-acl-<随机>.txt（icacls /save
         * 格式，96 位随机后缀，D4-P1-7，不再是可预测的 -<seq>）；回滚：
         * icacls <path> /restore <备份文件>（随机名见修复日志的 base64
         * 步骤）。备份失败时 ONFAIL_ABORT 阻断后续改权步骤。脚本内写前
         * 判存在（已存在即 throw，不无条件覆盖）、写后判重解析点。
         * 随机源失败即整项失败，不回落可预测名。未在真机验证。 */
        char *esc = ps_sq_escape(acls[i].path);
        char rnd[25];
        if (ccs_random_hex(rnd, 24) != 0) {
            free(esc);
            sv_free(&rv);
            free(repair);
            win_b_free_acls(acls, n);
            return 1;
        }
        char *backup = str_fmt("$env:TEMP\\ccs-acl-%s.txt", rnd);
        char *script = str_fmt(
            "$p='%s';$b=\"%s\";"
            "if(Test-Path $b){throw 'icacls backup path already exists: '+$b};"
            "icacls \"$p\" /save \"$b\" | Out-Null;"
            "if($LASTEXITCODE -ne 0){throw 'icacls backup failed: '+$p};"
            "if(([System.IO.File]::GetAttributes($b) -band [System.IO.FileAttributes]::ReparsePoint)){throw 'icacls backup is a reparse point: '+$b};"
            "icacls \"$p\" /remove:g *S-1-1-0 *S-1-5-32-546 *S-1-5-7 | Out-Null;"
            "if($LASTEXITCODE -ne 0){throw 'icacls remove failed: '+$p}",
            esc, backup);
        free(esc);
        free(backup);
        q_ps(t, script, 1);
        free(script);
        queued = 1;
    }
    sv_free(&rv);
    free(repair);
    win_b_free_acls(acls, n);
    if (manual)
        ccs_fix_skip_reason_set(
            "partial: loose owner 未改属主（MANUAL，icacls /setowner）");
    return queued ? 0 : 2;
}

/* ================= 6. win_firewall_rules 防火墙规则清点 =================
 * 设计 §3.7/§5.2/§3.2.1（防火墙行）：除 profile 状态外，清点非默认
 * allow rule、程序路径、端口和场景例外；禁用明确违规规则需确认。
 * mid 项，cp-core 档位：fix 须 [windows.firewall] disable_rules 与
 * [core] destructive 双开，只禁用 scan 判 FAIL 的规则（场景禁止/
 * 可疑程序/程序缺失），WARN 级规则绝不自动禁用。
 * 降级：Get-NetFirewallRule 不可用→F_UNSUPPORTED + netsh 人工核查说明；
 * 单个规则的 Application/Port/Address Filter 取不到时只留空，不丢规则。 */
static const char *const WIN_B_FW_PS =
    WIN_B_PS_PREAMBLE
    "try{$rules=Get-NetFirewallRule -ErrorAction Stop}"
    "catch{'FW_ERR=1';return};"
    /* deep10 D-45：三类 filter 一次批量取回按 InstanceID 建表，
     * 不再逐规则 3 次 Get-NetFirewall*Filter。 */
    "$appmap=@{};try{Get-NetFirewallApplicationFilter -All -ErrorAction Stop|"
    "ForEach-Object{$appmap[$_.InstanceID]=$_.Program}}catch{'FW_FILTER_ERR=1'};"
    "$portmap=@{};try{Get-NetFirewallPortFilter -All -ErrorAction Stop|"
    "ForEach-Object{$portmap[$_.InstanceID]=@($_.LocalPort,$_.Protocol)}}catch{'FW_FILTER_ERR=1'};"
    "$addrmap=@{};try{Get-NetFirewallAddressFilter -All -ErrorAction Stop|"
    "ForEach-Object{$addrmap[$_.InstanceID]=$_.RemoteAddress}}catch{'FW_FILTER_ERR=1'};"
    "foreach($r in $rules){"
    "if($r.Enabled -ne 'True'){continue};"
    "if($r.Action -ne 'Allow'){continue};"
    /* deep19 P2-15：入站+出站都采（出站 allow 是后门外连面） */
    "$app='';$port='';$proto='';$remote='';$ex=1;"
    "if($appmap.ContainsKey($r.InstanceID)){$app=$appmap[$r.InstanceID]};"
    "if($portmap.ContainsKey($r.InstanceID)){$port=$portmap[$r.InstanceID][0];$proto=$portmap[$r.InstanceID][1]};"
    "if($addrmap.ContainsKey($r.InstanceID)){$remote=$addrmap[$r.InstanceID]};"
    /* deep10 D-25：%SystemRoot%/%ProgramFiles% 展开后再 Test-Path */
    "if($app){$ex=Test-Path ([Environment]::ExpandEnvironmentVariables($app))};"
    "'RULE='+(ccsE $r.Name)+'|DISP='+(ccsE $r.DisplayName)+'|DIR='+(ccsE $r.Direction)+'|ACT='+(ccsE $r.Action)+"
    "'|EN=1|PROF='+(ccsE $r.Profile)+'|PROG='+(ccsE $app)+'|SVC='+(ccsE $r.ServiceName)+'|PROTO='+(ccsE $proto)+"
    "'|PORT='+(ccsE $port)+'|REMOTE='+(ccsE $remote)+'|GRP='+(ccsE $r.Group)+'|OWNER='+(ccsE $r.Owner)+'|PSTORE='+(ccsE $r.PolicyStoreSource)+'|EXISTS='+$(if($ex){'True'}else{'False'})}";

static int collect_fw_rules(struct win_b_fw_rule **rules_out, int *n_out)
{
    if (rules_out) *rules_out = NULL;
    if (n_out) *n_out = 0;
    EngResult r = run_ps_static(WIN_B_FW_PS);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    if (find_ci(r.out, "FW_ERR=1")) { eng_result_free(&r); return -2; }
    /* deep44 A-14: filter map failure = UNSUPPORTED,
     * not empty-program downgrade */
    if (find_ci(r.out, "FW_FILTER_ERR=1")) {
        eng_result_free(&r);
        return -3;
    }
    struct win_b_fw_rule *rules = NULL;
    int n = win_b_parse_fw_rules(r.out, &rules, NULL);
    eng_result_free(&r);
    if (rules_out) *rules_out = rules;
    else win_b_free_fw_rules(rules, n);
    if (n_out) *n_out = n;
    return 0;
}

/* 规则是否命中场景清单（按唯一名/显示名/程序路径子串任一匹配）。 */
static int fw_token_matches(const char *tok, const char *val)
{
    if (!tok || !*tok || !val || !*val) return 0;
    if (strcasecmp(tok, val) == 0) return 1;
    size_t tl = strlen(tok);
    if (tl < 4) return 0; /* short word: exact only */
    /* controlled prefix: token + separator boundary */
    if (strncasecmp(val, tok, tl) == 0 &&
        (val[tl] == ' ' || val[tl] == '-' || val[tl] == '(' ||
         val[tl] == '_'))
        return 1;
    return 0;
}
static int fw_rule_matches(const char *csv, const struct win_b_fw_rule *ru)
{
    if (!csv) return 0;
    struct strvec tv = {0};
    csv_tokens(csv, &tv);
    int found = 0;
    const char *prog_base = ru->program;
    const char *bs = strrchr(ru->program, '\\');
    if (bs) prog_base = bs + 1;
    for (size_t i = 0; i < tv.n; i++) {
        if (!tv.v[i][0]) continue;
        if (fw_token_matches(tv.v[i], ru->name) ||
            fw_token_matches(tv.v[i], ru->display) ||
            (ru->program[0] &&
             (strcasecmp(tv.v[i], ru->program) == 0 ||
              fw_token_matches(tv.v[i], prog_base))))
            found = 1;
    }
    sv_free(&tv);
    return found;
}

/* db：scan/fix 共用规则分类（旧 fix 自行判定：冲突规则直接
 * 禁用、出站 prohibited WARN 也禁用、builtin prohibited 也
 * 禁用，与 scan 口径不一致）。返回分类码，scan 据此出消息，
 * fix 只禁用 FWV_FAIL。 */
enum fw_verdict {
    FWV_CONFLICT, FWV_ALLOWED, FWV_BUILTIN,
    FWV_FAIL_OUT_SUSPICIOUS, FWV_WARN_OUT,
    FWV_WARN_BUILTIN_HIGHRISK, FWV_FAIL_PROHIBITED,
    FWV_FAIL_MISSING, FWV_FAIL_SUSPICIOUS, FWV_WARN
};
static int fw_rule_suspicious(const struct win_b_fw_rule *ru)
{
    return ru->program[0] &&
           (win_b_path_in_user_writable(ru->program) ||
            (win_b_is_system_binary_name(ru->program) &&
             !win_b_path_is_system(ru->program)));
}
static enum fw_verdict fw_rule_verdict(const struct win_b_fw_rule *ru,
                                       const char *allowed,
                                       const char *prohibited)
{
    int is_allowed = allowed && fw_rule_matches(allowed, ru);
    int is_prohibited = prohibited && fw_rule_matches(prohibited, ru);
    if (is_allowed && is_prohibited) return FWV_CONFLICT;
    if (is_allowed) return FWV_ALLOWED;
    if (is_prohibited) return FWV_FAIL_PROHIBITED;
    if (strcasecmp(ru->dir, "Outbound") == 0) {
        if (fw_rule_builtin(ru)) return FWV_BUILTIN;
        if (fw_rule_suspicious(ru)) return FWV_FAIL_OUT_SUSPICIOUS;
        return FWV_WARN_OUT;
    }
    if (fw_rule_builtin(ru) &&
        (find_ci(ru->display, "Remote Desktop") ||
         find_ci(ru->group, "Remote Desktop") ||
         find_ci(ru->display, "File and Printer Sharing") ||
         find_ci(ru->group, "File and Printer Sharing")) &&
        (strcasecmp(ru->remoteaddr, "Any") == 0 || !ru->remoteaddr[0]))
        return FWV_WARN_BUILTIN_HIGHRISK;
    if (is_prohibited) return FWV_FAIL_PROHIBITED;
    if (fw_rule_builtin(ru)) return FWV_BUILTIN;
    if (ru->program[0] && !ru->prog_exists) return FWV_FAIL_MISSING;
    if (fw_rule_suspicious(ru)) return FWV_FAIL_SUSPICIOUS;
    return FWV_WARN;
}
static int fw_verdict_is_fail(enum fw_verdict v)
{
    return v == FWV_FAIL_OUT_SUSPICIOUS || v == FWV_FAIL_PROHIBITED ||
           v == FWV_FAIL_MISSING || v == FWV_FAIL_SUSPICIOUS;
}

static int scan_win_firewall_rules(struct findings *out)
{
    if (!win_b_is_windows()) {
        win_b_unsupported(out, "防火墙规则清点");
        return 0;
    }
    struct win_b_fw_rule *rules = NULL;
    int n = 0;
    int rc = collect_fw_rules(&rules, &n);
    if (rc == -1) {
        findings_add(out, F_UNSUPPORTED,
                     "无法清点防火墙规则（PowerShell 查询失败：执行策略、"
                     "编码或权限问题），请人工执行 netsh advfirewall firewall "
                     "show rule name=all 核查");
        return 0;
    }
    if (rc == -3) {
        findings_add(out, F_UNSUPPORTED,
                     "防火墙 filter 映射采集失败，规则程序/端口/远端"
                     "不可判定，本项不判通过");
        return 0;
    }
    if (rc == -2) {
        findings_add(out, F_UNSUPPORTED,
                     "无法清点防火墙规则（Get-NetFirewallRule 不可用："
                     "旧版 PowerShell 或 NetSecurity 模块缺失），"
                     "请人工执行 netsh advfirewall firewall show rule name=all "
                     "核查；本项不判通过");
        return 0;
    }
    char *allowed = win_a_scenario_list("win_firewall_rules", "allowed_rules");
    char *prohibited = win_a_scenario_list("win_firewall_rules", "prohibited_rules");
    if (!allowed && !prohibited)
        findings_add(out, F_PASS,
                     "INFO：未声明场景防火墙例外（allowed_rules/prohibited_rules），"
                     "仅按默认规则判定（内置规则通过，可疑程序 FAIL，其余 WARN）");
    int ndef = 0, nbad = 0, nwarn = 0, nout = 0;
    for (int i = 0; i < n; i++) {
        if (strcasecmp(rules[i].dir, "Outbound") == 0) nout++;
        switch (fw_rule_verdict(&rules[i], allowed, prohibited)) {
        case FWV_CONFLICT:
            findings_add(out, F_FAIL,
                         "防火墙规则同时命中 allowed 与 prohibited"
                         " 清单（冲突须人工裁决，fix 不自动禁用）：%s（%s）",
                         rules[i].display, rules[i].name);
            nbad++;
            break;
        case FWV_ALLOWED:
            break;
        case FWV_BUILTIN:
            ndef++;
            break;
        case FWV_FAIL_OUT_SUSPICIOUS:
            findings_add(out, F_FAIL,
                         "出站 allow 规则指向可疑程序：%s（%s %s，程序 %s，"
                         "远端 %s）——后门外连面",
                         rules[i].display, rules[i].proto,
                         rules[i].localport, rules[i].program,
                         rules[i].remoteaddr);
            nbad++;
            break;
        case FWV_WARN_OUT:
            findings_add(out, F_WARN,
                         "非默认出站 allow 规则：%s（%s %s，程序 %s，远端 %s）"
                         "——请人工确认是否为场景必需（MANUAL）",
                         rules[i].display, rules[i].proto,
                         rules[i].localport,
                         rules[i].program[0] ? rules[i].program : "(端口型)",
                         rules[i].remoteaddr);
            nwarn++;
            break;
        case FWV_WARN_BUILTIN_HIGHRISK:
            findings_add(out, F_WARN,
                         "内置高危入站规则对任意远端开放：%s（%s %s，远端 %s）"
                         "——MANUAL：Set-NetFirewallRule -Name '%s' "
                         "-RemoteAddress <管理网段> 收窄，或确认场景需要",
                         rules[i].display, rules[i].proto,
                         rules[i].localport,
                         rules[i].remoteaddr[0] ? rules[i].remoteaddr : "Any(默认)",
                         rules[i].name);
            nwarn++;
            break;
        case FWV_FAIL_PROHIBITED:
            findings_add(out, F_FAIL, "场景禁止防火墙规则：%s（%s，%s %s，程序 %s）",
                         rules[i].display, rules[i].name, rules[i].proto,
                         rules[i].localport, rules[i].program);
            nbad++;
            break;
        case FWV_FAIL_MISSING:
            findings_add(out, F_FAIL,
                         "allow 规则指向不存在的程序：%s（%s，%s %s，程序 %s）",
                         rules[i].display, rules[i].name, rules[i].proto,
                         rules[i].localport, rules[i].program);
            nbad++;
            break;
        case FWV_FAIL_SUSPICIOUS:
            findings_add(out, F_FAIL,
                         "allow 规则指向可疑程序：%s（%s，%s %s，程序 %s）——"
                         "§3.2.1 deep 关联语义（rule path/签名/监听进程绑定）",
                         rules[i].display, rules[i].name, rules[i].proto,
                         rules[i].localport, rules[i].program);
            nbad++;
            break;
        case FWV_WARN:
            nwarn++;
            if (rules[i].program[0])
                findings_add(out, F_WARN,
                             "未列入场景例外的非默认 allow 规则：%s（%s %s，程序 %s）——"
                             "请人工确认是否为场景必需",
                             rules[i].display, rules[i].proto, rules[i].localport,
                             rules[i].program);
            else
                findings_add(out, F_WARN,
                             "未列入场景例外的非默认 allow 规则（端口型）：%s（%s %s，"
                             "远端 %s）——请人工确认是否为场景必需",
                             rules[i].display, rules[i].proto, rules[i].localport,
                             rules[i].remoteaddr);
            break;
        }
    }
    findings_add(out, F_PASS,
                 "防火墙 allow 规则：共 %d 条（出站 %d 条），内置规则 %d 条，"
                 "待研判 %d 条，明确违规 %d 条", n, nout, ndef, nwarn, nbad);
    free(allowed);
    free(prohibited);
    win_b_free_fw_rules(rules, n);
    return 0;
}

static int fix_win_firewall_rules(struct txn *t)
{
    if (!win_b_is_windows()) return 2;
    /* 禁用明确违规规则需确认：须 [windows.firewall] disable_rules 与
     * [core] destructive 双开；只禁用 scan 判 FAIL 的规则（场景禁止/
     * 可疑程序/程序缺失），WARN 级规则绝不自动禁用。 */
    if (!win_cp_gate(cfg_get_bool("windows.firewall",
                                  "disable_rules", 0)))
        return 2;
    struct win_b_fw_rule *rules = NULL;
    int n = 0;
    if (collect_fw_rules(&rules, &n) != 0) return 1;
    char *prohibited = win_a_scenario_list("win_firewall_rules", "prohibited_rules");
    /* deep12 B-P1-4：allowed_rules 与 scan 同口径——已豁免规则
     * 即使程序在用户可写目录/缺失也不禁用。 */
    char *allowed = win_a_scenario_list("win_firewall_rules", "allowed_rules");
    int queued = 0, conflict = 0;
    for (int i = 0; i < n; i++) {
        /* db：与 scan 共用分类，只禁用 FAIL；冲突/WARN/builtin
         * 绝不自动禁用 */
        enum fw_verdict v = fw_rule_verdict(&rules[i], allowed, prohibited);
        if (v == FWV_CONFLICT) conflict = 1;
        if (!fw_verdict_is_fail(v)) continue;
        /* 按唯一名禁用（-Name 精确，不按显示名模糊匹配）。 */
        char *esc = ps_sq_escape(rules[i].name);
        char *script = str_fmt("Disable-NetFirewallRule -Name '%s'", esc);
        free(esc);
        q_ps(t, script, 1);
        free(script);
        queued = 1;
    }
    free(prohibited);
    free(allowed);
    win_b_free_fw_rules(rules, n);
    if (conflict)
        ccs_fix_skip_reason_set(
            "partial: allowed/prohibited 冲突规则未禁用（MANUAL 裁决）");
    return queued ? 0 : 2;
}

/* ================= 7. win_browser_policies 浏览器策略/扩展/默认浏览器 =================
 * 设计 §3.7：Edge/Chrome/Firefox 策略、扩展风险、默认浏览器/下载保护；
 * 修策略键，扩展删除只提示。mid 项，cp-core 档位。
 * 通道：reg.exe 直读策略键（SmartScreen/SafeBrowsing/DownloadRestrictions/
 * ExtensionInstallForcelist）与 App Paths 安装探测；默认浏览器读
 * HKCU UserChoice ProgId（注意：HKCU 反映运行扫描的账户，CP 场景的
 * 计分账户可能不同，需 M7 真机复核，与 win_screen_lock 同 caveat）。
 * fix 只写策略键（SmartScreenEnabled/SafeBrowsingEnabled=1、
 * DownloadRestrictions=1），只对已安装的浏览器；扩展 forcelist
 * 条目绝不自动删除，只提示人工删除。降级：策略键缺失→WARN（取默认，
 * 不误判 FAIL）；浏览器未安装→跳过该浏览器；UserChoice 键缺失→INFO。 */

/* reg query 单值：解析 "名 / 类型 / 数据"。成功返回 0 并填 type/data。
 * （与 checks_win_a.c 的 reg_query_value 同语义，静态副本。） */
static int reg_query_value_b(const char *key, const char *name,
                             char *type_out, size_t tsz,
                             char *data_out, size_t dsz)
{
    const char *av[7];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key;
    if (!name || !*name) {
        av[3] = "/ve"; av[4] = NULL; /* deep10 D-07：默认值须 /ve */
    } else {
        av[3] = "/v"; av[4] = name; av[5] = NULL;
    }
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) {
        int cls = r.truncated ? -2
                              : win_reg_query_classify_key(r.rc, r.out, r.err, key);
        if (cls == -2)
            win_reg_error_note(key, name, r.truncated ? "输出截断" : "ACL/超时/采集失败");
        eng_result_free(&r);
        return cls == 0 ? -2 : cls;
    }
    int found = win_a_parse_reg_value(r.out, name, type_out, tsz,
                                      data_out, dsz);
    if (found == -2) win_reg_error_note(key, name, "值超长截断");
    eng_result_free(&r);
    return found;
}

static int reg_query_dword_b(const char *key, const char *name, long *out)
{
    char type[64], data[256];
    int qrc = reg_query_value_b(key, name, type, sizeof(type), data, sizeof(data));
    if (qrc != 0) return qrc;
    if (strcasecmp(type, "REG_DWORD") != 0) {
        win_reg_error_note(key, name, "类型非 REG_DWORD");
        return -3;
    }
    long v;
    if (win_parse_dword_data(data, &v) != 0) {
        win_reg_error_note(key, name, "REG_DWORD 数据形态异常");
        return -1;
    }
    *out = v;
    return 0;
}

/* reg query 整键：收集全部值的数据（跳过键头行与空行；值名含空格时
 * 取首 token 为值名）。成功返回 0 并填 vals（调用方逐项 free 后
 * free 数组）；键不存在返回 -1。 */
static int reg_list_values_b(const char *key, char ***vals_out, int *n_out)
{
    if (vals_out) *vals_out = NULL;
    if (n_out) *n_out = 0;
    const char *av[4];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key; av[3] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) {
        if (r.truncated ||
            win_reg_query_classify_key(r.rc, r.out, r.err, key) == -2)
            win_reg_error_note(key, NULL, "整键枚举采集失败/截断");
        eng_result_free(&r);
        return -1;
    }
    struct strvec sv = {0};
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        /* 键头行以 "HKEY" 开头（reg query 回显键路径），跳过 */
        if (strncasecmp(p, "HKEY", 4) == 0) continue;
        /* 值行：<值名> <REG_类型> <数据>；值名可含空格/为 (Default)，
         * 故定位被空白包围的 REG_* 类型 token，数据取其后整段。 */
        const char *q = NULL;
        for (const char *s = p; *s; s++) {
            if (*s != ' ' && *s != '\t') continue;
            const char *t = s;
            while (*t == ' ' || *t == '\t') t++;
            if (strncasecmp(t, "REG_", 4) != 0) continue;
            const char *e = t;
            while (*e && *e != ' ' && *e != '\t') e++;
            q = e;
            break;
        }
        if (!q) continue;
        while (*q == ' ' || *q == '\t') q++;
        if (!*q) continue;
        sv_push_dup(&sv, q);
    }
    free_lines(lines, n);
    eng_result_free(&r);
    int count = (int)sv.n;
    if (vals_out) *vals_out = sv.v;
    else sv_free(&sv);
    if (n_out) *n_out = count;
    return 0;
}

/* App Paths 默认值存在即视为已安装。 */
static int win_b_browser_installed(const char *app_paths_key)
{
    char type[64], data[512];
    return reg_query_value_b(app_paths_key, "", type, sizeof(type),
                             data, sizeof(data)) == 0;
}

#define WIN_B_EDGE_POLICY "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge"
#define WIN_B_CHROME_POLICY "HKLM\\SOFTWARE\\Policies\\Google\\Chrome"
#define WIN_B_FIREFOX_POLICY "HKLM\\SOFTWARE\\Policies\\Mozilla\\Firefox"
#define WIN_B_EDGE_APP "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe"
#define WIN_B_CHROME_APP "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe"
#define WIN_B_FIREFOX_APP "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\firefox.exe"
#define WIN_B_URL_HTTP "HKCU\\SOFTWARE\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\http\\UserChoice"
#define WIN_B_URL_HTTPS "HKCU\\SOFTWARE\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoice"

/* 扩展 forcelist 条目判定：命中 prohibited_extensions（子串）即 FAIL，
 * 其余只 WARN（扩展删除只提示，绝不自动删除）。 */
static void check_forcelist(struct findings *out, const char *browser,
                            const char *key, const char *prohibited,
                            const char *allowed)
{
    char **vals = NULL;
    int n = 0;
    if (reg_list_values_b(key, &vals, &n) != 0) return; /* 无 forcelist 键 */
    for (int i = 0; i < n; i++) {
        /* deep12 B-P1-4：allowed_extensions 真正消费——已声明允许
         * 的扩展不 WARN（allowed 优先于 prohibited，与其余面同口径） */
        if (allowed && csv_has_substr(allowed, vals[i])) {
            findings_add(out, F_PASS,
                         "强制安装的扩展（%s）：%s（在 allowed_extensions 内）",
                         browser, vals[i]);
        } else if (prohibited && csv_has_substr(prohibited, vals[i]))
            findings_add(out, F_FAIL,
                         "场景禁止的强制安装扩展（%s）：%s——请人工删除",
                         browser, vals[i]);
        else
            findings_add(out, F_WARN,
                         "强制安装的扩展（%s）：%s——扩展删除只提示，"
                         "请人工核查是否为场景必需", browser, vals[i]);
    }
    for (int i = 0; i < n; i++) free(vals[i]);
    free(vals);
}

/* 下载保护三态：1=显式开启 PASS；0=显式关闭 FAIL；-1=缺失 WARN。 */
static void check_download_protection(struct findings *out, const char *browser,
                                      const char *key, const char *value,
                                      int *fail_flag)
{
    long v;
    if (reg_query_dword_b(key, value, &v) != 0) {
        findings_add(out, F_WARN,
                     "%s 下载保护未显式配置（%s 缺失，取浏览器默认），"
                     "请人工确认", browser, value);
        return;
    }
    if (v == 1)
        findings_add(out, F_PASS, "%s 下载保护已启用（%s=1）", browser, value);
    else {
        findings_add(out, F_FAIL, "%s 下载保护已关闭（%s=%ld）", browser, value, v);
        if (fail_flag) *fail_flag = 1;
    }
}

/* 下载限制：>=1 PASS；==0 WARN；缺失 WARN。 */
static void check_download_restrictions(struct findings *out, const char *browser,
                                        const char *key, int *fail_flag)
{
    long v;
    if (reg_query_dword_b(key, "DownloadRestrictions", &v) != 0) {
        findings_add(out, F_WARN, "%s 下载限制未显式配置（DownloadRestrictions "
                     "缺失，0=无特别限制），请人工确认", browser);
        return;
    }
    if (v >= 1)
        findings_add(out, F_PASS, "%s 下载限制已配置（DownloadRestrictions=%ld）",
                     browser, v);
    else {
        findings_add(out, F_WARN, "%s 下载限制为 0（无特别限制），建议设为 1 "
                     "（阻止危险下载）", browser);
        if (fail_flag) *fail_flag = 1;
    }
}

/* deep40 A-P1-2: one normalization table both directions:
 * ProgId (ChromeHTML/MSEdgeHTM/FirefoxURL/BraveHTML/
 * OperaStable/IE.HTTP, versioned suffixes) and scenario
 * names (chrome/google chrome/edge/microsoft edge/
 * firefox/mozilla firefox/brave/opera/ie/internet
 * explorer/chromium) map to a canonical name; unknown
 * values compare case-insensitively as-is. */
const char *win_b_browser_canonical(const char *v, char *buf,
                                    size_t bufsz)
{
    if (!v) v = "";
    while (*v == ' ' || *v == '\t' || *v == '"' || *v == '\'') v++;
    size_t n = strlen(v);
    while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t' ||
                     v[n - 1] == '"' || v[n - 1] == '\''))
        n--;
    char low[128];
    if (n >= sizeof(low)) n = sizeof(low) - 1;
    for (size_t i = 0; i < n; i++)
        low[i] = (char)tolower((unsigned char)v[i]);
    low[n] = '\0';
    static const struct { const char *alias, *canon; } tab[] = {
        {"chrome", "chrome"}, {"google chrome", "chrome"},
        {"chromehtml", "chrome"}, {"chromium", "chromium"},
        {"edge", "edge"}, {"microsoft edge", "edge"},
        {"msedgehtm", "edge"}, {"msedge", "edge"},
        {"firefox", "firefox"}, {"mozilla firefox", "firefox"},
        {"firefoxurl", "firefox"}, {"firefoxhtml", "firefox"},
        {"brave", "brave"}, {"bravehtml", "brave"},
        {"opera", "opera"}, {"operastable", "opera"},
        {"operahtml", "opera"},
        {"ie", "ie"}, {"internet explorer", "ie"},
        {"ie.http", "ie"}, {"ie.https", "ie"},
        {"safari", "safari"}, {"vivaldi", "vivaldi"},
        {"arc", "arc"}, {NULL, NULL}
    };
    const char *canon = low;
    for (int i = 0; tab[i].alias; i++) {
        size_t al = strlen(tab[i].alias);
        if (strcmp(low, tab[i].alias) == 0 ||
            (strncmp(low, tab[i].alias, al) == 0 &&
             (low[al] == '.' || low[al] == '-' ||
              isdigit((unsigned char)low[al])) &&
             strstr(tab[i].alias, "html") != NULL)) {
            canon = tab[i].canon;
            break;
        }
    }
    snprintf(buf, bufsz, "%s", canon);
    return buf;
}
int win_b_browser_match(const char *progid, const char *expected)
{
    char a[128], b[128];
    win_b_browser_canonical(progid, a, sizeof(a));
    win_b_browser_canonical(expected, b, sizeof(b));
    return strcmp(a, b) == 0;
}
static int scan_win_browser_policies(struct findings *out)
{
    if (!win_b_is_windows()) {
        win_b_unsupported(out, "浏览器策略读取");
        return 0;
    }
    char *prohibited = win_a_scenario_list("win_browser_policies", "prohibited_extensions");
    char *allowed = win_a_scenario_list("win_browser_policies", "allowed_extensions");
    if (allowed)
        findings_add(out, F_PASS, "INFO：场景允许扩展清单已声明（%s），"
                     "forcelist 中命中者不重复告警", allowed);
    int edge = win_b_browser_installed(WIN_B_EDGE_APP);
    int chrome = win_b_browser_installed(WIN_B_CHROME_APP);
    int firefox = win_b_browser_installed(WIN_B_FIREFOX_APP);
    if (!edge && !chrome && !firefox) {
        findings_add(out, F_WARN,
                     "未检测到 Edge/Chrome/Firefox 安装（App Paths 缺失），"
                     "浏览器策略不适用，请人工确认");
        free(prohibited);
        free(allowed);
        return 0;
    }
    if (edge) {
        check_download_protection(out, "Edge", WIN_B_EDGE_POLICY,
                                  "SmartScreenEnabled", NULL);
        check_download_restrictions(out, "Edge", WIN_B_EDGE_POLICY, NULL);
        check_forcelist(out, "Edge", WIN_B_EDGE_POLICY "\\ExtensionInstallForcelist",
                        prohibited, allowed);
    } else {
        findings_add(out, F_PASS, "INFO：Edge 未安装，跳过 Edge 策略");
    }
    if (chrome) {
        check_download_protection(out, "Chrome", WIN_B_CHROME_POLICY,
                                  "SafeBrowsingEnabled", NULL);
        check_download_restrictions(out, "Chrome", WIN_B_CHROME_POLICY, NULL);
        check_forcelist(out, "Chrome", WIN_B_CHROME_POLICY "\\ExtensionInstallForcelist",
                        prohibited, allowed);
    } else {
        findings_add(out, F_PASS, "INFO：Chrome 未安装，跳过 Chrome 策略");
    }
    if (firefox) {
        /* Firefox 策略键：HKLM Policies\Mozilla\Firefox 下
         * Extensions\Install（编号值列强制安装扩展）。键不存在即未受
         * 策略管理；布局细节（REG_MULTI_SZ 变体）需 M7 真机复核。 */
        if (reg_list_values_b(WIN_B_FIREFOX_POLICY, NULL, NULL) != 0)
            findings_add(out, F_PASS,
                         "INFO：Firefox 未受策略管理（无 HKLM Policies\\Mozilla\\"
                         "Firefox 键），策略面不适用");
        else
            check_forcelist(out, "Firefox",
                            WIN_B_FIREFOX_POLICY "\\Extensions\\Install",
                            prohibited, allowed);
    } else {
        findings_add(out, F_PASS, "INFO：Firefox 未安装，跳过 Firefox 策略");
    }
    /* 默认浏览器：EV expected_default_browser（ProgId）有值才判 FAIL，
     * 否则只 INFO。注意 HKCU 反映运行扫描的账户。 */
    char *expected = win_a_scenario_list("win_browser_policies", "expected_default_browser");
    /* deep29 B-P1-4：UserChoice 为运行账户 HKCU，mismatch 时
     * 不符降 WARN 不 FAIL（判定不作用于场景用户） */
    char cur_u[128], op_u[128];
    int hkcu_mismatch = win_hkcu_operator_mismatch(
        cur_u, sizeof(cur_u), op_u, sizeof(op_u));
    if (hkcu_mismatch)
        findings_add(out, F_WARN,
            "HKCU 归属不一致：默认浏览器 UserChoice 读的是运行账户 %s "
            "的 hive ≠ operator_user %s（MANUAL：以场景用户身份复核）",
            cur_u, op_u);
    char type[64], prog[256];
    /* deep40 A-P1-2: expected and ProgId normalized
     * through the same table (chrome == ChromeHTML) */
    if (reg_query_value_b(WIN_B_URL_HTTP, "ProgId", type, sizeof(type),
                          prog, sizeof(prog)) == 0) {
        if (expected)
            if (win_b_browser_match(prog, expected))
                findings_add(out, F_PASS, "默认浏览器（http）符合场景：%s", prog);
            else
                findings_add(out, hkcu_mismatch ? F_WARN : F_FAIL,
                             "默认浏览器（http）为 %s，与场景期望 %s 不符%s",
                             prog, expected,
                             hkcu_mismatch ? "（HKCU 归属不一致，仅 WARN）" : "");
        else
            findings_add(out, F_PASS, "INFO：默认浏览器（http）ProgId=%s"
                         "（未声明场景期望，仅提示）", prog);
    } else {
        findings_add(out, F_PASS,
                     "INFO：默认浏览器 UserChoice 未设置（http），仅提示");
    }
    free(expected);
    free(prohibited);
    free(allowed);
    return 0;
}

static int fix_win_browser_policies(struct txn *t)
{
    if (!win_b_is_windows()) return 2;
    /* 修策略键：只对已安装的浏览器，把关闭/缺失的下载保护与下载限制
     * 写为开启（SmartScreenEnabled/SafeBrowsingEnabled=1、
     * DownloadRestrictions=1）。扩展 forcelist 条目绝不自动删除，
     * 只在 scan 中提示人工删除。 */
    int queued = 0;
    long v;
    if (win_b_browser_installed(WIN_B_EDGE_APP)) {
        if (reg_query_dword_b(WIN_B_EDGE_POLICY, "SmartScreenEnabled", &v) != 0 || v != 1) {
            q_reg_dword(t, WIN_B_EDGE_POLICY, "SmartScreenEnabled", 1);
            queued = 1;
        }
        if (reg_query_dword_b(WIN_B_EDGE_POLICY, "DownloadRestrictions", &v) != 0 || v < 1) {
            q_reg_dword(t, WIN_B_EDGE_POLICY, "DownloadRestrictions", 1);
            queued = 1;
        }
    }
    if (win_b_browser_installed(WIN_B_CHROME_APP)) {
        if (reg_query_dword_b(WIN_B_CHROME_POLICY, "SafeBrowsingEnabled", &v) != 0 || v != 1) {
            q_reg_dword(t, WIN_B_CHROME_POLICY, "SafeBrowsingEnabled", 1);
            queued = 1;
        }
        if (reg_query_dword_b(WIN_B_CHROME_POLICY, "DownloadRestrictions", &v) != 0 || v < 1) {
            q_reg_dword(t, WIN_B_CHROME_POLICY, "DownloadRestrictions", 1);
            queued = 1;
        }
    }
    return queued ? 0 : 2;
}


/* ---- deep9 P2-40 纯解析器：winget upgrade / Apache ServerSignature ---- */
int win_b_parse_winget_upgrade_count(const char *text)
{
    if (!text) return -1;
    if (find_ci(text, "No available upgrade found") ||
        find_ci(text, "No installed package found") ||
        find_ci(text, "No newer package versions are available"))
        return 0;
    int nl = 0, count = 0, saw_sep = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        if (t[0] == '-' && strspn(t, "- ") == strlen(t)) { saw_sep = 1; continue; }
        if (!saw_sep) continue; /* 表头及之前的提示行不计 */
        if (find_ci(t, "upgrades available") ||
            find_ci(t, "upgrade available")) continue; /* 尾部汇总行 */
        count++;
    }
    free_lines(lines, nl);
    return saw_sep ? count : -1;
}

int win_b_apache_serversignature_off(const char *conf_text)
{
    if (!conf_text) return -1;
    int nl = 0, verdict = -1;
    char **lines = split_lines(conf_text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (!*t || *t == '#') continue;
        if (strncasecmp(t, "ServerSignature", 15) != 0) continue;
        const char *v = t + 15;
        if (*v != ' ' && *v != '\t') continue;
        while (*v == ' ' || *v == '\t') v++;
        /* 后到指令覆盖先到（Apache 语义），以最后一处生效值为准 */
        verdict = (strncasecmp(v, "Off", 3) == 0 &&
                   (v[3] == '\0' || v[3] == ' ' || v[3] == '\t' ||
                    v[3] == '#')) ? 1 : 0;
    }
    free_lines(lines, nl);
    return verdict;
}

/* ================= 8. win_required_software 场景必需软件正向验证 =================
 * 设计 §3.3/§3.7：对场景必需软件做“已安装”正向验证（B2：此前注册表
 * 无此项，M7 步骤 09 的 --only required_software 在 Windows 侧同样
 * 退出 1）。输入：EV checks.win_required_software.expected_values.
 * required_software 优先，其次 [scenario] required_software
 * （win_a_scenario_list）；清点复用 win_installed_apps 的注册表卸载项
 * + winget 增强输入（collect_installed_apps）。deep9 P2-41：
 * 匹配改规范化精确（"Chrome" 不再命中 "Google Chrome"，须写
 * 完整显示名；括号限定/版本号自动剥离），条目可写
 * "名称@C:\\期望路径前缀" 校验 InstallLocation（默认位置惩罚项）；
 * 命中但 InstallLocation 为空报 WARN 人工复核。本项已纳入
 * windows-server 启用集（Server 2022 不再只能 --only 触达）。
 * 与 win_installed_apps 的区别：本项只验“必需在”，不验禁止软件/
 * 快捷方式/standalone exe，是步骤 09 正向验证的 Windows 对应项。
 * 未声明时 INFO 不误报；非 Windows 宿主返回 F_UNSUPPORTED；fix 不
 * 自动安装（返回 2），缺失由选手手动安装。
 * difficulty: BASE；类别 Policy violations。 */
/* 名称规范化：trim、折叠连续空白、剥离尾部括号限定
 * （" (64-bit x64)"）与尾部版本号 token（" 8.9.8.1"/" v2.0"），
 * 结果写入 out（截断安全）。比较时大小写不敏感。 */
static void win_b_norm_app_name_fwd(const char *name, char *out, size_t outsz)
{
    if (!out || outsz == 0) return;
    out[0] = '\0';
    if (!name) return;
    size_t o = 0;
    int pending_space = 0;
    for (const char *p = name; *p; p++) {
        if (*p == ' ' || *p == '\t') { pending_space = o > 0; continue; }
        if (pending_space && o + 1 < outsz) out[o++] = ' ';
        pending_space = 0;
        if (o + 1 < outsz) out[o++] = *p;
    }
    out[o] = '\0';
    /* 剥离尾部括号限定（可重复，如 "X (64-bit) (en-US)"） */
    for (;;) {
        size_t len = strlen(out);
        if (len == 0 || out[len - 1] != ')') break;
        char *open = strrchr(out, '(');
        if (!open || open == out) break;
        while (open > out && open[-1] == ' ') open--;
        *open = '\0';
    }
    /* 剥离尾部版本号 token：纯数字/点，或 v+数字/点（如 1.2.3、v2） */
    for (;;) {
        char *sp = strrchr(out, ' ');
        if (!sp || sp == out) break;
        const char *tok = sp + 1;
        if (*tok == 'v' || *tok == 'V') tok++;
        int is_ver = *tok != '\0';
        int has_digit = 0;
        for (const char *q = tok; *q; q++) {
            if (*q >= '0' && *q <= '9') has_digit = 1;
            else if (*q != '.') { is_ver = 0; break; }
        }
        if (!is_ver || !has_digit) break;
        *sp = '\0';
    }
}

/* InstallLocation 是否位于期望前缀下（大小写不敏感、/ 与 \
 * 归一、忽略尾部分隔符；前缀须在分量边界结束，防
 * "C:\Program Files\ChromeEvil" 冒充 "...\Chrome"）。 */
static int win_b_loc_has_prefix(const char *loc, const char *prefix)
{
    if (!loc || !*loc || !prefix || !*prefix) return 0;
    size_t pl = strlen(prefix);
    while (pl > 3 && (prefix[pl - 1] == '\\' || prefix[pl - 1] == '/'))
        pl--;
    if (strlen(loc) < pl) return 0;
    for (size_t i = 0; i < pl; i++) {
        char a = loc[i], b = prefix[i];
        if (a == '/') a = '\\';
        if (b == '/') b = '\\';
        if (tolower((unsigned char)a) != tolower((unsigned char)b))
            return 0;
    }
    char next = loc[pl];
    return next == '\0' || next == '\\' || next == '/';
}

/* 单个 required 条目（"名称" 或 "名称@路径前缀"）是否被 apps 满足；
 * loc_unverified 非 NULL 时：名称命中但 InstallLocation 为空
 * （且条目未带路径前缀）置 1。 */
static int win_b_required_one_met(const struct win_b_app *apps, int na,
                                  const char *required,
                                  int *loc_unverified)
{
    if (loc_unverified) *loc_unverified = 0;
    if (!required || !*required) return 0;
    char req_name[512];
    const char *at = strrchr(required, '@');
    const char *path_prefix = NULL;
    if (at && at != required && at[1]) {
        size_t nl = (size_t)(at - required);
        if (nl >= sizeof(req_name)) nl = sizeof(req_name) - 1;
        memcpy(req_name, required, nl);
        req_name[nl] = '\0';
        path_prefix = at + 1;
    } else {
        snprintf(req_name, sizeof(req_name), "%s", required);
    }
    char want[512];
    win_b_norm_app_name_fwd(req_name, want, sizeof(want));
    if (!want[0]) return 0;
    for (int j = 0; j < na; j++) {
        char have[512];
        win_b_norm_app_name_fwd(apps[j].name, have, sizeof(have));
        if (strcasecmp(want, have) != 0) continue;
        if (path_prefix) {
            if (win_b_loc_has_prefix(apps[j].loc, path_prefix)) return 1;
            continue; /* 名称对但位置不对：不算满足（惩罚项语义） */
        }
        if (loc_unverified && (!apps[j].loc || !apps[j].loc[0]))
            *loc_unverified = 1;
        return 1;
    }
    return 0;
}

int win_b_required_software_missing(const struct win_b_app *apps, int na,
                                    char **required, int nreq,
                                    char ***missing_out)
{
    int nmiss = 0;
    char **miss = NULL;
    if (missing_out) *missing_out = NULL;
    if (!required || nreq <= 0) return 0;
    for (int i = 0; i < nreq; i++) {
        if (!win_b_required_one_met(apps, na, required[i], NULL)) {
            miss = xrealloc(miss, (size_t)(nmiss + 1) * sizeof(char *));
            miss[nmiss++] = xstrdup(required[i]);
        }
    }
    if (missing_out) *missing_out = miss;
    else { for (int i = 0; i < nmiss; i++) free(miss[i]); free(miss); }
    return nmiss;
}

int win_b_required_software_unverified_loc(const struct win_b_app *apps,
                                           int na, char **required,
                                           int nreq)
{
    int n = 0;
    if (!required || nreq <= 0) return 0;
    for (int i = 0; i < nreq; i++) {
        int unv = 0;
        if (win_b_required_one_met(apps, na, required[i], &unv) && unv)
            n++;
    }
    return n;
}

static int scan_win_required_software(struct findings *out)
{
    if (!win_b_is_windows()) {
        win_b_unsupported(out, "场景必需软件正向验证");
        return 0;
    }
    char *required = win_a_scenario_list("win_required_software", "required_software");
    if (!required) {
        findings_add(out, F_PASS,
                     "INFO：未声明场景必需软件（EV checks.win_required_software.expected_values.required_software / [scenario] required_software），本项不适用（声明后做正向验证）");
        return 0;
    }
    struct win_b_app *apps = NULL;
    int na = 0;
    int winget_ok = 0;
    if (collect_installed_apps(&apps, &na, NULL, NULL, NULL, NULL, &winget_ok) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举已安装软件（PowerShell 查询失败：执行策略、编码或权限问题），请人工核查控制面板/设置中的已安装应用");
        free(required);
        return 0;
    }
    struct strvec tv = {0};
    csv_tokens(required, &tv);
    char **miss = NULL;
    int nmiss = win_b_required_software_missing(apps, na, tv.v, (int)tv.n, &miss);
    for (int i = 0; i < nmiss; i++)
        findings_add(out, F_FAIL, "场景必需软件未安装：%s", miss[i]);
    if (nmiss == 0)
        findings_add(out, F_PASS,
                     "场景必需软件全部已安装（%d 项；注册表清点 %d 项%s）",
                     (int)tv.n, na, winget_ok ? "，含 winget 增强输入" : "");
    int nunv = win_b_required_software_unverified_loc(apps, na, tv.v,
                                                       (int)tv.n);
    if (nunv > 0)
        findings_add(out, F_WARN,
                     "%d 项必需软件已命中名称但 InstallLocation 为空，"
                     "无法校验是否装在默认位置（Answer Key 默认位置"
                     "惩罚项），请人工核查安装路径", nunv);
    for (int i = 0; i < nmiss; i++) free(miss[i]);
    free(miss);
    sv_free(&tv);
    free(required);
    win_b_free_apps(apps, na);
    return 0;
}

static int fix_win_required_software(struct txn *t)
{
    (void)t;
    /* 不自动安装：装包需联网/商店源且可能改动场景基线，缺失由选手手动安装。 */
    if (!win_b_is_windows()) return 2;
    return 2;
}

/* ================= 注册表 ================= */
const struct check_item windows_win_b_checks[] = {
    {"win_installed_apps",      "已安装软件清点",       "files",       RISK_HIGH, scan_win_installed_apps,      fix_win_installed_apps},
    {"win_service_baseline",    "非 Microsoft/第三方服务基线", "services", RISK_HIGH, scan_win_service_baseline,    fix_win_service_baseline},
    {"win_process_listeners",   "进程-监听关联",       "services",    RISK_MED,  scan_win_process_listeners,   fix_win_process_listeners},
    {"win_windows_update_scan", "待安装更新扫描",       "updates",     RISK_MED,  scan_win_windows_update_scan, fix_win_windows_update_scan},
    {"win_file_acl",            "文件 ACL 审计",        "files",       RISK_HIGH, scan_win_file_acl,            fix_win_file_acl},
    {"win_firewall_rules",      "防火墙规则清点",       "network",     RISK_MED,  scan_win_firewall_rules,      fix_win_firewall_rules},
    {"win_browser_policies",    "浏览器策略与扩展",     "desktop",     RISK_MED,  scan_win_browser_policies,    fix_win_browser_policies},
    {"win_required_software",   "场景必需软件正向验证", "files",       RISK_HIGH, scan_win_required_software,   fix_win_required_software},
};
const int windows_win_b_checks_count = (int)(sizeof(windows_win_b_checks) / sizeof(windows_win_b_checks[0]));
