/* checks_win_d.c — Windows 宽度批 C 检查 11 项（v3 cp-win11 全补 C 片，设计 §1.2/§3.6）。
 *
 *   wdigest            UseLogonCredential（Access control / base / cp-core）
 *   anon_access        RestrictAnonymous/SAM（Access control / base / cp-core）
 *   remote_registry    RemoteRegistry 服务独立面（Access control / base / cp-core）
 *   autoplay           NoDriveTypeAutoRun（Access control / base / cp-core）
 *   smartscreen        系统级 SmartScreen（Access control / base / cp-core）
 *   remote_assist      远程协助策略（Access control / base / cp-core）
 *   ps_logging         PowerShell 模块/脚本块日志（Access control / base / cp-core）
 *   print_hardening    PointAndPrint 策略 + Spooler 状态（Access control / mid / cp-core）
 *   firewall_logging   防火墙日志配置（Firewall / mid / cp-core）
 *   eventlog_retention 事件日志保留/最大尺寸（Access control / mid / cp-core）
 *   interactive_logon  法律声明/上次用户名/CAD（Login Policy / base / cp-core）
 *
 * 难度：8 项 base、3 项 mid（print_hardening、firewall_logging、
 * eventlog_retention：多源组合判定），无 deep（check_difficulty.c 的 mid
 * 登记与 cp_categories.c 类别映射由协调员中央接线，本文件只提供 id 表）。
 *
 * fix_tier 逐项理由（设计 §5.3，全部 cp-core）：
 * - wdigest：单 DWORD 写 0，可逆；不改认证协议本身，只关明文缓存。
 *   注意：旧 Digest 客户端依赖 WDigest 时可能受影响，但 CP 镜像无此场景
 *   依赖；协调员若另有裁定，可用 fix_tier_override 单项改为 audit-only。
 * - anon_access / autoplay / smartscreen / remote_assist / ps_logging /
 *   interactive_logon：单用途策略键写入，可逆，无服务/进程副作用。
 * - remote_registry：停服 + start= disabled，与已是 cp-core 的
 *   win_dangerous_services 对 RemoteRegistry 的 deny-list 动作为同一动作，
 *   不扩大破坏面；本项只提供独立 finding，不与 deny-list 重复判 FAIL。
 * - print_hardening：fix 只写 PointAndPrint 三个策略键，绝不停 Spooler
 *   服务（停服务须场景确认）；Spooler 运行中只以 WARN 报告。
 * - firewall_logging：只改日志配置（路径/大小/丢包记录），不改任何放行
 *   规则，不影响连通性。
 * - eventlog_retention：只放大 MaxSize / 延长保留，不删日志、不清日志。
 *
 * 通则（与 vendor/windows/checks.c、checks_win_a.c 对齐）：
 * - 本文件绝不 include windows.h，只用 engine/config/txn/profile 接口，
 *   因此可在 Linux 上做语法检查；Windows 真机运行验证未做（M7 验收）。
 * - scan 只读：优先 eng_shell_argv 直传原生 exe（reg.exe / sc.exe /
 *   netsh.exe），不走 PowerShell；fix 只向 txn 排队动作，绝不直接写系统。
 * - 缺失键语义逐项定死（见各求值器注释）：默认已知不安全 → FAIL，
 *   默认不确定 → WARN，绝不把“没读到”静默当成 PASS。
 * - 非 Windows 宿主：各 scan 首行即 F_UNSUPPORTED，各 fix 返回 2，
 *   不伪造 PASS/FAIL。
 * - reg.exe 输出考虑非英文系统：本批只解析数值/英文键名与 Yes/No，
 *   与 checks.c 的 reg 解析同一本地化限制。
 *
 * 本文件消费的配置/期望值（EV checks.<id>.expected_values.<key> 优先，
 * 其次 [windows.*] 同名键；协调员接线清单见汇报）：
 *   EV wdigest.use_logon_credential（缺省 0）
 *   EV anon_access.restrict_anonymous（缺省 1）/
 *     .restrict_anonymous_sam（缺省 1）
 *   EV remote_registry.startup_type（缺省 4=DISABLED；仅 2/3/4 合法）
 *   EV autoplay.no_drive_type_autorun（缺省 255）
 *   EV smartscreen.enable_smartscreen（缺省 1）/
 *     .shell_smartscreen_level（缺省 "Block"）
 *   EV remote_assist.allow_unsolicited（缺省 0）/
 *     .allow_to_get_help（缺省 0）
 *   EV ps_logging.enable_module_logging（缺省 1）/
 *     .enable_script_block_logging（缺省 1）
 *   EV print_hardening.restrict_driver_install（缺省 1）/
 *     .no_warning_no_elevation_install（缺省 0）/
 *     .no_warning_no_elevation_update（缺省 0）
 *   EV firewall_logging.min_log_size_kb（缺省 4096）/
 *     .log_dropped（缺省 1）/
 *     .log_filename（缺省 C:\Windows\System32\LogFiles\Firewall\pfirewall.log）
 *   EV eventlog_retention.min_maxsize_kb（缺省 32768）/
 *     .min_retention_seconds（缺省 2592000=30 天）
 *   EV interactive_logon.require_legal_notice（缺省 1）/
 *     .legal_notice_caption（缺省 ""，空=只要求非空）/
 *     .legal_notice_text（缺省 ""，空=只要求非空）/
 *     .dont_display_last_username（缺省 1）/
 *     .disable_cad（缺省 0）
 */
#include "checks_win_d.h"
#include "checks_win_a.h"
#include "../../config.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../util.h"
#include "../../engine/winutil.h"
#include <time.h>
#include <unistd.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---------- 通用辅助（与 checks_win_a.c 同口径的小副本） ---------- */

/* deep49 A-P1-6: backup temp dir derived from a
 * validated absolute USERPROFILE, never parent TEMP,
 * never C:\Windows\Temp fallback. NULL = fail-closed. */
static char *win_backup_temp_dir49(void)
{
    const char *up = getenv("USERPROFILE");
    if (!up || !isalpha((unsigned char)up[0]) ||
        up[1] != ':' || up[2] != '\\' ||
        strpbrk(up, ";\"'\r\n\t") || strstr(up, ".."))
        return NULL;
    return str_fmt("%s\\AppData\\Local\\Temp", up);
}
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

static EngResult run_av(const char *const *argv)
{
    return eng_shell_argv((const char **)argv);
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

/* 排队 reg.exe add 写 REG_SZ */
static void q_reg_sz(struct txn *t, const char *key, const char *name, const char *data)
{
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v"; av[4] = name;
    av[5] = "/t"; av[6] = "REG_SZ"; av[7] = "/d"; av[8] = data;
    av[9] = "/f"; av[10] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
}

/* ---- scan 探测辅助 ---- */
static int win_d_is_windows(void)
{
    return eng_probe()->os == OS_WINDOWS;
}

static void win_d_unsupported(struct findings *out, const char *what)
{
    findings_add(out, F_UNSUPPORTED,
                 "非 Windows 宿主（%s 只在 Windows 上采集），本项不适用", what);
}

/* eh: whole-key reg cache for CIS sweep (147 rows share
 * Policies keys; was per-row reg.exe like Server du) */
struct cisd_key_cache { char *key; char *out; char *err; int rc; int truncated; };
static struct cisd_key_cache *g_cisd = NULL;
static int g_cisd_n = 0, g_cisd_cap = 0, g_cisd_on = 0;
static void cisd_cache_begin(void) { g_cisd_on = 1; }
static void cisd_cache_end(void)
{
    for (int i = 0; i < g_cisd_n; i++) {
        free(g_cisd[i].key); free(g_cisd[i].out); free(g_cisd[i].err);
    }
    free(g_cisd); g_cisd = NULL; g_cisd_n = g_cisd_cap = 0; g_cisd_on = 0;
}
static struct cisd_key_cache *cisd_lookup(const char *key)
{
    if (!g_cisd_on) return NULL;
    for (int i = 0; i < g_cisd_n; i++)
        if (strcasecmp(g_cisd[i].key, key) == 0) return &g_cisd[i];
    const char *av[4] = {"reg.exe", "query", key, NULL};
    EngResult r = run_av(av);
    if (g_cisd_n == g_cisd_cap) {
        g_cisd_cap = g_cisd_cap ? g_cisd_cap * 2 : 16;
        g_cisd = xrealloc(g_cisd, (size_t)g_cisd_cap * sizeof(*g_cisd));
    }
    struct cisd_key_cache *e = &g_cisd[g_cisd_n++];
    e->key = xstrdup(key); e->out = r.out; e->err = r.err;
    e->rc = r.rc; e->truncated = r.truncated;
    r.out = r.err = NULL; eng_result_free(&r);
    return e;
}
/* reg query 单值：解析 "名 / 类型 / 数据"。成功返回 0 并填 type/data。 */
static int reg_query_value(const char *key, const char *name,
                           char *type_out, size_t tsz,
                           char *data_out, size_t dsz)
{
    const char *av[7];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key;
    if (!name || !*name) {
        av[3] = "/ve"; av[4] = NULL; /* deep10 D-07 同类：默认值 /ve */
    } else {
        av[3] = "/v"; av[4] = name; av[5] = NULL;
    }
    struct cisd_key_cache *ce = (name && *name) ? cisd_lookup(key) : NULL;
    EngResult r;
    memset(&r, 0, sizeof(r));
    if (ce) {
        r.rc = ce->rc; r.out = ce->out; r.err = ce->err;
        r.truncated = ce->truncated;
    } else r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) {
        int cls = r.truncated ? -2
                              : win_reg_query_classify_key(r.rc, r.out, r.err, key);
        if (cls == -2)
            win_reg_error_note(key, name, r.truncated ? "输出截断" : "ACL/超时/采集失败");
        if (!ce) eng_result_free(&r);
        return cls == 0 ? -2 : cls;
    }
    int found = win_a_parse_reg_value(r.out, name, type_out, tsz,
                                      data_out, dsz);
    if (found == -2) win_reg_error_note(key, name, "值超长截断");
    if (!ce) eng_result_free(&r);
    return found;
}

static int reg_query_dword(const char *key, const char *name, long *out)
{
    char type[64], data[256];
    int qrc = reg_query_value(key, name, type, sizeof(type), data, sizeof(data));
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

/* 读 REG_SZ 值：成功返回 0 并填 data；缺失/类型不符返回 -1。 */
static int reg_query_sz(const char *key, const char *name, char *data_out, size_t dsz)
{
    char type[64];
    int qrc = reg_query_value(key, name, type, sizeof(type), data_out, dsz);
    if (qrc != 0) return qrc;
    if (strcasecmp(type, "REG_SZ") != 0 && strcasecmp(type, "REG_EXPAND_SZ") != 0) {
        win_reg_error_note(key, name, "类型非 REG_SZ");
        return -3;
    }
    return 0;
}

/* 期望整数：EV checks.<check_id>.expected_values.<key> 优先，
 * 其次 cfg_get_int(section, cfg_key, def)。EV 非数值时回落 cfg。
 * （与 win_a_expected_int 同语义，本文件内静态副本：win_a 的版本未导出。） */
static long win_d_expected_int(const char *check_id, const char *key,
                               const char *section, const char *cfg_key,
                               long def)
{
    const char *ev = profile_expected_value(check_id, key);
    if (ev && *ev) {
        char *end = NULL;
        long v = strtol(ev, &end, 10);
        if (end != ev) return v;
    }
    return cfg_get_int(section, cfg_key, def);
}

/* 期望字符串：EV 优先，其次 cfg_get(section, cfg_key)，否则缺省值。
 * 返回 malloc'd 串（调用方释放）。 */
static char *win_d_expected_str(const char *check_id, const char *key,
                                const char *section, const char *cfg_key,
                                const char *def)
{
    const char *ev = profile_expected_value(check_id, key);
    if (ev && *ev) return xstrdup(ev);
    const char *raw = cfg_get(section, cfg_key);
    if (raw && *raw) return xstrdup(raw);
    return xstrdup(def ? def : "");
}

/* ---------- 纯文本解析器（无系统接触；供 scan 与自检共用） ---------- */

int win_d_parse_reg_dword(const char *text, const char *name, long *out)
{
    return win_a_parse_reg_dword(text, name, out);
}

int win_d_parse_reg_sz(const char *text, const char *name, char *out, size_t sz)
{
    if (!text || !name || !out || sz == 0) return -1;
    out[0] = '\0';
    char type[64];
    if (win_a_parse_reg_value(text, name, type, sizeof(type), out, sz) != 0)
        return -1;
    if (strcasecmp(type, "REG_SZ") != 0 &&
        strcasecmp(type, "REG_EXPAND_SZ") != 0)
        return -1;
    return 0;
}

/* "KEY   : <数字> ..." 行取数字：如 STATE / START_TYPE 行。 */
static int sc_line_num(const char *line, const char *key, long *out)
{
    const char *hit = find_ci(line, key);
    if (!hit || hit != line) {
        /* 允许行首空白：先跳过空白再比对 */
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, key, strlen(key)) != 0) return -1;
        hit = p;
    }
    const char *colon = strchr(hit, ':');
    if (!colon) return -1;
    const char *q = colon + 1;
    while (*q == ' ' || *q == '\t') q++;
    char *end = NULL;
    long v = strtol(q, &end, 10);
    if (end == q) return -1;
    *out = v;
    return 0;
}

int win_d_parse_sc_status(const char *query_text, const char *qc_text,
                          struct win_d_service *out)
{
    if (!query_text || !qc_text || !out) return -1;
    long state = -1, start = -1;
    int n = 0;
    char **lines = split_lines(query_text, &n);
    for (int i = 0; i < n; i++)
        if (sc_line_num(lines[i], "STATE", &state) == 0) break;
    free_lines(lines, n);
    lines = split_lines(qc_text, &n);
    for (int i = 0; i < n; i++)
        if (sc_line_num(lines[i], "START_TYPE", &start) == 0) break;
    free_lines(lines, n);
    if (state < 0 || start < 0) return -1;
    out->running = (state == 4);
    out->start_type = (int)start;
    return 0;
}

const char *win_d_start_type_name(int start_type)
{
    switch (start_type) {
    case 2: return "auto";
    case 3: return "demand";
    case 4: return "disabled";
    default: return NULL;
    }
}

/* netsh 日志块内 "Key<多空格>Value" 行取值：key 后须有空白分隔。 */
static int fw_log_field(const char *line, const char *key, char *out, size_t sz)
{
    size_t klen = strlen(key);
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (strncasecmp(p, key, klen) != 0) return -1;
    const char *q = p + klen;
    if (*q != ' ' && *q != '\t') return -1;
    while (*q == ' ' || *q == '\t') q++;
    size_t len = strlen(q);
    while (len > 0 && (q[len - 1] == ' ' || q[len - 1] == '\t' || q[len - 1] == '\r'))
        len--;
    if (len >= sz) len = sz - 1;
    memcpy(out, q, len);
    out[len] = '\0';
    return 0;
}

static int fw_yesno(const char *s)
{
    if (!s) return -1;
    if (strcasecmp(s, "Yes") == 0) return 1;
    if (strcasecmp(s, "No") == 0) return 0;
    return -1;
}

int win_d_parse_fw_logging(const char *text, struct win_d_fw_log *out, int max_n)
{
    if (!text || !out || max_n <= 0) return -1;
    int count = 0;
    int cur = -1; /* 当前 profile 段下标 */
    int n = 0;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (!*t) continue;
        const char *prof = NULL;
        if (find_ci(t, "Domain Profile") == t) prof = "domain";
        else if (find_ci(t, "Private Profile") == t) prof = "private";
        else if (find_ci(t, "Public Profile") == t) prof = "public";
        if (prof) {
            if (count >= max_n) { cur = -1; continue; }
            cur = count++;
            memset(&out[cur], 0, sizeof(out[cur]));
            snprintf(out[cur].profile, sizeof(out[cur].profile), "%s", prof);
            out[cur].maxsize_kb = -1;
            out[cur].log_dropped = -1;
            out[cur].log_success = -1;
            continue;
        }
        if (cur < 0) continue;
        char buf[300];
        if (fw_log_field(t, "File Name", buf, sizeof(buf)) == 0) {
            size_t flen = strlen(buf);
            if (flen >= sizeof(out[cur].filename)) flen = sizeof(out[cur].filename) - 1;
            memcpy(out[cur].filename, buf, flen);
            out[cur].filename[flen] = '\0';
        } else if (fw_log_field(t, "Max File Size", buf, sizeof(buf)) == 0) {
            char *end = NULL;
            long v = strtol(buf, &end, 10);
            if (end != buf) out[cur].maxsize_kb = v;
        } else if (fw_log_field(t, "Log Dropped Packets", buf, sizeof(buf)) == 0) {
            out[cur].log_dropped = fw_yesno(buf);
        } else if (fw_log_field(t, "Log Successful Connections", buf, sizeof(buf)) == 0) {
            out[cur].log_success = fw_yesno(buf);
        }
    }
    free_lines(lines, n);
    return count;
}

/* ---------- 纯判定求值器 ---------- */

int win_d_eval_dword(long actual, int present, long expected)
{
    if (!present) return 2;
    return actual == expected ? 0 : 1;
}

int win_d_wdigest_eval(long v, int present)
{
    if (!present) return 2;
    return v == 1 ? 1 : (v == 0 ? 0 : 2);
}

int win_d_autoplay_eval(long v, int present)
{
    if (!present) return 1;
    return v == 255 ? 0 : 1;
}

int win_d_smartscreen_eval(long v, int present)
{
    if (!present) return 2;
    return v >= 1 ? 0 : 1;
}

int win_d_remote_assist_eval(long unsol, int has_unsol, long help, int has_help)
{
    if ((has_unsol && unsol == 1) || (has_help && help == 1)) return 1;
    if (!has_unsol || !has_help) return 2;
    return 0;
}

int win_d_ps_logging_eval(long mod, int has_mod, long sb, int has_sb)
{
    if ((has_mod && mod == 0) || (has_sb && sb == 0)) return 1;
    if (!has_mod || !has_sb) return 2;
    return 0;
}

/* deep10 D-28：Module Logging 还须 ModuleNames 下有值（如 * =*）
 * 才产生日志；只写 EnableModuleLogging 基本不记录。 */
int win_d_ps_module_names_eval(int has_names)
{
    return has_names ? 0 : 2;
}

int win_d_anon_eval(long ra, int has_ra, long sam, int has_sam,
                    long exp_ra, long exp_sam)
{
    if (!has_ra || !has_sam) return 1;
    if (ra < exp_ra || sam < exp_sam) return 1;
    return 0;
}

int win_d_remote_registry_eval(int running, int start_type)
{
    if (running || start_type != 4) return 1;
    return 0;
}

int win_d_print_policy_eval(long restrict_install, int has_restrict,
                            long no_install, int has_no_install,
                            long no_update, int has_no_update)
{
    if ((has_restrict && restrict_install != 1) ||
        (has_no_install && no_install != 0) ||
        (has_no_update && no_update != 0))
        return 1;
    if (!has_restrict || !has_no_install || !has_no_update) return 2;
    return 0;
}

int win_d_fw_log_eval(const struct win_d_fw_log *e, long min_kb)
{
    if (!e) return 2;
    if (e->filename[0] == '\0') return 1;
    if (e->maxsize_kb < 0 || e->maxsize_kb < min_kb) return 1;
    if (e->log_dropped != 1) return 1;
    if (e->log_success != 1) return 1; /* CIS 9.2.7/9.3.7 成功连接日志 */
    return 0;
}

int win_d_eventlog_eval(long maxsize_bytes, int has_max,
                        long retention, int has_ret,
                        long min_maxsize_kb, long min_retention_secs)
{
    if (!has_max || !has_ret) return 2;
    /* LLP64：MaxSize>=2GiB 经 (long) 变负，负值即超大，满足下限 */
    if (maxsize_bytes >= 0 && (long long)maxsize_bytes < (long long)min_maxsize_kb * 1024LL) return 1;
    /* deep10 D-29：Retention=0 是"随满覆盖"（Windows 默认、CIS 推荐
     * 配合足够 MaxSize），不是缺陷；0xffffffff 永不覆盖会使日志写满
     * 后停记，判 FAIL。LLP64 下 0xffffffff 经 (long) 转换可能为 -1，
     * 两形都认。 */
    if (retention == -1 || (unsigned long)retention == 0xFFFFFFFFUL)
        return 1;
    if (retention != 0 && retention < min_retention_secs) return 1;
    return 0;
}

int win_d_legal_notice_eval(const char *caption, const char *text,
                            int require_notice,
                            const char *exp_caption, const char *exp_text)
{
    if (!require_notice) return 0;
    /* deep10 D-30：要求声明但未给期望文本且系统未配置时，fix 无文本
     * 可写——判 WARN 待人工提供文本，不永久 FAIL。给了期望文本或
     * 系统已有文本时才按相等/非空判 FAIL。 */
    int have_exp = (exp_caption && *exp_caption) || (exp_text && *exp_text);
    if (!have_exp && (!caption || !*caption) && (!text || !*text))
        return 2;
    if (!have_exp && ((!caption || !*caption) != (!text || !*text)))
        return 2; /* half-config, no exp text: WARN not permanent FAIL */
    if (!caption || !*caption || !text || !*text) return 1;
    if (exp_caption && *exp_caption && strcmp(caption, exp_caption) != 0) return 1;
    if (exp_text && *exp_text && strcmp(text, exp_text) != 0) return 1;
    return 0;
}

/* ---------- 服务状态采集（sc.exe query + qc） ---------- */

/* 采集服务状态：rc==0 且两段解析成功返回 0；服务未安装
 * （明确 1060）返回 1；其余失败（ACL/超时/截断）返回 -1
 * 采集失败，不得当未安装假 PASS（dd）。 */
static int collect_service(const char *svc, struct win_d_service *out)
{
    const char *avq[4];
    avq[0] = "sc.exe"; avq[1] = "query"; avq[2] = svc; avq[3] = NULL;
    EngResult q = run_av(avq);
    if (q.rc != 0 || !q.out || q.truncated) {
        int missing = q.rc == 1060 ||
                      (q.out && find_ci(q.out, "1060")) ||
                      (q.err && find_ci(q.err, "1060"));
        eng_result_free(&q);
        return missing ? 1 : -1;
    }
    const char *avc[4];
    avc[0] = "sc.exe"; avc[1] = "qc"; avc[2] = svc; avc[3] = NULL;
    EngResult c = run_av(avc);
    if (c.rc != 0 || !c.out || c.truncated) {
        eng_result_free(&q);
        eng_result_free(&c);
        return -1;
    }
    int rc = win_d_parse_sc_status(q.out, c.out, out);
    eng_result_free(&q);
    eng_result_free(&c);
    return rc == 0 ? 0 : -1;
}

/* ================= 1. wdigest =================
 * HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest 下
 * UseLogonCredential：1=WDigest 缓存明文凭据（FAIL），0=关闭（PASS），
 * 缺失 → WARN（现代 Windows 默认关闭，无法断言 FAIL）。
 * fix：reg add 置 EV 期望值（缺省 0）。 */
#define WIN_D_REG_WDIGEST "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest"

static int scan_wdigest(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "WDigest 策略读取");
        return 0;
    }
    long expected = win_d_expected_int("wdigest", "use_logon_credential",
                                       "windows.lsa", "use_logon_credential", 0);
    long v = 0;
    int has = reg_query_dword(WIN_D_REG_WDIGEST, "UseLogonCredential", &v) == 0;
    int r = win_d_wdigest_eval(v, has);
    if (expected != 0) {
        /* EV 期望值非 0 属于异常配置（本项语义只认 0 为安全值），诚实告警 */
        findings_add(out, F_WARN,
                     "wdigest 期望值异常（use_logon_credential=%ld，安全值应为 0），"
                     "请检查 cp-win11 模板 EV", expected);
        return 0;
    }
    if (r == 0)
        findings_add(out, F_PASS, "WDigest 明文凭据缓存已关闭（UseLogonCredential=0）");
    else if (r == 1)
        findings_add(out, F_FAIL,
                     "WDigest 明文凭据缓存已启用（UseLogonCredential=1），"
                     "凭据以可逆形式缓存在内存中");
    else
        findings_add(out, F_WARN,
                     "UseLogonCredential 未显式设置（取系统默认，现代 Windows 默认关闭），"
                     "请人工确认 WDigest 是否已禁用");
    return 0;
}

static int fix_wdigest(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long expected = win_d_expected_int("wdigest", "use_logon_credential",
                                       "windows.lsa", "use_logon_credential", 0);
    if (expected != 0) return 1;
    long v = 0;
    if (reg_query_dword(WIN_D_REG_WDIGEST, "UseLogonCredential", &v) == 0 && v == 0)
        return 2;
    q_reg_dword(t, WIN_D_REG_WDIGEST, "UseLogonCredential", 0);
    return 0;
}

/* ================= 2. anon_access =================
 * HKLM\SYSTEM\CurrentControlSet\Control\Lsa 下 RestrictAnonymous /
 * RestrictAnonymousSAM：< EV 期望值（缺省均为 1）即 FAIL，缺失按系统默认
 * 0（放行）判 FAIL。fix：两键均写 EV 期望值。 */
#define WIN_D_REG_LSA "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa"

static int scan_anon_access(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "匿名访问策略读取");
        return 0;
    }
    long exp_ra = win_d_expected_int("anon_access", "restrict_anonymous",
                                     "windows.lsa", "restrict_anonymous", 1);
    long exp_sam = win_d_expected_int("anon_access", "restrict_anonymous_sam",
                                      "windows.lsa", "restrict_anonymous_sam", 1);
    long ra = 0, sam = 0;
    int has_ra = reg_query_dword(WIN_D_REG_LSA, "RestrictAnonymous", &ra) == 0;
    int has_sam = reg_query_dword(WIN_D_REG_LSA, "RestrictAnonymousSAM", &sam) == 0;
    if (win_d_anon_eval(ra, has_ra, sam, has_sam, exp_ra, exp_sam) == 0) {
        findings_add(out, F_PASS,
                     "匿名访问已限制（HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymous=%ld，HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymousSAM=%ld）",
                     ra, sam);
        return 0;
    }
    if (!has_ra)
        findings_add(out, F_FAIL,
                     "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymous 未设置 现值 缺失 目标 %ld（系统默认 0，匿名用户可枚举账户/共享）",
                     exp_ra);
    else if (ra < exp_ra)
        findings_add(out, F_FAIL,
                     "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymous 现值 %ld 目标 %ld，匿名访问未充分限制", ra, exp_ra);
    else
        findings_add(out, F_PASS, "RestrictAnonymous=%ld 已达期望 %ld", ra, exp_ra);
    if (!has_sam)
        findings_add(out, F_FAIL,
                     "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymousSAM 未设置 现值 缺失 目标 %ld（系统默认 0，匿名用户可枚举 SAM 账户）",
                     exp_sam);
    else if (sam < exp_sam)
        findings_add(out, F_FAIL,
                     "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymousSAM 现值 %ld 目标 %ld，匿名 SAM 枚举未充分限制",
                     sam, exp_sam);
    else
        findings_add(out, F_PASS, "RestrictAnonymousSAM=%ld 已达期望 %ld", sam, exp_sam);
    return 0;
}

static int fix_anon_access(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long exp_ra = win_d_expected_int("anon_access", "restrict_anonymous",
                                     "windows.lsa", "restrict_anonymous", 1);
    long exp_sam = win_d_expected_int("anon_access", "restrict_anonymous_sam",
                                      "windows.lsa", "restrict_anonymous_sam", 1);
    int queued = 0;
    long v = 0;
    /* deep12 B-P2-3：只抬升不弱化（=2 严于目标 1 不写回） */
    if (reg_query_dword(WIN_D_REG_LSA, "RestrictAnonymous", &v) != 0 || v < exp_ra) {
        q_reg_dword(t, WIN_D_REG_LSA, "RestrictAnonymous", exp_ra);
        queued = 1;
    }
    if (reg_query_dword(WIN_D_REG_LSA, "RestrictAnonymousSAM", &v) != 0 || v < exp_sam) {
        q_reg_dword(t, WIN_D_REG_LSA, "RestrictAnonymousSAM", exp_sam);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 3. remote_registry =================
 * 独立面：RemoteRegistry 服务状态（sc query）+ 启动类型（sc qc）。
 * 分工说明（见 coverage-review §3.2(a2)）：服务禁用面已在
 * win_dangerous_services 的 RemoteRegistry deny-list 内，本项只做独立面，
 * 不与 deny-list 重复判 FAIL——本项的 FAIL 只表示“该服务自身未停用”，
 * detail 中写明分工，同一服务、两个视角。
 * 运行中或启动类型不是 DISABLED(4) → FAIL；未安装 → PASS（等价于禁用）。
 * fix：运行中先 sc stop，再 sc config start= <EV 启动类型名>（缺省 disabled）。
 * EV startup_type 仅 2/3/4 合法，其他值 fail-closed 返回 1。 */
static int scan_remote_registry(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "RemoteRegistry 服务状态读取");
        return 0;
    }
    struct win_d_service svc;
    int rc = collect_service("RemoteRegistry", &svc);
    if (rc == 1) {
        findings_add(out, F_PASS,
                     "RemoteRegistry 服务未安装（等价于禁用；分工：服务禁用面另见 "
                     "win_dangerous_services 的 RemoteRegistry deny-list 条目）");
        return 0;
    }
    if (rc != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法采集 RemoteRegistry 服务状态（sc.exe query/qc 失败），"
                     "请人工确认该服务是否已停用");
        return 0;
    }
    if (win_d_remote_registry_eval(svc.running, svc.start_type) == 0)
        findings_add(out, F_PASS,
                     "RemoteRegistry 服务已停止且启动类型为 DISABLED"
                     "（分工：服务禁用面另见 win_dangerous_services 的 "
                     "RemoteRegistry deny-list 条目，本项只判服务自身状态）");
    else {
        if (svc.running)
            findings_add(out, F_FAIL, "RemoteRegistry 服务正在运行（远程注册表访问暴露）");
        if (svc.start_type != 4)
            findings_add(out, F_FAIL,
                         "RemoteRegistry 启动类型为 %d（期望 4=DISABLED），"
                         "重启后服务会再次可用", svc.start_type);
        findings_add(out, F_PASS,
                     "INFO 分工：本项只判 RemoteRegistry 服务自身状态与启动类型；"
                     "服务禁用面另见 win_dangerous_services 的 RemoteRegistry "
                     "deny-list 条目，同一服务、两个视角，不重复计分");
    }
    return 0;
}

static int fix_remote_registry(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long exp_start = win_d_expected_int("remote_registry", "startup_type",
                                        "windows.services",
                                        "remote_registry_startup_type", 4);
    const char *start_name = win_d_start_type_name((int)exp_start);
    if (!start_name) return 1; /* EV 非法：fail-closed，不猜测 */
    struct win_d_service svc;
    int rc = collect_service("RemoteRegistry", &svc);
    if (rc == 1) return 2; /* 未安装，无事可做 */
    if (rc != 0) return 1;
    int queued = 0;
    if (svc.running) {
        const char *av[4];
        av[0] = "sc.exe"; av[1] = "stop"; av[2] = "RemoteRegistry"; av[3] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
        queued = 1;
    }
    if (svc.start_type != (int)exp_start) {
        const char *av[6];
        av[0] = "sc.exe"; av[1] = "config"; av[2] = "RemoteRegistry";
        av[3] = "start="; av[4] = start_name; av[5] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 4. autoplay =================
 * HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer 下
 * NoDriveTypeAutoRun：255（0xFF，全部驱动器禁用自动播放）→ PASS；
 * 其他值 → FAIL；缺失 → FAIL（系统默认放行）。
 * fix：写 EV 期望值（缺省 255）。 */
#define WIN_D_REG_EXPLORER_POLICY "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"

static int scan_autoplay(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "自动播放策略读取");
        return 0;
    }
    long expected = win_d_expected_int("autoplay", "no_drive_type_autorun",
                                       "windows.explorer",
                                       "no_drive_type_autorun", 255);
    long v = 0;
    int has = reg_query_dword(WIN_D_REG_EXPLORER_POLICY, "NoDriveTypeAutoRun", &v) == 0;
    if (win_d_autoplay_eval(v, has) == 0 && v == expected)
        findings_add(out, F_PASS,
                     "自动播放已全部禁用（NoDriveTypeAutoRun=%ld）", v);
    else if (!has)
        findings_add(out, F_FAIL,
                     "NoDriveTypeAutoRun 未设置（系统默认放行自动播放，"
                     "期望 %ld=全部禁用）", expected);
    else if (v != expected)
        findings_add(out, F_FAIL,
                     "NoDriveTypeAutoRun=%ld（期望 %ld=全部禁用自动播放），"
                     "部分驱动器仍会自动播放", v, expected);
    else
        findings_add(out, F_PASS,
                     "自动播放已全部禁用（NoDriveTypeAutoRun=%ld）", v);
    return 0;
}

static int fix_autoplay(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long expected = win_d_expected_int("autoplay", "no_drive_type_autorun",
                                       "windows.explorer",
                                       "no_drive_type_autorun", 255);
    long v = 0;
    if (reg_query_dword(WIN_D_REG_EXPLORER_POLICY, "NoDriveTypeAutoRun", &v) == 0 &&
        v == expected)
        return 2;
    q_reg_dword(t, WIN_D_REG_EXPLORER_POLICY, "NoDriveTypeAutoRun", expected);
    return 0;
}

/* ================= 5. smartscreen =================
 * 系统级 SmartScreen（注意与 win_browser_policies 的分工：后者只查浏览器
 * 自身的 SmartScreen/下载策略键，不含系统级键）：
 * HKLM\SOFTWARE\Policies\Microsoft\Windows\System 下 EnableSmartScreen
 * （>=1 开启，0 关闭，缺失 → WARN：策略键未托管，功能默认开启但未强制）；
 * HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer 下
 * ShellSmartScreenLevel（REG_SZ，期望 "Block"，缺失/非 Block → WARN）。
 * fix：写 EnableSmartScreen=EV（缺省 1）与 ShellSmartScreenLevel=EV（缺省 Block）。 */
#define WIN_D_REG_SMARTSCREEN "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System"
/* deep10 D-06：ShellSmartScreenLevel 策略值与 EnableSmartScreen 同在
 * Policies\\Microsoft\\Windows\\System；Explorer 键只是用户设置面。 */
#define WIN_D_REG_SHELL WIN_D_REG_SMARTSCREEN

static int scan_smartscreen(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "系统级 SmartScreen 策略读取");
        return 0;
    }
    long v = 0;
    int has = reg_query_dword(WIN_D_REG_SMARTSCREEN, "EnableSmartScreen", &v) == 0;
    int r = win_d_smartscreen_eval(v, has);
    if (r == 0)
        findings_add(out, F_PASS, "系统级 SmartScreen 已启用（EnableSmartScreen=%ld）", v);
    else if (r == 1)
        findings_add(out, F_FAIL,
                     "系统级 SmartScreen 已关闭（EnableSmartScreen=0）"
                     "（分工：win_browser_policies 只查浏览器自身策略键，不含本系统级键）");
    else
        findings_add(out, F_WARN,
                     "EnableSmartScreen 未通过组策略显式设置（功能默认开启但未强制），"
                     "请人工确认系统级 SmartScreen 是否启用");
    char level[64];
    char *exp_level = win_d_expected_str("smartscreen", "shell_smartscreen_level",
                                         "windows.smartscreen",
                                         "shell_smartscreen_level", "Block");
    if (reg_query_sz(WIN_D_REG_SHELL, "ShellSmartScreenLevel", level, sizeof(level)) != 0)
        findings_add(out, F_WARN,
                     "ShellSmartScreenLevel 未显式设置（期望 \"%s\"），请人工确认",
                     exp_level);
    else if (strcasecmp(level, exp_level) == 0)
        findings_add(out, F_PASS, "ShellSmartScreenLevel=%s", level);
    else
        findings_add(out, F_WARN,
                     "ShellSmartScreenLevel=%s（期望 \"%s\"），未达最严拦截级别",
                     level, exp_level);
    free(exp_level);
    return 0;
}

static int fix_smartscreen(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long expected = win_d_expected_int("smartscreen", "enable_smartscreen",
                                       "windows.smartscreen",
                                       "enable_smartscreen", 1);
    char *exp_level = win_d_expected_str("smartscreen", "shell_smartscreen_level",
                                         "windows.smartscreen",
                                         "shell_smartscreen_level", "Block");
    int queued = 0;
    long v = 0;
    if (reg_query_dword(WIN_D_REG_SMARTSCREEN, "EnableSmartScreen", &v) != 0 ||
        v < expected) {
        q_reg_dword(t, WIN_D_REG_SMARTSCREEN, "EnableSmartScreen", expected);
        queued = 1;
    }
    char level[64];
    if (reg_query_sz(WIN_D_REG_SHELL, "ShellSmartScreenLevel", level, sizeof(level)) != 0 ||
        strcasecmp(level, exp_level) != 0) {
        q_reg_sz(t, WIN_D_REG_SHELL, "ShellSmartScreenLevel", exp_level);
        queued = 1;
    }
    free(exp_level);
    return queued ? 0 : 2;
}

/* ================= 6. remote_assist =================
 * HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services 下
 * fAllowUnsolicited（未经请求的远程协助）与 fAllowToGetHelp（远程协助）：
 * 任一为 1 → FAIL；任一缺失 → WARN；均为 0 → PASS。
 * fix：两键均写 EV 期望值（缺省均为 0）。 */
#define WIN_D_REG_TERMINAL "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services"

static int scan_remote_assist(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "远程协助策略读取");
        return 0;
    }
    long unsol = 0, help = 0;
    int has_unsol = reg_query_dword(WIN_D_REG_TERMINAL, "fAllowUnsolicited", &unsol) == 0;
    int has_help = reg_query_dword(WIN_D_REG_TERMINAL, "fAllowToGetHelp", &help) == 0;
    int r = win_d_remote_assist_eval(unsol, has_unsol, help, has_help);
    if (r == 0)
        findings_add(out, F_PASS, "远程协助已关闭（fAllowUnsolicited=0，fAllowToGetHelp=0）");
    else {
        if (has_unsol && unsol == 1)
            findings_add(out, F_FAIL, "未经请求的远程协助已开启（fAllowUnsolicited=1）");
        else if (!has_unsol)
            findings_add(out, F_WARN, "fAllowUnsolicited 未显式设置，请人工确认是否允许未经请求的远程协助");
        else
            findings_add(out, F_PASS, "未经请求的远程协助已关闭（fAllowUnsolicited=0）");
        if (has_help && help == 1)
            findings_add(out, F_FAIL, "远程协助已开启（fAllowToGetHelp=1）");
        else if (!has_help)
            findings_add(out, F_WARN, "fAllowToGetHelp 未显式设置，请人工确认远程协助是否开启");
        else
            findings_add(out, F_PASS, "远程协助已关闭（fAllowToGetHelp=0）");
    }
    return 0;
}

static int fix_remote_assist(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long exp_unsol = win_d_expected_int("remote_assist", "allow_unsolicited",
                                        "windows.remote", "allow_unsolicited", 0);
    long exp_help = win_d_expected_int("remote_assist", "allow_to_get_help",
                                       "windows.remote", "allow_to_get_help", 0);
    int queued = 0;
    long v = 0;
    if (reg_query_dword(WIN_D_REG_TERMINAL, "fAllowUnsolicited", &v) != 0 ||
        v != exp_unsol) {
        q_reg_dword(t, WIN_D_REG_TERMINAL, "fAllowUnsolicited", exp_unsol);
        queued = 1;
    }
    if (reg_query_dword(WIN_D_REG_TERMINAL, "fAllowToGetHelp", &v) != 0 ||
        v != exp_help) {
        q_reg_dword(t, WIN_D_REG_TERMINAL, "fAllowToGetHelp", exp_help);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 7. ps_logging =================
 * HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging 下
 * EnableModuleLogging 与 ...\ScriptBlockLogging 下 EnableScriptBlockLogging：
 * 任一为 0 → FAIL；任一缺失 → WARN；均为 1 → PASS。
 * fix：两键均写 EV 期望值（缺省均为 1）。只开日志，不改执行策略。 */
#define WIN_D_REG_PS_MODULE "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging"
#define WIN_D_REG_PS_SCRIPT "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging"

/* dd：ModuleNames 须有名为 * 且数据为 * 的值才算全模块
 * 日志已配置；空键的 (Default) REG_SZ (value not set)
 * 与无关单值都不算。 */
static int ps_module_names_ok(void)
{
    const char *av[4];
    av[0] = "reg.exe"; av[1] = "query";
    av[2] = WIN_D_REG_PS_MODULE "\\ModuleNames"; av[3] = NULL;
    EngResult rr = run_av(av);
    int ok = 0;
    if (rr.rc == 0 && rr.out && !rr.truncated) {
        int n = 0;
        char **lines = split_lines(rr.out, &n);
        for (int i = 0; i < n && !ok; i++) {
            char nm[256], ty[64], dt[256];
            if (win_parse_reg_value_line(lines[i], nm, sizeof(nm),
                                         ty, sizeof(ty), dt,
                                         sizeof(dt)) == 0 &&
                strcmp(nm, "*") == 0 && strcmp(dt, "*") == 0)
                ok = 1;
        }
        free_lines(lines, n);
    }
    eng_result_free(&rr);
    return ok;
}

static int scan_ps_logging(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "PowerShell 日志策略读取");
        return 0;
    }
    long mod = 0, sb = 0;
    int has_mod = reg_query_dword(WIN_D_REG_PS_MODULE, "EnableModuleLogging", &mod) == 0;
    int has_sb = reg_query_dword(WIN_D_REG_PS_SCRIPT, "EnableScriptBlockLogging", &sb) == 0;
    /* ModuleNames 子键下须有值（通常 * = *）才真正记录模块（D-28） */
    int has_names = ps_module_names_ok();
    int r = win_d_ps_logging_eval(mod, has_mod, sb, has_sb);
    if (r == 0)
        findings_add(out, F_PASS,
                     "PowerShell 模块日志与脚本块日志均已启用"
                     "（EnableModuleLogging=1，EnableScriptBlockLogging=1）");
    else {
        if (has_mod && mod == 0)
            findings_add(out, F_FAIL, "PowerShell 模块日志未启用（EnableModuleLogging=0）");
        else if (!has_mod)
            findings_add(out, F_WARN, "EnableModuleLogging 未显式设置（模块日志默认关闭），请人工确认");
        else
            findings_add(out, F_PASS, "PowerShell 模块日志已启用（EnableModuleLogging=1）");
        if (has_sb && sb == 0)
            findings_add(out, F_FAIL, "PowerShell 脚本块日志未启用（EnableScriptBlockLogging=0）");
        else if (!has_sb)
            findings_add(out, F_WARN, "EnableScriptBlockLogging 未显式设置（脚本块日志默认关闭），请人工确认");
        else
            findings_add(out, F_PASS, "PowerShell 脚本块日志已启用（EnableScriptBlockLogging=1）");
    }
    if (has_names)
        findings_add(out, F_PASS, "PowerShell 模块日志 ModuleNames 已配置");
    else
        findings_add(out, F_WARN,
                     "ModuleLogging\\ModuleNames 未配置（只开 EnableModuleLogging "
                     "基本不产生模块日志），应写入 * = *");
    return 0;
}

static int fix_ps_logging(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long exp_mod = win_d_expected_int("ps_logging", "enable_module_logging",
                                      "windows.powershell",
                                      "enable_module_logging", 1);
    long exp_sb = win_d_expected_int("ps_logging", "enable_script_block_logging",
                                     "windows.powershell",
                                     "enable_script_block_logging", 1);
    int queued = 0;
    long v = 0;
    if (reg_query_dword(WIN_D_REG_PS_MODULE, "EnableModuleLogging", &v) != 0 ||
        v != exp_mod) {
        q_reg_dword(t, WIN_D_REG_PS_MODULE, "EnableModuleLogging", exp_mod);
        queued = 1;
    }
    if (reg_query_dword(WIN_D_REG_PS_SCRIPT, "EnableScriptBlockLogging", &v) != 0 ||
        v != exp_sb) {
        q_reg_dword(t, WIN_D_REG_PS_SCRIPT, "EnableScriptBlockLogging", exp_sb);
        queued = 1;
    }
    /* ModuleNames：缺失时写 * = *（记录全部模块，D-28） */
    if (!ps_module_names_ok()) {
        q_reg_sz(t, WIN_D_REG_PS_MODULE "\\ModuleNames", "*", "*");
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 8. print_hardening =================
 * PrintNightmare 相关：Spooler 服务状态（sc query/qc）+ PointAndPrint 策略键
 * HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint 下
 * RestrictDriverInstallationToAdministrators（期望 1）、
 * NoWarningNoElevationOnInstall（期望 0）、NoWarningNoElevationOnUpdate（期望 0）。
 * 策略键不符 → FAIL，缺失 → WARN。
 * Spooler 运行中只 WARN（打印可能是场景必需服务；停服务须场景确认，
 * 本项修复绝不擅自停服务）。fix 只写三个策略键。 */
#define WIN_D_REG_POINTPRINT "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint"

static int scan_print_hardening(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "打印加固策略读取");
        return 0;
    }
    struct win_d_service svc;
    int rc = collect_service("Spooler", &svc);
    if (rc == 1)
        findings_add(out, F_PASS, "Print Spooler 服务未安装（无打印攻击面）");
    else if (rc != 0)
        findings_add(out, F_UNSUPPORTED,
                     "无法采集 Print Spooler 服务状态（sc.exe query/qc 失败），"
                     "请人工确认打印服务状态");
    else if (svc.running)
        findings_add(out, F_WARN,
                     "Print Spooler 服务正在运行：如场景不需要打印，请人工确认后停用；"
                     "本项修复不自动停服务（停服务须场景确认）");
    else
        findings_add(out, F_PASS, "Print Spooler 服务已停止");
    long ri = 0, ni = 0, nu = 0;
    int has_ri = reg_query_dword(WIN_D_REG_POINTPRINT,
                                 "RestrictDriverInstallationToAdministrators", &ri) == 0;
    int has_ni = reg_query_dword(WIN_D_REG_POINTPRINT,
                                 "NoWarningNoElevationOnInstall", &ni) == 0;
    int has_nu = reg_query_dword(WIN_D_REG_POINTPRINT,
                                 "NoWarningNoElevationOnUpdate", &nu) == 0;
    int r = win_d_print_policy_eval(ri, has_ri, ni, has_ni, nu, has_nu);
    if (r == 0)
        findings_add(out, F_PASS,
                     "PointAndPrint 已加固（RestrictDriverInstallationToAdministrators=1，"
                     "NoWarningNoElevationOnInstall=0，NoWarningNoElevationOnUpdate=0）");
    else {
        if (has_ri && ri != 1)
            findings_add(out, F_FAIL,
                         "RestrictDriverInstallationToAdministrators=%ld（期望 1），"
                         "非管理员可安装打印驱动", ri);
        else if (!has_ri)
            findings_add(out, F_WARN,
                         "RestrictDriverInstallationToAdministrators 未显式设置，"
                         "请人工确认驱动安装是否仅限管理员");
        else
            findings_add(out, F_PASS,
                         "RestrictDriverInstallationToAdministrators=1（驱动安装仅限管理员）");
        if (has_ni && ni != 0)
            findings_add(out, F_FAIL,
                         "NoWarningNoElevationOnInstall=%ld（期望 0），"
                         "安装打印机时不提示提权", ni);
        else if (!has_ni)
            findings_add(out, F_WARN,
                         "NoWarningNoElevationOnInstall 未显式设置，请人工确认");
        else
            findings_add(out, F_PASS, "NoWarningNoElevationOnInstall=0");
        if (has_nu && nu != 0)
            findings_add(out, F_FAIL,
                         "NoWarningNoElevationOnUpdate=%ld（期望 0），"
                         "更新打印机时不提示提权", nu);
        else if (!has_nu)
            findings_add(out, F_WARN,
                         "NoWarningNoElevationOnUpdate 未显式设置，请人工确认");
        else
            findings_add(out, F_PASS, "NoWarningNoElevationOnUpdate=0");
    }
    return 0;
}

static int fix_print_hardening(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    /* 只修策略键，绝不停 Spooler 服务（停服务须场景确认）。 */
    long exp_ri = win_d_expected_int("print_hardening", "restrict_driver_install",
                                     "windows.print", "restrict_driver_install", 1);
    long exp_ni = win_d_expected_int("print_hardening",
                                     "no_warning_no_elevation_install",
                                     "windows.print",
                                     "no_warning_no_elevation_install", 0);
    long exp_nu = win_d_expected_int("print_hardening",
                                     "no_warning_no_elevation_update",
                                     "windows.print",
                                     "no_warning_no_elevation_update", 0);
    int queued = 0;
    long v = 0;
    if (reg_query_dword(WIN_D_REG_POINTPRINT,
                        "RestrictDriverInstallationToAdministrators", &v) != 0 ||
        v != exp_ri) {
        q_reg_dword(t, WIN_D_REG_POINTPRINT,
                    "RestrictDriverInstallationToAdministrators", exp_ri);
        queued = 1;
    }
    if (reg_query_dword(WIN_D_REG_POINTPRINT,
                        "NoWarningNoElevationOnInstall", &v) != 0 || v != exp_ni) {
        q_reg_dword(t, WIN_D_REG_POINTPRINT, "NoWarningNoElevationOnInstall", exp_ni);
        queued = 1;
    }
    if (reg_query_dword(WIN_D_REG_POINTPRINT,
                        "NoWarningNoElevationOnUpdate", &v) != 0 || v != exp_nu) {
        q_reg_dword(t, WIN_D_REG_POINTPRINT, "NoWarningNoElevationOnUpdate", exp_nu);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 9. firewall_logging =================
 * 防火墙日志配置（注意与 win_firewall_profiles 的分工：后者只查三 profile
 * 开关，不含日志面）：netsh advfirewall show allprofiles logging，
 * 逐 profile 判定日志路径非空、MaxFileSize >= EV（缺省 4096 KB）、
 * LogDroppedPackets=Yes。LogSuccessfulConnections 只展示，不判 FAIL。
 * fix：单条 netsh advfirewall set allprofiles logging（路径/大小/丢包记录），
 * 只改日志配置，不改任何放行规则。 */
static int collect_fw_logging(struct win_d_fw_log *out, int max_n, int *n_out)
{
    const char *av[6];
    av[0] = "netsh.exe"; av[1] = "advfirewall"; av[2] = "show";
    av[3] = "allprofiles"; av[4] = "logging"; av[5] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    int n = win_d_parse_fw_logging(r.out, out, max_n);
    eng_result_free(&r);
    if (n < 0) return -1;
    if (n_out) *n_out = n;
    return 0;
}

static int scan_firewall_logging(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "防火墙日志配置读取");
        return 0;
    }
    long min_kb = win_d_expected_int("firewall_logging", "min_log_size_kb",
                                     "windows.firewall", "min_log_size_kb", 4096);
    struct win_d_fw_log logs[3];
    int n = 0;
    if (collect_fw_logging(logs, 3, &n) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法读取防火墙日志配置（netsh advfirewall 执行失败），"
                     "请人工确认三 profile 日志是否启用");
        return 0;
    }
    if (n == 0) {
        findings_add(out, F_UNSUPPORTED,
                     "netsh 输出中未解析到任何 profile 日志段，"
                     "请人工确认防火墙日志配置");
        return 0;
    }
    static const char *const want_profiles[3] = {"domain", "private", "public"};
    for (int i = 0; i < 3; i++) {
        const struct win_d_fw_log *e = NULL;
        for (int j = 0; j < n; j++)
            if (strcmp(logs[j].profile, want_profiles[i]) == 0) e = &logs[j];
        if (!e) {
            findings_add(out, F_WARN, "防火墙 %s profile 日志段未解析到，请人工确认",
                         want_profiles[i]);
            continue;
        }
        if (win_d_fw_log_eval(e, min_kb) == 0)
            findings_add(out, F_PASS,
                         "防火墙 %s profile 日志已配置（路径 %s，最大 %ld KB，"
                         "丢包记录开启）", e->profile, e->filename, e->maxsize_kb);
        else {
            if (e->filename[0] == '\0')
                findings_add(out, F_FAIL, "防火墙 %s profile 未配置日志路径",
                             e->profile);
            if (e->maxsize_kb < 0)
                findings_add(out, F_FAIL, "防火墙 %s profile 日志最大尺寸未知",
                             e->profile);
            else if (e->maxsize_kb < min_kb)
                findings_add(out, F_FAIL,
                             "防火墙 %s profile 日志最大尺寸 %ld KB 小于期望 %ld KB",
                             e->profile, e->maxsize_kb, min_kb);
            if (e->log_dropped != 1)
                findings_add(out, F_FAIL,
                             "防火墙 %s profile 未记录丢包（LogDroppedPackets 非 Yes）",
                             e->profile);
            if (e->log_success != 1)
                findings_add(out, F_FAIL,
                             "防火墙 %s profile 未记录成功连接（CIS 9.2.7/9.3.7）",
                             e->profile);
        }
        if (e->log_success == 1)
            findings_add(out, F_PASS,
                         "INFO：防火墙 %s profile 同时记录成功连接", e->profile);
    }
    findings_add(out, F_PASS,
                 "INFO 分工：本项只查防火墙日志配置；三 profile 开关另见 "
                 "win_firewall_profiles");
    return 0;
}

static int fix_firewall_logging(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long min_kb = win_d_expected_int("firewall_logging", "min_log_size_kb",
                                     "windows.firewall", "min_log_size_kb", 4096);
    long log_dropped = win_d_expected_int("firewall_logging", "log_dropped",
                                          "windows.firewall", "log_dropped", 1);
    char *filename = win_d_expected_str("firewall_logging", "log_filename",
                                        "windows.firewall", "log_filename",
                                        "");
    if (!filename[0]) {
        free(filename);
#ifdef _WIN32
        char root[512];
        if (win_verified_system_root(root, sizeof(root)) == 0)
            filename = str_fmt("%s\\System32\\LogFiles\\Firewall\\pfirewall.log",
                               root);
        else
            filename = xstrdup("%SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log");
#else
        filename = xstrdup("%SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log");
#endif
    }
    struct win_d_fw_log logs[3];
    int n = 0;
    if (collect_fw_logging(logs, 3, &n) != 0) {
        free(filename);
        return 1;
    }
    int bad = 0;
    for (int i = 0; i < n; i++) {
        if (win_d_fw_log_eval(&logs[i], min_kb) != 0) bad = 1;
        if (log_dropped == 1 && logs[i].log_dropped != 1) bad = 1;
        if (log_dropped == 0 && logs[i].log_dropped != 0) bad = 1;
    }
    if (n == 0) bad = 1;
    if (!bad) {
        free(filename);
        return 2;
    }
    char *kb = str_fmt("%ld", min_kb);
    const char *av[14];
    av[0] = "netsh.exe"; av[1] = "advfirewall"; av[2] = "set";
    av[3] = "allprofiles"; av[4] = "logging"; av[5] = "filename";
    av[6] = filename; av[7] = "maxfilesize"; av[8] = kb;
    av[9] = "droppedconnections"; av[10] = log_dropped == 1 ? "enable" : "disable";
    av[11] = "allowedconnections"; av[12] = "enable"; /* CIS 9.2.7/9.3.7 */
    av[13] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
    free(kb);
    free(filename);
    return 0;
}

/* ================= 10. eventlog_retention =================
 * 事件日志保留策略/最大尺寸（注意与 win_eventlog_cleared 的分工：后者只查
 * 日志是否被清空，不查保留策略/大小）：逐日志（Application/System/Security）
 * 读 HKLM\SYSTEM\CurrentControlSet\Services\EventLog\<log> 下 MaxSize（字节）
 * 与 Retention（秒；0=随满覆盖，0xFFFFFFFF=永不覆盖）。
 * MaxSize < EV（缺省 32768 KB）或 Retention 为 0 / < EV（缺省 2592000 秒=30 天）
 * → FAIL；任一缺失 → WARN。fix：MaxSize 写 EV 下限字节数，
 * Retention 写 0xffffffff（永不覆盖）。 */
#define WIN_D_REG_EVENTLOG "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog"

static const char *const WIN_D_EVENT_LOGS[3] = {
    "Application", "System", "Security"
};

static int scan_eventlog_retention(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "事件日志保留策略读取");
        return 0;
    }
    long min_kb = win_d_expected_int("eventlog_retention", "min_maxsize_kb",
                                     "windows.eventlog", "min_maxsize_kb", 32768);
    long min_secs = win_d_expected_int("eventlog_retention", "min_retention_seconds",
                                       "windows.eventlog", "min_retention_seconds",
                                       2592000);
    for (int i = 0; i < 3; i++) {
        char *key = str_fmt("%s\\%s", WIN_D_REG_EVENTLOG, WIN_D_EVENT_LOGS[i]);
        long maxsize = 0, retention = 0;
        int has_max = reg_query_dword(key, "MaxSize", &maxsize) == 0;
        int has_ret = reg_query_dword(key, "Retention", &retention) == 0;
        int r = win_d_eventlog_eval(maxsize, has_max, retention, has_ret,
                                    min_kb, min_secs);
        if (r == 0)
            findings_add(out, F_PASS,
                         "%s 日志保留策略达标（MaxSize=%ld KB，Retention=%s）",
                         WIN_D_EVENT_LOGS[i], maxsize / 1024,
                         retention == 0 ? "随满覆盖" : "满足下限");
        else if (r == 1) {
            if (has_max && maxsize >= 0 && (long long)maxsize < (long long)min_kb * 1024LL)
                findings_add(out, F_FAIL,
                             "%s 日志 MaxSize=%ld KB 小于期望 %ld KB（证据易轮转丢失）",
                             WIN_D_EVENT_LOGS[i], maxsize / 1024, min_kb);
            if (has_ret && (retention == -1 ||
                            (unsigned long)retention == 0xFFFFFFFFUL))
                findings_add(out, F_FAIL,
                             "%s 日志 Retention=0xffffffff（永不覆盖，"
                             "日志写满后停止记录新事件）",
                             WIN_D_EVENT_LOGS[i]);
            else if (has_ret && retention != 0 && retention < min_secs)
                findings_add(out, F_FAIL,
                             "%s 日志 Retention=%ld 秒小于期望 %ld 秒",
                             WIN_D_EVENT_LOGS[i], retention, min_secs);
        } else
            findings_add(out, F_WARN,
                         "%s 日志 MaxSize/Retention 未显式设置，请人工确认保留策略",
                         WIN_D_EVENT_LOGS[i]);
        free(key);
    }
    findings_add(out, F_PASS,
                 "INFO 分工：本项只查保留策略与最大尺寸；日志是否被清空另见 "
                 "win_eventlog_cleared");
    return 0;
}

static int fix_eventlog_retention(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long min_kb = win_d_expected_int("eventlog_retention", "min_maxsize_kb",
                                     "windows.eventlog", "min_maxsize_kb", 32768);
    long min_secs = win_d_expected_int("eventlog_retention", "min_retention_seconds",
                                       "windows.eventlog", "min_retention_seconds",
                                       2592000);
    int queued = 0;
    for (int i = 0; i < 3; i++) {
        char *key = str_fmt("%s\\%s", WIN_D_REG_EVENTLOG, WIN_D_EVENT_LOGS[i]);
        long maxsize = 0, retention = 0;
        int has_max = reg_query_dword(key, "MaxSize", &maxsize) == 0;
        int has_ret = reg_query_dword(key, "Retention", &retention) == 0;
        if (!has_max || !has_ret) {
            free(key);
            return 1; /* 读不到当前值：fail-closed，不盲目写 */
        }
        if (win_d_eventlog_eval(maxsize, has_max, retention, has_ret,
                                min_kb, min_secs) != 0) {
            if (maxsize >= 0 && (long long)maxsize < (long long)min_kb * 1024LL) {
                long want = min_kb > 2097151L ? 2147482624L : min_kb * 1024L;
                q_reg_dword(t, key, "MaxSize", want);
                queued = 1;
            }
            /* 写有限保留秒数，绝不写 0xffffffff 永不覆盖（D-29） */
            if (retention == -1 ||
                (unsigned long)retention == 0xFFFFFFFFUL ||
                (retention != 0 && retention < min_secs)) {
                q_reg_dword(t, key, "Retention", min_secs);
                queued = 1;
            }
        }
        free(key);
    }
    return queued ? 0 : 2;
}

/* ================= 11. interactive_logon =================
 * 交互式登录策略（注意与 win_audit_policy 的分工：后者内的 Logon 是审核
 * 子类别，不是本项的交互式登录策略）：
 * HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System 下
 * legalnoticecaption / legalnoticetext（REG_SZ，EV 要求时须非空；EV 给出
 * 精确文本时须相等）、DontDisplayLastUserName（期望 1，缺失按默认 0 判 FAIL）、
 * DisableCAD（期望 0=要求 Ctrl+Alt+Del，缺失按系统默认 0 判 PASS）。
 * fix：写 DontDisplayLastUserName 与 DisableCAD；法律声明文本只在 EV 给出
 * 非空期望文本时才写（绝不凭空编造声明文本；未给出时只修两 DWORD，
 * 声明文本留待人工填写）。 */
#define WIN_D_REG_LOGON "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"

static int scan_interactive_logon(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "交互式登录策略读取");
        return 0;
    }
    long require = win_d_expected_int("interactive_logon", "require_legal_notice",
                                      "windows.logon", "require_legal_notice", 1);
    char *exp_caption = win_d_expected_str("interactive_logon",
                                           "legal_notice_caption",
                                           "windows.logon",
                                           "legal_notice_caption", "");
    char *exp_text = win_d_expected_str("interactive_logon",
                                        "legal_notice_text",
                                        "windows.logon",
                                        "legal_notice_text", "");
    long ddl = 0, cad = 0;
    int has_ddl = reg_query_dword(WIN_D_REG_LOGON, "DontDisplayLastUserName", &ddl) == 0;
    int has_cad = reg_query_dword(WIN_D_REG_LOGON, "DisableCAD", &cad) == 0;
    char caption[512], text[1024];
    int has_caption = reg_query_sz(WIN_D_REG_LOGON, "legalnoticecaption",
                                   caption, sizeof(caption)) == 0;
    int has_text = reg_query_sz(WIN_D_REG_LOGON, "legalnoticetext",
                                text, sizeof(text)) == 0;
    const char *cap = has_caption ? caption : "";
    const char *txt = has_text ? text : "";
    int r = win_d_legal_notice_eval(cap, txt, require != 0, exp_caption, exp_text);
    if (r == 0)
        findings_add(out, F_PASS, "登录法律声明已配置");
    else if (r == 2)
        findings_add(out, F_WARN,
                     "登录法律声明未配置且未提供期望文本"
                     "（legal_notice_caption/text 为空），工具无法代写，"
                     "请人工填写或在场景中声明文本");
    else
        findings_add(out, F_FAIL,
                     "登录法律声明未配置或与期望文本不符"
                     "（legalnoticecaption/legalnoticetext，期望非空）");
    long exp_ddl = win_d_expected_int("interactive_logon",
                                      "dont_display_last_username",
                                      "windows.logon",
                                      "dont_display_last_username", 1);
    if (win_d_eval_dword(ddl, has_ddl, exp_ddl) == 0)
        findings_add(out, F_PASS,
                     "登录不显示上次用户名（DontDisplayLastUserName=%ld）", ddl);
    else if (!has_ddl)
        findings_add(out, F_FAIL,
                     "DontDisplayLastUserName 未设置（系统默认 0，登录界面显示上次用户名）");
    else
        findings_add(out, F_FAIL,
                     "DontDisplayLastUserName=%ld（期望 %ld），登录界面显示上次用户名",
                     ddl, exp_ddl);
    long exp_cad = win_d_expected_int("interactive_logon", "disable_cad",
                                      "windows.logon", "disable_cad", 0);
    if (win_d_eval_dword(cad, has_cad, exp_cad) == 0)
        findings_add(out, F_PASS,
                     "登录要求 Ctrl+Alt+Del（DisableCAD=%ld）", cad);
    else if (!has_cad)
        /* deep10 D-31（疑似）：Win11 客户端默认通常不要求 CAD，
         * 缺失不能按默认 0 判 PASS，报 WARN 待人工确认。 */
        findings_add(out, F_WARN,
                     "DisableCAD 未设置（Win11 默认通常不要求 Ctrl+Alt+Del），"
                     "请人工确认或由 fix 显式写 0");
    else
        findings_add(out, F_FAIL,
                     "DisableCAD=%ld（期望 %ld），登录不要求 Ctrl+Alt+Del",
                     cad, exp_cad);
    findings_add(out, F_PASS,
                 "INFO 分工：本项是交互式登录策略；win_audit_policy 内的 Logon "
                 "是审核子类别，不是本项");
    free(exp_caption);
    free(exp_text);
    return 0;
}

static int fix_interactive_logon(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    long exp_ddl = win_d_expected_int("interactive_logon",
                                      "dont_display_last_username",
                                      "windows.logon",
                                      "dont_display_last_username", 1);
    long exp_cad = win_d_expected_int("interactive_logon", "disable_cad",
                                      "windows.logon", "disable_cad", 0);
    char *exp_caption = win_d_expected_str("interactive_logon",
                                           "legal_notice_caption",
                                           "windows.logon",
                                           "legal_notice_caption", "");
    char *exp_text = win_d_expected_str("interactive_logon",
                                        "legal_notice_text",
                                        "windows.logon",
                                        "legal_notice_text", "");
    int queued = 0;
    long v = 0;
    if (reg_query_dword(WIN_D_REG_LOGON, "DontDisplayLastUserName", &v) != 0 ||
        v != exp_ddl) {
        q_reg_dword(t, WIN_D_REG_LOGON, "DontDisplayLastUserName", exp_ddl);
        queued = 1;
    }
    if (reg_query_dword(WIN_D_REG_LOGON, "DisableCAD", &v) != 0 ||
        v != exp_cad) {
        q_reg_dword(t, WIN_D_REG_LOGON, "DisableCAD", exp_cad);
        queued = 1;
    }
    /* autologin gate: legal notice blocks AutoAdminLogon */
    {
        char aa[16];
        if (reg_query_sz("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                         "AutoAdminLogon", aa, sizeof(aa)) == 0 &&
            strcmp(aa, "1") == 0 &&
            (exp_caption[0] || exp_text[0])) {
            ccs_fix_skip_reason_set(
                "interactive_logon MANUAL：AutoAdminLogon 已启用，"
                "未写法律声明（会卡死自动登录），请人工确认");
            free(exp_caption); free(exp_text);
            return queued ? 0 : 2;
        }
    }
    /* 法律声明文本：只在 EV 给出非空期望文本时才写，绝不凭空编造。 */
    if (exp_caption[0] != '\0') {
        char cur[512];
        if (reg_query_sz(WIN_D_REG_LOGON, "legalnoticecaption",
                         cur, sizeof(cur)) != 0 ||
            strcmp(cur, exp_caption) != 0) {
            q_reg_sz(t, WIN_D_REG_LOGON, "legalnoticecaption", exp_caption);
            queued = 1;
        }
    }
    if (exp_text[0] != '\0') {
        char cur[1024];
        if (reg_query_sz(WIN_D_REG_LOGON, "legalnoticetext",
                         cur, sizeof(cur)) != 0 ||
            strcmp(cur, exp_text) != 0) {
            q_reg_sz(t, WIN_D_REG_LOGON, "legalnoticetext", exp_text);
            queued = 1;
        }
    }
    free(exp_caption);
    free(exp_text);
    return queued ? 0 : 2;
}


/* ================= 12. win_cis_baseline CIS 注册表策略基线 =================
 * deep14 G（Win11 standalone CIS v5 + Server 共通口径）：表驱动
 * 注册表策略面，覆盖 §2.3 安全选项余项与 §18 管理模板中可安全
 * 自动修的工作站/共通项。audit=1 的条目只报告不写（写会断
 * 场景核心面：相机/OneDrive/Store/Hello PIN/RDP 重定向/
 * Kerberos 加密类型/NTLM 限制等，人工裁决）。绝不含 AD/DC
 * 专属项（域策略见 checks_server.c，win11 不串台）。
 * scan：逐条 reg query，PASS 聚合计数、FAIL/WARN 逐条；
 * fix：只写 audit=0 且未达标条目（幂等、已达标不排队、
 * 更严值按 cmp 保留），audit 未达标明示跳过。 */
#define CIS_POL "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows"
#define CIS_POL_MS "HKLM\\SOFTWARE\\Policies\\Microsoft"
#define CIS_LSA "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa"
#define CIS_SVC "HKLM\\SYSTEM\\CurrentControlSet\\Services"
static const struct win_cis_reg WIN_CIS_TABLE[] = {
    /* §2.3 安全选项余项 */
    {"2.3.2.1", CIS_LSA, "SCENoApplyLegacyAuditPolicy", 1, 0, 0, NULL, "强制审核子类别覆盖类别", NULL},
    {"2.3.2.2", CIS_LSA, "CrashOnAuditFail", 0, 0, 0, NULL, "无法记安全日志不立即关机", NULL},
    {"2.3.7.6", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "PasswordExpiryWarning", 14, 3, 0, NULL, "密码到期提前警告天数", NULL},
    {"2.3.7.7", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "ScRemoveOption", 0, 0, 0, "1", "智能卡移除锁定工作站", NULL},
    {"2.3.8.2", CIS_SVC "\\LanmanWorkstation\\Parameters", "EnablePlainTextPassword", 0, 0, 0, NULL, "SMB 客户端不发明文密码", NULL},
    {"2.3.9.1", CIS_SVC "\\LanmanServer\\Parameters", "AutoDisconnect", 15, 3, 0, NULL, "SMB 会话空闲断开分钟", NULL},
    {"2.3.9.3", CIS_SVC "\\LanmanServer\\Parameters", "EnableForcedLogoff", 1, 0, 0, NULL, "登录时段外强制注销 SMB", NULL},
    {"2.3.9.4", CIS_SVC "\\LanmanServer\\Parameters", "SMBServerNameHardeningLevel", 1, 4, 1, NULL, "SMB 服务器 SPN 目标校验", NULL},
    {"2.3.10.4", CIS_LSA, "DisableDomainCreds", 1, 0, 0, NULL, "不存网络认证密码凭据", NULL},
    {"2.3.10.5", CIS_LSA, "EveryoneIncludesAnonymous", 0, 0, 0, NULL, "Everyone 不含匿名", NULL},
    {"2.3.10.9", CIS_SVC "\\LanmanServer\\Parameters", "RestrictNullSessAccess", 1, 0, 0, NULL, "限制匿名空会话访问", NULL},
    {"2.3.10.10", CIS_LSA, "RestrictRemoteSAM", 0, 0, 0, "O:BAG:BAD:(A;;RC;;;BA)", "限制远程 SAM 调用者", NULL},
    {"2.3.10.12", CIS_LSA, "ForceGuest", 0, 0, 0, NULL, "本地账户经典共享模型", NULL},
    {"2.3.11.3", CIS_LSA "\\pku2u", "AllowOnlineID", 0, 0, 0, NULL, "不允许 PKU2U 在线 ID 认证", NULL},
    {"2.3.11.4", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters", "SupportedEncryptionTypes", 2147483640L, 0, 1, NULL, "Kerberos 加密类型 AES+", NULL},
    {"2.3.11.8", CIS_SVC "\\LDAP", "LDAPClientIntegrity", 1, 4, 0, NULL, "LDAP 客户端签名协商", NULL},
    {"2.3.11.11", CIS_LSA "\\MSV1_0", "AuditReceivingNTLMTraffic", 2, 0, 0, NULL, "审核传入 NTLM", NULL},
    {"2.3.11.12", CIS_LSA "\\MSV1_0", "RestrictSendingNTLMTraffic", 1, 4, 1, NULL, "限制传出 NTLM", NULL},
    {"2.3.14.1", CIS_POL_MS "\\Cryptography", "ForceKeyProtection", 2, 0, 1, NULL, "强密钥保护每次输密码", NULL},
    {"2.3.15.1", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel", "ObCaseInsensitive", 1, 0, 0, NULL, "非 Windows 子系统大小写不敏感", NULL},
    {"2.3.15.2", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager", "ProtectionMode", 1, 0, 0, NULL, "系统对象默认权限加强", NULL},
    /* §18.1/18.4/18.5 */
    {"18.1.1.1", CIS_POL "\\Personalization", "NoLockScreenCamera", 1, 0, 0, NULL, "锁屏不启用相机", NULL},
    {"18.1.1.2", CIS_POL "\\Personalization", "NoLockScreenSlideshow", 1, 0, 0, NULL, "锁屏不启用幻灯片", NULL},
    {"18.1.2.2", CIS_POL_MS "\\InputPersonalization", "AllowInputPersonalization", 0, 0, 0, NULL, "不允许在线语音识别个性化", NULL},
    {"18.1.3", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "AllowOnlineTips", 0, 0, 0, NULL, "关在线提示", NULL},
    {"18.4.3", "HKLM\\SOFTWARE\\Microsoft\\Cryptography\\Wintrust\\Config", "EnableCertPaddingCheck", 0, 0, 0, "1", "证书填充检查", NULL},
    {"18.4.3", "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Cryptography\\Wintrust\\Config", "EnableCertPaddingCheck", 0, 0, 0, "1", "证书填充检查(32位)", NULL},
    {"18.4.4", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel", "DisableExceptionChainValidation", 0, 0, 0, NULL, "SEHOP 启用", NULL},
    {"18.5.2", CIS_SVC "\\Tcpip6\\Parameters", "DisableIPSourceRouting", 2, 0, 0, NULL, "IPv6 源路由禁用", NULL},
    {"18.5.3", CIS_SVC "\\Tcpip\\Parameters", "DisableIPSourceRouting", 2, 0, 0, NULL, "IPv4 源路由禁用", NULL},
    {"18.5.4", CIS_SVC "\\RasMan\\Parameters", "DisableSavePassword", 1, 0, 0, NULL, "拨号不存密码", NULL},
    {"18.5.5", CIS_SVC "\\Tcpip\\Parameters", "EnableICMPRedirect", 0, 0, 0, NULL, "不接受 ICMP 重定向", NULL},
    {"18.5.7", CIS_SVC "\\NetBT\\Parameters", "NoNameReleaseOnDemand", 1, 0, 0, NULL, "NetBIOS 不按需释放名字", NULL},
    {"18.5.8", CIS_SVC "\\Tcpip\\Parameters", "PerformRouterDiscovery", 0, 0, 0, NULL, "关 IRDP 路由发现", NULL},
    {"18.5.9", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager", "SafeDllSearchMode", 1, 0, 0, NULL, "安全 DLL 搜索模式", NULL},
    /* §18.6 网络 */
    {"18.6.4.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMDNS", 0, 0, 0, NULL, "关 mDNS", NULL},
    {"18.6.5.1", CIS_POL "\\System", "EnableFontProviders", 0, 0, 0, NULL, "关字体提供程序", NULL},
    {"18.6.7.3", CIS_POL "\\LanmanServer", "AuditInsecureGuestLogon", 1, 0, 0, NULL, "审核不安全来宾登录(服务器审客户端)", NULL},
    {"18.6.7.5", CIS_POL "\\Bowser", "EnableMailslots", 0, 0, 0, NULL, "关远程 mailslot(客户端)", NULL},
    {"18.6.8.1", CIS_POL "\\LanmanWorkstation", "AuditInsecureGuestLogon", 1, 0, 0, NULL, "审核不安全来宾登录(客户端)", NULL},
    {"18.6.8.4", CIS_POL "\\LanmanWorkstation", "AllowInsecureGuestAuth", 0, 0, 0, NULL, "禁不安全来宾认证", NULL},
    {"18.6.8.5", CIS_POL "\\NetworkProvider", "EnableMailslots", 0, 0, 0, NULL, "关远程 mailslot(服务器)", NULL},
    {"18.6.8.7", CIS_POL "\\LanmanWorkstation", "RequireEncryption", 1, 0, 0, NULL, "SMB 客户端要求加密", "smb"},
    {"18.6.10.2", CIS_POL_MS "\\Peernet", "Disabled", 1, 0, 0, NULL, "关对等网络", NULL},
    /* §18.7 打印 / 18.8 / 18.9 系统 */
    {"18.7.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "RegisterSpoolerRemoteRpcEndPoint", 2, 0, 0, NULL, "Spooler 不接受客户端连接", "print"},
    {"18.7.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "RedirectionGuardPolicy", 1, 0, 0, NULL, "打印重定向防护", NULL},
    {"18.8.1.1", CIS_POL "\\CurrentVersion\\PushNotifications", "NoCloudApplicationNotification", 1, 0, 0, NULL, "关通知网络使用", NULL},
    {"18.9.3.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit", "ProcessCreationIncludeCmdLine_Enabled", 1, 0, 0, NULL, "进程创建含命令行", NULL},
    {"18.9.4.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters", "AllowEncryptionOracle", 0, 0, 0, NULL, "CredSSP 加密预言修复", "credssp"},
    {"18.9.4.2", CIS_POL_MS "\\Windows\\CredentialsDelegation", "AllowProtectedCreds", 1, 0, 0, NULL, "远程主机凭据委托保护", NULL},
    {"18.9.19.2", CIS_POL "\\System", "EnableCdp", 0, 0, 0, NULL, "关跨设备继续体验(CDP)", NULL},
    {"18.9.19.2", CIS_POL "\\System", "EnableMmx", 0, 0, 0, NULL, "关跨设备继续体验(MMX，CIS 外附加)", NULL},
    {"18.9.20.1.1", CIS_POL "\\Explorer", "NoUseStoreOpenWith", 1, 0, 1, NULL, "关 Store 访问入口", NULL},
    {"18.10.66.4", CIS_POL_MS "\\WindowsStore", "RemoveWindowsStore", 1, 0, 1, NULL, "关 Store 应用", NULL},
    {"18.9.20.1.7", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "DisableHTTPPrinting", 1, 0, 0, NULL, "关 HTTP 打印", "print"},
    {"18.9.20.1.9", CIS_POL_MS "\\SearchCompanion", "DisableContentFileUpdates", 1, 0, 0, NULL, "关 Search Companion 内容文件更新", NULL},
    {"18.9.20.1.10", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoOnlinePrintsWizard", 1, 0, 0, NULL, "关在线打印向导", NULL},
    {"18.9.20.1.11", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoPublishingWizard", 1, 0, 0, NULL, "关 Web 发布向导", NULL},
    {"18.9.20.1.13", CIS_POL_MS "\\SQMClient\\Windows", "CEIPEnable", 0, 0, 0, NULL, "关客户体验改善计划", NULL},
    {"18.9.20.1.14", CIS_POL "\\Windows Error Reporting", "Disabled", 1, 0, 0, NULL, "关 Windows 错误报告", NULL},
    {"18.9.20.1.14", CIS_POL_MS "\\PCHealth\\ErrorReporting", "DoReport", 0, 0, 0, NULL, "Windows 错误报告不发送报告", NULL},
    {"18.9.24.1", CIS_POL "\\Kernel DMA Protection", "DeviceEnumerationPolicy", 0, 0, 1, NULL, "外部设备 DMA 枚举策略", NULL},
    {"18.9.27.1", CIS_POL "\\System", "AllowCustomSSPsAPs", 0, 0, 0, NULL, "不允许自定义 SSP/AP", NULL},
    {"18.9.28.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Control Panel\\International", "BlockUserInputMethodsForSignIn", 1, 0, 0, NULL, "登录不复制用户输入法", NULL},
    {"18.9.29.1", CIS_POL "\\System", "BlockUserFromShowingAccountDetailsOnSignin", 1, 0, 0, NULL, "登录不显示账户详情", NULL},
    {"18.9.29.2", CIS_POL "\\System", "DontDisplayNetworkSelectionUI", 1, 0, 0, NULL, "登录不显示网络选择", NULL},
    {"18.9.29.3", CIS_POL "\\System", "DisableLockScreenAppNotifications", 1, 0, 0, NULL, "锁屏关应用通知", NULL},
    {"18.9.29.4", CIS_POL "\\System", "AllowDomainPINLogon", 0, 0, 1, NULL, "关便利 PIN 登录", NULL},
    {"18.9.33.1", CIS_POL "\\System", "AllowCrossDeviceClipboard", 0, 0, 0, NULL, "关剪贴板跨设备同步", NULL},
    {"18.9.33.2", CIS_POL "\\System", "UploadUserActivities", 0, 0, 0, NULL, "不上传用户活动", NULL},
    {"18.9.33.2", CIS_POL "\\System", "PublishUserActivities", 0, 0, 0, NULL, "不发布用户活动（CIS 外附加）", NULL},
    {"18.9.38.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Rpc", "EnableAuthEpResolution", 1, 0, 0, NULL, "RPC 终结点映射认证", NULL},
    {"18.9.38.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Rpc", "RestrictRemoteClients", 1, 0, 0, NULL, "限制未认证 RPC 客户端", "rpc"},
    {"18.9.51.1", CIS_POL "\\AdvertisingInfo", "DisabledByGroupPolicy", 1, 0, 0, NULL, "关广告 ID", NULL},
    {"18.9.53.1.1", CIS_POL_MS "\\W32Time\\TimeProviders\\NtpClient", "Enabled", 1, 0, 0, NULL, "Windows NTP 客户端启用", NULL},
    {"18.9.54", CIS_POL "\\Sudo", "Enabled", 0, 0, 0, NULL, "关 Windows sudo", NULL},
    /* §18.10 Windows 组件 */
    {"18.10.5.1", CIS_POL "\\AppPrivacy", "LetAppsActivateWithVoiceAboveLock", 2, 0, 0, NULL, "锁屏上不语音激活应用", NULL},
    {"18.10.4.2", CIS_POL "\\Appx", "DisablePerUserUnsignedPackagesByDefault", 1, 0, 0, NULL, "默认不允许每用户未签名包安装", NULL},
    {"18.10.4.3", CIS_POL "\\Appx", "BlockNonAdminUserInstall", 1, 0, 0, NULL, "禁非管理员安装打包应用", NULL},
    {"18.10.6.1", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "MSAOptional", 1, 0, 0, NULL, "Microsoft 账户可选", NULL},
    {"18.10.8.1", CIS_POL "\\Explorer", "NoAutoplayfornonVolume", 1, 0, 0, NULL, "非卷设备关 Autoplay", NULL},
    {"18.10.8.2", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoAutorun", 1, 0, 0, NULL, "AutoRun 默认不执行", NULL},
    {"18.10.9.1.1", CIS_POL_MS "\\Biometrics\\FacialFeatures", "EnhancedAntiSpoofing", 1, 0, 0, NULL, "人脸增强防欺骗", NULL},
    {"18.10.11.1", CIS_POL_MS "\\Camera", "AllowCamera", 0, 0, 1, NULL, "禁相机", NULL},
    {"18.10.13.2", CIS_POL "\\CloudContent", "DisableCloudOptimizedContent", 1, 0, 0, NULL, "关云优化内容", NULL},
    {"18.10.13.3", CIS_POL "\\CloudContent", "DisableWindowsConsumerFeatures", 1, 0, 0, NULL, "关消费者体验", NULL},
    {"18.10.14.1", CIS_POL "\\Connect", "RequirePinForPairing", 1, 4, 0, NULL, "无线显示配对需 PIN", NULL},
    {"18.10.15.1", CIS_POL "\\CredUI", "DisablePasswordReveal", 1, 0, 0, NULL, "不显示密码显形按钮", NULL},
    {"18.10.15.3", CIS_POL "\\System", "NoLocalPasswordResetQuestions", 1, 0, 0, NULL, "禁本地账户安全问题", NULL},
    {"18.10.16.1", CIS_POL "\\DataCollection", "AllowTelemetry", 1, 2, 0, NULL, "诊断数据最低级别", NULL},
    {"18.10.16.3", CIS_POL "\\DataCollection", "DoNotShowFeedbackNotifications", 1, 0, 0, NULL, "不显示反馈通知", NULL},
    {"18.10.17.1", CIS_POL "\\DeliveryOptimization", "DODownloadMode", 0, 0, 1, NULL, "传递优化下载模式", NULL},
    {"18.10.18.1", CIS_POL "\\AppInstaller", "EnableAppInstaller", 0, 0, 1, NULL, "关 App Installer", NULL},
    {"18.10.18.6", CIS_POL "\\AppInstaller", "EnableMSAppInstallerProtocol", 0, 0, 0, NULL, "关 ms-appinstaller 协议", NULL},
    {"18.10.36.1", CIS_POL "\\LocationAndSensors", "DisableLocation", 1, 0, 0, NULL, "关位置", NULL},
    {"18.10.41.1", CIS_POL_MS "\\MicrosoftAccount", "DisableUserAuth", 1, 0, 1, NULL, "阻消费者 MS 账户认证", NULL},
    {"18.10.49.1", CIS_POL "\\Windows Feeds", "EnableFeeds", 0, 0, 0, NULL, "关新闻和兴趣", NULL},
    {"18.10.50.1", CIS_POL "\\OneDrive", "DisableFileSyncNGSC", 1, 0, 1, NULL, "禁 OneDrive 文件存储", NULL},
    {"18.10.56.1", CIS_POL_MS "\\PushToInstall", "DisablePushToInstall", 1, 0, 0, NULL, "关 Push To Install", NULL},
    /* RDP 策略面（连接开关/NLA 见 win_rdp_nla；重定向 audit） */
    {"18.10.57.3.3.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableCdm", 1, 0, 1, NULL, "RDP 禁驱动器重定向", NULL},
    {"18.10.57.3.3.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableCcm", 1, 0, 1, NULL, "RDP 禁 COM 重定向", NULL},
    {"18.10.57.3.3.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisableLPT", 1, 0, 1, NULL, "RDP 禁 LPT 重定向", NULL},
    {"18.10.57.3.3.6", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fDisablePNPRedir", 1, 0, 1, NULL, "RDP 禁 PnP 重定向", NULL},
    {"18.10.57.3.9.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fPromptForPassword", 1, 0, 0, NULL, "RDP 连接总提示密码", NULL},
    {"18.10.57.3.9.2", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "fEncryptRPCTraffic", 1, 0, 0, NULL, "RDP 安全 RPC", NULL},
    {"18.10.57.3.9.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "SecurityLayer", 2, 0, 0, NULL, "RDP 安全层 TLS", NULL},
    {"18.10.57.3.9.4", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "UserAuthentication", 1, 0, 0, NULL, "RDP 要求 NLA", NULL},
    {"18.10.57.3.9.5", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "MinEncryptionLevel", 3, 1, 0, NULL, "RDP 加密级别高", NULL},
    {"18.10.58.1", CIS_POL_MS "\\Internet Explorer\\Feeds", "DisableEnclosureDownload", 1, 0, 0, NULL, "禁 RSS 附件下载", NULL},
    {"18.10.59.2", CIS_POL "\\Windows Search", "AllowCloudSearch", 0, 0, 0, NULL, "关云搜索", NULL},
    {"18.10.59.3", CIS_POL "\\Windows Search", "AllowCortana", 0, 0, 0, NULL, "关 Cortana", NULL},
    {"18.10.59.4", CIS_POL "\\Windows Search", "AllowCortanaAboveLock", 0, 0, 0, NULL, "锁屏上关 Cortana", NULL},
    {"18.10.59.5", CIS_POL "\\Windows Search", "AllowIndexingEncryptedStoresOrItems", 0, 0, 0, NULL, "不索引加密文件", NULL},
    {"18.10.59.6", CIS_POL "\\Windows Search", "AllowSearchToUseLocation", 0, 0, 0, NULL, "搜索不用位置", NULL},
    {"18.10.59.7", CIS_POL "\\Windows Search", "EnableDynamicContentInWSB", 0, 0, 0, NULL, "关搜索亮点", NULL},
    {"18.10.66.1", CIS_POL_MS "\\WindowsStore", "DisableStoreApps", 1, 0, 1, NULL, "禁 Store 应用", NULL},
    {"18.10.66.3", CIS_POL_MS "\\WindowsStore", "DisableOSUpgrade", 1, 0, 0, NULL, "不提供最新版升级", NULL},
    {"18.10.72.1", CIS_POL_MS "\\Dsh", "AllowNewsAndInterests", 0, 0, 0, NULL, "关小部件", NULL},
    {"18.10.73.1", CIS_POL "\\WindowsAI", "AllowRecallEnablement", 0, 0, 0, NULL, "禁 Recall", NULL},
    {"18.10.79.1", CIS_POL "\\GameDVR", "AllowGameDVR", 0, 0, 0, NULL, "关 Game DVR", NULL},
    {"18.10.81.1", CIS_POL_MS "\\WindowsInkWorkspace", "AllowSuggestedAppsInWindowsInkWorkspace", 0, 0, 0, NULL, "Ink 工作区不建议应用", NULL},
    {"18.10.81.2", CIS_POL_MS "\\WindowsInkWorkspace", "AllowWindowsInkWorkspace", 1, 2, 1, NULL, "Ink 工作区关闭或锁屏上禁用（0/1 均达标）", NULL},
    {"18.10.82.1", CIS_POL_MS "\\Windows\\Installer", "EnableUserControl", 0, 0, 0, NULL, "安装程序不允许用户控制", NULL},
    {"18.10.82.2", CIS_POL_MS "\\Windows\\Installer", "AlwaysInstallElevated", 0, 0, 0, NULL, "不总是提权安装", NULL},
    {"18.10.83.2", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableAutomaticRestartSignOn", 1, 0, 0, NULL, "重启不自动登录", NULL},
    {"18.10.88.2", CIS_POL_MS "\\Windows\\PowerShell\\Transcription", "EnableTranscripting", 1, 0, 0, NULL, "PowerShell 转录日志", NULL},
    {"18.10.91.1", CIS_POL "\\WinRM\\Service\\WinRS", "AllowRemoteShellAccess", 0, 0, 0, NULL, "关 WinRM 远程 Shell", "winrm"},
    {"18.10.92.1", CIS_POL "\\Sandbox", "AllowClipboardRedirection", 0, 0, 1, NULL, "Sandbox 禁剪贴板共享", NULL},
    {"18.10.92.3", CIS_POL "\\Sandbox", "AllowNetworking", 0, 0, 1, NULL, "Sandbox 禁联网", NULL},
    {"18.10.94.2.4", CIS_POL "\\WindowsUpdate", "SetDisablePauseUXAccess", 1, 0, 0, NULL, "移除暂停更新入口", NULL},
    {"18.10.94.4.1", CIS_POL "\\WindowsUpdate", "ManagePreviewBuildsPolicyValue", 1, 0, 0, NULL, "禁预览版本", NULL},
    {"2.3.10.1", CIS_LSA, "LSAAnonymousNameLookup", 0, 0, 0, NULL, "禁匿名 SID/名称转换", NULL},
    {"18.6.7.1", CIS_POL "\\LanmanServer", "AuditClientDoesNotSupportEncryption", 1, 0, 0, NULL, "审核客户端不支持加密", NULL},
    {"18.6.7.2", CIS_POL "\\LanmanServer", "AuditClientDoesNotSupportSigning", 1, 0, 0, NULL, "审核客户端不支持签名", NULL},
    {"18.6.7.4", CIS_POL "\\LanmanServer", "EnableAuthRateLimiter", 1, 0, 0, NULL, "SMB 认证速率限制", NULL},
    {"18.6.8.2", CIS_POL "\\LanmanWorkstation", "AuditServerDoesNotSupportEncryption", 1, 0, 0, NULL, "审核服务器不支持加密", NULL},
    {"18.6.8.3", CIS_POL "\\LanmanWorkstation", "AuditServerDoesNotSupportSigning", 1, 0, 0, NULL, "审核服务器不支持签名", NULL},
    {"18.10.13.1", CIS_POL "\\CloudContent", "DisableConsumerAccountStateContent", 1, 0, 0, NULL, "关云消费者账户状态内容", NULL},
    {"18.10.15.2", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\CredUI", "EnumerateAdministrators", 0, 0, 0, NULL, "提权不枚举管理员账户", NULL},
    {"18.10.29.3", CIS_POL "\\Explorer", "NoDataExecutionPrevention", 0, 0, 0, NULL, "资源管理器 DEP 开", NULL},
    {"18.10.29.5", CIS_POL "\\Explorer", "NoHeapTerminationOnCorruption", 0, 0, 0, NULL, "堆损坏终止开", NULL},
    {"18.10.29.6", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "PreXPSP2ShellProtocolBehavior", 0, 0, 0, NULL, "Shell 协议保护模式开", NULL},
    {"18.10.40.1", CIS_POL "\\Messaging", "AllowMessageSync", 0, 0, 0, NULL, "关消息云同步", NULL},
    {"18.10.57.2.3", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "DisablePasswordSaving", 1, 0, 0, NULL, "RDP 客户端不保存密码", NULL},
    {"18.10.57.3.11.1", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", "DeleteTempDirsOnExit", 1, 0, 0, NULL, "RDP 退出删临时文件夹", NULL},
    {"18.10.66.2", CIS_POL_MS "\\WindowsStore", "AutoDownload", 4, 0, 0, NULL, "关 Store 自动下载安装", NULL},
    {"18.10.92.2", CIS_POL "\\Sandbox", "AllowWriteToMappedFolders", 0, 0, 1, NULL, "Sandbox 禁文件夹映射", NULL},
    {NULL, NULL, NULL, 0, 0, 0, NULL, NULL, NULL}
};
const struct win_cis_reg *win_cis_baseline_table(int *n_out)
{
    int n = 0;
    while (WIN_CIS_TABLE[n].cis) n++;
    if (n_out) *n_out = n;
    return WIN_CIS_TABLE;
}
/* 判定：0=PASS 1=FAIL 2=WARN（audit 条目缺失）。cmp 0 等于/
 * 1 ≥/2 ≤/3 在 1..want 内/4 为 {1,2}（deep17：CIS "1 or 2"
 * 行，fix 写 want=1 不降级现值 2）。SZ 条目 scan 侧比串。 */
int win_cis_reg_verdict(const struct win_cis_reg *e, int has, long cur)
{
    if (!e) return 2;
    if (!has) return e->audit ? 2 : 1;
    /* LLP64：REG_DWORD 高位值经 (long) 变负，真实值 >LONG_MAX，
     * 对小 want 的 <=/==/区间判定必 FAIL，>= 判定必 PASS。 */
    if (cur < 0) return e->cmp == 1 ? 0 : 1;
    switch (e->cmp) {
    case 1: return cur >= e->want ? 0 : 1;
    case 2: return cur <= e->want ? 0 : 1;
    case 3: return (cur >= 1 && cur <= e->want) ? 0 : 1;
    case 4: return (cur == 1 || cur == 2) ? 0 : 1;
    default: return cur == e->want ? 0 : 1;
    }
}
/* deep16 B-P1-3：scenario 声明依赖判定。required_services/
 * required_software 任一词命中标签别名即视为场景依赖该面。 */
static int win_cis_scenario_gated(const struct win_cis_reg *e)
{
    if (!e->scenario_tag) return 0;
    static const char *const W_WINRM[] = {"winrm", "winrs", "remoteshell",
                                          "remote shell", NULL};
    static const char *const W_PRINT[] = {"spooler", "printspooler",
                                          "printing", "printer", "print",
                                          NULL};
    static const char *const W_CREDSSP[] = {"credssp", "rdp",
                                            "remotedesktop",
                                            "remote desktop", "termservice",
                                            NULL};
    static const char *const W_RPC[] = {"rpc", "rpcss", "remote procedure",
                                        NULL};
    static const char *const W_SMB[] = {"smb", "lanmanserver",
                                        "lanmanworkstation", "file server",
                                        "fileserver", "samba", NULL};
    static const struct { const char *tag; const char *const *words; } ALIAS[] = {
        { "winrm", W_WINRM }, { "print", W_PRINT },
        { "credssp", W_CREDSSP }, { "rpc", W_RPC },
        { "smb", W_SMB }, { NULL, NULL }
    };
    const char *const *words = NULL;
    for (int i = 0; ALIAS[i].tag; i++)
        if (strcmp(ALIAS[i].tag, e->scenario_tag) == 0) words = ALIAS[i].words;
    if (!words) return 0;
    const char *keys[] = {"required_services", "required_software",
                          "required_roles", NULL};
    for (int k = 0; keys[k]; k++) {
        /* deep27 B-P2-3：统一 scenario 名单入口（含 EV 角色
         * 回落口径）+ 整词匹配，子串不误门控 */
        char *list = win_a_scenario_list("win_scenario_baseline",
                                         keys[k]);
        if (!list) continue;
        struct strvec tv = {0};
        win_csv_tokens(list, &tv);
        int hit = 0;
        for (size_t i = 0; i < tv.n && !hit; i++)
            if (win_cis_alias_match(tv.v[i], words)) hit = 1;
        sv_free(&tv);
        free(list);
        if (hit) return 1;
    }
    return 0;
}

static int scan_win_cis_baseline(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "CIS 注册表策略基线读取");
        return 0;
    }
    int pass = 0, fail = 0, manual = 0, collect_failed = 0;
    cisd_cache_begin();
    for (int i = 0; WIN_CIS_TABLE[i].cis; i++) {
        const struct win_cis_reg *e = &WIN_CIS_TABLE[i];
        int verdict;
        long cur = 0;
        char cur_sz[256] = "";
        int qrc;
        if (e->want_sz) {
            qrc = reg_query_sz(e->key, e->name, cur_sz, sizeof(cur_sz));
            verdict = qrc != 0 ? (e->audit ? 2 : 1)
                           : (strcmp(cur_sz, e->want_sz) == 0 ? 0 : 1);
        } else {
            qrc = reg_query_dword(e->key, e->name, &cur);
            verdict = win_cis_reg_verdict(e, qrc == 0, cur);
        }
        /* deep27 B-P2-2：采集失败行计 UNSUPPORTED，不冒充未达标 */
        if (qrc == -2) {
            collect_failed++;
            findings_add(out, F_UNSUPPORTED,
                         "CIS %s %s 采集失败（%s\\%s reg 查询执行失败/ACL 拒绝，"
                         "非值缺失），本行无法判定",
                         e->cis, e->label, e->key, e->name);
            continue;
        }
        if (verdict == 0) { pass++; continue; }
        /* deep16 B-P1-2/B-P1-3：audit-only 与 scenario 门控行
         * 未达标记 MANUAL（不永计失败）；自动行未达标记 FAIL。 */
        int is_manual = e->audit || win_cis_scenario_gated(e);
        /* deep28 B-P1-2：三类行统一可操作格式（键\\值名 现值
         * 目标），与 Server CIS 表同口径，照报告可手动修。 */
        char cur_desc[320], want_desc[160];
        /* deep31 B-P2-2：现值区分缺失/类型不符，目标按 cmp
         * 语义写范围（cmp3=1..want、cmp4=1 或 2、cmp1 ≥、
         * cmp2 ≤），不再一律写单值误导手动修。 */
        const char *cur_absent = qrc == -3 ? "类型不符" : "缺失";
        if (e->want_sz) {
            snprintf(cur_desc, sizeof(cur_desc), "现值=%s",
                     qrc == 0 ? cur_sz : cur_absent);
            snprintf(want_desc, sizeof(want_desc), "目标 %s (REG_SZ)",
                     e->want_sz);
        } else {
            if (qrc == 0)
                snprintf(cur_desc, sizeof(cur_desc), "现值=%ld", cur);
            else
                snprintf(cur_desc, sizeof(cur_desc), "现值=%s", cur_absent);
            switch (e->cmp) {
            case 1:
                snprintf(want_desc, sizeof(want_desc),
                         "目标 >=%ld (REG_DWORD)", e->want);
                break;
            case 2:
                snprintf(want_desc, sizeof(want_desc),
                         "目标 <=%ld (REG_DWORD)", e->want);
                break;
            case 3:
                snprintf(want_desc, sizeof(want_desc),
                         "目标 1..%ld (REG_DWORD)", e->want);
                break;
            case 4:
                snprintf(want_desc, sizeof(want_desc),
                         "目标 1 或 2 (REG_DWORD)");
                break;
            default:
                snprintf(want_desc, sizeof(want_desc),
                         "目标 %ld (REG_DWORD)", e->want);
                break;
            }
        }
        if (is_manual) {
            manual++;
            findings_add(out, F_MANUAL,
                         "CIS %s %s 未达标（%s\\%s %s，%s；%s，MANUAL："
                         "手动经组策略/注册表改到目标值，域环境以胜出 "
                         "GPO 为准，改后 gpupdate /force 复扫）",
                         e->cis, e->label, e->key, e->name,
                         cur_desc, want_desc,
                         e->audit ? "audit-only"
                                  : "scenario 声明依赖该面");
        } else {
            fail++;
            findings_add(out, F_FAIL,
                         "CIS %s %s 未达标（%s\\%s %s，%s；fix 备份后"
                         "写目标值，手动同上经组策略/注册表）",
                         e->cis, e->label, e->key, e->name,
                         cur_desc, want_desc);
        }
    }
    findings_add(out, fail ? F_WARN : F_PASS,
                 "CIS 注册表策略基线：%d 达标 / %d 未达标(自动) / %d MANUAL / %d 采集失败",
                 pass, fail, manual, collect_failed);
    cisd_cache_end();
    return 0;
}

/* deep16 B-P1-1：注册表备份硬门（与 Server q_reg_backup 同口径）。
 * 备份目录由 C 侧确定性生成，备份成功后路径进 undo manifest
 * （M 注记）；备份失败 required+ABORT，后续写永不执行。 */
static char *win_d_ps_sq_escape(const char *s)
{
    struct sbuf sb;
    sb_init(&sb);
    for (const char *p = s; *p; p++) {
        if (*p == '\'') sb_add(&sb, "''");
        else sb_addn(&sb, p, 1);
    }
    return sb.buf ? sb.buf : xstrdup("");
}

static void q_reg_backup_d(struct txn *t, const char *const *keys)
{
    char *tmp = win_backup_temp_dir49();
    char rnd[25];
    if (!tmp || ccs_random_hex(rnd, 24) != 0) {
        free(tmp);
        /* required throw step blocks subsequent writes */
        const char *av[6];
        char *enc = win_ps_encoded_command(
            "throw 'registry backup temp dir unavailable "
            "(USERPROFILE invalid)'");
        if (enc) {
            av[0] = "powershell.exe"; av[1] = "-NoProfile";
            av[2] = "-NonInteractive";
            av[3] = "-EncodedCommand"; av[4] = enc;
            av[5] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
            free(enc);
        }
        return;
    }
    char *dir = str_fmt("%s\\ccs-reg-backup-%s", tmp, rnd);
    free(tmp);
    char *edir = win_d_ps_sq_escape(dir);
    struct sbuf sb;
    sb_init(&sb);
    sb_addf(&sb, "$ErrorActionPreference='Stop';$d='%s';"
                 "if(Test-Path -LiteralPath $d){throw 'reg backup dir exists'};"
                 "New-Item -ItemType Directory -Path $d|Out-Null;"
                 "if(([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint)){throw 'reg backup dir is a reparse point'};", edir);
    for (int i = 0; keys[i]; i++) {
        char *esc = win_d_ps_sq_escape(keys[i]);
        char *part = str_fmt("$f=Join-Path $d 'key%d.reg';"
            "$rk='Registry::'+('%s' -replace '^HKLM\\','HKEY_LOCAL_MACHINE\\\\' -replace '^HKCU\\','HKEY_CURRENT_USER\\\\');"
            "if(Test-Path -LiteralPath $rk){"
            "reg.exe export '%s' $f /y|Out-Null;"
            "if($LASTEXITCODE -ne 0){throw 'reg export backup failed'};"
            "if(-not (Test-Path -LiteralPath $f)){throw 'reg backup missing'};"
            "$fi=Get-Item -LiteralPath $f;"
            "if($fi.Length -le 0){throw 'reg backup empty'};"
            "$h=Get-Content -LiteralPath $f -TotalCount 1 -ErrorAction Stop;"
            "if($h -notmatch 'Registry Editor'){throw 'reg backup unparseable'}"
            "}else{"
            "[IO.File]::WriteAllText($f,'CCS-ABSENT-KEY %s');"
            "if(-not (Test-Path -LiteralPath $f)){throw 'reg backup marker missing'}"
            "};",
            i, esc, esc, esc);
        sb_add(&sb, part);
        free(part);
        free(esc);
    }
    sb_add(&sb, "'REG_BACKUP='+$d");
    char *full = str_fmt(
        "$OutputEncoding=[Console]::OutputEncoding="
        "[System.Text.Encoding]::UTF8;%s%s",
        WIN_PS_PIPE_ESCAPE_FN, sb.buf ? sb.buf : "");
    char *enc = win_ps_encoded_command(full);
    free(full);
    sb_free(&sb);
    if (enc) {
        const char *av[6];
        av[0] = "powershell.exe"; av[1] = "-NoProfile";
        av[2] = "-NonInteractive"; av[3] = "-EncodedCommand";
        av[4] = enc; av[5] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
        free(enc);
    }
    /* 备份路径进 undo manifest（备份步失败时本注记不执行）。 */
    char *note = str_fmt("registry backup dir: %s (reg.exe import keyN.reg "
                         "to restore; CCS-ABSENT-KEY marker = key was absent)",
                         dir);
    txn_queue_manifest_note(t, "win-registry-backup", note);
    free(note);
    free(edir);
    free(dir);
}

/* deep16 B-P1-1：带逆操作的注册表写。原值存在→逆操作写回原
 * 类型/数据；原值缺失→逆操作删除新建值。 */
static void q_reg_write_inv(struct txn *t, const char *key,
                            const char *name, const char *type,
                            const char *data, int old_present,
                            const char *old_type, const char *old_data)
{
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v";
    av[4] = name; av[5] = "/t"; av[6] = type; av[7] = "/d";
    av[8] = data; av[9] = "/f"; av[10] = NULL;
    const char *inv[11];
    if (old_present) {
        inv[0] = "reg.exe"; inv[1] = "add"; inv[2] = key; inv[3] = "/v";
        inv[4] = name; inv[5] = "/t"; inv[6] = old_type; inv[7] = "/d";
        inv[8] = old_data; inv[9] = "/f"; inv[10] = NULL;
    } else {
        inv[0] = "reg.exe"; inv[1] = "delete"; inv[2] = key;
        inv[3] = "/v"; inv[4] = name; inv[5] = "/f"; inv[6] = NULL;
    }
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av;
    st.inverse_argv = inv;
    st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
}

static int fix_win_cis_baseline(struct txn *t)
{
    if (!win_d_is_windows()) return 2;
    struct pend { const struct win_cis_reg *e; int present;
                  char old_type[64]; char old_data[4096]; };
    struct pend *pend = NULL;
    size_t npend = 0, capp = 0;
    const char **keys = NULL;
    size_t nkeys = 0, capk = 0;
    int manual_bad = 0;
    cisd_cache_begin();
    for (int i = 0; WIN_CIS_TABLE[i].cis; i++) {
        const struct win_cis_reg *e = &WIN_CIS_TABLE[i];
        char type[64] = "", data[4096] = "";
        int qrc = reg_query_value(e->key, e->name, type, sizeof(type),
                                  data, sizeof(data));
        /* deep28 B-P2-1：原值截断时不写（逆操作会写回截断
         * 值），本行降 MANUAL。deep31 B-P1-2：采集失败
         * qrc==-2 同样不盲写（旧口径 present=0 盲写且逆
         * 操作 delete，可能删掉真实原值），与 Server 同口径。 */
        if (qrc == 1 || qrc == -2) { manual_bad++; continue; }
        int present = qrc == 0;
        int verdict;
        if (e->want_sz) {
            verdict = present && strcmp(data, e->want_sz) == 0 ? 0 : 1;
        } else {
            long cur = 0;
            int cur_ok = present &&
                win_parse_dword_data(data, &cur) == 0;
            int has_dw = cur_ok && strcasecmp(type, "REG_DWORD") == 0;
            verdict = win_cis_reg_verdict(e, has_dw, cur);
        }
        if (verdict == 0) continue;
        if (e->audit || win_cis_scenario_gated(e)) { manual_bad++; continue; }
        if (npend == capp) {
            capp = capp ? capp * 2 : 16;
            pend = xrealloc(pend, capp * sizeof(*pend));
        }
        pend[npend].e = e;
        pend[npend].present = present;
        snprintf(pend[npend].old_type, sizeof(pend[npend].old_type),
                 "%s", type);
        snprintf(pend[npend].old_data, sizeof(pend[npend].old_data),
                 "%s", data);
        npend++;
        int dup = 0;
        for (size_t k = 0; k < nkeys; k++)
            if (strcmp(keys[k], e->key) == 0) dup = 1;
        if (!dup) {
            if (nkeys + 2 > capk) {
                capk = capk ? capk * 2 : 16;
                keys = xrealloc(keys, capk * sizeof(*keys));
            }
            keys[nkeys++] = e->key;
            keys[nkeys] = NULL;
        }
    }
    cisd_cache_end();
    if (manual_bad)
        ccs_fix_skip_reason_set(
            "partial: CIS audit-only/scenario-gated rows not written "
            "(MANUAL, see scan)");
    if (npend == 0) { free(pend); free(keys); return 2; }
    if (keys) q_reg_backup_d(t, keys);
    free(keys);
    for (size_t i = 0; i < npend; i++) {
        const struct win_cis_reg *e = pend[i].e;
        if (e->want_sz)
            q_reg_write_inv(t, e->key, e->name, "REG_SZ", e->want_sz,
                            pend[i].present, pend[i].old_type,
                            pend[i].old_data);
        else {
            char dstr[32];
            snprintf(dstr, sizeof(dstr), "%ld", e->want);
            q_reg_write_inv(t, e->key, e->name, "REG_DWORD", dstr,
                            pend[i].present, pend[i].old_type,
                            pend[i].old_data);
        }
    }
    free(pend);
    return 0;
}

/* ================= 注册表 ================= */
const struct check_item windows_win_d_checks[] = {
    {"wdigest",            "WDigest 明文凭据缓存",     "security",   RISK_MED, scan_wdigest,            fix_wdigest},
    {"anon_access",        "匿名访问限制",             "security",   RISK_MED, scan_anon_access,        fix_anon_access},
    {"remote_registry",    "RemoteRegistry 服务独立面", "security", RISK_MED, scan_remote_registry,    fix_remote_registry},
    {"autoplay",           "自动播放策略",             "security",   RISK_MED, scan_autoplay,           fix_autoplay},
    {"smartscreen",        "系统级 SmartScreen",       "security",   RISK_MED, scan_smartscreen,        fix_smartscreen},
    {"remote_assist",      "远程协助策略",             "security",   RISK_MED, scan_remote_assist,      fix_remote_assist},
    {"ps_logging",         "PowerShell 日志",          "logging",    RISK_MED, scan_ps_logging,         fix_ps_logging},
    {"print_hardening",    "打印加固",                 "security",   RISK_MED, scan_print_hardening,    fix_print_hardening},
    {"firewall_logging",   "防火墙日志配置",           "network",    RISK_MED, scan_firewall_logging,   fix_firewall_logging},
    {"eventlog_retention", "事件日志保留策略",         "logging",    RISK_MED, scan_eventlog_retention, fix_eventlog_retention},
    {"interactive_logon",  "交互式登录策略",           "accounts",   RISK_MED, scan_interactive_logon,  fix_interactive_logon},
    {"win_cis_baseline",   "CIS 注册表策略基线",       "security",   RISK_MED, scan_win_cis_baseline,   fix_win_cis_baseline},
};
const int windows_win_d_checks_count = (int)(sizeof(windows_win_d_checks) / sizeof(windows_win_d_checks[0]));
