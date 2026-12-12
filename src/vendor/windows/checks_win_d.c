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
#include "../../config.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---------- 通用辅助（与 checks_win_a.c 同口径的小副本） ---------- */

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
    char *dstr = str_fmt("%ld", data);
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v"; av[4] = name;
    av[5] = "/t"; av[6] = "REG_DWORD"; av[7] = "/d"; av[8] = dstr;
    av[9] = "/f"; av[10] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
    free(dstr);
}

/* 排队 reg.exe add 写 DWORD（数据已是 0x 十六进制串，如 Retention 的 0xffffffff） */
static void q_reg_dword_hex(struct txn *t, const char *key, const char *name,
                            const char *data)
{
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v"; av[4] = name;
    av[5] = "/t"; av[6] = "REG_DWORD"; av[7] = "/d"; av[8] = data;
    av[9] = "/f"; av[10] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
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

/* reg query 单值：解析 "名 / 类型 / 数据"。成功返回 0 并填 type/data。 */
static int reg_query_value(const char *key, const char *name,
                           char *type_out, size_t tsz,
                           char *data_out, size_t dsz)
{
    const char *av[7];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key; av[3] = "/v";
    av[4] = name; av[5] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    int n = 0, found = -1;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n && found != 0; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        char t0[256], t1[64];
        const char *q = p;
        size_t tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(t0) - 1) t0[tl++] = *q++;
        t0[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(t1) - 1) t1[tl++] = *q++;
        t1[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        if (strcasecmp(t0, name) != 0 || t1[0] == '\0') continue;
        if (type_out) snprintf(type_out, tsz, "%s", t1);
        if (data_out) snprintf(data_out, dsz, "%s", q);
        found = 0;
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return found;
}

static int reg_query_dword(const char *key, const char *name, long *out)
{
    char type[64], data[256];
    if (reg_query_value(key, name, type, sizeof(type), data, sizeof(data)) != 0)
        return -1;
    if (strcasecmp(type, "REG_DWORD") != 0) return -1;
    char *end = NULL;
    long v = strtol(data, &end, 0); /* reg 输出为 0x 十六进制 */
    if (end == data) return -1;
    *out = v;
    return 0;
}

/* 读 REG_SZ 值：成功返回 0 并填 data；缺失/类型不符返回 -1。 */
static int reg_query_sz(const char *key, const char *name, char *data_out, size_t dsz)
{
    char type[64];
    if (reg_query_value(key, name, type, sizeof(type), data_out, dsz) != 0)
        return -1;
    if (strcasecmp(type, "REG_SZ") != 0 && strcasecmp(type, "REG_EXPAND_SZ") != 0)
        return -1;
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
    if (!text || !name || !out) return -1;
    int n = 0;
    char **lines = split_lines(text, &n);
    int rc = -1;
    for (int i = 0; i < n && rc != 0; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        char t0[256], t1[64];
        const char *q = p;
        size_t tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(t0) - 1) t0[tl++] = *q++;
        t0[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(t1) - 1) t1[tl++] = *q++;
        t1[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        if (strcasecmp(t0, name) != 0) continue;
        if (strcasecmp(t1, "REG_DWORD") != 0) continue;
        char *end = NULL;
        long v = strtol(q, &end, 0);
        if (end == q) continue;
        *out = v;
        rc = 0;
    }
    free_lines(lines, n);
    return rc;
}

int win_d_parse_reg_sz(const char *text, const char *name, char *out, size_t sz)
{
    if (!text || !name || !out || sz == 0) return -1;
    out[0] = '\0';
    int n = 0;
    char **lines = split_lines(text, &n);
    int rc = -1;
    for (int i = 0; i < n && rc != 0; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        char t0[256], t1[64];
        const char *q = p;
        size_t tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(t0) - 1) t0[tl++] = *q++;
        t0[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(t1) - 1) t1[tl++] = *q++;
        t1[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        if (strcasecmp(t0, name) != 0) continue;
        if (strcasecmp(t1, "REG_SZ") != 0 && strcasecmp(t1, "REG_EXPAND_SZ") != 0)
            continue;
        size_t len = strlen(q);
        while (len > 0 && (q[len - 1] == ' ' || q[len - 1] == '\t' || q[len - 1] == '\r'))
            len--;
        if (len >= sz) len = sz - 1;
        memcpy(out, q, len);
        out[len] = '\0';
        rc = 0;
    }
    free_lines(lines, n);
    return rc;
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
    return 0;
}

int win_d_eventlog_eval(long maxsize_bytes, int has_max,
                        long retention, int has_ret,
                        long min_maxsize_kb, long min_retention_secs)
{
    if (!has_max || !has_ret) return 2;
    if (maxsize_bytes < min_maxsize_kb * 1024L) return 1;
    if (retention == 0) return 1;
    if (retention != 0xFFFFFFFFL && retention < min_retention_secs) return 1;
    return 0;
}

int win_d_legal_notice_eval(const char *caption, const char *text,
                            int require_notice,
                            const char *exp_caption, const char *exp_text)
{
    if (!require_notice) return 0;
    if (!caption || !*caption || !text || !*text) return 1;
    if (exp_caption && *exp_caption && strcmp(caption, exp_caption) != 0) return 1;
    if (exp_text && *exp_text && strcmp(text, exp_text) != 0) return 1;
    return 0;
}

/* ---------- 服务状态采集（sc.exe query + qc） ---------- */

/* 采集服务状态：rc==0 且两段解析成功返回 0；服务未安装（sc query rc!=0，
 * 如 1060）返回 1（调用方按“未安装≈禁用”处理）；工具失败返回 -1。 */
static int collect_service(const char *svc, struct win_d_service *out)
{
    const char *avq[4];
    avq[0] = "sc.exe"; avq[1] = "query"; avq[2] = svc; avq[3] = NULL;
    EngResult q = run_av(avq);
    if (q.rc != 0 || !q.out) { eng_result_free(&q); return 1; }
    const char *avc[4];
    avc[0] = "sc.exe"; avc[1] = "qc"; avc[2] = svc; avc[3] = NULL;
    EngResult c = run_av(avc);
    if (c.rc != 0 || !c.out) {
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
                     "匿名访问已限制（RestrictAnonymous=%ld，RestrictAnonymousSAM=%ld）",
                     ra, sam);
        return 0;
    }
    if (!has_ra)
        findings_add(out, F_FAIL,
                     "RestrictAnonymous 未设置（系统默认 0，匿名用户可枚举账户/共享）");
    else if (ra < exp_ra)
        findings_add(out, F_FAIL,
                     "RestrictAnonymous=%ld 小于期望 %ld，匿名访问未充分限制", ra, exp_ra);
    else
        findings_add(out, F_PASS, "RestrictAnonymous=%ld 已达期望 %ld", ra, exp_ra);
    if (!has_sam)
        findings_add(out, F_FAIL,
                     "RestrictAnonymousSAM 未设置（系统默认 0，匿名用户可枚举 SAM 账户）");
    else if (sam < exp_sam)
        findings_add(out, F_FAIL,
                     "RestrictAnonymousSAM=%ld 小于期望 %ld，匿名 SAM 枚举未充分限制",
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
    if (reg_query_dword(WIN_D_REG_LSA, "RestrictAnonymous", &v) != 0 || v != exp_ra) {
        q_reg_dword(t, WIN_D_REG_LSA, "RestrictAnonymous", exp_ra);
        queued = 1;
    }
    if (reg_query_dword(WIN_D_REG_LSA, "RestrictAnonymousSAM", &v) != 0 || v != exp_sam) {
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
#define WIN_D_REG_SHELL "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer"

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

static int scan_ps_logging(struct findings *out)
{
    if (!win_d_is_windows()) {
        win_d_unsupported(out, "PowerShell 日志策略读取");
        return 0;
    }
    long mod = 0, sb = 0;
    int has_mod = reg_query_dword(WIN_D_REG_PS_MODULE, "EnableModuleLogging", &mod) == 0;
    int has_sb = reg_query_dword(WIN_D_REG_PS_SCRIPT, "EnableScriptBlockLogging", &sb) == 0;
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
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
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
                                        "C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log");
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
    const char *av[12];
    av[0] = "netsh.exe"; av[1] = "advfirewall"; av[2] = "set";
    av[3] = "allprofiles"; av[4] = "logging"; av[5] = "filename";
    av[6] = filename; av[7] = "maxfilesize"; av[8] = kb;
    av[9] = "droppedconnections"; av[10] = log_dropped == 1 ? "enable" : "disable";
    av[11] = NULL;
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
                         retention == 0xFFFFFFFFL ? "永不覆盖" : "满足下限");
        else if (r == 1) {
            if (has_max && maxsize < min_kb * 1024L)
                findings_add(out, F_FAIL,
                             "%s 日志 MaxSize=%ld KB 小于期望 %ld KB（证据易轮转丢失）",
                             WIN_D_EVENT_LOGS[i], maxsize / 1024, min_kb);
            if (has_ret && retention == 0)
                findings_add(out, F_FAIL,
                             "%s 日志 Retention=0（随满覆盖，旧证据会被覆盖丢失）",
                             WIN_D_EVENT_LOGS[i]);
            else if (has_ret && retention != 0xFFFFFFFFL && retention < min_secs)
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
            if (maxsize < min_kb * 1024L) {
                q_reg_dword(t, key, "MaxSize", min_kb * 1024L);
                queued = 1;
            }
            if (retention == 0 ||
                (retention != 0xFFFFFFFFL && retention < min_secs)) {
                q_reg_dword_hex(t, key, "Retention", "0xffffffff");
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
        /* 缺失按系统默认 0（要求 CAD）判 PASS：win_d_eval_dword 的 WARN
         * 在此不适用，故此处单独处理。 */
        findings_add(out, F_PASS,
                     "DisableCAD 未设置（系统默认 0，登录要求 Ctrl+Alt+Del）");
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
};
const int windows_win_d_checks_count = (int)(sizeof(windows_win_d_checks) / sizeof(windows_win_d_checks[0]));
