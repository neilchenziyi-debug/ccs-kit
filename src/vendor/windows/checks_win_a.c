/* checks_win_a.c — Windows 宽度批 A 检查 8 项（v3 M4-A，设计 §3.7）。
 *
 *   win_forensics_files        取证入口/证据文件定位（Forensics Questions / base / audit-only / 只读）
 *   win_media_files            违规媒体文件清点（Policy violations: files / base / cp-core）
 *   win_group_membership       特权组成员基线（User Policy / base / cp-core）
 *   win_account_password_state 账户密码状态（Password Policy / base / cp-core）
 *   win_required_services      场景必需服务正向验证（Insecure services / base / cp-core）
 *   win_startup_folder         Startup folder 持久化清点（Malware / base / cp-core）
 *   win_screen_lock            屏幕保护锁屏策略（Login Policy / base / cp-core）
 *   win_optional_features      可选功能基线（Insecure services / base / cp-core）
 *
 * 通则（与 vendor/windows/checks.c、checks_server.c 对齐）：
 * - 本文件绝不 include windows.h，只用 engine/config/txn/facts 接口，
 *   因此可在 Linux 上做语法检查；Windows 真机运行验证未做（M7 验收）。
 * - scan 只读：优先 eng_shell_argv 直传原生 exe（reg.exe / sc.exe /
 *   net.exe / dism.exe），PowerShell 只走 -EncodedCommand 静态脚本
 *   （动态值不进 -Command 字符串；用户名等动态值进脚本前经单引号转义，
 *   且脚本以 -EncodedCommand 编码传输）；fix 只向 txn 排队动作，
 *   destructive 动作一律走 txn/确认/隔离，绝不直接删除任何东西。
 * - 事实：本批 8 项不消费 windows.* 事实键（语义全部由直探决定），
 *   故不调用 facts_collect；需要事实的检查仍须走
 *   facts_collect_cached()（M3S-B），不得每项各调一次 facts_collect。
 * - 非 Windows 宿主：各 scan 首行即 F_UNSUPPORTED，各 fix 返回 2，
 *   不伪造 PASS/FAIL（Linux 宿主上不尝试执行任何 Windows 工具）。
 * - PowerShell 输出考虑非英文系统：枚举一律按 SID/枚举名等语言无关
 *   标识取值（组按 SID、功能 State 为 .NET 枚举名、布尔为 True/False，
 *   均为文化无关）；脚本首行统一置 $OutputEncoding 与
 *   [Console]::OutputEncoding 为 UTF-8，缓解重定向后控制台编码导致
 *   的非 ASCII 路径/用户名乱码；另加 -ExecutionPolicy Bypass，
 *   避免受限执行策略拦截 -EncodedCommand 载荷（组策略强制签名时仍
 *   会失败，届时探测失败按 WARN/F_UNSUPPORTED 诚实降级，需 M7 真机
 *   在非英文系统上复核）。reg.exe / net accounts 类英文标签解析
 *   的本地化限制与 checks.c 相同。
 * - 场景基线缺失时一律 INFO/TIP、不误判 FAIL（仿照
 *   scenario_baseline / win_server_role_baseline）：期望清单一律
 *   EV（checks.<id>.expected_values.<key>）优先、其次 [scenario]
 *   同名键；[scenario] 键只按逗号切分（成员名/功能名可含空格，
 *   不用 cfg_get_list 的空白切分）。
 * - 8 项全部 BASE（check_difficulty.c 无需登记，缺省即 BASE），
 *   无 deep 项。
 *
 * 本文件消费的配置/期望值：
 *   EV win_media_files.allowed_paths（场景白名单路径子串，空=未声明）
 *   EV win_group_membership.expected_remote_desktop_users /
 *     .expected_backup_operators / .expected_power_users（空=未声明）
 *   EV win_account_password_state.max_password_age_days（缺省 365，
 *     其次 [windows.password] pass_max_age_days）
 *   EV win_required_services.required_services（空=未声明）
 *   EV win_screen_lock.max_timeout_seconds（缺省 900，
 *     其次 [windows.screenlock] max_timeout_seconds）
 *   EV win_optional_features.required_features / .prohibited_features
 *     （空=未声明）
 *   [windows.media]  allowlist（路径子串白名单）、extensions（后缀覆盖）
 *   [windows.accounts] never_expire_allowlist（永不过期豁免账户）
 *   [windows.groups] manage_membership（bool，缺省 0：组员增删确认门）
 *   [windows.persistence] startup_allowlist（启动项白名单）、
 *     quarantine_startup（bool，缺省 0：启动项隔离确认门）
 *   [windows.features] disable_features（bool，缺省 0：功能禁用确认门）
 *   [core] destructive（bool，组员增删/功能禁用的动作级 gate，
 *     与 win_guest_admin_accounts 的移除门同语义）
 */
#include "checks_win_a.h"
#include "checks.h" /* win_admin_member_class */
#include "checks_server.h"
#include "../../config.h"
#include "../../core/facts.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../engine/winutil.h"
#include "../../util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---------- 通用辅助（与 vendor/windows/checks.c、checks_server.c 同口径的小副本） ---------- */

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

static int cfg_list_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++) if (strcasecmp(list[i], s) == 0) return 1;
    return 0;
}

/* 白名单子串匹配（路径/名含任一白名单子串即豁免，大小写不敏感）。 */
static int allowlist_has_substr(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (list[i][0] && find_ci(s, list[i])) return 1;
    return 0;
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

/* 排队 reg.exe add 写 REG_SZ（屏幕保护类值是 REG_SZ，非 DWORD） */
static void q_reg_sz(struct txn *t, const char *key, const char *name, const char *data)
{
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = key; av[3] = "/v"; av[4] = name;
    av[5] = "/t"; av[6] = "REG_SZ"; av[7] = "/d"; av[8] = data;
    av[9] = "/f"; av[10] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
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
static int win_a_is_windows(void)
{
    return eng_probe()->os == OS_WINDOWS;
}

static void win_a_unsupported(struct findings *out, const char *what)
{
    findings_add(out, F_UNSUPPORTED,
                 "非 Windows 宿主（%s 只在 Windows 上采集），本项不适用", what);
}

/* reg query 单值：解析 "名 / 类型 / 数据"。name 为空时查默认值：
 * 必须用 /ve（deep10 D-07：/v "" 查不到，真实输出显示 (Default)）。 */
static int reg_query_value(const char *key, const char *name,
                           char *type_out, size_t tsz,
                           char *data_out, size_t dsz)
{
    const char *av[7];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key;
    if (!name || !*name) {
        av[3] = "/ve"; av[4] = NULL;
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

/* ---------- 纯文本解析器（无系统接触；供 scan 与自检共用） ---------- */

int win_a_parse_kv_lines(const char *text, const char *key, char ***vals_out)
{
    if (vals_out) *vals_out = NULL;
    if (!text || !key) return 0;
    char pfx[64];
    snprintf(pfx, sizeof(pfx), "%s=", key);
    size_t plen = strlen(pfx);
    struct strvec sv = {0};
    int n = 0;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, pfx, plen) != 0) continue;
        const char *v = t + plen;
        size_t len = strlen(v);
        while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t')) len--;
        if (len == 0) continue;
        /* 单值路径不解码：PS 侧未对路径做 ccsE（Windows 路径不含
         * '|'），解码反而会把文件名里的字面 %25 还原成 % 损坏路径。
         * LNK 的 TARGET 子字段由 field_value 解码。 */
        sv_push(&sv, xstrndup(v, len));
    }
    free_lines(lines, n);
    int count = (int)sv.n;
    if (vals_out) *vals_out = sv.v;
    else sv_free(&sv);
    return count;
}

int win_a_parse_group_members(const char *text, const char *group_sid,
                              char ***members_out)
{
    if (members_out) *members_out = NULL;
    if (!text || !group_sid) return -1;
    struct strvec sv = {0};
    int n = 0;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "GROUP=", 6) != 0) continue;
        const char *bar = strchr(t + 6, '|');
        if (!bar) continue;
        size_t slen = (size_t)(bar - (t + 6));
        if (slen != strlen(group_sid) ||
            strncasecmp(t + 6, group_sid, slen) != 0)
            continue;
        const char *mem = bar + 1;
        if (strncasecmp(mem, "MEMBER=", 7) != 0) continue;
        const char *v = mem + 7;
        size_t len = strlen(v);
        while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t')) len--;
        if (len == 0) continue;
        char *kv = xstrndup(v, len);
        /* deep33 A6：新格式 name|CLASS=X|SID=Y 归一为
         * name|X|Y（win_admin_member_class 可解析）；
         * 旧格式纯名保持（类别未知，fix 不摘）。 */
        char *cls = strstr(kv, "|CLASS=");
        if (cls) {
            /* deep34 A-P2-14：归一 name|Class|SID|Enabled|pwstate */
            char *sidp = strstr(cls, "|SID=");
            char *enp = strstr(cls, "|ENABLED=");
            char *pwp = strstr(cls, "|PWSTATE=");
            char clsbuf[64] = "", sidbuf[128] = "";
            char enbuf[32] = "unknown", pwbuf[32] = "unknown";
            {
                const char *e = sidp ? sidp : cls + strlen(cls);
                size_t l = (size_t)(e - (cls + 7));
                if (l >= sizeof(clsbuf)) l = sizeof(clsbuf) - 1;
                memcpy(clsbuf, cls + 7, l); clsbuf[l] = '\0';
            }
            if (sidp) {
                const char *e = enp ? enp : sidp + strlen(sidp);
                size_t l = (size_t)(e - (sidp + 5));
                if (l >= sizeof(sidbuf)) l = sizeof(sidbuf) - 1;
                memcpy(sidbuf, sidp + 5, l); sidbuf[l] = '\0';
            }
            if (enp) {
                const char *e = pwp ? pwp : enp + strlen(enp);
                size_t l = (size_t)(e - (enp + 9));
                if (l >= sizeof(enbuf)) l = sizeof(enbuf) - 1;
                memcpy(enbuf, enp + 9, l); enbuf[l] = '\0';
            }
            if (pwp) snprintf(pwbuf, sizeof(pwbuf), "%s", pwp + 9);
            *cls = '\0';
            char enc[768];
            snprintf(enc, sizeof(enc), "%s|%s|%s|%s|%s", kv,
                     clsbuf, sidbuf, enbuf, pwbuf);
            free(kv);
            kv = xstrdup(enc);
        }
        /* 名段 ccsE 解码（类别/SID 无转义） */
        {
            char *bar = strchr(kv, '|');
            if (bar) {
                *bar = '\0';
                win_pipe_unescape(kv);
                *bar = '|';
            } else {
                win_pipe_unescape(kv);
            }
        }
        sv_push(&sv, kv);
    }
    free_lines(lines, n);
    int count = (int)sv.n;
    if (members_out) *members_out = sv.v;
    else sv_free(&sv);
    return count;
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

int win_a_parse_local_users(const char *text, struct win_a_user **users_out,
                            int *n_out)
{
    if (users_out) *users_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_a_user *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "USER=", 5) != 0) continue;
        const char *seg = t + 5;
        /* 首字段即 USER= 本身的值：取 '|' 之前整段 */
        char name[256];
        {
            const char *bar = strchr(seg, '|');
            size_t len = bar ? (size_t)(bar - seg) : strlen(seg);
            if (len >= sizeof(name)) len = sizeof(name) - 1;
            memcpy(name, seg, len);
            name[len] = '\0';
            win_pipe_unescape(name);
        }
        if (!name[0]) continue;
        int en = field_bool(seg, "ENABLED");
        int pr = field_bool(seg, "PASSREQ");
        /* deep10 D-10：PASSEXP 是 PasswordExpires 日期/空值（非布尔），
         * 不再按 True/False 解析；是否永不过期以 NEVEREXP 为准。 */
        int ne = field_bool(seg, "NEVEREXP");
        char days[32];
        long d = -1;
        if (field_value(seg, "LASTSETDAYS", days, sizeof(days)) == 0) {
            char *end = NULL;
            long v = strtol(days, &end, 10);
            if (end != days) d = v;
        }
        if (n == cap) {
            cap = cap ? cap * 2 : 8;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_a_user));
        }
        arr[n].name = xstrdup(name);
        arr[n].enabled = en < 0 ? 0 : en;
        arr[n].password_required = pr < 0 ? 1 : pr;
        arr[n].never_expires = ne < 0 ? 0 : ne;
        arr[n].password_expires = arr[n].never_expires ? 0 : 1;
        arr[n].last_set_days = d;
        n++;
    }
    free_lines(lines, nl);
    if (users_out) *users_out = arr;
    else win_a_free_users(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_a_free_users(struct win_a_user *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) free(v[i].name);
    free(v);
}

int win_a_parse_features(const char *text, struct win_a_feature **feats_out,
                         int *n_out)
{
    if (feats_out) *feats_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_a_feature *arr = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "FEATURE=", 8) != 0) continue;
        const char *seg = t + 8;
        /* 首字段即 FEATURE= 本身的值：取 '|' 之前整段 */
        char name[256];
        {
            const char *bar = strchr(seg, '|');
            size_t len = bar ? (size_t)(bar - seg) : strlen(seg);
            if (len >= sizeof(name)) len = sizeof(name) - 1;
            memcpy(name, seg, len);
            name[len] = '\0';
            win_pipe_unescape(name);
        }
        if (!name[0]) continue;
        char state[48];
        int st = -1;
        if (field_value(seg, "STATE", state, sizeof(state)) == 0)
            st = win_a_feature_state(state);
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            arr = xrealloc(arr, (size_t)cap * sizeof(struct win_a_feature));
        }
        arr[n].name = xstrdup(name);
        arr[n].state = st;
        n++;
    }
    free_lines(lines, nl);
    if (feats_out) *feats_out = arr;
    else win_a_free_features(arr, n);
    if (n_out) *n_out = n;
    return n;
}

void win_a_free_features(struct win_a_feature *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) free(v[i].name);
    free(v);
}

int win_a_feature_state(const char *state)
{
    if (!state) return -1;
    if (strcasecmp(state, "Enabled") == 0) return 1;
    if (strcasecmp(state, "Disabled") == 0) return 0;
    if (strcasecmp(state, "DisabledWithPayloadRemoved") == 0) return 0;
    if (strcasecmp(state, "EnablePending") == 0) return 2;
    if (strcasecmp(state, "DisablePending") == 0) return 3;
    return -1;
}

/* deep11 E-P2-7：Pending 态判定。EnablePending(2)/DisablePending(3)
 * 须重启才落定；方向与目标相反判 FAIL（2）、方向正确但未生效判
 * WARN（1），文案须明示需重启；fix 不在 Pending 态反向排 DISM
 * （DISM 可能拒绝或保持 Pending，复扫仍 FAIL 且无明示）。 */
int win_a_feature_pending_verdict(int state, int want_disabled)
{
    if (state == 2) return want_disabled ? 2 : 1;
    if (state == 3) return want_disabled ? 1 : 2;
    return 0;
}

int win_a_screensave_timeout_verdict(long timeout, long max_timeout)
{
    if (timeout < 0) return 2;
    if (timeout == 0) return 1; /* 0=永不触发，不是"最短超时" */
    return timeout <= max_timeout ? 0 : 1;
}

static int reg_type_token(const char *s, size_t len)
{
    static const char *const TYPES[] = {
        "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD",
        "REG_DWORD_BIG_ENDIAN", "REG_LINK", "REG_MULTI_SZ",
        "REG_RESOURCE_LIST", "REG_QWORD", "REG_NONE", NULL
    };
    for (int i = 0; TYPES[i]; i++)
        if (strlen(TYPES[i]) == len && strncasecmp(s, TYPES[i], len) == 0)
            return 1;
    return 0;
}

int win_a_parse_reg_value(const char *text, const char *name,
                          char *type_out, size_t tsz,
                          char *data_out, size_t dsz)
{
    if (type_out && tsz) type_out[0] = '\0';
    if (data_out && dsz) data_out[0] = '\0';
    if (!text) return -1;
    int want_default = (!name || !*name ||
                        strcasecmp(name, "(Default)") == 0);
    size_t nlen = want_default ? 0 : strlen(name);
    int n = 0, found = -1;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n && found != 0; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        if (strncasecmp(p, "HKEY_", 5) == 0) continue; /* 键头行 */
        const char *q;
        if (want_default) {
            /* 默认值行：<名> <REG_*> <数据>；名可为 (Default) 或本地化名
             * （可含空格），故找第一个被空白包围的 REG_* 类型 token，
             * 其前整段即值名。/ve 输出只有这一行值。 */
            q = NULL;
            for (const char *s = p; *s; s++) {
                if (*s != ' ' && *s != '\t') continue;
                const char *t = s;
                while (*t == ' ' || *t == '\t') t++;
                const char *e = t;
                while (*e && *e != ' ' && *e != '\t') e++;
                if (reg_type_token(t, (size_t)(e - t))) { q = t; break; }
            }
            if (!q) continue;
        } else {
            if (strncasecmp(p, name, nlen) != 0) continue;
            q = p + nlen;
            if (*q != ' ' && *q != '\t') continue; /* 名须整段相等 */
            while (*q == ' ' || *q == '\t') q++;
            const char *e = q;
            while (*e && *e != ' ' && *e != '\t') e++;
            if (!reg_type_token(q, (size_t)(e - q))) continue;
        }
        const char *te = q;
        while (*te && *te != ' ' && *te != '\t') te++;
        if (type_out && tsz) {
            size_t tl = (size_t)(te - q);
            if (tl >= tsz) tl = tsz - 1;
            memcpy(type_out, q, tl);
            type_out[tl] = '\0';
        }
        const char *d = te;
        while (*d == ' ' || *d == '\t') d++;
        size_t dl = strlen(d);
        while (dl > 0 && (d[dl - 1] == ' ' || d[dl - 1] == '\t' ||
                          d[dl - 1] == '\r'))
            dl--;
        int trunc = 0;
        if (data_out && dsz) {
            if (dl >= dsz) { dl = dsz - 1; trunc = 1; }
            memcpy(data_out, d, dl);
            data_out[dl] = '\0';
        }
        /* deep28 B-P2-1：截断明示返回 1，不静默当完整值 */
        found = trunc ? 1 : 0;
    }
    free_lines(lines, n);
    return found;
}

int win_a_parse_reg_dword(const char *text, const char *name, long *out)
{
    if (!out) return -1;
    *out = 0;
    if (!text || !name) return -1;
    char type[64], data[256];
    if (win_a_parse_reg_value(text, name, type, sizeof(type),
                              data, sizeof(data)) != 0)
        return -1;
    if (strcasecmp(type, "REG_DWORD") != 0) return -1;
    /* LLP64 安全（deep10 D-29 同类）：0xffffffff 用 strtoul 解析，
     * long 为 32 位时 strtol 会溢出为 LONG_MAX。 */
    char *end = NULL;
    unsigned long v = strtoul(data, &end, 0);
    if (end == data) return -1;
    if (out) *out = (long)v;
    return 0;
}

/* ---------- 纯判定辅助（数据表驱动，无系统接触） ---------- */

static const char *const WIN_A_MEDIA_EXTS[] = {
    ".mp3", ".flac", ".wav", ".ogg", ".m4a", ".aac", ".wma",
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm",
    ".mpg", ".mpeg", ".3gp",
    ".torrent", ".iso",
    NULL
};

int win_a_is_media_ext(const char *path)
{
    if (!path) return 0;
    const char *dot = strrchr(path, '.');
    if (!dot) return 0;
    for (int i = 0; WIN_A_MEDIA_EXTS[i]; i++)
        if (strcasecmp(dot, WIN_A_MEDIA_EXTS[i]) == 0) return 1;
    return 0;
}

/* 默认禁用可选功能表（公开知识；启用即 FAIL，与场景声明无关）：
 * Telnet 客户端、TFTP 客户端、SMB1 协议家族、PowerShell v2 引擎。 */
static const char *const WIN_A_DENIED_FEATURES[] = {
    "TelnetClient",
    "TFTP",
    "SMB1Protocol",
    "SMB1Protocol-Client",
    "SMB1Protocol-Server",
    "MicrosoftWindowsPowerShellV2",
    "MicrosoftWindowsPowerShellV2Root",
    NULL
};

int win_a_feature_denied(const char *name)
{
    if (!name) return 0;
    for (int i = 0; WIN_A_DENIED_FEATURES[i]; i++)
        if (strcasecmp(name, WIN_A_DENIED_FEATURES[i]) == 0) return 1;
    return 0;
}

/* IIS/FTP 观察表：启用且未声明为场景必需时 WARN，人工确认
 *（IIS/FTP 可能是场景必需服务，不得直接判 FAIL）。 */
static const char *const WIN_A_WATCH_FEATURES[] = {
    "IIS-WebServerRole",
    "IIS-WebServer",
    "IIS-FTPServer",
    "IIS-FTPSvc",
    NULL
};

int win_a_feature_watch(const char *name)
{
    if (!name) return 0;
    for (int i = 0; WIN_A_WATCH_FEATURES[i]; i++)
        if (strcasecmp(name, WIN_A_WATCH_FEATURES[i]) == 0) return 1;
    return 0;
}

struct win_a_group_sid_map {
    const char *group;
    const char *sid;
};

static const struct win_a_group_sid_map WIN_A_GROUP_SIDS[] = {
    { "Remote Desktop Users", "S-1-5-32-555" },
    { "Backup Operators",     "S-1-5-32-551" },
    { "Power Users",          "S-1-5-32-547" },
    /* deep19 P1-3：本地特权组扩全（DC 域面见 priv_groups） */
    { "Account Operators",    "S-1-5-32-548" },
    { "Server Operators",     "S-1-5-32-549" },
    { "Print Operators",      "S-1-5-32-550" },
    { "Network Configuration Operators", "S-1-5-32-556" },
    { "Hyper-V Administrators", "S-1-5-32-578" },
    { "Remote Management Users", "S-1-5-32-580" },
};

const char *win_a_group_sid(const char *group)
{
    if (!group) return NULL;
    for (size_t i = 0; i < sizeof(WIN_A_GROUP_SIDS) / sizeof(WIN_A_GROUP_SIDS[0]); i++)
        if (strcasecmp(WIN_A_GROUP_SIDS[i].group, group) == 0)
            return WIN_A_GROUP_SIDS[i].sid;
    return NULL;
}

/* 场景期望清单：deep23 真机 P0 同类——[scenario] 声明即当轮
 * ReadMe 完整基线，覆盖 baked/profile EV 预声明（旧口径 EV
 * 优先，baked 值会盖掉现场 scenario）；仅 scenario 未声明时
 * 回落 EV checks.<check_id>.expected_values.<key> 与
 * win_scenario_baseline EV 槽。[scenario] 键只按逗号切分
 * （成员名/功能名可含空格，不用 cfg_get_list 的空白切分）。
 * 返回 malloc'd 逗号串（调用方释放），未声明时返回 NULL。 */
int win_scenario_key_present_trusted(const char *key)
{
    if (!key || !cfg_get("scenario", key)) return 0;
    int src = cfg_source_of("scenario", key);
    return src == CFG_SRC_CONFIG || src == CFG_SRC_EXPLICIT ||
           src == CFG_SRC_CLI;
}
void win_csv_tokens(const char *csv, struct strvec *out)
{
    csv_tokens(csv, out);
}
int win_reg_query_classify(int rc, const char *out, const char *err)
{
    if (rc == 0) return 0;
    /* deep28 B-P1-1：reg.exe 错误走 stderr，旧口径只查 stdout
     * 且只认英文，缺失行全变采集失败。双查 + 中英文文案。 */
    static const char *const missing[] = {
        "unable to find", "找不到指定的注册表", "系统找不到指定的",
        NULL };
    static const char *const denied[] = {
        "access is denied", "拒绝访问", NULL };
    for (int i = 0; missing[i]; i++)
        if ((out && find_ci(out, missing[i])) ||
            (err && find_ci(err, missing[i])))
            return -1;
    for (int i = 0; denied[i]; i++)
        if ((out && find_ci(out, denied[i])) ||
            (err && find_ci(err, denied[i])))
            return -2;
    return -2;
}
/* deep29 B-P2-12 中央记录 */
static char g_reg_err[1024];
static int g_reg_err_n = 0;
void win_reg_error_clear(void) { g_reg_err[0] = '\0'; g_reg_err_n = 0; }
void win_reg_error_note(const char *key, const char *name, const char *why)
{
    if (g_reg_err_n == 0)
        snprintf(g_reg_err, sizeof(g_reg_err), "%s\\%s（%s）",
                 key ? key : "?", name ? name : "(Default)",
                 why ? why : "采集失败");
    g_reg_err_n++;
}
int win_reg_error_take(char *buf, size_t n)
{
    if (!g_reg_err_n) return 0;
    if (buf && n)
        snprintf(buf, n, "%s%s", g_reg_err,
                 g_reg_err_n > 1 ? " 等多处" : "");
    win_reg_error_clear();
    return 1;
}
int win_reg_query_classify_key(int rc, const char *out, const char *err,
                               const char *key)
{
    int cls = win_reg_query_classify(rc, out, err);
    if (cls != -2 || rc == 0 || !key || !*key) return cls;
    /* deep29 B-P1-5：超时/引擎错误（rc<0）不走探针直接 -2；
     * 探针须枚举父键子键清单确认目标子键确实不在清单中才判
     * 缺失（父键可查≠子键缺失，ACL 拒绝子键时父键仍可查）；
     * 只缓存 -1（缺失），-2 不缓存。
     * bx: 缺失缓存以 txn_commit_epoch 为键——fix 提交建键/写值后
     * 同进程复扫须重探针，旧口径缓存缺失整进程 stale 假 FAIL。 */
    if (rc < 0) return -2;
    static char cache_key[64][512];
    static int cache_n = 0;
    static unsigned long cache_epoch = 0;
    if (cache_epoch != txn_commit_epoch()) {
        cache_n = 0;
        cache_epoch = txn_commit_epoch();
    }
    for (int i = 0; i < cache_n; i++)
        if (strcmp(cache_key[i], key) == 0) return -1;
    /* deep30 B-P2：键长超缓冲时 parent 截断会假判缺失，
     * 不探针直接采集失败（保守方向）。 */
    if (strlen(key) >= 512) return -2;
    int result = -2;
    const char *av[4];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key; av[3] = NULL;
    EngResult r = run_av(av);
    if (r.rc == 0 && !r.truncated) result = -1; /* 键在、值缺失 */
    eng_result_free(&r);
    if (result == -2) {
        char parent[512];
        snprintf(parent, sizeof(parent), "%s", key);
        char *slash = strrchr(parent, '\\');
        if (slash && slash != parent) {
            const char *leaf = slash + 1;
            *slash = '\0';
            av[2] = parent;
            r = run_av(av);
            if (r.rc == 0 && r.out && !r.truncated) {
                /* deep33 B-P2-3：只匹配子键行——整行恰为
                 * 父键全路径+\\leaf（或其子路径），父键路径
                 * 自身重复组件（…\\Foo\\Foo）不再误判在清单。
                 * reg 输出子键为 HKEY_ 全称，与 parent 简写
                 * 经 win_reg_output_key_is_child 归一比对；
                 * leaf 须为紧随父路径的整组件。 */
                int in_list = 0;
                int nl = 0;
                char **lines = split_lines(r.out, &nl);
                for (int i = 0; i < nl && !in_list; i++) {
                    char *line = trim(lines[i]);
                    if (!win_reg_output_key_is_child(line, parent))
                        continue;
                    /* 子键行相对父路径的尾部：取最后一个
                     * 组件序列首段与 leaf 比 */
                    const char *tail = line + strlen(line);
                    /* 找父路径组件数对应的分隔：简化为尾部
                     * 须以 \\leaf 结尾或含 \\leaf\\ 且行
                     * 组件数=父组件数+1（或更多时首子组件
                     * 为 leaf 时尾部形态同判） */
                    size_t llen = strlen(line), leaflen = strlen(leaf);
                    if (llen > leaflen &&
                        line[llen - leaflen - 1] == '\\' &&
                        strcasecmp(line + llen - leaflen, leaf) == 0)
                        in_list = 1;
                    (void)tail;
                }
                free_lines(lines, nl);
                if (!in_list) result = -1;
            }
            eng_result_free(&r);
        }
    }
    if (result == -1 && cache_n < 64) {
        snprintf(cache_key[cache_n], sizeof(cache_key[0]), "%s", key);
        cache_n++;
    }
    return result;
}
/* deep30 B-P1-3：HKCU 归属以进程令牌用户为准（whoami 输出
 * DOMAIN\\user），不信可伪造的 USERNAME 环境；whoami 失败
 * 才回落 USERDOMAIN\\USERNAME 并在 cur 标注未验证。
 * operator_user 只认可信来源声明；scenario 已声明账户面
 * 却未声明 operator_user 时按归属未知判 mismatch（不再
 * 静默当一致，提权账户≠场景用户是 Win11 代测常态）。
 * 域比对：声明带域须域+名全等（OTHER\\alice ≠ 本机 alice）；
 * UPN alice@corp.example 与令牌 CORP\\alice 按本地部+域
 * 前缀比对；裸名声明只比名（本机账户假设）。 */
static void win_token_user(char *buf, size_t bufsz)
{
    static char cache[256] = "";
    static int tried = 0;
    if (!tried) {
        tried = 1;
        const char *av[] = {"whoami.exe", NULL};
        EngResult r = run_av(av);
        if (r.rc == 0 && r.out) {
            char *line = r.out;
            while (*line == ' ' || *line == '\t') line++;
            char *eol = strpbrk(line, "\r\n");
            if (eol) *eol = '\0';
            if (*line && strchr(line, '\\'))
                snprintf(cache, sizeof(cache), "%s", line);
        }
        eng_result_free(&r);
    }
    if (cache[0]) { snprintf(buf, bufsz, "%s", cache); return; }
    /* 回落 env 不缓存（自检/环境变化须即时反映） */
    const char *u = getenv("USERNAME");
    const char *d = getenv("USERDOMAIN");
    if (u && *u)
        snprintf(buf, bufsz, "%s\\%s(未验证)", d && *d ? d : "?", u);
    else
        snprintf(buf, bufsz, "(未知)");
}
int win_hkcu_operator_mismatch(char *cur, size_t csz, char *op, size_t osz)
{
    const char *decl = win_scenario_key_present_trusted("operator_user")
        ? cfg_get("scenario", "operator_user") : NULL;
    char token[256];
    win_token_user(token, sizeof(token));
    if (cur && csz) snprintf(cur, csz, "%s", token);
    if (op && osz)
        snprintf(op, osz, "%s",
                 decl && *decl ? decl : "(未声明 operator_user)");
    /* deep48 A-P2: operator_user=root/Administrator is
     * never a valid operator declaration - mismatch
     * (WARN + no HKCU writes) */
    if (decl && *decl) {
        const char *lp = strrchr(decl, '\\');
        lp = lp ? lp + 1 : decl;
        char bare[128];
        size_t bn = strcspn(lp, "@ \t,");
        if (bn >= sizeof(bare)) bn = sizeof(bare) - 1;
        memcpy(bare, lp, bn);
        bare[bn] = '\0';
        if (strcasecmp(bare, "root") == 0 ||
            strcasecmp(bare, "administrator") == 0)
            return 1;
    }
    if (!decl || !*decl) {
        /* 无 scenario 账户面时 HKCU 即运行用户自身，不报；
         * 已声明 authorized_users/admins 却缺 operator_user
         * 时归属未知，按 mismatch 处理（WARN+不写 HKCU）。 */
        return win_scenario_key_present_trusted("authorized_users") ||
               win_scenario_key_present_trusted("admins");
    }
    /* deep33 B-P1-7：whoami 失败回落 env 未验证身份直接
     * 判 mismatch（fail-closed，WARN+不写 HKCU），不再剥
     * 标注与令牌同等对待——env 可伪造。 */
    if (strstr(token, "(未验证)") || strcmp(token, "(未知)") == 0)
        return 1;
    char tok[256];
    snprintf(tok, sizeof(tok), "%s", token);
    const char *tok_bare = strrchr(tok, '\\');
    tok_bare = tok_bare ? tok_bare + 1 : tok;
    char tok_dom[128] = "";
    if (tok_bare > tok)
        snprintf(tok_dom, sizeof(tok_dom), "%.*s",
                 (int)(tok_bare - tok - 1), tok);
    const char *at = strchr(decl, '@');
    if (at && at != decl) { /* UPN */
        if (strncasecmp(decl, tok_bare, (size_t)(at - decl)) != 0 ||
            tok_bare[at - decl] != '\0')
            return 1;
        const char *udom = at + 1;
        size_t dl = strlen(tok_dom);
        return !(dl && strncasecmp(udom, tok_dom, dl) == 0 &&
                 (udom[dl] == '\0' || udom[dl] == '.'));
    }
    const char *bare = strrchr(decl, '\\');
    if (bare) {
        char decl_dom[128];
        snprintf(decl_dom, sizeof(decl_dom), "%.*s",
                 (int)(bare - decl), decl);
        /* deep33 B-P1-7：机器名取注册表 ComputerName（系统
         * 面），不用可伪造的 COMPUTERNAME env 做等价判定；
         * 注册表取不到时只有 .\\ 声明算本机且令牌域须与
         * 声明域严格比对（不假定令牌为本机）。 */
        char machine_buf[128] = "";
        {
            char type[64], data[256];
            if (reg_query_value(
                    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\"
                    "ComputerName\\ComputerName",
                    "ComputerName", type, sizeof(type),
                    data, sizeof(data)) == 0)
                snprintf(machine_buf, sizeof(machine_buf), "%s",
                         trim(data));
        }
        const char *machine = machine_buf[0] ? machine_buf : NULL;
        int decl_local = strcmp(decl_dom, ".") == 0 ||
            (machine && strcasecmp(decl_dom, machine) == 0);
        int tok_local = machine && strcasecmp(tok_dom, machine) == 0;
        if (decl_local && !tok_local && machine) return 1;
        if (decl_local && !machine) {
            /* 无机器名证据：.\\alice 无法证明令牌即本机
             * alice（域同名账户 hive 不同），保守 mismatch；
             * 声明域恰等于令牌域时走下方严格比对。 */
            if (strcmp(decl_dom, ".") == 0) return 1;
        }
        if (decl_local && tok_local)
            return strcasecmp(bare + 1, tok_bare) != 0;
        if (strcasecmp(decl_dom, tok_dom) != 0) return 1;
        return strcasecmp(bare + 1, tok_bare) != 0;
    }
    return strcasecmp(decl, tok_bare) != 0;
}
int win_cis_alias_match(const char *entry, const char *const *words)
{
    if (!entry || !words) return 0;
    char low[256];
    snprintf(low, sizeof(low), "%s", entry);
    for (char *q = low; *q; q++) *q = (char)tolower((unsigned char)*q);
    /* 整串比对（含空格别名 remote shell / file server） */
    for (int w = 0; words[w]; w++)
        if (strcmp(low, words[w]) == 0) return 1;
    /* 分词整词比对（Print Spooler -> print/spooler） */
    char *copy = xstrdup(low);
    int hit = 0;
    for (char *save = NULL, *tok = strtok_r(copy, " \t-_./", &save);
         tok && !hit; tok = strtok_r(NULL, " \t-_./", &save))
        for (int w = 0; words[w]; w++)
            if (strcmp(tok, words[w]) == 0) hit = 1;
    free(copy);
    return hit;
}
int win_scenario_any_declared(void)
{
    int nk = 0;
    char **keys = cfg_list_keys("scenario", &nk);
    int any = 0;
    for (int i = 0; i < nk && !any; i++)
        if (win_scenario_key_present_trusted(keys[i])) any = 1;
    cfg_free_list(keys, nk);
    return any;
}
char *win_a_scenario_list(const char *check_id, const char *key)
{
    if (!check_id || !*check_id || !key || !*key) return NULL;
    /* deep12 B-P1-3 槽映射：同名键直落（required_services /
     * required_software）；语义映射：required_apps←required_software、
     * prohibited_apps/prohibited_services/prohibited_rules←
     * prohibited_items、allowed_services←required_services。 */
    static const struct { const char *from, *to; } SLOT_MAP[] = {
        { "required_apps", "required_software" },
        { "prohibited_apps", "prohibited_items" },
        { "prohibited_services", "prohibited_items" },
        { "prohibited_rules", "prohibited_items" },
        { "allowed_services", "required_services" },
        { NULL, NULL }
    };
    const char *slot = key;
    for (int i = 0; SLOT_MAP[i].from; i++)
        if (strcmp(key, SLOT_MAP[i].from) == 0) slot = SLOT_MAP[i].to;
    /* deep27 B-P1-3/P1-5：来源可信才认 scenario（baked
     * [scenario] 视同未声明）；键存在（含空）即已声明——
     * 空声明=显式空基线，不看槽键、不回落 EV。 */
    /* deep43 A-P1-2 tri-state: NULL=undeclared,
     * ""=explicit empty (zero baseline, never falls back
     * to defaults/EV), non-empty=declared list */
    const char *raw = NULL;
    if (win_scenario_key_present_trusted(key)) {
        raw = cfg_get("scenario", key);
        if (!raw || !*raw) return xstrdup("");
    } else if (strcmp(slot, key) != 0 &&
               win_scenario_key_present_trusted(slot)) {
        raw = cfg_get("scenario", slot);
        if (!raw || !*raw) return xstrdup("");
    }
    if (!raw || !*raw) {
        /* deep23 收尾残余 1/2：scenario 已注入但正向义务键
         * 未声明时，baked EV（如 server2022
         * expected_default_browser=ChromeHTML）不回落驱动
         * 判定/变更，声明什么修什么。allowed/prohibited
         * 等保护性清单仍回落 EV。 */
        static const char *const positive_keys[] = {
            "required_services", "required_software",
            "required_apps", "required_features",
            "required_roles", "required_shares",
            "expected_default_browser", "authorized_users",
            "admins", "rdp_requirement",
            /* deep45 A-P2 B-8: full positive-obligation set */
            "expected_admins", "expected_users",
            "expected_account_operators",
            "expected_backup_operators",
            "expected_server_operators",
            "expected_print_operators",
            "expected_power_users",
            "expected_remote_desktop_users",
            "expected_remote_management_users",
            "expected_network_configuration_operators",
            "expected_hyperv_administrators",
            "expected_block_rules", "expected_maps",
            "required_groups", "required_group_members",
            "operator_user", "allow_guest", NULL
        };
        int is_positive = 0;
        for (int i = 0; positive_keys[i]; i++)
            if (strcmp(key, positive_keys[i]) == 0 ||
                strcmp(slot, positive_keys[i]) == 0)
                is_positive = 1;
        if (is_positive && win_scenario_any_declared())
            return NULL;
        const char *ev = profile_expected_value(check_id, key);
        if (ev && *ev) return xstrdup(ev);
        ev = profile_expected_value("win_scenario_baseline", slot);
        if (ev && *ev) return xstrdup(ev);
        return NULL;
    }
    struct strvec tv = {0};
    csv_tokens(raw, &tv);
    if (tv.n == 0) { sv_free(&tv); return xstrdup(""); }
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < tv.n; i++) {
        if (i) sb_add(&sb, ",");
        /* deep48 A-P1-3: rejoin with quotes around
         * comma/space-bearing items so the consumer's
         * second csv split keeps them one name */
        int need_q = strchr(tv.v[i], ',') != NULL;
        if (need_q) sb_add(&sb, "\"");
        sb_add(&sb, tv.v[i]);
        if (need_q) sb_add(&sb, "\"");
    }
    sv_free(&tv);
    return sb.buf ? sb.buf : NULL;
}

/* 期望整数：EV checks.<check_id>.expected_values.<key> 优先，
 * 其次 cfg_get_int(section, cfg_key, def)。EV 非数值时回落 cfg。 */
static long win_a_expected_int(const char *check_id, const char *key,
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

/* 可疑持久化标记（与 vendor/windows/checks.c 的 WIN_SUSPICIOUS_MARKERS
 * 同源；启动项路径/名命中任一即判可疑）。 */
static const char *const WIN_A_SUSPICIOUS_MARKERS[] = {
    "\\Temp\\", "AppData", "%TEMP%", "Users\\Public", "\\ProgramData\\",
    "powershell", "-enc", "http://", "https://", "mshta", "bitsadmin",
    "certutil -urlcache", "curl", "wget", "rundll32", "regsvr32 /s http",
    "wscript", "cscript", NULL
};

static int content_suspicious_win_a(const char *s)
{
    if (!s) return 0;
    for (int i = 0; WIN_A_SUSPICIOUS_MARKERS[i]; i++)
        if (find_ci(s, WIN_A_SUSPICIOUS_MARKERS[i])) return 1;
    return 0;
}

/* PowerShell 脚本公共首行：统一 UTF-8 输出编码，缓解非英文系统
 * 重定向后控制台编码导致的非 ASCII 路径/用户名乱码。 */
#define WIN_A_PS_PREAMBLE \
    "$OutputEncoding=[System.Text.Encoding]::UTF8;" \
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"

static int ends_with_ci(const char *s, const char *suffix)
{
    if (!s || !suffix) return 0;
    size_t sl = strlen(s), xl = strlen(suffix);
    return sl >= xl && strcasecmp(s + sl - xl, suffix) == 0;
}

/* ================= 1. win_forensics_files 取证入口/证据文件定位 =================
 * 设计 §3.7/§3.12：定位 README/Forensics/Scored Questions/可疑 pcap/
 * 编码文本，修复前给证据保护提示。只读定位器：找到是好事（PASS 展示），
 * 未找到只 WARN（入口位置因人而异，不误判 FAIL）；pcap 类抓包文件
 * 单独 WARN 提醒备份。audit-only：fix 恒返回 2，绝不自动改答案。 */
static int scan_win_forensics_files(struct findings *out)
{
    if (!win_a_is_windows()) {
        win_a_unsupported(out, "取证文件枚举");
        return 0;
    }
    EngResult r = run_ps_static(
        WIN_A_PS_PREAMBLE
        "$roots=@([Environment]::GetFolderPath('Desktop'),"
        "[Environment]::GetFolderPath('MyDocuments'),"
        "\"$env:USERPROFILE\\Downloads\",\"$env:PUBLIC\\Desktop\",\"$env:SystemDrive\\\");"
        /* deep12 B-P2-6：其他用户 profile 的桌面/文档/下载一并枚举
         * （CP 多账户场景取证文件常在计分账户下，非运行账户）。 */
        "Get-ChildItem -Force -Path \"$env:SystemDrive\\Users\" -Directory -ErrorAction SilentlyContinue|"
        "Where-Object{$_.Name -notin @('Public','Default','Default User','All Users')}|"
        "ForEach-Object{$roots+=@(($_.FullName+'\\Desktop'),($_.FullName+'\\Documents'),($_.FullName+'\\Downloads'))};"
        "$roots=@($roots|Where-Object{$_ -and $_ -ne '\\Desktop' -and $_ -ne '\\'});"
        "$pats=@('README*','*Forensics*','*Scored Questions*','*Scoring Report*',"
        "'*.pcap','*.pcapng','*.evtx','*.b64','*.base64');"
        "foreach($r in $roots){if(Test-Path $r){"
        "Get-ChildItem -Force -Path $r -File -ErrorAction SilentlyContinue|"
        "Where-Object{$n=$_.Name;foreach($p in $pats){if($n -like $p){return $true}}return $false}|"
        "ForEach-Object{'FOUND='+$_.FullName};"
        "Get-ChildItem -Force -Path $r -Directory -ErrorAction SilentlyContinue|"
        "Where-Object{$_.Name -like '*Forensics*' -or $_.Name -like '*Scored Questions*'}|"
        "ForEach-Object{'FOUND_DIR='+$_.FullName;"
        "Get-ChildItem -Force -Path $_.FullName -File -ErrorAction SilentlyContinue|"
        "ForEach-Object{'FOUND='+$_.FullName}}"
        "}}");
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举取证入口文件（PowerShell 查询失败：执行策略、"
                     "编码或权限问题），请人工确认桌面/文档中的 README 与 "
                     "Forensics Questions 位置");
        eng_result_free(&r);
        return 0;
    }
    char **dirs = NULL;
    int ndirs = win_a_parse_kv_lines(r.out, "FOUND_DIR", &dirs);
    char **files = NULL;
    int nfiles = win_a_parse_kv_lines(r.out, "FOUND", &files);
    eng_result_free(&r);
    for (int i = 0; i < ndirs; i++)
        findings_add(out, F_PASS, "取证问题目录：%s", dirs[i]);
    int shown = 0;
    for (int i = 0; i < nfiles; i++) {
        if (shown >= 20) break;
        /* pcap 类抓包文件单独 WARN：取证线索，修复前备份，勿删 */
        if (ends_with_ci(files[i], ".pcap") ||
            ends_with_ci(files[i], ".pcapng"))
            findings_add(out, F_WARN,
                         "可疑抓包文件（取证线索）：%s——修复前请先备份，勿删勿改",
                         files[i]);
        else
            findings_add(out, F_PASS, "取证入口/证据文件：%s", files[i]);
        shown++;
    }
    if (nfiles > shown)
        findings_add(out, F_PASS, "…另有 %d 个取证入口文件未逐条展示", nfiles - shown);
    if (ndirs == 0 && nfiles == 0)
        findings_add(out, F_WARN,
                     "未在桌面/文档/下载/公共桌面/C:\\ 根目录发现 README / "
                     "Forensics / Scored Questions / pcap 类文件，请人工确认"
                     "场景说明与取证入口位置（可能位于其他目录）");
    else
        findings_add(out, F_PASS,
                     "TIP：修复前请先备份上述取证文件与答案底稿；本项只读，"
                     "绝不自动修改答案文件（见设计 §3.12）");
    for (int i = 0; i < ndirs; i++) free(dirs[i]);
    free(dirs);
    for (int i = 0; i < nfiles; i++) free(files[i]);
    free(files);
    return 0;
}

static int fix_win_forensics_files(struct txn *t)
{
    (void)t;
    /* audit-only：取证定位器无自动修复语义，返回 2 人工研判 */
    return 2;
}

/* ================= 2. win_media_files 违规媒体文件清点 =================
 * 设计 §3.7：按后缀在用户目录/Desktop/Downloads/Public 等清点音视频/
 * 游戏/种子，排除系统与场景白名单。默认隔离（quarantine），不直接删除；
 * 位于取证目录（路径含 Forensics）的文件只列出、不隔离（取证优先，
 * 隔离前人工确认）。 */
static const char *const WIN_A_MEDIA_ROOTS_PS =
    "$roots=@([Environment]::GetFolderPath('Desktop'),"
    "[Environment]::GetFolderPath('MyDocuments'),"
    "\"$env:USERPROFILE\\Downloads\","
    "[Environment]::GetFolderPath('MyMusic'),"
    "[Environment]::GetFolderPath('MyVideos'),"
    "[Environment]::GetFolderPath('MyPictures'),$env:PUBLIC);"
    /* deep12 B-P1-1/B-P2-6：PUBLIC 缺失时按 SystemDrive 派生
     * （净化环境已传 PUBLIC，此为纵深）；其他用户 profile 的
     * 媒体目录一并枚举（AK #27 同类漏检）。 */
    "if(-not $env:PUBLIC -and $env:SystemDrive){$roots+=(\"$env:SystemDrive\\Users\\Public\")};"
    "Get-ChildItem -Force -Path \"$env:SystemDrive\\Users\" -Directory -ErrorAction SilentlyContinue|"
    "Where-Object{$_.Name -notin @('Public','Default','Default User','All Users')}|"
    "ForEach-Object{$u=$_.FullName;$roots+=@(($u+'\\Desktop'),($u+'\\Documents'),($u+'\\Downloads'),($u+'\\Music'),($u+'\\Videos'),($u+'\\Pictures'))};"
    /* deep25 B-P2-9：profile 根/AppData/ProgramData/其他盘
     * Users+根目录补枚举（旧口径只扫已知文件夹，便携工具/
     * 媒体藏 profile 根与 AppData 漏检）。递归面变大，脚本
     * 侧限量 5000 条截断（见 win_a_media_script）。 */
    "Get-ChildItem -Force -Path \"$env:SystemDrive\\Users\" -Directory -ErrorAction SilentlyContinue|"
    "ForEach-Object{$roots+=@($_.FullName,($_.FullName+'\\AppData'))};"
    "if($env:ProgramData){$roots+=$env:ProgramData};"
    "Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue|"
    "Where-Object{$_.Root -and $_.Root -ne ($env:SystemDrive+'\\')}|"
    "ForEach-Object{$roots+=@($_.Root,($_.Root+'Users'))};"
    "$roots=@($roots|Select-Object -Unique|Where-Object{$_});";

/* 媒体后缀（配置 [windows.media] extensions 覆盖时只接受纯字母数字后缀，
 * 其余丢弃，避免配置值拼进脚本造成 PowerShell 注入）。 */
static char *win_a_media_script(void)
{
    struct sbuf sb;
    sb_init(&sb);
    sb_add(&sb, WIN_A_PS_PREAMBLE);
    sb_add(&sb, WIN_A_MEDIA_ROOTS_PS);
    sb_add(&sb, "$pats=@(");
    int n = 0;
    char **exts = cfg_get_list("windows.media", "extensions", &n);
    int first = 1;
    if (exts && n > 0) {
        for (int i = 0; i < n; i++) {
            const char *e = exts[i];
            if (*e == '.') e++;
            int ok = e[0] != '\0';
            for (const char *p = e; *p; p++)
                if (!isalnum((unsigned char)*p)) ok = 0;
            if (!ok || strlen(e) > 10) continue;
            if (!first) sb_add(&sb, ",");
            sb_addf(&sb, "'*.%s'", e);
            first = 0;
        }
    }
    if (first) {
        for (int i = 0; WIN_A_MEDIA_EXTS[i]; i++) {
            if (!first) sb_add(&sb, ",");
            sb_addf(&sb, "'*%s'", WIN_A_MEDIA_EXTS[i]);
            first = 0;
        }
    }
    cfg_free_list(exts, n);
    sb_add(&sb, ");");
    /* deep31 B-P2-8：真停——Select-Object -First $remain
     * 截断 pipeline（旧口径计数满 5000 后仍全盘递归）；
     * 外层 roots 满额 break；排除 reparse point 防 junction
     * 循环。真机计时列残余。 */
    sb_add(&sb,
        "$script:mediaCount=0;"
        "foreach($r in $roots){"
        "$remain=5000-$script:mediaCount;if($remain -le 0){break};"
        "if(Test-Path $r){"
        "Get-ChildItem -Force -Path $r -Recurse -File -Include $pats "
        "-Attributes !ReparsePoint -ErrorAction SilentlyContinue|"
        "Select-Object -First $remain|ForEach-Object{"
        "$script:mediaCount++;" "'MEDIA='+$_.FullName}}}");
    return sb.buf ? sb.buf : xstrdup("");
}

/* 路径是否位于 <盘>:\Windows\ 或 <盘>:\Program Files[(x86)]\ 下
 * （锚定首分量，防 C:\evil\Windows\ 冒充）。纯函数供自检。 */
int win_a_path_is_system_dir(const char *path)
{
    if (!path || !path[0] || path[1] != ':' ||
        (path[2] != '\\' && path[2] != '/'))
        return 0;
    const char *rest = path + 3;
    return strncasecmp(rest, "Windows\\", 8) == 0 ||
           strncasecmp(rest, "Windows/", 8) == 0 ||
           strncasecmp(rest, "Program Files\\", 14) == 0 ||
           strncasecmp(rest, "Program Files/", 14) == 0 ||
           strncasecmp(rest, "Program Files (x86)\\", 20) == 0 ||
           strncasecmp(rest, "Program Files (x86)/", 20) == 0;
}

/* 媒体枚举：成功返回 0 并填 paths（malloc'd 数组，调用方逐项 free 后
 * free 数组）；探测失败返回 -1。系统路径（\Windows\、\Program Files*）
 * 与场景白名单在 C 侧过滤。 */
static int collect_media_files(char ***paths_out, int *n_out)
{
    if (paths_out) *paths_out = NULL;
    if (n_out) *n_out = 0;
    char *script = win_a_media_script();
    EngResult r = run_ps_static(script);
    free(script);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    char **all = NULL;
    int nall = win_a_parse_kv_lines(r.out, "MEDIA", &all);
    eng_result_free(&r);
    int na = 0;
    char **allow = NULL;
    const char *ev = profile_expected_value("win_media_files", "allowed_paths");
    {
        /* dd：scenario 已声明时只用 scenario allowed_paths
         * （显式空=无豁免），EV/config 旧豁免不并集；
         * 未声明才回落 EV/config。 */
        struct strvec tv = {0};
        if (win_scenario_any_declared()) {
            char *sc = win_a_scenario_list("win_media_files", "allowed_paths");
            if (sc) { csv_tokens(sc, &tv); free(sc); }
        } else if (ev && *ev) csv_tokens(ev, &tv);
        else {
            int nc = 0;
            char **cfg = cfg_get_list("windows.media", "allowlist", &nc);
            for (int i = 0; i < nc; i++) sv_push_dup(&tv, cfg[i]);
            cfg_free_list(cfg, nc);
        }
        na = (int)tv.n;
        allow = tv.v;
    }
    struct strvec sv = {0};
    for (int i = 0; i < nall; i++) {
        /* 系统路径排除（锚定盘根分量，deep10 D-17 同类：C:\\evil\\Windows\\
         * 不得冒充系统目录被排除而漏报） */
        if (win_a_path_is_system_dir(all[i]))
            continue;
        if (allow && allowlist_has_substr(allow, na, all[i])) continue;
        int dup = 0;
        for (size_t j = 0; j < sv.n; j++)
            if (strcasecmp(sv.v[j], all[i]) == 0) dup = 1;
        if (!dup) sv_push_dup(&sv, all[i]);
    }
    for (int i = 0; i < nall; i++) free(all[i]);
    free(all);
    if (allow) {
        /* EV 分支的 allow 来自 strvec（元素须逐项 free）；cfg 分支同理 */
        for (int i = 0; i < na; i++) free(allow[i]);
        free(allow);
    }
    int count = (int)sv.n;
    if (paths_out) *paths_out = sv.v;
    else sv_free(&sv);
    if (n_out) *n_out = count;
    return 0;
}

static int scan_win_media_files(struct findings *out)
{
    if (!win_a_is_windows()) {
        win_a_unsupported(out, "媒体文件枚举");
        return 0;
    }
    char **paths = NULL;
    int n = 0;
    if (collect_media_files(&paths, &n) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举媒体文件（PowerShell 查询失败：执行策略、"
                     "编码或权限问题），请人工确认用户目录中的音视频文件");
        return 0;
    }
    if (n == 0) {
        findings_add(out, F_PASS, "用户目录/Desktop/Downloads/Public 未发现违规媒体文件");
    } else {
        int shown = 0;
        for (int i = 0; i < n && shown < 20; i++, shown++)
            findings_add(out, F_FAIL, "违规媒体文件：%s", paths[i]);
        if (n > shown)
            findings_add(out, F_FAIL, "…另有 %d 个违规媒体文件未逐条展示", n - shown);
        findings_add(out, F_WARN,
                     "TIP：共 %d 个违规媒体文件（已排除系统路径与场景白名单）；"
                     "默认隔离处理（quarantine），不直接删除；位于取证目录的"
                     "文件隔离前请人工确认是否为取证证据", n);
    }
    for (int i = 0; i < n; i++) free(paths[i]);
    free(paths);
    return 0;
}

static int fix_win_media_files(struct txn *t)
{
    if (!win_a_is_windows()) return 2;
    /* deep10 D-39：隔离范围收窄——须 [core] destructive 显式开启，
     * 否则只报告（scan 已列清单），不无门隔离全部非取证路径媒体。 */
    if (!win_cp_destructive_gate()) return 2;
    char **paths = NULL;
    int n = 0;
    if (collect_media_files(&paths, &n) != 0) return 1;
    int queued = 0;
    for (int i = 0; i < n; i++) {
        /* 取证优先：路径含 Forensics 的文件只报告、不隔离 */
        if (find_ci(paths[i], "Forensics")) continue;
        if (txn_queue_quarantine(t, paths[i]) == 0) queued = 1;
    }
    for (int i = 0; i < n; i++) free(paths[i]);
    free(paths);
    return queued ? 0 : 2;
}

/* ================= 3. win_group_membership 特权组成员基线 =================
 * 设计 §3.7：Administrators 之外的 Remote Desktop Users、Backup
 * Operators、Power Users 等组与场景基线比对。组按 SID 枚举（本地化无关，
 * 不依赖组名）；Administrators 由 win_guest_admin_accounts 负责，
 * 本项不重复。基线未声明时只 INFO，不误判 FAIL。 */
static const char *const WIN_A_GROUPS[] = {
    "Remote Desktop Users", "Backup Operators", "Power Users",
    "Account Operators", "Server Operators", "Print Operators",
    "Network Configuration Operators", "Hyper-V Administrators",
    "Remote Management Users", NULL
};
/* deep19 P1-3：无基线时这些组有成员即 FAIL（日常应为空），
 * 不再仅 INFO 列名；其余组无基线维持 INFO。 */
static int win_a_group_strict_empty(const char *group)
{
    static const char *const STRICT[] = {
        "Account Operators", "Server Operators", "Print Operators",
        "Power Users", NULL
    };
    for (int i = 0; STRICT[i]; i++)
        if (strcasecmp(group, STRICT[i]) == 0) return 1;
    return 0;
}

/* 组期望成员键：EV/场景键与组名一一对应 */
static const char *win_a_group_baseline_key(const char *group)
{
    if (strcasecmp(group, "Remote Desktop Users") == 0)
        return "expected_remote_desktop_users";
    if (strcasecmp(group, "Backup Operators") == 0)
        return "expected_backup_operators";
    if (strcasecmp(group, "Power Users") == 0)
        return "expected_power_users";
    if (strcasecmp(group, "Account Operators") == 0)
        return "expected_account_operators";
    if (strcasecmp(group, "Server Operators") == 0)
        return "expected_server_operators";
    if (strcasecmp(group, "Print Operators") == 0)
        return "expected_print_operators";
    if (strcasecmp(group, "Network Configuration Operators") == 0)
        return "expected_network_configuration_operators";
    if (strcasecmp(group, "Hyper-V Administrators") == 0)
        return "expected_hyperv_administrators";
    if (strcasecmp(group, "Remote Management Users") == 0)
        return "expected_remote_management_users";
    return NULL;
}

/* 组员枚举：成功 0；deep43 A-P2-11 两态：组不存在 -2
 * （not-found，与查询失败 -1 分开计），枚举失败 -1。 */
static int collect_group_members(const char *sid, char ***members_out, int *n_out)
{
    if (members_out) *members_out = NULL;
    if (n_out) *n_out = 0;
    char *script = str_fmt(
        WIN_A_PS_PREAMBLE
        "try{$g=Get-LocalGroup -SID '%s' -ErrorAction Stop;"
        "Get-LocalGroupMember -SID '%s'|ForEach-Object{"
        "$m=$_.Name -replace ('^'+[regex]::Escape($env:COMPUTERNAME)+'\\\\'),'');"
        /* deep33 A6 + deep34 A-P2-14：ObjectClass/SID/Enabled/
         * pwstate 同 Administrators 明细口径 */
        "$en='unknown';$pw='unknown';"
        "try{$u=Get-LocalUser -SID $_.SID -ErrorAction Stop;"
        "$en=[string]$u.Enabled;"
        "if($null -eq $u.PasswordLastSet){$pw='unknown'}"
        "elseif($u.PasswordExpires -and $u.PasswordExpires -lt (Get-Date)){$pw='expired'}"
        "else{$pw='ok'}}catch{};"
        "'GROUP=%s|MEMBER='+(ccsE $m)+'|CLASS='+$_.ObjectClass+'|SID='+$_.SID.Value+'|ENABLED='+$en+'|PWSTATE='+$pw}}"
        "catch{if($_.FullyQualifiedErrorId -match 'GroupNotFound|ObjectNotFound|ItemNotFound|CannotFind'){'GROUP=%s|NOTFOUND=1'}else{'GROUP=%s|ERROR=1'}}",
        sid, sid, sid, sid, sid);
    EngResult r = run_ps_static(script);
    free(script);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    if (find_ci(r.out, "|NOTFOUND=1")) {
        eng_result_free(&r);
        return -2;
    }
    if (find_ci(r.out, "|ERROR=1")) { eng_result_free(&r); return -1; }
    char **members = NULL;
    int n = win_a_parse_group_members(r.out, sid, &members);
    eng_result_free(&r);
    if (members_out) *members_out = members;
    else {
        for (int i = 0; i < n; i++) free(members[i]);
        free(members);
    }
    if (n_out) *n_out = n;
    return 0;
}

/* SID → 本地组名（net localgroup 需本地化组名；SID 翻译与
 * checks.c 的 win_admin_group_name 同源）。成功返回 0。 */
static int win_a_group_name_by_sid(const char *sid, char *out, size_t sz)
{
    out[0] = '\0';
    char *script = str_fmt(
        "(New-Object System.Security.Principal.SecurityIdentifier '%s')"
        ".Translate([System.Security.Principal.NTAccount]).Value.Split('\\\\')[1]",
        sid);
    EngResult r = run_ps_static(script);
    free(script);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    char *tr = trim(r.out);
    if (!*tr) { eng_result_free(&r); return -1; }
    snprintf(out, sz, "%s", tr);
    eng_result_free(&r);
    return 0;
}

static int scan_win_group_membership(struct findings *out)
{
    if (!win_a_is_windows()) {
        win_a_unsupported(out, "特权组成员枚举");
        return 0;
    }
    for (int g = 0; WIN_A_GROUPS[g]; g++) {
        const char *group = WIN_A_GROUPS[g];
        const char *sid = win_a_group_sid(group);
        char **members = NULL;
        int n = 0;
        const char *key = win_a_group_baseline_key(group);
        int crc = collect_group_members(sid, &members, &n);
        if (crc == -2) {
            /* deep43 A-P2-11: not-found separate from error */
            char *expected0 =
                win_a_scenario_list("win_group_membership", key);
            if (expected0 && *expected0)
                findings_add(out, F_FAIL,
                             "特权组 %s 不存在，但基线 %s 声明了期望成员 %s"
                             "（组缺失与查询失败分开计）",
                             group, key, expected0);
            else
                findings_add(out, F_PASS,
                             "INFO：特权组 %s 不存在（未声明期望成员，"
                             "不计错误）", group);
            free(expected0);
            continue;
        }
        if (crc != 0) {
            findings_add(out, F_WARN,
                         "无法枚举组 %s 的成员（查询失败，非组不存在），"
                         "请人工确认", group);
            continue;
        }
        /* deep43 A-P2-11: MANUAL commands cite the
         * localized group name (net localgroup needs it) */
        char local_gname[128];
        const char *gname = group;
        if (win_a_group_name_by_sid(sid, local_gname,
                                    sizeof(local_gname)) == 0 &&
            local_gname[0])
            gname = local_gname;
        char *expected = win_a_scenario_list("win_group_membership", key);
        if (!expected && win_a_group_strict_empty(group) && n > 0) {
            for (int i = 0; i < n; i++) {
                char mname[256];
                int mcls = win_admin_member_class(members[i], mname,
                                                  sizeof(mname));
                findings_add(out, mcls == 0 ? F_FAIL : F_WARN,
                             "特权组 %s 成员 %s%s（该组日常应为空且未声明基线 %s；"
                             "MANUAL：先确认非嵌套组/服务账户，再 net localgroup "
                             "\"%s\" %s /delete，或声明基线后复扫）",
                             group, mname,
                             mcls == 1 ? "（嵌套组，fix 永不自动摘）" :
                             mcls < 0 ? "（类别未知，fix 不自动摘）" : "",
                             key, gname, mname);
            }
        } else if (!expected) {
            findings_add(out, F_PASS,
                         "INFO：组 %s 共 %d 名成员（未声明场景基线 %s，仅提示）",
                         group, n, key);
            for (int i = 0; i < n; i++) {
                char mname[256];
                win_admin_member_class(members[i], mname, sizeof(mname));
                findings_add(out, F_PASS, "  组 %s 成员：%s", group, mname);
            }
        } else {
            for (int i = 0; i < n; i++) {
                char mname[256];
                int mcls = win_admin_member_class(members[i], mname,
                                                  sizeof(mname));
                if (!csv_has(expected, mname))
                    findings_add(out, mcls == 0 ? F_FAIL : F_WARN,
                                 "基线外组成员：组 %s 有 %s%s；MANUAL：先确认非嵌套组/"
                                 "服务账户，再 net localgroup \"%s\" %s /delete",
                                 group, mname,
                                 mcls == 1 ? "（嵌套组，fix 永不自动摘）" :
                                 mcls < 0 ? "（类别未知，fix 不自动摘）" : "",
                                 gname, mname);
            }
            struct strvec tv = {0};
            csv_tokens(expected, &tv);
            for (size_t i = 0; i < tv.n; i++) {
                int found = 0;
                for (int j = 0; j < n; j++) {
                    char mname[256];
                    win_admin_member_class(members[j], mname,
                                           sizeof(mname));
                    if (strcasecmp(tv.v[i], mname) == 0) found = 1;
                }
                if (!found)
                    findings_add(out, F_FAIL, "期望成员不在组内：组 %s 缺 %s", group, tv.v[i]);
            }
            sv_free(&tv);
        }
        free(expected);
        for (int i = 0; i < n; i++) free(members[i]);
        free(members);
    }
    return 0;
}

/* deep43 A-P2-13: well-known / service SIDs are never
 * auto-removed by baseline convergence (SYSTEM, LOCAL/
 * NETWORK SERVICE, NT SERVICE S-1-5-80-*, builtin groups
 * S-1-5-32-*, Everyone/Authenticated/Anonymous/SERVICE). */
static int win_a_sid_never_remove(const char *sid)
{
    if (!sid || !*sid) return 0;
    static const char *const WK[] = {
        "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-6",
        "S-1-5-7", "S-1-5-11", "S-1-1-0", NULL
    };
    for (int i = 0; WK[i]; i++)
        if (strcasecmp(sid, WK[i]) == 0) return 1;
    if (strncasecmp(sid, "S-1-5-80-", 9) == 0) return 1;
    if (strncasecmp(sid, "S-1-5-32-", 9) == 0) return 1;
    return 0;
}

static int win_a_is_operator(const char *name);
static int fix_win_group_membership(struct txn *t)
{
    if (!win_a_is_windows()) return 2;
    /* deep14+deep33 A2：DC/角色未知时 net localgroup 改的
     * 可能是域本地组，成员机式组员增删不执行 */
    if (win_server_host_is_dc() != 0) return 2;
    /* 组员增删是动作级 gate：须 [windows.groups] manage_membership
     * 与 [core] destructive 双开（与 win_guest_admin_accounts 的
     * 移除门同语义），否则返回 2 由人工确认。 */
    if (!win_cp_gate(cfg_get_bool("windows.groups",
                                  "manage_membership", 0)))
        return 2;
    int queued = 0;
    /* bx: current-operator SID is loop-invariant; collect once
     * (was one PowerShell call per group, up to 9). */
    char cur_sid[128] = "";
    {
        EngResult cr = run_ps_static(
            "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value");
        if (cr.rc == 0 && cr.out)
            snprintf(cur_sid, sizeof(cur_sid), "%s", trim(cr.out));
        eng_result_free(&cr);
    }
    for (int g = 0; WIN_A_GROUPS[g]; g++) {
        const char *group = WIN_A_GROUPS[g];
        const char *sid = win_a_group_sid(group);
        const char *key = win_a_group_baseline_key(group);
        char *expected = win_a_scenario_list("win_group_membership", key);
        if (!expected && win_a_group_strict_empty(group))
            expected = xstrdup(""); /* strict-empty: remove all unprotected */
        if (!expected) continue;
        char **members = NULL;
        int n = 0;
        if (collect_group_members(sid, &members, &n) != 0) {
            free(expected);
            continue;
        }
        char gname[128];
        if (win_a_group_name_by_sid(sid, gname, sizeof(gname)) != 0) {
            free(expected);
            for (int i = 0; i < n; i++) free(members[i]);
            free(members);
            continue;
        }
        /* deep33 A6：期望成员无一在组内时不摘现有成员
         * （名单写错防清空）；嵌套组/未知类永不摘；当前
         * 操作者（SID 比对令牌）永不摘。 */
        int expected_present = (expected[0] == '\0'); /* explicit zero baseline */
        for (int i = 0; i < n; i++) {
            char mname[256];
            int mcls = win_admin_member_class(members[i], mname,
                                              sizeof(mname));
            /* deep34 A-P2-14：期望成员须用户类+启用+pwstate ok
             * 才算可用在场（嵌套组/禁用/过期不算） */
            if (mcls != 0 || !csv_has(expected, mname)) continue;
            const char *f[5];
            int nf = 0;
            char *copy = xstrdup(members[i]);
            char *save = NULL;
            for (char *tok = strtok_r(copy, "|", &save);
                 tok && nf < 5; tok = strtok_r(NULL, "|", &save))
                f[nf++] = tok;
            if (nf >= 5 && strcasecmp(f[3], "True") == 0 &&
                strcasecmp(f[4], "ok") == 0)
                expected_present = 1;
            free(copy);
        }
        for (int i = 0; expected_present && i < n; i++) {
            char mname[256];
            int mcls = win_admin_member_class(members[i], mname,
                                              sizeof(mname));
            if (mcls != 0) continue; /* 组/未知永不摘 */
            if (csv_has(expected, mname)) continue;
            /* SID 为第 3 字段（name|Class|SID|Enabled|pwstate） */
            char msidbuf[128] = "";
            {
                const char *b1 = strchr(members[i], '|');
                const char *b2 = b1 ? strchr(b1 + 1, '|') : NULL;
                const char *b3 = b2 ? strchr(b2 + 1, '|') : NULL;
                if (b2) {
                    size_t l = b3 ? (size_t)(b3 - (b2 + 1))
                                  : strlen(b2 + 1);
                    if (l >= sizeof(msidbuf)) l = sizeof(msidbuf) - 1;
                    memcpy(msidbuf, b2 + 1, l);
                    msidbuf[l] = '\0';
                }
            }
            if (win_a_sid_never_remove(msidbuf)) {
                ccs_fix_skip_reason_set(
                    "win_group_membership MANUAL：基线外成员为 "
                    "well-known/服务 SID，未自动摘组（勿摘标记）");
                continue;
            }
            if (!cur_sid[0]) {
                ccs_fix_skip_reason_set(
                    "win_group_membership MANUAL：当前操作者 SID 采集失败，"
                    "未自动摘组（fail-closed 防锁死）");
                continue;
            }
            if (win_a_is_operator(mname)) {
                ccs_fix_skip_reason_set(
                    "win_group_membership MANUAL：operator_user 为"
                    "基线外组成员，未自动摘组（防 autologin 误伤）");
                continue;
            }
            if (msidbuf[0] &&
                strcasecmp(msidbuf, cur_sid) == 0) {
                ccs_fix_skip_reason_set(
                    "win_group_membership MANUAL：当前操作者为"
                    "基线外组成员，未自动摘组（防锁死）");
                continue;
            }
            const char *av[6];
            av[0] = "net.exe"; av[1] = "localgroup"; av[2] = gname;
            av[3] = mname; av[4] = "/delete"; av[5] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
            queued = 1;
        }
        if (!expected_present && n > 0)
            ccs_fix_skip_reason_set(
                "win_group_membership MANUAL：期望成员无一在组内，"
                "未摘除现有成员（防名单写错清空），请人工核对");
        struct strvec tv = {0};
        csv_tokens(expected, &tv);
        for (size_t i = 0; i < tv.n; i++) {
            int found = 0;
            for (int j = 0; j < n; j++) {
                char mname[256];
                win_admin_member_class(members[j], mname, sizeof(mname));
                if (strcasecmp(tv.v[i], mname) == 0) found = 1;
            }
            if (found) continue;
            const char *av[6];
            av[0] = "net.exe"; av[1] = "localgroup"; av[2] = gname;
            av[3] = tv.v[i]; av[4] = "/add"; av[5] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
            queued = 1;
        }
        sv_free(&tv);
        free(expected);
        for (int i = 0; i < n; i++) free(members[i]);
        free(members);
    }
    return queued ? 0 : 2;
}

/* ================= 4. win_account_password_state 账户密码状态 =================
 * 设计 §3.7：检查空密码可登录迹象、PasswordRequired、PasswordExpires、
 * 密码年龄；无法验证真实强度（哈希不可逆，强度面以 win_password_policy
 * 为准）。fix 只做：要求密码（net user /passwordreq:yes）、取消永不过期、
 * 强制下次登录改密（WinNT PasswordExpired）；绝不自动写入统一密码，
 * 批量改密请人工操作。 */
static int collect_local_users(struct win_a_user **users_out, int *n_out)
{
    if (users_out) *users_out = NULL;
    if (n_out) *n_out = 0;
    EngResult r = run_ps_static(
        WIN_A_PS_PREAMBLE
        "Get-LocalUser|ForEach-Object{$d=-1;"
        "if($_.PasswordLastSet){$d=(New-TimeSpan -Start $_.PasswordLastSet -End (Get-Date)).Days};"
        "'USER='+(ccsE $_.Name)+'|ENABLED='+$_.Enabled+'|PASSREQ='+$_.PasswordRequired+"
        "'|PASSEXP='+$_.PasswordExpires+'|NEVEREXP='+$_.PasswordNeverExpires+"
        "'|LASTSETDAYS='+$d}");
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    struct win_a_user *users = NULL;
    int n = 0;
    win_a_parse_local_users(r.out, &users, &n);
    eng_result_free(&r);
    if (users_out) *users_out = users;
    else win_a_free_users(users, n);
    if (n_out) *n_out = n;
    return 0;
}

extern const char *ccs_scenario_operator_user(void);
static int win_a_is_operator(const char *name)
{
    const char *op = ccs_scenario_operator_user();
    return op && name && strcasecmp(op, name) == 0;
}
/* Win11 89pts 残余修复：强制下次登录改密默认关。CP 镜像账户密码
 * 年龄普遍数百天（真机 473 天），全员 PasswordExpired 不得分（年龄
 * 面非计分项，89 分残余只有 LimitBlankPasswordUse），却让每个授权
 * 账户下次登录被迫改密、可能打断场景/计分登录。须显式开门才执行：
 * EV win_account_password_state.force_expire_aged=1 或
 * [windows.password] force_expire_aged=true。operator 恒豁免。 */
static int win_a_force_expire_aged(void)
{
    const char *ev = profile_expected_value(
        "win_account_password_state", "force_expire_aged");
    if (ev && *ev)
        return strcasecmp(ev, "1") == 0 || strcasecmp(ev, "true") == 0 ||
               strcasecmp(ev, "yes") == 0 || strcasecmp(ev, "on") == 0;
    return cfg_get_bool("windows.password", "force_expire_aged", 0);
}
static int scan_win_account_password_state(struct findings *out)
{
    if (!win_a_is_windows()) {
        win_a_unsupported(out, "本地账户密码状态枚举");
        return 0;
    }
    /* 空密码可远程登录迹象：LimitBlankPasswordUse=0 允许空密码账户
     * 网络登录（默认 1 仅限控制台登录）。 */
    long v;
    if (reg_query_dword("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
                        "LimitBlankPasswordUse", &v) == 0) {
        if (v == 0)
            findings_add(out, F_FAIL,
                         "空密码可登录迹象：HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse 现值 0 目标 1（空密码账户"
                         "可网络登录）");
        else
            findings_add(out, F_PASS,
                         "空密码登录已限制（HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse=%ld 目标 1）", v);
    } else {
        /* deep12 B-P2-4（AK #17）：须显式 =1，缺失判 FAIL 使
         * auto 触发 fix 写入（旧 WARN + fix 不写缺失值永不收敛）。 */
        findings_add(out, F_FAIL,
                     "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse 未设置 现值 缺失 目标 1（AK #17 要求显式设为 1，"
                     "缺失虽默认仅限控制台登录但未显式配置）");
    }
    if (win_server_host_is_dc() != 0) {
        findings_add(out, win_server_host_is_dc() == 1 ? F_PASS : F_UNSUPPORTED,
                     win_server_host_is_dc() == 1
                         ? "INFO：DC 无本地账户，账户密码面跳过（域账户面 audit-only）"
                         : "DC 身份未知，账户密码面无法判定（保守跳过，MANUAL 复核）");
        return 0;
    }
    struct win_a_user *users = NULL;
    int n = 0;
    if (collect_local_users(&users, &n) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举本地账户（Get-LocalUser 执行失败），"
                     "无法判定账户密码状态");
        return 0;
    }
    long max_age = win_a_expected_int("win_account_password_state",
                                      "max_password_age_days",
                                      "windows.password", "pass_max_age_days",
                                      365);
    int nallow = 0;
    char **allow = cfg_get_list("windows.accounts", "never_expire_allowlist", &nallow);
    int ndisabled = 0;
    int force_expire = win_a_force_expire_aged();
    for (int i = 0; i < n; i++) {
        if (!users[i].enabled) { ndisabled++; continue; }
        int bad = 0;
        /* operator（自动登录账号）密码面全豁免：不要求密码、
         * 永不过期、超期/未设置都只提示，fix 一律不动（旧口径
         * 只豁免超期，passwordreq/never_expires 仍判 FAIL 且
         * fix 会改 operator，与红线不一致）。 */
        if (win_a_is_operator(users[i].name)) {
            findings_add(out, F_PASS,
                         "INFO：operator 账户 %s 密码状态按场景声明豁免"
                         "（PasswordRequired=%s，永不过期=%s，年龄 %ld 天），"
                         "fix 不动其密码面",
                         users[i].name,
                         users[i].password_required ? "True" : "False",
                         users[i].never_expires ? "True" : "False",
                         users[i].last_set_days);
            continue;
        }
        if (!users[i].password_required) {
            findings_add(out, F_FAIL,
                         "账户 %s 未要求密码（PasswordRequired=False，可空密码登录）",
                         users[i].name);
            bad = 1;
        }
        if (users[i].never_expires) {
            if (allow && cfg_list_has(allow, nallow, users[i].name))
                findings_add(out, F_PASS,
                             "账户 %s 密码永不过期（在 never_expire_allowlist 内，豁免）",
                             users[i].name);
            else {
                findings_add(out, F_FAIL,
                             "账户 %s 密码永不过期（PasswordNeverExpires=True）",
                             users[i].name);
                bad = 1;
            }
        }
        if (users[i].last_set_days < 0 || users[i].last_set_days > max_age) {
            if (force_expire) {
                findings_add(out, F_FAIL,
                             "账户 %s 密码%s（年龄 %ld 天，上限 %ld 天；"
                             "force_expire_aged 已开，fix 将强制下次登录改密）",
                             users[i].name,
                             users[i].last_set_days < 0
                                 ? "从未设置或年龄未知" : "超期",
                             users[i].last_set_days, max_age);
                bad = 1;
            } else
                /* 默认不开强制改密：只 WARN 提示，不判 FAIL
                 * 触发无谓 fix（见 win_a_force_expire_aged）。 */
                findings_add(out, F_WARN,
                             "账户 %s 密码%s（年龄 %ld 天，上限 %ld 天）；"
                             "MANUAL：人工改密，或显式开 EV "
                             "win_account_password_state.force_expire_aged=1 "
                             "后 fix 强制下次登录改密（默认关，防全员被迫改密）",
                             users[i].name,
                             users[i].last_set_days < 0
                                 ? "从未设置或年龄未知" : "超期",
                             users[i].last_set_days, max_age);
        }
        if (!bad)
            findings_add(out, F_PASS,
                         "账户 %s 密码状态正常（要求密码、会过期、年龄 %ld 天 ≤ %ld 天）",
                         users[i].name, users[i].last_set_days, max_age);
    }
    if (ndisabled > 0)
        findings_add(out, F_PASS, "INFO：%d 个已禁用账户跳过密码状态判定", ndisabled);
    findings_add(out, F_PASS,
                 "INFO：无法验证密码真实强度（哈希不可逆）；强度面以 "
                 "win_password_policy 为准");
    cfg_free_list(allow, nallow);
    win_a_free_users(users, n);
    return 0;
}

static int fix_win_account_password_state(struct txn *t)
{
    if (!win_a_is_windows()) return 2;
    int queued = 0;
    /* LimitBlankPasswordUse 恒修且最先排队：与账户枚举成败、
     * DC 身份无关（DC 同样适用）。旧口径枚举失败/DC 早退在
     * 写注册表之前，真机靠 --exclude 整项排除防强制改密时
     * 这一分也连带丢掉（89/100 残余之一）。 */
    long v;
    if (!(reg_query_dword("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
                          "LimitBlankPasswordUse", &v) == 0 && v == 1)) {
        q_reg_dword(t, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
                    "LimitBlankPasswordUse", 1);
        queued = 1;
    }
    if (win_server_host_is_dc() != 0) {
        /* da：DC 或身份未知都跳过账户面（未知时实际可能是 DC，
         * net user/Set-LocalUser 会改域账户面）；LimitBlank 已排队。 */
        if (!queued)
            ccs_fix_skip_reason_set(
                "DC/身份未知，账户密码面跳过（LimitBlankPasswordUse 已达标）");
        else
            ccs_fix_skip_reason_set(
                "partial: LimitBlankPasswordUse=1 已排队；DC/身份未知，"
                "账户密码面跳过（MANUAL 复核）");
        return queued ? 0 : 2;
    }
    struct win_a_user *users = NULL;
    int n = 0;
    if (collect_local_users(&users, &n) != 0) {
        if (queued) {
            ccs_fix_skip_reason_set(
                "partial: LimitBlankPasswordUse=1 已排队；本地账户枚举失败，"
                "账户密码面未修（MANUAL 复核）");
            return 0;
        }
        return 1;
    }
    int nallow = 0;
    char **allow = cfg_get_list("windows.accounts", "never_expire_allowlist", &nallow);
    long max_age = win_a_expected_int("win_account_password_state",
                                      "max_password_age_days",
                                      "windows.password", "pass_max_age_days",
                                      365);
    int force_expire = win_a_force_expire_aged();
    for (int i = 0; i < n; i++) {
        if (!users[i].enabled) continue;
        if (win_a_is_operator(users[i].name)) continue;
        if (!users[i].password_required) {
            const char *av[5];
            av[0] = "net.exe"; av[1] = "user"; av[2] = users[i].name;
            av[3] = "/passwordreq:yes"; av[4] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
            queued = 1;
        }
        if (users[i].never_expires &&
            !(allow && cfg_list_has(allow, nallow, users[i].name))) {
            char *esc = ps_sq_escape(users[i].name);
            char *script = str_fmt("Set-LocalUser -Name '%s' -PasswordNeverExpires $false",
                                   esc);
            free(esc);
            q_ps(t, script, 1);
            free(script);
            queued = 1;
        }
        /* 密码超期/从未设置：强制下次登录改密（WinNT PasswordExpired），
         * 不自动写入统一密码；批量改密请人工操作。 */
        /* force_expire_aged explicit gate only (default off);
         * operator already skipped above. */
        if (force_expire &&
            (users[i].last_set_days < 0 || users[i].last_set_days > max_age)) {
            char *esc = ps_sq_escape(users[i].name);
            char *script = str_fmt(
                "$u=[ADSI]('WinNT://./'+'%s');$u.PasswordExpired=1;$u.SetInfo()",
                esc);
            free(esc);
            q_ps(t, script, 1);
            free(script);
            queued = 1;
        }
    }
    cfg_free_list(allow, nallow);
    win_a_free_users(users, n);
    return queued ? 0 : 2;
}

/* ================= 5. win_required_services 场景必需服务正向验证 =================
 * 设计 §3.7：对场景声明服务做 installed/enabled/running 正向验证，
 * 修复后复扫。语义与 win_server_role_services 的三态判定一致
 *（eng_service IS_ENABLED/IS_ACTIVE：0=真、1=假、-1=不可判定）；
 * 场景未声明时只 INFO，不误判 FAIL。fix 只排队 ENABLE/START，
 * 绝不默认重启关键服务；未安装的服务不排队（sc query 探活）。 */
/* bx: one sc qc + one sc query per service, outputs reused for
 * en/ac/st/installed. Previously scan ran IS_ENABLED (qc) +
 * IS_ACTIVE (query) + start_type (qc again) + installed (query
 * again); fix likewise duplicated both. Semantics preserved
 * exactly: en/st from qc (1060 missing -> en=1, st=-1; other
 * failure/truncation -> en=st=-1; st 0..3 en=0, st 4 en=1),
 * ac/installed from query (rc 0 -> installed; STATE 4 ac=0,
 * STATE 1 ac=1, pending/other ac=-1; 1060 ac=1). */
struct win_a_svc_probe { int en, ac, st, installed; };
static struct win_a_svc_probe win_a_svc_probe_of(const char *svc)
{
    struct win_a_svc_probe pr = { -1, -1, -1, 0 };
    const char *av[4];
    av[0] = "sc.exe"; av[1] = "qc"; av[2] = svc; av[3] = NULL;
    EngResult r = run_av(av);
    if (r.rc == 0 && r.out && !r.truncated) {
        pr.st = win_sc_start_type(r.out);
        if (pr.st >= 0 && pr.st <= 3) pr.en = 0;
        else if (pr.st == 4) pr.en = 1;
    } else if ((r.out && win_sc_error_is(r.out, 1060)) ||
               (r.err && win_sc_error_is(r.err, 1060)))
        pr.en = 1; /* missing service: IS_ENABLED false */
    eng_result_free(&r);
    av[1] = "query";
    r = run_av(av);
    pr.installed = (r.rc == 0);
    if (r.rc == 0 && r.out && !r.truncated) {
        int state = win_sc_state(r.out);
        if (state == 4) pr.ac = 0;
        else if (state == 1) pr.ac = 1;
    } else if ((r.out && win_sc_error_is(r.out, 1060)) ||
               (r.err && win_sc_error_is(r.err, 1060)))
        pr.ac = 1;
    eng_result_free(&r);
    return pr;
}
static int scan_win_required_services(struct findings *out)
{
    if (!win_a_is_windows()) {
        win_a_unsupported(out, "场景必需服务验证");
        return 0;
    }
    char *required = win_a_scenario_list("win_required_services", "required_services");
    if (!required) {
        findings_add(out, F_PASS,
                     "INFO：未声明场景必需服务（[scenario] required_services / "
                     "EV checks.win_required_services.expected_values.required_services），"
                     "仅提示，不误判");
        return 0;
    }
    struct strvec tv = {0};
    csv_tokens(required, &tv);
    for (size_t i = 0; i < tv.n; i++) {
        const char *svc = tv.v[i];
        /* deep36 A-P2：显示名声明归一为服务 Name 查询 */
        char canon[256];
        eng_win_service_canonical(svc, canon, sizeof(canon));
        struct win_a_svc_probe pr = win_a_svc_probe_of(canon);
        int en = pr.en, ac = pr.ac, st = pr.st;
        /* deep50 A-P2-3: distinguish not-installed /
         * disabled / StartType unknown; never PASS
         * Automatic on unknown evidence */
        if (!pr.installed) {
            findings_add(out, F_FAIL,
                         "场景必需服务 %s 未安装（sc query 探活失败）；MANUAL：安装对应角色/功能或修正 required_services 声明",
                         svc);
        } else if (st == 4) {
            findings_add(out, F_FAIL,
                         "场景必需服务 %s StartType=Disabled(4)（已禁用，fix 将设 Automatic 并拉起）",
                         svc);
        } else if (en == 0 && ac == 0 && st == 3) {
            findings_add(out, F_WARN,
                         "场景必需服务 %s：正在运行但 StartType=Manual(3)（非 Automatic，重启后不自启；fix 将设 Automatic）",
                         svc);
        } else if (en == 0 && ac == 0 && st == 2) {
            findings_add(out, F_PASS, "场景必需服务 %s：已启用（Automatic）、正在运行", svc);
        } else if (en == 0 && ac == 0 && (st == 0 || st == 1)) {
            findings_add(out, F_WARN,
                         "场景必需服务 %s：正在运行但 StartType=%d（Boot/System，非 Automatic 口径），请人工确认",
                         svc, st);
        } else if (en == 0 && ac == 0) {
            findings_add(out, F_WARN,
                         "场景必需服务 %s：正在运行但 StartType 无法判定（sc qc 查询失败），不报 Automatic，请人工确认",
                         svc);
        } else if (en == 1) {
            findings_add(out, F_FAIL, "场景必需服务 %s 未启用（IS_ENABLED 假）", svc);
        } else if (en < 0 && ac < 0) {
            findings_add(out, F_WARN,
                         "场景必需服务 %s 启用与运行状态均无法判定"
                         "（enabled rc=%d, active rc=%d），请人工确认", svc, en, ac);
        } else if (en < 0) {
            findings_add(out, F_WARN,
                         "场景必需服务 %s 启用状态无法判定（rc=%d），请人工确认", svc, en);
            if (ac == 1)
                findings_add(out, F_FAIL, "场景必需服务 %s 未运行", svc);
        } else { /* en == 0 */
            if (ac == 1)
                findings_add(out, F_FAIL, "场景必需服务 %s 已启用但未运行", svc);
            else
                findings_add(out, F_WARN,
                             "场景必需服务 %s 运行状态无法判定（rc=%d），请人工确认",
                             svc, ac);
        }
    }
    sv_free(&tv);
    free(required);
    return 0;
}

static int fix_win_required_services(struct txn *t)
{
    if (!win_a_is_windows()) return 2;
    char *required = win_a_scenario_list("win_required_services", "required_services");
    if (!required) return 2;
    int queued = 0;
    struct strvec tv = {0};
    csv_tokens(required, &tv);
    for (size_t i = 0; i < tv.n; i++) {
        const char *svc = tv.v[i];
        char canon[256];
        eng_win_service_canonical(svc, canon, sizeof(canon));
        struct win_a_svc_probe pr = win_a_svc_probe_of(canon);
        if (!pr.installed) {
            char msg[512];
            snprintf(msg, sizeof(msg),
                     "win_required_services MANUAL：%s 未安装，未自动处理，请安装对应角色/功能或修正声明",
                     svc);
            ccs_fix_skip_reason_set(msg);
            continue;
        }
        int en = pr.en, ac = pr.ac;
        if (en < 0) {
            char msg[512];
            snprintf(msg, sizeof(msg),
                     "win_required_services MANUAL：%s 启用状态无法判定（rc=%d），未自动 ENABLE/START，请人工确认",
                     svc, en);
            ccs_fix_skip_reason_set(msg);
            continue;
        }
        if (en == 1 || pr.st == 3) {
            txn_queue_svc(t, ENGSVC_ENABLE, canon);
            queued = 1;
        }
        /* 只拉起已启用（或刚排队启用）的服务；绝不 restart。 */
        if (ac == 1 && en != -1) {
            txn_queue_svc(t, ENGSVC_START, canon);
            queued = 1;
        }
    }
    sv_free(&tv);
    free(required);
    return queued ? 0 : 2;
}

/* ================= 6. win_startup_folder Startup folder 持久化清点 =================
 * 设计 §3.7：用户/公共 Startup folder 持久化清点，补 Run keys 盲区。
 * 不在 [windows.persistence] startup_allowlist 内的条目一律 FAIL
 *（Startup folder 条目本身就是持久化，未知项必须人工研判；可疑路径
 * 另标“可疑”）。fix 为隔离（quarantine，可经 txn undo 还原），
 * 须 [windows.persistence] quarantine_startup 显式确认，默认不隔离。 */
/* deep25 B-P1-7：标准 desktop.ini 不是启动项（每台 Windows
 * Startup 文件夹都有），旧口径判 FAIL 且隔离门开时连它隔离。
 * 供自检断言。 */
int win_a_startup_ignored(const char *path)
{
    if (!path) return 0;
    const char *base = strrchr(path, '\\');
    if (!base) base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strcasecmp(base, "desktop.ini") == 0;
}
static int collect_startup_files(char ***paths_out, int *n_out)
{
    if (paths_out) *paths_out = NULL;
    if (n_out) *n_out = 0;
    EngResult r = run_ps_static(
        WIN_A_PS_PREAMBLE
        "$roots=@([Environment]::GetFolderPath('ApplicationData')+"
        "'\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',"
        "\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\");"
        /* deep12 B-P2-6：其他用户 Startup 一并枚举 */
        "Get-ChildItem -Force -Path \"$env:SystemDrive\\Users\" -Directory -ErrorAction SilentlyContinue|"
        "Where-Object{$_.Name -notin @('Public','Default','Default User','All Users')}|"
        "ForEach-Object{$roots+=($_.FullName+'\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup')};"
        "$roots=@($roots|Where-Object{$_});"
        "foreach($r in $roots){if(Test-Path $r){"
        "Get-ChildItem -Force -Path $r -File -ErrorAction SilentlyContinue|"
        "ForEach-Object{'STARTUP='+$_.FullName}}}");
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    char **all = NULL;
    int nall = win_a_parse_kv_lines(r.out, "STARTUP", &all);
    eng_result_free(&r);
    struct strvec kept = {0};
    for (int i = 0; i < nall; i++) {
        if (!win_a_startup_ignored(all[i])) sv_push_dup(&kept, all[i]);
        free(all[i]);
    }
    free(all);
    char **paths = kept.v;
    int n = (int)kept.n;
    if (paths_out) *paths_out = paths;
    else {
        for (int i = 0; i < n; i++) free(paths[i]);
        free(paths);
    }
    if (n_out) *n_out = n;
    return 0;
}

static int scan_win_startup_folder(struct findings *out)
{
    if (!win_a_is_windows()) {
        win_a_unsupported(out, "Startup folder 枚举");
        return 0;
    }
    char **paths = NULL;
    int n = 0;
    if (collect_startup_files(&paths, &n) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举 Startup folder（PowerShell 查询失败），"
                     "无法判定启动项持久化");
        return 0;
    }
    int na = 0;
    char **allow = cfg_get_list("windows.persistence", "startup_allowlist", &na);
    int bad = 0;
    for (int i = 0; i < n; i++) {
        if (allow && allowlist_has_substr(allow, na, paths[i])) {
            findings_add(out, F_PASS, "已列入白名单的启动项：%s", paths[i]);
            continue;
        }
        bad++;
        /* 只看文件名：Startup 路径本身含 AppData，全路径匹配永远可疑 */
        const char *base = strrchr(paths[i], '\\');
        base = base ? base + 1 : paths[i];
        if (content_suspicious_win_a(base))
            findings_add(out, F_FAIL, "可疑启动项：%s", paths[i]);
        else
            findings_add(out, F_FAIL,
                         "未列入白名单的启动项：%s（请人工研判是否为场景必需）",
                         paths[i]);
    }
    if (n == 0)
        findings_add(out, F_PASS, "用户/公共 Startup folder 均为空，无启动项持久化");
    else if (bad == 0)
        findings_add(out, F_PASS, "Startup folder 共 %d 个条目，均已列入白名单", n);
    cfg_free_list(allow, na);
    for (int i = 0; i < n; i++) free(paths[i]);
    free(paths);
    return 0;
}

static int fix_win_startup_folder(struct txn *t)
{
    if (!win_a_is_windows()) return 2;
    /* 隔离需确认：[windows.persistence] quarantine_startup
     * 或画像 EV win_startup_folder.quarantine_startup 任一
     * 显式开启（deep33 B-P2-2：与 fix_tier GATE_CONFIRM
     * 标注口径一致，旧实现只读 cfg，EV 开门标注开但不修）。 */
    {
        const char *ev = profile_expected_value(
            "win_startup_folder", "quarantine_startup");
        int ev_on = ev && (strcasecmp(ev, "1") == 0 ||
                           strcasecmp(ev, "true") == 0 ||
                           strcasecmp(ev, "yes") == 0 ||
                           strcasecmp(ev, "on") == 0);
        if (!cfg_get_bool("windows.persistence",
                          "quarantine_startup", 0) && !ev_on)
            return 2;
    }
    char **paths = NULL;
    int n = 0;
    if (collect_startup_files(&paths, &n) != 0) return 1;
    int na = 0;
    char **allow = cfg_get_list("windows.persistence", "startup_allowlist", &na);
    int queued = 0;
    for (int i = 0; i < n; i++) {
        if (allow && allowlist_has_substr(allow, na, paths[i])) continue;
        if (txn_queue_quarantine(t, paths[i]) == 0) queued = 1;
    }
    cfg_free_list(allow, na);
    for (int i = 0; i < n; i++) free(paths[i]);
    free(paths);
    return queued ? 0 : 2;
}

/* ================= 7. win_screen_lock 屏幕保护锁屏策略 =================
 * 设计 §3.7：屏幕保护锁屏、超时、机器锁、交互锁策略；修策略键。
 * 屏幕保护三值是 REG_SZ（非 DWORD）：HKCU\Control Panel\Desktop 下
 * ScreenSaveActive / ScreenSaverIsSecure / ScreenSaveTimeOut（秒）；
 * 组策略 HKLM\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop
 * 下的同名值优先于 HKCU。机器锁为
 * HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System 下
 * InactivityTimeoutSecs（REG_DWORD 秒，0=未强制）。
 * 缺失值按 WARN（取系统默认，需人工确认），显式关闭/超期按 FAIL。
 * 注意：HKCU 反映的是运行扫描的账户，CP 场景的计分账户可能不同，
 * 需 M7 真机复核。 */
#define WIN_A_REG_DESKTOP "HKCU\\Control Panel\\Desktop"
#define WIN_A_REG_DESKTOP_POLICY "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop"
#define WIN_A_REG_MACHINE_LOCK "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"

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

/* 解析 "1"/"0" 标志：1=开，0=关，-1=缺失/无法解析 */
static int parse_flag_01(const char *s)
{
    if (!s) return -1;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    /* deep29 B-P2-13：整串校验，尾随字符不判 PASS */
    while (end && (*end == ' ' || *end == '\t' || *end == '\r')) end++;
    if (end == s || !end || *end) return -1;
    if (v == 1) return 1;
    if (v == 0) return 0;
    return -1;
}

/* 解析超时秒数：>=0 有效，-1=缺失/无法解析 */
static long parse_timeout_secs(const char *s)
{
    if (!s) return -1;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    while (end && (*end == ' ' || *end == '\t' || *end == '\r')) end++;
    if (end == s || !end || *end || v < 0) return -1;
    return v;
}

static int scan_win_screen_lock(struct findings *out)
{
    if (!win_a_is_windows()) {
        win_a_unsupported(out, "屏幕保护锁屏策略读取");
        return 0;
    }
    long max_timeout = win_a_expected_int("win_screen_lock",
                                          "max_timeout_seconds",
                                          "windows.screenlock", "max_timeout_seconds",
                                          900);
    char buf[64];
    /* deep28 B-P1-8 + deep29 B-P2-13：Policies 全覆盖三值时
     * HKCU 不参与判定，mismatch 不报 WARN 假阳性。 */
    {
        char cur[128], op[128];
        int mismatch = win_hkcu_operator_mismatch(cur, sizeof(cur),
                                                  op, sizeof(op));
        char pbuf[64];
        int policy_full =
            reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaveActive", pbuf, sizeof(pbuf)) == 0 &&
            reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaverIsSecure", pbuf, sizeof(pbuf)) == 0 &&
            reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaveTimeOut", pbuf, sizeof(pbuf)) == 0;
        if (mismatch && policy_full)
            findings_add(out, F_PASS,
                "INFO：HKCU 归属与 operator_user 不一致，但组策略全覆盖"
                "锁屏三值，判定不依赖 HKCU（运行账户 %s）", cur);
        else if (mismatch)
            findings_add(out, F_WARN,
                "HKCU 归属不一致：本项 HKCU 面读的是运行账户 %s 的 "
                "hive，scenario operator_user=%s；提权账户≠场景用户"
                "时锁屏判定/修复不作用于场景用户，请以场景用户身份"
                "重跑或经组策略下发（MANUAL）", cur, op);
        else
            findings_add(out, F_PASS,
                "INFO：HKCU 面为运行账户 %s 的 hive%s", cur,
                op[0] ? "（与 operator_user 一致）" : "");
    }
    /* 锁屏开关：Policies\Desktop 也有 ScreenSaveActive（deep10 D-27），
     * 组策略值优先于 HKCU。 */
    int active = -1, active_policy = 0;
    if (reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaveActive", buf, sizeof(buf)) == 0) {
        active = parse_flag_01(buf);
        active_policy = 1;
    } else if (reg_query_sz(WIN_A_REG_DESKTOP, "ScreenSaveActive", buf, sizeof(buf)) == 0) {
        active = parse_flag_01(buf);
    }
    if (active == 1)
        findings_add(out, F_PASS, "屏幕保护已启用（HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop\\ScreenSaveActive=1 目标 1%s）",
                     active_policy ? "，组策略" : "");
    else if (active == 0)
        findings_add(out, F_FAIL, "屏幕保护未启用（HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop\\ScreenSaveActive=0 目标 1%s）",
                     active_policy ? "，组策略" : "");
    else
        findings_add(out, F_WARN,
                     "HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop\\ScreenSaveActive 未显式设置 现值 缺失 目标 1（取系统默认），请人工确认屏幕保护是否启用");
    /* 锁屏密码：组策略值优先于 HKCU */
    int secure = -1;
    int from_policy = 0;
    if (reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaverIsSecure", buf, sizeof(buf)) == 0) {
        secure = parse_flag_01(buf);
        from_policy = 1;
    } else if (reg_query_sz(WIN_A_REG_DESKTOP, "ScreenSaverIsSecure", buf, sizeof(buf)) == 0) {
        secure = parse_flag_01(buf);
    }
    if (secure == 1)
        findings_add(out, F_PASS, "屏幕保护恢复时需密码（ScreenSaverIsSecure=1%s）",
                     from_policy ? "，组策略" : "");
    else if (secure == 0)
        findings_add(out, F_FAIL, "屏幕保护恢复时不需密码（ScreenSaverIsSecure=0%s）",
                     from_policy ? "，组策略" : "");
    else
        findings_add(out, F_WARN,
                     "ScreenSaverIsSecure 未显式设置（取系统默认），请人工确认恢复时是否需密码");
    /* 超时：组策略值优先于 HKCU */
    long timeout = -1;
    int timeout_policy = 0;
    if (reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaveTimeOut", buf, sizeof(buf)) == 0) {
        timeout = parse_timeout_secs(buf);
        timeout_policy = 1;
    } else if (reg_query_sz(WIN_A_REG_DESKTOP, "ScreenSaveTimeOut", buf, sizeof(buf)) == 0) {
        timeout = parse_timeout_secs(buf);
    }
    int tv = win_a_screensave_timeout_verdict(timeout, max_timeout);
    if (tv == 2)
        findings_add(out, F_WARN,
                     "ScreenSaveTimeOut 未显式设置（取系统默认），请人工确认锁屏超时");
    else if (tv == 0)
        findings_add(out, F_PASS, "屏幕保护超时 %ld 秒 ≤ 上限 %ld 秒%s",
                     timeout, max_timeout, timeout_policy ? "（组策略）" : "");
    else if (timeout == 0)
        findings_add(out, F_FAIL,
                     "ScreenSaveTimeOut=0（屏幕保护永不触发）%s",
                     timeout_policy ? "（组策略）" : "");
    else
        findings_add(out, F_FAIL, "屏幕保护超时 %ld 秒超过上限 %ld 秒%s",
                     timeout, max_timeout, timeout_policy ? "（组策略）" : "");
    /* SCRNSAVE.EXE：未选屏幕保护程序时 Active/Secure/Timeout 可能不锁屏
     * （deep10 D-27，疑似需真机确认）；缺失只 WARN。 */
    {
        char scr[512];
        int has_scr = reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "SCRNSAVE.EXE",
                                   scr, sizeof(scr)) == 0 && scr[0];
        if (!has_scr)
            has_scr = reg_query_sz(WIN_A_REG_DESKTOP, "SCRNSAVE.EXE",
                                   scr, sizeof(scr)) == 0 && scr[0];
        if (has_scr) {
            /* deep29 B-P2-13：路径存在性（展开 %SystemRoot% 后查） */
            char exp[512];
            const char *root = getenv("SystemRoot");
            if (root && strncasecmp(scr, "%SystemRoot%", 12) == 0)
                snprintf(exp, sizeof(exp), "%s%s", root, scr + 12);
            else
                snprintf(exp, sizeof(exp), "%s", scr);
            if (eng_is_regular_file(exp))
                findings_add(out, F_PASS, "屏幕保护程序已选定（SCRNSAVE.EXE=%s）", scr);
            else
                findings_add(out, F_WARN,
                             "SCRNSAVE.EXE=%s 指向的文件不存在，锁屏可能不触发，请人工确认",
                             scr);
        }
        else
            findings_add(out, F_WARN,
                         "SCRNSAVE.EXE 未设置（未选屏幕保护程序），"
                         "Active/Secure/Timeout 是否真能锁屏请人工确认");
    }
    /* 机器锁（交互登录非活动上限）：缺失只 INFO，以屏幕保护锁为准 */
    long inact;
    if (reg_query_dword(WIN_A_REG_MACHINE_LOCK, "InactivityTimeoutSecs", &inact) != 0) {
        findings_add(out, F_PASS,
                     "INFO：未设置机器锁（InactivityTimeoutSecs 缺失），以屏幕保护锁为准");
    } else if (inact == 0) {
        findings_add(out, F_WARN, "机器锁未强制（InactivityTimeoutSecs=0）");
    } else if (inact <= max_timeout) {
        findings_add(out, F_PASS, "机器锁超时 %ld 秒 ≤ 上限 %ld 秒", inact, max_timeout);
    } else {
        findings_add(out, F_FAIL, "机器锁超时 %ld 秒超过上限 %ld 秒", inact, max_timeout);
    }
    return 0;
}

static int fix_win_screen_lock(struct txn *t)
{
    if (!win_a_is_windows()) return 2;
    /* deep28 B-P1-8：运行账户≠operator_user 时不写 HKCU
     * （写的是管理员 hive，复扫假 PASS）；Policies/机器锁
     * 面照修，HKCU 面降 MANUAL 明示。 */
    char cur_user[128], op_user[128];
    int hkcu_mismatch = win_hkcu_operator_mismatch(
        cur_user, sizeof(cur_user), op_user, sizeof(op_user));
    if (hkcu_mismatch) {
        char msg[768];
        snprintf(msg, sizeof(msg),
                 "partial: HKCU 锁屏面未写（运行账户 %s ≠ operator_user "
                 "%s，写 HKCU 只改管理员 hive）；请以场景用户身份重跑"
                 "或经组策略下发", cur_user, op_user);
        ccs_fix_skip_reason_set(msg);
    }
    long max_timeout = win_a_expected_int("win_screen_lock",
                                          "max_timeout_seconds",
                                          "windows.screenlock", "max_timeout_seconds",
                                          900);
    int queued = 0;
    char buf[64];
    /* 锁屏开关：组策略值存在且错误时修策略键（写 HKCU 无效，D-27），
     * 否则缺失/关闭时写 HKCU。 */
    int active = -1, active_policy = 0;
    if (reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaveActive", buf, sizeof(buf)) == 0) {
        active = parse_flag_01(buf);
        active_policy = 1;
    } else if (reg_query_sz(WIN_A_REG_DESKTOP, "ScreenSaveActive", buf, sizeof(buf)) == 0) {
        active = parse_flag_01(buf);
    }
    if (active != 1 && (active_policy || !hkcu_mismatch)) {
        q_reg_sz(t, active_policy ? WIN_A_REG_DESKTOP_POLICY : WIN_A_REG_DESKTOP,
                 "ScreenSaveActive", "1");
        queued = 1;
    }
    /* SCRNSAVE.EXE 缺失时写系统空白屏幕保护（scrnsave.scr）；路径取
     * 经校验系统根（deep10 D-37），不可用时用 %SystemRoot% 相对形。 */
    {
        char scr[512];
        int has_scr = reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "SCRNSAVE.EXE",
                                   scr, sizeof(scr)) == 0 && scr[0];
        if (!has_scr)
            has_scr = reg_query_sz(WIN_A_REG_DESKTOP, "SCRNSAVE.EXE",
                                   scr, sizeof(scr)) == 0 && scr[0];
        if (!has_scr) {
            char root[512];
            char *path;
#ifdef _WIN32
            if (win_verified_system_root(root, sizeof(root)) == 0)
                path = str_fmt("%s\\System32\\scrnsave.scr", root);
            else
                path = xstrdup("%SystemRoot%\\System32\\scrnsave.scr");
#else
            (void)root;
            path = xstrdup("%SystemRoot%\\System32\\scrnsave.scr");
#endif
            if (!hkcu_mismatch) {
                q_reg_sz(t, WIN_A_REG_DESKTOP, "SCRNSAVE.EXE", path);
                queued = 1;
            }
            free(path);
        }
    }
    /* 锁屏密码：组策略值存在且错误时修策略键，否则修 HKCU */
    int secure = -1;
    int policy_has = 0;
    if (reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaverIsSecure", buf, sizeof(buf)) == 0) {
        secure = parse_flag_01(buf);
        policy_has = 1;
    } else if (reg_query_sz(WIN_A_REG_DESKTOP, "ScreenSaverIsSecure", buf, sizeof(buf)) == 0) {
        secure = parse_flag_01(buf);
    }
    if (secure != 1 && (policy_has || !hkcu_mismatch)) {
        q_reg_sz(t, policy_has ? WIN_A_REG_DESKTOP_POLICY : WIN_A_REG_DESKTOP,
                 "ScreenSaverIsSecure", "1");
        queued = 1;
    }
    /* 超时：组策略值存在且超期时修策略键，否则修 HKCU */
    long timeout = -1;
    int timeout_policy = 0;
    if (reg_query_sz(WIN_A_REG_DESKTOP_POLICY, "ScreenSaveTimeOut", buf, sizeof(buf)) == 0) {
        timeout = parse_timeout_secs(buf);
        timeout_policy = 1;
    } else if (reg_query_sz(WIN_A_REG_DESKTOP, "ScreenSaveTimeOut", buf, sizeof(buf)) == 0) {
        timeout = parse_timeout_secs(buf);
    }
    if (win_a_screensave_timeout_verdict(timeout, max_timeout) != 0 &&
        (timeout_policy || !hkcu_mismatch)) {
        char *dstr = str_fmt("%ld", max_timeout);
        q_reg_sz(t, timeout_policy ? WIN_A_REG_DESKTOP_POLICY : WIN_A_REG_DESKTOP,
                 "ScreenSaveTimeOut", dstr);
        free(dstr);
        queued = 1;
    }
    /* 机器锁：缺失/0/超期时写上限值 */
    long inact;
    if (reg_query_dword(WIN_A_REG_MACHINE_LOCK, "InactivityTimeoutSecs", &inact) != 0 ||
        inact == 0 || inact > max_timeout) {
        q_reg_dword(t, WIN_A_REG_MACHINE_LOCK, "InactivityTimeoutSecs", max_timeout);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 8. win_optional_features 可选功能基线 =================
 * 设计 §3.7：Telnet Client、SMB1 残留、PowerShell ISE/旧组件、IIS/FTP
 * 等 optional features 与场景比对；禁用需确认。
 * 默认禁用表（Telnet/TFTP/SMB1/PowerShell v2）启用即 FAIL；
 * 场景 prohibited_features 启用即 FAIL；required_features 未启用即 FAIL；
 * IIS/FTP 启用但未声明为场景必需时 WARN（可能是场景必需服务，
 * 不得直接判 FAIL）。fix 只做禁用（DISM /NoRestart），须
 * [windows.features] disable_features 与 [core] destructive 双开。 */
static int collect_optional_features(struct win_a_feature **feats_out, int *n_out)
{
    if (feats_out) *feats_out = NULL;
    if (n_out) *n_out = 0;
    EngResult r = run_ps_static(
        WIN_A_PS_PREAMBLE
        "Get-WindowsOptionalFeature -Online|"
        "ForEach-Object{'FEATURE='+(ccsE $_.FeatureName)+'|STATE='+(ccsE $_.State)}");
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    struct win_a_feature *feats = NULL;
    int n = 0;
    win_a_parse_features(r.out, &feats, &n);
    eng_result_free(&r);
    if (feats_out) *feats_out = feats;
    else win_a_free_features(feats, n);
    if (n_out) *n_out = n;
    return 0;
}

static int scan_win_optional_features(struct findings *out)
{
    if (!win_a_is_windows()) {
        win_a_unsupported(out, "可选功能枚举");
        return 0;
    }
    struct win_a_feature *feats = NULL;
    int n = 0;
    if (collect_optional_features(&feats, &n) != 0) {
        findings_add(out, F_UNSUPPORTED,
                     "无法枚举可选功能（Get-WindowsOptionalFeature 执行失败："
                     "DISM 不可用或权限不足），请人工确认 Telnet/SMB1/"
                     "PowerShell v2 等残留功能");
        return 0;
    }
    char *required = win_a_scenario_list("win_optional_features", "required_features");
    char *prohibited = win_a_scenario_list("win_optional_features", "prohibited_features");
    if (!required && !prohibited)
        findings_add(out, F_PASS,
                     "INFO：未声明场景功能基线（required_features/prohibited_features），"
                     "仅按默认禁用表与 IIS/FTP 观察表判定");
    int ndenied_off = 0, ndenied = 0;
    for (int i = 0; i < n; i++) {
        const char *name = feats[i].name;
        int st = feats[i].state;
        /* deep10 D-15 + deep11 E-P2-7：Pending 态用
         * win_a_feature_pending_verdict 判定并明示需重启——
         * EnablePending 的禁用/禁止功能 FAIL（重启后启用，
         * fix 不反向排 DISM，须重启后复扫/处理）；DisablePending
         * 的禁用/禁止功能 WARN（重启后生效，不无提示计入全 PASS）；
         * required 对称。 */
        /* da：required 与默认禁用/prohibited 冲突先裁决——
         * FAIL 明示 MANUAL，fix 不得禁用 required 功能 */
        if (required && csv_has(required, name) &&
            (win_a_feature_denied(name) ||
             (prohibited && csv_has(prohibited, name)))) {
            findings_add(out, F_FAIL,
                         "功能声明冲突：%s 同时在 required_features 与"
                         "默认禁用/prohibited_features 中，MANUAL 裁决"
                         "（fix 不自动禁用）", name);
            continue;
        }
        if (win_a_feature_denied(name)) {
            ndenied++;
            int pv = win_a_feature_pending_verdict(st, 1);
            if (pv == 2)
                findings_add(out, F_FAIL,
                             "默认禁用功能处于 EnablePending（重启后将启用，"
                             "fix 不反向操作 Pending，须重启后复扫再处理）：%s", name);
            else if (pv == 1) {
                findings_add(out, F_WARN,
                             "默认禁用功能处于 DisablePending（需重启后生效，"
                             "重启前仍按启用面看待）：%s", name);
                ndenied_off++;
            } else if (st == 1)
                findings_add(out, F_FAIL, "默认禁用功能仍启用：%s", name);
            else if (st == 0)
                ndenied_off++;
            else
                findings_add(out, F_WARN, "默认禁用功能 %s 状态未知，请人工确认", name);
            continue;
        }
        if (prohibited && csv_has(prohibited, name)) {
            int pv = win_a_feature_pending_verdict(st, 1);
            if (pv == 2)
                findings_add(out, F_FAIL,
                             "场景禁止功能处于 EnablePending（重启后将启用，"
                             "须重启后复扫再处理）：%s", name);
            else if (pv == 1)
                findings_add(out, F_WARN,
                             "场景禁止功能处于 DisablePending（需重启后生效）：%s", name);
            else if (st == 1)
                findings_add(out, F_FAIL, "场景禁止功能已启用：%s", name);
            else if (st == -1)
                findings_add(out, F_WARN, "场景禁止功能 %s 状态未知，请人工确认", name);
            continue;
        }
        if (required && csv_has(required, name)) {
            int pv = win_a_feature_pending_verdict(st, 0);
            if (pv == 2)
                findings_add(out, F_FAIL,
                             "场景必需功能处于 DisablePending（重启后将禁用，"
                             "须重启后复扫再处理）：%s", name);
            else if (pv == 1)
                findings_add(out, F_WARN,
                             "场景必需功能处于 EnablePending（需重启后生效）：%s", name);
            else if (st == 0)
                findings_add(out, F_FAIL, "场景必需功能未启用：%s", name);
            else if (st == 1)
                findings_add(out, F_PASS, "场景必需功能已启用：%s", name);
            else
                findings_add(out, F_WARN, "场景必需功能 %s 状态未知，请人工确认", name);
            continue;
        }
        if (win_a_feature_watch(name) && (st == 1 || st == 2))
            findings_add(out, F_WARN,
                         "IIS/FTP 功能已启用%s：%s（未声明为场景必需，请人工确认是否为场景必需服务）",
                         st == 2 ? "（EnablePending，需重启后生效）" : "", name);
        else if (st == -1)
            findings_add(out, F_WARN, "可选功能 %s 状态未知，请人工确认", name);
    }
    if (required) {
        struct strvec tv = {0};
        csv_tokens(required, &tv);
        for (size_t i = 0; i < tv.n; i++) {
            int found = 0;
            for (int j = 0; j < n; j++)
                if (strcasecmp(tv.v[i], feats[j].name) == 0) found = 1;
            if (!found)
                findings_add(out, F_FAIL,
                             "场景必需功能未启用（本版本无此功能或未安装）：%s", tv.v[i]);
        }
        sv_free(&tv);
    }
    if (ndenied > 0 && ndenied_off == ndenied)
        findings_add(out, F_PASS,
                     "默认禁用功能 %d 项均已禁用（Telnet/TFTP/SMB1/PowerShell v2）",
                     ndenied);
    free(required);
    free(prohibited);
    win_a_free_features(feats, n);
    return 0;
}

static int fix_win_optional_features(struct txn *t)
{
    if (!win_a_is_windows()) return 2;
    /* 禁用需确认：须 [windows.features] disable_features 与
     * [core] destructive 双开，否则返回 2 由人工确认。 */
    if (!win_cp_gate(cfg_get_bool("windows.features",
                                  "disable_features", 0)))
        return 2;
    struct win_a_feature *feats = NULL;
    int n = 0;
    if (collect_optional_features(&feats, &n) != 0) return 1;
    char *prohibited = win_a_scenario_list("win_optional_features", "prohibited_features");
    char *required = win_a_scenario_list("win_optional_features", "required_features");
    int queued = 0, conflict = 0;
    for (int i = 0; i < n; i++) {
        /* E-P2-7：Pending 态（EnablePending/DisablePending）不反向
         * 排 DISM——DISM 可能拒绝或保持 Pending，复扫仍 FAIL 且
         * 无明示；scan 已明示需重启后复扫。仅 Enabled(1) 才禁用，
         * 只有 Pending 项时 queued=0 返回 2（人工/重启后处理）。 */
        if (feats[i].state != 1) continue;
        int deny = win_a_feature_denied(feats[i].name);
        int proh = prohibited && csv_has(prohibited, feats[i].name);
        if (!deny && !proh) continue;
        if (required && csv_has(required, feats[i].name)) {
            conflict = 1; /* da：required 功能绝不自动禁用 */
            continue;
        }
        /* DISM 禁用功能：/NoRestart，不默认重启 */
        char *fname = str_fmt("/FeatureName:%s", feats[i].name);
        const char *av2[7];
        av2[0] = "dism.exe"; av2[1] = "/Online"; av2[2] = "/Disable-Feature";
        av2[3] = fname; av2[4] = "/NoRestart"; av2[5] = NULL;
        q_argv(t, av2, 1, ONFAIL_ABORT);
        free(fname);
        queued = 1;
    }
    if (required && *required) {
        for (int i = 0; i < n; i++)
            if (csv_has(required, feats[i].name) && feats[i].state == 0)
                ccs_fix_skip_reason_set(
                    "win_optional_features MANUAL：场景必需功能未启用，"
                    "fix 不自动 Enable-Feature，请人工 DISM /Enable-Feature /NoRestart 后复扫");
    }
    free(prohibited);
    free(required);
    win_a_free_features(feats, n);
    if (conflict)
        ccs_fix_skip_reason_set(
            "partial: required_features 与禁用表冲突的功能未禁用（MANUAL 裁决）");
    return queued ? 0 : 2;
}

/* ================= 注册表 ================= */
const struct check_item windows_win_a_checks[] = {
    {"win_forensics_files",        "取证入口文件定位",     "files",       RISK_MED,  scan_win_forensics_files,        fix_win_forensics_files},
    {"win_media_files",            "违规媒体文件清点",     "files",       RISK_MED,  scan_win_media_files,            fix_win_media_files},
    {"win_group_membership",       "特权组成员基线",       "accounts",    RISK_MED,  scan_win_group_membership,       fix_win_group_membership},
    {"win_account_password_state", "账户密码状态",         "accounts",    RISK_MED,  scan_win_account_password_state, fix_win_account_password_state},
    {"win_required_services",      "场景必需服务验证",     "services",    RISK_HIGH, scan_win_required_services,      fix_win_required_services},
    {"win_startup_folder",         "Startup folder 持久化", "persistence", RISK_MED,  scan_win_startup_folder,         fix_win_startup_folder},
    {"win_screen_lock",            "屏幕保护锁屏策略",     "desktop",     RISK_LOW,  scan_win_screen_lock,            fix_win_screen_lock},
    {"win_optional_features",      "可选功能基线",         "services",    RISK_MED,  scan_win_optional_features,      fix_win_optional_features},
};
const int windows_win_a_checks_count = (int)(sizeof(windows_win_a_checks) / sizeof(windows_win_a_checks[0]));
