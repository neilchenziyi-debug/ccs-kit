/* checks.c — Windows 检查项 20 项（设计文档 §4/§5；首版 13 项拆为 14 项
 * + M5 候选 6 项，含 2026-11-18 补齐的 win_eventlog_cleared）。
 *
 * 通则（与 vendor/linux/checks.c 对齐）：
 * - 本文件绝不 include windows.h，只用 engine/config/txn 接口，
 *   因此可在 Linux 上做语法检查；Windows 真机运行验证未做（M2 VM 验收）。
 * - scan 只读：优先 eng_shell_argv 直传原生 exe（net.exe / auditpol.exe /
 *   netsh.exe / sc.exe / reg.exe / schtasks.exe / powershell.exe），
 *   绝不拼 shell 命令串；动态值一律独立 argv 元素，或经
 *   win_ps_encoded_command 走 -EncodedCommand（Defender 类无原生 exe
 *   等价物的场景），动态值不进 -Command 字符串。
 * - fix 只向 txn 排队动作（RUN_REQ 步骤 / SVC 语义动词 / FS_WRITE），
 *   不直接执行；注册表修改一律 reg.exe argv 步骤（注册表不是文件，
 *   不用 FS 动词）。防火墙按设计 §5 由 vendor 直调 netsh，不走 FW 动词。
 * - 注册表判定解析 `reg query` 的文本输出（值行格式
 *   "    <名>    REG_DWORD    0x1"）；net accounts 输出标签按英文版
 *   解析——本地化标签是 M2 VM 验收时需复核的已知限制。
 * - 文件路径经 rp_alloc() 加前缀：默认恒等；CCS_AUDIT_ROOT 环境变量仅供
 *   将来 VM 沙箱测试（hosts 项用之，与 Linux 侧同一钩子语义）。
 *
 * 本文件消费的配置键（cfg_get_list/cfg_get_int/cfg_get_bool 通用接口）：
 *   [windows.password]  pass_min_len(14) pass_max_age_days(365)
 *                       password_history(24)
 *                       lockout_threshold(5) lockout_duration_min(15)
 *                       lockout_window_min(15)
 *   [windows.accounts]  expected_users(list) expected_admins(list)
 *                       remove_unexpected_users(bool) remove_unexpected_admins(bool)
 *   [windows.services]  deny_services(list) business_allowlist(list)
 *   [windows.network]   lm_compatibility_level(5)
 *   [windows.persistence] allowed_tasks(list) runkey_allowlist(list)
 *   [windows.shares]    allowed_shares(list)
 *   [windows.defender]  exclusion_allowlist(list)
 *                       confirm_remove_exclusions(bool)
 *   [windows.hosts]     allowed_hosts(list)
 *   [core]              destructive(bool)（动作级 gate，与 Linux 侧同语义）
 *
 * A 片（cp-win11 全补，§3.7 末尾 4 项“升级”残差闭合，2026-12-02）：
 * - win_hosts_hijack：watchlist 命中按具体主机名过场景豁免清单
 *   （U3：同行合法别名不能整行豁免劫持名）。豁免读
 *   EV checks.win_hosts_hijack.expected_values.allowed_hosts，其次
 *   [windows.hosts] allowed_hosts（域名边界匹配，大小写不敏感，
 *   与 watchlist 同一匹配口径）。fix 只移除未豁免劫持名、保留
 *   合法映射；hosts 重写走 FS_WRITE_NOFOLLOW。
 * - win_autologin：fix 在删除 DefaultPassword 之前，先排队一条
 *   “删除前记录”RUN 动作（cmd.exe /c echo 纯文本记录行），把
 *   AutoAdminLogon 值、DefaultUser/DefaultPassword 存在性与删除动作
 *   写进 dry-run 清单与修复日志。txn 的 fix 路径没有交互提示 UI，
 *   故“先提示记录当前凭据”以这条先行记录动作实现：记录行只含存在性
 *   （yes/no），绝不含凭据值；删除本身仍走 txn 排队（reg.exe 步骤）。
 *   scan 已报告 AutoAdminLogon 与 DefaultPassword 存在性，另以
 *   INFO 行报告 DefaultUser 是否已设置（供操作者在修复前复核）。
 * - win_defender_exclusions：allowlist 读 EV
 *   checks.win_defender_exclusions.expected_values.exclusion_allowlist，
 *   其次 [windows.defender] exclusion_allowlist。fix 删每条非 allowlist
 *   排除项之前，须 [windows.defender] confirm_remove_exclusions（其次
 *   EV 同名键）显式开——该标志即逐项确认的记录形式（操作者先读 scan
 *   输出逐条核对排除项，再开标志），未开且有待删项时 fix 返回 2
 *   （main 按跳过处理，不提交队列）；无待删项时返回 0。
 * - win_llmnr_netbios：scan 除逐接口 NetbiosOptions 外，另读
 *   HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\NodeType
 *   注册表值本身（2=P-node 为加固值；未设置按默认 H-node 计）。
 *   措辞裁决：每面最多出一条 finding；LLMNR 与 NetBIOS 同时 FAIL 时
 *   合并为一条 FAIL finding，detail 内以“；”并列两面各自的证据
 *   （LLMNR 证据 + 各接口证据 + NodeType 证据），避免被读作重复 FAIL。
 *   以上四项的真机行为均未验证（本机无 Windows），留 M7 实测。
 */
#include "checks.h"
#include "checks_server.h"
#include "../../config.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../engine/winutil.h"
#include "../../util.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---------- 通用辅助 ---------- */
/* 根钩子：CCS_AUDIT_ROOT 前缀（默认空=恒等），与 Linux 侧 RP/rp_alloc 同语义；
 * 本文件只有 hosts 项走文件路径，故只保留 rp_alloc 形态。 */
static char *rp_alloc(const char *abs)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return xstrdup(abs);
    return str_fmt("%s%s", root, abs);
}

static char **split_lines(const char *content, int *n_out)
{
    struct strvec sv = {0};
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (!nl) { sv_push_dup(&sv, p); break; }
        /* 去掉行尾 \r（Windows 工具输出 CRLF） */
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

/* 大小写不敏感子串查找（注册表/工具输出解析用） */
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

static int cfg_list_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++) if (strcasecmp(list[i], s) == 0) return 1;
    return 0;
}

static int cfg_list_has_substr(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++)
        if (list[i][0] && find_ci(s, list[i])) return 1;
    return 0;
}

static char **load_list_or(const char *sec, const char *key,
                           const char *const *defaults, int *n_out)
{
    int n = 0;
    char **l = cfg_get_list(sec, key, &n);
    if (l && n > 0) { *n_out = n; return l; }
    cfg_free_list(l, n);
    if (!defaults) { *n_out = 0; return NULL; }
    struct strvec sv = {0};
    for (int i = 0; defaults[i]; i++) sv_push_dup(&sv, defaults[i]);
    *n_out = (int)sv.n;
    return sv.v;
}

/* ---------- A 片共享辅助（EV 优先、其次 [section] 配置键） ---------- */
/* 按空白/逗号切分一个清单串（与 cfg_get_list 同一切分口径，故 EV 的
 * 逗号串与 [windows.*] 的配置值可共用；调用方用 cfg_free_list 释放）。 */
static char **split_list_value(const char *v, int *n_out)
{
    struct strvec sv = {0};
    if (v) {
        const char *p = v;
        while (*p) {
            while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
            if (!*p) break;
            const char *start = p;
            while (*p && !isspace((unsigned char)*p) && *p != ',') p++;
            sv_push(&sv, xstrndup(start, (size_t)(p - start)));
        }
    }
    *n_out = (int)sv.n;
    return sv.v;
}

/* 清单类期望值：EV checks.<id>.expected_values.<key> 优先（逗号串），
 * 其次 [section] <key>。EV 为空串时 profile_expected_value 已返回
 * NULL，故此处 *ev 即“已声明”。 */
static char **load_ev_list_or(const char *check_id, const char *key,
                              const char *section, int *n_out)
{
    const char *ev = profile_expected_value(check_id, key);
    if (ev && *ev) return split_list_value(ev, n_out);
    return cfg_get_list(section, key, n_out);
}

/* EV 布尔串：显式真值 "1"/"true"/"yes"/"on"（大小写不敏感，前后空白
 * 容忍）为 1；其余（含 NULL/空串/"0"/"false"）为 0。供自检直接断言。 */
int win_parse_ev_bool(const char *s)
{
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    /* 只比首个 token（尾随空白容忍） */
    char tok[16];
    size_t i = 0;
    while (s[i] && s[i] != ' ' && s[i] != '\t' && i < sizeof(tok) - 1) {
        tok[i] = (char)tolower((unsigned char)s[i]);
        i++;
    }
    tok[i] = '\0';
    return strcmp(tok, "true") == 0 || strcmp(tok, "yes") == 0 ||
           strcmp(tok, "on") == 0 || strcmp(tok, "1") == 0;
}

/* ---- fix 排队辅助（txn_queue_run_steps 深拷贝 argv，排队后可释放） ---- */
/* 排队一条单步 argv 动作；required=1 为 RUN_REQ 语义，0 为 RUN */
static void q_argv(struct txn *t, const char *const *argv, int required, int onfail)
{
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = (const char **)argv;
    st.onfail = (unsigned char)onfail;
    txn_queue_run_steps(t, &st, 1, required);
}

/* 排队一条 PowerShell -EncodedCommand 动作（脚本可含已转义的动态值，
 * 编码后命令行上不出现明文脚本，满足 §5 动态值纪律） */
static void q_ps(struct txn *t, const char *script, int required)
{
    char *enc = win_ps_encoded_command(script);
    if (!enc) return;
    const char *av[6];
    av[0] = "powershell.exe";
    av[1] = "-NoProfile";
    av[2] = "-NonInteractive";
    av[3] = "-EncodedCommand";
    av[4] = enc;
    av[5] = NULL;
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

/* ---- scan 探测辅助 ---- */
static EngResult run_av(const char *const *argv)
{
    return eng_shell_argv((const char **)argv);
}

/* 运行静态 PowerShell 脚本（-EncodedCommand），返回结果（caller 释放） */
static EngResult run_ps_static(const char *script)
{
    char *enc = win_ps_encoded_command(script);
    if (!enc) {
        EngResult r;
        r.rc = -1; r.out = xstrdup(""); r.err = xstrdup("encoded command failed");
        return r;
    }
    const char *av[6];
    av[0] = "powershell.exe";
    av[1] = "-NoProfile";
    av[2] = "-NonInteractive";
    av[3] = "-EncodedCommand";
    av[4] = enc;
    av[5] = NULL;
    EngResult r = eng_shell_argv(av);
    free(enc);
    return r;
}

/* reg query 单值：解析 "名 / 类型 / 数据"。成功返回 0 并填 type/data。
 * D4-S9：值名按前缀精确匹配（名后须为空白分隔），不再按空白切 token0——
 * 旧实现在值名含空格时把名的第一段当 token0，会错配到同前缀的另一值
 * （如 "My Value" 被当成 "My"）。类型 token 仍按空白切分（reg 类型名
 * 无空格），其余为数据（REG_SZ 数据可含空格）。 */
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
    size_t nlen = strlen(name);
    for (int i = 0; i < n && found != 0; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        /* 值名前缀精确匹配：名后必须是空白（防 "AutoAdminLogon" 命中
         * "AutoAdminLogon2"）；"(Default)" 之类的特殊名同样走此前缀口径 */
        if (strncasecmp(p, name, nlen) != 0) continue;
        if (p[nlen] != ' ' && p[nlen] != '\t') continue;
        const char *q = p + nlen;
        while (*q == ' ' || *q == '\t') q++;
        char t1[64];
        size_t tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(t1) - 1) t1[tl++] = *q++;
        t1[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        if (t1[0] == '\0') continue;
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

/* net accounts 输出取标签字段（英文标签，冒号后到行尾，trim 后写入 buf）。
 * 找到返回 0。注意：标签含括号如 "Maximum password age (days)"。 */
static int net_accounts_field(const char *out, const char *label,
                              char *buf, size_t bufsz)
{
    const char *hit = find_ci(out, label);
    if (!hit) return -1;
    const char *colon = strchr(hit, ':');
    if (!colon) return -1;
    const char *p = colon + 1;
    while (*p == ' ' || *p == '\t') p++;
    size_t len = 0;
    while (p[len] && p[len] != '\n' && p[len] != '\r' && len < bufsz - 1) len++;
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
    memcpy(buf, p, len);
    buf[len] = '\0';
    return 0;
}

/* 字段转数值：纯数字 → 该数；Unlimited → -2（永不过期）；None/Never → -3 */
static long field_to_long(const char *field)
{
    if (!field[0]) return -1;
    if (find_ci(field, "unlimited")) return -2;
    if (find_ci(field, "none") || find_ci(field, "never")) return -3;
    char *end = NULL;
    long v = strtol(field, &end, 10);
    if (end == field) return -1;
    return v;
}

/* net user <name> 输出的 "Account active" 判定：1=启用 0=禁用 -1=未知 */
/* 可疑持久化标记（与 Linux 侧 SUSPICIOUS_MARKERS 同源，补 Windows 常见项） */
static const char *const WIN_SUSPICIOUS_MARKERS[] = {
    "\\Temp\\", "AppData", "%TEMP%", "Users\\Public", "\\ProgramData\\",
    "powershell", "-enc", "http://", "https://", "mshta", "bitsadmin",
    "certutil -urlcache", "curl", "wget", "rundll32", "regsvr32 /s http",
    "wscript", "cscript", NULL
};

static int content_suspicious_win(const char *s)
{
    for (int i = 0; WIN_SUSPICIOUS_MARKERS[i]; i++)
        if (find_ci(s, WIN_SUSPICIOUS_MARKERS[i])) return 1;
    return 0;
}

/* ================= 1. win_password_policy 密码策略 ================= */
static EngResult net_accounts_run(void)
{
    const char *av[3];
    av[0] = "net.exe"; av[1] = "accounts"; av[2] = NULL;
    return run_av(av);
}

static int scan_win_password_policy(struct findings *out)
{
    EngResult r = net_accounts_run();
    if (r.rc != 0 || !r.out) {
        findings_add(out, F_UNSUPPORTED, "net accounts 执行失败，无法判定密码策略");
        eng_result_free(&r);
        return 0;
    }
    long tlen = cfg_get_int("windows.password", "pass_min_len", 14);
    long tage = cfg_get_int("windows.password", "pass_max_age_days", 365);
    long thist = cfg_get_int("windows.password", "password_history", 24);
    char buf[128];
    if (net_accounts_field(r.out, "Minimum password length", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        if (v >= 0 && v < tlen)
            findings_add(out, F_FAIL, "最小密码长度 %ld（目标 ≥%ld，net accounts 上限 14）", v, tlen);
        else if (v >= tlen)
            findings_add(out, F_PASS, "最小密码长度 %ld 符合目标 ≥%ld", v, tlen);
        else
            findings_add(out, F_WARN, "最小密码长度字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到最小密码长度字段");
    if (net_accounts_field(r.out, "Maximum password age", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        if (v == -2) findings_add(out, F_FAIL, "密码最长使用期限为 Unlimited（永不过期）");
        else if (v > tage) findings_add(out, F_FAIL, "密码最长使用期限 %ld 天（目标 ≤%ld）", v, tage);
        else if (v >= 0) findings_add(out, F_PASS, "密码最长使用期限 %ld 天符合目标 ≤%ld", v, tage);
        else findings_add(out, F_WARN, "密码最长使用期限字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到最长使用期限字段");
    if (net_accounts_field(r.out, "Length of password history maintained", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        if (v == -3) findings_add(out, F_FAIL, "密码历史未保留（None，目标 ≥%ld 次）", thist);
        else if (v >= 0 && v < thist)
            findings_add(out, F_FAIL, "密码历史保留 %ld 次（目标 ≥%ld）", v, thist);
        else if (v >= thist)
            findings_add(out, F_PASS, "密码历史保留 %ld 次符合目标 ≥%ld", v, thist);
        else findings_add(out, F_WARN, "密码历史字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到密码历史字段");
    eng_result_free(&r);
    return 0;
}

static int fix_win_password_policy(struct txn *t)
{
    long tlen = cfg_get_int("windows.password", "pass_min_len", 14);
    if (tlen > 14) tlen = 14; /* net accounts /minpwlen 上限 14 */
    long tage = cfg_get_int("windows.password", "pass_max_age_days", 365);
    long thist = cfg_get_int("windows.password", "password_history", 24);
    char *a1 = str_fmt("/minpwlen:%ld", tlen);
    const char *av1[4]; av1[0] = "net.exe"; av1[1] = "accounts"; av1[2] = a1; av1[3] = NULL;
    q_argv(t, av1, 1, ONFAIL_ABORT);
    free(a1);
    char *a2 = str_fmt("/maxpwage:%ld", tage);
    const char *av2[4]; av2[0] = "net.exe"; av2[1] = "accounts"; av2[2] = a2; av2[3] = NULL;
    q_argv(t, av2, 1, ONFAIL_ABORT);
    free(a2);
    char *a3 = str_fmt("/uniquepw:%ld", thist);
    const char *av3[4]; av3[0] = "net.exe"; av3[1] = "accounts"; av3[2] = a3; av3[3] = NULL;
    q_argv(t, av3, 1, ONFAIL_ABORT);
    free(a3);
    return 0;
}

/* ================= 2. win_account_lockout 账户锁定策略 ================= */
static int scan_win_account_lockout(struct findings *out)
{
    EngResult r = net_accounts_run();
    if (r.rc != 0 || !r.out) {
        findings_add(out, F_UNSUPPORTED, "net accounts 执行失败，无法判定锁定策略");
        eng_result_free(&r);
        return 0;
    }
    long tthr = cfg_get_int("windows.password", "lockout_threshold", 5);
    long tdur = cfg_get_int("windows.password", "lockout_duration_min", 15);
    long twin = cfg_get_int("windows.password", "lockout_window_min", 15);
    char buf[128];
    if (net_accounts_field(r.out, "Lockout threshold", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        if (v == -3 || v == 0)
            findings_add(out, F_FAIL, "账户锁定阈值未设置（永不锁定，目标 %ld 次）", tthr);
        else if (v > 10)
            findings_add(out, F_FAIL, "账户锁定阈值 %ld 次过高（CIS 要求 ≤10）", v);
        else if (v > 0)
            findings_add(out, F_PASS, "账户锁定阈值 %ld 次（目标 %ld）", v, tthr);
        else findings_add(out, F_WARN, "锁定阈值字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到锁定阈值字段");
    if (net_accounts_field(r.out, "Lockout duration", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        if (v >= 0 && v < tdur)
            findings_add(out, F_FAIL, "锁定时长 %ld 分钟（目标 ≥%ld）", v, tdur);
        else if (v >= tdur)
            findings_add(out, F_PASS, "锁定时长 %ld 分钟符合目标 ≥%ld", v, tdur);
        else findings_add(out, F_WARN, "锁定时长字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到锁定时长字段");
    if (net_accounts_field(r.out, "Lockout observation window", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        if (v >= 0 && v < twin)
            findings_add(out, F_FAIL, "锁定观察窗口 %ld 分钟（目标 ≥%ld）", v, twin);
        else if (v >= twin)
            findings_add(out, F_PASS, "锁定观察窗口 %ld 分钟符合目标 ≥%ld", v, twin);
        else findings_add(out, F_WARN, "锁定观察窗口字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到锁定观察窗口字段");
    eng_result_free(&r);
    return 0;
}

static int fix_win_account_lockout(struct txn *t)
{
    long tthr = cfg_get_int("windows.password", "lockout_threshold", 5);
    long tdur = cfg_get_int("windows.password", "lockout_duration_min", 15);
    long twin = cfg_get_int("windows.password", "lockout_window_min", 15);
    char *a1 = str_fmt("/lockoutthreshold:%ld", tthr);
    const char *av1[4]; av1[0] = "net.exe"; av1[1] = "accounts"; av1[2] = a1; av1[3] = NULL;
    q_argv(t, av1, 1, ONFAIL_ABORT);
    free(a1);
    char *a2 = str_fmt("/lockoutduration:%ld", tdur);
    const char *av2[4]; av2[0] = "net.exe"; av2[1] = "accounts"; av2[2] = a2; av2[3] = NULL;
    q_argv(t, av2, 1, ONFAIL_ABORT);
    free(a2);
    char *a3 = str_fmt("/lockoutwindow:%ld", twin);
    const char *av3[4]; av3[0] = "net.exe"; av3[1] = "accounts"; av3[2] = a3; av3[3] = NULL;
    q_argv(t, av3, 1, ONFAIL_ABORT);
    free(a3);
    return 0;
}

/* ================= 3. win_guest_admin_accounts 来宾与管理员账户 ================= */
/* 内置账户按 well-known RID 识别（500=Administrator，501=Guest），不按名字：
 * 竞赛/真实环境里这些账户常被改名，本地化系统上名字与 net user 输出字段也不是英文。
 * 静态 PowerShell 脚本（无动态值）；输出两行：账户名 / Enabled(True|False)。
 * 返回 1=启用 0=禁用 -1=无法判定；name_out 填实际账户名。 */
static int win_rid_account(int rid, char *name_out, size_t nsz)
{
    const char *script = rid == 500
        ? "$u = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1;"
          "if ($u) { Write-Output $u.Name; Write-Output $u.Enabled }"
        : "$u = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1;"
          "if ($u) { Write-Output $u.Name; Write-Output $u.Enabled }";
    EngResult r = run_ps_static(script);
    if (name_out && nsz) name_out[0] = '\0';
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    int n = 0, state = -1, got = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *tr = trim(lines[i]);
        if (!*tr) continue;
        if (got == 0) {
            if (name_out && nsz) snprintf(name_out, nsz, "%s", tr);
            got = 1;
        } else {
            if (strcasecmp(tr, "True") == 0) state = 1;
            else if (strcasecmp(tr, "False") == 0) state = 0;
            break;
        }
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return state;
}

/* 本地 Administrators 组（S-1-5-32-544）当前名字：本地化系统上叫"管理员"等。 */
static int win_admin_group_name(char *out, size_t sz)
{
    EngResult r = run_ps_static(
        "(New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544')"
        ".Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[1]");
    out[0] = '\0';
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    char *tr = trim(r.out);
    if (!*tr) { eng_result_free(&r); return -1; }
    snprintf(out, sz, "%s", tr);
    eng_result_free(&r);
    return 0;
}

/* Administrators 组成员：按 SID 取组（不依赖组名/输出语言），去掉"本机名\\"前缀。 */
static int list_admin_members(struct strvec *out)
{
    EngResult r = run_ps_static(
        "Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object {"
        " $_.Name -replace ('^' + [regex]::Escape($env:COMPUTERNAME) + '\\\\'), '' }");
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *tr = trim(lines[i]);
        if (*tr) sv_push_dup(out, tr);
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

static int scan_win_guest_admin(struct findings *out)
{
    char gname[128], aname[128];
    int guest = win_rid_account(501, gname, sizeof(gname));
    if (guest == 1) findings_add(out, F_FAIL, "来宾账户（RID 501，当前名 %s）处于启用状态", gname);
    else if (guest == 0) findings_add(out, F_PASS, "来宾账户（RID 501，当前名 %s）已禁用", gname);
    else findings_add(out, F_WARN, "无法判定来宾账户（RID 501）状态（账户不存在或查询失败）");
    int admin = win_rid_account(500, aname, sizeof(aname));
    if (admin == 1) findings_add(out, F_FAIL, "内置管理员账户（RID 500，当前名 %s）处于启用状态", aname);
    else if (admin == 0) findings_add(out, F_PASS, "内置管理员账户（RID 500，当前名 %s）已禁用", aname);
    else findings_add(out, F_WARN, "无法判定内置管理员账户（RID 500）状态");
    struct strvec members = {0};
    if (list_admin_members(&members) == 0) {
        int nexp = 0;
        char **expected = cfg_get_list("windows.accounts", "expected_admins", &nexp);
        if (expected && nexp > 0) {
            for (size_t i = 0; i < members.n; i++)
                if (!cfg_list_has(expected, nexp, members.v[i]))
                    findings_add(out, F_FAIL, "基线外 Administrators 成员：%s", members.v[i]);
            for (int i = 0; i < nexp; i++) {
                int found = 0;
                for (size_t j = 0; j < members.n; j++)
                    if (strcasecmp(members.v[j], expected[i]) == 0) found = 1;
                if (!found) findings_add(out, F_WARN, "期望管理员不在组内：%s", expected[i]);
            }
        } else {
            findings_add(out, F_PASS, "Administrators 共 %d 名成员（未配置 expected_admins 基线，仅提示）",
                         (int)members.n);
        }
        cfg_free_list(expected, nexp);
    } else {
        findings_add(out, F_WARN, "无法枚举 Administrators 成员");
    }
    sv_free(&members);
    return 0;
}

static int fix_win_guest_admin(struct txn *t)
{
    char gname[128], aname[128];
    if (win_rid_account(501, gname, sizeof(gname)) == 1 && gname[0]) {
        const char *av[5];
        av[0] = "net.exe"; av[1] = "user"; av[2] = gname; av[3] = "/active:no"; av[4] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
    }
    if (win_rid_account(500, aname, sizeof(aname)) == 1 && aname[0]) {
        const char *av[5];
        av[0] = "net.exe"; av[1] = "user"; av[2] = aname; av[3] = "/active:no"; av[4] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
    }
    /* 基线外管理员移除是动作级 gate（需配置开关 + 全局 destructive） */
    int nexp = 0;
    char **expected = cfg_get_list("windows.accounts", "expected_admins", &nexp);
    int gate = cfg_get_bool("windows.accounts", "remove_unexpected_admins", 0) &&
               cfg_get_bool("core", "destructive", 0);
    char grp[128];
    if (expected && nexp > 0 && gate && win_admin_group_name(grp, sizeof(grp)) == 0) {
        struct strvec members = {0};
        if (list_admin_members(&members) == 0) {
            for (size_t i = 0; i < members.n; i++) {
                if (cfg_list_has(expected, nexp, members.v[i])) continue;
                const char *av[6];
                av[0] = "net.exe"; av[1] = "localgroup"; av[2] = grp;
                av[3] = members.v[i]; av[4] = "/delete"; av[5] = NULL;
                q_argv(t, av, 1, ONFAIL_ABORT);
            }
        }
        sv_free(&members);
    }
    cfg_free_list(expected, nexp);
    return 0;
}

/* ================= 4. win_dangerous_services 危险服务 ================= */
static const char *const DEFAULT_DENY_SERVICES_WIN[] = {
    "RemoteRegistry", "tlntsvr", "SSDPSRV", "upnphost",
    "WMPNetworkSvc", "Fax", "SNMP", "MapsBroker", NULL
};

static int scan_win_dangerous_services(struct findings *out)
{
    int nd = 0, nb = 0;
    char **deny = load_list_or("windows.services", "deny_services",
                               DEFAULT_DENY_SERVICES_WIN, &nd);
    char **biz = cfg_get_list("windows.services", "business_allowlist", &nb);
    if (!deny || nd == 0) {
        findings_add(out, F_WARN, "未配置 deny_services 清单");
        cfg_free_list(deny, nd); cfg_free_list(biz, nb);
        return 0;
    }
    for (int i = 0; i < nd; i++) {
        if (biz && cfg_list_has(biz, nb, deny[i])) {
            findings_add(out, F_PASS, "服务 %s 在业务白名单内，豁免", deny[i]);
            continue;
        }
        /* M3S-B 正向保护：已安装角色的必需服务不判为危险服务（豁免 FAIL，
         * 降为 INFO 说明）；其余语义不变。角色事实缺失时不豁免。 */
        char ex_role[128];
        if (win_server_service_exempt(deny[i], ex_role, sizeof(ex_role))) {
            findings_add(out, F_PASS,
                         "INFO：服务 %s 是已安装角色 %s 的必需服务，"
                         "豁免危险服务判定（角色正向保护）", deny[i], ex_role);
            continue;
        }
        int en = eng_service(ENGSVC_IS_ENABLED, deny[i], NULL);
        int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
        if (en == 0 || ac == 0)
            findings_add(out, F_FAIL, "危险服务 %s 处于%s状态", deny[i], en == 0 ? "已启用" : "运行中");
        else if (en == 1 && ac == 1)
            findings_add(out, F_PASS, "危险服务 %s 未启用未运行（或未安装）", deny[i]);
        else
            findings_add(out, F_WARN, "服务 %s 状态无法判定（enabled rc=%d, active rc=%d）", deny[i], en, ac);
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    return 0;
}

static int fix_win_dangerous_services(struct txn *t)
{
    int nd = 0, nb = 0;
    char **deny = load_list_or("windows.services", "deny_services",
                               DEFAULT_DENY_SERVICES_WIN, &nd);
    char **biz = cfg_get_list("windows.services", "business_allowlist", &nb);
    if (deny) {
        for (int i = 0; i < nd; i++) {
            if (biz && cfg_list_has(biz, nb, deny[i])) continue;
            /* M3S-B 正向保护：scan 豁免的角色必需服务，fix 同样跳过，
             * 否则"豁免"会被修复动作推翻。 */
            if (win_server_service_exempt(deny[i], NULL, 0)) continue;
            int en = eng_service(ENGSVC_IS_ENABLED, deny[i], NULL);
            int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
            if (en != 0 && ac != 0) continue;
            /* SVC 语义动词排队（执行体在 windows.c 的 eng_service；
             * MASK 在 Windows 上降级为禁用+停止并在 diag 注明） */
            txn_queue_svc(t, ENGSVC_STOP, deny[i]);
            txn_queue_svc(t, ENGSVC_DISABLE, deny[i]);
            txn_queue_svc(t, ENGSVC_MASK, deny[i]);
        }
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    return 0;
}

/* ================= 5. win_firewall_profiles 防火墙三 Profile ================= */
static int fw_profile_on(const char *profile)
{
    char *sub = str_fmt("%sprofile", profile);
    /* 先试 show <profile> state（只含状态段）；失败时回退 show <profile>
     * 全量输出并取其中的 State 行（该输出只有一个 State 行）。 */
    const char *av2[6];
    av2[0] = "netsh.exe"; av2[1] = "advfirewall"; av2[2] = "show";
    av2[3] = sub; av2[4] = "state"; av2[5] = NULL;
    EngResult r = run_av(av2);
    if (r.rc != 0 || !r.out) {
        eng_result_free(&r);
        const char *av[5];
        av[0] = "netsh.exe"; av[1] = "advfirewall"; av[2] = "show"; av[3] = sub; av[4] = NULL;
        r = run_av(av);
    }
    free(sub);
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    int n = 0, result = -1;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        if (!find_ci(lines[i], "State")) continue;
        if (find_ci(lines[i], "ON")) result = 1;
        else if (find_ci(lines[i], "OFF")) result = 0;
        break;
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return result;
}

static int scan_win_firewall_profiles(struct findings *out)
{
    const char *profiles[3] = {"domain", "private", "public"};
    for (int i = 0; i < 3; i++) {
        int on = fw_profile_on(profiles[i]);
        if (on == 1) findings_add(out, F_PASS, "防火墙 %s profile 已启用", profiles[i]);
        else if (on == 0) findings_add(out, F_FAIL, "防火墙 %s profile 未启用", profiles[i]);
        else findings_add(out, F_UNSUPPORTED, "无法判定防火墙 %s profile 状态（netsh 执行失败）", profiles[i]);
    }
    return 0;
}

static int fix_win_firewall_profiles(struct txn *t)
{
    /* 设计 §5：Windows 防火墙不走 eng_fw_rule，vendor 直调 netsh argv */
    const char *av_on[7];
    av_on[0] = "netsh.exe"; av_on[1] = "advfirewall"; av_on[2] = "set";
    av_on[3] = "allprofiles"; av_on[4] = "state"; av_on[5] = "on"; av_on[6] = NULL;
    q_argv(t, av_on, 1, ONFAIL_ABORT);
    return 0;
}

/* ================= 6. win_audit_policy 审核策略 ================= */
/* CIS 核心子类别（auditpol 英文名）：至少记录成功，部分含失败 */
static const char *const AUDIT_SUBCATS[] = {
    "Logon", "Logoff", "Special Logon", "User Account Management",
    "Security Group Management", "Process Creation", "Account Lockout",
    "Security State Change", NULL
};

static int scan_win_audit_policy(struct findings *out)
{
    const char *av[5];
    av[0] = "auditpol.exe"; av[1] = "/get"; av[2] = "/category:*"; av[3] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out) {
        findings_add(out, F_UNSUPPORTED, "auditpol /get 执行失败，无法判定审核策略");
        eng_result_free(&r);
        return 0;
    }
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int s = 0; AUDIT_SUBCATS[s]; s++) {
        int found = 0;
        for (int i = 0; i < n; i++) {
            if (!find_ci(lines[i], AUDIT_SUBCATS[s])) continue;
            found = 1;
            if (find_ci(lines[i], "No Auditing"))
                findings_add(out, F_FAIL, "审核子类别未开启：%s", AUDIT_SUBCATS[s]);
            else if (find_ci(lines[i], "Success"))
                findings_add(out, F_PASS, "审核子类别已记录成功事件：%s", AUDIT_SUBCATS[s]);
            else
                findings_add(out, F_WARN, "审核子类别设置无法解析：%s（%s）", AUDIT_SUBCATS[s], lines[i]);
            break;
        }
        if (!found) findings_add(out, F_WARN, "auditpol 输出未找到子类别：%s", AUDIT_SUBCATS[s]);
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

static int fix_win_audit_policy(struct txn *t)
{
    for (int s = 0; AUDIT_SUBCATS[s]; s++) {
        char *sub = str_fmt("/subcategory:%s", AUDIT_SUBCATS[s]);
        const char *av[6];
        av[0] = "auditpol.exe"; av[1] = "/set"; av[2] = sub;
        av[3] = "/success:enable"; av[4] = "/failure:enable"; av[5] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
        free(sub);
    }
    return 0;
}

/* ================= 7. win_uac 用户账户控制 ================= */
#define REG_POL_SYSTEM "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"

static int scan_win_uac(struct findings *out)
{
    long v;
    if (reg_query_dword(REG_POL_SYSTEM, "EnableLUA", &v) == 0) {
        if (v == 1) findings_add(out, F_PASS, "UAC 已启用（EnableLUA=1）");
        else findings_add(out, F_FAIL, "UAC 已禁用（EnableLUA=%ld）", v);
    } else findings_add(out, F_UNSUPPORTED, "无法读取 EnableLUA 注册表值");
    if (reg_query_dword(REG_POL_SYSTEM, "ConsentPromptBehaviorAdmin", &v) == 0) {
        if (v == 2) findings_add(out, F_PASS, "管理员提升提示为安全桌面确认（ConsentPromptBehaviorAdmin=2）");
        else findings_add(out, F_FAIL, "ConsentPromptBehaviorAdmin=%ld（目标 2）", v);
    } else findings_add(out, F_WARN, "ConsentPromptBehaviorAdmin 未设置（默认值等价 2，但应显式配置）");
    if (reg_query_dword(REG_POL_SYSTEM, "PromptOnSecureDesktop", &v) == 0) {
        if (v == 1) findings_add(out, F_PASS, "提升提示使用安全桌面（PromptOnSecureDesktop=1）");
        else findings_add(out, F_FAIL, "PromptOnSecureDesktop=%ld（目标 1）", v);
    } else findings_add(out, F_WARN, "PromptOnSecureDesktop 未设置");
    return 0;
}

static int fix_win_uac(struct txn *t)
{
    q_reg_dword(t, REG_POL_SYSTEM, "EnableLUA", 1);
    q_reg_dword(t, REG_POL_SYSTEM, "ConsentPromptBehaviorAdmin", 2);
    q_reg_dword(t, REG_POL_SYSTEM, "PromptOnSecureDesktop", 1);
    return 0;
}

/* ================= 8. win_smbv1_lanman SMBv1 与 LanMan ================= */
#define REG_LANMAN_SVR "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters"
#define REG_LSA "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa"

static int scan_win_smbv1(struct findings *out)
{
    /* SMBv1 客户端驱动 mrxsmb10：未安装（查询为"假"且无驱动文件）视为已移除 */
    int en = eng_service(ENGSVC_IS_ENABLED, "mrxsmb10", NULL);
    int ac = eng_service(ENGSVC_IS_ACTIVE, "mrxsmb10", NULL);
    if (en == 0 || ac == 0)
        findings_add(out, F_FAIL, "SMBv1 驱动 mrxsmb10 处于%s状态", en == 0 ? "已启用" : "运行中");
    else if (en == 1 && ac == 1)
        findings_add(out, F_PASS, "SMBv1 驱动 mrxsmb10 未启用未运行（或未安装）");
    else
        findings_add(out, F_WARN, "mrxsmb10 状态无法判定（enabled rc=%d, active rc=%d）", en, ac);
    long v;
    if (reg_query_dword(REG_LANMAN_SVR, "SMB1", &v) == 0) {
        if (v == 0) findings_add(out, F_PASS, "SMBv1 服务器已禁用（SMB1=0）");
        else findings_add(out, F_FAIL, "SMBv1 服务器已启用（SMB1=%ld）", v);
    } else {
        findings_add(out, F_PASS, "LanmanServer 未显式启用 SMB1（新系统默认无 SMBv1）");
    }
    long target = cfg_get_int("windows.network", "lm_compatibility_level", 5);
    if (reg_query_dword(REG_LSA, "LmCompatibilityLevel", &v) == 0) {
        if (v >= target) findings_add(out, F_PASS, "LmCompatibilityLevel=%ld 符合目标 ≥%ld（仅 NTLMv2）", v, target);
        else findings_add(out, F_FAIL, "LmCompatibilityLevel=%ld（目标 ≥%ld，拒绝 LM/NTLMv1）", v, target);
    } else findings_add(out, F_WARN, "LmCompatibilityLevel 未显式设置（默认 3）");
    return 0;
}

static int fix_win_smbv1(struct txn *t)
{
    int en = eng_service(ENGSVC_IS_ENABLED, "mrxsmb10", NULL);
    int ac = eng_service(ENGSVC_IS_ACTIVE, "mrxsmb10", NULL);
    if (en == 0 || ac == 0) {
        txn_queue_svc(t, ENGSVC_STOP, "mrxsmb10");
        txn_queue_svc(t, ENGSVC_DISABLE, "mrxsmb10");
    }
    q_reg_dword(t, REG_LANMAN_SVR, "SMB1", 0);
    long target = cfg_get_int("windows.network", "lm_compatibility_level", 5);
    q_reg_dword(t, REG_LSA, "LmCompatibilityLevel", target);
    return 0;
}

/* ================= 9. win_rdp_nla 远程桌面 NLA ================= */
#define REG_RDP_TCP "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp"
#define REG_TS "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server"

#define REG_TS_POLICY "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services"

static int scan_win_rdp_nla(struct findings *out)
{
    long v;
    /* deep9 P2-40 C-W28：RDS 会话远程控制（Shadow）策略此前无覆盖。
     * 组策略 "Set rules for remote control of Remote Desktop Services
     * user sessions" 对应 HKLM\SOFTWARE\Policies\Microsoft\Windows
     * NT\Terminal Services 的 Shadow DWORD：0=禁用远程控制，
     * 1..4=不同程度允许（缺失时默认 1=需用户同意的全控制）。
     * 清单要求 Disabled，故只认显式 0；缺失报 WARN（默认仍允许
     * 经同意的远程控制），1..4 报 FAIL。RDP 本身禁用时也查，
     * 策略残留仍是清单判分面。 */
    if (reg_query_dword(REG_TS_POLICY, "Shadow", &v) == 0) {
        if (v == 0)
            findings_add(out, F_PASS,
                         "RDS 远程控制已禁用（Terminal Services 策略 Shadow=0）");
        else
            findings_add(out, F_FAIL,
                         "RDS 远程控制未禁用（Shadow=%ld，1=经同意全控制/"
                         "2=未经同意全控制/3=经同意查看/4=未经同意查看），"
                         "应设为 0（Disabled）", v);
    } else {
        findings_add(out, F_WARN,
                     "RDS 远程控制策略未设置（Shadow 缺失，默认允许经"
                     "用户同意的远程控制），应显式设为 Disabled（Shadow=0）");
    }
    if (reg_query_dword(REG_TS, "fDenyTSConnections", &v) == 0 && v == 1) {
        findings_add(out, F_PASS, "远程桌面连接已禁用（fDenyTSConnections=1），NLA 不适用");
        return 0;
    }
    if (reg_query_dword(REG_RDP_TCP, "UserAuthentication", &v) == 0) {
        if (v == 1) findings_add(out, F_PASS, "RDP 已强制网络级别身份验证（UserAuthentication=1）");
        else findings_add(out, F_FAIL, "RDP 未强制 NLA（UserAuthentication=%ld）", v);
    } else findings_add(out, F_UNSUPPORTED, "无法读取 RDP UserAuthentication 注册表值");
    if (reg_query_dword(REG_RDP_TCP, "SecurityLayer", &v) == 0) {
        if (v == 2) findings_add(out, F_PASS, "RDP 安全层为 TLS（SecurityLayer=2）");
        else findings_add(out, F_WARN, "RDP SecurityLayer=%ld（目标 2=TLS）", v);
    } else findings_add(out, F_WARN, "RDP SecurityLayer 未设置");
    return 0;
}

static int fix_win_rdp_nla(struct txn *t)
{
    q_reg_dword(t, REG_TS_POLICY, "Shadow", 0); /* C-W28：禁用 RDS 远程控制 */
    q_reg_dword(t, REG_RDP_TCP, "UserAuthentication", 1);
    q_reg_dword(t, REG_RDP_TCP, "SecurityLayer", 2);
    return 0;
}

/* ================= 10. win_auto_update 自动更新 ================= */
#define REG_WU_AU "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU"

static int scan_win_auto_update(struct findings *out)
{
    long v;
    if (reg_query_dword(REG_WU_AU, "NoAutoUpdate", &v) == 0 && v == 1) {
        findings_add(out, F_FAIL, "组策略已关闭自动更新（NoAutoUpdate=1）");
    } else if (reg_query_dword(REG_WU_AU, "AUOptions", &v) == 0) {
        if (v >= 2 && v <= 5) findings_add(out, F_PASS, "自动更新策略已配置（AUOptions=%ld）", v);
        else findings_add(out, F_WARN, "AUOptions=%ld 含义异常（期望 2–5）", v);
    } else {
        findings_add(out, F_WARN, "未配置 Windows Update 组策略（依赖系统默认行为）");
    }
    int en = eng_service(ENGSVC_IS_ENABLED, "wuauserv", NULL);
    if (en == 1) findings_add(out, F_FAIL, "Windows Update 服务 wuauserv 已禁用");
    else if (en == 0) findings_add(out, F_PASS, "Windows Update 服务 wuauserv 已启用");
    else findings_add(out, F_WARN, "wuauserv 启用状态无法判定（rc=%d）", en);
    return 0;
}

static int fix_win_auto_update(struct txn *t)
{
    q_reg_dword(t, REG_WU_AU, "NoAutoUpdate", 0);
    q_reg_dword(t, REG_WU_AU, "AUOptions", 4); /* 自动下载并计划安装 */
    if (eng_service(ENGSVC_IS_ENABLED, "wuauserv", NULL) == 1) {
        /* eng_service 无 ENABLE 语义（posix 侧亦然）：sc.exe config argv 直传 */
        const char *av[6];
        av[0] = "sc.exe"; av[1] = "config"; av[2] = "wuauserv";
        av[3] = "start="; av[4] = "auto"; av[5] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
    }
    return 0;
}

/* ================= 11. win_schedtasks_persistence 计划任务持久化 ================= */
struct task_ent { char *name, *run; };
struct task_list { struct task_ent *v; int n, cap; };

static void tasks_free(struct task_list *l)
{
    for (int i = 0; i < l->n; i++) { free(l->v[i].name); free(l->v[i].run); }
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

/* schtasks /query /fo LIST /v：块格式 "TaskName:  \X" + "Task To Run:  cmd"
 * （"Task To Run" 字段只有 /v 详细模式才输出） */
static int list_tasks(struct task_list *out)
{
    const char *av[7];
    av[0] = "schtasks.exe"; av[1] = "/query"; av[2] = "/fo"; av[3] = "LIST";
    av[4] = "/v"; av[5] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    memset(out, 0, sizeof(*out));
    int n = 0;
    char **lines = split_lines(r.out, &n);
    char *cur_name = NULL, *cur_run = NULL;
    for (int i = 0; i <= n; i++) {
        const char *line = i < n ? lines[i] : "";
        const char *hit;
        int flush = 0;
        if ((hit = find_ci(line, "TaskName:")) != NULL && hit == line) {
            flush = 1;
        } else if (i == n) {
            flush = 1;
        }
        if (flush && cur_name) {
            if (out->n == out->cap) {
                out->cap = out->cap ? out->cap * 2 : 16;
                out->v = xrealloc(out->v, (size_t)out->cap * sizeof(struct task_ent));
            }
            out->v[out->n].name = cur_name;
            out->v[out->n].run = cur_run ? cur_run : xstrdup("");
            out->n++;
            cur_name = NULL; cur_run = NULL;
        }
        if (i == n) break;
        if ((hit = find_ci(line, "TaskName:")) != NULL && hit == line) {
            const char *v = line + strlen("TaskName:");
            while (*v == ' ' || *v == '\t') v++;
            free(cur_name);
            cur_name = xstrdup(trim((char *)v));
        } else if ((hit = find_ci(line, "Task To Run:")) != NULL && hit == line) {
            const char *v = line + strlen("Task To Run:");
            while (*v == ' ' || *v == '\t') v++;
            free(cur_run);
            cur_run = xstrdup(trim((char *)v));
        }
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

static int scan_win_schedtasks(struct findings *out)
{
    struct task_list tl = {0};
    if (list_tasks(&tl) != 0) {
        findings_add(out, F_UNSUPPORTED, "schtasks /query 执行失败，无法判定计划任务持久化");
        return 0;
    }
    int na = 0;
    char **allow = cfg_get_list("windows.persistence", "allowed_tasks", &na);
    int bad = 0, third = 0;
    for (int i = 0; i < tl.n; i++) {
        if (starts_with(tl.v[i].name, "\\Microsoft\\")) continue; /* 系统任务 */
        third++;
        if (allow && cfg_list_has_substr(allow, na, tl.v[i].name)) continue;
        if (content_suspicious_win(tl.v[i].run)) {
            findings_add(out, F_FAIL, "可疑计划任务：%s（运行：%s）", tl.v[i].name, tl.v[i].run);
            bad++;
        }
    }
    if (bad == 0)
        findings_add(out, F_PASS, "计划任务共 %d 个（非系统 %d 个），未发现可疑持久化", tl.n, third);
    cfg_free_list(allow, na);
    tasks_free(&tl);
    return 0;
}

static int fix_win_schedtasks(struct txn *t)
{
    if (!cfg_get_bool("core", "destructive", 0)) return 0; /* 删除任务是动作级 gate */
    struct task_list tl = {0};
    if (list_tasks(&tl) != 0) return 1;
    int na = 0;
    char **allow = cfg_get_list("windows.persistence", "allowed_tasks", &na);
    for (int i = 0; i < tl.n; i++) {
        if (starts_with(tl.v[i].name, "\\Microsoft\\")) continue;
        if (allow && cfg_list_has_substr(allow, na, tl.v[i].name)) continue;
        if (!content_suspicious_win(tl.v[i].run)) continue;
        const char *av[7];
        av[0] = "schtasks.exe"; av[1] = "/delete"; av[2] = "/tn";
        av[3] = tl.v[i].name; av[4] = "/f"; av[5] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
    }
    cfg_free_list(allow, na);
    tasks_free(&tl);
    return 0;
}

/* ================= 12. win_runkeys_persistence Run 键持久化 ================= */
static const char *const RUN_KEYS[] = {
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    NULL
};

struct runval { char *key, *name, *data; };
struct runval_list { struct runval *v; int n, cap; };

static void runvals_free(struct runval_list *l)
{
    for (int i = 0; i < l->n; i++) { free(l->v[i].key); free(l->v[i].name); free(l->v[i].data); }
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

/* reg query <Run键>：值行 "    名    REG_SZ    数据"（跳过键路径行与 (Default)） */
static void collect_runvals(struct runval_list *out)
{
    for (int k = 0; RUN_KEYS[k]; k++) {
        const char *av[4];
        av[0] = "reg.exe"; av[1] = "query"; av[2] = RUN_KEYS[k]; av[3] = NULL;
        EngResult r = run_av(av);
        if (r.rc != 0 || !r.out) { eng_result_free(&r); continue; }
        int n = 0;
        char **lines = split_lines(r.out, &n);
        for (int i = 0; i < n; i++) {
            const char *p = lines[i];
            while (*p == ' ' || *p == '\t') p++;
            if (!*p || find_ci(p, "REG_") == NULL) continue;
            char name[256], type[64];
            const char *q = p;
            size_t tl = 0;
            while (*q && *q != ' ' && *q != '\t' && tl < sizeof(name) - 1) name[tl++] = *q++;
            name[tl] = '\0';
            while (*q == ' ' || *q == '\t') q++;
            tl = 0;
            while (*q && *q != ' ' && *q != '\t' && tl < sizeof(type) - 1) type[tl++] = *q++;
            type[tl] = '\0';
            while (*q == ' ' || *q == '\t') q++;
            if (strcmp(name, "(Default)") == 0) continue;
            if (out->n == out->cap) {
                out->cap = out->cap ? out->cap * 2 : 16;
                out->v = xrealloc(out->v, (size_t)out->cap * sizeof(struct runval));
            }
            out->v[out->n].key = xstrdup(RUN_KEYS[k]);
            out->v[out->n].name = xstrdup(name);
            out->v[out->n].data = xstrdup(q);
            out->n++;
        }
        free_lines(lines, n);
        eng_result_free(&r);
    }
}

static int scan_win_runkeys(struct findings *out)
{
    struct runval_list rl = {0};
    collect_runvals(&rl);
    int na = 0;
    char **allow = cfg_get_list("windows.persistence", "runkey_allowlist", &na);
    int bad = 0;
    for (int i = 0; i < rl.n; i++) {
        if (allow && (cfg_list_has_substr(allow, na, rl.v[i].name) ||
                      cfg_list_has_substr(allow, na, rl.v[i].data)))
            continue;
        if (content_suspicious_win(rl.v[i].data)) {
            findings_add(out, F_FAIL, "可疑 Run 键：%s :: %s = %s",
                         rl.v[i].key, rl.v[i].name, rl.v[i].data);
            bad++;
        }
    }
    if (bad == 0)
        findings_add(out, F_PASS, "Run/RunOnce 共 %d 个值，未发现可疑持久化", rl.n);
    cfg_free_list(allow, na);
    runvals_free(&rl);
    return 0;
}

static int fix_win_runkeys(struct txn *t)
{
    struct runval_list rl = {0};
    collect_runvals(&rl);
    int na = 0;
    char **allow = cfg_get_list("windows.persistence", "runkey_allowlist", &na);
    for (int i = 0; i < rl.n; i++) {
        if (allow && (cfg_list_has_substr(allow, na, rl.v[i].name) ||
                      cfg_list_has_substr(allow, na, rl.v[i].data)))
            continue;
        if (!content_suspicious_win(rl.v[i].data)) continue;
        const char *av[8];
        av[0] = "reg.exe"; av[1] = "delete"; av[2] = rl.v[i].key;
        av[3] = "/v"; av[4] = rl.v[i].name; av[5] = "/f"; av[6] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
    }
    cfg_free_list(allow, na);
    runvals_free(&rl);
    return 0;
}

/* ================= 13. win_shares 共享资源 ================= */
struct share_ent { char *name, *path; };
struct share_list { struct share_ent *v; int n, cap; };

static void shares_free(struct share_list *l)
{
    for (int i = 0; i < l->n; i++) { free(l->v[i].name); free(l->v[i].path); }
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

/* net share 表格：虚线后每行 "共享名  路径  注释"（路径可含空格，只取首 token 为名，
 * 次 token 起为路径——含空格路径会被截断，仅用于可疑路径提示，不做判定依据） */
static int list_shares(struct share_list *out)
{
    const char *av[3];
    av[0] = "net.exe"; av[1] = "share"; av[2] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    memset(out, 0, sizeof(*out));
    int n = 0;
    char **lines = split_lines(r.out, &n);
    int past_dash = 0;
    for (int i = 0; i < n; i++) {
        char *trimmed = trim(lines[i]);
        if (!past_dash) {
            if (trimmed[0] == '-' && trimmed[1] == '-') past_dash = 1;
            continue;
        }
        if (!*trimmed) continue;
        if (find_ci(trimmed, "The command completed")) break;
        char name[128], path[512];
        name[0] = path[0] = '\0';
        const char *q = trimmed;
        size_t tl = 0;
        while (*q && *q != ' ' && *q != '\t' && tl < sizeof(name) - 1) name[tl++] = *q++;
        name[tl] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        snprintf(path, sizeof(path), "%s", q);
        /* 路径后的注释列无法与含空格路径区分：只保留到第二个空白段前两段近似 */
        if (out->n == out->cap) {
            out->cap = out->cap ? out->cap * 2 : 8;
            out->v = xrealloc(out->v, (size_t)out->cap * sizeof(struct share_ent));
        }
        out->v[out->n].name = xstrdup(name);
        out->v[out->n].path = xstrdup(path);
        out->n++;
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

static int share_is_default_admin(const char *name)
{
    size_t len = strlen(name);
    if (len == 2 && name[1] == '$' && isalpha((unsigned char)name[0])) return 1;
    if (strcasecmp(name, "ADMIN$") == 0) return 1;
    return 0;
}

static int scan_win_shares(struct findings *out)
{
    struct share_list sl = {0};
    if (list_shares(&sl) != 0) {
        findings_add(out, F_UNSUPPORTED, "net share 执行失败，无法判定共享资源");
        return 0;
    }
    int na = 0;
    char **allow = cfg_get_list("windows.shares", "allowed_shares", &na);
    int bad = 0;
    for (int i = 0; i < sl.n; i++) {
        if (strcasecmp(sl.v[i].name, "IPC$") == 0) continue;
        if (allow && cfg_list_has(allow, na, sl.v[i].name)) {
            findings_add(out, F_PASS, "共享 %s 在允许清单内", sl.v[i].name);
            continue;
        }
        if (share_is_default_admin(sl.v[i].name)) {
            findings_add(out, F_WARN, "默认管理共享 %s 存在（系统默认，建议评估关闭）", sl.v[i].name);
            continue;
        }
        findings_add(out, F_FAIL, "非默认共享：%s", sl.v[i].name);
        bad++;
    }
    if (bad == 0) findings_add(out, F_PASS, "未发现非默认共享（共 %d 个共享）", sl.n);
    cfg_free_list(allow, na);
    shares_free(&sl);
    return 0;
}

static int fix_win_shares(struct txn *t)
{
    struct share_list sl = {0};
    if (list_shares(&sl) != 0) return 1;
    int na = 0;
    char **allow = cfg_get_list("windows.shares", "allowed_shares", &na);
    for (int i = 0; i < sl.n; i++) {
        if (strcasecmp(sl.v[i].name, "IPC$") == 0) continue;
        if (allow && cfg_list_has(allow, na, sl.v[i].name)) continue;
        if (share_is_default_admin(sl.v[i].name)) continue; /* WARN 级不自动删 */
        char *del = str_fmt("%s", sl.v[i].name);
        const char *av[5];
        av[0] = "net.exe"; av[1] = "share"; av[2] = del; av[3] = "/delete"; av[4] = NULL;
        /* 共享名是动态值：独立 argv 元素（net share 的 /delete 需跟在名后，
         * 含空格共享名经 CreateProcess 引号层处理，见 winutil） */
        q_argv(t, av, 1, ONFAIL_ABORT);
        free(del);
    }
    cfg_free_list(allow, na);
    shares_free(&sl);
    return 0;
}

/* ================= 14. win_defender_status Defender 状态 ================= */
/* Get-MpComputerStatus 无原生 exe 等价物：全静态 PS 脚本走 -EncodedCommand */
#define PS_DEFENDER_STATUS \
    "Get-MpComputerStatus | Select-Object AntivirusEnabled," \
    "RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled" \
    " | Format-List"

static int mp_field_true(const char *out_text, const char *field)
{
    char buf[64];
    if (net_accounts_field(out_text, field, buf, sizeof(buf)) != 0) return -1;
    if (find_ci(buf, "True")) return 1;
    if (find_ci(buf, "False")) return 0;
    return -1;
}

static int scan_win_defender_status(struct findings *out)
{
    EngResult r = run_ps_static(PS_DEFENDER_STATUS);
    if (r.rc != 0 || !r.out || !find_ci(r.out, "AntivirusEnabled")) {
        findings_add(out, F_UNSUPPORTED, "Get-MpComputerStatus 执行失败（Defender 可能被第三方 AV 接管或未安装）");
        eng_result_free(&r);
        return 0;
    }
    struct { const char *field, *label; } fields[] = {
        {"AntivirusEnabled", "防病毒"},
        {"RealTimeProtectionEnabled", "实时防护"},
        {"BehaviorMonitorEnabled", "行为监视"},
        {"IoavProtectionEnabled", "IOAV 防护"},
        {NULL, NULL}
    };
    for (int i = 0; fields[i].field; i++) {
        int v = mp_field_true(r.out, fields[i].field);
        if (v == 1) findings_add(out, F_PASS, "Defender %s已启用（%s）", fields[i].label, fields[i].field);
        else if (v == 0) findings_add(out, F_FAIL, "Defender %s未启用（%s=False）", fields[i].label, fields[i].field);
        else findings_add(out, F_WARN, "Defender 字段无法解析：%s", fields[i].field);
    }
    eng_result_free(&r);
    return 0;
}

static int fix_win_defender_status(struct txn *t)
{
    q_ps(t, "Set-MpPreference -DisableRealtimeMonitoring $false", 1);
    q_ps(t, "Set-MpPreference -DisableBehaviorMonitoring $false", 1);
    q_ps(t, "Set-MpPreference -DisableIOAVProtection $false", 1);
    q_ps(t, "Update-MpSignature", 0); /* 签名更新失败不回滚前面的开关动作 */
    return 0;
}

/* ================= 15. win_llmnr_netbios LLMNR/NetBIOS（M5 候选） =================
 * A 片措辞裁决：每面最多出一条 finding；LLMNR 与 NetBIOS 同时 FAIL
 * 时合并为一条 FAIL finding，detail 内以“；”并列两面各自的证据
 * （LLMNR 证据 + 各接口 NetbiosOptions 证据 + NodeType 证据），避免
 * 被读作重复 FAIL。单面 FAIL 时只出该面的 FAIL，另一面照常出 PASS/WARN。
 * NodeType 是 NetBIOS 面的第二层证据：逐接口 NetbiosOptions=2 决定
 * 该接口是否禁用，NodeType 决定未禁用接口的解析方式（2=P-node 为
 * 加固值；未设置按系统默认 H-node 计，fail-closed）。接口全部禁用
 * 时 NodeType 已无关，不在 PASS 里赘述。 */
#define REG_DNSCLIENT "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient"
#define REG_NETBT_IFACES "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces"
#define REG_NETBT_PARAMS "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters"

/* NodeType 证据片段（present=值已读到；未设置或无法读取时按系统默认
 * H-node 计，不虚报已加固）。供自检直接断言。 */
char *win_nodetype_evidence(int present, long value)
{
    if (!present)
        return xstrdup("NodeType 未设置（默认 H-node，仍可能广播解析）");
    switch (value) {
    case 1: return xstrdup("NodeType=1（B-node，广播解析）");
    case 2: return xstrdup("NodeType=2（P-node，仅 WINS 解析，无广播）");
    case 4: return xstrdup("NodeType=4（M-node，广播优先）");
    case 8: return xstrdup("NodeType=8（H-node，WINS 优先）");
    default: return str_fmt("NodeType=%ld（未知类型）", value);
    }
}

/* 两面证据合并：两面都 FAIL 时以“；”并列；仅一面 FAIL 时返回该面
 * 证据；两面都通过时返回 NULL。供自检直接断言。 */
char *win_llmnr_merge_detail(const char *llmnr_detail, const char *netbios_detail)
{
    if (llmnr_detail && netbios_detail)
        return str_fmt("%s；%s", llmnr_detail, netbios_detail);
    if (llmnr_detail) return xstrdup(llmnr_detail);
    if (netbios_detail) return xstrdup(netbios_detail);
    return NULL;
}

/* 枚举 NetBT 接口子键全名（reg query 输出中以 HKEY_ 开头的行） */
static int list_netbt_ifaces(struct strvec *out)
{
    const char *av[4];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = REG_NETBT_IFACES; av[3] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *trimmed = trim(lines[i]);
        if (starts_with(trimmed, "HKEY_") && strcmp(trimmed, REG_NETBT_IFACES) != 0 &&
            strstr(trimmed, "REG_") == NULL)
            sv_push_dup(out, trimmed);
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

static int scan_win_llmnr(struct findings *out)
{
    long v;
    char *llmnr_detail = NULL; /* 非 NULL = LLMNR 侧 FAIL 的证据（先攒后发，等 NetBIOS 侧定夺是否合并） */
    if (reg_query_dword(REG_DNSCLIENT, "EnableMulticast", &v) == 0) {
        if (v == 0) findings_add(out, F_PASS, "LLMNR 已禁用（EnableMulticast=0）");
        else llmnr_detail = str_fmt("LLMNR 已启用（EnableMulticast=%ld）", v);
    } else llmnr_detail = xstrdup("LLMNR 未显式禁用（EnableMulticast 缺失，默认启用）");
    /* NodeType 注册表值本身（A 片新增）：读不到/未设置时按默认 H-node 计 */
    long ntv = 0;
    int nt_present = (reg_query_dword(REG_NETBT_PARAMS, "NodeType", &ntv) == 0);
    char *nt_ev = win_nodetype_evidence(nt_present, ntv);
    struct strvec ifaces = {0};
    char *nb_detail = NULL; /* 非 NULL = NetBIOS 侧 FAIL 的证据（各接口证据 + NodeType 证据） */
    int nb_warn = 0;        /* NetBIOS 侧未枚举到接口，只出 WARN */
    if (list_netbt_ifaces(&ifaces) == 0 && ifaces.n > 0) {
        struct sbuf nb;
        sb_init(&nb);
        int bad = 0;
        for (size_t i = 0; i < ifaces.n; i++) {
            long nv;
            if (reg_query_dword(ifaces.v[i], "NetbiosOptions", &nv) == 0 && nv == 2)
                continue;
            if (bad) sb_add(&nb, "；");
            sb_addf(&nb, "接口 %s 的 NetBIOS 未禁用（NetbiosOptions≠2）", ifaces.v[i]);
            bad++;
        }
        if (bad == 0) {
            findings_add(out, F_PASS, "%d 个接口的 NetBIOS 均已禁用", (int)ifaces.n);
            sb_free(&nb);
        } else {
            sb_add(&nb, "；");
            sb_add(&nb, nt_ev);
            nb_detail = nb.buf;
        }
    } else {
        nb_warn = 1;
    }
    if (nb_warn)
        findings_add(out, F_WARN, "未枚举到 NetBT 接口，NetBIOS 状态未判定（%s）", nt_ev);
    if (llmnr_detail && nb_detail) {
        char *merged = win_llmnr_merge_detail(llmnr_detail, nb_detail);
        findings_add(out, F_FAIL, "LLMNR 与 NetBIOS 同时未禁用：%s", merged);
        free(merged);
    } else if (llmnr_detail) {
        findings_add(out, F_FAIL, "%s", llmnr_detail);
    } else if (nb_detail) {
        findings_add(out, F_FAIL, "%s", nb_detail);
    }
    free(llmnr_detail);
    free(nb_detail);
    free(nt_ev);
    sv_free(&ifaces);
    return 0;
}

static int fix_win_llmnr(struct txn *t)
{
    q_reg_dword(t, REG_DNSCLIENT, "EnableMulticast", 0);
    struct strvec ifaces = {0};
    if (list_netbt_ifaces(&ifaces) == 0) {
        for (size_t i = 0; i < ifaces.n; i++)
            q_reg_dword(t, ifaces.v[i], "NetbiosOptions", 2);
    }
    sv_free(&ifaces);
    return 0;
}

/* ================= 16. win_defender_exclusions Defender 排除项（M5 候选） ================= */
/* 输出带类型前缀（PATH:/PROC:/EXT:），fix 据此选 Remove-MpPreference 参数 */
#define PS_DEFENDER_EXCL \
    "$p=Get-MpPreference; " \
    "foreach($x in $p.ExclusionPath){'PATH:'+$x}; " \
    "foreach($x in $p.ExclusionProcess){'PROC:'+$x}; " \
    "foreach($x in $p.ExclusionExtension){'EXT:'+$x}"

struct excl_ent { char *kind, *value; }; /* kind: ExclusionPath/Process/Extension */
struct excl_list { struct excl_ent *v; int n, cap; };

static void excl_free(struct excl_list *l)
{
    for (int i = 0; i < l->n; i++) { free(l->v[i].kind); free(l->v[i].value); }
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

static int list_exclusions(struct excl_list *out)
{
    EngResult r = run_ps_static(PS_DEFENDER_EXCL);
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    memset(out, 0, sizeof(*out));
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *trimmed = trim(lines[i]);
        const char *kind = NULL, *val = NULL;
        if (starts_with(trimmed, "PATH:")) { kind = "ExclusionPath"; val = trimmed + 5; }
        else if (starts_with(trimmed, "PROC:")) { kind = "ExclusionProcess"; val = trimmed + 5; }
        else if (starts_with(trimmed, "EXT:")) { kind = "ExclusionExtension"; val = trimmed + 4; }
        else continue;
        if (!*val) continue;
        if (out->n == out->cap) {
            out->cap = out->cap ? out->cap * 2 : 8;
            out->v = xrealloc(out->v, (size_t)out->cap * sizeof(struct excl_ent));
        }
        out->v[out->n].kind = xstrdup(kind);
        out->v[out->n].value = xstrdup(val);
        out->n++;
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

/* Defender 排除 allowlist：EV
 * checks.win_defender_exclusions.expected_values.exclusion_allowlist
 * 优先，其次 [windows.defender] exclusion_allowlist（原有行为保留
 * 为回落）。scan 与 fix 共用同一加载口径，判定不脱节。 */
static char **load_defender_allowlist(int *n_out)
{
    return load_ev_list_or("win_defender_exclusions", "exclusion_allowlist",
                           "windows.defender", n_out);
}

/* 逐项确认门（A 片）：删除任一排除项前，须确认标志显式开。
 * 读 [windows.defender] confirm_remove_exclusions，其次 EV 同名键。
 * 标志即确认的记录形式——txn 的 fix 路径没有逐项交互提示 UI，操作者
 * 先读 scan 输出逐条核对排除项，再开标志；未开时 fix 不删任何项。 */
static int defender_confirm_remove(void)
{
    if (cfg_get_bool("windows.defender", "confirm_remove_exclusions", 0))
        return 1;
    const char *ev = profile_expected_value("win_defender_exclusions",
                                            "confirm_remove_exclusions");
    return win_parse_ev_bool(ev);
}

static int scan_win_defender_exclusions(struct findings *out)
{
    struct excl_list el = {0};
    if (list_exclusions(&el) != 0) {
        findings_add(out, F_UNSUPPORTED, "Get-MpPreference 执行失败，无法判定 Defender 排除项");
        return 0;
    }
    int na = 0;
    char **allow = load_defender_allowlist(&na);
    int bad = 0;
    for (int i = 0; i < el.n; i++) {
        if (allow && cfg_list_has_substr(allow, na, el.v[i].value)) {
            findings_add(out, F_PASS, "Defender 排除项在允许清单内：%s %s", el.v[i].kind, el.v[i].value);
            continue;
        }
        findings_add(out, F_FAIL, "Defender 排除项：%s = %s（排除目录/进程是常见后门落点）",
                     el.v[i].kind, el.v[i].value);
        bad++;
    }
    if (el.n == 0) findings_add(out, F_PASS, "Defender 无任何排除项");
    cfg_free_list(allow, na);
    excl_free(&el);
    return 0;
}

static int fix_win_defender_exclusions(struct txn *t)
{
    struct excl_list el = {0};
    if (list_exclusions(&el) != 0) return 1;
    int na = 0;
    char **allow = load_defender_allowlist(&na);
    /* 先数待删项：有待删项且确认标志未开时返回 2（main 按跳过处理，
     * 不提交队列——此前不排队任何删除动作）；无待删项时返回 0。 */
    int deletable = 0;
    for (int i = 0; i < el.n; i++)
        if (!allow || !cfg_list_has_substr(allow, na, el.v[i].value)) deletable++;
    if (deletable > 0 && !defender_confirm_remove()) {
        cfg_free_list(allow, na);
        excl_free(&el);
        return 2;
    }
    for (int i = 0; i < el.n; i++) {
        if (allow && cfg_list_has_substr(allow, na, el.v[i].value)) continue;
        /* 排除值是动态值：PS 单引号转义后整体走 -EncodedCommand */
        char *esc = ps_sq_escape(el.v[i].value);
        char *script = str_fmt("Remove-MpPreference -%s '%s'", el.v[i].kind, esc);
        q_ps(t, script, 1);
        free(script);
        free(esc);
    }
    cfg_free_list(allow, na);
    excl_free(&el);
    return 0;
}

/* ================= 17. win_hosts_hijack hosts 劫持（M5 候选） ================= */
#define HOSTS_REL_PATH "C:\\Windows\\System32\\drivers\\etc\\hosts"

/* 安全/更新类域名观察名单：被 hosts 指向任何地址都算劫持信号
 * （含指向 127.0.0.1 的屏蔽式劫持） */
static const char *const HOSTS_WATCHLIST[] = {
    "microsoft.com", "windowsupdate.com", "virustotal.com",
    "malwarebytes.com", "avast.com", "kaspersky.com", "mcafee.com",
    "eset.com", "bitdefender.com", "symantec.com", "norton.com",
    "sophos.com", "trendmicro.com", "avg.com", "avira.com", NULL
};

/* A7（deep8）：hosts 行只按“IP + 主机名”字段判定。
 * 旧实现对整行（含 '#' 起的注释）做子串查找，打印机映射加一句
 * 提到微软域名的文档说明即被判劫持，fix 还会整行删掉有效内网映射。
 * 新实现：'#' 起为注释（IP/主机名不含 '#'），剥离后第一字段为 IP、
 * 其余字段为主机名；watchlist 按域名边界匹配（host == domain，或
 * host 以 "."+domain 结尾），"fakemicrosoft.com" /
 * "microsoft.com.evil.com" 不算命中。 */
static size_t hosts_effective_len(const char *line)
{
    const char *h = strchr(line, '#');
    return h ? (size_t)(h - line) : strlen(line);
}

/* 域名边界匹配（大小写不敏感）：host == domain，或 host 以 "."+domain 结尾。 */
static int hosts_domain_match(const char *host, size_t hlen, const char *domain)
{
    size_t dlen = strlen(domain);
    if (hlen < dlen) return 0;
    if (hlen == dlen) return strncasecmp(host, domain, dlen) == 0;
    if (host[hlen - dlen - 1] != '.') return 0;
    return strncasecmp(host + hlen - dlen, domain, dlen) == 0;
}

typedef int (*hosts_name_cb)(const char *name, size_t len, void *ctx);

/* 对剥离注释后的每个主机名字段（第 0 字段为 IP，跳过）调 cb；
 * 任一回调返回 1 即停并返回 1，否则返回 0。 */
static int hosts_scan_names(const char *line, hosts_name_cb cb, void *ctx)
{
    size_t elen = hosts_effective_len(line);
    size_t i = 0;
    int field = 0;
    while (i < elen) {
        while (i < elen && (line[i] == ' ' || line[i] == '\t' ||
                            line[i] == '\r' || line[i] == '\n')) i++;
        if (i >= elen) break;
        size_t start = i;
        while (i < elen && line[i] != ' ' && line[i] != '\t' &&
               line[i] != '\r' && line[i] != '\n') i++;
        if (field >= 1 && cb(line + start, i - start, ctx)) return 1;
        field++;
    }
    return 0;
}

static int hosts_name_watchlisted(const char *name, size_t len)
{
    for (int i = 0; HOSTS_WATCHLIST[i]; i++)
        if (hosts_domain_match(name, len, HOSTS_WATCHLIST[i])) return 1;
    return 0;
}

/* 该具体主机名是否被豁免清单覆盖（域名边界判定：allowed 条目
 * "microsoft.com" 覆盖 "login.microsoft.com"，不覆盖同行的
 * 其他主机名）。注释不参与——只对主机名字段调用。 */
static int hosts_name_allowed(const char *name, size_t len,
                              char **allowed, int n_allowed)
{
    if (!allowed || n_allowed <= 0) return 0;
    for (int i = 0; i < n_allowed; i++) {
        if (!allowed[i] || !allowed[i][0]) continue;
        if (hosts_domain_match(name, len, allowed[i])) return 1;
    }
    return 0;
}

/* U3（用户审查 2026-12-11）：豁免按被命中的具体主机名判定，不再
 * 整行豁免。旧实现只要行内任意主机名命中 allowlist 整行放行，
 * `127.0.0.1 printer microsoft.com` + allowlist{printer} 会掩盖
 * microsoft.com 劫持。逐主机名分类计数：
 *  hijack  = watchlist 命中且该名未被豁免；
 *  exempt  = watchlist 命中且该名被豁免；
 *  other   = 非 watchlist 主机名（合法映射/别名）。 */
struct hosts_class { int hijack, exempt, other; };
struct hosts_class_ctx { char **allowed; int n; struct hosts_class *out; };

static int hosts_class_cb(const char *name, size_t len, void *ctx)
{
    struct hosts_class_ctx *c = (struct hosts_class_ctx *)ctx;
    if (hosts_name_watchlisted(name, len)) {
        if (hosts_name_allowed(name, len, c->allowed, c->n)) c->out->exempt++;
        else c->out->hijack++;
    } else c->out->other++;
    return 0; /* 不早停：全行分类 */
}

static void hosts_classify(const char *line, char **allowed, int n_allowed,
                           struct hosts_class *out)
{
    memset(out, 0, sizeof(*out));
    if (!line) return;
    struct hosts_class_ctx c = { allowed, n_allowed, out };
    (void)hosts_scan_names(line, hosts_class_cb, &c);
}

/* hosts 劫持判定 + 场景豁免（供自检直接断言）：行内存在
 * watchlist 命中且未被豁免的具体主机名即为劫持；同行其他
 * 主机名命中豁免清单不能掩盖它。allowed 为 NULL/空时无豁免。 */
int win_hosts_is_hijack(const char *line, char **allowed, int n_allowed)
{
    struct hosts_class hc;
    hosts_classify(line, allowed, n_allowed, &hc);
    return hc.hijack > 0;
}

/* fix 改写一行 hosts：只移除未豁免的 watchlist 主机名，保留 IP、
 * 合法/豁免主机名与行尾注释——混合行（合法映射 + 劫持别名同行）
 * 不再整行删除误伤合法映射。无劫持名返回 NULL（原样保留）；
 * 移除后无主机名残留返回空串（调用方整行删除）；否则返回
 * malloc'd 改写行（调用方释放）。供自检直接断言。 */
char *win_hosts_rewrite_line(const char *line, char **allowed, int n_allowed)
{
    struct hosts_class hc;
    hosts_classify(line, allowed, n_allowed, &hc);
    if (!line || hc.hijack == 0) return NULL;
    if (hc.exempt + hc.other == 0) return xstrdup("");
    size_t elen = hosts_effective_len(line);
    struct sbuf sb;
    sb_init(&sb);
    size_t i = 0;
    int field = 0, wrote = 0;
    while (i < elen) {
        while (i < elen && (line[i] == ' ' || line[i] == '\t' ||
                            line[i] == '\r' || line[i] == '\n')) i++;
        if (i >= elen) break;
        size_t start = i;
        while (i < elen && line[i] != ' ' && line[i] != '\t' &&
               line[i] != '\r' && line[i] != '\n') i++;
        size_t len = i - start;
        int drop = field >= 1 &&
                   hosts_name_watchlisted(line + start, len) &&
                   !hosts_name_allowed(line + start, len, allowed, n_allowed);
        if (!drop) {
            if (wrote) sb_addn(&sb, " ", 1);
            sb_addn(&sb, line + start, len);
            wrote = 1;
        }
        field++;
    }
    if (line[elen] == '#') {
        if (wrote) sb_addn(&sb, " ", 1);
        sb_add(&sb, line + elen);
    }
    return sb.buf ? sb.buf : xstrdup("");
}

/* 场景豁免清单：EV checks.win_hosts_hijack.expected_values.allowed_hosts
 * 优先，其次 [windows.hosts] allowed_hosts。scan 与 fix 共用。 */
static char **load_hosts_allowed(int *n_out)
{
    return load_ev_list_or("win_hosts_hijack", "allowed_hosts",
                           "windows.hosts", n_out);
}

static int scan_win_hosts(struct findings *out)
{
    char *path = rp_alloc(HOSTS_REL_PATH);
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 hosts 文件（%s）", HOSTS_REL_PATH);
        free(path);
        return 0;
    }
    int na = 0;
    char **allowed = load_hosts_allowed(&na);
    int n = 0, bad = 0, entries = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p && *p != '#') entries++;
        struct hosts_class hc;
        hosts_classify(lines[i], allowed, na, &hc);
        if (hc.hijack > 0) {
            if (hc.exempt + hc.other > 0)
                findings_add(out, F_FAIL,
                    "hosts 劫持行 %d：%s（未豁免的观察名单主机名与合法主机名同行，"
                    "请人工拆分；fix 只移除劫持主机名、保留其余映射）",
                    i + 1, lines[i]);
            else
                findings_add(out, F_FAIL, "hosts 劫持行 %d：%s", i + 1, lines[i]);
            bad++;
        } else if (hc.exempt > 0) {
            findings_add(out, F_PASS, "hosts 行的观察名单主机名均在场景豁免清单内，保留 %d：%s",
                         i + 1, lines[i]);
        }
    }
    if (bad == 0)
        findings_add(out, F_PASS, "hosts 共 %d 条映射，未发现安全/更新域名劫持", entries);
    cfg_free_list(allowed, na);
    free_lines(lines, n);
    free(content);
    free(path);
    return 0;
}

static int fix_win_hosts(struct txn *t)
{
    char *path = rp_alloc(HOSTS_REL_PATH);
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) { free(path); return 1; }
    int na = 0;
    char **allowed = load_hosts_allowed(&na);
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb;
    sb_init(&sb);
    int changed = 0;
    for (int i = 0; i < n; i++) {
        char *rw = win_hosts_rewrite_line(lines[i], allowed, na);
        if (!rw) {
            sb_add(&sb, lines[i]);
            sb_add(&sb, "\n");
            continue;
        }
        changed++;
        if (*rw) {           /* 混合行：保留合法映射，只去劫持名 */
            sb_add(&sb, rw);
            sb_add(&sb, "\n");
        }                     /* 空串：整行皆劫持，删除 */
        free(rw);
    }
    free_lines(lines, n);
    free(content);
    cfg_free_list(allowed, na);
    /* 整文件重写走 FS_WRITE_NOFOLLOW（自带备份/回滚，符号链接拒绝写，
     * 与 Linux 侧文本变换规则一致） */
    if (changed > 0) txn_queue_fs_write_nofollow(t, path, sb.buf ? sb.buf : "");
    sb_free(&sb);
    free(path);
    return 0;
}

/* ================= 18. win_autologin 自动登录（M5 候选） ================= */
#define REG_WINLOGON "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"

/* 删除前记录文本（A 片，供自检直接断言）：只记存在性，绝不含凭据值。
 * auto_logon：1=AutoAdminLogon=1，0=其他值，-1=未设置。返回 malloc'd
 * 记录行，调用方释放。记录行不含 ';' 与 "$("，可原样进 RUN 步骤 argv。 */
char *win_autologin_record_text(int auto_logon, int default_user_present,
                                int default_password_present)
{
    const char *a = auto_logon == 1 ? "1" : auto_logon == 0 ? "0" : "absent";
    return str_fmt("win_autologin pre-delete record: AutoAdminLogon=%s, "
                   "DefaultUser present=%s, DefaultPassword present=%s, "
                   "action=delete DefaultPassword and set AutoAdminLogon=0",
                   a, default_user_present ? "yes" : "no",
                   default_password_present ? "yes" : "no");
}

static int scan_win_autologin(struct findings *out)
{
    char type[64], data[512];
    if (reg_query_value(REG_WINLOGON, "AutoAdminLogon", type, sizeof(type),
                        data, sizeof(data)) == 0) {
        if (strcmp(data, "1") == 0)
            findings_add(out, F_FAIL, "Windows 自动登录已启用（AutoAdminLogon=1）");
        else
            findings_add(out, F_PASS, "自动登录未启用（AutoAdminLogon=%s）", data);
    } else findings_add(out, F_PASS, "AutoAdminLogon 未设置（默认禁用）");
    /* DefaultUser 只报存在性（供修复前复核；用户名本身不回显、不判 FAIL，
     * 它只是上次登录用户，单独存在不是漏洞）。 */
    if (reg_query_value(REG_WINLOGON, "DefaultUser", type, sizeof(type),
                        data, sizeof(data)) == 0)
        findings_add(out, F_PASS,
                     "INFO：Winlogon DefaultUser 已设置（fix 删除 DefaultPassword "
                     "前将先记录其存在性，不回显用户名）");
    if (reg_query_value(REG_WINLOGON, "DefaultPassword", type, sizeof(type),
                        data, sizeof(data)) == 0) {
        /* 只报存在性，绝不回显密码明文 */
        findings_add(out, F_FAIL, "Winlogon 存在明文 DefaultPassword（自动登录凭据落注册表）");
    } else {
        findings_add(out, F_PASS, "Winlogon 无 DefaultPassword 明文凭据");
    }
    return 0;
}

static int fix_win_autologin(struct txn *t)
{
    /* “先提示记录当前凭据”（A 片）：txn 的 fix 路径没有交互提示 UI，
     * 以一条先行记录动作实现——在排队删除之前重读当前值，把存在性写
     * 成一条纯文本记录行，用 cmd.exe /c echo 排队为第一个 RUN 动作
     * （required=0、ONFAIL_CONTINUE：记录失败不阻断修复本身）。该步
     * 骤的 argv 会原样印在 dry-run 清单与修复日志里，即“txn/报告可见
     * 处”；记录行只含存在性（yes/no），绝不含 DefaultUser 名与
     * DefaultPassword 明文值。删除本身仍走下面的 txn 排队步骤。 */
    char type[64], data[512];
    int auto_logon = -1;
    if (reg_query_value(REG_WINLOGON, "AutoAdminLogon", type, sizeof(type),
                        data, sizeof(data)) == 0)
        auto_logon = strcmp(data, "1") == 0 ? 1 : 0;
    int user_present = reg_query_value(REG_WINLOGON, "DefaultUser", type,
                                       sizeof(type), data, sizeof(data)) == 0;
    int pw_present = reg_query_value(REG_WINLOGON, "DefaultPassword", type,
                                     sizeof(type), data, sizeof(data)) == 0;
    char *record = win_autologin_record_text(auto_logon, user_present, pw_present);
    const char *rav[6];
    rav[0] = "cmd.exe"; rav[1] = "/c"; rav[2] = "echo"; rav[3] = record;
    rav[4] = NULL;
    q_argv(t, rav, 0, ONFAIL_CONTINUE);
    free(record);
    const char *av[11];
    av[0] = "reg.exe"; av[1] = "add"; av[2] = REG_WINLOGON; av[3] = "/v";
    av[4] = "AutoAdminLogon"; av[5] = "/t"; av[6] = "REG_SZ"; av[7] = "/d";
    av[8] = "0"; av[9] = "/f"; av[10] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
    /* DefaultPassword 可能不存在：删除失败不算失败（RUN 语义） */
    const char *dv[8];
    dv[0] = "reg.exe"; dv[1] = "delete"; dv[2] = REG_WINLOGON; dv[3] = "/v";
    dv[4] = "DefaultPassword"; dv[5] = "/f"; dv[6] = NULL;
    q_argv(t, dv, 0, ONFAIL_CONTINUE);
    return 0;
}

/* ================= 19. win_account_baseline 账户基线（M5 候选） ================= */
static const char *const WIN_BUILTIN_ACCOUNTS[] = {
    "Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount", NULL
};

/* net user（无参）：虚线行之后、结束行之前的空白分隔 token 即账户名 */
static int list_local_users(struct strvec *out)
{
    const char *av[3];
    av[0] = "net.exe"; av[1] = "user"; av[2] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    int n = 0;
    char **lines = split_lines(r.out, &n);
    int past_dash = 0;
    for (int i = 0; i < n; i++) {
        char *trimmed = trim(lines[i]);
        if (!past_dash) {
            if (trimmed[0] == '-' && trimmed[1] == '-') past_dash = 1;
            continue;
        }
        if (find_ci(trimmed, "The command completed")) break;
        char *copy = xstrdup(trimmed);
        char *save = NULL;
        for (char *tok = strtok_r(copy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save))
            sv_push_dup(out, tok);
        free(copy);
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

static int is_builtin_account(const char *name)
{
    for (int i = 0; WIN_BUILTIN_ACCOUNTS[i]; i++)
        if (strcasecmp(name, WIN_BUILTIN_ACCOUNTS[i]) == 0) return 1;
    return 0;
}

static int scan_win_account_baseline(struct findings *out)
{
    struct strvec users = {0};
    if (list_local_users(&users) != 0) {
        findings_add(out, F_UNSUPPORTED, "net user 枚举本地账户失败");
        return 0;
    }
    int nexp = 0;
    char **expected = cfg_get_list("windows.accounts", "expected_users", &nexp);
    if (expected && nexp > 0) {
        for (size_t i = 0; i < users.n; i++) {
            if (is_builtin_account(users.v[i])) continue;
            if (!cfg_list_has(expected, nexp, users.v[i]))
                findings_add(out, F_FAIL, "基线外本地账户：%s", users.v[i]);
        }
        for (int i = 0; i < nexp; i++) {
            int found = 0;
            for (size_t j = 0; j < users.n; j++)
                if (strcasecmp(users.v[j], expected[i]) == 0) found = 1;
            if (!found) findings_add(out, F_FAIL, "期望账户缺失：%s", expected[i]);
        }
    } else {
        int normal = 0;
        for (size_t i = 0; i < users.n; i++)
            if (!is_builtin_account(users.v[i])) normal++;
        findings_add(out, F_PASS, "未配置 expected_users 基线，本地账户共 %d 个（普通 %d 个）",
                     (int)users.n, normal);
    }
    cfg_free_list(expected, nexp);
    sv_free(&users);
    return 0;
}

static int fix_win_account_baseline(struct txn *t)
{
    struct strvec users = {0};
    if (list_local_users(&users) != 0) return 1;
    int nexp = 0;
    char **expected = cfg_get_list("windows.accounts", "expected_users", &nexp);
    if (!expected) { cfg_free_list(expected, nexp); sv_free(&users); return 2; }
    for (int i = 0; i < nexp; i++) {
        int found = 0;
        for (size_t j = 0; j < users.n; j++)
            if (strcasecmp(users.v[j], expected[i]) == 0) found = 1;
        if (!found) {
            /* 新建账户不设密码（首次登录强制改密由策略决定），不经命令行传密码 */
            const char *av[5];
            av[0] = "net.exe"; av[1] = "user"; av[2] = expected[i]; av[3] = "/add"; av[4] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
        }
    }
    /* 删除基线外账户是动作级 gate（配置开关 + 全局 destructive），内置账户永不删 */
    int gate = cfg_get_bool("windows.accounts", "remove_unexpected_users", 0) &&
               cfg_get_bool("core", "destructive", 0);
    if (gate) {
        for (size_t i = 0; i < users.n; i++) {
            if (is_builtin_account(users.v[i])) continue;
            if (cfg_list_has(expected, nexp, users.v[i])) continue;
            const char *av[5];
            av[0] = "net.exe"; av[1] = "user"; av[2] = users.v[i]; av[3] = "/delete"; av[4] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
        }
    }
    cfg_free_list(expected, nexp);
    sv_free(&users);
    return 0;
}

/* ================= 20. win_eventlog_cleared 事件日志清空取证 =================
 * 设计 §4 M5 候选「事件日志清空取证」（2026-11-18 补齐，M5 候选至此 6/6）。
 * 取证原理：Security 日志被清空时 Eventlog 服务写入 Event ID 1102
 * （"The audit log was cleared"，清空动作本身留痕，含操作者 SID）；
 * System 日志被清空写入 Event ID 104。wevtutil.exe 为原生 exe，
 * argv 直传 XPath 查询（查询串是全静态模板 + 数值 ID，无动态拼接值），
 * XML 输出经 winutil 纯函数解析（按 <EventID> 数字计数 + 首条 SystemTime）。
 * fix：清空证据不可撤销、也不应自动"修复"，返回 2（人工研判），
 * 与 Linux 侧取证/人工类项（unowned_files 等）的契约一致。
 * D4-P2-33：查询改 /f:xml（按 <EventID> 数字解析，语言无关；
 * 旧 /f:text 按英文 "Date:"/"Event ID:" 标签解析，非英文系统失效，
 * 且解析不到时 count=0 会把“已清空”误报为“无事件”）。解析失败
 * （无 <EventID>）返回 -1，调用方按 F_UNSUPPORTED 处理。
 * 真机行为（wevtutil 输出格式/权限）未验证——本机无 Windows，
 * 留 M2 VM 验收（见 docs/m2-m5-gap-audit.md）。 */
static void scan_win_eventlog_one(struct findings *out, const char *log,
                                  long evid)
{
    char *qarg = str_fmt("/q:*[System[(EventID=%ld)]]", evid);
    const char *av[9];
    av[0] = "wevtutil.exe"; av[1] = "qe"; av[2] = log; av[3] = qarg;
    av[4] = "/c:50"; av[5] = "/rd:true"; av[6] = "/f:xml"; av[7] = NULL;
    EngResult r = run_av(av);
    free(qarg);
    if (r.rc != 0 || !r.out) {
        findings_add(out, F_UNSUPPORTED,
                     "wevtutil 查询 %s 日志失败（rc=%d），无法判定日志清空事件 %ld",
                     log, r.rc, evid);
        eng_result_free(&r);
        return;
    }
    char date[80];
    int cnt = win_wevtutil_count_events(r.out, evid, date, sizeof(date));
    if (cnt < 0)
        findings_add(out, F_UNSUPPORTED,
                     "wevtutil 输出无法解析（无 <EventID>，可能为非 XML 输出或空输出），"
                     "无法判定 %s 日志清空事件 %ld（不判“无事件”）",
                     log, evid);
    else if (cnt > 0)
        findings_add(out, F_FAIL,
                     "%s 日志曾被清空：事件 %ld 共 %d 条（最近一条 %s）——"
                     "清空审计日志是入侵掩盖痕迹的典型动作，需人工研判",
                     log, evid, cnt, date[0] ? date : "未知时间");
    else
        findings_add(out, F_PASS, "%s 日志无清空事件 %ld", log, evid);
    eng_result_free(&r);
}

static int scan_win_eventlog_cleared(struct findings *out)
{
    scan_win_eventlog_one(out, "Security", 1102);
    scan_win_eventlog_one(out, "System", 104);
    return 0;
}

static int fix_win_eventlog_cleared(struct txn *t)
{
    (void)t;
    /* 取证项：日志清空证据不可撤销，自动动作无意义，返回 2 人工研判 */
    return 2;
}

/* ================= 注册表（任务清单顺序：设计 13 项拆 14 + M5 候选 6） ================= */
const struct check_item windows_checks[] = {
    {"win_password_policy",        "密码策略",             "accounts",    RISK_MED,  scan_win_password_policy,   fix_win_password_policy},
    {"win_account_lockout",        "账户锁定策略",         "accounts",    RISK_MED,  scan_win_account_lockout,   fix_win_account_lockout},
    {"win_guest_admin_accounts",   "来宾与管理员账户",     "accounts",    RISK_HIGH, scan_win_guest_admin,       fix_win_guest_admin},
    {"win_dangerous_services",     "危险服务禁用",         "services",    RISK_MED,  scan_win_dangerous_services, fix_win_dangerous_services},
    {"win_firewall_profiles",      "防火墙三 Profile",     "network",     RISK_MED,  scan_win_firewall_profiles, fix_win_firewall_profiles},
    {"win_audit_policy",           "审核策略",             "security",    RISK_MED,  scan_win_audit_policy,      fix_win_audit_policy},
    {"win_uac",                    "用户账户控制 UAC",     "security",    RISK_MED,  scan_win_uac,               fix_win_uac},
    {"win_smbv1_lanman",           "SMBv1 与 LanMan",      "network",     RISK_HIGH, scan_win_smbv1,             fix_win_smbv1},
    {"win_rdp_nla",                "RDP 强制 NLA",         "network",     RISK_MED,  scan_win_rdp_nla,           fix_win_rdp_nla},
    {"win_auto_update",            "自动更新",             "system",      RISK_LOW,  scan_win_auto_update,       fix_win_auto_update},
    {"win_schedtasks_persistence", "计划任务持久化",       "persistence", RISK_HIGH, scan_win_schedtasks,        fix_win_schedtasks},
    {"win_runkeys_persistence",    "Run 键持久化",         "persistence", RISK_HIGH, scan_win_runkeys,           fix_win_runkeys},
    {"win_shares",                 "共享资源",             "network",     RISK_MED,  scan_win_shares,            fix_win_shares},
    {"win_defender_status",        "Defender 状态",        "security",    RISK_MED,  scan_win_defender_status,   fix_win_defender_status},
    {"win_llmnr_netbios",          "LLMNR/NetBIOS 禁用",   "network",     RISK_MED,  scan_win_llmnr,             fix_win_llmnr},
    {"win_defender_exclusions",    "Defender 排除项",      "security",    RISK_HIGH, scan_win_defender_exclusions, fix_win_defender_exclusions},
    {"win_hosts_hijack",           "hosts 劫持",           "files",       RISK_HIGH, scan_win_hosts,             fix_win_hosts},
    {"win_autologin",              "自动登录",             "accounts",    RISK_HIGH, scan_win_autologin,         fix_win_autologin},
    {"win_account_baseline",       "账户基线",             "accounts",    RISK_HIGH, scan_win_account_baseline,  fix_win_account_baseline},
    {"win_eventlog_cleared",       "事件日志清空取证",     "logging",     RISK_HIGH, scan_win_eventlog_cleared,  fix_win_eventlog_cleared},
};
const int windows_checks_count = (int)(sizeof(windows_checks) / sizeof(windows_checks[0]));
