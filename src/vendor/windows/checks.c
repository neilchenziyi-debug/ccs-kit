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
 *                       require_password_complexity(true, deep10 D-01)
 *                       lockout_threshold(5) lockout_duration_min(15)
 *                       lockout_window_min(15)
 *   [windows.accounts]  expected_users(list) expected_admins(list)
 *                       remove_unexpected_users(bool) remove_unexpected_admins(bool)
 *                       create_expected_users(bool, deep10 D-38：与
 *                       destructive 双开才创建缺失的期望账户)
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
 *   AutoAdminLogon 值、DefaultUserName/DefaultPassword 存在性与删除动作
 *   写进 dry-run 清单与修复日志。txn 的 fix 路径没有交互提示 UI，
 *   故“先提示记录当前凭据”以这条先行记录动作实现：记录行只含存在性
 *   （yes/no），绝不含凭据值；删除本身仍走 txn 排队（reg.exe 步骤）。
 *   scan 已报告 AutoAdminLogon 与 DefaultPassword 存在性，另以
 *   INFO 行报告 DefaultUserName 是否已设置（供操作者在修复前复核）。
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
#include "checks_win_a.h"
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

/* deep12 B-P1-3：scenario 基线 EV 槽消费。win_scenario_baseline 的
 * 七个 EV 槽（authorized_users/admins/required_services/
 * required_software/required_shares/rdp_requirement/
 * prohibited_items）此前只有 win_scenario_baseline 自己计数、
 * 无任何判定消费者，模板引导填写后判定纹丝不动。现各消费者统一
 * 经此回落：EV checks.win_scenario_baseline.expected_values.<key>
 * 优先，其次 [scenario] <key>。返回清单数组（cfg_free_list 释放），
 * 未声明返回 NULL 且 *n_out=0。 */
/* 逗号切分（保留含空格名称如 "John Smith"/
 * "DOMAIN\\Domain Admins"），逐项 trim。 */
static char **split_csv_value(const char *v, int *n_out)
{
    struct strvec sv = {0};
    if (v) {
        const char *p = v;
        for (;;) {
            const char *comma = strchr(p, ',');
            size_t len = comma ? (size_t)(comma - p) : strlen(p);
            char *tok = xstrndup(p, len);
            char *tr = trim(tok);
            if (*tr) sv_push_dup(&sv, tr);
            free(tok);
            if (!comma) break;
            p = comma + 1;
        }
    }
    *n_out = (int)sv.n;
    return sv.v;
}
static char **scenario_slot_list(const char *key, int *n_out)
{
    /* deep25 B-P1-8：统一委托 win_a_scenario_list 口径
     * （逗号切分保留空格名、正向义务键 scenario 已注入
     * 未声明/空声明不回落 EV）。旧 cfg_get_list 空格切分
     * 把 "John Smith" 拆成两人、回落口径与 win_a 不一致。 */
    char *s = win_a_scenario_list("win_scenario_baseline", key);
    if (!s) { *n_out = 0; return NULL; }
    /* deep43 A-P1-2: explicit empty -> non-NULL empty
     * list (zero baseline), distinct from undeclared */
    if (!*s) {
        free(s);
        *n_out = 0;
        return calloc(1, sizeof(char *));
    }
    char **l = split_csv_value(s, n_out);
    free(s);
    if (*n_out == 0) {
        cfg_free_list(l, 0);
        return calloc(1, sizeof(char *));
    }
    return l;
}


/* deep50 A-P1-1: local-account baseline is authorized
 * UNION admins (admins-only account is not baseline-out
 * and must never be deleted); scenario declaration
 * overrides [windows.accounts] expected_* config
 * (scenario highest, never union with config). */
static void win_list_add_unique(struct strvec *sv,
                                const char *name)
{
    for (size_t i = 0; i < sv->n; i++)
        if (strcasecmp(sv->v[i], name) == 0) return;
    sv_push_dup(sv, name);
}
static char **win_expected_users_list(int *n_out, int create)
{
    int scen = win_scenario_any_declared() ||
               win_scenario_key_present_trusted(
                   "authorized_users") ||
               win_scenario_key_present_trusted("admins");
    if (!scen) {
        int n = 0;
        char **cfg = cfg_get_list("windows.accounts",
                                  "expected_users", &n);
        if (cfg && n > 0) { *n_out = n; return cfg; }
        cfg_free_list(cfg, n);
        return scenario_slot_list("authorized_users", n_out);
    }
    int na = 0, nb = 0;
    char **auth = scenario_slot_list("authorized_users", &na);
    char **adm = scenario_slot_list("admins", &nb);
    if (!auth && !adm) { *n_out = 0; return NULL; }
    struct strvec sv = {0};
    for (int i = 0; i < na; i++)
        win_list_add_unique(&sv, auth[i]);
    for (int i = 0; i < nb; i++) {
        const char *slash = strrchr(adm[i], '\\');
        if (slash) {
            /* qualified DOMAIN\name: protect bare name
             * conservatively, never auto-create local */
            if (!create)
                win_list_add_unique(&sv, slash + 1);
        } else
            win_list_add_unique(&sv, adm[i]);
    }
    cfg_free_list(auth, na);
    cfg_free_list(adm, nb);
    *n_out = (int)sv.n;
    if (!sv.v) return calloc(1, sizeof(char *));
    return sv.v;
}
static char **win_expected_admins_list(int *n_out)
{
    int scen = win_scenario_any_declared() ||
               win_scenario_key_present_trusted("admins") ||
               win_scenario_key_present_trusted(
                   "authorized_users");
    if (scen)
        return scenario_slot_list("admins", n_out);
    int n = 0;
    char **cfg = cfg_get_list("windows.accounts",
                              "expected_admins", &n);
    if (cfg && n > 0) { *n_out = n; return cfg; }
    cfg_free_list(cfg, n);
    return scenario_slot_list("admins", n_out);
}

/* 同上单值版（rdp_requirement）：返回 malloc'd 串或 NULL。 */
static char *scenario_slot_value(const char *key)
{
    /* deep27 B-P1-5：rdp_requirement 正向口径——空声明/
     * 已注入未声明不回落 EV（旧口径 EV 旧值驱动开关 RDP）；
     * baked 来源不认。完全无 scenario 时保留 EV/CP 口径。 */
    if (win_scenario_key_present_trusted(key)) {
        const char *raw = cfg_get("scenario", key);
        return (raw && *raw) ? xstrdup(raw) : NULL;
    }
    if (win_scenario_any_declared()) return NULL;
    const char *ev = profile_expected_value("win_scenario_baseline", key);
    if (ev && *ev) return xstrdup(ev);
    return NULL;
}
/* rdp 未声明且 scenario 已注入/空声明：mode 3（只加固 NLA，
 * 不写 fDeny 双键） */
static int rdp_undeclared_injected(void)
{
    return win_scenario_any_declared() ||
           win_scenario_key_present_trusted("rdp_requirement");
}

/* EV 布尔串：ccs_parse_bool 共享取值集（V2：真值含
 * true/yes/on/1/with/enable，大小写不敏感、首尾空白容忍）为 1；
 * 其余（含 NULL/空串/假值/无法识别/尾随垃圾）为 0——确认门用途
 * fail-closed，整串须为合法布尔，不再只比首个 token。供自检断言。 */
int win_parse_ev_bool(const char *s)
{
    int b;
    return ccs_parse_bool(s, &b) && b == 1;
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
    /* deep45 A-9: non-terminating cmdlet errors must
     * fail the step, not exit 0 as fake success */
    char *full = str_fmt("$ErrorActionPreference='Stop';%s",
                         script);
    char *enc = win_ps_encoded_command(full);
    free(full);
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
    char *dstr = str_fmt("%lu", (unsigned long)data); /* DWORD 无符号写回 */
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
    if (r.rc != 0 || !r.out || r.truncated) {
        int cls = r.truncated ? -2
                              : win_reg_query_classify_key(r.rc, r.out, r.err, key);
        if (cls == -2)
            win_reg_error_note(key, name, r.truncated ? "输出截断" : "ACL/超时/采集失败");
        eng_result_free(&r);
        return cls == 0 ? -2 : cls;
    }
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

/* net accounts 输出取标签字段（英文标签，冒号后到行尾，trim 后写入 buf）。
 * 找到返回 0。deep10 D-35 同类收窄：标签须锚定行首（trim 后），
 * 不再整段子串查找（标签词出现在其他行/值里不误命中）；本地化
 * 标签找不到时返回 -1，调用方 WARN（保守方向，不假 PASS）。
 * 注意：标签含括号如 "Maximum password age (days)"，传参只传
 * 括号前部分，冒号在括号之后。 */
static int net_accounts_field(const char *out, const char *label,
                              char *buf, size_t bufsz)
{
    if (!out || !label) return -1;
    size_t llen = strlen(label);
    const char *p = out;
    while (*p) {
        const char *nl = strchr(p, '\n');
        const char *le = nl ? nl : p + strlen(p);
        const char *ls = p;
        while (ls < le && (*ls == ' ' || *ls == '\t')) ls++;
        if ((size_t)(le - ls) > llen &&
            strncasecmp(ls, label, llen) == 0) {
            const char *colon = NULL;
            for (const char *q = ls + llen; q < le; q++)
                if (*q == ':') { colon = q; break; }
            if (colon) {
                const char *v = colon + 1;
                while (v < le && (*v == ' ' || *v == '\t')) v++;
                const char *ve = le;
                while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t' ||
                                  ve[-1] == '\r')) ve--;
                size_t len = (size_t)(ve - v);
                if (len >= bufsz) len = bufsz - 1;
                memcpy(buf, v, len);
                buf[len] = '\0';
                return 0;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return -1;
}

/* 字段转数值：纯数字 → 该数；Unlimited → -2（永不过期）；None/Never → -3。
 * deep10 D-35 同类收窄：特殊词整串精确比较，不再子串（值里含
 * "none" 字样不误判）。 */
static long field_to_long(const char *field)
{
    if (!field[0]) return -1;
    if (strcasecmp(field, "unlimited") == 0) return -2;
    if (strcasecmp(field, "none") == 0 || strcasecmp(field, "never") == 0)
        return -3;
    char *end = NULL;
    long v = strtol(field, &end, 10);
    if (end == field) return -1;
    while (*end == ' ' || *end == '\t') end++;
    if (*end) return -1; /* deep15 fractional/junk days not truncated PASS */
    return v;
}

/* net user <name> 输出的 "Account active" 判定：1=启用 0=禁用 -1=未知 */
/* 持久化命令分类（deep10 D-13 收窄；供自检直接断言）：
 * 旧标记表含 AppData/\ProgramData\/powershell/curl 等宽泛子串，
 * Win11 默认 OneDrive Run 值（AppData\Local\Microsoft\OneDrive\
 * OneDrive.exe）即被判 FAIL 且 fix 无门直接删。现分三档：
 *  1 强标记（可疑，FAIL）：Temp/Public 落点、编码命令、下载
 *    cradle、LOLBin 典型滥用形态——合法路径也不能豁免强标记
 *    （OneDrive.exe 后跟 -enc 仍可疑）；
 *  0 干净：已知合法自启（OneDrive/Teams/Discord/Spotify 等
 *    AppData 自启的真实路径形态）、Startup 文件夹路径本身、
 *    以及无任何标记的普通命令；
 *  2 弱信号（仅 WARN，fix 不删）：AppData/ProgramData 落点的
 *    未知程序、裸 powershell/curl/wscript 等解释器名。
 * Startup 路径本身含 AppData（...\AppData\Roaming\Microsoft\
 * Windows\Start Menu\Programs\Startup\...）不算弱信号。 */
static const char *const WIN_STRONG_MARKERS[] = {
    "\\Temp\\", "%TEMP%", "Users\\Public", "-enc ", "-EncodedCommand",
    "FromBase64String", "DownloadString", "DownloadFile", "IEX(",
    "Invoke-Expression", "mshta", "bitsadmin", "certutil -urlcache",
    "regsvr32 /s http", "http://", "https://", NULL
};
static const char *const WIN_KNOWN_LEGIT_AUTOSTART[] = {
    "\\Microsoft\\OneDrive\\OneDrive.exe",
    "\\Microsoft\\Teams\\Update.exe",
    "\\Microsoft\\Teams\\current\\Teams.exe",
    "\\Discord\\Update.exe",
    "\\Spotify\\Spotify.exe",
    "\\Google\\Drive\\", /* Google Drive for desktop 自启 */
    "Start Menu\\Programs\\Startup\\", /* Startup 文件夹路径本身 */
    NULL
};
static const char *const WIN_WEAK_MARKERS[] = {
    "AppData", "\\ProgramData\\", "powershell", "curl", "wget",
    "wscript", "cscript", "rundll32", NULL
};

int win_persistence_classify(const char *data)
{
    if (!data || !*data) return 0;
    for (int i = 0; WIN_STRONG_MARKERS[i]; i++)
        if (find_ci(data, WIN_STRONG_MARKERS[i])) return 1;
    for (int i = 0; WIN_KNOWN_LEGIT_AUTOSTART[i]; i++)
        if (find_ci(data, WIN_KNOWN_LEGIT_AUTOSTART[i])) return 0;
    for (int i = 0; WIN_WEAK_MARKERS[i]; i++)
        if (find_ci(data, WIN_WEAK_MARKERS[i])) return 2;
    /* deep25 B-P1-6：普通落点可执行/脚本（C:\\tools\\svc.exe
     * 类）至少弱信号 WARN，不再判干净；Program Files/Windows
     * 系统落点未知 exe 保留干净（合法应用面，签名判定残余
     * 见报告）。 */
    static const char *const EXE_EXTS[] = {
        ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr",
        ".jar", ".dll", NULL
    };
    int has_ext = 0;
    for (int i = 0; EXE_EXTS[i]; i++)
        if (find_ci(data, EXE_EXTS[i])) has_ext = 1;
    if (has_ext && !find_ci(data, "\\Program Files") &&
        !find_ci(data, "\\Windows\\") &&
        !find_ci(data, "%SystemRoot%") &&
        !find_ci(data, "%ProgramFiles%"))
        return 2;
    return 0;
}

static int content_suspicious_win(const char *s)
{
    return win_persistence_classify(s) == 1;
}

/* deep15 P0-4: generic net-accounts fix must not bypass domain
 * policy on a DC (or Server profile with unknown DC identity). */
static int win_dc_policy_guard(void)
{
    if (win_server_host_is_dc() == 1) return 1;
    /* deep45 A-P2 B-7: unknown identity fail-closed */
    if (win_server_host_is_dc() < 0) return 1;
    return 0;
}
/* ================= 1. win_password_policy 密码策略 ================= */
static EngResult net_accounts_run(void)
{
    const char *av[3];
    av[0] = "net.exe"; av[1] = "accounts"; av[2] = NULL;
    return run_av(av);
}

/* deep10 D-01：密码复杂度（AK #12）只能经 secedit
 * PasswordComplexity 或组策略设置，net accounts 无此开关。
 * scan：静态 PS 脚本 secedit /export 到临时文件、抽
 * PasswordComplexity 行原样输出，C 侧 win_secedit_password_
 * complexity 解析（真实 INF 形态 "PasswordComplexity = 0"）。
 * deep11 E-P2-6 保守收紧（真机未验证）：不用 GetTempFileName
 * 预建文件（secedit 对已存在目标的行为未真机确认），改随机
 * 不存在路径；export/configure 后查 $LASTEXITCODE；导出按
 * BOM 判编码（UTF-16LE/UTF-8 BOM，否则 Default）再抽行，
 * 不靠 Get-Content 自动识别猜。fix 导入后复导出复核 =1，
 * 不符以非零退出。最小 INF 是否重置其他 System Access 项
 * 仍未真机确认，见回报残余。脚本全静态、无动态值。 */
#define PS_SECEDIT_READ_INF \
    "$b=[IO.File]::ReadAllBytes($f); " \
    "$enc=[Text.Encoding]::Default; " \
    "if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { $enc=[Text.Encoding]::Unicode } " \
    "elseif ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { $enc=[Text.Encoding]::UTF8 }; " \
    "$txt=$enc.GetString($b); "
#define PS_PWCOMPLEX_SCAN \
    "$f=[IO.Path]::Combine([IO.Path]::GetTempPath(),[IO.Path]::GetRandomFileName()+'.inf'); try { " \
    "& secedit.exe /export /cfg $f /areas SECURITYPOLICY /quiet | Out-Null; " \
    "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; " \
    PS_SECEDIT_READ_INF \
    "($txt -split \"`r?`n\") | Where-Object { $_ -match '^\\s*(PasswordComplexity|ClearTextPassword)\\s*=' } " \
    "} finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }"

/* fix 脚本（供自检断言）：写最小 INF 并 secedit /configure 导入，
 * 随后 /export 复核 PasswordComplexity=1。临时路径均随机不存在。 */
const char *win_password_complexity_fix_script(void)
{
    return "$inf=[IO.Path]::Combine([IO.Path]::GetTempPath(),[IO.Path]::GetRandomFileName()+'.inf'); "
           "$db=[IO.Path]::Combine([IO.Path]::GetTempPath(),[IO.Path]::GetRandomFileName()+'.sdb'); "
           "$f=[IO.Path]::Combine([IO.Path]::GetTempPath(),[IO.Path]::GetRandomFileName()+'.inf'); "
           "try { @('[Unicode]','Unicode=yes','[System Access]',"
           "'PasswordComplexity = 1','ClearTextPassword = 0','[Version]','signature=\"$CHICAGO$\"',"
           "'Revision=1') | Set-Content -LiteralPath $inf -Encoding Unicode; "
           "& secedit.exe /configure /db $db /cfg $inf /areas SECURITYPOLICY /quiet; "
           "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; "
           "& secedit.exe /export /cfg $f /areas SECURITYPOLICY /quiet | Out-Null; "
           "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; "
           "$b=[IO.File]::ReadAllBytes($f); "
           "$enc=[Text.Encoding]::Default; "
           "if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { $enc=[Text.Encoding]::Unicode } "
           "elseif ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { $enc=[Text.Encoding]::UTF8 }; "
           "$txt=$enc.GetString($b); "
           "if ($txt -notmatch '(?m)^\\s*PasswordComplexity\\s*=\\s*1\\s*$') { exit 3 }; "
           "if ($txt -notmatch '(?m)^\\s*ClearTextPassword\\s*=\\s*0\\s*$') { exit 4 } } "
           "finally { Remove-Item -LiteralPath $inf,$db,$f -Force -ErrorAction SilentlyContinue }";
}

/* 当前复杂度：1=开，0=关，-1=无法判定（secedit 失败/无此行） */
static void secedit_pw_snapshot(int *pc, int *ct)
{
    /* deep15 P2-11 one secedit export for both values.
     * bx: cache keyed by txn_commit_epoch - fix queues, commit
     * executes in-process, rescan must re-export (stale snapshot
     * reported pre-fix complexity/cleartext forever). */
    static int done = 0, spc = -1, sct = -1;
    static unsigned long epoch = 0;
    if (done && epoch != txn_commit_epoch()) {
        done = 0; spc = -1; sct = -1;
    }
    if (!done) {
        epoch = txn_commit_epoch();
        EngResult r = run_ps_static(PS_PWCOMPLEX_SCAN);
        if (r.rc == 0 && r.out && !r.truncated) {
            spc = win_secedit_password_complexity(r.out);
            sct = win_secedit_value(r.out, "ClearTextPassword");
        }
        eng_result_free(&r);
        done = 1;
    }
    if (pc) *pc = spc;
    if (ct) *ct = sct;
}
static int password_complexity_current(void)
{
    int pc; secedit_pw_snapshot(&pc, NULL); return pc;
}
/* deep14 G / CIS 1.1.7 可逆加密：与复杂度同一次 secedit 导出
 * 形态（ClearTextPassword，1=可逆存储 FAIL）。 */
static int cleartext_password_current(void)
{
    int ct; secedit_pw_snapshot(NULL, &ct); return ct;
}
#define REG_SAM_POLICY "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SAM"

static int scan_win_password_policy(struct findings *out)
{
    EngResult r = net_accounts_run();
    if (r.rc != 0 || !r.out || r.truncated) {
        findings_add(out, F_UNSUPPORTED, "net accounts 执行失败，无法判定密码策略");
        eng_result_free(&r);
        return 0;
    }
    long tlen = cfg_get_int("windows.password", "pass_min_len", 14);
    if (tlen > 14) tlen = 14; /* deep52 A-P2-4 scan clamp */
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
        /* deep52 A-P1-10: maxage 0 is never-expire in AD
         * semantics; local net accounts calibre pending
         * real-machine confirmation - WARN, not PASS */
        else if (v == 0) findings_add(out, F_WARN, "密码最长使用期限为 0（AD 语义为永不过期，本地口径待真机确认，MANUAL 核对）");
        else if (v > 0) findings_add(out, F_PASS, "密码最长使用期限 %ld 天符合目标 ≤%ld", v, tage);
        else findings_add(out, F_WARN, "密码最长使用期限字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到最长使用期限字段");
    if (net_accounts_field(r.out, "Length of password history maintained", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        if (v == -3) findings_add(out, F_FAIL, "密码历史未保留（None，目标 ≥%ld 次）", thist);
        else if (v >= 0 && v < thist)
            /* deep12 建议1：目标严于 AK #11（=5）时明示，避免操作者
             * 为消 FAIL 反复操作或误以为 AK 未达标。 */
            findings_add(out, F_FAIL,
                         "密码历史保留 %ld 次（目标 ≥%ld；本目标严于 AK #11 "
                         "要求的 5 次，v≥5 时 AK 已达标、此 FAIL 为加固口径）",
                         v, thist);
        else if (v >= thist)
            findings_add(out, F_PASS, "密码历史保留 %ld 次符合目标 ≥%ld", v, thist);
        else findings_add(out, F_WARN, "密码历史字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到密码历史字段");
    /* deep14 G / CIS 1.1.3 最小密码年龄 ≥1 天 */
    if (net_accounts_field(r.out, "Minimum password age", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        if (v >= 1)
            findings_add(out, F_PASS, "最小密码年龄 %ld 天符合目标 ≥1", v);
        else if (v == 0)
            findings_add(out, F_FAIL,
                         "最小密码年龄 0 天（可立即反复改密绕过历史，目标 ≥1）");
        else
            findings_add(out, F_WARN, "最小密码年龄字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到最小密码年龄字段");
    eng_result_free(&r);
    /* CIS 1.1.6 Relax minimum password length limits = Enabled
     * (RelaxMinimumPasswordLengthLimits=1, allows min length >14;
     * bx: unified with checks_server.c CIS row target 1 - this
     * file previously demanded 0, so client fix actively wrote
     * the non-CIS value and server/client scans contradicted). */
    {
        long v;
        if (reg_query_dword(REG_SAM_POLICY,
                            "RelaxMinimumPasswordLengthLimits", &v) == 0) {
            if (v == 1)
                findings_add(out, F_PASS,
                             "已放宽最小密码长度限制（RelaxMinimumPasswordLengthLimits=1，允许最小长度>14，CIS 1.1.6）");
            else
                findings_add(out, F_FAIL,
                             "未放宽最小密码长度限制（RelaxMinimumPasswordLengthLimits=%ld，CIS 1.1.6 要求 1）",
                             v);
        } else
            findings_add(out, F_WARN,
                         "RelaxMinimumPasswordLengthLimits 未显式设置（应显式 1，CIS 1.1.6）");
    }
    /* CIS 1.1.7 可逆加密存储须关 */
    {
        int ct = cleartext_password_current();
        if (ct == 0)
            findings_add(out, F_PASS, "未用可逆加密存储密码（ClearTextPassword=0）");
        else if (ct == 1)
            findings_add(out, F_FAIL, "用可逆加密存储密码（ClearTextPassword=1）");
        else
            findings_add(out, F_WARN,
                         "无法判定可逆加密存储（secedit 导出无 ClearTextPassword 行）");
    }
    /* D-01 密码复杂度（AK #12） */
    if (cfg_get_bool("windows.password", "require_password_complexity", 1)) {
        int pc = password_complexity_current();
        if (pc == 1)
            findings_add(out, F_PASS, "密码复杂度要求已启用（PasswordComplexity=1）");
        else if (pc == 0)
            findings_add(out, F_FAIL,
                         "密码复杂度要求未启用（PasswordComplexity=0，AK 要求启用）");
        else
            findings_add(out, F_WARN,
                         "无法判定密码复杂度（secedit /export 失败或无 PasswordComplexity 行）");
    }
    return 0;
}

static int fix_win_password_policy(struct txn *t)
{
    if (win_dc_policy_guard()) {
        ccs_fix_skip_reason_set("DC/unknown Server identity: domain password policy MANUAL via GPO");
        return 2;
    }
    long tlen = cfg_get_int("windows.password", "pass_min_len", 14);
    if (tlen > 14) tlen = 14; /* net accounts /minpwlen 上限 14 */
    long tage = cfg_get_int("windows.password", "pass_max_age_days", 365);
    long thist = cfg_get_int("windows.password", "password_history", 24);
    /* deep48 A-P2: fix-side clamps (schema also bounded) */
    if (tage > 365) tage = 365;
    if (tage < 1) tage = 1;
    if (thist > 24) thist = 24;
    if (thist < 0) thist = 0;
    /* D-46：已达标不排队（读当前值比对；读不到时照常排队，
     * net accounts 设置本身幂等）。 */
    long cur_len = -1, cur_age = -1, cur_hist = -1, cur_minage = -1;
    /* deep36 A-P1：本地化 net accounts 标签解析失败不盲写
     * （现值可能更严，盲写目标值弱化）；未解析项降 MANUAL，
     * reg/secedit 子项照做 */
    int parsed_len = 0, parsed_age = 0, parsed_hist = 0;
    int parsed_minage = 0, manual = 0;
    int actions0 = txn_action_count(t);
    EngResult r = net_accounts_run();
    if (r.rc == 0 && r.out && !r.truncated) {
        char buf[128];
        if (net_accounts_field(r.out, "Minimum password length", buf, sizeof(buf)) == 0) {
            cur_len = field_to_long(buf);
            parsed_len = cur_len >= 0;
        }
        if (net_accounts_field(r.out, "Maximum password age", buf, sizeof(buf)) == 0) {
            cur_age = field_to_long(buf);
            /* deep52: maxage 0 semantics unconfirmed -
             * treat as unparsed (MANUAL), never blind-write */
            parsed_age = cur_age > 0 || cur_age == -2;
        }
        if (net_accounts_field(r.out, "Length of password history maintained", buf, sizeof(buf)) == 0) {
            cur_hist = field_to_long(buf);
            /* deep52 A-P1-10: None (-3) is a parsed 0,
             * fix writes uniquepw instead of MANUAL */
            if (cur_hist == -3) cur_hist = 0;
            parsed_hist = cur_hist >= 0;
        }
        if (net_accounts_field(r.out, "Minimum password age", buf, sizeof(buf)) == 0) {
            cur_minage = field_to_long(buf);
            parsed_minage = cur_minage >= 0;
        }
    }
    eng_result_free(&r);
    if (!parsed_len || !parsed_age || !parsed_hist || !parsed_minage)
        manual = 1;
    if (parsed_len && !(cur_len >= tlen)) {
        char *a1 = str_fmt("/minpwlen:%ld", tlen);
        const char *av1[4]; av1[0] = "net.exe"; av1[1] = "accounts"; av1[2] = a1; av1[3] = NULL;
        q_argv(t, av1, 1, ONFAIL_ABORT);
        free(a1);
    }
    if (parsed_age && !(cur_age >= 0 && cur_age <= tage)) {
        char *a2 = str_fmt("/maxpwage:%ld", tage);
        const char *av2[4]; av2[0] = "net.exe"; av2[1] = "accounts"; av2[2] = a2; av2[3] = NULL;
        q_argv(t, av2, 1, ONFAIL_ABORT);
        free(a2);
    }
    if (parsed_hist && !(cur_hist >= thist)) {
        char *a3 = str_fmt("/uniquepw:%ld", thist);
        const char *av3[4]; av3[0] = "net.exe"; av3[1] = "accounts"; av3[2] = a3; av3[3] = NULL;
        q_argv(t, av3, 1, ONFAIL_ABORT);
        free(a3);
    }
    if (parsed_minage && !(cur_minage >= 1)) {
        const char *av4[4];
        av4[0] = "net.exe"; av4[1] = "accounts";
        av4[2] = "/minpwage:1"; av4[3] = NULL;
        q_argv(t, av4, 1, ONFAIL_ABORT);
    }
    {
        long v;
        if (!(reg_query_dword(REG_SAM_POLICY,
                              "RelaxMinimumPasswordLengthLimits", &v) == 0 &&
              v == 1))
            q_reg_dword(t, REG_SAM_POLICY,
                        "RelaxMinimumPasswordLengthLimits", 1);
    }
    /* D-01：复杂度+可逆加密经 secedit（net accounts 无此开关），
     * 任一未达标排队同一脚本（INF 双写、复核双查）。 */
    if ((cfg_get_bool("windows.password", "require_password_complexity", 1) &&
         password_complexity_current() != 1) ||
        cleartext_password_current() != 0)
        q_ps(t, win_password_complexity_fix_script(), 1);
    if (manual) {
        ccs_fix_skip_reason_set(
            "net accounts 输出无法解析（本地化标签/执行失败），"
            "密码策略数值项未盲写，MANUAL 核对 minpwlen/"
            "maxpwage/uniquepw/minpwage 现值后设置");
        return txn_action_count(t) > actions0 ? 0 : 2;
    }
    return 0;
}

/* ================= 2. win_account_lockout 账户锁定策略 ================= */
/* D-19（供自检断言）：阈值 5..10 PASS；1..4 FAIL（AK penalty：
 * 小于 5 已 deprecated，旧实现 1..10 全 PASS 误导）；0/None(-3)
 * FAIL（永不锁定）；>10 FAIL（过高）；其余负值无法解析。 */
int win_lockout_threshold_verdict(long v)
{
    if (v >= 5 && v <= 10) return 1;
    if (v == -3 || v == 0 || (v >= 1 && v < 5) || v > 10) return 0;
    return -1;
}

#define REG_POL_SYSTEM_LK "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
static int scan_win_account_lockout(struct findings *out)
{
    EngResult r = net_accounts_run();
    if (r.rc != 0 || !r.out || r.truncated) {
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
        int verdict = win_lockout_threshold_verdict(v);
        if (v == -3 || v == 0)
            findings_add(out, F_FAIL, "账户锁定阈值未设置（永不锁定，目标 %ld 次）", tthr);
        else if (v >= 1 && v < 5)
            findings_add(out, F_FAIL,
                         "账户锁定阈值 %ld 次过低（<5 为 AK penalty，目标 %ld 次）",
                         v, tthr);
        else if (v > 10)
            findings_add(out, F_FAIL, "账户锁定阈值 %ld 次过高（CIS 要求 ≤10）", v);
        else if (verdict == 1)
            findings_add(out, F_PASS, "账户锁定阈值 %ld 次（目标 %ld）", v, tthr);
        else findings_add(out, F_WARN, "锁定阈值字段无法解析：%s", buf);
    } else findings_add(out, F_WARN, "net accounts 输出未找到锁定阈值字段");
    if (net_accounts_field(r.out, "Lockout duration", buf, sizeof(buf)) == 0) {
        long v = field_to_long(buf);
        /* deep52 A-P1-10: duration 0 = locked until an
         * admin unlocks (strictest), PASS */
        if (v == 0)
            findings_add(out, F_PASS, "锁定时长 0（锁定至管理员解锁，最严口径）");
        else if (v > 0 && v < tdur)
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
    /* deep14 G / CIS 1.2.3 允许锁定内置管理员（防管理员口令
     * 无限爆破；Win11 策略键，缺失按未启用 FAIL 显式化） */
    {
        long v;
        if (reg_query_dword(REG_POL_SYSTEM_LK, "AllowAdministratorLockout",
                            &v) == 0) {
            if (v == 1)
                findings_add(out, F_PASS,
                             "允许锁定内置管理员账户（AllowAdministratorLockout=1）");
            else
                findings_add(out, F_FAIL,
                             "不允许锁定内置管理员账户（AllowAdministratorLockout=%ld）",
                             v);
        } else
            findings_add(out, F_FAIL,
                         "AllowAdministratorLockout 未设置（内置管理员不可锁定）");
    }
    return 0;
}

static int fix_win_account_lockout(struct txn *t)
{
    if (win_dc_policy_guard()) {
        ccs_fix_skip_reason_set("DC/unknown Server identity: domain lockout policy MANUAL via GPO");
        return 2;
    }
    long tthr = cfg_get_int("windows.password", "lockout_threshold", 5);
    long tdur = cfg_get_int("windows.password", "lockout_duration_min", 15);
    long twin = cfg_get_int("windows.password", "lockout_window_min", 15);
    if (tthr < 5) tthr = 5;    /* D-19：<5 是 AK penalty，不按配置写低值 */
    if (tthr > 10) tthr = 10;  /* deep48 A-P2: clamp to scan PASS band */
    if (tdur < twin) tdur = twin; /* 约束：duration 必须 ≥ window */
    /* D-46 顺序与已达标不排队：net accounts 要求 duration ≥ window，
     * 现有 window > 目标 duration 时先写 duration 会被拒并 abort。
     * 安全顺序：先把 duration 抬到 max(目标 duration, 目标 window,
     * 当前 window)，再写 window，最后写目标 duration；每步与
     * 当前/中间值相等时跳过。当前值读不到时按 0 处理（抬升步
     * 仍保证 ≥ 目标 window；现有 window 更大且读不到的残余
     * 风险须真机确认 net accounts 约束细节）。 */
    long cur_thr = -1, cur_dur = -1, cur_win = -1;
    /* deep36 A-P1：本地化解析失败不盲写锁定策略 */
    int parsed_thr = 0, parsed_dur = 0, parsed_win = 0;
    int manual = 0;
    int actions0 = txn_action_count(t);
    EngResult r = net_accounts_run();
    if (r.rc == 0 && r.out && !r.truncated) {
        char buf[128];
        if (net_accounts_field(r.out, "Lockout threshold", buf, sizeof(buf)) == 0) {
            cur_thr = field_to_long(buf);
            parsed_thr = cur_thr >= 0 || cur_thr == -3;
        }
        if (net_accounts_field(r.out, "Lockout duration", buf, sizeof(buf)) == 0) {
            cur_dur = field_to_long(buf);
            parsed_dur = cur_dur >= 0;
        }
        if (net_accounts_field(r.out, "Lockout observation window", buf, sizeof(buf)) == 0) {
            cur_win = field_to_long(buf);
            parsed_win = cur_win >= 0;
        }
    }
    eng_result_free(&r);
    if (!parsed_thr || !parsed_dur || !parsed_win) manual = 1;
    /* deep12 B-P2-3：已达标（阈值在 5..10、时长/窗口 ≥ 目标）不
     * 排队 exact 改写——旧实现把更严的 60/60 精确改回 15/15，
     * fix 反而弱化加固。只在未达标时写目标值。 */
    if (parsed_thr &&
        win_lockout_threshold_verdict(cur_thr) != 1 && cur_thr != tthr) {
        char *a1 = str_fmt("/lockoutthreshold:%ld", tthr);
        const char *av1[4]; av1[0] = "net.exe"; av1[1] = "accounts"; av1[2] = a1; av1[3] = NULL;
        q_argv(t, av1, 1, ONFAIL_ABORT);
        free(a1);
    }
    long raise = tdur;
    if (cur_win > raise) raise = cur_win;
    long mid_dur = cur_dur;
    {
        long v;
        if (!(reg_query_dword(REG_POL_SYSTEM_LK,
                              "AllowAdministratorLockout", &v) == 0 && v == 1))
            q_reg_dword(t, REG_POL_SYSTEM_LK,
                        "AllowAdministratorLockout", 1);
    }
    if (!parsed_dur || !parsed_win) {
        ccs_fix_skip_reason_set(
            "net accounts 锁定字段无法解析（本地化标签），"
            "lockoutduration/window 未盲写，MANUAL 核对现值");
        return txn_action_count(t) > actions0 ? 0 : 2;
    }
    if (cur_dur == 0) {
        /* deep52 A-P1-10: locked-until-admin-unlock is
         * strictest; never raise it to tdur (weakening).
         * Window write would need duration >= window and
         * could force a duration rewrite - leave both. */
        if (manual) {
            ccs_fix_skip_reason_set(
                "net accounts 锁定阈值无法解析（本地化标签），"
                "未盲写，MANUAL 核对现值");
            return txn_action_count(t) > actions0 ? 0 : 2;
        }
        return 0;
    }
    if (cur_dur >= tdur && cur_win >= twin) {
        /* 时长/窗口均已达标或更严：整段不排队（B-P2-3） */
        if (manual) {
            ccs_fix_skip_reason_set(
                "net accounts 锁定阈值无法解析（本地化标签），"
                "未盲写，MANUAL 核对现值");
            return txn_action_count(t) > actions0 ? 0 : 2;
        }
        return 0;
    }
    if (mid_dur != raise && !(cur_dur >= raise && cur_win <= twin)) {
        char *a2 = str_fmt("/lockoutduration:%ld", raise);
        const char *av2[4]; av2[0] = "net.exe"; av2[1] = "accounts"; av2[2] = a2; av2[3] = NULL;
        q_argv(t, av2, 1, ONFAIL_ABORT);
        free(a2);
        mid_dur = raise;
    }
    if (cur_win < twin) {
        char *a3 = str_fmt("/lockoutwindow:%ld", twin);
        const char *av3[4]; av3[0] = "net.exe"; av3[1] = "accounts"; av3[2] = a3; av3[3] = NULL;
        q_argv(t, av3, 1, ONFAIL_ABORT);
        free(a3);
    }
    if (mid_dur < tdur) {
        char *a4 = str_fmt("/lockoutduration:%ld", tdur);
        const char *av4[4]; av4[0] = "net.exe"; av4[1] = "accounts"; av4[2] = a4; av4[3] = NULL;
        q_argv(t, av4, 1, ONFAIL_ABORT);
        free(a4);
    }
    if (manual) {
        ccs_fix_skip_reason_set(
            "net accounts 锁定阈值无法解析（本地化标签），"
            "未盲写，MANUAL 核对现值");
        return txn_action_count(t) > actions0 ? 0 : 2;
    }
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
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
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
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    char *tr = trim(r.out);
    if (!*tr) { eng_result_free(&r); return -1; }
    snprintf(out, sz, "%s", tr);
    eng_result_free(&r);
    return 0;
}

/* Administrators 组成员：按 SID 取组（不依赖组名/输出语言），
 * 去掉"本机名\\"前缀。每行编码 "名|ObjectClass|SID"
 * （deep25 B-P1-5：嵌套组 DOMAIN\\Domain Admins 旧口径被当
 * 基线外成员，fix 可摘除域管理员组锁死域管理）。 */
static int list_admin_members(struct strvec *out)
{
    EngResult r = run_ps_static(
        "Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object {"
        " $n = $_.Name -replace ('^' + [regex]::Escape($env:COMPUTERNAME) + '\\\\'), '';"
        " (ccsE $n) + '|' + $_.ObjectClass + '|' + $_.SID.Value }");
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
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

/* 编码成员行解析：名/ObjectClass。返回 1=组类、0=用户、
 * -1=未知（旧格式/解析失败，fix 永不自动摘未知类）。
 * name_out 可为 NULL；供自检断言。 */
int win_admin_member_class(const char *encoded, char *name_out,
                           size_t name_sz)
{
    if (name_out && name_sz) name_out[0] = '\0';
    if (!encoded || !*encoded) return -1;
    const char *bar1 = strchr(encoded, '|');
    if (!bar1) {
        if (name_out && name_sz) snprintf(name_out, name_sz, "%s", encoded);
        return -1;
    }
    if (name_out && name_sz) {
        size_t l = (size_t)(bar1 - encoded);
        if (l >= name_sz) l = name_sz - 1;
        memcpy(name_out, encoded, l);
        name_out[l] = '\0';
        win_pipe_unescape(name_out);
    }
    const char *cls = bar1 + 1;
    const char *bar2 = strchr(cls, '|');
    size_t cl = bar2 ? (size_t)(bar2 - cls) : strlen(cls);
    if (cl == 5 && strncasecmp(cls, "Group", 5) == 0) return 1;
    if (cl == 4 && strncasecmp(cls, "User", 4) == 0) return 0;
    return -1;
}
/* Administrators 成员明细（deep11 E-P1-9 扩展）：首行
 * "@current|<当前登录用户 SID>"，其后每行
 * "名|Enabled|SID|pwstate"。pwstate：expired=密码已过期、
 * locked=账户锁定、unknown=查不到/无密码设置记录（保守）、
 * ok=已确认可用。本地账户经 Get-LocalUser -SID；域账户/组
 * 取不到本地用户时 Enabled=unknown、pwstate=unknown。按 SID
 * 取组，语言无关。返回 malloc'd 文本或 NULL（查询失败）。 */
static char *list_admin_members_detailed(void)
{
    EngResult r = run_ps_static(
        "$cur=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
        "'@current|' + $cur; "
        "Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object {"
        " $n = $_.Name -replace ('^' + [regex]::Escape($env:COMPUTERNAME) + '\\\\'), '';"
        " $en = 'unknown'; $pw = 'unknown';"
        " try { $u = Get-LocalUser -SID $_.SID -ErrorAction Stop; $en = [string]$u.Enabled;"
        "   if ($null -eq $u.PasswordLastSet) { $pw = 'unknown' }"
        "   elseif ($u.PasswordExpires -and $u.PasswordExpires -lt (Get-Date)) { $pw = 'expired' }"
        "   else { $pw = 'ok' };"
        "   try { $adsi = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + $u.Name + ',user');"
        "     if ($adsi.IsAccountLocked) { $pw = 'locked' } } catch {}"
        " } catch {};"
        " (ccsE $n) + '|' + $en + '|' + $_.SID.Value + '|' + $pw }");
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return NULL; }
    char *out = r.out;
    r.out = NULL;
    eng_result_free(&r);
    return out;
}

static int sid_is_rid500(const char *sid)
{
    const char *dash = sid ? strrchr(sid, '-') : NULL;
    return dash && strcmp(dash + 1, "500") == 0;
}

/* D-16 + deep11 E-P1-9（供自检断言）：禁用内置 Administrator 前
 * 须确认存在其他可用管理员——成员表中存在名字不同于
 * builtin_name、Enabled 恰为 True、SID 非 RID500、且 pwstate
 * 为 ok（旧三字段格式无 pwstate 视为 ok 兼容）的成员才算可用；
 * expired/locked/unknown 不计数（密码过期/锁定/查不到的管理员
 * 救不了场）。当前登录账户本身是 RID500 时一律不安全：禁用
 * 正在使用的账户可能当场锁死会话后续提权。unknown（域账户等
 * 取不到 Enabled）保守不计数：宁可 WARN 不自动禁，不锁死。 */
int win_admin_disable_safe(const char *members_text, const char *builtin_name)
{
    if (!members_text || !builtin_name) return 0;
    int n = 0, safe = 0;
    char **lines = split_lines(members_text, &n);
    for (int i = 0; i < n; i++) {
        char *line = trim(lines[i]);
        if (!*line) continue;
        char *bar1 = strchr(line, '|');
        if (!bar1) continue;
        *bar1 = '\0';
        win_pipe_unescape(line);
        const char *name = line;
        if (strcasecmp(name, "@current") == 0) {
            if (sid_is_rid500(bar1 + 1)) { safe = 0; break; }
            continue;
        }
        char *bar2 = strchr(bar1 + 1, '|');
        if (!bar2) continue;
        *bar2 = '\0';
        const char *enabled = bar1 + 1;
        char *sid = bar2 + 1;
        const char *pwstate = "ok"; /* 旧三字段格式兼容 */
        char *bar3 = strchr(sid, '|');
        if (bar3) { *bar3 = '\0'; pwstate = bar3 + 1; }
        if (strcasecmp(name, builtin_name) == 0) continue;
        if (strcasecmp(enabled, "True") != 0) continue;
        if (sid_is_rid500(sid)) continue;
        if (strcasecmp(pwstate, "ok") != 0) continue;
        safe = 1;
    }
    free_lines(lines, n);
    return safe;
}

/* deep33 A6：期望管理员可用判定（供自检）——明细中存在
 * 期望名单内、Enabled=True、pwstate=ok 的成员（嵌套组
 * Enabled/pwstate=unknown 不计数，禁用/过期不计数）。
 * 旧口径只看期望名在组内，嵌套组/禁用账户也算在场。 */
int win_expected_admin_usable(const char *members_text,
                              char **expected, int nexp)
{
    if (!members_text || !expected || nexp <= 0) return 0;
    int n = 0;
    char **lines = split_lines(members_text, &n);
    int ok = 0;
    for (int i = 0; i < n && !ok; i++) {
        char *line = trim(lines[i]);
        if (!*line) continue;
        char *bar1 = strchr(line, '|');
        if (!bar1) continue;
        *bar1 = '\0';
        win_pipe_unescape(line);
        if (strcasecmp(line, "@current") == 0) continue;
        if (!cfg_list_has(expected, nexp, line)) continue;
        char *bar2 = strchr(bar1 + 1, '|');
        if (!bar2) continue;
        *bar2 = '\0';
        if (strcasecmp(bar1 + 1, "True") != 0) continue;
        char *bar3 = strchr(bar2 + 1, '|');
        const char *pwstate = bar3 ? bar3 + 1 : "ok";
        if (strcasecmp(pwstate, "ok") == 0) ok = 1;
    }
    free_lines(lines, n);
    return ok;
}
/* 明细首行 @current SID 提取；无则空串。 */
static void win_current_sid(const char *detail, char *buf, size_t sz)
{
    buf[0] = '\0';
    if (!detail) return;
    const char *p = strstr(detail, "@current|");
    if (!p) return;
    p += 9;
    size_t len = strcspn(p, "\r\n");
    if (len >= sz) len = sz - 1;
    memcpy(buf, p, len);
    buf[len] = '\0';
}
/* deep34 A-P2-13：内置账户名出现在 scenario admins/
 * authorized_users 期望名单时，禁用与期望冲突，降 MANUAL。 */
static int win_builtin_in_scenario(const char *name)
{
    if (!name || !*name) return 0;
    static const char *const keys[] = {"admins", "authorized_users",
                                       NULL};
    for (int k = 0; keys[k]; k++) {
        int n = 0;
        char **l = scenario_slot_list(keys[k], &n);
        int hit = 0;
        for (int i = 0; i < n; i++) {
            const char *bare = strrchr(l[i], '\\');
            bare = bare ? bare + 1 : l[i];
            if (strcasecmp(bare, name) == 0) hit = 1;
        }
        cfg_free_list(l, n);
        if (hit) return 1;
    }
    return 0;
}
static int scan_win_guest_admin(struct findings *out)
{
    /* deep14 DC 守卫：DC 无本地 SAM，Get-LocalUser/net user 本地
     * 语义不适用；域 Guest/Administrator/特权组见
     * win_server_priv_groups，域用户见 win_server_domain_users。 */
    if (win_server_host_is_dc() == 1) {
        findings_add(out, F_PASS,
                     "INFO：本机为域控制器，本地来宾/管理员面不适用"
                     "（域面见 win_server_priv_groups/win_server_domain_users）");
        return 0;
    }
    if (win_server_host_is_dc() < 0)
        findings_add(out, F_WARN,
                     "域角色无法确认（DC 判定失败），本地账户面判定"
                     "不完整，fix 将按 DC 保守跳过成员机式操作");
    char gname[128], aname[128];
    int guest = win_rid_account(501, gname, sizeof(gname));
    if (guest == 1 && win_builtin_in_scenario(gname))
        findings_add(out, F_WARN,
            "来宾账户（RID 501，当前名 %s）处于启用状态且在 "
            "scenario 期望名单内，fix 不自动禁用；MANUAL：确认"
            "场景意图后 net user %s /active:no", gname, gname);
    else if (guest == 1) findings_add(out, F_FAIL,
        "来宾账户（RID 501，当前名 %s）处于启用状态；MANUAL：net user %s /active:no"
        "（先确认无场景依赖）", gname, gname);
    else if (guest == 0) findings_add(out, F_PASS, "来宾账户（RID 501，当前名 %s）已禁用", gname);
    else findings_add(out, F_WARN, "无法判定来宾账户（RID 501）状态（账户不存在或查询失败）");
    int admin = win_rid_account(500, aname, sizeof(aname));
    if (admin == 1 && win_builtin_in_scenario(aname)) {
        findings_add(out, F_WARN,
                     "内置管理员账户（RID 500，当前名 %s）处于启用"
                     "状态且在 scenario 期望名单内，fix 不自动"
                     "禁用；MANUAL：确认场景意图后处理", aname);
    } else if (admin == 1) {
        /* D-16：无其他可用管理员时降 WARN（禁用会锁死，不自动禁） */
        char *detail = list_admin_members_detailed();
        if (detail && win_admin_disable_safe(detail, aname))
            findings_add(out, F_FAIL, "内置管理员账户（RID 500，当前名 %s）处于启用状态", aname);
        else
            findings_add(out, F_WARN,
                         "内置管理员账户（RID 500，当前名 %s）处于启用状态，但未确认存在"
                         "其他可用管理员（或成员枚举失败），fix 不会自动禁用以防锁死；"
                         "请先确认另一管理员账户可用", aname);
        free(detail);
    }
    else if (admin == 0) findings_add(out, F_PASS, "内置管理员账户（RID 500，当前名 %s）已禁用", aname);
    else findings_add(out, F_WARN, "无法判定内置管理员账户（RID 500）状态");
    struct strvec members = {0};
    if (list_admin_members(&members) == 0) {
        int nexp = 0;
        char **expected = win_expected_admins_list(&nexp);
        /* deep43 A-P1-2: explicit empty admins = zero
         * baseline (every member baseline-out), not
         * undeclared INFO */
        if (expected) {
            for (size_t i = 0; i < members.n; i++) {
                char mname[256];
                int mcls = win_admin_member_class(members.v[i],
                                                  mname, sizeof(mname));
                if (cfg_list_has(expected, nexp, mname)) continue;
                if (mcls == 1)
                    findings_add(out, F_WARN,
                        "基线外 Administrators 嵌套组：%s（组类成员只 "
                        "MANUAL 核对，fix 永不自动摘组，防摘除 "
                        "Domain Admins 类域管理路径）", mname);
                else if (mcls == 0)
                    findings_add(out, F_FAIL,
                        "基线外 Administrators 成员：%s；MANUAL：先确认非服务账户，"
                        "再 net localgroup Administrators %s /delete",
                        mname, mname);
                else
                    findings_add(out, F_WARN,
                        "基线外 Administrators 成员（类别未知，不自动摘除）：%s",
                        mname);
            }
            for (int i = 0; i < nexp; i++) {
                int found = 0;
                for (size_t j = 0; j < members.n; j++) {
                    char mname[256];
                    win_admin_member_class(members.v[j], mname,
                                           sizeof(mname));
                    if (strcasecmp(mname, expected[i]) == 0) found = 1;
                }
                if (!found) findings_add(out, F_WARN, "期望管理员不在组内：%s", expected[i]);
            }
        } else {
            findings_add(out, F_PASS, "Administrators 共 %d 名成员（未配置 expected_admins / scenario admins 基线，仅提示）",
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
    /* deep33 A2：DC 未知按 DC 保守（!=0 即停），与
     * win_dc_policy_guard 同口径，不再 fail-open。 */
    if (win_server_host_is_dc() != 0) return 2;
    int queued = 0, manual_left = 0;
    char gname[128], aname[128];
    /* bx: one RID probe per account (was two PowerShell calls
     * per RID via else-if re-evaluation, with a race window
     * between the scenario check and the queue decision). */
    int guest = win_rid_account(501, gname, sizeof(gname));
    if (guest == 1 && gname[0] &&
        win_builtin_in_scenario(gname)) {
        ccs_fix_skip_reason_set(
            "win_guest_admin MANUAL：来宾账户在 scenario 期望"
            "名单内，未自动禁用（期望与禁用冲突）");
        manual_left = 1;
    } else if (guest == 1 && gname[0]) {
        const char *av[5];
        av[0] = "net.exe"; av[1] = "user"; av[2] = gname; av[3] = "/active:no"; av[4] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
        queued = 1;
    }
    int admin = win_rid_account(500, aname, sizeof(aname));
    if (admin == 1 && aname[0] &&
        win_builtin_in_scenario(aname)) {
        ccs_fix_skip_reason_set(
            "win_guest_admin MANUAL：内置管理员在 scenario 期望"
            "名单内，未自动禁用（期望与禁用冲突）");
        manual_left = 1;
    } else if (admin == 1 && aname[0]) {
        /* D-16：确认存在其他可用管理员才禁用，否则跳过（scan 已 WARN） */
        char *detail = list_admin_members_detailed();
        if (detail && win_admin_disable_safe(detail, aname)) {
            const char *av[5];
            av[0] = "net.exe"; av[1] = "user"; av[2] = aname; av[3] = "/active:no"; av[4] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
            queued = 1;
        } else {
            ccs_fix_skip_reason_set(
                "win_guest_admin MANUAL：内置管理员启用但未确认其他"
                "可用管理员，未自动禁用（防锁死）");
            manual_left = 1;
        }
        free(detail);
    }
    /* 基线外管理员移除是动作级 gate（需配置开关 + 全局 destructive） */
    int nexp = 0;
    char **expected = win_expected_admins_list(&nexp);
    int gate = win_cp_gate(cfg_get_bool("windows.accounts",
                                        "remove_unexpected_admins", 0));
    char grp[128];
    if (expected && nexp > 0 &&
        win_admin_group_name(grp, sizeof(grp)) == 0) {
        struct strvec members = {0};
        if (list_admin_members(&members) == 0) {
            /* deep33 A6：期望管理员须在场+启用+pwstate ok
             * 才算可用（嵌套组/禁用/过期不算），否则不批量
             * 移除现有成员防清空锁死；当前操作者永不摘。 */
            char *detail = list_admin_members_detailed();
            int expected_present = detail &&
                win_expected_admin_usable(detail, expected, nexp);
            char cur_sid[128];
            win_current_sid(detail, cur_sid, sizeof(cur_sid));
            free(detail);
            int unexpected_user = 0;
            for (size_t i = 0; i < members.n; i++) {
                char mname[256];
                int mcls = win_admin_member_class(members.v[i],
                                                  mname, sizeof(mname));
                if (cfg_list_has(expected, nexp, mname))
                    continue;
                else if (mcls == 0) unexpected_user++;
                else {
                    /* deep25 B-P1-5：嵌套组/未知类永不自动摘 */
                    ccs_fix_skip_reason_set(
                        "win_guest_admin MANUAL：基线外嵌套组/未知类"
                        "Administrators 成员未自动摘除，请人工核对"
                        "（防摘 Domain Admins 类域管理路径）");
                    manual_left = 1;
                }
            }
            if (unexpected_user > 0 && (!gate || !expected_present)) {
                ccs_fix_skip_reason_set(
                    "win_guest_admin MANUAL：基线外管理员用户未移除"
                    "（remove_unexpected_admins 门未开或期望管理员"
                    "不在组内防清空），请人工核对后移除");
                manual_left = 1;
            }
            for (size_t i = 0; gate && expected_present && i < members.n; i++) {
                char mname[256];
                int mcls = win_admin_member_class(members.v[i],
                                                  mname, sizeof(mname));
                if (mcls != 0) continue; /* 组/未知永不摘 */
                if (cfg_list_has(expected, nexp, mname)) continue;
                /* deep33 A6：当前操作者（SID 命中 @current）
                 * 永不自动摘组 */
                {
                    const char *sid = strrchr(members.v[i], '|');
                    if (sid && cur_sid[0] &&
                        strcasecmp(sid + 1, cur_sid) == 0) {
                        ccs_fix_skip_reason_set(
                            "win_guest_admin MANUAL：当前操作者为"
                            "基线外管理员，未自动摘组（防锁死），"
                            "请以期望管理员登录后人工处理");
                        manual_left = 1;
                        continue;
                    }
                }
                const char *av[6];
                av[0] = "net.exe"; av[1] = "localgroup"; av[2] = grp;
                av[3] = mname; av[4] = "/delete"; av[5] = NULL;
                q_argv(t, av, 1, ONFAIL_ABORT);
                queued = 1;
            }
        }
        sv_free(&members);
    }
    cfg_free_list(expected, nexp);
    /* deep25 B-P2-7：无动作且有 MANUAL 剩余返回 2 不假成功；
     * 全达标无动作同样 2（skip 语义），有排队才 0。 */
    (void)manual_left;
    return queued ? 0 : 2;
}

/* 服务启动类型直查（sc.exe qc + win_sc_start_type）：返回
 * START_TYPE 数值，-2=服务不存在（FAILED 1060），-1=无法判定。
 * D-14：危险服务/SMBv1 面须区分 Manual(3) 与 Disabled(4)，
 * eng_service IS_ENABLED 已改为 Manual=已启用语义（必需服务面），
 * 本面"必须 Disabled"用此直查，不借用 IS_ENABLED。 */
static int svc_start_type_of(const char *name)
{
    const char *av[4];
    av[0] = "sc.exe"; av[1] = "qc"; av[2] = name; av[3] = NULL;
    EngResult r = run_av(av);
    int st;
    if (r.rc == 0 && r.out && !r.truncated) st = win_sc_start_type(r.out);
    else if ((r.out && win_sc_error_is(r.out, 1060)) ||
             (r.err && win_sc_error_is(r.err, 1060))) st = -2;
    else st = -1;
    eng_result_free(&r);
    return st;
}

/* ================= 4. win_dangerous_services 危险服务 ================= */
static const char *const DEFAULT_DENY_SERVICES_WIN[] = {
    "RemoteRegistry", "tlntsvr", "SSDPSRV", "upnphost",
    "WMPNetworkSvc", "Fax", "SNMP", "MapsBroker",
    "simptcp", /* D-05：Simple TCP/IP Services（AK #23 停+禁用） */
    /* deep14：游戏/热点/电话/钱包/演示/诊断类（Server 与工作站
     * 同口径；角色/scenario 必需豁免见 scan/fix） */
    "XblGameSave", "XblAuthManager", "XboxGipSvc", "XboxNetApiSvc",
    "icssvc", "PhoneSvc", "WalletService", "RetailDemo", "DiagTrack",
    "lfsvc",
    /* deep14 G / CIS Win11 §5 工作站面：蓝牙音频网关/浏览器/
     * 游戏输入/IIS/红外/LLTD/FTP/iSCSI/OpenSSH 服务端/对等
     * 网络/RPC Locator/路由远程访问/SAC/事件收集/PushToInstall/
     * WMSvc/W3SVC/错误报告。未安装=PASS，场景必需经
     * required_services/business_allowlist 豁免（scan/fix 同口径）。 */
    "BTAGService", "Browser", "GameInputSvc", "IISADMIN", "irmon",
    "lltdsvc", "FTPSVC", "MSiSCSI", "sshd", "PNRPsvc", "p2psvc",
    "p2pimsvc", "RpcLocator", "RemoteAccess", "sacsvr", "Wecsvc",
    "PushToInstall", "WMSvc", "W3SVC", "WerSvc", "PNRPAutoReg",
    "WercplSupport",
    NULL
};
/* CIS §5 中自动禁用会断场景核心面者 audit-only（只 WARN 不停）：
 * 打印 Spooler、文件共享 LanmanServer、RDP 三件套（另见
 * win_rdp_nla 场景门）、WinRM（另见 winrm_hardening）、
 * 蓝牙支持（外设）、RasMan（VPN 拨号）、WpnService（通知）。 */
static const char *const AUDIT_ONLY_SERVICES_WIN[] = {
    "Spooler", "LanmanServer", "TermService", "SessionEnv",
    "UmRdpService", "WinRM", "bthserv", "RasMan", "WpnService", "RasAuto",
    NULL
};

static int win_is_server_profile(void)
{
    /* deep25 B-P1-9：按选中画像名判定，不再借 cp_destructive
     * EV 存在性（EV 改名/删键即误判 Win11 口径）。 */
    const char *name = profile_selected_name();
    if (!name) return 0;
    return strcmp(name, "cp-winsrv") == 0 ||
           strcmp(name, "cp-server2022") == 0 ||
           strcmp(name, "windows-server") == 0;
}
static int win_server_role_service_audit_only(const char *svc)
{
    /* deep15 P1-6 role/remote services on Server: audit-only
     * unless scenario required/prohibited decides (exempt and
     * required checks run first in scan/fix). */
    static const char *const ROLE_SVC[] = {
        "IISADMIN", "W3SVC", "FTPSVC", "sshd", "RemoteAccess",
        "MSiSCSI", "Wecsvc", "WMSvc", "Spooler", "LanmanServer",
        "TermService", "WinRM", NULL
    };
    if (!win_is_server_profile()) return 0;
    for (int i = 0; ROLE_SVC[i]; i++)
        if (strcasecmp(svc, ROLE_SVC[i]) == 0) return 1;
    return 0;
}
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
        /* deep14：关键服务与 scenario required_services 绝不停
         * （deny 清单误配含 DNS/NTDS 等时也不误伤） */
        if (win_server_critical_service(deny[i]) ||
            win_server_service_required(deny[i])) {
            findings_add(out, F_PASS,
                         "服务 %s 为关键/场景必需服务，豁免危险服务判定",
                         deny[i]);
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
        if (win_server_role_service_audit_only(deny[i])) {
            int st0 = svc_start_type_of(deny[i]);
            if (st0 == -2 || st0 == 4)
                findings_add(out, F_PASS,
                             "service %s not installed/disabled (Server role audit-only)", deny[i]);
            else
                findings_add(out, F_WARN,
                             "service %s enabled on Server (role/remote service audit-only; MANUAL decide via required_roles/prohibited_roles)", deny[i]);
            continue;
        }
        /* D-14：AK 要求 Disabled——Manual(3) 未运行也不 PASS */
        int st = svc_start_type_of(deny[i]);
        int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
        if (st == -2)
            findings_add(out, F_PASS, "危险服务 %s 未安装", deny[i]);
        else if (st == 4 && ac != 0)
            findings_add(out, F_PASS, "危险服务 %s 已禁用且未运行", deny[i]);
        else if (st >= 0 && st <= 3)
            findings_add(out, F_FAIL,
                         "危险服务 %s 未禁用（START_TYPE=%d%s，要求 Disabled）",
                         deny[i], st,
                         st == 3 ? " Manual" : st == 2 ? " Automatic" : "");
        else if (ac == 0)
            findings_add(out, F_FAIL, "危险服务 %s 正在运行", deny[i]);
        else
            findings_add(out, F_WARN, "服务 %s 状态无法判定（start_type=%d, active rc=%d）",
                         deny[i], st, ac);
    }
    for (int i = 0; AUDIT_ONLY_SERVICES_WIN[i]; i++) {
        const char *svc = AUDIT_ONLY_SERVICES_WIN[i];
        if (biz && cfg_list_has(biz, nb, svc)) continue;
        if (win_server_critical_service(svc) ||
            win_server_service_required(svc)) continue;
        int st = svc_start_type_of(svc);
        if (st == -2)
            findings_add(out, F_PASS, "服务 %s 未安装（audit-only 面）", svc);
        else if (st == 4)
            findings_add(out, F_PASS, "服务 %s 已禁用（audit-only 面）", svc);
        else if (st >= 0)
            findings_add(out, F_WARN,
                         "服务 %s 未禁用（START_TYPE=%d；CIS §5 要求 Disabled，"
                         "但自动停会断打印/共享/RDP/外设等场景面，audit-only 人工裁决）",
                         svc, st);
        else
            findings_add(out, F_WARN, "服务 %s 状态无法判定（audit-only 面）", svc);
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    return 0;
}

/* deep26 B-P1-7：停服拓扑序（依赖者先停，防 sc stop 1051）。
 * upnphost 依赖 SSDPSRV；W3SVC/FTPSVC/WMSvc 依赖 IISADMIN；
 * p2pimsvc->p2psvc->PNRPsvc。rank 小先停。 */
int ccs_win_svc_stop_rank(const char *name)
{
    static const char *const first[] = {
        "upnphost", "W3SVC", "FTPSVC", "WMSvc", "p2pimsvc", NULL
    };
    static const char *const second[] = { "p2psvc", NULL };
    static const char *const last[] = {
        "SSDPSRV", "IISADMIN", "PNRPsvc", NULL
    };
    for (int i = 0; first[i]; i++)
        if (strcasecmp(name, first[i]) == 0) return 0;
    for (int i = 0; second[i]; i++)
        if (strcasecmp(name, second[i]) == 0) return 1;
    for (int i = 0; last[i]; i++)
        if (strcasecmp(name, last[i]) == 0) return 3;
    return 2;
}
static int fix_win_dangerous_services(struct txn *t)
{
    int nd = 0, nb = 0;
    char **deny = load_list_or("windows.services", "deny_services",
                               DEFAULT_DENY_SERVICES_WIN, &nd);
    char **biz = cfg_get_list("windows.services", "business_allowlist", &nb);
    int queued = 0;
    if (deny) {
        /* 拓扑序：rank 升序稳定遍历 */
        for (int rank = 0; rank <= 3; rank++)
        for (int i = 0; i < nd; i++) {
            if (ccs_win_svc_stop_rank(deny[i]) != rank) continue;
            if (biz && cfg_list_has(biz, nb, deny[i])) continue;
            if (win_server_critical_service(deny[i]) ||
                win_server_service_required(deny[i])) continue;
            /* M3S-B 正向保护：scan 豁免的角色必需服务，fix 同样跳过，
             * 否则"豁免"会被修复动作推翻。 */
            if (win_server_service_exempt(deny[i], NULL, 0)) continue;
            if (win_server_role_service_audit_only(deny[i])) continue;
            /* D-14：Manual 未运行也要排队禁用（目标 Disabled）；
             * 已 Disabled 且未运行、或未安装则跳过（D-46）。 */
            int st = svc_start_type_of(deny[i]);
            int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
            if (st == -2) continue;
            if (st == 4 && ac != 0) continue;
            if (st < 0 && ac != 0) continue; /* 无法判定不盲目排队 */
            /* SVC 语义动词排队（执行体在 windows.c 的 eng_service；
             * MASK 在 Windows 上降级为禁用+停止并在 diag 注明） */
            if (txn_queue_svc_independent(t, ENGSVC_STOP, deny[i]) == 0)
                queued = 1;
            if (txn_queue_svc_independent(t, ENGSVC_DISABLE, deny[i]) == 0)
                queued = 1;
            if (txn_queue_svc_independent(t, ENGSVC_MASK, deny[i]) == 0)
                queued = 1;
        }
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    return queued ? 0 : 2;
}

/* ================= 5. win_firewall_profiles 防火墙三 Profile ================= */
static int fw_profile_on(const char *profile)
{
    char *sub = str_fmt("%sprofile", profile);
    /* 先试 show <profile> state（只含状态段）；失败时回退 show <profile>
     * 全量输出（其中只有一个 State 行）。解析走 win_netsh_state_on：
     * State 行锚定 + ON/OFF 整 token（旧子串找 "ON" 会命中含 ON 的
     * 其他词；本地化输出返回 -1 保守方向，D-35）。 */
    const char *av2[6];
    av2[0] = "netsh.exe"; av2[1] = "advfirewall"; av2[2] = "show";
    av2[3] = sub; av2[4] = "state"; av2[5] = NULL;
    EngResult r = run_av(av2);
    if (r.rc != 0 || !r.out || r.truncated) {
        eng_result_free(&r);
        const char *av[5];
        av[0] = "netsh.exe"; av[1] = "advfirewall"; av[2] = "show"; av[3] = sub; av[4] = NULL;
        r = run_av(av);
    }
    free(sub);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    int result = win_netsh_state_on(r.out);
    eng_result_free(&r);
    return result;
}

/* deep14 G / CIS 9.2.2/9.2.3/9.3.2/9.3.3：private/public 入站
 * 默认 Block + 入站通知关（规则例外仍生效，blockinbound 只
 * 定默认动作，不断已批准入站服务）。 */
static int fw_profile_policy(const char *profile, int *block, int *notif)
{
    char *sub = str_fmt("%sprofile", profile);
    const char *av[5];
    av[0] = "netsh.exe"; av[1] = "advfirewall"; av[2] = "show";
    av[3] = sub; av[4] = NULL;
    EngResult r = run_av(av);
    free(sub);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    int rc = win_netsh_fw_policy(r.out, block, notif);
    eng_result_free(&r);
    return rc;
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
    const char *pp[2] = {"private", "public"};
    for (int i = 0; i < 2; i++) {
        int block = -1, notif = -1;
        if (fw_profile_policy(pp[i], &block, &notif) != 0) {
            findings_add(out, F_WARN,
                         "防火墙 %s profile 入站默认/通知未解析到（netsh 输出形态未知）",
                         pp[i]);
            continue;
        }
        if (block == 1)
            findings_add(out, F_PASS, "防火墙 %s profile 入站默认 Block", pp[i]);
        else if (block == 0)
            findings_add(out, F_FAIL,
                         "防火墙 %s profile 入站默认 Allow（CIS 要求 Block）", pp[i]);
        else
            findings_add(out, F_WARN, "防火墙 %s profile 入站默认未解析到", pp[i]);
        if (notif == 1)
            findings_add(out, F_PASS, "防火墙 %s profile 入站通知已关", pp[i]);
        else if (notif == 0)
            findings_add(out, F_FAIL,
                         "防火墙 %s profile 入站通知开启（CIS 要求关）", pp[i]);
    }
    return 0;
}

static int fix_win_firewall_profiles(struct txn *t)
{
    /* deep15 P1-5 per-profile, inbound only, outbound preserved;
     * unknown state is not blind-written. */
    const char *profiles[3] = {"domain", "private", "public"};
    const char *ps_names[3] = {"Domain", "Private", "Public"};
    /* deep19 P1-5：启用 profile/默认 Block 前清点必需入站放行
     * （DC/角色/scenario 推导）；缺失降 MANUAL 列将断面，DC 上
     * 无法清点也 MANUAL。工作站无必需面时清点为 0 不拦。 */
    {
        char missing[512];
        int nm = win_server_fw_missing_required_ports(missing, sizeof(missing));
        if (nm > 0) {
            char *reason = str_fmt(
                "firewall enable/Block MANUAL: required inbound allow rules "
                "missing for %s; add allow rules first", missing);
            ccs_fix_skip_reason_set(reason);
            free(reason);
            return 2;
        }
        if (nm < 0) {
            ccs_fix_skip_reason_set(
                "firewall enable/Block MANUAL: cannot inventory required "
                "allow rules (identity/roles/filter unknown)");
            return 2;
        }
    }
    int queued = 0, unknown = 0;
    for (int i = 0; i < 3; i++) {
        int on = fw_profile_on(profiles[i]);
        int block = -1, notif = -1;
        int pol = (i == 0) ? -2 : fw_profile_policy(profiles[i], &block, &notif);
        if (on < 0 || (i > 0 && pol != 0)) { unknown = 1; continue; }
        int need_inbound = i > 0 && block != 1;
        if (on == 1 && !need_inbound && (i == 0 || notif == 1)) continue;
        char *script = str_fmt(
            "Set-NetFirewallProfile -Profile %s -Enabled True %s %s "
            "-ErrorAction Stop", ps_names[i],
            need_inbound ? "-DefaultInboundAction Block" : "",
            (i > 0 && notif != 1) ? "-NotifyOnListen False" : "");
        q_ps(t, script, 1);
        free(script);
        queued = 1;
    }
    if (!queued && unknown) {
        ccs_fix_skip_reason_set("firewall profile state unknown; no blind write (MANUAL)");
        return 2;
    }
    if (unknown)
        ccs_fix_skip_reason_set("partial: some firewall profiles unknown (MANUAL)");
    return queued ? 0 : 2;
}

/* ================= 6. win_audit_policy 审核策略 ================= */
/* CIS Win11 §17 全部 27 子类别（auditpol 英文名）+ 要求 mask
 * （1=Success，2=Failure，3=双开；现值须为超集，只开不关）。
 * deep14 G 由原 9 项扩至全表；fix 只 enable 缺失面。 */
static const struct { const char *name; int mask; } AUDIT_SUBCATS[] = {
    {"Credential Validation", 3},       /* 17.1.1 */
    {"Application Group Management", 1},/* 17.2.1 */
    {"Security Group Management", 1},   /* 17.2.2 */
    {"User Account Management", 3},     /* 17.2.3 */
    {"Plug and Play Events", 1},        /* 17.3.1 PNP Activity */
    {"Process Creation", 1},            /* 17.3.2 */
    {"Account Lockout", 2},             /* 17.5.1 */
    {"Group Membership", 1},            /* 17.5.2 */
    {"Logoff", 1},                      /* 17.5.3 */
    {"Logon", 3},                       /* 17.5.4 */
    {"Other Logon/Logoff Events", 3},   /* 17.5.5 */
    {"Special Logon", 1},               /* 17.5.6 */
    {"Detailed File Share", 2},         /* 17.6.1 */
    {"File Share", 3},                  /* 17.6.2 */
    {"Other Object Access Events", 3},  /* 17.6.3 */
    {"Removable Storage", 3},           /* 17.6.4 */
    {"Audit Policy Change", 1},         /* 17.7.1 */
    {"Authentication Policy Change", 1},/* 17.7.2 */
    {"Authorization Policy Change", 1}, /* 17.7.3 */
    {"MPSSVC Rule-Level Policy Change", 3}, /* 17.7.4 */
    {"Other Policy Change Events", 3},  /* 17.7.5（双开超集口径） */
    {"Sensitive Privilege Use", 3},     /* 17.8.1（双开超集口径） */
    {"IPsec Driver", 3},                /* 17.9.1 */
    {"Other System Events", 3},         /* 17.9.2 */
    {"Security State Change", 1},       /* 17.9.3 */
    {"Security System Extension", 1},   /* 17.9.4 */
    {"System Integrity", 3},            /* 17.9.5 */
    {NULL, 0}
};

/* auditpol /get 全文（scan/fix 共用）；失败返回 NULL（caller free） */
static char *auditpol_get_all(void)
{
    const char *av[5];
    av[0] = "auditpol.exe"; av[1] = "/get"; av[2] = "/category:*"; av[3] = NULL;
    EngResult r = run_av(av);
    /* deep16 B-P1-8：截断即不可判定（NULL→UNSUPPORTED/不盲写）。 */
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return NULL; }
    char *out = r.out;
    r.out = NULL;
    eng_result_free(&r);
    return out;
}

static int scan_win_audit_policy(struct findings *out)
{
    char *text = auditpol_get_all();
    if (!text) {
        findings_add(out, F_UNSUPPORTED, "auditpol /get 执行失败，无法判定审核策略");
        return 0;
    }
    for (int s = 0; AUDIT_SUBCATS[s].name; s++) {
        /* D-09：精确行匹配，不命中类别标题行（Account Logon /
         * Logon/Logoff）；本地化输出找不到子类别时 WARN 保守。
         * deep14 G：mask 超集判定（要求 Failure 的子类别只开
         * Success 不算达标，反之亦然）。 */
        int v = win_auditpol_subcat_mask(text, AUDIT_SUBCATS[s].name);
        if (v < 0)
            findings_add(out, F_WARN, "auditpol 输出未找到子类别（或设置无法解析）：%s",
                         AUDIT_SUBCATS[s].name);
        else if ((v & AUDIT_SUBCATS[s].mask) == AUDIT_SUBCATS[s].mask)
            findings_add(out, F_PASS, "审核子类别 %s 已记录%s事件",
                         AUDIT_SUBCATS[s].name,
                         AUDIT_SUBCATS[s].mask == 3 ? "成功+失败" :
                         AUDIT_SUBCATS[s].mask == 2 ? "失败" : "成功");
        else
            findings_add(out, F_FAIL,
                         "审核子类别 %s 记录面不足（现 mask=%d，要求 mask=%d：1=成功 2=失败）",
                         AUDIT_SUBCATS[s].name, v, AUDIT_SUBCATS[s].mask);
    }
    free(text);
    return 0;
}

static int fix_win_audit_policy(struct txn *t)
{
    /* deep15 P2-3 auditpol unreadable: no blind write */
    char *text = auditpol_get_all();
    if (!text) {
        ccs_fix_skip_reason_set("auditpol unreadable; no blind audit write (MANUAL)");
        return 2;
    }
    int queued = 0, manual = 0;
    for (int s = 0; AUDIT_SUBCATS[s].name; s++) {
        int cur = text ? win_auditpol_subcat_mask(text, AUDIT_SUBCATS[s].name)
                       : -1;
        if (cur >= 0 && (cur & AUDIT_SUBCATS[s].mask) == AUDIT_SUBCATS[s].mask)
            continue;
        /* deep36 A-P1：子类别未找到（本地化 auditpol 输出）
         * 不盲写英文子类别名，计 MANUAL；只 enable 缺失面，
         * 绝不 disable 已开面（超集保留）。 */
        if (cur < 0) { manual++; continue; }
        int need = AUDIT_SUBCATS[s].mask & ~cur;
        char *sub = str_fmt("/subcategory:%s", AUDIT_SUBCATS[s].name);
        const char *av[6];
        int ai = 0;
        av[ai++] = "auditpol.exe"; av[ai++] = "/set"; av[ai++] = sub;
        if (need & 1) av[ai++] = "/success:enable";
        if (need & 2) av[ai++] = "/failure:enable";
        av[ai] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
        free(sub);
        queued = 1;
    }
    free(text);
    /* deep36 A-P2：audit 返回码统一——全达标 0；有 MANUAL
     * 剩余且无排队 2；有排队 0+partial 明示 */
    if (manual) {
        ccs_fix_skip_reason_set(
            "auditpol 子类别未找到（本地化输出），未盲写英文"
            "子类别名，MANUAL 按本地化名称开启审核子类别");
        return queued ? 0 : 2;
    }
    return 0;
}

/* ================= 7. win_uac 用户账户控制 ================= */
#define REG_POL_SYSTEM "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
#define REG_POL_CREDUI "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\CredUI"

int win_uac_consent_verdict(long v)
{
    return v == 1 || v == 2;
}

static int scan_win_uac(struct findings *out)
{
    long v;
    if (reg_query_dword(REG_POL_SYSTEM, "EnableLUA", &v) == 0) {
        if (v == 1) findings_add(out, F_PASS, "UAC 已启用（EnableLUA=1）");
        else findings_add(out, F_FAIL,
                               "UAC 已禁用（EnableLUA=%ld；fix 写入后须重启才生效，"
                               "pending-reboot 期间复扫仍可能 FAIL）", v);
    } else findings_add(out, F_UNSUPPORTED, "无法读取 EnableLUA 注册表值");
    if (reg_query_dword(REG_POL_SYSTEM, "ConsentPromptBehaviorAdmin", &v) == 0) {
        /* deep12 B-P2-3：1（安全桌面输凭据）比 2 更严，同样 PASS，
         * fix 不得写回 2 弱化。 */
        if (win_uac_consent_verdict(v))
            findings_add(out, F_PASS,
                         "管理员提升提示为安全桌面%s（ConsentPromptBehaviorAdmin=%ld）",
                         v == 1 ? "输入凭据（严于确认）" : "确认", v);
        else findings_add(out, F_FAIL, "ConsentPromptBehaviorAdmin=%ld（目标 1 或 2）", v);
    } else findings_add(out, F_WARN, "ConsentPromptBehaviorAdmin 未设置（默认值等价 2，但应显式配置）");
    if (reg_query_dword(REG_POL_SYSTEM, "PromptOnSecureDesktop", &v) == 0) {
        if (v == 1) findings_add(out, F_PASS, "提升提示使用安全桌面（PromptOnSecureDesktop=1）");
        else findings_add(out, F_FAIL, "PromptOnSecureDesktop=%ld（目标 1）", v);
    } else findings_add(out, F_WARN, "PromptOnSecureDesktop 未设置");
    /* D-03（AK #21）：提升时不枚举管理员账户，策略键 CredUI 下
     * EnumerateAdministrators=0；缺失即未配置（默认枚举），FAIL。 */
    if (reg_query_dword(REG_POL_CREDUI, "EnumerateAdministrators", &v) == 0) {
        if (v == 0)
            findings_add(out, F_PASS,
                         "提升提示不枚举管理员账户（EnumerateAdministrators=0）");
        else
            findings_add(out, F_FAIL,
                         "提升提示枚举管理员账户（EnumerateAdministrators=%ld，要求 0）", v);
    } else {
        findings_add(out, F_FAIL,
                     "EnumerateAdministrators 未设置（默认枚举管理员账户，要求显式 0）");
    }
    /* deep14 G / CIS 2.3.17.1/3/4/5/8 UAC 余项（同 Policies\System） */
    static const struct { const char *name; long want; const char *label; }
    uac_tab[] = {
        {"FilterAdministratorToken", 1, "内置管理员 Admin Approval Mode"},
        {"ConsentPromptBehaviorUser", 0, "标准用户提升自动拒绝"},
        {"EnableInstallerDetection", 1, "安装程序提升检测"},
        {"EnableSecureUIAPaths", 1, "UIAccess 仅安全路径提升"},
        {"EnableVirtualization", 1, "文件/注册表虚拟化"},
        {NULL, 0, NULL}
    };
    for (int i = 0; uac_tab[i].name; i++) {
        if (reg_query_dword(REG_POL_SYSTEM, uac_tab[i].name, &v) == 0) {
            if (v == uac_tab[i].want)
                findings_add(out, F_PASS, "UAC %s（%s=%ld）",
                             uac_tab[i].label, uac_tab[i].name, v);
            else
                findings_add(out, F_FAIL, "UAC %s 未达标（%s=%ld，目标 %ld）",
                             uac_tab[i].label, uac_tab[i].name, v,
                             uac_tab[i].want);
        } else
            findings_add(out, F_FAIL, "UAC %s 未显式设置（%s 缺失，目标 %ld）",
                         uac_tab[i].label, uac_tab[i].name, uac_tab[i].want);
    }
    return 0;
}

static int fix_win_uac(struct txn *t)
{
    /* D-46：已达标值不排队（缺失/读不到时排队写入显式值） */
    long v;
    if (!(reg_query_dword(REG_POL_SYSTEM, "EnableLUA", &v) == 0 && v == 1))
        q_reg_dword(t, REG_POL_SYSTEM, "EnableLUA", 1);
    if (!(reg_query_dword(REG_POL_SYSTEM, "ConsentPromptBehaviorAdmin", &v) == 0 &&
          win_uac_consent_verdict(v)))
        q_reg_dword(t, REG_POL_SYSTEM, "ConsentPromptBehaviorAdmin", 2);
    if (!(reg_query_dword(REG_POL_SYSTEM, "PromptOnSecureDesktop", &v) == 0 && v == 1))
        q_reg_dword(t, REG_POL_SYSTEM, "PromptOnSecureDesktop", 1);
    if (!(reg_query_dword(REG_POL_CREDUI, "EnumerateAdministrators", &v) == 0 && v == 0))
        q_reg_dword(t, REG_POL_CREDUI, "EnumerateAdministrators", 0);
    static const struct { const char *name; long want; } uac_fix[] = {
        {"FilterAdministratorToken", 1}, {"ConsentPromptBehaviorUser", 0},
        {"EnableInstallerDetection", 1}, {"EnableSecureUIAPaths", 1},
        {"EnableVirtualization", 1}, {NULL, 0}
    };
    for (int i = 0; uac_fix[i].name; i++)
        if (!(reg_query_dword(REG_POL_SYSTEM, uac_fix[i].name, &v) == 0 &&
              v == uac_fix[i].want))
            q_reg_dword(t, REG_POL_SYSTEM, uac_fix[i].name, uac_fix[i].want);
    return 0;
}

/* ================= 8. win_smbv1_lanman SMBv1 与 LanMan ================= */
#define REG_LANMAN_SVR "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters"
#define REG_LSA "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa"

static int scan_win_smbv1(struct findings *out)
{
    /* SMBv1 客户端驱动 mrxsmb10：D-14 口径——Manual(3) 未运行
     * 也不 PASS（驱动可被按需加载，要求 Disabled/未安装）。 */
    int st = svc_start_type_of("mrxsmb10");
    int ac = eng_service(ENGSVC_IS_ACTIVE, "mrxsmb10", NULL);
    if (st == -2)
        findings_add(out, F_PASS, "SMBv1 驱动 mrxsmb10 未安装");
    else if (st == 4 && ac != 0)
        findings_add(out, F_PASS, "SMBv1 驱动 mrxsmb10 已禁用且未运行");
    else if (st >= 0 && st <= 3)
        findings_add(out, F_FAIL,
                     "SMBv1 驱动 mrxsmb10 未禁用（START_TYPE=%d，要求 Disabled；"
                     "fix 禁用后须重启才完全卸载，pending-reboot）", st);
    else if (ac == 0)
        findings_add(out, F_FAIL, "SMBv1 驱动 mrxsmb10 正在运行");
    else
        findings_add(out, F_WARN, "mrxsmb10 状态无法判定（start_type=%d, active rc=%d）",
                     st, ac);
    long v;
    if (reg_query_dword(REG_LANMAN_SVR, "SMB1", &v) == 0) {
        if (v == 0) findings_add(out, F_PASS, "SMBv1 服务器已禁用（SMB1=0）");
        else findings_add(out, F_FAIL, "SMBv1 服务器已启用（SMB1=%ld）", v);
    } else {
        /* D-40：值缺失不等于禁用——SMB1 功能已安装时服务器端
         * 可能仍启用；显式 SMB1=0 才 PASS，缺失 WARN。 */
        findings_add(out, F_WARN,
                     "LanmanServer SMB1 值缺失（缺失不等于禁用，应显式设为 0）");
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
    int st = svc_start_type_of("mrxsmb10");
    int ac = eng_service(ENGSVC_IS_ACTIVE, "mrxsmb10", NULL);
    /* D-12：DISABLE 经 engine sc.exe config（驱动服务可用）；
     * 已禁用未运行/未安装不排队（D-46）。 */
    if (st != -2 && !(st == 4 && ac != 0) && !(st < 0 && ac != 0)) {
        txn_queue_svc_independent(t, ENGSVC_STOP, "mrxsmb10");
        txn_queue_svc_independent(t, ENGSVC_DISABLE, "mrxsmb10");
    }
    long v;
    if (!(reg_query_dword(REG_LANMAN_SVR, "SMB1", &v) == 0 && v == 0))
        q_reg_dword(t, REG_LANMAN_SVR, "SMB1", 0);
    long target = cfg_get_int("windows.network", "lm_compatibility_level", 5);
    if (!(reg_query_dword(REG_LSA, "LmCompatibilityLevel", &v) == 0 && v >= target))
        q_reg_dword(t, REG_LSA, "LmCompatibilityLevel", target);
    return 0;
}

/* ================= 9. win_rdp_nla 远程桌面 NLA ================= */
#define REG_RDP_TCP "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp"
#define REG_TS "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server"

#define REG_TS_POLICY "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services"

int win_rdp_effective_deny(long control, int has_control,
                           long policy, int has_policy)
{
    /* deep12 B-P1-6：策略键（gpedit/AK 操作面）优先于 Control 键；
     * 旧 scan 只读 Control 键、fix 双写，AK 按 gpedit 设完仍 FAIL，
     * 或策略残留允许（=0）而 Control=1 时假 PASS。 */
    if (has_policy) return policy == 1;
    if (has_control) return control == 1;
    return 1; /* 两键均缺失：系统默认拒绝远程连接 */
}

int win_rdp_requirement_mode(const char *declared, int rds_installed)
{
    int mode = 0; /* 缺省要求禁用（AK #20） */
    if (declared && *declared) {
        /* 取首 token 判定，容忍 "enabled (RDS)" 类附注 */
        char tok[64];
        size_t i = 0;
        while (declared[i] == ' ' || declared[i] == '\t') i++;
        size_t j = 0;
        while (declared[i] && declared[i] != ' ' && declared[i] != '\t' &&
               declared[i] != ',' && j < sizeof(tok) - 1)
            tok[j++] = declared[i++];
        tok[j] = '\0';
        if (strcasecmp(tok, "enabled") == 0 || strcasecmp(tok, "enable") == 0 ||
            strcasecmp(tok, "allow") == 0 || strcasecmp(tok, "allowed") == 0 ||
            strcasecmp(tok, "required") == 0 || strcasecmp(tok, "yes") == 0 ||
            strcasecmp(tok, "on") == 0 || strcmp(tok, "1") == 0)
            mode = 1;
        else if (strcasecmp(tok, "disabled") == 0 ||
                 strcasecmp(tok, "disable") == 0 ||
                 strcasecmp(tok, "deny") == 0 ||
                 strcasecmp(tok, "denied") == 0 ||
                 strcasecmp(tok, "no") == 0 ||
                 strcasecmp(tok, "off") == 0 || strcmp(tok, "0") == 0)
            mode = 0;
        else
            return -1; /* 无法识别：调用方 WARN 并按禁用缺省 */
        if (mode == 0 && rds_installed) return 2; /* 声明与角色冲突 */
        return mode;
    }
    /* 未声明但 RDS 角色已安装：角色正向保护，要求保留远程桌面，
     * 不得把必需远程桌面修关（与 win_server_role_services 拉起
     * TermService 互相打架，B-P1-6）。 */
    return rds_installed ? 1 : 0;
}

static int scan_win_rdp_nla(struct findings *out)
{
    long v;
    /* deep9 P2-40 C-W28：RDS 会话远程控制（Shadow）策略。
     * HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
     * Services 的 Shadow DWORD：0=禁用远程控制，1..4=不同程度
     * 允许（缺失默认 1）。只认显式 0；缺失 WARN，1..4 FAIL。 */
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
    /* deep12 B-P1-6：双键判定（策略键优先）+ scenario
     * rdp_requirement / RDS 角色保护消费（B-P1-3）。 */
    long ctl = 0, pol = 0;
    int has_ctl = reg_query_dword(REG_TS, "fDenyTSConnections", &ctl) == 0;
    int has_pol = reg_query_dword(REG_TS_POLICY, "fDenyTSConnections", &pol) == 0;
    int deny = win_rdp_effective_deny(ctl, has_ctl, pol, has_pol);
    char *declared = scenario_slot_value("rdp_requirement");
    int mode = win_rdp_requirement_mode(declared, win_server_rds_installed());
    if (!declared && rdp_undeclared_injected() &&
        !win_server_rds_installed())
        mode = 3; /* deep27 B-P1-5 未声明：WARN + 只查 NLA */
    if (mode == -1) {
        findings_add(out, F_WARN,
                     "rdp_requirement 声明无法识别（%s），按要求禁用判定；"
                     "合法值：disabled / enabled", declared);
        mode = 0;
    }
    free(declared);
    if (mode == 2) {
        findings_add(out, F_WARN,
                     "rdp_requirement 声明禁用远程桌面，但本机已安装 RDS "
                     "角色——声明与角色冲突，fix 不会关闭远程连接，"
                     "请人工裁决（改声明或卸载角色）");
        mode = 1; /* 冲突时按保护角色判定，不诱导关闭 */
    }
    if (mode == 3) {
        findings_add(out, F_WARN,
                     "rdp_requirement 未声明（scenario 已注入但未声明 "
                     "rdp_requirement，EV 预声明不生效）：远程连接"
                     "开关不判定，请对照 ReadMe 声明 disabled/enabled；"
                     "NLA/安全层照常核查");
    } else if (mode == 1) {
        /* 要求保留：连接须允许且强制 NLA */
        if (deny)
            findings_add(out, F_FAIL,
                         "场景/RDS 角色要求保留远程桌面，但远程连接被禁用"
                         "（Control=%s，策略=%s）",
                         has_ctl ? (ctl == 1 ? "1" : "0") : "缺失",
                         has_pol ? (pol == 1 ? "1" : "0") : "缺失");
        else
            findings_add(out, F_PASS,
                         "远程桌面按场景/RDS 角色要求保留（有效允许连接）");
    } else {
        /* D-04（AK #20）：要求禁用远程连接本身；NLA 开启不能把
         * "RDP 开着"洗成 PASS。 */
        if (deny) {
            findings_add(out, F_PASS,
                         "远程桌面连接已禁用（fDenyTSConnections 有效值=1，"
                         "Control=%s，策略=%s）",
                         has_ctl ? (ctl == 1 ? "1" : "0") : "缺失",
                         has_pol ? (pol == 1 ? "1" : "0") : "缺失");
            return 0;
        }
        findings_add(out, F_FAIL,
                     "远程桌面连接未禁用（fDenyTSConnections 有效值≠1，"
                     "Control=%s，策略=%s，AK 要求禁用远程连接）",
                     has_ctl ? (ctl == 1 ? "1" : "0") : "缺失",
                     has_pol ? (pol == 1 ? "1" : "0") : "缺失");
    }
    /* 连接允许时附带报告 NLA/安全层（保留模式下 NLA 为硬要求） */
    if (reg_query_dword(REG_RDP_TCP, "UserAuthentication", &v) == 0) {
        if (v == 1)
            findings_add(out, (mode == 1 || mode == 3) ? F_PASS : F_WARN,
                         (mode == 1 || mode == 3) ? "RDP 已强制 NLA（UserAuthentication=1）"
                                   : "RDP 虽已强制 NLA（UserAuthentication=1），仍须禁用连接本身");
        else
            findings_add(out, F_FAIL, "RDP 未强制 NLA（UserAuthentication=%ld）", v);
    } else findings_add(out, F_WARN, "无法读取 RDP UserAuthentication 注册表值");
    if (reg_query_dword(REG_RDP_TCP, "SecurityLayer", &v) == 0) {
        if (v != 2) findings_add(out, F_WARN, "RDP SecurityLayer=%ld（目标 2=TLS）", v);
    } else findings_add(out, F_WARN, "RDP SecurityLayer 未设置");
    return 0;
}

static int fix_win_rdp_nla(struct txn *t)
{
    long v;
    char *declared = scenario_slot_value("rdp_requirement");
    int mode = win_rdp_requirement_mode(declared, win_server_rds_installed());
    if (!declared && rdp_undeclared_injected() &&
        !win_server_rds_installed())
        mode = 3;
    free(declared);
    if (mode == 2) return 2; /* 声明禁用 vs RDS 角色冲突：不关远程桌面 */
    if (mode == 3)
        ccs_fix_skip_reason_set(
            "rdp_requirement 未声明：只加固 NLA/安全层/Shadow，"
            "不写 fDenyTSConnections 双键（声明什么修什么）");
    if (mode == 1) {
        /* 保留模式：只加固 NLA/安全层/Shadow，绝不写 fDeny=1；
         * 连接被禁用时写双键 0 恢复（场景明确要求保留）。 */
        long ctl = 0, pol = 0;
        int has_ctl = reg_query_dword(REG_TS, "fDenyTSConnections", &ctl) == 0;
        int has_pol = reg_query_dword(REG_TS_POLICY, "fDenyTSConnections", &pol) == 0;
        if (win_rdp_effective_deny(ctl, has_ctl, pol, has_pol)) {
            q_reg_dword(t, REG_TS, "fDenyTSConnections", 0);
            q_reg_dword(t, REG_TS_POLICY, "fDenyTSConnections", 0);
        }
    } else if (mode == 0) {
        /* D-04：写 fDenyTSConnections=1（控制键 + Terminal Services
         * 策略键双写，防组策略面残留允许）；已达标不排队（D-46）。 */
        if (!(reg_query_dword(REG_TS, "fDenyTSConnections", &v) == 0 && v == 1))
            q_reg_dword(t, REG_TS, "fDenyTSConnections", 1);
        if (!(reg_query_dword(REG_TS_POLICY, "fDenyTSConnections", &v) == 0 && v == 1))
            q_reg_dword(t, REG_TS_POLICY, "fDenyTSConnections", 1);
    }
    if (!(reg_query_dword(REG_TS_POLICY, "Shadow", &v) == 0 && v == 0))
        q_reg_dword(t, REG_TS_POLICY, "Shadow", 0); /* C-W28 */
    if (!(reg_query_dword(REG_RDP_TCP, "UserAuthentication", &v) == 0 && v == 1))
        q_reg_dword(t, REG_RDP_TCP, "UserAuthentication", 1);
    if (!(reg_query_dword(REG_RDP_TCP, "SecurityLayer", &v) == 0 && v == 2))
        q_reg_dword(t, REG_RDP_TCP, "SecurityLayer", 2);
    return 0;
}

/* ================= 10. win_auto_update 自动更新 ================= */
#define REG_WU_AU "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU"

/* D-40（供自检断言）：AUOptions 3/4/5 为自动下载（PASS），
 * 2 只是通知下载/安装、并不自动（WARN，旧实现 2..5 全 PASS）。 */
int win_auoptions_verdict(long v)
{
    return (v >= 3 && v <= 5) ? 1 : 0;
}

static int scan_win_auto_update(struct findings *out)
{
    long v;
    if (reg_query_dword(REG_WU_AU, "NoAutoUpdate", &v) == 0 && v == 1) {
        findings_add(out, F_FAIL, "组策略已关闭自动更新（NoAutoUpdate=1）");
    } else if (reg_query_dword(REG_WU_AU, "AUOptions", &v) == 0) {
        if (win_auoptions_verdict(v))
            findings_add(out, F_PASS, "自动更新策略已配置（AUOptions=%ld，自动下载）", v);
        else if (v == 2)
            findings_add(out, F_FAIL,
                         "AUOptions=2 仅通知下载/安装、并不自动（AK #25 要求"
                         "显式启用，应设为 4 自动下载并计划安装）");
        else findings_add(out, F_FAIL, "AUOptions=%ld 含义异常（期望 3–5）", v);
    } else {
        /* deep12 B-P2-4（AK #25）：Configure Automatic Updates 须
         * 显式启用，策略缺失即计分风险——判 FAIL 使 auto 候选
         * 触发 fix 写入显式值（旧 WARN 在 auto 下永不收敛）。 */
        findings_add(out, F_FAIL,
                     "未配置 Windows Update 组策略（AUOptions/NoAutoUpdate "
                     "均缺失，AK #25 要求显式启用自动更新）");
    }
    /* D-14：IS_ENABLED 现为"未禁用"语义——wuauserv 默认
     * Manual/触发启动不再假 FAIL（旧实现报"已禁用"并改 Automatic）。 */
    int en = eng_service(ENGSVC_IS_ENABLED, "wuauserv", NULL);
    if (en == 1) findings_add(out, F_FAIL, "Windows Update 服务 wuauserv 已禁用（Disabled）");
    else if (en == 0) findings_add(out, F_PASS, "Windows Update 服务 wuauserv 未禁用（Manual/触发启动为系统默认）");
    else findings_add(out, F_WARN, "wuauserv 启用状态无法判定（rc=%d）", en);
    return 0;
}

static int fix_win_auto_update(struct txn *t)
{
    long v;
    if (!(reg_query_dword(REG_WU_AU, "NoAutoUpdate", &v) == 0 && v == 0))
        q_reg_dword(t, REG_WU_AU, "NoAutoUpdate", 0);
    if (!(reg_query_dword(REG_WU_AU, "AUOptions", &v) == 0 && win_auoptions_verdict(v)))
        q_reg_dword(t, REG_WU_AU, "AUOptions", 4); /* 自动下载并计划安装 */
    /* 仅 Disabled 时才改 Automatic；Manual/触发启动是默认，不动（D-14） */
    if (eng_service(ENGSVC_IS_ENABLED, "wuauserv", NULL) == 1) {
        const char *av[6];
        av[0] = "sc.exe"; av[1] = "config"; av[2] = "wuauserv";
        av[3] = "start="; av[4] = "auto"; av[5] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
    }
    return 0;
}

/* ================= 11. win_schedtasks_persistence 计划任务持久化 ================= */
struct task_ent { char *name, *run, *state; };
struct task_list { struct task_ent *v; int n, cap; };

static void tasks_free(struct task_list *l)
{
    for (int i = 0; i < l->n; i++) { free(l->v[i].name); free(l->v[i].run); free(l->v[i].state); }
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
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    memset(out, 0, sizeof(*out));
    int n = 0;
    char **lines = split_lines(r.out, &n);
    char *cur_name = NULL, *cur_run = NULL, *cur_state = NULL;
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
            out->v[out->n].state = cur_state ? cur_state : xstrdup("");
            out->n++;
            cur_name = NULL; cur_run = NULL; cur_state = NULL;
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
        } else if (((hit = find_ci(line, "Scheduled Task State:")) != NULL &&
                    hit == line) ||
                   ((hit = find_ci(line, "Status:")) != NULL && hit == line)) {
            /* deep25 B-P1-6：解析任务 State，禁用任务与启用后门
             * 不再同判 */
            const char *v = strchr(line, ':');
            if (v) {
                v++;
                while (*v == ' ' || *v == '\t') v++;
                free(cur_state);
                cur_state = xstrdup(trim((char *)v));
            }
        }
    }
    free_lines(lines, n);
    /* D-35：输出非空却一个 TaskName 都解析不到（本地化标签），
     * 返回 -1 走 UNSUPPORTED，不把"解析失败"报成"0 个任务 PASS"。 */
    int nonempty = r.out && *trim(r.out);
    eng_result_free(&r);
    if (out->n == 0 && nonempty) { tasks_free(out); return -1; }
    return 0;
}

/* 任务 State 是否禁用（供自检断言） */
int win_task_state_disabled(const char *state)
{
    return state && strcasecmp(state, "Disabled") == 0;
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
        int is_ms = starts_with(tl.v[i].name, "\\Microsoft\\");
        if (!is_ms) third++;
        if (allow && cfg_list_has_substr(allow, na, tl.v[i].name)) continue;
        int cls = win_persistence_classify(tl.v[i].run);
        int disabled = win_task_state_disabled(tl.v[i].state);
        /* deep25 B-P1-6：\Microsoft\ 前缀不再无条件信任——
         * 强可疑动作照样 FAIL（后门可藏系统路径），弱信号
         * WARN；禁用任务降 WARN 不与启用后门同判。 */
        if (cls == 1 && !disabled) {
            findings_add(out, F_FAIL, "可疑计划任务：%s（运行：%s）", tl.v[i].name, tl.v[i].run);
            bad++;
        } else if (cls == 1 && disabled) {
            findings_add(out, F_WARN,
                         "可疑计划任务已禁用（State=Disabled，fix 不自动删）：%s（运行：%s）",
                         tl.v[i].name, tl.v[i].run);
        } else if (cls == 2 && !is_ms) {
            findings_add(out, F_WARN,
                         "计划任务运行路径为弱信号落点（未知程序）：%s（运行：%s）",
                         tl.v[i].name, tl.v[i].run);
        } else if (cls == 2 && is_ms && !disabled) {
            findings_add(out, F_WARN,
                         "系统路径计划任务运行弱信号落点（疑似伪装）：%s（运行：%s）",
                         tl.v[i].name, tl.v[i].run);
        }
    }
    if (bad == 0)
        findings_add(out, F_PASS, "计划任务共 %d 个（非系统 %d 个），未发现启用中的强可疑持久化", tl.n, third);
    cfg_free_list(allow, na);
    tasks_free(&tl);
    return 0;
}

static int fix_win_schedtasks(struct txn *t)
{
    /* deep12 B-P1-7：删除门未开时旧实现直接 return 0，main 把
     * "fr=0 且零动作"计成功——scan FAIL 的可疑任务被假成功吞掉。
     * 与 runkeys 同口径：先数可删项，有可删项但门未开返回 2
     * （跳过、计 skipped_fail），无可删项才返回 0。 */
    struct task_list tl = {0};
    if (list_tasks(&tl) != 0) return 1;
    int na = 0;
    char **allow = cfg_get_list("windows.persistence", "allowed_tasks", &na);
    int deletable = 0;
    for (int i = 0; i < tl.n; i++) {
        if (allow && cfg_list_has_substr(allow, na, tl.v[i].name)) continue;
        if (win_task_state_disabled(tl.v[i].state)) continue;
        if (content_suspicious_win(tl.v[i].run)) deletable++;
    }
    if (deletable > 0 && !win_cp_destructive_gate()) {
        cfg_free_list(allow, na);
        tasks_free(&tl);
        return 2;
    }
    for (int i = 0; i < tl.n; i++) {
        if (allow && cfg_list_has_substr(allow, na, tl.v[i].name)) continue;
        if (win_task_state_disabled(tl.v[i].state)) continue;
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
    /* deep25 B-P1-6：WOW RunOnce/Policies Explorer Run/
     * RunServices 补齐（旧表漏采，后门藏此不判定） */
    "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
    "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices",
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce",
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

/* reg query <Run键>：值行 "    名    REG_SZ    数据"（跳过键路径行
 * 与 (Default)）。D-22：走 win_parse_reg_value_line——值名可含
 * 空格（"My App"），按 2+ 空白 + REG_ 类型列切分，不再首 token
 * 截断（旧实现 fix 用截断名 reg delete，删不到/误删）。 */
static void collect_runvals(struct runval_list *out)
{
    for (int k = 0; RUN_KEYS[k]; k++) {
        const char *av[4];
        av[0] = "reg.exe"; av[1] = "query"; av[2] = RUN_KEYS[k]; av[3] = NULL;
        EngResult r = run_av(av);
        if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); continue; }
        int n = 0;
        char **lines = split_lines(r.out, &n);
        for (int i = 0; i < n; i++) {
            char name[256], type[64], data[1024];
            int prc = win_parse_reg_value_line(lines[i], name, sizeof(name),
                                         type, sizeof(type),
                                         data, sizeof(data));
            if (prc == -2)
                win_reg_error_note(RUN_KEYS[k], name, "Run 值超长截断，未判定");
            if (prc != 0)
                continue;
            if (strcmp(name, "(Default)") == 0) continue;
            if (out->n == out->cap) {
                out->cap = out->cap ? out->cap * 2 : 16;
                out->v = xrealloc(out->v, (size_t)out->cap * sizeof(struct runval));
            }
            out->v[out->n].key = xstrdup(RUN_KEYS[k]);
            out->v[out->n].name = xstrdup(name);
            out->v[out->n].data = xstrdup(data);
            out->n++;
        }
        free_lines(lines, n);
        eng_result_free(&r);
    }
}


/* ---- deep25 B-P1-6 持久化扩面（Winlogon/SpecialAccounts/
 * ActiveSetup/BootExecute/AppCertDlls/PrintMonitor/CLSID） ---- */
static int reg_query_value_data(const char *key, const char *name,
                                char *data, size_t data_sz)
{
    const char *av[6];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = key;
    av[3] = "/v"; av[4] = name; av[5] = NULL;
    EngResult r = run_av(av);
    int rc = -1;
    if (r.rc == 0 && r.out && !r.truncated) {
        int n = 0;
        char **lines = split_lines(r.out, &n);
        for (int i = 0; i < n; i++) {
            char nm[256], ty[64], dt[1024];
            int prc = win_parse_reg_value_line(lines[i], nm, sizeof(nm),
                                         ty, sizeof(ty), dt,
                                         sizeof(dt));
            if (prc == -2)
                win_reg_error_note(key, name, "值超长截断，未判定");
            if (prc == 0 &&
                strcasecmp(nm, name) == 0) {
                snprintf(data, data_sz, "%s", dt);
                rc = 0;
            }
        }
        free_lines(lines, n);
    }
    eng_result_free(&r);
    return rc;
}
/* Winlogon Shell 坏值：非标准 explorer.exe（追加程序=登录后门）。
 * 供自检断言。 */
int win_winlogon_shell_bad(const char *data)
{
    if (!data || !*data) return 0;
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", data);
    char *tr = trim(buf);
    return strcasecmp(tr, "explorer.exe") != 0 &&
           strcasecmp(tr, "C:\\Windows\\explorer.exe") != 0 &&
           strcasecmp(tr, "%SystemRoot%\\explorer.exe") != 0;
}
/* Winlogon Userinit 坏值：标准值后追加程序。供自检断言。 */
int win_winlogon_userinit_bad(const char *data)
{
    if (!data || !*data) return 0;
    if (!find_ci(data, "userinit.exe")) return 1;
    const char *comma = strchr(data, ',');
    if (!comma) return 0;
    const char *rest = comma + 1;
    while (*rest == ' ' || *rest == '\t') rest++;
    return *rest != '\0';
}
#define WINLOGON_KEY \
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
static void scan_persistence_extra(struct findings *out, char **allow,
                                   int na, int *bad_out)
{
    char data[1024];
    if (reg_query_value_data(WINLOGON_KEY, "Shell", data,
                             sizeof(data)) == 0 &&
        win_winlogon_shell_bad(data) &&
        !(allow && cfg_list_has_substr(allow, na, data))) {
        findings_add(out, F_FAIL,
                     "Winlogon Shell 被改（登录后门面）：%s（标准 explorer.exe）",
                     data);
        (*bad_out)++;
    }
    if (reg_query_value_data(WINLOGON_KEY, "Userinit", data,
                             sizeof(data)) == 0 &&
        win_winlogon_userinit_bad(data) &&
        !(allow && cfg_list_has_substr(allow, na, data))) {
        findings_add(out, F_FAIL,
                     "Winlogon Userinit 被追加程序（登录后门面）：%s", data);
        (*bad_out)++;
    }
    /* SpecialAccounts\UserList=0 隐藏账户 */
    {
        const char *av[4];
        av[0] = "reg.exe"; av[1] = "query";
        av[2] = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
                "Winlogon\\SpecialAccounts\\UserList";
        av[3] = NULL;
        EngResult r = run_av(av);
        if (r.rc == 0 && r.out && !r.truncated) {
            int n = 0;
            char **lines = split_lines(r.out, &n);
            for (int i = 0; i < n; i++) {
                char nm[256], ty[64], dt[256];
                int prc = win_parse_reg_value_line(lines[i], nm, sizeof(nm),
                                             ty, sizeof(ty), dt,
                                             sizeof(dt));
                if (prc == -2)
                    win_reg_error_note("持久化扩展面", nm, "值超长截断，未判定");
                if (prc != 0)
                    continue;
                if (strcmp(nm, "(Default)") == 0) continue;
                if (strcasecmp(dt, "0x0") == 0 || strcmp(dt, "0") == 0) {
                    findings_add(out, F_FAIL,
                                 "隐藏账户（SpecialAccounts\\UserList=0）：%s"
                                 "（登录界面不可见，MANUAL 核对后删除该值）",
                                 nm);
                    (*bad_out)++;
                }
            }
            free_lines(lines, n);
        }
        eng_result_free(&r);
    }
    /* BootExecute / AppCertDlls。deep31 B-P2-6：判定倒置
     * 修复——纯后门 BootExecute（无 autocheck）升 FAIL 计
     * bad（旧口径只 WARN 不计 bad）；含 autocheck + 额外
     * 强可疑内容 FAIL；标准值不报。 */
    if (reg_query_value_data(
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager",
            "BootExecute", data, sizeof(data)) == 0 && *data) {
        if (!find_ci(data, "autocheck autochk")) {
            findings_add(out, F_FAIL,
                         "BootExecute 无 autocheck 标准项（纯开机执行后门面）：%s",
                         data);
            (*bad_out)++;
        } else if (win_persistence_classify(data) == 1) {
            findings_add(out, F_FAIL,
                         "BootExecute 含 autocheck 之外强可疑内容：%s", data);
            (*bad_out)++;
        }
    }
    {
        const char *av[4];
        av[0] = "reg.exe"; av[1] = "query";
        av[2] = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls";
        av[3] = NULL;
        EngResult r = run_av(av);
        if (r.rc == 0 && r.out && !r.truncated) {
            int n = 0;
            char **lines = split_lines(r.out, &n);
            for (int i = 0; i < n; i++) {
                char nm[256], ty[64], dt[1024];
                int prc = win_parse_reg_value_line(lines[i], nm, sizeof(nm),
                                             ty, sizeof(ty), dt,
                                             sizeof(dt));
                if (prc == -2)
                    win_reg_error_note("持久化扩展面", nm, "值超长截断，未判定");
                if (prc != 0)
                    continue;
                if (strcmp(nm, "(Default)") == 0) continue;
                findings_add(out, F_FAIL,
                             "AppCertDlls 注入 DLL（进程创建劫持面）：%s = %s",
                             nm, dt);
                (*bad_out)++;
            }
            free_lines(lines, n);
        }
        eng_result_free(&r);
    }
    /* Active Setup StubPath / Print Monitors Driver / HKCU CLSID：
     * /s 递归查询后按值名过滤分类，限量明示。 */
    static const struct { const char *key, *valname, *label; } RECUR[] = {
        {"HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components",
         "StubPath", "Active Setup StubPath"},
        {"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors",
         "Driver", "Print Monitor Driver"},
        {"HKCU\\Software\\Classes\\CLSID", "(Default)", "HKCU CLSID 服务器"},
        {NULL, NULL, NULL}
    };
    for (int k = 0; RECUR[k].key; k++) {
        const char *av[5];
        av[0] = "reg.exe"; av[1] = "query"; av[2] = RECUR[k].key;
        av[3] = "/s"; av[4] = NULL;
        EngResult r = run_av(av);
        if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); continue; }
        int n = 0, shown = 0;
        char **lines = split_lines(r.out, &n);
        char curkey[512] = "";
        for (int i = 0; i < n; i++) {
            char *tr = trim(lines[i]);
            if (strncmp(tr, "HKEY_", 5) == 0) {
                snprintf(curkey, sizeof(curkey), "%s", tr);
                continue;
            }
            char nm[256], ty[64], dt[1024];
            int prc = win_parse_reg_value_line(lines[i], nm, sizeof(nm),
                                         ty, sizeof(ty), dt,
                                         sizeof(dt));
            if (prc == -2)
                win_reg_error_note(RECUR[k].key, nm, "值超长截断，未判定");
            if (prc != 0)
                continue;
            if (strcasecmp(nm, RECUR[k].valname) != 0) continue;
            if (k == 2 && !find_ci(curkey, "InprocServer32") &&
                !find_ci(curkey, "LocalServer32"))
                continue;
            if (allow && cfg_list_has_substr(allow, na, dt)) continue;
            int cls = win_persistence_classify(dt);
            /* Print Monitor 系统 DLL（localspl/tcpmon 等裸名）不报 */
            if (k == 1 && !strchr(dt, '\\') && cls != 1) continue;
            if (cls == 0) continue;
            if (shown >= 20) {
                findings_add(out, F_WARN,
                             "%s 可疑项超过 20 条已截断显示（完整面见 collector）",
                             RECUR[k].label);
                break;
            }
            shown++;
            findings_add(out, cls == 1 ? F_FAIL : F_WARN,
                         "%s 可疑：%s（%s）", RECUR[k].label, dt, curkey);
            if (cls == 1) (*bad_out)++;
        }
        free_lines(lines, n);
        eng_result_free(&r);
    }
}
static int scan_win_runkeys(struct findings *out)
{
    /* deep29 B-P1-4：HKCU Run/CLSID 面归属运行账户 */
    {
        char cur[128], op[128];
        if (win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)))
            findings_add(out, F_WARN,
                "HKCU 归属不一致：HKCU Run/RunOnce/CLSID 面读的是运行账户 "
                "%s 的 hive ≠ operator_user %s，场景用户的持久化面未覆盖"
                "（MANUAL：以场景用户身份重跑）", cur, op);
    }
    struct runval_list rl = {0};
    collect_runvals(&rl);
    int na = 0;
    char **allow = cfg_get_list("windows.persistence", "runkey_allowlist", &na);
    int bad = 0;
    for (int i = 0; i < rl.n; i++) {
        if (allow && (cfg_list_has_substr(allow, na, rl.v[i].name) ||
                      cfg_list_has_substr(allow, na, rl.v[i].data)))
            continue;
        int cls = win_persistence_classify(rl.v[i].data);
        if (cls == 1) {
            findings_add(out, F_FAIL, "可疑 Run 键：%s :: %s = %s",
                         rl.v[i].key, rl.v[i].name, rl.v[i].data);
            bad++;
        } else if (cls == 2) {
            findings_add(out, F_WARN,
                         "Run 键为弱信号落点（AppData/ProgramData 未知程序，仅提示不删）：%s :: %s = %s",
                         rl.v[i].key, rl.v[i].name, rl.v[i].data);
        }
    }
    scan_persistence_extra(out, allow, na, &bad);
    if (bad == 0)
        findings_add(out, F_PASS, "Run/RunOnce 共 %d 个值，未发现可疑持久化（含 Winlogon/隐藏账户/ActiveSetup/BootExecute/AppCertDlls/PrintMonitor/CLSID 面）", rl.n);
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
    /* D-13：删除 Run 值加 destructive 门（与计划任务删除同口径）；
     * 弱信号（cls=2）永不自动删。有可疑项但门未开时返回 2
     * （main 按跳过处理，不提交队列）。 */
    /* deep29 B-P1-4：mismatch 时 HKCU Run 值不删（删的是运行
     * 账户 hive），partial 明示 */
    char cur_u[128], op_u[128];
    int hkcu_mismatch = win_hkcu_operator_mismatch(
        cur_u, sizeof(cur_u), op_u, sizeof(op_u));
    int deletable = 0, hkcu_deletable = 0;
    for (int i = 0; i < rl.n; i++) {
        if (allow && (cfg_list_has_substr(allow, na, rl.v[i].name) ||
                      cfg_list_has_substr(allow, na, rl.v[i].data)))
            continue;
        if (!content_suspicious_win(rl.v[i].data)) continue;
        if (hkcu_mismatch && strncmp(rl.v[i].key, "HKCU", 4) == 0)
            hkcu_deletable++;
        else
            deletable++;
    }
    if (hkcu_deletable) {
        char msg[768];
        snprintf(msg, sizeof(msg),
                 "partial: HKCU Run 可疑值 %d 个未删（运行账户 %s ≠ "
                 "operator_user %s）；请以场景用户身份重跑",
                 hkcu_deletable, cur_u, op_u);
        ccs_fix_skip_reason_set(msg);
    }
    char shell_data[1024] = "", userinit_data[1024] = "";
    int shell_bad = reg_query_value_data(WINLOGON_KEY, "Shell",
                                         shell_data,
                                         sizeof(shell_data)) == 0 &&
                    win_winlogon_shell_bad(shell_data) &&
                    !(allow && cfg_list_has_substr(allow, na, shell_data));
    int userinit_bad = reg_query_value_data(WINLOGON_KEY, "Userinit",
                                            userinit_data,
                                            sizeof(userinit_data)) == 0 &&
                       win_winlogon_userinit_bad(userinit_data) &&
                       !(allow && cfg_list_has_substr(allow, na, userinit_data));
    char boot_data[1024] = "";
    int boot_bad = reg_query_value_data(
                       "HKLM\\SYSTEM\\CurrentControlSet\\Control\\"
                       "Session Manager",
                       "BootExecute", boot_data, sizeof(boot_data)) == 0 &&
                   boot_data[0] &&
                   (!find_ci(boot_data, "autocheck autochk") ||
                    win_persistence_classify(boot_data) == 1);
    if (shell_bad || userinit_bad || boot_bad) deletable++;
    /* dd：扩展面 FAIL（隐藏账户/AppCertDlls/ActiveSetup/
     * PrintMonitor/CLSID）fix 不覆盖——统计未覆盖数，
     * 不得返回 0 假成功 */
    int extended_bad = 0;
    {
        struct findings tmp = {0};
        int total_bad = 0;
        scan_persistence_extra(&tmp, allow, na, &total_bad);
        findings_free(&tmp);
        extended_bad = total_bad - (shell_bad + userinit_bad + boot_bad);
        if (extended_bad < 0) extended_bad = 0;
    }
    if (deletable == 0 && hkcu_deletable == 0) {
        cfg_free_list(allow, na);
        runvals_free(&rl);
        if (extended_bad > 0) {
            char msg[256];
            snprintf(msg, sizeof(msg),
                     "win_runkeys MANUAL：扩展持久化面 %d 项 FAIL 未自动修"
                     "（隐藏账户/AppCertDlls/ActiveSetup/PrintMonitor/CLSID）",
                     extended_bad);
            ccs_fix_skip_reason_set(msg);
        }
        return 2;
    }
    if (deletable > 0 && !win_cp_destructive_gate()) {
        ccs_fix_skip_reason_set(
            "win_runkeys MANUAL：可疑持久化/Winlogon 坏值未修"
            "（destructive 门未开）");
        cfg_free_list(allow, na);
        runvals_free(&rl);
        return 2;
    }
    if (shell_bad) {
        const char *av[10];
        av[0] = "reg.exe"; av[1] = "add"; av[2] = WINLOGON_KEY;
        av[3] = "/v"; av[4] = "Shell"; av[5] = "/t"; av[6] = "REG_SZ";
        av[7] = "/d"; av[8] = "explorer.exe"; av[9] = NULL;
        /* /f 追加：argv 数组定长，改用静态数组拼装 */
        const char *avf[11];
        for (int i = 0; i < 9; i++) avf[i] = av[i];
        avf[9] = "/f"; avf[10] = NULL;
        q_argv(t, avf, 1, ONFAIL_ABORT);
    }
    if (userinit_bad) {
        const char *avf[11];
        avf[0] = "reg.exe"; avf[1] = "add"; avf[2] = WINLOGON_KEY;
        avf[3] = "/v"; avf[4] = "Userinit"; avf[5] = "/t";
        avf[6] = "REG_SZ"; avf[7] = "/d";
        avf[8] = "C:\\Windows\\system32\\userinit.exe,";
        avf[9] = "/f"; avf[10] = NULL;
        q_argv(t, avf, 1, ONFAIL_ABORT);
    }
    if (boot_bad) {
        /* deep31 B-P2-6：恢复标准 BootExecute 多字符串 */
        const char *avf[11];
        avf[0] = "reg.exe"; avf[1] = "add";
        avf[2] = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager";
        avf[3] = "/v"; avf[4] = "BootExecute"; avf[5] = "/t";
        avf[6] = "REG_MULTI_SZ"; avf[7] = "/d";
        avf[8] = "autocheck autochk *";
        avf[9] = "/f"; avf[10] = NULL;
        q_argv(t, avf, 1, ONFAIL_ABORT);
    }
    for (int i = 0; i < rl.n; i++) {
        if (allow && (cfg_list_has_substr(allow, na, rl.v[i].name) ||
                      cfg_list_has_substr(allow, na, rl.v[i].data)))
            continue;
        if (!content_suspicious_win(rl.v[i].data)) continue;
        if (hkcu_mismatch && strncmp(rl.v[i].key, "HKCU", 4) == 0) continue;
        const char *av[8];
        av[0] = "reg.exe"; av[1] = "delete"; av[2] = rl.v[i].key;
        av[3] = "/v"; av[4] = rl.v[i].name; av[5] = "/f"; av[6] = NULL;
        q_argv(t, av, 1, ONFAIL_ABORT);
    }
    cfg_free_list(allow, na);
    runvals_free(&rl);
    if (extended_bad > 0) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "partial: 扩展持久化面 %d 项 FAIL 未自动修（MANUAL）",
                 extended_bad);
        ccs_fix_skip_reason_set(msg);
    }
    return 0;
}

/* ================= 13. win_shares 共享资源 ================= */
struct share_ent { char *name, *path, *acl; };
struct share_list { struct share_ent *v; int n, cap; };

static void shares_free(struct share_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free(l->v[i].name); free(l->v[i].path); free(l->v[i].acl);
    }
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

/* 共享枚举走 PowerShell Get-SmbShare（每行 "名|路径"）：
 * deep10 D-35 确定缺陷修复——旧 net share 表格解析靠英文结束行
 * "The command completed successfully" 停读，本地化结束行会被
 * 当共享名（scan 假 FAIL、fix 尝试删除该"共享"）；且共享名含
 * 空格时首 token 切分错误。Get-SmbShare 输出语言无关、名含
 * 空格完整保留（共享名不含 '|'）。cmdlet 不可用（rc≠0）时
 * 返回 -1 走 UNSUPPORTED，不回退到有缺陷的表格解析。 */
static int list_shares(struct share_list *out)
{
    /* deep19 P2-14：共享带路径+共享 ACL 摘要，FAIL 可判业务/违规 */
    EngResult r = run_ps_static(
        "Get-SmbShare | ForEach-Object { $n=$_.Name; $acl='';"
        "try{$acl=(Get-SmbShareAccess -Name $n -ErrorAction Stop|"
        "ForEach-Object{$sid='';try{$sid=(New-Object System.Security.Principal.NTAccount($_.AccountName)).Translate([System.Security.Principal.SecurityIdentifier]).Value}catch{$sid=''};"
        "$_.AccountName+':'+$_.AccessControlType+':'+$_.AccessRight+':'+$sid}) -join ','}catch{$acl='?'};"
        "(ccsE $n) + '|' + (ccsE $_.Path) + '|' + (ccsE $acl) }");
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    memset(out, 0, sizeof(*out));
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *trimmed = trim(lines[i]);
        if (!*trimmed) continue;
        char *bar = strchr(trimmed, '|');
        if (!bar || bar == trimmed) continue;
        *bar = '\0';
        if (out->n == out->cap) {
            out->cap = out->cap ? out->cap * 2 : 8;
            out->v = xrealloc(out->v, (size_t)out->cap * sizeof(struct share_ent));
        }
        out->v[out->n].name = xstrdup(trimmed);
        win_pipe_unescape(out->v[out->n].name);
        char *bar2 = strchr(bar + 1, '|');
        if (bar2) {
            *bar2 = '\0';
            out->v[out->n].acl = xstrdup(bar2 + 1);
            win_pipe_unescape(out->v[out->n].acl);
        } else out->v[out->n].acl = xstrdup("");
        out->v[out->n].path = xstrdup(bar + 1);
        win_pipe_unescape(out->v[out->n].path);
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

int win_share_is_protected(const char *name)
{
    if (!name || !*name) return 0;
    /* deep12 B-P0-1：AD 必需共享与打印共享永不判违规、永不删除。
     * SYSVOL/NETLOGON 删除后组策略与登录脚本分发中断，直到
     * Netlogon 服务重启重建；print$ 为打印服务器必需。 */
    static const char *const PROTECTED[] = {
        "SYSVOL", "NETLOGON", "print$", "IPC$", "ADMIN$", NULL
    };
    for (int i = 0; PROTECTED[i]; i++)
        if (strcasecmp(name, PROTECTED[i]) == 0) return 1;
    return share_is_default_admin(name);
}

/* 共享允许清单：[windows.shares] allowed_shares ∪ scenario
 * required_shares 槽（deep12 B-P1-3，required_shares 此前无消费者，
 * 救不了 SYSVOL 也救不了业务共享）。调用方 cfg_free_list 释放。 */
/* 共享 ACL 宽松判定（deep25 B-P2-6）：Everyone/Authenticated
 * Users/BUILTIN\\Users 持 Full/Change。供自检断言。 */
int win_share_acl_broad(const char *acl)
{
    if (!acl || !*acl) return 0;
    /* deep48 A-P2: entries are
     * Account:Allow|Deny:Right[:SID] (legacy
     * Account:Right still accepted). Only Allow
     * entries count - a Deny Everyone:Full is
     * hardening, not broad access. Broad subjects
     * matched by name or well-known SID. */
    static const char *const BROAD[] = {
        "Everyone", "Authenticated Users", "BUILTIN\\Users",
        "Users", "Domain Users", "INTERACTIVE", "Guests",
        "Anonymous Logon", "Domain Computers",
        "S-1-1-0", "S-1-5-11", "S-1-5-32-545",
        "S-1-5-4", "S-1-5-32-546", "S-1-5-7", NULL
    };
    char *copy = xstrdup(acl);
    int broad = 0;
    char *save = NULL;
    for (char *ent = strtok_r(copy, ",", &save); ent && !broad;
         ent = strtok_r(NULL, ",", &save)) {
        char *e = trim(ent);
        /* split fields on ':' but account may contain
         * backslash only, never colon */
        char *f1 = strchr(e, ':');
        if (!f1) continue;
        *f1 = '\0';
        char *rest = f1 + 1;
        char *f2 = strchr(rest, ':');
        const char *type = NULL, *right = rest, *sid = "";
        if (f2) {
            *f2 = '\0';
            type = rest;
            right = f2 + 1;
            char *f3 = strchr(right, ':');
            if (f3) { *f3 = '\0'; sid = f3 + 1; }
        }
        if (type && strcasecmp(type, "Deny") == 0) continue;
        if (type && strcasecmp(type, "Allow") != 0 &&
            strcasecmp(type, "Full") != 0 &&
            strcasecmp(type, "Change") != 0)
            continue; /* unknown type: not counted broad */
        if (strcasecmp(right, "Full") != 0 &&
            strcasecmp(right, "Change") != 0)
            continue;
        /* deep49 A-P1-5: strip DOMAIN\ / NT AUTHORITY\
         * / BUILTIN\ qualifier before bare-name match;
         * Domain Users SID is S-1-5-21-...-513 */
        const char *bare = strrchr(e, '\\');
        bare = bare ? bare + 1 : e;
        for (int i = 0; BROAD[i]; i++)
            if (strcasecmp(e, BROAD[i]) == 0 ||
                strcasecmp(bare, BROAD[i]) == 0 ||
                (sid && strcasecmp(sid, BROAD[i]) == 0))
                broad = 1;
        if (sid && strncasecmp(sid, "S-1-5-21-", 9) == 0) {
            size_t sl = strlen(sid);
            if (sl > 4 && strcmp(sid + sl - 4, "-513") == 0)
                broad = 1;
        }
        if (strncasecmp(e, "S-1-5-21-", 9) == 0) {
            size_t el = strlen(e);
            if (el > 4 && strcmp(e + el - 4, "-513") == 0)
                broad = 1;
        }
    }
    free(copy);
    return broad;
}
static char **share_allowed_list(int *n_out)
{
    int n1 = 0, n2 = 0, n3 = 0;
    char **a = cfg_get_list("windows.shares", "allowed_shares", &n1);
    char **b = scenario_slot_list("required_shares", &n2);
    /* deep25 B-P1-8：scenario allowed_shares 真消费 */
    char **c = scenario_slot_list("allowed_shares", &n3);
    /* dd：scenario 已声明（任一可信键）时只用 scenario
     * required+allowed，config 旧豁免不并集；显式空声明
     * 即无豁免。未声明才回落 config。 */
    int scenario_declared = win_scenario_any_declared();
    struct strvec sv = {0};
    if (!scenario_declared)
        for (int i = 0; i < n1; i++) sv_push_dup(&sv, a[i]);
    for (int i = 0; i < n2; i++) sv_push_dup(&sv, b[i]);
    for (int i = 0; i < n3; i++) sv_push_dup(&sv, c[i]);
    cfg_free_list(a, n1);
    cfg_free_list(b, n2);
    cfg_free_list(c, n3);
    *n_out = (int)sv.n;
    return sv.v;
}

static int scan_win_shares(struct findings *out)
{
    struct share_list sl = {0};
    if (list_shares(&sl) != 0) {
        findings_add(out, F_UNSUPPORTED, "net share 执行失败，无法判定共享资源");
        return 0;
    }
    int na = 0;
    char **allow = share_allowed_list(&na);
    int bad = 0;
    for (int i = 0; i < sl.n; i++) {
        if (strcasecmp(sl.v[i].name, "IPC$") == 0) continue;
        if (allow && cfg_list_has(allow, na, sl.v[i].name)) {
            /* deep44 A-15: ACL unknown is not PASS */
            if (!sl.v[i].acl[0] ||
                strcmp(sl.v[i].acl, "?") == 0) {
                findings_add(out, F_WARN,
                             "共享 %s 在允许清单内但 ACL 未读到"
                             "（未知不判通过，MANUAL 核查）",
                             sl.v[i].name);
                bad++;
            } else if (win_share_acl_broad(sl.v[i].acl)) {
                findings_add(out, F_FAIL,
                             "共享 %s 在允许清单内但 ACL 过宽（%s）："
                             "Everyone/Authenticated Users 持 Full/Change，"
                             "MANUAL 收紧共享权限", sl.v[i].name, sl.v[i].acl);
                bad++;
            } else
                findings_add(out, F_PASS, "共享 %s 在允许/必需清单内（路径 %s；ACL：%s）",
                             sl.v[i].name, sl.v[i].path,
                             sl.v[i].acl[0] ? sl.v[i].acl : "未读到");
            continue;
        }
        if (win_share_is_protected(sl.v[i].name) &&
            !share_is_default_admin(sl.v[i].name)) {
            /* deep44 A-15: protected share still judged
             * for broad ACL (never deleted, but reported) */
            if (win_share_acl_broad(sl.v[i].acl)) {
                findings_add(out, F_FAIL,
                             "系统必需共享 %s ACL 过宽（%s）："
                             "MANUAL 收紧（不删除共享本身）",
                             sl.v[i].name, sl.v[i].acl);
                bad++;
            } else if (!sl.v[i].acl[0] ||
                       strcmp(sl.v[i].acl, "?") == 0) {
                findings_add(out, F_WARN,
                             "系统必需共享 %s ACL 未读到"
                             "（未知不判通过）", sl.v[i].name);
                bad++;
            } else
                findings_add(out, F_PASS,
                             "系统必需共享 %s（AD/打印角色保护，不判违规、永不删除）",
                             sl.v[i].name);
            continue;
        }
        if (share_is_default_admin(sl.v[i].name)) {
            findings_add(out, F_WARN,
                         "默认管理共享 %s 存在（系统默认）；MANUAL：评估后经 "
                         "AutoShareWks/AutoShareServer=0 关闭（fix 不自动删 "
                         "C$/ADMIN$，防断管理面）", sl.v[i].name);
            continue;
        }
        findings_add(out, F_FAIL,
                     "非默认共享：%s（路径 %s；共享 ACL：%s；MANUAL：确认非业务"
                     "共享后 Remove-SmbShare -Name '%s'，或写入 scenario "
                     "required_shares 豁免）",
                     sl.v[i].name, sl.v[i].path,
                     sl.v[i].acl[0] ? sl.v[i].acl : "未读到", sl.v[i].name);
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
    char **allow = share_allowed_list(&na);
    /* deep12 B-P0-1：删除共享是 destructive 动作，须 [core]
     * destructive 门（旧实现无门排队删除全部非豁免共享，含
     * SYSVOL/NETLOGON）。有可删项但门未开返回 2，不假成功。 */
    int deletable = 0;
    for (int i = 0; i < sl.n; i++) {
        if (win_share_is_protected(sl.v[i].name)) continue;
        if (allow && cfg_list_has(allow, na, sl.v[i].name)) continue;
        deletable++;
    }
    if (deletable > 0 && !win_cp_destructive_gate()) {
        cfg_free_list(allow, na);
        shares_free(&sl);
        return 2;
    }
    for (int i = 0; i < sl.n; i++) {
        if (win_share_is_protected(sl.v[i].name)) continue; /* 永不删 */
        if (allow && cfg_list_has(allow, na, sl.v[i].name)) continue;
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
    /* D-35 同类收窄：整串精确比较，不再子串找 True/False */
    if (strcasecmp(buf, "True") == 0) return 1;
    if (strcasecmp(buf, "False") == 0) return 0;
    return -1;
}

static int scan_win_defender_status(struct findings *out)
{
    EngResult r = run_ps_static(PS_DEFENDER_STATUS);
    if (r.rc != 0 || !r.out || r.truncated || !find_ci(r.out, "AntivirusEnabled")) {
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

/* 枚举 NetBT 接口子键全名（reg query 输出中以 HKEY_ 开头的行）。
 * D-08：父键排除走 win_reg_output_key_is_child（简写 HKLM\ 归一
 * 为输出全称 HKEY_LOCAL_MACHINE\ 后比较）——旧实现拿简写与全称
 * strcmp 永不相等，父键被当接口、该项永远 FAIL。只收父键的
 * 直接子键行；值行（缩进 + REG_ 类型）不以 HKEY_ 开头。 */
static int list_netbt_ifaces(struct strvec *out)
{
    const char *av[4];
    av[0] = "reg.exe"; av[1] = "query"; av[2] = REG_NETBT_IFACES; av[3] = NULL;
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *trimmed = trim(lines[i]);
        if (win_reg_output_key_is_child(trimmed, REG_NETBT_IFACES))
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
    long v;
    if (!(reg_query_dword(REG_DNSCLIENT, "EnableMulticast", &v) == 0 && v == 0))
        q_reg_dword(t, REG_DNSCLIENT, "EnableMulticast", 0);
    struct strvec ifaces = {0};
    if (list_netbt_ifaces(&ifaces) == 0) {
        for (size_t i = 0; i < ifaces.n; i++) {
            if (reg_query_dword(ifaces.v[i], "NetbiosOptions", &v) == 0 && v == 2)
                continue; /* D-46 已达标不排队 */
            q_reg_dword(t, ifaces.v[i], "NetbiosOptions", 2);
        }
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
    "foreach($x in $p.ExclusionExtension){'EXT:'+$x}; " \
    "foreach($x in $p.ExclusionIpAddress){'IP:'+$x}; " \
    "foreach($x in $p.AttackSurfaceReductionOnlyExclusions){'ASR:'+$x}; " \
    "foreach($x in $p.ControlledFolderAccessAllowedApplications){'CFA:'+$x}"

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
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    memset(out, 0, sizeof(*out));
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *trimmed = trim(lines[i]);
        const char *kind = NULL, *val = NULL;
        if (starts_with(trimmed, "PATH:")) { kind = "ExclusionPath"; val = trimmed + 5; }
        else if (starts_with(trimmed, "PROC:")) { kind = "ExclusionProcess"; val = trimmed + 5; }
        else if (starts_with(trimmed, "EXT:")) { kind = "ExclusionExtension"; val = trimmed + 4; }
        /* deep48 A-P1-6: IP/ASR/CFA exclusion carriers;
         * kind is the Remove-MpPreference parameter */
        else if (starts_with(trimmed, "IP:")) { kind = "ExclusionIpAddress"; val = trimmed + 3; }
        else if (starts_with(trimmed, "ASR:")) { kind = "AttackSurfaceReductionOnlyExclusions"; val = trimmed + 4; }
        else if (starts_with(trimmed, "CFA:")) { kind = "ControlledFolderAccessAllowedApplications"; val = trimmed + 4; }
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
    /* deep25 B-P1-8：scenario exclusion_allowlist 并入；
     * deep34 A-P2-12：scenario 已声明（含空）时只认 scenario，
     * 空声明即清空 EV 豁免（与正向义务键同口径） */
    {
        int n1 = 0, n2 = 0;
        char **a = win_scenario_key_present_trusted(
                       "exclusion_allowlist")
            ? NULL
            : load_ev_list_or("win_defender_exclusions",
                              "exclusion_allowlist",
                              "windows.defender", &n1);
        char **b = scenario_slot_list("exclusion_allowlist", &n2);
        struct strvec sv = {0};
        for (int i = 0; i < n1; i++) sv_push_dup(&sv, a[i]);
        for (int i = 0; i < n2; i++) sv_push_dup(&sv, b[i]);
        cfg_free_list(a, n1);
        cfg_free_list(b, n2);
        *n_out = (int)sv.n;
        return sv.v;
    }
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
    for (int i = 0; i < el.n; i++) {
        if (allow && cfg_list_has_substr(allow, na, el.v[i].value)) {
            findings_add(out, F_PASS, "Defender 排除项在允许清单内：%s %s", el.v[i].kind, el.v[i].value);
            continue;
        }
        findings_add(out, F_FAIL, "Defender 排除项：%s = %s（排除目录/进程是常见后门落点）",
                     el.v[i].kind, el.v[i].value);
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
    /* deep25 B-P1-8：scenario allowed_hosts 并入；
     * deep34 A-P2-12：scenario 已声明（含空）时只认 scenario */
    int n1 = 0, n2 = 0;
    char **a = win_scenario_key_present_trusted("allowed_hosts")
        ? NULL
        : load_ev_list_or("win_hosts_hijack", "allowed_hosts",
                          "windows.hosts", &n1);
    char **b = scenario_slot_list("allowed_hosts", &n2);
    struct strvec sv = {0};
    for (int i = 0; i < n1; i++) sv_push_dup(&sv, a[i]);
    for (int i = 0; i < n2; i++) sv_push_dup(&sv, b[i]);
    cfg_free_list(a, n1);
    cfg_free_list(b, n2);
    *n_out = (int)sv.n;
    return sv.v;
}

/* deep48 A-P2: hosts path derived from the verified
 * system root on real Windows (never a hardcoded
 * C:\\Windows guess); sandbox root keeps rp_alloc
 * calibre. NULL = cannot verify, fail-closed. */
static char *hosts_path_alloc(void)
{
    const char *root = ccs_audit_root();
    if (root && *root) return rp_alloc(HOSTS_REL_PATH);
#ifdef _WIN32
    char sysroot[512];
    if (win_verified_system_root(sysroot, sizeof(sysroot)) != 0)
        return NULL;
    return str_fmt("%s\\System32\\drivers\\etc\\hosts", sysroot);
#else
    return rp_alloc(HOSTS_REL_PATH);
#endif
}
/* deep48 A-P2: UTF-16/NUL hosts content. Returns 1
 * when NUL bytes present; *decoded gets an ASCII
 * view (NULs dropped) for classification. */
static int hosts_nul_decode(const char *content, size_t len,
                            char **decoded)
{
    int nul = 0;
    for (size_t i = 0; i < len; i++) if (!content[i]) nul = 1;
    if (!nul) { *decoded = NULL; return 0; }
    char *d = xmalloc(len + 1);
    size_t o = 0;
    for (size_t i = 0; i < len; i++)
        if (content[i]) d[o++] = content[i];
    d[o] = '\0';
    *decoded = d;
    return 1;
}
static int scan_win_hosts(struct findings *out)
{
    char *path = hosts_path_alloc();
    if (!path) {
        findings_add(out, F_UNSUPPORTED, "系统根校验失败，hosts 路径无法确定（fail-closed，不回落 C:\\Windows）");
        return 0;
    }
    char *content = NULL;
    size_t clen = 0;
    if (eng_read(path, &content, &clen) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 hosts 文件（%s）", path);
        free(path);
        return 0;
    }
    char *decoded = NULL;
    if (hosts_nul_decode(content, clen, &decoded)) {
        findings_add(out, F_WARN, "hosts 含 NUL/UTF-16 内容，按解码视图判定；fix 不盲写（MANUAL 转码后复查）");
        free(content);
        content = decoded;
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
    char *path = hosts_path_alloc();
    if (!path) return 2; /* MANUAL: sysroot unverified */
    char *content = NULL;
    size_t clen = 0;
    if (eng_read(path, &content, &clen) != 0) { free(path); return 1; }
    {
        char *decoded = NULL;
        if (hosts_nul_decode(content, clen, &decoded)) {
            free(decoded);
            free(content);
            free(path);
            return 2; /* MANUAL: UTF-16/NUL, no blind rewrite */
        }
    }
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
                   "DefaultUserName present=%s, DefaultPassword present=%s, "
                   "action=delete DefaultPassword and set AutoAdminLogon=0",
                   a, default_user_present ? "yes" : "no",
                   default_password_present ? "yes" : "no");
}

extern const char *ccs_scenario_operator_user(void);
/* operator 自动登录豁免：DefaultUserName 与场景 operator_user
 * 一致时自动登录是场景要求（CP 镜像 chowe），scan 不判 FAIL、
 * fix 不关。返回 1=豁免。 */
static int win_autologin_operator_exempt(void)
{
    const char *op = ccs_scenario_operator_user();
    if (!op) return 0;
    char type[64], data[512];
    if (reg_query_value(REG_WINLOGON, "DefaultUserName", type, sizeof(type),
                        data, sizeof(data)) != 0)
        return 0;
    const char *lp = strrchr(data, '\\');
    lp = lp ? lp + 1 : data;
    return strcasecmp(op, lp) == 0;
}
static int scan_win_autologin(struct findings *out)
{
    char type[64], data[512];
    int exempt = win_autologin_operator_exempt();
    if (exempt)
        findings_add(out, F_PASS,
                     "INFO：自动登录账号为场景 operator_user，按声明豁免"
                     "（不关自动登录、不删 DefaultPassword）");
    {
        int qrc = reg_query_value(REG_WINLOGON, "AutoAdminLogon",
                                  type, sizeof(type),
                                  data, sizeof(data));
        if (qrc == 0) {
            if (strcmp(data, "1") == 0 && !exempt)
                findings_add(out, F_FAIL, "Windows 自动登录已启用（AutoAdminLogon=1）");
            else
                findings_add(out, F_PASS, "自动登录未启用（AutoAdminLogon=%s）", data);
        } else if (qrc == -1)
            findings_add(out, F_PASS, "AutoAdminLogon 未设置（默认禁用）");
        else
            /* deep48 A-P2: query unknown is WARN, not PASS */
            findings_add(out, F_WARN, "AutoAdminLogon 查询未知（ACL/超时/截断），自动登录状态无法判定，MANUAL 核查");
    }
    /* deep48 A-P2: ForceAutoLogon forces autologon even
     * after logoff; same three-state judgement */
    {
        int qrc = reg_query_value(REG_WINLOGON, "ForceAutoLogon",
                                  type, sizeof(type),
                                  data, sizeof(data));
        if (qrc == 0 && strcmp(data, "1") == 0 && !exempt)
            findings_add(out, F_FAIL, "ForceAutoLogon=1（强制自动登录，注销后仍自动登入）");
        else if (qrc == 0)
            findings_add(out, F_PASS, "ForceAutoLogon 未启用（=%s）", data);
        else if (qrc == -1)
            findings_add(out, F_PASS, "ForceAutoLogon 未设置（默认禁用）");
        else
            findings_add(out, F_WARN, "ForceAutoLogon 查询未知，MANUAL 核查");
    }
    /* DefaultUserName 只报存在性（供修复前复核；用户名本身不回显、不判 FAIL，
     * 它只是上次登录用户，单独存在不是漏洞）。 */
    if (reg_query_value(REG_WINLOGON, "DefaultUserName", type, sizeof(type),
                        data, sizeof(data)) == 0)
        findings_add(out, F_PASS,
                     "INFO：Winlogon DefaultUserName 已设置（fix 删除 DefaultPassword "
                     "前将先记录其存在性，不回显用户名）");
    {
        int qrc = reg_query_value(REG_WINLOGON, "DefaultPassword",
                                  type, sizeof(type),
                                  data, sizeof(data));
        if (qrc == 0 && !exempt)
            findings_add(out, F_FAIL, "Winlogon 存在明文 DefaultPassword（自动登录凭据落注册表）");
        else if (qrc == -1)
            findings_add(out, F_PASS, "Winlogon 无 DefaultPassword 明文凭据");
        else
            findings_add(out, F_WARN, "DefaultPassword 查询未知，明文凭据存在性无法判定，MANUAL 核查");
    }
    return 0;
}

static int fix_win_autologin(struct txn *t)
{
    if (win_autologin_operator_exempt()) return 2; /* operator 豁免，不动 */
    /* “先提示记录当前凭据”（A 片）：txn 的 fix 路径没有交互提示 UI，
     * 以一条先行记录动作实现——在排队删除之前重读当前值，把存在性写
     * 成一条纯文本记录行，用 cmd.exe /c echo 排队为第一个 RUN 动作
     * （required=0、ONFAIL_CONTINUE：记录失败不阻断修复本身）。该步
     * 骤的 argv 会原样印在 dry-run 清单与修复日志里，即“txn/报告可见
     * 处”；记录行只含存在性（yes/no），绝不含 DefaultUserName 名与
     * DefaultPassword 明文值。删除本身仍走下面的 txn 排队步骤。 */
    char type[64], data[512];
    int auto_logon = -1;
    if (reg_query_value(REG_WINLOGON, "AutoAdminLogon", type, sizeof(type),
                        data, sizeof(data)) == 0)
        auto_logon = strcmp(data, "1") == 0 ? 1 : 0;
    int user_present = reg_query_value(REG_WINLOGON, "DefaultUserName", type,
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
    {
        const char *fv[11];
        fv[0] = "reg.exe"; fv[1] = "add"; fv[2] = REG_WINLOGON;
        fv[3] = "/v"; fv[4] = "ForceAutoLogon"; fv[5] = "/t";
        fv[6] = "REG_SZ"; fv[7] = "/d"; fv[8] = "0";
        fv[9] = "/f"; fv[10] = NULL;
        q_argv(t, fv, 1, ONFAIL_ABORT);
    }
    /* DefaultPassword 可能不存在：删除失败不算失败（RUN 语义） */
    const char *dv[8];
    dv[0] = "reg.exe"; dv[1] = "delete"; dv[2] = REG_WINLOGON; dv[3] = "/v";
    dv[4] = "DefaultPassword"; dv[5] = "/f"; dv[6] = NULL;
    q_argv(t, dv, 0, ONFAIL_CONTINUE);
    return 0;
}

/* ================= 19. win_account_baseline 账户基线（M5 候选） ================= */
/* deep10 D-35/D-36：本地账户枚举走 PowerShell Get-LocalUser
 * （每行 "名|SID|Enabled"），不再解析 net user 表格——旧实现靠
 * 英文结束行停读（本地化结束行被当用户名、fix 可能尝试删除），
 * 且按空白切 token 使含空格用户名拆错，内置账户按英文名识别
 * （本地化 Administrator/Guest 被计普通账户、删除门开时可能
 * 尝试删除内置账户）。现内置判定按 SID RID（500/501/503/504，
 * win_sid_is_builtin_account），用户名含空格完整保留
 * （Windows 用户名不含 '|'）。 */
struct user_ent { char *name, *sid; int enabled; };
struct user_list { struct user_ent *v; int n, cap; };

static void users_free(struct user_list *l)
{
    for (int i = 0; i < l->n; i++) { free(l->v[i].name); free(l->v[i].sid); }
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

static int list_local_users(struct user_list *out)
{
    EngResult r = run_ps_static(
        "Get-LocalUser | ForEach-Object {"
        " (ccsE $_.Name) + '|' + $_.SID.Value + '|' + [string]$_.Enabled }");
    if (r.rc != 0 || !r.out || r.truncated) { eng_result_free(&r); return -1; }
    memset(out, 0, sizeof(*out));
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char *trimmed = trim(lines[i]);
        if (!*trimmed) continue;
        char *bar1 = strchr(trimmed, '|');
        if (!bar1 || bar1 == trimmed) continue;
        char *bar2 = strchr(bar1 + 1, '|');
        if (!bar2) continue;
        *bar1 = '\0';
        *bar2 = '\0';
        if (out->n == out->cap) {
            out->cap = out->cap ? out->cap * 2 : 8;
            out->v = xrealloc(out->v, (size_t)out->cap * sizeof(struct user_ent));
        }
        out->v[out->n].name = xstrdup(trimmed);
        win_pipe_unescape(out->v[out->n].name);
        out->v[out->n].sid = xstrdup(bar1 + 1);
        out->v[out->n].enabled = strcasecmp(bar2 + 1, "True") == 0;
        out->n++;
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

static int scan_win_account_baseline(struct findings *out)
{
    if (win_server_host_is_dc() == 1) {
        findings_add(out, F_PASS,
                     "INFO：本机为域控制器，本地账户基线不适用"
                     "（域用户基线见 win_server_domain_users）");
        return 0;
    }
    if (win_server_host_is_dc() < 0)
        findings_add(out, F_WARN,
                     "域角色无法确认（DC 判定失败），本地账户基线"
                     "判定不完整，fix 将按 DC 保守跳过");
    struct user_list users = {0};
    if (list_local_users(&users) != 0) {
        findings_add(out, F_UNSUPPORTED, "Get-LocalUser 枚举本地账户失败");
        return 0;
    }
    int nexp = 0, ncreate = 0;
    char **expected = win_expected_users_list(&nexp, 0);
    char **create_list = win_expected_users_list(&ncreate, 1);
    /* deep43 A-P1-2: explicit empty = zero baseline */
    if (expected) {
        for (int i = 0; i < users.n; i++) {
            if (win_sid_is_builtin_account(users.v[i].sid)) continue;
            if (!cfg_list_has(expected, nexp, users.v[i].name))
                findings_add(out, F_FAIL, "基线外本地账户：%s", users.v[i].name);
        }
        for (int i = 0; i < ncreate; i++) {
            int found = 0;
            for (int j = 0; j < users.n; j++)
                if (strcasecmp(users.v[j].name, create_list[i]) == 0) found = 1;
            if (!found) findings_add(out, F_FAIL, "期望账户缺失：%s", create_list[i]);
        }
    } else {
        int normal = 0;
        for (int i = 0; i < users.n; i++)
            if (!win_sid_is_builtin_account(users.v[i].sid)) normal++;
        findings_add(out, F_PASS, "未配置 expected_users / scenario authorized_users 基线，本地账户共 %d 个（普通 %d 个）",
                     users.n, normal);
    }
    cfg_free_list(expected, nexp);
    cfg_free_list(create_list, ncreate);
    users_free(&users);
    return 0;
}

static int fix_win_account_baseline(struct txn *t)
{
    if (win_server_host_is_dc() != 0) return 2; /* deep33 A2 */
    struct user_list users = {0};
    if (list_local_users(&users) != 0) return 1;
    int nexp = 0, ncreate = 0;
    char **expected = win_expected_users_list(&nexp, 0);
    char **create_list = win_expected_users_list(&ncreate, 1);
    if (!expected) {
        cfg_free_list(expected, nexp);
        cfg_free_list(create_list, ncreate);
        users_free(&users); return 2;
    }
    /* deep43 A-P1-2: explicit empty authorized_users is
     * zero baseline for scan; fix never bulk-deletes all
     * local accounts (anti-lockout MANUAL) */
    if (nexp == 0) {
        ccs_fix_skip_reason_set(
            "win_account_baseline MANUAL：authorized_users "
            "显式空声明零基线，fix 不批量删除全部本地账户");
        cfg_free_list(expected, nexp);
        cfg_free_list(create_list, ncreate);
        users_free(&users);
        return 2;
    }
    /* D-38：创建账户加门——[windows.accounts] create_expected_users
     * 与 [core] destructive 双开才创建（旧实现无门直接 net user
     * /add 不设密码，可能产生空密码启用账户）。有缺失期望账户
     * 但门未开时返回 2（不排队任何动作，含删除，避免半执行）。 */
    int missing = 0;
    for (int i = 0; i < ncreate; i++) {
        int found = 0;
        for (int j = 0; j < users.n; j++)
            if (strcasecmp(users.v[j].name, create_list[i]) == 0) found = 1;
        if (!found) missing++;
    }
    int create_gate = win_cp_gate(cfg_get_bool("windows.accounts",
                                               "create_expected_users", 0));
    /* deep31 B-P2-1：创建门关只 MANUAL 创建面，删除面照常
     * （旧口径整项 return 2 连删除也不排）。 */
    if (missing > 0 && !create_gate)
        ccs_fix_skip_reason_set(
            "win_account_baseline MANUAL：期望账户缺失但 "
            "create_expected_users 门未开，未自动创建（删除面照常判定）");
    int queued = 0;
    if (create_gate) {
        for (int i = 0; i < ncreate; i++) {
            int found = 0;
            for (int j = 0; j < users.n; j++)
                if (strcasecmp(users.v[j].name, create_list[i]) == 0) found = 1;
            if (found) continue;
            /* deep31 B-P2-1：期望名校验——拒绝 / 与 - 开头及
             * Windows 非法字符、尾随点/空格、长度>20（防
             * net.exe 选项注入与域账户名误建本地）。 */
            const char *nm = create_list[i];
            size_t nl = strlen(nm);
            int name_bad = nl == 0 || nl > 20 || nm[0] == '/' ||
                           nm[0] == '-' || nm[nl - 1] == '.' ||
                           nm[nl - 1] == ' ' ||
                           strpbrk(nm, "\\/[]:;|=,+*?<>@\"") != NULL;
            if (name_bad) {
                ccs_fix_skip_reason_set(
                    "win_account_baseline MANUAL：期望账户名含非法字符/"
                    "形态，未自动创建，请人工核对 scenario 名单");
                continue;
            }
            /* deep31 B-P2-1：随机密码在 PowerShell 内生成
             * （不进 argv/文件/日志），New-LocalUser 带密码
             * 创建，消除 net user /add 空密码窗口；创建后
             * 强制首次登录改密。 */
            char *esc = ps_sq_escape(nm);
            char *script = str_fmt(
                "$ErrorActionPreference='Stop';"
                "$b=New-Object byte[] 24;"
                "[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b);"
                "$pw=[Convert]::ToBase64String($b)+'aA1!';"
                "$sec=ConvertTo-SecureString $pw -AsPlainText -Force;"
                "New-LocalUser -Name '%s' -Password $sec "
                "-AccountNeverExpires:$false|Out-Null", esc);
            free(esc);
            q_ps(t, script, 1);
            free(script);
            const char *av2[5];
            av2[0] = "net.exe"; av2[1] = "user"; av2[2] = create_list[i];
            av2[3] = "/logonpasswordchg:yes"; av2[4] = NULL;
            q_argv(t, av2, 1, ONFAIL_ABORT);
            queued = 1;
        }
    }
    /* 删除基线外账户是动作级 gate（配置开关 + 全局 destructive），
     * 内置账户按 RID 永不删（D-36，本地化/改名同样保护） */
    int gate = win_cp_gate(cfg_get_bool("windows.accounts",
                                        "remove_unexpected_users", 0));
    int unexpected = 0;
    for (int i = 0; i < users.n; i++) {
        if (win_sid_is_builtin_account(users.v[i].sid)) continue;
        if (!cfg_list_has(expected, nexp, users.v[i].name)) unexpected++;
    }
    /* deep33 A6：删除门另须期望账户至少一名在场+启用+
     * 管理员+pwstate ok（名单写错无一命中时整批拒绝，
     * 与 Server 域版同口径）；新建随机密码账户救不了场，
     * 不计数。当前操作者永不删。 */
    char *detail = list_admin_members_detailed();
    int expected_usable = detail &&
        win_expected_admin_usable(detail, expected, nexp);
    char cur_sid[128];
    win_current_sid(detail, cur_sid, sizeof(cur_sid));
    free(detail);
    if (unexpected > 0 && (!gate || !expected_usable))
        ccs_fix_skip_reason_set(
            "win_account_baseline MANUAL：基线外本地账户未删除"
            "（remove_unexpected_users 门未开或期望管理员无一"
            "在场可用防锁死），请人工核对后删除");
    if (gate && expected_usable) {
        for (int i = 0; i < users.n; i++) {
            if (win_sid_is_builtin_account(users.v[i].sid)) continue;
            if (cfg_list_has(expected, nexp, users.v[i].name)) continue;
            if (cur_sid[0] && users.v[i].sid &&
                strcasecmp(users.v[i].sid, cur_sid) == 0) {
                ccs_fix_skip_reason_set(
                    "win_account_baseline MANUAL：当前操作者为"
                    "基线外账户，未自动删除（防锁死），请以期望"
                    "管理员登录后人工处理");
                continue;
            }
            const char *av[5];
            av[0] = "net.exe"; av[1] = "user"; av[2] = users.v[i].name; av[3] = "/delete"; av[4] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
            queued = 1;
        }
    }
    cfg_free_list(expected, nexp);
    cfg_free_list(create_list, ncreate);
    users_free(&users);
    /* deep25 B-P2-7：无排队返回 2（MANUAL 剩余/全达标），不假成功 */
    return queued ? 0 : 2;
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
 * D4-P2-33：查询改 /f:xml（按 <EventID> 数字解析，语言无关）。
 * deep10 D-21：无匹配事件时 wevtutil 空输出 = 无事件（count=0，
 * 干净机器可 PASS；旧实现空输出返回 -1 永远 UNSUPPORTED）；
 * 非空但无 <EventID> 仍返回 -1 按 F_UNSUPPORTED 处理。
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
    if (r.rc != 0 || !r.out || r.truncated) {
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
                     "wevtutil 输出无法解析（非空但无 <EventID>，可能为非 XML 输出），"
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
