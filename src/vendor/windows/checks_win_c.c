/* checks_win_c.c — Windows 宽度批 C 检查 2 项（v3 cp-win11 全补 B 片，设计 §3.7）。
 *
 *   win_scenario_baseline   场景基线齐备性汇总（Miscellaneous / User Policy / base / audit-only / 只读）
 *   win_proxy_hosts_policy  WinHTTP/IE 代理 + hosts 与 DNS 联动审计
 *                           （Miscellaneous / Access control / mid / cp-core）
 *
 * 通则（与 vendor/windows/checks.c、checks_win_a.c 对齐）：
 * - 本文件绝不 include windows.h，只用 engine/config/txn/facts 接口，
 *   因此可在 Linux 上做语法检查；Windows 真机运行验证未做（M7 验收）。
 * - scan 只读：优先 eng_shell_argv 直传原生 exe（reg.exe / netsh.exe），
 *   PowerShell 只走 -EncodedCommand 静态脚本（动态值不进 -Command 字符串）；
 *   hosts 文件经 eng_read + rp_alloc 直读。fix 只向 txn 排队动作。
 * - 场景输入复用 win_a_scenario_list（EV 优先、[scenario] 回落）；
 *   代理白名单另以 [windows.proxy] allowed_proxies /
 *   [windows.network] allowed_dns_servers 为配置段回落（EV 仍优先，
 *   [scenario] 同名键为最后回落），见 win_c_allowed_list。
 * - 非 Windows 宿主：各 scan 首行即 F_UNSUPPORTED，各 fix 返回 2，
 *   不伪造 PASS/FAIL（Linux 宿主上不尝试执行任何 Windows 工具）。
 * - 2 项全部不消费 windows.* 事实键，故不调用 facts_collect。
 * - PowerShell 输出考虑非英文系统：DNS 枚举只取 IP 字面量（文化无关）；
 *   脚本首行统一置 $OutputEncoding 与 [Console]::OutputEncoding 为 UTF-8；
 *   另加 -ExecutionPolicy Bypass。reg.exe / netsh.exe 英文标签解析
 *   的本地化限制与 checks.c、checks_win_a.c 相同。
 *
 * ---- win_scenario_baseline 语义（设计 §3.7 + 覆盖率复核 §3.2(a1)）----
 * 汇总场景输入是否齐备：授权用户、管理员、必需服务、必需软件、
 * 必需共享、RDP 要求、禁止项。缺失时只出 TIP（F_WARN "TIP：…"），
 * 绝不 FAIL；只读，fix 恒返回 2。与 win_required_services /
 * win_group_membership / win_account_baseline 同源（同一批场景输入），
 * 但本身只是“基线齐备性汇总”，不复核任何一项的实际状态，
 * 不得与它们重复判 FAIL。Linux 侧同名 scenario_baseline（M1）为
 * 参照模式，Windows 事实源不同（键表见 win_c_baseline_keys），
 * 不得直接复用其代码。
 *
 * ---- win_proxy_hosts_policy 语义（设计 §3.7 + 覆盖率复核 §3.2(a1)）----
 * WinHTTP/IE 代理 + hosts 与 DNS 异常联动审计。hosts 劫持面已有
 * win_hosts_hijack（扫描 + 修复），本项不得对同一 hosts 行重复判 FAIL：
 * hosts 面只做“proxy+hosts+DNS 联动”判定——代理指向异常且 hosts 含
 * 对应劫持行时 FAIL（detail 指明联动证据：代理值 + 命中 hosts 行），
 * 代理异常但无 hosts 联动时 WARN，代理异常且 DNS 同时异常时 WARN
 *（detail 注明 DNS 佐证，不升级为 FAIL：企业代理 + 自定义 DNS 是
 * 合法组合，升级为 FAIL 须有 hosts 直接证据）。单独的 hosts 劫持行
 *（不与代理值关联）留给 win_hosts_hijack，本项不产生任何 finding。
 * 全新的是 WinHTTP/IE 代理面（WinHttpSettings 经 netsh、IE
 * ProxyEnable/ProxyServer/AutoConfigURL 经 reg.exe）与联动判定。
 * fix 只修联动确认（FAIL 级）的代理值：IE 置 ProxyEnable=0 并删
 * 对应 ProxyServer/AutoConfigURL，WinHTTP 行 netsh winhttp reset proxy；
 * 场景声明的代理（allowed_proxies 白名单）绝不动；WARN 级未声明代理
 * 不自动修（可能是合法企业代理，须人工确认）；hosts 文件本项绝不写，
 * DNS 配置本项绝不改。
 *
 * 本文件消费的配置/期望值：
 *   EV win_scenario_baseline.expected_values.<key>（7 键，见 win_c_baseline_keys）
 *   EV win_proxy_hosts_policy.expected_values.allowed_proxies /
 *     .allowed_dns_servers（空=未声明）
 *   [scenario] <key>（基线 7 键的回落；代理白名单的最后回落）
 *   [windows.proxy] allowlist 替代：allowed_proxies（逗号清单）
 *   [windows.network] allowed_dns_servers（逗号清单）
 */
#include "checks_win_c.h"
#include "checks_win_a.h"
#include "../../config.h"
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

/* ---------- 通用辅助（与 vendor/windows/checks.c、checks_win_a.c 同口径的小副本） ---------- */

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

/* 根钩子：CCS_AUDIT_ROOT 前缀（默认空=恒等），与 checks.c 的 rp_alloc 同语义。 */
static char *rp_alloc(const char *abs)
{
    const char *root = ccs_audit_root();
    if (!root || !*root) return xstrdup(abs);
    return str_fmt("%s%s", root, abs);
}

static EngResult run_av(const char *const *argv)
{
    return eng_shell_argv((const char **)argv);
}

/* 运行静态 PowerShell 脚本（-EncodedCommand + -ExecutionPolicy Bypass，
 * 无 profile；动态值不得直接拼进 script）。 */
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

/* 排队 reg.exe delete 删值（键/值名均为独立 argv 元素） */
static void q_reg_del(struct txn *t, const char *key, const char *name)
{
    const char *av[8];
    av[0] = "reg.exe"; av[1] = "delete"; av[2] = key; av[3] = "/v";
    av[4] = name; av[5] = "/f"; av[6] = NULL;
    q_argv(t, av, 1, ONFAIL_ABORT);
}

/* ---- scan 探测辅助 ---- */
/* 非 Windows 宿主诚实降级：本批各 scan 首行调用，fix 首行返回 2。 */
static int win_c_is_windows(void)
{
    return eng_probe()->os == OS_WINDOWS;
}

static void win_c_unsupported(struct findings *out, const char *what)
{
    findings_add(out, F_UNSUPPORTED,
                 "非 Windows 宿主（%s 只在 Windows 上采集），本项不适用", what);
}

/* reg.exe query 单值：返回 0=找到（type/data 已填），1=值缺失
 *（reg.exe 明确报 "unable to find the specified registry key or value"），
 * -1=查询失败或其他错误。type_out/data_out 为 NULL 时跳过对应输出。 */
static int win_c_reg_query(const char *key, const char *name,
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
    EngResult r = run_av(av);
    if (r.rc != 0 || !r.out || r.truncated) {
        /* deep28 B-P1-1 同类：双查 err/out + 结构化探针 */
        int absent = !r.truncated &&
                     win_reg_query_classify_key(r.rc, r.out, r.err, key) == -1;
        if (!absent)
            win_reg_error_note(key, name, r.truncated ? "输出截断" : "ACL/超时/采集失败");
        eng_result_free(&r);
        return absent ? 1 : -1;
    }
    int rc = win_a_parse_reg_value(r.out, name, type_out, tsz,
                                   data_out, dsz) == 0 ? 0 : 1;
    eng_result_free(&r);
    return rc;
}

/* reg query 单值取 REG_SZ/REG_EXPAND_SZ：返回 0=找到，1=值缺失，-1=失败/类型不符。 */
static int win_c_reg_query_sz(const char *key, const char *name,
                              char *data_out, size_t dsz)
{
    char type[64];
    int rc = win_c_reg_query(key, name, type, sizeof(type), data_out, dsz);
    if (rc != 0) return rc;
    if (strcasecmp(type, "REG_SZ") != 0 && strcasecmp(type, "REG_EXPAND_SZ") != 0) {
        win_reg_error_note(key, name, "类型非 REG_SZ");
        return -3; /* deep30 B-P1-4 三分类同口径 */
    }
    return 0;
}

/* reg query 单值取 DWORD：返回 0=找到（*out 已填），1=值缺失，-1=失败/类型不符。 */
static int win_c_reg_query_dword(const char *key, const char *name, long *out)
{
    char type[64], data[256];
    int rc = win_c_reg_query(key, name, type, sizeof(type), data, sizeof(data));
    if (rc != 0) return rc;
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

/* PowerShell 脚本公共首行：统一 UTF-8 输出编码，缓解非英文系统
 * 重定向后控制台编码导致的非 ASCII 路径/用户名乱码。 */
#define WIN_C_PS_PREAMBLE \
    "$OutputEncoding=[System.Text.Encoding]::UTF8;" \
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"

/* ---------- 纯文本解析器（无系统接触；供 scan 与自检共用） ---------- */

int win_c_parse_reg_sz(const char *text, const char *name,
                       char *out, size_t outsz)
{
    if (!text || !name || !out || outsz == 0) return -1;
    out[0] = '\0';
    char type[64];
    if (win_a_parse_reg_value(text, name, type, sizeof(type),
                              out, outsz) != 0)
        return -1;
    if (strcasecmp(type, "REG_SZ") != 0 &&
        strcasecmp(type, "REG_EXPAND_SZ") != 0)
        return -1;
    return 0;
}

int win_c_parse_netsh_proxy(const char *text,
                            char *server_out, size_t server_sz,
                            char *bypass_out, size_t bypass_sz)
{
    if (server_out && server_sz > 0) server_out[0] = '\0';
    if (bypass_out && bypass_sz > 0) bypass_out[0] = '\0';
    if (!text) return -1;
    int n = 0, rc = -1;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (find_ci(p, "Direct access (no proxy server)") != NULL) { rc = 0; break; }
        if (strncasecmp(p, "Proxy Server(s)", 15) == 0) {
            const char *colon = strchr(p, ':');
            if (colon) {
                const char *v = colon + 1;
                while (*v == ' ' || *v == '\t') v++;
                size_t len = strlen(v);
                while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t' || v[len - 1] == '\r')) len--;
                if (server_out && server_sz > 0) {
                    if (len >= server_sz) len = server_sz - 1;
                    memcpy(server_out, v, len);
                    server_out[len] = '\0';
                }
                rc = 1;
            }
        } else if (strncasecmp(p, "Bypass List", 11) == 0) {
            const char *colon = strchr(p, ':');
            if (colon && bypass_out && bypass_sz > 0) {
                const char *v = colon + 1;
                while (*v == ' ' || *v == '\t') v++;
                size_t len = strlen(v);
                while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t' || v[len - 1] == '\r')) len--;
                if (len >= bypass_sz) len = bypass_sz - 1;
                memcpy(bypass_out, v, len);
                bypass_out[len] = '\0';
            }
        }
    }
    free_lines(lines, n);
    return rc;
}

int win_c_parse_dns_servers(const char *text, char ***ips_out)
{
    if (ips_out) *ips_out = NULL;
    if (!text) return 0;
    struct strvec sv = {0};
    int n = 0;
    char **lines = split_lines(text, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (strncasecmp(t, "DNS=", 4) != 0) continue;
        const char *v = t + 4;
        size_t len = strlen(v);
        while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t')) len--;
        if (len == 0) continue;
        sv_push(&sv, xstrndup(v, len));
    }
    free_lines(lines, n);
    if (ips_out) *ips_out = sv.v;
    else sv_free(&sv);
    return (int)sv.n;
}

/* 首 token 是否像 IP 字面量（v4 数字加点；v6 十六进制加冒号）。 */
static int ip_like(const char *s)
{
    if (!s || !*s) return 0;
    if (strchr(s, ':')) {
        for (const char *p = s; *p; p++)
            if (!(isxdigit((unsigned char)*p) || *p == ':' || *p == '.')) return 0;
        return 1;
    }
    for (const char *p = s; *p; p++)
        if (!(isdigit((unsigned char)*p) || *p == '.')) return 0;
    return strchr(s, '.') != NULL;
}

int win_c_parse_hosts_rows(const char *text, struct win_c_hosts_row **rows_out,
                           int *n_out)
{
    if (rows_out) *rows_out = NULL;
    if (n_out) *n_out = 0;
    if (!text) return 0;
    struct win_c_hosts_row *rows = NULL;
    int n = 0, cap = 0;
    int nl = 0;
    char **lines = split_lines(text, &nl);
    for (int i = 0; i < nl; i++) {
        char *t = trim(lines[i]);
        /* 行内 '#' 后为注释，先截断再解析（劫持行常带注释伪装）。 */
        char *hash = strchr(t, '#');
        if (hash) *hash = '\0';
        t = trim(t);
        if (!*t) continue;
        /* 首 token 为 IP，其余 token 为主机名。 */
        char *sp = t;
        while (*sp && *sp != ' ' && *sp != '\t') sp++;
        if (sp == t) continue;
        char *ip = xstrndup(t, (size_t)(sp - t));
        if (!ip_like(ip)) { free(ip); continue; }
        const char *rest = sp;
        while (*rest) {
            while (*rest == ' ' || *rest == '\t') rest++;
            if (!*rest) break;
            const char *e = rest;
            while (*e && *e != ' ' && *e != '\t') e++;
            if (n >= cap) {
                cap = cap ? cap * 2 : 8;
                struct win_c_hosts_row *nr =
                    realloc(rows, (size_t)cap * sizeof(*rows));
                if (!nr) {
                    free(ip);
                    win_c_free_hosts_rows(rows, n);
                    free_lines(lines, nl);
                    if (rows_out) *rows_out = NULL;
                    if (n_out) *n_out = 0;
                    return 0;
                }
                rows = nr;
            }
            rows[n].ip = xstrdup(ip);
            rows[n].host = xstrndup(rest, (size_t)(e - rest));
            rows[n].line = xstrdup(t);
            n++;
            rest = e;
        }
        free(ip);
    }
    free_lines(lines, nl);
    if (rows_out) *rows_out = rows;
    else win_c_free_hosts_rows(rows, n);
    if (n_out) *n_out = n;
    return n;
}

void win_c_free_hosts_rows(struct win_c_hosts_row *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].ip);
        free(v[i].host);
        free(v[i].line);
    }
    free(v);
}

/* 代理地址段解析：去协议前缀（http:// 等），host 取到 ':' 或 '/' 为止，
 * 端口取 ':' 后数字（无端口为 -1）。seg 为单段（不含 ';'）。 */
static void parse_proxy_segment(const char *seg, struct win_c_proxy_entry *e)
{
    e->proto = xstrdup("");
    e->host = xstrdup("");
    e->port = -1;
    if (!seg) return;
    const char *p = seg;
    /* "proto=addr" 形态：协议名前缀。 */
    const char *eq = strchr(p, '=');
    if (eq && eq != p) {
        int is_proto = 1;
        for (const char *q = p; q < eq; q++)
            if (!isalpha((unsigned char)*q)) is_proto = 0;
        if (is_proto) {
            free(e->proto);
            e->proto = xstrndup(p, (size_t)(eq - p));
            p = eq + 1;
        }
    }
    /* "scheme://addr" 形态：去 scheme。 */
    const char *sl = strstr(p, "://");
    if (sl) {
        free(e->proto);
        e->proto = xstrndup(p, (size_t)(sl - p));
        p = sl + 3;
    }
    /* host：'[' 包裹的 IPv6 取到 ']'，其余取到 ':' 或 '/'。 */
    const char *hend = NULL;
    if (*p == '[') {
        const char *rb = strchr(p, ']');
        if (rb) {
            free(e->host);
            e->host = xstrndup(p + 1, (size_t)(rb - (p + 1)));
            hend = rb + 1;
        }
    }
    if (!hend) {
        hend = p;
        while (*hend && *hend != ':' && *hend != '/') hend++;
        free(e->host);
        e->host = xstrndup(p, (size_t)(hend - p));
    }
    if (*hend == ':') {
        char *end = NULL;
        long port = strtol(hend + 1, &end, 10);
        if (end != hend + 1 && port > 0 && port <= 65535) e->port = port;
    }
}

int win_c_parse_proxy_entries(const char *server,
                              struct win_c_proxy_entry **entries_out,
                              int *n_out)
{
    if (entries_out) *entries_out = NULL;
    if (n_out) *n_out = 0;
    if (!server) return 0;
    char *buf = xstrdup(server);
    char *t = trim(buf);
    if (!*t) { free(buf); return 0; }
    struct win_c_proxy_entry *ents = NULL;
    int n = 0, cap = 0;
    char *p = t;
    while (*p) {
        char *semi = strchr(p, ';');
        size_t len = semi ? (size_t)(semi - p) : strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        while (len > 0 && (*p == ' ' || *p == '\t')) { p++; len--; }
        if (len > 0) {
            if (n >= cap) {
                cap = cap ? cap * 2 : 4;
                struct win_c_proxy_entry *ne =
                    realloc(ents, (size_t)cap * sizeof(*ents));
                if (!ne) {
                    win_c_free_proxy_entries(ents, n);
                    free(buf);
                    if (entries_out) *entries_out = NULL;
                    if (n_out) *n_out = 0;
                    return 0;
                }
                ents = ne;
            }
            char *seg = xstrndup(p, len);
            parse_proxy_segment(seg, &ents[n]);
            free(seg);
            n++;
        }
        p = semi ? semi + 1 : p + len;
    }
    free(buf);
    if (entries_out) *entries_out = ents;
    else win_c_free_proxy_entries(ents, n);
    if (n_out) *n_out = n;
    return n;
}

void win_c_free_proxy_entries(struct win_c_proxy_entry *v, int n)
{
    if (!v) return;
    for (int i = 0; i < n; i++) {
        free(v[i].proto);
        free(v[i].host);
    }
    free(v);
}

/* ---------- 纯判定辅助（数据表驱动，无系统接触） ---------- */

/* dc：逐段判定——每个 proto=host:port 段都须命中白名单
 * （host / host:port / proto=host / proto=host:port 任一形态，
 * 或全文相等），一段命中不得豁免整串（http=good;https=evil）。 */
static int proxy_entry_allowed(const struct win_c_proxy_entry *e,
                               struct strvec *tv)
{
    for (size_t i = 0; i < tv->n; i++) {
        const char *tok = tv->v[i];
        if (strcasecmp(tok, e->host) == 0) return 1;
        if (e->port > 0) {
            char *hp = str_fmt("%s:%ld", e->host, e->port);
            int eq = strcasecmp(tok, hp) == 0;
            free(hp);
            if (eq) return 1;
        }
        if (e->proto[0]) {
            char *pp = str_fmt("%s=%s", e->proto, e->host);
            int eq = strcasecmp(tok, pp) == 0;
            free(pp);
            if (eq) return 1;
            if (e->port > 0) {
                char *ppp = str_fmt("%s=%s:%ld", e->proto, e->host, e->port);
                eq = strcasecmp(tok, ppp) == 0;
                free(ppp);
                if (eq) return 1;
            }
        }
    }
    return 0;
}
int win_c_proxy_allowed(const char *server, const char *allowed_csv)
{
    if (!server || !*server || !allowed_csv || !*allowed_csv) return 0;
    struct strvec tv = {0};
    csv_tokens(allowed_csv, &tv);
    for (size_t i = 0; i < tv.n; i++)
        if (strcasecmp(tv.v[i], server) == 0) {
            sv_free(&tv);
            return 1;
        }
    struct win_c_proxy_entry *ents = NULL;
    int n = 0;
    win_c_parse_proxy_entries(server, &ents, &n);
    int ok = n > 0;
    for (int j = 0; j < n; j++)
        if (!proxy_entry_allowed(&ents[j], &tv)) ok = 0;
    sv_free(&tv);
    win_c_free_proxy_entries(ents, n);
    return ok;
}

/* dc：PAC 按 scheme/host/port/path 分量判定。token 形态：
 * 全文 URL 相等；scheme://host[:port][/path] 各分量须全等
 * （token 无 path 或 path=/ 时不限 path）；host:port 须
 * host 与显式端口全等；裸 host 仅当 URL 为 http/https 且
 * 无显式非默认端口时放行。 */
struct pac_parts { char scheme[16]; char host[256]; long port; char path[512]; };
static int pac_parse(const char *url, struct pac_parts *out)
{
    memset(out, 0, sizeof(*out));
    out->port = -1;
    const char *p = url;
    const char *sep = strstr(p, "://");
    if (sep) {
        size_t sl = (size_t)(sep - p);
        if (sl == 0 || sl >= sizeof(out->scheme)) return 0;
        memcpy(out->scheme, p, sl);
        out->scheme[sl] = '\0';
        p = sep + 3;
    }
    const char *slash = strchr(p, '/');
    const char *hend = slash ? slash : p + strlen(p);
    if (slash) snprintf(out->path, sizeof(out->path), "%s", slash);
    /* host[:port]，IPv6 [..]:port */
    const char *colon = NULL;
    if (*p == '[') {
        const char *rb = strchr(p, ']');
        if (!rb || rb > hend) return 0;
        if (rb + 1 < hend && rb[1] == ':') colon = rb + 1;
        size_t hl = (size_t)(rb - p + 1);
        if (hl >= sizeof(out->host)) return 0;
        memcpy(out->host, p, hl);
        out->host[hl] = '\0';
    } else {
        for (const char *q = p; q < hend; q++)
            if (*q == ':') colon = q;
        const char *he = colon ? colon : hend;
        size_t hl = (size_t)(he - p);
        if (hl == 0 || hl >= sizeof(out->host)) return 0;
        memcpy(out->host, p, hl);
        out->host[hl] = '\0';
    }
    if (colon) {
        char *end = NULL;
        long port = strtol(colon + 1, &end, 10);
        if (end == colon + 1 || port <= 0 || port > 65535) return 0;
        out->port = port;
    }
    return out->host[0] != '\0';
}
int win_c_pac_allowed(const char *url, const char *allowed_csv)
{
    if (!url || !*url || !allowed_csv || !*allowed_csv) return 0;
    struct pac_parts up;
    if (!pac_parse(url, &up)) return 0;
    struct strvec tv = {0};
    csv_tokens(allowed_csv, &tv);
    int ok = 0;
    for (size_t i = 0; i < tv.n && !ok; i++) {
        const char *tok = tv.v[i];
        if (strcasecmp(tok, url) == 0) { ok = 1; break; }
        struct pac_parts tp;
        if (!pac_parse(tok, &tp)) continue;
        if (strcasecmp(tp.host, up.host) != 0) continue;
        if (tp.scheme[0]) {
            if (strcasecmp(tp.scheme, up.scheme) != 0) continue;
            if (tp.port != up.port) continue;
            if (tp.path[0] && strcmp(tp.path, "/") != 0 &&
                strcmp(tp.path, up.path) != 0) continue;
            ok = 1;
        } else if (tp.port > 0) {
            if (tp.port == up.port) ok = 1;
        } else {
            /* 裸 host：仅 http/https 且无显式非默认端口 */
            int defport = strcasecmp(up.scheme, "http") == 0 ? 80
                        : strcasecmp(up.scheme, "https") == 0 ? 443 : -1;
            if (defport > 0 && (up.port < 0 || up.port == defport))
                ok = 1;
        }
    }
    sv_free(&tv);
    return ok;
}

/* 安全/更新类域名观察名单：与 vendor/windows/checks.c 的
 * HOSTS_WATCHLIST 同源（被 hosts 指向任何地址都算劫持信号）。 */
static const char *const WIN_C_HOSTS_WATCHLIST[] = {
    "microsoft.com", "windowsupdate.com", "virustotal.com",
    "malwarebytes.com", "avast.com", "kaspersky.com", "mcafee.com",
    "eset.com", "bitdefender.com", "symantec.com", "norton.com",
    "sophos.com", "trendmicro.com", "avg.com", "avira.com", NULL
};

int win_c_hosts_row_hijack(const char *host)
{
    if (!host || !*host) return 0;
    for (int i = 0; WIN_C_HOSTS_WATCHLIST[i]; i++)
        /* 域名边界匹配：watchlist 项须为完整主机名或其父域后缀，
         * 防 evilgoogle.com / google.com.evil 式子串误判 */
        {
            const char *w = WIN_C_HOSTS_WATCHLIST[i];
            size_t hl = strlen(host), wl = strlen(w);
            if (hl == wl && strcasecmp(host, w) == 0) return 1;
            if (hl > wl && host[hl - wl - 1] == '.' &&
                strcasecmp(host + hl - wl, w) == 0) return 1;
        }
    return 0;
}

/* 条目 host 是否为 IP 字面量（v4/v6 均可）。 */
static int entry_host_is_ip(const char *host)
{
    return ip_like(host);
}

int win_c_proxy_hosts_linked(const char *server,
                             const struct win_c_hosts_row *rows, int n,
                             char **link_row_out)
{
    if (link_row_out) *link_row_out = NULL;
    if (!server || !*server || !rows || n <= 0) return 0;
    struct win_c_proxy_entry *ents = NULL;
    int ne = 0;
    win_c_parse_proxy_entries(server, &ents, &ne);
    int linked = 0;
    for (int j = 0; j < ne && !linked; j++) {
        const char *h = ents[j].host;
        if (!h || !*h) continue;
        for (int i = 0; i < n && !linked; i++) {
            /* (a) 代理名本身被 hosts 重定向。 */
            if (strcasecmp(rows[i].host, h) == 0) {
                linked = 1;
                if (link_row_out) *link_row_out = xstrdup(rows[i].line);
            }
            /* (b) 知名域名被重定向到代理 IP。 */
            else if (entry_host_is_ip(h) &&
                     win_c_hosts_row_hijack(rows[i].host) &&
                     strcasecmp(rows[i].ip, h) == 0) {
                linked = 1;
                if (link_row_out) *link_row_out = xstrdup(rows[i].line);
            }
        }
    }
    win_c_free_proxy_entries(ents, ne);
    return linked;
}

/* 公网知名解析器表（DNS 异常判定的豁免；未声明但知名的公网 DNS 不算异常）。 */
static const char *const WIN_C_KNOWN_RESOLVERS[] = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
    "149.112.112.112", "208.67.222.222", "208.67.220.220",
    "4.2.2.1", "4.2.2.2",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2620:fe::fe", "2620:fe::9", NULL
};

static int ipv4_octets(const char *ip, int o[4])
{
    if (!ip) return -1;
    int a, b, c, d;
    char extra;
    if (sscanf(ip, "%d.%d.%d.%d%c", &a, &b, &c, &d, &extra) != 4) return -1;
    if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255)
        return -1;
    o[0] = a; o[1] = b; o[2] = c; o[3] = d;
    return 0;
}

int win_c_dns_anomalous(const char *ip, const char *allowed_csv)
{
    if (!ip || !*ip) return 0;
    if (csv_has(allowed_csv, ip)) return 0;
    for (int i = 0; WIN_C_KNOWN_RESOLVERS[i]; i++)
        if (strcasecmp(ip, WIN_C_KNOWN_RESOLVERS[i]) == 0) return 0;
    int o[4];
    if (ipv4_octets(ip, o) == 0) {
        if (o[0] == 127) return 1;                       /* 环回 */
        if (o[0] == 10) return 1;                        /* 私网 10/8 */
        if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return 1; /* 私网 172.16/12 */
        if (o[0] == 192 && o[1] == 168) return 1;        /* 私网 192.168/16 */
        if (o[0] == 169 && o[1] == 254) return 1;        /* 链路本地 */
        return 1; /* 其余未声明公网地址：仅作联动佐证，不单独判 FAIL */
    }
    /* IPv6：环回/链路本地/唯一本地算异常；其余未声明公网地址同 v4 口径。 */
    if (strcasecmp(ip, "::1") == 0) return 1;
    if (strncasecmp(ip, "fe80:", 5) == 0) return 1;
    if (strncasecmp(ip, "fc", 2) == 0 || strncasecmp(ip, "fd", 2) == 0) return 1;
    return 1;
}

int win_c_proxy_verdict(int proxy_enabled, int proxy_allowed,
                        int hosts_linked, int dns_anomalous)
{
    (void)dns_anomalous; /* DNS 只作联动佐证，不升级等级（见文件头）。 */
    if (!proxy_enabled) return F_PASS;
    if (proxy_allowed) return F_PASS;
    if (hosts_linked) return F_FAIL;
    return F_WARN;
}

int win_c_baseline_verdict(const long *counts, int n, int *missing_out)
{
    int missing = 0;
    if (counts && n > 0) {
        for (int i = 0; i < n; i++)
            if (counts[i] < 0) missing++;
    }
    if (missing_out) *missing_out = missing;
    return missing > 0 ? F_WARN : F_PASS;
}

/* ---------- 场景基线键表 ---------- */

const char *const win_c_baseline_keys[] = {
    "authorized_users",
    "admins",
    "required_services",
    "required_software",
    "required_shares",
    "rdp_requirement",
    "prohibited_items",
};
const int win_c_baseline_keys_n =
    (int)(sizeof(win_c_baseline_keys) / sizeof(win_c_baseline_keys[0]));

/* 白名单清单：EV checks.<check_id>.expected_values.<key> 优先，
 * 其次 [section] <key>，最后 [scenario] <key>。返回 malloc'd
 * 逗号串（调用方释放），未声明时返回 NULL。 */
static char *win_c_allowed_list(const char *check_id, const char *key,
                                const char *section)
{
    if (!check_id || !*check_id || !key || !*key) return NULL;
    /* deep23 收尾残余 2：[scenario] 优先于 EV/配置段；
     * deep27 B-P1-5：来源可信才认，空声明=显式空不回落 */
    if (win_scenario_key_present_trusted(key)) {
        const char *sraw = cfg_get("scenario", key);
        if (!sraw || !*sraw) return NULL;
        struct strvec stv = {0};
        csv_tokens(sraw, &stv);
        if (stv.n == 0) { sv_free(&stv); return NULL; }
        struct sbuf ssb;
        sb_init(&ssb);
        for (size_t i = 0; i < stv.n; i++) {
            if (i) sb_add(&ssb, ",");
            sb_add(&ssb, stv.v[i]);
        }
        sv_free(&stv);
        return ssb.buf ? ssb.buf : NULL;
    }
    const char *raw = NULL;
    if (!raw || !*raw) {
        const char *ev = profile_expected_value(check_id, key);
        if (ev && *ev) return xstrdup(ev);
        if (section && *section) raw = cfg_get(section, key);
    }
    if (!raw || !*raw) return NULL;
    struct strvec tv = {0};
    csv_tokens(raw, &tv);
    if (tv.n == 0) { sv_free(&tv); return NULL; }
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < tv.n; i++) {
        if (i) sb_add(&sb, ",");
        /* deep48 A-P1-3 same rejoin quoting as win_a */
        int need_q = strchr(tv.v[i], ',') != NULL;
        if (need_q) sb_add(&sb, "\"");
        sb_add(&sb, tv.v[i]);
        if (need_q) sb_add(&sb, "\"");
    }
    sv_free(&tv);
    return sb.buf ? sb.buf : NULL;
}

/* ================= 1. win_scenario_baseline 场景基线齐备性汇总 =================
 * 设计 §3.7：汇总授权用户、组、必需服务/软件/共享/RDP 要求，
 * 缺失时 INFO/TIP，绝不 FAIL、不修。只读：fix 恒返回 2。 */
static int scan_win_scenario_baseline(struct findings *out)
{
    if (!win_c_is_windows()) {
        win_c_unsupported(out, "场景基线汇总");
        return 0;
    }
    long counts[16];
    int nkeys = win_c_baseline_keys_n;
    if (nkeys > 16) nkeys = 16;
    for (int i = 0; i < nkeys; i++) {
        char *list = win_a_scenario_list("win_scenario_baseline",
                                         win_c_baseline_keys[i]);
        if (list) {
            struct strvec tv = {0};
            csv_tokens(list, &tv);
            counts[i] = (long)tv.n;
            sv_free(&tv);
            free(list);
            findings_add(out, F_PASS, "已声明：%s（%ld 项）",
                         win_c_baseline_keys[i], counts[i]);
        } else {
            counts[i] = -1;
            findings_add(out, F_WARN,
                         "TIP：未声明 %s，场景相关基线无法判定——"
                         "请在 [scenario] 中声明或人工确认",
                         win_c_baseline_keys[i]);
        }
    }
    {
        /* deep25 B-P1-9：cp_destructive 画像预开旁路 baked
         * destructive=false，醒目明示（可逆/场景驱动类 fix
         * 已放行，真删除仍须 destructive+确认）。 */
        const char *cpd = profile_expected_value(
            "win_scenario_baseline", "cp_destructive");
        int b;
        if (cpd && ccs_parse_bool(cpd, &b) && b)
            findings_add(out, F_WARN,
                         "cp_destructive=true（画像预开）：已旁路 baked "
                         "destructive=false，可逆/场景驱动类 fix 放行；"
                         "真删除类仍须 destructive+逐项确认");
    }
    int missing = 0;
    int v = win_c_baseline_verdict(counts, nkeys, &missing);
    if (v == F_WARN && missing == nkeys)
        findings_add(out, F_WARN,
                     "TIP：未提供任何场景输入，本次仅执行通用安全基线");
    /* deep22 P2-5：Linux 专用 scenario 键在 Windows 无消费方，
     * 与 Linux 基线 deep21 口径对称逐键 WARN 明示（allowed_paths/
     * allowed_hosts/allowed_shares 在 Windows 只读 EV/配置段、
     * 不读 [scenario] 同名键）。纯 findings 文案，无真机验证。 */
    {
        static const char *const linux_only_keys[] = {
            "required_group_members", "required_groups",
            "root_authorized_keys",
            /* deep30 B-P1-3：operator_user 在 Windows 有 HKCU
             * 归属消费方，不再列无消费键（旧口径诱导删声明） */
            "reset_last_change", "reset_last_change_users",
            "allow_network", "external_mail", "mail_server",
            "remote_access", "media_exempt_paths", NULL
        };
        for (int i = 0; linux_only_keys[i]; i++) {
            int n = 0;
            char **list = cfg_get_list("scenario", linux_only_keys[i], &n);
            if (list && n > 0)
                findings_add(out, F_WARN,
                             "已声明 %s（%d 项）但 Windows 本平台无消费方，"
                             "此声明在 Server/Win11 不生效（Linux 键或只读 "
                             "EV/配置段），请勿据此以为已覆盖",
                             linux_only_keys[i], n);
            cfg_free_list(list, n);
        }
    }
    /* deep30 B-P1-3：已声明账户面未声明 operator_user 时
     * HKCU 归属未知（提权账户≠场景用户时判定作用于错误
     * hive），明示补声明。 */
    if ((win_scenario_key_present_trusted("authorized_users") ||
         win_scenario_key_present_trusted("admins")) &&
        !win_scenario_key_present_trusted("operator_user"))
        findings_add(out, F_WARN,
                     "scenario 未声明 operator_user：HKCU 面（Run/代理/"
                     "锁屏/UserChoice/CIS 19.x）归属按运行令牌用户判定，"
                     "提权账户≠场景用户时会作用于错误 hive；请在 "
                     "scenario 声明 operator_user = 场景用户"
                     "（DOMAIN\\user 或 user@domain）");
    /* deep24 P1-3：weak_password_users 在 Win11 旧口径无消费
     * 方静默无效。逐人 MANUAL 明示（Server DC 面另有
     * scan_dc_weak_manual 同口径）；fix 不自动写口令。 */
    {
        int n = 0;
        char **list = win_scenario_key_present_trusted("weak_password_users") ? cfg_get_list("scenario", "weak_password_users", &n) : NULL; /* deep27 B-P1-3 */
        for (int i = 0; i < n; i++)
            findings_add(out, F_MANUAL,
                         "MANUAL 清单：弱密码用户 %s 须人工改密"
                         "（net user %s * 设置强口令，域账户在 DC 上改），"
                         "改完从 weak_password_users 移除后复扫；"
                         "工具不自动写口令", list[i], list[i]);
        cfg_free_list(list, n);
    }
    /* deep12 建议1：AK 手工项清单化——工具不判定、须人工完成的
     * 计分面集中明示，避免误以为全绿即满分。 */
    findings_add(out, F_PASS,
                 "INFO：AK 手工项清单（工具不判定，须人工核查）："
                 "#1/#2/#3 取证答题、#5/#8 密码本身（长度/复杂度策略外）、"
                 "#9/#10 自定义组与成员、#26 Notepad++ 版本、"
                 "Chrome/Notepad++ 默认安装位置 penalty；"
                 "密码历史目标 24 与最小长度 14 严于 AK（5/8），"
                 "相关 FAIL 为加固口径、非 AK 未达标");
    return 0;
}

static int fix_win_scenario_baseline(struct txn *t)
{
    (void)t;
    /* 只读项：场景输入需人工在 [scenario] 中声明，无自动修复动作，返回 2 */
    return 2;
}

/* ================= 2. win_proxy_hosts_policy 代理 + hosts 与 DNS 联动 ================= */

#define WIN_C_REG_IE_USER \
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
#define WIN_C_REG_IE_MACHINE \
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
/* hosts 路径由 win_verified_system_root 拼（deep10 D-37，不硬编码 C 盘） */

struct win_c_proxy_state {
    /* IE HKCU/HKLM：enabled 1=启用，0=禁用/未设置，-1=查询失败 */
    int hkcu_enabled, hklm_enabled;
    int hkcu_failed, hklm_failed; /* 任一 reg 查询失败 */
    char *hkcu_server, *hkcu_pac;
    char *hklm_server, *hklm_pac;
    /* WinHTTP：set 1=已设代理，0=直接连接，-1=无法判定 */
    int winhttp_set;
    char *winhttp_server;
    char *winhttp_bypass;
    /* hosts：ok 1=读到，0=无法读取（联动无法核实） */
    struct win_c_hosts_row *hosts;
    int n_hosts;
    int hosts_ok;
    /* DNS：ok 1=采集到，0=无法采集（仅佐证缺失，不降级） */
    char **dns;
    int n_dns;
    int dns_ok;
};

static void free_proxy_state(struct win_c_proxy_state *st)
{
    if (!st) return;
    free(st->hkcu_server); free(st->hkcu_pac);
    free(st->hklm_server); free(st->hklm_pac);
    free(st->winhttp_server); free(st->winhttp_bypass);
    win_c_free_hosts_rows(st->hosts, st->n_hosts);
    if (st->dns) {
        for (int i = 0; i < st->n_dns; i++) free(st->dns[i]);
        free(st->dns);
    }
    memset(st, 0, sizeof(*st));
}

/* 采集 IE/WinHTTP/hosts/DNS 四面状态。始终返回 0（各面失败只记标志，
 * 由 scan/fix 按面诚实降级，不整体失败）。 */
static int collect_proxy_state(struct win_c_proxy_state *st)
{
    memset(st, 0, sizeof(*st));
    st->hkcu_enabled = 0; st->hklm_enabled = 0;
    st->winhttp_set = -1;
    st->hosts_ok = 0; st->dns_ok = 0;

    /* IE HKCU */
    long en = 0;
    int rc = win_c_reg_query_dword(WIN_C_REG_IE_USER, "ProxyEnable", &en);
    if (rc == 0) st->hkcu_enabled = (en != 0);
    else if (rc == 1) st->hkcu_enabled = 0;
    else { st->hkcu_enabled = -1; st->hkcu_failed = 1; }
    char buf[1024];
    rc = win_c_reg_query_sz(WIN_C_REG_IE_USER, "ProxyServer", buf, sizeof(buf));
    if (rc == 0 && buf[0]) st->hkcu_server = xstrdup(buf);
    else if (rc < 0) st->hkcu_failed = 1;
    rc = win_c_reg_query_sz(WIN_C_REG_IE_USER, "AutoConfigURL", buf, sizeof(buf));
    if (rc == 0 && buf[0]) st->hkcu_pac = xstrdup(buf);
    else if (rc < 0) st->hkcu_failed = 1;

    /* IE HKLM */
    rc = win_c_reg_query_dword(WIN_C_REG_IE_MACHINE, "ProxyEnable", &en);
    if (rc == 0) st->hklm_enabled = (en != 0);
    else if (rc == 1) st->hklm_enabled = 0;
    else { st->hklm_enabled = -1; st->hklm_failed = 1; }
    rc = win_c_reg_query_sz(WIN_C_REG_IE_MACHINE, "ProxyServer", buf, sizeof(buf));
    if (rc == 0 && buf[0]) st->hklm_server = xstrdup(buf);
    else if (rc < 0) st->hklm_failed = 1;
    rc = win_c_reg_query_sz(WIN_C_REG_IE_MACHINE, "AutoConfigURL", buf, sizeof(buf));
    if (rc == 0 && buf[0]) st->hklm_pac = xstrdup(buf);
    else if (rc < 0) st->hklm_failed = 1;

    /* WinHTTP（netsh 结构化输出） */
    const char *nav[5];
    nav[0] = "netsh.exe"; nav[1] = "winhttp"; nav[2] = "show"; nav[3] = "proxy";
    nav[4] = NULL;
    EngResult nr = run_av(nav);
    if (nr.rc == 0 && nr.out && !nr.truncated) {
        char server[1024], bypass[1024];
        int pr = win_c_parse_netsh_proxy(nr.out, server, sizeof(server),
                                         bypass, sizeof(bypass));
        if (pr == 1) {
            st->winhttp_set = 1;
            if (server[0]) st->winhttp_server = xstrdup(server);
            if (bypass[0]) st->winhttp_bypass = xstrdup(bypass);
        } else if (pr == 0) {
            st->winhttp_set = 0;
        } else {
            st->winhttp_set = -1;
        }
    }
    eng_result_free(&nr);

    /* hosts 直读（只读采集；本项绝不写 hosts）。系统根取经校验值，
     * 不可用时 hosts_ok=0 诚实降级，不猜 C:\\Windows。 */
    char *hpath = NULL;
#ifdef _WIN32
    {
        char root[512];
        if (win_verified_system_root(root, sizeof(root)) == 0) {
            char *full = str_fmt("%s\\System32\\drivers\\etc\\hosts", root);
            hpath = rp_alloc(full);
            free(full);
        }
    }
#else
    hpath = rp_alloc("C:\\Windows\\System32\\drivers\\etc\\hosts");
#endif
    char *content = NULL;
    if (hpath && eng_read(hpath, &content, NULL) == 0 && content) {
        st->n_hosts = win_c_parse_hosts_rows(content, &st->hosts, &st->n_hosts);
        st->hosts_ok = 1;
        free(content);
    }
    free(hpath);

    /* DNS 服务器（PS 结构化输出；失败只记标志，不降级整项）。 */
    EngResult dr = run_ps_static(
        WIN_C_PS_PREAMBLE
        "Get-DnsClientServerAddress -AddressFamily IPv4 "
        "-ErrorAction SilentlyContinue|"
        "ForEach-Object{foreach($a in $_.ServerAddresses){'DNS='+$a}}");
    if (dr.rc == 0 && dr.out && !dr.truncated) {
        st->n_dns = win_c_parse_dns_servers(dr.out, &st->dns);
        st->dns_ok = 1;
    }
    eng_result_free(&dr);
    return 0;
}

/* 对一个观测到的代理值做联动评估：白名单 → 联动行 → DNS 佐证。
 * 返回 F_PASS/F_WARN/F_FAIL；link_row_out 收联动 hosts 行文本
 *（malloc'd，可为 NULL），dns_bad_out 收首个异常 DNS（malloc'd，可为 NULL）。
 * value 为 NULL/空时返回 F_PASS（未设置，无判定对象）。 */
static int assess_proxy_value(const char *value, int is_pac,
                              const char *allowed_csv,
                              const struct win_c_hosts_row *hosts, int n_hosts,
                              char **dns, int n_dns,
                              const char *dns_allowed_csv,
                              char **link_row_out, char **dns_bad_out)
{
    if (link_row_out) *link_row_out = NULL;
    if (dns_bad_out) *dns_bad_out = NULL;
    if (!value || !*value) return F_PASS;
    int allowed = is_pac ? win_c_pac_allowed(value, allowed_csv)
                         : win_c_proxy_allowed(value, allowed_csv);
    if (allowed) return F_PASS;
    int linked = win_c_proxy_hosts_linked(value, hosts, n_hosts, link_row_out);
    const char *bad = NULL;
    for (int i = 0; i < n_dns; i++) {
        if (win_c_dns_anomalous(dns[i], dns_allowed_csv)) { bad = dns[i]; break; }
    }
    if (bad && dns_bad_out) *dns_bad_out = xstrdup(bad);
    return win_c_proxy_verdict(1, 0, linked, bad != NULL);
}

/* 单个代理值的 finding 文案（scan 与 fix 共用判定，不含排队）。 */
static void report_proxy_value(struct findings *out, const char *where,
                               const char *value, int is_pac,
                               const char *allowed_csv,
                               const struct win_c_hosts_row *hosts, int n_hosts,
                               int hosts_ok,
                               char **dns, int n_dns,
                               const char *dns_allowed_csv)
{
    char *link = NULL, *dns_bad = NULL;
    int v = assess_proxy_value(value, is_pac, allowed_csv,
                               hosts, n_hosts, dns, n_dns, dns_allowed_csv,
                               &link, &dns_bad);
    if (v == F_PASS) {
        if (value && *value)
            findings_add(out, F_PASS, "场景代理（已声明，不处理）：%s %s",
                         where, value);
    } else if (v == F_FAIL) {
        findings_add(out, F_FAIL,
                     "代理+hosts 联动劫持：%s 代理 %s 与 hosts 行“%s”关联"
                     "%s%s",
                     where, value, link ? link : "?",
                     dns_bad ? "；DNS " : "", dns_bad ? dns_bad : "");
        if (dns_bad)
            findings_add(out, F_WARN,
                         "联动佐证：DNS 服务器 %s 同时异常（未声明）", dns_bad);
    } else {
        findings_add(out, F_WARN,
                     "未声明的代理：%s %s，请人工确认是否为场景代理%s%s%s",
                     where, value,
                     hosts_ok ? "" : "（hosts 文件无法读取，联动未核实）",
                     dns_bad ? "；DNS " : "", dns_bad ? dns_bad : "");
        if (dns_bad)
            findings_add(out, F_WARN,
                         "联动佐证：DNS 服务器 %s 同时异常（未声明），"
                         "疑似 proxy+DNS 联动劫持，请人工确认", dns_bad);
    }
    free(link);
    free(dns_bad);
}

static int scan_win_proxy_hosts_policy(struct findings *out)
{
    if (!win_c_is_windows()) {
        win_c_unsupported(out, "代理/hosts/DNS 联动审计");
        return 0;
    }
    char *allowed_proxies = win_c_allowed_list("win_proxy_hosts_policy",
                                               "allowed_proxies",
                                               "windows.proxy");
    char *allowed_dns = win_c_allowed_list("win_proxy_hosts_policy",
                                           "allowed_dns_servers",
                                           "windows.network");
    struct win_c_proxy_state st;
    collect_proxy_state(&st);
    int any_proxy = 0;
    /* deep29 B-P1-4：IE(HKCU) 代理归属运行账户 */
    {
        char cur[128], op[128];
        if (win_hkcu_operator_mismatch(cur, sizeof(cur), op, sizeof(op)))
            findings_add(out, F_WARN,
                "HKCU 归属不一致：IE(HKCU) 代理读的是运行账户 %s 的 "
                "hive ≠ operator_user %s，场景用户代理面未覆盖（MANUAL）",
                cur, op);
    }

    if (st.hkcu_failed)
        findings_add(out, F_WARN,
                     "IE(HKCU) 代理配置无法读取（reg.exe 查询失败），请人工确认");
    if (st.hklm_failed)
        findings_add(out, F_WARN,
                     "IE(HKLM) 代理配置无法读取（reg.exe 查询失败），请人工确认");

    if (st.hkcu_enabled == 1 && st.hkcu_server && *st.hkcu_server) {
        any_proxy = 1;
        report_proxy_value(out, "IE(HKCU)", st.hkcu_server, 0,
                           allowed_proxies, st.hosts, st.n_hosts, st.hosts_ok,
                           st.dns, st.n_dns, allowed_dns);
    }
    if (st.hkcu_pac && *st.hkcu_pac) {
        any_proxy = 1;
        report_proxy_value(out, "IE(HKCU) PAC", st.hkcu_pac, 1,
                           allowed_proxies, st.hosts, st.n_hosts, st.hosts_ok,
                           st.dns, st.n_dns, allowed_dns);
    }
    if (st.hklm_enabled == 1 && st.hklm_server && *st.hklm_server) {
        any_proxy = 1;
        report_proxy_value(out, "IE(HKLM)", st.hklm_server, 0,
                           allowed_proxies, st.hosts, st.n_hosts, st.hosts_ok,
                           st.dns, st.n_dns, allowed_dns);
    }
    if (st.hklm_pac && *st.hklm_pac) {
        any_proxy = 1;
        report_proxy_value(out, "IE(HKLM) PAC", st.hklm_pac, 1,
                           allowed_proxies, st.hosts, st.n_hosts, st.hosts_ok,
                           st.dns, st.n_dns, allowed_dns);
    }
    if (st.winhttp_set == 1 && st.winhttp_server && *st.winhttp_server) {
        any_proxy = 1;
        report_proxy_value(out, "WinHTTP", st.winhttp_server, 0,
                           allowed_proxies, st.hosts, st.n_hosts, st.hosts_ok,
                           st.dns, st.n_dns, allowed_dns);
    } else if (st.winhttp_set == -1) {
        findings_add(out, F_WARN,
                     "WinHTTP 代理状态无法判定（netsh 查询失败或输出无法解析），"
                     "请人工确认");
    }
    if (!any_proxy)
        findings_add(out, F_PASS,
                     "IE 与 WinHTTP 均未启用代理（直接连接），无代理劫持面");
    free_proxy_state(&st);
    free(allowed_proxies);
    free(allowed_dns);
    return 0;
}

/* 只修联动确认（FAIL 级）的代理值：IE 置 ProxyEnable=0 并删对应
 * ProxyServer/AutoConfigURL，WinHTTP 行 netsh winhttp reset proxy。
 * 场景声明的代理绝不动；WARN 级未声明代理不自动修；hosts 文件绝不写。 */
static int fix_win_proxy_hosts_policy(struct txn *t)
{
    if (!win_c_is_windows()) return 2;
    char *allowed_proxies = win_c_allowed_list("win_proxy_hosts_policy",
                                               "allowed_proxies",
                                               "windows.proxy");
    char *allowed_dns = win_c_allowed_list("win_proxy_hosts_policy",
                                           "allowed_dns_servers",
                                           "windows.network");
    struct win_c_proxy_state st;
    collect_proxy_state(&st);
    int queued = 0;
    /* deep29 B-P1-4：mismatch 时不写 HKCU 代理（管理员 hive） */
    char cur_u[128], op_u[128];
    int hkcu_mismatch = win_hkcu_operator_mismatch(
        cur_u, sizeof(cur_u), op_u, sizeof(op_u));
    if (hkcu_mismatch &&
        ((st.hkcu_enabled == 1 && st.hkcu_server) || st.hkcu_pac)) {
        char msg[768];
        snprintf(msg, sizeof(msg),
                 "partial: IE(HKCU) 代理未处理（运行账户 %s ≠ "
                 "operator_user %s）；请以场景用户身份重跑",
                 cur_u, op_u);
        ccs_fix_skip_reason_set(msg);
    }

    /* IE HKCU：只对联动确认的 Server/PAC 分别处理。 */
    if (!hkcu_mismatch && st.hkcu_enabled == 1 && st.hkcu_server && *st.hkcu_server) {
        char *link = NULL;
        int v = assess_proxy_value(st.hkcu_server, 0, allowed_proxies,
                                   st.hosts, st.n_hosts,
                                   st.dns, st.n_dns, allowed_dns,
                                   &link, NULL);
        if (v == F_FAIL) {
            q_reg_dword(t, WIN_C_REG_IE_USER, "ProxyEnable", 0);
            q_reg_del(t, WIN_C_REG_IE_USER, "ProxyServer");
            queued = 1;
        }
        free(link);
    }
    if (!hkcu_mismatch && st.hkcu_pac && *st.hkcu_pac) {
        char *link = NULL;
        int v = assess_proxy_value(st.hkcu_pac, 1, allowed_proxies,
                                   st.hosts, st.n_hosts,
                                   st.dns, st.n_dns, allowed_dns,
                                   &link, NULL);
        if (v == F_FAIL) {
            q_reg_del(t, WIN_C_REG_IE_USER, "AutoConfigURL");
            /* keep declared manual proxy: only clear enable
             * when no manual server remains */
            if (st.hkcu_enabled == 1 &&
                !(st.hkcu_server && *st.hkcu_server))
                q_reg_dword(t, WIN_C_REG_IE_USER, "ProxyEnable", 0);
            queued = 1;
        }
        free(link);
    }
    /* IE HKLM：同 HKCU。 */
    if (st.hklm_enabled == 1 && st.hklm_server && *st.hklm_server) {
        char *link = NULL;
        int v = assess_proxy_value(st.hklm_server, 0, allowed_proxies,
                                   st.hosts, st.n_hosts,
                                   st.dns, st.n_dns, allowed_dns,
                                   &link, NULL);
        if (v == F_FAIL) {
            q_reg_dword(t, WIN_C_REG_IE_MACHINE, "ProxyEnable", 0);
            q_reg_del(t, WIN_C_REG_IE_MACHINE, "ProxyServer");
            queued = 1;
        }
        free(link);
    }
    if (st.hklm_pac && *st.hklm_pac) {
        char *link = NULL;
        int v = assess_proxy_value(st.hklm_pac, 1, allowed_proxies,
                                   st.hosts, st.n_hosts,
                                   st.dns, st.n_dns, allowed_dns,
                                   &link, NULL);
        if (v == F_FAIL) {
            q_reg_del(t, WIN_C_REG_IE_MACHINE, "AutoConfigURL");
            if (st.hklm_enabled == 1 &&
                !(st.hklm_server && *st.hklm_server))
                q_reg_dword(t, WIN_C_REG_IE_MACHINE, "ProxyEnable", 0);
            queued = 1;
        }
        free(link);
    }
    /* WinHTTP：联动确认时整项重置（netsh 无逐值清除语义）。 */
    if (st.winhttp_set == 1 && st.winhttp_server && *st.winhttp_server) {
        char *link = NULL;
        int v = assess_proxy_value(st.winhttp_server, 0, allowed_proxies,
                                   st.hosts, st.n_hosts,
                                   st.dns, st.n_dns, allowed_dns,
                                   &link, NULL);
        if (v == F_FAIL) {
            const char *av[5];
            av[0] = "netsh.exe"; av[1] = "winhttp"; av[2] = "reset";
            av[3] = "proxy"; av[4] = NULL;
            q_argv(t, av, 1, ONFAIL_ABORT);
            queued = 1;
        }
        free(link);
    }
    free_proxy_state(&st);
    free(allowed_proxies);
    free(allowed_dns);
    return queued ? 0 : 2;
}

/* ================= 注册表（§3.7 表顺序） ================= */
const struct check_item windows_win_c_checks[] = {
    {"win_scenario_baseline",  "场景基线汇总",       "system",  RISK_LOW, scan_win_scenario_baseline,  fix_win_scenario_baseline},
    {"win_proxy_hosts_policy", "代理/hosts/DNS 联动", "network", RISK_MED, scan_win_proxy_hosts_policy, fix_win_proxy_hosts_policy},
};
const int windows_win_c_checks_count =
    (int)(sizeof(windows_win_c_checks) / sizeof(windows_win_c_checks[0]));
