/* checks_v2s.c — v2 补充设计（docs/2026-11-16-v2-supplement-design.md §4.1）增量项。
 *
 * 在 v1 完整移植（bash 59 项）与既有扩围项之上，补 §4.1 候选表里对照现有注册表
 * 仍无覆盖的主题。本文件只含这些净增项：
 *   mta_local_only          MTA 仅本地投递（postfix / exim4）
 *   login_screen_hardening  登录界面加固（隐藏用户列表 + 禁 XDMCP；lightdm / gdm3）
 *   legacy_components       遗留组件（prelink / apport / whoopsie）
 *   bluetooth_service       蓝牙服务状态（默认只报告，配置可选收敛）
 *   pam_unix_hardening      pam_unix 去 nullok、common-password 要求 use_authtok
 *   separate_partitions     独立分区存在性（D 类：仅报告，不做修复）
 *   duplicate_ids           重复 GID/用户名/组名（D 类：仅报告；重复 UID 在 accounts_hygiene）
 * 另有两处对既有项的增量在原文件内完成：sysctl 基线（checks.c，protected_* /
 * ptrace_scope / dmesg_restrict / kptr_restrict，支持 ">=N" 与 "?" 可选写法）、
 * dangerous_modules 默认清单补 firewire-core/atm/can（checks_v1.c）。
 *
 * 通则沿用：scan 只读；fix 只排队；文件改动走 FS_* 动词（整文件内容在排队期由 C 文本
 * 变换产生再 FS_WRITE，不用 sed/awk）；动态值一律 argv 步骤；路径经 RP()，
 * 沙箱根只在 selftest 内生效。 */
#include "checks.h"
#include "../../config.h"
#include "../../core/facts.h"
#include "../../core/profile.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../util.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

/* ---------- 通用辅助（本 TU 副本，与 checks.c/checks_v1.c 同口径） ---------- */
static const char *RP(const char *abs)
{
    static char bufs[4][PATH_MAX];
    static unsigned idx = 0;
    const char *root = ccs_audit_root();
    if (!root || !*root) return abs;
    idx = (idx + 1) % 4;
    snprintf(bufs[idx], sizeof(bufs[idx]), "%s%s", root, abs);
    return bufs[idx];
}

static int in_sandbox(void)
{
    const char *r = ccs_audit_root();
    return r && *r;
}

/* 逐行切分；行尾 \r 一律剥离（2026-12-12m V3：CRLF 文件的空行须被
 * 识别为段分隔，值尾不得残留 \r；与 Windows 侧 split_lines 同口径）。
 * 注意：以 split_lines 重组整文件写回的 fix 会把 CRLF 归一为 LF，
 * undo 靠事务快照逐字节还原原文件，不受影响。 */
static char **split_lines(const char *content, int *n_out)
{
    struct strvec sv = {0};
    const char *p = content;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 0 && p[len - 1] == '\r') len--;
        sv_push(&sv, xstrndup(p, len));
        if (!nl) break;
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

static const char *skip_sp(const char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r') s++; /* V3：\r 视为空白 */
    return s;
}

static int line_is_data(const char *line)
{
    const char *p = skip_sp(line);
    return *p != '\0' && *p != '#';
}

static int read_text(const char *abs, char **out)
{
    return eng_read(RP(abs), out, NULL);
}

/* 包是否已安装。沙箱下把 dpkg 管理目录指到夹具（<root>/var/lib/dpkg），避免宿主状态渗入。 */
static int pkg_installed(const char *name)
{
    return ccs_pkg_installed(name); /* deep16 速度：统一 dpkg 缓存 */
}

/* "key = value" / "key=value" 行取值（去首尾空白）；key 须在行首（允许前导空白）。 */
static int kv_line_value(const char *line, const char *key, char *val, size_t vsz)
{
    const char *p = skip_sp(line);
    size_t kl = strlen(key);
    if (strncmp(p, key, kl) != 0) return 0;
    p += kl;
    p = skip_sp(p);
    if (*p != '=') return 0;
    p = skip_sp(p + 1);
    snprintf(val, vsz, "%s", p);
    char *e = val + strlen(val);
    while (e > val && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = '\0';
    return 1;
}

/* ---------- INI 小工具：读/改指定 section 下的键（排队期 C 文本变换） ---------- */
static int ini_section_header(const char *line, char *name, size_t nsz)
{
    const char *p = skip_sp(line);
    if (*p != '[') return 0;
    const char *e = strchr(p, ']');
    if (!e) return 0;
    size_t l = (size_t)(e - p - 1);
    if (l >= nsz) l = nsz - 1;
    memcpy(name, p + 1, l);
    name[l] = '\0';
    return 1;
}

/* 在 content 的 [section] 下取 key 的值（最后一次出现为准）；找到返回 1。 */
static int ini_get(const char *content, const char *section, const char *key, char *val, size_t vsz)
{
    int n = 0, found = 0, in = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        char sec[128];
        if (ini_section_header(lines[i], sec, sizeof(sec))) { in = strcasecmp(sec, section) == 0; continue; }
        if (!in || !line_is_data(lines[i])) continue;
        if (kv_line_value(lines[i], key, val, vsz)) found = 1;
    }
    free_lines(lines, n);
    return found;
}

/* 返回新内容：把 [section] 下 key 设为 value；键已存在则替换其行，section 存在无键则
 * 插入到该 section 末尾，section 不存在则文件末尾追加整节。调用方 free。 */
static char *ini_set(const char *content, const char *section, const char *key, const char *value)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb;
    sb_init(&sb);
    int in = 0, done = 0, seen_section = 0, insert_at = -1;
    for (int i = 0; i < n; i++) {
        char sec[128];
        if (ini_section_header(lines[i], sec, sizeof(sec))) {
            if (in && insert_at < 0) insert_at = i;       /* 离开目标 section 前的位置 */
            in = strcasecmp(sec, section) == 0;
            if (in) seen_section = 1;
        } else if (in && line_is_data(lines[i])) {
            char tmp[256];
            if (kv_line_value(lines[i], key, tmp, sizeof(tmp))) {
                /* 保留原行前导缩进之外一律重写成 key=value */
                lines[i] = (free(lines[i]), str_fmt("%s=%s", key, value));
                done = 1;
            }
        }
    }
    if (in && insert_at < 0) insert_at = n;               /* 目标 section 是最后一节 */
    for (int i = 0; i < n; i++) {
        if (!done && seen_section && i == insert_at) sb_addf(&sb, "%s=%s\n", key, value);
        sb_addf(&sb, "%s\n", lines[i]);
    }
    if (!done && seen_section && insert_at == n) sb_addf(&sb, "%s=%s\n", key, value);
    if (!seen_section) sb_addf(&sb, "\n[%s]\n%s=%s\n", section, key, value);
    free_lines(lines, n);
    char *res = xstrdup(sb.buf ? sb.buf : "");
    sb_free(&sb);
    return res;
}

/* ================= 1. mta_local_only MTA 仅本地投递 =================
 * CIS：postfix inet_interfaces 须为 loopback-only 或仅回环地址；exim4
 * dc_local_interfaces 须仅回环。确需对外收信的邮件服务器经
 * [linux.mta] allow_network = true 显式豁免（scan 报 PASS 并注明，fix 不动）。 */
static int tok_is_loopback(const char *t)
{
    return strcmp(t, "loopback-only") == 0 || strcmp(t, "localhost") == 0 ||
           strcmp(t, "127.0.0.1") == 0 || strcmp(t, "::1") == 0 || strcmp(t, "[::1]") == 0 ||
           strcmp(t, "::ffff:127.0.0.1") == 0;
}

/* 值里的分隔符（空白/逗号/分号/引号）拆开后，每个 token 都必须是回环；空值=全部接口。 */
static int value_all_loopback(const char *v)
{
    char *c = xstrdup(v);
    int ntok = 0, bad = 0;
    for (char *p = c; *p; p++)
        if (*p == ',' || *p == ';' || *p == '\'' || *p == '"' || *p == '\t') *p = ' ';
    char *save = NULL;
    for (char *tok = strtok_r(c, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
        ntok++;
        if (!tok_is_loopback(tok)) bad = 1;
    }
    free(c);
    return ntok > 0 && !bad;
}

/* deep17 P1-5：main.cf 逻辑行（续行以空白开头并入上一行）+
 * mynetworks CIDR 逐 token 校验（旧子串判定被
 * "127.0.0.0/8 172.17.0.0/16" 绕过）。 */
static int postfix_maincf_get(const char *key, char *val, size_t vsz)
{
    char *c = NULL;
    if (read_text("/etc/postfix/main.cf", &c) != 0) return -1;
    int n = 0, found = 0;
    char **lines = split_lines(c, &n);
    struct sbuf logical; sb_init(&logical);
    for (int i = 0; i <= n; i++) {
        int cont = i < n && (lines[i][0] == ' ' || lines[i][0] == '\t') &&
                   logical.buf && *logical.buf;
        if (cont) {
            sb_add(&logical, " ");
            sb_add(&logical, lines[i]);
            continue;
        }
        if (logical.buf && line_is_data(logical.buf) &&
            kv_line_value(logical.buf, key, val, vsz))
            found = 1;
        sb_free(&logical); sb_init(&logical);
        if (i < n) sb_add(&logical, lines[i]);
    }
    sb_free(&logical);
    free_lines(lines, n);
    free(c);
    return found;
}
static int mynetworks_token_ok(const char *tok)
{
    if (strcmp(tok, "localhost") == 0 || strcmp(tok, "::1") == 0 ||
        strcmp(tok, "[::1]/128") == 0 || strcmp(tok, "[::1]") == 0)
        return 1;
    if (tok[0] == '$') return 0; /* 变量展开不可判，fail-closed */
    unsigned a, b, cc, d;
    int prefix = 32, used = 0;
    if (sscanf(tok, "%u.%u.%u.%u/%d%n", &a, &b, &cc, &d, &prefix, &used) >= 4 &&
        tok[used] == '\0') {
        if (a != 127 || b > 255 || cc > 255 || d > 255) return 0;
        if (prefix < 8 || prefix > 32) return 0;
        return 1;
    }
    return 0;
}
static int mynetworks_all_loopback(const char *v)
{
    char *c = xstrdup(v);
    int ntok = 0, bad = 0;
    for (char *p = c; *p; p++)
        if (*p == ',' || *p == ';' || *p == '\t') *p = ' ';
    char *save = NULL;
    for (char *tok = strtok_r(c, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
        ntok++;
        if (!mynetworks_token_ok(tok)) bad = 1;
    }
    free(c);
    return ntok > 0 && !bad;
}
static int postfix_master_override(void)
{
    char *c = NULL;
    if (read_text("/etc/postfix/master.cf", &c) != 0) return 0;
    int bad = 0, n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        if (strstr(lines[i], "-o mynetworks=") ||
            strstr(lines[i], "-o inet_interfaces=") ||
            strstr(lines[i], "-o smtpd_relay_restrictions="))
            bad = 1;
    }
    free_lines(lines, n);
    free(c);
    return bad;
}

/* deep18 B P1-7：master.cf -o 覆盖了哪个键（逐键判定，fix
 * 对被覆盖键不盲改 main.cf——改了也不生效，还可能掩盖真实
 * 生效值；未被覆盖的键照常修）。 */
static int postfix_master_override_key(const char *key)
{
    char *c = NULL;
    if (read_text("/etc/postfix/master.cf", &c) != 0) return 0;
    char pat[128];
    snprintf(pat, sizeof(pat), "-o %s=", key);
    int bad = 0, n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++)
        if (line_is_data(lines[i]) && strstr(lines[i], pat)) bad = 1;
    free_lines(lines, n);
    free(c);
    return bad;
}
/* deep19 A P1-4：对外邮件只认显式声明键
 * scenario allow_network/external_mail/mail_server=true。
 * required_services 含 postfix 是保活声明（下午测试
 * ReadMe 写 required_services=postfix 是预期动作），
 * 绝不能据此跳过 loopback/mynetworks 加固——旧口径把
 * 保活声明误读为对外邮件，inet_interfaces=all +
 * mynetworks 宽网段原样保留、scan 只报 MANUAL。 */
static int mta_external_declared(void)
{
    /* deep34 B-P2-1：只认 trusted scenario 声明，baked/
     * 模板/ambient 残留真值不跳过 postfix 加固。 */
    static const char *const keys[] = {
        "allow_network", "external_mail", "mail_server", NULL
    };
    for (int i = 0; keys[i]; i++)
        if (ccs_scenario_key_present_trusted(keys[i]) &&
            cfg_get_bool("scenario", keys[i], 0))
            return 1;
    return 0;
}
/* smtpd_relay_restrictions 只补缺失 token、保留既有
 * check_/permit_ 类 token 顺序（旧整行替换会删掉场景的
 * check_recipient_access 等策略）。want_mynetworks=0 时不补
 * permit_mynetworks（对外邮件+mynetworks 宽时补它即开放中继）。
 * 返回 malloc 新值；无缺失返回 NULL。 */
static char *postfix_relay_merged(const char *cur, int want_mynetworks)
{
    int has_my = 0, has_sasl = 0, has_unauth = 0;
    if (cur) {
        char *copy = xstrdup(cur);
        for (char *q = copy; *q; q++)
            if (*q == ',' || *q == '\t') *q = ' ';
        char *save = NULL;
        for (char *tok = strtok_r(copy, " ", &save); tok;
             tok = strtok_r(NULL, " ", &save)) {
            if (strcmp(tok, "permit_mynetworks") == 0) has_my = 1;
            if (strcmp(tok, "permit_sasl_authenticated") == 0) has_sasl = 1;
            if (strcmp(tok, "defer_unauth_destination") == 0 ||
                strcmp(tok, "reject_unauth_destination") == 0) has_unauth = 1;
        }
        free(copy);
    }
    struct sbuf sb; sb_init(&sb);
    int stripped = 0;
    if (cur && *cur) {
        /* rebuild without permit_all (unconditional relay) */
        char *copy = xstrdup(cur);
        for (char *q = copy; *q; q++)
            if (*q == ',' || *q == '\t') *q = ' ';
        char *save = NULL;
        for (char *tok = strtok_r(copy, " ", &save); tok;
             tok = strtok_r(NULL, " ", &save)) {
            if (strcmp(tok, "permit_all") == 0) { stripped = 1; continue; }
            if (sb.len) sb_add(&sb, ", ");
            sb_add(&sb, tok);
        }
        free(copy);
    }
    int added = stripped;
    struct { int need; const char *tok; } adds[3];
    adds[0].need = want_mynetworks && !has_my;
    adds[0].tok = "permit_mynetworks";
    adds[1].need = !has_sasl;
    adds[1].tok = "permit_sasl_authenticated";
    adds[2].need = !has_unauth;
    adds[2].tok = "defer_unauth_destination";
    for (int i = 0; i < 3; i++) {
        if (!adds[i].need) continue;
        if (sb.len) sb_add(&sb, ", ");
        sb_add(&sb, adds[i].tok);
        added = 1;
    }
    if (!added) { sb_free(&sb); return NULL; }
    return sb.buf ? sb.buf : xstrdup("");
}

/* postfix：取 inet_interfaces（最后一次生效）；未设置返回 0（默认 all） */
static int postfix_inet_interfaces(char *val, size_t vsz)
{
    return postfix_maincf_get("inet_interfaces", val, vsz);
}

static int exim_local_interfaces(char *val, size_t vsz)
{
    char *c = NULL;
    if (read_text("/etc/exim4/update-exim4.conf.conf", &c) != 0) return -1;
    int n = 0, found = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        if (kv_line_value(lines[i], "dc_local_interfaces", val, vsz)) found = 1;
    }
    free_lines(lines, n);
    free(c);
    return found;
}

static int scan_mta_local_only(struct findings *out)
{
    int allow_net = cfg_get_bool("linux.mta", "allow_network", 0);
    /* deep18 B P1-7：scenario 声明对外邮件时不判 loopback
     * FAIL、报 MANUAL（fix 不收缩，人工确认非开放中继） */
    int external = mta_external_declared() || allow_net;
    int seen = 0;
    char val[256];
    int pf = postfix_inet_interfaces(val, sizeof(val));
    /* deep14 B：postfix_harden EV（cp-debian）查 mynetworks 开放中继 */
    {
        const char *ev = profile_expected_value("mta_local_only", "postfix_harden");
        int b, harden = (ev && ccs_parse_bool(ev, &b) && b) ||
                        ccs_scenario_required_has("postfix");
        if (harden && eng_is_regular_file(RP("/etc/postfix/main.cf"))) {
            char mv[1024] = "";
            int found2 = postfix_maincf_get("mynetworks", mv, sizeof(mv)) == 1;
            int ok = found2 && mynetworks_all_loopback(mv);
            findings_add(out, ok ? F_PASS : external ? F_MANUAL : F_FAIL,
                         "postfix mynetworks = %s（目标仅 loopback 网段，逐 token CIDR 校验，防开放中继）%s",
                         found2 ? mv : "未设置（默认按网卡子网放行）",
                         (!ok && external)
                             ? "；scenario 声明对外邮件，未收缩，MANUAL 确认非开放中继" : "");
            if (postfix_master_override())
                findings_add(out, external ? F_MANUAL : F_FAIL,
                             "postfix master.cf 含 -o mynetworks/inet_interfaces/smtpd_relay_restrictions 覆盖（绕过 main.cf，须人工移除）");
            /* relay restrictions 缺 unauth 兜底 = 开放中继面，
             * 对外声明亦不豁免 */
            char rv[1024] = "";
            int rf = postfix_maincf_get("smtpd_relay_restrictions",
                                        rv, sizeof(rv)) == 1;
            int rok = rf && (strstr(rv, "defer_unauth_destination") ||
                             strstr(rv, "reject_unauth_destination")) &&
                      !strstr(rv, "permit_all");
            if (!rok)
                findings_add(out, F_FAIL,
                             "postfix smtpd_relay_restrictions 缺 defer/reject_unauth_destination（开放中继风险，fix 只补缺失 token）");
        }
    }
    if (pf >= 0) {
        seen = 1;
        /* deep50 A-P2-4: cp profile without harden EV
         * and without required postfix: WARN/MANUAL,
         * not FAIL the fix will never touch */
        int pf_manual = ccs_cp_destructive() &&
            !ccs_scenario_required_has("postfix") &&
            !profile_expected_value("mta_local_only",
                                    "postfix_harden");
        if (pf == 0)
            findings_add(out, external || pf_manual ? F_MANUAL : F_FAIL,
                         "postfix 未设置 inet_interfaces（默认 all，对所有接口监听）%s",
                         external ? "；scenario 声明对外邮件，MANUAL 确认" : "");
        else if (value_all_loopback(val))
            findings_add(out, F_PASS, "postfix inet_interfaces = %s（仅本地）", val);
        else
            findings_add(out, external || pf_manual ? F_MANUAL : F_FAIL,
                         "postfix inet_interfaces = %s（目标 loopback-only）%s",
                         val, external ? "；scenario 声明对外邮件，MANUAL 确认"
                              : pf_manual ? "；本画像不自动加固 postfix（未声明 required postfix），MANUAL 确认" : "");
    }
    int ex = exim_local_interfaces(val, sizeof(val));
    if (ex >= 0) {
        seen = 1;
        int ex_manual = ccs_cp_destructive() &&
            !ccs_scenario_required_has("exim4") &&
            !ccs_scenario_required_has("exim");
        if (ex == 0 || !value_all_loopback(val))
            findings_add(out, external || ex_manual ? F_MANUAL : F_FAIL,
                         "exim4 dc_local_interfaces = '%s'（目标仅 127.0.0.1 ; ::1）%s",
                         ex ? val : "",
                         external ? "；scenario 声明对外邮件，MANUAL 确认" : "");
        else
            findings_add(out, F_PASS, "exim4 dc_local_interfaces = %s（仅本地）", val);
    }
    if (!seen) findings_add(out, F_PASS, "未发现 postfix/exim4 配置（无本地 MTA 对外监听面）");
    return 0;
}

/* deep31 A-P2-12 同类：postfix/exim 当前配置已坏时跳过该面
 * MANUAL，另一面照常（validate ABORT 整项回滚连累）。 */
static int mta_precheck_bad(const char *const *av)
{
    if (in_sandbox()) return 0;
    if (!eng_is_executable_file(av[0])) return 0;
    EngResult r = eng_shell_argv((const char **)av);
    int bad = r.rc != 0;
    eng_result_free(&r);
    return bad;
}
static int fix_mta_local_only(struct txn *t)
{
    int postfix_precheck_bad = 0, exim_precheck_bad = 0;
    {
        static const char *const pchk[] = {"/usr/sbin/postfix", "check", NULL};
        static const char *const echk[] = {"/usr/sbin/exim4", "-bV", NULL};
        postfix_precheck_bad = mta_precheck_bad(pchk);
        exim_precheck_bad = mta_precheck_bad(echk);
    }
    int external = mta_external_declared() ||
                   cfg_get_bool("linux.mta", "allow_network", 0);
    int queued = 0;
    int postfix_queued = 0;
    /* deep14 B 画像不串台：cp 画像无 postfix_harden EV（cp-mint）
     * 不改 Postfix；非 cp 保持通用 loopback 修复。 */
    {
        const char *ev = profile_expected_value("mta_local_only", "postfix_harden");
        int b, harden = (ev && ccs_parse_bool(ev, &b) && b) ||
                        ccs_scenario_required_has("postfix");
        /* deep50 A-P2-4: no whole-item return; exim face
         * judged on its own declaration */
        if (ccs_cp_destructive() && !harden)
            ccs_fix_skip_reason_set(
                "mta_local_only MANUAL：本画像不自动加固 postfix（未声明 required postfix），postfix 面须人工确认");
        if (postfix_precheck_bad) {
            ccs_fix_skip_reason_set(
                "mta_local_only MANUAL：postfix 当前配置 postfix check 已失败，"
                "跳过 postfix 面（不连累 exim 面），请人工修复后重跑");
            queued = 1;
        }
        if (harden && !postfix_precheck_bad &&
            eng_is_regular_file(RP("/etc/postfix/main.cf"))) {
            char mv[1024] = "", rv[1024] = "";
            int mf = postfix_maincf_get("mynetworks", mv, sizeof(mv)) == 1;
            int my_loop = mf && mynetworks_all_loopback(mv);
            /* deep18 B P1-7：对外声明不收缩 mynetworks；
             * master.cf -o 覆盖的键不盲改 main.cf */
            if (!external && !my_loop &&
                !postfix_master_override_key("mynetworks")) {
                txn_queue_fs_set(t, RP("/etc/postfix/main.cf"), "mynetworks",
                                 "mynetworks = 127.0.0.0/8 [::1]/128");
                queued = 1; postfix_queued = 1;
                my_loop = 1;
            }
            int rf = postfix_maincf_get("smtpd_relay_restrictions", rv, sizeof(rv)) == 1;
            if (!postfix_master_override_key("smtpd_relay_restrictions")) {
                /* 只补缺失 token，保留既有策略顺序；mynetworks
                 * 非 loopback（对外）时不补 permit_mynetworks */
                char *merged = postfix_relay_merged(rf ? rv : NULL,
                                                    my_loop || !external);
                if (merged) {
                    char *line = str_fmt("smtpd_relay_restrictions = %s",
                                         merged);
                    txn_queue_fs_set(t, RP("/etc/postfix/main.cf"),
                                     "smtpd_relay_restrictions", line);
                    free(line);
                    free(merged);
                    queued = 1; postfix_queued = 1;
                }
            }
            if (postfix_master_override())
                ccs_fix_skip_reason_set("mta_local_only：master.cf 含 -o 覆盖绕过 main.cf，被覆盖键未盲改，须人工移除后重跑");
            else if (external)
                ccs_fix_skip_reason_set("mta_local_only：scenario 声明对外邮件，未 loopback 化/未收缩 mynetworks，MANUAL 确认非开放中继");
        }
    }
    char val[256];
    int pf = postfix_inet_interfaces(val, sizeof(val));
    if (!external && !postfix_precheck_bad && pf >= 0 &&
        (!ccs_cp_destructive() ||
         ccs_scenario_required_has("postfix") ||
         profile_expected_value("mta_local_only",
                                "postfix_harden")) &&
        (pf == 0 || !value_all_loopback(val)) &&
        !postfix_master_override_key("inet_interfaces")) {
        txn_queue_fs_set(t, RP("/etc/postfix/main.cf"), "inet_interfaces",
                         "inet_interfaces = loopback-only");
        queued = 1; postfix_queued = 1;
    }
    /* deep17 P1-5 + deep18 B P1-7：main.cf 变更后先
     * `postfix check` validate 再 reload（配置坏时整项回滚，
     * 不把坏配置 reload 进运行中 Postfix） */
    if (postfix_queued && !in_sandbox() &&
        eng_service(ENGSVC_IS_ACTIVE, "postfix", NULL) == 0) {
        if (eng_is_executable_file("/usr/sbin/postfix")) {
            static const char *chk[] = {"/usr/sbin/postfix", "check", NULL};
            struct txn_step vs;
            memset(&vs, 0, sizeof(vs));
            vs.argv = chk; vs.onfail = ONFAIL_ABORT;
            txn_queue_validate_steps(t, &vs, 1);
        }
        txn_queue_svc(t, ENGSVC_RELOAD, "postfix");
    }
    int ex = exim_local_interfaces(val, sizeof(val));
    if (exim_precheck_bad && ex >= 0) {
        ccs_fix_skip_reason_set(
            "mta_local_only MANUAL：exim4 当前配置 exim4 -bV 已失败，"
            "跳过 exim 面（不连累 postfix 面），请人工修复后重跑");
        queued = 1;
    }
    if (!external && !exim_precheck_bad && ex >= 0 &&
        (!ccs_cp_destructive() ||
         ccs_scenario_required_has("exim4") ||
         ccs_scenario_required_has("exim")) &&
        (ex == 0 || !value_all_loopback(val))) {
        txn_queue_fs_set(t, RP("/etc/exim4/update-exim4.conf.conf"), "dc_local_interfaces",
                         "dc_local_interfaces='127.0.0.1 ; ::1'");
        queued = 1;
        if (!in_sandbox()) {
            /* exim4 配置需先 update-exim4.conf 重新生成，
             * `exim4 -bV` validate 后再 reload（同 Postfix） */
            static const char *gen[] = {"update-exim4.conf", NULL};
            struct txn_step st;
            memset(&st, 0, sizeof(st));
            st.argv = gen;
            st.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &st, 1, 1);
            if (eng_is_executable_file("/usr/sbin/exim4")) {
                static const char *chk[] = {"/usr/sbin/exim4", "-bV", NULL};
                struct txn_step vs;
                memset(&vs, 0, sizeof(vs));
                vs.argv = chk; vs.onfail = ONFAIL_ABORT;
                txn_queue_validate_steps(t, &vs, 1);
            }
            if (eng_service(ENGSVC_IS_ACTIVE, "exim4", NULL) == 0)
                txn_queue_svc(t, ENGSVC_RELOAD, "exim4");
        }
    }
    return queued ? 0 : 2;
}

static int name_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* ================= 2. login_screen_hardening 登录界面加固 =================
 * 隐藏登录界面用户列表（泄露账户名）+ 禁 XDMCP（网络可达的远程登录界面）。
 * lightdm（Mint/Ubuntu 桌面）与 gdm3（Debian 桌面）双路径；两者都没装 = 无桌面登录界面，
 * 报 PASS。 */
/* lightdm 配置读取顺序（官方文档）：/usr/share、/etc/xdg 与 /etc/lightdm 下的 lightdm.conf.d 目录里的 .conf 文件
 * 按名字排序依次读取，最后读 /etc/lightdm/lightdm.conf——主文件优先级最高，会覆盖
 * 所有 drop-in。因此"最终生效值"= 按此顺序后者覆盖前者。 */
/* deep41 B-P2: shared ccs_lightdm_conf_files (checks_mint.c) */
/* lightdm 的 greeter-hide-users（[Seat:*] 或 [SeatDefaults]；后读文件覆盖先读）。返回 -1 未设置。 */
static int lightdm_hide_users(void)
{
    struct strvec files = {0};
    ccs_lightdm_conf_files(&files);
    int result = -1;
    /* deep28 A-P1-1 同类：seat0 专属节恒压通配节（与文件序
     * 无关），两遍读：先全部通配、后全部 seat0。 */
    for (int pass = 0; pass < 2; pass++)
    for (size_t i = 0; i < files.n; i++) {
        char *c = NULL;
        if (read_text(files.v[i], &c) != 0) continue;
        char v[64];
        static const char *const secs[] = {"SeatDefaults", "Seat:*", "Seat:seat0", NULL};
        for (int si = (pass ? 2 : 0); si < (pass ? 3 : 2); si++)
            if (ini_get(c, secs[si], "greeter-hide-users", v, sizeof(v)))
                { int b; result = (ccs_parse_bool(v, &b) && b == 1) ? 1 : 0; }
        free(c);
    }
    sv_free(&files);
    return result;
}

static int lightdm_xdmcp_enabled(void)
{
    struct strvec files = {0};
    ccs_lightdm_conf_files(&files);
    int on = 0;
    for (size_t i = 0; i < files.n; i++) {
        char *c = NULL;
        if (read_text(files.v[i], &c) != 0) continue;
        char v[64];
        if (ini_get(c, "XDMCPServer", "enabled", v, sizeof(v))) { int b; on = ccs_parse_bool(v, &b) && b == 1; }
        free(c);
    }
    sv_free(&files);
    return on;
}

/* gdm3：disable-user-list 可出现在 greeter.dconf-defaults 或 /etc/dconf/db/gdm.d 下的文件 */
static int gdm_hide_users(void)
{
    int found = 0;
    const char *fixed[] = {"/etc/gdm3/greeter.dconf-defaults", NULL};
    for (int i = 0; fixed[i]; i++) {
        char *c = NULL;
        if (read_text(fixed[i], &c) != 0) continue;
        char v[64];
        if (ini_get(c, "org/gnome/login-screen", "disable-user-list", v, sizeof(v)))
            { int b; found = ccs_parse_bool(v, &b) && b == 1; }
        free(c);
    }
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP("/etc/dconf/db/gdm.d"), &names, &nn) == 0) {
        qsort(names, nn, sizeof(char *), name_cmp);   /* dconf 按文件名顺序合并，后者覆盖前者 */
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("/etc/dconf/db/gdm.d/%s", names[i]);
            char *c = NULL;
            if (read_text(p, &c) == 0) {
                char v[64];
                if (ini_get(c, "org/gnome/login-screen", "disable-user-list", v, sizeof(v)))
                    { int b; found = ccs_parse_bool(v, &b) && b == 1; }
                free(c);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    return found;
}

/* GDM 生效配置文件（审查 P1，与 checks.c 的同名 helper 同款：Debian 的
 * gdm3 只读 daemon.conf，Ubuntu/上游只读 custom.conf；读错文件会误报
 * FAIL 或漏报真实 XDMCP 开启。判定取 os-release 的 ID（facts 系统）。 */
static int gdm_is_debian(void) { return ccs_distro_kind() == 2; }
static const char *gdm_effective_conf(void)
{
    return gdm_is_debian() ? "/etc/gdm3/daemon.conf" : "/etc/gdm3/custom.conf";
}

static int gdm_xdmcp_enabled(void)
{
    char *c = NULL;
    if (read_text(gdm_effective_conf(), &c) != 0) return 0;
    char v[64];
    int b = 0;
    int on = ini_get(c, "xdmcp", "Enable", v, sizeof(v)) && ccs_parse_bool(v, &b) && b == 1;
    free(c);
    return on;
}

/* deep31 A-P2-10：DM present 与 lightdm_slick 同口径——
 * 主配置/drop-in 目录/unit/可执行体任一证据；残留空目录
 * 只 WARN 不写 drop-in（包已删只剩 /etc/lightdm 时旧口径
 * 误判已装 FAIL 并落 drop-in）。 */
static int login_lightdm_present(void)
{
    return eng_exists(RP("/etc/lightdm/lightdm.conf")) ||
           eng_is_directory(RP("/etc/lightdm/lightdm.conf.d")) ||
           eng_exists(RP("/usr/sbin/lightdm")) ||
           eng_exists(RP("/usr/bin/lightdm")) ||
           eng_exists(RP("/lib/systemd/system/lightdm.service")) ||
           eng_exists(RP("/usr/lib/systemd/system/lightdm.service"));
}
static int login_gdm_present(void)
{
    return eng_exists(RP("/etc/gdm3/daemon.conf")) ||
           eng_exists(RP("/etc/gdm3/custom.conf")) ||
           eng_exists(RP("/etc/gdm3/greeter.dconf-defaults")) ||
           eng_exists(RP("/usr/sbin/gdm3")) ||
           eng_exists(RP("/usr/bin/gdm3")) ||
           eng_exists(RP("/lib/systemd/system/gdm3.service")) ||
           eng_exists(RP("/usr/lib/systemd/system/gdm3.service")) ||
           eng_exists(RP("/lib/systemd/system/gdm.service")) ||
           eng_exists(RP("/usr/lib/systemd/system/gdm.service"));
}
static int scan_login_screen_hardening(struct findings *out)
{
    int have_lightdm = login_lightdm_present();
    int have_gdm = login_gdm_present();
    if (!have_lightdm && eng_is_directory(RP("/etc/lightdm")))
        findings_add(out, F_WARN, "仅残留 /etc/lightdm 目录（无配置/unit/可执行体，LightDM 疑已卸载），不按已装判定");
    if (!have_gdm && eng_is_directory(RP("/etc/gdm3")))
        findings_add(out, F_WARN, "仅残留 /etc/gdm3 目录（无配置/unit/可执行体，GDM 疑已卸载），不按已装判定");
    if (!have_lightdm && !have_gdm) {
        findings_add(out, F_PASS, "未安装 lightdm/gdm3（无图形登录界面）");
        return 0;
    }
    if (have_lightdm) {
        if (lightdm_hide_users() == 1) findings_add(out, F_PASS, "lightdm：登录界面已隐藏用户列表");
        else findings_add(out, F_FAIL, "lightdm：登录界面显示用户列表（greeter-hide-users 未设为 true）");
        if (lightdm_xdmcp_enabled()) findings_add(out, F_FAIL, "lightdm：XDMCP 已启用（网络可达的远程登录界面）");
        else findings_add(out, F_PASS, "lightdm：XDMCP 未启用");
    }
    if (have_gdm) {
        if (gdm_hide_users()) findings_add(out, F_PASS, "gdm3：登录界面已隐藏用户列表");
        else findings_add(out, F_FAIL, "gdm3：登录界面显示用户列表（disable-user-list 未设为 true）");
        if (gdm_xdmcp_enabled()) findings_add(out, F_FAIL, "gdm3：XDMCP 已启用");
        else findings_add(out, F_PASS, "gdm3：XDMCP 未启用");
    }
    return 0;
}

static int fix_login_screen_hardening(struct txn *t)
{
    int queued = 0;
    if (login_lightdm_present()) {
        int need_hide = lightdm_hide_users() != 1;
        int need_xdmcp = lightdm_xdmcp_enabled();
        char *main_c = NULL;
        int have_main = read_text("/etc/lightdm/lightdm.conf", &main_c) == 0;
        char v[64];
        /* 主文件优先级最高：它自己写着违规值时，只放 drop-in 会被它覆盖，必须原地改主文件；
         * 否则用独立 drop-in（不碰用户原有配置，整文件写入，幂等）。 */
        int main_hide = have_main && (ini_get(main_c, "Seat:seat0", "greeter-hide-users", v, sizeof(v)) ||
                                      ini_get(main_c, "Seat:*", "greeter-hide-users", v, sizeof(v)) ||
                                      ini_get(main_c, "SeatDefaults", "greeter-hide-users", v, sizeof(v)));
        int main_xdmcp = have_main && ini_get(main_c, "XDMCPServer", "enabled", v, sizeof(v));
        char *edited = have_main ? xstrdup(main_c) : NULL;
        int edit_main = 0;
        struct sbuf sb;
        sb_init(&sb);
        if (need_hide) {
            if (main_hide) {
                const char *sec = ini_get(main_c, "Seat:seat0", "greeter-hide-users", v, sizeof(v)) ? "Seat:seat0"
                    : ini_get(main_c, "Seat:*", "greeter-hide-users", v, sizeof(v)) ? "Seat:*" : "SeatDefaults";
                char *n2 = ini_set(edited, sec, "greeter-hide-users", "true");
                free(edited); edited = n2; edit_main = 1;
            }
            /* deep28 A-P1-1：恒写双节 drop-in（主文件通配好值
             * 压不过靠前 drop-in 的 seat0 坏值） */
            sb_addf(&sb, "[Seat:*]\ngreeter-hide-users=true\n[Seat:seat0]\ngreeter-hide-users=true\n");
        }
        if (need_xdmcp) {
            if (main_xdmcp) {
                char *n2 = ini_set(edited, "XDMCPServer", "enabled", "false");
                free(edited); edited = n2; edit_main = 1;
            } else sb_addf(&sb, "\n[XDMCPServer]\nenabled=false\n");
        }
        if (edit_main) {
            txn_queue_fs_write(t, RP("/etc/lightdm/lightdm.conf"), edited);
            queued = 1;
        }
        if (sb.buf && *sb.buf) {
            txn_queue_fs_write(t, RP("/etc/lightdm/lightdm.conf.d/99-zzz-ccs-audit-login.conf"), sb.buf);
            ccs_comment_later_dropins(t, "/etc/lightdm/lightdm.conf.d",
                "99-zzz-ccs-audit-login.conf", ".conf",
                "^[[:space:]]*greeter-hide-users[[:space:]]*=[[:space:]]*(false|no|0)");
            queued = 1;
        }
        sb_free(&sb);
        free(edited);
        free(main_c);
    }
    if (login_gdm_present()) {
        if (!gdm_hide_users()) {
            txn_queue_fs_write(t, RP("/etc/dconf/db/gdm.d/99-zzz-ccs-audit-login"),
                               "[org/gnome/login-screen]\ndisable-user-list=true\n");
            ccs_comment_later_dropins(t, "/etc/dconf/db/gdm.d",
                "99-zzz-ccs-audit-login", NULL,
                "^[[:space:]]*disable-user-list[[:space:]]*=[[:space:]]*false");
            if (!in_sandbox() && eng_is_executable_file("/usr/bin/dconf")) {
                static const char *upd[] = {"dconf", "update", NULL};
                struct txn_step st;
                memset(&st, 0, sizeof(st));
                st.argv = upd;
                st.onfail = ONFAIL_CONTINUE;   /* 配置已落盘；dconf 库重建失败可容忍 */
                txn_queue_run_steps(t, &st, 1, 0);
            }
            queued = 1;
        }
        if (gdm_xdmcp_enabled()) {
            char *c = NULL;
            if (read_text(gdm_effective_conf(), &c) == 0) {
                char *nc = ini_set(c, "xdmcp", "Enable", "false");
                txn_queue_fs_write(t, RP(gdm_effective_conf()), nc);
                free(nc);
                free(c);
                queued = 1;
            }
        }
    }
    return queued ? 0 : 2;
}

/* ================= 3. legacy_components 遗留组件 =================
 * prelink：改写二进制，破坏包完整性校验（CIS：必须先 prelink -ua 还原再卸载）。
 * apport/whoopsie：崩溃转储收集，可能把内存内容上报/落盘。 */
static int apport_enabled(void)
{
    char *c = NULL;
    if (read_text("/etc/default/apport", &c) != 0) return 0;
    int n = 0, on = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        char v[32];
        if (line_is_data(lines[i]) && kv_line_value(lines[i], "enabled", v, sizeof(v)))
            on = strcmp(v, "1") == 0;
    }
    free_lines(lines, n);
    free(c);
    return on;
}

/* deep19 A P1-8：legacy 豁免统一 required_software ∪
 * required_services（旧 prelink/whoopsie 无豁免、clients
 * 只认 required_service，scenario 声明 ftp 工具仍 purge） */
static int legacy_pkg_exempt(const char *pkg)
{
    if (ccs_required_service_has(pkg)) return 1;
    int n = 0, hit = 0;
    char **list = ccs_required_software_list(&n);
    for (int i = 0; i < n; i++)
        if (strcmp(list[i], pkg) == 0 ||
            (strncmp(pkg, list[i], strlen(list[i])) == 0 &&
             pkg[strlen(list[i])] == '-'))
            hit = 1;
    cfg_free_list(list, n);
    return hit;
}
static int scan_legacy_components(struct findings *out)
{
    int bad = 0;
    int have_dpkg = eng_is_executable_file("/usr/bin/dpkg-query");
    if (!have_dpkg)
        findings_add(out, F_UNSUPPORTED, "无 dpkg-query：无法判定 prelink/whoopsie 是否已安装（非 Debian 系包管理）");
    if (have_dpkg && pkg_installed("prelink") &&
        !legacy_pkg_exempt("prelink")) {
        findings_add(out, F_FAIL, "prelink 已安装（会改写二进制，破坏 dpkg 完整性校验）");
        bad++;
    }
    if (apport_enabled()) {
        findings_add(out, F_FAIL, "apport 崩溃报告已启用（/etc/default/apport enabled=1）");
        bad++;
    }
    if (have_dpkg && pkg_installed("whoopsie") &&
        !legacy_pkg_exempt("whoopsie")) {
        findings_add(out, F_FAIL, "whoopsie 已安装（崩溃报告上传守护进程）");
        bad++;
    }
    /* deep14 F CIS 2.2.x：不安全客户端包（nis/rsh/talk/telnet/
     * ldap/ftp 客户端）。scenario 必需服务声明同名豁免（ftp
     * 客户端可能是取证任务工具，声明才保）；未声明 fix purge。 */
    if (have_dpkg) {
        static const char *const clients[] = {
            "nis", "rsh-client", "talk", "telnet", "ldap-utils", "ftp", NULL
        };
        for (int i = 0; clients[i]; i++) {
            if (legacy_pkg_exempt(clients[i])) continue;
            if (pkg_installed(clients[i])) {
                findings_add(out, F_FAIL,
                             "不安全客户端包 %s 已安装（CIS 2.2.x，fix 将 purge；必需则 scenario 声明）",
                             clients[i]);
                bad++;
            }
        }
    }
    if (!bad && have_dpkg) findings_add(out, F_PASS, "未发现 prelink/apport/whoopsie/不安全客户端遗留组件");
    return 0;
}

static int fix_legacy_components(struct txn *t)
{
    int queued = 0;
    if (apport_enabled()) {
        txn_queue_fs_set(t, RP("/etc/default/apport"), "enabled", "enabled=0");
        queued = 1;
    }
    if (in_sandbox()) return queued ? 0 : 2;   /* 卸包动作不感知沙箱根，沙箱内不排队 */
    if (pkg_installed("prelink") && !legacy_pkg_exempt("prelink") &&
        !ccs_apt_purge_cascade_bad("prelink")) {
        /* 先还原被 prelink 改写的二进制（CIS 要求），失败可容忍；再卸载 */
        static const char *un[] = {"prelink", "-ua", NULL};
        static const char *rm[] = {"apt-get", "purge", "-y", "prelink", NULL};
        struct txn_step s1;
        memset(&s1, 0, sizeof(s1));
        s1.argv = un; s1.onfail = ONFAIL_CONTINUE;
        s1.timeout_secs = 900; /* prelink -ua 全盘还原亦长耗时 */
        txn_queue_run_steps(t, &s1, 1, 0);
        /* deep19 A P2-4：purge CONTINUE（旧 ABORT 拖整批
         * 回滚，与客户端 purge 口径统一） */
        ccs_queue_apt_step(t, rm, ONFAIL_CONTINUE, 0, 900);
        queued = 1;
    }
    if (pkg_installed("whoopsie") && !legacy_pkg_exempt("whoopsie") &&
        !ccs_apt_purge_cascade_bad("whoopsie")) {
        static const char *rm[] = {"apt-get", "purge", "-y", "whoopsie", NULL};
        ccs_queue_apt_step(t, rm, ONFAIL_CONTINUE, 0, 900);
        queued = 1;
    }
    /* deep14 F：不安全客户端 purge（required 声明豁免同 scan；
     * 逐包容错，单包失败不回滚整批） */
    {
        static const char *const clients[] = {
            "nis", "rsh-client", "talk", "telnet", "ldap-utils", "ftp", NULL
        };
        for (int i = 0; clients[i]; i++) {
            if (legacy_pkg_exempt(clients[i])) continue;
            if (!pkg_installed(clients[i])) continue;
            if (ccs_apt_purge_cascade_bad(clients[i])) {
                ccs_fix_skip_reason_set("legacy_components：purge 模拟显示连带删除关键/必需包，已跳过该客户端 purge");
                continue;
            }
            const char *rm[] = {"apt-get", "purge", "-y",
                                clients[i], NULL};
            ccs_queue_apt_step(t, rm, ONFAIL_CONTINUE, 0, 900);
            queued = 1;
        }
    }
    return queued ? 0 : 2;
}

/* ================= 4. bluetooth_service 蓝牙服务 =================
 * 默认只报告（桌面机常需要蓝牙，不替用户决定）。[linux.bluetooth] disable = true 才把
 * "已启用"升级为 FAIL 并允许 fix 停用+屏蔽服务。 */
static int bt_enabled(void)
{
    return eng_service(ENGSVC_IS_ENABLED, "bluetooth.service", NULL) == 0;
}
static int bt_active(void)
{
    return eng_service(ENGSVC_IS_ACTIVE, "bluetooth.service", NULL) == 0;
}

static int scan_bluetooth_service(struct findings *out)
{
    /* deep19 A P2-4：required 声明 bluetooth 时保活优先，
     * disable=true 也不停（scenario 声明是现场需求） */
    if ((ccs_required_service_has("bluetooth") || ccs_scenario_required_has("bluez"))) {
        findings_add(out, F_PASS,
                     "蓝牙服务为 scenario 必需服务（required_services "
                     "含 bluetooth），保活不禁用");
        return 0;
    }
    int want_off = cfg_get_bool("linux.bluetooth", "disable", 0);
    /* 查询失败（负值，如无 systemd）≠ "未启用"：不能据此报 PASS */
    int ren = eng_service(ENGSVC_IS_ENABLED, "bluetooth.service", NULL);
    int rac = eng_service(ENGSVC_IS_ACTIVE, "bluetooth.service", NULL);
    if (ren < 0 && rac < 0) {
        findings_add(out, F_UNSUPPORTED, "无法查询 bluetooth.service 状态（无 systemd 或查询失败）");
        return 0;
    }
    int en = ren == 0, act = rac == 0;
    if (!en && !act) {
        findings_add(out, F_PASS, "蓝牙服务未启用且未运行（或未安装）");
        return 0;
    }
    findings_add(out, want_off ? F_FAIL : F_WARN, "蓝牙服务%s%s%s",
                 en ? "已启用" : "", (en && act) ? "、" : "", act ? "正在运行" : "");
    if (!want_off)
        findings_add(out, F_WARN, "如无蓝牙设备需求建议停用（[linux.bluetooth] disable = true 后 fix 可收敛）");
    return 0;
}

static int fix_bluetooth_service(struct txn *t)
{
    if ((ccs_required_service_has("bluetooth") || ccs_scenario_required_has("bluez"))) return 2; /* P2-4 保活 */
    if (!cfg_get_bool("linux.bluetooth", "disable", 0)) return 2;   /* 前置不适用：未要求停用 */
    if (!bt_enabled() && !bt_active()) return 2;
    int q = 0;
    if (bt_active() &&
        txn_queue_svc_independent(t, ENGSVC_STOP, "bluetooth.service") == 0)
        q++;
    if (txn_queue_svc_independent(t, ENGSVC_DISABLE, "bluetooth.service") == 0)
        q++;
    if (txn_queue_svc_independent(t, ENGSVC_MASK, "bluetooth.service") == 0)
        q++;
    return q ? 0 : 2;
}

/* ================= 5. pam_unix_hardening pam_unix 强化 =================
 * deep12 A-P2-6/A-P1-4 统一语义模型（与 checks.c 共用解析器）：
 * - 判定面扩到全部 /etc/pam.d/ 下 服务文件（sshd/login 等专用文件
 *   nullok 旧实现漏检假 PASS），但只认 auth/password 段 pam_unix
 *   行的 nullok 参数 token：行尾注释、session/account 段、
 *   其他模块同名子串不误判（旧子串判定假 FAIL）。
 * - use_authtok 只在 common-password 存在前置 authtok 设置模块
 *   （pam_pwquality/pam_pwhistory/pam_cracklib 在 pam_unix 之前）
 *   时要求；无前置模块时 use_authtok 可能使改密失败，Mint AK
 *   形态（pam_unix obscure yescrypt minlen remember）不判 FAIL。
 * - profile 仍含 nullok 判 FAIL（不再只 WARN），fix 同步剥除
 *   profile 与全部 pam.d 文件的 nullok（A-P1-4）。 */
static const char *const PAM_UNIX_FILES[] = {"/etc/pam.d/common-auth", "/etc/pam.d/common-password", NULL};

/* shadow 中密码字段为空（可无密码登录）的账户清单。读失败返回 -1
 * （未知），调用方不得当作 0 处理：去掉 pam_unix 的 nullok 后这些
 * 账户将无法再登录——未知时 fix 必须照有空密码账户一样拦截去
 * nullok（审查 P2，旧实现读失败返回 0，fail-open）。names 非 NULL
 * 时逐个 sv_push 账户名（调用方 sv_free）。 */
static int empty_password_accounts(char *first, size_t fsz,
                                   struct strvec *names)
{
    char *c = NULL;
    int count = 0;
    if (first && fsz) first[0] = '\0';
    if (read_text("/etc/shadow", &c) != 0) return -1;
    int n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        const char *colon = strchr(lines[i], ':');
        if (!colon || colon == lines[i]) continue;
        if (colon[1] == ':') {                       /* name:: → 第二字段为空 */
            size_t l = (size_t)(colon - lines[i]);
            if (count == 0 && first && fsz) {
                size_t cl = l >= fsz ? fsz - 1 : l;
                memcpy(first, lines[i], cl);
                first[cl] = '\0';
            }
            if (names) sv_push(names, xstrndup(lines[i], l));
            count++;
        }
    }
    free_lines(lines, n);
    free(c);
    return count;
}
/* cp 画像显式声明 nullok=absent（Answer Key Q10/Q14）：此时空密码
 * 账户不再是去 nullok 的拦截理由——fix 先 usermod -L 锁定它们
 * （Mint AK Q10 root 空口令的官方解法即 passwd -l），再剥 nullok。
 * deep13 真机：Debian nullok 3 分丢失，根因即旧守卫见空密码账户
 * （或 shadow 不可读）整项拦截且跳过原因只报“前置条件不适用”，
 * empty_password_fields 又是 RISK_HIGH、auto 无 --yes 时先被跳过，
 * 两项互相等待、nullok 永不去除。无 EV 的通用画像保持旧守卫
 * （不擅自锁账户），但跳过原因必须明示。 */
static int nullok_ev_absent(void)
{
    const char *ev = profile_expected_value("pam_unix_hardening", "nullok");
    return ev && strcmp(ev, "absent") == 0;
}

/* common-password 是否需要 use_authtok：pam_unix 之前存在设置
 * authtok 的 password 模块。 */
static int pam_unix_needs_use_authtok(const char *content)
{
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    int seen_setter = 0, needs = 0;
    for (int i = 0; i < n; i++) {
        struct ccs_pam_line pl;
        if (!ccs_pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "password") != 0) continue;
        /* P2：只有 pwquality/cracklib 提示并设置 authtok；
         * pwhistory 不设置，其后 unix 不要求 use_authtok */
        if (ccs_pam_module_is(&pl, "pam_pwquality.so") ||
            ccs_pam_module_is(&pl, "pam_cracklib.so"))
            seen_setter = 1;
        else if (ccs_pam_module_is(&pl, "pam_unix.so") && seen_setter &&
                 !ccs_pam_arg_token(&pl, "use_authtok"))
            needs = 1;
    }
    ccs_pam_free_lines(lines, n);
    return needs;
}
/* 文件内 auth/password 段 pam_unix nullok 行数；*seen_unix 回报
 * 是否见 pam_unix 行（任意段）。 */
static int pam_unix_nullok_count(const char *content, int *seen_unix)
{
    int n = 0, hits = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    for (int i = 0; i < n; i++) {
        struct ccs_pam_line pl;
        if (!ccs_pam_parse_line(lines[i], &pl)) continue;
        if (!ccs_pam_module_is(&pl, "pam_unix.so")) continue;
        if (seen_unix) *seen_unix = 1;
        if ((strcmp(pl.type, "auth") == 0 ||
             strcmp(pl.type, "password") == 0) &&
            (ccs_pam_arg_token(&pl, "nullok") ||
             ccs_pam_arg_token(&pl, "nullok_secure")))
            hits++;
    }
    ccs_pam_free_lines(lines, n);
    return hits;
}
/* 全部 /etc/pam.d/ 下 文件清单（RP 后路径，调用方释放）。 */
static int pam_d_files(char ***out)
{
    *out = NULL;
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP("/etc/pam.d"), &names, &nn) != 0) return 0;
    char **v = xmalloc(sizeof(char *) * (nn ? nn : 1));
    int cnt = 0;
    for (size_t i = 0; i < nn; i++) {
        if (names[i][0] == '.') continue;
        v[cnt++] = str_fmt("%s/%s", RP("/etc/pam.d"), names[i]);
    }
    eng_listdir_free(names, nn);
    *out = v;
    return cnt;
}

static int scan_pam_unix_hardening(struct findings *out)
{
    int bad = 0, seen = 0;
    const char *ev_nullok = profile_expected_value("pam_unix_hardening", "nullok");
    if (ev_nullok && *ev_nullok && strcmp(ev_nullok, "absent") != 0)
        findings_add(out, F_WARN, "pam_unix_hardening 期望值 nullok=%s 无法识别（仅支持 absent），仍按去除判定", ev_nullok);
    /* common-auth/common-password：seen 判定 + use_authtok */
    for (int f = 0; PAM_UNIX_FILES[f]; f++) {
        char *c = NULL;
        if (read_text(PAM_UNIX_FILES[f], &c) != 0) continue;
        int is_pw = strstr(PAM_UNIX_FILES[f], "common-password") != NULL;
        int seen_here = 0;
        int hits = pam_unix_nullok_count(c, &seen_here);
        if (seen_here) seen = 1;
        if (hits > 0) {
            findings_add(out, F_FAIL, "%s：pam_unix.so 带 nullok（允许空密码登录）", PAM_UNIX_FILES[f]);
            bad++;
        }
        if (is_pw && pam_unix_needs_use_authtok(c)) {
            findings_add(out, F_FAIL, "%s：pam_unix.so 缺 use_authtok（改密可绕过口令质量模块）", PAM_UNIX_FILES[f]);
            bad++;
        }
        free(c);
    }
    /* 服务专用 PAM 文件 nullok（A-P2-6：sshd/login 等） */
    {
        char **files = NULL;
        int nf = pam_d_files(&files);
        for (int i = 0; i < nf; i++) {
            const char *base = strrchr(files[i], '/');
            base = base ? base + 1 : files[i];
            if (strcmp(base, "common-auth") == 0 ||
                strcmp(base, "common-password") == 0)
                continue;
            char *c = NULL;
            if (eng_read(files[i], &c, NULL) != 0) continue;
            if (pam_unix_nullok_count(c, NULL) > 0) {
                findings_add(out, F_FAIL,
                             "/etc/pam.d/%s：pam_unix.so 带 nullok（允许空密码登录）",
                             base);
                bad++;
            }
            free(c);
        }
        for (int i = 0; i < nf; i++) free(files[i]);
        free(files);
    }
    char who[64];
    int empties = empty_password_accounts(who, sizeof(who), NULL);
    if (bad && empties > 0 && nullok_ev_absent())
        findings_add(out, F_WARN, "存在 %d 个空密码账户（如 %s）：cp 画像 fix 将先 usermod -L 锁定这些账户"
                                  "（空口令不可认证），再去除 nullok 并同步 pam-configs profile",
                     empties, who);
    else if (bad && empties > 0)
        findings_add(out, F_WARN, "存在 %d 个空密码账户（如 %s）：去 nullok 前须先设置密码，否则这些账户将无法登录；"
                                  "fix 在此之前不会去 nullok", empties, who);
    else if (bad && empties < 0)
        findings_add(out, F_WARN, "无法读取 /etc/shadow，无法确认是否存在空密码账户；"
                                  "fix 在此之前不会去 nullok");
    /* pam-auth-update profile（A-P1-4）：仍含 nullok 判 FAIL，
     * fix 同步剥除，不再只 WARN。 */
    if (ccs_pam_profile_nullok_present()) {
        findings_add(out, F_FAIL,
                     "pam-configs profile 仍含 nullok：pam-auth-update 重新生成后会恢复 nullok（fix 将同步修正 profile）");
        bad++;
    }
    if (!seen && !bad) findings_add(out, F_UNSUPPORTED, "未找到含 pam_unix.so 的 common-auth/common-password（非 Debian 系 PAM 布局）");
    else if (!bad) findings_add(out, F_PASS, "pam_unix.so 无 nullok，common-password use_authtok 语义有效");
    return 0;
}

/* 整文件逻辑行重写：auth/password 段 pam_unix 行剥 nullok，
 * 可选给 password pam_unix 行加 use_authtok。变化才排队。 */
static int pam_unix_file_rewrite(struct txn *t, const char *path,
                                 int strip_nullok, int add_use_authtok)
{
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return 0;
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    struct sbuf sb;
    sb_init(&sb);
    int changed = 0;
    int seen_pwquality = 0;
    for (int i = 0; i < n; i++) {
        struct ccs_pam_line pl;
        if (ccs_pam_parse_line(lines[i], &pl) &&
            strcmp(pl.type, "password") == 0 &&
            (ccs_pam_module_is(&pl, "pam_pwquality.so") ||
             ccs_pam_module_is(&pl, "pam_cracklib.so")))
            seen_pwquality = 1;
        int is_unix = ccs_pam_parse_line(lines[i], &pl) &&
                      ccs_pam_module_is(&pl, "pam_unix.so") &&
                      (strcmp(pl.type, "auth") == 0 ||
                       strcmp(pl.type, "password") == 0);
        if (is_unix && (strip_nullok || add_use_authtok)) {
            /* 参数 token 重组：剥 nullok / 加 use_authtok */
            struct sbuf args;
            sb_init(&args);
            const char *p = pl.args;
            int has_authtok = 0;
            while (*p) {
                while (*p == ' ' || *p == '\t') p++;
                if (!*p) break;
                const char *st = p;
                while (*p && *p != ' ' && *p != '\t') p++;
                size_t len = (size_t)(p - st);
                if (strip_nullok &&
                    ((len == 6 && strncmp(st, "nullok", 6) == 0) ||
                     (len == 13 && strncmp(st, "nullok_secure", 13) == 0)))
                    continue;
                if (len == 11 && strncmp(st, "use_authtok", 11) == 0)
                    has_authtok = 1;
                if (args.buf) sb_add(&args, " ");
                sb_addn(&args, st, len);
            }
            if (add_use_authtok && seen_pwquality &&
                strcmp(pl.type, "password") == 0 && !has_authtok) {
                if (args.buf) sb_add(&args, " ");
                sb_add(&args, "use_authtok");
            }
            char *nl = str_fmt("%s %s %s%s%s", pl.type, pl.control,
                               pl.module, args.buf ? " " : "",
                               args.buf ? args.buf : "");
            sb_free(&args);
            if (strcmp(nl, lines[i]) != 0) changed = 1;
            sb_add(&sb, nl);
            free(nl);
        } else {
            sb_add(&sb, lines[i]);
        }
        sb_add(&sb, "\n");
    }
    ccs_pam_free_lines(lines, n);
    free(content);
    if (changed) txn_queue_fs_write(t, path, sb.buf ? sb.buf : "");
    sb_free(&sb);
    return changed;
}

static int fix_pam_unix_hardening(struct txn *t)
{
    int queued = 0;
    struct strvec empties = {0};
    char who[64];
    int n_empty = empty_password_accounts(who, sizeof(who), &empties);
    /* cp 画像（EV nullok=absent）：先锁定空密码账户再去 nullok，
     * 同一 txn 内动作按排队序执行，锁定步在所有 FS 写之前排队；
     * 任一锁定失败（RUN_REQ）整项回滚、nullok 保留，不留半成品。
     * shadow 不可读（未知）与无 EV 的通用画像仍拦截，并明示原因
     * （旧实现返 2 无原因，main 只报“前置条件不适用”，真机无从
     * 判断 nullok 为何没去掉）。 */
    int nullok_work = ccs_pam_profile_nullok_present();
    if (!nullok_work) {
        char **pf = NULL; int npf = pam_d_files(&pf);
        for (int i = 0; i < npf && !nullok_work; i++) {
            char *pc = NULL;
            if (eng_read(pf[i], &pc, NULL) == 0) {
                if (pam_unix_nullok_count(pc, NULL) > 0) nullok_work = 1;
                free(pc);
            }
        }
        for (int i = 0; i < npf; i++) free(pf[i]);
        free(pf);
    }
    int lock_empties = n_empty > 0 && nullok_ev_absent() && nullok_work;
    /* deep14 P0：空密码锁定豁免操作用户/唯一可用管理员；有
     * 账户因此锁不了时阻断去 nullok（去 nullok 后该账户无法
     * 登录=组合锁死），改 MANUAL 先设强口令。 */
    int guard_blocked = 0;
    if (lock_empties) {
        for (size_t i = 0; i < empties.n; i++)
            if (ccs_operator_protected(empties.v[i]))
                guard_blocked = 1;
        /* deep15 P0-2 batch final-state for empty-password locks */
        if (!ccs_usable_admin_path_excluding(empties.v, (int)empties.n, 0))
            guard_blocked = 1;
        if (guard_blocked) lock_empties = 0;
    }
    int block_nullok = nullok_work && n_empty != 0 && !lock_empties;
    if (lock_empties) {
        for (size_t i = 0; i < empties.n; i++) {
            const char *av[] = {"usermod", "-L", "--", empties.v[i], NULL};
            struct txn_step st;
            memset(&st, 0, sizeof(st));
            st.argv = av;
            st.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &st, 1, 1);
        }
        queued = 1;
    }
    sv_free(&empties);
    /* common-password use_authtok 需求先判定 */
    int need_authtok = 0;
    {
        char *c = NULL;
        if (read_text("/etc/pam.d/common-password", &c) == 0) {
            need_authtok = pam_unix_needs_use_authtok(c);
            free(c);
        }
    }
    char **files = NULL;
    int nf = pam_d_files(&files);
    if (nf == 0) {
        /* 无 pam.d 目录清单时回落 common-* 两文件 */
        for (int f = 0; PAM_UNIX_FILES[f]; f++) {
            int is_pw = strstr(PAM_UNIX_FILES[f], "common-password") != NULL;
            if (pam_unix_file_rewrite(t, RP(PAM_UNIX_FILES[f]),
                                      !block_nullok,
                                      is_pw && need_authtok))
                queued = 1;
        }
    }
    for (int i = 0; i < nf; i++) {
        const char *base = strrchr(files[i], '/');
        base = base ? base + 1 : files[i];
        int is_pw = strcmp(base, "common-password") == 0;
        if (pam_unix_file_rewrite(t, files[i], !block_nullok,
                                  is_pw && need_authtok))
            queued = 1;
        free(files[i]);
    }
    free(files);
    /* profile 同步（A-P1-4） */
    if (!block_nullok &&
        ccs_pam_profile_strip_token(t, "pam_unix.so", "nullok") > 0)
        queued = 1;
    if (!block_nullok &&
        ccs_pam_profile_strip_token(t, "pam_unix.so", "nullok_secure") > 0)
        queued = 1;
    if (need_authtok &&
        ccs_pam_profile_password_token(t, "pam_unix.so", NULL,
                                       "use_authtok") > 0)
        queued = 1;
    if (!queued) {
        if (n_empty < 0)
            ccs_fix_skip_reason_set("pam_unix_hardening：无法读取 /etc/shadow，未知是否存在空密码账户，"
                                    "为防锁死账户未去除 nullok（请以 root 重跑或先人工核查 shadow）");
        else if (guard_blocked)
            ccs_fix_skip_reason_set("pam_unix_hardening：空密码账户为操作用户或唯一可用管理员路径，"
                                    "未锁定也未去除 nullok（防组合锁死）：MANUAL 先设强口令后重跑");
        else if (block_nullok)
            ccs_fix_skip_reason_set("pam_unix_hardening：存在空密码账户且画像未声明 nullok=absent，"
                                    "未去除 nullok（先给空密码账户设密/锁定，或用 cp 画像自动锁定后去除）");
        return 2;
    }
    return 0;
}

/* ================= 6. separate_partitions 独立分区存在性（D 类） =================
 * 架构性：分区在装机时决定，运行期不可修，fix 恒返回 2；缺失只报 WARN。
 * 清单默认 /home /var /var/tmp /var/log，auditd 日志目录存在时再加 /var/log/audit；
 * [linux.partitions] required 可覆盖。数据源 /proc/mounts（沙箱下读 <root>/proc/mounts）。 */
static int mountpoint_present(const char *mounts, const char *mp)
{
    int n = 0, found = 0;
    char **lines = split_lines(mounts, &n);
    size_t ml = strlen(mp);
    for (int i = 0; i < n; i++) {
        const char *p = strchr(lines[i], ' ');           /* 第 2 列 = 挂载点 */
        if (!p) continue;
        p++;
        if (strncmp(p, mp, ml) == 0 && (p[ml] == ' ' || p[ml] == '\0')) found = 1;
    }
    free_lines(lines, n);
    return found;
}

static int scan_separate_partitions(struct findings *out)
{
    char *mounts = NULL;
    if (eng_read(RP("/proc/mounts"), &mounts, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /proc/mounts，无法判定分区布局");
        return 0;
    }
    int nreq = 0;
    char **req = cfg_get_list("linux.partitions", "required", &nreq);
    struct strvec want = {0};
    if (req && nreq > 0) {
        for (int i = 0; i < nreq; i++) sv_push_dup(&want, req[i]);
    } else {
        sv_push_dup(&want, "/home");
        sv_push_dup(&want, "/var");
        sv_push_dup(&want, "/var/tmp");
        sv_push_dup(&want, "/var/log");
        if (eng_is_directory(RP("/var/log/audit"))) sv_push_dup(&want, "/var/log/audit");
    }
    cfg_free_list(req, nreq);
    int missing = 0;
    for (size_t i = 0; i < want.n; i++) {
        if (!mountpoint_present(mounts, want.v[i])) {
            findings_add(out, F_WARN, "%s 不是独立分区（装机时决定，运行期不可修，仅报告）", want.v[i]);
            missing++;
        }
    }
    if (!missing) findings_add(out, F_PASS, "要求的目录均为独立分区");
    sv_free(&want);
    free(mounts);
    return 0;
}

static int fix_separate_partitions(struct txn *t)
{
    (void)t;
    return 2;   /* D 类：仅报告 */
}

/* ================= 7. duplicate_ids 账户/组唯一性（D 类） =================
 * 重复 UID 已由 accounts_hygiene 报告；这里补重复 GID、重复用户名、重复组名
 * （CIS 7.2.5-7.2.8）。修复要改 /etc/passwd、/etc/group 的账户归属，误改会让文件属主
 * 错位，故只报告，fix 恒返回 2。 */
static int scan_duplicate_ids(struct findings *out)
{
    int bad = 0, seen = 0, unreadable = 0;
    struct dupsrc { const char *path; const char *what_name; const char *what_id; } src[] = {
        {"/etc/passwd", "用户名", "UID"},
        {"/etc/group",  "组名",   "GID"},
        {"/etc/shadow", "shadow 用户名", "shadow"},
    };
    for (int s = 0; s < 3; s++) {
        char *c = NULL;
        if (read_text(src[s].path, &c) != 0) { unreadable++; continue; }
        seen = 1;
        int n = 0;
        char **lines = split_lines(c, &n);
        struct strvec names = {0}, ids = {0};
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i])) continue;
            /* name:x:id:... —— 取第 1、3 字段 */
            char *copy = xstrdup(lines[i]);
            char *f1 = copy, *f3 = NULL;
            char *colon = strchr(copy, ':');
            if (colon) {
                *colon = '\0';
                char *p2 = strchr(colon + 1, ':');
                if (p2) {
                    f3 = p2 + 1;
                    char *p3 = strchr(f3, ':');
                    if (p3) *p3 = '\0';
                }
            }
            if (f3 && *f1 && *f3) {
                for (size_t k = 0; k < names.n; k++)
                    if (strcmp(names.v[k], f1) == 0) {
                        findings_add(out, F_WARN, "重复%s：%s（%s）", src[s].what_name, f1, src[s].path);
                        bad++;
                    }
                /* UID 重复归 accounts_hygiene；GID 重复在这里报 */
                if (s == 1) {
                    for (size_t k = 0; k < ids.n; k++)
                        if (strcmp(ids.v[k], f3) == 0) {
                            findings_add(out, F_WARN, "重复 %s %s：%s 与 %s 共用（%s）",
                                         src[s].what_id, f3, f1, "已列出的组", src[s].path);
                            bad++;
                            break;
                        }
                }
                sv_push_dup(&names, f1);
                sv_push_dup(&ids, f3);
            }
            free(copy);
        }
        sv_free(&names);
        sv_free(&ids);
        free_lines(lines, n);
        free(c);
    }
    if (!seen) findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd 与 /etc/group");
    else if (unreadable)
        findings_add(out, F_WARN, "%d 个账户文件不可读，重复判定不完整（请以 root 复扫）", unreadable);
    else if (!bad) findings_add(out, F_PASS, "用户名、组名、GID 均无重复（UID 重复由 accounts_hygiene 检查）");
    return 0;
}

static int fix_duplicate_ids(struct txn *t)
{
    (void)t;
    return 2;   /* D 类：仅报告（改账户归属会让文件属主错位，须人工逐项处理） */
}

/* ---------- cis_file_access（deep14 F CIS 对照新增） ----------
 * 目录内文件访问面：apt 密钥/源/auth 文件、sshd_config.d、
 * audit 配置/日志/工具（Debian CIS 1.2.1.3/1.2.1.6/1.2.1.9、
 * 5.1.1、6.2.4.x；Mint 6.2.4.x）。目录本身由 permissions
 * 基线覆盖。口径：只收紧不放宽（cur & ~max 才 FAIL/fix chmod
 * 到 max，保留更严模式）；属主非 root 只 WARN 不 chown（audit
 * 日志属主 root、工具 root 为 CIS 目标，chown 迁移人工确认）；
 * 缺失目录跳过（组件未装不 FAIL）；单次 fix 上限 64。 */
struct cis_access_dir { const char *dir; unsigned max_mode; };
static const struct cis_access_dir CIS_ACCESS_DIRS[] = {
    {"/etc/apt/trusted.gpg.d", 0644},
    {"/etc/apt/auth.conf.d", 0640},
    {"/usr/share/keyrings", 0644},
    {"/etc/apt/sources.list.d", 0644},
    {"/etc/ssh/sshd_config.d", 0600},
    {"/etc/audit", 0640},
    {"/etc/audit/rules.d", 0640},
    {"/var/log/audit", 0640},
    {NULL, 0}
};
static const char *const CIS_AUDIT_TOOLS[] = {
    "/sbin/auditctl", "/sbin/aureport", "/sbin/ausearch",
    "/sbin/autrace", "/sbin/auditd", "/usr/sbin/auditctl",
    "/usr/sbin/aureport", "/usr/sbin/ausearch",
    "/usr/sbin/autrace", "/usr/sbin/auditd", NULL
};
static void cis_queue_chmod(struct txn *t, const char *abs, unsigned mode)
{
    char ms[16];
    snprintf(ms, sizeof(ms), "%04o", mode);
    const char *av[] = {"chmod", ms, RP(abs), NULL};
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av;
    st.onfail = ONFAIL_CONTINUE;
    txn_queue_run_steps(t, &st, 1, 0);
}
static int scan_cis_file_access(struct findings *out)
{
    int checked = 0, bad = 0;
    for (int d = 0; CIS_ACCESS_DIRS[d].dir; d++) {
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(RP(CIS_ACCESS_DIRS[d].dir), &names, &nn) != 0)
            continue;
        for (size_t i = 0; i < nn; i++) {
            char *abs = str_fmt("%s/%s", CIS_ACCESS_DIRS[d].dir, names[i]);
            struct stat st;
            if (lstat(RP(abs), &st) == 0 && S_ISREG(st.st_mode)) {
                checked++;
                unsigned cur = (unsigned)(st.st_mode & 07777);
                if (cur & ~CIS_ACCESS_DIRS[d].max_mode) {
                    if (bad < 20)
                        findings_add(out, F_FAIL,
                                     "%s 权限 %04o 宽于 CIS 上限 %04o（fix 只收紧）",
                                     abs, cur, CIS_ACCESS_DIRS[d].max_mode);
                    bad++;
                }
                if (st.st_uid != 0)
                    findings_add(out, F_WARN,
                                 "%s 属主 uid=%u（CIS 目标 root，只审计不 chown）",
                                 abs, (unsigned)st.st_uid);
            }
            free(abs);
        }
        eng_listdir_free(names, nn);
    }
    /* /var/log/audit 目录本身 <=0750（CIS 6.2.4.1/6.2.4.4） */
    {
        struct stat st;
        if (lstat(RP("/var/log/audit"), &st) == 0 && S_ISDIR(st.st_mode)) {
            checked++;
            unsigned cur = (unsigned)(st.st_mode & 07777);
            if (cur & ~0750u) {
                findings_add(out, F_FAIL,
                             "/var/log/audit 目录权限 %04o 宽于 CIS 上限 0750", cur);
                bad++;
            }
        }
    }
    for (int i = 0; CIS_AUDIT_TOOLS[i]; i++) {
        struct stat st;
        if (lstat(RP(CIS_AUDIT_TOOLS[i]), &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        checked++;
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur & ~0755u) {
            findings_add(out, F_FAIL,
                         "audit 工具 %s 权限 %04o 宽于 CIS 上限 0755",
                         CIS_AUDIT_TOOLS[i], cur);
            bad++;
        }
        if (st.st_uid != 0)
            findings_add(out, F_WARN,
                         "audit 工具 %s 属主 uid=%u（CIS 目标 root，只审计）",
                         CIS_AUDIT_TOOLS[i], (unsigned)st.st_uid);
    }
    if (checked == 0)
        findings_add(out, F_UNSUPPORTED,
                     "未发现 apt/sshd/audit 访问面文件，无法判定");
    else if (bad == 0)
        findings_add(out, F_PASS,
                     "CIS 文件访问面 %d 个文件权限全部不宽于上限", checked);
    else if (bad > 20)
        findings_add(out, F_WARN, "CIS 文件访问面过宽共 %d 个（仅列前 20）", bad);
    return 0;
}
static int fix_cis_file_access(struct txn *t)
{
    int queued = 0;
    for (int d = 0; CIS_ACCESS_DIRS[d].dir && queued < 64; d++) {
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(RP(CIS_ACCESS_DIRS[d].dir), &names, &nn) != 0)
            continue;
        for (size_t i = 0; i < nn && queued < 64; i++) {
            char *abs = str_fmt("%s/%s", CIS_ACCESS_DIRS[d].dir, names[i]);
            struct stat st;
            if (lstat(RP(abs), &st) == 0 && S_ISREG(st.st_mode) &&
                ((unsigned)(st.st_mode & 07777) & ~CIS_ACCESS_DIRS[d].max_mode)) {
                cis_queue_chmod(t, abs, (unsigned)(st.st_mode & 07777) & CIS_ACCESS_DIRS[d].max_mode);
                queued++;
            }
            free(abs);
        }
        eng_listdir_free(names, nn);
    }
    {
        struct stat st;
        if (queued < 64 && lstat(RP("/var/log/audit"), &st) == 0 &&
            S_ISDIR(st.st_mode) &&
            ((unsigned)(st.st_mode & 07777) & ~0750u)) {
            cis_queue_chmod(t, "/var/log/audit", (unsigned)(st.st_mode & 07777) & 0750u);
            queued++;
        }
    }
    for (int i = 0; CIS_AUDIT_TOOLS[i] && queued < 64; i++) {
        struct stat st;
        if (lstat(RP(CIS_AUDIT_TOOLS[i]), &st) == 0 && S_ISREG(st.st_mode) &&
            ((unsigned)(st.st_mode & 07777) & ~0755u)) {
            cis_queue_chmod(t, CIS_AUDIT_TOOLS[i], (unsigned)(st.st_mode & 07777) & 0755u);
            queued++;
        }
    }
    return queued ? 0 : 2;
}

/* ---------- 注册表 ---------- */
const struct check_item linux_v2s_checks[] = {
    {"mta_local_only",         "MTA 仅本地投递",     "services", RISK_MED, scan_mta_local_only,         fix_mta_local_only},
    {"login_screen_hardening", "登录界面加固",       "desktop",  RISK_LOW, scan_login_screen_hardening, fix_login_screen_hardening},
    {"legacy_components",      "遗留组件",           "security", RISK_MED, scan_legacy_components,      fix_legacy_components},
    {"bluetooth_service",      "蓝牙服务",           "services", RISK_LOW, scan_bluetooth_service,      fix_bluetooth_service},
    {"pam_unix_hardening",     "pam_unix 强化",      "accounts", RISK_MED, scan_pam_unix_hardening,     fix_pam_unix_hardening},
    {"separate_partitions",    "独立分区",           "system",   RISK_LOW, scan_separate_partitions,    fix_separate_partitions},
    {"duplicate_ids",          "账户/组唯一性",      "accounts", RISK_LOW, scan_duplicate_ids,          fix_duplicate_ids},
    {"cis_file_access",        "CIS 文件访问面",     "files",    RISK_LOW, scan_cis_file_access,        fix_cis_file_access},
};
const int linux_v2s_checks_count = (int)(sizeof(linux_v2s_checks) / sizeof(linux_v2s_checks[0]));
