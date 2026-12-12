/* checks.c — BSD 检查项（设计文档 §4 首版 6 项 + M5 补齐 4 项，共 10 项）。
 *
 * 平台定位：FreeBSD 为主，OpenBSD 兼顾。服务管理的系统差异
 * （FreeBSD sysrc/service vs OpenBSD rcctl）由 engine 语义层收敛
 * （eng_service 查询 / SVC 动词排队），vendor 不按发行版分叉拼命令；
 * 账户创建/删除命令的 argv 顺序差异是 eng 层未封装的操作，按
 * eng_probe 的 os 字段选择 argv 形态（仍是 argv 直传，不进 shell 串）。
 *
 * 通则（与 Linux vendor 一致）：
 * - scan 只读：eng_read/eng_listdir/eng_service 查询 + C 解析，绝不写系统。
 * - fix 只向 txn 排队动作（FS 动词/RUN 步骤/QUARANTINE/SVC），不直接调
 *   eng_service 执行变更、不拼 shell 命令串；动态值一律走 argv 步骤。
 * - 能力缺失（无漏洞库、无 pkg 工具等）→ F_UNSUPPORTED（FAIL-with-reason），
 *   绝不盲目执行。
 * - 文件路径经 RP() 加前缀：默认恒等；CCS_AUDIT_ROOT 环境变量与 Linux
 *   checks 同名，仅供将来 VM 沙箱/离线验证使用。
 * - 配置分段为 [bsd.*]（见 docs/bsd.md 的键表）。
 */
#include "checks.h"
#include "../../config.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../util.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef _WIN32
/* MinGW 无 uid_t（F1，deep7）：占位 int，与 txn.c /
 * vendor/linux/checks.c 同口径（Windows 无 POSIX 属主概念；
 * pw_ent.uid 本身是 long，此处只作比较用）。glibc 已定义 uid_t
 * 时（__uid_t_defined，桩头检查环境）不再重复定义，避免冲突。
 * 本文件在 Windows 构建中仍参与编译（Makefile SRC 无条件列入），
 * 其检查项在 Windows 宿主上永不被选中执行（见 util.h），只求可编译。
 * 真实 MinGW 未验证。 */
#ifndef __uid_t_defined
typedef int uid_t;
#endif
#endif

/* ---------- 通用辅助（与 linux/checks.c 同构的本地副本） ---------- */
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
        sv_push(&sv, xstrndup(p, (size_t)(nl - p)));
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

static int line_token(const char *line, int k, char *buf, size_t bufsz)
{
    const char *p = line;
    for (int i = 0; i <= k; i++) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) return -1;
        const char *s = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (i == k) {
            size_t len = (size_t)(p - s);
            if (len >= bufsz) len = bufsz - 1;
            memcpy(buf, s, len);
            buf[len] = '\0';
            return 0;
        }
    }
    return -1;
}

static int line_is_data(const char *line)
{
    while (*line == ' ' || *line == '\t') line++;
    return *line != '\0' && *line != '#';
}

/* "key<空白/=>value" 型配置文件查 key（大小写不敏感版供 sshd 用），
 * 返回 malloc'd value 或 NULL */
static char *kv_find_ex(const char *content, const char *key, int ci)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *result = NULL;
    size_t kl = strlen(key);
    for (int i = 0; i < n && !result; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        int eq = ci ? (strncasecmp(p, key, kl) == 0) : (strncmp(p, key, kl) == 0);
        if (!eq) continue;
        const char *v = p + kl;
        if (*v != ' ' && *v != '\t' && *v != '=') continue;
        while (*v == ' ' || *v == '\t' || *v == '=') v++;
        result = xstrdup(trim((char *)v));
    }
    free_lines(lines, n);
    return result;
}

static int cfg_list_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++) if (strcmp(list[i], s) == 0) return 1;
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

/* ---- passwd / group 解析（BSD /etc/passwd 字段与 Linux 同构） ---- */
struct pw_ent { char *name, *passwd, *home, *shell; long uid, gid; };
struct pw_list { struct pw_ent *v; int n; };

static void pw_free(struct pw_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free(l->v[i].name); free(l->v[i].passwd); free(l->v[i].home); free(l->v[i].shell);
    }
    free(l->v);
    l->v = NULL; l->n = 0;
}

static int pw_load(struct pw_list *l)
{
    char *content = NULL;
    if (eng_read(RP("/etc/passwd"), &content, NULL) != 0) return -1;
    memset(l, 0, sizeof(*l));
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int i = 0; i < n; i++) {
        char *line = lines[i];
        if (!line_is_data(line)) continue;
        /* name:passwd:uid:gid:gecos:home:shell；空字段保留（如空 gecos），
         * 恰好 7 段且末段不含 ':'（多余字段视为畸形行）；uid/gid 严格数字。 */
        char *fields[7];
        char *copy = xstrdup(line);
        int nf = ccs_split_colon(copy, fields, 7);
        if (nf == 7 && strchr(fields[6], ':') == NULL && fields[0][0]) {
            char *end = NULL;
            long uid = strtol(fields[2], &end, 10);
            int uid_ok = (end != fields[2] && *end == '\0' &&
                          isdigit((unsigned char)fields[2][0]) && uid >= 0);
            long gid = strtol(fields[3], &end, 10);
            int gid_ok = (end != fields[3] && *end == '\0' &&
                          isdigit((unsigned char)fields[3][0]) && gid >= 0);
            if (uid_ok && gid_ok) {
                l->v = xrealloc(l->v, (size_t)(l->n + 1) * sizeof(struct pw_ent));
                struct pw_ent *e = &l->v[l->n++];
                e->name = xstrdup(fields[0]);
                e->passwd = xstrdup(fields[1]);
                e->uid = uid;
                e->gid = gid;
                e->home = xstrdup(fields[5]);
                e->shell = xstrdup(fields[6]);
            }
        }
        free(copy);
    }
    free_lines(lines, n);
    return 0;
}

/* 查 /etc/group 中某组的 gid 与成员表（成员为 malloc'd 数组）；
 * 返回 0=找到，-1=无该组/读失败。主键组（passwd gid 命中）成员由调用方补。 */
static int group_lookup(const char *gname, long *gid_out, char ***members_out, int *nm_out)
{
    char *content = NULL;
    if (eng_read(RP("/etc/group"), &content, NULL) != 0) return -1;
    int n = 0, found = -1;
    char **lines = split_lines(content, &n);
    struct strvec ms = {0};
    long gid = -1;
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *copy = xstrdup(lines[i]);
        char *f[4];
        int nf = ccs_split_colon(copy, f, 4);
        /* 恰好 4 段、成员段不含 ':'（多余字段视为畸形行）；gid 严格数字。 */
        if (nf == 4 && strchr(f[3], ':') == NULL && strcmp(f[0], gname) == 0) {
            char *end = NULL;
            long g = strtol(f[2], &end, 10);
            if (end == f[2] || *end != '\0' || !isdigit((unsigned char)f[2][0]) || g < 0) {
                free(copy);
                continue;
            }
            found = 0;
            gid = g;
            if (f[3][0]) {
                char *msave = NULL;
                for (char *m = strtok_r(f[3], ",", &msave); m; m = strtok_r(NULL, ",", &msave))
                    if (*m) sv_push_dup(&ms, m);
            }
        }
        free(copy);
        if (found == 0) break;
    }
    free_lines(lines, n);
    free(content);
    if (found != 0) { sv_free(&ms); return -1; }
    if (gid_out) *gid_out = gid;
    *members_out = ms.v;
    *nm_out = (int)ms.n;
    return 0;
}

static const char *const SUSPICIOUS_MARKERS[] = {
    "/tmp/", "/dev/shm/", "/var/tmp/", "curl ", "wget ", "base64", "/dev/tcp/", "nc -",
    "chmod +x", "python -c", "perl -e", "sh -i", NULL
};

static int content_suspicious(const char *content)
{
    for (int i = 0; SUSPICIOUS_MARKERS[i]; i++)
        if (strstr(content, SUSPICIOUS_MARKERS[i])) return 1;
    return 0;
}

#define SUSPICIOUS_ERE "(/tmp/|/dev/shm/|/var/tmp/|curl |wget |base64 -d|/dev/tcp/|nc -)"

/* ================= 1. bsd_login_conf login.conf 账户策略 =================
 * FreeBSD/OpenBSD 的 /etc/login.conf：default 登录类的能力字段
 * （冒号分隔、反斜杠续行）。判定字段：
 *   minpasswordlen  最小口令长度（目标 ≥ [bsd.login] min_password_len，默认 14）
 *   passwordtime    口令最长有效期（值如 90d/12w/1y；目标 ≤ max_password_days，默认 90 天）
 *   passwd_format / localcipher  口令哈希算法（des/md5/old 判 FAIL） */
static char *lc_find(const char *content, const char *field)
{
    /* 字段以 ":field=" 形态出现（行首制表符后冒号引导） */
    char pat[64];
    snprintf(pat, sizeof(pat), ":%s=", field);
    const char *hit = strstr(content, pat);
    if (!hit) {
        /* 兜底：字段位于续行行首（无冒号前缀的少见排版） */
        snprintf(pat, sizeof(pat), "%s=", field);
        hit = strstr(content, pat);
        if (!hit) return NULL;
    } else {
        hit += 1; /* 跳过冒号，下同 */
    }
    const char *v = hit + strlen(field) + 1;
    const char *e = v;
    while (*e && *e != ':' && *e != '\\' && *e != '\n') e++;
    return xstrndup(v, (size_t)(e - v));
}

/* 把 "Nd/Nw/Ny/纯秒数" 形式的 passwordtime 换算成天；解析失败返回 -1 */
static long passwordtime_days(const char *v)
{
    if (!v || !*v) return -1;
    char *end = NULL;
    long x = strtol(v, &end, 10);
    if (end == v) return -1;
    if (!end || !*end) return x / 86400; /* 无后缀按秒 */
    switch (*end) {
    case 'd': return x;
    case 'w': return x * 7;
    case 'm': return x * 30;
    case 'y': return x * 365;
    case 'h': return x / 24;
    case 's': return x / 86400;
    }
    return -1;
}

static int scan_login_conf(struct findings *out)
{
    char *content = NULL;
    if (eng_read(RP("/etc/login.conf"), &content, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/login.conf，无法判定 login.conf 账户策略");
        return 0;
    }
    long tlen = cfg_get_int("bsd.login", "min_password_len", 14);
    long tdays = cfg_get_int("bsd.login", "max_password_days", 90);

    char *v = lc_find(content, "minpasswordlen");
    if (!v) findings_add(out, F_FAIL, "login.conf 未设置 minpasswordlen（口令长度无下限，目标 ≥%ld）", tlen);
    else {
        long x = strtol(v, NULL, 10);
        if (x < tlen) findings_add(out, F_FAIL, "login.conf minpasswordlen=%ld（目标 ≥%ld）", x, tlen);
        else findings_add(out, F_PASS, "login.conf minpasswordlen=%ld 符合目标 ≥%ld", x, tlen);
        free(v);
    }
    v = lc_find(content, "passwordtime");
    if (!v) findings_add(out, F_FAIL, "login.conf 未设置 passwordtime（口令永不过期，目标 ≤%ld 天）", tdays);
    else {
        long d = passwordtime_days(v);
        if (d < 0) findings_add(out, F_WARN, "login.conf passwordtime=%s 无法解析为天数", v);
        else if (d > tdays) findings_add(out, F_FAIL, "login.conf passwordtime=%s（约 %ld 天，目标 ≤%ld 天）", v, d, tdays);
        else findings_add(out, F_PASS, "login.conf passwordtime=%s（约 %ld 天）符合目标 ≤%ld 天", v, d, tdays);
        free(v);
    }
    /* 哈希算法：FreeBSD passwd_format / OpenBSD localcipher 二者取其一 */
    v = lc_find(content, "passwd_format");
    if (!v) { free(v); v = lc_find(content, "localcipher"); }
    if (!v) {
        findings_add(out, F_WARN, "login.conf 未显式设置 passwd_format/localcipher（口令哈希算法取系统默认）");
    } else if (strcmp(v, "des") == 0 || strcmp(v, "md5") == 0 || strcmp(v, "old") == 0) {
        findings_add(out, F_FAIL, "login.conf 口令哈希算法过弱：%s", v);
    } else {
        findings_add(out, F_PASS, "login.conf 口令哈希算法：%s", v);
    }
    free(v);
    free(content);
    return 0;
}

/* 在 login.conf 内容中设定字段：已有则原位替换值，没有则插入到
 * default 类首行之后（找不到 default 类则不动，返回未修改标记）。 */
static char *lc_set(const char *content, const char *field, const char *value, int *changed)
{
    *changed = 0;
    char pat[64];
    snprintf(pat, sizeof(pat), ":%s=", field);
    const char *hit = strstr(content, pat);
    struct sbuf sb;
    sb_init(&sb);
    if (hit) {
        const char *v = hit + strlen(pat);
        const char *e = v;
        while (*e && *e != ':' && *e != '\\' && *e != '\n') e++;
        if ((size_t)(e - v) == strlen(value) && strncmp(v, value, (size_t)(e - v)) == 0) {
            sb_add(&sb, content);
            return sb.buf ? sb.buf : xstrdup("");
        }
        sb_addn(&sb, content, (size_t)(hit - content));
        sb_add(&sb, pat);
        sb_add(&sb, value);
        sb_add(&sb, e);
        *changed = 1;
        return sb.buf ? sb.buf : xstrdup("");
    }
    /* 插入到 "default:\" 行之后 */
    const char *dl = strstr(content, "default:");
    if (!dl) { sb_add(&sb, content); return sb.buf ? sb.buf : xstrdup(""); }
    const char *nl = strchr(dl, '\n');
    if (!nl) { sb_add(&sb, content); return sb.buf ? sb.buf : xstrdup(""); }
    sb_addn(&sb, content, (size_t)(nl + 1 - content));
    sb_addf(&sb, "\t:%s=%s:\\\n", field, value);
    sb_add(&sb, nl + 1);
    *changed = 1;
    return sb.buf ? sb.buf : xstrdup("");
}

static int fix_login_conf(struct txn *t)
{
    char *content = NULL;
    if (eng_read(RP("/etc/login.conf"), &content, NULL) != 0) return 1;
    long tlen = cfg_get_int("bsd.login", "min_password_len", 14);
    long tdays = cfg_get_int("bsd.login", "max_password_days", 90);
    int changed = 0, c1 = 0, c2 = 0;
    char *v1 = str_fmt("%ld", tlen);
    char *step = lc_set(content, "minpasswordlen", v1, &c1);
    char *v2 = str_fmt("%ldd", tdays);
    char *next = lc_set(step, "passwordtime", v2, &c2);
    changed = c1 || c2;
    if (changed) txn_queue_fs_write(t, RP("/etc/login.conf"), next);
    /* login.conf 变更需重建数据库（FreeBSD/OpenBSD 均用 cap_mkdb），argv 直传 */
    if (changed) {
        char *dbpath = rp_alloc("/etc/login.conf");
        const char *av[] = {"cap_mkdb", dbpath, NULL};
        struct txn_step steps[1];
        memset(steps, 0, sizeof(steps));
        steps[0].argv = av;
        steps[0].onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t, steps, 1, 1);
        free(dbpath);
    }
    free(v1); free(v2); free(step); free(next); free(content);
    return 0;
}

/* ================= 2. bsd_sshd_baseline sshd 基线 ================= */
static void sshd_check_key(struct findings *out, const char *content, const char *key,
                           const char *want, int absent_is_fail)
{
    char *v = kv_find_ex(content, key, 1);
    if (!v) {
        findings_add(out, absent_is_fail ? F_FAIL : F_WARN,
                     "sshd %s 未显式设置（目标 %s）", key, want);
        return;
    }
    if (strcasecmp(v, want) == 0) findings_add(out, F_PASS, "sshd %s=%s 符合目标", key, v);
    else if (strcmp(key, "PermitRootLogin") == 0 && strcasecmp(v, "prohibit-password") == 0)
        findings_add(out, F_WARN, "sshd PermitRootLogin=prohibit-password（仅禁口令登录，目标 no）");
    else findings_add(out, F_FAIL, "sshd %s=%s（目标 %s）", key, v, want);
    free(v);
}

static int scan_sshd_baseline(struct findings *out)
{
    char *sshd = NULL;
    if (eng_read(RP("/etc/ssh/sshd_config"), &sshd, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/ssh/sshd_config（sshd 未安装或需 root）");
        return 0;
    }
    sshd_check_key(out, sshd, "PermitRootLogin", "no", 0);
    sshd_check_key(out, sshd, "PermitEmptyPasswords", "no", 0);
    sshd_check_key(out, sshd, "X11Forwarding", "no", 0);
    long tma = cfg_get_int("bsd.ssh", "max_auth_tries", 4);
    char *v = kv_find_ex(sshd, "MaxAuthTries", 1);
    if (!v) findings_add(out, F_FAIL, "sshd MaxAuthTries 未设置（默认 6，目标 ≤%ld）", tma);
    else {
        long x = strtol(v, NULL, 10);
        if (x > tma) findings_add(out, F_FAIL, "sshd MaxAuthTries=%ld（目标 ≤%ld）", x, tma);
        else findings_add(out, F_PASS, "sshd MaxAuthTries=%ld 符合目标 ≤%ld", x, tma);
        free(v);
    }
    free(sshd);
    return 0;
}

static int fix_sshd_baseline(struct txn *t)
{
    const char *path = RP("/etc/ssh/sshd_config");
    if (!eng_is_regular_file(path)) return 2;
    txn_queue_fs_set(t, path, "PermitRootLogin", "PermitRootLogin no");
    txn_queue_fs_set(t, path, "PermitEmptyPasswords", "PermitEmptyPasswords no");
    txn_queue_fs_set(t, path, "X11Forwarding", "X11Forwarding no");
    long tma = cfg_get_int("bsd.ssh", "max_auth_tries", 4);
    char *line = str_fmt("MaxAuthTries %ld", tma);
    txn_queue_fs_set(t, path, "MaxAuthTries", line);
    free(line);
    if (eng_is_executable_file("/usr/sbin/sshd")) {
        const char *av[] = {"/usr/sbin/sshd", "-t", NULL};
        struct txn_step vs[1];
        memset(vs, 0, sizeof(vs));
        vs[0].argv = av;
        vs[0].onfail = ONFAIL_ABORT;
        txn_queue_validate_steps(t, vs, 1);
    }
    return 0;
}

/* ================= 3. bsd_rc_services rc 服务基线 =================
 * 判定经 eng_service 语义查询（IS_ENABLED/IS_ACTIVE）；engine 在当前
 * 构建不可用（返回负值）时回退解析 rc.conf 的 <unit>_enable（FreeBSD
 * 语义），运行状态未知则降为 WARN，不冒充已判定。
 * fix 一律经 SVC 动词排队（STOP + DISABLE），不直接调 eng_service。 */
static const char *const DEFAULT_BSD_DENY_SERVICES[] = {
    "telnetd", "ftpd", "nfsd", "rpcbind", NULL
};

/* rc.conf 变量名清洗：非字母数字转 '_'（与 rc.subr 的 name 清洗一致） */
static void rc_var_name(const char *unit, char *buf, size_t bufsz)
{
    size_t i = 0;
    const char *u = unit;
    if (ends_with(u, ".service")) { /* 容忍 Linux 风格后缀 */
        size_t l = strlen(u) - strlen(".service");
        char *tmp = xstrndup(u, l);
        u = tmp;
        for (; u[i] && i + 1 < bufsz; i++)
            buf[i] = isalnum((unsigned char)u[i]) ? u[i] : '_';
        buf[i] = '\0';
        free(tmp);
        return;
    }
    for (; u[i] && i + 1 < bufsz; i++)
        buf[i] = isalnum((unsigned char)u[i]) ? u[i] : '_';
    buf[i] = '\0';
}

/* 解析 rc.conf 类文件查 <unit>_enable：1=YES 类，0=其他/未设置，-1=文件不可读 */
static int rc_conf_unit_enabled(const char *unit)
{
    char var[128];
    rc_var_name(unit, var, sizeof(var));
    char key[160];
    snprintf(key, sizeof(key), "%s_enable", var);
    const char *files[] = {"/etc/rc.conf.local", "/etc/rc.conf", NULL};
    int readable = 0;
    for (int i = 0; files[i]; i++) {
        char *content = NULL;
        if (eng_read(RP(files[i]), &content, NULL) != 0) continue;
        readable = 1;
        char *v = kv_find_ex(content, key, 0);
        free(content);
        if (v) {
            /* rc.conf.local 覆盖 rc.conf：先命中的文件为准 */
            char *t = v;
            while (*t == '"' || *t == '\'') t++;
            int yes = strcasecmp(t, "YES") == 0 || strcasecmp(t, "TRUE") == 0 ||
                      strcasecmp(t, "ON") == 0 || strcmp(t, "1") == 0;
            free(v);
            return yes ? 1 : 0;
        }
    }
    return readable ? 0 : -1;
}

static int scan_rc_services(struct findings *out)
{
    int nd = 0, nb = 0;
    char **deny = load_list_or("bsd.services", "deny_services", DEFAULT_BSD_DENY_SERVICES, &nd);
    char **biz = cfg_get_list("bsd.services", "business_allowlist", &nb);
    if (!deny || nd == 0) {
        findings_add(out, F_WARN, "未配置 [bsd.services] deny_services 清单");
        cfg_free_list(deny, nd); cfg_free_list(biz, nb);
        return 0;
    }
    for (int i = 0; i < nd; i++) {
        if (biz && cfg_list_has(biz, nb, deny[i])) {
            findings_add(out, F_PASS, "服务 %s 在业务白名单内，豁免", deny[i]);
            continue;
        }
        int en = eng_service(ENGSVC_IS_ENABLED, deny[i], NULL);
        int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
        if (en == 0 || ac == 0) {
            findings_add(out, F_FAIL, "危险服务 %s 处于%s状态", deny[i], en == 0 ? "已启用" : "运行中");
        } else if (en == 1 && ac == 1) {
            findings_add(out, F_PASS, "危险服务 %s 未启用未运行", deny[i]);
        } else {
            /* engine 查询不可用：回退 rc.conf 语义（仅覆盖启用状态） */
            int rc = rc_conf_unit_enabled(deny[i]);
            if (rc == 1)
                findings_add(out, F_FAIL, "危险服务 %s 在 rc.conf 中已启用（%s_enable=YES）", deny[i], deny[i]);
            else if (rc == 0)
                findings_add(out, F_WARN, "服务 %s 引擎查询不可用；rc.conf 未启用，运行状态未知", deny[i]);
            else
                findings_add(out, F_UNSUPPORTED, "服务 %s 状态无法判定（engine 不可用且 rc.conf 不可读）", deny[i]);
        }
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    return 0;
}

static int fix_rc_services(struct txn *t)
{
    int nd = 0, nb = 0;
    char **deny = load_list_or("bsd.services", "deny_services", DEFAULT_BSD_DENY_SERVICES, &nd);
    char **biz = cfg_get_list("bsd.services", "business_allowlist", &nb);
    int queued = 0;
    if (deny) {
        for (int i = 0; i < nd; i++) {
            if (biz && cfg_list_has(biz, nb, deny[i])) continue;
            int en = eng_service(ENGSVC_IS_ENABLED, deny[i], NULL);
            int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
            int rc = (en < 0 && ac < 0) ? rc_conf_unit_enabled(deny[i]) : 0;
            if (en == 1 && ac == 1) continue;      /* 已禁用且未运行 */
            if (en < 0 && ac < 0 && rc == 0) continue; /* 引擎不可用且 rc.conf 未启用 */
            txn_queue_svc(t, ENGSVC_STOP, deny[i]);
            txn_queue_svc(t, ENGSVC_DISABLE, deny[i]);
            queued = 1;
        }
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    return queued ? 0 : 2;
}

/* ================= 4. bsd_sysctl 内核参数 =================
 * 基线以 FreeBSD security.bsd.* / net.inet.* 为主；OpenBSD 无对应键的
 * 条目按"参数不存在"WARN 处理，不判 FAIL。持久化走 /etc/sysctl.conf。 */
static const char *const BSD_SYSCTL_BASELINE[] = {
    "security.bsd.see_other_uids=0",
    "security.bsd.see_other_gids=0",
    "security.bsd.unprivileged_read_msgbuf=0",
    "security.bsd.hardlink_check_uid=1",
    "security.bsd.hardlink_check_gid=1",
    "net.inet.tcp.blackhole=2",
    "net.inet.udp.blackhole=1",
    "net.inet.icmp.drop_redirect=1",
    "net.inet.ip.redirect=0",
    "net.inet.ip.accept_sourceroute=0",
    NULL
};

static int collect_bsd_sysctl(struct strvec *out)
{
    int nc = 0;
    char **cfg = cfg_get_list("bsd.sysctl", "params", &nc);
    if (cfg && nc > 0) {
        for (int i = 0; i < nc; i++) sv_push_dup(out, cfg[i]);
        cfg_free_list(cfg, nc);
    } else {
        cfg_free_list(cfg, nc);
        for (int i = 0; BSD_SYSCTL_BASELINE[i]; i++) sv_push_dup(out, BSD_SYSCTL_BASELINE[i]);
    }
    return (int)out->n;
}

static void split_kv(const char *kv, char *key, size_t ksz, char *val, size_t vsz)
{
    const char *eq = strchr(kv, '=');
    if (!eq) { snprintf(key, ksz, "%s", kv); val[0] = '\0'; return; }
    size_t kl = (size_t)(eq - kv);
    if (kl >= ksz) kl = ksz - 1;
    memcpy(key, kv, kl);
    key[kl] = '\0';
    snprintf(val, vsz, "%s", eq + 1);
}

/* 运行时值经 argv 直传 sysctl -n 查询（scan 只读原语） */
static int bsd_sysctl_current(const char *key, char *buf, size_t bufsz)
{
    const char *argv[] = {"sysctl", "-n", key, NULL};
    EngResult r = eng_shell_argv(argv);
    if (r.rc != 0 || !r.out) { eng_result_free(&r); return -1; }
    char *t = trim(r.out);
    snprintf(buf, bufsz, "%s", t);
    eng_result_free(&r);
    return 0;
}

static int scan_bsd_sysctl(struct findings *out)
{
    struct strvec params = {0};
    collect_bsd_sysctl(&params);
    int bad = 0;
    for (size_t i = 0; i < params.n; i++) {
        char key[128], want[64], cur[128];
        split_kv(params.v[i], key, sizeof(key), want, sizeof(want));
        if (bsd_sysctl_current(key, cur, sizeof(cur)) != 0) {
            findings_add(out, F_WARN, "内核参数不存在或不可读：%s（该平台可能无此键）", key);
            continue;
        }
        if (strcmp(cur, want) != 0) {
            findings_add(out, F_FAIL, "%s = %s（目标 %s）", key, cur, want);
            bad++;
        }
    }
    if (bad == 0) findings_add(out, F_PASS, "%d 个内核参数全部符合基线（不存在的键以 WARN 单列）", (int)params.n);
    sv_free(&params);
    return 0;
}

static int fix_bsd_sysctl(struct txn *t)
{
    struct strvec params = {0};
    collect_bsd_sysctl(&params);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
    for (size_t i = 0; i < params.n; i++) {
        char key[128], want[64], cur[128];
        split_kv(params.v[i], key, sizeof(key), want, sizeof(want));
        if (bsd_sysctl_current(key, cur, sizeof(cur)) != 0) continue; /* 无此键不落盘 */
        if (strcmp(cur, want) == 0) continue;
        char *line = str_fmt("%s=%s", key, want);
        txn_queue_fs_set(t, RP("/etc/sysctl.conf"), key, line);
        free(line);
        if (nsteps == capsteps) {
            capsteps = capsteps ? capsteps * 2 : 8;
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
        }
        const char **av = xmalloc(3 * sizeof(char *));
        av[0] = "sysctl";
        av[1] = str_fmt("%s=%s", key, want);
        av[2] = NULL;
        memset(&steps[nsteps], 0, sizeof(struct txn_step));
        steps[nsteps].argv = (const char **)av;
        steps[nsteps].onfail = ONFAIL_CONTINUE; /* 运行时应用失败可容忍，落盘为准 */
        nsteps++;
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 0);
    free(steps);
    sv_free(&params);
    return 0;
}

/* ================= 5. bsd_pkg_audit 软件包漏洞审计 =================
 * FreeBSD `pkg audit` 依赖漏洞库（vulnxml），离线/未同步时按设计 §4 注②
 * 走 F_UNSUPPORTED 并注明原因，绝不把"没查成"报成"没漏洞"。
 * OpenBSD 无 pkg audit 等价物（pkg_check 只做文件系统一致性校验），
 * 同样 F_UNSUPPORTED。本项为检测项：fix 返回 2（升级受影响包需人工
 * 决策版本与停机窗口，不自动排队）。 */
static int scan_pkg_audit(struct findings *out)
{
    const struct eng_platform *p = eng_probe();
    if (p->os == OS_OPENBSD) {
        findings_add(out, F_UNSUPPORTED,
                     "OpenBSD 无 pkg audit 等价工具（pkg_check 仅校验文件系统一致性），漏洞审计需外部数据源");
        return 0;
    }
    const char *argv[] = {"pkg", "audit", NULL};
    EngResult r = eng_shell_argv(argv);
    if (r.rc < 0) {
        findings_add(out, F_UNSUPPORTED, "pkg 工具不可用（%s），无法执行漏洞审计",
                     r.err ? r.err : "exec failed");
        eng_result_free(&r);
        return 0;
    }
    const char *blob = r.out ? r.out : "";
    const char *eblob = r.err ? r.err : "";
    if (strstr(blob, "vulnxml") || strstr(eblob, "vulnxml") ||
        strstr(blob, "No packages found matching") || strstr(eblob, "Unable to open vulnxml")) {
        findings_add(out, F_UNSUPPORTED,
                     "漏洞库（vulnxml）不可用：离线环境或未执行 pkg audit -F 同步，无法判定包漏洞");
        eng_result_free(&r);
        return 0;
    }
    /* 汇总行形如 "3 problem(s) in 2 installed package(s) found." */
    const char *sum = strstr(blob, "problem(s) in");
    long nprob = sum ? strtol(blob, NULL, 10) : -1;
    /* strtol 从串首解析不可靠：从汇总行前回溯数字 */
    if (sum) {
        const char *s = sum;
        while (s > blob && isdigit((unsigned char)s[-1])) s--;
        nprob = strtol(s, NULL, 10);
    }
    if (nprob > 0) {
        int n = 0;
        char **lines = split_lines(blob, &n);
        int shown = 0;
        for (int i = 0; i < n && shown < 10; i++) {
            if (strstr(lines[i], "is vulnerable") || strstr(lines[i], "problems")) {
                findings_add(out, F_FAIL, "pkg audit：%s", lines[i]);
                shown++;
            }
        }
        if (shown == 0)
            findings_add(out, F_FAIL, "pkg audit 发现 %ld 个问题（详见 pkg audit 输出）", nprob);
        free_lines(lines, n);
    } else if (nprob == 0 || r.rc == 0) {
        findings_add(out, F_PASS, "pkg audit 未发现已知漏洞包");
    } else {
        findings_add(out, F_UNSUPPORTED, "pkg audit 输出无法解析（rc=%d），不做判定", r.rc);
    }
    eng_result_free(&r);
    return 0;
}

static int fix_pkg_audit(struct txn *t)
{
    (void)t;
    return 2; /* 检测项：无自动修复（升级需人工决策） */
}

/* ================= 6. bsd_core_perms 核心系统文件权限 ================= */
struct mode_ent { const char *path; unsigned mode; };
static const struct mode_ent BSD_DEFAULT_MODES[] = {
    {"/etc/master.passwd", 0600}, {"/etc/login.conf", 0644},
    {"/etc/passwd", 0644}, {"/etc/group", 0644},
    {"/etc/rc.conf", 0644}, {"/etc/sysctl.conf", 0644},
    {"/etc/ssh/sshd_config", 0600}, {"/etc/crontab", 0600},
    {"/etc/fstab", 0644}, {NULL, 0}
};

static int collect_bsd_modes(struct mode_ent **out)
{
    int nc = 0;
    char **cfg = cfg_get_list("bsd.permissions", "file_modes", &nc);
    struct mode_ent *arr = NULL;
    int n = 0, cap = 0;
    if (cfg && nc > 0) {
        for (int i = 0; i < nc; i++) {
            char *colon = strrchr(cfg[i], ':');
            if (!colon) continue;
            if (n == cap) { cap = cap ? cap * 2 : 8; arr = xrealloc(arr, (size_t)cap * sizeof(*arr)); }
            arr[n].path = xstrndup(cfg[i], (size_t)(colon - cfg[i]));
            arr[n].mode = (unsigned)strtoul(colon + 1, NULL, 8);
            n++;
        }
        cfg_free_list(cfg, nc);
    } else {
        cfg_free_list(cfg, nc);
        for (int i = 0; BSD_DEFAULT_MODES[i].path; i++) {
            if (n == cap) { cap = cap ? cap * 2 : 8; arr = xrealloc(arr, (size_t)cap * sizeof(*arr)); }
            arr[n].path = xstrdup(BSD_DEFAULT_MODES[i].path);
            arr[n].mode = BSD_DEFAULT_MODES[i].mode;
            n++;
        }
    }
    *out = arr;
    return n;
}

static void free_bsd_modes(struct mode_ent *arr, int n)
{
    for (int i = 0; i < n; i++) free((void *)arr[i].path);
    free(arr);
}

static int scan_core_perms(struct findings *out)
{
    struct mode_ent *arr = NULL;
    int n = collect_bsd_modes(&arr);
    int checked = 0, bad = 0;
    for (int i = 0; i < n; i++) {
        char *path = rp_alloc(arr[i].path);
        struct stat st;
        if (lstat(path, &st) != 0) { free(path); continue; }
        checked++;
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur != arr[i].mode) {
            findings_add(out, F_FAIL, "%s 权限 %04o（基线 %04o）", arr[i].path, cur, arr[i].mode);
            bad++;
        }
        free(path);
    }
    if (bad == 0) findings_add(out, F_PASS, "核心文件权限基线 %d 个文件全部符合", checked);
    free_bsd_modes(arr, n);
    return 0;
}

static int fix_core_perms(struct txn *t)
{
    struct mode_ent *arr = NULL;
    int n = collect_bsd_modes(&arr);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
    for (int i = 0; i < n; i++) {
        char *path = rp_alloc(arr[i].path);
        struct stat st;
        if (lstat(path, &st) == 0 && (unsigned)(st.st_mode & 07777) != arr[i].mode) {
            if (nsteps == capsteps) {
                capsteps = capsteps ? capsteps * 2 : 8;
                steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
            }
            const char **av = xmalloc(4 * sizeof(char *));
            av[0] = "chmod";
            av[1] = str_fmt("%o", arr[i].mode);
            av[2] = path; /* 接管 */
            av[3] = NULL;
            memset(&steps[nsteps], 0, sizeof(struct txn_step));
            steps[nsteps].argv = (const char **)av;
            steps[nsteps].onfail = ONFAIL_ABORT;
            nsteps++;
        } else {
            free(path);
        }
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 1);
    free(steps);
    free_bsd_modes(arr, n);
    return 0;
}

/* ================= 7. bsd_accounts_baseline 账户基线（M5） =================
 * [bsd.accounts] expected_users / wheel_members + UID0 唯一性。
 * wheel 成员 = /etc/group wheel 行成员 ∪ 主组为 wheel 的账户。 */
static int scan_accounts_baseline(struct findings *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    for (int i = 0; i < pw.n; i++)
        if (pw.v[i].uid == 0 && strcmp(pw.v[i].name, "root") != 0)
            findings_add(out, F_FAIL, "UID 0 账户不是 root：%s", pw.v[i].name);
    for (int i = 0; i < pw.n; i++)
        for (int j = i + 1; j < pw.n; j++)
            if (pw.v[i].uid == pw.v[j].uid && pw.v[i].uid != 0)
                findings_add(out, F_FAIL, "重复 UID %ld：%s 与 %s", pw.v[i].uid, pw.v[i].name, pw.v[j].name);
    for (int i = 0; i < pw.n; i++) {
        if (pw.v[i].passwd && pw.v[i].passwd[0] == '\0')
            findings_add(out, F_FAIL, "/etc/passwd 中 %s 密码字段为空", pw.v[i].name);
        else if (pw.v[i].passwd && strcmp(pw.v[i].passwd, "*") != 0)
            findings_add(out, F_WARN, "/etc/passwd 中 %s 密码字段为 '%s'（BSD 应为 *，哈希应在 master.passwd）",
                         pw.v[i].name, pw.v[i].passwd);
    }

    int nexp = 0;
    char **expected = cfg_get_list("bsd.accounts", "expected_users", &nexp);
    if (expected && nexp > 0) {
        for (int i = 0; i < pw.n; i++) {
            if (pw.v[i].uid >= 1000 && strcmp(pw.v[i].name, "nobody") != 0 &&
                !cfg_list_has(expected, nexp, pw.v[i].name))
                findings_add(out, F_FAIL, "基线外普通用户：%s（uid=%ld）", pw.v[i].name, pw.v[i].uid);
        }
        for (int i = 0; i < nexp; i++) {
            int found = 0;
            for (int j = 0; j < pw.n; j++) if (strcmp(pw.v[j].name, expected[i]) == 0) found = 1;
            if (!found) findings_add(out, F_FAIL, "期望用户缺失：%s", expected[i]);
        }
    } else {
        int humans = 0;
        for (int i = 0; i < pw.n; i++) if (pw.v[i].uid >= 1000) humans++;
        findings_add(out, F_PASS, "未配置 [bsd.accounts] expected_users 基线，仅 UID0 检查完成（普通用户 %d 个）", humans);
    }
    cfg_free_list(expected, nexp);

    /* wheel 基线 */
    long wgid = -1;
    char **wmembers = NULL;
    int nwm = 0;
    if (group_lookup("wheel", &wgid, &wmembers, &nwm) != 0) {
        findings_add(out, F_WARN, "/etc/group 中未找到 wheel 组");
    } else {
        struct strvec actual = {0};
        for (int i = 0; i < nwm; i++) sv_push_dup(&actual, wmembers[i]);
        for (int i = 0; i < pw.n; i++) {
            if (pw.v[i].gid == wgid && !cfg_list_has(actual.v, (int)actual.n, pw.v[i].name))
                sv_push_dup(&actual, pw.v[i].name);
        }
        int nwl = 0;
        char **wl = cfg_get_list("bsd.accounts", "wheel_members", &nwl);
        if (wl && nwl > 0) {
            for (size_t i = 0; i < actual.n; i++) {
                if (strcmp(actual.v[i], "root") == 0) continue;
                if (!cfg_list_has(wl, nwl, actual.v[i]))
                    findings_add(out, F_FAIL, "wheel 组基线外成员：%s（可 su 至 root）", actual.v[i]);
            }
            for (int i = 0; i < nwl; i++) {
                if (!cfg_list_has(actual.v, (int)actual.n, wl[i]))
                    findings_add(out, F_WARN, "期望 wheel 成员缺失：%s", wl[i]);
            }
        } else {
            struct sbuf sb;
            sb_init(&sb);
            for (size_t i = 0; i < actual.n; i++) { if (i) sb_add(&sb, ", "); sb_add(&sb, actual.v[i]); }
            findings_add(out, F_WARN, "未配置 [bsd.accounts] wheel_members 基线；当前 wheel 成员：%s",
                         actual.n ? (sb.buf ? sb.buf : "") : "（无）");
            sb_free(&sb);
        }
        cfg_free_list(wl, nwl);
        sv_free(&actual);
    }
    cfg_free_list(wmembers, nwm);
    pw_free(&pw);
    return 0;
}

static int fix_accounts_baseline(struct txn *t)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 1;
    const struct eng_platform *p = eng_probe();
    int is_freebsd = (p->os == OS_FREEBSD);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
#define PUSH_STEP(av) do { \
        if (nsteps == capsteps) { capsteps = capsteps ? capsteps * 2 : 8; \
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step)); } \
        memset(&steps[nsteps], 0, sizeof(struct txn_step)); \
        steps[nsteps].argv = (av); steps[nsteps].onfail = ONFAIL_ABORT; nsteps++; \
    } while (0)

    int nexp = 0;
    char **expected = cfg_get_list("bsd.accounts", "expected_users", &nexp);
    if (expected) {
        for (int i = 0; i < nexp; i++) {
            int found = 0;
            for (int j = 0; j < pw.n; j++) if (strcmp(pw.v[j].name, expected[i]) == 0) found = 1;
            if (found) continue;
            if (is_freebsd) {
                /* pw useradd -n <name> -m -s /bin/sh */
                const char **av = xmalloc(8 * sizeof(char *));
                av[0] = "pw"; av[1] = "useradd"; av[2] = "-n"; av[3] = xstrdup(expected[i]);
                av[4] = "-m"; av[5] = "-s"; av[6] = "/bin/sh"; av[7] = NULL;
                PUSH_STEP((const char **)av);
            } else {
                /* useradd -m -s /bin/sh <name>（OpenBSD/NetBSD 形态） */
                const char **av = xmalloc(7 * sizeof(char *));
                av[0] = "useradd"; av[1] = "-m"; av[2] = "-s"; av[3] = "/bin/sh";
                av[4] = xstrdup(expected[i]); av[5] = NULL; av[6] = NULL;
                PUSH_STEP((const char **)av);
            }
        }
        int gate_del = cfg_get_bool("bsd.accounts", "remove_unexpected_users", 0) &&
                       cfg_get_bool("core", "destructive", 0);
        if (gate_del) {
            for (int i = 0; i < pw.n; i++) {
                if (pw.v[i].uid >= 1000 && strcmp(pw.v[i].name, "nobody") != 0 &&
                    !cfg_list_has(expected, nexp, pw.v[i].name)) {
                    if (is_freebsd) {
                        const char **av = xmalloc(7 * sizeof(char *));
                        av[0] = "pw"; av[1] = "userdel"; av[2] = "-n"; av[3] = xstrdup(pw.v[i].name);
                        av[4] = "-r"; av[5] = NULL; av[6] = NULL;
                        PUSH_STEP((const char **)av);
                    } else {
                        const char **av = xmalloc(5 * sizeof(char *));
                        av[0] = "userdel"; av[1] = "-r"; av[2] = xstrdup(pw.v[i].name);
                        av[3] = NULL; av[4] = NULL;
                        PUSH_STEP((const char **)av);
                    }
                }
            }
        }
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 1);
    free(steps);
    cfg_free_list(expected, nexp);
#undef PUSH_STEP

    /* wheel 基线外成员：整文件过滤重写 /etc/group（FS_WRITE 自带备份/回滚） */
    int nwl = 0;
    char **wl = cfg_get_list("bsd.accounts", "wheel_members", &nwl);
    if (wl && nwl > 0) {
        char *gcontent = NULL;
        if (eng_read(RP("/etc/group"), &gcontent, NULL) == 0) {
            int n = 0;
            char **lines = split_lines(gcontent, &n);
            struct sbuf sb;
            sb_init(&sb);
            int changed = 0;
            for (int i = 0; i < n; i++) {
                char *copy = xstrdup(lines[i]);
                char *f[4];
                int nf = ccs_split_colon(copy, f, 4);
                /* 恰好 4 段、成员段不含 ':'（多余字段视为畸形行，整行原样保留）。 */
                if (nf == 4 && strchr(f[3], ':') == NULL && strcmp(f[0], "wheel") == 0) {
                    struct sbuf members;
                    sb_init(&members);
                    int kept = 0;
                    char *msave = NULL;
                    for (char *m = strtok_r(f[3], ",", &msave); m; m = strtok_r(NULL, ",", &msave)) {
                        if (strcmp(m, "root") != 0 && !cfg_list_has(wl, nwl, m)) { changed = 1; continue; }
                        if (kept) sb_add(&members, ",");
                        sb_add(&members, m);
                        kept = 1;
                    }
                    sb_addf(&sb, "%s:%s:%s:%s\n", f[0], f[1], f[2], members.buf ? members.buf : "");
                    sb_free(&members);
                } else {
                    sb_add(&sb, lines[i]);
                    sb_add(&sb, "\n");
                }
                free(copy);
            }
            free_lines(lines, n);
            if (changed) txn_queue_fs_write(t, RP("/etc/group"), sb.buf ? sb.buf : "");
            sb_free(&sb);
            free(gcontent);
        }
    }
    cfg_free_list(wl, nwl);
    pw_free(&pw);
    return 0;
}

/* ================= 8. bsd_authorized_keys SSH 授权密钥（M5） ================= */
/* 白名单判定走 util.c 的 ccs_ssh_key_authorized：只匹配完整 key blob 或
 * MD5 指纹（条目可带 "MD5:" 前缀），注释永不参与判定，无法解析的行视为
 * 未授权（fail-closed）。旧 key_line_authorized 的 strstr 子串匹配已删除
 * （注释里夹带白名单片段即可绕过）。 */

static int scan_authorized_keys(struct findings *out)
{
    int nwl = 0;
    char **wl = cfg_get_list("bsd.ssh", "authorized_keys_whitelist", &nwl);
    if (!wl || nwl == 0) {
        findings_add(out, F_WARN, "未配置 authorized_keys 白名单（[bsd.ssh] authorized_keys_whitelist），不判定密钥合法性");
        cfg_free_list(wl, nwl);
        return 0;
    }
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        cfg_free_list(wl, nwl);
        return 0;
    }
    int bad = 0, total = 0;
    for (int i = 0; i < pw.n; i++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        char *dirfull = str_fmt("%s/.ssh", pw.v[i].home);
        char *dirpath = rp_alloc(dirfull);
        free(dirfull);
        struct stat dst;
        if (lstat(dirpath, &dst) == 0 && (dst.st_mode & 0077) != 0)
            findings_add(out, F_WARN, "%s 权限 %04o 过宽（.ssh 目录应 ≤0700）",
                         dirpath, (unsigned)(dst.st_mode & 07777));
        free(dirpath);
        char *full = str_fmt("%s/.ssh/authorized_keys", pw.v[i].home);
        char *path = rp_alloc(full);
        free(full);
        /* 符号链接拒绝跟随检查（不得静默跳过、不得读目标内容）；存在但非
         * 普通文件同样报 FAIL。缺失文件沿用旧行为：跳过该用户。 */
        struct stat kst;
        if (lstat(path, &kst) == 0) {
            if (S_ISLNK(kst.st_mode)) {
                findings_add(out, F_FAIL, "authorized_keys 是符号链接，拒绝跟随检查：%s", path);
                bad++;
                free(path);
                continue;
            }
            if (!S_ISREG(kst.st_mode)) {
                findings_add(out, F_FAIL, "authorized_keys 不是普通文件，拒绝检查：%s", path);
                bad++;
                free(path);
                continue;
            }
        }
        char *content = NULL;
        if (eng_read(path, &content, NULL) != 0) { free(path); continue; }
        struct stat fst;
        if (lstat(path, &fst) == 0 && (fst.st_mode & 0077) != 0)
            findings_add(out, F_WARN, "%s 权限 %04o 过宽（authorized_keys 应 ≤0600）",
                         path, (unsigned)(fst.st_mode & 07777));
        int n = 0;
        char **lines = split_lines(content, &n);
        for (int j = 0; j < n; j++) {
            if (!line_is_data(lines[j])) continue;
            total++;
            if (!ccs_ssh_key_authorized(lines[j], wl, nwl)) {
                char comment[128] = "";
                line_token(lines[j], 2, comment, sizeof(comment));
                findings_add(out, F_FAIL, "未授权 SSH 密钥：%s 第 %d 行（%s%s）",
                             path, j + 1, comment[0] ? "注释 " : "无注释", comment);
                bad++;
            }
        }
        free_lines(lines, n);
        free(content);
        free(path);
    }
    if (bad == 0) findings_add(out, F_PASS, "authorized_keys 共 %d 把密钥，全部在白名单内", total);
    pw_free(&pw);
    cfg_free_list(wl, nwl);
    return 0;
}

static int fix_authorized_keys(struct txn *t)
{
    int nwl = 0;
    char **wl = cfg_get_list("bsd.ssh", "authorized_keys_whitelist", &nwl);
    if (!wl || nwl == 0) { cfg_free_list(wl, nwl); return 2; } /* 无白名单不 wipe 全部密钥 */
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) { cfg_free_list(wl, nwl); return 1; }
    for (int i = 0; i < pw.n; i++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        char *full = str_fmt("%s/.ssh/authorized_keys", pw.v[i].home);
        char *path = rp_alloc(full);
        free(full);
        /* 写前校验，任一不满足则跳过该用户（不排队写、不报错，复扫报 FAIL）：
         * (a) lstat 须为普通文件且非符号链接；(b) 属主须为该用户或 root；
         * (c) 父目录 ~/.ssh 须存在、为目录且非符号链接、属主为该用户或
         * root、mode & 022 == 0。 */
        struct stat kst;
        if (lstat(path, &kst) != 0 || !S_ISREG(kst.st_mode)) { free(path); continue; }
        if (kst.st_uid != (uid_t)pw.v[i].uid && kst.st_uid != 0) { free(path); continue; }
        char *sdir = str_fmt("%s/.ssh", pw.v[i].home);
        char *dpath = rp_alloc(sdir);
        free(sdir);
        struct stat dst;
        int dok = (lstat(dpath, &dst) == 0 && S_ISDIR(dst.st_mode) &&
                   (dst.st_uid == (uid_t)pw.v[i].uid || dst.st_uid == 0) &&
                   (dst.st_mode & 022) == 0);
        free(dpath);
        if (!dok) { free(path); continue; }
        char *content = NULL;
        if (eng_read(path, &content, NULL) != 0) { free(path); continue; }
        int n = 0;
        char **lines = split_lines(content, &n);
        struct sbuf sb;
        sb_init(&sb);
        int removed = 0;
        for (int j = 0; j < n; j++) {
            if (line_is_data(lines[j]) && !ccs_ssh_key_authorized(lines[j], wl, nwl)) { removed++; continue; }
            sb_add(&sb, lines[j]);
            sb_add(&sb, "\n");
        }
        free_lines(lines, n);
        free(content);
        if (removed > 0) txn_queue_fs_write_nofollow(t, path, sb.buf ? sb.buf : "");
        sb_free(&sb);
        free(path);
    }
    pw_free(&pw);
    cfg_free_list(wl, nwl);
    return 0;
}

/* ================= 9. bsd_cron_persistence cron 持久化（M5） =================
 * BSD 的 cron spool 是 /var/cron/tabs（FreeBSD/OpenBSD），兼容
 * /var/spool/cron/crontabs；周期脚本在 /etc/periodic/{daily,weekly,monthly}。 */
static void bsd_cron_collect(struct strvec *line_files, struct strvec *script_files,
                             struct strvec *hit_lines)
{
    const char *cfiles[] = {"/etc/crontab", NULL};
    for (int i = 0; cfiles[i]; i++) {
        char *content = NULL;
        if (eng_read(RP(cfiles[i]), &content, NULL) != 0) continue;
        if (content_suspicious(content)) {
            sv_push_dup(line_files, RP(cfiles[i]));
            if (hit_lines) {
                int n = 0; char **lines = split_lines(content, &n);
                for (int j = 0; j < n; j++)
                    if (content_suspicious(lines[j])) sv_push_dup(hit_lines, lines[j]);
                free_lines(lines, n);
            }
        }
        free(content);
    }
    const char *dirs[] = {"/var/cron/tabs", "/var/spool/cron/crontabs", "/etc/cron.d", NULL};
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(dirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", RP(dirs[d]), names[i]);
            char *content = NULL;
            if (eng_read(p, &content, NULL) == 0) {
                if (content_suspicious(content)) {
                    sv_push_dup(line_files, p);
                    if (hit_lines) {
                        int n = 0; char **lines = split_lines(content, &n);
                        for (int j = 0; j < n; j++)
                            if (content_suspicious(lines[j])) sv_push_dup(hit_lines, lines[j]);
                        free_lines(lines, n);
                    }
                }
                free(content);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    const char *sdirs[] = {"/etc/periodic/daily", "/etc/periodic/weekly", "/etc/periodic/monthly", NULL};
    for (int d = 0; sdirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(sdirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", RP(sdirs[d]), names[i]);
            char *content = NULL; size_t clen = 0;
            if (eng_read(p, &content, &clen) == 0) {
                if (!memchr(content, '\0', clen) && content_suspicious(content))
                    sv_push_dup(script_files, p);
                free(content);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
}

static int scan_cron_persistence(struct findings *out)
{
    struct strvec lf = {0}, sf = {0}, hits = {0};
    bsd_cron_collect(&lf, &sf, &hits);
    for (size_t i = 0; i < hits.n && i < 10; i++)
        findings_add(out, F_FAIL, "可疑 cron 行：%s", hits.v[i]);
    for (size_t i = 0; i < sf.n; i++)
        findings_add(out, F_FAIL, "可疑 periodic 脚本文件：%s", sf.v[i]);
    if (hits.n == 0 && sf.n == 0)
        findings_add(out, F_PASS, "crontab//var/cron/tabs/periodic 未发现可疑持久化条目");
    sv_free(&lf); sv_free(&sf); sv_free(&hits);
    return 0;
}

static int fix_cron_persistence(struct txn *t)
{
    struct strvec lf = {0}, sf = {0}, hits = {0};
    bsd_cron_collect(&lf, &sf, &hits);
    for (size_t i = 0; i < lf.n; i++)
        txn_queue_fs_comment(t, lf.v[i], SUSPICIOUS_ERE);
    if (cfg_get_bool("core", "quarantine_enabled", 1))
        for (size_t i = 0; i < sf.n; i++)
            txn_queue_quarantine(t, sf.v[i]);
    if (cfg_get_bool("core", "destructive", 0) && hits.n > 0) {
        struct txn_step *steps = NULL;
        int nsteps = 0, capsteps = 0;
        struct strvec seen = {0};
        for (size_t i = 0; i < hits.n; i++) {
            char *copy = xstrdup(hits.v[i]);
            char *save = NULL;
            for (char *tok = strtok_r(copy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
                if (tok[0] != '/') continue;
                if (!strstr(tok, "/tmp/") && !strstr(tok, "/dev/shm/")) continue;
                int dup = 0;
                for (size_t j = 0; j < seen.n; j++) if (strcmp(seen.v[j], tok) == 0) dup = 1;
                if (dup) continue;
                sv_push_dup(&seen, tok);
                if (nsteps == capsteps) {
                    capsteps = capsteps ? capsteps * 2 : 4;
                    steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
                }
                const char **av = xmalloc(4 * sizeof(char *));
                av[0] = "pkill"; av[1] = "-f"; av[2] = xstrdup(tok); av[3] = NULL;
                memset(&steps[nsteps], 0, sizeof(struct txn_step));
                steps[nsteps].argv = (const char **)av;
                steps[nsteps].onfail = ONFAIL_CONTINUE;
                nsteps++;
            }
            free(copy);
        }
        if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 0);
        free(steps);
        sv_free(&seen);
    }
    sv_free(&lf); sv_free(&sf); sv_free(&hits);
    return 0;
}

/* ================= 10. bsd_rc_local rc.local / rc.d 持久化（M5） ================= */
static int scan_rc_local(struct findings *out)
{
    int any = 0;
    char *content = NULL;
    if (eng_read(RP("/etc/rc.local"), &content, NULL) == 0) {
        any = 1;
        if (content_suspicious(content)) {
            int n = 0;
            char **lines = split_lines(content, &n);
            for (int j = 0; j < n; j++)
                if (line_is_data(lines[j]) && content_suspicious(lines[j]))
                    findings_add(out, F_FAIL, "/etc/rc.local 可疑行 %d：%s", j + 1, lines[j]);
            free_lines(lines, n);
        } else {
            int n = 0;
            char **lines = split_lines(content, &n);
            findings_add(out, F_WARN, "/etc/rc.local 存在（%d 行），未命中可疑特征，需人工确认其启动项", n);
            free_lines(lines, n);
        }
        free(content);
    }
    const char *rdirs[] = {"/usr/local/etc/rc.d", "/etc/rc.d", NULL};
    for (int d = 0; rdirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(rdirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", RP(rdirs[d]), names[i]);
            char *c = NULL; size_t clen = 0;
            if (eng_read(p, &c, &clen) == 0) {
                any = 1;
                if (!memchr(c, '\0', clen) && content_suspicious(c))
                    findings_add(out, F_FAIL, "可疑 rc.d 启动脚本：%s（临时目录/下载执行特征）", p);
                free(c);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    if (!any) findings_add(out, F_PASS, "无 /etc/rc.local 且 rc.d 目录不可枚举或为空，未发现启动持久化");
    return 0;
}

static int fix_rc_local(struct txn *t)
{
    /* rc.local 只注释可疑行（保住启动文件本体）；rc.d 可疑脚本走隔离 */
    char *content = NULL;
    if (eng_read(RP("/etc/rc.local"), &content, NULL) == 0) {
        if (content_suspicious(content))
            txn_queue_fs_comment(t, RP("/etc/rc.local"), SUSPICIOUS_ERE);
        free(content);
    }
    if (cfg_get_bool("core", "quarantine_enabled", 1)) {
        const char *rdirs[] = {"/usr/local/etc/rc.d", "/etc/rc.d", NULL};
        for (int d = 0; rdirs[d]; d++) {
            char **names = NULL; size_t nn = 0;
            if (eng_listdir(RP(rdirs[d]), &names, &nn) != 0) continue;
            for (size_t i = 0; i < nn; i++) {
                char *p = str_fmt("%s/%s", RP(rdirs[d]), names[i]);
                char *c = NULL; size_t clen = 0;
                if (eng_read(p, &c, &clen) == 0) {
                    if (!memchr(c, '\0', clen) && content_suspicious(c))
                        txn_queue_quarantine(t, p);
                    free(c);
                }
                free(p);
            }
            eng_listdir_free(names, nn);
        }
    }
    return 0;
}

/* ================= 注册表（§4 首版 6 项 + M5 补齐 4 项顺序） ================= */
const struct check_item bsd_checks[] = {
    {"bsd_login_conf",        "login.conf 账户策略",  "accounts",    RISK_MED,  scan_login_conf,        fix_login_conf},
    {"bsd_sshd_baseline",     "sshd 基线",            "ssh",         RISK_MED,  scan_sshd_baseline,     fix_sshd_baseline},
    {"bsd_rc_services",       "rc 服务基线",          "services",    RISK_MED,  scan_rc_services,       fix_rc_services},
    {"bsd_sysctl",            "内核参数",             "system",      RISK_LOW,  scan_bsd_sysctl,        fix_bsd_sysctl},
    {"bsd_pkg_audit",         "软件包漏洞审计",       "system",      RISK_LOW,  scan_pkg_audit,         fix_pkg_audit},
    {"bsd_core_perms",        "核心文件权限",         "files",       RISK_LOW,  scan_core_perms,        fix_core_perms},
    {"bsd_accounts_baseline", "账户基线",             "accounts",    RISK_HIGH, scan_accounts_baseline, fix_accounts_baseline},
    {"bsd_authorized_keys",   "SSH 授权密钥",         "ssh",         RISK_HIGH, scan_authorized_keys,   fix_authorized_keys},
    {"bsd_cron_persistence",  "cron 持久化",          "persistence", RISK_HIGH, scan_cron_persistence,  fix_cron_persistence},
    {"bsd_rc_local",          "rc.local 持久化",      "persistence", RISK_HIGH, scan_rc_local,          fix_rc_local},
};
const int bsd_checks_count = (int)(sizeof(bsd_checks) / sizeof(bsd_checks[0]));
