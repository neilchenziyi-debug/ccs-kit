/* checks.c — BSD 检查项（10 项）。
 *
 * 平台定位：FreeBSD / OpenBSD / NetBSD 按运行时 OS（eng_probe()->os）
 * 分派服务名、rc 变量形态、sysctl 基线与 cron 路径（deep11 C-P1-4/6，
 * 建议 7）；服务操作经 engine 语义层（eng_service 运行时分派，APE 与
 * 原生构建同路），vendor 只做名称映射与回退解析。
 *
 * 通则（与 Linux vendor 一致）：
 * - scan 只读；判定尽量求生效值：login.conf 按记录/类/tc 解析，
 *   sshd 跟随 Include 且只认全局段首值，rc.conf 按 shell 末赋值，
 *   sysctl 同时核运行时与落盘末值（建议 8）。
 * - fix 只向 txn 排队动作；无法安全自动修（主组 wheel、符号链接、
 *   唯一管理员等）返回 2 并置 skip 原因，绝不报假成功。
 * - 能力缺失/不存在/读不到 → F_UNSUPPORTED 或 F_FAIL 明示，
 *   缺失永不等于 PASS（deep11 C-P1-3/4/8）。
 * - 文件路径经 RP() 加前缀（CCS_AUDIT_ROOT 假根，仅自检闸门开启时）。
 * - 配置分段为 [bsd.*]（见 docs/bsd.md 的键表）。
 * - BSD 无真机验证：解析口径以假根夹具为准，疑似语义 fail-closed。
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
#include <time.h>
#include <unistd.h>

#ifdef _WIN32
/* MinGW 无 uid_t（F1，deep7）：占位 int，与 txn.c /
 * vendor/linux/checks.c 同口径。本文件在 Windows 构建中仍参与编译，
 * 其检查项在 Windows 宿主上永不被选中执行，只求可编译。 */
#ifndef __uid_t_defined
typedef int uid_t;
#endif
#endif

/* ---------- 通用辅助 ---------- */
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

/* 严格十进制整数（全串）：0=成功。防 "14abc" 截断 PASS（C-P2-1）。 */
static int strict_long(const char *s, long *out)
{
    if (!s || !*s) return -1;
    const char *p = s;
    if (*p == '-' || *p == '+') p++;
    if (!*p) return -1;
    for (; *p; p++) if (!isdigit((unsigned char)*p)) return -1;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0') return -1;
    if (out) *out = v;
    return 0;
}

/* 用户名合法性：小写字母/下划线开头，[a-z0-9_-]，≤32。
 * 防 "-evil" 选项注入与畸形基线（C-P2-6）。 */
static int valid_username(const char *s)
{
    if (!s || !*s || strlen(s) > 32) return 0;
    if (!((s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) return 0;
    for (size_t i = 1; s[i]; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-')) return 0;
    }
    return 1;
}

/* 服务名合法性：字母数字开头，[A-Za-z0-9_.-]，无 ".."、不以 - 开头。 */
static int valid_service_name(const char *s)
{
    if (!s || !*s || strlen(s) > 64) return 0;
    if (!isalnum((unsigned char)s[0])) return 0;
    if (strstr(s, "..")) return 0;
    for (size_t i = 1; s[i]; i++) {
        char c = s[i];
        if (!isalnum((unsigned char)c) && c != '_' && c != '-' && c != '.')
            return 0;
    }
    return 1;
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

/* 释放 txn_queue_run_steps 深拷贝后的 argv 数组与自有字符串
 *（C-P2-8：排队后不泄漏）。av 中字符串下标由调用方约定。 */
static void free_argv(const char **av, const int *owned_idx, int nowned)
{
    if (!av) return;
    for (int i = 0; i < nowned; i++) free((void *)av[owned_idx[i]]);
    free((void *)av);
}

/* ---- passwd / group / master.passwd 解析 ---- */
struct pw_ent { char *name, *passwd, *home, *shell; long uid, gid; };
struct pw_list { struct pw_ent *v; int n; };

static void pw_free(struct pw_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free(l->v[i].name); free(l->v[i].passwd);
        free(l->v[i].home); free(l->v[i].shell);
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
        char *fields[7];
        char *copy = xstrdup(line);
        int nf = ccs_split_colon(copy, fields, 7);
        if (nf == 7 && strchr(fields[6], ':') == NULL && fields[0][0]) {
            long uid = -1, gid = -1;
            if (strict_long(fields[2], &uid) == 0 && uid >= 0 &&
                strict_long(fields[3], &gid) == 0 && gid >= 0) {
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

/* master.passwd：name:passwd:uid:gid:class:change:expire:gecos:home:shell
 *（C-P1-3：BSD 真口令在此，/etc/passwd 只是投影）。 */
struct mp_ent {
    char *name, *passwd, *cls;
    long uid, change, expire;
};
struct mp_list { struct mp_ent *v; int n; };

static void mp_free(struct mp_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free(l->v[i].name); free(l->v[i].passwd); free(l->v[i].cls);
    }
    free(l->v);
    l->v = NULL; l->n = 0;
}

static int mp_load(struct mp_list *l)
{
    char *content = NULL;
    if (eng_read(RP("/etc/master.passwd"), &content, NULL) != 0) return -1;
    memset(l, 0, sizeof(*l));
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *fields[10];
        char *copy = xstrdup(lines[i]);
        int nf = ccs_split_colon(copy, fields, 10);
        if (nf == 10 && strchr(fields[9], ':') == NULL && fields[0][0]) {
            long uid = -1, change = 0, expire = 0;
            if (strict_long(fields[2], &uid) == 0 && uid >= 0) {
                if (fields[5][0]) strict_long(fields[5], &change);
                if (fields[6][0]) strict_long(fields[6], &expire);
                l->v = xrealloc(l->v, (size_t)(l->n + 1) * sizeof(struct mp_ent));
                struct mp_ent *e = &l->v[l->n++];
                e->name = xstrdup(fields[0]);
                e->passwd = xstrdup(fields[1]);
                e->uid = uid;
                e->cls = xstrdup(fields[4]);
                e->change = change;
                e->expire = expire;
            }
        }
        free(copy);
    }
    free_lines(lines, n);
    return 0;
}

static const struct mp_ent *mp_find(const struct mp_list *l, const char *name)
{
    if (!l) return NULL;
    for (int i = 0; i < l->n; i++)
        if (strcmp(l->v[i].name, name) == 0) return &l->v[i];
    return NULL;
}

/* 口令字段形态：0=锁定/不可用，1=空口令，2=弱哈希，3=强哈希，4=未知 */
static int mp_passwd_class(const char *p)
{
    if (!p || !*p) return 1;
    if (strcmp(p, "*") == 0 || strcmp(p, "!") == 0 ||
        starts_with(p, "*LOCKED*") || starts_with(p, "!") ||
        strcmp(p, "x") == 0)
        return 0;
    if (starts_with(p, "$1$")) return 2;                 /* md5crypt */
    if (starts_with(p, "$2a$") || starts_with(p, "$2b$") ||
        starts_with(p, "$2y$")) return 3;                /* bcrypt */
    if (starts_with(p, "$5$") || starts_with(p, "$6$") ||
        starts_with(p, "$7$") || starts_with(p, "$argon2")) return 3;
    if (p[0] != '$' && strlen(p) == 13) return 2;        /* DES */
    return 4;
}

static int group_lookup(const char *gname, long *gid_out,
                        char ***members_out, int *nm_out)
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
        if (nf == 4 && strchr(f[3], ':') == NULL && strcmp(f[0], gname) == 0) {
            long g = -1;
            if (strict_long(f[2], &g) != 0 || g < 0) { free(copy); continue; }
            found = 0;
            gid = g;
            if (f[3][0]) {
                char *msave = NULL;
                for (char *m = strtok_r(f[3], ",", &msave); m;
                     m = strtok_r(NULL, ",", &msave))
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

/* 可疑持久化特征：scan 与 fix 共用同一口径（C-P1-9）。
 * 判定只看数据行（注释行不计，见 line_suspicious）。 */
static const char *const SUSPICIOUS_MARKERS[] = {
    "/tmp/", "/tmp", "/dev/shm/", "/dev/shm", "/var/tmp/", "curl ", "wget ",
    "base64", "/dev/tcp/", "nc -", "chmod +x", "python -c", "python3 -c",
    "perl -e", "ruby -e", "php -r", "bash -c", "sh -c", "zsh -c", "sh -i",
    "socat", "mkfifo", NULL
};
/* FS_COMMENT 的 ERE 必须覆盖全部 marker，否则 fix 不收敛。 */
#define SUSPICIOUS_ERE \
    "(/tmp|/dev/shm|/var/tmp/|curl |wget |base64|/dev/tcp/|nc -|chmod \\+x|python3? -c|perl -e|ruby -e|php -r|bash -c|sh -c|zsh -c|sh -i|socat|mkfifo)"

static int line_suspicious(const char *line)
{
    if (!line_is_data(line)) return 0;
    /* C-P2-7：注释截断引号感知——引号内 # 不算注释（旧口径
     * echo "x # y"; curl ... 被首个 " #" 抑制漏报）；归一化
     * tab 与 $IFS/${IFS} 为空格防分隔符绕过。 */
    char *norm = xstrdup(line);
    for (char *q = norm; *q; q++) if (*q == '\t') *q = ' ';
    char *ifs;
    while ((ifs = strstr(norm, "${IFS}")) != NULL) {
        *ifs = ' ';
        memmove(ifs + 1, ifs + 6, strlen(ifs + 6) + 1);
    }
    while ((ifs = strstr(norm, "$IFS")) != NULL) {
        *ifs = ' ';
        memmove(ifs + 1, ifs + 4, strlen(ifs + 4) + 1);
    }
    /* 找引号外注释起点：# 在引号外且前为空白/行首。 */
    size_t cut = strlen(norm);
    int in_s = 0, in_d = 0;
    for (size_t i = 0; norm[i]; i++) {
        char c = norm[i];
        if (c == '\'' && !in_d) in_s = !in_s;
        else if (c == '"' && !in_s) in_d = !in_d;
        else if (c == '#' && !in_s && !in_d &&
                 (i == 0 || norm[i - 1] == ' ')) { cut = i; break; }
    }
    norm[cut] = '\0';
    int hit_any = 0;
    for (int i = 0; SUSPICIOUS_MARKERS[i] && !hit_any; i++)
        if (strstr(norm, SUSPICIOUS_MARKERS[i])) hit_any = 1;
    free(norm);
    return hit_any;
}

/* ================= 1. bsd_login_conf login.conf 账户策略 =================
 * 按 getcap 记录语义解析（C-P1-2）：注释行不计、类名精确匹配、
 * tc= 继承链展开（首现生效）、他类弱覆盖单独报。fix 只写 default
 * 记录，绝不改注释/他类。注：新 FreeBSD 的 minpasswordlen 可能被
 * pam_passwdqc 取代（疑似，需真机确认 PAM 栈），scan 仍以 login.conf
 * 为基线面并在 docs/bsd.md 注明。 */
struct lc_field {
    char *name, *value;
    size_t segstart;        /* 段前 ':' 的偏移 */
    size_t vstart, vend;    /* 值在原文中的偏移区间 */
};
struct lc_rec {
    char **aliases;
    int nalias;
    struct lc_field *f;
    int nf, capf;
    size_t start, end;      /* 记录原文区间（end 不含换行） */
};
struct lc_doc { struct lc_rec *v; int n, cap; };

static void lc_doc_free(struct lc_doc *d)
{
    for (int i = 0; i < d->n; i++) {
        for (int j = 0; j < d->v[i].nalias; j++) free(d->v[i].aliases[j]);
        free(d->v[i].aliases);
        for (int j = 0; j < d->v[i].nf; j++) {
            free(d->v[i].f[j].name);
            free(d->v[i].f[j].value);
        }
        free(d->v[i].f);
    }
    free(d->v);
    memset(d, 0, sizeof(*d));
}

static int lc_name_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

/* 解析一条记录的字段段（冒号分隔，续行反斜杠已在原文中）。 */
static void lc_parse_fields(const char *content, struct lc_rec *rec)
{
    size_t pos = rec->start;
    /* 跳过类名段（首个 ':' 之前） */
    while (pos < rec->end && content[pos] != ':') pos++;
    while (pos < rec->end) {
        size_t segstart = pos;      /* ':' 处 */
        pos++;                      /* 段内容起点 */
        size_t segend = pos;
        while (segend < rec->end && content[segend] != ':') segend++;
        /* 段内找 '='，名须为能力名形态 */
        size_t eq = pos;
        while (eq < segend && content[eq] != '=') eq++;
        if (eq < segend) {
            size_t ns = pos, ne = eq;
            while (ns < ne && (content[ns] == ' ' || content[ns] == '\t' ||
                               content[ns] == '\n' || content[ns] == '\\')) ns++;
            while (ne > ns && (content[ne - 1] == ' ' || content[ne - 1] == '\t')) ne--;
            int name_ok = ne > ns;
            for (size_t k = ns; k < ne && name_ok; k++)
                if (!lc_name_char(content[k])) name_ok = 0;
            if (name_ok) {
                size_t vs = eq + 1, ve = segend;
                while (vs < ve && (content[vs] == ' ' || content[vs] == '\t')) vs++;
                while (ve > vs && (content[ve - 1] == ' ' || content[ve - 1] == '\t' ||
                                   content[ve - 1] == '\n' || content[ve - 1] == '\\' ||
                                   content[ve - 1] == '\r')) ve--;
                if (rec->nf == rec->capf) {
                    rec->capf = rec->capf ? rec->capf * 2 : 8;
                    rec->f = xrealloc(rec->f, (size_t)rec->capf * sizeof(*rec->f));
                }
                struct lc_field *fld = &rec->f[rec->nf++];
                fld->name = xstrndup(content + ns, ne - ns);
                fld->value = xstrndup(content + vs, ve - vs);
                fld->segstart = segstart;
                fld->vstart = vs;
                fld->vend = ve;
            }
        }
        pos = segend;
    }
}

static void lc_parse(const char *content, struct lc_doc *doc)
{
    memset(doc, 0, sizeof(*doc));
    size_t len = strlen(content);
    size_t pos = 0;
    long rec_start = -1;
    size_t rec_end = 0;
    while (pos <= len) {
        size_t line_start = pos;
        size_t line_end = pos;
        while (line_end < len && content[line_end] != '\n') line_end++;
        size_t trim_end = line_end;
        while (trim_end > line_start &&
               (content[trim_end - 1] == '\r' || content[trim_end - 1] == ' ' ||
                content[trim_end - 1] == '\t')) trim_end--;
        size_t p = line_start;
        while (p < trim_end && (content[p] == ' ' || content[p] == '\t')) p++;
        int blank = (p >= trim_end);
        int comment = (!blank && content[p] == '#');
        if (blank || comment) {
            if (rec_start >= 0) {
                /* 关闭当前记录 */
                goto close_rec;
            }
            pos = line_end + 1;
            if (line_end >= len) break;
            continue;
        }
        if (rec_start < 0) rec_start = (long)line_start;
        rec_end = trim_end;
        int cont = (trim_end > line_start && content[trim_end - 1] == '\\');
        pos = line_end + 1;
        if (!cont) {
        close_rec:
            if (rec_start >= 0) {
                if (doc->n == doc->cap) {
                    doc->cap = doc->cap ? doc->cap * 2 : 8;
                    doc->v = xrealloc(doc->v, (size_t)doc->cap * sizeof(*doc->v));
                }
                struct lc_rec *rec = &doc->v[doc->n];
                memset(rec, 0, sizeof(*rec));
                rec->start = (size_t)rec_start;
                rec->end = rec_end;
                /* 类名段：首个 ':' 前按 '|' 切别名 */
                size_t ce = rec->start;
                while (ce < rec->end && content[ce] != ':') ce++;
                char *names = xstrndup(content + rec->start, ce - rec->start);
                char *save = NULL;
                struct strvec sv = {0};
                for (char *t = strtok_r(names, "|", &save); t;
                     t = strtok_r(NULL, "|", &save)) {
                    char *tt = trim(t);
                    if (*tt) sv_push_dup(&sv, tt);
                }
                free(names);
                rec->aliases = sv.v;
                rec->nalias = (int)sv.n;
                if (rec->nalias > 0) {
                    lc_parse_fields(content, rec);
                    doc->n++;
                } else {
                    free(rec->aliases);
                }
                rec_start = -1;
            }
            if (blank || comment) {
                pos = line_end + 1;
                if (line_end >= len) break;
                continue;
            }
        }
        if (line_end >= len) break;
    }
}

static struct lc_rec *lc_find_class(struct lc_doc *doc, const char *cls)
{
    for (int i = 0; i < doc->n; i++)
        for (int j = 0; j < doc->v[i].nalias; j++)
            if (strcmp(doc->v[i].aliases[j], cls) == 0) return &doc->v[i];
    return NULL;
}

/* 生效值：本类字段与 tc 展开按出现顺序首现生效。visited 防环。 */
static const char *lc_effective_rec(struct lc_doc *doc, struct lc_rec *rec,
                                    const char *field, int depth,
                                    struct lc_rec **visited, int nv)
{
    if (!rec || depth > 8) return NULL;
    for (int i = 0; i < nv; i++) if (visited[i] == rec) return NULL;
    visited[nv] = rec;
    for (int i = 0; i < rec->nf; i++) {
        if (strcmp(rec->f[i].name, field) == 0) return rec->f[i].value;
        if (strcmp(rec->f[i].name, "tc") == 0) {
            struct lc_rec *tgt = lc_find_class(doc, rec->f[i].value);
            const char *v = lc_effective_rec(doc, tgt, field, depth + 1,
                                             visited, nv + 1);
            if (v) return v;
        }
    }
    return NULL;
}

static const char *lc_effective(struct lc_doc *doc, const char *cls,
                                const char *field)
{
    struct lc_rec *visited[16];
    return lc_effective_rec(doc, lc_find_class(doc, cls), field, 0, visited, 0);
}

/* passwordtime 严格解析为天：数字 + 单后缀 d/w/m/y/h/s 或纯秒。
 * 0（含 0d）返回 0，由调用方判 FAIL（fail-closed，语义疑似待真机）。 */
static long passwordtime_days(const char *v)
{
    if (!v || !*v) return -1;
    size_t n = strlen(v);
    char suf = v[n - 1];
    char numbuf[32];
    long mult_num = 1, mult_den = 1;
    const char *num = v;
    if (isalpha((unsigned char)suf)) {
        if (n - 1 >= sizeof(numbuf)) return -1;
        memcpy(numbuf, v, n - 1);
        numbuf[n - 1] = '\0';
        num = numbuf;
        switch (suf) {
        case 'd': break;
        case 'w': mult_num = 7; break;
        case 'm': mult_num = 30; break;
        case 'y': mult_num = 365; break;
        case 'h': mult_den = 24; break;
        case 's': mult_den = 86400; break;
        default: return -1;
        }
    } else {
        mult_den = 86400;   /* 无后缀按秒 */
    }
    long x = -1;
    if (strict_long(num, &x) != 0 || x < 0) return -1;
    if (x == 0) return 0;
    long long d = ((long long)x * mult_num) / mult_den;
    return d > 0 ? (d > 1000000LL ? 1000000L : (long)d) : 1;
}

static int hash_is_weak(const char *v)
{
    return v && (strcasecmp(v, "des") == 0 || strcasecmp(v, "md5") == 0 ||
                 strcasecmp(v, "old") == 0);
}
static int hash_is_strong(const char *v)
{
    if (!v) return 0;
    static const char *const ok[] = {
        "sha512", "sha256", "blowfish", "bcrypt", "argon2", "scrypt",
        "yescrypt", NULL
    };
    for (int i = 0; ok[i]; i++) if (strcasecmp(v, ok[i]) == 0) return 1;
    return 0;
}

static void lc_check_values(struct findings *out, const char *cls,
                            const char *minlen, const char *pwtime,
                            const char *hash, long tlen, long tdays,
                            int is_default)
{
    const char *who = is_default ? "login.conf" : cls;
    if (!minlen) {
        if (is_default)
            findings_add(out, F_FAIL,
                         "login.conf default 类未设置 minpasswordlen（目标 ≥%ld）", tlen);
    } else {
        long x = -1;
        if (strict_long(minlen, &x) != 0)
            findings_add(out, F_FAIL, "%s minpasswordlen=%s 无法严格解析（目标 ≥%ld）",
                         who, minlen, tlen);
        else if (x < tlen)
            findings_add(out, F_FAIL, "%s minpasswordlen=%ld（目标 ≥%ld）", who, x, tlen);
        else if (is_default)
            findings_add(out, F_PASS, "login.conf minpasswordlen=%ld 符合目标 ≥%ld", x, tlen);
    }
    if (!pwtime) {
        if (is_default)
            findings_add(out, F_FAIL,
                         "login.conf default 类未设置 passwordtime（目标 ≤%ld 天）", tdays);
    } else {
        long d = passwordtime_days(pwtime);
        if (d < 0)
            findings_add(out, F_FAIL, "%s passwordtime=%s 无法严格解析", who, pwtime);
        else if (d == 0)
            findings_add(out, F_FAIL,
                         "%s passwordtime=%s 为 0（按永不过期 fail-closed，目标 ≤%ld 天）",
                         who, pwtime, tdays);
        else if (d > tdays)
            findings_add(out, F_FAIL, "%s passwordtime=%s（约 %ld 天，目标 ≤%ld 天）",
                         who, pwtime, d, tdays);
        else if (is_default)
            findings_add(out, F_PASS, "login.conf passwordtime=%s（约 %ld 天）符合目标 ≤%ld 天",
                         pwtime, d, tdays);
    }
    if (!hash) {
        if (is_default)
            findings_add(out, F_WARN,
                         "login.conf 未显式设置 passwd_format/localcipher（哈希算法取系统默认）");
    } else if (hash_is_weak(hash)) {
        findings_add(out, F_FAIL, "%s 口令哈希算法过弱：%s", who, hash);
    } else if (!hash_is_strong(hash)) {
        findings_add(out, F_WARN, "%s 口令哈希算法未知：%s（无法确认强度）", who, hash);
    } else if (is_default) {
        findings_add(out, F_PASS, "login.conf 口令哈希算法：%s", hash);
    }
}

/* deep14 G / CIS 4.5.2.2+4.5.3.2 umask、4.5.1.3 密码到期
 * 警告天数：umask 以八进制位判定（现值须包含目标位集，
 * 更严保留）；warnpasswordtime 以天判定（≥7）。缺失只 WARN
 * （系统默认 umask 022/warn 2w 与基线不同但非显式弱配置，
 * fix 仍写入显式值收敛）。 */
static long lc_umask_bits(const char *v)
{
    if (!v || !*v) return -1;
    long bits = 0;
    for (const char *p = v; *p; p++) {
        if (*p < '0' || *p > '7') return -1;
        bits = bits * 8 + (*p - '0');
        if (bits > 0777) return -1;
    }
    return bits;
}
static void lc_check_umask_warn(struct findings *out, const char *umask_v,
                                const char *warn_v)
{
    long want = lc_umask_bits("027");
    long cur = lc_umask_bits(umask_v);
    if (!umask_v)
        findings_add(out, F_WARN,
                     "login.conf default 类未设置 umask（目标 027，系统默认 022 偏宽）");
    else if (cur < 0)
        findings_add(out, F_FAIL, "login.conf umask=%s 无法按八进制解析（目标 027）",
                     umask_v);
    else if ((cur & want) != want)
        findings_add(out, F_FAIL, "login.conf umask=%s 宽于目标 027", umask_v);
    else
        findings_add(out, F_PASS, "login.conf umask=%s 符合目标 027（或更严）",
                     umask_v);
    if (!warn_v)
        findings_add(out, F_WARN,
                     "login.conf default 类未设置 warnpasswordtime（目标 ≥7d）");
    else {
        long d = passwordtime_days(warn_v);
        if (d < 7)
            findings_add(out, F_FAIL,
                         "login.conf warnpasswordtime=%s（目标 ≥7d）", warn_v);
        else
            findings_add(out, F_PASS,
                         "login.conf warnpasswordtime=%s 符合目标 ≥7d", warn_v);
    }
}
/* CIS 4.4.1.2.1 pam_unix nullok：/etc/pam.d 常见文件逐行查
 * nullok token（注释不计）；fix 剥 token 保其余参数。文件
 * 不存在跳过（平台差异），不冒充已查。 */
static const char *const BSD_PAM_FILES[] = {
    "/etc/pam.d/sshd", "/etc/pam.d/system", "/etc/pam.d/login",
    "/etc/pam.d/su", "/etc/pam.d/sudo", "/etc/pam.d/other", NULL
};
/* deep15 P1-16: 枚举 /etc/pam.d 全文件（非常见名不漏），
 * 目录不可枚举时回落常见清单。返回 strvec 需 sv_free。 */
static void bsd_pam_files(struct strvec *out)
{
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/pam.d"), &names, &nn) == 0 && nn > 0) {
        for (size_t i = 0; i < nn; i++) {
            char *path = str_fmt("/etc/pam.d/%s", names[i]);
            sv_push(out, path);
        }
        eng_listdir_free(names, nn);
        return;
    }
    eng_listdir_free(names, nn);
    for (int i = 0; BSD_PAM_FILES[i]; i++) sv_push_dup(out, BSD_PAM_FILES[i]);
}
static int pam_line_has_nullok(const char *line)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '#' || *p == '\0') return 0;
    /* token 边界匹配 nullok */
    for (const char *q = p; *q; q++) {
        if (strncmp(q, "nullok", 6) != 0) continue;
        int before_ok = q == p || q[-1] == ' ' || q[-1] == '\t';
        int after_ok = q[6] == '\0' || q[6] == ' ' || q[6] == '\t' ||
                       q[6] == '#';
        if (before_ok && after_ok) return 1;
    }
    return 0;
}
static void scan_pam_nullok(struct findings *out)
{
    int checked = 0, bad = 0;
    struct strvec files = {0};
    bsd_pam_files(&files);
    for (size_t i = 0; i < files.n; i++) {
        char *content = NULL;
        if (eng_read(RP(files.v[i]), &content, NULL) != 0) continue;
        checked++;
        int n = 0;
        char **lines = split_lines(content, &n);
        for (int j = 0; j < n; j++)
            if (pam_line_has_nullok(lines[j])) {
                findings_add(out, F_FAIL,
                             "%s 第 %d 行含 pam nullok（空口令可通过 PAM）",
                             files.v[i], j + 1);
                bad++;
            }
        free_lines(lines, n);
        free(content);
    }
    sv_free(&files);
    if (checked && !bad)
        findings_add(out, F_PASS, "PAM 配置 %d 个文件无 nullok", checked);
    else if (!checked)
        findings_add(out, F_WARN,
                     "/etc/pam.d 常见文件均不可读，pam nullok 未判定");
}
static int fix_pam_nullok(struct txn *t)
{
    int queued = 0;
    struct strvec files = {0};
    bsd_pam_files(&files);
    for (size_t i = 0; i < files.n; i++) {
        char *content = NULL;
        if (eng_read(RP(files.v[i]), &content, NULL) != 0) continue;
        int n = 0;
        char **lines = split_lines(content, &n);
        struct sbuf sb;
        sb_init(&sb);
        int changed = 0;
        for (int j = 0; j < n; j++) {
            if (!pam_line_has_nullok(lines[j])) {
                sb_add(&sb, lines[j]);
                sb_add(&sb, "\n");
                continue;
            }
            /* 剥 nullok token 及其前导空白，保行其余部分 */
            changed = 1;
            const char *p = lines[j];
            while (*p) {
                if (strncmp(p, "nullok", 6) == 0 &&
                    (p == lines[j] || p[-1] == ' ' || p[-1] == '\t') &&
                    (p[6] == '\0' || p[6] == ' ' || p[6] == '\t' ||
                     p[6] == '#')) {
                    p += 6;
                    continue;
                }
                sb_addn(&sb, p, 1);
                p++;
            }
            sb_add(&sb, "\n");
        }
        free_lines(lines, n);
        free(content);
        if (changed) {
            txn_queue_fs_write(t, RP(files.v[i]),
                               sb.buf ? sb.buf : "");
            queued = 1;
        }
        sb_free(&sb);
    }
    sv_free(&files);
    return queued;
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
    struct lc_doc doc;
    lc_parse(content, &doc);
    if (!lc_find_class(&doc, "default")) {
        findings_add(out, F_FAIL, "login.conf 无 default 类记录（注释/他类强值不算生效）");
    } else {
        const char *hash = lc_effective(&doc, "default", "passwd_format");
        if (!hash) hash = lc_effective(&doc, "default", "localcipher");
        lc_check_values(out, "default",
                        lc_effective(&doc, "default", "minpasswordlen"),
                        lc_effective(&doc, "default", "passwordtime"),
                        hash, tlen, tdays, 1);
        lc_check_umask_warn(out, lc_effective(&doc, "default", "umask"),
                            lc_effective(&doc, "default",
                                         "warnpasswordtime"));
    }
    /* 他类显式弱覆盖：用户所属类可盖过 default，单独 FAIL */
    for (int i = 0; i < doc.n; i++) {
        struct lc_rec *rec = &doc.v[i];
        int is_def = 0;
        for (int j = 0; j < rec->nalias; j++)
            if (strcmp(rec->aliases[j], "default") == 0) is_def = 1;
        if (is_def || rec->nalias == 0) continue;
        const char *minlen = NULL, *pwtime = NULL, *hash = NULL;
        for (int j = 0; j < rec->nf; j++) {
            if (!minlen && strcmp(rec->f[j].name, "minpasswordlen") == 0)
                minlen = rec->f[j].value;
            else if (!pwtime && strcmp(rec->f[j].name, "passwordtime") == 0)
                pwtime = rec->f[j].value;
            else if (!hash && (strcmp(rec->f[j].name, "passwd_format") == 0 ||
                               strcmp(rec->f[j].name, "localcipher") == 0))
                hash = rec->f[j].value;
        }
        if (minlen || pwtime || hash) {
            char *who = str_fmt("login.conf 类 %s", rec->aliases[0]);
            lc_check_values(out, who, minlen, pwtime, hash, tlen, tdays, 0);
            free(who);
        }
    }
    lc_doc_free(&doc);
    free(content);
    scan_pam_nullok(out);
    return 0;
}

/* 在 default 记录内设定字段（已有显式字段原位替换值；否则插入到
 * tc 段之前或记录首行之后，保证首现生效）。无 default 时 *ok=0。 */
static char *lc_set_default(const char *content, const char *field,
                            const char *value, int *changed, int *ok)
{
    *changed = 0;
    *ok = 1;
    struct lc_doc doc;
    lc_parse(content, &doc);
    struct lc_rec *rec = lc_find_class(&doc, "default");
    if (!rec) {
        *ok = 0;
        lc_doc_free(&doc);
        return xstrdup(content);
    }
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < rec->nf; i++) {
        if (strcmp(rec->f[i].name, field) == 0) {
            if (strcmp(rec->f[i].value, value) == 0) {
                sb_add(&sb, content);
            } else {
                sb_addn(&sb, content, rec->f[i].vstart);
                sb_add(&sb, value);
                sb_add(&sb, content + rec->f[i].vend);
                *changed = 1;
            }
            lc_doc_free(&doc);
            return sb.buf ? sb.buf : xstrdup("");
        }
    }
    /* 插入新字段 */
    size_t tc_seg = (size_t)-1;
    for (int i = 0; i < rec->nf; i++)
        if (strcmp(rec->f[i].name, "tc") == 0) { tc_seg = rec->f[i].segstart; break; }
    if (tc_seg != (size_t)-1) {
        sb_addn(&sb, content, tc_seg);
        sb_addf(&sb, ":%s=%s", field, value);
        sb_add(&sb, content + tc_seg);
    } else {
        /* 首行之后插入（首行须以续行反斜杠结尾） */
        size_t nl = rec->start;
        while (nl < rec->end && content[nl] != '\n') nl++;
        if (nl < rec->end) {
            sb_addn(&sb, content, nl + 1);
            sb_addf(&sb, "\t:%s=%s:\\\n", field, value);
            sb_add(&sb, content + nl + 1);
        } else if (rec->end > rec->start && content[rec->end - 1] == ':') {
            sb_addn(&sb, content, rec->end - 1);
            sb_addf(&sb, ":%s=%s:", field, value);
            sb_add(&sb, content + rec->end);
        } else {
            sb_addn(&sb, content, rec->end);
            sb_addf(&sb, ":%s=%s:", field, value);
            sb_add(&sb, content + rec->end);
        }
    }
    *changed = 1;
    lc_doc_free(&doc);
    return sb.buf ? sb.buf : xstrdup("");
}

static int fix_login_conf(struct txn *t)
{
    char *content = NULL;
    if (eng_read(RP("/etc/login.conf"), &content, NULL) != 0) return 1;
    long tlen = cfg_get_int("bsd.login", "min_password_len", 14);
    long tdays = cfg_get_int("bsd.login", "max_password_days", 90);
    struct lc_doc doc;
    lc_parse(content, &doc);
    if (!lc_find_class(&doc, "default")) {
        lc_doc_free(&doc);
        free(content);
        ccs_fix_skip_reason_set("login.conf 无 default 类记录，无法安全自动修复（需人工建类）");
        return 2;
    }
    /* 只修不达标项，绝不把 tc 继承的更强值改弱 */
    const char *cur_min = lc_effective(&doc, "default", "minpasswordlen");
    const char *cur_time = lc_effective(&doc, "default", "passwordtime");
    const char *cur_hash = lc_effective(&doc, "default", "passwd_format");
    const char *hash_field = "passwd_format";
    if (!cur_hash) {
        cur_hash = lc_effective(&doc, "default", "localcipher");
        if (cur_hash) hash_field = "localcipher";
    }
    long x = -1;
    int need_min = !cur_min || strict_long(cur_min, &x) != 0 || x < tlen;
    long d = cur_time ? passwordtime_days(cur_time) : -1;
    int need_time = !cur_time || d <= 0 || d > tdays;
    const char *cur_umask = lc_effective(&doc, "default", "umask");
    long ubits = lc_umask_bits(cur_umask);
    int need_umask = ubits < 0 || (ubits & 027) != 027;
    const char *cur_warn = lc_effective(&doc, "default", "warnpasswordtime");
    long wd = cur_warn ? passwordtime_days(cur_warn) : -1;
    int need_warn = wd < 7;
    int need_hash = !cur_hash || !hash_is_strong(cur_hash);
    if (!cur_hash && eng_probe()->os == OS_OPENBSD) hash_field = "localcipher";
    lc_doc_free(&doc);

    char *work = xstrdup(content);
    int changed = 0, ok = 1, c = 0;
    if (need_min) {
        char *v = str_fmt("%ld", tlen);
        char *next = lc_set_default(work, "minpasswordlen", v, &c, &ok);
        free(v); free(work); work = next; changed |= c;
    }
    if (ok && need_time) {
        char *v = str_fmt("%ldd", tdays);
        char *next = lc_set_default(work, "passwordtime", v, &c, &ok);
        free(v); free(work); work = next; changed |= c;
    }
    if (ok && need_hash) {
        const char *hv = eng_probe()->os == OS_OPENBSD ? "bcrypt" : "sha512";
        char *next = lc_set_default(work, hash_field, hv, &c, &ok);
        free(work); work = next; changed |= c;
    }
    if (ok && need_umask) {
        char *next = lc_set_default(work, "umask", "027", &c, &ok);
        free(work); work = next; changed |= c;
    }
    if (ok && need_warn) {
        char *next = lc_set_default(work, "warnpasswordtime", "7d", &c, &ok);
        free(work); work = next; changed |= c;
    }
    free(content);
    if (!ok) {
        free(work);
        ccs_fix_skip_reason_set("login.conf default 类定位失败，无法安全自动修复");
        return 2;
    }
    if (!changed) {
        free(work);
        /* login.conf 已达标但 PAM nullok 仍可单独修 */
        return fix_pam_nullok(t) ? 0 : 2;
    }
    txn_queue_fs_write(t, RP("/etc/login.conf"), work);
    fix_pam_nullok(t);
    free(work);
    char *dbpath = rp_alloc("/etc/login.conf");
    const char *av[] = {"cap_mkdb", dbpath, NULL};
    struct txn_step steps[1];
    memset(steps, 0, sizeof(steps));
    steps[0].argv = av;
    steps[0].onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, steps, 1, 1);
    free(dbpath);
    return 0;
}

/* ================= 2. bsd_sshd_baseline sshd 基线 =================
 * 生效值口径（C-P1-7，建议 8 的静态等价）：跟随 Include（glob、
 * 相对路径按 /etc/ssh），全局段首现生效（sshd 首值语义），Match
 * 段内的值不算全局、弱于基线时单独 WARN。fix 把不达标键写到
 * 主文件最前（先于 Include/Match，首现生效），写后 validate +
 * reload（reload 失败不回滚配置，onfail=continue）。 */
struct sshd_kv { char *key, *value; int extra; };
struct sshd_eff {
    struct sshd_kv *v;
    int n, cap;
    struct sshd_kv *ov;         /* C-P1-8：Match all 覆盖值（首现胜） */
    int nov, capov;
    struct strvec match_weak;   /* Match 段内弱于基线的 "Key=value" */
    int in_match;
    int in_match_all;
    int include_depth;
};

static void sshd_eff_free(struct sshd_eff *e)
{
    for (int i = 0; i < e->n; i++) { free(e->v[i].key); free(e->v[i].value); }
    free(e->v);
    for (int i = 0; i < e->nov; i++) { free(e->ov[i].key); free(e->ov[i].value); }
    free(e->ov);
    sv_free(&e->match_weak);
    memset(e, 0, sizeof(*e));
}

static const struct sshd_kv *sshd_eff_get(struct sshd_eff *e, const char *key)
{
    /* Match all 覆盖全局（sshd Match 语义），优先返回。 */
    for (int i = 0; i < e->nov; i++)
        if (strcasecmp(e->ov[i].key, key) == 0) return &e->ov[i];
    for (int i = 0; i < e->n; i++)
        if (strcasecmp(e->v[i].key, key) == 0) return &e->v[i];
    return NULL;
}

/* 简单 glob 匹配（* ?），供 Include 模式用（不依赖 fnmatch 可用性） */
static int glob_match(const char *pat, const char *str)
{
    if (*pat == '*') {
        while (*pat == '*') pat++;
        if (!*pat) return 1;
        for (const char *s = str; ; s++) {
            if (glob_match(pat, s)) return 1;
            if (!*s) return 0;
        }
    }
    if (*pat == '?') return *str && glob_match(pat + 1, str + 1);
    if (*pat != *str) return 0;
    if (!*pat) return 1;
    return glob_match(pat + 1, str + 1);
}

static void sshd_parse_file(struct sshd_eff *e, const char *logical_path,
                            struct strvec *visited);

static void sshd_handle_include(struct sshd_eff *e, const char *value,
                                struct strvec *visited)
{
    if (e->include_depth >= 8) return;
    char *copy = xstrdup(value);
    char *save = NULL;
    for (char *pat = strtok_r(copy, " \t", &save); pat;
         pat = strtok_r(NULL, " \t", &save)) {
        char *full = pat[0] == '/' ? xstrdup(pat)
                                   : str_fmt("/etc/ssh/%s", pat);
        if (!strchr(full, '*') && !strchr(full, '?')) {
            int sv_m = e->in_match, sv_a = e->in_match_all;
            e->include_depth++;
            sshd_parse_file(e, full, visited);
            e->include_depth--;
            e->in_match = sv_m; e->in_match_all = sv_a;
        } else {
            char *dir = xstrdup(full);
            char *slash = strrchr(dir, '/');
            const char *base_pat = slash ? slash + 1 : dir;
            char *base_copy = xstrdup(base_pat);
            if (slash) *slash = '\0';
            char **names = NULL;
            size_t nn = 0;
            if (eng_listdir(RP(dir[0] ? dir : "/"), &names, &nn) == 0) {
                for (size_t i = 0; i < nn; i++) {
                    if (!glob_match(base_copy, names[i])) continue;
                    char *cand = str_fmt("%s/%s", dir, names[i]);
                    int sv_m = e->in_match, sv_a = e->in_match_all;
                    e->include_depth++;
                    sshd_parse_file(e, cand, visited);
                    e->include_depth--;
                    e->in_match = sv_m; e->in_match_all = sv_a;
                    free(cand);
                }
                eng_listdir_free(names, nn);
            }
            free(base_copy);
            free(dir);
        }
        free(full);
    }
    free(copy);
}

static void sshd_parse_file(struct sshd_eff *e, const char *logical_path,
                            struct strvec *visited)
{
    for (size_t i = 0; i < visited->n; i++)
        if (strcmp(visited->v[i], logical_path) == 0) return;
    sv_push_dup(visited, logical_path);
    char *content = NULL;
    if (eng_read(RP(logical_path), &content, NULL) != 0) return;
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int i = 0; i < n; i++) {
        char *line = lines[i];
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#') continue;
        /* 关键字：到空白或 '=' 为止 */
        char *ks = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '=') p++;
        char *key = xstrndup(ks, (size_t)(p - ks));
        while (*p == ' ' || *p == '\t' || *p == '=') p++;
        /* 值：首 token（去引号）；其余 token 非注释则记 extra */
        char *vs = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        char *value = xstrndup(vs, (size_t)(p - vs));
        size_t vl = strlen(value);
        if (vl >= 2 && ((value[0] == '"' && value[vl - 1] == '"') ||
                        (value[0] == '\'' && value[vl - 1] == '\''))) {
            memmove(value, value + 1, vl - 2);
            value[vl - 2] = '\0';
        }
        while (*p == ' ' || *p == '\t') p++;
        int extra = (*p != '\0' && *p != '#');
        /* Include/Match 的参数是整行剩余（多 token 合法） */
        if (strcasecmp(key, "Include") == 0) {
            char *rest = xstrndup(vs, strlen(vs));
            char *hash = strstr(rest, " #");
            if (hash) *hash = '\0';
            sshd_handle_include(e, rest, visited);
            free(rest);
        } else if (strcasecmp(key, "Match") == 0) {
            /* C-P1-8：Match all（含 Match=all）回到全局覆盖语义，
             * 其后弱值是生效值而非仅 WARN。 */
            if (strcasecmp(value, "all") == 0) {
                e->in_match = 0;
                e->in_match_all = 1;
            } else {
                e->in_match = 1;
                e->in_match_all = 0;
            }
        } else if (e->in_match_all) {
            int seen = 0;
            for (int i2 = 0; i2 < e->nov; i2++)
                if (strcasecmp(e->ov[i2].key, key) == 0) seen = 1;
            if (!seen) {
                if (e->nov == e->capov) {
                    e->capov = e->capov ? e->capov * 2 : 8;
                    e->ov = xrealloc(e->ov, (size_t)e->capov * sizeof(*e->ov));
                }
                e->ov[e->nov].key = xstrdup(key);
                e->ov[e->nov].value = xstrdup(value);
                e->ov[e->nov].extra = extra;
                e->nov++;
            }
        } else if (e->in_match) {
            static const char *const base_keys[] = {
                "PermitRootLogin", "PermitEmptyPasswords", "X11Forwarding",
                "MaxAuthTries", "PasswordAuthentication",
                "HostbasedAuthentication", "PermitUserEnvironment", NULL
            };
            for (int k = 0; base_keys[k]; k++) {
                if (strcasecmp(key, base_keys[k]) != 0) continue;
                int weak = 0;
                if (strcasecmp(key, "MaxAuthTries") == 0) {
                    long x = -1;
                    weak = strict_long(value, &x) != 0 || x < 1 || x > 4;
                } else {
                    weak = strcasecmp(value, "no") != 0;
                }
                if (weak) {
                    char *s = str_fmt("%s=%s", key, value);
                    sv_push(&e->match_weak, s);
                }
            }
        } else if (!sshd_eff_get(e, key)) {
            if (e->n == e->cap) {
                e->cap = e->cap ? e->cap * 2 : 16;
                e->v = xrealloc(e->v, (size_t)e->cap * sizeof(*e->v));
            }
            e->v[e->n].key = xstrdup(key);
            e->v[e->n].value = xstrdup(value);
            e->v[e->n].extra = extra;
            e->n++;
        }
        free(key);
        free(value);
    }
    free_lines(lines, n);
}

static int sshd_load_eff(struct sshd_eff *e)
{
    memset(e, 0, sizeof(*e));
    struct strvec visited = {0};
    sshd_parse_file(e, "/etc/ssh/sshd_config", &visited);
    int ok = visited.n > 0 &&
             eng_is_regular_file(RP("/etc/ssh/sshd_config"));
    sv_free(&visited);
    return ok ? 0 : -1;
}

static void sshd_check_bool_want(struct findings *out, struct sshd_eff *e,
                                 const char *key, const char *want,
                                 int absent_is_fail)
{
    const struct sshd_kv *kv = sshd_eff_get(e, key);
    if (!kv) {
        findings_add(out, absent_is_fail ? F_FAIL : F_WARN,
                     "sshd %s 未在全局段显式设置（目标 %s；Match 内设置不算全局）",
                     key, want);
        return;
    }
    if (kv->extra) {
        findings_add(out, F_FAIL, "sshd %s=%s 后有额外参数（配置形态非法）",
                     key, kv->value);
    } else if (strcasecmp(kv->value, want) == 0) {
        findings_add(out, F_PASS, "sshd %s=%s 符合目标", key, want);
    } else if (strcmp(key, "PermitRootLogin") == 0 &&
               (strcasecmp(kv->value, "prohibit-password") == 0 ||
                strcasecmp(kv->value, "forced-commands-only") == 0)) {
        findings_add(out, F_WARN, "sshd PermitRootLogin=%s（仅禁口令登录，目标 no）",
                     kv->value);
    } else {
        findings_add(out, F_FAIL, "sshd %s=%s（目标 %s）", key, kv->value, want);
    }
}
static void sshd_check_bool(struct findings *out, struct sshd_eff *e,
                            const char *key, int absent_is_fail)
{
    sshd_check_bool_want(out, e, key, "no", absent_is_fail);
}
/* CIS FreeBSD 4.2 数值项：显式设置且 1..上限（ClientAliveInterval
 * 另须 >0，0=永不超时按 fail-closed）。absent_is_fail=1。 */
static void sshd_check_num(struct findings *out, struct sshd_eff *e,
                           const char *key, long hi)
{
    const struct sshd_kv *kv = sshd_eff_get(e, key);
    if (!kv) {
        findings_add(out, F_FAIL,
                     "sshd %s 未在全局段显式设置（目标 1..%ld，缺失取 sshd 默认不算显式基线）",
                     key, hi);
        return;
    }
    long x = -1;
    if (kv->extra || strict_long(kv->value, &x) != 0 || x < 1)
        findings_add(out, F_FAIL, "sshd %s=%s 非法（目标 1..%ld，0/负数 fail-closed）",
                     key, kv->value, hi);
    else if (x > hi)
        findings_add(out, F_FAIL, "sshd %s=%ld（目标 ≤%ld）", key, x, hi);
    else
        findings_add(out, F_PASS, "sshd %s=%ld 符合目标 ≤%ld", key, x, hi);
}
/* 算法面 audit-only：显式弱算法 FAIL，未显式 WARN（不自动写算法
 * 清单——可用集随 OpenSSH 版本变化，写错清单会锁死旧客户端）。 */
static void sshd_check_algos(struct findings *out, struct sshd_eff *e,
                             const char *key)
{
    static const char *const weak[] = {
        "3des", "arcfour", "aes128-cbc", "aes192-cbc", "aes256-cbc",
        "hmac-md5", "hmac-sha1", "hmac-sha1-96", "umac-64",
        "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1", "ssh-dss", NULL
    };
    const struct sshd_kv *kv = sshd_eff_get(e, key);
    if (!kv) {
        findings_add(out, F_WARN,
                     "sshd %s 未显式设置（取 OpenSSH 默认算法集，audit-only 不自动写清单）",
                     key);
        return;
    }
    for (int i = 0; weak[i]; i++) {
        /* token 边界匹配（逗号分隔），防子串误命中强算法名 */
        const char *p = kv->value;
        size_t wl = strlen(weak[i]);
        while (*p) {
            const char *comma = strchr(p, ',');
            size_t tl = comma ? (size_t)(comma - p) : strlen(p);
            if (tl == wl && strncasecmp(p, weak[i], wl) == 0) {
                findings_add(out, F_FAIL,
                             "sshd %s 含弱算法 %s（audit-only，人工收紧清单）",
                             key, weak[i]);
                return;
            }
            if (!comma) break;
            p = comma + 1;
        }
    }
    findings_add(out, F_PASS, "sshd %s 已显式设置且无已知弱算法", key);
}

static int scan_sshd_baseline(struct findings *out)
{
    struct sshd_eff e;
    if (sshd_load_eff(&e) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/ssh/sshd_config（sshd 未安装或需 root）");
        sshd_eff_free(&e);
        return 0;
    }
    sshd_check_bool(out, &e, "PermitRootLogin", 1);
    sshd_check_bool(out, &e, "PermitEmptyPasswords", 0);
    sshd_check_bool(out, &e, "X11Forwarding", 0);
    /* deep14 G / CIS FreeBSD 4.2.9/10/20：基于主机的认证与
     * rhosts、用户环境注入面，全部安全可自动修。 */
    sshd_check_bool(out, &e, "HostbasedAuthentication", 1);
    sshd_check_bool_want(out, &e, "IgnoreRhosts", "yes", 1);
    sshd_check_bool(out, &e, "PermitUserEnvironment", 1);
    /* 4.2.21 UsePAM：FreeBSD/NetBSD sshd 支持；OpenBSD sshd 无
     * PAM（写 UsePAM 会使 sshd -t 失败），该平台跳过不串台。 */
    if (eng_probe()->os != OS_OPENBSD)
        sshd_check_bool_want(out, &e, "UsePAM", "yes", 1);
    /* 4.2.7/12/16/17 数值面（基线值见 fix 同表） */
    sshd_check_num(out, &e, "LoginGraceTime", 60);
    sshd_check_num(out, &e, "MaxSessions", 10);
    sshd_check_num(out, &e, "ClientAliveInterval", 900);
    sshd_check_num(out, &e, "ClientAliveCountMax", 3);
    /* 4.2.17 MaxStartups 形态 start:rate:full，首值 ≤10 */
    {
        const struct sshd_kv *ms = sshd_eff_get(&e, "MaxStartups");
        long x = -1;
        if (!ms)
            findings_add(out, F_FAIL,
                         "sshd MaxStartups 未在全局段显式设置（目标 10:30:60）");
        else if (strict_long(ms->value, &x) == 0 && x >= 1 && x <= 10)
            findings_add(out, F_PASS, "sshd MaxStartups=%s 符合目标（首值 ≤10）",
                         ms->value);
        else {
            /* a:b:c 形态：取首段判定 */
            char head[32];
            size_t hl = strcspn(ms->value, ":");
            if (hl >= sizeof(head)) hl = sizeof(head) - 1;
            memcpy(head, ms->value, hl);
            head[hl] = '\0';
            if (strict_long(head, &x) == 0 && x >= 1 && x <= 10 &&
                strchr(ms->value, ':') != NULL)
                findings_add(out, F_PASS,
                             "sshd MaxStartups=%s 符合目标（首值 ≤10）", ms->value);
            else
                findings_add(out, F_FAIL,
                             "sshd MaxStartups=%s（目标 10:30:60 形态）", ms->value);
        }
    }
    /* 4.2.13 LogLevel VERBOSE（DEBUG 亦可，信息更多） */
    {
        const struct sshd_kv *ll = sshd_eff_get(&e, "LogLevel");
        if (!ll)
            findings_add(out, F_FAIL,
                         "sshd LogLevel 未在全局段显式设置（目标 VERBOSE）");
        else if (strcasecmp(ll->value, "VERBOSE") == 0 ||
                 strcasecmp(ll->value, "DEBUG") == 0 ||
                 strcasecmp(ll->value, "DEBUG1") == 0)
            findings_add(out, F_PASS, "sshd LogLevel=%s 符合目标", ll->value);
        else
            findings_add(out, F_FAIL, "sshd LogLevel=%s（目标 VERBOSE）",
                         ll->value);
    }
    /* 4.2.5 Banner：未设置 WARN（fix 建 /etc/issue.net 并引用） */
    {
        const struct sshd_kv *bn = sshd_eff_get(&e, "Banner");
        if (!bn || strcasecmp(bn->value, "none") == 0)
            findings_add(out, F_WARN,
                         "sshd Banner 未设置（远程登录无警告横幅，CIS 4.2.5）");
        else
            findings_add(out, F_PASS, "sshd Banner=%s 已设置", bn->value);
    }
    /* 4.2.8 DisableForwarding：转发可能是场景跳板面，只 WARN
     * audit-only，绝不自动关（防断管理通道）。 */
    {
        const struct sshd_kv *df = sshd_eff_get(&e, "DisableForwarding");
        if (!df || strcasecmp(df->value, "yes") != 0)
            findings_add(out, F_WARN,
                         "sshd DisableForwarding 未启用（转发面开启；audit-only，确认跳板/隧道业务需要后人工关）");
        else
            findings_add(out, F_PASS, "sshd DisableForwarding=yes 已启用");
    }
    /* 4.2.6/11/14 算法面 audit-only */
    sshd_check_algos(out, &e, "Ciphers");
    sshd_check_algos(out, &e, "KexAlgorithms");
    sshd_check_algos(out, &e, "MACs");
    long tma = cfg_get_int("bsd.ssh", "max_auth_tries", 4);
    const struct sshd_kv *kv = sshd_eff_get(&e, "MaxAuthTries");
    if (!kv) {
        findings_add(out, F_FAIL, "sshd MaxAuthTries 未在全局段设置（默认 6，目标 1..%ld）", tma);
    } else {
        long x = -1;
        if (strict_long(kv->value, &x) != 0 || x < 1)
            findings_add(out, F_FAIL, "sshd MaxAuthTries=%s 非法（目标 1..%ld，0/负数按 fail-closed）",
                         kv->value, tma);
        else if (x > tma)
            findings_add(out, F_FAIL, "sshd MaxAuthTries=%ld（目标 ≤%ld）", x, tma);
        else
            findings_add(out, F_PASS, "sshd MaxAuthTries=%ld 符合目标 ≤%ld", x, tma);
    }
    /* 覆盖面补齐（C-P2-2）：密码登录面只 WARN，不自动关（防锁死） */
    static const char *const pw_keys[] = {
        "PasswordAuthentication", "KbdInteractiveAuthentication", NULL
    };
    for (int i = 0; pw_keys[i]; i++) {
        const struct sshd_kv *pk = sshd_eff_get(&e, pw_keys[i]);
        if (!pk)
            findings_add(out, F_WARN, "sshd %s 未显式设置（默认 yes，密码登录面未收紧）",
                         pw_keys[i]);
        else if (strcasecmp(pk->value, "yes") == 0)
            findings_add(out, F_WARN, "sshd %s=yes（密码登录开启，确认业务需要）",
                         pw_keys[i]);
        else
            findings_add(out, F_PASS, "sshd %s=%s", pw_keys[i], pk->value);
    }
    if (!sshd_eff_get(&e, "AllowUsers") && !sshd_eff_get(&e, "AllowGroups"))
        findings_add(out, F_WARN, "sshd 未设置 AllowUsers/AllowGroups（登录用户面未收紧）");
    for (size_t i = 0; i < e.match_weak.n; i++)
        findings_add(out, F_WARN, "sshd Match 段内 %s 弱于基线（对匹配连接生效）",
                     e.match_weak.v[i]);
    sshd_eff_free(&e);
    return 0;
}

static int fix_sshd_baseline(struct txn *t)
{
    char *content = NULL;
    if (eng_read(RP("/etc/ssh/sshd_config"), &content, NULL) != 0) return 2;
    struct sshd_eff e;
    if (sshd_load_eff(&e) != 0) { free(content); sshd_eff_free(&e); return 2; }
    long tma = cfg_get_int("bsd.ssh", "max_auth_tries", 4);
    int banner_queued = 0;
    struct sbuf head;
    sb_init(&head);
    /* deep14 G：bool/数值/字符串基线同表驱动 scan/fix（幂等：
     * 已达标不写；只收紧不放宽——数值只在缺失/非法/超上限时
     * 写基线值，更严的现值保留）。 */
    static const struct { const char *key, *want; } bool_tab[] = {
        {"PermitRootLogin", "no"}, {"PermitEmptyPasswords", "no"},
        {"X11Forwarding", "no"}, {"HostbasedAuthentication", "no"},
        {"IgnoreRhosts", "yes"}, {"PermitUserEnvironment", "no"},
        {NULL, NULL}
    };
    for (int i = 0; bool_tab[i].key; i++) {
        const struct sshd_kv *kv = sshd_eff_get(&e, bool_tab[i].key);
        if (!kv || kv->extra || strcasecmp(kv->value, bool_tab[i].want) != 0)
            sb_addf(&head, "%s %s\n", bool_tab[i].key, bool_tab[i].want);
    }
    if (eng_probe()->os != OS_OPENBSD) {
        const struct sshd_kv *kv = sshd_eff_get(&e, "UsePAM");
        if (!kv || kv->extra || strcasecmp(kv->value, "yes") != 0)
            sb_add(&head, "UsePAM yes\n");
    }
    static const struct { const char *key; long hi, set; } num_tab[] = {
        {"LoginGraceTime", 60, 60}, {"MaxSessions", 10, 10},
        {"ClientAliveInterval", 900, 300}, {"ClientAliveCountMax", 3, 3},
        {NULL, 0, 0}
    };
    for (int i = 0; num_tab[i].key; i++) {
        const struct sshd_kv *kv = sshd_eff_get(&e, num_tab[i].key);
        long x = -1;
        if (!kv || kv->extra || strict_long(kv->value, &x) != 0 ||
            x < 1 || x > num_tab[i].hi)
            sb_addf(&head, "%s %ld\n", num_tab[i].key, num_tab[i].set);
    }
    {
        const struct sshd_kv *ms = sshd_eff_get(&e, "MaxStartups");
        long x = -1;
        int ok = 0;
        if (ms) {
            char hbuf[32];
            size_t hl = strcspn(ms->value, ":");
            if (hl < sizeof(hbuf)) {
                memcpy(hbuf, ms->value, hl);
                hbuf[hl] = '\0';
                ok = strict_long(hbuf, &x) == 0 && x >= 1 && x <= 10;
            }
        }
        if (!ok) sb_add(&head, "MaxStartups 10:30:60\n");
        const struct sshd_kv *ll = sshd_eff_get(&e, "LogLevel");
        if (!ll || (strcasecmp(ll->value, "VERBOSE") != 0 &&
                    strcasecmp(ll->value, "DEBUG") != 0 &&
                    strcasecmp(ll->value, "DEBUG1") != 0))
            sb_add(&head, "LogLevel VERBOSE\n");
        /* Banner：引用 /etc/issue.net（不存在时 fix 末尾建文件） */
        const struct sshd_kv *bn = sshd_eff_get(&e, "Banner");
        if (!bn || strcasecmp(bn->value, "none") == 0) {
            sb_add(&head, "Banner /etc/issue.net\n");
            banner_queued = 1;
        }
    }
    const struct sshd_kv *kv = sshd_eff_get(&e, "MaxAuthTries");
    long x = -1;
    if (!kv || strict_long(kv->value, &x) != 0 || x < 1 || x > tma)
        sb_addf(&head, "MaxAuthTries %ld\n", tma);
    sshd_eff_free(&e);
    /* C-P1-8：主文件 Match all 段内弱值行覆盖文件头强值，
     * 须整文件变换删除（dropin 内同类行复扫仍 FAIL 明示）。 */
    struct sbuf body;
    sb_init(&body);
    int stripped = 0;
    {
        int ln = 0;
        char **lines = split_lines(content, &ln);
        int in_all = 0, in_m = 0;
        for (int i = 0; i < ln; i++) {
            const char *q = lines[i];
            while (*q == ' ' || *q == '\t') q++;
            char kbuf[64];
            size_t kl = 0;
            while (q[kl] && q[kl] != ' ' && q[kl] != '\t' && q[kl] != '=' &&
                   kl < sizeof(kbuf) - 1) { kbuf[kl] = q[kl]; kl++; }
            kbuf[kl] = '\0';
            const char *vp = q + kl;
            while (*vp == ' ' || *vp == '\t' || *vp == '=') vp++;
            char vbuf[128];
            size_t vl = 0;
            while (vp[vl] && vp[vl] != ' ' && vp[vl] != '\t' &&
                   vl < sizeof(vbuf) - 1) { vbuf[vl] = vp[vl]; vl++; }
            vbuf[vl] = '\0';
            if (strcasecmp(kbuf, "Match") == 0 && *q != '#') {
                if (strcasecmp(vbuf, "all") == 0) { in_all = 1; in_m = 0; }
                else { in_m = 1; in_all = 0; }
            }
            int drop = 0;
            if (in_all && !in_m && *q != '#' && *q != '\0') {
                static const struct { const char *key, *want; } bk[] = {
                    {"PermitRootLogin", "no"},
                    {"PermitEmptyPasswords", "no"},
                    {"X11Forwarding", "no"},
                    {"HostbasedAuthentication", "no"},
                    {"IgnoreRhosts", "yes"},
                    {"PermitUserEnvironment", "no"},
                    {"UsePAM", "yes"}, {NULL, NULL}
                };
                for (int k = 0; bk[k].key; k++)
                    if (strcasecmp(kbuf, bk[k].key) == 0 &&
                        strcasecmp(vbuf, bk[k].want) != 0) drop = 1;
                static const struct { const char *key; long hi; } nk[] = {
                    {"MaxAuthTries", 0}, {"LoginGraceTime", 60},
                    {"MaxSessions", 10}, {"ClientAliveInterval", 900},
                    {"ClientAliveCountMax", 3}, {NULL, 0}
                };
                for (int k = 0; nk[k].key; k++) {
                    if (strcasecmp(kbuf, nk[k].key) != 0) continue;
                    long hi = nk[k].hi ? nk[k].hi : tma;
                    long xv = -1;
                    if (strict_long(vbuf, &xv) != 0 || xv < 1 || xv > hi)
                        drop = 1;
                }
                if (strcasecmp(kbuf, "LogLevel") == 0 &&
                    strcasecmp(vbuf, "VERBOSE") != 0 &&
                    strcasecmp(vbuf, "DEBUG") != 0 &&
                    strcasecmp(vbuf, "DEBUG1") != 0) drop = 1;
                if (strcasecmp(kbuf, "MaxStartups") == 0) {
                    char hb[32];
                    size_t hl = strcspn(vbuf, ":");
                    long xv = -1;
                    int ok = 0;
                    if (hl < sizeof(hb)) {
                        memcpy(hb, vbuf, hl);
                        hb[hl] = '\0';
                        ok = strict_long(hb, &xv) == 0 && xv >= 1 && xv <= 10;
                    }
                    if (!ok) drop = 1;
                }
                if (strcasecmp(kbuf, "Banner") == 0 &&
                    strcasecmp(vbuf, "none") == 0) drop = 1;
            }
            if (drop) { stripped = 1; continue; }
            sb_add(&body, lines[i]);
            sb_add(&body, "\n");
        }
        free_lines(lines, ln);
    }
    if (head.len == 0 && !stripped) {
        sb_free(&head);
        sb_free(&body);
        free(content);
        return 2;
    }
    /* 写到主文件最前：先于 Include 与 Match，首现生效 */
    struct sbuf sb;
    sb_init(&sb);
    if (head.buf) sb_add(&sb, head.buf);
    sb_add(&sb, body.buf ? body.buf : "");
    sb_free(&body);
    sb_free(&head);
    free(content);
    txn_queue_fs_write(t, RP("/etc/ssh/sshd_config"), sb.buf ? sb.buf : "");
    sb_free(&sb);
    /* Banner 目标文件不存在时建通用授权使用横幅（已存在绝不覆盖
     * 场景文本）；横幅不阻断登录，无锁死面。 */
    if (banner_queued && !eng_exists(RP("/etc/issue.net")))
        txn_queue_fs_write(t, RP("/etc/issue.net"),
                           "Authorized use only. All activity may be "
                           "monitored and recorded.\n");
    /* 沙箱（假根）下不排宿主 sshd validate/reload：宿主 sshd -t -f
     * 假根配置会因属主非 root/缺 host key 等宿主因素失败，ONFAIL_ABORT
     * 整项回滚假根修复（CI 非 root + 宿主有 sshd 时实测）；与 Linux
     * svc_config/apache、postfix/exim 的 !in_sandbox 门控同口径。
     * 真机（无假根）validate+reload 不变。 */
    if (!ccs_audit_root() && eng_is_executable_file("/usr/sbin/sshd")) {
        char *cfgpath = rp_alloc("/etc/ssh/sshd_config");
        const char *av[] = {"/usr/sbin/sshd", "-t", "-f", cfgpath, NULL};
        struct txn_step vs[1];
        memset(vs, 0, sizeof(vs));
        vs[0].argv = av;
        vs[0].onfail = ONFAIL_ABORT;
        txn_queue_validate_steps(t, vs, 1);
        free(cfgpath);
    }
    /* reload 使运行中 sshd 生效；失败不回滚配置（C-P1-7）。
     * 沙箱下不 reload 宿主服务（同上门控）。 */
    if (!ccs_audit_root()) {
        const char *av_fb[] = {"service", "sshd", "reload", NULL};
        const char *av_ob[] = {"rcctl", "reload", "sshd", NULL};
        struct txn_step rs[1];
        memset(rs, 0, sizeof(rs));
        rs[0].argv = eng_probe()->os == OS_OPENBSD ? av_ob : av_fb;
        rs[0].onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, rs, 1, 0);
    }
    return 0;
}

/* ================= 3. bsd_rc_services rc 服务基线 =================
 * 服务名按 OS 映射（C-P1-4）：telnetd 在 BSD 经 inetd 提供，
 * OpenBSD 无 rpcbind（portmap）；FreeBSD nfsd 的 rcvar 是
 * nfs_server_enable。engine 查询不可用时回退 shell 语义解析
 * rc.conf 链（C-P1-5：引号/注释/末赋值/defaults 链/OS 形态）。
 * 不存在的服务 UNSUPPORTED，绝不冒充已禁用。 */
static const char *const DEFAULT_BSD_DENY_SERVICES[] = {
    "inetd", "ftpd", "nfsd", "rpcbind", "mountd",
    /* deep14 G / CIS FreeBSD 2.2.1/5/7：autofs/NIS/SNMP 面。
     * telnet/tftp 经 inetd（已在表内）；业务需要经
     * business_allowlist 豁免。 */
    "autofs", "ypserv", "ypbind", "snmpd",
    NULL
};

static void map_service_name(OsKind os, const char *deny, char *buf, size_t bufsz)
{
    const char *mapped = deny;
    if (strcmp(deny, "telnetd") == 0) mapped = "inetd";
    else if (os == OS_OPENBSD && strcmp(deny, "rpcbind") == 0) mapped = "portmap";
    else if (os == OS_OPENBSD && strcmp(deny, "mountd") == 0) mapped = "mountd";
    snprintf(buf, bufsz, "%s", mapped);
    /* 剥 Linux 风格后缀 */
    char *dot = strstr(buf, ".service");
    if (dot && dot[8] == '\0') *dot = '\0';
}

/* FreeBSD rcvar 例外表（engine 侧优先 service rcvar 求真，此表供回退） */
static void fb_rcvar_base(const char *svc, char *buf, size_t bufsz)
{
    static const struct { const char *svc, *var; } tab[] = {
        {"nfsd", "nfs_server"}, {"nfsclient", "nfs_client"},
        {"lockd", "rpc_lockd"}, {"statd", "rpc_statd"},
        {"nfsv4", "nfsv4_server"}, {NULL, NULL}
    };
    for (int i = 0; tab[i].svc; i++)
        if (strcmp(svc, tab[i].svc) == 0) {
            snprintf(buf, bufsz, "%s", tab[i].var);
            return;
        }
    size_t j = 0;
    for (; svc[j] && j + 1 < bufsz; j++)
        buf[j] = isalnum((unsigned char)svc[j]) ? svc[j] : '_';
    buf[j] = '\0';
}

/* rc.conf shell 赋值表：末赋值生效 */
struct rc_vars { struct strvec names, values; };

static void rc_vars_set(struct rc_vars *rv, const char *name, const char *value)
{
    for (size_t i = 0; i < rv->names.n; i++) {
        if (strcmp(rv->names.v[i], name) == 0) {
            free(rv->values.v[i]);
            rv->values.v[i] = xstrdup(value);
            return;
        }
    }
    sv_push_dup(&rv->names, name);
    sv_push_dup(&rv->values, value);
}
static const char *rc_vars_get(struct rc_vars *rv, const char *name)
{
    for (size_t i = 0; i < rv->names.n; i++)
        if (strcmp(rv->names.v[i], name) == 0) return rv->values.v[i];
    return NULL;
}
static void rc_vars_free(struct rc_vars *rv)
{
    sv_free(&rv->names);
    sv_free(&rv->values);
}

static void rc_parse_file(struct rc_vars *rv, const char *logical, int *readable)
{
    char *content = NULL;
    if (eng_read(RP(logical), &content, NULL) != 0) return;
    *readable = 1;
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        if (strncmp(p, "export ", 7) == 0) p += 7;
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || *p == '_'))
            continue;
        const char *ns = p;
        while (isalnum((unsigned char)*p) || *p == '_') p++;
        char *name = xstrndup(ns, (size_t)(p - ns));
        int append = 0;
        if (*p == '+') { append = 1; p++; }
        if (*p != '=') { free(name); continue; }
        p++;
        /* 值：单/双引号或裸 token，行尾注释剥离 */
        struct sbuf vb;
        sb_init(&vb);
        if (*p == '\'' || *p == '"') {
            char q = *p++;
            while (*p && *p != q) {
                if (q == '"' && *p == '\\' && p[1]) p++;
                if (*p) { sb_addn(&vb, p, 1); p++; }
            }
        } else {
            while (*p && *p != ' ' && *p != '\t' && *p != '#') {
                sb_addn(&vb, p, 1);
                p++;
            }
        }
        const char *val = vb.buf ? vb.buf : "";
        if (append) {
            const char *old = rc_vars_get(rv, name);
            char *joined = str_fmt("%s%s", old ? old : "", val);
            rc_vars_set(rv, name, joined);
            free(joined);
        } else {
            rc_vars_set(rv, name, val);
        }
        sb_free(&vb);
        free(name);
    }
    free_lines(lines, n);
}

static void rc_load_chain(struct rc_vars *rv, OsKind os, int *readable)
{
    memset(rv, 0, sizeof(*rv));
    *readable = 0;
    if (os == OS_OPENBSD) {
        rc_parse_file(rv, "/etc/rc.conf", readable);
        rc_parse_file(rv, "/etc/rc.conf.local", readable);
    } else {
        rc_parse_file(rv, "/etc/defaults/rc.conf", readable);
        rc_parse_file(rv, "/etc/rc.conf", readable);
        rc_parse_file(rv, "/etc/rc.conf.local", readable);
    }
}

/* 回退判定：1=已启用，0=已禁用（有据），-1=无据/未知。
 * *exists_out：rc.d 脚本或 rc 变量存在（服务存在的证据）。 */
static int rc_fallback_enabled(OsKind os, const char *svc, int *exists_out)
{
    struct rc_vars rv;
    int readable = 0;
    rc_load_chain(&rv, os, &readable);
    int exists = 0;
    char *p1 = str_fmt("/etc/rc.d/%s", svc);
    char *p2 = str_fmt("/usr/local/etc/rc.d/%s", svc);
    if (eng_exists(RP(p1)) || eng_exists(RP(p2))) exists = 1;
    free(p1); free(p2);
    int result = -1;
    char var[160];
    if (os == OS_OPENBSD) {
        snprintf(var, sizeof(var), "%s_flags", svc);
        const char *v = rc_vars_get(&rv, var);
        if (v) {
            exists = 1;
            result = strcasecmp(v, "NO") == 0 ? 0 : 1;
        }
        const char *ps = rc_vars_get(&rv, "pkg_scripts");
        if (ps) {
            char *copy = xstrdup(ps);
            char *save = NULL;
            for (char *t = strtok_r(copy, " \t", &save); t;
                 t = strtok_r(NULL, " \t", &save))
                if (strcmp(t, svc) == 0) { exists = 1; result = 1; }
            free(copy);
        }
        if (result < 0 && exists) result = 0;   /* 有脚本无启用标记 */
    } else if (os == OS_NETBSD) {
        const char *v = rc_vars_get(&rv, svc);
        if (v) {
            exists = 1;
            int b;
            result = ccs_parse_bool(v, &b) ? b : -1;
        } else if (exists) {
            result = 0;
        }
    } else {
        char base[128];
        fb_rcvar_base(svc, base, sizeof(base));
        snprintf(var, sizeof(var), "%s_enable", base);
        const char *v = rc_vars_get(&rv, var);
        if (v) {
            exists = 1;
            int b;
            result = ccs_parse_bool(v, &b) ? b : -1;
        } else if (exists) {
            result = 0;
        }
    }
    if (!readable && !exists) result = -1;
    if (exists_out) *exists_out = exists;
    rc_vars_free(&rv);
    return result;
}

/* deep14 G：新增 deny 项的平台适用面（OpenBSD 无 autofs/NIS
 * 服务，列入默认表只会恒 UNSUPPORTED 并拖 fix 返回 2）。 */
static int bsd_deny_applies(OsKind os, const char *svc)
{
    if (os == OS_OPENBSD &&
        (strcmp(svc, "autofs") == 0 || strcmp(svc, "ypserv") == 0 ||
         strcmp(svc, "ypbind") == 0))
        return 0;
    return 1;
}
static int rc_var_is_yes(struct rc_vars *rv, const char *name)
{
    const char *v = rc_vars_get(rv, name);
    int b = 0;
    return v && ccs_parse_bool(v, &b) && b;
}
/* CIS FreeBSD 2.1.1/2.2.11/2.2.12/3.4.1/5.1.1/5.2.1 的 rc 面：
 * 时间同步、MTA 本地化、syslog 安全标志、auditd、单防火墙、
 * 监听清点。fix 只做 ntpd 启用/sendmail 本地化/syslog -ss
 * 三项安全动作；auditd/ipfw 启用与监听处置 audit-only
 * （auditd 无 audit_control 配置会填盘，ipfw 默认 deny 锁 SSH）。 */
static void scan_rc_extra(struct findings *out, OsKind os)
{
    struct rc_vars rv;
    int readable = 0;
    rc_load_chain(&rv, os, &readable);
    /* 2.1.1 时间同步 */
    if (rc_var_is_yes(&rv, "ntpd_enable") ||
        rc_var_is_yes(&rv, "openntpd_enable") ||
        rc_var_is_yes(&rv, "chronyd_enable") ||
        rc_var_is_yes(&rv, "ntpdate_enable"))
        findings_add(out, F_PASS, "时间同步服务已启用（ntpd/openntpd/chronyd）");
    else
        findings_add(out, F_WARN,
                     "未启用时间同步服务（ntpd_enable 等均为 NO/缺失，CIS 2.1.1；fix 启用 ntpd）");
    if (os == OS_FREEBSD) {
        /* 2.2.11 MTA 本地化 */
        const char *sm = rc_vars_get(&rv, "sendmail_enable");
        if (!sm)
            findings_add(out, F_WARN,
                         "sendmail_enable 未显式设置（无法确认 MTA 是否仅本地，CIS 2.2.11）");
        else if (strcasecmp(sm, "YES") == 0)
            findings_add(out, F_FAIL,
                         "sendmail_enable=YES（MTA 对外监听，CIS 要求 local-only；fix 改 LOCALHOST）");
        else
            findings_add(out, F_PASS, "sendmail_enable=%s（MTA 仅本地/关闭）", sm);
        /* 5.1.1.2/6 syslogd 启用 + 不接收远程日志 */
        const char *sye = rc_vars_get(&rv, "syslogd_enable");
        if (sye && !rc_var_is_yes(&rv, "syslogd_enable"))
            findings_add(out, F_FAIL, "syslogd_enable=%s（系统日志服务未启用）", sye);
        const char *syf = rc_vars_get(&rv, "syslogd_flags");
        if (!syf)
            findings_add(out, F_WARN,
                         "syslogd_flags 未显式设置（默认 -s 不接收远程日志，应显式确认）");
        else if (strstr(syf, "-ss") != NULL ||
                 (strstr(syf, "-s") != NULL &&
                  strstr(syf, "--") == NULL))
            findings_add(out, F_PASS, "syslogd_flags=%s（不接收远程日志）", syf);
        else
            findings_add(out, F_FAIL,
                         "syslogd_flags=%s 未含 -s/-ss（syslogd 可能接收远程日志；fix 追加 -ss）",
                         syf);
        /* 5.2.1.1 auditd audit-only */
        if (rc_var_is_yes(&rv, "auditd_enable"))
            findings_add(out, F_PASS, "auditd_enable=YES（审计服务已启用）");
        else
            findings_add(out, F_WARN,
                         "auditd 未启用（CIS 5.2.1.1；audit-only：启用前须配 /etc/security/audit_control 并评估日志量，不自动开）");
        /* 3.4.1.2 单防火墙 */
        int ipfw = rc_var_is_yes(&rv, "firewall_enable");
        int pf = rc_var_is_yes(&rv, "pf_enable");
        if (ipfw && pf)
            findings_add(out, F_WARN,
                         "ipfw 与 pf 同时启用（CIS 3.4.1.2 单防火墙；audit-only，人工选一）");
        else if (ipfw)
            findings_add(out, F_PASS, "ipfw 已启用（firewall_enable=YES，单防火墙）");
        /* 2.2.12 监听清点 audit-only */
        {
            const char *av[] = {"sockstat", "-l", NULL}; /* deep15: IPv4+IPv6 */
            EngResult r = eng_shell_argv(av);
            if (r.rc != 0 || !r.out) {
                findings_add(out, F_WARN,
                             "sockstat 不可用，监听面未清点（CIS 2.2.12 audit-only）");
            } else {
                int n = 0, shown = 0;
                char **lines = split_lines(r.out, &n);
                struct sbuf sb;
                sb_init(&sb);
                for (int i = 1; i < n && shown < 8; i++) {
                    if (strstr(lines[i], "127.0.0.1:") ||
                        strstr(lines[i], "[::1]:"))
                        continue;
                    if (!strchr(lines[i], ':')) continue;
                    if (shown) sb_add(&sb, " | ");
                    /* 只取前两列（USER COMMAND）避免整行噪声 */
                    char tok[128];
                    if (line_token(lines[i], 1, tok, sizeof(tok)) == 0)
                        sb_add(&sb, tok);
                    shown++;
                }
                free_lines(lines, n);
                if (shown)
                    findings_add(out, F_WARN,
                                 "非回环监听进程（audit-only，逐项确认批准）：%s",
                                 sb.buf ? sb.buf : "");
                else
                    findings_add(out, F_PASS, "无非回环监听（sockstat 清点）");
                sb_free(&sb);
            }
            eng_result_free(&r);
        }
    }
    rc_vars_free(&rv);
}
static int fix_rc_extra(struct txn *t, OsKind os)
{
    struct rc_vars rv;
    int readable = 0;
    rc_load_chain(&rv, os, &readable);
    int queued = 0;
    /* 时间同步：无任何时间服务且 ntpd 脚本在场才启用（幂等） */
    if (!rc_var_is_yes(&rv, "ntpd_enable") &&
        !rc_var_is_yes(&rv, "openntpd_enable") &&
        !rc_var_is_yes(&rv, "chronyd_enable") &&
        eng_exists(RP("/etc/rc.d/ntpd"))) {
        txn_queue_svc(t, ENGSVC_ENABLE, "ntpd");
        txn_queue_svc(t, ENGSVC_START, "ntpd");
        queued = 1;
    }
    if (os == OS_FREEBSD) {
        const char *sm = rc_vars_get(&rv, "sendmail_enable");
        if (sm && strcasecmp(sm, "YES") == 0) {
            const char *av[] = {"sysrc", "sendmail_enable=LOCALHOST", NULL};
            struct txn_step st;
            memset(&st, 0, sizeof(st));
            st.argv = av;
            st.onfail = ONFAIL_CONTINUE;
            txn_queue_run_steps(t, &st, 1, 0);
            txn_queue_svc(t, ENGSVC_RELOAD, "sendmail");
            queued = 1;
        }
        const char *syf = rc_vars_get(&rv, "syslogd_flags");
        if (syf && strstr(syf, "-s") == NULL) {
            char *nv = str_fmt("syslogd_flags=%s -ss", syf);
            const char *av[] = {"sysrc", nv, NULL};
            struct txn_step st;
            memset(&st, 0, sizeof(st));
            st.argv = av;
            st.onfail = ONFAIL_CONTINUE;
            txn_queue_run_steps(t, &st, 1, 0);
            free(nv);
            queued = 1;
        }
    }
    rc_vars_free(&rv);
    return queued;
}

static int scan_rc_services(struct findings *out)
{
    OsKind os = eng_probe()->os;
    int nd = 0, nb = 0;
    char **deny = load_list_or("bsd.services", "deny_services",
                               DEFAULT_BSD_DENY_SERVICES, &nd);
    char **biz = cfg_get_list("bsd.services", "business_allowlist", &nb);
    if (!deny || nd == 0) {
        findings_add(out, F_WARN, "未配置 [bsd.services] deny_services 清单");
        cfg_free_list(deny, nd); cfg_free_list(biz, nb);
        return 0;
    }
    for (int i = 0; i < nd; i++) {
        if (!valid_service_name(deny[i])) {
            findings_add(out, F_FAIL, "deny_services 条目非法：%s", deny[i]);
            continue;
        }
        char svc[80];
        map_service_name(os, deny[i], svc, sizeof(svc));
        if (!bsd_deny_applies(os, svc)) continue;
        if (biz && (cfg_list_has(biz, nb, deny[i]) || cfg_list_has(biz, nb, svc))) {
            findings_add(out, F_PASS, "服务 %s 在业务白名单内，豁免", deny[i]);
            continue;
        }
        int en = eng_service(ENGSVC_IS_ENABLED, svc, NULL);
        int ac = eng_service(ENGSVC_IS_ACTIVE, svc, NULL);
        if (en == 0 || ac == 0) {
            findings_add(out, F_FAIL, "危险服务 %s（%s）处于%s状态",
                         deny[i], svc, en == 0 ? "已启用" : "运行中");
        } else if (en == 1 && ac == 1) {
            findings_add(out, F_PASS, "危险服务 %s（%s）未启用未运行", deny[i], svc);
        } else {
            int exists = 0;
            int rc = rc_fallback_enabled(os, svc, &exists);
            if (rc == 1)
                findings_add(out, F_FAIL,
                             "危险服务 %s（%s）在 rc 配置中已启用（引擎查询不可用，回退解析）",
                             deny[i], svc);
            else if (rc == 0 && exists)
                findings_add(out, F_WARN,
                             "服务 %s（%s）rc 配置未启用，运行状态未知（引擎查询不可用）",
                             deny[i], svc);
            else
                findings_add(out, F_UNSUPPORTED,
                             "服务 %s（%s）不存在或状态无法判定（不冒充已禁用）",
                             deny[i], svc);
        }
    }
    /* pf 状态（C-P2-10）：FreeBSD/OpenBSD 防火墙面。deep14 G：
     * FreeBSD 以 ipfw 为单防火墙时 pf 未启用不判 FAIL（CIS
     * 3.4.1.1 本就以 ipfw 为准），两墙同开由 scan_rc_extra WARN。 */
    if (os == OS_FREEBSD || os == OS_OPENBSD) {
        int ipfw_on = 0;
        if (os == OS_FREEBSD) {
            struct rc_vars rv;
            int readable = 0;
            rc_load_chain(&rv, os, &readable);
            ipfw_on = rc_var_is_yes(&rv, "firewall_enable");
            rc_vars_free(&rv);
        }
        int fw = eng_fw_rule(ENGFW_STATUS, NULL);
        if (fw == 0)
            findings_add(out, F_PASS, "pf 防火墙已启用");
        else if (fw == 1 && ipfw_on)
            findings_add(out, F_PASS,
                         "pf 未启用但 ipfw 已启用（单防火墙口径，不判 FAIL）");
        else if (fw == 1)
            findings_add(out, F_FAIL, "pf 防火墙未启用（且 ipfw 未启用，无防火墙）");
        else
            findings_add(out, F_WARN, "pf 状态无法判定（pfctl 不可用或无权限）");
    }
    scan_rc_extra(out, os);
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    return 0;
}

static int fix_rc_services(struct txn *t)
{
    OsKind os = eng_probe()->os;
    int nd = 0, nb = 0;
    char **deny = load_list_or("bsd.services", "deny_services",
                               DEFAULT_BSD_DENY_SERVICES, &nd);
    char **biz = cfg_get_list("bsd.services", "business_allowlist", &nb);
    int queued = 0, skipped = 0;
    if (deny) {
        for (int i = 0; i < nd; i++) {
            if (!valid_service_name(deny[i])) { skipped = 1; continue; }
            char svc[80];
            map_service_name(os, deny[i], svc, sizeof(svc));
            if (!bsd_deny_applies(os, svc)) continue;
            if (biz && (cfg_list_has(biz, nb, deny[i]) ||
                        cfg_list_has(biz, nb, svc))) continue;
            int en = eng_service(ENGSVC_IS_ENABLED, svc, NULL);
            int ac = eng_service(ENGSVC_IS_ACTIVE, svc, NULL);
            if (en == 1 && ac == 1) continue;
            if (en < 0 && ac < 0) {
                int exists = 0;
                int rc = rc_fallback_enabled(os, svc, &exists);
                if (rc == 0) continue;
                if (rc < 0) { skipped = 1; continue; }
                if (os == OS_NETBSD) {
                    /* NetBSD 无 engine 服务分派：落盘 rc.conf 末赋值
                     * 禁用 + service stop（失败容忍），明示口径。 */
                    char *content = NULL;
                    struct sbuf sb;
                    sb_init(&sb);
                    if (eng_read(RP("/etc/rc.conf"), &content, NULL) == 0) {
                        int n = 0;
                        char **lines = split_lines(content, &n);
                        for (int j = 0; j < n; j++) {
                            const char *p = lines[j];
                            while (*p == ' ' || *p == '\t') p++;
                            size_t sl = strlen(svc);
                            if (strncmp(p, svc, sl) == 0 &&
                                (p[sl] == '=' || (p[sl] == '+' && p[sl + 1] == '=')))
                                continue;
                            sb_add(&sb, lines[j]);
                            sb_add(&sb, "\n");
                        }
                        free_lines(lines, n);
                        free(content);
                    }
                    sb_addf(&sb, "%s=NO\n", svc);
                    txn_queue_fs_write(t, RP("/etc/rc.conf"),
                                       sb.buf ? sb.buf : "");
                    sb_free(&sb);
                    char *svc_dup = xstrdup(svc);
                    const char **av = xmalloc(4 * sizeof(char *));
                    av[0] = "service"; av[1] = svc_dup;
                    av[2] = "stop"; av[3] = NULL;
                    struct txn_step steps[1];
                    memset(steps, 0, sizeof(steps));
                    steps[0].argv = av;
                    steps[0].onfail = ONFAIL_CONTINUE;
                    txn_queue_run_steps(t, steps, 1, 0);
                    const int owned[] = {1};
                    free_argv(av, owned, 1);
                    queued = 1;
                    continue;
                }
            }
            if (txn_queue_svc_independent(t, ENGSVC_STOP, svc) == 0)
                queued = 1;
            if (txn_queue_svc_independent(t, ENGSVC_DISABLE, svc) == 0)
                queued = 1;
        }
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    if (fix_rc_extra(t, os)) queued = 1;
    if (!queued && skipped)
        ccs_fix_skip_reason_set("部分危险服务不存在或状态未知，未自动禁用（见 scan 明细）");
    return queued ? 0 : 2;
}

/* ================= 4. bsd_sysctl 内核参数 =================
 * 基线按 OS 分（建议 7）：FreeBSD security.bsd.*，OpenBSD/NetBSD
 * 转发类键。scan 同时核运行时与 sysctl.conf 落盘末值（C-P2-3）；
 * 键不存在 WARN 且汇总不冒充 PASS。 */
static const char *const BSD_SYSCTL_FREEBSD[] = {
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
    /* deep14 G / CIS FreeBSD 3.3.1/3/6/7 + 1.4.3：转发/广播
     * ICMP/SYN cookies/IPv6 RA/core dump。路由/网关/jail 宿主
     * 场景经 [bsd.sysctl] params 覆盖整表（见 docs/bsd.md）。 */
    "net.inet.ip.forwarding=0",
    "net.inet6.ip6.forwarding=0",
    "net.inet.icmp.bmcastecho=0",
    "net.inet.tcp.syncookies=1",
    "net.inet6.ip6.accept_rtadv=0",
    "kern.coredump=0",
    NULL
};
static const char *const BSD_SYSCTL_OPENBSD[] = {
    "net.inet.ip.forwarding=0",
    "net.inet6.ip6.forwarding=0",
    NULL
};
static const char *const BSD_SYSCTL_NETBSD[] = {
    "net.inet.ip.forwarding=0",
    "net.inet6.ip6.forwarding=0",
    "net.inet.ip.redirect=0",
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
        OsKind os = eng_probe()->os;
        const char *const *base = os == OS_OPENBSD ? BSD_SYSCTL_OPENBSD
                                : os == OS_NETBSD  ? BSD_SYSCTL_NETBSD
                                                   : BSD_SYSCTL_FREEBSD;
        for (int i = 0; base[i]; i++) sv_push_dup(out, base[i]);
    }
    return (int)out->n;
}

static int sysctl_param_valid(const char *kv, char *key, size_t ksz,
                              char *val, size_t vsz)
{
    const char *eq = strchr(kv, '=');
    if (!eq || eq == kv || !eq[1]) return 0;
    size_t kl = (size_t)(eq - kv);
    if (kl >= ksz) return 0;
    for (size_t i = 0; i < kl; i++) {
        char c = kv[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_')) return 0;
    }
    if (strchr(eq + 1, ' ') || strchr(eq + 1, '\t') ||
        strlen(eq + 1) >= vsz) return 0;
    memcpy(key, kv, kl);
    key[kl] = '\0';
    snprintf(val, vsz, "%s", eq + 1);
    return 1;
}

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

/* sysctl.conf 落盘末值：返回 malloc'd 或 NULL（无此键/文件不可读） */
static char *sysctl_persisted(const char *key)
{
    char *content = NULL;
    if (eng_read(RP("/etc/sysctl.conf"), &content, NULL) != 0) return NULL;
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    char *result = NULL;
    size_t kl = strlen(key);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        if (strncmp(p, key, kl) != 0) continue;
        const char *v = p + kl;
        while (*v == ' ' || *v == '\t') v++;
        if (*v != '=' && *v != ':') continue;
        v++;
        while (*v == ' ' || *v == '\t') v++;
        char *val = xstrdup(v);
        char *hash = strstr(val, " #");
        if (hash) *hash = '\0';
        free(result);
        result = xstrdup(trim(val));
        free(val);
    }
    free_lines(lines, n);
    return result;
}

static int scan_bsd_sysctl(struct findings *out)
{
    struct strvec params = {0};
    collect_bsd_sysctl(&params);
    int bad = 0, missing = 0, ok = 0;
    for (size_t i = 0; i < params.n; i++) {
        char key[128], want[64], cur[128];
        if (!sysctl_param_valid(params.v[i], key, sizeof(key), want, sizeof(want))) {
            findings_add(out, F_FAIL, "bsd.sysctl params 条目非法：%s", params.v[i]);
            bad++;
            continue;
        }
        if (bsd_sysctl_current(key, cur, sizeof(cur)) != 0) {
            findings_add(out, F_WARN, "内核参数不存在或不可读：%s（该平台可能无此键）", key);
            missing++;
            continue;
        }
        char *persisted = sysctl_persisted(key);
        if (strcmp(cur, want) != 0) {
            findings_add(out, F_FAIL, "%s = %s（目标 %s）", key, cur, want);
            bad++;
        } else if (persisted && strcmp(persisted, want) != 0) {
            findings_add(out, F_FAIL,
                         "%s 运行时为 %s 但 sysctl.conf 落盘为 %s（重启回退，目标 %s）",
                         key, cur, persisted, want);
            bad++;
        } else if (!persisted) {
            findings_add(out, F_WARN,
                         "%s 运行时符合但 sysctl.conf 未落盘（重启可能回退）", key);
            missing++;
        } else {
            ok++;
        }
        free(persisted);
    }
    /* securelevel（C-P2-10）：运行时 <1 WARN，不做等值基线 */
    {
        char cur[64];
        if (bsd_sysctl_current("kern.securelevel", cur, sizeof(cur)) == 0) {
            long x = -1;
            if (strict_long(cur, &x) == 0 && x < 1)
                findings_add(out, F_WARN,
                             "kern.securelevel=%ld（<1，内核保护未收紧）", x);
            else if (strict_long(cur, &x) == 0)
                findings_add(out, F_PASS, "kern.securelevel=%ld", x);
        }
    }
    /* ASLR（CIS 1.4.1）audit-only：kern.elf*.aslr.enable 是
     * loader tunable，运行时 sysctl 只读、sysctl.conf 落盘不生效，
     * 自动写 /boot/loader.conf 须重启且写错影响启动——只报告，
     * 人工在 loader.conf 设 kern.elf64.aslr.enable=1。 */
    if (eng_probe()->os == OS_FREEBSD) {
        static const char *const aslr_keys[] = {
            "kern.elf64.aslr.enable", "kern.elf32.aslr.enable", NULL
        };
        for (int i = 0; aslr_keys[i]; i++) {
            char cur[64];
            if (bsd_sysctl_current(aslr_keys[i], cur, sizeof(cur)) != 0)
                continue;   /* 键不存在不冒充判定 */
            long x = -1;
            if (strict_long(cur, &x) == 0 && x >= 1)
                findings_add(out, F_PASS, "%s=%ld（ASLR 已启用）",
                             aslr_keys[i], x);
            else
                findings_add(out, F_WARN,
                             "%s=%s（ASLR 未启用；audit-only，人工在 /boot/loader.conf 设置后重启）",
                             aslr_keys[i], cur);
        }
    }
    if (bad == 0 && missing == 0 && ok > 0)
        findings_add(out, F_PASS, "%d 个内核参数运行时与落盘均符合基线", ok);
    else if (bad == 0)
        findings_add(out, F_WARN,
                     "内核参数 %d 个符合、%d 个不存在/未落盘（不冒充全部符合）",
                     ok, missing);
    sv_free(&params);
    return 0;
}

static int fix_bsd_sysctl(struct txn *t)
{
    struct strvec params = {0};
    collect_bsd_sysctl(&params);
    struct txn_step *steps = NULL;
    const char ***step_argvs = NULL;
    int nsteps = 0, capsteps = 0;
    struct strvec persist_keys = {0}, persist_vals = {0};
    int queued = 0, skipped = 0;
    for (size_t i = 0; i < params.n; i++) {
        char key[128], want[64], cur[128];
        if (!sysctl_param_valid(params.v[i], key, sizeof(key), want, sizeof(want))) {
            skipped = 1;
            continue;
        }
        if (bsd_sysctl_current(key, cur, sizeof(cur)) != 0) {
            skipped = 1;    /* 无此键不落盘、不冒充已修 */
            continue;
        }
        char *persisted = sysctl_persisted(key);
        if (!persisted || strcmp(persisted, want) != 0) {
            sv_push_dup(&persist_keys, key);
            sv_push_dup(&persist_vals, want);
        }
        free(persisted);
        if (strcmp(cur, want) != 0) {
            if (nsteps == capsteps) {
                capsteps = capsteps ? capsteps * 2 : 8;
                steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
                step_argvs = xrealloc(step_argvs,
                                      (size_t)capsteps * sizeof(char **));
            }
            const char **av = xmalloc(3 * sizeof(char *));
            av[0] = "sysctl";
            av[1] = str_fmt("%s=%s", key, want);
            av[2] = NULL;
            memset(&steps[nsteps], 0, sizeof(struct txn_step));
            steps[nsteps].argv = av;
            steps[nsteps].onfail = ONFAIL_CONTINUE;
            step_argvs[nsteps] = av;
            nsteps++;
            queued = 1;
        }
    }
    if (persist_keys.n > 0) {
        /* 整文件重写：删全部旧赋值行，末尾追加目标值（末值生效） */
        char *content = NULL;
        struct sbuf sb;
        sb_init(&sb);
        if (eng_read(RP("/etc/sysctl.conf"), &content, NULL) == 0) {
            int n = 0;
            char **lines = split_lines(content, &n);
            for (int j = 0; j < n; j++) {
                const char *p = lines[j];
                while (*p == ' ' || *p == '\t') p++;
                int drop = 0;
                for (size_t k = 0; k < persist_keys.n && !drop; k++) {
                    size_t kl = strlen(persist_keys.v[k]);
                    if (strncmp(p, persist_keys.v[k], kl) == 0 &&
                        (p[kl] == '=' || p[kl] == ':' || p[kl] == ' ' ||
                         p[kl] == '\t'))
                        drop = 1;
                }
                if (!drop) {
                    sb_add(&sb, lines[j]);
                    sb_add(&sb, "\n");
                }
            }
            free_lines(lines, n);
            free(content);
        }
        for (size_t k = 0; k < persist_keys.n; k++)
            sb_addf(&sb, "%s=%s\n", persist_keys.v[k], persist_vals.v[k]);
        txn_queue_fs_write(t, RP("/etc/sysctl.conf"), sb.buf ? sb.buf : "");
        sb_free(&sb);
        queued = 1;
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 0);
    for (int i = 0; i < nsteps; i++) {
        const int owned[] = {1};
        free_argv(step_argvs[i], owned, 1);
    }
    free(step_argvs);
    free(steps);
    sv_free(&persist_keys);
    sv_free(&persist_vals);
    sv_free(&params);
    if (!queued && skipped)
        ccs_fix_skip_reason_set("sysctl 键不存在或参数非法，未自动修复（见 scan 明细）");
    return queued ? 0 : 2;
}

/* ================= 5. bsd_pkg_audit 软件包漏洞审计 =================
 * FreeBSD pkg audit：汇总行行首锚定解析（C-P1-1），漏洞行计数
 * 兜底，rc 非零不可解析绝不 PASS；vulnxml 新鲜度 WARN（建议 9）；
 * pkg version 本地目录查待更新（C-P2-10）。OpenBSD/NetBSD 无等价
 * 工具时明确 UNSUPPORTED。fix 返回 2（升级需人工决策）。 */
/* deep14 G / CIS 1.2.1/1.2.2 仓库面 audit-only：pkg 仓库
 * 签名类型与 URL 形态（改仓库指向影响供应链，人工决策）。
 * 1.2.3 更新面由 pkg audit/version 待更新 WARN 覆盖。 */
static void scan_pkg_repo_audit(struct findings *out)
{
    static const char *const cands[] = {
        "/etc/pkg/FreeBSD.conf", "/usr/local/etc/pkg/repos/FreeBSD.conf",
        NULL
    };
    char *content = NULL;
    const char *used = NULL;
    for (int i = 0; cands[i]; i++)
        if (eng_read(RP(cands[i]), &content, NULL) == 0) {
            used = cands[i];
            break;
        }
    if (!content) {
        findings_add(out, F_WARN,
                     "未找到 pkg 仓库配置（/etc/pkg/FreeBSD.conf，仓库签名面未判定）");
        return;
    }
    if (strstr(content, "signature_type") &&
        (strstr(content, "\"fingerprints\"") ||
         strstr(content, "\"pubkey\"")))
        findings_add(out, F_PASS, "%s 仓库签名类型为 fingerprints/pubkey", used);
    else if (strstr(content, "\"none\""))
        findings_add(out, F_FAIL,
                     "%s 仓库 signature_type=none（包签名未验证；audit-only）", used);
    else
        findings_add(out, F_WARN,
                     "%s 未显式 signature_type fingerprints（audit-only 人工确认）",
                     used);
    if (strstr(content, "http://"))
        findings_add(out, F_WARN, "%s 仓库 URL 含 http:// 明文（audit-only）", used);
    free(content);
    if (!eng_exists(RP("/etc/freebsd-update.conf")))
        findings_add(out, F_WARN,
                     "/etc/freebsd-update.conf 不存在（系统更新通道未确认，audit-only）");
}

static int scan_pkg_audit(struct findings *out)
{
    const struct eng_platform *p = eng_probe();
    if (p->os == OS_OPENBSD) {
        findings_add(out, F_UNSUPPORTED,
                     "OpenBSD 无 pkg audit 等价工具（pkg_check 仅校验文件系统一致性），漏洞审计需外部数据源");
        return 0;
    }
    if (p->os == OS_NETBSD) {
        findings_add(out, F_UNSUPPORTED,
                     "NetBSD 无 pkg audit 等价接入（pkg_admin audit 未接），漏洞审计需外部数据源");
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
    /* C-P2-8：先解析汇总/漏洞行，vulnxml 子串（如包描述含
     * vulnxml）不得掩盖已解析出的漏洞；仅无解析结果且出现
     * 不可用短语时才 UNSUPPORTED。 */
    /* 汇总行形如 "3 problem(s) in 2 installed package(s) found."：
     * 行首锚定取数字（旧回溯解析因空格恒为 0，C-P1-1）。 */
    long nprob = -1;
    int vuln_lines = 0;
    int n = 0;
    char **lines = split_lines(blob, &n);
    for (int i = 0; i < n; i++) {
        const char *s = lines[i];
        while (*s == ' ' || *s == '\t') s++;
        if (isdigit((unsigned char)*s)) {
            char *end = NULL;
            long v = strtol(s, &end, 10);
            if (end && strncmp(end, " problem(s) in ", 15) == 0)
                nprob = v;
        }
        if (strstr(lines[i], "is vulnerable")) vuln_lines++;
    }
    if (nprob > 0 || vuln_lines > 0) {
        int shown = 0;
        for (int i = 0; i < n && shown < 10; i++) {
            if (strstr(lines[i], "is vulnerable")) {
                findings_add(out, F_FAIL, "pkg audit：%s", lines[i]);
                shown++;
            }
        }
        if (shown == 0)
            findings_add(out, F_FAIL, "pkg audit 发现 %ld 个问题（详见 pkg audit 输出）",
                         nprob);
    } else if (nprob == 0 && r.rc == 0) {
        findings_add(out, F_PASS, "pkg audit 未发现已知漏洞包");
    } else if (strstr(blob, "Unable to open vulnxml") ||
               strstr(eblob, "Unable to open vulnxml") ||
               strstr(blob, "vulnxml file") || strstr(eblob, "vulnxml file")) {
        findings_add(out, F_UNSUPPORTED,
                     "漏洞库（vulnxml）不可用：离线环境或未执行 pkg audit -F 同步，无法判定包漏洞");
    } else {
        findings_add(out, F_UNSUPPORTED,
                     "pkg audit 输出无法解析（rc=%d），不做判定（不冒充无漏洞）", r.rc);
    }
    free_lines(lines, n);
    eng_result_free(&r);

    /* vulnxml 新鲜度：候选路径任一存在且 >30 天未更新 WARN；
     * 找不到时 WARN 明示无法确认（旧库 PASS 不可信）。 */
    {
        static const char *const cands[] = {
            "/var/db/pkg/vuln.xml", "/var/db/pkg/vuln.xml.xz",
            "/var/db/pkg/vulnxml.xml", NULL
        };
        int found = 0, stale = 0;
        for (int i = 0; cands[i]; i++) {
            struct stat st;
            char *path = rp_alloc(cands[i]);
            if (stat(path, &st) == 0) {
                found = 1;
                if (time(NULL) - st.st_mtime > 30 * 86400) stale = 1;
            }
            free(path);
        }
        if (stale)
            findings_add(out, F_WARN,
                         "vulnxml 漏洞库超过 30 天未更新（pkg audit -F 同步后复扫）");
        else if (!found)
            findings_add(out, F_WARN,
                         "未找到 vulnxml 漏洞库文件，无法确认其新鲜度");
    }
    /* 待更新包：pkg version -l '<' 用本地目录，不联网 */
    {
        const char *vargv[] = {"pkg", "version", "-l", "<", NULL};
        EngResult vr = eng_shell_argv(vargv);
        if (vr.rc == 0 && vr.out) {
            int vn = 0, outdated = 0;
            char **vlines = split_lines(vr.out, &vn);
            for (int i = 0; i < vn; i++)
                if (line_is_data(vlines[i])) outdated++;
            free_lines(vlines, vn);
            if (outdated > 0)
                findings_add(out, F_WARN, "有 %d 个待更新包（pkg version 本地目录）",
                             outdated);
        }
        eng_result_free(&vr);
    }
    scan_pkg_repo_audit(out);
    return 0;
}

static int fix_pkg_audit(struct txn *t)
{
    (void)t;
    ccs_fix_skip_reason_set("pkg 升级需人工决策版本与停机窗口，不自动修复");
    return 2;
}

/* ================= 6. bsd_core_perms 核心系统文件权限 =================
 * 缺失=FAIL、更严 mode 不放宽、符号链接拒绝 chmod、属主须 root、
 * 坏 file_modes 明示（C-P1-8）。 */
struct mode_ent { const char *path; unsigned mode; };
static const struct mode_ent BSD_DEFAULT_MODES[] = {
    {"/etc/master.passwd", 0600}, {"/etc/login.conf", 0644},
    {"/etc/passwd", 0644}, {"/etc/group", 0644},
    {"/etc/rc.conf", 0644}, {"/etc/sysctl.conf", 0644},
    {"/etc/ssh/sshd_config", 0600}, {"/etc/crontab", 0600},
    {"/etc/fstab", 0644}, {NULL, 0}
};

static int collect_bsd_modes(struct mode_ent **out, struct strvec *invalid)
{
    int nc = 0;
    char **cfg = cfg_get_list("bsd.permissions", "file_modes", &nc);
    struct mode_ent *arr = NULL;
    int n = 0, cap = 0;
    if (cfg && nc > 0) {
        for (int i = 0; i < nc; i++) {
            char *colon = strrchr(cfg[i], ':');
            int ok = 0;
            unsigned mode = 0;
            if (colon && colon != cfg[i] && cfg[i][0] == '/' &&
                !strstr(cfg[i], "/../")) {
                const char *ms = colon + 1;
                size_t ml = strlen(ms);
                ok = ml >= 3 && ml <= 4;
                for (size_t k = 0; k < ml && ok; k++)
                    if (ms[k] < '0' || ms[k] > '7') ok = 0;
                if (ok) {
                    mode = (unsigned)strtoul(ms, NULL, 8);
                    if (mode == 0 || mode > 0777) ok = 0;
                }
            }
            if (!ok) {
                if (invalid) sv_push_dup(invalid, cfg[i]);
                continue;
            }
            if (n == cap) {
                cap = cap ? cap * 2 : 8;
                arr = xrealloc(arr, (size_t)cap * sizeof(*arr));
            }
            arr[n].path = xstrndup(cfg[i], (size_t)(colon - cfg[i]));
            arr[n].mode = mode;
            n++;
        }
        cfg_free_list(cfg, nc);
    } else {
        cfg_free_list(cfg, nc);
        for (int i = 0; BSD_DEFAULT_MODES[i].path; i++) {
            if (n == cap) {
                cap = cap ? cap * 2 : 8;
                arr = xrealloc(arr, (size_t)cap * sizeof(*arr));
            }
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

/* deep14 G：可选文件权限面（CIS 1.3.2/1.6.4/1.6.5/4.1.1.2/
 * 4.2.1-3/5.1.2/5.2.4/6.1.4）——文件存在才判定（平台/角色
 * 差异下缺失不 FAIL），存在但宽于基线 FAIL、fix 只收紧；
 * 符号链接只 WARN 不 chmod（/etc/motd 等可能是链接形态）。 */
static const struct mode_ent BSD_OPTIONAL_MODES[] = {
    {"/etc/shells", 0644}, {"/etc/motd", 0644},
    {"/etc/issue", 0644}, {"/etc/issue.net", 0644},
    {"/boot/loader.conf", 0600}, {"/etc/cron.d", 0700},
    {"/etc/newsyslog.conf", 0644},
    {"/etc/security/audit_control", 0640},
    {"/etc/security/audit_user", 0640},
    {"/var/audit", 0750},
    {"/usr/local/etc/sudoers", 0440}, {"/etc/sudoers", 0440},
    {"/etc/ssh/ssh_host_rsa_key", 0600},
    {"/etc/ssh/ssh_host_ecdsa_key", 0600},
    {"/etc/ssh/ssh_host_ed25519_key", 0600},
    {"/etc/ssh/ssh_host_dsa_key", 0600},
    {"/etc/ssh/ssh_host_rsa_key.pub", 0644},
    {"/etc/ssh/ssh_host_ecdsa_key.pub", 0644},
    {"/etc/ssh/ssh_host_ed25519_key.pub", 0644},
    {"/etc/ssh/ssh_host_dsa_key.pub", 0644},
    {NULL, 0}
};
static void scan_optional_perms(struct findings *out)
{
    for (int i = 0; BSD_OPTIONAL_MODES[i].path; i++) {
        char *path = rp_alloc(BSD_OPTIONAL_MODES[i].path);
        struct stat st;
        if (lstat(path, &st) != 0) { free(path); continue; }
        if (S_ISLNK(st.st_mode)) {
            findings_add(out, F_WARN, "%s 是符号链接（权限面不跟随判定）",
                         BSD_OPTIONAL_MODES[i].path);
        } else {
            unsigned cur = (unsigned)(st.st_mode & 07777);
            if (cur & ~BSD_OPTIONAL_MODES[i].mode)
                findings_add(out, F_FAIL, "%s 权限 %04o 宽于基线 %04o",
                             BSD_OPTIONAL_MODES[i].path, cur,
                             BSD_OPTIONAL_MODES[i].mode);
            else
                findings_add(out, F_PASS, "%s 权限 %04o 不宽于基线 %04o",
                             BSD_OPTIONAL_MODES[i].path, cur,
                             BSD_OPTIONAL_MODES[i].mode);
            if (st.st_uid != 0 && geteuid() == 0)
                findings_add(out, F_FAIL, "%s 属主 uid=%ld 非 root",
                             BSD_OPTIONAL_MODES[i].path, (long)st.st_uid);
        }
        free(path);
    }
}
/* CIS 1.1.2 分区面 audit-only：/etc/fstab 独立挂载与
 * nosuid/noexec 只报告（分区布局不可自动改，改 fstab 选项
 * 须重启/重挂载且可能断业务）。缺失挂载点 WARN 不 FAIL。 */
static void scan_fstab_audit(struct findings *out)
{
    char *content = NULL;
    if (eng_read(RP("/etc/fstab"), &content, NULL) != 0) {
        findings_add(out, F_WARN, "/etc/fstab 不可读，分区面未判定（audit-only）");
        return;
    }
    static const struct { const char *mp; int noexec; } want[] = {
        {"/tmp", 1}, {"/home", 0}, {"/var", 0}, {"/var/tmp", 1},
        {"/var/log", 1}, {"/var/audit", 1}, {NULL, 0}
    };
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int w = 0; want[w].mp; w++) {
        const char *opts = NULL;
        char *opts_dup = NULL;
        int dup = 0;
        for (int i = 0; i < n; i++) {
            char mp[256], op[512];
            if (!line_is_data(lines[i])) continue;
            if (line_token(lines[i], 1, mp, sizeof(mp)) != 0) continue;
            if (strcmp(mp, want[w].mp) != 0) continue;
            if (opts_dup) dup = 1;
            if (line_token(lines[i], 3, op, sizeof(op)) == 0) {
                free(opts_dup);
                opts_dup = xstrdup(op);
            }
            opts = opts_dup;
        }
        if (dup)
            findings_add(out, F_WARN,
                         "%s 在 fstab 重复挂载点（生效条目不确定，MANUAL 核查）",
                         want[w].mp);
        if (!opts)
            findings_add(out, F_WARN,
                         "%s 无独立 fstab 挂载（CIS 1.1.2 audit-only，分区布局人工评估）",
                         want[w].mp);
        else if (!(strstr(opts, "nosuid,") || strstr(opts, ",nosuid") ||
                   strcmp(opts, "nosuid") == 0) ||
                 (want[w].noexec &&
                  !(strstr(opts, "noexec,") || strstr(opts, ",noexec") ||
                    strcmp(opts, "noexec") == 0)))
            findings_add(out, F_WARN,
                         "%s 挂载选项 %s 缺 nosuid%s（audit-only）",
                         want[w].mp, opts, want[w].noexec ? "/noexec" : "");
        else
            findings_add(out, F_PASS, "%s 独立挂载且选项含 nosuid%s",
                         want[w].mp, want[w].noexec ? "/noexec" : "");
        free(opts_dup);
    }
    free_lines(lines, n);
}

static int scan_core_perms(struct findings *out)
{
    struct mode_ent *arr = NULL;
    struct strvec invalid = {0};
    int n = collect_bsd_modes(&arr, &invalid);
    int bad = 0, ok = 0;
    for (size_t i = 0; i < invalid.n; i++) {
        findings_add(out, F_FAIL, "file_modes 条目非法（须 /abs/path:0NNN）：%s",
                     invalid.v[i]);
        bad++;
    }
    sv_free(&invalid);
    for (int i = 0; i < n; i++) {
        char *path = rp_alloc(arr[i].path);
        struct stat st;
        if (lstat(path, &st) != 0) {
            findings_add(out, F_FAIL, "%s 缺失（基线文件不存在）", arr[i].path);
            bad++;
            free(path);
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            findings_add(out, F_FAIL, "%s 是符号链接（拒绝跟随判定/chmod）",
                         arr[i].path);
            bad++;
            free(path);
            continue;
        }
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur & ~arr[i].mode) {
            findings_add(out, F_FAIL, "%s 权限 %04o 宽于基线 %04o",
                         arr[i].path, cur, arr[i].mode);
            bad++;
        } else {
            ok++;
        }
        if (st.st_uid != 0) {
            if (geteuid() == 0) {
                findings_add(out, F_FAIL, "%s 属主 uid=%ld 非 root",
                             arr[i].path, (long)st.st_uid);
                bad++;
            } else {
                findings_add(out, F_WARN, "%s 属主 uid=%ld 非 root（非 root 运行）",
                             arr[i].path, (long)st.st_uid);
            }
        }
        if (st.st_gid != 0)
            findings_add(out, F_WARN, "%s 属组 gid=%ld 非 wheel/root 组",
                         arr[i].path, (long)st.st_gid);
        free(path);
    }
    if (bad == 0 && ok > 0)
        findings_add(out, F_PASS, "核心文件权限基线 %d 个文件全部不宽于基线", ok);
    free_bsd_modes(arr, n);
    scan_optional_perms(out);
    scan_fstab_audit(out);
    return 0;
}

static int fix_core_perms(struct txn *t)
{
    struct mode_ent *arr = NULL;
    struct strvec invalid = {0};
    int n = collect_bsd_modes(&arr, &invalid);
    int skipped = invalid.n > 0;
    sv_free(&invalid);
    struct txn_step *steps = NULL;
    const char ***step_argvs = NULL;
    int nsteps = 0, capsteps = 0;
    for (int i = 0; i < n; i++) {
        char *path = rp_alloc(arr[i].path);
        struct stat st;
        if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode)) {
            skipped = 1;    /* 缺失/软链不 chmod（不跟随改目标） */
            free(path);
            continue;
        }
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur & ~arr[i].mode) {
            if (nsteps == capsteps) {
                capsteps = capsteps ? capsteps * 2 : 8;
                steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
                step_argvs = xrealloc(step_argvs,
                                      (size_t)capsteps * sizeof(char **));
            }
            const char **av = xmalloc(4 * sizeof(char *));
            av[0] = "chmod";
            /* 只收紧到 cur∩基线，保留更严位，绝不放宽 */
            av[1] = str_fmt("%o", cur & arr[i].mode);
            av[2] = path;   /* 接管 */
            av[3] = NULL;
            memset(&steps[nsteps], 0, sizeof(struct txn_step));
            steps[nsteps].argv = av;
            steps[nsteps].onfail = ONFAIL_ABORT;
            step_argvs[nsteps] = av;
            nsteps++;
        } else {
            free(path);
        }
    }
    /* 可选文件：存在且宽于基线才收紧（同 cur∩基线口径） */
    for (int i = 0; BSD_OPTIONAL_MODES[i].path; i++) {
        char *path = rp_alloc(BSD_OPTIONAL_MODES[i].path);
        struct stat st;
        if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode)) {
            free(path);
            continue;
        }
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (!(cur & ~BSD_OPTIONAL_MODES[i].mode)) { free(path); continue; }
        if (nsteps == capsteps) {
            capsteps = capsteps ? capsteps * 2 : 8;
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
            step_argvs = xrealloc(step_argvs,
                                  (size_t)capsteps * sizeof(char **));
        }
        const char **av = xmalloc(4 * sizeof(char *));
        av[0] = "chmod";
        av[1] = str_fmt("%o", cur & BSD_OPTIONAL_MODES[i].mode);
        av[2] = path;
        av[3] = NULL;
        memset(&steps[nsteps], 0, sizeof(struct txn_step));
        steps[nsteps].argv = av;
        steps[nsteps].onfail = ONFAIL_ABORT;
        step_argvs[nsteps] = av;
        nsteps++;
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 1);
    for (int i = 0; i < nsteps; i++) {
        const int owned[] = {1, 2};
        free_argv(step_argvs[i], owned, 2);
    }
    free(step_argvs);
    free(steps);
    free_bsd_modes(arr, n);
    if (nsteps == 0 && skipped)
        ccs_fix_skip_reason_set("核心文件缺失/为符号链接/配置非法，未自动 chmod（见 scan 明细）");
    return nsteps > 0 ? 0 : 2;
}

/* ================= 7. bsd_accounts_baseline 账户基线 =================
 * master.passwd 真口令面（C-P1-3）+ toor 锁定口径 + wheel 主组
 * 护栏 + 唯一管理员/当前用户保护（C-P1-10、C-P2-6）。 */
static int shell_is_login(const char *shell)
{
    if (!shell || !*shell) return 0;
    const char *base = strrchr(shell, '/');
    base = base ? base + 1 : shell;
    static const char *const nologin[] = {
        "nologin", "false", "halt", "shutdown", "noshell", "sync", NULL
    };
    for (int i = 0; nologin[i]; i++)
        if (strcmp(base, nologin[i]) == 0) return 0;
    return 1;
}

static int is_current_user(const struct pw_ent *e)
{
    if (e->uid == (long)getuid()) return 1;
    const char *u = getenv("SUDO_USER");
    if (u && *u && strcmp(u, e->name) == 0) return 1;
    u = getenv("USER");
    if (u && *u && strcmp(u, e->name) == 0) return 1;
    return 0;
}

/* deep14 G / CIS 4.3 sudo 面 audit-only：sudoers 语法改错会
 * 锁死提权通道，绝不自动编辑；只报告 use_pty/logfile/
 * NOPASSWD/!authenticate/timestamp_timeout。文件不存在=
 * sudo 未装 WARN（CIS 4.3.1，装包需网络/版本决策）。 */
static void scan_sudo_audit(struct findings *out)
{
    static const char *const cands[] = {
        "/usr/local/etc/sudoers", "/etc/sudoers", NULL
    };
    char *content = NULL;
    const char *used = NULL;
    for (int i = 0; cands[i]; i++)
        if (eng_read(RP(cands[i]), &content, NULL) == 0) {
            used = cands[i];
            break;
        }
    if (!content) {
        findings_add(out, F_WARN,
                     "未找到 sudoers（sudo 未安装或不可读，CIS 4.3.1 audit-only）");
        return;
    }
    int n = 0, use_pty = 0, logfile = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        if (strstr(p, "use_pty")) use_pty = 1;
        if (strstr(p, "logfile")) logfile = 1;
        if (strstr(p, "NOPASSWD") || strstr(p, "!authenticate"))
            findings_add(out, F_FAIL,
                         "%s 第 %d 行免密提权（NOPASSWD/!authenticate；audit-only，人工改 sudoers）",
                         used, i + 1);
        if (strstr(p, "timestamp_timeout=-1") ||
            strstr(p, "timestamp_timeout= -1"))
            findings_add(out, F_FAIL,
                         "%s 第 %d 行 timestamp_timeout=-1（凭据永不过期；audit-only）",
                         used, i + 1);
    }
    free_lines(lines, n);
    {
        /* deep15: includedir/sudoers.d 同扫（Defaults 可在 drop-in） */
        static const char *const dirs[] = {
            "/usr/local/etc/sudoers.d", "/etc/sudoers.d", NULL};
        for (int d = 0; dirs[d]; d++) {
            char **names = NULL; size_t nn = 0;
            if (eng_listdir(RP(dirs[d]), &names, &nn) != 0) continue;
            for (size_t i = 0; i < nn; i++) {
                char *path = str_fmt("%s/%s", dirs[d], names[i]);
                char *c2 = NULL;
                if (eng_read(RP(path), &c2, NULL) == 0 && c2) {
                    if (strstr(c2, "use_pty")) use_pty = 1;
                    if (strstr(c2, "logfile")) logfile = 1;
                    if (strstr(c2, "NOPASSWD") ||
                        strstr(c2, "!authenticate"))
                        findings_add(out, F_FAIL,
                            "%s 含免密提权（NOPASSWD/!authenticate；audit-only）",
                            path);
                }
                free(c2);
                free(path);
            }
            eng_listdir_free(names, nn);
        }
    }
    if (!use_pty)
        findings_add(out, F_WARN, "%s 未设 Defaults use_pty（CIS 4.3.2 audit-only）", used);
    if (!logfile)
        findings_add(out, F_WARN, "%s 未设 Defaults logfile（CIS 4.3.3 audit-only）", used);
    if (use_pty && logfile)
        findings_add(out, F_PASS, "%s 已设 use_pty 与 logfile", used);
}
/* CIS 6.2.3-8/10/11 + 4.5.2.1/4.5.3.1/4.5.2.3 账户完整性面：
 * 组表重复/缺失、root 主组、系统账户 shell、家目录与
 * dotfile 权限、root PATH、/etc/shells 含 nologin。
 * 全部 audit-only（改组/主组/家目录属主影响面大），唯
 * /etc/shells 剥 nologin 行在 fix 中安全自动修。 */
static void scan_accounts_extra(struct findings *out, struct pw_list *pw)
{
    /* root 主组 GID 0 */
    for (int i = 0; i < pw->n; i++)
        if (strcmp(pw->v[i].name, "root") == 0 && pw->v[i].gid != 0)
            findings_add(out, F_FAIL, "root 主组 gid=%ld（目标 0）", pw->v[i].gid);
    /* 系统账户（uid 1..999）可登录 shell */
    int sys_login = 0;
    for (int i = 0; i < pw->n && sys_login < 8; i++) {
        if (pw->v[i].uid < 1 || pw->v[i].uid > 999) continue;
        if (shell_is_login(pw->v[i].shell)) {
            findings_add(out, F_WARN,
                         "系统账户 %s（uid=%ld）shell 为可登录 %s（CIS 4.5.2.3 audit-only）",
                         pw->v[i].name, pw->v[i].uid,
                         pw->v[i].shell ? pw->v[i].shell : "");
            sys_login++;
        }
    }
    /* 组表：重复 GID/组名、passwd 主组不在组表 */
    char *gcontent = NULL;
    if (eng_read(RP("/etc/group"), &gcontent, NULL) == 0) {
        struct strvec gnames = {0};
        long *gids = NULL;
        int ng = 0, capg = 0;
        int n = 0;
        char **lines = split_lines(gcontent, &n);
        free(gcontent);
        for (int i = 0; i < n; i++) {
            /* group 行 colon 分隔：手动拆 */
            char *copy = xstrdup(lines[i]);
            char *f[4];
            int nf = ccs_split_colon(copy, f, 4);
            if (nf < 3) { free(copy); continue; }
            long gid = -1;
            if (strict_long(f[2], &gid) != 0) { free(copy); continue; }
            for (size_t j = 0; j < gnames.n; j++) {
                if (strcmp(gnames.v[j], f[0]) == 0)
                    findings_add(out, F_FAIL, "重复组名：%s", f[0]);
                if (gids[j] == gid)
                    findings_add(out, F_FAIL, "重复 GID %ld：%s 与 %s",
                                 gid, gnames.v[j], f[0]);
            }
            if (ng == capg) {
                capg = capg ? capg * 2 : 16;
                gids = xrealloc(gids, (size_t)capg * sizeof(long));
            }
            sv_push_dup(&gnames, f[0]);
            gids[ng++] = gid;
            free(copy);
        }
        free_lines(lines, n);
        for (int i = 0; i < pw->n; i++) {
            int found = 0;
            for (int j = 0; j < ng; j++)
                if (gids[j] == pw->v[i].gid) found = 1;
            if (!found)
                findings_add(out, F_FAIL,
                             "用户 %s 主组 gid=%ld 不在 /etc/group 中",
                             pw->v[i].name, pw->v[i].gid);
        }
        sv_free(&gnames);
        free(gids);
    }
    /* /etc/shells 含 nologin */
    char *shcontent = NULL;
    if (eng_read(RP("/etc/shells"), &shcontent, NULL) == 0) {
        int n = 0;
        char **lines = split_lines(shcontent, &n);
        free(shcontent);
        for (int i = 0; i < n; i++) {
            const char *base = strrchr(lines[i], '/');
            base = base ? base + 1 : lines[i];
            if (strcmp(base, "nologin") == 0)
                findings_add(out, F_FAIL,
                             "/etc/shells 含 nologin（%s，CIS 4.5.3.1；fix 剥该行）",
                             lines[i]);
        }
        free_lines(lines, n);
    }
    /* 家目录/dotfile 权限 + root PATH（audit-only） */
    static const char *const dotfiles[] = {
        ".profile", ".cshrc", ".login", ".bashrc", ".shrc", NULL
    };
    int shown = 0;
    for (int i = 0; i < pw->n && shown < 8; i++) {
        if (pw->v[i].uid < 1000 || !shell_is_login(pw->v[i].shell))
            continue;
        if (!pw->v[i].home || pw->v[i].home[0] != '/') continue;
        char *hp = rp_alloc(pw->v[i].home);
        struct stat st;
        if (lstat(hp, &st) == 0 && !S_ISLNK(st.st_mode)) {
            unsigned cur = (unsigned)(st.st_mode & 0777);
            if (cur & 0027) {
                findings_add(out, F_WARN,
                             "用户 %s 家目录 %s 权限 %04o 宽于 0750（audit-only）",
                             pw->v[i].name, pw->v[i].home, cur);
                shown++;
            }
            for (int d = 0; dotfiles[d] && shown < 8; d++) {
                char *dp = str_fmt("%s/%s", hp, dotfiles[d]);
                struct stat dst;
                if (lstat(dp, &dst) == 0 && !S_ISLNK(dst.st_mode) &&
                    (dst.st_mode & 0022)) {
                    findings_add(out, F_WARN,
                                 "用户 %s dotfile %s 组/其他可写（%04o，audit-only）",
                                 pw->v[i].name, dotfiles[d],
                                 (unsigned)(dst.st_mode & 0777));
                    shown++;
                }
                free(dp);
            }
        }
        free(hp);
    }
    static const char *const root_rc[] = {
        "/root/.cshrc", "/root/.profile", "/root/.login", NULL
    };
    for (int i = 0; root_rc[i]; i++) {
        char *content = NULL;
        if (eng_read(RP(root_rc[i]), &content, NULL) != 0) continue;
        if (strstr(content, "PATH") &&
            (strstr(content, ":.:") || strstr(content, "::") ||
             strstr(content, "PATH=.") || strstr(content, "path=(.") ||
             strstr(content, "path = (.")))
            findings_add(out, F_WARN,
                         "%s root PATH 含当前目录/空分量（CIS 6.2.8 audit-only）",
                         root_rc[i]);
        free(content);
    }
    scan_sudo_audit(out);
}

static int scan_accounts_baseline(struct findings *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    struct mp_list mp = {0};
    int have_mp = mp_load(&mp) == 0;
    if (!have_mp)
        findings_add(out, F_UNSUPPORTED,
                     "无法读取 /etc/master.passwd（需 root），空口令/弱哈希未判定");

    for (int i = 0; i < pw.n; i++) {
        if (pw.v[i].uid != 0 || strcmp(pw.v[i].name, "root") == 0) continue;
        const struct mp_ent *me = have_mp ? mp_find(&mp, pw.v[i].name) : NULL;
        int locked = me && mp_passwd_class(me->passwd) == 0;
        if (strcmp(pw.v[i].name, "toor") == 0 && locked)
            findings_add(out, F_WARN,
                         "toor 为 FreeBSD 出厂 UID 0 账户且口令锁定（stock，保留观察）");
        else if (strcmp(pw.v[i].name, "toor") == 0 && !have_mp)
            findings_add(out, F_WARN,
                         "toor 为 UID 0 账户，锁定状态未知（master.passwd 不可读）");
        else
            findings_add(out, F_FAIL, "UID 0 账户不是 root：%s", pw.v[i].name);
    }
    for (int i = 0; i < pw.n; i++) {
        for (int j = i + 1; j < pw.n; j++) {
            if (strcmp(pw.v[i].name, pw.v[j].name) == 0)
                findings_add(out, F_FAIL, "重复用户名：%s", pw.v[i].name);
            if (pw.v[i].uid == pw.v[j].uid) {
                int stock_pair = pw.v[i].uid == 0 &&
                    ((strcmp(pw.v[i].name, "root") == 0 &&
                      strcmp(pw.v[j].name, "toor") == 0) ||
                     (strcmp(pw.v[i].name, "toor") == 0 &&
                      strcmp(pw.v[j].name, "root") == 0));
                if (!stock_pair)
                    findings_add(out, F_FAIL, "重复 UID %ld：%s 与 %s",
                                 pw.v[i].uid, pw.v[i].name, pw.v[j].name);
            }
        }
    }
    for (int i = 0; i < pw.n; i++) {
        if (pw.v[i].passwd && pw.v[i].passwd[0] == '\0')
            findings_add(out, F_FAIL, "/etc/passwd 中 %s 密码字段为空", pw.v[i].name);
        else if (pw.v[i].passwd && strcmp(pw.v[i].passwd, "*") != 0)
            findings_add(out, F_WARN,
                         "/etc/passwd 中 %s 密码字段为 '%s'（BSD 应为 *，哈希应在 master.passwd）",
                         pw.v[i].name, pw.v[i].passwd);
    }
    if (have_mp) {
        long now = (long)time(NULL);
        for (int i = 0; i < mp.n; i++) {
            int cls = mp_passwd_class(mp.v[i].passwd);
            if (cls == 1)
                findings_add(out, F_FAIL, "master.passwd 中 %s 空口令（可无口令登录）",
                             mp.v[i].name);
            else if (cls == 2)
                findings_add(out, F_FAIL, "master.passwd 中 %s 弱哈希（DES/md5）",
                             mp.v[i].name);
            else if (cls == 4)
                findings_add(out, F_WARN, "master.passwd 中 %s 哈希形态未知",
                             mp.v[i].name);
            if (mp.v[i].expire > 0 && mp.v[i].expire < now)
                findings_add(out, F_FAIL, "master.passwd 中 %s 账户已过期（expire）",
                             mp.v[i].name);
            else if (mp.v[i].change > 0 && mp.v[i].change < now)
                findings_add(out, F_WARN, "master.passwd 中 %s 口令已到强制更换期（change）",
                             mp.v[i].name);
        }
    }

    int nexp = 0;
    char **expected = cfg_get_list("bsd.accounts", "expected_users", &nexp);
    if (expected && nexp > 0) {
        for (int i = 0; i < nexp; i++)
            if (!valid_username(expected[i]))
                findings_add(out, F_FAIL, "expected_users 条目非法：%s", expected[i]);
        for (int i = 0; i < pw.n; i++) {
            if (strcmp(pw.v[i].name, "nobody") == 0) continue;
            if (cfg_list_has(expected, nexp, pw.v[i].name)) continue;
            if (pw.v[i].uid >= 500 && shell_is_login(pw.v[i].shell))
                findings_add(out, F_FAIL, "基线外可登录用户：%s（uid=%ld）",
                             pw.v[i].name, pw.v[i].uid);
            else if (pw.v[i].uid >= 1000)
                findings_add(out, F_WARN,
                             "基线外服务账户（nologin shell）：%s（uid=%ld）",
                             pw.v[i].name, pw.v[i].uid);
        }
        for (int i = 0; i < nexp; i++) {
            if (!valid_username(expected[i])) continue;
            const struct pw_ent *found = NULL;
            for (int j = 0; j < pw.n; j++)
                if (strcmp(pw.v[j].name, expected[i]) == 0) found = &pw.v[j];
            if (!found) {
                findings_add(out, F_FAIL, "期望用户缺失：%s", expected[i]);
            } else {
                const struct mp_ent *me =
                    have_mp ? mp_find(&mp, expected[i]) : NULL;
                int locked = me && mp_passwd_class(me->passwd) == 0;
                if (locked || !shell_is_login(found->shell))
                    findings_add(out, F_WARN,
                                 "期望用户 %s 存在但不可登录（口令锁定或 nologin shell，需人工设口令）",
                                 expected[i]);
            }
        }
    } else {
        int humans = 0;
        for (int i = 0; i < pw.n; i++) if (pw.v[i].uid >= 1000) humans++;
        findings_add(out, F_WARN,
                     "未配置 [bsd.accounts] expected_users 基线（普通用户 %d 个，仅 UID0/master.passwd 检查完成）",
                     humans);
    }
    cfg_free_list(expected, nexp);

    long wgid = -1;
    char **wmembers = NULL;
    int nwm = 0;
    if (group_lookup("wheel", &wgid, &wmembers, &nwm) != 0) {
        findings_add(out, F_WARN, "/etc/group 中未找到 wheel 组");
    } else {
        struct strvec actual = {0};
        for (int i = 0; i < nwm; i++) sv_push_dup(&actual, wmembers[i]);
        for (int i = 0; i < pw.n; i++) {
            if (pw.v[i].gid == wgid &&
                !cfg_list_has(actual.v, (int)actual.n, pw.v[i].name))
                sv_push_dup(&actual, pw.v[i].name);
        }
        int nwl = 0;
        char **wl = cfg_get_list("bsd.accounts", "wheel_members", &nwl);
        if (wl && nwl > 0) {
            for (size_t i = 0; i < actual.n; i++) {
                if (strcmp(actual.v[i], "root") == 0) continue;
                if (strcmp(actual.v[i], "toor") == 0) {
                    const struct mp_ent *me =
                        have_mp ? mp_find(&mp, "toor") : NULL;
                    if (me && mp_passwd_class(me->passwd) == 0) continue;
                }
                if (!cfg_list_has(wl, nwl, actual.v[i]))
                    findings_add(out, F_FAIL, "wheel 组基线外成员：%s（可 su 至 root）",
                                 actual.v[i]);
            }
            for (int i = 0; i < nwl; i++)
                if (!cfg_list_has(actual.v, (int)actual.n, wl[i]))
                    findings_add(out, F_WARN, "期望 wheel 成员缺失：%s", wl[i]);
        } else {
            struct sbuf sb;
            sb_init(&sb);
            for (size_t i = 0; i < actual.n; i++) {
                if (i) sb_add(&sb, ", ");
                sb_add(&sb, actual.v[i]);
            }
            findings_add(out, F_WARN,
                         "未配置 [bsd.accounts] wheel_members 基线；当前 wheel 成员：%s",
                         actual.n ? (sb.buf ? sb.buf : "") : "（无）");
            sb_free(&sb);
        }
        cfg_free_list(wl, nwl);
        sv_free(&actual);
    }
    cfg_free_list(wmembers, nwm);
    scan_accounts_extra(out, &pw);
    mp_free(&mp);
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
    const char ***step_argvs = NULL;
    int nsteps = 0, capsteps = 0;
    int queued = 0, skipped = 0;
#define PUSH_STEP(av) do { \
        if (nsteps == capsteps) { capsteps = capsteps ? capsteps * 2 : 8; \
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step)); \
            step_argvs = xrealloc(step_argvs, (size_t)capsteps * sizeof(char **)); } \
        memset(&steps[nsteps], 0, sizeof(struct txn_step)); \
        steps[nsteps].argv = (av); steps[nsteps].onfail = ONFAIL_ABORT; \
        step_argvs[nsteps] = (av); nsteps++; queued = 1; \
    } while (0)

    /* wheel 实际成员（唯一管理员护栏用） */
    long wgid = -1;
    char **wmembers = NULL;
    int nwm = 0;
    struct strvec wheel_actual = {0};
    if (group_lookup("wheel", &wgid, &wmembers, &nwm) == 0) {
        for (int i = 0; i < nwm; i++) sv_push_dup(&wheel_actual, wmembers[i]);
        for (int i = 0; i < pw.n; i++)
            if (pw.v[i].gid == wgid &&
                !cfg_list_has(wheel_actual.v, (int)wheel_actual.n, pw.v[i].name))
                sv_push_dup(&wheel_actual, pw.v[i].name);
    }
    cfg_free_list(wmembers, nwm);
    int wheel_admins = 0;
    for (size_t i = 0; i < wheel_actual.n; i++)
        if (strcmp(wheel_actual.v[i], "root") != 0 &&
            strcmp(wheel_actual.v[i], "toor") != 0) wheel_admins++;

    int nexp = 0;
    char **expected = cfg_get_list("bsd.accounts", "expected_users", &nexp);
    if (expected) {
        for (int i = 0; i < nexp; i++) {
            if (!valid_username(expected[i])) { skipped = 1; continue; }
            int found = 0;
            for (int j = 0; j < pw.n; j++)
                if (strcmp(pw.v[j].name, expected[i]) == 0) found = 1;
            if (found) continue;
            if (is_freebsd) {
                const char **av = xmalloc(8 * sizeof(char *));
                av[0] = "pw"; av[1] = "useradd"; av[2] = "-n";
                av[3] = xstrdup(expected[i]);
                av[4] = "-m"; av[5] = "-s"; av[6] = "/bin/sh"; av[7] = NULL;
                PUSH_STEP(av);
            } else {
                const char **av = xmalloc(6 * sizeof(char *));
                av[0] = "useradd"; av[1] = "-m"; av[2] = "-s";
                av[3] = "/bin/sh"; av[4] = xstrdup(expected[i]); av[5] = NULL;
                PUSH_STEP(av);
            }
        }
        int gate_del = cfg_get_bool("bsd.accounts", "remove_unexpected_users", 0) &&
                       cfg_get_bool("core", "destructive", 0);
        if (gate_del) {
            for (int i = 0; i < pw.n; i++) {
                if (pw.v[i].uid < 1000 ||
                    strcmp(pw.v[i].name, "nobody") == 0 ||
                    !shell_is_login(pw.v[i].shell) ||
                    cfg_list_has(expected, nexp, pw.v[i].name)) continue;
                if (is_current_user(&pw.v[i])) { skipped = 1; continue; }
                int in_wheel = cfg_list_has(wheel_actual.v,
                                            (int)wheel_actual.n, pw.v[i].name);
                if (in_wheel && wheel_admins <= 1) { skipped = 1; continue; }
                if (in_wheel) wheel_admins--;
                if (is_freebsd) {
                    const char **av = xmalloc(6 * sizeof(char *));
                    av[0] = "pw"; av[1] = "userdel"; av[2] = "-n";
                    av[3] = xstrdup(pw.v[i].name);
                    av[4] = "-r"; av[5] = NULL;
                    PUSH_STEP(av);
                } else {
                    const char **av = xmalloc(4 * sizeof(char *));
                    av[0] = "userdel"; av[1] = "-r";
                    av[2] = xstrdup(pw.v[i].name); av[3] = NULL;
                    PUSH_STEP(av);
                }
            }
        }
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 1);
    for (int i = 0; i < nsteps; i++) {
        /* 自有字符串：pw 形态下标 3，useradd/userdel 形态下标 4/2 */
        const char **av = step_argvs[i];
        int owned_idx = -1;
        if (strcmp(av[0], "pw") == 0) owned_idx = 3;
        else if (strcmp(av[0], "useradd") == 0) owned_idx = 4;
        else if (strcmp(av[0], "userdel") == 0) owned_idx = 2;
        if (owned_idx >= 0) {
            const int owned[] = {owned_idx};
            free_argv(av, owned, 1);
        } else {
            free((void *)av);
        }
    }
    free(step_argvs);
    free(steps);
    cfg_free_list(expected, nexp);
#undef PUSH_STEP

    /* wheel 摘除：双门（destructive + remove_wheel_members）+
     * 唯一管理员/当前用户护栏；主组成员无安全自动动作（改主组
     * 影响文件属组语义），明示跳过。 */
    int nwl = 0;
    char **wl = cfg_get_list("bsd.accounts", "wheel_members", &nwl);
    if (wl && nwl > 0) {
        for (int i = 0; i < pw.n; i++) {
            if (wgid >= 0 && pw.v[i].gid == wgid &&
                strcmp(pw.v[i].name, "root") != 0 &&
                strcmp(pw.v[i].name, "toor") != 0 &&
                !cfg_list_has(wl, nwl, pw.v[i].name))
                skipped = 1;    /* 主组 wheel：需人工改主组 */
        }
        int gate = cfg_get_bool("bsd.accounts", "remove_wheel_members", 0) &&
                   cfg_get_bool("core", "destructive", 0);
        char *gcontent = NULL;
        if (gate && eng_read(RP("/etc/group"), &gcontent, NULL) == 0) {
            int n = 0;
            char **lines = split_lines(gcontent, &n);
            struct sbuf sb;
            sb_init(&sb);
            int changed = 0;
            int admins_left = wheel_admins;
            for (int i = 0; i < n; i++) {
                char *copy = xstrdup(lines[i]);
                char *f[4];
                int nf = ccs_split_colon(copy, f, 4);
                if (nf == 4 && strchr(f[3], ':') == NULL &&
                    strcmp(f[0], "wheel") == 0) {
                    struct sbuf members;
                    sb_init(&members);
                    int kept = 0;
                    char *msave = NULL;
                    for (char *m = strtok_r(f[3], ",", &msave); m;
                         m = strtok_r(NULL, ",", &msave)) {
                        int remove = strcmp(m, "root") != 0 &&
                                     strcmp(m, "toor") != 0 &&
                                     !cfg_list_has(wl, nwl, m);
                        if (remove) {
                            const char *cu = getenv("SUDO_USER");
                            if (!cu || !*cu) cu = getenv("USER");
                            if ((cu && strcmp(cu, m) == 0) || admins_left <= 1) {
                                remove = 0;
                                skipped = 1;
                            } else {
                                admins_left--;
                                changed = 1;
                                continue;
                            }
                        }
                        if (kept) sb_add(&members, ",");
                        sb_add(&members, m);
                        kept = 1;
                    }
                    sb_addf(&sb, "%s:%s:%s:%s\n", f[0], f[1], f[2],
                            members.buf ? members.buf : "");
                    sb_free(&members);
                } else {
                    sb_add(&sb, lines[i]);
                    sb_add(&sb, "\n");
                }
                free(copy);
            }
            free_lines(lines, n);
            if (changed) {
                txn_queue_fs_write(t, RP("/etc/group"), sb.buf ? sb.buf : "");
                queued = 1;
            }
            sb_free(&sb);
            free(gcontent);
        } else if (!gate) {
            /* 有基线外 group 表成员但门未开：明示跳过 */
            for (size_t i = 0; i < wheel_actual.n; i++)
                if (strcmp(wheel_actual.v[i], "root") != 0 &&
                    strcmp(wheel_actual.v[i], "toor") != 0 &&
                    !cfg_list_has(wl, nwl, wheel_actual.v[i]))
                    skipped = 1;
        }
    }
    cfg_free_list(wl, nwl);
    /* CIS 4.5.3.1：剥 /etc/shells 的 nologin 行（安全幂等） */
    {
        char *shcontent = NULL;
        if (eng_read(RP("/etc/shells"), &shcontent, NULL) == 0) {
            int n = 0;
            char **lines = split_lines(shcontent, &n);
            free(shcontent);
            struct sbuf sb;
            sb_init(&sb);
            int changed = 0;
            for (int i = 0; i < n; i++) {
                const char *base = strrchr(lines[i], '/');
                base = base ? base + 1 : lines[i];
                if (strcmp(base, "nologin") == 0) { changed = 1; continue; }
                sb_add(&sb, lines[i]);
                sb_add(&sb, "\n");
            }
            free_lines(lines, n);
            if (changed) {
                txn_queue_fs_write(t, RP("/etc/shells"),
                                   sb.buf ? sb.buf : "");
                queued = 1;
            }
            sb_free(&sb);
        }
    }
    sv_free(&wheel_actual);
    pw_free(&pw);
    if (skipped)
        ccs_fix_skip_reason_set(
            "部分账户动作被护栏跳过（主组 wheel/唯一管理员/当前用户/门未开/非法名），需人工处理");
    return queued ? 0 : 2;
}

/* ================= 8. bsd_authorized_keys SSH 授权密钥 =================
 * 白名单判定走 ccs_ssh_key_authorized（完整 blob / MD5 指纹）。
 * .ssh/authorized_keys 符号链接 scan FAIL、fix 明示跳过（C-P2-4）；
 * key options 单独 WARN；sshd 自定义密钥来源 WARN 明示未覆盖。 */
static int ak_line_has_options(const char *line)
{
    char tok[256];
    if (line_token(line, 0, tok, sizeof(tok)) != 0) return 0;
    static const char *const types[] = {
        "ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
        NULL
    };
    for (int i = 0; types[i]; i++)
        if (strcmp(tok, types[i]) == 0) return 0;
    if (strstr(tok, "-cert-")) return 0;
    return 1;   /* 首 token 非密钥类型：options 前缀 */
}

static void ak_sshd_coverage_warn(struct findings *out)
{
    struct sshd_eff e;
    if (sshd_load_eff(&e) != 0) { sshd_eff_free(&e); return; }
    const struct sshd_kv *kv = sshd_eff_get(&e, "AuthorizedKeysFile");
    if (kv && strcmp(kv->value, ".ssh/authorized_keys") != 0)
        findings_add(out, F_WARN,
                     "sshd AuthorizedKeysFile=%s 为自定义路径，本项只查 ~/.ssh/authorized_keys",
                     kv->value);
    if (sshd_eff_get(&e, "TrustedUserCAKeys"))
        findings_add(out, F_WARN,
                     "sshd 配置了 TrustedUserCAKeys（证书登录面本项未覆盖）");
    if (sshd_eff_get(&e, "AuthorizedKeysCommand"))
        findings_add(out, F_WARN,
                     "sshd 配置了 AuthorizedKeysCommand（命令取钥面本项未覆盖）");
    sshd_eff_free(&e);
}

static int scan_authorized_keys(struct findings *out)
{
    int nwl = 0;
    char **wl = cfg_get_list("bsd.ssh", "authorized_keys_whitelist", &nwl);
    if (!wl || nwl == 0) {
        findings_add(out, F_WARN, "未配置 authorized_keys 白名单（[bsd.ssh] authorized_keys_whitelist），不判定密钥合法性");
        cfg_free_list(wl, nwl);
        return 0;
    }
    ak_sshd_coverage_warn(out);
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        cfg_free_list(wl, nwl);
        return 0;
    }
    int bad = 0, total = 0;
    struct strvec seen_paths = {0};
    for (int i = 0; i < pw.n; i++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        char *full = str_fmt("%s/.ssh/authorized_keys", pw.v[i].home);
        char *path = rp_alloc(full);
        free(full);
        if (cfg_list_has(seen_paths.v, (int)seen_paths.n, path)) {
            free(path);
            continue;   /* 共享 home 只查一次 */
        }
        sv_push_dup(&seen_paths, path);
        char *dirfull = str_fmt("%s/.ssh", pw.v[i].home);
        char *dirpath = rp_alloc(dirfull);
        free(dirfull);
        struct stat dst;
        if (lstat(dirpath, &dst) == 0) {
            if (S_ISLNK(dst.st_mode)) {
                findings_add(out, F_FAIL, ".ssh 是符号链接，拒绝跟随检查：%s", dirpath);
                bad++;
                free(dirpath);
                free(path);
                continue;
            }
            if (S_ISDIR(dst.st_mode) && (dst.st_mode & 0077) != 0)
                findings_add(out, F_WARN, "%s 权限 %04o 过宽（.ssh 目录应 ≤0700）",
                             dirpath, (unsigned)(dst.st_mode & 07777));
            if (dst.st_uid != (uid_t)pw.v[i].uid && dst.st_uid != 0)
                findings_add(out, F_WARN, "%s 属主 uid=%ld 非用户本人/root",
                             dirpath, (long)dst.st_uid);
        }
        free(dirpath);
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
            if ((kst.st_mode & 0077) != 0)
                findings_add(out, F_WARN, "%s 权限 %04o 过宽（authorized_keys 应 ≤0600）",
                             path, (unsigned)(kst.st_mode & 07777));
        }
        char *content = NULL;
        if (eng_read(path, &content, NULL) != 0) { free(path); continue; }
        int n = 0;
        char **lines = split_lines(content, &n);
        for (int j = 0; j < n; j++) {
            if (!line_is_data(lines[j])) continue;
            total++;
            if (!ccs_ssh_key_authorized(lines[j], wl, nwl)) {
                findings_add(out, F_FAIL, "未授权 SSH 密钥：%s 第 %d 行",
                             path, j + 1);
                bad++;
            } else if (ak_line_has_options(lines[j])) {
                findings_add(out, F_WARN,
                             "authorized_keys 第 %d 行带 key options（command/from 等限制或强制命令需人工确认）：%s",
                             j + 1, path);
            }
        }
        free_lines(lines, n);
        free(content);
        free(path);
    }
    if (bad == 0)
        findings_add(out, F_PASS, "authorized_keys 共 %d 把密钥，全部在白名单内", total);
    sv_free(&seen_paths);
    pw_free(&pw);
    cfg_free_list(wl, nwl);
    return 0;
}

static int fix_authorized_keys(struct txn *t)
{
    int nwl = 0;
    char **wl = cfg_get_list("bsd.ssh", "authorized_keys_whitelist", &nwl);
    if (!wl || nwl == 0) {
        cfg_free_list(wl, nwl);
        ccs_fix_skip_reason_set("未配置 authorized_keys 白名单，不自动删除密钥");
        return 2;
    }
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) { cfg_free_list(wl, nwl); return 1; }
    int queued = 0, skipped = 0;
    struct strvec seen_paths = {0};
    for (int i = 0; i < pw.n; i++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        char *full = str_fmt("%s/.ssh/authorized_keys", pw.v[i].home);
        char *path = rp_alloc(full);
        free(full);
        if (cfg_list_has(seen_paths.v, (int)seen_paths.n, path)) {
            free(path);
            continue;
        }
        sv_push_dup(&seen_paths, path);
        struct stat kst;
        if (lstat(path, &kst) != 0) { free(path); continue; }
        if (!S_ISREG(kst.st_mode) ||
            (kst.st_uid != (uid_t)pw.v[i].uid && kst.st_uid != 0)) {
            skipped = 1;
            free(path);
            continue;
        }
        char *sdir = str_fmt("%s/.ssh", pw.v[i].home);
        char *dpath = rp_alloc(sdir);
        free(sdir);
        struct stat dst;
        int dok = (lstat(dpath, &dst) == 0 && S_ISDIR(dst.st_mode) &&
                   (dst.st_uid == (uid_t)pw.v[i].uid || dst.st_uid == 0) &&
                   (dst.st_mode & 022) == 0);
        free(dpath);
        if (!dok) { skipped = 1; free(path); continue; }
        char *content = NULL;
        if (eng_read(path, &content, NULL) != 0) { free(path); continue; }
        int n = 0;
        char **lines = split_lines(content, &n);
        struct sbuf sb;
        sb_init(&sb);
        int removed = 0;
        for (int j = 0; j < n; j++) {
            if (line_is_data(lines[j]) &&
                !ccs_ssh_key_authorized(lines[j], wl, nwl)) {
                removed++;
                continue;
            }
            sb_add(&sb, lines[j]);
            sb_add(&sb, "\n");
        }
        free_lines(lines, n);
        free(content);
        if (removed > 0) {
            txn_queue_fs_write_nofollow(t, path, sb.buf ? sb.buf : "");
            queued = 1;
        }
        sb_free(&sb);
        free(path);
    }
    sv_free(&seen_paths);
    pw_free(&pw);
    cfg_free_list(wl, nwl);
    if (skipped)
        ccs_fix_skip_reason_set(
            "部分 authorized_keys 为符号链接/属主或目录校验失败，未自动修复（见 scan 明细）");
    return queued ? 0 : 2;
}

/* ================= 9/10. cron 与 rc.local 持久化 =================
 * 数据行子串判定（注释不计）、scan/fix 同口径、基础系统脚本
 * WARN 不隔离、本地脚本隔离须 destructive+quarantine 双门
 *（C-P1-9）；覆盖 OpenBSD/NetBSD daily/weekly/monthly(.local)、
 * at 作业、二进制/NUL 明示（C-P2-5）。 */
struct persist_collect {
    struct strvec line_files;   /* 可 FS_COMMENT 的文件 */
    struct strvec hits;         /* "path:line: 内容" */
    struct strvec warn_files;   /* 基础系统/二进制：WARN 明示 */
    struct strvec fail_files;   /* 本地脚本：FAIL，隔离候选 */
};

/* 读文件并逐数据行判定；NUL 替换为换行继续扫并记 binary。
 * 返回 1=有命中。path 为已加根前缀的实际路径。 */
static int persist_scan_file(const char *path, struct persist_collect *pc,
                             int collect_hits)
{
    char *content = NULL;
    size_t clen = 0;
    if (eng_read(path, &content, &clen) != 0) return 0;
    int binary = memchr(content, '\0', clen) != NULL;
    if (binary)
        for (size_t i = 0; i < clen; i++)
            if (content[i] == '\0') content[i] = '\n';
    int n = 0;
    char **lines = split_lines(content, &n);
    int hit = 0;
    for (int j = 0; j < n; j++) {
        if (!line_suspicious(lines[j])) continue;
        hit = 1;
        if (collect_hits) {
            char *s = str_fmt("%s:%d: %s", path, j + 1, lines[j]);
            sv_push(&pc->hits, s);
        }
    }
    free_lines(lines, n);
    free(content);
    if (binary && hit) {
        char *s = str_fmt("%s（二进制/NUL 内容）", path);
        sv_push(&pc->warn_files, s);
    }
    return hit;
}

static void persist_collect_line_file(struct persist_collect *pc,
                                      const char *logical)
{
    char *path = rp_alloc(logical);
    struct stat st;
    if (lstat(path, &st) == 0 && S_ISREG(st.st_mode)) {
        if (persist_scan_file(path, pc, 1))
            sv_push_dup(&pc->line_files, path);
    }
    free(path);
}

static void persist_collect_dir(struct persist_collect *pc, const char *logical,
                                int kind)
{
    /* kind: 0=line files, 1=base scripts(WARN), 2=local scripts(FAIL) */
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP(logical), &names, &nn) != 0) return;
    for (size_t i = 0; i < nn; i++) {
        char *p = str_fmt("%s/%s", RP(logical), names[i]);
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISREG(st.st_mode)) {
            int hit = persist_scan_file(p, pc, kind == 0);
            if (hit && kind == 0) sv_push_dup(&pc->line_files, p);
            else if (hit && kind == 1) sv_push_dup(&pc->warn_files, p);
            else if (hit && kind == 2) sv_push_dup(&pc->fail_files, p);
        }
        free(p);
    }
    eng_listdir_free(names, nn);
}

static void persist_collect_free(struct persist_collect *pc)
{
    sv_free(&pc->line_files);
    sv_free(&pc->hits);
    sv_free(&pc->warn_files);
    sv_free(&pc->fail_files);
}

static void bsd_cron_collect(struct persist_collect *pc)
{
    memset(pc, 0, sizeof(*pc));
    persist_collect_line_file(pc, "/etc/crontab");
    /* OpenBSD/NetBSD 周期脚本（FreeBSD 无此文件，缺失静默） */
    static const char *const daily[] = {
        "/etc/daily", "/etc/weekly", "/etc/monthly",
        "/etc/daily.local", "/etc/weekly.local", "/etc/monthly.local",
        NULL
    };
    for (int i = 0; daily[i]; i++) persist_collect_line_file(pc, daily[i]);
    persist_collect_dir(pc, "/var/cron/tabs", 0);
    persist_collect_dir(pc, "/var/spool/cron/crontabs", 0);
    persist_collect_dir(pc, "/var/at/jobs", 0);
    /* periodic：基础系统 WARN，本地 FAIL */
    static const char *const periods[] = {
        "daily", "weekly", "monthly", "security", NULL
    };
    for (int i = 0; periods[i]; i++) {
        char *d = str_fmt("/etc/periodic/%s", periods[i]);
        persist_collect_dir(pc, d, 1);
        free(d);
        d = str_fmt("/usr/local/etc/periodic/%s", periods[i]);
        persist_collect_dir(pc, d, 2);
        free(d);
    }
}

static int scan_cron_persistence(struct findings *out)
{
    struct persist_collect pc;
    bsd_cron_collect(&pc);
    for (size_t i = 0; i < pc.hits.n && i < 20; i++)
        findings_add(out, F_FAIL, "可疑 cron/周期行：%s", pc.hits.v[i]);
    for (size_t i = 0; i < pc.fail_files.n; i++)
        findings_add(out, F_FAIL, "可疑本地 periodic 脚本：%s", pc.fail_files.v[i]);
    for (size_t i = 0; i < pc.warn_files.n; i++)
        findings_add(out, F_WARN,
                     "基础系统/二进制周期脚本含可疑特征（audit-only，不自动隔离）：%s",
                     pc.warn_files.v[i]);
    if (pc.hits.n == 0 && pc.fail_files.n == 0 && pc.warn_files.n == 0)
        findings_add(out, F_PASS, "crontab/cron tabs/periodic/at 未发现可疑持久化条目");
    persist_collect_free(&pc);
    /* deep14 G / CIS 4.1.1.3+4.1.2.1 cron/at 授权名单
     * audit-only：建 allow 名单会断未列入用户的既有作业，
     * 名单内容属场景决策，只报告缺失。 */
    {
        static const char *const cron_allow[] = {
            "/var/cron/allow", "/var/cron/cron.allow", NULL
        };
        static const char *const at_allow[] = {
            "/var/at/at.allow", "/var/at/allow", NULL
        };
        int ca = 0, aa = 0;
        for (int i = 0; cron_allow[i]; i++)
            if (eng_exists(RP(cron_allow[i]))) ca = 1;
        for (int i = 0; at_allow[i]; i++)
            if (eng_exists(RP(at_allow[i]))) aa = 1;
        if (ca) findings_add(out, F_PASS, "cron allow 名单已存在（crontab 受限）");
        else findings_add(out, F_WARN,
                          "无 cron allow 名单（所有用户可 crontab；audit-only，名单属场景决策）");
        if (aa) findings_add(out, F_PASS, "at allow 名单已存在（at 受限）");
        else findings_add(out, F_WARN,
                          "无 at allow 名单（所有用户可 at；audit-only，名单属场景决策）");
    }
    return 0;
}

static int persist_fix_common(struct txn *t, struct persist_collect *pc)
{
    int queued = 0, skipped = 0;
    for (size_t i = 0; i < pc->line_files.n; i++) {
        txn_queue_fs_comment(t, pc->line_files.v[i], SUSPICIOUS_ERE);
        queued = 1;
    }
    if (pc->fail_files.n > 0) {
        if (cfg_get_bool("core", "destructive", 0) &&
            cfg_get_bool("core", "quarantine_enabled", 1)) {
            for (size_t i = 0; i < pc->fail_files.n; i++)
                txn_queue_quarantine(t, pc->fail_files.v[i]);
            queued = 1;
        } else {
            skipped = 1;
        }
    }
    if (skipped)
        ccs_fix_skip_reason_set(
            "本地可疑脚本隔离需 destructive+quarantine_enabled 双门，未自动隔离（scan 已列清单）");
    return queued ? 0 : 2;
}

static int fix_cron_persistence(struct txn *t)
{
    struct persist_collect pc;
    bsd_cron_collect(&pc);
    int rc = persist_fix_common(t, &pc);
    /* destructive 时杀掉命中的临时目录进程：token 须为具体文件
     * 路径（非 /tmp/ 本身）且无正则元字符（C-P2-5）。 */
    if (cfg_get_bool("core", "destructive", 0) && pc.hits.n > 0) {
        struct txn_step *steps = NULL;
        const char ***step_argvs = NULL;
        int nsteps = 0, capsteps = 0;
        struct strvec seen = {0};
        for (size_t i = 0; i < pc.hits.n; i++) {
            char *copy = xstrdup(pc.hits.v[i]);
            char *save = NULL;
            for (char *tok = strtok_r(copy, " \t", &save); tok;
                 tok = strtok_r(NULL, " \t", &save)) {
                if (!(starts_with(tok, "/tmp/") ||
                      starts_with(tok, "/dev/shm/") ||
                      starts_with(tok, "/var/tmp/"))) continue;
                size_t tl = strlen(tok);
                if (tl == 0 || tok[tl - 1] == '/') continue;
                const char *rest = strchr(tok + 1, '/');
                if (!rest || !rest[1]) continue;   /* 须有文件名 */
                int charset_ok = 1;
                for (size_t k = 0; k < tl; k++) {
                    char c = tok[k];
                    if (!isalnum((unsigned char)c) && c != '/' && c != '.' &&
                        c != '_' && c != '-') charset_ok = 0;
                }
                if (!charset_ok) continue;
                if (cfg_list_has(seen.v, (int)seen.n, tok)) continue;
                sv_push_dup(&seen, tok);
                if (nsteps == capsteps) {
                    capsteps = capsteps ? capsteps * 2 : 4;
                    steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
                    step_argvs = xrealloc(step_argvs,
                                          (size_t)capsteps * sizeof(char **));
                }
                const char **av = xmalloc(4 * sizeof(char *));
                av[0] = "pkill"; av[1] = "-f"; av[2] = xstrdup(tok);
                av[3] = NULL;
                memset(&steps[nsteps], 0, sizeof(struct txn_step));
                steps[nsteps].argv = av;
                steps[nsteps].onfail = ONFAIL_CONTINUE;
                step_argvs[nsteps] = av;
                nsteps++;
            }
            free(copy);
        }
        if (nsteps > 0) {
            txn_queue_run_steps(t, steps, nsteps, 0);
            rc = 0;
        }
        for (int i = 0; i < nsteps; i++) {
            const int owned[] = {2};
            free_argv(step_argvs[i], owned, 1);
        }
        free(step_argvs);
        free(steps);
        sv_free(&seen);
    }
    persist_collect_free(&pc);
    return rc;
}

static void bsd_rc_collect(struct persist_collect *pc, int *rc_local_exists)
{
    memset(pc, 0, sizeof(*pc));
    *rc_local_exists = eng_exists(RP("/etc/rc.local"));
    persist_collect_line_file(pc, "/etc/rc.local");
    persist_collect_dir(pc, "/etc/rc.d", 1);            /* 基础系统 WARN */
    persist_collect_dir(pc, "/usr/local/etc/rc.d", 2);  /* 本地 FAIL */
}

static int scan_rc_local(struct findings *out)
{
    struct persist_collect pc;
    int rc_local_exists = 0;
    bsd_rc_collect(&pc, &rc_local_exists);
    for (size_t i = 0; i < pc.hits.n && i < 20; i++)
        findings_add(out, F_FAIL, "可疑 rc.local 行：%s", pc.hits.v[i]);
    for (size_t i = 0; i < pc.fail_files.n; i++)
        findings_add(out, F_FAIL, "可疑本地 rc.d 启动脚本：%s", pc.fail_files.v[i]);
    for (size_t i = 0; i < pc.warn_files.n; i++)
        findings_add(out, F_WARN,
                     "基础系统 rc.d 脚本含可疑特征（audit-only，不自动隔离）：%s",
                     pc.warn_files.v[i]);
    if (pc.hits.n == 0 && pc.fail_files.n == 0 && pc.warn_files.n == 0) {
        if (rc_local_exists)
            findings_add(out, F_WARN,
                         "/etc/rc.local 存在，未命中可疑特征，需人工确认其启动项");
        else
            findings_add(out, F_PASS, "无 /etc/rc.local，rc.d 未发现启动持久化");
    }
    persist_collect_free(&pc);
    return 0;
}

static int fix_rc_local(struct txn *t)
{
    struct persist_collect pc;
    int rc_local_exists = 0;
    bsd_rc_collect(&pc, &rc_local_exists);
    (void)rc_local_exists;
    int rc = persist_fix_common(t, &pc);
    persist_collect_free(&pc);
    return rc;
}

/* ================= 注册表（10 项） ================= */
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
