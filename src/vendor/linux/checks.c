/* checks.c — Linux 首版 16 项检查（设计文档 §4）。
 *
 * 通则：
 * - scan 只读：eng_read/eng_listdir/eng_service 查询 + C 解析，绝不写系统。
 * - fix 只向 txn 排队动作（FS 动词/RUN_REQ/VALIDATE/QUARANTINE/PKG_INSTALL/SVC/FW），
 *   不直接调 eng_service、不拼平台命令串；动态值一律走 argv 步骤。
 * - 能力缺失（无 systemd/ufw/apt 等）→ F_UNSUPPORTED（FAIL-with-reason），不盲目执行。
 * - 文件路径经 RP() 加前缀：默认恒等；CCS_AUDIT_ROOT 环境变量仅供 selftest
 *   沙箱与离线验证使用（ROOT_PREFIX 正式支持与否是 §11 开放问题，M1 不承诺）。
 */
#include "checks.h"
#include "../../config.h"
#include "../../core/facts.h"
#include "../../core/profile.h"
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
#include <dirent.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#if defined(__has_include) && __has_include(<fnmatch.h>)
#include <fnmatch.h>
#else
#include "../../compat.h" /* 平台缺 fnmatch.h（如 MinGW）：用 compat 实现 */
#define fnmatch ccs_fnmatch
#endif

/* crypt()：known_passwords 比对用。glibc/cosmopolitan 均有 <crypt.h>；
 * 无此头文件的平台（部分 BSD）走降级路径：比对不执行、scan 给
 * F_UNSUPPORTED 说明，绝不静默跳过已配置的清单。 */
#if defined(__has_include)
#  if __has_include(<crypt.h>)
#    include <crypt.h>
#    define CCS_HAVE_CRYPT_H 1
#  endif
#endif

#ifdef _WIN32
/* MinGW 缺失的 POSIX 入口（F1，deep7）。本文件在 Windows 构建中仍
 * 参与编译（Makefile SRC 无条件列入）；其检查项在 Windows 宿主上永
 * 不被 eng_probe/注册表选中执行（见 util.h），此处只求可编译，不伪
 * 造语义：
 *  - O_NOFOLLOW 退化为 0：Windows 模型不解析符号链接（与 txn.c 的
 *    Windows 分支一致）；.shadowfp 读写前的 lstat 前置检查仍在，
 *    只是在 Windows 下 lstat→stat、S_ISLNK 恒假；
 *  - fsync 走 _commit（与 txn.c 文件头映射同口径）：只在 <io.h>
 *    存在时纳入——真实 MinGW 有 io.h；Linux 桩头检查环境无 io.h，
 *    此时沿用 glibc fsync，只验语法（桩头本就只验语法，不链接）；
 *  - uid_t 占位 int（Windows 无 POSIX 属主概念，与 txn.c 同口径；
 *    pw_ent.uid 本身是 long，此处只作比较用）：glibc 已定义 uid_t
 *    时（__uid_t_defined，桩头检查环境）不再重复定义，避免冲突。
 * 真实 MinGW 未验证。 */
#if defined(__has_include) && __has_include(<io.h>)
#include <io.h> /* _commit */
#define fsync _commit
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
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

/* 取一行内第 k 个空白分隔 token（0-based），写入 buf；无则返回 -1 */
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

/* Match 块状态推进（deep10 A-P2-6）：Match <条件> 进入条件块，
 * Match all 回到全局。Match 块内的键是条件生效，不得盖住全局值。 */
static int sshd_match_update(const char *line, int in_match)
{
    /* A-P2-2：Match=User bob 等号形态与 Match User bob 同义；
     * Match all / Match=all 回到全局。 */
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '#' || *p == '\0') return in_match;
    if (strncasecmp(p, "Match", 5) != 0) return in_match;
    p += 5;
    if (*p != ' ' && *p != '\t' && *p != '=') return in_match;
    while (*p == ' ' || *p == '\t' || *p == '=') p++;
    char t1[64];
    size_t l = 0;
    while (p[l] && p[l] != ' ' && p[l] != '\t' && l < sizeof(t1) - 1) { t1[l] = p[l]; l++; }
    t1[l] = '\0';
    if (strcasecmp(t1, "all") == 0) return 0;
    return 1;
}

/* 在 "key<空白/=>value" 型配置文件里查 key（大小写敏感），返回 malloc'd value 或 NULL */
static char *kv_find(const char *content, const char *key)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *result = NULL;
    size_t kl = strlen(key);
    int in_match = 0;
    for (int i = 0; i < n && !result; i++) {
        in_match = sshd_match_update(lines[i], in_match);
        if (in_match) continue; /* A-P2-6：Match 块内键不算全局值 */
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        if (strncmp(p, key, kl) != 0) continue;
        const char *v = p + kl;
        if (*v != ' ' && *v != '\t' && *v != '=') continue;
        while (*v == ' ' || *v == '\t' || *v == '=') v++;
        result = xstrdup(trim((char *)v));
    }
    free_lines(lines, n);
    return result;
}

/* kv_find 的末行生效版：同一键出现多次时以后行覆盖为准
 *（pwquality.conf 的 libpwquality 覆盖语义）；首匹配版会把
 * “先写强值、后写弱值”误判为强（审查 P1，E 变异缺口）。 */
static char *kv_find_last(const char *content, const char *key)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *result = NULL;
    size_t kl = strlen(key);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        if (strncmp(p, key, kl) != 0) continue;
        const char *v = p + kl;
        if (*v != ' ' && *v != '\t' && *v != '=') continue;
        while (*v == ' ' || *v == '\t' || *v == '=') v++;
        free(result);
        result = xstrdup(trim((char *)v));
    }
    free_lines(lines, n);
    return result;
}

/* login.defs 末行生效取值（M2-D 深度核查，CP19 Q7）：
 * 注释行（行首空白后 '#'）永不计入；同一键出现多次时以后行覆盖为准
 * （shadow-utils getdef 的覆盖语义：后出现的定义覆盖先出现的定义），
 * 只读首行（旧 kv_find）的实现会被“先写正确值、后写错误值”或
 * “注释行写正确值、数据行写错误值”两种写法欺骗。
 * 返回末个数据行的首个空白分隔 token（malloc'd；无数据行返回 NULL）；
 * *count_out 回报数据行出现次数（调用方可据此告警重复定义），
 * *conflict_out 为 1 当且仅当多次出现且取值不一致。 */
static char *login_defs_value(const char *content, const char *key,
                              int *count_out, int *conflict_out)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *result = NULL;
    int count = 0, conflict = 0;
    size_t kl = strlen(key);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        if (strncmp(p, key, kl) != 0) continue;
        const char *v = p + kl;
        if (*v != ' ' && *v != '\t' && *v != '=') continue;
        while (*v == ' ' || *v == '\t' || *v == '=') v++;
        /* 首个 token 即值：行尾 "# 注释" 不会混入数值判定 */
        const char *e = v;
        while (*e && *e != ' ' && *e != '\t') e++;
        char *tok = xstrndup(v, (size_t)(e - v));
        count++;
        if (result && strcmp(result, tok) != 0) conflict = 1;
        free(result);
        result = tok;
    }
    free_lines(lines, n);
    if (count_out) *count_out = count;
    if (conflict_out) *conflict_out = conflict;
    return result;
}

/* 全串严格十进制整数（可带符号）：成功填 *out 返回 1，否则返回 0。 */
static int parse_long_strict(const char *s, long *out)
{
    if (!s || !*s) return 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0') return 0;
    *out = v;
    return 1;
}


/* ---- PAM 行 token 化解析（deep10 A-P1-3 + deep12 统一语义模型）----
 * 子串判定会被行尾注释、xminlen=、其他类型段/模块同名子串欺骗。
 * 统一按 libpam 语法解析：
 * - 续行：物理行行尾 '\' 与下一行拼接为逻辑行（C-P0-1，libpam
 *   实证续行 authfail 生效；旧实现把续段当孤儿行，fix 重建留下
 *   孤儿行使 libpam 整栈 rc=6 锁死）。所有 PAM 文件解析/重建一律
 *   走 ccs_pam_logical_lines，绝不按物理行重建。
 * - 类型与控制字段大小写不敏感（C-P1-3，libpam 实证 AUTH
 *   SUFFICIENT pam_permit 生效）：type/control 归一小写，模块路径
 *   大小写敏感原样保留。
 * - 参数 token 精确匹配（'#' 起注释不计）；重复键末值胜（C-P2-2，
 *   libpam 实证 [success=1 success=2] 落点按 2）。 */
#define pam_line ccs_pam_line
static void pam_lower(char *s)
{
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}
char **ccs_pam_logical_lines(const char *content, int *n_out)
{
    int n = 0;
    char **phys = split_lines(content, &n);
    struct strvec sv = {0};
    for (int i = 0; i < n; i++) {
        struct sbuf sb;
        sb_init(&sb);
        sb_add(&sb, phys[i]);
        /* 行尾 '\'（允许其后空白）为续行标记：剥标记后以空格拼接
         * 下一物理行，链式续行同理。注释行续行同样拼接（libpam
         * 先拼行后解析）。 */
        for (;;) {
            size_t len = sb.buf ? strlen(sb.buf) : 0;
            while (len > 0 && (sb.buf[len - 1] == ' ' || sb.buf[len - 1] == '\t'))
                sb.buf[--len] = '\0';
            sb.len = len; /* 手工截断须同步 sbuf 长度，否则续段写到 NUL 之后 */
            if (len == 0 || sb.buf[len - 1] != '\\' || i + 1 >= n) break;
            sb.buf[--len] = '\0';
            sb.len = len;
            sb_add(&sb, " ");
            sb_add(&sb, phys[++i]);
        }
        sv_push(&sv, sb.buf ? sb.buf : xstrdup(""));
    }
    free_lines(phys, n);
    *n_out = (int)sv.n;
    return sv.v;
}
void ccs_pam_free_lines(char **v, int n) { free_lines(v, n); }

int ccs_pam_parse_line(const char *line, struct ccs_pam_line *out)
{
    memset(out, 0, sizeof(*out));
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    const char *st = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    snprintf(out->type, sizeof(out->type), "%.*s", (int)(p - st), st);
    if (out->type[0] == '-') memmove(out->type, out->type + 1, strlen(out->type));
    pam_lower(out->type);
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    if (*p == '[') {
        const char *e = strchr(p, ']');
        if (!e) return 0;
        snprintf(out->control, sizeof(out->control), "%.*s", (int)(e - p + 1), p);
        p = e + 1;
    } else {
        st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        snprintf(out->control, sizeof(out->control), "%.*s", (int)(p - st), st);
    }
    pam_lower(out->control);
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    st = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    snprintf(out->module, sizeof(out->module), "%.*s", (int)(p - st), st);
    struct sbuf sb; sb_init(&sb);
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') break;
        st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (sb.buf) sb_add(&sb, " ");
        sb_addn(&sb, st, (size_t)(p - st));
    }
    snprintf(out->args, sizeof(out->args), "%s", sb.buf ? sb.buf : "");
    sb_free(&sb);
    return 1;
}
static int pam_parse_line(const char *line, struct pam_line *out)
{
    return ccs_pam_parse_line(line, out);
}
int ccs_pam_module_is(const struct ccs_pam_line *pl, const char *mod)
{
    const char *base = strrchr(pl->module, '/');
    base = base ? base + 1 : pl->module;
    return strcmp(base, mod) == 0;
}
static int pam_module_is(const struct pam_line *pl, const char *mod)
{
    return ccs_pam_module_is(pl, mod);
}
/* 参数 token 精确匹配 key=value（value 严格整数）；重复键末值胜。 */
int ccs_pam_arg_long(const struct ccs_pam_line *pl, const char *key, long *out)
{
    size_t kl = strlen(key);
    const char *p = pl->args;
    int found = 0;
    long val = 0;
    while (*p) {
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - st);
        if (len > kl + 1 && strncmp(st, key, kl) == 0 && st[kl] == '=') {
            char buf[64];
            if (len - kl - 1 < sizeof(buf)) {
                memcpy(buf, st + kl + 1, len - kl - 1);
                buf[len - kl - 1] = '\0';
                long v;
                if (parse_long_strict(buf, &v)) { found = 1; val = v; }
                else found = 0; /* 末值非法：整体不可解析 */
            } else found = 0;
        }
        while (*p == ' ' || *p == '\t') p++;
    }
    if (found && out) *out = val;
    return found;
}
static int pam_arg_long(const struct pam_line *pl, const char *key, long *out)
{
    return ccs_pam_arg_long(pl, key, out);
}
int ccs_pam_arg_value(const struct ccs_pam_line *pl, const char *key,
                      char *buf, size_t bufsz)
{
    size_t kl = strlen(key);
    const char *p = pl->args;
    int found = 0;
    if (bufsz) buf[0] = '\0';
    while (*p) {
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - st);
        if (len > kl && strncmp(st, key, kl) == 0 && st[kl] == '=') {
            size_t vl = len - kl - 1;
            if (vl >= bufsz) vl = bufsz - 1;
            memcpy(buf, st + kl + 1, vl);
            buf[vl] = '\0';
            found = 1; /* 末值胜 */
        }
        while (*p == ' ' || *p == '\t') p++;
    }
    return found;
}
static int pam_arg_value(const struct pam_line *pl, const char *key,
                         char *buf, size_t bufsz)
{
    return ccs_pam_arg_value(pl, key, buf, bufsz);
}
int ccs_pam_arg_present(const struct ccs_pam_line *pl, const char *key)
{
    size_t kl = strlen(key);
    const char *p = pl->args;
    while (*p) {
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - st);
        if ((len == kl && strncmp(st, key, kl) == 0) ||
            (len > kl && strncmp(st, key, kl) == 0 && st[kl] == '=')) return 1;
        while (*p == ' ' || *p == '\t') p++;
    }
    return 0;
}
static int pam_arg_present(const struct pam_line *pl, const char *key)
{
    return ccs_pam_arg_present(pl, key);
}
int ccs_pam_arg_token(const struct ccs_pam_line *pl, const char *tok)
{
    size_t tl = strlen(tok);
    const char *p = pl->args;
    while (*p) {
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if ((size_t)(p - st) == tl && strncmp(st, tok, tl) == 0) return 1;
        while (*p == ' ' || *p == '\t') p++;
    }
    return 0;
}
static int pam_arg_token(const struct pam_line *pl, const char *tok)
{
    return ccs_pam_arg_token(pl, tok);
}
/* 控制字段 [success=N ...] 的 N（重复键末值胜，C-P2-2）；无返回 -1。 */
static long pam_control_success(const struct pam_line *pl)
{
    if (pl->control[0] != '[') return -1;
    const char *p = pl->control + 1;
    long result = -1;
    while (*p && *p != ']') {
        while (*p == ' ' || *p == '\t') p++;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ']') p++;
        size_t len = (size_t)(p - st);
        if (len > 8 && strncmp(st, "success=", 8) == 0) {
            char buf[32];
            result = -1;
            if (len - 8 < sizeof(buf)) {
                memcpy(buf, st + 8, len - 8);
                buf[len - 8] = '\0';
                long v;
                if (parse_long_strict(buf, &v)) result = v;
            }
        }
    }
    return result;
}
/* 参数串重组：剥掉与 strip_prefixes 任一前缀匹配的 token 与
 * strip_exact 精确 token，再追加 append_token（可为 NULL）。
 * 返回 malloc'd 参数串（可为空串）。 */
static char *pam_args_rebuild(const char *args, const char *const *strip_prefixes,
                              const char *strip_exact, const char *append_token)
{
    struct sbuf sb;
    sb_init(&sb);
    const char *p = args;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - st);
        int strip = 0;
        if (strip_exact && len == strlen(strip_exact) &&
            strncmp(st, strip_exact, len) == 0) strip = 1;
        for (int i = 0; strip_prefixes && strip_prefixes[i] && !strip; i++) {
            size_t pl = strlen(strip_prefixes[i]);
            if (len >= pl && strncmp(st, strip_prefixes[i], pl) == 0) strip = 1;
        }
        if (strip) continue;
        if (sb.buf) sb_add(&sb, " ");
        sb_addn(&sb, st, len);
    }
    if (append_token && *append_token) {
        if (sb.buf) sb_add(&sb, " ");
        sb_add(&sb, append_token);
    }
    return sb.buf ? sb.buf : xstrdup("");
}
/* 整文件逻辑行重写：对 type 段 module 行做 token 剥/加，控制字段
 * 可选改写（new_control 非 NULL 时替换）。内容变化才排队 FS_WRITE，
 * 返回 1 已排队、0 无变化、-1 文件不可读。续行文件重写为逻辑行，
 * 不留孤儿行（C-P0-1 同类全扫）。 */
static int pam_file_token_rewrite(struct txn *t, const char *path,
                                  const char *type, const char *module,
                                  const char *const *strip_prefixes,
                                  const char *strip_exact,
                                  const char *append_token,
                                  const char *new_control)
{
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return -1;
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    struct sbuf sb;
    sb_init(&sb);
    int changed = 0;
    for (int i = 0; i < n; i++) {
        struct pam_line pl;
        if (pam_parse_line(lines[i], &pl) && strcmp(pl.type, type) == 0 &&
            pam_module_is(&pl, module)) {
            char *args = pam_args_rebuild(pl.args, strip_prefixes,
                                          strip_exact, append_token);
            const char *ctrl = new_control ? new_control : pl.control;
            char *nl = str_fmt("%s %s %s%s%s", pl.type, ctrl, pl.module,
                               *args ? " " : "", args);
            if (strcmp(nl, lines[i]) != 0) changed = 1;
            sb_add(&sb, nl);
            free(nl);
            free(args);
        } else {
            sb_add(&sb, lines[i]);
        }
        sb_add(&sb, "\n");
    }
    ccs_pam_free_lines(lines, n);
    free(content);
    if (changed) txn_queue_fs_write(t, path, sb.buf ? sb.buf : "");
    sb_free(&sb);
    return changed ? 1 : 0;
}

/* ---- pam-auth-update profile 同步（A-P1-4）----
 * common-* 是 pam-auth-update 托管文件：只改 common-* 不改
 * /usr/share/pam-configs profile，再生（--force/新 profile 启用）
 * 会抹掉 nullok/remember/minlen/faillock 修复。fix 同步 profile，
 * scan 把 profile 残留判 FAIL（不再只 WARN）。
 * profile 格式：RFC822 式字段；Auth:/Password: 等段后缩进行为
 * "控制字段 模块 参数"（无类型字段）。 */
int ccs_pam_configs_present(void)
{
    return eng_is_directory(RP("/usr/share/pam-configs"));
}
static int pam_profile_section_is_module(const char *sec)
{
    static const char *const secs[] = {
        "Auth", "Auth-Initial", "Auth-Final", "Account", "Account-Initial",
        "Password", "Password-Initial", "Session", "Session-Initial", NULL
    };
    for (int i = 0; secs[i]; i++)
        if (strcmp(sec, secs[i]) == 0) return 1;
    return 0;
}
/* profile 一行分类：返回 1 段头（sec_out 填段名）、2 模块行
 * （pl_out 解析结果，type 恒 "auth" 占位）、0 其他。 */
static int pam_profile_line(const char *line, char *sec_out, size_t sec_sz,
                            struct pam_line *pl_out)
{
    if (line[0] && line[0] != ' ' && line[0] != '\t') {
        const char *colon = strchr(line, ':');
        if (colon && colon != line) {
            snprintf(sec_out, sec_sz, "%.*s", (int)(colon - line), line);
            return 1;
        }
        return 0;
    }
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    char *fake = str_fmt("auth %s", p);
    int ok = pam_parse_line(fake, pl_out);
    free(fake);
    return ok ? 2 : 0;
}
struct pam_profile_file {
    char *name;
    char *path;    /* RP 后路径 */
    char *content;
};
static int pam_profile_list(struct pam_profile_file **out)
{
    *out = NULL;
    if (!ccs_pam_configs_present()) return 0;
    char **names = NULL;
    size_t nn = 0;
    if (eng_listdir(RP("/usr/share/pam-configs"), &names, &nn) != 0) return 0;
    struct pam_profile_file *v = xmalloc(sizeof(*v) * (nn ? nn : 1));
    int cnt = 0;
    for (size_t i = 0; i < nn; i++) {
        if (names[i][0] == '.' || strchr(names[i], '~')) continue;
        char *path = str_fmt("%s/%s", RP("/usr/share/pam-configs"), names[i]);
        char *content = NULL;
        if (eng_read(path, &content, NULL) != 0) { free(path); continue; }
        v[cnt].name = xstrdup(names[i]);
        v[cnt].path = path;
        v[cnt].content = content;
        cnt++;
    }
    eng_listdir_free(names, nn);
    *out = v;
    return cnt;
}
static void pam_profile_list_free(struct pam_profile_file *v, int n)
{
    for (int i = 0; i < n; i++) {
        free(v[i].name);
        free(v[i].path);
        free(v[i].content);
    }
    free(v);
}
/* 通用 profile 行变换：cb 对每条模块行决定新行（malloc'd）或 NULL
 * 保持原行。返回排队文件数。 */
typedef char *(*pam_profile_cb)(const char *section, const struct pam_line *pl,
                                const char *orig, void *ctx);
static int pam_profile_rewrite(struct txn *t, pam_profile_cb cb, void *ctx)
{
    struct pam_profile_file *v = NULL;
    int n = pam_profile_list(&v);
    int queued = 0;
    for (int f = 0; f < n; f++) {
        int ln = 0;
        char **lines = ccs_pam_logical_lines(v[f].content, &ln);
        char sec[64] = "";
        struct sbuf sb;
        sb_init(&sb);
        int changed = 0;
        for (int i = 0; i < ln; i++) {
            char newsec[64];
            struct pam_line pl;
            int kind = pam_profile_line(lines[i], newsec, sizeof(newsec), &pl);
            const char *emit = lines[i];
            char *repl = NULL;
            if (kind == 1) {
                snprintf(sec, sizeof(sec), "%s", newsec);
            } else if (kind == 2 && pam_profile_section_is_module(sec)) {
                repl = cb(sec, &pl, lines[i], ctx);
                if (repl) { emit = repl; changed = 1; }
            }
            sb_add(&sb, emit);
            sb_add(&sb, "\n");
            free(repl);
        }
        ccs_pam_free_lines(lines, ln);
        if (changed) {
            txn_queue_fs_write(t, v[f].path, sb.buf ? sb.buf : "");
            queued++;
        }
        sb_free(&sb);
    }
    pam_profile_list_free(v, n);
    return queued;
}
struct pam_profile_token_ctx {
    const char *module;
    const char *prefix;   /* 剥此前缀 token，可为 NULL */
    const char *exact;    /* 剥此精确 token，可为 NULL */
    const char *token;    /* 追加 token，可为 NULL */
    int password_only;
};
static char *pam_profile_token_cb(const char *section,
                                  const struct pam_line *pl,
                                  const char *orig, void *ctxp)
{
    struct pam_profile_token_ctx *ctx = ctxp;
    (void)orig;
    if (!pam_module_is(pl, ctx->module)) return NULL;
    int is_pw = strncmp(section, "Password", 8) == 0;
    if (ctx->password_only && !is_pw) return NULL;
    /* use_authtok 只进 Password 段：Password-Initial 在无前置模块
     * 设置 authtok 时使用，带 use_authtok 会使改密失败（A-P2-6）。 */
    if (ctx->token && strcmp(ctx->token, "use_authtok") == 0 &&
        strcmp(section, "Password-Initial") == 0) return NULL;
    const char *prefixes[2] = {ctx->prefix, NULL};
    char *args = pam_args_rebuild(pl->args, ctx->prefix ? prefixes : NULL,
                                  ctx->exact, ctx->token);
    if (strcmp(args, pl->args) == 0) { free(args); return NULL; }
    char *nl = str_fmt("\t%s %s%s%s", pl->control, pl->module,
                       *args ? " " : "", args);
    free(args);
    return nl;
}
int ccs_pam_profile_password_token(struct txn *t, const char *module,
                                   const char *prefix, const char *token)
{
    struct pam_profile_token_ctx ctx = {module, prefix, NULL, token, 1};
    return pam_profile_rewrite(t, pam_profile_token_cb, &ctx);
}
int ccs_pam_profile_strip_token(struct txn *t, const char *module,
                                const char *tok)
{
    struct pam_profile_token_ctx ctx = {module, NULL, tok, NULL, 0};
    return pam_profile_rewrite(t, pam_profile_token_cb, &ctx);
}
int ccs_pam_profile_password_token_ok(const char *module, const char *prefix,
                                      long want)
{
    if (!ccs_pam_configs_present()) return 1;
    struct pam_profile_file *v = NULL;
    int n = pam_profile_list(&v);
    int ok = 0;
    for (int f = 0; f < n && !ok; f++) {
        int ln = 0;
        char **lines = ccs_pam_logical_lines(v[f].content, &ln);
        char sec[64] = "";
        for (int i = 0; i < ln; i++) {
            char newsec[64];
            struct pam_line pl;
            int kind = pam_profile_line(lines[i], newsec, sizeof(newsec), &pl);
            if (kind == 1) { snprintf(sec, sizeof(sec), "%s", newsec); continue; }
            if (kind != 2 || strncmp(sec, "Password", 8) != 0) continue;
            if (!pam_module_is(&pl, module)) continue;
            if (want < 0) {
                if (pam_arg_present(&pl, prefix) || pam_arg_token(&pl, prefix))
                    ok = 1;
            } else {
                long val;
                /* prefix 形如 "remember=" 时键名去 '=' */
                char key[64];
                snprintf(key, sizeof(key), "%s", prefix);
                size_t kl = strlen(key);
                if (kl && key[kl - 1] == '=') key[kl - 1] = '\0';
                if (pam_arg_long(&pl, key, &val) && val >= want) ok = 1;
            }
        }
        ccs_pam_free_lines(lines, ln);
    }
    pam_profile_list_free(v, n);
    return ok;
}
int ccs_pam_profile_nullok_present(void)
{
    if (!ccs_pam_configs_present()) return 0;
    struct pam_profile_file *v = NULL;
    int n = pam_profile_list(&v);
    int hit = 0;
    for (int f = 0; f < n && !hit; f++) {
        int ln = 0;
        char **lines = ccs_pam_logical_lines(v[f].content, &ln);
        char sec[64] = "";
        for (int i = 0; i < ln; i++) {
            char newsec[64];
            struct pam_line pl;
            int kind = pam_profile_line(lines[i], newsec, sizeof(newsec), &pl);
            if (kind == 1) { snprintf(sec, sizeof(sec), "%s", newsec); continue; }
            if (kind != 2) continue;
            if (strncmp(sec, "Auth", 4) != 0 && strncmp(sec, "Password", 8) != 0)
                continue;
            if (pam_module_is(&pl, "pam_unix.so") && pam_arg_token(&pl, "nullok"))
                hit = 1;
        }
        ccs_pam_free_lines(lines, ln);
    }
    pam_profile_list_free(v, n);
    return hit;
}
/* faillock profile 完整性：发行版 faillock profile 三动作+account
 * 齐全，或本工具三段式 ccs profile 齐全，任一成立即认。 */
static int pam_faillock_profile_ok(void)
{
    if (!ccs_pam_configs_present()) return 1;
    struct pam_profile_file *v = NULL;
    int n = pam_profile_list(&v);
    int distro_actions = 0; /* 位掩码 preauth/authfail/authsucc/account */
    int ccs_actions = 0;
    for (int f = 0; f < n; f++) {
        int is_ccs = strncmp(v[f].name, "ccs-faillock-", 13) == 0;
        int ln = 0;
        char **lines = ccs_pam_logical_lines(v[f].content, &ln);
        char sec[64] = "";
        for (int i = 0; i < ln; i++) {
            char newsec[64];
            struct pam_line pl;
            int kind = pam_profile_line(lines[i], newsec, sizeof(newsec), &pl);
            if (kind == 1) { snprintf(sec, sizeof(sec), "%s", newsec); continue; }
            if (kind != 2 || !pam_module_is(&pl, "pam_faillock.so")) continue;
            int bit = 0;
            if (strncmp(sec, "Account", 7) == 0) bit = 8;
            else if (pam_arg_token(&pl, "preauth")) bit = 1;
            else if (pam_arg_token(&pl, "authfail")) bit = 2;
            else if (pam_arg_token(&pl, "authsucc")) bit = 4;
            if (is_ccs) ccs_actions |= bit;
            else distro_actions |= bit;
        }
        ccs_pam_free_lines(lines, ln);
    }
    pam_profile_list_free(v, n);
    return distro_actions == 15 || ccs_actions == 15;
}
/* 写三段式 ccs faillock profile（A-P1-4）：pam-auth-update 的
 * Primary 块按 Priority 降序、Additional 在 fallback 之后，单
 * profile 无法同时占据 preauth（unix 前）/authfail（unix 后
 * Primary 尾）/authsucc（Additional）三位置，故三文件：
 * preauth Priority 512 Primary、authfail Priority 0 Primary、
 * authsucc Additional。Default: yes 且新建时不在 seen 中，下次
 * pam-auth-update 自动启用并生成 AK 等价布局（unix success=end
 * 跳过 authfail+deny 落 permit 后执行 authsucc）。 */
static int pam_faillock_profile_ensure(struct txn *t, long deny, long unlock)
{
    if (!ccs_pam_configs_present() || pam_faillock_profile_ok()) return 0;
    struct { const char *name; char *content; } profs[3];
    profs[0].name = "ccs-faillock-preauth";
    profs[0].content = str_fmt(
        "Name: Enable pam_faillock preauth (ccs-audit)\n"
        "Default: yes\n"
        "Priority: 512\n"
        "Auth-Type: Primary\n"
        "Auth:\n"
        "\trequired\tpam_faillock.so preauth silent deny=%ld unlock_time=%ld\n"
        "Account-Type: Primary\n"
        "Account:\n"
        "\trequired\tpam_faillock.so\n", deny, unlock);
    profs[1].name = "ccs-faillock-authfail";
    profs[1].content = str_fmt(
        "Name: Enable pam_faillock authfail (ccs-audit)\n"
        "Default: yes\n"
        "Priority: 0\n"
        "Auth-Type: Primary\n"
        "Auth:\n"
        "\t[default=die]\tpam_faillock.so authfail deny=%ld unlock_time=%ld\n",
        deny, unlock);
    profs[2].name = "ccs-faillock-authsucc";
    profs[2].content = str_fmt(
        "Name: Enable pam_faillock authsucc (ccs-audit)\n"
        "Default: yes\n"
        "Priority: 0\n"
        "Auth-Type: Additional\n"
        "Auth:\n"
        "\trequired\tpam_faillock.so authsucc\n");
    int queued = 0;
    int any_new = 0;
    for (int i = 0; i < 3; i++) {
        char *path = str_fmt("%s/%s", RP("/usr/share/pam-configs"), profs[i].name);
        char *cur = NULL;
        int exists = eng_read(path, &cur, NULL) == 0;
        if (!exists) any_new = 1;
        if (!exists || strcmp(cur, profs[i].content) != 0) {
            txn_queue_fs_write(t, path, profs[i].content);
            queued++;
        }
        free(cur);
        free(path);
        free(profs[i].content);
    }
    /* 新建 profile 若已在 seen 中（曾被禁用），Default: yes 不会
     * 自动启用；仅新建时从 seen 移除本工具三名，使下次
     * pam-auth-update 启用。既有 profile 不动 seen（尊重管理员
     * 显式禁用决定，此时 scan 仍 FAIL 明示）。 */
    if (any_new) {
        char *seen = NULL;
        if (eng_read(RP("/var/lib/pam/seen"), &seen, NULL) == 0) {
            int ln = 0;
            char **lines = split_lines(seen, &ln);
            struct sbuf sb;
            sb_init(&sb);
            int changed = 0;
            for (int i = 0; i < ln; i++) {
                if (strncmp(lines[i], "ccs-faillock-", 13) == 0) {
                    changed = 1;
                    continue;
                }
                sb_add(&sb, lines[i]);
                sb_add(&sb, "\n");
            }
            if (changed)
                txn_queue_fs_write(t, RP("/var/lib/pam/seen"),
                                   sb.buf ? sb.buf : "");
            sb_free(&sb);
            free_lines(lines, ln);
            free(seen);
        }
    }
    return queued;
}

/* ---- libpam 控制语义求值（deep12 C-P1-1 统一模型）----
 * 旧模型把模块结果二值化（成功/失败）且 bracket 只认
 * success/default：auth_err=ignore 可绕过 preauth 锁定、
 * ignore=ignore 使 authfail 后 authsucc 清计数、auth_err=done
 * 使 authfail 永不执行，scan 却全 PASS。现按具体返回码求值：
 * bracket 具体码键优先于 default（libpam 事实），重复键末值胜；
 * 简单控制字段按 libpam 等价 bracket 展开：
 *   required   = [success=ok new_authtok_reqd=ok ignore=ignore default=bad]
 *   requisite  = [success=ok new_authtok_reqd=ok ignore=ignore default=die]
 *   sufficient = [success=done new_authtok_reqd=done default=ignore]
 *   optional   = [success=ok new_authtok_reqd=ok default=ignore]
 * 模块返回码集合（libpam/pam_faillock 实证）：
 *   faillock preauth: SUCCESS（未锁定）/ AUTH_ERR（锁定）/ IGNORE
 *   faillock authfail: IGNORE（正常）/ AUTH_ERR（tally 写失败）
 *   faillock authsucc: SUCCESS / IGNORE / AUTH_ERR
 *   pam_unix auth: SUCCESS / AUTH_ERR（错密）/ USER_UNKNOWN /
 *                  NEW_AUTHTOK_REQD（口令过期）
 *   pam_deny: PERM_DENIED；pam_permit/pam_env: SUCCESS(/IGNORE) */
enum pam_rc {
    PAM_RC_SUCCESS, PAM_RC_AUTH_ERR, PAM_RC_IGNORE, PAM_RC_USER_UNKNOWN,
    PAM_RC_PERM_DENIED, PAM_RC_NEW_AUTHTOK_REQD, PAM_RC_AUTHTOK_ERR,
    PAM_RC_OTHER
};
enum { PAM_ACT_IGNORE, PAM_ACT_BAD, PAM_ACT_DIE, PAM_ACT_OK,
       PAM_ACT_DONE, PAM_ACT_RESET, PAM_ACT_JUMP };
static const char *pam_rc_key(int rc)
{
    switch (rc) {
    case PAM_RC_SUCCESS: return "success";
    case PAM_RC_AUTH_ERR: return "auth_err";
    case PAM_RC_IGNORE: return "ignore";
    case PAM_RC_USER_UNKNOWN: return "user_unknown";
    case PAM_RC_PERM_DENIED: return "perm_denied";
    case PAM_RC_NEW_AUTHTOK_REQD: return "new_authtok_reqd";
    case PAM_RC_AUTHTOK_ERR: return "authtok_err";
    default: return NULL;
    }
}
static int pam_bracket_action(const char *control, const char *key,
                              long *jump_out)
{
    size_t kl = strlen(key);
    const char *p = control + 1;
    const char *found = NULL;
    while (*p && *p != ']') {
        while (*p == ' ' || *p == '\t') p++;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ']') p++;
        if ((size_t)(p - st) > kl + 1 && strncmp(st, key, kl) == 0 &&
            st[kl] == '=')
            found = st + kl + 1; /* 重复键末值胜（C-P2-2） */
    }
    if (!found) return -1;
    char act[32];
    size_t al = 0;
    while (found[al] && found[al] != ' ' && found[al] != '\t' &&
           found[al] != ']' && al < sizeof(act) - 1) {
        act[al] = found[al];
        al++;
    }
    act[al] = '\0';
    if (strcmp(act, "ignore") == 0) return PAM_ACT_IGNORE;
    if (strcmp(act, "bad") == 0) return PAM_ACT_BAD;
    if (strcmp(act, "die") == 0) return PAM_ACT_DIE;
    if (strcmp(act, "ok") == 0) return PAM_ACT_OK;
    if (strcmp(act, "done") == 0) return PAM_ACT_DONE;
    if (strcmp(act, "reset") == 0) return PAM_ACT_RESET;
    long v;
    if (parse_long_strict(act, &v) && v >= 0) {
        *jump_out = v;
        return PAM_ACT_JUMP;
    }
    return -1;
}
/* 控制字段对具体返回码的动作。bracket 未指定该码且无 default
 * 时 libpam 按 ignore 处理。include/substack 中性。 */
static int pam_control_action_rc(const char *control, int rc, long *jump_out)
{
    *jump_out = 0;
    if (control[0] != '[') {
        int is_req = strcmp(control, "required") == 0;
        int is_requisite = strcmp(control, "requisite") == 0;
        int is_sufficient = strcmp(control, "sufficient") == 0;
        int is_optional = strcmp(control, "optional") == 0;
        if (!is_req && !is_requisite && !is_sufficient && !is_optional)
            return PAM_ACT_IGNORE; /* include/substack 等 */
        if (rc == PAM_RC_SUCCESS || rc == PAM_RC_NEW_AUTHTOK_REQD)
            return is_sufficient ? PAM_ACT_DONE : PAM_ACT_OK;
        if (rc == PAM_RC_IGNORE && (is_req || is_requisite))
            return PAM_ACT_IGNORE;
        if (is_req) return PAM_ACT_BAD;
        if (is_requisite) return PAM_ACT_DIE;
        return PAM_ACT_IGNORE; /* sufficient/optional 失败忽略 */
    }
    const char *key = pam_rc_key(rc);
    int act = key ? pam_bracket_action(control, key, jump_out) : -1;
    if (act < 0) act = pam_bracket_action(control, "default", jump_out);
    return act < 0 ? PAM_ACT_IGNORE : act;
}
static int pam_control_is(const char *control, const char *word)
{
    return strcmp(control, word) == 0;
}
/* 该控制字段在模块成功时是否可能终止栈/跳行（sufficient 类）：
 * 用于 preauth 前、wheel 前、password 栈前置绕过判定。 */
static int pam_control_terminates_on_success(const char *control,
                                             long *jump_out)
{
    long jump = 0;
    int act = pam_control_action_rc(control, PAM_RC_SUCCESS, &jump);
    if (jump_out) *jump_out = jump;
    return act == PAM_ACT_DONE || act == PAM_ACT_JUMP;
}
/* 任一常见返回码动作是否为 reset（清 fail_rec 可绕过锁定）。 */
static int pam_control_has_reset(const char *control)
{
    static const int rcs[] = {PAM_RC_SUCCESS, PAM_RC_AUTH_ERR, PAM_RC_IGNORE,
                              PAM_RC_USER_UNKNOWN, PAM_RC_PERM_DENIED,
                              PAM_RC_NEW_AUTHTOK_REQD, PAM_RC_OTHER};
    for (size_t i = 0; i < sizeof(rcs) / sizeof(rcs[0]); i++) {
        long jump = 0;
        if (pam_control_action_rc(control, rcs[i], &jump) == PAM_ACT_RESET)
            return 1;
    }
    return 0;
}
/* 强制型控制字段：模块失败（AUTH_ERR/AUTHTOK_ERR）必须记录失败
 * 或终止（bad/die），不得 ignore/done/jump 放行。password 段
 * pwquality/pwhistory 与 su wheel 共用（C-P1-4/C-P1-5/A-P2-7）。 */
static int pam_control_enforcing(const char *control);
/* pam_unix password 段强制判定：控制字段强制，或成功跳行/done
 * 且失败后无 pam_permit 兜底放行（有 pam_deny 兜底或栈尾无
 * 成功记录时失败即整体失败，Mint AK [success=1 default=ignore]
 * 形态）。permit 在 unix 后且无 deny 时失败被 permit 掩盖。 */
static int pam_unix_password_enforcing(const char *control, int cur_mod,
                                       int deny_mod, int permit_mod)
{
    long jump = 0;
    if (pam_control_enforcing(control)) return 1;
    if (!pam_control_terminates_on_success(control, &jump)) return 0;
    if (deny_mod > cur_mod) return 1;
    return permit_mod < 0 || permit_mod < cur_mod;
}
static int pam_control_enforcing(const char *control)
{
    long jump = 0;
    int a1 = pam_control_action_rc(control, PAM_RC_AUTH_ERR, &jump);
    int a2 = pam_control_action_rc(control, PAM_RC_AUTHTOK_ERR, &jump);
    int a3 = pam_control_action_rc(control, PAM_RC_PERM_DENIED, &jump);
    return (a1 == PAM_ACT_BAD || a1 == PAM_ACT_DIE) &&
           (a2 == PAM_ACT_BAD || a2 == PAM_ACT_DIE) &&
           (a3 == PAM_ACT_BAD || a3 == PAM_ACT_DIE);
}

/* profile EV scope/mode 判定（cp 画像收窄用，模板声明、非硬编码画像名） */
static int ev_is(const char *check, const char *key, const char *want)
{
    const char *ev = profile_expected_value(check, key);
    return ev && *ev && strcmp(ev, want) == 0;
}

/* CP19 Q7 期望值：profile 期望值优先（checks.passwd_policy.
 * expected_values.PASS_MIN_DAYS，缺省 "7"），其次 [linux.password]
 * pass_min_days 显式键（旧口径的阈值，v3 按精确值沿用），缺省 7。
 * 判定为精确相等（==），不是 >=：CP scorer 按精确值核对，7 之外的
 * 值（无论更大还是更小）都不算达成。EV 存在但无法解析时 *bad 置 1
 * 并回落到下一来源（scan 侧据此告警）。 */
static long passwd_min_days_expected(int *bad)
{
    if (bad) *bad = 0;
    const char *ev = profile_expected_value("passwd_policy", "PASS_MIN_DAYS");
    long v = 0;
    if (ev && *ev) {
        if (parse_long_strict(ev, &v)) return v;
        if (bad) *bad = 1;
    }
    const char *cfgv = cfg_get("linux.password", "pass_min_days");
    if (cfgv && *cfgv && parse_long_strict(cfgv, &v)) return v;
    return 7;
}

/* pwquality minlen 期望值：profile 期望值链
 * passwd_policy.minlen → pwquality_config.minlen，其次
 * [linux.password] pass_min_len，缺省 14（v2 旧默认）。
 * 判定为 >=（下限语义）：强于期望的 minlen 不应被判 FAIL，更不
 * 应被 fix 弱化；fix 只在低于期望时上调，永不下调。 */
static long passwd_minlen_expected(void)
{
    long v = 0;
    const char *ev = profile_expected_value("passwd_policy", "minlen");
    if (ev && *ev && parse_long_strict(ev, &v)) return v;
    ev = profile_expected_value("pwquality_config", "minlen");
    if (ev && *ev && parse_long_strict(ev, &v)) return v;
    const char *cfgv = cfg_get("linux.password", "pass_min_len");
    if (cfgv && *cfgv && parse_long_strict(cfgv, &v)) return v;
    return 14;
}

/* 当前生效 minlen（deep10 A-P1-2/A-P1-3 + deep11 E-P2-3）：
 * 各 password 模块独立校验，生效下限是各模块有效值的最大值
 * （旧口径跨模块 last-wins：pwquality=12 + pam_unix=8 报 8 假
 * FAIL 且 fix 只改 pwquality 不收敛）。
 * 每模块有效值：pam_pwquality 行 token 优先于 pwquality.conf
 * （libpwquality 解析序 conf 先、参数覆盖）；无 token 时 conf
 * 值即该模块有效值。pam_unix 只认行 token。无 pwquality 模块
 * 时 conf 无消费者，不计入（除非全无 PAM 来源时回落 conf，
 * 保持 pwquality_config 旧口径）。PAM 行须 password 段、参数
 * token 精确 minlen=N（行尾注释/xminlen=/其他模块不计）。
 * 未配置返回 -1。deep12 A-P2-7：控制字段/顺序/跳行可达性建模，optional/sufficient 不计入。passwd_policy 与 pwquality_config 共用。 */
/* pwquality.conf 某键末行整数值；未设/不可解析返回 def。 */
static long pwquality_conf_long(const char *key, long def)
{
    char *pqc = NULL;
    long out = def;
    if (eng_read(RP("/etc/security/pwquality.conf"), &pqc, NULL) == 0) {
        char *mv = kv_find_last(pqc, key);
        if (mv) {
            long v;
            char *t = trim(mv);
            char tok[64];
            if (line_token(t, 0, tok, sizeof(tok)) == 0 &&
                parse_long_strict(tok, &v)) out = v;
            free(mv);
        }
        free(pqc);
    }
    return out;
}
/* PAM 行参数末现整数（libpwquality 参数按序解析、末值胜）。 */
static int pam_arg_long_last(const struct pam_line *pl, const char *key, long *out)
{
    size_t kl = strlen(key);
    const char *p = pl->args;
    int found = 0;
    while (*p) {
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - st);
        if (len > kl + 1 && strncmp(st, key, kl) == 0 && st[kl] == '=') {
            char buf[64];
            long v;
            if (len - kl - 1 < sizeof(buf)) {
                memcpy(buf, st + kl + 1, len - kl - 1);
                buf[len - kl - 1] = '\0';
                if (parse_long_strict(buf, &v)) { *out = v; found = 1; }
            }
        }
        while (*p == ' ' || *p == '\t') p++;
    }
    return found;
}
/* deep12 A-P1-3：pwquality enforcing 生效状态。enforcing=0 时
 * libpwquality 只警告不强制，minlen/credit 全部失效。返回
 * 1=有 pam_pwquality 模块且生效 enforcing=0（策略被静默禁用）；
 * 0=强制中；-1=conf 写了 enforcing=0 但无 pam_pwquality 消费者。 */
static int pwquality_enforcing_state(void)
{
    long conf_enf = pwquality_conf_long("enforcing", 1);
    int any_pq = 0, off = 0;
    char *cp = NULL;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) == 0) {
        int n = 0;
        char **lines = split_lines(cp, &n);
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            if (!pam_parse_line(lines[i], &pl)) continue;
            if (strcmp(pl.type, "password") != 0) continue;
            if (!pam_module_is(&pl, "pam_pwquality.so")) continue;
            any_pq = 1;
            long v;
            long enf = pam_arg_long_last(&pl, "enforcing", &v) ? v : conf_enf;
            if (enf == 0) off = 1;
        }
        free_lines(lines, n);
        free(cp);
    }
    if (off) return 1;
    if (!any_pq && conf_enf == 0) return -1;
    return 0;
}
static long passwd_current_minlen(void)
{
    long conf_val = pwquality_conf_long("minlen", -1);
    long conf_enf = pwquality_conf_long("enforcing", 1);
    long best = -1;
    int any_module = 0;
    char *cp = NULL;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) == 0) {
        int n = 0;
        char **lines = ccs_pam_logical_lines(cp, &n);
        /* password 模块序号与 pam_deny 位置（unix 强制判定用） */
        int mod = 0, deny_mod = -1, permit_mod = -1;
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            if (!pam_parse_line(lines[i], &pl)) continue;
            if (strcmp(pl.type, "password") != 0) continue;
            if (pam_module_is(&pl, "pam_deny.so") && deny_mod < 0)
                deny_mod = mod;
            if (pam_module_is(&pl, "pam_permit.so") && permit_mod < 0)
                permit_mod = mod;
            mod++;
        }
        mod = 0;
        int skip_until = -1; /* sufficient/jump 跳过的模块序号上限 */
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            if (!pam_parse_line(lines[i], &pl)) continue;
            if (strcmp(pl.type, "password") != 0) continue;
            int cur_mod = mod++;
            int is_pq = pam_module_is(&pl, "pam_pwquality.so");
            int is_unix = pam_module_is(&pl, "pam_unix.so");
            if (is_pq || is_unix) {
                any_module = 1;
                int reachable = cur_mod > skip_until;
                int enforcing;
                if (is_pq) {
                    enforcing = pam_control_enforcing(pl.control);
                    /* A-P1-3：enforcing=0 的 pwquality 不强制 minlen */
                    long ev2;
                    long enf = pam_arg_long_last(&pl, "enforcing", &ev2) ? ev2 : conf_enf;
                    if (enf == 0) enforcing = 0;
                } else {
                    enforcing = pam_unix_password_enforcing(pl.control,
                                                            cur_mod,
                                                            deny_mod,
                                                            permit_mod);
                }
                if (reachable && enforcing) {
                    long v;
                    long eff;
                    if (pam_arg_long(&pl, "minlen", &v)) eff = v;
                    else if (is_pq) eff = conf_val;
                    else eff = -1;
                    if (eff > best) best = eff;
                }
            }
            /* 本行成功终止/跳行时，后续被跳模块不可达。sufficient
             * pwquality 本身已因非强制不计；其后 unix 亦不可达。 */
            long jump = 0;
            int act = pam_control_action_rc(pl.control, PAM_RC_SUCCESS, &jump);
            if (act == PAM_ACT_DONE) skip_until = mod + 1000000;
            else if (act == PAM_ACT_JUMP && cur_mod + (int)jump > skip_until)
                skip_until = cur_mod + (int)jump;
        }
        ccs_pam_free_lines(lines, n);
        free(cp);
    }
    if (best >= 0) return best;
    if (!any_module) return conf_enf == 0 ? -1 : conf_val;
    return -1;
}

static int is_mint_distro(void);
/* minlen profile 同步是否已满足（A-P1-4）：pam-configs 存在时，
 * profile Password 段须有 minlen>=tlen 的 pwquality/unix 行，
 * 或 pwquality.conf 已达标且 profile 有 pwquality 行（conf 随
 * 再生保留、由 pwquality 消费）。无 pam-configs 恒满足。 */
static int minlen_profile_ok(long tlen)
{
    if (!ccs_pam_configs_present()) return 1;
    if (ccs_pam_profile_password_token_ok("pam_pwquality.so", "minlen=", tlen) ||
        ccs_pam_profile_password_token_ok("pam_unix.so", "minlen=", tlen))
        return 1;
    char *pqc = NULL;
    long conf_val = -1;
    if (eng_read(RP("/etc/security/pwquality.conf"), &pqc, NULL) == 0) {
        char *mv = kv_find_last(pqc, "minlen");
        if (mv) {
            long v;
            char *t = trim(mv);
            char tok[64];
            if (line_token(t, 0, tok, sizeof(tok)) == 0 &&
                parse_long_strict(tok, &v)) conf_val = v;
            free(mv);
        }
        free(pqc);
    }
    return conf_val >= tlen &&
           ccs_pam_profile_password_token_ok("pam_pwquality.so", "retry", -1);
}
/* A-P1-3：enforcing=0 修复排队——conf 写回 1（先注释旧行防末行
 * 覆盖），PAM pwquality 行剥 enforcing token。返回是否排队。 */
static int queue_enforcing_fix(struct txn *t)
{
    if (pwquality_enforcing_state() == 0) return 0;
    if (eng_is_regular_file(RP("/etc/security/pwquality.conf"))) {
        txn_queue_fs_comment(t, RP("/etc/security/pwquality.conf"),
                             "^[[:space:]]*enforcing([[:space:]=]|$)");
    }
    txn_queue_fs_set(t, RP("/etc/security/pwquality.conf"), "enforcing",
                     "enforcing = 1");
    char *cp = NULL;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) == 0) {
        if (strstr(cp, "pam_pwquality") && strstr(cp, "enforcing="))
            txn_queue_fs_strip_token(t, RP("/etc/pam.d/common-password"),
                                     "^password[[:space:]].*pam_pwquality\\.so",
                                     "enforcing=*");
        free(cp);
    }
    return 1;
}
/* minlen fix 共用排队（passwd_policy/pwquality_config）：写 conf +
 * PAM 锚点行 token + profile 同步（A-P1-4）。锚点优先 Mint
 * pam_unix / 其余 pam_pwquality，首选不存在时回落另一模块。
 * 锚点控制字段非强制（optional 等）时一并收敛：pwquality 改
 * requisite，unix 改 [success=1 default=ignore]（A-P2-7，否则
 * 只写 token 复扫仍 FAIL 不收敛）。整文件逻辑行重写，续行不留
 * 孤儿（C-P0-1 同类）。只上调：调用方已判定生效值 < 目标或
 * profile 未同步。 */
static void queue_minlen_fix(struct txn *t, long tlen)
{
    queue_enforcing_fix(t); /* A-P1-3：先恢复强制，否则写 minlen 无效 */
    if (eng_is_regular_file(RP("/etc/security/pwquality.conf"))) {
        char *pat = str_fmt("^[[:space:]]*minlen([[:space:]=]|$)");
        txn_queue_fs_comment(t, RP("/etc/security/pwquality.conf"), pat);
        free(pat);
    }
    char *line = str_fmt("minlen = %ld", tlen);
    txn_queue_fs_set(t, RP("/etc/security/pwquality.conf"), "minlen", line);
    free(line);
    char *cp = NULL;
    int has_pq = 0, has_unix = 0;
    int pq_enforcing = 0, unix_enforcing = 0;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) == 0) {
        int n = 0;
        char **lines = ccs_pam_logical_lines(cp, &n);
        int mod = 0, deny_mod = -1, permit_mod = -1;
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            if (!pam_parse_line(lines[i], &pl)) continue;
            if (strcmp(pl.type, "password") != 0) continue;
            if (pam_module_is(&pl, "pam_deny.so") && deny_mod < 0)
                deny_mod = mod;
            if (pam_module_is(&pl, "pam_permit.so") && permit_mod < 0)
                permit_mod = mod;
            mod++;
        }
        mod = 0;
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            if (!pam_parse_line(lines[i], &pl)) continue;
            if (strcmp(pl.type, "password") != 0) continue;
            int cur_mod = mod++;
            if (pam_module_is(&pl, "pam_pwquality.so")) {
                has_pq = 1;
                if (pam_control_enforcing(pl.control)) pq_enforcing = 1;
            }
            if (pam_module_is(&pl, "pam_unix.so")) {
                has_unix = 1;
                if (pam_unix_password_enforcing(pl.control, cur_mod,
                                                deny_mod, permit_mod))
                    unix_enforcing = 1;
            }
        }
        ccs_pam_free_lines(lines, n);
        free(cp);
    }
    const char *anchor_mod = NULL;
    const char *new_control = NULL;
    if (is_mint_distro()) {
        if (has_unix) {
            anchor_mod = "pam_unix.so";
            if (!unix_enforcing) new_control = "[success=1 default=ignore]";
        } else if (has_pq) {
            anchor_mod = "pam_pwquality.so";
            if (!pq_enforcing) new_control = "requisite";
        }
    } else {
        if (has_pq) {
            anchor_mod = "pam_pwquality.so";
            if (!pq_enforcing) new_control = "requisite";
        } else if (has_unix) {
            anchor_mod = "pam_unix.so";
            if (!unix_enforcing) new_control = "[success=1 default=ignore]";
        }
    }
    if (anchor_mod) {
        char *tok = str_fmt("minlen=%ld", tlen);
        /* enforcing=0 一并剥（A-P1-3）：整文件重写会覆盖先排队的
         * strip_token，不剥则 token 残留、复扫仍 FAIL。 */
        const char *prefixes[3] = {"minlen=", "enforcing=0", NULL};
        pam_file_token_rewrite(t, RP("/etc/pam.d/common-password"),
                               "password", anchor_mod, prefixes, NULL,
                               tok, new_control);
        /* profile 同步：pwquality 与 unix 两类行都写 token，
         * 再生后任一锚点保留（A-P1-4）。 */
        ccs_pam_profile_password_token(t, "pam_pwquality.so", "minlen=", tok);
        ccs_pam_profile_password_token(t, "pam_unix.so", "minlen=", tok);
        free(tok);
    }
}

/* 每用户唯一强口令生成（Q5）：16 字符，大小写+数字+符号各至少 1，
 * 随机源 /dev/urandom；失败返回 -1（调用方 fail-closed，不写弱口令）。
 * 口令字符集排除 ':'（chpasswd user:pass 分隔符）与空白。 */
static int gen_weak_password(char *buf, size_t n)
{
    static const char lower[] = "abcdefghjkmnpqrstuvwxyz";
    static const char upper[] = "ABCDEFGHJKMNPQRSTUVWXYZ";
    static const char digit[] = "23456789";
    static const char sym[] = "!@#$%^&*+=";
    static const char all[] = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%^&*+=";
    if (n < 17) return -1;
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    unsigned char rb[32];
    size_t got = fread(rb, 1, sizeof(rb), f);
    fclose(f);
    if (got < sizeof(rb)) return -1;
    for (int i = 0; i < 16; i++) buf[i] = all[rb[i] % (sizeof(all) - 1)];
    buf[0] = lower[rb[16] % (sizeof(lower) - 1)];
    buf[1] = upper[rb[17] % (sizeof(upper) - 1)];
    buf[2] = digit[rb[18] % (sizeof(digit) - 1)];
    buf[3] = sym[rb[19] % (sizeof(sym) - 1)];
    buf[16] = '\0';
    return 0;
}

/* 自检钩子（生产路径不调用）：生成一个口令供强度断言。 */
int ccs_test_gen_weak_password(char *buf, size_t n)
{
    return gen_weak_password(buf, n);
}

static int cfg_list_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++) if (strcmp(list[i], s) == 0) return 1;
    return 0;
}

/* 配置清单缺失/为空时回退到内置默认（与 init-config 模板保持一致）。
 * 返回数组用 cfg_free_list 释放。defaults 为 NULL 时无默认。 */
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

/* P0-2/P1-11：deny 清单按平台拆分。共享默认只含 telnet/rsh 族；
 * Debian 另禁 apache2+vsftpd（Key Q15/Q16）；Mint 另禁
 * nginx/squid/dovecot（Q18/Q19/Q26）且绝不禁 vsftpd（关键服务，
 * 停用惩罚 -5 + Q25）。旧共享清单含 vsftpd 会在 Mint 上反向扣分。 */
static const char *const DEFAULT_DENY_SERVICES[] = {
    "telnet.socket", "telnet", "rsh.socket", "rlogin", "rexec", NULL
};
static const char *const DEBIAN_DENY_EXTRA[] = { "apache2", "vsftpd", NULL };
static const char *const MINT_DENY_EXTRA[] = { "nginx", "squid", "dovecot", NULL };

/* 发行版识别（os-release ID 事实 + Mint info 文件）：1=Mint 2=Debian 0=其他。
 * Ubuntu 家族 ID_LIKE 含 debian 不算 Debian（P1-5 同款）。 */
static int distro_kind(void)
{
    struct fact_set *fs = facts_collect();
    const char *id = fact_get(fs, "os_release.id");
    int kind = 0;
    if (id && strcasecmp(id, "linuxmint") == 0) kind = 1;
    else if (id && strcasecmp(id, "debian") == 0) kind = 2;
    facts_free(fs);
    /* U4 同类（集成审计）：info 是数据文件，目录不得冒充 Mint 身份。 */
    if (kind == 0 && eng_is_regular_file(RP("/etc/linuxmint/info"))) kind = 1;
    return kind;
}
static int is_mint_distro(void) { return distro_kind() == 1; }

/* 有效 deny 清单：配置清单优先；未配置时共享默认 + 平台附加。
 * 返回数组用 cfg_free_list 释放。 */
static char **deny_services_list(int *n_out)
{
    int nd = 0;
    char **deny = cfg_get_list("linux.services", "deny_services", &nd);
    if (deny && nd > 0) { *n_out = nd; return deny; }
    cfg_free_list(deny, nd);
    struct strvec sv = {0};
    for (int i = 0; DEFAULT_DENY_SERVICES[i]; i++) sv_push_dup(&sv, DEFAULT_DENY_SERVICES[i]);
    const char *const *extra = distro_kind() == 1 ? MINT_DENY_EXTRA :
                               distro_kind() == 2 ? DEBIAN_DENY_EXTRA : NULL;
    if (extra)
        for (int i = 0; extra[i]; i++) sv_push_dup(&sv, extra[i]);
    *n_out = (int)sv.n;
    return sv.v;
}
/* 服务名归一比较（去 .service 后缀）。 */
static int svc_name_eq(const char *a, const char *b)
{
    char ba[256], bb[256];
    snprintf(ba, sizeof(ba), "%s", a);
    snprintf(bb, sizeof(bb), "%s", b);
    char *d;
    if ((d = strstr(ba, ".service")) && d[8] == '\0') *d = '\0';
    if ((d = strstr(bb, ".service")) && d[8] == '\0') *d = '\0';
    return strcmp(ba, bb) == 0;
}
static int svc_list_has(char **list, int n, const char *name)
{
    for (int i = 0; i < n; i++)
        if (svc_name_eq(list[i], name)) return 1;
    return 0;
}
static const char *const DEFAULT_ALLOWLIST_SERVICES[] = {
    "ssh", "sshd", "cron", "rsyslog", "systemd-journald", "systemd-logind",
    "dbus", "NetworkManager", "network-manager", "systemd-udevd",
    /* B-P2-1：关键服务/桌面/网络栈，strict 模式永不误停 */
    "vsftpd", "lightdm", "gdm", "gdm3", "sddm", "accounts-daemon",
    "polkit", "udisks2", "upower", "wpa_supplicant", "systemd-resolved",
    "systemd-networkd", "systemd-timesyncd", "ModemManager", "bluetooth",
    "cups", "avahi-daemon", "thermald", "power-profiles-daemon", NULL
};

/* ---- passwd / shadow / group 解析 ---- */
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
        int nf = ccs_split_colon(line, fields, 7);
        if (nf != 7) continue;
        if (strchr(fields[6], ':') != NULL) continue;
        if (!fields[0][0]) continue;
        char *end = NULL;
        long uid = strtol(fields[2], &end, 10);
        if (end == fields[2] || *end != '\0' || !isdigit((unsigned char)fields[2][0]) || uid < 0) continue;
        long gid = strtol(fields[3], &end, 10);
        if (end == fields[3] || *end != '\0' || !isdigit((unsigned char)fields[3][0]) || gid < 0) continue;
        l->v = xrealloc(l->v, (size_t)(l->n + 1) * sizeof(struct pw_ent));
        struct pw_ent *e = &l->v[l->n++];
        e->name = xstrdup(fields[0]);
        e->passwd = xstrdup(fields[1]);
        e->uid = uid;
        e->gid = gid;
        e->home = xstrdup(fields[5]);
        e->shell = xstrdup(fields[6]);
    }
    free_lines(lines, n);
    return 0;
}

struct sh_ent { char *name, *pw; };
struct sh_list { struct sh_ent *v; int n; };

static void sh_free(struct sh_list *l)
{
    for (int i = 0; i < l->n; i++) { free(l->v[i].name); free(l->v[i].pw); }
    free(l->v);
    l->v = NULL; l->n = 0;
}

static int sh_load(struct sh_list *l)
{
    char *content = NULL;
    if (eng_read(RP("/etc/shadow"), &content, NULL) != 0) return -1;
    memset(l, 0, sizeof(*l));
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int i = 0; i < n; i++) {
        char *colon = strchr(lines[i], ':');
        if (!colon || colon == lines[i]) continue;
        char *colon2 = strchr(colon + 1, ':');
        l->v = xrealloc(l->v, (size_t)(l->n + 1) * sizeof(struct sh_ent));
        struct sh_ent *e = &l->v[l->n++];
        e->name = xstrndup(lines[i], (size_t)(colon - lines[i]));
        e->pw = colon2 ? xstrndup(colon + 1, (size_t)(colon2 - colon - 1)) : xstrdup(colon + 1);
    }
    free_lines(lines, n);
    return 0;
}

/* 已知/默认口令比对（known_passwords 消费，2026-11-18 补齐）：
 * shadow 字段以 '$' 开头才是 crypt 格式哈希；锁定（! / * 前缀）与
 * 空口令不在此判定（空口令在 passwd_policy 另有路径）。命中返回 1。
 * 绝不把命中的口令明文写进 findings/日志（mask_secrets 纪律）。 */
static int shadow_pw_is_known(const char *hash, char **known, int nknown)
{
#ifdef CCS_HAVE_CRYPT_H
    if (!hash || hash[0] != '$') return 0;
    for (int i = 0; i < nknown; i++) {
        if (!known[i] || !known[i][0]) continue;
        const char *c = crypt(known[i], hash);
        if (c && strcmp(c, hash) == 0) return 1;
    }
#else
    (void)hash; (void)known; (void)nknown;
#endif
    return 0;
}

/* Q5 弱密码用户清单（scan 与 fix 共用）：shadow 口令字段为空，或哈希
 * 命中 known_passwords 清单。返回个数；无 crypt 构建时只含空密码账户。 */
static int weak_password_users(struct strvec *out)
{
    int nknown = 0;
    char **known = cfg_get_list("linux.accounts", "known_passwords", &nknown);
    struct sh_list sh = {0};
    int n = 0;
    if (sh_load(&sh) == 0) {
        for (int i = 0; i < sh.n; i++) {
            int empty_pw = (sh.v[i].pw && sh.v[i].pw[0] == '\0');
            int known_hit = 0;
#ifdef CCS_HAVE_CRYPT_H
            if (!empty_pw && known && nknown > 0)
                known_hit = shadow_pw_is_known(sh.v[i].pw, known, nknown);
#endif
            if (empty_pw || known_hit) { sv_push_dup(out, sh.v[i].name); n++; }
        }
        sh_free(&sh);
    }
    cfg_free_list(known, nknown);
    return n;
}

static int file_has_line_prefix(const char *path, const char *prefix)
{
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return -1;
    int n = 0, found = 0;
    char **lines = split_lines(content, &n);
    size_t pl = strlen(prefix);
    for (int i = 0; i < n; i++)
        if (strncmp(lines[i], prefix, pl) == 0) found = 1;
    free_lines(lines, n);
    free(content);
    return found;
}

/* 把 content 中以 prefix 开头的行滤除，返回新内容（malloc'd） */
static char *filter_out_prefix_lines(const char *content, const char *prefix)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb;
    sb_init(&sb);
    size_t pl = strlen(prefix);
    for (int i = 0; i < n; i++) {
        if (strncmp(lines[i], prefix, pl) == 0) continue;
        sb_add(&sb, lines[i]);
        sb_add(&sb, "\n");
    }
    free_lines(lines, n);
    return sb.buf ? sb.buf : xstrdup("");
}

static int is_login_shell(const char *shell)
{
    /* A-P2-9：空 shell 按 passwd(5) 默认 /bin/sh，可登录；
     * nologin/false 按 basename 精确判定，子串不算。 */
    if (!shell || !*shell) return 1;
    const char *base = strrchr(shell, '/');
    base = base ? base + 1 : shell;
    if (strcmp(base, "nologin") == 0 || strcmp(base, "false") == 0 ||
        strcmp(base, "sync") == 0 || strcmp(base, "shutdown") == 0 ||
        strcmp(base, "halt") == 0) return 0;
    return 1;
}

/* ================= 1. passwd_policy 密码策略 ================= */
static int scan_passwd_policy(struct findings *out)
{
    char *content = NULL;
    if (eng_read(RP("/etc/login.defs"), &content, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/login.defs，无法判定密码策略");
        return 0;
    }
    long tmax = cfg_get_int("linux.password", "pass_max_days", 90);
    long twarn = cfg_get_int("linux.password", "pass_warn_age", 7);
    long tlen = passwd_minlen_expected();
    int ev_bad = 0;
    long tmin = passwd_min_days_expected(&ev_bad);
    if (ev_bad)
        findings_add(out, F_WARN, "passwd_policy 期望值 PASS_MIN_DAYS 无法解析为整数，已回落");
    /* deep10 A-P2-9：cp-mint login.defs 三键非 Mint AK 项（AK 只要求
     * minlen=10 与个人 max），模板声明 login_defs_scope=minlen-only
     * 时三键只 WARN 不 FAIL，fix 亦不写（见 fix_passwd_policy）。 */
    int ld_warn_only = ev_is("passwd_policy", "login_defs_scope", "minlen-only");
    int ld_fail = ld_warn_only ? F_WARN : F_FAIL;
    /* login.defs 三键一律用末行生效取值（见 login_defs_value）：注释行
     * 与重复行不得欺骗判定；重复且取值冲突时另告警。 */
    int cnt = 0, conf = 0;
    char *v = login_defs_value(content, "PASS_MAX_DAYS", &cnt, &conf);
    if (conf) findings_add(out, F_WARN, "login.defs 中 PASS_MAX_DAYS 重复定义且取值不一致（以后行为准）");
    if (!v) findings_add(out, ld_fail, "PASS_MAX_DAYS 未设置（密码永不过期）");
    else {
        /* A-P2-7：非数字/0/负值不是有效策略（旧 strtol 把 abc
         * 解析为 0 并判 PASS）。 */
        long x;
        if (!parse_long_strict(v, &x))
            findings_add(out, ld_fail, "PASS_MAX_DAYS=%s 不是有效整数（目标 1..%ld）", v, tmax);
        else if (x <= 0 || x > tmax) findings_add(out, ld_fail, "PASS_MAX_DAYS=%ld（目标 1..%ld）", x, tmax);
        else findings_add(out, F_PASS, "PASS_MAX_DAYS=%ld 符合目标 ≤%ld", x, tmax);
        free(v);
    }
    v = login_defs_value(content, "PASS_MIN_DAYS", &cnt, &conf);
    if (conf) findings_add(out, F_WARN, "login.defs 中 PASS_MIN_DAYS 重复定义且取值不一致（以后行为准）");
    if (!v) findings_add(out, ld_fail, "PASS_MIN_DAYS 未设置");
    else {
        long x;
        /* CP19 Q7：精确等于期望值（缺省 7），不是 >=。 */
        if (!parse_long_strict(v, &x))
            findings_add(out, ld_fail, "PASS_MIN_DAYS=%s 不是有效整数（目标精确为 %ld）", v, tmin);
        else if (x != tmin) findings_add(out, ld_fail, "PASS_MIN_DAYS=%ld（目标精确为 %ld）", x, tmin);
        else findings_add(out, F_PASS, "PASS_MIN_DAYS=%ld 符合目标（精确为 %ld）", x, tmin);
        free(v);
    }
    v = login_defs_value(content, "PASS_WARN_AGE", &cnt, &conf);
    if (conf) findings_add(out, F_WARN, "login.defs 中 PASS_WARN_AGE 重复定义且取值不一致（以后行为准）");
    if (!v) findings_add(out, F_WARN, "PASS_WARN_AGE 未设置");
    else {
        long x;
        if (!parse_long_strict(v, &x) || x < 0)
            findings_add(out, F_WARN, "PASS_WARN_AGE=%s 不是有效非负整数（目标 ≥%ld）", v, twarn);
        else if (x < twarn) findings_add(out, F_WARN, "PASS_WARN_AGE=%ld（目标 ≥%ld）", x, twarn);
        else findings_add(out, F_PASS, "PASS_WARN_AGE=%ld 符合目标 ≥%ld", x, twarn);
        free(v);
    }
    free(content);

    /* pwquality minlen：PAM 行 token 优先于 pwquality.conf（A-P1-3） */
    long minlen = passwd_current_minlen();
    if (minlen < 0) findings_add(out, F_FAIL, "pwquality minlen 未配置（默认 8，目标 ≥%ld）", tlen);
    else if (minlen < tlen) findings_add(out, F_FAIL, "pwquality minlen=%ld（目标 ≥%ld）", minlen, tlen);
    else findings_add(out, F_PASS, "pwquality minlen=%ld 符合目标 ≥%ld", minlen, tlen);
    if (minlen >= tlen && !minlen_profile_ok(tlen))
        findings_add(out, F_FAIL, "pam-auth-update profile 未同步 minlen=%ld（再生 common-password 后 minlen 修复会被抹掉）", tlen);
    if (pwquality_enforcing_state() == 1)
        findings_add(out, F_FAIL, "pwquality enforcing=0：质量策略只警告不强制，minlen 实际不拦短密码");

    /* known_passwords（设计 §7 语义继承键；此前只有键位、未被消费，
     * 2026-11-18 补齐）：清单非空时逐账户比对 shadow 哈希，命中判 FAIL。
     * bash 侧该键的确切消费项与判定细节未见于转写来源，本实现按键
     * 语义（已知/默认口令清单）落在 passwd_policy（口令域），属语义
     * 对齐而非逐字迁移，差距说明见 docs/m2-m5-gap-audit.md。 */
    {
        int nknown = 0;
        char **known = cfg_get_list("linux.accounts", "known_passwords", &nknown);
        if (known && nknown > 0) {
#ifndef CCS_HAVE_CRYPT_H
            findings_add(out, F_UNSUPPORTED,
                         "known_passwords 已配置 %d 条，但本构建无 crypt()，无法比对口令哈希",
                         nknown);
#else
            struct sh_list sh = {0};
            if (sh_load(&sh) != 0) {
                findings_add(out, F_UNSUPPORTED,
                             "无法读取 /etc/shadow，known_passwords 无法比对");
            } else {
                for (int i = 0; i < sh.n; i++)
                    if (shadow_pw_is_known(sh.v[i].pw, known, nknown))
                        findings_add(out, F_FAIL,
                                     "账户 %s 的口令命中 known_passwords（已知/默认口令）",
                                     sh.v[i].name);
                sh_free(&sh);
            }
#endif
        }
        cfg_free_list(known, nknown);
    }

    /* Q5 弱密码用户（M2-D）：空密码账户一律报告，不再以“已配置初始
     * 密码”为前提——v3 默认不自动写口令，fix 默认只提示人工改密。
     * 显式配置（weak_password_mode=generate-unique）时 fix 才生成每
     * 用户唯一强口令，记录在输出目录 weak-password-resets-*.txt（0600）。 */
    {
        struct sh_list sh = {0};
        if (sh_load(&sh) == 0) {
            for (int i = 0; i < sh.n; i++)
                if (sh.v[i].pw && sh.v[i].pw[0] == '\0')
                    findings_add(out, F_FAIL, "空密码账户 %s（无口令即可登录；请人工改密，fix 默认不自动写口令）", sh.v[i].name);
            sh_free(&sh);
        }
    }
    return 0;
}

static int fix_passwd_policy(struct txn *t)
{
    long tmax = cfg_get_int("linux.password", "pass_max_days", 90);
    long twarn = cfg_get_int("linux.password", "pass_warn_age", 7);
    long tlen = passwd_minlen_expected();
    int ev_bad = 0;
    long tmin = passwd_min_days_expected(&ev_bad);
    (void)ev_bad;
    /* deep10 B-P2-5：永不放宽已更严配置——PASS_MAX_DAYS 已 ≤目标、
     * PASS_WARN_AGE 已 ≥目标时不写回基线（旧实现任一子项 FAIL 触发
     * 即无条件写 90/7，把 30/14 放宽）。PASS_MIN_DAYS 为 AK 精确值
     * 语义，不等才写。需写的键先注释全部现存数据行（含行首空白行）
     * 再 FS_SET 追加：FS_SET 只替换首行，重复定义时旧行会留下并
     * 继续生效（末行胜出），否则 fix 不收敛。
     * A-P2-9：login_defs_scope=minlen-only（cp-mint）时三键不写。 */
    if (!ev_is("passwd_policy", "login_defs_scope", "minlen-only")) {
        char *content = NULL;
        long cur_max = -2, cur_min = -2, cur_warn = -2;
        if (eng_read(RP("/etc/login.defs"), &content, NULL) == 0) {
            int cnt = 0, conf = 0;
            char *v;
            v = login_defs_value(content, "PASS_MAX_DAYS", &cnt, &conf);
            if (v) { if (!parse_long_strict(v, &cur_max)) cur_max = -2; free(v); }
            v = login_defs_value(content, "PASS_MIN_DAYS", &cnt, &conf);
            if (v) { if (!parse_long_strict(v, &cur_min)) cur_min = -2; free(v); }
            v = login_defs_value(content, "PASS_WARN_AGE", &cnt, &conf);
            if (v) { if (!parse_long_strict(v, &cur_warn)) cur_warn = -2; free(v); }
            free(content);
        }
        char *login_defs = rp_alloc("/etc/login.defs");
        struct { const char *key; long want; int need; } ld[] = {
            {"PASS_MAX_DAYS", tmax, cur_max == -2 || cur_max <= 0 || cur_max > tmax},
            {"PASS_MIN_DAYS", tmin, cur_min != tmin},
            {"PASS_WARN_AGE", twarn, cur_warn == -2 || cur_warn < twarn},
            {NULL, 0, 0}
        };
        for (int i = 0; ld[i].key; i++) {
            if (!ld[i].need) continue;
            char *pat = str_fmt("^[[:space:]]*%s([[:space:]=]|$)", ld[i].key);
            txn_queue_fs_comment(t, login_defs, pat); free(pat);
            char *line = str_fmt("%s %ld", ld[i].key, ld[i].want);
            txn_queue_fs_set(t, login_defs, ld[i].key, line); free(line);
        }
        free(login_defs);
    }
    /* minlen 只上调不下调：当前生效值（PAM token 优先）已达期望时
     * 不排队任何写入。需修时先注释 conf 全部 minlen 数据行再写，
     * 并剥 PAM 行旧 minlen token 再追加——PAM 弱 token 会覆盖 conf，
     * 只写 conf 不收敛（A-P1-3）。落点按 Key：Mint pam_unix 行、
     * 其余 pam_pwquality 行；锚点 pattern 限定 password 段行首，
     * 注释行/其他段不命中。 */
    long cur_minlen = passwd_current_minlen();
    if (cur_minlen < tlen || !minlen_profile_ok(tlen)) queue_minlen_fix(t, tlen);
    else queue_enforcing_fix(t); /* minlen 靠 pam_unix 达标时 enforcing 仍须修 */
    /* ---- Q5 弱密码口令重置（v3 默认不自动写统一密码） ----
     * 默认（无显式配置）：不排队任何改密动作，scan 文案已提示人工改密。
     * 显式配置才生成每用户唯一强口令：
     *   [linux.password] weak_password_mode = generate-unique，或
     *   历史键 default_new_password 非空（仅作“操作者已显式选择重置”
     *   的信号，其值永不作为口令写入；统一口令已废止）。
     * 口令经 chpasswd（stdin 喂入，sensitive 脱敏）写入，随后 VALIDATE
     * 复核；口令清单写入输出目录 weak-password-resets-<epoch>.txt
     * （不跟随符号链接、0600 直接落盘，审查 P1），路径见 scan 文案。
     * 口令先全部生成、再排队：任一生成失败则直接返回 1，不写任何账户。 */
    struct strvec weak = {0};
    int nweak = weak_password_users(&weak);
    const char *mode = cfg_get("linux.password", "weak_password_mode");
    const char *legacy = cfg_get("linux.password", "default_new_password");
    int gen_unique = (mode && strcmp(mode, "generate-unique") == 0) ||
                     (legacy && *legacy);
    if (nweak > 0 && gen_unique) {
        struct strvec pws = {0};
        int gen_ok = 1;
        for (int i = 0; i < nweak; i++) {
            char pw[32];
            if (gen_weak_password(pw, sizeof(pw)) != 0) { gen_ok = 0; break; }
            sv_push_dup(&pws, pw);
        }
        if (!gen_ok) {
            sv_free(&pws);
            sv_free(&weak);
            return 1;
        }
        /* D4-P2-14：CCS_AUDIT_OUT_DIR 环境钩子已删除——弱口令重置记录含
         * 明文生成口令，不得被环境变量引到配置输出目录之外；一律走
         * [core] output_dir（或 ./ccs-audit-out），与 ensure_out_dir
         * 同口径（调用方 scan 前已建好并校验过该目录）。 */
        const char *odir = cfg_get("core", "output_dir");
        if (!odir || !*odir) odir = "./ccs-audit-out";
        char *recpath = str_fmt("%s/weak-password-resets-%ld.txt", odir, (long)time(NULL));
        struct sbuf rec;
        sb_init(&rec);
        sb_add(&rec, "# ccs-audit 弱密码重置记录（每用户唯一强口令，仅此一份）\n");
        sb_add(&rec, "# 注意：本文件含明文口令，权限 0600，仅限操作者本人读取；用后请妥善保管或删除。\n");
        for (int i = 0; i < nweak; i++) {
            sb_addf(&rec, "%s\t%s\n", weak.v[i], pws.v[i]);
            char *stdin_data = str_fmt("%s:%s\n", weak.v[i], pws.v[i]);
            const char *cargv[] = {"chpasswd", NULL};
            struct txn_step steps[1];
            memset(steps, 0, sizeof(steps));
            steps[0].argv = cargv;
            steps[0].stdin_data = stdin_data;
            steps[0].onfail = ONFAIL_ABORT;
            steps[0].sensitive = 1;
            txn_queue_run_steps(t, steps, 1, 1);
            free(stdin_data);
            /* 用户名里的 ERE 元字符（. + * ? [ ] ( ) { } | ^ $ \）必须转义，否则 "a.b" 会
             * 误匹配 "axb" 用户的 shadow 行，校验形同虚设 */
            struct sbuf esc;
            sb_init(&esc);
            for (const char *c = weak.v[i]; *c; c++) {
                if (strchr(".+*?[](){}|^$\\", *c)) sb_addn(&esc, "\\", 1);
                sb_addn(&esc, c, 1);
            }
            char *pat2 = str_fmt("^%s:[^:]", esc.buf ? esc.buf : "");
            sb_free(&esc);
            char *shadow = rp_alloc("/etc/shadow");
            const char *gargv2[] = {"grep", "-qE", pat2, shadow, NULL};
            struct txn_step vsteps[1];
            memset(vsteps, 0, sizeof(vsteps));
            vsteps[0].argv = gargv2;
            vsteps[0].onfail = ONFAIL_ABORT;
            txn_queue_validate_steps(t, vsteps, 1);
            free(pat2);
            free(shadow);
        }
        /* 记录文件含明文口令：不跟随符号链接（输出目录用户可控，预置
         * 链接会把口令写进任意文件，审查 P1），新建与既有文件一律
         * 0600 落盘——不再先 0644 落盘再 chmod（旧实现有短暂可读窗口）。 */
        txn_queue_fs_write_nofollow_mode(t, recpath, rec.buf ? rec.buf : "", 0600);
        sb_free(&rec);
        sv_free(&pws);
        free(recpath);
    }
    sv_free(&weak);
    return 0;
}

/* ---- users 影子指纹跨次比对（bash chk_users 对齐，2026-11-19 补齐） ----
 * bash 语义：shadow 第 3 字段（lastchg）>= 1000 的条目，取
 * "name:哈希前 16 字符" 逐行排序拼接（每行以 '\n' 结尾），md5 后取
 * 前 16 位十六进制，与输出目录 .shadowfp 的上次指纹比对，不同则
 * 产出 info 明细；比对后把本次指纹写回 .shadowfp（无尾随换行）。
 * info 在 bash 不影响判定 → 映射为 F_PASS 明细（同本文件既有先例）。
 * 口径（用户 2026-11-19 认可）：指纹只落在报告输出目录（解析序：
 * [core] output_dir > ./ccs-audit-out；D4-P2-14 已删除 CCS_AUDIT_OUT_DIR
 * 环境钩子，环境变量不得再把副作用文件引到配置输出目录之外），
 * scan 绝不写系统目录。输出目录不存在（bash [ -d ] 门）或 shadow
 * 不可读时静默跳过；写失败静默（bash 2>/dev/null）。
 * 已知微差：排序用字节序（= LC_ALL=C 的 sort；bash 在其他 locale
 * 下 sort 结果可能不同）；lastchg 字段的 awk strnum 边角（非数字串）
 * 按数值 0 处理。 */
static int cmp_strp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void users_shadow_fingerprint(struct findings *out)
{
    /* D4-P2-14：CCS_AUDIT_OUT_DIR 环境钩子已删除；只走 [core] output_dir
     *（或 ./ccs-audit-out），与 ensure_out_dir 同口径。 */
    const char *dir = cfg_get("core", "output_dir");
    if (!dir || !*dir) dir = "./ccs-audit-out";
    /* 输出目录信任校验（与 main.c ensure_out_dir() 相同口径）：须为目录
     * 且非符号链接、属主为当前用户、非组/他人可写；不满足则整个指纹逻辑
     * 静默跳过（不读不写）。 */
    struct stat dst;
    if (lstat(dir, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != geteuid() ||
        (dst.st_mode & 022)) return;
    char *content = NULL;
    if (eng_read(RP("/etc/shadow"), &content, NULL) != 0) return;
    int nl = 0;
    char **lines = split_lines(content, &nl);
    struct strvec ent = {0};
    for (int i = 0; i < nl; i++) {
        char *l = lines[i];
        char *c1 = strchr(l, ':');
        if (!c1) continue;
        char *c2 = strchr(c1 + 1, ':');
        if (!c2) continue;
        char *end = NULL;
        long lc = strtol(c2 + 1, &end, 10);
        if (end == c2 + 1) lc = 0;
        if (lc < 1000) continue;
        size_t hl = (size_t)(c2 - (c1 + 1));
        if (hl > 16) hl = 16;
        sv_push(&ent, str_fmt("%.*s:%.*s", (int)(c1 - l), l, (int)hl, c1 + 1));
    }
    free_lines(lines, nl);
    free(content);
    if (ent.n > 1) qsort(ent.v, ent.n, sizeof(char *), cmp_strp);
    struct sbuf sb = {0};
    for (size_t i = 0; i < ent.n; i++) { sb_add(&sb, ent.v[i]); sb_add(&sb, "\n"); }
    char hex[33];
    ccs_md5_hex(sb.buf ? sb.buf : "", sb.len, hex);
    sb_free(&sb);
    sv_free(&ent);
    char fp[17];
    memcpy(fp, hex, 16);
    fp[16] = '\0';
    char *fpf = str_fmt("%s/.shadowfp", dir);
    /* .shadowfp 的读与写都不得跟随符号链接：是符号链接则不读不写。 */
    struct stat fst;
    if (lstat(fpf, &fst) == 0 && S_ISLNK(fst.st_mode)) { free(fpf); return; }
    int fd = open(fpf, O_RDONLY | O_NOFOLLOW);
    if (fd >= 0) {
        char oldbuf[64];
        ssize_t on = read(fd, oldbuf, sizeof(oldbuf) - 1);
        close(fd);
        if (on >= 0) {
            oldbuf[on] = '\0';
            size_t onl = strlen(oldbuf);
            while (onl > 0 && oldbuf[onl - 1] == '\n') oldbuf[--onl] = '\0'; /* bash $(cat) 去尾换行 */
            if (strcmp(oldbuf, fp) != 0)
                findings_add(out, F_PASS, "检测到密码/账户影子变更(与上次扫描指纹不同)");
        }
    }
    /* B-P2-1（deep11）：fix/auto --dry-run 预览只比对不写回——
     * 预览刷新指纹会让下次真扫漏报“影子变更”。 */
    if (ccs_dry_run_active()) { free(fpf); return; }
    int wfd = open(fpf, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (wfd >= 0) {
        const char *p = fp;
        size_t left = 16;
        while (left > 0) {
            ssize_t w = write(wfd, p, left);
            if (w <= 0) break;
            p += w;
            left -= (size_t)w;
        }
        (void)fsync(wfd); /* 写失败静默 */
        close(wfd);
    }
    free(fpf);
}

/* ================= 2. users 账户基线 ================= */
static int scan_users(struct findings *out)
{
    users_shadow_fingerprint(out);
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    int uid0_bad = 0;
    for (int i = 0; i < pw.n; i++)
        if (pw.v[i].uid == 0 && strcmp(pw.v[i].name, "root") != 0) {
            findings_add(out, F_FAIL, "UID 0 账户不是 root：%s（隐藏 root，fix 不自动删除，须人工核查后删除）", pw.v[i].name);
            uid0_bad = 1;
        }
    int nexp = 0;
    char **expected = cfg_get_list("linux.accounts", "expected_users", &nexp);
    if (expected && nexp > 0) {
        for (int i = 0; i < pw.n; i++) {
            if (pw.v[i].uid >= 1000 && strcmp(pw.v[i].name, "nobody") != 0 &&
                !cfg_list_has(expected, nexp, pw.v[i].name))
                findings_add(out, F_FAIL, "基线外普通用户：%s（uid=%ld）", pw.v[i].name, pw.v[i].uid);
            /* A-P2-4：UID 1-999 可登录且不在基线内同样 FAIL（evil uid=999） */
            if (pw.v[i].uid >= 1 && pw.v[i].uid < 1000 &&
                is_login_shell(pw.v[i].shell) &&
                !cfg_list_has(expected, nexp, pw.v[i].name))
                findings_add(out, F_FAIL, "基线外系统段可登录用户：%s（uid=%ld，shell=%s）",
                             pw.v[i].name, pw.v[i].uid, pw.v[i].shell);
        }
        for (int i = 0; i < nexp; i++) {
            int found = 0;
            for (int j = 0; j < pw.n; j++) if (strcmp(pw.v[j].name, expected[i]) == 0) found = 1;
            if (!found) findings_add(out, F_FAIL, "期望用户缺失：%s", expected[i]);
        }
    } else {
        int humans = 0;
        for (int i = 0; i < pw.n; i++) if (pw.v[i].uid >= 1000) humans++;
        /* A-S-4：有 FAIL 时 PASS 明细不得写“检查通过”。 */
        if (uid0_bad)
            findings_add(out, F_WARN, "未配置 expected_users 基线（普通用户 %d 个）；UID0 异常见上", humans);
        else
            findings_add(out, F_PASS, "未配置 expected_users 基线，仅 UID0 检查通过（普通用户 %d 个）", humans);
    }
    cfg_free_list(expected, nexp);
    int nstd = 0;
    char **std = cfg_get_list("linux.accounts", "std_sys_users", &nstd);
    if (std) {
        for (int i = 0; i < nstd; i++) {
            int found = 0;
            for (int j = 0; j < pw.n; j++) if (strcmp(pw.v[j].name, std[i]) == 0) found = 1;
            if (!found) findings_add(out, F_WARN, "系统用户缺失：%s", std[i]);
        }
        cfg_free_list(std, nstd);
    }
    pw_free(&pw);
    return 0;
}

static int fix_users(struct txn *t)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 1;
    int nexp = 0;
    char **expected = cfg_get_list("linux.accounts", "expected_users", &nexp);
    int gate_del = cfg_get_bool("linux.accounts", "remove_unexpected_users", 0) &&
                   cfg_get_bool("core", "destructive", 0);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
    #define PUSH_STEP(av) do { \
        if (nsteps == capsteps) { capsteps = capsteps ? capsteps * 2 : 8; \
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step)); } \
        memset(&steps[nsteps], 0, sizeof(struct txn_step)); \
        steps[nsteps].argv = (av); steps[nsteps].onfail = ONFAIL_ABORT; nsteps++; \
    } while (0)
    /* 注意：steps 里 argv 指针指向的数组由调用方在本函数内持有（堆），
     * txn_queue_run_steps 会深拷贝；排队返回后调用方释放自己的 av 数组
     * 与其 xstrdup 的用户名串（av[3]；av[0..2] 是字面量，不释放）。 */
    if (expected) {
        for (int i = 0; i < nexp; i++) {
            int found = 0;
            for (int j = 0; j < pw.n; j++) if (strcmp(pw.v[j].name, expected[i]) == 0) found = 1;
            if (!found) {
                /* D4-P2-17：用户名是数据，置 "--" 之后（数组扩一位）。 */
                const char **av = xmalloc(5 * sizeof(char *));
                av[0] = "useradd"; av[1] = "-m"; av[2] = "--"; av[3] = xstrdup(expected[i]); av[4] = NULL;
                PUSH_STEP((const char **)av);
            }
        }
        if (gate_del) {
            for (int i = 0; i < pw.n; i++) {
                if (pw.v[i].uid >= 1000 && strcmp(pw.v[i].name, "nobody") != 0 &&
                    !cfg_list_has(expected, nexp, pw.v[i].name)) {
                    /* D4-P2-17：用户名是数据，置 "--" 之后（数组扩一位）。 */
                    const char **av = xmalloc(5 * sizeof(char *));
                    av[0] = "userdel"; av[1] = "-r"; av[2] = "--"; av[3] = xstrdup(pw.v[i].name); av[4] = NULL;
                    PUSH_STEP((const char **)av);
                }
            }
        }
    }
    #undef PUSH_STEP
    /* A-P1-8：fix 无动作处理不了的 FAIL（UID0 隐藏 root、删除门
     * 关闭时的基线外用户、系统段可登录账户）不得报成功：无排队
     * 动作时返回 2 跳过并明示；有其他动作时照常排队，复扫仍
     * FAIL 由 main 计失败。 */
    int unfixable = 0;
    for (int i = 0; i < pw.n; i++) {
        if (pw.v[i].uid == 0 && strcmp(pw.v[i].name, "root") != 0) unfixable = 1;
        if (expected && nexp > 0 && !cfg_list_has(expected, nexp, pw.v[i].name)) {
            if (!gate_del && pw.v[i].uid >= 1000 &&
                strcmp(pw.v[i].name, "nobody") != 0) unfixable = 1;
            if (pw.v[i].uid >= 1 && pw.v[i].uid < 1000 &&
                is_login_shell(pw.v[i].shell)) unfixable = 1;
        }
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 1);
    /* txn 已深拷贝每步的 argv 数组与字符串；释放调用方自己的副本
     *（av[3] 是 xstrdup 的用户名，av[0..2] 是字面量，不释放）。 */
    for (int k = 0; k < nsteps; k++) {
        const char **av = steps[k].argv;
        free((void *)av[3]);
        free((void *)av);
    }
    free(steps);
    cfg_free_list(expected, nexp);
    pw_free(&pw);
    if (nsteps == 0 && unfixable) {
        ccs_fix_skip_reason_set("users 存在 fix 不自动处理的问题（UID0 隐藏 root/删除门未开的基线外用户/系统段可登录账户），须人工处理，auto 不会收敛");
        return 2;
    }
    return nsteps ? 0 : 2;
}

/* ================= 3. pam_lockout PAM 登录锁定 =================
 * deep10 B-P0-1 + A-P1-1；deep11 E-P0-1/E-P1-1/E-P1-2/E-P2-5；
 * deep12 统一语义模型（C-P0-1/C-P1-1..3/C-P1-6/C-P2-1..4、
 * A-P1-1/A-P1-2/A-P1-4）：
 * - 逻辑行：续行拼接后解析/重建，fix 绝不留孤儿行（C-P0-1）。
 * - 返回码求值：bracket 具体码优先于 default，模块按实际返回码
 *   集合模拟四场景（正确/错误/锁定/未知用户），auth_err=/ignore=
 *   类绕过判 FAIL（C-P1-1）。
 * - include/@include 展开为未知个模块：落在 preauth 前或
 *   unix..authsucc 区间判不可判定 FAIL，fix 收敛相邻布局；
 *   substack 只占 1 个跳行名额（C-P1-2）。
 * - preauth 前 sufficient/done/jump/reset 未知模块可绕过锁定，
 *   判 FAIL；类型/控制大小写不敏感（C-P1-3）。
 * - AK 布局（authsucc 在 permit 后 required、unix success 跳过
 *   authfail+deny 落 permit 后顺序执行 authsucc）语义成立，
 *   不再要求落点恰为 authsucc（A-P1-1）。
 * - 生效参数求值：行内 > faillock.conf（conf= 指向）> 默认；
 *   deny 域/EV 比值、unlock_time、dir/conf 一致性（C-P1-6/
 *   A-P1-2）。动作 token 任意位置、冲突动作明示（C-P2-1）；
 *   重复 success= 末值胜（C-P2-2）；模块数动态扩容（C-P2-3）；
 *   account 段纳入判定（C-P2-4）；profile 同步（A-P1-4）。
 * - fix：语义成立逐字节不动；否则整段收敛重写（preauth 置于
 *   auth 栈首、authfail/authsucc 与 unix 相邻、unix 控制字段
 *   消毒、参数保留 dir/conf/silent 等），并同步 account 段、
 *   faillock.conf 与 pam-auth-update profile。 */
static const char *pam_auth_path(char *buf, size_t n)
{
    if (eng_is_regular_file(RP("/etc/pam.d/common-auth"))) { snprintf(buf, n, "%s", RP("/etc/pam.d/common-auth")); return buf; }
    if (eng_is_regular_file(RP("/etc/pam.d/system-auth"))) { snprintf(buf, n, "%s", RP("/etc/pam.d/system-auth")); return buf; }
    return NULL;
}

struct pam_entry {
    int line_idx;
    int mod_idx;         /* auth 模块序号；include 为下一模块序号 */
    int kind;            /* 0 模块 1 include/@include 2 substack */
    char control[256];
    char module[256];    /* basename */
    int faillock_action; /* 0 preauth 1 authfail 2 authsucc -1 非 faillock -2 冲突 */
};
struct faillock_layout {
    int idx[3];
    int mod_idx[3];
    int count[3];
    int deny_ok[3];      /* deny= token 存在 */
    int unlock_ok[3];
    int deny_invalid[3];
    int unlock_invalid[3];
    long deny_val[3];
    long unlock_val[3];
    char dir_val[3][256];
    char conf_val[3][256];
    char control[3][256];
    int unix_idx;
    int unix_mod;
    long unix_success;
    char unix_control[256];
    int deny_mod;
    int permit_mod;
    int n_modules;
    int conflict;        /* 同行多个 faillock 动作 token */
    int conflict_idx;
    int orphan;          /* 无法解析的数据行（libpam 整栈拒绝） */
    struct pam_entry *ents;
    int n_ents;
    int cap_ents;
};
static const char *const FAILLOCK_ACTIONS[3] = {"preauth", "authfail", "authsucc"};

/* faillock 动作 token 任意位置（C-P2-1：deny=5 authfail 合法）；
 * 多个不同动作同行返回 -2 冲突；无动作默认 preauth。 */
static int faillock_action_of(const struct pam_line *pl)
{
    if (!pam_module_is(pl, "pam_faillock.so")) return -1;
    int found = -1;
    for (int k = 0; k < 3; k++) {
        if (!pam_arg_token(pl, FAILLOCK_ACTIONS[k])) continue;
        if (found >= 0 && found != k) return -2;
        found = k;
    }
    return found >= 0 ? found : 0;
}

static void faillock_parse(const char *content, struct faillock_layout *fl)
{
    memset(fl, 0, sizeof(*fl));
    fl->idx[0] = fl->idx[1] = fl->idx[2] = -1;
    fl->mod_idx[0] = fl->mod_idx[1] = fl->mod_idx[2] = -1;
    fl->deny_val[0] = fl->deny_val[1] = fl->deny_val[2] = -1;
    fl->unlock_val[0] = fl->unlock_val[1] = fl->unlock_val[2] = -1;
    fl->unix_idx = fl->unix_mod = fl->deny_mod = fl->permit_mod = -1;
    fl->unix_success = -1;
    fl->conflict_idx = -1;
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    int mod = 0;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') continue;
        int is_include = 0;
        char inc_target[256] = "";
        if (strncmp(p, "@include", 8) == 0 &&
            (p[8] == ' ' || p[8] == '\t')) {
            is_include = 1;
            sscanf(p + 8, "%255s", inc_target);
        }
        struct pam_line pl;
        if (!is_include && !pam_parse_line(lines[i], &pl)) {
            fl->orphan = 1; /* libpam 对无法解析行整栈拒绝 */
            continue;
        }
        if (!is_include && strcmp(pl.type, "auth") != 0 &&
            strcmp(pl.type, "account") != 0 &&
            strcmp(pl.type, "password") != 0 &&
            strcmp(pl.type, "session") != 0) {
            /* 孤儿续段如 "authfail deny=5 ..." 会被解析成 type=authfail
             * 的伪行，libpam 整栈拒绝（C-P0-1）。 */
            fl->orphan = 1;
            continue;
        }
        if (!is_include && strcmp(pl.type, "auth") != 0) continue;
        int kind = 0;
        const char *module = inc_target;
        const char *control = "include";
        if (!is_include) {
            module = pl.module;
            control = pl.control;
            if (strcmp(pl.control, "include") == 0) kind = 1;
            else if (strcmp(pl.control, "substack") == 0) kind = 2;
        } else kind = 1;
        if (fl->n_ents >= fl->cap_ents) {
            fl->cap_ents = fl->cap_ents ? fl->cap_ents * 2 : 64;
            fl->ents = xrealloc(fl->ents,
                                (size_t)fl->cap_ents * sizeof(struct pam_entry));
        }
        struct pam_entry *e = &fl->ents[fl->n_ents++];
        e->line_idx = i;
        e->mod_idx = mod;
        e->kind = kind;
        snprintf(e->control, sizeof(e->control), "%s", control);
        const char *base = strrchr(module, '/');
        snprintf(e->module, sizeof(e->module), "%s", base ? base + 1 : module);
        e->faillock_action = is_include ? -1 : faillock_action_of(&pl);
        if (kind == 1) continue; /* include 展开未知个模块，不计数 */
        int act = e->faillock_action;
        if (act == -2) {
            fl->conflict++;
            if (fl->conflict_idx < 0) fl->conflict_idx = i;
        } else if (act >= 0) {
            fl->count[act]++;
            if (fl->idx[act] < 0) {
                fl->idx[act] = i;
                fl->mod_idx[act] = mod;
                fl->deny_ok[act] = pam_arg_present(&pl, "deny");
                fl->unlock_ok[act] = pam_arg_present(&pl, "unlock_time");
                long dv;
                if (pam_arg_long(&pl, "deny", &dv)) fl->deny_val[act] = dv;
                else if (fl->deny_ok[act]) fl->deny_invalid[act] = 1;
                if (pam_arg_long(&pl, "unlock_time", &dv)) fl->unlock_val[act] = dv;
                else if (fl->unlock_ok[act]) fl->unlock_invalid[act] = 1;
                pam_arg_value(&pl, "dir", fl->dir_val[act],
                              sizeof(fl->dir_val[act]));
                pam_arg_value(&pl, "conf", fl->conf_val[act],
                              sizeof(fl->conf_val[act]));
                snprintf(fl->control[act], sizeof(fl->control[act]), "%s",
                         pl.control);
            }
        } else if (pam_module_is(&pl, "pam_unix.so")) {
            if (fl->unix_idx < 0) {
                fl->unix_idx = i;
                fl->unix_mod = mod;
                fl->unix_success = pam_control_success(&pl);
                snprintf(fl->unix_control, sizeof(fl->unix_control), "%s",
                         pl.control);
            }
        } else if (pam_module_is(&pl, "pam_deny.so")) {
            if (fl->deny_mod < 0) fl->deny_mod = mod;
        } else if (pam_module_is(&pl, "pam_permit.so")) {
            if (fl->permit_mod < 0) fl->permit_mod = mod;
        }
        mod++;
    }
    fl->n_modules = mod;
    ccs_pam_free_lines(lines, n);
}
static void faillock_layout_free(struct faillock_layout *fl)
{
    free(fl->ents);
    fl->ents = NULL;
    fl->n_ents = fl->cap_ents = 0;
}

/* faillock.conf 取值（末行胜）：deny/unlock_time/dir。文件不存在
 * 返回 -1；键缺失对应 *_set=0。conf_path 为绝对路径或相对名
 * （相对按 /etc/security/ 解析）。 */
struct faillock_conf {
    int present;
    int deny_set, unlock_set, dir_set;
    long deny, unlock;
    char dir[256];
};
static int faillock_conf_read(const char *conf_path, struct faillock_conf *fc)
{
    memset(fc, 0, sizeof(*fc));
    char *path;
    if (conf_path[0] == '/') path = rp_alloc(conf_path);
    else {
        char *abs = str_fmt("/etc/security/%s", conf_path);
        path = rp_alloc(abs);
        free(abs);
    }
    char *content = NULL;
    int rc = eng_read(path, &content, NULL);
    free(path);
    if (rc != 0) return -1;
    fc->present = 1;
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') continue;
        char key[64], val[256];
        /* key = value / key=value / key value */
        const char *e = p;
        while (*e && *e != ' ' && *e != '\t' && *e != '=') e++;
        if (e == p || (size_t)(e - p) >= sizeof(key)) continue;
        memcpy(key, p, (size_t)(e - p));
        key[e - p] = '\0';
        while (*e == ' ' || *e == '\t' || *e == '=') e++;
        if (!*e) continue;
        if (sscanf(e, "%255s", val) != 1) continue;
        long v;
        if (strcmp(key, "deny") == 0 && parse_long_strict(val, &v)) {
            fc->deny_set = 1; fc->deny = v;
        } else if (strcmp(key, "unlock_time") == 0 &&
                   parse_long_strict(val, &v)) {
            fc->unlock_set = 1; fc->unlock = v;
        } else if (strcmp(key, "dir") == 0) {
            fc->dir_set = 1;
            snprintf(fc->dir, sizeof(fc->dir), "%s", val);
        }
    }
    free_lines(lines, n);
    free(content);
    return 0;
}
static void faillock_dir_normalize(char *dir)
{
    if (strncmp(dir, "/var/run/", 9) == 0) memmove(dir, dir + 4, strlen(dir) - 3);
    size_t len = strlen(dir);
    while (len > 1 && dir[len - 1] == '/') dir[--len] = '\0';
}
struct faillock_params {
    long deny[3];
    long unlock[3];
    char dir[3][256];
    int bad;
    char why[320];
};
/* 生效参数求值（C-P1-6/A-P1-2）：行内 > conf（conf= 或默认
 * /etc/security/faillock.conf）> 内置默认 deny=3/unlock=600。
 * ev_deny[i]/ev_unlock[i] 为 EV 行期望值（-1 无）。 */
static void faillock_params_eval(const struct faillock_layout *fl,
                                 const long ev_deny[3],
                                 const long ev_unlock[3],
                                 struct faillock_params *pp)
{
    memset(pp, 0, sizeof(*pp));
    long cfg_deny = cfg_get_int("linux.password", "lockout_attempts", 5);
    if (cfg_deny <= 0) cfg_deny = 5;
    char first_dir[256] = "";
    char first_conf[256] = "";
    for (int i = 0; i < 3; i++) {
        pp->deny[i] = 3;
        pp->unlock[i] = 600;
        snprintf(pp->dir[i], sizeof(pp->dir[i]), "/var/run/faillock");
        if (fl->idx[i] < 0) continue;
        const char *conf_path = fl->conf_val[i][0] ? fl->conf_val[i]
                                                   : "/etc/security/faillock.conf";
        struct faillock_conf fc;
        int conf_rc = faillock_conf_read(conf_path, &fc);
        if (fl->conf_val[i][0] && conf_rc != 0 && !pp->bad) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s conf=%s 不可读，生效参数不可判定",
                     FAILLOCK_ACTIONS[i], conf_path);
        }
        if (conf_rc == 0) {
            if (fc.deny_set) pp->deny[i] = fc.deny;
            if (fc.unlock_set) pp->unlock[i] = fc.unlock;
            if (fc.dir_set) snprintf(pp->dir[i], sizeof(pp->dir[i]), "%s", fc.dir);
        }
        int deny_explicit = fl->deny_ok[i] || (conf_rc == 0 && fc.deny_set);
        int unlock_explicit = fl->unlock_ok[i] ||
                              (conf_rc == 0 && fc.unlock_set);
        if (fl->deny_ok[i] && !fl->deny_invalid[i]) pp->deny[i] = fl->deny_val[i];
        if (fl->unlock_ok[i] && !fl->unlock_invalid[i])
            pp->unlock[i] = fl->unlock_val[i];
        if (fl->dir_val[i][0])
            snprintf(pp->dir[i], sizeof(pp->dir[i]), "%s", fl->dir_val[i]);
        faillock_dir_normalize(pp->dir[i]);
        if (pp->bad) continue;
        long max_deny = ev_deny[i] > 0 ? ev_deny[i] : cfg_deny;
        if (fl->deny_invalid[i] || fl->unlock_invalid[i]) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 行 deny/unlock_time 不是有效整数",
                     FAILLOCK_ACTIONS[i]);
        } else if (pp->deny[i] <= 0) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 生效 deny=%ld（%s），锁定被禁用",
                     FAILLOCK_ACTIONS[i], pp->deny[i],
                     fl->deny_ok[i] ? "行内参数" : "faillock.conf");
        } else if (deny_explicit && pp->deny[i] > max_deny) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 生效 deny=%ld 大于期望 %ld，锁定过弱",
                     FAILLOCK_ACTIONS[i], pp->deny[i], max_deny);
        } else if (pp->unlock[i] < 0 ||
                   (unlock_explicit && pp->unlock[i] > 0 &&
                    ev_unlock[i] > 0 && pp->unlock[i] < ev_unlock[i])) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 生效 unlock_time=%ld 小于期望 %ld，锁定过弱",
                     FAILLOCK_ACTIONS[i], pp->unlock[i],
                     ev_unlock[i] > 0 ? ev_unlock[i] : 0);
        }
        if (!first_dir[0]) {
            snprintf(first_dir, sizeof(first_dir), "%s", pp->dir[i]);
            snprintf(first_conf, sizeof(first_conf), "%s", conf_path);
        } else if (!pp->bad && strcmp(first_dir, pp->dir[i]) != 0) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock 三行 dir 不一致（%s 与 %s），计数与检查不在同一 tally，永不锁定",
                     first_dir, pp->dir[i]);
        } else if (!pp->bad && strcmp(first_conf, conf_path) != 0) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock 三行 conf 不一致（%s 与 %s），生效参数漂移",
                     first_conf, conf_path);
        }
    }
}

/* account 段判定（C-P2-4）。 */
struct faillock_account {
    int count;
    int bad;
    char why[512];
};
static void faillock_account_eval(const char *content,
                                  struct faillock_account *ac)
{
    memset(ac, 0, sizeof(*ac));
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    int mod = 0, faillock_mod = -1;
    char faillock_control[256] = "";
    /* 先定位 faillock account 行 */
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "@include", 8) == 0) continue;
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "account") != 0) continue;
        if (pam_module_is(&pl, "pam_faillock.so")) {
            ac->count++;
            if (faillock_mod < 0) {
                faillock_mod = mod;
                snprintf(faillock_control, sizeof(faillock_control), "%s",
                         pl.control);
            }
        }
        mod++;
    }
    if (ac->count == 0) {
        ac->bad = 1;
        snprintf(ac->why, sizeof(ac->why),
                 "account 段缺失 pam_faillock 行（锁定账户 account 阶段不拦截）");
        ccs_pam_free_lines(lines, n);
        return;
    }
    if (ac->count > 1) {
        ac->bad = 1;
        snprintf(ac->why, sizeof(ac->why), "account 段 pam_faillock 行重复 %d 次",
                 ac->count);
        ccs_pam_free_lines(lines, n);
        return;
    }
    long jump = 0;
    int on_fail = pam_control_action_rc(faillock_control, PAM_RC_AUTH_ERR, &jump);
    int on_ok = pam_control_action_rc(faillock_control, PAM_RC_SUCCESS, &jump);
    if (!((on_fail == PAM_ACT_BAD || on_fail == PAM_ACT_DIE) &&
          (on_ok == PAM_ACT_OK || on_ok == PAM_ACT_IGNORE))) {
        ac->bad = 1;
        snprintf(ac->why, sizeof(ac->why),
                 "account 段 pam_faillock 控制字段 %s 无效（须 required/requisite 类）",
                 faillock_control);
        ccs_pam_free_lines(lines, n);
        return;
    }
    /* faillock 之前的终止/跳行/include 使其永不执行 */
    mod = 0;
    for (int i = 0; i < n && !ac->bad; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "@include", 8) == 0 &&
            (p[8] == ' ' || p[8] == '\t')) {
            if (mod <= faillock_mod) {
                ac->bad = 1;
                snprintf(ac->why, sizeof(ac->why),
                         "account 段 @include 在 pam_faillock 之前，faillock 可能永不执行");
            }
            continue;
        }
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "account") != 0) continue;
        int cur = mod++;
        if (cur >= faillock_mod) break;
        if (strcmp(pl.control, "include") == 0) {
            ac->bad = 1;
            snprintf(ac->why, sizeof(ac->why),
                     "account 段 include 在 pam_faillock 之前，faillock 可能永不执行");
            break;
        }
        long j = 0;
        int act = pam_control_action_rc(pl.control, PAM_RC_SUCCESS, &j);
        if (act == PAM_ACT_DONE ||
            (act == PAM_ACT_JUMP && cur + 1 + (int)j > faillock_mod) ||
            pam_control_has_reset(pl.control)) {
            ac->bad = 1;
            snprintf(ac->why, sizeof(ac->why),
                     "account 段 %s 在 pam_faillock 之前终止/跳行，faillock 永不执行",
                     pl.module);
        }
    }
    ccs_pam_free_lines(lines, n);
}

struct pam_sim {
    int ok;
    int n_preauth, n_authfail, n_authsucc;
};
/* 四场景模拟：pw_ok=1 正确、0 错误、locked=1 锁定+正确、
 * unknown=1 未知用户。模块返回码按集合建模（见 pam_control）。 */
static struct pam_sim pam_simulate(const struct faillock_layout *fl,
                                   int pw_ok, int locked, int unknown)
{
    struct pam_sim sim;
    memset(&sim, 0, sizeof(sim));
    int fail_rec = 0, ok_rec = 0;
    for (int i = 0; i < fl->n_ents; i++) {
        const struct pam_entry *e = &fl->ents[i];
        if (e->kind == 1) continue; /* include：布局判定另行拦截 */
        int rc;
        if (e->faillock_action == 0) {
            sim.n_preauth++;
            rc = locked ? PAM_RC_AUTH_ERR : PAM_RC_SUCCESS;
        } else if (e->faillock_action == 1) {
            sim.n_authfail++;
            rc = PAM_RC_IGNORE;
        } else if (e->faillock_action == 2) {
            sim.n_authsucc++;
            rc = PAM_RC_SUCCESS;
        } else if (strcmp(e->module, "pam_unix.so") == 0) {
            rc = unknown ? PAM_RC_USER_UNKNOWN
                 : pw_ok ? PAM_RC_SUCCESS : PAM_RC_AUTH_ERR;
        } else if (strcmp(e->module, "pam_deny.so") == 0) {
            rc = PAM_RC_PERM_DENIED;
        } else if (strcmp(e->module, "pam_permit.so") == 0 ||
                   strcmp(e->module, "pam_env.so") == 0) {
            rc = PAM_RC_SUCCESS;
        } else continue; /* 未知模块中性（占模块序号；绕过类由布局规则拦截） */
        long jump = 0;
        int act = pam_control_action_rc(e->control, rc, &jump);
        switch (act) {
        case PAM_ACT_IGNORE: break;
        case PAM_ACT_BAD: fail_rec = 1; break;
        case PAM_ACT_DIE: sim.ok = 0; return sim;
        case PAM_ACT_OK: ok_rec = 1; break;
        case PAM_ACT_DONE:
            if (!fail_rec) { sim.ok = 1; return sim; }
            ok_rec = 1;
            break;
        case PAM_ACT_RESET: fail_rec = 0; ok_rec = 0; break;
        case PAM_ACT_JUMP: {
            /* 跳过接下来 jump 个模块（include 标记不计数） */
            long remain = jump;
            while (remain > 0 && i + 1 < fl->n_ents) {
                i++;
                if (fl->ents[i].kind != 1) remain--;
            }
            break;
        }
        }
    }
    sim.ok = (!fail_rec && ok_rec) ? 1 : 0;
    return sim;
}

/* 控制字段语义类判定（返回码集合口径，C-P1-1）。 */
static int faillock_control_ok(const struct faillock_layout *fl, int act)
{
    const char *c = fl->control[act];
    long jump = 0;
    if (act == 0) {
        /* preauth：锁定 AUTH_ERR 须阻断，SUCCESS 须继续（不得
         * done/jump 在密码校验前终止或跳过 unix），IGNORE 不得
         * done/jump 绕过。 */
        int on_ok = pam_control_action_rc(c, PAM_RC_SUCCESS, &jump);
        int on_err = pam_control_action_rc(c, PAM_RC_AUTH_ERR, &jump);
        int on_ign = pam_control_action_rc(c, PAM_RC_IGNORE, &jump);
        return (on_ok == PAM_ACT_OK || on_ok == PAM_ACT_IGNORE) &&
               (on_err == PAM_ACT_DIE || on_err == PAM_ACT_BAD) &&
               on_ign != PAM_ACT_DONE && on_ign != PAM_ACT_JUMP;
    }
    if (act == 1) {
        /* authfail：到达即失败终止，IGNORE 与 AUTH_ERR 两返回码
         * 都须 die（ignore=ignore 会让 authsucc 清计数）。 */
        return pam_control_action_rc(c, PAM_RC_IGNORE, &jump) == PAM_ACT_DIE &&
               pam_control_action_rc(c, PAM_RC_AUTH_ERR, &jump) == PAM_ACT_DIE;
    }
    /* authsucc：SUCCESS 须 done 类或位于 pam_deny 之后 required
     * 类（AK Additional 形态）；非 SUCCESS 不得 done/jump。 */
    int on_ok = pam_control_action_rc(c, PAM_RC_SUCCESS, &jump);
    int on_ign = pam_control_action_rc(c, PAM_RC_IGNORE, &jump);
    int on_err = pam_control_action_rc(c, PAM_RC_AUTH_ERR, &jump);
    if (on_ign == PAM_ACT_DONE || on_ign == PAM_ACT_JUMP ||
        on_err == PAM_ACT_DONE || on_err == PAM_ACT_JUMP)
        return 0;
    if (on_ok == PAM_ACT_DONE) return 1;
    if (on_ok == PAM_ACT_OK &&
        (fl->deny_mod < 0 || fl->mod_idx[2] > fl->deny_mod)) return 1;
    return 0;
}

/* 布局是否语义成立（scan FAIL 口径与 fix 是否重写共用；参数/
 * account/profile 另行判定）。返回 1 成立，0 不成立填 *why。 */
static int faillock_layout_ok(const struct faillock_layout *fl,
                              const int want[3], int want_authsucc,
                              const char **why)
{
    static const char *const missing_why[3] = {
        "缺失 faillock preauth 行", "缺失 faillock authfail 行",
        "缺失 faillock authsucc 行"
    };
    if (fl->orphan) {
        *why = "存在无法解析的 PAM 行（libpam 整栈拒绝，续行残段/孤儿行）";
        return 0;
    }
    if (fl->conflict) {
        *why = "faillock 同行多个动作 token（preauth/authfail/authsucc 冲突）";
        return 0;
    }
    for (int i = 0; i < 3; i++) {
        if (want[i] && fl->idx[i] < 0) { *why = missing_why[i]; return 0; }
        if (fl->count[i] > 1) { *why = "faillock 动作行重复"; return 0; }
    }
    if (fl->unix_idx < 0) { *why = "未找到 pam_unix.so 行"; return 0; }
    if (fl->idx[0] >= 0 && fl->mod_idx[0] > fl->unix_mod) {
        *why = "preauth 顺序错误（在 pam_unix 之后）";
        return 0;
    }
    if (fl->idx[1] >= 0 && fl->mod_idx[1] < fl->unix_mod) {
        *why = "authfail 顺序错误（在 pam_unix 之前）";
        return 0;
    }
    if (fl->idx[2] >= 0 && fl->mod_idx[2] < fl->unix_mod) {
        *why = "authsucc 顺序错误（在 pam_unix 之前）";
        return 0;
    }
    if (fl->idx[1] >= 0 && fl->idx[2] >= 0 &&
        fl->mod_idx[2] < fl->mod_idx[1]) {
        *why = "authsucc 顺序错误（在 authfail 之前）";
        return 0;
    }
    /* include/@include 位置（C-P1-2）与绕过类行（C-P1-3） */
    int succ_mod = fl->mod_idx[2] >= 0 ? fl->mod_idx[2]
                   : fl->permit_mod >= 0 ? fl->permit_mod : fl->n_modules;
    for (int i = 0; i < fl->n_ents; i++) {
        const struct pam_entry *e = &fl->ents[i];
        if (e->kind == 1) {
            if ((fl->mod_idx[0] >= 0 && e->mod_idx <= fl->mod_idx[0]) ||
                (e->mod_idx > fl->unix_mod && e->mod_idx <= succ_mod)) {
                *why = "include/@include 展开为未知个模块，跳行落点不可判定";
                return 0;
            }
            continue;
        }
        if (e->faillock_action >= 0) continue;
        int known_neutral = strcmp(e->module, "pam_rootok.so") == 0;
        long jump = 0;
        int terminates = pam_control_terminates_on_success(e->control, &jump);
        if (fl->mod_idx[0] >= 0 && e->mod_idx < fl->mod_idx[0] &&
            !known_neutral &&
            (terminates || pam_control_has_reset(e->control))) {
            *why = "preauth 之前存在 sufficient/done/jump/reset 行，可绕过锁定检查";
            return 0;
        }
        if (e->mod_idx < succ_mod && pam_control_has_reset(e->control)) {
            *why = "authsucc 之前存在 reset 控制行，可清除失败记录绕过锁定";
            return 0;
        }
        if (fl->mod_idx[1] >= 0 && fl->mod_idx[2] >= 0 &&
            e->mod_idx > fl->mod_idx[1] && e->mod_idx < fl->mod_idx[2] &&
            terminates && strcmp(e->module, "pam_permit.so") != 0 &&
            strcmp(e->module, "pam_deny.so") != 0) {
            *why = "authfail 与 authsucc 之间存在 sufficient/done 行，authsucc 可能被跳过";
            return 0;
        }
    }
    for (int i = 0; i < 3; i++) {
        if (fl->idx[i] < 0) continue;
        if (!faillock_control_ok(fl, i)) {
            *why = i == 0 ? "preauth 控制字段错误（锁定可被绕过）"
                 : i == 1 ? "authfail 控制字段错误（须 default=die 类，ignore/auth_err 均须 die）"
                          : "authsucc 控制字段错误（required 在 pam_deny 前锁死）";
            return 0;
        }
    }
    /* pam_unix 跳行落点：落 authfail/pam_deny 或跳过 authsucc 为
     * 错误；落 permit/sss 后顺序执行 authsucc 的 AK 形态成立
     * （A-P1-1），由下方四场景求值最终裁定。 */
    if (fl->idx[1] >= 0 && fl->unix_success >= 0) {
        long landing = (long)fl->unix_mod + 1 + fl->unix_success;
        if (landing == fl->mod_idx[1] || landing == fl->deny_mod ||
            (want_authsucc && fl->mod_idx[2] >= 0 && landing > fl->mod_idx[2]) ||
            landing > fl->n_modules) {
            *why = "pam_unix success 跳行落点错误";
            return 0;
        }
    }
    /* 四场景求值 */
    struct pam_sim a = pam_simulate(fl, 1, 0, 0);
    struct pam_sim b = pam_simulate(fl, 0, 0, 0);
    struct pam_sim c = pam_simulate(fl, 1, 1, 0);
    struct pam_sim d = pam_simulate(fl, 0, 0, 1);
    if (!a.ok) { *why = "正确密码认证失败（可能落 pam_deny 锁死）"; return 0; }
    if (a.n_authfail != 0) {
        *why = "正确密码路径 authfail 被执行（失败计数误增）";
        return 0;
    }
    if (b.ok) { *why = "错误密码认证成功"; return 0; }
    if (fl->idx[1] >= 0 && b.n_authfail != 1) {
        *why = "错误密码路径 authfail 未恰执行一次（计数不增或重复）";
        return 0;
    }
    if (b.n_authsucc != 0) {
        *why = "错误密码路径 authsucc 被执行（重置失败计数）";
        return 0;
    }
    if (want_authsucc && a.n_authsucc != 1) {
        *why = "正确密码路径 authsucc 未执行（失败计数不重置）";
        return 0;
    }
    if (fl->idx[0] >= 0 && (a.n_preauth < 1 || c.n_preauth < 1)) {
        *why = "preauth 未执行（被跳行跳过，锁定检查被绕过）";
        return 0;
    }
    if (fl->idx[0] >= 0 && c.ok) {
        *why = "账户锁定时正确密码仍认证成功（锁定被绕过）";
        return 0;
    }
    if (d.ok) { *why = "未知用户认证成功"; return 0; }
    if (fl->idx[1] >= 0 && d.n_authfail != 1) {
        *why = "未知用户路径 authfail 未恰执行一次";
        return 0;
    }
    return 1;
}

static int scan_pam_lockout(struct findings *out)
{
    char path[PATH_MAX];
    if (!pam_auth_path(path, sizeof(path))) {
        findings_add(out, F_UNSUPPORTED, "未找到 /etc/pam.d/common-auth 或 system-auth");
        return 0;
    }
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 %s", path);
        return 0;
    }
    static const char *const ev_keys[3] = {
        "faillock_preauth", "faillock_authfail", "faillock_authsucc"
    };
    const char *evval[3] = {NULL, NULL, NULL};
    long ev_deny[3] = {-1, -1, -1};
    long ev_unlock[3] = {-1, -1, -1};
    int any_ev = 0;
    for (int i = 0; i < 3; i++) {
        evval[i] = profile_expected_value("pam_lockout", ev_keys[i]);
        if (evval[i] && *evval[i]) {
            any_ev = 1;
            struct pam_line evpl;
            if (pam_parse_line(evval[i], &evpl)) {
                pam_arg_long(&evpl, "deny", &ev_deny[i]);
                pam_arg_long(&evpl, "unlock_time", &ev_unlock[i]);
            }
        }
    }
    struct faillock_layout fl;
    faillock_parse(content, &fl);
    int any_faillock = fl.count[0] + fl.count[1] + fl.count[2] > 0 ||
                       fl.conflict > 0;
    if (!any_ev && !any_faillock) {
        int tally = 0;
        int n = 0;
        char **lines = ccs_pam_logical_lines(content, &n);
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            if (pam_parse_line(lines[i], &pl) && strcmp(pl.type, "auth") == 0 &&
                pam_module_is(&pl, "pam_tally2.so")) tally = 1;
        }
        ccs_pam_free_lines(lines, n);
        if (tally) findings_add(out, F_WARN, "%s 使用旧 pam_tally2（建议迁移 pam_faillock）", path);
        else findings_add(out, F_FAIL, "%s 未配置登录失败锁定（pam_faillock 缺失）", path);
        faillock_layout_free(&fl);
        free(content);
        return 0;
    }
    int want[3];
    for (int i = 0; i < 3; i++)
        want[i] = any_ev ? (evval[i] && *evval[i]) : (i < 2);
    int want_authsucc = want[2] || fl.idx[2] >= 0;
    struct faillock_params pp;
    faillock_params_eval(&fl, ev_deny, ev_unlock, &pp);
    for (int i = 0; i < 3; i++) {
        if (!want[i] && fl.idx[i] < 0) continue;
        if (fl.idx[i] < 0) {
            findings_add(out, F_FAIL, "%s 缺失期望行 %s（faillock %s 动作行）",
                         path, ev_keys[i], FAILLOCK_ACTIONS[i]);
            continue;
        }
        const char *order_err = NULL;
        if (fl.unix_idx < 0) order_err = "未找到 pam_unix.so 行，无法判定顺序";
        else if (i == 0 && fl.mod_idx[0] > fl.unix_mod) order_err = "preauth 行在 pam_unix.so 之后（须在其前）";
        else if (i == 1 && fl.mod_idx[1] < fl.unix_mod) order_err = "authfail 行在 pam_unix.so 之前（须在其后）";
        else if (i == 2 && fl.mod_idx[2] < fl.unix_mod) order_err = "authsucc 行在 pam_unix.so 之前（须在其后）";
        else if (i == 2 && fl.idx[1] >= 0 && fl.mod_idx[2] < fl.mod_idx[1]) order_err = "authsucc 行在 authfail 行之前（须在其后）";
        if (order_err) {
            findings_add(out, F_FAIL, "%s faillock_%s 顺序错误：%s",
                         path, FAILLOCK_ACTIONS[i], order_err);
            continue;
        }
        if (fl.count[i] > 1)
            findings_add(out, F_FAIL,
                         "%s faillock %s 行重复出现 %d 次（重复行使锁定计数/语义漂移，fix 将去重）",
                         path, FAILLOCK_ACTIONS[i], fl.count[i]);
        if (!faillock_control_ok(&fl, i))
            findings_add(out, F_FAIL,
                         "%s faillock %s 控制字段错误：%s（%s）",
                         path, FAILLOCK_ACTIONS[i], fl.control[i],
                         i == 0 ? "preauth 须 required/requisite 类，sufficient/auth_err=ignore 可绕过锁定"
                         : i == 1 ? "authfail 须 [default=die] 类，否则 authsucc 在错误密码路径重置计数"
                                  : "authsucc 须 sufficient 类，required 在 pam_deny 前使正确密码落 pam_deny 锁死");
        else if (fl.count[i] == 1)
            findings_add(out, F_PASS, "%s 含 faillock %s 行（语义判定，AK/EV 形态均认）",
                         path, FAILLOCK_ACTIONS[i]);
        if (any_ev && evval[i]) {
            if (ev_deny[i] > 0 && !fl.deny_ok[i])
                findings_add(out, F_WARN, "%s faillock %s 行未设 deny=（使用 pam_faillock 默认值；Answer Key 形态即如此）",
                             path, FAILLOCK_ACTIONS[i]);
            if (ev_unlock[i] > 0 && !fl.unlock_ok[i])
                findings_add(out, F_WARN, "%s faillock %s 行未设 unlock_time=（使用 pam_faillock 默认值）",
                             path, FAILLOCK_ACTIONS[i]);
        }
    }
    if (pp.bad)
        findings_add(out, F_FAIL, "%s %s（fix 将修正行内参数/faillock.conf）",
                     path, pp.why);
    if (fl.unix_idx >= 0 && fl.idx[1] >= 0) {
        if (fl.unix_success < 0 && !want_authsucc &&
            pam_control_is(fl.unix_control, "sufficient")) {
            /* RHEL 形态 sufficient unix + 无 authsucc：由求值判定 */
        } else if (fl.unix_success < 0 &&
                   !pam_control_is(fl.unix_control, "sufficient")) {
            findings_add(out, F_FAIL,
                         "%s pam_unix.so 控制字段 %s 无 [success=N] 落点（%s），faillock 布局语义不成立",
                         path, fl.unix_control,
                         want_authsucc ? "authsucc 不会被执行或正确密码落 pam_deny"
                                       : "正确密码可能落 authfail/pam_deny");
        } else if (fl.unix_success >= 0) {
            long landing = (long)fl.unix_mod + 1 + fl.unix_success;
            if (landing == fl.mod_idx[1] || landing == fl.deny_mod ||
                (want_authsucc && fl.mod_idx[2] >= 0 &&
                 landing > fl.mod_idx[2]) || landing > fl.n_modules) {
                findings_add(out, F_FAIL,
                             "%s pam_unix success=%ld 跳行落点错误（落点模块序号 %ld%s）——正确密码可能认证失败",
                             path, fl.unix_success, landing,
                             landing == fl.deny_mod ? " pam_deny" : "");
            } else {
                findings_add(out, F_PASS, "%s pam_unix success=%ld 跳行落点正确（注释/空行不计模块数，AK 落 permit 后执行 authsucc 亦认）",
                             path, fl.unix_success);
            }
        }
        const char *why = NULL;
        if (!faillock_layout_ok(&fl, want, want_authsucc, &why) && why)
            findings_add(out, F_FAIL, "%s faillock 布局语义不成立：%s（fix 将整段收敛重写）",
                         path, why);
    } else if (fl.unix_idx < 0 && any_faillock) {
        findings_add(out, F_FAIL, "%s 未找到 pam_unix.so 行，faillock 顺序/落点无法判定", path);
    }
    /* account 段（C-P2-4） */
    {
        const char *acct_content = NULL;
        char *acct_buf = NULL;
        char acct_path[PATH_MAX];
        if (eng_is_regular_file(RP("/etc/pam.d/common-account"))) {
            snprintf(acct_path, sizeof(acct_path), "%s",
                     RP("/etc/pam.d/common-account"));
            if (eng_read(acct_path, &acct_buf, NULL) == 0)
                acct_content = acct_buf;
        } else if (strstr(path, "system-auth")) {
            snprintf(acct_path, sizeof(acct_path), "%s", path);
            acct_content = content;
        } else {
            snprintf(acct_path, sizeof(acct_path), "%s",
                     RP("/etc/pam.d/common-account"));
        }
        if (!acct_content) {
            findings_add(out, F_FAIL, "%s 缺失，account 段 pam_faillock 无法判定（fix 将创建）",
                         acct_path);
        } else {
            struct faillock_account ac;
            faillock_account_eval(acct_content, &ac);
            if (ac.bad)
                findings_add(out, F_FAIL, "%s %s（fix 将收敛 account 段）",
                             acct_path, ac.why);
            else
                findings_add(out, F_PASS, "%s account 段 pam_faillock 有效", acct_path);
        }
        free(acct_buf);
    }
    /* pam-auth-update profile（A-P1-4） */
    if (ccs_pam_configs_present() && !pam_faillock_profile_ok())
        findings_add(out, F_FAIL,
                     "pam-auth-update profile 未维护 faillock（再生 common-auth 后锁定修复会被抹掉，fix 将同步 profile）");
    faillock_layout_free(&fl);
    free(content);
    return 0;
}

/* 规范 faillock 行：保留既有参数（silent/dir=/conf= 等），动作
 * token 归一首位，deny/unlock 弱/非法时改回期望、强于期望保留，
 * dir/conf 不一致时按 override 统一（C-P2-1）。 */
static char *faillock_canonical_line(int act, const char *existing,
                                     const char *ev_line,
                                     long deny, long unlock,
                                     const char *dir_override,
                                     const char *conf_override)
{
    static const char *const canon_control[3] = {
        "required", "[default=die]", "sufficient"
    };
    const char *src = existing ? existing : ev_line;
    struct pam_line pl;
    int have_src = src && pam_parse_line(src, &pl);
    const char *module = have_src ? pl.module : "pam_faillock.so";
    const char *args = have_src ? pl.args : "";
    long cur_deny = -1, cur_unlock = -1;
    int has_deny = have_src && pam_arg_present(&pl, "deny");
    int has_unlock = have_src && pam_arg_present(&pl, "unlock_time");
    if (have_src) {
        pam_arg_long(&pl, "deny", &cur_deny);
        pam_arg_long(&pl, "unlock_time", &cur_unlock);
    }
    const char *strip_prefixes[5];
    int ns = 0;
    strip_prefixes[ns++] = "deny=";
    strip_prefixes[ns++] = "unlock_time=";
    if (dir_override) strip_prefixes[ns++] = "dir=";
    if (conf_override) strip_prefixes[ns++] = "conf=";
    strip_prefixes[ns] = NULL;
    /* 先剥动作 token（三遍精确剥） */
    char *step1 = pam_args_rebuild(args, NULL, "preauth", NULL);
    char *step2 = pam_args_rebuild(step1, NULL, "authfail", NULL);
    char *step3 = pam_args_rebuild(step2, NULL, "authsucc", NULL);
    free(step1);
    free(step2);
    char *rest = pam_args_rebuild(step3, strip_prefixes, NULL, NULL);
    free(step3);
    /* preauth silent 归一到动作后、deny 前（EV 行序），其余
     * 参数保留在后；避免重写把 silent 挪到行尾。 */
    int preauth_silent = 0;
    if (act == 0) {
        if (!have_src) preauth_silent = 1;
        else if (pam_arg_present(&pl, "silent")) {
            preauth_silent = 1;
            char *r2 = pam_args_rebuild(rest, NULL, "silent", NULL);
            free(rest);
            rest = r2;
        }
    }
    struct sbuf sb;
    sb_init(&sb);
    sb_add(&sb, FAILLOCK_ACTIONS[act]);
    if (preauth_silent) sb_add(&sb, " silent");
    if (has_deny || (act < 2 && !have_src)) {
        long use_deny = (cur_deny >= 1 && cur_deny <= deny) ? cur_deny : deny;
        sb_addf(&sb, " deny=%ld", use_deny);
    }
    if (has_unlock || (act < 2 && !have_src)) {
        long use_unlock = (cur_unlock == 0 || cur_unlock >= unlock)
                              ? cur_unlock : unlock;
        sb_addf(&sb, " unlock_time=%ld", use_unlock);
    }
    if (dir_override) sb_addf(&sb, " dir=%s", dir_override);
    if (conf_override) sb_addf(&sb, " conf=%s", conf_override);
    if (*rest) { sb_add(&sb, " "); sb_add(&sb, rest); }
    free(rest);
    char *line = str_fmt("auth %s %s %s", canon_control[act], module,
                         sb.buf ? sb.buf : "");
    sb_free(&sb);
    return line;
}

/* pam_unix 行控制字段归一为 [success=<desired> default=ignore]，
 * 消毒具体码动作（auth_err=done 等绕过键一律剥除，C-P1-1），
 * 仅保留 new_authtok_reqd=done/ok。 */
static char *pam_unix_rewrite_control(const char *line, long desired)
{
    struct pam_line pl;
    if (!pam_parse_line(line, &pl)) return xstrdup(line);
    struct sbuf ctrl;
    sb_init(&ctrl);
    sb_addf(&ctrl, "[success=%ld default=ignore", desired);
    if (pl.control[0] == '[') {
        const char *p = pl.control + 1;
        while (*p && *p != ']') {
            while (*p == ' ' || *p == '\t') p++;
            const char *st = p;
            while (*p && *p != ' ' && *p != '\t' && *p != ']') p++;
            size_t len = (size_t)(p - st);
            if (len == 0) continue;
            if ((len == 21 && strncmp(st, "new_authtok_reqd=done", 21) == 0) ||
                (len == 19 && strncmp(st, "new_authtok_reqd=ok", 19) == 0)) {
                sb_add(&ctrl, " ");
                sb_addn(&ctrl, st, len);
            }
        }
    }
    sb_add(&ctrl, "]");
    char *out = str_fmt("auth %s %s%s%s", ctrl.buf, pl.module,
                        pl.args[0] ? " " : "", pl.args);
    sb_free(&ctrl);
    return out;
}
/* bracket 中 reset 动作消毒为 ignore（fix 收敛 reset 绕过行）。 */
static char *pam_line_sanitize_reset(const char *line)
{
    struct pam_line pl;
    if (!pam_parse_line(line, &pl) || pl.control[0] != '[' ||
        !pam_control_has_reset(pl.control))
        return xstrdup(line);
    struct sbuf ctrl;
    sb_init(&ctrl);
    sb_add(&ctrl, "[");
    const char *p = pl.control + 1;
    int first = 1;
    while (*p && *p != ']') {
        while (*p == ' ' || *p == '\t') p++;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ']') p++;
        size_t len = (size_t)(p - st);
        if (len == 0) continue;
        if (!first) sb_add(&ctrl, " ");
        first = 0;
        const char *eq = memchr(st, '=', len);
        if (eq && (size_t)(st + len - eq - 1) == 5 &&
            strncmp(eq + 1, "reset", 5) == 0) {
            sb_addn(&ctrl, st, (size_t)(eq - st + 1));
            sb_add(&ctrl, "ignore");
        } else sb_addn(&ctrl, st, len);
    }
    sb_add(&ctrl, "]");
    char *out = str_fmt("%s %s %s%s%s", pl.type, ctrl.buf, pl.module,
                        pl.args[0] ? " " : "", pl.args);
    sb_free(&ctrl);
    return out;
}
/* account 段收敛：删既有 faillock account 行，required 行置于
 * account 栈首。返回 malloc'd 新内容。 */
static char *faillock_account_rewrite(const char *content)
{
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    struct strvec outv = {0};
    int inserted = 0;
    for (int i = 0; i < n; i++) {
        struct pam_line pl;
        int is_acct = pam_parse_line(lines[i], &pl) &&
                      strcmp(pl.type, "account") == 0;
        if (is_acct && pam_module_is(&pl, "pam_faillock.so")) continue;
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        int is_include = strncmp(p, "@include", 8) == 0;
        if (!inserted && (is_acct || is_include)) {
            sv_push_dup(&outv, "account required pam_faillock.so");
            inserted = 1;
        }
        sv_push_dup(&outv, lines[i]);
    }
    if (!inserted) sv_push_dup(&outv, "account required pam_faillock.so");
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < outv.n; i++) {
        sb_add(&sb, outv.v[i]);
        sb_add(&sb, "\n");
    }
    sv_free(&outv);
    ccs_pam_free_lines(lines, n);
    return sb.buf ? sb.buf : xstrdup("");
}
/* faillock.conf 坏值修正排队（deny<=0/过弱、unlock 过弱）。 */
static void faillock_conf_fix(struct txn *t, const char *conf_path,
                              long deny, long unlock)
{
    struct faillock_conf fc;
    if (faillock_conf_read(conf_path, &fc) != 0) return;
    char *path;
    if (conf_path[0] == '/') path = rp_alloc(conf_path);
    else {
        char *abs = str_fmt("/etc/security/%s", conf_path);
        path = rp_alloc(abs);
        free(abs);
    }
    if (fc.deny_set && (fc.deny <= 0 || fc.deny > deny)) {
        txn_queue_fs_comment(t, path, "^[[:space:]]*deny([[:space:]=]|$)");
        char *line = str_fmt("deny = %ld", deny);
        txn_queue_fs_set(t, path, "deny", line);
        free(line);
    }
    if (fc.unlock_set && fc.unlock > 0 && fc.unlock < unlock) {
        txn_queue_fs_comment(t, path,
                             "^[[:space:]]*unlock_time([[:space:]=]|$)");
        char *line = str_fmt("unlock_time = %ld", unlock);
        txn_queue_fs_set(t, path, "unlock_time", line);
        free(line);
    }
    free(path);
}

static int fix_pam_lockout(struct txn *t)
{
    char path[PATH_MAX];
    if (!pam_auth_path(path, sizeof(path))) return 1;
    const char *ev_line[3];
    ev_line[0] = profile_expected_value("pam_lockout", "faillock_preauth");
    ev_line[1] = profile_expected_value("pam_lockout", "faillock_authfail");
    ev_line[2] = profile_expected_value("pam_lockout", "faillock_authsucc");
    long ev_deny[3] = {-1, -1, -1};
    long ev_unlock[3] = {-1, -1, -1};
    int any_ev = 0;
    for (int i = 0; i < 3; i++) {
        if (ev_line[i] && *ev_line[i]) {
            any_ev = 1;
            struct pam_line evpl;
            if (pam_parse_line(ev_line[i], &evpl)) {
                pam_arg_long(&evpl, "deny", &ev_deny[i]);
                pam_arg_long(&evpl, "unlock_time", &ev_unlock[i]);
            }
        }
    }
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return 1;
    struct faillock_layout fl;
    faillock_parse(content, &fl);
    int want[3];
    for (int i = 0; i < 3; i++)
        want[i] = any_ev ? (ev_line[i] && *ev_line[i]) : (i < 2);
    int want_authsucc = want[2] || fl.idx[2] >= 0;
    int final_authsucc = any_ev ? want_authsucc : 1;
    if (fl.unix_idx < 0) {
        fprintf(stderr, "pam_lockout: %s 未找到 pam_unix.so 行，无法插入 faillock 配置\n", path);
        faillock_layout_free(&fl);
        free(content);
        return 1;
    }
    long deny = cfg_get_int("linux.password", "lockout_attempts", 5);
    long unlock = cfg_get_int("linux.password", "lockout_unlock_time", 900);
    if (deny <= 0) deny = 5;
    if (unlock <= 0) unlock = 900;
    struct faillock_params pp;
    faillock_params_eval(&fl, ev_deny, ev_unlock, &pp);
    const char *why = NULL;
    int layout_ok = faillock_layout_ok(&fl, want, want_authsucc, &why);
    char *final_content = NULL; /* auth 文件最终内容（重写时） */
    if (!layout_ok || pp.bad) {
        int n = 0;
        char **lines = ccs_pam_logical_lines(content, &n);
        const char *existing[3] = {NULL, NULL, NULL};
        for (int i = 0; i < 3; i++)
            if (fl.idx[i] >= 0) existing[i] = lines[fl.idx[i]];
        if (fl.conflict_idx >= 0 && !existing[1])
            existing[1] = lines[fl.conflict_idx];
        /* dir/conf 不一致时统一为首现值 */
        const char *dir_override = NULL;
        const char *conf_override = NULL;
        for (int i = 0; i < 3; i++) {
            if (fl.idx[i] < 0) continue;
            if (!dir_override && fl.dir_val[i][0]) dir_override = fl.dir_val[i];
            else if (dir_override && fl.dir_val[i][0] &&
                     strcmp(dir_override, fl.dir_val[i]) != 0) {
                /* 保留首现，其余行 override */
            }
            if (!conf_override && fl.conf_val[i][0])
                conf_override = fl.conf_val[i];
        }
        int dir_mismatch = 0, conf_mismatch = 0;
        for (int i = 0; i < 3; i++) {
            if (fl.idx[i] < 0) continue;
            if (dir_override && fl.dir_val[i][0] &&
                strcmp(dir_override, fl.dir_val[i]) != 0) dir_mismatch = 1;
            if (dir_override && !fl.dir_val[i][0]) dir_mismatch = 1;
            if (conf_override && strcmp(conf_override, fl.conf_val[i]) != 0)
                conf_mismatch = 1;
        }
        char *canon[3];
        for (int i = 0; i < 3; i++)
            canon[i] = (want[i] || fl.idx[i] >= 0 || (i == 2 && final_authsucc))
                ? faillock_canonical_line(i, existing[i], ev_line[i],
                                          deny, unlock,
                                          dir_mismatch ? dir_override : NULL,
                                          conf_mismatch ? conf_override : NULL)
                : NULL;
        /* 重建逻辑行：删 faillock auth 行与孤儿数据行，其余保留；
         * preauth 置 auth 栈首（include/未知 sufficient 之前），
         * authfail/authsucc 与 unix 相邻。 */
        struct strvec outv = {0};
        int unix_out_idx = -1;
        int preauth_inserted = 0;
        for (int i = 0; i < n; i++) {
            const char *p = lines[i];
            while (*p == ' ' || *p == '\t') p++;
            int is_include = strncmp(p, "@include", 8) == 0 &&
                             (p[8] == ' ' || p[8] == '\t');
            struct pam_line pl;
            int parsed = !is_include && pam_parse_line(lines[i], &pl);
            int is_auth = is_include ||
                          (parsed && strcmp(pl.type, "auth") == 0);
            int is_faillock = parsed && strcmp(pl.type, "auth") == 0 &&
                              faillock_action_of(&pl) != -1;
            if (!is_include && *p && *p != '#' &&
                (!parsed || (strcmp(pl.type, "auth") != 0 &&
                             strcmp(pl.type, "account") != 0 &&
                             strcmp(pl.type, "password") != 0 &&
                             strcmp(pl.type, "session") != 0)))
                continue; /* 孤儿行：libpam 整栈拒绝，删除收敛 */
            if (parsed && strcmp(pl.type, "auth") == 0 &&
                i < fl.unix_idx &&
                (pam_module_is(&pl, "pam_permit.so") ||
                 pam_module_is(&pl, "pam_env.so"))) {
                long jump = 0;
                if (pam_control_terminates_on_success(pl.control, &jump))
                    continue; /* sufficient permit/env 无认证放行，删除 */
            }
            if (is_auth && !preauth_inserted && canon[0]) {
                sv_push_dup(&outv, canon[0]);
                preauth_inserted = 1;
            }
            if (i == fl.unix_idx) {
                unix_out_idx = (int)outv.n;
                sv_push_dup(&outv, lines[i]);
                if (canon[1]) sv_push_dup(&outv, canon[1]);
                if (final_authsucc && canon[2]) sv_push_dup(&outv, canon[2]);
                continue;
            }
            if (is_faillock) continue;
            char *emit = pam_line_sanitize_reset(lines[i]);
            sv_push(&outv, emit);
        }
        if (!preauth_inserted && canon[0]) sv_push_dup(&outv, canon[0]);
        struct sbuf joined;
        sb_init(&joined);
        for (size_t i = 0; i < outv.n; i++) {
            sb_add(&joined, outv.v[i]);
            sb_add(&joined, "\n");
        }
        struct faillock_layout nfl;
        faillock_parse(joined.buf ? joined.buf : "", &nfl);
        long desired;
        if (final_authsucc && nfl.mod_idx[2] >= 0)
            desired = (long)(nfl.mod_idx[2] - nfl.unix_mod - 1);
        else {
            int target = nfl.permit_mod >= 0 ? nfl.permit_mod : nfl.n_modules;
            desired = (long)(target - nfl.unix_mod - 1);
        }
        if (desired < 0) desired = final_authsucc ? 1 : 2;
        faillock_layout_free(&nfl);
        sb_free(&joined);
        if (unix_out_idx >= 0) {
            char *nl = pam_unix_rewrite_control(outv.v[unix_out_idx], desired);
            free(outv.v[unix_out_idx]);
            outv.v[unix_out_idx] = nl;
        }
        struct sbuf sb;
        sb_init(&sb);
        for (size_t i = 0; i < outv.n; i++) {
            sb_add(&sb, outv.v[i]);
            sb_add(&sb, "\n");
        }
        final_content = sb.buf ? sb.buf : xstrdup("");
        sv_free(&outv);
        for (int i = 0; i < 3; i++) free(canon[i]);
        ccs_pam_free_lines(lines, n);
    }
    /* account 段收敛（C-P2-4） */
    int acct_same_file = strstr(path, "system-auth") != NULL &&
                         !eng_is_regular_file(RP("/etc/pam.d/common-account"));
    if (acct_same_file) {
        const char *base = final_content ? final_content : content;
        struct faillock_account ac;
        faillock_account_eval(base, &ac);
        if (ac.bad) {
            char *rewritten = faillock_account_rewrite(base);
            free(final_content);
            final_content = rewritten;
        }
    } else {
        char acctbuf[PATH_MAX];
        snprintf(acctbuf, sizeof(acctbuf), "%s",
                 RP("/etc/pam.d/common-account"));
        char *ac_content = NULL;
        if (eng_read(acctbuf, &ac_content, NULL) == 0) {
            struct faillock_account ac;
            faillock_account_eval(ac_content, &ac);
            if (ac.bad) {
                char *rewritten = faillock_account_rewrite(ac_content);
                txn_queue_fs_write(t, acctbuf, rewritten);
                free(rewritten);
            }
            free(ac_content);
        } else {
            txn_queue_fs_write(t, acctbuf,
                               "account required pam_faillock.so\n"
                               "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
                               "account requisite pam_deny.so\n"
                               "account required pam_permit.so\n");
        }
    }
    if (final_content) {
        txn_queue_fs_write(t, path, final_content);
        free(final_content);
    }
    /* faillock.conf 坏值修正（A-P1-2）：默认 conf 与行内 conf= */
    faillock_conf_fix(t, "/etc/security/faillock.conf", deny, unlock);
    for (int i = 0; i < 3; i++)
        if (fl.conf_val[i][0] &&
            strcmp(fl.conf_val[i], "/etc/security/faillock.conf") != 0)
            faillock_conf_fix(t, fl.conf_val[i], deny, unlock);
    /* pam-auth-update profile 同步（A-P1-4） */
    pam_faillock_profile_ensure(t, deny, unlock);
    faillock_layout_free(&fl);
    free(content);
    return 0;
}

/* ================= 4. nopasswd_sudo ================= */
static int sudo_file_has_nopasswd(const char *path)
{
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return -1;
    int n = 0, hits = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++)
        if (line_is_data(lines[i]) && strstr(lines[i], "NOPASSWD:")) hits++;
    free_lines(lines, n);
    free(content);
    return hits;
}

static int sudo_file_all_nopasswd(const char *path)
{
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return 0;
    int n = 0, data = 0, hits = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        data++;
        if (strstr(lines[i], "NOPASSWD:")) hits++;
    }
    free_lines(lines, n);
    free(content);
    return data > 0 && data == hits;
}

static void collect_sudo_files(struct strvec *out)
{
    sv_push_dup(out, RP("/etc/sudoers"));
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/sudoers.d"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", RP("/etc/sudoers.d"), names[i]);
            sv_push(out, p);
        }
        eng_listdir_free(names, nn);
    }
}

static int scan_nopasswd_sudo(struct findings *out)
{
    char *probe = NULL;
    if (eng_read(RP("/etc/sudoers"), &probe, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/sudoers（需 root），无法判定 NOPASSWD");
        return 0;
    }
    free(probe);
    struct strvec files = {0};
    collect_sudo_files(&files);
    int total = 0;
    for (size_t i = 0; i < files.n; i++) {
        char *content = NULL;
        if (eng_read(files.v[i], &content, NULL) != 0) continue;
        int n = 0;
        char **lines = split_lines(content, &n);
        for (int j = 0; j < n; j++) {
            if (line_is_data(lines[j]) && strstr(lines[j], "NOPASSWD:")) {
                findings_add(out, F_FAIL, "%s:%d 含 NOPASSWD 免密授权", files.v[i], j + 1);
                total++;
            }
        }
        free_lines(lines, n);
        free(content);
    }
    if (total == 0) findings_add(out, F_PASS, "sudoers 及 sudoers.d 未发现 NOPASSWD");
    sv_free(&files);
    return 0;
}

static int fix_nopasswd_sudo(struct txn *t)
{
    struct strvec files = {0};
    collect_sudo_files(&files);
    /* B-P2-10：整文件 NOPASSWD drop-in 隔离需 destructive 门（可能是
     * 合法管理员唯一 sudo 授权）；未开门时只剥 NOPASSWD: token。 */
    int quarantine_on = cfg_get_bool("core", "quarantine_enabled", 1) &&
                        cfg_get_bool("core", "destructive", 0);
    const char *droot = RP("/etc/sudoers.d");
    size_t drootlen = strlen(droot);
    for (size_t i = 0; i < files.n; i++) {
        int hits = sudo_file_has_nopasswd(files.v[i]);
        if (hits <= 0) continue;
        /* gate 是动作级的：整文件皆 NOPASSWD 的 drop-in 走隔离，其余只剥 token */
        if (quarantine_on && strncmp(files.v[i], droot, drootlen) == 0 &&
            sudo_file_all_nopasswd(files.v[i])) {
            txn_queue_quarantine(t, files.v[i]);
        } else {
            txn_queue_fs_strip_token(t, files.v[i], NULL, "NOPASSWD:");
        }
    }
    sv_free(&files);
    return 0;
}

/* ================= 5/6. persistence 持久化取证 ================= */
static const char *const SUSPICIOUS_MARKERS[] = {
    "/tmp/", "/dev/shm/", "/var/tmp/", "curl ", "wget ", "base64", "/dev/tcp/", "nc -",
    "chmod +x", "python -c", "perl -e", "sh -i", NULL
};

/* 单行可疑标记命中（字母开头标记须词边界）。systemd 单元分级与
 * cron 行判定共用此原语；分级语义（Exec 强/其他弱）只属 systemd，
 * 不得套到 cron——cron 行无 Exec 前缀，套用会使 /tmp/、curl 等
 * 通用标记永不强命中、后门 cron 静默漏报（deep10 合并后旧组
 * FAIL 实证：content_suspicious 被改成 Exec-only 后 cron 全灭）。 */
static int suspicious_marker_hit(const char *line)
{
    for (int i = 0; SUSPICIOUS_MARKERS[i]; i++) {
        const char *m = SUSPICIOUS_MARKERS[i];
        /* 字母开头标记须词边界（rsync -a 不得命中 "nc -"） */
        if (isalpha((unsigned char)m[0])) {
            const char *p = line;
            while ((p = strstr(p, m)) != NULL) {
                if (p == line || !(isalnum((unsigned char)p[-1]) || p[-1] == '_' || p[-1] == '-'))
                    return 1;
                p++;
            }
        } else if (strstr(line, m)) return 1;
    }
    return 0;
}
/* B-P1-4 分级：注释行（# / ;）与 Description= 不计；强命中只认
 * Exec* 行，其他数据行命中降 WARN（合法备份/更新单元不被停用隔离）。
 * 仅供 persistence_systemd；cron 走 suspicious_marker_hit 原语。 */
static int content_suspicious_level(const char *content)
{
    int level = 0, n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == ';' || *p == '\0') continue;
        if (strncmp(p, "Description=", 12) == 0) continue;
        if (!suspicious_marker_hit(p)) continue;
        if (strncmp(p, "Exec", 4) == 0) level = 2;
        else if (level < 1) level = 1;
    }
    free_lines(lines, n);
    return level;
}
/* 关键服务 override 永不自动停用/隔离（变相停关键服务，惩罚面）。 */
static int unit_is_critical(const char *name)
{
    static const char *const crit[] = {
        "vsftpd", "ssh", "sshd", "NetworkManager", "network-manager",
        "lightdm", "gdm", "gdm3", "sddm", "dbus", "cron", "rsyslog",
        "systemd-journald", "systemd-logind", "systemd-udevd", NULL
    };
    char base[256];
    snprintf(base, sizeof(base), "%s", name);
    char *dot = strrchr(base, '.');
    if (dot) *dot = '\0';
    for (int i = 0; crit[i]; i++) if (strcmp(base, crit[i]) == 0) return 1;
    if (strncmp(base, "systemd-", 8) == 0) return 1;
    int nr = 0;
    char **req = ccs_required_services_list(&nr);
    int hit = req && svc_list_has(req, nr, base);
    cfg_free_list(req, nr);
    if (hit) return 1;
    const char *ev = profile_expected_value("required_services", "required_services");
    if (ev && *ev) {
        char *copy = xstrdup(ev);
        for (char *q = copy; *q; q++) if (*q == ',') *q = ' ';
        char *save = NULL;
        for (char *tk = strtok_r(copy, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save))
            if (svc_name_eq(tk, base)) hit = 1;
        free(copy);
    }
    return hit;
}

/* 收集可疑 systemd 单元名：strong=Exec 行命中（FAIL），weak=其他行（WARN） */
static int find_suspicious_units2(struct strvec *strong, struct strvec *weak)
{
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/systemd/system"), &names, &nn) != 0) return -1;
    int count = 0;
    for (size_t i = 0; i < nn; i++) {
        if (!ends_with(names[i], ".service") && !ends_with(names[i], ".timer")) continue;
        if (unit_is_critical(names[i])) continue;
        char *p = str_fmt("%s/%s", RP("/etc/systemd/system"), names[i]);
        char *content = NULL;
        if (eng_read(p, &content, NULL) == 0) {
            int lv = content_suspicious_level(content);
            if (lv == 2) { sv_push_dup(strong, names[i]); count++; }
            else if (lv == 1 && weak) sv_push_dup(weak, names[i]);
            free(content);
        }
        free(p);
    }
    eng_listdir_free(names, nn);
    return count;
}
static int find_suspicious_units(struct strvec *names_out)
{
    return find_suspicious_units2(names_out, NULL);
}

static int scan_persistence_systemd(struct findings *out)
{
    if (!eng_is_directory(RP("/etc/systemd/system"))) {
        findings_add(out, F_UNSUPPORTED, "无 /etc/systemd/system 目录，无法判定 systemd 持久化");
        return 0;
    }
    struct strvec bad = {0}, weak = {0};
    int cnt = find_suspicious_units2(&bad, &weak);
    if (cnt < 0) {
        findings_add(out, F_UNSUPPORTED, "无法枚举 /etc/systemd/system");
        sv_free(&bad); sv_free(&weak);
        return 0;
    }
    for (size_t i = 0; i < bad.n; i++)
        findings_add(out, F_FAIL, "可疑 systemd 持久化单元：%s（Exec 行含临时目录/下载执行特征）", bad.v[i]);
    for (size_t i = 0; i < weak.n; i++)
        findings_add(out, F_WARN, "systemd 单元 %s 非 Exec 行含可疑子串（仅提示，不自动停用）", weak.v[i]);
    if (cnt == 0 && weak.n == 0) findings_add(out, F_PASS, "未发现可疑 systemd 持久化单元");
    else if (cnt == 0) findings_add(out, F_PASS, "无 Exec 行强命中的可疑 systemd 单元（弱命中见 WARN）");
    sv_free(&bad); sv_free(&weak);
    return 0;
}

static int fix_persistence_systemd(struct txn *t)
{
    struct strvec bad = {0};
    if (find_suspicious_units(&bad) < 0) { sv_free(&bad); return 1; }
    if (!bad.n) { sv_free(&bad); return 2; }
    int destructive = cfg_get_bool("core", "destructive", 0);
    int quarantine_on = cfg_get_bool("core", "quarantine_enabled", 1);
    /* B-P1-4：停用+禁用+隔离需 destructive 门（与 persistence_cron 口径对齐） */
    if (!destructive) {
        ccs_fix_skip_reason_set("destructive 未开启，systemd 可疑单元停用/隔离被门控跳过（scan 已列清单）");
        sv_free(&bad);
        return 2;
    }
    for (size_t i = 0; i < bad.n; i++) {
        txn_queue_svc(t, ENGSVC_KILL, bad.v[i]);
        txn_queue_svc(t, ENGSVC_STOP, bad.v[i]);
        txn_queue_svc(t, ENGSVC_DISABLE, bad.v[i]);
        if (quarantine_on) {
            char *p = str_fmt("%s/%s", RP("/etc/systemd/system"), bad.v[i]);
            txn_queue_quarantine(t, p);
            free(p);
        }
    }
    sv_free(&bad);
    /* 隔离/禁用后必须 daemon-reload，否则 systemd 仍按旧单元缓存 */
    {
        const char **av = xmalloc(3 * sizeof(char *));
        av[0] = "systemctl"; av[1] = "daemon-reload"; av[2] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, &st, 1, 0);
        free((void *)av);
    }
    return 0;
}

#define CRON_SUSPICIOUS_ERE "(/tmp/|/dev/shm/|/var/tmp/|curl |wget |base64 -d|/dev/tcp/|nc -[a-zA-Z]*[lep])"
/* 注意：nc 分支只匹配含 l/e/p 的危险选项（-l、-lp、-nlvp 等），不匹配
 * 良性探针 nc -z/-v（审查 P1：旧 "nc -" 会把端口探针也注释停用）；
 * --listen 等长选项由 fix 第 3 步按转义后的调用子串精确定位，不走此处。 */

/* ---- Q21 netcat 后门（CP19 §7.3，M2-D） ----
 * 判定：cron 行含 token，其 basename 为 nc/ncat/netcat/nc.openbsd/
 * nc.traditional，且行内另有监听/执行标记（-l、-e、-p、/bin/sh、
 * /bin/bash 任一 token；短选项按字母类匹配，含 -lp 等组合写法与
 * --listen/--exec 等长选项）。"nc -" 类通用可疑标记已由
 * SUSPICIOUS_MARKERS 覆盖；本判定补齐 ncat/netcat 等变体，以及
 * 不含 "nc -" 子串的写法。
 * 注释行（首个非空白字符为 '#'）永不计入：已注释的后门不再执行，
 * fix（注释停用）后复扫必须收敛为 PASS（审查 P1：此前注释行仍
 * FAIL，fix 永远不收敛）。良性探测（nc -z/-v 等端口探针）同样不
 * 计入：见 cron_line_suspicious。 */
/* 行首（去空白后）是否为 '#' 注释行：注释行不执行，永不判定为可疑。 */
static int cron_line_is_comment(const char *line)
{
    if (!line) return 1;
    while (*line == ' ' || *line == '\t' || *line == '\r' || *line == '\n') line++;
    return *line == '#';
}

static int cron_token_is_nc(const char *tok)
{
    const char *base = strrchr(tok, '/');
    base = base ? base + 1 : tok;
    return strcmp(base, "nc") == 0 || strcmp(base, "ncat") == 0 ||
           strcmp(base, "netcat") == 0 || strcmp(base, "nc.openbsd") == 0 ||
           strcmp(base, "nc.traditional") == 0;
}

static int cron_token_is_nc_marker(const char *tok)
{
    if (tok[0] == '-' && tok[1] != '\0') {
        /* -l/-e/-p，含组合写法 -lp、-nlvp 等 */
        for (const char *p = tok + 1; *p; p++)
            if (*p == 'l' || *p == 'e' || *p == 'p') return 1;
        return 0;
    }
    return strcmp(tok, "/bin/sh") == 0 || strcmp(tok, "/bin/bash") == 0;
}

/* cron 行为 nc 后门返回 1；*invocation_out 置为从 nc token 起到行尾的
 * 调用子串（供 pkill -f 用），*bare_out 置为 nc token 是否为裸命令
 * （无 '/'，无法安全定位二进制，fix 不隔离二进制）。调用方负责释放。 */
static int cron_line_is_nc_backdoor(const char *line, char **invocation_out, int *bare_out)
{
    if (invocation_out) *invocation_out = NULL;
    if (bare_out) *bare_out = 0;
    if (!line || cron_line_is_comment(line)) return 0;
    const char *nc_pos = NULL;
    int nc_bare = 0, has_marker = 0;
    const char *p = line;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
        size_t len = (size_t)(p - start);
        if (len == 0) continue;
        char *tok = xstrndup(start, len);
        if (!nc_pos && cron_token_is_nc(tok)) {
            nc_pos = start;
            nc_bare = strchr(tok, '/') == NULL;
        } else if (cron_token_is_nc_marker(tok)) {
            has_marker = 1;
        }
        free(tok);
    }
    if (!nc_pos || !has_marker) return 0;
    if (invocation_out) {
        const char *end = nc_pos + strlen(nc_pos);
        while (end > nc_pos && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) end--;
        *invocation_out = xstrndup(nc_pos, (size_t)(end - nc_pos));
    }
    if (bare_out) *bare_out = nc_bare;
    return 1;
}

/* 单行是否可疑（供 cron 收集用）：注释行永不计入；良性 nc 探针
 *（nc -z/-v/-w 等无 -l/-e/-p 的端口连通性检查）不计入——它只含
 * "nc -" 这一通用标记，无其他可疑标记、也不是 nc 后门；fix 注释
 * 停用良性探针会破坏正常监控（审查 P1）。其余与旧行为一致：任一
 * SUSPICIOUS_MARKERS 命中、或 nc 后门判定命中，即为可疑。 */
static int cron_line_suspicious(const char *line)
{
    if (cron_line_is_comment(line)) return 0;
    if (cron_line_is_nc_backdoor(line, NULL, NULL)) return 1;
    if (!suspicious_marker_hit(line)) return 0;
    /* 只含 "nc -" 标记的行：若无其他标记，即为良性探针，不计入。 */
    static const char *const others[] = {
        "/tmp/", "/dev/shm/", "/var/tmp/", "curl ", "wget ", "base64",
        "/dev/tcp/", "chmod +x", "python -c", "perl -e", "sh -i", NULL
    };
    for (int i = 0; others[i]; i++)
        if (strstr(line, others[i])) return 1;
    return 0;
}

/* 内容是否含至少一行活动的（非注释）可疑行：文件级门控与行收集共用，
 * 保证 scan 与 fix 只针对活动行，注释行与良性探针不触发。 */
static int cron_content_has_active_hit(const char *content)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    int hit = 0;
    for (int i = 0; i < n; i++)
        if (cron_line_suspicious(lines[i])) { hit = 1; break; }
    free_lines(lines, n);
    return hit;
}

/* 路径是否在系统二进制目录下（发行版自带工具所在处）。 */
static int path_in_system_bin_dirs(const char *tok)
{
    static const char *const dirs[] = { "/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", NULL };
    for (int i = 0; dirs[i]; i++)
        if (strncmp(tok, dirs[i], strlen(dirs[i])) == 0) return 1;
    return 0;
}

/* ERE 转义：把字面串转成仅匹配自身的 ERE（供 FS_COMMENT 精确定位某行）。 */
static char *ere_escape_dup(const char *s)
{
    struct sbuf sb;
    sb_init(&sb);
    for (const char *c = s; *c; c++) {
        if (strchr(".+*?[](){}|^$\\", *c)) sb_addn(&sb, "\\", 1);
        sb_addn(&sb, c, 1);
    }
    return sb.buf ? sb.buf : xstrdup("");
}

/* 收集 nc 后门条目：files[i]/lines[i] 配对（同一索引）。只看行格式
 * 的 crontab 文件（/etc/crontab、/etc/cron.d 目录下、/var/spool/cron/crontabs
 * 目录下），cron.daily 等脚本文件不在此列（整文件可疑由通用脚本分支处理）。 */
static void cron_nc_entries(struct strvec *files, struct strvec *lines)
{
    const char *cfiles[] = {"/etc/crontab", NULL};
    for (int i = 0; cfiles[i]; i++) {
        char *content = NULL;
        if (eng_read(RP(cfiles[i]), &content, NULL) != 0) continue;
        int n = 0;
        char **ls = split_lines(content, &n);
        for (int j = 0; j < n; j++)
            if (cron_line_is_nc_backdoor(ls[j], NULL, NULL)) {
                sv_push_dup(files, RP(cfiles[i]));
                sv_push_dup(lines, ls[j]);
            }
        free_lines(ls, n);
        free(content);
    }
    const char *dirs[] = {"/etc/cron.d", "/var/spool/cron/crontabs", NULL};
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(dirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", RP(dirs[d]), names[i]);
            char *content = NULL;
            if (eng_read(p, &content, NULL) == 0) {
                int n = 0;
                char **ls = split_lines(content, &n);
                for (int j = 0; j < n; j++)
                    if (cron_line_is_nc_backdoor(ls[j], NULL, NULL)) {
                        sv_push_dup(files, p);
                        sv_push_dup(lines, ls[j]);
                    }
                free_lines(ls, n);
                free(content);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
}

/* cron 命中收集：crontab 格式文件（逐行）与脚本文件（整文件）分开 */
static void cron_collect(struct strvec *line_files, struct strvec *script_files,
                         struct strvec *hit_lines)
{
    const char *cfiles[] = {"/etc/crontab", NULL};
    for (int i = 0; cfiles[i]; i++) {
        char *content = NULL;
        if (eng_read(RP(cfiles[i]), &content, NULL) != 0) continue;
        if (cron_content_has_active_hit(content)) {
            sv_push_dup(line_files, RP(cfiles[i]));
            if (hit_lines) {
                int n = 0; char **lines = split_lines(content, &n);
                for (int j = 0; j < n; j++)
                    if (cron_line_suspicious(lines[j]))
                        sv_push_dup(hit_lines, lines[j]);
                free_lines(lines, n);
            }
        }
        free(content);
    }
    const char *dirs[] = {"/etc/cron.d", "/var/spool/cron/crontabs", NULL};
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(dirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", RP(dirs[d]), names[i]);
            char *content = NULL;
            if (eng_read(p, &content, NULL) == 0) {
                if (cron_content_has_active_hit(content)) {
                    sv_push_dup(line_files, p);
                    if (hit_lines) {
                        int n = 0; char **lines = split_lines(content, &n);
                        for (int j = 0; j < n; j++)
                            if (cron_line_suspicious(lines[j]))
                                sv_push_dup(hit_lines, lines[j]);
                        free_lines(lines, n);
                    }
                }
                free(content);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    const char *sdirs[] = {"/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly", NULL};
    for (int d = 0; sdirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(sdirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", RP(sdirs[d]), names[i]);
            char *content = NULL; size_t clen = 0;
            if (eng_read(p, &content, &clen) == 0) {
                if (!memchr(content, '\0', clen) && cron_content_has_active_hit(content))
                    sv_push_dup(script_files, p);
                free(content);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
}

static int scan_persistence_cron(struct findings *out)
{
    struct strvec lf = {0}, sf = {0}, hits = {0};
    cron_collect(&lf, &sf, &hits);
    for (size_t i = 0; i < hits.n && i < 10; i++) {
        int bare = 0;
        if (cron_line_is_nc_backdoor(hits.v[i], NULL, &bare))
            findings_add(out, F_FAIL, "netcat 后门 cron 行：%s%s", hits.v[i],
                         bare ? "（nc 为裸命令，未定位二进制路径，fix 不隔离二进制）" : "");
        else
            findings_add(out, F_FAIL, "可疑 cron 行：%s", hits.v[i]);
    }
    for (size_t i = 0; i < sf.n; i++)
        findings_add(out, F_FAIL, "可疑 cron 脚本文件：%s", sf.v[i]);
    if (hits.n == 0 && sf.n == 0)
        findings_add(out, F_PASS, "crontab/cron.d/cron.* 未发现可疑持久化条目");
    sv_free(&lf); sv_free(&sf); sv_free(&hits);
    return 0;
}

static int fix_persistence_cron(struct txn *t)
{
    struct strvec lf = {0}, sf = {0}, hits = {0};
    cron_collect(&lf, &sf, &hits);
    for (size_t i = 0; i < lf.n; i++)
        txn_queue_fs_comment(t, lf.v[i], CRON_SUSPICIOUS_ERE);
    if (cfg_get_bool("core", "quarantine_enabled", 1))
        for (size_t i = 0; i < sf.n; i++)
            txn_queue_quarantine(t, sf.v[i]);
    /* 锚定 pkill：只针对命中行里出现的 /tmp、/dev/shm 路径（destructive gate） */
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
                /* pkill -f 的模式是 ERE：路径里的 '.' 等元字符须转义，
                 * 否则会误杀命令行含相似子串的无关进程（审查 P1）。 */
                av[0] = "pkill"; av[1] = "-f"; av[2] = ere_escape_dup(tok); av[3] = NULL;
                memset(&steps[nsteps], 0, sizeof(struct txn_step));
                steps[nsteps].argv = (const char **)av;
                steps[nsteps].onfail = ONFAIL_CONTINUE; /* 无进程可杀不算失败 */
                nsteps++;
            }
            free(copy);
        }
        if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 0);
        /* queue 已深拷贝 argv：调用方数组与字符串在此释放（不沿用 v2
         * 旧例“进程短命，可接受”泄放；M2 合入 ASan 实测补）。 */
        for (int k = 0; k < nsteps; k++) {
            free((void *)steps[k].argv[2]);
            free((void *)steps[k].argv);
        }
        free(steps);
        sv_free(&seen);
    }
    /* ---- Q21 netcat 后门场景化 fix（CP19 §7.3，M2-D） ----
     * 默认门：模板把 persistence_cron 置为 fix_tier audit-only，引擎
     * 在该档位下根本不调用本函数；以下动作只在显式提档后执行。
     * 顺序：终止后门进程 → 隔离二进制/载荷脚本（quarantine，可 undo，
     * 不是直接 rm）→ 注释停用 cron 条目（可经 undo 恢复，不是物理删行）。
     * 全部走既有 txn/确认机制；直接 fix() 调用绕过 fix_tier 门，
     * 自测中须以 dry-run 断言排队动作，永不真实提交 pkill。 */
    {
        struct strvec ncf = {0}, ncl = {0};
        cron_nc_entries(&ncf, &ncl);
        int destructive = cfg_get_bool("core", "destructive", 0);
        int quarantine_on = cfg_get_bool("core", "quarantine_enabled", 1);
        /* 1) 终止后门进程：pkill -f "<nc 调用子串>"（去重）。 */
        if (destructive && ncl.n > 0) {
            struct txn_step *steps = NULL;
            int nsteps = 0, capsteps = 0;
            struct strvec seen = {0};
            for (size_t i = 0; i < ncl.n; i++) {
                char *inv = NULL;
                if (!cron_line_is_nc_backdoor(ncl.v[i], &inv, NULL)) continue;
                int dup = 0;
                for (size_t j = 0; j < seen.n; j++) if (strcmp(seen.v[j], inv) == 0) dup = 1;
                if (dup) { free(inv); continue; }
                sv_push_dup(&seen, inv);
                if (nsteps == capsteps) {
                    capsteps = capsteps ? capsteps * 2 : 4;
                    steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
                }
                const char **av = xmalloc(4 * sizeof(char *));
                /* pkill -f 的模式是 ERE：调用子串里的 '.'、'+' 等元字符
                 * 须转义，否则会误杀无关进程（审查 P1）。 */
                av[0] = "pkill"; av[1] = "-f"; av[2] = ere_escape_dup(inv); av[3] = NULL;
                free(inv);
                memset(&steps[nsteps], 0, sizeof(struct txn_step));
                steps[nsteps].argv = (const char **)av;
                steps[nsteps].onfail = ONFAIL_CONTINUE; /* 无进程可杀不算失败 */
                nsteps++;
            }
            if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 0);
            /* queue 已深拷贝 argv：调用方数组与字符串在此释放（同上）。 */
            for (int k = 0; k < nsteps; k++) {
                free((void *)steps[k].argv[2]);
                free((void *)steps[k].argv);
            }
            free(steps);
            sv_free(&seen);
        }
        /* 2) 隔离二进制与载荷脚本（去重）：仅绝对路径 token；裸 nc 无法
         * 安全定位，跳过隔离（scan 文案已说明）。载荷指 /tmp|/dev/shm
         * 下的路径与脚本后缀路径。发行版自带 nc（如 /usr/bin/nc）不隔离：
         * 它属发行版所有，隔离会破坏系统工具；后门靠 pkill + 注释 cron
         * 行已中和（审查 P1）。只隔离非系统目录下的 nc 副本。 */
        if (quarantine_on && ncl.n > 0) {
            struct strvec qseen = {0};
            for (size_t i = 0; i < ncl.n; i++) {
                char *copy = xstrdup(ncl.v[i]);
                char *save = NULL;
                for (char *tok = strtok_r(copy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
                    if (tok[0] != '/') continue;
                    int is_nc = cron_token_is_nc(tok);
                    if (is_nc && path_in_system_bin_dirs(tok)) continue;
                    int is_tmp = strstr(tok, "/tmp/") != NULL || strstr(tok, "/dev/shm/") != NULL;
                    size_t tl = strlen(tok);
                    int is_script = (tl > 3 && strcmp(tok + tl - 3, ".sh") == 0) ||
                                    (tl > 3 && strcmp(tok + tl - 3, ".py") == 0) ||
                                    (tl > 3 && strcmp(tok + tl - 3, ".pl") == 0) ||
                                    (tl > 3 && strcmp(tok + tl - 3, ".rb") == 0) ||
                                    (tl > 4 && strcmp(tok + tl - 4, ".php") == 0);
                    if (!is_nc && !is_tmp && !is_script) continue;
                    int dup = 0;
                    for (size_t j = 0; j < qseen.n; j++) if (strcmp(qseen.v[j], tok) == 0) dup = 1;
                    if (dup) continue;
                    sv_push_dup(&qseen, tok);
                    txn_queue_quarantine(t, tok);
                }
                free(copy);
            }
            sv_free(&qseen);
        }
        /* 3) 清除 cron 条目 = 注释停用：按转义后的调用子串精确定位该行。
         * 通用 FS_COMMENT（CRON_SUSPICIOUS_ERE）已先行处理含 "nc -" 的
         * 行；此处补齐 ncat 等不含该子串的变体。 */
        for (size_t i = 0; i < ncl.n; i++) {
            char *inv = NULL;
            if (!cron_line_is_nc_backdoor(ncl.v[i], &inv, NULL)) continue;
            char *esc = ere_escape_dup(inv);
            txn_queue_fs_comment(t, ncf.v[i], esc);
            free(esc);
            free(inv);
        }
        sv_free(&ncf); sv_free(&ncl);
    }
    sv_free(&lf); sv_free(&sf); sv_free(&hits);
    return 0;
}

/* ================= 7. authorized_keys ================= */
/* 白名单判定走 util.c 的 ccs_ssh_key_authorized：只匹配完整 key blob 或
 * MD5 指纹（条目可带 "MD5:" 前缀），注释永不参与判定，无法解析的行视为
 * 未授权（fail-closed）。旧 key_line_authorized 的 strstr 子串匹配已删除
 * （注释里夹带白名单片段即可绕过）。 */

static int scan_authorized_keys(struct findings *out)
{
    int nwl = 0;
    char **wl = cfg_get_list("linux.ssh", "authorized_keys_whitelist", &nwl);
    if (!wl || nwl == 0) {
        findings_add(out, F_WARN, "未配置 authorized_keys 白名单（[linux.ssh] authorized_keys_whitelist），不判定密钥合法性");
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
    char **wl = cfg_get_list("linux.ssh", "authorized_keys_whitelist", &nwl);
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

/* ================= 8. services_deny ================= */
static int scan_services_deny(struct findings *out)
{
    const struct eng_platform *p = eng_probe();
    if (p->svc != SVC_SYSTEMD) {
        findings_add(out, F_UNSUPPORTED, "当前环境无 systemd（svc=%d），无法判定服务状态", (int)p->svc);
        return 0;
    }
    int nd = 0, nb = 0, nr = 0;
    char **deny = deny_services_list(&nd);
    char **biz = cfg_get_list("linux.services", "business_allowlist", &nb);
    char **req = ccs_required_services_list(&nr);
    int mint = is_mint_distro();
    if (!deny || nd == 0) {
        findings_add(out, F_WARN, "未配置 deny_services 清单");
        cfg_free_list(deny, nd); cfg_free_list(biz, nb); cfg_free_list(req, nr);
        return 0;
    }
    for (int i = 0; i < nd; i++) {
        if (mint && svc_name_eq(deny[i], "vsftpd")) {
            /* A-P1-5：豁免禁用不等于存活已验证；存活由 required_services
             * 预声明（cp-mint）正向验证，此处至少 WARN 明示。 */
            int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
            if (ac == 0)
                findings_add(out, F_PASS, "服务 vsftpd 在 Mint 为关键服务且正在运行，豁免禁用");
            else
                findings_add(out, F_WARN,
                             "服务 vsftpd 在 Mint 为关键服务（停用惩罚 -5）豁免禁用，但未验证存活（active rc=%d）", ac);
            continue;
        }
        if (biz && svc_list_has(biz, nb, deny[i])) {
            findings_add(out, F_WARN, "服务 %s 在业务白名单内豁免禁用（未验证存活）", deny[i]);
            continue;
        }
        if (req && svc_list_has(req, nr, deny[i])) {
            findings_add(out, F_WARN, "服务 %s 为场景必需服务豁免禁用（存活由 required_services 验证）", deny[i]);
            continue;
        }
        EngResult diag = {0, NULL, NULL};
        int en = eng_service(ENGSVC_IS_ENABLED, deny[i], &diag);
        int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
        eng_result_free(&diag);
        /* A-P2-2：socket/timer/path 激活同样能拉起服务，逐个查伴随单元 */
        int companion_bad = 0;
        char comp_name[300] = "";
        {
            char base[256];
            snprintf(base, sizeof(base), "%s", deny[i]);
            char *dot = strrchr(base, '.');
            if (dot && (strcmp(dot, ".service") == 0 || strcmp(dot, ".socket") == 0 ||
                        strcmp(dot, ".timer") == 0 || strcmp(dot, ".path") == 0)) *dot = '\0';
            static const char *const suffixes[] = {".socket", ".timer", ".path", NULL};
            for (int k = 0; suffixes[k] && !companion_bad; k++) {
                char unit[300];
                snprintf(unit, sizeof(unit), "%s%s", base, suffixes[k]);
                if (strcmp(unit, deny[i]) == 0) continue;
                int cen = eng_service(ENGSVC_IS_ENABLED, unit, NULL);
                int cac = eng_service(ENGSVC_IS_ACTIVE, unit, NULL);
                if (cen == 0 || cac == 0) {
                    companion_bad = 1;
                    snprintf(comp_name, sizeof(comp_name), "%s", unit);
                }
            }
        }
        if (en == 0 || ac == 0)
            findings_add(out, F_FAIL, "危险服务 %s 处于%s状态", deny[i], en == 0 ? "已启用" : "运行中");
        else if (companion_bad)
            findings_add(out, F_FAIL, "危险服务 %s 本体未启用，但伴随单元 %s 已启用/运行（可被激活拉起）",
                         deny[i], comp_name);
        else if (en == 1 && ac == 1)
            findings_add(out, F_PASS, "危险服务 %s 未启用未运行（含 socket/timer/path 伴随单元）", deny[i]);
        else
            findings_add(out, F_WARN, "服务 %s 状态无法判定（enabled rc=%d, active rc=%d）", deny[i], en, ac);
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    cfg_free_list(req, nr);
    return 0;
}

static int fix_services_deny(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->svc != SVC_SYSTEMD) return 2;
    int nd = 0, nb = 0, nr = 0;
    char **deny = deny_services_list(&nd);
    char **biz = cfg_get_list("linux.services", "business_allowlist", &nb);
    char **req = ccs_required_services_list(&nr);
    int mint = is_mint_distro();
    int queued = 0;
    if (deny) {
        for (int i = 0; i < nd; i++) {
            if (mint && svc_name_eq(deny[i], "vsftpd")) continue;
            if (biz && svc_list_has(biz, nb, deny[i])) continue;
            if (req && svc_list_has(req, nr, deny[i])) continue;
            int en = eng_service(ENGSVC_IS_ENABLED, deny[i], NULL);
            int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
            /* 伴随 socket/timer/path 一并停用禁用（A-P2-2） */
            char base[256];
            snprintf(base, sizeof(base), "%s", deny[i]);
            char *dot = strrchr(base, '.');
            if (dot && (strcmp(dot, ".service") == 0 || strcmp(dot, ".socket") == 0 ||
                        strcmp(dot, ".timer") == 0 || strcmp(dot, ".path") == 0)) *dot = '\0';
            static const char *const suffixes[] = {".socket", ".timer", ".path", NULL};
            int any = (en == 0 || ac == 0);
            for (int k = 0; suffixes[k]; k++) {
                char unit[300];
                snprintf(unit, sizeof(unit), "%s%s", base, suffixes[k]);
                if (strcmp(unit, deny[i]) == 0) continue;
                int cen = eng_service(ENGSVC_IS_ENABLED, unit, NULL);
                int cac = eng_service(ENGSVC_IS_ACTIVE, unit, NULL);
                if (cen == 0 || cac == 0) {
                    txn_queue_svc(t, ENGSVC_STOP, unit);
                    txn_queue_svc(t, ENGSVC_DISABLE, unit);
                    txn_queue_svc(t, ENGSVC_MASK, unit);
                    any = 1;
                }
            }
            if (!any) continue;
            txn_queue_svc(t, ENGSVC_STOP, deny[i]);
            txn_queue_svc(t, ENGSVC_DISABLE, deny[i]);
            txn_queue_svc(t, ENGSVC_MASK, deny[i]);
            queued = 1;
        }
    }
    cfg_free_list(deny, nd);
    cfg_free_list(biz, nb);
    cfg_free_list(req, nr);
    return queued ? 0 : 2;
}

/* ================= 9. services_strict ================= */
static void strip_service_suffix(char *s)
{
    char *dot = strstr(s, ".service");
    if (dot && dot[strlen(".service")] == '\0') *dot = '\0';
}

/* 枚举已启用服务（裸名，无 .service 后缀） */
static int list_enabled_services(struct strvec *out)
{
    const char *argv[] = {"systemctl", "list-unit-files", "--type=service",
                          "--state=enabled", "--no-legend", "--no-pager", NULL};
    EngResult r = eng_shell_argv(argv);
    if (r.rc != 0) { eng_result_free(&r); return -1; }
    int n = 0;
    char **lines = split_lines(r.out, &n);
    for (int i = 0; i < n; i++) {
        char name[256];
        if (line_token(lines[i], 0, name, sizeof(name)) == 0) {
            strip_service_suffix(name);
            sv_push_dup(out, name);
        }
    }
    free_lines(lines, n);
    eng_result_free(&r);
    return 0;
}

static int in_allowlist(char **allow, int na, char **biz, int nb, const char *name)
{
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", name);
    strip_service_suffix(buf);
    for (int i = 0; i < na; i++) {
        char b2[256];
        snprintf(b2, sizeof(b2), "%s", allow[i]);
        strip_service_suffix(b2);
        if (strcasecmp(b2, buf) == 0) return 1;
    }
    for (int i = 0; i < nb; i++) {
        char b2[256];
        snprintf(b2, sizeof(b2), "%s", biz[i]);
        strip_service_suffix(b2);
        if (strcasecmp(b2, buf) == 0) return 1;
    }
    return 0;
}

static int scan_services_strict(struct findings *out)
{
    if (!cfg_get_bool("core", "service_allowlist_mode", 0)) {
        findings_add(out, F_PASS, "服务白名单严格模式未启用（[core] service_allowlist_mode=false），跳过；必需服务存活由 required_services 检查");
        return 0;
    }
    const struct eng_platform *p = eng_probe();
    if (p->svc != SVC_SYSTEMD) {
        findings_add(out, F_UNSUPPORTED, "严格模式已启用但当前环境无 systemd，无法枚举服务");
        return 0;
    }
    struct strvec enabled = {0};
    if (list_enabled_services(&enabled) != 0) {
        findings_add(out, F_UNSUPPORTED, "systemctl 枚举已启用服务失败");
        sv_free(&enabled);
        return 0;
    }
    int na = 0, nb = 0, nr = 0;
    char **allow = load_list_or("linux.services", "allowlist_services", DEFAULT_ALLOWLIST_SERVICES, &na);
    char **biz = cfg_get_list("linux.services", "business_allowlist", &nb);
    /* 分工（M2-D）：strict 只管“多余服务”；[scenario] required_services
     * 列出的必需服务即使不在白名单内也豁免——其存活由 required_services
     * 检查，strict 永不因此判 FAIL、fix 永不因此停用。 */
    char **req = ccs_required_services_list(&nr);
    int bad = 0;
    for (size_t i = 0; i < enabled.n; i++) {
        if (in_allowlist(allow, na, biz, nb, enabled.v[i])) continue;
        if (in_allowlist(req, nr, NULL, 0, enabled.v[i])) continue;
        findings_add(out, F_FAIL, "白名单外已启用服务：%s（必需服务存活由 required_services 检查）", enabled.v[i]);
        bad++;
    }
    if (bad == 0) findings_add(out, F_PASS, "已启用服务共 %d 个，全部在白名单内", (int)enabled.n);
    cfg_free_list(allow, na);
    cfg_free_list(biz, nb);
    cfg_free_list(req, nr);
    sv_free(&enabled);
    return 0;
}

static int fix_services_strict(struct txn *t)
{
    if (!cfg_get_bool("core", "service_allowlist_mode", 0)) return 2; /* 项级前置不适用 */
    const struct eng_platform *p = eng_probe();
    if (p->svc != SVC_SYSTEMD) return 2;
    struct strvec enabled = {0};
    if (list_enabled_services(&enabled) != 0) { sv_free(&enabled); return 1; }
    int na = 0, nb = 0, nr = 0;
    char **allow = load_list_or("linux.services", "allowlist_services", DEFAULT_ALLOWLIST_SERVICES, &na);
    char **biz = cfg_get_list("linux.services", "business_allowlist", &nb);
    char **req = ccs_required_services_list(&nr);
    for (size_t i = 0; i < enabled.n; i++) {
        if (in_allowlist(allow, na, biz, nb, enabled.v[i])) continue;
        if (in_allowlist(req, nr, NULL, 0, enabled.v[i])) continue; /* 必需服务永不停用 */
        char *unit = str_fmt("%s.service", enabled.v[i]);
        txn_queue_svc(t, ENGSVC_STOP, unit);
        txn_queue_svc(t, ENGSVC_DISABLE, unit);
        txn_queue_svc(t, ENGSVC_MASK, unit);
        free(unit);
    }
    cfg_free_list(allow, na);
    cfg_free_list(biz, nb);
    cfg_free_list(req, nr);
    sv_free(&enabled);
    return 0;
}

/* ================= 10. firewall_rules ================= */
static int ufw_status(char **out_content)
{
    const char *argv[] = {"ufw", "status", "verbose", NULL};
    EngResult r = eng_shell_argv(argv);
    if (r.rc < 0) { eng_result_free(&r); return -1; }
    *out_content = r.out;
    r.out = NULL;
    eng_result_free(&r);
    return 0;
}

/* 防火墙规则清单：读 cfg 原始串按逗号切分（每项 trim）——规则本身含空格
 *（如 "allow 22/tcp"），不能用 cfg_get_list 的空白切分（设计 §7 对齐）。 */
static char **fw_rules_list(int *n_out)
{
    *n_out = 0;
    const char *raw = cfg_get("linux.firewall", "rules");
    if (!raw || !*raw) return NULL;
    char *copy = xstrdup(raw);
    struct strvec sv = {0};
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *tt = trim(tok);
        if (*tt) sv_push_dup(&sv, tt);
    }
    free(copy);
    *n_out = (int)sv.n;
    return sv.v;
}

/* 关键服务规则串（"allow X"）：端口收集统一走 ccs_fw_critical_ports
 * （checks_m2.c，deep11 E-P1-3/4/5、E-P2-1/2：sshd 全部实际端口
 * 按 Include 展开、vsftpd listen_port/被动段、required 并集）。 */
static void fw_critical_rules(struct strvec *out)
{
    struct strvec ports = {0};
    ccs_fw_critical_ports(&ports);
    for (size_t i = 0; i < ports.n; i++) {
        char *rule = str_fmt("allow %s", ports.v[i]);
        sv_push(out, rule);
    }
    sv_free(&ports);
}

static int scan_firewall_rules(struct findings *out)
{
    const struct eng_platform *p = eng_probe();
    if (p->fw != FW_UFW) {
        findings_add(out, F_UNSUPPORTED, "M1 防火墙项仅支持 ufw（当前 fw=%d），不盲目执行", (int)p->fw);
        return 0;
    }
    char *status = NULL;
    if (ufw_status(&status) != 0) {
        findings_add(out, F_UNSUPPORTED, "ufw status 执行失败（需 root 或 ufw 未安装）");
        return 0;
    }
    int active = strstr(status, "Status: active") != NULL;
    if (!active) findings_add(out, F_FAIL, "ufw 未启用");
    int nr = 0;
    char **rules = fw_rules_list(&nr);
    if (rules) {
        for (int i = 0; i < nr; i++) {
            int restricted = 0;
            if (ccs_ufw_rule_present(status, rules[i], &restricted))
                findings_add(out, F_PASS, "防火墙规则已存在：%s", rules[i]);
            else if (restricted)
                findings_add(out, F_WARN,
                             "防火墙规则仅来源受限放行（非 Anywhere）：%s", rules[i]);
            else
                findings_add(out, F_FAIL, "缺少防火墙规则：%s（须 ALLOW IN Anywhere，ALLOW OUT 不算）", rules[i]);
        }
        cfg_free_list(rules, nr);
    }
    /* B-P1-1：关键服务端口未放行时启用 UFW 等于封死关键服务 */
    {
        struct strvec crit = {0};
        fw_critical_rules(&crit);
        for (size_t i = 0; i < crit.n; i++) {
            int restricted = 0;
            if (ccs_ufw_rule_present(status, crit.v[i], &restricted))
                findings_add(out, F_PASS, "关键服务端口已放行：%s", crit.v[i]);
            else if (restricted)
                findings_add(out, F_WARN,
                             "关键服务端口仅来源受限放行（非 Anywhere，其他网段连接仍被拒）：%s",
                             crit.v[i]);
            else
                findings_add(out, F_FAIL, "关键服务端口未放行：%s（启用 UFW 前须先放行，须 ALLOW IN Anywhere）", crit.v[i]);
        }
        sv_free(&crit);
    }
    if (!ccs_vsftpd_pasv_pinned())
        findings_add(out, F_WARN,
                     "vsftpd 被动段未钉进 vsftpd.conf（pasv_min_port/pasv_max_port 未齐），"
                     "默认临时端口段可能落在防火墙放行段外，fix 将钉配置");
    if (active && (!rules || nr == 0))
        findings_add(out, F_PASS, "ufw 已启用（未配置必备规则清单）");
    free(status);
    return 0;
}

static int fix_firewall_rules(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->fw != FW_UFW) return 2;
    char *status = NULL;
    if (ufw_status(&status) != 0) return 1;
    /* B-P1-1：先放行关键服务端口 + 配置规则，再启用 UFW。 */
    struct strvec crit = {0};
    fw_critical_rules(&crit);
    for (size_t i = 0; i < crit.n; i++)
        if (!ccs_ufw_rule_present(status, crit.v[i], NULL))
            txn_queue_fw(t, ENGFW_ADD, crit.v[i]);
    sv_free(&crit);
    int nr = 0;
    char **rules = fw_rules_list(&nr);
    if (rules) {
        for (int i = 0; i < nr; i++)
            if (!ccs_ufw_rule_present(status, rules[i], NULL))
                txn_queue_fw(t, ENGFW_ADD, rules[i]);
        cfg_free_list(rules, nr);
    }
    /* E-P1-4：被动段钉回 vsftpd.conf，与防火墙放行段一致。 */
    ccs_vsftpd_pin_pasv(t);
    /* E-P1-8：IPV6=yes 须在 enable 前写入 /etc/default/ufw，否则
     * enable 时 ufw 不管理 ip6tables，改配置不 reload 不生效。 */
    if (eng_exists(RP("/etc/default/ufw")))
        txn_queue_fs_set(t, RP("/etc/default/ufw"), "IPV6", "IPV6=yes");
    /* A-S-3：无规则变更且已 active 时不 reload。 */
    if (!strstr(status, "Status: active")) {
        txn_queue_fw(t, ENGFW_ENABLE, NULL);
    } else if (txn_action_count(t) > 0) {
        const char *av[] = {"ufw", "reload", NULL};
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = av;
        st.onfail = ONFAIL_CONTINUE;
        txn_queue_run_steps(t, &st, 1, 0);
    }
    free(status);
    return txn_action_count(t) > 0 ? 0 : 2;
}

/* ---- sshd_config Include 展开（Q22，审查 P1） ----
 * sshd 按文件顺序处理 Include：主文件内 Include 行处的 glob（按字典序，
 * eng_listdir 已排序）展开并内联到该位置；关键字取首次出现的值（与
 * sshd 一致）。旧代码只读主文件，drop-in 里的值被无视，判定与 sshd
 * 实际生效值不一致；fix 在主文件 FS_SET 也可能因 drop-in 在前而无效。
 * 相对模式按当前文件所在目录解析；递归最多 4 层；已访问文件不再重复
 * 展开（防环）；不匹配任何文件的 glob 静默跳过（与 sshd 一致）。
 * Match 块内的键不做条件求值：本展开只解决 Include 遗漏，Match 语义
 * 仍为已知限制（见审查报告）。 */
#define SSHD_INCLUDE_MAX_DEPTH 4

/* 把 path 的内容按 Include 展开后追加到 lines/srcs（同一索引配对；
 * srcs[i] 为 lines[i] 的来源文件）。path 须为已 RP 化路径。 */
static void sshd_expand_lines(struct strvec *lines, struct strvec *srcs,
                              const char *path, int depth, struct strvec *seen)
{
    if (depth > SSHD_INCLUDE_MAX_DEPTH) return;
    for (size_t i = 0; i < seen->n; i++)
        if (strcmp(seen->v[i], path) == 0) return;
    sv_push_dup(seen, path);
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return;
    int n = 0;
    char **ls = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *p = ls[i];
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, "Include", 7) == 0 &&
            (p[7] == ' ' || p[7] == '\t' || p[7] == '=')) {
            /* A-P2-2：Include=/path 等号形态同样展开。 */
            const char *pp = p + 7;
            while (*pp == ' ' || *pp == '\t' || *pp == '=') pp++;
            const char *pat = trim((char *)pp);
            if (!*pat) continue;
            char *full_pat = NULL;
            if (pat[0] == '/') full_pat = rp_alloc(pat);
            else {
                const char *slash = strrchr(path, '/');
                full_pat = slash ? str_fmt("%.*s/%s", (int)(slash - path), path, pat)
                                 : xstrdup(pat);
            }
            char *slash = strrchr(full_pat, '/');
            if (slash) {
                char *dir = xstrndup(full_pat, (size_t)(slash - full_pat));
                const char *base = slash + 1;
                char **names = NULL; size_t nn = 0;
                if (eng_listdir(dir, &names, &nn) == 0) {
                    for (size_t k = 0; k < nn; k++) {
                        if (fnmatch(base, names[k], 0) != 0) continue;
                        char *fp = str_fmt("%s/%s", dir, names[k]);
                        sshd_expand_lines(lines, srcs, fp, depth + 1, seen);
                        free(fp);
                    }
                    eng_listdir_free(names, nn);
                }
                free(dir);
            }
            free(full_pat);
            continue;
        }
        sv_push_dup(lines, ls[i]);
        sv_push_dup(srcs, path);
    }
    free_lines(ls, n);
    free(content);
}

/* 主文件按 Include 展开后的合并内容（调用方释放）。 */
static char *sshd_effective_content(const char *main_path)
{
    struct strvec lines = {0}, srcs = {0}, seen = {0};
    sshd_expand_lines(&lines, &srcs, main_path, 0, &seen);
    struct sbuf sb; sb_init(&sb);
    for (size_t i = 0; i < lines.n; i++) { sb_add(&sb, lines.v[i]); sb_add(&sb, "\n"); }
    sv_free(&lines); sv_free(&srcs); sv_free(&seen);
    return sb.buf ? sb.buf : xstrdup("");
}

/* 关键字在展开顺序中首次出现的文件（调用方释放）；都不含则返回主文件。
 * fix 用它定位 FS_SET 目标：值生效于哪个文件就改哪个文件（drop-in 在
 * 前时只改主文件无效）。 */
static char *sshd_key_source_file(const char *main_path, const char *key)
{
    struct strvec lines = {0}, srcs = {0}, seen = {0};
    sshd_expand_lines(&lines, &srcs, main_path, 0, &seen);
    char *src = NULL;
    size_t kl = strlen(key);
    int in_match = 0;
    for (size_t i = 0; i < lines.n; i++) {
        in_match = sshd_match_update(lines.v[i], in_match);
        if (in_match) continue;
        const char *p = lines.v[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        if (strncasecmp(p, key, kl) != 0) continue;
        const char *v = p + kl;
        if (*v != ' ' && *v != '\t' && *v != '=') continue;
        src = xstrdup(srcs.v[i]);
        break;
    }
    sv_free(&lines); sv_free(&srcs); sv_free(&seen);
    if (!src) src = xstrdup(main_path);
    return src;
}

/* ================= 11. svc_config 服务配置加固 ================= */
static char *kv_find_ci(const char *content, const char *key)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *result = NULL;
    size_t kl = strlen(key);
    int in_match = 0;
    for (int i = 0; i < n && !result; i++) {
        in_match = sshd_match_update(lines[i], in_match);
        if (in_match) continue; /* A-P2-6：Match 块内键不算全局值 */
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0') continue;
        if (strncasecmp(p, key, kl) != 0) continue;
        const char *v = p + kl;
        if (*v != ' ' && *v != '\t' && *v != '=') continue;
        while (*v == ' ' || *v == '\t' || *v == '=') v++;
        result = xstrdup(trim((char *)v));
    }
    free_lines(lines, n);
    return result;
}

static void sshd_check_key(struct findings *out, const char *content, const char *key,
                           const char *want, int absent_is_fail, const char *srcfile)
{
    char *v = kv_find_ci(content, key);
    if (!v) {
        findings_add(out, absent_is_fail ? F_FAIL : F_WARN,
                     "sshd %s 未显式设置（目标 %s）", key, want);
        return;
    }
    if (strcasecmp(v, want) == 0) findings_add(out, F_PASS, "sshd %s=%s 符合目标", key, v);
    else if (srcfile)
        findings_add(out, absent_is_fail ? F_FAIL : F_WARN,
                     "sshd %s=%s（目标 %s，生效于 %s）", key, v, want, srcfile);
    else
        findings_add(out, absent_is_fail ? F_FAIL : F_WARN,
                     "sshd %s=%s（目标 %s）", key, v, want);
    free(v);
}

/* FS_SET 定位到关键字生效的文件（drop-in 在前时只改主文件无效，见上）。
 * Match 落点（A-P1-7/B-P1-2）：FS_SET 在键缺失时追加文件尾——尾部是
 * Match 块时新行落入条件块（非法参数致 sshd -t 失败整项回滚）；
 * 键首现位于 Match 块内时 FS_SET 会改错行。此两种情形改用
 * insert_before 首个 Match 行，写全局段。 */
static void sshd_queue_fs_set(struct txn *t, const char *sshd_path, const char *key, const char *line)
{
    char *src = sshd_key_source_file(sshd_path, key);
    char *content = NULL;
    int use_insert = 0;
    if (eng_read(src, &content, NULL) == 0) {
        int n = 0, in_match = 0, has_match = 0, global_found = 0, first_in_match = 0, seen_key = 0;
        char **lines = split_lines(content, &n);
        size_t kl = strlen(key);
        for (int i = 0; i < n; i++) {
            int was = in_match;
            in_match = sshd_match_update(lines[i], in_match);
            if (in_match && !was) has_match = 1;
            const char *p = lines[i];
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '#' || *p == '\0') continue;
            if (strncasecmp(p, key, kl) != 0) continue;
            const char *v = p + kl;
            if (*v != ' ' && *v != '\t' && *v != '=') continue;
            if (!seen_key) { seen_key = 1; first_in_match = in_match; }
            if (!in_match) global_found = 1;
        }
        free_lines(lines, n);
        free(content);
        if (has_match && (!global_found || first_in_match)) use_insert = 1;
    }
    if (use_insert)
        txn_queue_fs_insert_before(t, src, "^[[:space:]]*[Mm][Aa][Tt][Cc][Hh][[:space:]=]", line);
    else
        txn_queue_fs_set(t, src, key, line);
    free(src);
}

static int scan_svc_config(struct findings *out)
{
    int any = 0;
    char *sshd = NULL;
    const char *sshd_path = RP("/etc/ssh/sshd_config");
    if (eng_read(sshd_path, &sshd, NULL) == 0) {
        any = 1;
        /* Include 展开后的生效内容（审查 P1：旧代码只读主文件，drop-in
         * 里的值被无视，判定与 sshd 实际生效值不一致）。 */
        char *merged = sshd_effective_content(sshd_path);
        free(sshd);
        sshd = merged;
        /* CP19 精确期望（M2-D）：PermitRootLogin 缺省 no；prohibit-password
         * 明确不接受（与目标不相等即 FAIL）。期望值已设定时缺失键按 FAIL：
         * sshd 未显式设置时编译默认值 prohibit-password 生效，与期望 no
         * 不符；未设期望值时保留旧的 WARN。 */
        const char *prl_ev = profile_expected_value("svc_config", "PermitRootLogin");
        const char *prl_want = (prl_ev && *prl_ev) ? prl_ev : "no";
        /* deep10 A-P1-7/A-P2-9：cp 画像 scope=permitrootlogin-only
         * 只判 PermitRootLogin（Debian AK Q22）；scope=warn-only
         * （cp-mint，AK 无此项）连 PermitRootLogin 也只 WARN。
         * 其余键在 scope 下只 WARN、fix 不写。 */
        int scope_only = ev_is("svc_config", "scope", "permitrootlogin-only");
        int scope_warn = ev_is("svc_config", "scope", "warn-only");
        int scoped = scope_only || scope_warn;
        char *prl_src = sshd_key_source_file(sshd_path, "PermitRootLogin");
        sshd_check_key(out, sshd, "PermitRootLogin", prl_want,
                       scope_warn ? 0 : ((prl_ev && *prl_ev) || scope_only) ? 1 : 0,
                       prl_src);
        free(prl_src);
        char *pep_src = sshd_key_source_file(sshd_path, "PermitEmptyPasswords");
        sshd_check_key(out, sshd, "PermitEmptyPasswords", "no", scoped ? 0 : 1, pep_src);
        free(pep_src);
        char *x11_src = sshd_key_source_file(sshd_path, "X11Forwarding");
        sshd_check_key(out, sshd, "X11Forwarding", "no", scoped ? 0 : 1, x11_src);
        free(x11_src);
        long tma = cfg_get_int("linux.ssh", "max_auth_tries", 4);
        char *v = kv_find_ci(sshd, "MaxAuthTries");
        if (!v) findings_add(out, scoped ? F_WARN : F_FAIL, "sshd MaxAuthTries 未设置（默认 6，目标 ≤%ld）", tma);
        else {
            long x = strtol(v, NULL, 10);
            char *ma_src = sshd_key_source_file(sshd_path, "MaxAuthTries");
            if (x > tma) findings_add(out, scoped ? F_WARN : F_FAIL, "sshd MaxAuthTries=%ld（目标 ≤%ld，生效于 %s）", x, tma, ma_src);
            else findings_add(out, F_PASS, "sshd MaxAuthTries=%ld 符合目标 ≤%ld", x, tma);
            free(ma_src);
            free(v);
        }
        free(sshd);
    }
    if (eng_is_directory(RP("/etc/apache2"))) {
        any = 1;
        char *sec = NULL;
        const char *secpath = RP("/etc/apache2/conf-available/security.conf");
        if (eng_read(secpath, &sec, NULL) != 0) sec = NULL;
        struct { const char *key, *want; } akeys[] = {
            {"ServerTokens", "Prod"}, {"ServerSignature", "Off"}, {"TraceEnable", "off"}, {NULL, NULL}
        };
        for (int i = 0; akeys[i].key; i++) {
            char *v = sec ? kv_find_ci(sec, akeys[i].key) : NULL;
            if (!v) findings_add(out, F_WARN, "apache %s 未设置（目标 %s）", akeys[i].key, akeys[i].want);
            else if (strcasecmp(v, akeys[i].want) == 0)
                findings_add(out, F_PASS, "apache %s=%s 符合目标", akeys[i].key, v);
            else findings_add(out, (ev_is("svc_config", "scope", "permitrootlogin-only") ||
                                    ev_is("svc_config", "scope", "warn-only")) ? F_WARN : F_FAIL,
                              "apache %s=%s（目标 %s）", akeys[i].key, v, akeys[i].want);
            free(v);
        }
        free(sec);
    }
    if (!any) findings_add(out, F_UNSUPPORTED, "未发现 sshd_config 或 apache2 配置，无可加固对象");
    return 0;
}

static int fix_svc_config(struct txn *t)
{
    /* A-S-3：只写与目标不符的键；无文件变更不 validate/reload
     * 关键服务（WARN-only 不触发服务动作）。 */
    int queued = 0;
    const char *sshd_path = RP("/etc/ssh/sshd_config");
    int scope_only = ev_is("svc_config", "scope", "permitrootlogin-only");
    int scope_warn = ev_is("svc_config", "scope", "warn-only");
    if (eng_is_regular_file(sshd_path) && !scope_warn) {
        char *merged = sshd_effective_content(sshd_path);
        const char *prl_want = profile_expected_value("svc_config", "PermitRootLogin");
        if (!prl_want || !*prl_want) prl_want = "no";
        struct { const char *key; const char *want; } bkeys[3];
        bkeys[0].key = "PermitRootLogin"; bkeys[0].want = prl_want;
        bkeys[1].key = "PermitEmptyPasswords"; bkeys[1].want = "no";
        bkeys[2].key = "X11Forwarding"; bkeys[2].want = "no";
        int nb = scope_only ? 1 : 3;
        int sshd_queued = 0;
        for (int i = 0; i < nb; i++) {
            char *v = kv_find_ci(merged, bkeys[i].key);
            int ok = v && strcasecmp(v, bkeys[i].want) == 0;
            free(v);
            if (ok) continue;
            char *line = str_fmt("%s %s", bkeys[i].key, bkeys[i].want);
            sshd_queue_fs_set(t, sshd_path, bkeys[i].key, line);
            free(line);
            sshd_queued = 1;
        }
        if (!scope_only) {
            long tma = cfg_get_int("linux.ssh", "max_auth_tries", 4);
            char *v = kv_find_ci(merged, "MaxAuthTries");
            long x = v ? strtol(v, NULL, 10) : -1;
            int ok = v && x >= 1 && x <= tma;
            free(v);
            if (!ok) {
                char *line = str_fmt("MaxAuthTries %ld", tma);
                sshd_queue_fs_set(t, sshd_path, "MaxAuthTries", line);
                free(line);
                sshd_queued = 1;
            }
        }
        free(merged);
        if (sshd_queued) {
            queued = 1;
            if (eng_is_executable_file("/usr/sbin/sshd")) {
                const char *av[] = {"/usr/sbin/sshd", "-t", NULL};
                struct txn_step vs[1];
                memset(vs, 0, sizeof(vs));
                vs[0].argv = av;
                vs[0].onfail = ONFAIL_ABORT;
                txn_queue_validate_steps(t, vs, 1);
            }
            if (!ccs_audit_root()) txn_queue_svc(t, ENGSVC_RELOAD, "sshd");
        }
    }
    if (eng_is_directory(RP("/etc/apache2")) && !scope_only && !scope_warn) {
        const char *secpath = RP("/etc/apache2/conf-available/security.conf");
        char *sec = NULL;
        int have_sec = eng_read(secpath, &sec, NULL) == 0;
        struct { const char *key; const char *want; } akeys[] = {
            {"ServerTokens", "Prod"}, {"ServerSignature", "Off"},
            {"TraceEnable", "off"}, {NULL, NULL}
        };
        int apache_queued = 0;
        for (int i = 0; akeys[i].key; i++) {
            char *v = have_sec ? kv_find_ci(sec, akeys[i].key) : NULL;
            int ok = v && strcasecmp(v, akeys[i].want) == 0;
            free(v);
            if (ok) continue;
            char *line = str_fmt("%s %s", akeys[i].key, akeys[i].want);
            txn_queue_fs_set(t, secpath, akeys[i].key, line);
            free(line);
            apache_queued = 1;
        }
        free(sec);
        if (apache_queued) {
            if (!ccs_audit_root()) txn_queue_svc(t, ENGSVC_RELOAD, "apache2");
            queued = 1;
        }
    }
    return queued ? 0 : 2;
}

/* ================= 12. permissions 权限基线 ================= */
struct mode_ent { const char *path; unsigned mode; int optional; };
static const struct mode_ent DEFAULT_MODES[] = {
    {"/etc/shadow", 0640, 0}, {"/etc/gshadow", 0640, 0},
    {"/etc/passwd", 0644, 0}, {"/etc/group", 0644, 0},
    {"/etc/crontab", 0644, 0}, {"/etc/ssh/sshd_config", 0644, 0},
    {"/etc/sudoers", 0440, 0},
    /* D-P2-17：hosts/profile/resolv.conf 补入基线（0666 可被任意
     * 用户改写解析/shell 环境）。optional：缺失不 FAIL（部分镜像
     * 无 profile/resolv.conf），存在则查模式/属主；resolv.conf
     * 常为指向 systemd stub 的链接，按目标判定。 */
    {"/etc/hosts", 0644, 1}, {"/etc/profile", 0644, 1},
    {"/etc/resolv.conf", 0644, 1},
    {NULL, 0, 0}
};

/* 收集基线（P2-19/疑似10 合并语义：默认基线 + 配置同路径覆盖/
 * 异路径追加；旧替换语义一设 file_modes 即丢全部基线）。 */
static int collect_modes(struct mode_ent **out)
{
    struct mode_ent *arr = NULL;
    int n = 0, cap = 0;
    for (int i = 0; DEFAULT_MODES[i].path; i++) {
        if (n == cap) { cap = cap ? cap * 2 : 8; arr = xrealloc(arr, (size_t)cap * sizeof(*arr)); }
        arr[n].path = xstrdup(DEFAULT_MODES[i].path);
        arr[n].mode = DEFAULT_MODES[i].mode;
        arr[n].optional = DEFAULT_MODES[i].optional;
        n++;
    }
    int nc = 0;
    char **cfg = cfg_get_list("linux.permissions", "file_modes", &nc);
    if (cfg && nc > 0) {
        for (int i = 0; i < nc; i++) {
            char *colon = strrchr(cfg[i], ':');
            if (!colon) continue;
            char *path = xstrndup(cfg[i], (size_t)(colon - cfg[i]));
            unsigned mode = (unsigned)strtoul(colon + 1, NULL, 8);
            int found = 0;
            for (int j = 0; j < n; j++)
                if (strcmp(arr[j].path, path) == 0) { arr[j].mode = mode; found = 1; break; }
            if (!found) {
                if (n == cap) { cap = cap ? cap * 2 : 8; arr = xrealloc(arr, (size_t)cap * sizeof(*arr)); }
                arr[n].path = path;
                arr[n].mode = mode;
                n++;
            } else free(path);
        }
    }
    cfg_free_list(cfg, nc);
    /* CP19 精确期望（M2-D）：profile 期望值覆盖 /etc/shadow 模式；基线
     * 未含该路径时追加。期望值解析为八进制，非八进制/越界时忽略。 */
    const char *ev = profile_expected_value("permissions", "/etc/shadow");
    if (ev && *ev) {
        int oct_ok = 1;
        unsigned m = 0;
        for (const char *p = ev; *p; p++) {
            if (*p < '0' || *p > '7') { oct_ok = 0; break; }
            m = m * 8 + (unsigned)(*p - '0');
            if (m > 07777) { oct_ok = 0; break; }
        }
        if (oct_ok) {
            int found = 0;
            for (int i = 0; i < n; i++) {
                if (strcmp(arr[i].path, "/etc/shadow") == 0) { arr[i].mode = m; found = 1; break; }
            }
            if (!found) {
                if (n == cap) { cap = cap ? cap * 2 : 8; arr = xrealloc(arr, (size_t)cap * sizeof(*arr)); }
                arr[n].path = xstrdup("/etc/shadow");
                arr[n].mode = m;
                n++;
            }
        }
    }
    *out = arr;
    return n;
}

static void free_modes(struct mode_ent *arr, int n)
{
    for (int i = 0; i < n; i++) free((void *)arr[i].path);
    free(arr);
}

/* A-P1-6：组属主判定。组位授予读/写且世界位未同等授予时，组
 * 成员即获得额外访问：shadow/gshadow 只许 shadow 组（或 root），
 * 其余基线文件只许 root 组。gid 无法在 /etc/group 解析时不判
 * （夹具/外部目录服务），能解析为非特权组才 FAIL。 */
static const char *perm_group_name(long gid, char *buf, size_t n)
{
    char *c = NULL;
    if (eng_read(RP("/etc/group"), &c, NULL) != 0) return NULL;
    int nl = 0;
    char **lines = split_lines(c, &nl);
    const char *hit = NULL;
    for (int i = 0; i < nl && !hit; i++) {
        char *copy = xstrdup(lines[i]);
        char *f[4];
        int nf = ccs_split_colon(copy, f, 4);
        if (nf >= 3) {
            long g;
            if (parse_long_strict(f[2], &g) && g == gid) {
                snprintf(buf, n, "%s", f[0]);
                hit = buf;
            }
        }
        free(copy);
    }
    free_lines(lines, nl);
    free(c);
    return hit;
}
static int perm_group_bad(const char *path, unsigned cur, long gid,
                          char *gname, size_t gn)
{
    unsigned extra = (cur & 0070) >> 3;
    unsigned world = cur & 0007;
    if (!(extra & ~world)) return 0; /* 组位不超出世界位，无额外暴露 */
    if (gid == 0) return 0;
    if (!perm_group_name(gid, gname, gn)) return 0;
    if ((strcmp(path, "/etc/shadow") == 0 || strcmp(path, "/etc/gshadow") == 0) &&
        strcmp(gname, "shadow") == 0) return 0;
    if (strcmp(path, "/etc/sudoers") == 0 && strcmp(gname, "sudo") == 0 &&
        !(cur & 0020)) return 0;
    return 1;
}
static int perm_has_acl(const char *path)
{
#ifdef __linux__
    /* POSIX ACL 以 system.posix_acl_access xattr 存在；只判存在性
     * 并 WARN 人工核（不解析 ACL 条目）。getxattr 声明在 sys/xattr.h，
     * 本文件未包含时用弱声明避免新增头文件依赖面。 */
    extern ssize_t getxattr(const char *, const char *, void *, size_t);
    return getxattr(path, "system.posix_acl_access", NULL, 0) > 0;
#else
    (void)path;
    return 0;
#endif
}
static int scan_permissions(struct findings *out)
{
    struct mode_ent *arr = NULL;
    int n = collect_modes(&arr);
    int checked = 0, bad = 0;
    for (int i = 0; i < n; i++) {
        char *path = rp_alloc(arr[i].path);
        struct stat lst, st;
        if (lstat(path, &lst) != 0) {
            if (arr[i].optional) { free(path); continue; }
            /* A-S-1：缺失按必要性分级——crontab/sshd_config 可选
             * 组件缺失只 WARN，账户库/sudoers 缺失 FAIL。 */
            int optional = strcmp(arr[i].path, "/etc/crontab") == 0 ||
                           strcmp(arr[i].path, "/etc/ssh/sshd_config") == 0;
            findings_add(out, optional ? F_WARN : F_FAIL,
                         "%s 缺失，无法判定权限基线%s", arr[i].path,
                         optional ? "（可选组件未安装）" : "");
            if (!optional) bad++;
            free(path);
            continue;
        }
        /* A-P1-6/D-P2-17：符号链接按目标判定（resolv.conf -> stub
         * 正常形态），链接本身 WARN，悬空链接 FAIL。 */
        int is_link = S_ISLNK(lst.st_mode);
        if (stat(path, &st) != 0) {
            findings_add(out, F_FAIL, "%s 为悬空符号链接，目标不存在", arr[i].path);
            bad++;
            free(path);
            continue;
        }
        if (is_link)
            findings_add(out, F_WARN, "%s 为符号链接（按目标判定权限，请确认目标可信）",
                         arr[i].path);
        checked++;
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur & ~arr[i].mode) {
            findings_add(out, F_FAIL, "%s 权限 %04o 宽于基线 %04o", arr[i].path, cur, arr[i].mode);
            bad++;
        }
        /* A-S-1：过严模式 WARN（shadow 000/passwd 600 可能破坏
         * NSS/pam_unix 或偏离 AK 精确口径）；只查属主读写位缺失与
         * 0644 类文件世界读缺失，0600 shadow 不报。 */
        if (((arr[i].mode & 0600) & ~cur) ||
            ((arr[i].mode & 0004) && !(cur & 0004) && (arr[i].mode & 0040) &&
             (strcmp(arr[i].path, "/etc/passwd") == 0 ||
              strcmp(arr[i].path, "/etc/group") == 0)))
            findings_add(out, F_WARN, "%s 权限 %04o 严于基线 %04o（可能破坏服务读取或偏离 AK 精确口径）",
                         arr[i].path, cur, arr[i].mode);
        if (st.st_uid != 0) {
            findings_add(out, F_FAIL, "%s 属主 uid=%u（应为 root）", arr[i].path, (unsigned)st.st_uid);
            bad++;
        }
        char gname[64] = "";
        if (perm_group_bad(arr[i].path, cur, (long)st.st_gid, gname, sizeof(gname))) {
            findings_add(out, F_FAIL, "%s 组属主为 %s（gid=%u），该组成员可经组位访问（应为 %s）",
                         arr[i].path, gname, (unsigned)st.st_gid,
                         (strcmp(arr[i].path, "/etc/shadow") == 0 ||
                          strcmp(arr[i].path, "/etc/gshadow") == 0) ? "shadow/root" : "root");
            bad++;
        }
        if (perm_has_acl(path))
            findings_add(out, F_WARN, "%s 存在 POSIX ACL，模式位之外的授权须人工核查（getfacl）",
                         arr[i].path);
        free(path);
    }
    if (bad == 0) findings_add(out, F_PASS, "权限基线 %d 个文件全部符合（不宽于基线、属主 root、组属主合格）", checked);
    free_modes(arr, n);
    return 0;
}

static int fix_permissions(struct txn *t)
{
    struct mode_ent *arr = NULL;
    int n = collect_modes(&arr);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
    /* 排队一步 argv（深拷贝语义同旧代码：av 数组与 av[2] 路径串
     * 由调用方在排队后释放，av[1] 模式串仅 chmod 时释放）。 */
    for (int i = 0; i < n; i++) {
        char *path = rp_alloc(arr[i].path);
        struct stat st;
        if (stat(path, &st) != 0) { free(path); continue; }
        int need_chown = st.st_uid != 0;
        char gname[64] = "";
        unsigned cur = (unsigned)(st.st_mode & 07777);
        int need_chgrp = perm_group_bad(arr[i].path, cur, (long)st.st_gid,
                                        gname, sizeof(gname));
        const char *want_group =
            (strcmp(arr[i].path, "/etc/shadow") == 0 ||
             strcmp(arr[i].path, "/etc/gshadow") == 0) ? "shadow" : "root";
        if ((need_chown || need_chgrp) && geteuid() != 0 && !txn_is_dry_run(t)) {
            fprintf(stderr, "permissions: 非 root（euid=%d）无法 chown/chgrp %s，"
                            "已跳过属主修复（复扫仍报 FAIL，须以 root 运行 fix）；"
                            "模式修复照常排队\n",
                    (int)geteuid(), arr[i].path);
            need_chown = need_chgrp = 0;
        }
        if (need_chown || need_chgrp) {
            const char **av = xmalloc(4 * sizeof(char *));
            av[0] = "chown";
            av[1] = need_chown && need_chgrp ? str_fmt("root:%s", want_group)
                    : need_chgrp ? str_fmt(":%s", want_group) : NULL;
            if (!av[1]) av[1] = "root";
            av[2] = path;
            av[3] = NULL;
            if (nsteps == capsteps) {
                capsteps = capsteps ? capsteps * 2 : 8;
                steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
            }
            memset(&steps[nsteps], 0, sizeof(struct txn_step));
            steps[nsteps].argv = (const char **)av;
            steps[nsteps].onfail = ONFAIL_ABORT;
            nsteps++;
            path = rp_alloc(arr[i].path);
        }
        if ((cur & ~arr[i].mode)) {
            if (nsteps == capsteps) {
                capsteps = capsteps ? capsteps * 2 : 8;
                steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
            }
            const char **av = xmalloc(4 * sizeof(char *));
            av[0] = "chmod";
            av[1] = str_fmt("%o", arr[i].mode);
            av[2] = path;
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
    for (int k = 0; k < nsteps; k++) {
        const char **av = steps[k].argv;
        if (strcmp(av[0], "chmod") == 0) free((void *)av[1]);
        else if (strcmp(av[1], "root") != 0) free((void *)av[1]);
        free((void *)av[2]);
        free((void *)av);
    }
    free(steps);
    free_modes(arr, n);
    return nsteps ? 0 : 2;
}

/* ================= 13. setuid SUID 基线 ================= */
static const char *const SUID_BASELINE[] = {
    "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/chsh", "/usr/bin/chfn",
    "/usr/bin/newgrp", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/pkexec",
    "/usr/bin/fusermount", "/usr/bin/fusermount3", "/usr/bin/crontab", "/usr/bin/at",
    "/usr/bin/chage", "/usr/bin/expiry", "/usr/bin/gpasswd", "/usr/bin/wall", "/usr/bin/write",
    "/usr/bin/newuidmap", "/usr/bin/newgidmap", "/usr/bin/ssh-agent",
    "/usr/sbin/unix_chkpwd", "/usr/sbin/pam_extrausers_chkpwd",
    /* B-P1-3：发行版合法 SGID（2755），chmod -s 会破坏 MTA/locate/拨号 */
    "/usr/sbin/exim4", "/usr/bin/mlocate", "/usr/bin/plocate",
    "/usr/sbin/pppd", "/usr/bin/dotlockfile", "/usr/bin/bsd-write",
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/usr/bin/ssh-keysign", "/usr/lib/openssh/ssh-keysign",
    "/usr/bin/crontab", "/usr/bin/at", "/usr/bin/wall",
    NULL
};
static const char *const SUID_WALK_DIRS[] = {
    "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", NULL
};

struct suid_hit { char *orig; unsigned mode; unsigned long long key; };
struct suid_hits { struct suid_hit *v; int n, cap; };

static void suid_walk(const char *real_base, const char *orig_base, int depth, struct suid_hits *hits)
{
    if (depth > 6) return;
    DIR *d = opendir(real_base);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *real = str_fmt("%s/%s", real_base, de->d_name);
        char *orig = str_fmt("%s/%s", orig_base, de->d_name);
        struct stat st;
        if (lstat(real, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                suid_walk(real, orig, depth + 1, hits);
            } else if (S_ISREG(st.st_mode) && (st.st_mode & 06000)) {
                /* usrmerge 系统 /bin 是 /usr/bin 的链接：按 (dev,ino) 去重，
                 * 避免同一文件以 /bin 与 /usr/bin 两条路径重复上报/误判 */
                unsigned long long key = ((unsigned long long)(unsigned)st.st_dev << 32) |
                                         (unsigned long long)(unsigned)st.st_ino;
                int seen = 0;
                for (int i = 0; i < hits->n; i++) if (hits->v[i].key == key) seen = 1;
                if (!seen) {
                    if (hits->n == hits->cap) {
                        hits->cap = hits->cap ? hits->cap * 2 : 32;
                        hits->v = xrealloc(hits->v, (size_t)hits->cap * sizeof(struct suid_hit));
                    }
                    hits->v[hits->n].orig = orig;
                    hits->v[hits->n].mode = (unsigned)(st.st_mode & 07777);
                    hits->v[hits->n].key = key;
                    hits->n++;
                    orig = NULL;
                }
            }
        }
        free(real);
        free(orig);
    }
    closedir(d);
}

static int suid_allowed(const char *orig, char **extra, int nextra)
{
    for (int i = 0; SUID_BASELINE[i]; i++)
        if (strcmp(SUID_BASELINE[i], orig) == 0) return 1;
    if (extra && cfg_list_has(extra, nextra, orig)) return 1;
    return 0;
}

static int scan_setuid(struct findings *out)
{
    struct suid_hits hits = {0};
    for (int i = 0; SUID_WALK_DIRS[i]; i++) {
        char *real = rp_alloc(SUID_WALK_DIRS[i]);
        suid_walk(real, SUID_WALK_DIRS[i], 0, &hits);
        free(real);
    }
    int nextra = 0;
    char **extra = cfg_get_list("linux.setuid", "allowed_suid", &nextra);
    int bad = 0;
    for (int i = 0; i < hits.n; i++) {
        if (!suid_allowed(hits.v[i].orig, extra, nextra)) {
            findings_add(out, F_FAIL, "基线外 SUID/SGID 文件：%s（%04o）", hits.v[i].orig, hits.v[i].mode);
            bad++;
        }
    }
    /* 反向护栏：基线文件丢了 suid 位只 WARN，不自动加回 */
    for (int i = 0; SUID_BASELINE[i]; i++) {
        char *real = rp_alloc(SUID_BASELINE[i]);
        struct stat st;
        if (lstat(real, &st) == 0 && S_ISREG(st.st_mode) && !(st.st_mode & 06000))
            findings_add(out, F_WARN, "基线 SUID 文件权限位缺失：%s", SUID_BASELINE[i]);
        free(real);
    }
    if (bad > 64) findings_add(out, F_WARN, "基线外 SUID/SGID 共 %d 个，fix 单次上限 64，修复后请复扫", bad);
    if (bad == 0) findings_add(out, F_PASS, "SUID/SGID 扫描共 %d 个文件，全部在基线内", hits.n);
    for (int i = 0; i < hits.n; i++) free(hits.v[i].orig);
    free(hits.v);
    cfg_free_list(extra, nextra);
    return 0;
}

static int fix_setuid(struct txn *t)
{
    /* B-P1-3：chmod -s 不可回滚，需 destructive 门；未开门只 scan 列清单 */
    if (!cfg_get_bool("core", "destructive", 0)) {
        ccs_fix_skip_reason_set("destructive 未开启，setuid chmod -s 被门控跳过（scan 已列基线外清单，上限 64/次）");
        return 2;
    }
    struct suid_hits hits = {0};
    for (int i = 0; SUID_WALK_DIRS[i]; i++) {
        char *real = rp_alloc(SUID_WALK_DIRS[i]);
        suid_walk(real, SUID_WALK_DIRS[i], 0, &hits);
        free(real);
    }
    int nextra = 0;
    char **extra = cfg_get_list("linux.setuid", "allowed_suid", &nextra);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
    for (int i = 0; i < hits.n && nsteps < 64; i++) {
        if (suid_allowed(hits.v[i].orig, extra, nextra)) continue;
        if (nsteps == capsteps) {
            capsteps = capsteps ? capsteps * 2 : 8;
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
        }
        const char **av = xmalloc(4 * sizeof(char *));
        av[0] = "chmod"; av[1] = "-s"; av[2] = rp_alloc(hits.v[i].orig); av[3] = NULL;
        memset(&steps[nsteps], 0, sizeof(struct txn_step));
        steps[nsteps].argv = (const char **)av;
        steps[nsteps].onfail = ONFAIL_ABORT;
        nsteps++;
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 1);
    /* txn 已深拷贝每步的 argv 数组与字符串；释放调用方自己的副本
     *（av[2] 是 rp_alloc 的路径；av[0]/av[1] 是字面量）。 */
    for (int k = 0; k < nsteps; k++) {
        const char **av = steps[k].argv;
        free((void *)av[2]);
        free((void *)av);
    }
    free(steps);
    for (int i = 0; i < hits.n; i++) free(hits.v[i].orig);
    free(hits.v);
    cfg_free_list(extra, nextra);
    return nsteps ? 0 : 2;
}

/* ================= 14. sysctl 内核参数 ================= */
static const char *const SYSCTL_BASELINE[] = {
    "net.ipv4.ip_forward=0",
    "net.ipv4.conf.all.send_redirects=0",
    "net.ipv4.conf.all.accept_redirects=0",
    "net.ipv4.conf.all.accept_source_route=0",
    "net.ipv4.conf.all.log_martians=1",
    "net.ipv4.icmp_echo_ignore_broadcasts=1",
    "net.ipv4.conf.all.rp_filter=1",
    "kernel.randomize_va_space=2",
    "fs.suid_dumpable=0",
    /* v2 补充（CIS 内核运行时加固）。写法约定：
     *   ">=N"  目标为"不低于 N"（CIS 对 ptrace_scope/kptr_restrict 即为"N 或更高"）；
     *   "?"前缀 参数在部分内核/发行版不存在是正常的（如 Ubuntu 24.04 基座的 AppArmor
     *          参数在 Debian 上没有），缺失时静默跳过，不报"参数不存在"。 */
    "fs.protected_hardlinks=1",
    "fs.protected_symlinks=1",
    "kernel.yama.ptrace_scope=>=1",
    "kernel.dmesg_restrict=1",
    "kernel.kptr_restrict=>=2",
    "?kernel.apparmor_restrict_unprivileged_unconfined=1",
    NULL
};

static void split_kv(const char *kv, char *key, size_t ksz, char *val, size_t vsz);

/* 解析基线条目：去掉可选标记 '?'；want 以 ">=" 开头时 *minimum=1，want 指向数字部分 */
static void sysctl_parse_entry(const char *entry, char *key, size_t ksz, char *want, size_t wsz,
                               int *optional, int *minimum)
{
    const char *e = entry;
    *optional = 0;
    *minimum = 0;
    if (*e == '?') { *optional = 1; e++; }
    char w[64];
    split_kv(e, key, ksz, w, sizeof(w));
    if (w[0] == '>' && w[1] == '=') { *minimum = 1; snprintf(want, wsz, "%s", w + 2); }
    else snprintf(want, wsz, "%s", w);
}

/* 当前值是否满足目标：minimum 时按整数比较（当前值非数字视为不满足） */
static int sysctl_value_ok(const char *cur, const char *want, int minimum)
{
    if (!minimum) return strcmp(cur, want) == 0;
    char *e1 = NULL, *e2 = NULL;
    long c = strtol(cur, &e1, 10), w = strtol(want, &e2, 10);
    if (e1 == cur || e2 == want) return 0;
    return c >= w;
}

/* 自检钩子：基线条目（含 '?' 前缀与 ">=" 目标写法）与当前值的比对；生产路径不调用。
 * 返回 1=满足 0=不满足；*optional_out 回报条目是否带 '?'。 */
int ccs_test_sysctl_entry_ok(const char *entry, const char *cur, int *optional_out)
{
    char key[128], want[64];
    int optional, minimum;
    sysctl_parse_entry(entry, key, sizeof(key), want, sizeof(want), &optional, &minimum);
    if (optional_out) *optional_out = optional;
    return sysctl_value_ok(cur, want, minimum);
}

static int collect_sysctl(struct strvec *out)
{
    /* P2-19/疑似10 合并语义：默认基线 + 配置同键覆盖/异键追加；
     * 旧替换语义只写一条 params 即丢全部 16 条基线。 */
    for (int i = 0; SYSCTL_BASELINE[i]; i++) sv_push_dup(out, SYSCTL_BASELINE[i]);
    int nc = 0;
    char **cfg = cfg_get_list("linux.sysctl", "params", &nc);
    if (cfg && nc > 0) {
        for (int i = 0; i < nc; i++) {
            char key[128], want[64];
            int optional, minimum;
            sysctl_parse_entry(cfg[i], key, sizeof(key), want, sizeof(want), &optional, &minimum);
            int found = 0;
            for (size_t j = 0; j < out->n; j++) {
                char k2[128], w2[64];
                int o2, m2;
                sysctl_parse_entry(out->v[j], k2, sizeof(k2), w2, sizeof(w2), &o2, &m2);
                if (strcmp(k2, key) == 0) {
                    free(out->v[j]);
                    out->v[j] = xstrdup(cfg[i]);
                    found = 1;
                    break;
                }
            }
            if (!found) sv_push_dup(out, cfg[i]);
        }
    }
    cfg_free_list(cfg, nc);
    /* P1-15：Mint Q27 tcp_rfc1337=1（Debian Key 无此项，按平台区分；
     * cp-mint profile 亦以 EV 声明，下方 EV 覆盖同键）。 */
    if (is_mint_distro()) {
        int found = 0;
        for (size_t j = 0; j < out->n; j++) {
            char k2[128], w2[64];
            int o2, m2;
            sysctl_parse_entry(out->v[j], k2, sizeof(k2), w2, sizeof(w2), &o2, &m2);
            if (strcmp(k2, "net.ipv4.tcp_rfc1337") == 0) found = 1;
        }
        if (!found) sv_push_dup(out, "net.ipv4.tcp_rfc1337=1");
    }
    /* CP19 精确期望（M2-D）：profile 期望值覆盖基线/配置对应键；基线
     * 未含的键追加（tcp_syncookies/tcp_rfc1337 不在 SYSCTL_BASELINE 中）。 */
    static const char *const ev_keys[] = {
        "net.ipv4.tcp_syncookies", "net.ipv4.ip_forward",
        "net.ipv4.tcp_rfc1337", NULL
    };
    for (int k = 0; ev_keys[k]; k++) {
        const char *ev = profile_expected_value("sysctl", ev_keys[k]);
        if (!ev || !*ev) continue;
        char *entry = str_fmt("%s=%s", ev_keys[k], ev);
        int replaced = 0;
        for (size_t i = 0; i < out->n; i++) {
            char key[128], want[64];
            int optional, minimum;
            sysctl_parse_entry(out->v[i], key, sizeof(key), want, sizeof(want), &optional, &minimum);
            if (strcmp(key, ev_keys[k]) == 0) {
                free(out->v[i]);
                out->v[i] = entry;
                replaced = 1;
                break;
            }
        }
        if (!replaced) sv_push(out, entry);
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

static int sysctl_current(const char *key, char *buf, size_t bufsz)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "/proc/sys/");
    size_t off = strlen(path);
    for (const char *p = key; *p && off < sizeof(path) - 1; p++)
        path[off++] = *p == '.' ? '/' : *p;
    path[off] = '\0';
    char *content = NULL;
    /* RP()：假根下读 <root>/proc/sys/...（自检夹具），生产环境 RP 为恒等。
     * 旧实现直接 eng_read，读的是宿主真实 /proc/sys，自检无法夹具化、
     * 结果随宿主而变（审查 P2）。 */
    if (eng_read(RP(path), &content, NULL) != 0) return -1;
    char *t = trim(content);
    snprintf(buf, bufsz, "%s", t);
    free(content);
    return 0;
}

/* A-P2-1：sysctl 落盘生效值解析。procps 序：/etc/sysctl.d 下 .conf 字典序，
 * 然后 /etc/sysctl.conf（后覆盖先）；同文件末行覆盖；注释行不计；
 * 键值分隔 '=' 或空白，值取首 token。返回 1 找到并填 buf。 */
static int sysctl_persistent_value_in(const char *content, const char *key,
                                      char *buf, size_t bufsz)
{
    int found = 0, n = 0;
    char **lines = split_lines(content, &n);
    size_t kl = strlen(key);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == ';' || *p == '\0') continue;
        if (*p == '-') p++; /* sysctl.d 的 -key 容错前缀 */
        /* A-P2-1：slash 形式键 net/ipv4/tcp_rfc1337 与点形式等价。 */
        {
            size_t ki = 0;
            while (ki < kl && p[ki] &&
                   (p[ki] == key[ki] || (p[ki] == '/' && key[ki] == '.'))) ki++;
            if (ki != kl) continue;
        }
        const char *v = p + kl;
        if (*v != ' ' && *v != '\t' && *v != '=') continue;
        while (*v == ' ' || *v == '\t' || *v == '=') v++;
        const char *e = v;
        while (*e && *e != ' ' && *e != '\t' && *e != '#') e++;
        if (e == v) continue;
        size_t len = (size_t)(e - v);
        if (len >= bufsz) len = bufsz - 1;
        memcpy(buf, v, len);
        buf[len] = '\0';
        found = 1;
    }
    free_lines(lines, n);
    return found;
}
static int name_cmp_qsort(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}
/* A-P2-1：systemd-sysctl 落盘序。目录优先级 /etc > /run >
 * /usr/local/lib > /usr/lib > /lib（同 basename 高优先级遮蔽
 * 低优先级），文件按 basename 字典序依次应用、后胜；
 * /etc/sysctl.conf 经 99-sysctl.conf 链接参与字典序（zzz.conf
 * 在其后胜出，旧 procps 序把 sysctl.conf 放最后会假 PASS）。 */
struct sysctl_file_ent { char *base; char *path; int prio; };
static int sysctl_ent_cmp(const void *a, const void *b)
{
    return strcmp(((const struct sysctl_file_ent *)a)->base,
                  ((const struct sysctl_file_ent *)b)->base);
}
static int sysctl_collect_files(struct sysctl_file_ent **out)
{
    static const char *const dirs[] = {
        "/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d",
        "/usr/lib/sysctl.d", "/lib/sysctl.d", NULL
    };
    struct sysctl_file_ent *ents = NULL;
    int n = 0, cap = 0;
    for (int d = 0; dirs[d]; d++) {
        char *dir = rp_alloc(dirs[d]);
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(dir, &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".conf")) continue;
                int seen = 0;
                for (int j = 0; j < n; j++)
                    if (strcmp(ents[j].base, names[i]) == 0) seen = 1;
                if (seen) continue; /* 高优先级目录已遮蔽 */
                if (n == cap) {
                    cap = cap ? cap * 2 : 16;
                    ents = xrealloc(ents, (size_t)cap * sizeof(*ents));
                }
                ents[n].base = xstrdup(names[i]);
                ents[n].path = str_fmt("%s/%s", dirs[d], names[i]);
                ents[n].prio = d;
                n++;
            }
            eng_listdir_free(names, nn);
        }
        free(dir);
    }
    /* sysctl.conf 以 99-sysctl.conf 身份参与；已有同名文件时以它为准。 */
    int have99 = 0;
    for (int j = 0; j < n; j++)
        if (strcmp(ents[j].base, "99-sysctl.conf") == 0) have99 = 1;
    if (!have99 && eng_is_regular_file(RP("/etc/sysctl.conf"))) {
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            ents = xrealloc(ents, (size_t)cap * sizeof(*ents));
        }
        ents[n].base = xstrdup("99-sysctl.conf");
        ents[n].path = xstrdup("/etc/sysctl.conf");
        ents[n].prio = 0;
        n++;
    }
    if (n > 1) qsort(ents, (size_t)n, sizeof(*ents), sysctl_ent_cmp);
    *out = ents;
    return n;
}
static void sysctl_free_files(struct sysctl_file_ent *ents, int n)
{
    for (int i = 0; i < n; i++) { free(ents[i].base); free(ents[i].path); }
    free(ents);
}
static int sysctl_persistent_value(const char *key, char *buf, size_t bufsz)
{
    struct sysctl_file_ent *ents = NULL;
    int n = sysctl_collect_files(&ents);
    int found = 0;
    for (int i = 0; i < n; i++) {
        char *content = NULL;
        if (eng_read(RP(ents[i].path), &content, NULL) == 0) {
            if (sysctl_persistent_value_in(content, key, buf, bufsz)) found = 1;
            free(content);
        }
    }
    sysctl_free_files(ents, n);
    return found;
}

static int scan_sysctl(struct findings *out)
{
    struct strvec params = {0};
    collect_sysctl(&params);
    int bad = 0;
    for (size_t i = 0; i < params.n; i++) {
        char key[128], want[64], cur[128];
        int optional, minimum;
        sysctl_parse_entry(params.v[i], key, sizeof(key), want, sizeof(want), &optional, &minimum);
        if (sysctl_current(key, cur, sizeof(cur)) != 0) {
            if (!optional) findings_add(out, F_WARN, "内核参数不存在：%s", key);
            continue;
        }
        if (!sysctl_value_ok(cur, want, minimum)) {
            findings_add(out, F_FAIL, "%s = %s（目标 %s%s）", key, cur, minimum ? "不低于 " : "", want);
            bad++;
        }
        /* EV 键 + ASLR 加落盘核对：运行时对但落盘错/缺失，重启回退 */
        int is_ev = profile_expected_value("sysctl", key) != NULL ||
                    strcmp(key, "kernel.randomize_va_space") == 0;
        if (is_ev) {
            char pv[128] = "";
            if (!sysctl_persistent_value(key, pv, sizeof(pv))) {
                findings_add(out, F_WARN, "%s 未落盘持久化（sysctl.d/sysctl.conf 无此键，重启回退）", key);
            } else if (!sysctl_value_ok(pv, want, minimum)) {
                findings_add(out, F_FAIL, "%s 落盘值 %s（目标 %s%s，重启后生效）",
                             key, pv, minimum ? "不低于 " : "", want);
                bad++;
            }
        }
    }
    if (bad == 0) findings_add(out, F_PASS, "%d 个内核参数全部符合基线", (int)params.n);
    sv_free(&params);
    return 0;
}

/* 落盘修复排队：99 文件 + sysctl.conf + 字典序更靠后的坏值文件。 */
static void queue_sysctl_persist_fix(struct txn *t, const char *key,
                                     const char *want, int minimum)
{
    char *line = str_fmt("%s = %s", key, want);
    txn_queue_fs_set(t, RP("/etc/sysctl.d/99-ccs-audit.conf"), key, line);
    if (eng_is_regular_file(RP("/etc/sysctl.conf")))
        txn_queue_fs_set(t, RP("/etc/sysctl.conf"), key, line);
    struct sysctl_file_ent *ents = NULL;
    int ne = sysctl_collect_files(&ents);
    for (int e = 0; e < ne; e++) {
        if (strcmp(ents[e].base, "99-ccs-audit.conf") <= 0) continue;
        char *content = NULL;
        char fv[128] = "";
        if (eng_read(RP(ents[e].path), &content, NULL) != 0) continue;
        int has = sysctl_persistent_value_in(content, key, fv, sizeof(fv));
        free(content);
        if (!has || sysctl_value_ok(fv, want, minimum)) continue;
        if (strncmp(ents[e].path, "/etc/", 5) == 0) {
            txn_queue_fs_set(t, RP(ents[e].path), key, line);
        } else {
            char *mask = str_fmt("/etc/sysctl.d/%s", ents[e].base);
            txn_queue_fs_set(t, RP(mask), key, line);
            free(mask);
        }
    }
    sysctl_free_files(ents, ne);
    free(line);
}
static int fix_sysctl(struct txn *t)
{
    struct strvec params = {0};
    collect_sysctl(&params);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0, queued_fs = 0;
    for (size_t i = 0; i < params.n; i++) {
        char key[128], want[64], cur[128];
        int optional, minimum;
        sysctl_parse_entry(params.v[i], key, sizeof(key), want, sizeof(want), &optional, &minimum);
        (void)optional;
        if (sysctl_current(key, cur, sizeof(cur)) != 0) continue;
        char pv[128] = "";
        int have_pv = sysctl_persistent_value(key, pv, sizeof(pv));
        int runtime_ok = sysctl_value_ok(cur, want, minimum);
        int is_ev = profile_expected_value("sysctl", key) != NULL ||
                    strcmp(key, "kernel.randomize_va_space") == 0;
        int persist_ok = !is_ev || (have_pv && sysctl_value_ok(pv, want, minimum));
        if (runtime_ok && persist_ok) continue;
        queued_fs = 1;
        queue_sysctl_persist_fix(t, key, want, minimum);
        if (runtime_ok) continue; /* 只落盘，不必 sysctl -w */
        if (nsteps == capsteps) {
            capsteps = capsteps ? capsteps * 2 : 8;
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
        }
        const char **av = xmalloc(4 * sizeof(char *));
        av[0] = "sysctl"; av[1] = "-w"; av[2] = str_fmt("%s=%s", key, want); av[3] = NULL;
        memset(&steps[nsteps], 0, sizeof(struct txn_step));
        steps[nsteps].argv = (const char **)av;
        steps[nsteps].onfail = ONFAIL_CONTINUE; /* 运行时应用失败可容忍，落盘为准 */
        nsteps++;
    }
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 0);
    /* txn 已深拷贝每步的 argv 数组与字符串；释放调用方自己的副本
     *（av[2] 是 str_fmt 的 "key=want" 串；av[0]/av[1] 是字面量）。 */
    for (int k = 0; k < nsteps; k++) {
        const char **av = steps[k].argv;
        free((void *)av[2]);
        free((void *)av);
    }
    free(steps);
    sv_free(&params);
    return (nsteps || queued_fs) ? 0 : 2;
}

/* ================= 15. unattended_upgrades 自动更新 ================= */
/* 20auto-upgrades 精确行取值（M2-D）：仅统计数据行（跳过注释/空行），
 * 键取末个数据行；值须为带引号的字面量加分号（APT 语法），如 "1"。
 * 返回 buf（值不含引号），未找到返回 NULL。 */
/* A-P2-5：apt 配置语法子集解析。支持：
 *   APT::Periodic::Update-Package-Lists "1";
 *   APT::Periodic::Update-Package-Lists 1;        （无引号）
 *   APT::Periodic { Update-Package-Lists "1"; };  （block 形态）
 *   APT { Periodic { Update-Package-Lists "1"; }; };
 * 值可带 '='；行注释与块注释剥离（引号内不剥）。末现生效。 */
static char *apt_strip_comments(const char *content)
{
    char *out = xstrdup(content);
    size_t n = strlen(out);
    int in_q = 0;
    for (size_t i = 0; i < n; i++) {
        if (in_q) {
            if (out[i] == '"') in_q = 0;
            continue;
        }
        if (out[i] == '"') { in_q = 1; continue; }
        if (out[i] == '/' && i + 1 < n && out[i + 1] == '/') {
            while (i < n && out[i] != '\n') out[i++] = ' ';
            i--;
        } else if (out[i] == '/' && i + 1 < n && out[i + 1] == '*') {
            out[i] = out[i + 1] = ' ';
            i += 2;
            while (i + 1 < n && !(out[i] == '*' && out[i + 1] == '/')) {
                if (out[i] != '\n') out[i] = ' ';
                i++;
            }
            if (i + 1 < n) { out[i] = out[i + 1] = ' '; i++; }
        } else if (out[i] == '#') {
            /* 行首 # 注释（apt 容忍）；行内 # 不剥。 */
            size_t j = i;
            int line_start = 1;
            while (j > 0 && out[j - 1] != '\n') {
                if (out[j - 1] != ' ' && out[j - 1] != '\t') line_start = 0;
                j--;
            }
            if (line_start) {
                while (i < n && out[i] != '\n') out[i++] = ' ';
                i--;
            }
        }
    }
    return out;
}
static int apt_ident_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ':' ||
           c == '.' || c == '/';
}
static const char *apt_periodic_value(const char *content, const char *key, char *buf, size_t bufsz)
{
    char *clean = apt_strip_comments(content);
    const char *hit = NULL;
    /* scope 栈：block 名逐层拼接（APT + Periodic -> APT::Periodic） */
    char scope[256] = "";
    size_t scope_len_stack[16];
    int depth = 0;
    const char *p = clean;
    while (*p) {
        while (*p && !apt_ident_char(*p) && *p != '{' && *p != '}' && *p != '"') p++;
        if (!*p) break;
        if (*p == '}') {
            if (depth > 0) {
                depth--;
                scope[scope_len_stack[depth]] = '\0';
            }
            p++;
            continue;
        }
        if (*p == '{' || *p == '"') { p++; continue; }
        const char *st = p;
        while (apt_ident_char(*p)) p++;
        size_t ilen = (size_t)(p - st);
        char ident[256];
        if (ilen >= sizeof(ident)) ilen = sizeof(ident) - 1;
        memcpy(ident, st, ilen);
        ident[ilen] = '\0';
        const char *q = p;
        while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
        if (*q == '{') {
            if (depth < 16) {
                scope_len_stack[depth] = strlen(scope);
                size_t sl = strlen(scope);
                if (sl && sl + 2 < sizeof(scope)) {
                    scope[sl] = ':'; scope[sl + 1] = ':'; scope[sl + 2] = '\0';
                    sl += 2;
                }
                size_t il2 = strlen(ident);
                if (sl + il2 >= sizeof(scope)) il2 = sizeof(scope) - sl - 1;
                memcpy(scope + sl, ident, il2);
                scope[sl + il2] = '\0';
                depth++;
            }
            p = q + 1;
            continue;
        }
        /* 完整键名 = scope::ident 或 ident 本身 */
        char full[512];
        if (scope[0]) snprintf(full, sizeof(full), "%s::%s", scope, ident);
        else snprintf(full, sizeof(full), "%s", ident);
        if (strcmp(full, key) != 0 && strcmp(ident, key) != 0) continue;
        if (*q == '=') {
            q++;
            while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
        }
        char val[128];
        if (*q == '"') {
            const char *e = strchr(q + 1, '"');
            if (!e) continue;
            size_t vl = (size_t)(e - (q + 1));
            if (vl >= sizeof(val)) vl = sizeof(val) - 1;
            memcpy(val, q + 1, vl);
            val[vl] = '\0';
            p = e + 1;
        } else {
            const char *e = q;
            while (*e && *e != ';' && *e != ' ' && *e != '\t' &&
                   *e != '\n' && *e != '\r' && *e != '}') e++;
            if (e == q) continue;
            size_t vl = (size_t)(e - q);
            if (vl >= sizeof(val)) vl = sizeof(val) - 1;
            memcpy(val, q, vl);
            val[vl] = '\0';
            p = e;
        }
        size_t vl2 = strlen(val);
        if (vl2 >= bufsz) vl2 = bufsz - 1;
        memcpy(buf, val, vl2);
        buf[vl2] = '\0';
        hit = buf;
    }
    free(clean);
    return hit;
}

/* apt.conf.d 文件名有效性（apt.conf(5)）：仅字母数字与 -_.，
 * 扩展名须为空或 .conf；.dpkg-old/~ 等一律被 apt 忽略。 */
static int apt_confd_name_ok(const char *name)
{
    if (!name || !*name || name[0] == '.') return 0;
    for (const char *p = name; *p; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    const char *dot = strrchr(name, '.');
    if (dot && strcmp(dot, ".conf") != 0) return 0;
    return 1;
}

/* A-P2-7：apt 配置序取末值：/etc/apt/apt.conf 先，apt.conf.d 字典序后，
 * 后文件覆盖先文件（20auto-upgrades 的 "1" 可被 99override 的 "0" 覆盖）。
 * A-P2-5：只读 apt 实际会读的文件名。 */
static const char *apt_periodic_effective(const char *key, char *buf, size_t bufsz)
{
    const char *hit = NULL;
    char *content = NULL;
    if (eng_read(RP("/etc/apt/apt.conf"), &content, NULL) == 0) {
        if (apt_periodic_value(content, key, buf, bufsz)) hit = buf;
        free(content);
    }
    char **names = NULL; size_t nn = 0;
    char *dir = rp_alloc("/etc/apt/apt.conf.d");
    if (eng_listdir(dir, &names, &nn) == 0) {
        qsort(names, nn, sizeof(char *), name_cmp_qsort);
        for (size_t i = 0; i < nn; i++) {
            if (!apt_confd_name_ok(names[i])) continue;
            char *path = str_fmt("%s/%s", dir, names[i]);
            content = NULL;
            if (eng_read(path, &content, NULL) == 0) {
                if (apt_periodic_value(content, key, buf, bufsz)) hit = buf;
                free(content);
            }
            free(path);
        }
        eng_listdir_free(names, nn);
    }
    free(dir);
    return hit;
}

static int scan_unattended_upgrades(struct findings *out)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) {
        findings_add(out, F_UNSUPPORTED, "自动更新项仅支持 apt 平台（当前 pkg=%d）", (int)p->pkg);
        return 0;
    }
    const char *argv[] = {"dpkg-query", "-W", "-f=${Status}", "unattended-upgrades", NULL};
    EngResult r = eng_shell_argv(argv);
    int installed = r.rc == 0 && r.out && strstr(r.out, "install ok installed");
    eng_result_free(&r);
    if (!installed) findings_add(out, F_FAIL, "unattended-upgrades 软件包未安装");
    else findings_add(out, F_PASS, "unattended-upgrades 软件包已安装");
    char *content = NULL;
    (void)content;
    /* CP19 精确期望（M2-D，§7.5 Q17）：期望值经 EV 读取，缺省 "1"；
     * 判定按精确行（数据行末行生效，值须为带引号的字面量加分号），
     * 注释行/缺失/值不符一律 FAIL。 */
    const char *ev_upl = profile_expected_value("unattended_upgrades", "Update-Package-Lists");
    const char *ev_uu = profile_expected_value("unattended_upgrades", "Unattended-Upgrade");
    if (!ev_upl || !*ev_upl) ev_upl = "1";
    /* 疑似6 核实：Answer Key（Debian Q17）只要求 Update-Package-Lists "1"，
     * Unattended-Upgrade 是工具额外要求。无显式 EV 时缺失/不符只 WARN，
     * 不 FAIL（避免 Key 已满足仍误报）；profile 显式声明 EV 时按 FAIL。 */
    int uu_strict = (ev_uu && *ev_uu);
    if (!uu_strict) ev_uu = "1";
    char vu[32], vv[32];
    const char *upl = apt_periodic_effective("APT::Periodic::Update-Package-Lists", vu, sizeof(vu));
    const char *uu = apt_periodic_effective("APT::Periodic::Unattended-Upgrade", vv, sizeof(vv));
    if (!upl) findings_add(out, F_FAIL, "APT::Periodic::Update-Package-Lists 未设置精确值 \"%s\"（文件缺失或仅有注释行）", ev_upl);
    else if (strcmp(upl, ev_upl) != 0) findings_add(out, F_FAIL, "APT::Periodic::Update-Package-Lists=\"%s\"（目标 \"%s\"）", upl, ev_upl);
    else findings_add(out, F_PASS, "APT::Periodic::Update-Package-Lists=\"%s\" 符合目标", upl);
    if (!uu) findings_add(out, uu_strict ? F_FAIL : F_WARN, "APT::Periodic::Unattended-Upgrade 未设置精确值 \"%s\"（文件缺失或仅有注释行%s）", ev_uu, uu_strict ? "" : "；Answer Key 只要求 Update-Package-Lists，此为额外建议");
    else if (strcmp(uu, ev_uu) != 0) findings_add(out, uu_strict ? F_FAIL : F_WARN, "APT::Periodic::Unattended-Upgrade=\"%s\"（目标 \"%s\"%s）", uu, ev_uu, uu_strict ? "" : "；额外建议，非 Answer Key 要求");
    else findings_add(out, F_PASS, "APT::Periodic::Unattended-Upgrade=\"%s\" 符合目标", uu);
    if (upl && uu && strcmp(upl, ev_upl) == 0 && strcmp(uu, ev_uu) == 0)
        findings_add(out, F_PASS, "APT 周期性自动更新已启用");
    return 0;
}

/* 数据行（去前导空白后）是否以指定 APT 键开头（键后须为空白）。 */
static int apt_line_is_key(const char *line, const char *key)
{
    size_t klen = strlen(key);
    if (strncmp(line, key, klen) != 0) return 0;
    char c = line[klen];
    return c == ' ' || c == '\t';
}

static int fix_unattended_upgrades(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return 2;
    const char *pkgs[] = {"unattended-upgrades"};
    const char *ldd = cfg_get("core", "local_deb_dir");
    txn_queue_pkg_install(t, pkgs, 1, (ldd && *ldd) ? ldd : NULL);
    /* 期望值经 EV 读取，缺省 "1"（审查 P1：旧实现写死 "1" 无视 EV）。 */
    const char *ev_upl = profile_expected_value("unattended_upgrades", "Update-Package-Lists");
    const char *ev_uu = profile_expected_value("unattended_upgrades", "Unattended-Upgrade");
    if (!ev_upl || !*ev_upl) ev_upl = "1";
    /* B-P1-6：AK 只要求 Update-Package-Lists；无 EV 时不写 Unattended-Upgrade
     * （比赛期间自动升级占 apt 锁/重启服务）。 */
    int uu_strict = (ev_uu && *ev_uu);
    if (!uu_strict) ev_uu = "1";
    /* 只改两行，不动文件其余内容（审查 P1：旧实现 FS_WRITE 整文件覆写，
     * 会删掉 Download-Upgradeable-Packages、AutocleanInterval 等其他
     * 设置）；APT 取末行生效，故先删掉两键的全部旧数据行再追加新行，
     * 避免残留旧行继续生效。注释行原样保留。 */
    const char *path = RP("/etc/apt/apt.conf.d/20auto-upgrades");
    char *content = NULL;
    struct sbuf sb; sb_init(&sb);
    if (eng_read(path, &content, NULL) == 0 && content) {
        int n = 0;
        char **lines = split_lines(content, &n);
        for (int i = 0; i < n; i++) {
            if (line_is_data(lines[i])) {
                const char *tt = lines[i];
                while (*tt == ' ' || *tt == '\t') tt++;
                if (apt_line_is_key(tt, "APT::Periodic::Update-Package-Lists") ||
                    (uu_strict && apt_line_is_key(tt, "APT::Periodic::Unattended-Upgrade"))) continue;
            }
            sb_add(&sb, lines[i]);
            sb_add(&sb, "\n");
        }
        free_lines(lines, n);
        free(content);
    }
    sb_addf(&sb, "APT::Periodic::Update-Package-Lists \"%s\";\n", ev_upl);
    if (uu_strict)
        sb_addf(&sb, "APT::Periodic::Unattended-Upgrade \"%s\";\n", ev_uu);
    txn_queue_fs_write(t, path, sb.buf ? sb.buf : "");
    /* 后序覆盖文件（99override 等）会盖掉 20 的值：再写一份字典序靠后的
     * 99zzz 文件确保生效值与 scan 口径一致。 */
    {
        struct sbuf zb; sb_init(&zb);
        sb_addf(&zb, "APT::Periodic::Update-Package-Lists \"%s\";\n", ev_upl);
        if (uu_strict)
            sb_addf(&zb, "APT::Periodic::Unattended-Upgrade \"%s\";\n", ev_uu);
        txn_queue_fs_write(t, RP("/etc/apt/apt.conf.d/99zzz-ccs-auto-upgrades"),
                           zb.buf ? zb.buf : "");
        sb_free(&zb);
    }
    free(sb.buf);
    /* A-P2-5：字典序排在 99zzz 之后的文件（zzzz-override 等）
     * 仍会覆盖，旧 fix 不收敛。逐个有效 apt.conf.d 文件核对：
     * 其中键值与目标不符时删掉该键数据行（含 block 内短键行），
     * 其余内容原样保留。 */
    {
        char **names = NULL; size_t nn = 0;
        char *dir = rp_alloc("/etc/apt/apt.conf.d");
        if (eng_listdir(dir, &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!apt_confd_name_ok(names[i])) continue;
                if (strcmp(names[i], "20auto-upgrades") == 0 ||
                    strcmp(names[i], "99zzz-ccs-auto-upgrades") == 0) continue;
                char *fpath = str_fmt("%s/%s", dir, names[i]);
                char *fc = NULL;
                if (eng_read(fpath, &fc, NULL) != 0) { free(fpath); continue; }
                char vb[32];
                int bad_upl = apt_periodic_value(fc, "APT::Periodic::Update-Package-Lists",
                                                 vb, sizeof(vb)) &&
                              strcmp(vb, ev_upl) != 0;
                int bad_uu = uu_strict &&
                             apt_periodic_value(fc, "APT::Periodic::Unattended-Upgrade",
                                                vb, sizeof(vb)) &&
                             strcmp(vb, ev_uu) != 0;
                if (bad_upl || bad_uu) {
                    int ln = 0;
                    char **ll = split_lines(fc, &ln);
                    struct sbuf fb; sb_init(&fb);
                    for (int k = 0; k < ln; k++) {
                        int drop = 0;
                        if (line_is_data(ll[k])) {
                            if (bad_upl && strstr(ll[k], "Update-Package-Lists")) drop = 1;
                            if (bad_uu && strstr(ll[k], "Unattended-Upgrade")) drop = 1;
                        }
                        if (!drop) { sb_add(&fb, ll[k]); sb_add(&fb, "\n"); }
                    }
                    free_lines(ll, ln);
                    txn_queue_fs_write(t, fpath, fb.buf ? fb.buf : "");
                    sb_free(&fb);
                }
                free(fc);
                free(fpath);
            }
            eng_listdir_free(names, nn);
        }
        free(dir);
    }
    return 0;
}

/* ================= 16. accounts_hygiene 账户卫生 ================= */
static int scan_accounts_hygiene(struct findings *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    /* 重复 UID */
    for (int i = 0; i < pw.n; i++)
        for (int j = i + 1; j < pw.n; j++)
            if (pw.v[i].uid == pw.v[j].uid)
                findings_add(out, F_FAIL, "重复 UID %ld：%s 与 %s", pw.v[i].uid, pw.v[i].name, pw.v[j].name);
    /* passwd 中的空密码字段（空串=无密码登录） */
    for (int i = 0; i < pw.n; i++)
        if (pw.v[i].passwd && pw.v[i].passwd[0] == '\0')
            findings_add(out, F_FAIL, "/etc/passwd 中 %s 密码字段为空", pw.v[i].name);
    /* NIS '+' 条目 */
    const char *nis_files[] = {"/etc/passwd", "/etc/shadow", "/etc/group", NULL};
    for (int i = 0; nis_files[i]; i++)
        if (file_has_line_prefix(RP(nis_files[i]), "+") == 1)
            findings_add(out, F_FAIL, "%s 含 NIS '+' 兼容条目", nis_files[i]);
    /* shadow：空密码 */
    struct sh_list sh = {0};
    if (sh_load(&sh) == 0) {
        for (int i = 0; i < sh.n; i++)
            if (sh.v[i].pw && sh.v[i].pw[0] == '\0')
                findings_add(out, F_FAIL, "空密码账户：%s", sh.v[i].name);
        sh_free(&sh);
    } else {
        findings_add(out, F_WARN, "无法读取 /etc/shadow（需 root），跳过密码类检查");
    }
    /* GID 0 组成员（group 文件） */
    char *gcontent = NULL;
    if (eng_read(RP("/etc/group"), &gcontent, NULL) == 0) {
        int n = 0;
        char **lines = split_lines(gcontent, &n);
        for (int i = 0; i < n; i++) {
            /* group 行是冒号分隔：name:passwd:gid:members（空成员段保留） */
            char *f[4];
            char *copy = xstrdup(lines[i]);
            int nf = ccs_split_colon(copy, f, 4);
            if (nf == 4 && strtol(f[2], NULL, 10) == 0 && f[3][0]) {
                char *msave = NULL;
                for (char *m = strtok_r(f[3], ",", &msave); m; m = strtok_r(NULL, ",", &msave))
                    if (strcmp(m, "root") != 0)
                        findings_add(out, F_FAIL, "GID 0 组（%s）含额外成员：%s", f[0], m);
            }
            free(copy);
        }
        free_lines(lines, n);
        free(gcontent);
    }
    /* shadow 权限（P2-18：与 permissions 基线统一口径——0640 合格
     * （Debian Key Q14 chmod 640，shadow 组可读是发行版常态）；
     * 仅 other 位或组写/其他写才告警，不再与 permissions 自相矛盾。 */
    struct stat st;
    if (lstat(RP("/etc/shadow"), &st) == 0 && (st.st_mode & 0027) != 0)
        findings_add(out, F_WARN, "/etc/shadow 权限 %04o 过宽（目标 ≤0640：组可读可接受，其他可读或组/其他可写不可接受）", (unsigned)(st.st_mode & 07777));
    /* 系统账户带登录 shell */
    struct strvec shells = {0};
    for (int i = 0; i < pw.n; i++)
        if (pw.v[i].uid >= 1 && pw.v[i].uid < 1000 && is_login_shell(pw.v[i].shell))
            sv_push_dup(&shells, pw.v[i].name);
    if (shells.n > 0) {
        struct sbuf sb;
        sb_init(&sb);
        for (size_t i = 0; i < shells.n; i++) { if (i) sb_add(&sb, ", "); sb_add(&sb, shells.v[i]); }
        findings_add(out, F_WARN, "系统账户带登录 shell：%s", sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    sv_free(&shells);
    pw_free(&pw);
    return 0;
}

static int fix_accounts_hygiene(struct txn *t)
{
    /* NIS '+' 行：整文件过滤重写（FS_WRITE 自带备份/回滚） */
    const char *nis_files[] = {"/etc/passwd", "/etc/shadow", "/etc/group", NULL};
    for (int i = 0; nis_files[i]; i++) {
        if (file_has_line_prefix(RP(nis_files[i]), "+") != 1) continue;
        char *content = NULL;
        if (eng_read(RP(nis_files[i]), &content, NULL) != 0) continue;
        char *filtered = filter_out_prefix_lines(content, "+");
        txn_queue_fs_write(t, RP(nis_files[i]), filtered);
        free(filtered);
        free(content);
    }
    /* 空密码账户：usermod -L 锁定（argv 链） */
    struct sh_list sh = {0};
    if (sh_load(&sh) == 0) {
        struct txn_step *steps = NULL;
        int nsteps = 0, capsteps = 0;
        for (int i = 0; i < sh.n; i++) {
            if (!(sh.v[i].pw && sh.v[i].pw[0] == '\0')) continue;
            if (nsteps == capsteps) {
                capsteps = capsteps ? capsteps * 2 : 4;
                steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
            }
            /* D4-P2-17：用户名是数据，置 "--" 之后（数组扩一位）。 */
            const char **av = xmalloc(5 * sizeof(char *));
            av[0] = "usermod"; av[1] = "-L"; av[2] = "--"; av[3] = xstrdup(sh.v[i].name); av[4] = NULL;
            memset(&steps[nsteps], 0, sizeof(struct txn_step));
            steps[nsteps].argv = (const char **)av;
            steps[nsteps].onfail = ONFAIL_ABORT;
            nsteps++;
        }
        if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 1);
        /* txn_queue_run_steps 深拷贝 argv 数组与每个字符串，排队返回后即可
         * 释放调用方自己的 av 数组与其 xstrdup 的用户名串（字面量元素不释放）。 */
        for (int k = 0; k < nsteps; k++) {
            const char **av = steps[k].argv;
            free((void *)av[3]); /* xstrdup 的用户名在 av[3]（av[2] 是 "--" 字面量，不得释放） */
            free((void *)av);
        }
        free(steps);
        sh_free(&sh);
    }
    /* GID 0 组额外成员：过滤重写 /etc/group */
    char *gcontent = NULL;
    if (eng_read(RP("/etc/group"), &gcontent, NULL) == 0) {
        int n = 0;
        char **lines = split_lines(gcontent, &n);
        struct sbuf sb;
        sb_init(&sb);
        int changed = 0;
        for (int i = 0; i < n; i++) {
            /* gid==0 行：第 4 字段成员只保留 root（冒号分隔解析，空成员段保留） */
            char *copy = xstrdup(lines[i]);
            char *f[4];
            int nf = ccs_split_colon(copy, f, 4);
            if (nf == 4 && strtol(f[2], NULL, 10) == 0) {
                struct sbuf members;
                sb_init(&members);
                int kept = 0;
                char *msave = NULL;
                for (char *m = strtok_r(f[3], ",", &msave); m; m = strtok_r(NULL, ",", &msave)) {
                    if (strcmp(m, "root") != 0) { changed = 1; continue; }
                    if (kept) sb_add(&members, ",");
                    sb_add(&members, m);
                    kept = 1;
                }
                sb_addf(&sb, "%s:%s:%s:%s\n", f[0], f[1], f[2], members.buf ? members.buf : "");
                sb_free(&members);
            } else {
                sb_add(&sb, lines[i]); sb_add(&sb, "\n");
            }
            free(copy);
        }
        free_lines(lines, n);
        if (changed) txn_queue_fs_write(t, RP("/etc/group"), sb.buf ? sb.buf : "");
        sb_free(&sb);
        free(gcontent);
    }
    return 0;
}


/* ================= v2 扩围（公开来源：CIS Benchmark / Arch Wiki / Lynis 对照） =================
 * 通则同 M1：scan 只读；fix 只向 txn 排队；能力缺失 F_UNSUPPORTED；
 * usermod/systemctl/PKG 类动作不感知 CCS_AUDIT_ROOT，selftest 中只做 dry-run 验证。 */

/* ---------- v2 通用辅助 ---------- */
static int v2_exists(const char *abs) { return eng_is_regular_file(RP(abs)); } /* U4：普通文件语义 */
static int v2_dir_exists(const char *abs) { return eng_is_directory(RP(abs)); }
static int v2_exec_exists(const char *abs) { return eng_is_executable_file(RP(abs)); }
static int v2_any_exists(const char *abs)
{
    struct stat st;
    return abs && lstat(RP(abs), &st) == 0; /* 应不存在语义：任何类型都算存在 */
}

static int v2_read(const char *abs, char **out) { return eng_read(RP(abs), out, NULL); }

/* 读文件并做 kv 查找（malloc'd 或 NULL） */
static char *v2_kv(const char *abs, const char *key)
{
    char *content = NULL;
    if (v2_read(abs, &content) != 0) return NULL;
    char *v = kv_find(content, key);
    free(content);
    return v;
}

/* 文件含子串：1=有 0=无 -1=读失败 */
static int v2_contains(const char *abs, const char *needle)
{
    char *content = NULL;
    if (v2_read(abs, &content) != 0) return -1;
    int found = strstr(content, needle) != NULL;
    free(content);
    return found;
}

/* 非注释行含子串：1/0/-1 */
static int v2_data_line_contains(const char *abs, const char *needle)
{
    char *content = NULL;
    if (v2_read(abs, &content) != 0) return -1;
    int n = 0, found = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++)
        if (line_is_data(lines[i]) && strstr(lines[i], needle)) found = 1;
    free_lines(lines, n);
    free(content);
    return found;
}

static int v2_stat(const char *abs, struct stat *st)
{
    char *p = rp_alloc(abs);
    int rc = lstat(p, st);
    free(p);
    return rc;
}

/* 服务是否 enabled：沙箱根（CCS_AUDIT_ROOT）下改查 wants 链接（离线验证），
 * 否则走 eng_service。返回 1=enabled 0=未启用 -1=无法判定 */
static int v2_svc_enabled(const char *unit)
{
    const char *root = ccs_audit_root();
    if (root && *root) {
        char *w = str_fmt("/etc/systemd/system/multi-user.target.wants/%s.service", unit);
        int ex = v2_any_exists(w); /* wants 链接本身 */
        free(w);
        return ex ? 1 : 0;
    }
    int rc = eng_service(ENGSVC_IS_ENABLED, unit, NULL);
    if (rc == 0) return 1;
    if (rc == 1) return 0;
    return -1;
}

/* 排队一条 chmod（RP 路径，argv 直传，沙箱安全） */
static void v2_queue_chmod(struct txn *t, const char *rp_path, const char *modestr)
{
    const char **av = xmalloc(4 * sizeof(char *));
    av[0] = "chmod"; av[1] = xstrdup(modestr); av[2] = xstrdup(rp_path); av[3] = NULL;
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = (const char **)av;
    st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
    /* txn 已深拷贝 argv 数组与每个字符串；调用方释放自己的副本
     *（av[0] 是字面量，不释放）。 */
    free((void *)av[1]);
    free((void *)av[2]);
    free((void *)av);
}

static void v2_queue_chmod_octal(struct txn *t, const char *rp_path, unsigned mode)
{
    char ms[16];
    snprintf(ms, sizeof(ms), "%04o", mode);
    v2_queue_chmod(t, rp_path, ms);
}

/* 排队一条 systemctl enable（RUN 非必需步：失败不回滚文件修改） */
static void v2_queue_svc_enable(struct txn *t, const char *unit)
{
    const char **av = xmalloc(4 * sizeof(char *));
    av[0] = "systemctl"; av[1] = "enable"; av[2] = xstrdup(unit); av[3] = NULL;
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = (const char **)av;
    st.onfail = ONFAIL_CONTINUE;
    txn_queue_run_steps(t, &st, 1, 0);
    /* txn 已深拷贝 argv 数组与每个字符串；调用方释放自己的副本
     *（av[0]/av[1] 是字面量，不释放）。 */
    free((void *)av[2]);
    free((void *)av);
}

/* modprobe 禁用判定：modprobe.d 下 conf 文件或 /etc/modprobe.conf 中
 * 存在 "install <mod> /bin/true|false" 行（来源：CIS 1.1.1 模块禁用方法） */
static int v2_module_disabled(const char *mod)
{
    char pat[128];
    snprintf(pat, sizeof(pat), "install %s ", mod);
    char **names = NULL; size_t nn = 0;
    int found = 0;
    if (eng_listdir(RP("/etc/modprobe.d"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn && !found; i++) {
            if (!ends_with(names[i], ".conf")) continue;
            char *p = str_fmt("%s/%s", RP("/etc/modprobe.d"), names[i]);
            char *content = NULL;
            if (eng_read(p, &content, NULL) == 0) {
                int n = 0; char **lines = split_lines(content, &n);
                for (int j = 0; j < n; j++) {
                    const char *s = lines[j];
                    while (*s == ' ' || *s == '\t') s++;
                    if (strncmp(s, pat, strlen(pat)) == 0 &&
                        (strstr(s, "/bin/true") || strstr(s, "/bin/false"))) found = 1;
                }
                free_lines(lines, n);
                free(content);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    if (!found && v2_data_line_contains("/etc/modprobe.conf", pat) == 1) {
        char *content = NULL;
        if (v2_read("/etc/modprobe.conf", &content) == 0) {
            if (strstr(content, "/bin/true") || strstr(content, "/bin/false")) found = 1;
            free(content);
        }
    }
    return found;
}

static void v2_fix_modules(struct txn *t, const char *const *mods)
{
    for (int i = 0; mods[i]; i++) {
        if (v2_module_disabled(mods[i])) continue;
        char *line = str_fmt("install %s /bin/true", mods[i]);
        txn_queue_fs_append(t, RP("/etc/modprobe.d/ccs-audit.conf"), line);
        free(line);
    }
}

static int v2_scan_modules(struct findings *out, const char *const *mods, const char *label)
{
    int bad = 0;
    for (int i = 0; mods[i]; i++) {
        if (v2_module_disabled(mods[i]))
            findings_add(out, F_PASS, "模块 %s 已禁用（install /bin/true）", mods[i]);
        else {
            findings_add(out, F_FAIL, "模块 %s 未禁用（%s）", mods[i], label);
            bad++;
        }
    }
    return bad;
}

/* 目录遍历收集（深度受限，不跟随符号链接） */
struct v2_hit { char *orig; unsigned mode; unsigned uid; int is_dir; };
struct v2_hits { struct v2_hit *v; int n, cap; };

static void v2_hits_free(struct v2_hits *h)
{
    for (int i = 0; i < h->n; i++) free(h->v[i].orig);
    free(h->v);
    h->v = NULL; h->n = 0; h->cap = 0;
}

static void v2_walk(const char *orig_base, int depth, struct v2_hits *hits)
{
    if (depth > 4) return;
    char *real = rp_alloc(orig_base);
    DIR *d = opendir(real);
    free(real);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *orig = str_fmt("%s/%s", orig_base, de->d_name);
        char *rp = rp_alloc(orig);
        struct stat st;
        if (lstat(rp, &st) == 0 && !S_ISLNK(st.st_mode)) {
            if (hits->n == hits->cap) {
                hits->cap = hits->cap ? hits->cap * 2 : 32;
                hits->v = xrealloc(hits->v, (size_t)hits->cap * sizeof(struct v2_hit));
            }
            hits->v[hits->n].orig = orig;
            hits->v[hits->n].mode = (unsigned)(st.st_mode & 07777);
            hits->v[hits->n].uid = (unsigned)st.st_uid;
            hits->v[hits->n].is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
            hits->n++;
            orig = NULL;
            if (S_ISDIR(st.st_mode)) v2_walk(hits->v[hits->n - 1].orig, depth + 1, hits);
        }
        free(rp);
        free(orig);
    }
    closedir(d);
}

static const char *const V2_WW_DIRS[] = {"/tmp", "/var/tmp", "/home", "/srv", NULL};

/* ================= v2-1. auditd_config 审计守护进程 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 4.1.1-4.1.3（auditd 配置与启用） */
static int scan_auditd_config(struct findings *out)
{
    if (!v2_exists("/etc/audit/auditd.conf") && !v2_dir_exists("/etc/audit")) {
        findings_add(out, F_UNSUPPORTED, "未发现 /etc/audit（auditd 未安装），无法判定审计配置");
        return 0;
    }
    struct { const char *key; const char *const *ok; } keys[] = {
        {"space_left_action", (const char *const []){"email", "syslog", "exec", NULL}},
        {"action_mail_acct", NULL}, /* 非空即可 */
        {"admin_space_left_action", (const char *const []){"syslog", "email", "exec", "rotate", NULL}},
        {"max_log_file_action", (const char *const []){"rotate", "keep_logs", NULL}},
        {NULL, NULL}
    };
    for (int i = 0; keys[i].key; i++) {
        char *v = v2_kv("/etc/audit/auditd.conf", keys[i].key);
        if (!v || !*v) {
            findings_add(out, F_FAIL, "auditd %s 未设置", keys[i].key);
            free(v);
            continue;
        }
        if (!keys[i].ok) {
            findings_add(out, F_PASS, "auditd %s=%s 已设置", keys[i].key, v);
        } else {
            int ok = 0;
            for (int j = 0; keys[i].ok[j]; j++)
                if (strcasecmp(v, keys[i].ok[j]) == 0) ok = 1;
            if (ok) findings_add(out, F_PASS, "auditd %s=%s 符合目标", keys[i].key, v);
            else findings_add(out, F_FAIL, "auditd %s=%s 不符合目标", keys[i].key, v);
        }
        free(v);
    }
    int rules = v2_exists("/etc/audit/audit.rules");
    if (!rules) {
        char **names = NULL; size_t nn = 0;
        char *rd = rp_alloc("/etc/audit/rules.d");
        if (eng_listdir(rd, &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) if (ends_with(names[i], ".rules")) rules = 1;
            eng_listdir_free(names, nn);
        }
        free(rd);
    }
    if (rules) findings_add(out, F_PASS, "audit 规则文件已存在（audit.rules 或 rules.d/*.rules）");
    else findings_add(out, F_WARN, "未发现 audit 规则文件，建议按 CIS 4.1.3 配置 rules.d");
    int en = v2_svc_enabled("auditd");
    if (en == 1) findings_add(out, F_PASS, "auditd 服务已启用");
    else findings_add(out, F_WARN, "auditd 服务未启用或状态无法判定（enabled=%d）", en);
    return 0;
}

static int fix_auditd_config(struct txn *t)
{
    if (!v2_dir_exists("/etc/audit")) return 2;
    txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"), "space_left_action", "space_left_action = syslog");
    txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"), "action_mail_acct", "action_mail_acct = root");
    /* B-P2-7：halt 在磁盘满时整机停机，改 syslog 安全值 */
    txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"), "admin_space_left_action", "admin_space_left_action = syslog");
    txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"), "max_log_file_action", "max_log_file_action = keep_logs");
    if (!v2_exists("/etc/audit/audit.rules"))
        txn_queue_fs_append(t, RP("/etc/audit/rules.d/ccs-audit.rules"), "-w /etc/passwd -p wa -k identity");
    v2_queue_svc_enable(t, "auditd");
    return 0;
}

/* ================= v2-2. cron_at_permissions cron/at 权限 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.1.1-5.1.9 */
static const struct mode_ent V2_CRON_MODES[] = {
    {"/etc/crontab", 0600, 1}, {"/etc/cron.hourly", 0700, 1},
    {"/etc/cron.daily", 0700, 1}, {"/etc/cron.weekly", 0700, 1},
    {"/etc/cron.monthly", 0700, 1}, {"/etc/cron.d", 0700, 1},
    {"/etc/cron.allow", 0640, 1}, {"/etc/cron.deny", 0640, 1},
    {"/etc/at.allow", 0640, 1}, {"/etc/at.deny", 0640, 1}, {NULL, 0, 0}
};

static int scan_cron_at_permissions(struct findings *out)
{
    int checked = 0, bad = 0;
    for (int i = 0; V2_CRON_MODES[i].path; i++) {
        struct stat st;
        if (v2_stat(V2_CRON_MODES[i].path, &st) != 0) continue;
        checked++;
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur & ~V2_CRON_MODES[i].mode) {
            findings_add(out, F_FAIL, "%s 权限 %04o 比基线 %04o 更宽松",
                         V2_CRON_MODES[i].path, cur, V2_CRON_MODES[i].mode);
            bad++;
        }
    }
    /* cron.allow/at.allow 存在时 deny 应不存在或受限：仅提示 */
    if (checked == 0) {
        findings_add(out, F_UNSUPPORTED, "未发现任何 cron/at 基线路径，无法判定");
        return 0;
    }
    if (bad == 0) findings_add(out, F_PASS, "cron/at 基线 %d 个路径权限全部符合", checked);
    return 0;
}

static int fix_cron_at_permissions(struct txn *t)
{
    int queued = 0;
    for (int i = 0; V2_CRON_MODES[i].path; i++) {
        struct stat st;
        if (v2_stat(V2_CRON_MODES[i].path, &st) != 0) continue;
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur & ~V2_CRON_MODES[i].mode) {
            char *rp = rp_alloc(V2_CRON_MODES[i].path);
            v2_queue_chmod_octal(t, rp, V2_CRON_MODES[i].mode);
            free(rp);
            queued = 1;
        }
    }
    return queued ? 0 : 2;
}

/* ================= v2-3. coredump_disabled 核心转储禁用 =================
 * 来源：CIS 1.5.2 / systemd coredump.conf 文档 / limits.conf 最佳实践 */
static int scan_coredump_disabled(struct findings *out)
{
    char *v = v2_kv("/etc/systemd/coredump.conf", "Storage");
    if (v && strcasecmp(v, "none") == 0) findings_add(out, F_PASS, "coredump Storage=none");
    else findings_add(out, F_FAIL, "coredump Storage 未设为 none（当前 %s）", v ? v : "未设置");
    free(v);
    v = v2_kv("/etc/systemd/coredump.conf", "ProcessSizeMax");
    if (v && strcmp(v, "0") == 0) findings_add(out, F_PASS, "coredump ProcessSizeMax=0");
    else findings_add(out, F_FAIL, "coredump ProcessSizeMax 未设为 0（当前 %s）", v ? v : "未设置");
    free(v);
    int lim = v2_data_line_contains("/etc/security/limits.conf", "hard core 0");
    if (lim == 1) findings_add(out, F_PASS, "limits.conf 已设置 hard core 0");
    else findings_add(out, F_FAIL, "limits.conf 未设置 '* hard core 0'");
    return 0;
}

static int fix_coredump_disabled(struct txn *t)
{
    if (v2_exists("/etc/systemd/coredump.conf")) {
        txn_queue_fs_set(t, RP("/etc/systemd/coredump.conf"), "Storage", "Storage=none");
        txn_queue_fs_set(t, RP("/etc/systemd/coredump.conf"), "ProcessSizeMax", "ProcessSizeMax=0");
    } else {
        txn_queue_fs_write(t, RP("/etc/systemd/coredump.conf"),
                           "[Coredump]\nStorage=none\nProcessSizeMax=0\n");
    }
    if (v2_data_line_contains("/etc/security/limits.conf", "hard core 0") != 1)
        txn_queue_fs_append(t, RP("/etc/security/limits.conf"), "* hard core 0");
    return 0;
}

/* ================= v2-4. aslr_enabled 地址空间随机化 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.5.1（kernel.randomize_va_space=2） */
static int v2_aslr_persistent(void)
{
    char pv[128] = "";
    return sysctl_persistent_value("kernel.randomize_va_space", pv, sizeof(pv)) &&
           strcmp(pv, "2") == 0;
}

static int scan_aslr_enabled(struct findings *out)
{
    char cur[128];
    if (sysctl_current("kernel.randomize_va_space", cur, sizeof(cur)) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /proc/sys/kernel/randomize_va_space");
        return 0;
    }
    if (strcmp(cur, "2") == 0) findings_add(out, F_PASS, "ASLR 运行时 kernel.randomize_va_space=2");
    else findings_add(out, F_FAIL, "ASLR 运行时 kernel.randomize_va_space=%s（目标 2）", cur);
    if (v2_aslr_persistent()) findings_add(out, F_PASS, "ASLR 已持久化到 sysctl 配置");
    else findings_add(out, F_FAIL, "ASLR 未持久化（/etc/sysctl.conf 或 sysctl.d 无 randomize_va_space=2）");
    return 0;
}

static int fix_aslr_enabled(struct txn *t)
{
    queue_sysctl_persist_fix(t, "kernel.randomize_va_space", "2", 0);
    const char **av = xmalloc(4 * sizeof(char *));
    av[0] = "sysctl"; av[1] = "-w"; av[2] = "kernel.randomize_va_space=2"; av[3] = NULL;
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = (const char **)av;
    st.onfail = ONFAIL_CONTINUE;
    txn_queue_run_steps(t, &st, 1, 0);
    /* txn 已深拷贝 argv 数组与字符串；av 各元素均为字面量，只释放数组本体。 */
    free((void *)av);
    return 0;
}

/* ================= v2-5. usb_storage_disabled USB 存储禁用 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.1.10 / Arch Wiki Kernel module 黑名单 */
static const char *const V2_USB_MODS[] = {"usb-storage", NULL};

static int module_cp_warn_only(const char *mod)
{
    const char *ev = profile_expected_value("kernel_modules", "cp_kernel");
    int b;
    if (!ev || !ccs_parse_bool(ev, &b) || !b) return 0;
    return strcmp(mod, "usb-storage") == 0 || strcmp(mod, "squashfs") == 0 ||
           strcmp(mod, "udf") == 0;
}
static int scan_usb_storage_disabled(struct findings *out)
{
    if (module_cp_warn_only("usb-storage")) {
        if (v2_module_disabled("usb-storage"))
            findings_add(out, F_PASS, "模块 usb-storage 已禁用");
        else
            findings_add(out, F_WARN, "cp 画像仅提示：usb-storage 未禁用（保 U 盘取证/传工具，不自动禁用）");
        return 0;
    }
    v2_scan_modules(out, V2_USB_MODS, "USB 大容量存储应禁用");
    return 0;
}

static int fix_usb_storage_disabled(struct txn *t)
{
    if (module_cp_warn_only("usb-storage")) return 2;
    v2_fix_modules(t, V2_USB_MODS);
    return 0;
}

/* ================= v2-6. unused_fs_modules_disabled 未用文件系统禁用 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.1.1.1-1.1.1.7（cramfs/freevxfs/jffs2/hfs/hfsplus/udf） */
static const char *const V2_FS_MODS[] = {
    "cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "udf", NULL
};

static int scan_unused_fs_modules_disabled(struct findings *out)
{
    int n = 0;
    char **cfg = cfg_get_list("linux.modules", "disabled_filesystems", &n);
    if (cfg && n > 0) {
        struct strvec sv = {0};
        for (int i = 0; i < n; i++) sv_push_dup(&sv, cfg[i]);
        const char **arr = xmalloc((sv.n + 1) * sizeof(char *));
        for (size_t i = 0; i < sv.n; i++) arr[i] = sv.v[i];
        arr[sv.n] = NULL;
        v2_scan_modules(out, (const char *const *)arr, "未用文件系统应禁用");
        free(arr);
        sv_free(&sv);
        cfg_free_list(cfg, n);
        return 0;
    }
    cfg_free_list(cfg, n);
    if (module_cp_warn_only("udf")) {
        static const char *const mods[] = {"cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", NULL};
        v2_scan_modules(out, mods, "未用文件系统应禁用");
        if (!v2_module_disabled("udf"))
            findings_add(out, F_WARN, "cp 画像仅提示：udf 未禁用（保 ISO/光盘挂载，不自动禁用）");
        return 0;
    }
    v2_scan_modules(out, V2_FS_MODS, "未用文件系统应禁用");
    return 0;
}

static int fix_unused_fs_modules_disabled(struct txn *t)
{
    int n = 0;
    char **cfg = cfg_get_list("linux.modules", "disabled_filesystems", &n);
    if (cfg && n > 0) {
        for (int i = 0; i < n; i++) {
            if (v2_module_disabled(cfg[i])) continue;
            char *line = str_fmt("install %s /bin/true", cfg[i]);
            txn_queue_fs_append(t, RP("/etc/modprobe.d/ccs-audit.conf"), line);
            free(line);
        }
        cfg_free_list(cfg, n);
        return 0;
    }
    cfg_free_list(cfg, n);
    if (module_cp_warn_only("udf")) {
        static const char *const mods[] = {"cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", NULL};
        v2_fix_modules(t, mods);
        return 0;
    }
    v2_fix_modules(t, V2_FS_MODS);
    return 0;
}

/* ================= v2-7. mount_options 挂载选项 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.1.2-1.1.4（/tmp、/var/tmp、/dev/shm 的 nodev/nosuid/noexec） */
static const char *const V2_MOUNT_POINTS[] = {"/tmp", "/var/tmp", "/dev/shm", NULL};
static const char *const V2_MOUNT_OPTS[] = {"nodev", "nosuid", "noexec", NULL};

static int v2_fstab_opts(const char *content, const char *mp, char *opts, size_t osz)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    int found = 0;
    for (int i = 0; i < n && !found; i++) {
        if (!line_is_data(lines[i])) continue;
        char mnt[128];
        if (line_token(lines[i], 1, mnt, sizeof(mnt)) != 0) continue;
        if (strcmp(mnt, mp) != 0) continue;
        if (line_token(lines[i], 3, opts, osz) == 0) found = 1;
    }
    free_lines(lines, n);
    return found;
}

static int v2_opts_has(const char *opts, const char *want)
{
    char *copy = xstrdup(opts);
    char *save = NULL;
    int found = 0;
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save))
        if (strcmp(tok, want) == 0) found = 1;
    free(copy);
    return found;
}

static int scan_mount_options(struct findings *out)
{
    char *content = NULL;
    if (v2_read("/etc/fstab", &content) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/fstab，无法判定挂载选项");
        return 0;
    }
    for (int i = 0; V2_MOUNT_POINTS[i]; i++) {
        char opts[256] = "";
        if (!v2_fstab_opts(content, V2_MOUNT_POINTS[i], opts, sizeof(opts))) {
            findings_add(out, F_WARN, "%s 无独立 fstab 条目（可能由 systemd tmpfs 管理，需人工核对挂载选项）",
                         V2_MOUNT_POINTS[i]);
            continue;
        }
        for (int j = 0; V2_MOUNT_OPTS[j]; j++) {
            if (v2_opts_has(opts, V2_MOUNT_OPTS[j]))
                findings_add(out, F_PASS, "%s 挂载选项含 %s", V2_MOUNT_POINTS[i], V2_MOUNT_OPTS[j]);
            else
                findings_add(out, F_FAIL, "%s 挂载选项缺 %s（当前 %s）",
                             V2_MOUNT_POINTS[i], V2_MOUNT_OPTS[j], opts);
        }
    }
    free(content);
    return 0;
}

static int fix_mount_options(struct txn *t)
{
    char *content = NULL;
    if (v2_read("/etc/fstab", &content) != 0) return 1;
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb;
    sb_init(&sb);
    int changed = 0;
    for (int i = 0; i < n; i++) {
        char mnt[128] = "";
        int is_target = 0;
        if (line_is_data(lines[i]) && line_token(lines[i], 1, mnt, sizeof(mnt)) == 0)
            for (int k = 0; V2_MOUNT_POINTS[k]; k++)
                if (strcmp(mnt, V2_MOUNT_POINTS[k]) == 0) is_target = 1;
        if (!is_target) { sb_add(&sb, lines[i]); sb_add(&sb, "\n"); continue; }
        char f0[256], f1[128], f2[64], f3[256], f4[16], f5[16];
        int nf = 0;
        nf += line_token(lines[i], 0, f0, sizeof(f0)) == 0;
        nf += line_token(lines[i], 1, f1, sizeof(f1)) == 0;
        nf += line_token(lines[i], 2, f2, sizeof(f2)) == 0;
        nf += line_token(lines[i], 3, f3, sizeof(f3)) == 0;
        int has4 = line_token(lines[i], 4, f4, sizeof(f4)) == 0;
        int has5 = line_token(lines[i], 5, f5, sizeof(f5)) == 0;
        if (nf < 4) { sb_add(&sb, lines[i]); sb_add(&sb, "\n"); continue; }
        struct sbuf nopts;
        sb_init(&nopts);
        sb_add(&nopts, f3);
        for (int j = 0; V2_MOUNT_OPTS[j]; j++) {
            if (!v2_opts_has(f3, V2_MOUNT_OPTS[j])) {
                sb_add(&nopts, ",");
                sb_add(&nopts, V2_MOUNT_OPTS[j]);
                changed = 1;
            }
        }
        sb_addf(&sb, "%s %s %s %s", f0, f1, f2, nopts.buf ? nopts.buf : f3);
        sb_free(&nopts);
        if (has4) sb_addf(&sb, " %s", f4);
        if (has5) sb_addf(&sb, " %s", f5);
        {
            /* 保留第 7+ 字段与行尾注释（B-P2-9） */
            const char *rp2 = lines[i];
            for (int tk = 0; tk < 6 && *rp2; tk++) {
                while (*rp2 == ' ' || *rp2 == '\t') rp2++;
                while (*rp2 && *rp2 != ' ' && *rp2 != '\t') rp2++;
            }
            while (*rp2 == ' ' || *rp2 == '\t') rp2++;
            if (*rp2) sb_addf(&sb, " %s", rp2);
        }
        sb_add(&sb, "\n");
    }
    free_lines(lines, n);
    free(content);
    if (changed) txn_queue_fs_write(t, RP("/etc/fstab"), sb.buf ? sb.buf : "");
    sb_free(&sb);
    return changed ? 0 : 2;
}

/* ================= v2-8. pam_pwhistory 密码历史 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.3.2（pam_pwhistory remember）/ Arch Wiki PAM
 * deep12 C-P1-5/A-P2-7：remember 值之外必须建模控制字段与顺序——
 * optional/[default=ignore] pwhistory 失败被忽略、sufficient 前置
 * 终止 password 栈、pwhistory 在 pam_unix 之后 use_authtok 语义
 * 漂移，均假 PASS。现：只有强制型（required/requisite 类）且在
 * pam_unix 之前、未被前置 sufficient/jump 跳过的 pwhistory 行
 * remember 才计入；pam_unix remember 须 unix 强制或 deny 兜底。
 * profile 未同步 remember 判 FAIL（A-P1-4）。 */
struct pwhistory_state {
    long remember;       /* 生效 remember，-1 无 */
    int has_hist;
    int has_unix;
    int has_pwquality;
    int hist_bad;        /* pwhistory 行存在但控制/顺序无效 */
    char why[512];
};
static void pwhistory_eval(const char *content, struct pwhistory_state *st)
{
    memset(st, 0, sizeof(*st));
    st->remember = -1;
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    int mod = 0, unix_mod = -1, deny_mod = -1, permit_mod = -1;
    for (int i = 0; i < n; i++) {
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "password") != 0) continue;
        if (pam_module_is(&pl, "pam_unix.so") && unix_mod < 0) unix_mod = mod;
        if (pam_module_is(&pl, "pam_deny.so") && deny_mod < 0) deny_mod = mod;
        if (pam_module_is(&pl, "pam_permit.so") && permit_mod < 0)
            permit_mod = mod;
        mod++;
    }
    mod = 0;
    int skip_until = -1;
    long hist_val = -1, unix_val = -1;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "@include", 8) == 0 &&
            (p[8] == ' ' || p[8] == '\t')) {
            if (!st->hist_bad && (unix_mod < 0 || mod <= unix_mod)) {
                st->hist_bad = 1;
                snprintf(st->why, sizeof(st->why),
                         "@include 在 pam_unix 之前展开未知模块，remember 顺序不可判定");
            }
            continue;
        }
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "password") != 0) continue;
        int cur = mod++;
        int reachable = cur > skip_until;
        if (pam_module_is(&pl, "pam_pwquality.so")) st->has_pwquality = 1;
        if (pam_module_is(&pl, "pam_pwhistory.so")) {
            st->has_hist = 1;
            long v;
            long val = pam_arg_long(&pl, "remember", &v) ? v : 0;
            if (!reachable) {
                st->hist_bad = 1;
                snprintf(st->why, sizeof(st->why),
                         "pam_pwhistory 被前置 sufficient/jump 行跳过，remember 不生效");
            } else if (!pam_control_enforcing(pl.control)) {
                st->hist_bad = 1;
                snprintf(st->why, sizeof(st->why),
                         "pam_pwhistory 控制字段 %s 非强制（optional/sufficient/default=ignore 失败被忽略）",
                         pl.control);
            } else if (unix_mod >= 0 && cur > unix_mod) {
                st->hist_bad = 1;
                snprintf(st->why, sizeof(st->why),
                         "pam_pwhistory 在 pam_unix 之后（须在其前，use_authtok 语义漂移）");
            } else {
                hist_val = val;
            }
        } else if (pam_module_is(&pl, "pam_unix.so")) {
            st->has_unix = 1;
            long v;
            if (pam_arg_long(&pl, "remember", &v) && reachable) {
                int enforcing = pam_unix_password_enforcing(pl.control, cur,
                                                            deny_mod,
                                                            permit_mod);
                if (enforcing) unix_val = v;
                else if (!st->hist_bad) {
                    st->hist_bad = 1;
                    snprintf(st->why, sizeof(st->why),
                             "pam_unix 控制字段 %s 非强制，remember 不生效",
                             pl.control);
                }
            }
        }
        long jump = 0;
        int act = pam_control_action_rc(pl.control, PAM_RC_SUCCESS, &jump);
        if (act == PAM_ACT_DONE) {
            /* sufficient 模块成功终止：其后模块不可达。pam_unix
             * sufficient 本身是口令设置落点，不算跳过历史检查
             * （历史须在其前，已由顺序判定覆盖）。 */
            if (!pam_module_is(&pl, "pam_unix.so"))
                skip_until = mod + 1000000;
        } else if (act == PAM_ACT_JUMP && cur + (int)jump > skip_until) {
            skip_until = cur + (int)jump;
        }
    }
    ccs_pam_free_lines(lines, n);
    st->remember = hist_val >= 0 ? hist_val : unix_val;
}
static int pwhistory_profile_ok(long want)
{
    if (!ccs_pam_configs_present()) return 1;
    return ccs_pam_profile_password_token_ok("pam_pwhistory.so",
                                            "remember=", want) ||
           ccs_pam_profile_password_token_ok("pam_unix.so",
                                            "remember=", want);
}
static const char *pwhistory_path(char *buf, size_t n)
{
    if (v2_exists("/etc/pam.d/common-password")) {
        snprintf(buf, n, "%s", RP("/etc/pam.d/common-password"));
        return buf;
    }
    return pam_auth_path(buf, n);
}
static int scan_pam_pwhistory(struct findings *out)
{
    char path[PATH_MAX];
    if (!pwhistory_path(path, sizeof(path))) {
        findings_add(out, F_UNSUPPORTED, "未找到 PAM password 配置文件");
        return 0;
    }
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 %s", path);
        return 0;
    }
    long want = cfg_get_int("linux.password", "pwhistory_remember", 5);
    struct pwhistory_state st;
    pwhistory_eval(content, &st);
    free(content);
    if (st.hist_bad)
        findings_add(out, F_FAIL, "%s %s（remember 不强制，fix 将收敛）",
                     path, st.why);
    if (st.remember < 0) {
        if (!st.hist_bad)
            findings_add(out, F_FAIL, "%s 未配置密码历史 remember（pam_pwhistory/pam_unix）", path);
    } else if (st.remember < want) {
        findings_add(out, F_FAIL, "密码历史 remember=%ld（目标 ≥%ld）",
                     st.remember, want);
    } else if (!st.hist_bad) {
        findings_add(out, F_PASS, "密码历史 remember=%ld 符合目标 ≥%ld",
                     st.remember, want);
    }
    if (st.remember >= want && !pwhistory_profile_ok(want))
        findings_add(out, F_FAIL,
                     "pam-auth-update profile 未同步 remember=%ld（再生 common-password 后密码历史修复会被抹掉）",
                     want);
    return 0;
}

static int fix_pam_pwhistory(struct txn *t)
{
    char path[PATH_MAX];
    if (!pwhistory_path(path, sizeof(path))) return 1;
    long want = cfg_get_int("linux.password", "pwhistory_remember", 5);
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return 1;
    struct pwhistory_state st;
    pwhistory_eval(content, &st);
    int profile_ok = pwhistory_profile_ok(want);
    if (st.remember >= want && !st.hist_bad && profile_ok) {
        free(content);
        return 2;
    }
    if (!st.has_unix && !st.has_pwquality && !st.has_hist) {
        fprintf(stderr, "pam_pwhistory: %s 未找到 pam_pwquality/pam_pwhistory/pam_unix 行，无法写入 remember\n", path);
        free(content);
        return 1;
    }
    char *tok = str_fmt("remember=%ld", want);
    int queued = 0;
    if (st.remember < want || st.hist_bad) {
        /* 整文件逻辑行重写：删全部 pwhistory 行后按策略重插，
         * 续行不留孤儿、控制/顺序一并收敛。Mint 落 pam_unix
         * remember（AK），其余插 required pwhistory 于 unix 前
         * （pwquality 后）。 */
        int n = 0;
        char **lines = ccs_pam_logical_lines(content, &n);
        struct strvec outv = {0};
        /* Mint AK 与无 pwquality/pwhistory 锚点时落 pam_unix
         * remember；否则插 required pwhistory。use_authtok 只在
         * 前置 pwquality 已设 authtok 时才加，否则 pwhistory
         * 须自行提示新口令。 */
        int mint_unix = st.has_unix &&
            (is_mint_distro() || (!st.has_pwquality && !st.has_hist));
        const char *hist_use = st.has_pwquality ? " use_authtok" : "";
        int inserted = 0;
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            int parsed = pam_parse_line(lines[i], &pl);
            int is_pw = parsed && strcmp(pl.type, "password") == 0;
            if (is_pw && pam_module_is(&pl, "pam_pwhistory.so"))
                continue; /* 旧行删除，下方规范重插（Mint 不重插） */
            if (!mint_unix && !inserted && is_pw &&
                pam_module_is(&pl, "pam_unix.so")) {
                char *line = str_fmt(
                    "password required pam_pwhistory.so remember=%ld%s",
                    want, hist_use);
                sv_push(&outv, line);
                inserted = 1;
            }
            if (mint_unix && is_pw && pam_module_is(&pl, "pam_unix.so")) {
                const char *prefixes[2] = {"remember=", NULL};
                char *args = pam_args_rebuild(pl.args, prefixes, NULL, tok);
                long jump = 0;
                const char *ctrl = pl.control;
                if (!pam_control_enforcing(ctrl) &&
                    !pam_control_terminates_on_success(ctrl, &jump))
                    ctrl = "[success=1 default=ignore]";
                char *nl = str_fmt("password %s %s%s%s", ctrl, pl.module,
                                   *args ? " " : "", args);
                free(args);
                sv_push(&outv, nl);
                inserted = 1;
                continue;
            }
            sv_push_dup(&outv, lines[i]);
            if (!mint_unix && !inserted && is_pw &&
                pam_module_is(&pl, "pam_pwquality.so") && !st.has_unix) {
                char *line = str_fmt(
                    "password required pam_pwhistory.so remember=%ld%s",
                    want, hist_use);
                sv_push(&outv, line);
                inserted = 1;
            }
        }
        if (!inserted && !mint_unix) {
            char *line = str_fmt(
                "password required pam_pwhistory.so remember=%ld%s",
                want, hist_use);
            sv_push(&outv, line);
        }
        struct sbuf sb;
        sb_init(&sb);
        for (size_t i = 0; i < outv.n; i++) {
            sb_add(&sb, outv.v[i]);
            sb_add(&sb, "\n");
        }
        txn_queue_fs_write(t, path, sb.buf ? sb.buf : "");
        sb_free(&sb);
        sv_free(&outv);
        ccs_pam_free_lines(lines, n);
        queued = 1;
    }
    /* profile 同步（A-P1-4）：两类行都写 remember。 */
    if (ccs_pam_profile_password_token(t, "pam_pwhistory.so",
                                       "remember=", tok) > 0)
        queued = 1;
    if (ccs_pam_profile_password_token(t, "pam_unix.so",
                                       "remember=", tok) > 0)
        queued = 1;
    free(tok);
    free(content);
    return queued ? 0 : 2;
}

/* ================= v2-9. pwquality_config 密码复杂度 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.3.1（pwquality.conf）/ pwquality.conf(5) */
/* pwquality minlen 期望值：profile EV → [linux.password] pass_min_len → 14。 */
static long pwquality_minlen_expected(void)
{
    /* 与 passwd_policy 共用期望链，避免两项口径打架（A-P1-2） */
    return passwd_minlen_expected();
}

/* pwquality.conf 取值（末行生效）：行格式 "key = value" 或 "key value"；
 * 注释行不计；重复且取值冲突时告警。注意 v2_kv（kv_find）是首匹配，
 * 与此处末行生效不同——libpwquality 按行顺序解析、后值覆盖前值，
 * 故本项以末行为准；重复定义以告警标出，不静默取首行。 */
static char *pwquality_value(const char *content, const char *key, int *count_out, int *conflict_out)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *last = NULL;
    int count = 0, conflict = 0;
    size_t klen = strlen(key);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *t = trim(lines[i]);
        if (strncmp(t, key, klen) != 0) continue;
        const char *rest = t + klen;
        if (*rest != ' ' && *rest != '\t' && *rest != '=') continue;
        while (*rest == ' ' || *rest == '\t' || *rest == '=') rest++;
        if (!*rest) continue;
        char val[64];
        if (line_token((char *)rest, 0, val, sizeof(val)) != 0) continue;
        count++;
        if (last && strcmp(last, val) != 0) conflict = 1;
        free(last);
        last = xstrdup(val);
    }
    free_lines(lines, n);
    if (count_out) *count_out = count;
    if (conflict_out) *conflict_out = conflict;
    return last;
}

static int scan_pwquality_config(struct findings *out)
{
    /* deep10 A-P1-2：minlen 与 passwd_policy 共用生效值（PAM 行
     * token 优先于 conf）——AK 落点在 common-password PAM 行、
     * 不写 pwquality.conf 时不得报 FAIL/不存在。credit/maxrepeat
     * 为 CIS 额外项，cp 画像（credit_severity=warn）降 WARN。 */
    long tlen = pwquality_minlen_expected();
    long eff_minlen = passwd_current_minlen();
    int credit_warn = ev_is("pwquality_config", "credit_severity", "warn");
    int credit_sev = credit_warn ? F_WARN : F_FAIL;
    if (eff_minlen < 0)
        findings_add(out, F_FAIL, "pwquality minlen 未配置（PAM 行与 pwquality.conf 均无，目标 ≥%ld）", tlen);
    else if (eff_minlen < tlen)
        findings_add(out, F_FAIL, "pwquality minlen=%ld 不符合目标 %ld（目标 ≥%ld）", eff_minlen, tlen, tlen);
    else
        findings_add(out, F_PASS, "pwquality minlen=%ld 符合目标 ≥%ld（PAM 行/conf 生效值）", eff_minlen, tlen);
    if (eff_minlen >= tlen && !minlen_profile_ok(tlen))
        findings_add(out, F_FAIL, "pam-auth-update profile 未同步 minlen=%ld（再生后会被抹掉）", tlen);
    /* A-P1-3：enforcing=0 使全部质量键失效；dictcheck/usercheck/
     * gecoscheck/difok 关闭同类弱化，至少 WARN 明示。 */
    if (pwquality_enforcing_state() == 1)
        findings_add(out, F_FAIL, "pwquality enforcing=0：质量策略只警告不强制（minlen/credit 实际失效）");
    else if (pwquality_enforcing_state() == -1)
        findings_add(out, F_WARN, "pwquality.conf 含 enforcing=0（当前无 pam_pwquality 消费者，启用后策略将失效）");
    {
        static const char *const weaken[] = {"dictcheck", "usercheck", "gecoscheck", "difok", NULL};
        for (int i = 0; weaken[i]; i++)
            if (pwquality_conf_long(weaken[i], 1) == 0)
                findings_add(out, F_WARN, "pwquality %s=0：该项质量检查被关闭", weaken[i]);
    }
    struct { const char *key; long want; int is_min; } req[] = {
        {"dcredit", -1, 0}, {"ucredit", -1, 0},
        {"lcredit", -1, 0}, {"ocredit", -1, 0}, {"maxrepeat", 3, 2}, {NULL, 0, 0}
    };
    char *content = NULL;
    int have_conf = v2_read("/etc/security/pwquality.conf", &content) == 0;
    for (int i = 0; req[i].key; i++) {
        int cnt = 0, conf = 0;
        char *v = have_conf ? pwquality_value(content, req[i].key, &cnt, &conf) : NULL;
        if (conf)
            findings_add(out, F_WARN, "pwquality.conf 中 %s 重复定义且取值不一致（以后行为准）", req[i].key);
        if (!v) {
            findings_add(out, credit_sev, "pwquality %s 未设置（目标 %s%ld%s）",
                         req[i].key, req[i].is_min == 2 ? "≤" : "=", req[i].want,
                         credit_warn ? "；cp 画像额外建议，非 Answer Key 要求" : "");
            continue;
        }
        long x = strtol(v, NULL, 10);
        int ok = req[i].is_min == 2 ? (x >= 1 && x <= req[i].want) : (x <= req[i].want);
        if (ok) findings_add(out, F_PASS, "pwquality %s=%ld 符合目标", req[i].key, x);
        else findings_add(out, credit_sev, "pwquality %s=%ld 不符合目标 %ld", req[i].key, x, req[i].want);
        free(v);
    }
    free(content);
    return 0;
}

static int fix_pwquality_config(struct txn *t)
{
    long tlen = pwquality_minlen_expected();
    int credit_warn = ev_is("pwquality_config", "credit_severity", "warn");
    /* 只修未达标的键，永不下调。minlen 按生效值（PAM 优先）判定：
     * PAM 行已达标时不写 conf；PAM 弱 token 时须剥 token 再追加，
     * 只写 conf 被 PAM 覆盖不收敛（A-P1-2/A-P1-3）。credit/maxrepeat
     * 在 cp 画像只 WARN，fix 不写超出 AK 的策略面。 */
    int queued = 0;
    if (passwd_current_minlen() < tlen || !minlen_profile_ok(tlen)) {
        queue_minlen_fix(t, tlen);
        queued = 1;
    } else if (queue_enforcing_fix(t)) {
        queued = 1;
    }
    if (!credit_warn) {
        struct { const char *key; long val; int is_min; } set[] = {
            {"dcredit", -1, 0}, {"ucredit", -1, 0},
            {"lcredit", -1, 0}, {"ocredit", -1, 0}, {"maxrepeat", 3, 2}, {NULL, 0, 0}
        };
        char *content = NULL;
        int have_content = v2_read("/etc/security/pwquality.conf", &content) == 0;
        int file_exists = v2_exists("/etc/security/pwquality.conf");
        for (int i = 0; set[i].key; i++) {
            int need = 1;
            if (have_content) {
                char *v = pwquality_value(content, set[i].key, NULL, NULL);
                if (v) {
                    long x = strtol(v, NULL, 10);
                    int ok = set[i].is_min == 2 ? (x >= 1 && x <= set[i].val)
                                                : (x <= set[i].val);
                    if (ok) need = 0;
                    free(v);
                }
            }
            if (!need) continue;
            if (file_exists) {
                char *pat = str_fmt("^[[:space:]]*%s([[:space:]=]|$)", set[i].key);
                txn_queue_fs_comment(t, RP("/etc/security/pwquality.conf"), pat);
                free(pat);
            }
            char *line = str_fmt("%s = %ld", set[i].key, set[i].val);
            txn_queue_fs_set(t, RP("/etc/security/pwquality.conf"), set[i].key, line);
            free(line);
            queued = 1;
        }
        free(content);
    }
    return queued ? 0 : 2;
}

/* ================= v2-10. default_umask 默认 umask =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.2.5（umask 027）/ Arch Wiki Umask */
static int scan_default_umask(struct findings *out)
{
    const char *want = cfg_get("linux.system", "umask");
    if (!want || !*want) want = "027";
    char *v = v2_kv("/etc/login.defs", "UMASK");
    int defs_ok = v && (strcmp(v, want) == 0 || strcmp(v, "0027") == 0 ||
                        (strcmp(want, "027") == 0 && strcmp(v, "027") == 0));
    if (defs_ok) findings_add(out, F_PASS, "login.defs UMASK=%s", v);
    else findings_add(out, F_FAIL, "login.defs UMASK=%s（目标 %s）", v ? v : "未设置", want);
    free(v);
    char needle[32];
    snprintf(needle, sizeof(needle), "umask %s", want);
    int prof = v2_data_line_contains("/etc/profile", needle);
    if (prof != 1 && strcmp(want, "027") == 0) prof = v2_data_line_contains("/etc/profile", "umask 0027");
    if (prof == 1) findings_add(out, F_PASS, "/etc/profile 已设置 umask %s", want);
    else findings_add(out, F_FAIL, "/etc/profile 未设置 umask %s", want);
    return 0;
}

static int fix_default_umask(struct txn *t)
{
    const char *want = cfg_get("linux.system", "umask");
    if (!want || !*want) want = "027";
    char *line = str_fmt("UMASK %s", want);
    txn_queue_fs_set(t, RP("/etc/login.defs"), "UMASK", line);
    free(line);
    char needle[32];
    snprintf(needle, sizeof(needle), "umask %s", want);
    if (v2_data_line_contains("/etc/profile", needle) != 1) {
        char *aline = str_fmt("umask %s", want);
        txn_queue_fs_append(t, RP("/etc/profile"), aline);
        free(aline);
    }
    return 0;
}

/* ================= v2-11. world_writable_files 全局可写文件 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 6.1.11（world writable files） */
static void v2_collect_ww(struct v2_hits *hits)
{
    int n = 0;
    char **cfg = cfg_get_list("linux.files", "world_writable_scan_dirs", &n);
    if (cfg && n > 0) {
        for (int i = 0; i < n; i++) v2_walk(cfg[i], 0, hits);
        cfg_free_list(cfg, n);
        return;
    }
    cfg_free_list(cfg, n);
    for (int i = 0; V2_WW_DIRS[i]; i++) v2_walk(V2_WW_DIRS[i], 0, hits);
}

static int scan_world_writable_files(struct findings *out)
{
    struct v2_hits hits = {0};
    v2_collect_ww(&hits);
    int bad = 0;
    for (int i = 0; i < hits.n; i++) {
        if (hits.v[i].is_dir) continue;
        if (hits.v[i].mode & 0002) {
            if (bad < 20) findings_add(out, F_FAIL, "全局可写文件：%s（%04o）", hits.v[i].orig, hits.v[i].mode);
            bad++;
        }
    }
    if (bad == 0) findings_add(out, F_PASS, "扫描目录内未发现全局可写文件");
    else if (bad > 20) findings_add(out, F_FAIL, "全局可写文件共 %d 个（仅列前 20，fix 单次上限 64，修复后请复扫）", bad);
    v2_hits_free(&hits);
    return 0;
}

static int fix_world_writable_files(struct txn *t)
{
    struct v2_hits hits = {0};
    v2_collect_ww(&hits);
    int queued = 0;
    for (int i = 0; i < hits.n && queued < 64; i++) {
        if (hits.v[i].is_dir) continue;
        /* B-P2-8：/srv/ftp 公共文件权限不自动改（FTP 匿名读写预期） */
        if (strncmp(hits.v[i].orig, "/srv/", 5) == 0) continue;
        if (hits.v[i].mode & 0002) {
            char *rp = rp_alloc(hits.v[i].orig);
            v2_queue_chmod_octal(t, rp, hits.v[i].mode & ~0002u);
            free(rp);
            queued++;
        }
    }
    v2_hits_free(&hits);
    return queued ? 0 : 2;
}

/* ================= v2-12. world_writable_dirs_sticky 全局可写目录粘滞位 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.1.21 / 6.1.10（sticky bit on world-writable dirs） */
static int scan_world_writable_dirs_sticky(struct findings *out)
{
    struct v2_hits hits = {0};
    v2_collect_ww(&hits);
    int bad = 0;
    for (int i = 0; i < hits.n; i++) {
        if (!hits.v[i].is_dir) continue;
        if ((hits.v[i].mode & 0002) && !(hits.v[i].mode & 01000)) {
            findings_add(out, F_FAIL, "全局可写目录缺粘滞位：%s（%04o）", hits.v[i].orig, hits.v[i].mode);
            bad++;
        }
    }
    if (bad == 0) findings_add(out, F_PASS, "全局可写目录均已设置粘滞位");
    v2_hits_free(&hits);
    return 0;
}

static int fix_world_writable_dirs_sticky(struct txn *t)
{
    struct v2_hits hits = {0};
    v2_collect_ww(&hits);
    int queued = 0;
    for (int i = 0; i < hits.n && queued < 64; i++) {
        if (!hits.v[i].is_dir) continue;
        if ((hits.v[i].mode & 0002) && !(hits.v[i].mode & 01000)) {
            char *rp = rp_alloc(hits.v[i].orig);
            v2_queue_chmod_octal(t, rp, hits.v[i].mode | 01000u);
            free(rp);
            queued++;
        }
    }
    v2_hits_free(&hits);
    return queued ? 0 : 2;
}

/* ================= v2-13. unowned_files 无属主文件 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 6.1.12（unowned files/dirs）；fix 需人工处理返回 2 */
static int scan_unowned_files(struct findings *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd，无法判定属主");
        return 0;
    }
    struct v2_hits hits = {0};
    v2_collect_ww(&hits);
    int bad = 0;
    for (int i = 0; i < hits.n; i++) {
        int owned = 0;
        for (int j = 0; j < pw.n; j++)
            if ((unsigned)pw.v[j].uid == hits.v[i].uid) owned = 1;
        if (!owned) {
            if (bad < 20) findings_add(out, F_FAIL, "无属主%s：%s（uid=%u，无对应账户）",
                                       hits.v[i].is_dir ? "目录" : "文件", hits.v[i].orig, hits.v[i].uid);
            bad++;
        }
    }
    if (bad == 0) findings_add(out, F_PASS, "扫描目录内文件均有属主账户");
    v2_hits_free(&hits);
    pw_free(&pw);
    return 0;
}

static int fix_unowned_files(struct txn *t)
{
    (void)t;
    /* 无属主文件的归属需人工判定（删除或指定属主），自动 chown 可能破坏业务，返回 2 */
    return 2;
}

/* ================= v2-14. empty_password_fields 空口令字段 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 6.2.1（empty password fields） */
static int scan_empty_password_fields(struct findings *out)
{
    struct sh_list sh = {0};
    if (sh_load(&sh) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/shadow（需 root），无法判定空口令");
        return 0;
    }
    int bad = 0;
    for (int i = 0; i < sh.n; i++)
        if (sh.v[i].pw && sh.v[i].pw[0] == '\0') {
            findings_add(out, F_FAIL, "空口令账户：%s（shadow 第二字段为空）", sh.v[i].name);
            bad++;
        }
    if (bad == 0) findings_add(out, F_PASS, "无空口令账户");
    /* v1 差集（bash empty_passwd 的弱哈希监督；CIS 本体不含此项）：
     * $1$ = MD5-crypt；非 $ 开头、长度 <20 且未锁定 = DES/传统 crypt。
     * 判定口径逐字对齐 bash：作用于 shadow 原始字段（含 ! 前缀不命中 $1$）。 */
    if (cfg_get_bool("linux.accounts", "warn_weak_hashes", 1)) {
        for (int i = 0; i < sh.n; i++) {
            const char *pw = sh.v[i].pw;
            if (!pw || !*pw) continue;
            size_t L = strlen(pw);
            int weak = 0;
            if (pw[0] == '$' && pw[1] == '1' && pw[2] == '$') weak = 1;
            else if (pw[0] != '$' && L < 20 && pw[0] != '!' && pw[0] != '*') weak = 1;
            if (weak)
                findings_add(out, F_WARN, "账户 %s 使用弱哈希（MD5/DES，离线可爆破）", sh.v[i].name);
        }
    }
    sh_free(&sh);
    return 0;
}

static int fix_empty_password_fields(struct txn *t)
{
    struct sh_list sh = {0};
    if (sh_load(&sh) != 0) return 1;
    int queued = 0;
    for (int i = 0; i < sh.n; i++) {
        if (!(sh.v[i].pw && sh.v[i].pw[0] == '\0')) continue;
        /* D4-P2-17：用户名是数据，置 "--" 之后（数组扩一位）。 */
        const char **av = xmalloc(5 * sizeof(char *));
        av[0] = "usermod"; av[1] = "-L"; av[2] = "--"; av[3] = xstrdup(sh.v[i].name); av[4] = NULL;
        struct txn_step st;
        memset(&st, 0, sizeof(st));
        st.argv = (const char **)av;
        st.onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t, &st, 1, 1);
        free((void *)av[3]); /* txn 已深拷贝 argv 字符串，调用方释放自己的副本（av[3] 是 xstrdup 的用户名；av[2] 是 "--" 字面量） */
        free((void *)av);
        queued++;
    }
    sh_free(&sh);
    return queued ? 0 : 2;
}

/* ================= v2-15. legacy_plus_entries 旧式 '+' 条目 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 6.2.2-6.2.4（legacy '+' entries in passwd/shadow/group） */
static const char *const V2_NIS_FILES[] = {"/etc/passwd", "/etc/shadow", "/etc/group", NULL};

static int scan_legacy_plus_entries(struct findings *out)
{
    int bad = 0, any = 0;
    for (int i = 0; V2_NIS_FILES[i]; i++) {
        int has = file_has_line_prefix(RP(V2_NIS_FILES[i]), "+");
        if (has < 0) continue;
        any = 1;
        if (has == 1) {
            findings_add(out, F_FAIL, "%s 含旧式 NIS '+' 条目", V2_NIS_FILES[i]);
            bad++;
        }
    }
    if (!any) {
        findings_add(out, F_UNSUPPORTED, "passwd/shadow/group 均不可读，无法判定 '+' 条目");
        return 0;
    }
    if (bad == 0) findings_add(out, F_PASS, "passwd/shadow/group 无旧式 '+' 条目");
    return 0;
}

static int fix_legacy_plus_entries(struct txn *t)
{
    int queued = 0;
    for (int i = 0; V2_NIS_FILES[i]; i++) {
        if (file_has_line_prefix(RP(V2_NIS_FILES[i]), "+") != 1) continue;
        char *content = NULL;
        if (v2_read(V2_NIS_FILES[i], &content) != 0) continue;
        char *filtered = filter_out_prefix_lines(content, "+");
        txn_queue_fs_write(t, RP(V2_NIS_FILES[i]), filtered);
        free(filtered);
        free(content);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= v2-16. home_directory_perms 家目录存在与权限 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 6.2.8-6.2.9（home exists / mode 750 or more restrictive） */
/* P2-15：nobody（uid 65534）/nologin 系统账户的 home 是有意不存在的
 * （/nonexistent、/dev/null），不得误报、更不得 mkdir -p /nonexistent。 */
static int home_check_applicable(const struct pw_ent *e)
{
    if (e->uid < 1000 && strcmp(e->name, "root") != 0) return 0;
    if (e->uid == 65534 || strcmp(e->name, "nobody") == 0) return 0;
    if (!is_login_shell(e->shell) && strcmp(e->name, "root") != 0) return 0;
    if (!e->home || !e->home[0]) return 0;
    if (strcmp(e->home, "/nonexistent") == 0 || strcmp(e->home, "/dev/null") == 0 ||
        strcmp(e->home, "/nonexistent/") == 0) return 0;
    return 1;
}

static int scan_home_directory_perms(struct findings *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    int checked = 0, bad = 0;
    for (int i = 0; i < pw.n; i++) {
        if (!home_check_applicable(&pw.v[i])) continue;
        checked++;
        struct stat st;
        if (v2_stat(pw.v[i].home, &st) != 0) {
            findings_add(out, F_FAIL, "用户 %s 家目录不存在：%s", pw.v[i].name, pw.v[i].home);
            bad++;
            continue;
        }
        if (!S_ISDIR(st.st_mode)) {
            findings_add(out, F_FAIL, "用户 %s 家目录 %s 不是目录", pw.v[i].name, pw.v[i].home);
            bad++;
            continue;
        }
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur & 0027) {
            findings_add(out, F_FAIL, "用户 %s 家目录 %s 权限 %04o（目标 ≤0750）",
                         pw.v[i].name, pw.v[i].home, cur);
            bad++;
        }
    }
    if (checked == 0) findings_add(out, F_WARN, "无普通用户可检查家目录");
    else if (!bad) findings_add(out, F_PASS, "家目录存在且权限合规（检查 %d 个账户）", checked);
    pw_free(&pw);
    return 0;
}

static int fix_home_directory_perms(struct txn *t)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 1;
    int queued = 0;
    for (int i = 0; i < pw.n; i++) {
        if (!home_check_applicable(&pw.v[i])) continue;
        char *rp = rp_alloc(pw.v[i].home);
        struct stat st;
        if (lstat(rp, &st) != 0) {
            /* 新建家目录须 chown 到用户并设 0750，不能只 mkdir 留 root 属主。 */
            const char **av = xmalloc(4 * sizeof(char *));
            av[0] = "mkdir"; av[1] = "-p"; av[2] = xstrdup(rp); av[3] = NULL;
            struct txn_step s;
            memset(&s, 0, sizeof(s));
            s.argv = (const char **)av;
            s.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &s, 1, 1);
            /* txn 深拷贝 argv：释放调用方副本（集成 ASan 泄漏实证）。 */
            free((void *)av[2]); free((void *)av);
            char *owner = str_fmt("%ld:%ld", pw.v[i].uid, pw.v[i].gid);
            const char **cv = xmalloc(4 * sizeof(char *));
            cv[0] = "chown"; cv[1] = owner; cv[2] = xstrdup(rp); cv[3] = NULL;
            memset(&s, 0, sizeof(s));
            s.argv = (const char **)cv;
            s.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &s, 1, 1);
            free((void *)cv[2]); free(owner); free((void *)cv);
            const char **mv = xmalloc(4 * sizeof(char *));
            mv[0] = "chmod"; mv[1] = "750"; mv[2] = xstrdup(rp); mv[3] = NULL;
            memset(&s, 0, sizeof(s));
            s.argv = (const char **)mv;
            s.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &s, 1, 1);
            free((void *)mv[2]); free((void *)mv);
            queued = 1;
        } else if (S_ISDIR(st.st_mode)) {
            unsigned cur = (unsigned)(st.st_mode & 07777);
            if (cur & 0027) {
                v2_queue_chmod_octal(t, rp, cur & ~0027u);
                queued = 1;
            }
        }
        free(rp);
    }
    pw_free(&pw);
    return queued ? 0 : 2;
}

/* ================= v2-17. home_dotfiles_perms 家目录点文件权限 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 6.2.11-6.2.13（dot files not group/world writable；.netrc 受限） */
static int scan_home_dotfiles_perms(struct findings *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    int bad = 0, checked = 0;
    for (int i = 0; i < pw.n; i++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        char *home_rp = rp_alloc(pw.v[i].home);
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(home_rp, &names, &nn) != 0) { free(home_rp); continue; }
        for (size_t j = 0; j < nn; j++) {
            if (names[j][0] != '.' || strcmp(names[j], ".") == 0 || strcmp(names[j], "..") == 0) continue;
            char *full = str_fmt("%s/%s", pw.v[i].home, names[j]);
            struct stat st;
            int rc = v2_stat(full, &st);
            if (rc == 0 && S_ISREG(st.st_mode)) {
                checked++;
                unsigned cur = (unsigned)(st.st_mode & 07777);
                if (strcmp(names[j], ".netrc") == 0) {
                    if (cur & 0077) {
                        findings_add(out, F_FAIL, "%s 权限 %04o（.netrc 目标 ≤0600）", full, cur);
                        bad++;
                    }
                } else if (cur & 0022) {
                    findings_add(out, F_FAIL, "点文件组/其他可写：%s（%04o）", full, cur);
                    bad++;
                }
            }
            free(full);
        }
        eng_listdir_free(names, nn);
        free(home_rp);
    }
    if (bad == 0) findings_add(out, F_PASS, "家目录点文件权限检查完成（共 %d 个点文件）", checked);
    pw_free(&pw);
    return 0;
}

static int fix_home_dotfiles_perms(struct txn *t)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 1;
    int queued = 0;
    for (int i = 0; i < pw.n; i++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        char *home_rp = rp_alloc(pw.v[i].home);
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(home_rp, &names, &nn) != 0) { free(home_rp); continue; }
        for (size_t j = 0; j < nn; j++) {
            if (names[j][0] != '.' || strcmp(names[j], ".") == 0 || strcmp(names[j], "..") == 0) continue;
            char *full = str_fmt("%s/%s", pw.v[i].home, names[j]);
            struct stat st;
            if (v2_stat(full, &st) == 0 && S_ISREG(st.st_mode)) {
                unsigned cur = (unsigned)(st.st_mode & 07777);
                unsigned target = cur;
                if (strcmp(names[j], ".netrc") == 0) target = cur & ~0077u;
                else target = cur & ~0022u;
                if (target != cur) {
                    char *rp = rp_alloc(full);
                    v2_queue_chmod_octal(t, rp, target);
                    free(rp);
                    queued = 1;
                }
            }
            free(full);
        }
        eng_listdir_free(names, nn);
        free(home_rp);
    }
    pw_free(&pw);
    return queued ? 0 : 2;
}

/* ================= v2-18. rhosts_absent rhosts 文件缺失 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 6.2.14-6.2.16 / 5.2.x（.rhosts、hosts.equiv 应不存在） */
static int v2_rhosts_paths(struct strvec *out)
{
    int found = 0;
    const char *sys[] = {"/etc/hosts.equiv", "/etc/ssh/shosts.equiv", NULL};
    for (int i = 0; sys[i]; i++)
        if (v2_any_exists(sys[i])) { sv_push_dup(out, sys[i]); found++; }
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        for (int i = 0; i < pw.n; i++) {
            if (!pw.v[i].home || !pw.v[i].home[0]) continue;
            const char *names[] = {".rhosts", ".shosts", NULL};
            for (int j = 0; names[j]; j++) {
                char *full = str_fmt("%s/%s", pw.v[i].home, names[j]);
                if (v2_any_exists(full)) { sv_push(out, full); found++; }
                else free(full);
            }
        }
        pw_free(&pw);
    }
    return found;
}

static int scan_rhosts_absent(struct findings *out)
{
    struct strvec files = {0};
    int n = v2_rhosts_paths(&files);
    for (size_t i = 0; i < files.n; i++)
        findings_add(out, F_FAIL, "存在 rhosts 类信任文件（应删除）：%s", files.v[i]);
    if (n == 0) findings_add(out, F_PASS, "无 hosts.equiv / .rhosts / .shosts 文件");
    sv_free(&files);
    return 0;
}

static int fix_rhosts_absent(struct txn *t)
{
    if (!cfg_get_bool("core", "quarantine_enabled", 1)) {
        ccs_fix_skip_reason_set("quarantine_enabled 未开启，隔离类修复被门控跳过");
        return 2;
    }
    struct strvec files = {0};
    int n = v2_rhosts_paths(&files);
    for (size_t i = 0; i < files.n; i++) {
        char *rp = rp_alloc(files.v[i]);
        txn_queue_quarantine(t, rp);
        free(rp);
    }
    sv_free(&files);
    return n ? 0 : 2;
}

/* ================= v2-19. ssh_host_key_perms SSH 主机密钥权限 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.2.3-5.2.4（host private key 0600 / public key 0644） */
static int scan_ssh_host_key_perms(struct findings *out)
{
    if (!v2_dir_exists("/etc/ssh")) {
        findings_add(out, F_UNSUPPORTED, "无 /etc/ssh 目录，无法判定主机密钥权限");
        return 0;
    }
    char *dir = rp_alloc("/etc/ssh");
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(dir, &names, &nn) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法枚举 /etc/ssh");
        free(dir);
        return 0;
    }
    free(dir);
    int keys = 0, bad = 0;
    for (size_t i = 0; i < nn; i++) {
        if (!starts_with(names[i], "ssh_host_")) continue;
        int is_pub = ends_with(names[i], ".pub");
        int is_priv = ends_with(names[i], "_key");
        if (!is_pub && !is_priv) continue;
        keys++;
        char *full = str_fmt("/etc/ssh/%s", names[i]);
        struct stat st;
        if (v2_stat(full, &st) != 0) { free(full); continue; }
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (is_priv && (cur & 0077)) {
            findings_add(out, F_FAIL, "SSH 主机私钥 %s 权限 %04o（目标 0600）", full, cur);
            bad++;
        }
        if (is_pub && (cur & 0133)) {
            findings_add(out, F_FAIL, "SSH 主机公钥 %s 权限 %04o（目标 ≤0644）", full, cur);
            bad++;
        }
        free(full);
    }
    eng_listdir_free(names, nn);
    if (keys == 0) findings_add(out, F_WARN, "/etc/ssh 下未发现主机密钥");
    else if (bad == 0) findings_add(out, F_PASS, "SSH 主机密钥共 %d 个，权限全部符合", keys);
    return 0;
}

static int fix_ssh_host_key_perms(struct txn *t)
{
    /* 无 /etc/ssh（未装 openssh-server）：scan 报 UNSUPPORTED，fix 是"前置条件不适用"(2)，
     * 不是"失败"(1)——否则 fix --all 在无 sshd 的主机上总带一条假失败、退出码非零。 */
    if (!v2_dir_exists("/etc/ssh")) return 2;
    char *dir = rp_alloc("/etc/ssh");
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(dir, &names, &nn) != 0) { free(dir); return 1; }
    free(dir);
    int queued = 0;
    for (size_t i = 0; i < nn; i++) {
        if (!starts_with(names[i], "ssh_host_")) continue;
        int is_pub = ends_with(names[i], ".pub");
        int is_priv = ends_with(names[i], "_key");
        if (!is_pub && !is_priv) continue;
        char *full = str_fmt("/etc/ssh/%s", names[i]);
        struct stat st;
        if (v2_stat(full, &st) == 0) {
            unsigned cur = (unsigned)(st.st_mode & 07777);
            if (is_priv && (cur & 0077)) {
                char *rp = rp_alloc(full);
                v2_queue_chmod_octal(t, rp, 0600);
                free(rp);
                queued = 1;
            } else if (is_pub && (cur & 0133)) {
                char *rp = rp_alloc(full);
                v2_queue_chmod_octal(t, rp, 0644);
                free(rp);
                queued = 1;
            }
        }
        free(full);
    }
    eng_listdir_free(names, nn);
    return queued ? 0 : 2;
}

/* ================= v2-20. login_banners 登录横幅 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.7.1-1.7.3（issue/motd 横幅且去除 \m \r \s \v 转义） */
static const char V2_BANNER_TEXT[] =
    "Authorized uses only. All activity may be monitored and reported.\n";

static int v2_banner_check(struct findings *out, const char *abs, int required_file)
{
    char *content = NULL;
    if (v2_read(abs, &content) != 0) {
        if (required_file) findings_add(out, F_FAIL, "%s 不存在，登录横幅未设置", abs);
        return required_file ? 1 : 0;
    }
    int bad = 0;
    const char *esc[] = {"\\m", "\\r", "\\s", "\\v", NULL};
    for (int i = 0; esc[i]; i++)
        if (strstr(content, esc[i])) {
            findings_add(out, F_FAIL, "%s 含系统信息转义 %s（应去除）", abs, esc[i]);
            bad = 1;
        }
    if (required_file) {
        /* 大小写不敏感查 Authorized */
        int has = 0;
        for (const char *p = content; *p; p++)
            if (strncasecmp(p, "authorized", 10) == 0) { has = 1; break; }
        if (!has) {
            findings_add(out, F_FAIL, "%s 未包含授权警告横幅文本", abs);
            bad = 1;
        }
    }
    if (!bad) findings_add(out, F_PASS, "%s 横幅符合要求", abs);
    free(content);
    return bad;
}

static int scan_login_banners(struct findings *out)
{
    v2_banner_check(out, "/etc/issue", 1);
    v2_banner_check(out, "/etc/issue.net", 1);
    v2_banner_check(out, "/etc/motd", 0);
    return 0;
}

static int fix_login_banners(struct txn *t)
{
    /* B-P2-9：只修不合规的 issue/issue.net；motd 原内容保留，
     * 仅当含系统信息转义时去掉转义行，不整文件覆写。 */
    int queued = 0;
    const char *req_files[] = {"/etc/issue", "/etc/issue.net", NULL};
    for (int i = 0; req_files[i]; i++) {
        struct findings tmp = {0};
        int bad = v2_banner_check(&tmp, req_files[i], 1);
        findings_free(&tmp);
        if (bad) {
            txn_queue_fs_write(t, RP(req_files[i]), V2_BANNER_TEXT);
            queued = 1;
        }
    }
    char *motd = NULL;
    if (v2_read("/etc/motd", &motd) == 0 && motd) {
        if (strstr(motd, "\\m") || strstr(motd, "\\r") ||
            strstr(motd, "\\s") || strstr(motd, "\\v")) {
            struct sbuf sb; sb_init(&sb);
            for (const char *p = motd; *p; p++) {
                if (p[0] == '\\' && (p[1] == 'm' || p[1] == 'r' || p[1] == 's' || p[1] == 'v')) {
                    p++;
                    continue;
                }
                sb_addn(&sb, p, 1);
            }
            txn_queue_fs_write(t, RP("/etc/motd"), sb.buf ? sb.buf : "");
            sb_free(&sb);
            queued = 1;
        }
        free(motd);
    }
    return queued ? 0 : 2;
}

/* ================= v2-21. desktop_autologin 桌面自动登录 =================
 * 来源：行业最佳实践 / Lynis AUTH 对照；允许清单消费既有键 desktop_autologin_users。
 * v1 差集（bash desktop）：LightDM 来宾键（autologin-guest/allow-guest/
 * greeter-allow-guest）、lightdm.conf.d 与 sddm.conf.d 下的 .conf 文件、
 * GDM daemon.conf 一并纳入；ctrl-alt-del 由 ctrl_alt_del_disabled 覆盖。 */
static int v2_truthy(const char *v)
{
    int b;
    return v && ccs_parse_bool(v, &b) && b == 1; /* V2：共享取值集 */
}

/* 检查一个 LightDM 风格文件的来宾键；命中返回 1 并产出 FAIL */
static int v2_lightdm_guest_check(struct findings *out, const char *path)
{
    static const char *const gkeys[] = {
        "autologin-guest", "allow-guest", "greeter-allow-guest", NULL
    };
    int bad = 0;
    for (int i = 0; gkeys[i]; i++) {
        char *v = v2_kv(path, gkeys[i]);
        if (v2_truthy(v)) {
            findings_add(out, F_FAIL, "LightDM 已启用来宾登录（%s：%s=true）", path, gkeys[i]);
            bad = 1;
        }
        free(v);
    }
    return bad;
}

/* 检查一个 LightDM 风格文件的 autologin-user（允许清单口径同主扫描） */
static int v2_lightdm_autologin_check(struct findings *out, const char *path,
                                      char **allow, int nallow, int *found_any)
{
    char *usr = v2_kv(path, "autologin-user");
    int bad = 0;
    if (usr && *usr) {
        *found_any = 1;
        if (allow && cfg_list_has(allow, nallow, usr))
            findings_add(out, F_PASS, "LightDM 自动登录用户 %s 在允许清单内（%s）", usr, path);
        else {
            findings_add(out, F_FAIL, "LightDM 已启用自动登录：%s（%s）", usr, path);
            bad = 1;
        }
    }
    free(usr);
    return bad;
}

/* GDM 生效配置文件（审查 P1）：Debian 的 gdm3 只读 /etc/gdm3/daemon.conf
 *（man gdm3），Ubuntu/上游只读 /etc/gdm3/custom.conf；读错文件会误报
 * FAIL（读了不生效文件）或漏报（没读生效文件）。判定取 os-release 的
 * ID（facts 系统，假根可测；生产上与 eng_probe 的 distro 一致）。 */
static int gdm_is_debian(void)
{
    struct fact_set *fs = facts_collect();
    const char *id = fs ? fact_get(fs, "os_release.id") : NULL;
    int d = id && strcasecmp(id, "debian") == 0;
    facts_free(fs);
    return d;
}
static const char *gdm_effective_conf(void)
{
    return gdm_is_debian() ? "/etc/gdm3/daemon.conf" : "/etc/gdm3/custom.conf";
}
static const char *gdm_ignored_conf(void)
{
    return gdm_is_debian() ? "/etc/gdm3/custom.conf" : "/etc/gdm3/daemon.conf";
}

static int scan_desktop_autologin(struct findings *out)
{
    int nallow = 0;
    char **allow = cfg_get_list("linux.accounts", "desktop_autologin_users", &nallow);
    int bad = 0, found_any = 0;
    /* GDM 生效文件按发行版取（审查 P1）：Debian 的 gdm3 只读 daemon.conf
     *（man gdm3），Ubuntu/上游只读 custom.conf；另一文件的值不生效，
     * 只作“死配置”WARN，不判 FAIL、不修。 */
    const char *eff = gdm_effective_conf();
    const char *ign = gdm_ignored_conf();
    char *en = v2_kv(eff, "AutomaticLoginEnable");
    char *usr = v2_kv(eff, "AutomaticLogin");
    if (v2_truthy(en) && usr && *usr) {
        found_any = 1;
        if (allow && cfg_list_has(allow, nallow, usr))
            findings_add(out, F_PASS, "GDM 自动登录用户 %s 在允许清单内", usr);
        else {
            findings_add(out, F_FAIL, "GDM 已启用自动登录：%s（不在 desktop_autologin_users 清单）", usr);
            bad = 1;
        }
    }
    free(en); free(usr);
    en = v2_kv(ign, "AutomaticLoginEnable");
    usr = v2_kv(ign, "AutomaticLogin");
    if (v2_truthy(en) && usr && *usr)
        findings_add(out, F_WARN, "GDM 自动登录 %s 写在 %s，但本发行版 GDM 不读该文件（不生效）", usr, ign);
    free(en); free(usr);
    /* LightDM 主文件 + conf.d（v1 差集：含来宾键） */
    if (v2_lightdm_autologin_check(out, "/etc/lightdm/lightdm.conf", allow, nallow, &found_any))
        bad = 1;
    if (v2_lightdm_guest_check(out, "/etc/lightdm/lightdm.conf")) bad = 1;
    {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP("/etc/lightdm/lightdm.conf.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".conf")) continue;
                char *p = str_fmt("/etc/lightdm/lightdm.conf.d/%s", names[i]);
                if (v2_lightdm_autologin_check(out, p, allow, nallow, &found_any)) bad = 1;
                if (v2_lightdm_guest_check(out, p)) bad = 1;
                free(p);
            }
            eng_listdir_free(names, nn);
        }
    }
    /* SDDM 主文件 + conf.d（v1 差集） */
    if (v2_contains("/etc/sddm.conf", "[Autologin]") == 1) {
        usr = v2_kv("/etc/sddm.conf", "User");
        if (usr && *usr) {
            found_any = 1;
            if (allow && cfg_list_has(allow, nallow, usr))
                findings_add(out, F_PASS, "SDDM 自动登录用户 %s 在允许清单内", usr);
            else {
                findings_add(out, F_FAIL, "SDDM 已启用自动登录：%s", usr);
                bad = 1;
            }
        }
        free(usr);
    }
    {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP("/etc/sddm.conf.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".conf")) continue;
                char *p = str_fmt("/etc/sddm.conf.d/%s", names[i]);
                if (v2_contains(p, "[Autologin]") == 1) {
                    char *u2 = v2_kv(p, "User");
                    if (u2 && *u2) {
                        found_any = 1;
                        if (allow && cfg_list_has(allow, nallow, u2))
                            findings_add(out, F_PASS, "SDDM 自动登录用户 %s 在允许清单内（%s）", u2, p);
                        else {
                            findings_add(out, F_FAIL, "SDDM 已启用自动登录：%s（%s）", u2, p);
                            bad = 1;
                        }
                    }
                    free(u2);
                }
                free(p);
            }
            eng_listdir_free(names, nn);
        }
    }
    if (!found_any && !bad) findings_add(out, F_PASS, "未发现桌面显示管理器自动登录配置");
    cfg_free_list(allow, nallow);
    (void)bad;
    return 0;
}

/* B-P2-9：INI 段感知写回——在目标段内改/补键，保留其余段与行，
 * 不用 FS_SET 追加文件末尾（会落错 section 假 PASS）。 */
static char *ini_section_set(const char *content, const char *section,
                             const char *key, const char *value)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb; sb_init(&sb);
    int in = 0, done = 0, seen = 0, insert_at = -1;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '[') {
            const char *e = strchr(p, ']');
            if (e) {
                if (in && insert_at < 0) insert_at = i;
                size_t sl = (size_t)(e - p - 1);
                in = strlen(section) == sl && strncasecmp(p + 1, section, sl) == 0;
                /* LightDM 的 [Seat:*] 与 [SeatDefaults] 都算 Seat 段 */
                if (!in && strcmp(section, "Seat:*") == 0 &&
                    strncasecmp(p + 1, "Seat", 4) == 0) in = 1;
                if (in) seen = 1;
                continue;
            }
        }
        if (in && line_is_data(lines[i])) {
            char *v = kv_find(lines[i], key);
            /* kv_find 对单行：键在行首才命中 */
            const char *q = lines[i];
            while (*q == ' ' || *q == '\t') q++;
            if (v && strncmp(q, key, strlen(key)) == 0) {
                free(lines[i]);
                lines[i] = str_fmt("%s=%s", key, value);
                done = 1;
            }
            free(v);
        }
    }
    if (in && insert_at < 0) insert_at = n;
    for (int i = 0; i < n; i++) {
        if (!done && seen && i == insert_at) sb_addf(&sb, "%s=%s\n", key, value);
        sb_add(&sb, lines[i]);
        sb_add(&sb, "\n");
    }
    if (!done && seen && insert_at == n) sb_addf(&sb, "%s=%s\n", key, value);
    if (!seen) sb_addf(&sb, "\n[%s]\n%s=%s\n", section, key, value);
    free_lines(lines, n);
    char *res = xstrdup(sb.buf ? sb.buf : "");
    sb_free(&sb);
    return res;
}
static int fix_desktop_autologin(struct txn *t)
{
    int queued = 0;
    int nallow = 0;
    char **allow = cfg_get_list("linux.accounts", "desktop_autologin_users", &nallow);
    const char *eff = gdm_effective_conf();
    char *content = NULL;
    if (v2_read(eff, &content) == 0 && content) {
        char *usr = v2_kv(eff, "AutomaticLogin");
        int allowed = usr && allow && cfg_list_has(allow, nallow, usr);
        free(usr);
        if (!allowed) {
            char *c1 = ini_section_set(content, "daemon", "AutomaticLoginEnable", "false");
            char *c2 = ini_section_set(c1, "daemon", "TimedLoginEnable", "false");
            txn_queue_fs_write(t, RP(eff), c2);
            free(c1); free(c2);
            queued = 1;
        }
        free(content); content = NULL;
    }
    if (v2_read("/etc/lightdm/lightdm.conf", &content) == 0 && content) {
        char *usr = v2_kv("/etc/lightdm/lightdm.conf", "autologin-user");
        int allowed = usr && *usr && allow && cfg_list_has(allow, nallow, usr);
        free(usr);
        char *cur = content;
        if (!allowed) {
            /* 注释 autologin-user 行（保留原文可恢复），其余段不动 */
            int n = 0;
            char **lines = split_lines(cur, &n);
            struct sbuf sb; sb_init(&sb);
            for (int i = 0; i < n; i++) {
                const char *q = lines[i];
                while (*q == ' ' || *q == '\t') q++;
                if (strncmp(q, "autologin-user", 14) == 0) sb_add(&sb, "#");
                sb_add(&sb, lines[i]);
                sb_add(&sb, "\n");
            }
            free_lines(lines, n);
            cur = xstrdup(sb.buf ? sb.buf : "");
            sb_free(&sb);
            free(content);
        }
        char *c1 = ini_section_set(cur, "Seat:*", "allow-guest", "false");
        char *c2 = ini_section_set(c1, "Seat:*", "greeter-allow-guest", "false");
        char *c3 = ini_section_set(c2, "Seat:*", "autologin-guest", "false");
        txn_queue_fs_write(t, RP("/etc/lightdm/lightdm.conf"), c3);
        free(c1); free(c2); free(c3);
        free(cur);
        content = NULL;
        queued = 1;
    }
    {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP("/etc/lightdm/lightdm.conf.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".conf")) continue;
                char *p = str_fmt("%s/%s", RP("/etc/lightdm/lightdm.conf.d"), names[i]);
                txn_queue_fs_comment(t, p,
                    "^(autologin-user|autologin-guest|allow-guest|greeter-allow-guest)");
                free(p);
                queued = 1;
            }
            eng_listdir_free(names, nn);
        }
    }
    if (v2_exists("/etc/sddm.conf") && v2_contains("/etc/sddm.conf", "[Autologin]") == 1) {
        txn_queue_fs_comment(t, RP("/etc/sddm.conf"), "^User[[:space:]]*=");
        queued = 1;
    }
    {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP("/etc/sddm.conf.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".conf")) continue;
                char *orig = str_fmt("/etc/sddm.conf.d/%s", names[i]);
                if (v2_contains(orig, "[Autologin]") == 1) {
                    char *p = rp_alloc(orig);
                    txn_queue_fs_comment(t, p, "^User[[:space:]]*=");
                    free(p);
                    queued = 1;
                }
                free(orig);
            }
            eng_listdir_free(names, nn);
        }
    }
    cfg_free_list(allow, nallow);
    return queued ? 0 : 2;
}

/* ================= v2-22. malware_scanner_present 恶意软件扫描器 =================
 * 来源：Lynis MALW-3280 对照（ClamAV/rkhunter/chkrootkit 等扫描器存在性） */
static const char *const V2_SCANNER_PATHS[] = {
    "/usr/bin/clamscan", "/usr/sbin/clamd", "/usr/bin/freshclam",
    "/usr/bin/rkhunter", "/usr/bin/chkrootkit", "/usr/bin/lynis", NULL
};

static int scan_malware_scanner_present(struct findings *out)
{
    for (int i = 0; V2_SCANNER_PATHS[i]; i++)
        if (v2_exec_exists(V2_SCANNER_PATHS[i])) {
            findings_add(out, F_PASS, "已发现恶意软件扫描器：%s", V2_SCANNER_PATHS[i]);
            return 0;
        }
    findings_add(out, F_FAIL, "未发现恶意软件扫描器（ClamAV/rkhunter/chkrootkit/lynis 均不存在）");
    return 0;
}

static int fix_malware_scanner_present(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return 2;
    const char *pkgs[] = {"clamav", "clamav-daemon"};
    const char *ldd = cfg_get("core", "local_deb_dir");
    txn_queue_pkg_install(t, pkgs, 2, (ldd && *ldd) ? ldd : NULL);
    return 0;
}

/* ================= v2-23. bootloader_password 引导器口令 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.4.1（boot loader password）；fix 需交互设置返回 2 */
static int scan_bootloader_password(struct findings *out)
{
    const char *cfgs[] = {"/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", NULL};
    int any = 0;
    for (int i = 0; cfgs[i]; i++) {
        if (!v2_exists(cfgs[i])) continue;
        any = 1;
        int has = v2_contains(cfgs[i], "password_pbkdf2");
        if (has == 1) {
            findings_add(out, F_PASS, "%s 已设置 GRUB 口令（password_pbkdf2）", cfgs[i]);
            return 0;
        }
    }
    if (!any) {
        findings_add(out, F_UNSUPPORTED, "未发现 GRUB 配置（可能为 systemd-boot/其他引导器），无法判定引导器口令");
        return 0;
    }
    findings_add(out, F_FAIL, "GRUB 配置未设置引导器口令（password_pbkdf2 缺失）");
    return 0;
}

static int fix_bootloader_password(struct txn *t)
{
    (void)t;
    /* GRUB 口令需交互式输入并生成 PBKDF2 哈希（grub-mkpasswd-pbkdf2），不可自动排队，返回 2 */
    return 2;
}

/* ================= v2-24. single_user_auth 单用户模式认证 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.4.2 / RHEL 1.5.1（rescue 模式需 sulogin 认证）；fix 返回 2 */
static int scan_single_user_auth(struct findings *out)
{
    const char *files[] = {
        "/etc/systemd/system/rescue.service", "/lib/systemd/system/rescue.service",
        "/usr/lib/systemd/system/rescue.service", NULL
    };
    int any = 0;
    for (int i = 0; files[i]; i++) {
        if (!v2_exists(files[i])) continue;
        any = 1;
        if (v2_contains(files[i], "sulogin") == 1) {
            findings_add(out, F_PASS, "%s 使用 sulogin 单用户认证", files[i]);
            return 0;
        }
    }
    if (v2_contains("/etc/sysconfig/init", "SULOGIN") == 1 ||
        v2_contains("/etc/sysconfig/init", "sulogin") == 1) {
        findings_add(out, F_PASS, "/etc/sysconfig/init 已配置 sulogin");
        return 0;
    }
    if (!any) {
        findings_add(out, F_UNSUPPORTED, "未发现 rescue.service，无法判定单用户模式认证");
        return 0;
    }
    findings_add(out, F_FAIL, "rescue.service 未使用 sulogin，单用户模式可能免密");
    return 0;
}

static int fix_single_user_auth(struct txn *t)
{
    (void)t;
    /* rescue 单元覆盖需按发行版 systemd 版本定制 ExecStart，直接改写有破坏启动风险，返回 2 需人工处理 */
    return 2;
}

/* ================= v2-25. ctrl_alt_del_disabled 禁用 Ctrl-Alt-Del =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.6.2 / systemd 最佳实践（mask ctrl-alt-del.target） */
static int scan_ctrl_alt_del_disabled(struct findings *out)
{
    struct stat st;
    char *p = rp_alloc("/etc/systemd/system/ctrl-alt-del.target");
    int masked = 0;
    if (lstat(p, &st) == 0 && S_ISLNK(st.st_mode)) {
        char target[PATH_MAX];
        ssize_t k = readlink(p, target, sizeof(target) - 1);
        if (k > 0) { target[k] = '\0'; if (strcmp(target, "/dev/null") == 0) masked = 1; }
    }
    free(p);
    if (masked) {
        findings_add(out, F_PASS, "ctrl-alt-del.target 已 mask（链接 /dev/null）");
        return 0;
    }
    if (!v2_dir_exists("/etc/systemd")) {
        findings_add(out, F_UNSUPPORTED, "无 systemd，无法判定 Ctrl-Alt-Del 配置");
        return 0;
    }
    findings_add(out, F_FAIL, "ctrl-alt-del.target 未 mask，按 Ctrl-Alt-Del 可直接重启");
    return 0;
}

static int fix_ctrl_alt_del_disabled(struct txn *t)
{
    if (!v2_dir_exists("/etc/systemd")) return 2;
    char *p = rp_alloc("/etc/systemd/system/ctrl-alt-del.target");
    const char **av = xmalloc(5 * sizeof(char *));
    av[0] = "ln"; av[1] = "-sf"; av[2] = "/dev/null"; av[3] = p; av[4] = NULL;
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = (const char **)av;
    st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
    /* txn 已深拷贝 argv 数组与字符串；释放调用方自己的副本
     *（av[3] 是 rp_alloc 的路径；av[0..2] 是字面量）。 */
    free(p);
    free((void *)av);
    return 0;
}

/* ================= v2-26. journald_persistent journald 持久化 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 4.2.1.x（journald Storage/Compress/ForwardToSyslog） */
static int scan_journald_persistent(struct findings *out)
{
    if (!v2_exists("/etc/systemd/journald.conf")) {
        findings_add(out, F_FAIL, "/etc/systemd/journald.conf 不存在，journald 使用默认（可能非持久化）");
        return 0;
    }
    struct { const char *key, *want; } req[] = {
        {"Storage", "persistent"}, {"Compress", "yes"}, {"ForwardToSyslog", "yes"}, {NULL, NULL}
    };
    for (int i = 0; req[i].key; i++) {
        char *v = v2_kv("/etc/systemd/journald.conf", req[i].key);
        if (v && strcasecmp(v, req[i].want) == 0)
            findings_add(out, F_PASS, "journald %s=%s", req[i].key, v);
        else
            findings_add(out, F_FAIL, "journald %s=%s（目标 %s）", req[i].key, v ? v : "未设置", req[i].want);
        free(v);
    }
    return 0;
}

static int fix_journald_persistent(struct txn *t)
{
    if (!v2_exists("/etc/systemd/journald.conf")) {
        txn_queue_fs_write(t, RP("/etc/systemd/journald.conf"),
                           "[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=yes\n");
        return 0;
    }
    txn_queue_fs_set(t, RP("/etc/systemd/journald.conf"), "Storage", "Storage=persistent");
    txn_queue_fs_set(t, RP("/etc/systemd/journald.conf"), "Compress", "Compress=yes");
    txn_queue_fs_set(t, RP("/etc/systemd/journald.conf"), "ForwardToSyslog", "ForwardToSyslog=yes");
    return 0;
}

/* ================= v2-27. logrotate_config 日志轮转配置 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 4.2.3 对照 / logrotate 最佳实践 */
static int scan_logrotate_config(struct findings *out)
{
    char *content = NULL;
    if (v2_read("/etc/logrotate.conf", &content) != 0) {
        findings_add(out, F_FAIL, "/etc/logrotate.conf 不存在，日志轮转未配置");
        return 0;
    }
    int has_rotate = strstr(content, "rotate") != NULL;
    int has_period = strstr(content, "weekly") != NULL || strstr(content, "daily") != NULL ||
                     strstr(content, "monthly") != NULL;
    int has_include = strstr(content, "include /etc/logrotate.d") != NULL;
    free(content);
    if (has_rotate) findings_add(out, F_PASS, "logrotate.conf 已配置 rotate 保留策略");
    else findings_add(out, F_FAIL, "logrotate.conf 未配置 rotate 保留份数");
    if (has_period) findings_add(out, F_PASS, "logrotate.conf 已配置轮转周期");
    else findings_add(out, F_FAIL, "logrotate.conf 未配置轮转周期（weekly/daily/monthly）");
    if (has_include) findings_add(out, F_PASS, "logrotate.conf 已 include /etc/logrotate.d");
    else findings_add(out, F_WARN, "logrotate.conf 未 include /etc/logrotate.d");
    return 0;
}

static int fix_logrotate_config(struct txn *t)
{
    if (!v2_exists("/etc/logrotate.conf")) {
        txn_queue_fs_write(t, RP("/etc/logrotate.conf"),
                           "weekly\nrotate 4\ncreate\ncompress\ninclude /etc/logrotate.d\n");
        return 0;
    }
    char *content = NULL;
    if (v2_read("/etc/logrotate.conf", &content) != 0) return 1;
    if (!strstr(content, "rotate")) txn_queue_fs_append(t, RP("/etc/logrotate.conf"), "rotate 4");
    if (!strstr(content, "weekly") && !strstr(content, "daily") && !strstr(content, "monthly"))
        txn_queue_fs_append(t, RP("/etc/logrotate.conf"), "weekly");
    if (!strstr(content, "include /etc/logrotate.d"))
        txn_queue_fs_append(t, RP("/etc/logrotate.conf"), "include /etc/logrotate.d");
    free(content);
    return 0;
}

/* ================= v2-28. rsyslog_enabled rsyslog 启用 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 4.2.1.1-4.2.1.3（rsyslog 安装启用与 $FileCreateMode） */
static int scan_rsyslog_enabled(struct findings *out)
{
    if (!v2_exists("/etc/rsyslog.conf")) {
        findings_add(out, F_UNSUPPORTED, "未发现 /etc/rsyslog.conf（rsyslog 未安装或使用 journald-only），无法判定");
        return 0;
    }
    findings_add(out, F_PASS, "/etc/rsyslog.conf 已存在");
    char *v = v2_kv("/etc/rsyslog.conf", "$FileCreateMode");
    if (!v) findings_add(out, F_WARN, "rsyslog $FileCreateMode 未设置（默认 0644，建议 0640）");
    else {
        long m = strtol(v, NULL, 8);
        if (m & 0137) findings_add(out, F_FAIL, "rsyslog $FileCreateMode=%s 过宽（目标 ≤0640）", v);
        else findings_add(out, F_PASS, "rsyslog $FileCreateMode=%s 符合目标", v);
        free(v);
    }
    int en = v2_svc_enabled("rsyslog");
    if (en == 1) findings_add(out, F_PASS, "rsyslog 服务已启用");
    else findings_add(out, F_WARN, "rsyslog 服务未启用或状态无法判定（enabled=%d）", en);
    return 0;
}

static int fix_rsyslog_enabled(struct txn *t)
{
    if (!v2_exists("/etc/rsyslog.conf")) return 2;
    txn_queue_fs_set(t, RP("/etc/rsyslog.conf"), "$FileCreateMode", "$FileCreateMode 0640");
    v2_queue_svc_enable(t, "rsyslog");
    return 0;
}

/* ================= v2-29. log_file_permissions 日志文件权限 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 4.2.3（log files 0640 or more restrictive） */
static int scan_log_file_permissions(struct findings *out)
{
    if (!v2_dir_exists("/var/log")) {
        findings_add(out, F_UNSUPPORTED, "无 /var/log 目录，无法判定日志权限");
        return 0;
    }
    struct v2_hits hits = {0};
    v2_walk("/var/log", 0, &hits);
    int bad = 0, checked = 0;
    for (int i = 0; i < hits.n; i++) {
        if (hits.v[i].is_dir) continue;
        const char *base = strrchr(hits.v[i].orig, '/');
        base = base ? base + 1 : hits.v[i].orig;
        /* B-P2-8：wtmp/btmp/lastlog 等 utmp 组写是发行版语义，不判不改 */
        if (strcmp(base, "wtmp") == 0 || strcmp(base, "btmp") == 0 ||
            strcmp(base, "lastlog") == 0 || strcmp(base, "faillog") == 0 ||
            strcmp(base, "utmp") == 0) continue;
        checked++;
        if (hits.v[i].mode & 0137) {
            if (bad < 20) findings_add(out, F_FAIL, "日志文件权限过宽：%s（%04o，目标 ≤0640）",
                                       hits.v[i].orig, hits.v[i].mode);
            bad++;
        }
    }
    if (bad > 64) findings_add(out, F_WARN, "日志权限过宽共 %d 个，fix 单次上限 64，修复后请复扫", bad);
    if (bad == 0) findings_add(out, F_PASS, "/var/log 共 %d 个文件权限全部 ≤0640", checked);
    v2_hits_free(&hits);
    return 0;
}

static int fix_log_file_permissions(struct txn *t)
{
    struct v2_hits hits = {0};
    v2_walk("/var/log", 0, &hits);
    int queued = 0;
    for (int i = 0; i < hits.n && queued < 64; i++) {
        if (hits.v[i].is_dir) continue;
        const char *base = strrchr(hits.v[i].orig, '/');
        base = base ? base + 1 : hits.v[i].orig;
        if (strcmp(base, "wtmp") == 0 || strcmp(base, "btmp") == 0 ||
            strcmp(base, "lastlog") == 0 || strcmp(base, "faillog") == 0 ||
            strcmp(base, "utmp") == 0) continue;
        if (hits.v[i].mode & 0137) {
            char *rp = rp_alloc(hits.v[i].orig);
            /* 只去掉过宽位，保留原属主/组读位，不一律 0640 */
            v2_queue_chmod_octal(t, rp, hits.v[i].mode & ~0137u);
            free(rp);
            queued++;
        }
    }
    v2_hits_free(&hits);
    return queued ? 0 : 2;
}

/* ================= v2-30. time_synchronization 时间同步 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 2.2.1（chrony/systemd-timesyncd 时间同步） */
static int v2_timesync_configured(void)
{
    if (v2_data_line_contains("/etc/chrony/chrony.conf", "pool") == 1 ||
        v2_data_line_contains("/etc/chrony/chrony.conf", "server") == 1) return 1;
    if (v2_data_line_contains("/etc/chrony.conf", "pool") == 1 ||
        v2_data_line_contains("/etc/chrony.conf", "server") == 1) return 1;
    char *v = v2_kv("/etc/systemd/timesyncd.conf", "NTP");
    int ok = v && *v;
    free(v);
    return ok;
}

static int scan_time_synchronization(struct findings *out)
{
    if (v2_timesync_configured())
        findings_add(out, F_PASS, "时间同步已配置时间源（chrony pool/server 或 timesyncd NTP）");
    else
        findings_add(out, F_FAIL, "未配置时间同步源（chrony.conf 无 pool/server 且 timesyncd 无 NTP）");
    int en = v2_svc_enabled("chrony");
    if (en != 1) en = v2_svc_enabled("chronyd");
    if (en != 1) en = v2_svc_enabled("systemd-timesyncd");
    if (en == 1) findings_add(out, F_PASS, "时间同步服务已启用");
    else findings_add(out, F_WARN, "时间同步服务未启用或状态无法判定");
    return 0;
}

static int fix_time_synchronization(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return 2;
    const char *pkgs[] = {"chrony"};
    const char *ldd = cfg_get("core", "local_deb_dir");
    txn_queue_pkg_install(t, pkgs, 1, (ldd && *ldd) ? ldd : NULL);
    if (!v2_exists("/etc/chrony/chrony.conf") && !v2_exists("/etc/chrony.conf"))
        txn_queue_fs_write(t, RP("/etc/chrony/chrony.conf"),
                           "pool pool.ntp.org iburst\nmakestep 1.0 3\nrtcsync\n");
    v2_queue_svc_enable(t, "chrony");
    return 0;
}

/* ================= v2-31. aide_integrity AIDE 完整性工具 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.3.1-1.3.2（AIDE 安装与初始化）/ Lynis 对照 */
static int scan_aide_integrity(struct findings *out)
{
    int bin = v2_exec_exists("/usr/bin/aide") || v2_exec_exists("/usr/sbin/aide");
    if (!bin) {
        findings_add(out, F_FAIL, "AIDE 未安装（/usr/bin/aide 不存在）");
        return 0;
    }
    findings_add(out, F_PASS, "AIDE 已安装");
    if (v2_exists("/etc/aide/aide.conf") || v2_exists("/etc/aide.conf"))
        findings_add(out, F_PASS, "AIDE 配置文件已存在");
    else
        findings_add(out, F_FAIL, "AIDE 配置文件缺失（/etc/aide/aide.conf）");
    if (v2_exists("/var/lib/aide/aide.db") || v2_exists("/var/lib/aide/aide.db.new") ||
        v2_exists("/var/lib/aide/aide.db.gz"))
        findings_add(out, F_PASS, "AIDE 基线数据库已初始化");
    else
        findings_add(out, F_WARN, "AIDE 基线数据库未初始化（需 aideinit）");
    return 0;
}

static int fix_aide_integrity(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return 2;
    if (v2_exec_exists("/usr/bin/aide") || v2_exec_exists("/usr/sbin/aide")) return 2; /* 已装但缺库：aideinit 需人工确认 */
    const char *pkgs[] = {"aide", "aide-common"};
    const char *ldd = cfg_get("core", "local_deb_dir");
    txn_queue_pkg_install(t, pkgs, 2, (ldd && *ldd) ? ldd : NULL);
    return 0;
}

/* ================= v2-32. account_inactivity_lock 账户不活动锁定 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.1.4（/etc/default/useradd INACTIVE ≤30） */
static int scan_account_inactivity_lock(struct findings *out)
{
    long want = cfg_get_int("linux.password", "inactive_days", 30);
    char *v = v2_kv("/etc/default/useradd", "INACTIVE");
    if (!v) {
        findings_add(out, F_FAIL, "/etc/default/useradd INACTIVE 未设置（新账户永不因不活动禁用）");
        return 0;
    }
    long x = strtol(v, NULL, 10);
    free(v);
    if (x < 0) findings_add(out, F_FAIL, "INACTIVE=%ld（负数=永不禁用，目标 0..%ld）", x, want);
    else if (x > want) findings_add(out, F_FAIL, "INACTIVE=%ld（目标 ≤%ld）", x, want);
    else findings_add(out, F_PASS, "INACTIVE=%ld 符合目标 ≤%ld", x, want);
    return 0;
}

static int fix_account_inactivity_lock(struct txn *t)
{
    long want = cfg_get_int("linux.password", "inactive_days", 30);
    char *line = str_fmt("INACTIVE=%ld", want);
    txn_queue_fs_set(t, RP("/etc/default/useradd"), "INACTIVE", line);
    free(line);
    return 0;
}

/* ================= v2-33. shell_timeout_tmout Shell 超时 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.2.4（TMOUT ≤900 且 readonly/export）/ Arch Wiki */
static int v2_tmout_value(const char *content, long *out_val, int *out_readonly)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    int found = 0;
    *out_readonly = 0;
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        if (strstr(lines[i], "readonly TMOUT") || strstr(lines[i], "readonly  TMOUT")) *out_readonly = 1;
        char *hit = strstr(lines[i], "TMOUT=");
        if (hit && (hit == lines[i] || hit[-1] == ' ' || hit[-1] == '\t')) {
            *out_val = strtol(hit + strlen("TMOUT="), NULL, 10);
            found = 1;
        }
    }
    free_lines(lines, n);
    return found;
}

static int scan_shell_timeout_tmout(struct findings *out)
{
    long want = cfg_get_int("linux.shell", "tmout_seconds", 900);
    long val = -1; int ro = 0, found = 0;
    char *content = NULL;
    if (v2_read("/etc/profile", &content) == 0) {
        long v2v = -1; int v2r = 0;
        if (v2_tmout_value(content, &v2v, &v2r)) { found = 1; val = v2v; ro = ro || v2r; }
        free(content);
    }
    char **names = NULL; size_t nn = 0;
    char *dir = rp_alloc("/etc/profile.d");
    if (eng_listdir(dir, &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(names[i], ".sh")) continue;
            char *p = str_fmt("%s/%s", dir, names[i]);
            char *c = NULL;
            if (eng_read(p, &c, NULL) == 0) {
                long v2v = -1; int v2r = 0;
                if (v2_tmout_value(c, &v2v, &v2r)) { found = 1; val = v2v; ro = ro || v2r; }
                free(c);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    free(dir);
    if (!found) {
        findings_add(out, F_FAIL, "未配置 TMOUT shell 空闲超时（/etc/profile 与 profile.d 均无）");
        return 0;
    }
    if (val <= 0 || val > want) findings_add(out, F_FAIL, "TMOUT=%ld（目标 1..%ld）", val, want);
    else findings_add(out, F_PASS, "TMOUT=%ld 符合目标 ≤%ld", val, want);
    if (ro) findings_add(out, F_PASS, "TMOUT 已设 readonly（用户不可改）");
    else findings_add(out, F_WARN, "TMOUT 未设 readonly，用户可自行改大或取消");
    return 0;
}

static int fix_shell_timeout_tmout(struct txn *t)
{
    long want = cfg_get_int("linux.shell", "tmout_seconds", 900);
    char *content = str_fmt("TMOUT=%ld\nreadonly TMOUT\nexport TMOUT\n", want);
    txn_queue_fs_write(t, RP("/etc/profile.d/ccs-timeout.sh"), content);
    free(content);
    return 0;
}

/* ================= v2-34. su_wheel_restriction su 限 wheel 组 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.3 / Arch Wiki（pam_wheel 限制 su）
 * deep10 B-P1-9 布局语义；deep12 C-P1-4 参数/屏障全扫：
 * - pam_wheel 参数必须求值：deny 反转语义（成员被拒、非成员放行）、
 *   group=adm 查的不是 wheel 组、root_only 只限 su root、trust
 *   成员免密——旧实现只看控制字段与位置全部假 PASS。
 * - 屏障认 auth include/substack 与任意目标 @include（RHEL
 *   system-auth 形态），wheel 前 sufficient/done/reset 行
 *   （pam_rootok 除外）使 wheel 永不执行。
 * - 重复 wheel 行判 FAIL（第二行 deny 可全员锁死）；wheel 组
 *   成员须为存在用户（ghost 成员不算，实际无真人可 su）。
 * fix：校验组后整文件逻辑行重写，wheel 行置于首个 auth/include
 * 屏障之前（rootok 之后）；组缺失/无真实成员大声失败不写入。
 * cp 画像（mode=disabled）scan 只 WARN、fix 不执行。 */
/* 组真实成员数：成员表（全部同名 group 行并集）中存在于 passwd
 * 的用户 + 主组为该 gid 的存在用户。组不存在返回 -1。 */
static int group_real_members(const char *group)
{
    char *c = NULL;
    long gid = -1;
    struct strvec member_names = {0};
    if (eng_read(RP("/etc/group"), &c, NULL) == 0) {
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            char *f[4];
            char *copy = xstrdup(lines[i]);
            int nf = ccs_split_colon(copy, f, 4);
            if (nf == 4 && strcmp(f[0], group) == 0) {
                gid = strtol(f[2], NULL, 10);
                char *save = NULL;
                for (char *m = strtok_r(f[3], ",", &save); m;
                     m = strtok_r(NULL, ",", &save))
                    if (*m) sv_push_dup(&member_names, m);
            }
            free(copy);
        }
        free_lines(lines, n);
        free(c);
    }
    if (gid < 0) {
        sv_free(&member_names);
        return -1;
    }
    int members = 0;
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        for (int i = 0; i < pw.n; i++) {
            if (pw.v[i].uid == 0) continue;
            int is_member = pw.v[i].gid == gid;
            for (size_t k = 0; k < member_names.n && !is_member; k++)
                if (strcmp(member_names.v[k], pw.v[i].name) == 0)
                    is_member = 1;
            if (is_member) members++;
        }
        pw_free(&pw);
    }
    sv_free(&member_names);
    return members;
}
struct su_layout {
    int wheel_count;
    int wheel_idx;
    char control[256];
    char group[128];     /* group= 值，空=wheel */
    int deny_param;
    int trust_param;
    int root_only_param;
    int barrier_before;  /* wheel 前存在屏障/绕过行 */
    char why[256];
};
static void su_parse(const char *content, struct su_layout *sl)
{
    memset(sl, 0, sizeof(*sl));
    sl->wheel_idx = -1;
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    int seen_barrier = 0;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') continue;
        if (strncmp(p, "@include", 8) == 0 &&
            (p[8] == ' ' || p[8] == '\t')) {
            if (sl->wheel_idx < 0) seen_barrier = 1;
            continue;
        }
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "auth") != 0) continue;
        if (pam_module_is(&pl, "pam_wheel.so")) {
            sl->wheel_count++;
            if (sl->wheel_idx < 0) {
                sl->wheel_idx = i;
                snprintf(sl->control, sizeof(sl->control), "%s", pl.control);
                pam_arg_value(&pl, "group", sl->group, sizeof(sl->group));
                sl->deny_param = pam_arg_token(&pl, "deny");
                sl->trust_param = pam_arg_token(&pl, "trust");
                sl->root_only_param = pam_arg_token(&pl, "root_only");
                if (seen_barrier) sl->barrier_before = 1;
            }
            continue;
        }
        if (sl->wheel_idx >= 0) continue;
        /* wheel 之前的屏障/绕过行 */
        if (strcmp(pl.control, "include") == 0 ||
            strcmp(pl.control, "substack") == 0 ||
            pam_module_is(&pl, "pam_unix.so")) {
            seen_barrier = 1;
        } else if (!pam_module_is(&pl, "pam_rootok.so")) {
            long jump = 0;
            if (pam_control_terminates_on_success(pl.control, &jump) ||
                pam_control_has_reset(pl.control))
                seen_barrier = 1;
        }
    }
    ccs_pam_free_lines(lines, n);
}
static int su_layout_ok(const struct su_layout *sl)
{
    if (sl->wheel_count != 1) return 0;
    if (sl->deny_param || sl->root_only_param) return 0;
    if (sl->group[0] && strcmp(sl->group, "wheel") != 0) return 0;
    if (sl->barrier_before) return 0;
    /* 控制字段：成员 SUCCESS 继续、非成员 PERM_DENIED/AUTH_ERR
     * 须 bad/die，IGNORE 不得 done/jump。 */
    long jump = 0;
    int on_ok = pam_control_action_rc(sl->control, PAM_RC_SUCCESS, &jump);
    int on_denied = pam_control_action_rc(sl->control, PAM_RC_PERM_DENIED,
                                          &jump);
    int on_err = pam_control_action_rc(sl->control, PAM_RC_AUTH_ERR, &jump);
    int on_ign = pam_control_action_rc(sl->control, PAM_RC_IGNORE, &jump);
    return (on_ok == PAM_ACT_OK || on_ok == PAM_ACT_IGNORE) &&
           (on_denied == PAM_ACT_BAD || on_denied == PAM_ACT_DIE) &&
           (on_err == PAM_ACT_BAD || on_err == PAM_ACT_DIE) &&
           on_ign != PAM_ACT_DONE && on_ign != PAM_ACT_JUMP;
}
static int scan_su_wheel_restriction(struct findings *out)
{
    if (ev_is("su_wheel_restriction", "mode", "disabled")) {
        findings_add(out, F_WARN, "su_wheel_restriction 在 cp 画像禁用（Answer Key 无此项；追加 pam_wheel 有锁死 su 风险），不判定不修复");
        return 0;
    }
    char *content = NULL;
    if (eng_read(RP("/etc/pam.d/su"), &content, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "未发现 /etc/pam.d/su，无法判定 su 限制");
        return 0;
    }
    struct su_layout sl;
    su_parse(content, &sl);
    free(content);
    int grp = group_real_members("wheel");
    if (sl.wheel_count == 0)
        findings_add(out, F_FAIL, "/etc/pam.d/su 未启用 pam_wheel.so（任意用户可尝试 su）");
    else if (sl.wheel_count > 1)
        findings_add(out, F_FAIL, "/etc/pam.d/su pam_wheel 行重复 %d 次（重复行参数可反转/锁死 su）",
                     sl.wheel_count);
    else if (sl.deny_param)
        findings_add(out, F_FAIL, "/etc/pam.d/su pam_wheel 带 deny 参数（语义反转：wheel 成员被拒、非成员放行，限制不存在）");
    else if (sl.group[0] && strcmp(sl.group, "wheel") != 0)
        findings_add(out, F_FAIL, "/etc/pam.d/su pam_wheel group=%s 查的不是 wheel 组（限制对象错误）",
                     sl.group);
    else if (sl.root_only_param)
        findings_add(out, F_FAIL, "/etc/pam.d/su pam_wheel 带 root_only（只限 su root，su 其他用户不受限）");
    else if (!su_layout_ok(&sl))
        findings_add(out, F_FAIL, "/etc/pam.d/su pam_wheel 布局无效（须 required/requisite 且在 include/pam_unix/sufficient 行之前；当前位置可能永不执行或锁死 su）");
    else if (grp < 0)
        findings_add(out, F_FAIL, "/etc/pam.d/su 已启用 pam_wheel 但 wheel 组不存在（su 将全员不可用）");
    else if (grp == 0)
        findings_add(out, F_FAIL, "/etc/pam.d/su 已启用 pam_wheel 但 wheel 组无真实成员（成员须为存在用户，su 将全员不可用）");
    else {
        if (sl.trust_param)
            findings_add(out, F_WARN, "/etc/pam.d/su pam_wheel 带 trust（wheel 成员 su 免密）");
        findings_add(out, F_PASS, "/etc/pam.d/su 已启用 pam_wheel 限制 su 使用（布局、参数与 wheel 组真实成员均有效）");
    }
    return 0;
}

static int fix_su_wheel_restriction(struct txn *t)
{
    if (ev_is("su_wheel_restriction", "mode", "disabled")) return 2;
    char *content = NULL;
    if (eng_read(RP("/etc/pam.d/su"), &content, NULL) != 0) return 2;
    struct su_layout sl;
    su_parse(content, &sl);
    int grp = group_real_members("wheel");
    if (grp <= 0) {
        fprintf(stderr, "su_wheel_restriction: wheel 组%s，拒绝写入 pam_wheel（会锁死 su）；请先建组并加入管理员\n",
                grp < 0 ? "不存在" : "无真实成员");
        free(content);
        return 1;
    }
    if (su_layout_ok(&sl) && !sl.trust_param) { free(content); return 2; }
    /* 整文件逻辑行重写：删全部 wheel 行，规范行插到首个
     * auth/include 屏障之前（pam_rootok sufficient 之后保留
     * root 免密 su）。 */
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    struct strvec outv = {0};
    int inserted = 0;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        int is_include = strncmp(p, "@include", 8) == 0 &&
                         (p[8] == ' ' || p[8] == '\t');
        struct pam_line pl;
        int parsed = !is_include && pam_parse_line(lines[i], &pl);
        int is_auth = is_include ||
                      (parsed && strcmp(pl.type, "auth") == 0);
        int is_wheel = parsed && strcmp(pl.type, "auth") == 0 &&
                       pam_module_is(&pl, "pam_wheel.so");
        int is_rootok = parsed && strcmp(pl.type, "auth") == 0 &&
                        pam_module_is(&pl, "pam_rootok.so");
        if (is_auth && !is_rootok && !inserted) {
            sv_push_dup(&outv, "auth required pam_wheel.so use_uid");
            inserted = 1;
        }
        if (is_wheel) continue;
        sv_push_dup(&outv, lines[i]);
    }
    if (!inserted) sv_push_dup(&outv, "auth required pam_wheel.so use_uid");
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < outv.n; i++) {
        sb_add(&sb, outv.v[i]);
        sb_add(&sb, "\n");
    }
    txn_queue_fs_write(t, RP("/etc/pam.d/su"), sb.buf ? sb.buf : "");
    sb_free(&sb);
    sv_free(&outv);
    ccs_pam_free_lines(lines, n);
    free(content);
    return 0;
}

/* ================= v2-35. sudoers_hardening sudoers 加固 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.3.4-5.3.6（sudo use_pty 与日志文件）
 *
 * 语义（按 sudoers(5) 实际生效规则，不再"整行含子串即算设置"）：
 *  - 只认全局 Defaults：`Defaults use_pty, logfile=...`；`Defaults !use_pty` 是否定，
 *    后出现者覆盖先出现者（按 sudo 载入顺序）；
 *  - 作用域 Defaults（Defaults:用户 / Defaults@主机 / Defaults!命令 / Defaults>runas）
 *    不计入全局判定，但存在时 WARN——它们可能覆盖或否定全局值，需人工复核；
 *  - 只读取主文件实际 include 到的文件（@includedir/#includedir/@include/#include，
 *    按出现位置展开；includedir 内按名字排序，跳过含 '.' 或以 '~' 结尾的文件，与 sudo 一致）。
 *    主文件没有 include 指令而 /etc/sudoers.d 下有文件时，这些文件不生效，报 WARN 且不计入。 */
struct sudo_state {
    int pty;              /* 1=生效，0=未设置/被否定 */
    int logfile;
    int scoped;           /* 作用域 Defaults 条数 */
    char scoped_example[160];
    int saw_include;      /* 主文件是否含任何 include 指令 */
};

static char *sudo_strip_comment(char *line)
{
    int inq = 0;
    for (char *c = line; *c; c++) {
        if (*c == '"') inq = !inq;
        else if (*c == '#' && !inq) { *c = '\0'; break; }
    }
    return line;
}

static void sudo_apply_defaults_opts(struct sudo_state *st, char *opts)
{
    char *p = opts;
    while (*p) {
        /* 一个选项到下一个不在引号内的逗号 */
        char *start = p;
        int inq = 0;
        while (*p && (*p != ',' || inq)) { if (*p == '"') inq = !inq; p++; }
        char saved = *p;
        *p = '\0';
        char *opt = trim(start);
        int neg = 0;
        if (*opt == '!') { neg = 1; opt = trim(opt + 1); }
        char name[64];
        size_t nl = 0;
        while (opt[nl] && opt[nl] != '=' && opt[nl] != ' ' && opt[nl] != '\t' && nl < sizeof(name) - 1) {
            name[nl] = opt[nl];
            nl++;
        }
        name[nl] = '\0';
        if (strcmp(name, "use_pty") == 0) st->pty = neg ? 0 : 1;
        else if (strcmp(name, "logfile") == 0) st->logfile = neg ? 0 : 1;
        *p = saved;
        if (*p == ',') p++;
    }
}

static int sudo_name_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void sudo_process_file(const char *vpath, struct sudo_state *st, int depth, int is_main)
{
    if (depth > 8) return;
    char *content = NULL;
    if (eng_read(RP(vpath), &content, NULL) != 0) return;
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        /* 续行：以反斜杠结尾的行并入下一行 */
        char *logical = xstrdup(lines[i]);
        while (i + 1 < n && strlen(logical) > 0 && logical[strlen(logical) - 1] == '\\') {
            logical[strlen(logical) - 1] = ' ';
            char *joined = str_fmt("%s%s", logical, lines[i + 1]);
            free(logical);
            logical = joined;
            i++;
        }
        char *ln = trim(logical);
        /* include 指令（注意 #include/#includedir 看着像注释，其实是指令） */
        const char *dir_kw = NULL, *file_kw = NULL;
        if (strncmp(ln, "@includedir", 11) == 0 || strncmp(ln, "#includedir", 11) == 0) dir_kw = ln + 11;
        else if (strncmp(ln, "@include", 8) == 0 || strncmp(ln, "#include", 8) == 0) file_kw = ln + 8;
        if (dir_kw || file_kw) {
            const char *arg = dir_kw ? dir_kw : file_kw;
            if (*arg == ' ' || *arg == '\t') {
                char *target = xstrdup(arg);
                char *t = trim(target);
                size_t tl = strlen(t);
                if (tl >= 2 && t[0] == '"' && t[tl - 1] == '"') { t[tl - 1] = '\0'; t++; }
                if (is_main) st->saw_include = 1;
                char *abs = t[0] == '/' ? xstrdup(t) : NULL;
                if (!abs) {   /* 相对路径：相对当前文件所在目录 */
                    char *dup = xstrdup(vpath);
                    char *sl = strrchr(dup, '/');
                    if (sl) *sl = '\0';
                    abs = str_fmt("%s/%s", dup, t);
                    free(dup);
                }
                if (file_kw) sudo_process_file(abs, st, depth + 1, 0);
                else {
                    char **names = NULL; size_t nn = 0;
                    if (eng_listdir(RP(abs), &names, &nn) == 0) {
                        qsort(names, nn, sizeof(char *), sudo_name_cmp);
                        for (size_t k = 0; k < nn; k++) {
                            size_t l = strlen(names[k]);
                            if (strchr(names[k], '.') || (l > 0 && names[k][l - 1] == '~')) continue;
                            char *child = str_fmt("%s/%s", abs, names[k]);
                            sudo_process_file(child, st, depth + 1, 0);
                            free(child);
                        }
                        eng_listdir_free(names, nn);
                    }
                }
                free(abs);
                free(target);
            }
            free(logical);
            continue;
        }
        sudo_strip_comment(ln);
        ln = trim(ln);
        if (strncmp(ln, "Defaults", 8) == 0) {
            char nx = ln[8];
            if (nx == ':' || nx == '@' || nx == '!' || nx == '>') {
                st->scoped++;
                if (!st->scoped_example[0]) snprintf(st->scoped_example, sizeof(st->scoped_example), "%s", ln);
            } else if (nx == ' ' || nx == '\t') {
                char *opts = xstrdup(ln + 8);
                sudo_apply_defaults_opts(st, opts);
                free(opts);
            }
        }
        free(logical);
    }
    free_lines(lines, n);
    free(content);
}

static int scan_sudoers_hardening(struct findings *out)
{
    char *probe = NULL;
    if (eng_read(RP("/etc/sudoers"), &probe, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/sudoers（需 root）");
        return 0;
    }
    free(probe);
    struct sudo_state st;
    memset(&st, 0, sizeof(st));
    sudo_process_file("/etc/sudoers", &st, 0, 1);
    if (st.pty) findings_add(out, F_PASS, "sudoers 已设置 Defaults use_pty");
    else findings_add(out, F_FAIL, "sudoers 未设置 Defaults use_pty");
    if (st.logfile) findings_add(out, F_PASS, "sudoers 已设置 Defaults logfile");
    else findings_add(out, F_FAIL, "sudoers 未设置 Defaults logfile（sudo 日志文件）");
    if (st.scoped > 0)
        findings_add(out, F_WARN, "存在 %d 条作用域 Defaults（如：%s）：本检查只认全局设置，作用域设置可能覆盖或否定全局值，请人工复核",
                     st.scoped, st.scoped_example);
    if (!st.saw_include) {
        char **names = NULL; size_t nn = 0;
        int files = 0;
        if (eng_listdir(RP("/etc/sudoers.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                size_t l = strlen(names[i]);
                if (!strchr(names[i], '.') && !(l > 0 && names[i][l - 1] == '~')) files++;
            }
            eng_listdir_free(names, nn);
        }
        if (files > 0)
            findings_add(out, F_WARN, "/etc/sudoers.d 下有 %d 个文件，但 /etc/sudoers 没有 @includedir：这些配置不会生效，不计入判定", files);
    }
    return 0;
}

static int fix_sudoers_hardening(struct txn *t)
{
    struct sudo_state st;
    memset(&st, 0, sizeof(st));
    sudo_process_file("/etc/sudoers", &st, 0, 1);
    if (st.pty && st.logfile) return 2;   /* 已生效：不重复追加 */
    /* 追加到主文件末尾：按 sudo 载入顺序，后出现者覆盖先出现者（含被否定的情形） */
    if (!st.pty) txn_queue_fs_append(t, RP("/etc/sudoers"), "Defaults use_pty");
    if (!st.logfile) txn_queue_fs_append(t, RP("/etc/sudoers"), "Defaults logfile=\"/var/log/sudo.log\"");
    if (eng_is_executable_file("/usr/sbin/visudo")) {
        char *sp = rp_alloc("/etc/sudoers");
        const char **av = xmalloc(4 * sizeof(char *));
        av[0] = "/usr/sbin/visudo"; av[1] = "-cf"; av[2] = sp; av[3] = NULL;
        struct txn_step vs;
        memset(&vs, 0, sizeof(vs));
        vs.argv = (const char **)av;
        vs.onfail = ONFAIL_ABORT;
        txn_queue_validate_steps(t, &vs, 1);
        /* txn 已深拷贝 argv 数组与字符串（validate 步同然）；释放调用方
         * 自己的副本（av[2] 是 rp_alloc 的路径；av[0]/av[1] 是字面量）。 */
        free(sp);
        free((void *)av);
    }
    return 0;
}

/* ================= v2-36. apparmor_status AppArmor 状态 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 1.6.1-1.6.3（AppArmor 启用且 profile 为 enforce） */
static int scan_apparmor_status(struct findings *out)
{
    char *content = NULL;
    if (v2_read("/sys/kernel/security/apparmor/profiles", &content) == 0) {
        int n = 0; char **lines = split_lines(content, &n);
        int enf = 0, comp = 0;
        for (int i = 0; i < n; i++) {
            if (strstr(lines[i], "(enforce)")) enf++;
            if (strstr(lines[i], "(complain)")) comp++;
        }
        free_lines(lines, n);
        free(content);
        if (enf > 0 && comp == 0)
            findings_add(out, F_PASS, "AppArmor 已加载 %d 个 enforce profile", enf);
        else if (enf > 0)
            findings_add(out, F_WARN, "AppArmor 有 %d 个 enforce、%d 个 complain profile（complain 不拦截）", enf, comp);
        else
            findings_add(out, F_FAIL, "AppArmor profiles 已加载但无 enforce 模式");
        return 0;
    }
    if (v2_dir_exists("/etc/apparmor.d") || v2_exec_exists("/usr/sbin/aa-status")) {
        findings_add(out, F_FAIL, "AppArmor 工具/profile 存在但内核 profiles 未加载（未启用）");
        /* v1 差集（bash apparmor）：grub 启动参数显式禁用 AppArmor 时额外告警 */
        char *gc = NULL;
        if (v2_read("/etc/default/grub", &gc) == 0) {
            int n = 0; char **lines = split_lines(gc, &n);
            for (int i = 0; i < n; i++)
                if (line_is_data(lines[i]) &&
                    (strstr(lines[i], "apparmor=0") || strstr(lines[i], "security=")))
                    findings_add(out, F_WARN, "grub 启动参数禁用了 AppArmor（%s）",
                                 trim(lines[i]));
            free_lines(lines, n);
            free(gc);
        }
        return 0;
    }
    findings_add(out, F_UNSUPPORTED, "未发现 AppArmor（无 /sys/kernel/security/apparmor 与 /etc/apparmor.d）");
    return 0;
}

static int fix_apparmor_status(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return 2;
    if (!v2_exec_exists("/usr/sbin/aa-status")) {
        const char *pkgs[] = {"apparmor", "apparmor-utils"};
        const char *ldd = cfg_get("core", "local_deb_dir");
        txn_queue_pkg_install(t, pkgs, 2, (ldd && *ldd) ? ldd : NULL);
    }
    v2_queue_svc_enable(t, "apparmor");
    return 0;
}

/* ================= v2-37. password_hashing_algorithm 口令加密算法 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.1.3 / login.defs（ENCRYPT_METHOD 应为 YESCRYPT/SHA512） */
static int scan_password_hashing_algorithm(struct findings *out)
{
    char *v = v2_kv("/etc/login.defs", "ENCRYPT_METHOD");
    if (!v) {
        findings_add(out, F_WARN, "login.defs ENCRYPT_METHOD 未显式设置（发行版默认多为 YESCRYPT，需核对）");
        return 0;
    }
    if (strcasecmp(v, "YESCRYPT") == 0 || strcasecmp(v, "SHA512") == 0 ||
        strcasecmp(v, "BCRYPT") == 0)
        findings_add(out, F_PASS, "ENCRYPT_METHOD=%s 为强哈希算法", v);
    else
        findings_add(out, F_FAIL, "ENCRYPT_METHOD=%s 为弱哈希算法（目标 YESCRYPT/SHA512）", v);
    free(v);
    return 0;
}

static int fix_password_hashing_algorithm(struct txn *t)
{
    const char *m = cfg_get("linux.password", "encrypt_method");
    if (!m || (strcasecmp(m, "YESCRYPT") != 0 && strcasecmp(m, "SHA512") != 0 &&
               strcasecmp(m, "BCRYPT") != 0))
        m = "YESCRYPT";
    char *line = str_fmt("ENCRYPT_METHOD %s", m);
    txn_queue_fs_set(t, RP("/etc/login.defs"), "ENCRYPT_METHOD", line);
    free(line);
    return 0;
}

/* ================= M1. scenario_baseline 场景基线 =================
 * v3 设计 §3.3：汇总场景输入是否齐备（授权用户、管理员、必需服务、
 * 必需软件、禁止项、远程访问要求）。只读项。
 * 零配置语义（§3.11）必须诚实：缺失是"需输入/需人工判断"，不得判
 * FAIL，也不得判 PASS；六项全缺失时另加一条汇总 TIP。 */
static const char *const SCENARIO_BASELINE_KEYS[] = {
    "authorized_users", "admins", "required_services",
    "required_software", "prohibited_items", "remote_access",
};
#define SCENARIO_BASELINE_NKEYS (sizeof(SCENARIO_BASELINE_KEYS) / sizeof(SCENARIO_BASELINE_KEYS[0]))

static int scan_scenario_baseline(struct findings *out)
{
    int declared = 0;
    for (size_t i = 0; i < SCENARIO_BASELINE_NKEYS; i++) {
        int n = 0;
        char **list = cfg_get_list("scenario", SCENARIO_BASELINE_KEYS[i], &n);
        if (list && n > 0) {
            findings_add(out, F_PASS, "已声明：%s（%d 项）", SCENARIO_BASELINE_KEYS[i], n);
            declared++;
        } else {
            findings_add(out, F_WARN, "TIP：未声明 %s，场景相关基线无法判定——请在 [scenario] 中声明或人工确认",
                         SCENARIO_BASELINE_KEYS[i]);
        }
        cfg_free_list(list, n);
    }
    if (declared == 0)
        findings_add(out, F_WARN, "TIP：未提供任何场景输入，本次仅执行通用安全基线");
    return 0;
}

static int fix_scenario_baseline(struct txn *t)
{
    (void)t;
    /* 只读项：场景输入需人工在 [scenario] 中声明，无自动修复动作，返回 2 */
    return 2;
}

/* ================= 注册表（§4 表格顺序） ================= */
const struct check_item linux_checks[] = {
    {"passwd_policy",       "密码策略",           "accounts",    RISK_MED,  scan_passwd_policy,       fix_passwd_policy},
    {"users",               "账户基线",           "accounts",    RISK_HIGH, scan_users,               fix_users},
    {"pam_lockout",         "PAM 登录锁定",       "accounts",    RISK_MED,  scan_pam_lockout,         fix_pam_lockout},
    {"nopasswd_sudo",       "sudo 免密",          "accounts",    RISK_HIGH, scan_nopasswd_sudo,       fix_nopasswd_sudo},
    {"persistence_systemd", "systemd 持久化",     "persistence", RISK_HIGH, scan_persistence_systemd, fix_persistence_systemd},
    {"persistence_cron",    "cron 持久化",        "persistence", RISK_HIGH, scan_persistence_cron,    fix_persistence_cron},
    {"authorized_keys",     "SSH 授权密钥",       "ssh",         RISK_HIGH, scan_authorized_keys,     fix_authorized_keys},
    {"services_deny",       "危险服务禁用",       "services",    RISK_MED,  scan_services_deny,       fix_services_deny},
    {"services_strict",     "服务白名单严格模式", "services",    RISK_HIGH, scan_services_strict,     fix_services_strict},
    {"firewall_rules",      "防火墙规则",         "network",     RISK_MED,  scan_firewall_rules,      fix_firewall_rules},
    {"svc_config",          "服务配置加固",       "services",    RISK_MED,  scan_svc_config,          fix_svc_config},
    {"permissions",         "文件权限基线",       "files",       RISK_LOW,  scan_permissions,         fix_permissions},
    {"setuid",              "SUID 基线",          "files",       RISK_MED,  scan_setuid,              fix_setuid},
    {"sysctl",              "内核参数",           "system",      RISK_LOW,  scan_sysctl,              fix_sysctl},
    {"unattended_upgrades", "自动更新",           "system",      RISK_LOW,  scan_unattended_upgrades, fix_unattended_upgrades},
    {"accounts_hygiene",    "账户卫生",           "accounts",    RISK_HIGH, scan_accounts_hygiene,    fix_accounts_hygiene},
    {"auditd_config",       "审计守护进程",       "logging",     RISK_MED,  scan_auditd_config,       fix_auditd_config},
    {"cron_at_permissions", "cron/at 权限",       "files",       RISK_MED,  scan_cron_at_permissions, fix_cron_at_permissions},
    {"coredump_disabled",   "核心转储禁用",       "system",      RISK_MED,  scan_coredump_disabled,   fix_coredump_disabled},
    {"aslr_enabled",        "地址空间随机化",     "system",      RISK_MED,  scan_aslr_enabled,        fix_aslr_enabled},
    {"usb_storage_disabled","USB 存储禁用",       "system",      RISK_LOW,  scan_usb_storage_disabled, fix_usb_storage_disabled},
    {"unused_fs_modules_disabled", "未用文件系统禁用", "system", RISK_LOW, scan_unused_fs_modules_disabled, fix_unused_fs_modules_disabled},
    {"mount_options",       "挂载选项",           "files",       RISK_MED,  scan_mount_options,       fix_mount_options},
    {"pam_pwhistory",       "密码历史",           "accounts",    RISK_MED,  scan_pam_pwhistory,       fix_pam_pwhistory},
    {"pwquality_config",    "密码复杂度",         "accounts",    RISK_MED,  scan_pwquality_config,    fix_pwquality_config},
    {"default_umask",       "默认 umask",         "system",      RISK_LOW,  scan_default_umask,       fix_default_umask},
    {"world_writable_files","全局可写文件",       "files",       RISK_MED,  scan_world_writable_files, fix_world_writable_files},
    {"world_writable_dirs_sticky", "可写目录粘滞位", "files",    RISK_MED,  scan_world_writable_dirs_sticky, fix_world_writable_dirs_sticky},
    {"unowned_files",       "无属主文件",         "files",       RISK_MED,  scan_unowned_files,       fix_unowned_files},
    {"empty_password_fields","空口令字段",        "accounts",    RISK_HIGH, scan_empty_password_fields, fix_empty_password_fields},
    {"legacy_plus_entries", "旧式 '+' 条目",      "accounts",    RISK_MED,  scan_legacy_plus_entries, fix_legacy_plus_entries},
    {"home_directory_perms","家目录权限",         "accounts",    RISK_MED,  scan_home_directory_perms, fix_home_directory_perms},
    {"home_dotfiles_perms", "家目录点文件权限",   "accounts",    RISK_LOW,  scan_home_dotfiles_perms, fix_home_dotfiles_perms},
    {"rhosts_absent",       "rhosts 文件缺失",    "accounts",    RISK_HIGH, scan_rhosts_absent,       fix_rhosts_absent},
    {"ssh_host_key_perms",  "SSH 主机密钥权限",   "ssh",         RISK_MED,  scan_ssh_host_key_perms,  fix_ssh_host_key_perms},
    {"login_banners",       "登录横幅",           "system",      RISK_LOW,  scan_login_banners,       fix_login_banners},
    {"desktop_autologin",   "桌面自动登录",       "accounts",    RISK_MED,  scan_desktop_autologin,   fix_desktop_autologin},
    {"malware_scanner_present", "恶意软件扫描器", "system",      RISK_LOW,  scan_malware_scanner_present, fix_malware_scanner_present},
    {"bootloader_password", "引导器口令",         "system",      RISK_HIGH, scan_bootloader_password, fix_bootloader_password},
    {"single_user_auth",    "单用户模式认证",     "system",      RISK_HIGH, scan_single_user_auth,    fix_single_user_auth},
    {"ctrl_alt_del_disabled","禁用 Ctrl-Alt-Del", "system",      RISK_LOW,  scan_ctrl_alt_del_disabled, fix_ctrl_alt_del_disabled},
    {"journald_persistent", "journald 持久化",    "logging",     RISK_LOW,  scan_journald_persistent, fix_journald_persistent},
    {"logrotate_config",    "日志轮转配置",       "logging",     RISK_LOW,  scan_logrotate_config,    fix_logrotate_config},
    {"rsyslog_enabled",     "rsyslog 启用",       "logging",     RISK_MED,  scan_rsyslog_enabled,     fix_rsyslog_enabled},
    {"log_file_permissions","日志文件权限",       "logging",     RISK_LOW,  scan_log_file_permissions, fix_log_file_permissions},
    {"time_synchronization","时间同步",           "system",      RISK_MED,  scan_time_synchronization, fix_time_synchronization},
    {"aide_integrity",      "AIDE 完整性工具",    "system",      RISK_LOW,  scan_aide_integrity,      fix_aide_integrity},
    {"account_inactivity_lock", "账户不活动锁定", "accounts",    RISK_MED,  scan_account_inactivity_lock, fix_account_inactivity_lock},
    {"shell_timeout_tmout", "Shell 超时 TMOUT",   "accounts",    RISK_LOW,  scan_shell_timeout_tmout, fix_shell_timeout_tmout},
    {"su_wheel_restriction","su 限 wheel 组",     "accounts",    RISK_MED,  scan_su_wheel_restriction, fix_su_wheel_restriction},
    {"sudoers_hardening",   "sudoers 加固",       "accounts",    RISK_MED,  scan_sudoers_hardening,   fix_sudoers_hardening},
    {"apparmor_status",     "AppArmor 状态",      "system",      RISK_MED,  scan_apparmor_status,     fix_apparmor_status},
    {"scenario_baseline",   "场景基线",           "system",      RISK_LOW,  scan_scenario_baseline,   fix_scenario_baseline},
    {"password_hashing_algorithm", "口令加密算法", "accounts",   RISK_MED,  scan_password_hashing_algorithm, fix_password_hashing_algorithm},
};
const int linux_checks_count = (int)(sizeof(linux_checks) / sizeof(linux_checks[0]));
