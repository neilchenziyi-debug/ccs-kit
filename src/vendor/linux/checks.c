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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <strings.h>
#include <sys/stat.h>
/* MinGW sys/stat.h 可能不定义 setuid 位（本地 gcc-mingw 13 未定义，
 * CI run #21 checks.c S_ISUID 未声明）；在 sys/stat.h 之后补，避免
 * util.h 先定义与新版 MinGW 头文件重定义冲突。Windows st_mode
 * 永不带此位，判定恒假。 */
#ifndef S_ISUID
#define S_ISUID 04000
#endif
#ifndef S_ISGID
#define S_ISGID 02000
#endif
#ifndef S_ISVTX
#define S_ISVTX 01000
#endif
/* MinGW PATH_MAX=260（MAX_PATH），Linux 路径缓冲随之缩水后，
 * %.500s/%.3800s 等按 Linux 4096 设计的 snprintf 在 MSYS2
 * gcc 16 -Wformat-truncation 下被 -Werror 拦下（CI run #25
 * windows 原生构建步，本地 gcc-mingw 13 不报）。本文件路径
 * 一律 Linux 语义，缓冲定宽不小于 4096；Linux 上 PATH_MAX
 * 本为 4096，行为不变。 */
#define CCS_LINUX_PATH_BUF (PATH_MAX < 4096 ? 4096 : PATH_MAX)
#include <dirent.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#ifndef _WIN32
#include <sys/syscall.h>
#endif
#if defined(__has_include) && __has_include(<regex.h>)
#include <regex.h>
#else
#include "../../compat.h"
#define regcomp ccs_regcomp
#define regexec ccs_regexec
#define regfree ccs_regfree
#define regex_t ccs_regex_t
#define regmatch_t ccs_regmatch_t
#endif
#if defined(__has_include) && __has_include(<fnmatch.h>)
#include <fnmatch.h>
#else
#include "../../compat.h" /* 平台缺 fnmatch.h（如 MinGW）：用 compat 实现 */
#define fnmatch ccs_fnmatch
#endif

/* deep17：本 TU 本地 ERE 匹配（同 checks_v1 口径）。 */
static int ere_match(const char *pat, const char *text, int icase)
{
    if (!pat || !*pat || !text) return 0;
    regex_t re;
    int flags = REG_EXTENDED | REG_NOSUB;
    if (icase) flags |= REG_ICASE;
    if (regcomp(&re, pat, flags) != 0) return 0;
    int m = regexec(&re, text, 0, NULL, 0) == 0;
    regfree(&re);
    return m;
}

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
/* gethostname：与 checks_v1.c/report.c 同口径走 GetComputerNameA，
 * 不依赖 MinGW unistd.h 的声明与 ws2_32 链接（本文件此前漏映射，
 * CI windows job 编到本文件前先在 txn.c 停住，未暴露）。 */
#include <windows.h>
static int ccs_gethostname(char *name, size_t len)
{
    DWORD n = (DWORD)len;
    if (len == 0 || !GetComputerNameA(name, &n)) return -1;
    name[len - 1] = '\0';
    return 0;
}
#define gethostname ccs_gethostname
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
            /* deep16 B-P2-6：截断返回 1（buf 仍安全填充），
             * 调用方 ==0 判定自动把截断当不可用，绝不拿截断值
             * 比较/写回。 */
            int trunc = len >= bufsz;
            if (trunc) len = bufsz - 1;
            memcpy(buf, s, len);
            buf[len] = '\0';
            return trunc ? 1 : 0;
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
        /* deep17 P2-4：值取首 token，尾注释不参与比较
         *（"PermitRootLogin no # comment" 应 PASS）。 */
        const char *ve = v;
        while (*ve && *ve != ' ' && *ve != '\t' && *ve != '#') ve++;
        result = xstrndup(v, (size_t)(ve - v));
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
        const char *ve = v;
        while (*ve && *ve != ' ' && *ve != '\t' && *ve != '#') ve++;
        free(result);
        result = xstrndup(v, (size_t)(ve - v));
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
static int gid_field_is_zero(const char *s);
static int parse_long_strict(const char *s, long *out)
{
    if (!s || !*s) return 0;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno == ERANGE || end == s || *end != '\0')
        return 0; /* deep51 B-P2-8: overflow is invalid */
    *out = v;
    return 1;
}
static int gid_field_is_zero(const char *s)
{
    long g;
    return parse_long_strict(s, &g) && g == 0;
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
    if ((size_t)(p - st) >= sizeof(out->type)) out->truncated = 1;
    snprintf(out->type, sizeof(out->type), "%.*s", (int)(p - st), st);
    if (out->type[0] == '-') memmove(out->type, out->type + 1, strlen(out->type));
    pam_lower(out->type);
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    if (*p == '[') {
        const char *e = strchr(p, ']');
        if (!e) return 0;
        if ((size_t)(e - p + 1) >= sizeof(out->control))
            out->truncated = 1;
        snprintf(out->control, sizeof(out->control), "%.*s", (int)(e - p + 1), p);
        p = e + 1;
    } else {
        st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if ((size_t)(p - st) >= sizeof(out->control))
            out->truncated = 1;
        snprintf(out->control, sizeof(out->control), "%.*s", (int)(p - st), st);
    }
    pam_lower(out->control);
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    st = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if ((size_t)(p - st) >= sizeof(out->module)) out->truncated = 1;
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
    if (sb.buf && strlen(sb.buf) >= sizeof(out->args))
        out->truncated = 1;
    snprintf(out->args, sizeof(out->args), "%s", sb.buf ? sb.buf : "");
    sb_free(&sb);
    return 1;
}
static int pam_parse_line(const char *line, struct pam_line *out)
{
    return ccs_pam_parse_line(line, out);
}
/* deep38 B-P2-7：非标准路径模块不套 basename 语义——
 * /tmp/evil/pam_permit.so 不是 pam_permit，降未知模块
 * 保守判定。标准形态：裸名、security/ 相对子路径、
 * 已知 security 目录（含 triplet）下。 */
static int pam_module_path_standard(const char *module)
{
    const char *slash = strrchr(module, '/');
    if (!slash) return 1;
    if (strncmp(module, "security/", 9) == 0 &&
        strchr(module + 9, '/') == NULL)
        return 1;
    static const char *const dirs[] = {
        "/lib/security", "/usr/lib/security",
        "/lib64/security", "/usr/lib64/security",
        "/usr/lib64/pam", NULL
    };
    size_t dl = (size_t)(slash - module);
    for (int i = 0; dirs[i]; i++)
        if (strlen(dirs[i]) == dl &&
            strncmp(module, dirs[i], dl) == 0)
            return 1;
    /* /lib/<triplet>/security 与 /usr/lib/<triplet>/security */
    static const char *const prefixes[] = {"/lib/", "/usr/lib/", NULL};
    for (int i = 0; prefixes[i]; i++) {
        size_t pl = strlen(prefixes[i]);
        if (strncmp(module, prefixes[i], pl) != 0) continue;
        const char *mid = module + pl;
        const char *mid_slash = strchr(mid, '/');
        if (mid_slash && mid_slash > mid &&
            (size_t)(slash - mid_slash) == 9 &&
            strncmp(mid_slash, "/security", 9) == 0)
            return 1;
    }
    return 0;
}
int ccs_pam_module_is(const struct ccs_pam_line *pl, const char *mod)
{
    if (!pam_module_path_standard(pl->module)) return 0;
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
static int cfg_list_has(char **list, int n, const char *s);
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
    int enabled;   /* deep18 A P1-9：实际启用态（见 pam_profile_enabled） */
};
static int pam_module_so_present_fwd(const char *mod);
/* deep18 A P1-9：profile 实际启用态。旧口径只看文件存在，禁用
 * profile（Default: no）里的 minlen/remember/faillock 被当已维护、
 * nullok 残留被当会再生。启用态证据序：
 * 1. debconf libpam-runtime/profiles 实际清单（pam-auth-update
 *    的启用状态存于此）在场时以它为准；
 * 2. Default 非 yes 且无 debconf 证据 = 未启用（不会自动启用）；
 * 3. Default: yes 且不在 /var/lib/pam/seen = 下次 pam-auth-update
 *    自动启用，计已维护；
 * 4. Default: yes 且已 seen：管理员可能已手动禁用——profile 的
 *    任一模块仍出现在 common-* 中才算启用（禁用并再生后模块行
 *    消失）；common-* 全缺失时保守计启用（不因未知误判未维护）。 */
static int pam_profile_default_yes(const char *content)
{
    int n = 0, yes = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (strncmp(q, "Default:", 8) != 0) continue;
        q += 8;
        while (*q == ' ' || *q == '\t') q++;
        yes = (strncasecmp(q, "yes", 3) == 0 &&
               (q[3] == '\0' || q[3] == ' ' || q[3] == '\t' || q[3] == '\r'));
    }
    free_lines(lines, n);
    return yes;
}
static int pam_seen_has(const char *name)
{
    char *c = NULL;
    if (eng_read(RP("/var/lib/pam/seen"), &c, NULL) != 0 || !c) {
        free(c);
        return 0;
    }
    int n = 0, hit = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++)
        if (strcmp(trim(lines[i]), name) == 0) hit = 1;
    free_lines(lines, n);
    free(c);
    return hit;
}
/* debconf 启用清单：返回 1 且 *enabled_out 为该 profile 是否在
 * libpam-runtime/profiles 值中；无此记录返回 0。 */
static int pam_debconf_enabled(const char *name, int *enabled_out)
{
    char *c = NULL;
    if (eng_read(RP("/var/cache/debconf/config.dat"), &c, NULL) != 0 || !c) {
        free(c);
        return 0;
    }
    int found = 0;
    *enabled_out = 0;
    const char *p = c;
    while ((p = strstr(p, "Name: libpam-runtime/profiles")) != NULL) {
        const char *v = strstr(p, "\nValue:");
        const char *next = strstr(p + 5, "\nName:");
        if (v && (!next || v < next)) {
            v += 7;
            const char *e = strchr(v, '\n');
            size_t len = e ? (size_t)(e - v) : strlen(v);
            char *val = xstrndup(v, len);
            found = 1;
            for (char *save = NULL, *tk = strtok_r(val, ", \t", &save); tk;
                 tk = strtok_r(NULL, ", \t", &save))
                if (strcmp(tk, name) == 0) *enabled_out = 1;
            free(val);
        }
        p += 5;
    }
    free(c);
    return found;
}
static int pam_profile_module_in_common(const char *content)
{
    static const char *const commons[] = {
        "/etc/pam.d/common-auth", "/etc/pam.d/common-password",
        "/etc/pam.d/common-account", "/etc/pam.d/common-session", NULL
    };
    /* 收集 profile 模块 basename 集 */
    struct strvec mods = {0};
    int ln = 0;
    char **lines = ccs_pam_logical_lines(content, &ln);
    char sec[64] = "";
    for (int i = 0; i < ln; i++) {
        char newsec[64];
        struct pam_line pl;
        int kind = pam_profile_line(lines[i], newsec, sizeof(newsec), &pl);
        if (kind == 1) { snprintf(sec, sizeof(sec), "%s", newsec); continue; }
        if (kind != 2 || !pam_profile_section_is_module(sec)) continue;
        const char *base = strrchr(pl.module, '/');
        base = base ? base + 1 : pl.module;
        if (!cfg_list_has(mods.v, (int)mods.n, base))
            sv_push_dup(&mods, base);
    }
    ccs_pam_free_lines(lines, ln);
    if (mods.n == 0) { sv_free(&mods); return 1; }
    int any_common = 0, hit = 0;
    for (int f = 0; commons[f] && !hit; f++) {
        char *c = NULL;
        if (eng_read(RP(commons[f]), &c, NULL) != 0 || !c) { free(c); continue; }
        any_common = 1;
        int n = 0;
        char **ls = ccs_pam_logical_lines(c, &n);
        for (int i = 0; i < n && !hit; i++) {
            struct pam_line pl;
            if (!pam_parse_line(ls[i], &pl)) continue;
            const char *base = strrchr(pl.module, '/');
            base = base ? base + 1 : pl.module;
            if (cfg_list_has(mods.v, (int)mods.n, base)) hit = 1;
        }
        ccs_pam_free_lines(ls, n);
        free(c);
    }
    sv_free(&mods);
    return hit || !any_common;
}
static int pam_profile_enabled(const char *name, const char *content)
{
    int deb = 0;
    if (pam_debconf_enabled(name, &deb)) return deb;
    if (!pam_profile_default_yes(content)) return 0;
    if (!pam_seen_has(name)) return 1;
    return pam_profile_module_in_common(content);
}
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
        v[cnt].enabled = pam_profile_enabled(names[i], content);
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
        if (!v[f].enabled) continue; /* P1-9：禁用 profile 不维护 */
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
/* 从 seen 移除指定 profile 名（新建自有 profile 时使下次
 * pam-auth-update 按 Default: yes 自动启用）。返回是否排队。 */
static int pam_seen_remove_many(struct txn *t, const char *const *names, int nnames)
{
    char *seen = NULL;
    if (eng_read(RP("/var/lib/pam/seen"), &seen, NULL) != 0 || !seen) {
        free(seen);
        return 0;
    }
    int ln = 0, changed = 0;
    char **lines = split_lines(seen, &ln);
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < ln; i++) {
        int drop = 0;
        for (int k = 0; k < nnames; k++)
            if (strcmp(trim(lines[i]), names[k]) == 0) drop = 1;
        if (drop) { changed = 1; continue; }
        sb_add(&sb, lines[i]);
        sb_add(&sb, "\n");
    }
    if (changed)
        txn_queue_fs_write(t, RP("/var/lib/pam/seen"), sb.buf ? sb.buf : "");
    sb_free(&sb);
    free_lines(lines, ln);
    free(seen);
    return changed;
}
/* 启用 profile 中是否有 module 的 Password 段行。 */
static int pam_enabled_profile_has_module(const char *module)
{
    struct pam_profile_file *v = NULL;
    int n = pam_profile_list(&v);
    int hit = 0;
    for (int f = 0; f < n && !hit; f++) {
        if (!v[f].enabled) continue;
        int ln = 0;
        char **lines = ccs_pam_logical_lines(v[f].content, &ln);
        char sec[64] = "";
        for (int i = 0; i < ln && !hit; i++) {
            char newsec[64];
            struct pam_line pl;
            int kind = pam_profile_line(lines[i], newsec, sizeof(newsec), &pl);
            if (kind == 1) { snprintf(sec, sizeof(sec), "%s", newsec); continue; }
            if (kind == 2 && strncmp(sec, "Password", 8) == 0 &&
                pam_module_is(&pl, module))
                hit = 1;
        }
        ccs_pam_free_lines(lines, ln);
    }
    pam_profile_list_free(v, n);
    return hit;
}
int ccs_pam_profile_password_token(struct txn *t, const char *module,
                                   const char *prefix, const char *token)
{
    struct pam_profile_token_ctx ctx = {module, prefix, NULL, token, 1};
    int queued = pam_profile_rewrite(t, pam_profile_token_cb, &ctx);
    /* deep18 A P1-9：无启用 profile 承载该模块时（发行版 profile
     * 被禁用/缺失），只改禁用 profile 再生后仍丢失。pwquality/
     * pwhistory 可安全建自有 profile（Default: yes + 移出 seen）；
     * pam_unix 自有 profile 会与 unix 栈重复，改 MANUAL 明示，
     * common-password 直写仍保留。模块 .so 缺失时不建（启用后
     * 密码栈加载失败），同样 MANUAL。 */
    if (!token || strcmp(token, "use_authtok") == 0 ||
        !ccs_pam_configs_present() ||
        pam_enabled_profile_has_module(module))
        return queued;
    const char *own = NULL;
    const char *ctrl = NULL;
    long prio = 0;
    if (strcmp(module, "pam_pwquality.so") == 0) {
        own = "ccs-pwquality-password"; ctrl = "requisite"; prio = 1024;
    } else if (strcmp(module, "pam_pwhistory.so") == 0) {
        own = "ccs-pwhistory-password"; ctrl = "requisite"; prio = 900;
    }
    if (!own) return queued; /* pam_unix：见上，scan 明示未同步 */
    if (!pam_module_so_present_fwd(module)) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "pam-configs 无启用 profile 承载 %s（发行版 profile 已禁用或模块缺失），"
                 "profile 同步未维护：MANUAL 启用对应 profile 或安装模块后重跑"
                 "（common-password 直写已保留，再生可能抹掉）", module);
        ccs_fix_skip_reason_set(msg);
        return queued;
    }
    char *content = str_fmt(
        "Name: Enable %s password policy (ccs-audit)\n"
        "Default: yes\n"
        "Priority: %ld\n"
        "Password-Type: Primary\n"
        "Password:\n"
        "\trequisite\t%s %s\n",
        module, prio, module, token);
    /* ctrl 变量保留语义说明（requisite 已写死于模板） */
    (void)ctrl;
    char *path = str_fmt("%s/%s", RP("/usr/share/pam-configs"), own);
    char *cur = NULL;
    if (eng_read(path, &cur, NULL) != 0 || !cur ||
        strcmp(cur, content) != 0) {
        txn_queue_fs_write(t, path, content);
        queued++;
    }
    free(cur);
    free(path);
    free(content);
    { const char *one[1] = {own}; pam_seen_remove_many(t, one, 1); }
    return queued;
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
        if (!v[f].enabled) continue;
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
        if (!v[f].enabled) continue;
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
            if (pam_module_is(&pl, "pam_unix.so") &&
                (pam_arg_token(&pl, "nullok") ||
                 pam_arg_token(&pl, "nullok_secure")))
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
        if (!v[f].enabled) continue; /* P1-9：禁用 faillock profile 不算维护 */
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
    /* deep18 A P1-9：自有 ccs profile 在 seen 中且未启用（曾被
     * 禁用/再生抹掉）时移出 seen，使 Default: yes 重新自动启用；
     * 发行版 profile 不动 seen（尊重管理员禁用，靠 ccs 三段式
     * 替代）。any_new 仅作日志语义保留。 */
    (void)any_new;
    {
        static const char *const ccs_names[3] = {
            "ccs-faillock-preauth", "ccs-faillock-authfail",
            "ccs-faillock-authsucc"
        };
        pam_seen_remove_many(t, ccs_names, 3);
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
static int ev_bool(const char *check, const char *key)
{
    const char *ev = profile_expected_value(check, key);
    int b;
    return ev && ccs_parse_bool(ev, &b) && b;
}
/* deep14 B P0-1：统一 cp EV 门。cp 画像声明 cp_destructive=true
 * （或旧 cp_backdoor）即放行隔离/明确后门类 fix；非 cp 画像仍须
 * [core] destructive。隔离仍受 quarantine_enabled 约束。 */
int ccs_cp_destructive(void)
{
    return ev_bool("persistence_systemd", "cp_destructive") ||
           ev_bool("persistence_cron", "cp_backdoor");
}
int ccs_destructive_or_cp(void)
{
    return cfg_get_bool("core", "destructive", 0) || ccs_cp_destructive();
}
/* deep15 P1-8 per-class gate: [core] destructive is the explicit
 * master; cp EV must name the class (cp_accounts/cp_services/
 * cp_permissions/cp_files/cp_network/cp_software/cp_persistence).
 * Legacy cp_destructive/cp_backdoor only cover persistence and
 * quarantine classes, never accounts/permissions/services. */
int ccs_destructive_gate_class(const char *cls)
{
    if (!cls || !*cls) return 0;
    if (cfg_get_bool("core", "destructive", 0)) return 1;
    char key[64];
    snprintf(key, sizeof(key), "confirm_%s_fix", cls);
    if (cfg_get_bool("linux.confirm", key, 0)) return 1;
    snprintf(key, sizeof(key), "cp_%s", cls);
    if (ev_bool("persistence_systemd", key)) return 1;
    if ((strcmp(cls, "persistence") == 0 ||
         strcmp(cls, "quarantine") == 0) && ccs_cp_destructive())
        return 1;
    return 0;
}
int ccs_quarantine_or_cp(void)
{
    return cfg_get_bool("core", "quarantine_enabled", 1) &&
           ccs_destructive_gate_class("quarantine");
}
int ccs_path_is_cp_client(const char *path)
{
    return path && (strcmp(path, "/opt/CyberPatriot") == 0 ||
                    strncmp(path, "/opt/CyberPatriot/", 18) == 0);
}
/* deep14 B P0-4：单一身份 oracle。ID 为主：linuxmint=1、debian=2、
 * 其他已知 ID=0（info/debian_version 残留不得翻案）；ID 缺失/未知
 * 时才以 /etc/linuxmint/info 普通文件兜底 Mint。 */
int ccs_distro_kind(void)
{
    struct fact_set *fs = facts_collect();
    const char *id = fs ? fact_get(fs, "os_release.id") : NULL;
    int kind = -1;
    if (id && *id) {
        if (strcasecmp(id, "linuxmint") == 0) kind = 1;
        else if (strcasecmp(id, "debian") == 0) kind = 2;
        else kind = 0;
    }
    facts_free(fs);
    if (kind < 0)
        kind = eng_is_regular_file(RP("/etc/linuxmint/info")) ? 1 : 0;
    return kind;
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
static long pwquality_one_file(const char *path, const char *key, long def)
{
    char *pqc = NULL;
    long out = def;
    if (eng_read(path, &pqc, NULL) == 0) {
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
static long pwquality_conf_long(const char *key, long def)
{
    /* deep15 P1-10: pwquality.conf.d drop-in 按名序后读覆盖主文件 */
    long out = pwquality_one_file(RP("/etc/security/pwquality.conf"),
                                  key, def);
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/security/pwquality.conf.d"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++)
            for (size_t j = i + 1; j < nn; j++)
                if (strcmp(names[i], names[j]) > 0) {
                    char *tmp = names[i]; names[i] = names[j]; names[j] = tmp;
                }
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(names[i], ".conf")) continue;
            char *path = str_fmt("%s/%s",
                                 RP("/etc/security/pwquality.conf.d"),
                                 names[i]);
            out = pwquality_one_file(path, key, out);
            free(path);
        }
        eng_listdir_free(names, nn);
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
    {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP("/etc/security/pwquality.conf.d"), &names, &nn) == 0) {
            for (size_t k = 0; k < nn; k++) {
                if (!ends_with(names[k], ".conf")) continue;
                char *orig = str_fmt("/etc/security/pwquality.conf.d/%s", names[k]);
                txn_queue_fs_comment(t, RP(orig),
                                     "^[[:space:]]*enforcing([[:space:]=]|$)");
                free(orig);
            }
            eng_listdir_free(names, nn);
        }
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
#ifndef CCS_NO_SELFTEST
int ccs_test_gen_weak_password(char *buf, size_t n)
{
    return gen_weak_password(buf, n);
}
#endif

static int cfg_list_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++) if (strcmp(list[i], s) == 0) return 1;
    return 0;
}

/* ---- deep13 A：账户 scenario 统一入口（声明见 checks.h） ---- */
static int scenario_ident_ok(const char *s)
{
    if (!s || !*s || s[0] == '-' || s[0] == '.') return 0;
    if (strstr(s, "..")) return 0;
    for (const char *p = s; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '.' && *p != '_' && *p != '-')
            return 0;
    return 1;
}

static void scenario_union_add(struct strvec *sv, const char *section,
                               const char *key)
{
    int n = 0;
    char **list = cfg_get_list(section, key, &n);
    for (int i = 0; i < n; i++)
        if (!cfg_list_has(sv->v, (int)sv->n, list[i]))
            sv_push_dup(sv, list[i]);
    cfg_free_list(list, n);
}

/* deep27 B-P1-1/B-P1-3：scenario 名单 getter 必须查来源——
 * baked/模板来源的 [scenario] 视同未声明（旧口径名单被当当轮
 * 声明、正向义务/保护豁免全生效，而删除门因来源不可信不开，
 * 形成只加不删的半生效基线）。空声明=显式空基线不回落；
 * scenario 已注入但该键未声明时同样不回落 config 预声明
 * （正向义务只认当轮）；仅完全无 scenario 时保留旧回落。 */
static void scenario_union_add_trusted(struct strvec *sv, const char *key)
{
    if (!ccs_scenario_key_present_trusted(key)) return;
    scenario_union_add(sv, "scenario", key);
}
static int scenario_fallback_allowed(const char *key)
{
    return !ccs_scenario_key_present_trusted(key) &&
           !ccs_scenario_any_declared();
}

char **ccs_scenario_authorized_users(int *n_out)
{
    struct strvec sv = {0};
    scenario_union_add_trusted(&sv, "authorized_users");
    scenario_union_add_trusted(&sv, "admins");
    if (sv.n == 0 &&
        scenario_fallback_allowed("authorized_users") &&
        scenario_fallback_allowed("admins"))
        scenario_union_add(&sv, "linux.accounts", "expected_users");
    *n_out = (int)sv.n;
    return sv.v;
}

char **ccs_scenario_admins(int *n_out)
{
    struct strvec sv = {0};
    scenario_union_add_trusted(&sv, "admins");
    if (sv.n == 0 && scenario_fallback_allowed("admins"))
        scenario_union_add(&sv, "linux.accounts", "expected_admins");
    *n_out = (int)sv.n;
    return sv.v;
}

char **ccs_scenario_group_members(int *n_out)
{
    struct strvec sv = {0};
    scenario_union_add_trusted(&sv, "required_group_members");
    if (sv.n == 0 && scenario_fallback_allowed("required_group_members"))
        scenario_union_add(&sv, "linux.accounts", "required_group_members");
    *n_out = (int)sv.n;
    return sv.v;
}

char **ccs_scenario_required_groups(int *n_out)
{
    struct strvec sv = {0};
    scenario_union_add_trusted(&sv, "required_groups");
    if (sv.n == 0 && scenario_fallback_allowed("required_groups"))
        scenario_union_add(&sv, "linux.accounts", "required_groups");
    *n_out = (int)sv.n;
    return sv.v;
}

char **ccs_scenario_weak_password_users(int *n_out)
{
    struct strvec sv = {0};
    scenario_union_add_trusted(&sv, "weak_password_users");
    if (sv.n == 0 && scenario_fallback_allowed("weak_password_users"))
        scenario_union_add(&sv, "linux.accounts", "force_password_reset_users");
    *n_out = (int)sv.n;
    return sv.v;
}

int ccs_scenario_declared_trusted(const char *key)
{
    int n = 0;
    char **list = cfg_get_list("scenario", key, &n);
    int declared = list && n > 0;
    /* deep22 P1-3：账户类声明含非法标识符/占位（-、../root、
     * $(id)、none 类）整单不算已声明——删除/摘组门不开，root
     * 直跑（无 SUDO_USER/operator 兜底）同样。schema 侧整单
     * 拒绝为主门，此处兜底 schema_validation=warn 模式。
     * root_authorized_keys 只认枚举值（deep22 P2-4）。 */
    if (declared && key &&
        (strcmp(key, "authorized_users") == 0 ||
         strcmp(key, "admins") == 0 ||
         strcmp(key, "operator_user") == 0)) {
        for (int i = 0; i < n; i++) {
            const char *t = list[i];
            /* deep43 A-P2-4: operator_user UPN/DOMAIN\\user
             * judged by local part */
            char local[160];
            if (strcmp(key, "operator_user") == 0) {
                const char *bs = strrchr(t, '\\');
                const char *lp = bs ? bs + 1 : t;
                const char *at = strchr(lp, '@');
                size_t ll = at ? (size_t)(at - lp) : strlen(lp);
                if (ll >= sizeof(local)) ll = sizeof(local) - 1;
                memcpy(local, lp, ll);
                local[ll] = '\0';
                t = local;
            }
            if (!scenario_ident_ok(t) ||
                strcasecmp(t, "none") == 0 || strcasecmp(t, "null") == 0 ||
                strcasecmp(t, "unknown") == 0 || strcasecmp(t, "tbd") == 0)
                declared = 0;
        }
        /* deep43 A-P2-4: multi-value operator_user void */
        if (strcmp(key, "operator_user") == 0 && n > 1)
            declared = 0;
    }
    if (declared && key && strcmp(key, "root_authorized_keys") == 0) {
        for (int i = 0; i < n; i++) {
            const char *t = list[i];
            if (strcasecmp(t, "exempt") != 0 && strcasecmp(t, "allow") != 0 &&
                strcasecmp(t, "true") != 0 && strcasecmp(t, "deny") != 0 &&
                strcasecmp(t, "false") != 0)
                declared = 0;
        }
    }
    cfg_free_list(list, n);
    if (!declared) return 0;
    int src = cfg_source_of("scenario", key);
    /* deep25 A-P2-10：baked 不计可信 scenario 来源 */
    return src == CFG_SRC_CONFIG || src == CFG_SRC_EXPLICIT ||
           src == CFG_SRC_CLI;
}
int ccs_scenario_key_present_trusted(const char *key)
{
    if (!key || !cfg_get("scenario", key)) return 0;
    int src = cfg_source_of("scenario", key);
    return src == CFG_SRC_CONFIG || src == CFG_SRC_EXPLICIT ||
           src == CFG_SRC_CLI;
}
int ccs_scenario_prohibited_has(const char *name)
{
    if (!name || !*name) return 0;
    static const char *const keys[] = {
        "prohibited_items", "prohibited_services", NULL
    };
    for (int k = 0; keys[k]; k++) {
        if (!ccs_scenario_key_present_trusted(keys[k])) continue;
        int n = 0;
        char **list = cfg_get_list("scenario", keys[k], &n);
        int hit = 0;
        for (int i = 0; i < n; i++)
            if (strcmp(list[i], name) == 0 ||
                ccs_svc_name_eq(list[i], name)) hit = 1;
        cfg_free_list(list, n);
        if (hit) return 1;
    }
    return 0;
}

int ccs_scenario_required_has(const char *name)
{
    if (!name || !*name) return 0;
    static const char *const keys[] = {
        "required_services", "required_software", NULL
    };
    for (int k = 0; keys[k]; k++) {
        if (!ccs_scenario_key_present_trusted(keys[k])) continue;
        int n = 0;
        char **list = cfg_get_list("scenario", keys[k], &n);
        int hit = 0;
        for (int i = 0; i < n; i++)
            if (strcmp(list[i], name) == 0 ||
                ccs_svc_name_eq(list[i], name)) hit = 1;
        cfg_free_list(list, n);
        if (hit) return 1;
    }
    return 0;
}
int ccs_scenario_any_declared(void)
{
    int n = 0;
    char **keys = cfg_list_keys("scenario", &n);
    int any = 0;
    for (int i = 0; i < n && !any; i++) {
        /* deep25 A-P2-1：可信来源的空声明也算 scenario 已注入
         * （显式空基线覆盖 baked）；baked 不计（A-P2-10）。 */
        if (!cfg_get("scenario", keys[i])) continue;
        int src = cfg_source_of("scenario", keys[i]);
        if (src == CFG_SRC_CONFIG || src == CFG_SRC_EXPLICIT ||
            src == CFG_SRC_CLI)
            any = 1;
    }
    cfg_free_list(keys, n);
    return any;
}
/* deep27 A-P1-6：DM validate 不再认「任一 DM active」——声明
 * DM 本体未 active、链接指向别的 DM、或本体 active 但
 * disabled/masked 时计 partial/MANUAL 并明示实际状态；绝不
 * 自动 enable/切换 DM（铁律）。 */
int ccs_dm_validate_decide(const char *svc, int declared_active,
                           int en_state, const char *link_target,
                           char *reason, size_t reason_sz)
{
    char want[128];
    snprintf(want, sizeof(want), "%s", svc ? svc : "");
    size_t wl = strlen(want);
    if (wl > 8 && strcmp(want + wl - 8, ".service") == 0)
        want[wl - 8] = '\0';
    if (link_target && *link_target) {
        char got[128];
        snprintf(got, sizeof(got), "%s", link_target);
        size_t gl = strlen(got);
        if (gl > 8 && strcmp(got + gl - 8, ".service") == 0)
            got[gl - 8] = '\0';
        if (strcmp(got, want) != 0) {
            if (reason && reason_sz)
                snprintf(reason, reason_sz,
                         "DM MANUAL：scenario 要求 %s，但 "
                         "display-manager.service 实际指向 %s"
                         "（装错/切错 DM），未自动切换，请人工确认",
                         want, got);
            return -1;
        }
    }
    if (!declared_active) {
        if (reason && reason_sz)
            snprintf(reason, reason_sz,
                     "DM partial：声明的 DM %s 本体未 active"
                     "（只读 validate，未自动 enable/start/切换）",
                     want);
        return -1;
    }
    if (en_state == 0 || en_state == 3 || en_state == 4 ||
        en_state == 5) {
        if (reason && reason_sz)
            snprintf(reason, reason_sz,
                     "DM MANUAL：%s 已 active 但%s，DM enable "
                     "只查不改（绝不自动 enable/切换 DM），"
                     "请人工确认开机登录界面",
                     want, en_state == 3 ? "被 masked" :
                     en_state == 4 ? "被 masked-runtime" :
                     en_state == 5 ? "仅 enabled-runtime（非持久启用）" :
                     "未 enabled");
        return -1;
    }
    return 0;
}
int ccs_dm_link_target(char *buf, size_t buf_sz)
{
    if (!buf || buf_sz == 0) return 0;
    buf[0] = '\0';
    char target[512];
    ssize_t n = readlink(RP("/etc/systemd/system/display-manager.service"),
                         target, sizeof(target) - 1);
    if (n <= 0) return 0;
    target[n] = '\0';
    /* deep39 B-P1-1：masked（->/dev/null）不是名为 null
     * 的 DM，无链接目标 */
    if (strcmp(target, "/dev/null") == 0) return 0;
    const char *base = strrchr(target, '/');
    base = base ? base + 1 : target;
    if (!*base || strcmp(base, "display-manager.service") == 0)
        return 0;
    snprintf(buf, buf_sz, "%s", base);
    return 1;
}
static const char *declared_operator_user(void)
{
    /* deep16 A-P1-6：operator_user 声明须可信来源且标识合法、非 root；
     * 返回指向静态缓冲（调用方不释放、单线程口径同 getenv）。 */
    if (ccs_scenario_declared_trusted("operator_user") ||
        cfg_source_of("scenario", "operator_user") == CFG_SRC_EXPLICIT ||
        cfg_source_of("scenario", "operator_user") == CFG_SRC_CONFIG ||
        cfg_source_of("scenario", "operator_user") == CFG_SRC_CLI) {
        static char buf[128];
        const char *v = cfg_get("scenario", "operator_user");
        if (v) {
            /* deep43 A-P2-4: UPN alice@corp / DOMAIN\\alice
             * -> local part alice; multi-value rejected by
             * schema, here a second token voids the value */
            size_t n = strcspn(v, " \t,");
            const char *rest = v + n;
            while (*rest == ' ' || *rest == '\t' || *rest == ',')
                rest++;
            if (*rest) return NULL;
            char tmp[256];
            if (n > 0 && n < sizeof(tmp)) {
                memcpy(tmp, v, n);
                tmp[n] = '\0';
                char *at = strchr(tmp, '@');
                if (at) *at = '\0';
                const char *lp = strrchr(tmp, '\\');
                lp = lp ? lp + 1 : tmp;
                if (strlen(lp) < sizeof(buf)) {
                    snprintf(buf, sizeof(buf), "%s", lp);
                    /* deep48 A-P2: case-insensitive root /
                     * Administrator never an operator */
                    if (strcasecmp(buf, "root") != 0 &&
                        strcasecmp(buf, "administrator") != 0 &&
                        scenario_ident_ok(buf))
                        return buf;
                }
            }
        }
    }
    return NULL;
}
static const char *sudo_env_user(void)
{
    const char *u = getenv("SUDO_USER");
    if (u && strcasecmp(u, "root") != 0 &&
        strcasecmp(u, "administrator") != 0 &&
        scenario_ident_ok(u)) return u;
    return NULL;
}
const char *ccs_scenario_operator_user(void)
{
    const char *d = declared_operator_user();
    if (d) return d;
    return sudo_env_user();
}
/* deep18 A P1-2：破坏性账户动作保护 声明 operator ∪ 合法 SUDO_USER
 * 并集。旧口径声明优先、SUDO_USER 被忽略：声明写 A 而实际以 B
 * sudo 会话运行时，B 可被删/摘/锁当场锁死。两者都保护（宁多保）。 */
char **ccs_operator_users(int *n_out)
{
    struct strvec sv = {0};
    const char *d = declared_operator_user();
    const char *u = sudo_env_user();
    if (d) sv_push_dup(&sv, d);
    if (u && !(d && strcmp(d, u) == 0)) sv_push_dup(&sv, u);
    *n_out = (int)sv.n;
    return sv.v;
}
int ccs_operator_protected(const char *user)
{
    if (!user) return 0;
    const char *d = declared_operator_user();
    if (d && strcmp(d, user) == 0) return 1;
    const char *u = sudo_env_user();
    return u && strcmp(u, user) == 0;
}
/* deep18 A P1-1/P1-8：required_group_members 条目 user:group 豁免
 * 查询。pair 精确匹配该组；user 任意组（删用户/锁账户面）。 */
int ccs_required_group_member_pair(const char *user, const char *group)
{
    if (!user || !group) return 0;
    int n = 0, hit = 0;
    char **list = ccs_scenario_group_members(&n);
    for (int i = 0; i < n && !hit; i++) {
        const char *colon = strchr(list[i], ':');
        if (!colon || colon == list[i]) continue;
        if ((size_t)(colon - list[i]) == strlen(user) &&
            strncmp(list[i], user, strlen(user)) == 0 &&
            strcmp(colon + 1, group) == 0)
            hit = 1;
    }
    cfg_free_list(list, n);
    return hit;
}
int ccs_required_group_member_user(const char *user)
{
    if (!user) return 0;
    int n = 0, hit = 0;
    char **list = ccs_scenario_group_members(&n);
    for (int i = 0; i < n && !hit; i++) {
        const char *colon = strchr(list[i], ':');
        if (!colon || colon == list[i]) continue;
        if ((size_t)(colon - list[i]) == strlen(user) &&
            strncmp(list[i], user, strlen(user)) == 0)
            hit = 1;
    }
    cfg_free_list(list, n);
    return hit;
}

/* deep16 A-P1-1：拼错刹车——缺失期望名与现存 passwd 用户编辑距离
 * 为 1（单字符增/删/改）时极可能是 authorized 拼错（如 jonas 写成
 * jona），此时 useradd 会建错账户且真用户仍在基线外被删。 */
static int name_edit_distance_1(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la == lb) {
        int diff = 0;
        for (size_t i = 0; i < la; i++) if (a[i] != b[i]) diff++;
        return diff == 1;
    }
    if (la + 1 == lb || lb + 1 == la) {
        const char *s = la < lb ? a : b;
        const char *l = la < lb ? b : a;
        size_t i = 0, j = 0;
        int skipped = 0;
        while (s[i] && l[j]) {
            if (s[i] == l[j]) { i++; j++; }
            else if (!skipped) { skipped = 1; j++; }
            else return 0;
        }
        return 1;
    }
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
 * nginx/squid/dovecot（Q18/Q19/Q26）。deep14 B 画像不串台：
 * cp-debian=Postfix/GDM、cp-mint=Apache/LightDM；vsftpd 不硬编码
 * 进任一画像（scenario 声明才装/保，未声明不盲删也不盲保——
 * Mint 侧不在 deny 清单内故不主动停，Debian 侧 AK 明示禁用）；
 * Apache 在 Mint 绝不关停（scan/fix 明示豁免，见下）。 */
static const char *const DEFAULT_DENY_SERVICES[] = {
    "telnet.socket", "telnet", "rsh.socket", "rlogin", "rexec",
    /* deep14 F CIS 对照补齐（Debian 2.1.x / Mint 2.1.x 服务面）：
     * autofs/dhcp/dns/ldap/邮件访问/nfs/nis/rpcbind/samba/snmp/
     * tftp/xinetd/dnsmasq/代理/journal-remote。required/business
     * 白名单声明豁免（scan/fix 既有门），关键服务绝不停；未声明
     * 才停用+mask。web/ftp 按平台拆分不进共享清单（Mint Apache
     * 必需、vsftpd 场景声明才保，见下）。 */
    "autofs", "isc-dhcp-server", "bind9", "named", "slapd", "dovecot",
    "nfs-server", "nfs-kernel-server", "ypserv", "rpcbind",
    "smbd", "nmbd", "snmpd", "tftpd-hpa", "xinetd", "dnsmasq",
    "squid", "systemd-journal-remote", "systemd-journal-upload",
    NULL
};
static const char *const DEBIAN_DENY_EXTRA[] = { NULL }; /* deep15: apache2/vsftpd 由 cp-debian EV deny_services_extra 声明，通用 Debian 不固定禁（scenario 决定） */
static const char *const MINT_DENY_EXTRA[] = { "nginx", NULL };
/* deep14 B：cp 画像 EV cp_purge_services 时追加 purge+mask 清单——
 * avahi/cups disable 后 socket 仍监听 5353/631（真机残留），
 * bluetooth/ModemManager/openvpn 同类。required 声明豁免。 */
static const char *const CP_PURGE_SERVICES[] = {
    "avahi-daemon", "cups", "cups-browsed", "bluetooth",
    "ModemManager", "openvpn", "squid", "rsync", NULL
};
static const struct { const char *svc; const char *pkg; } CP_PURGE_PKGS[] = {
    {"avahi-daemon", "avahi-daemon"}, {"cups", "cups"},
    {"cups-browsed", "cups-browsed"}, {"bluetooth", "bluez"},
    {"ModemManager", "modemmanager"}, {"openvpn", "openvpn"},
    {"squid", "squid"}, {"rsync", "rsync"}, {NULL, NULL}
};

static int cp_pkg_installed(const char *pkg)
{
    return ccs_pkg_installed(pkg); /* deep16 速度：统一 dpkg 缓存 */
}
static const char *cp_purge_pkg_for(const char *svc)
{
    if (!ev_bool("services_deny", "cp_purge_services")) return NULL;
    for (int i = 0; CP_PURGE_PKGS[i].svc; i++)
        if (strcmp(CP_PURGE_PKGS[i].svc, svc) == 0) return CP_PURGE_PKGS[i].pkg;
    return NULL;
}
/* 发行版识别（os-release ID 事实 + Mint info 文件）：1=Mint 2=Debian 0=其他。
 * Ubuntu 家族 ID_LIKE 含 debian 不算 Debian（P1-5 同款）。 */
static int distro_kind(void) { return ccs_distro_kind(); }
static int is_mint_distro(void) { return distro_kind() == 1; }

/* 有效 deny 清单：配置清单优先；未配置时共享默认 + 平台附加。
 * 返回数组用 cfg_free_list 释放。 */
/* deep25 A-P2-10：deny 清单去重（squid 同在 DEFAULT 与
 * CP_PURGE 两表，旧口径重复 FAIL/重复排队）；canonical
 * 比较，telnet 与 telnet.socket 是不同单元不合并。 */
static int deny_unit_suffix(const char *n)
{
    static const char *const sfx[] = {".socket", ".timer", ".path", NULL};
    size_t nl = strlen(n);
    for (int i = 0; sfx[i]; i++) {
        size_t sl = strlen(sfx[i]);
        if (nl > sl && strcasecmp(n + nl - sl, sfx[i]) == 0) return 1;
    }
    return 0;
}
static void deny_push_unique(struct strvec *sv, const char *name)
{
    /* deep30 A-P1-2：.socket/.timer/.path 条目与本体是不同
     * 单元，字面去重不 canonical 合并——旧口径 telnet.socket
     * 先入、telnet 本体被合并丢弃，独立 telnet.service
     * enabled+active 时 scan 假 PASS、fix 永不处理。真别名
     * (bind9/named、nfs-server/nfs-kernel-server) 仍 canonical。 */
    for (size_t i = 0; i < sv->n; i++) {
        if (deny_unit_suffix(sv->v[i]) || deny_unit_suffix(name)) {
            if (strcasecmp(sv->v[i], name) == 0) return;
        } else if (ccs_svc_name_eq(sv->v[i], name)) return;
    }
    sv_push_dup(sv, name);
}
static char **deny_services_list(int *n_out)
{
    int nd = 0;
    char **deny = cfg_get_list("linux.services", "deny_services", &nd);
    struct strvec sv = {0};
    int explicit_list = deny && nd > 0;
    if (explicit_list) {
        for (int i = 0; i < nd; i++) deny_push_unique(&sv, deny[i]);
    } else {
        for (int i = 0; DEFAULT_DENY_SERVICES[i]; i++)
            deny_push_unique(&sv, DEFAULT_DENY_SERVICES[i]);
        const char *const *extra = distro_kind() == 1 ? MINT_DENY_EXTRA :
                                   distro_kind() == 2 ? DEBIAN_DENY_EXTRA : NULL;
        if (extra)
            for (int i = 0; extra[i]; i++) deny_push_unique(&sv, extra[i]);
    }
    cfg_free_list(deny, nd);
    /* deep38 B-P2-3：deny_services_extra 是画像附加面，
     * 显式 deny_services 不抑制它（旧口径显式清单时
     * extra 整段丢失，apache2/vsftpd 等漏禁）。 */
    {
        const char *evx = profile_expected_value("services_deny",
                                                 "deny_services_extra");
        if (evx && *evx) {
            char *copy = xstrdup(evx);
            for (char *tok = strtok(copy, " \t,"); tok;
                 tok = strtok(NULL, " \t,"))
                deny_push_unique(&sv, tok);
            free(copy);
        }
    }
    /* deep14 B：cp_purge_services EV 追加（配置清单优先时不追加，
     * 操作员显式清单即意图；cp 画像无显式 deny_services 清单）。 */
    if (!explicit_list) {
        const char *ev = profile_expected_value("services_deny",
                                                "cp_purge_services");
        int b;
        if (ev && ccs_parse_bool(ev, &b) && b)
            for (int i = 0; CP_PURGE_SERVICES[i]; i++)
                deny_push_unique(&sv, CP_PURGE_SERVICES[i]);
    }
    *n_out = (int)sv.n;
    return sv.v;
}
/* 服务名归一比较：唯一实现 ccs_svc_canonical（checks_m2.c，
 * deep17 P1-6 两套口径合并）。 */
static int svc_name_eq(const char *a, const char *b)
{
    return ccs_svc_name_eq(a, b);
}
static int svc_list_has(char **list, int n, const char *name)
{
    for (int i = 0; i < n; i++)
        if (svc_name_eq(list[i], name)) return 1;
    return 0;
}
/* deep18 B P2：保护清单（required/business）家族口径——
 * required smbd 豁免 nmbd、required nfs-server 豁免 rpcbind、
 * required telnet 豁免 telnet.socket。 */
static int svc_list_has_family(char **list, int n, const char *name)
{
    for (int i = 0; i < n; i++)
        if (ccs_svc_family_eq(list[i], name)) return 1;
    return 0;
}
/* deep19 A P2-5：配置 allowlist 非空整表替换默认时，
 * init-config 模板的 9 项会使 strict 误停 accounts-daemon/
 * polkit/udisks2 等。判定取配置 ∪ 默认并集（模板亦已同步）。 */
static int in_default_allowlist(const char *name);
static const char *const DEFAULT_ALLOWLIST_SERVICES[] = {
    "ssh", "sshd", "cron", "rsyslog", "systemd-journald", "systemd-logind",
    "dbus", "NetworkManager", "network-manager", "systemd-udevd",
    "systemd-udevd-control", "systemd-udevd-kernel",
    /* B-P2-1：关键服务/桌面/网络栈，strict 模式永不误停。
     * deep14 B：vsftpd/cups/avahi/bluetooth/ModemManager 移出——
     * vsftpd 场景声明才保（required 豁免），其余 cp 下 purge+mask。 */
    "lightdm", "gdm", "gdm3", "sddm", "accounts-daemon",
    "polkit", "udisks2", "upower", "wpa_supplicant", "systemd-resolved",
    "systemd-networkd", "systemd-timesyncd",
    "thermald", "power-profiles-daemon", NULL
};
static int in_default_allowlist(const char *name)
{
    for (int i = 0; DEFAULT_ALLOWLIST_SERVICES[i]; i++)
        if (ccs_svc_family_eq(DEFAULT_ALLOWLIST_SERVICES[i], name))
            return 1;
    return 0;
}

/* ---- passwd / shadow / group 解析 ---- */
struct pw_ent { char *name, *passwd, *home, *shell; long uid, gid; };
struct pw_list { struct pw_ent *v; int n;
                 int skipped; int compat; }; /* deep52 B-P2-11 */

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
        /* deep52 B-P2-11: NIS compat lines (+user/-user/
         * +@netgroup) counted separately - they pull
         * accounts from nsswitch, invisible to baseline */
        if (line[0] == '+' || line[0] == '-') {
            l->compat++;
            continue;
        }
        /* name:passwd:uid:gid:gecos:home:shell；空字段保留（如空 gecos），
         * 恰好 7 段且末段不含 ':'（多余字段视为畸形行）；uid/gid 严格数字。 */
        char *fields[7];
        int nf = ccs_split_colon(line, fields, 7);
        if (nf != 7) { l->skipped++; continue; }
        if (strchr(fields[6], ':') != NULL) {
            l->skipped++; continue;
        }
        if (!fields[0][0]) { l->skipped++; continue; }
        long uid, gid;
        if (!parse_long_strict(fields[2], &uid) || uid < 0) {
            l->skipped++; continue;
        }
        if (!parse_long_strict(fields[3], &gid) || gid < 0) {
            l->skipped++; continue;
        }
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

struct sh_ent { char *name, *pw; long lastchg, maxage, inactive, expire; };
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
        memset(e, 0, sizeof(*e));
        e->lastchg = e->maxage = e->inactive = e->expire = -1;
        e->name = xstrndup(lines[i], (size_t)(colon - lines[i]));
        e->pw = colon2 ? xstrndup(colon + 1, (size_t)(colon2 - colon - 1)) : xstrdup(colon + 1);
        if (colon2) {
            char *copy = xstrdup(lines[i]);
            char *f[9];
            int nf = ccs_split_colon(copy, f, 9);
            long v;
            if (nf > 2 && parse_long_strict(f[2], &v)) e->lastchg = v;
            if (nf > 4 && parse_long_strict(f[4], &v)) e->maxage = v;
            if (nf > 6 && parse_long_strict(f[6], &v)) e->inactive = v;
            if (nf > 7 && parse_long_strict(f[7], &v)) e->expire = v;
            free(copy);
        }
    }
    free_lines(lines, n);
    return 0;
}

/* deep14 P0 + deep18 A P0-2：全局"可用管理员路径"不变量。
 * 单项局部守卫挡不住 root_lock+nopasswd 剥离+关 autologin+
 * 空密码锁定同轮叠加。deep18 收紧高估面：
 * - sudoers 只认命令列表段的 ALL（host/runas ALL、受限命令
 *   /usr/bin/id 不算完整管理员），runas 须 root/ALL，host 须
 *   ALL/本机，末条 !ALL 否决；drop-in 只在 includedir 实际
 *   位置展开一次（无 includedir 时 sudoers.d 不生效）；
 * - Defaults rootpw/targetpw/runaspw 要求 root 口令可用；
 * - User_Alias/Cmnd_Alias 递归环路保护；
 * - shell 须非 nologin 类、/etc/shells 在场时须列入、真实根
 *   下须存在可执行；
 * - pam_access 首条胜 + 组主体 (group)/@group + EXCEPT 建模；
 * - faillock tally 读实际 dir/deny/unlock_time 配置判定；
 * - root 直登分支验 UID=0（名为 root 而 UID≠0 不算）。
 * exclude 模拟账户被锁/删/摘；exclude_file 模拟整文件隔离后
 * 局面（P0-1）。未知（shadow/passwd/group 不可读）= 不可证明
 * = 0，fail-closed。 */
/* deep38 B-P2-7：可执行位按候选 uid/gid 判——owner/
 * group/other 三档只认候选命中的那档（旧口径任一
 * 0111，root-only 0100 的 shell/sudo 也误计候选可
 * 执行，锁死方向）。uid 0 任一执行位即可；补充组
 * 命中亦算（gids 数组可空）。 */
static ssize_t ccs_getxattr(const char *path, const char *name,
                            void *buf, size_t sz);
/* deep47 B-P2-1: supplementary gids for a user
 * (defined after user_group_face) */
static long *user_all_gids(const char *user, long primary_gid,
                           int *n_out);
/* POSIX ACL execute decision: 1 grant, 0 deny,
 * -1 no ACL / unparseable (mode bits decide) */
static int acl_exec_for(const char *path,
                        const struct stat *st, long uid,
                        const long *gids, int n_gids)
{
    unsigned char buf[4096];
    ssize_t len = ccs_getxattr(path,
                               "system.posix_acl_access",
                               buf, sizeof(buf));
    if (len < 4) return -1;
    unsigned version = buf[0] | (buf[1] << 8) |
                       (buf[2] << 16) | ((unsigned)buf[3] << 24);
    if (version != 2) return -1;
    int mask = 7, have_mask = 0;
    for (ssize_t off = 4; off + 8 <= len; off += 8) {
        unsigned tag = buf[off] | (buf[off + 1] << 8);
        unsigned perm = buf[off + 2] | (buf[off + 3] << 8);
        if (tag == 16) { mask = (int)perm; have_mask = 1; }
    }
    (void)have_mask;
    int group_match = 0, group_grant = 0;
    for (ssize_t off = 4; off + 8 <= len; off += 8) {
        unsigned tag = buf[off] | (buf[off + 1] << 8);
        unsigned perm = (buf[off + 2] | (buf[off + 3] << 8)) &
                        (unsigned)mask;
        unsigned id = buf[off + 4] | (buf[off + 5] << 8) |
                      (buf[off + 6] << 16) |
                      ((unsigned)buf[off + 7] << 24);
        if (tag == 2 && (long)id == uid)
            return (perm & 1) != 0;
        if (tag == 8 || tag == 4) {
            long gid = tag == 4 ? (long)st->st_gid : (long)id;
            for (int i = 0; i < n_gids; i++)
                if (gids[i] == gid) {
                    group_match = 1;
                    if (perm & 1) group_grant = 1;
                }
        }
    }
    if (group_match) return group_grant;
    return -1;
}
static int mode_exec_for(const struct stat *st, long uid,
                         const long *gids, int n_gids)
{
    if (uid == 0) return (st->st_mode & 0111) != 0;
    if ((long)st->st_uid == uid)
        return (st->st_mode & S_IXUSR) != 0;
    for (int i = 0; i < n_gids; i++)
        if ((long)st->st_gid == gids[i])
            return (st->st_mode & S_IXGRP) != 0;
    return (st->st_mode & S_IXOTH) != 0;
}
/* 祖先目录搜索位：路径任一祖先对候选无 x 则不可达。
 * 祖先缺失（沙箱夹具不完整）不判。 */
static int path_searchable_for(const char *path, long uid,
                               const long *gids, int n_gids)
{
    char buf[PATH_MAX];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        struct stat st;
        if (stat(RP(buf), &st) == 0 && S_ISDIR(st.st_mode) &&
            !mode_exec_for(&st, uid, gids, n_gids) &&
            acl_exec_for(RP(buf), &st, uid, gids, n_gids) != 1)
            return 0;
        *p = '/';
    }
    return 1;
}
static int shell_login_ok(const char *shell, const char *user,
                          long uid, long gid)
{
    if (!shell || !*shell) shell = "/bin/sh"; /* passwd(5) 空 shell 默认 */
    if (shell[0] != '/') return 0;
    const char *base = strrchr(shell, '/');
    base = base ? base + 1 : shell;
    if (strcmp(base, "nologin") == 0 || strcmp(base, "false") == 0 ||
        strcmp(base, "halt") == 0 || strcmp(base, "shutdown") == 0 ||
        strcmp(base, "sync") == 0 || strcmp(base, "true") == 0)
        return 0;
    /* deep46 B-P2-3: resolve symlink chain (sandbox root
     * via RP); a normal-named link to nologin/false is
     * not a login shell */
    {
        char cur[PATH_MAX];
        snprintf(cur, sizeof(cur), "%s", shell);
        for (int depth = 0; depth < 8; depth++) {
            struct stat lst;
            char *rp = rp_alloc(cur);
            int islnk = lstat(rp, &lst) == 0 && S_ISLNK(lst.st_mode);
            char tgt[PATH_MAX];
            ssize_t rd = islnk ? readlink(rp, tgt, sizeof(tgt) - 1) : -1;
            free(rp);
            if (!islnk) break;
            if (rd < 0) return 0;
            tgt[rd] = '\0';
            const char *tb = strrchr(tgt, '/');
            tb = tb ? tb + 1 : tgt;
            if (strcmp(tb, "nologin") == 0 ||
                strcmp(tb, "false") == 0 ||
                strcmp(tb, "halt") == 0 ||
                strcmp(tb, "shutdown") == 0 ||
                strcmp(tb, "sync") == 0 ||
                strcmp(tb, "true") == 0)
                return 0;
            if (tgt[0] == '/') {
                snprintf(cur, sizeof(cur), "%s", tgt);
            } else {
                char dir[CCS_LINUX_PATH_BUF];
                snprintf(dir, sizeof(dir), "%s", cur);
                char *sl = strrchr(dir, '/');
                if (sl) *sl = '\0'; else snprintf(dir, sizeof(dir), ".");
                char nxt[PATH_MAX];
                if (strlen(dir) + 1 + strlen(tgt) >= sizeof(nxt))
                    return 0;
                strcpy(nxt, dir);
                strcat(nxt, "/");
                strcat(nxt, tgt);
                snprintf(cur, sizeof(cur), "%s", nxt);
            }
        }
    }
    /* /etc/shells 在场时须列入（pam_shells 语义，保守不计未列） */
    char *shells = NULL;
    if (eng_read(RP("/etc/shells"), &shells, NULL) == 0 && shells) {
        int listed = 0, n = 0;
        char **lines = split_lines(shells, &n);
        for (int i = 0; i < n; i++)
            if (strcmp(trim(lines[i]), shell) == 0) listed = 1;
        free_lines(lines, n);
        free(shells);
        if (!listed) return 0;
    }
    /* 存在性/可执行：真实根下缺失或不可执行不计；沙箱假根缺失
     * 属夹具不完整（/etc/shells 列入或无 shells 时不因此误判），
     * 但假根里存在却不可执行是明确证据，照样不计。 */
    struct stat st;
    if (stat(RP(shell), &st) == 0) {
        int ng = 0;
        long *gids = user_all_gids(user, gid, &ng);
        int ok = S_ISREG(st.st_mode) &&
            (mode_exec_for(&st, uid, gids, ng) ||
             acl_exec_for(RP(shell), &st, uid, gids, ng) == 1) &&
            path_searchable_for(shell, uid, gids, ng);
        free(gids);
        return ok;
    }
    return ccs_audit_root() != NULL;
}

struct sudoers_ctx {
    const char *user;
    long uid;
    char **groups;      /* 用户所属组名（主组+附加组） */
    int n_groups;
    long *gids;
    int n_gids;
    int in_admin_group; /* sudo/wheel/admin 任一（无 sudoers 回落） */
    int grant;          /* 末条匹配 !ALL 可否决 */
    int grant_nopasswd; /* deep28 B-P1-7：末条 ALL 授权带 NOPASSWD */
    int rootpw;         /* Defaults rootpw/targetpw/runaspw 生效 */
    int root_pw_usable;
    char **exclude_files; /* 模拟隔离的 drop-in 绝对路径集 */
    int n_exclude_files;
    struct strvec alias_names;
    struct strvec alias_members;
    struct strvec cmnd_names;
    struct strvec cmnd_members;
    struct strvec runas_names;   /* deep34 B-P2-4 */
    struct strvec runas_members;
    struct strvec host_names;
    struct strvec host_members;
    int noauth;                  /* Defaults !authenticate */
    int runas_default_nonroot;   /* deep45 B-P1-1 */
    int grant_explicit_root;     /* deep45 B-P1-1 */
    int depth;
    char cur_dir[PATH_MAX]; /* deep35 B-P2-3：相对 include 基准目录 */
    int syntax_bad;     /* deep27 B-P1-6：任一 sudoers 文件语法坏/权限坏时 sudo 全拒 */
    int dropin_suspicious; /* deep38 B-P2-8：drop-in 含解析模型外语法面 */
    /* deep47 B-P1-2: independent last-value switches */
    int rootpw_f, targetpw_f, runaspw_f;
    int auth_off, verifypw_never, exempt_hit;
    int pam_session_off; /* deep47 B-P1-4 */
    int parser_truncated; /* deep47 B-P1-1 fail-closed */
};
/* deep38 B-P1-4：转义感知切分——\, \/ \space \: \= 是
 * token 内字面字符不是分隔符（alice ALL=(ALL)
 * /bin/echo foo\, ALL 的 ALL 是 echo 参数，不得伪造
 * ALL 授权）。token 保留原始转义串，alice\,bob != alice、
 * ALL\, != ALL，恒安全方向。 */
static int sudoers_escaped(const char *base, const char *p)
{
    int n = 0;
    while (p > base && p[-1] == '\\') { n++; p--; }
    return n & 1;
}
static char *sudoers_strchr_unescaped(char *s, char c)
{
    for (char *p = s; *p; p++)
        if (*p == c && !sudoers_escaped(s, p)) return p;
    return NULL;
}
/* deep39 B-P1-3：行尾注释截断。未转义 # 前为空白且不在
 * 引号内时起注释；#uid（# 后数字）与 %#gid 是主体形态
 * 不是注释；\# 转义保留。Defaults 引号值内 # 不截。 */
static void sudoers_strip_comment(char *line)
{
    /* deep49 B-P2-2: sudoers has no single-quote
     * quoting; an apostrophe in a path is ordinary */
    int in_d = 0;
    for (char *p = line; *p; p++) {
        if (sudoers_escaped(line, p)) continue;
        if (*p == '"') in_d = !in_d;
        else if (*p == '#' && !in_d &&
                 p > line && (p[-1] == ' ' || p[-1] == '\t') &&
                 !isdigit((unsigned char)p[1])) {
            *p = '\0';
            return;
        }
    }
}
static char *sudoers_tok_r(char *str, const char *delims, char **save)
{
    char *p = str ? str : *save;
    if (!p) return NULL;
    while (*p && strchr(delims, *p) &&
           !sudoers_escaped(p, p)) /* 首字符无前文，不转义 */
        p++;
    /* 跳过分隔符时转义判定需看前一字符：分隔符前是
     * 反斜杠说明它属上一 token，但上一轮扫描已把
     * 转义分隔符留在 token 内，故此处遇到的分隔符
     * 恒未转义。 */
    if (!*p) { *save = p; return NULL; }
    char *start = p;
    /* deep48 B-P1-3: quote-aware - delimiters inside
     * quoted values (logfile="/var/log/a,!rootpw")
     * never split into forged switches */
    int in_d = 0;
    while (*p) {
        if (*p == '"' && !sudoers_escaped(start, p))
            in_d = !in_d;
        else if (!in_d && strchr(delims, *p) &&
                 !sudoers_escaped(start, p)) {
            *p = '\0';
            *save = p + 1;
            return start;
        }
        p++;
    }
    *save = p;
    return start;
}
/* deep48 B-P2: shared Defaults options offset -
 * scope token with comma continuation
 * (Defaults:alice, bob !authenticate: bob is scope,
 * not an option). p points just after "Defaults";
 * returns pointer at the options string. */
static const char *defaults_opts_offset(const char *p)
{
    if (*p != ':' && *p != '@' && *p != '!' && *p != '>')
        return p;
    while (*p && *p != ' ' && *p != '\t') p++;
    for (;;) {
        /* continuation: previous token ended with comma
         * (checked by caller-visible char before ws) */
        const char *q = p;
        while (*q == ' ' || *q == '\t') q++;
        int cont = (*(p - 1) == ',') || (*q == ',');
        if (!cont) return p;
        p = q;
        if (*p == ',') {
            p++;
            while (*p == ' ' || *p == '\t') p++;
        }
        if (!*p) return p;
        while (*p && *p != ' ' && *p != '\t') p++;
    }
}
/* deep48 B-P2: shared include target parse - first
 * token or quoted path, trailing comment ignored */
static int sudoers_include_target(const char *arg, char *out,
                                  size_t outsz)
{
    while (*arg == ' ' || *arg == '\t') arg++;
    if (!*arg || *arg == '#') return 0;
    if (*arg == '"' || *arg == '\'') {
        char quote = *arg++;
        const char *end = strchr(arg, quote);
        if (!end || end == arg) return 0;
        snprintf(out, outsz, "%.*s", (int)(end - arg), arg);
        return 1;
    }
    size_t n = strcspn(arg, " \t\r\n");
    if (!n) return 0;
    snprintf(out, outsz, "%.*s", (int)n, arg);
    return 1;
}
static int sudoers_in_group(struct sudoers_ctx *ctx, const char *grp)
{
    for (int i = 0; i < ctx->n_groups; i++)
        if (strcmp(ctx->groups[i], grp) == 0) return 1;
    return 0;
}
static int sudoers_subject_ok_rec(struct sudoers_ctx *ctx, const char *subj,
                                  char **stack, int n_stack)
{
    if (strcmp(subj, "ALL") == 0) return 1; /* deep34 B-P2-4 */
    if (strcmp(subj, ctx->user) == 0) return 1;
    if (subj[0] == '%' && subj[1] == '#') {
        long g;
        if (!parse_long_strict(subj + 2, &g)) return 0;
        for (int i = 0; i < ctx->n_gids; i++)
            if (ctx->gids[i] == g) return 1;
        return 0;
    }
    if (subj[0] == '%') return sudoers_in_group(ctx, subj + 1);
    if (subj[0] == '#') {
        long u;
        return parse_long_strict(subj + 1, &u) && u == ctx->uid;
    }
    if (subj[0] == '+' || subj[0] == '!') return 0; /* netgroup/否定不计 */
    /* User_Alias：末定义胜 + 环路保护 */
    for (int i = 0; i < n_stack; i++)
        if (strcmp(stack[i], subj) == 0) return 0;
    for (size_t i = ctx->alias_names.n; i-- > 0;) {
        if (strcmp(subj, ctx->alias_names.v[i]) != 0) continue;
        char *copy = xstrdup(ctx->alias_members.v[i]);
        int ok = 0;
        char *nstack[32];
        if (n_stack >= 31) { free(copy); return 0; }
        for (int k = 0; k < n_stack; k++) nstack[k] = stack[k];
        nstack[n_stack] = (char *)subj;
        for (char *save = NULL, *m = sudoers_tok_r(copy, ", \t", &save); m;
             m = sudoers_tok_r(NULL, ", \t", &save)) {
            int neg = m[0] == '!';
            if (sudoers_subject_ok_rec(ctx, neg ? m + 1 : m,
                                       nstack, n_stack + 1))
                ok = !neg;
        }
        free(copy);
        return ok;
    }
    return 0;
}
static int sudoers_subject_ok(struct sudoers_ctx *ctx, const char *subj)
{
    return sudoers_subject_ok_rec(ctx, subj, NULL, 0);
}
static int sudoers_runas_list_root(struct sudoers_ctx *ctx, char *inner);
static int sudoers_host_ok(struct sudoers_ctx *ctx, const char *hostlist);
static int sudoers_cmnd_alias_all_rec(struct sudoers_ctx *ctx,
                                      const char *name,
                                      char **stack, int n_stack,
                                      int *np_out);
/* Cmnd_Alias 是否含 ALL（递归、环路保护）；!ALL 否决。
 * deep33 B-P1-5：别名成员按段求值（与 sudoers_eval_cmnds
 * 同口径）——段内 runas (other) ALL 不计 root 授权，段内
 * NOPASSWD:/PASSWD: 标签经 *np_out 传出（-1=别名未定，
 * 沿用外层标签；0/1=别名内标签定）。旧口径按 token 切分
 * 忽略 runas/TAG，高估可用管理员（锁死方向）。 */
static int sudoers_cmnd_alias_all_rec(struct sudoers_ctx *ctx,
                                      const char *name,
                                      char **stack, int n_stack,
                                      int *np_out)
{
    if (np_out) *np_out = -1;
    for (int i = 0; i < n_stack; i++)
        if (strcmp(stack[i], name) == 0) return 0;
    for (size_t i = ctx->cmnd_names.n; i-- > 0;) {
        if (strcmp(name, ctx->cmnd_names.v[i]) != 0) continue;
        const char *rhs = ctx->cmnd_members.v[i];
        int all = 0;
        int runas_root = 1;
        int nopasswd = -1; /* -1 未定 */
        char *nstack[32];
        if (n_stack >= 31) return 0;
        for (int k = 0; k < n_stack; k++) nstack[k] = stack[k];
        nstack[n_stack] = (char *)name;
        const char *p = rhs;
        while (*p) {
            const char *seg_end = p;
            int depth = 0;
            while (*seg_end) {
                if (!sudoers_escaped(p, seg_end)) {
                    if (*seg_end == '(') depth++;
                    else if (*seg_end == ')' && depth > 0) depth--;
                    else if (*seg_end == ',' && depth == 0) break;
                }
                seg_end++;
            }
            char *seg = xstrndup(p, (size_t)(seg_end - p));
            char *q = seg;
            for (;;) {
                while (*q == ' ' || *q == '\t') q++;
                if (*q == '(') {
                    char *close = sudoers_strchr_unescaped(q, ')');
                    if (!close) break;
                    char *inner = xstrndup(q + 1, (size_t)(close - q - 1));
                    runas_root = sudoers_runas_list_root(ctx, inner);
                    free(inner);
                    q = close + 1;
                    continue;
                }
                /* deep34 B-P2-4：带值 TAG（CWD=/tmp:）剥离 */
                {
                    char *eq = sudoers_strchr_unescaped(q, '=');
                    char *tc = eq ? sudoers_strchr_unescaped(eq, ':') : NULL;
                    if (eq && tc && eq > q) {
                        int name_ok = 1;
                        for (char *c = q; c < eq; c++)
                            if (!isupper((unsigned char)*c) && *c != '_')
                                name_ok = 0;
                        if (name_ok) { q = tc + 1; continue; }
                    }
                }
                char *colon = sudoers_strchr_unescaped(q, ':');
                char *sp = q;
                while (*sp && !((*sp == ' ' || *sp == '\t') &&
                                !sudoers_escaped(q, sp))) sp++;
                char *slash = sudoers_strchr_unescaped(q, '/');
                if (colon && colon < sp && (!slash || slash > colon)) {
                    int tag_ok = colon > q;
                    for (char *c = q; c < colon; c++)
                        if (!isupper((unsigned char)*c) && *c != '_')
                            tag_ok = 0;
                    if (tag_ok) {
                        size_t tl = (size_t)(colon - q);
                        if (tl == 8 && strncmp(q, "NOPASSWD", 8) == 0)
                            nopasswd = 1;
                        else if (tl == 6 && strncmp(q, "PASSWD", 6) == 0)
                            nopasswd = 0;
                        q = colon + 1;
                        continue;
                    }
                }
                break;
            }
            while (*q == ' ' || *q == '\t') q++;
            char cmd[256];
            size_t cl = 0;
            while (q[cl] && cl < sizeof(cmd) - 1 &&
                   !((q[cl] == ' ' || q[cl] == '\t') &&
                     !sudoers_escaped(q, q + cl))) {
                cmd[cl] = q[cl];
                cl++;
            }
            cmd[cl] = '\0';
            if (strcmp(cmd, "ALL") == 0) {
                if (runas_root) {
                    all = 1;
                    if (np_out) *np_out = nopasswd;
                }
            } else if (strcmp(cmd, "!ALL") == 0) {
                /* deep37 B-P2：别名内 !ALL 同查 runas */
                if (runas_root) {
                    all = 0;
                    if (np_out) *np_out = -1;
                }
            } else if (cmd[0] == '!' && cmd[1] && cmd[1] != '/') {
                /* deep37 B-P2：别名内 !SUBALIAS 含 ALL
                 * 且 runas root 否决本别名 ALL */
                int sub_np = -1;
                if (runas_root &&
                    sudoers_cmnd_alias_all_rec(ctx, cmd + 1,
                                               nstack,
                                               n_stack + 1,
                                               &sub_np)) {
                    all = 0;
                    if (np_out) *np_out = -1;
                }
            } else if (cmd[0] && cmd[0] != '/' && cmd[0] != '!') {
                int sub_np = -1;
                if (sudoers_cmnd_alias_all_rec(ctx, cmd, nstack,
                                               n_stack + 1, &sub_np) &&
                    runas_root) {
                    all = 1;
                    if (np_out)
                        *np_out = sub_np >= 0 ? sub_np : nopasswd;
                }
            }
            free(seg);
            p = *seg_end == ',' ? seg_end + 1 : seg_end;
        }
        return all;
    }
    return 0;
}
/* deep34 B-P2-4：Runas_Alias 展开（递归+环路保护），
 * 成员含 root/ALL/#0 且未被 ! 否决即 root 授权面。 */
static int sudoers_runas_root_rec(struct sudoers_ctx *ctx,
                                  const char *name,
                                  char **stack, int n_stack)
{
    if (strcmp(name, "ALL") == 0 || strcmp(name, "root") == 0 ||
        strcmp(name, "#0") == 0)
        return 1;
    for (int i = 0; i < n_stack; i++)
        if (strcmp(stack[i], name) == 0) return 0;
    for (size_t i = ctx->runas_names.n; i-- > 0;) {
        if (strcmp(name, ctx->runas_names.v[i]) != 0) continue;
        char *copy = xstrdup(ctx->runas_members.v[i]);
        int ok = 0;
        char *nstack[32];
        if (n_stack >= 31) { free(copy); return 0; }
        for (int k = 0; k < n_stack; k++) nstack[k] = stack[k];
        nstack[n_stack] = (char *)name;
        for (char *save = NULL, *m = sudoers_tok_r(copy, ", \t", &save); m;
             m = sudoers_tok_r(NULL, ", \t", &save)) {
            int neg = m[0] == '!';
            const char *mm = neg ? m + 1 : m;
            char *colon = sudoers_strchr_unescaped((char *)mm, ':');
            if (colon) *colon = '\0';
            if (sudoers_runas_root_rec(ctx, mm, nstack, n_stack + 1))
                ok = !neg;
        }
        free(copy);
        return ok;
    }
    return 0;
}
static int sudoers_runas_list_root(struct sudoers_ctx *ctx, char *inner)
{
    char *colon = sudoers_strchr_unescaped(inner, ':');
    if (colon) *colon = '\0';
    int ok = 0;
    for (char *save = NULL, *r = sudoers_tok_r(inner, ", \t", &save); r;
         r = sudoers_tok_r(NULL, ", \t", &save)) {
        int neg = r[0] == '!';
        if (sudoers_runas_root_rec(ctx, neg ? r + 1 : r, NULL, 0))
            ok = !neg;
    }
    return ok;
}
/* deep37 B-P2：host 通配/网段 token 是否可能命中本机
 * ——否定段保守视为命中而否决（!*.example.com/
 * !10.0.0.0/8 可能含本机，不得高估授权）；正面段只认
 * *.suffix 后缀确证，CIDR 正面不猜本机 IP 不计授权
 * （fail-closed 不对称有意）。 */
static int sudoers_host_wildcard_maybe(const char *m)
{
    return strchr(m, '*') || strchr(m, '?') || strchr(m, '/');
}
static int sudoers_host_match(const char *m, const char *hn)
{
    if (strcmp(m, "ALL") == 0 || strcmp(m, "localhost") == 0) return 1;
    /* deep36 B-P2：IPv6 回环形态认本机；其余 IPv6 字面量
     * 不猜本机地址（fail-closed 不计授权，否定段同理不
     * 误否决——未知地址不证明是本机） */
    if (strcmp(m, "::1") == 0 ||
        strcmp(m, "0:0:0:0:0:0:0:1") == 0 ||
        strcmp(m, "[::1]") == 0) return 1;
    if (hn[0] && strcmp(m, hn) == 0) return 1;
    if (hn[0]) {
        size_t ml = strlen(m);
        if (strncmp(hn, m, ml) == 0 && hn[ml] == '.') return 1;
        /* hn 短名、token 为 FQDN */
        size_t hl = strlen(hn);
        if (strncmp(m, hn, hl) == 0 && m[hl] == '.') return 1;
        /* deep37 B-P2：正面 *.suffix 后缀确证命中 */
        if (m[0] == '*' && m[1] == '.') {
            size_t sl = strlen(m + 1); /* ".suffix" */
            if (hl > sl && strcmp(hn + hl - sl, m + 1) == 0)
                return 1;
        }
    }
    return 0;
}
static int sudoers_host_ok_rec(struct sudoers_ctx *ctx,
                               const char *hostlist, const char *hn,
                               char **stack, int n_stack)
{
    char *copy = xstrdup(hostlist);
    int ok = 0;
    for (char *save = NULL, *m = sudoers_tok_r(copy, ", \t", &save); m;
         m = sudoers_tok_r(NULL, ", \t", &save)) {
        int neg = m[0] == '!';
        const char *mm = neg ? m + 1 : m;
        if (sudoers_host_match(mm, hn)) { ok = !neg; continue; }
        /* deep37 B-P2：否定通配/网段保守否决 */
        if (neg && sudoers_host_wildcard_maybe(mm)) {
            ok = 0;
            continue;
        }
        /* Host_Alias 展开 */
        int cycle = 0;
        for (int i = 0; i < n_stack; i++)
            if (strcmp(stack[i], mm) == 0) cycle = 1;
        if (cycle || n_stack >= 31) continue;
        for (size_t i = ctx->host_names.n; i-- > 0;) {
            if (strcmp(mm, ctx->host_names.v[i]) != 0) continue;
            char *nstack[32];
            for (int k = 0; k < n_stack; k++) nstack[k] = stack[k];
            nstack[n_stack] = (char *)mm;
            if (sudoers_host_ok_rec(ctx, ctx->host_members.v[i], hn,
                                    nstack, n_stack + 1))
                ok = !neg;
            else if (neg) {
                /* deep37 B-P2：被否定 Host_Alias 成员含
                 * 通配/网段 token 保守否决 */
                char *mc = xstrdup(ctx->host_members.v[i]);
                for (char *sv2 = NULL,
                     *t2 = sudoers_tok_r(mc, ", \t", &sv2); t2;
                     t2 = sudoers_tok_r(NULL, ", \t", &sv2)) {
                    const char *tt = t2[0] == '!' ? t2 + 1 : t2;
                    if (t2[0] != '!' &&
                        sudoers_host_wildcard_maybe(tt))
                        ok = 0;
                }
                free(mc);
            }
            break;
        }
    }
    free(copy);
    return ok;
}
static int sudoers_host_ok(struct sudoers_ctx *ctx, const char *hostlist)
{
    char hn[256] = "";
    gethostname(hn, sizeof(hn) - 1);
    /* deep27 B-P1-6：否定项按序求值、末匹配胜 */
    return sudoers_host_ok_rec(ctx, hostlist, hn, NULL, 0);
}
/* 命令列表段求值：rhs 为最后 '=' 之后文本。runas 括号定目标，
 * TAG: 前缀跳过，命令 token 序求值 ALL/!ALL/Cmnd_Alias；
 * 受限路径不改变 grant（既有 ALL 授权不因受限行消失）。 */
static void sudoers_eval_cmnds(struct sudoers_ctx *ctx, const char *rhs)
{
    /* 按顶层逗号分命令段（括号内逗号属 runas 列表）；每段剥
     * runas 括号与 TAG: 前缀后首 token 即命令，参数中的 ALL
     * 不误计。 */
    /* deep45 B-P1-1: implicit runas = runas_default */
    int runas_root = !ctx->runas_default_nonroot;
    int runas_explicit = 0;
    int nopasswd = 0;   /* deep28 B-P1-7：TAG 序求值，末匹配胜 */
    const char *p = rhs;
    while (*p) {
        const char *seg_end = p;
        int depth = 0;
        while (*seg_end) {
            if (!sudoers_escaped(p, seg_end)) {
                if (*seg_end == '(') depth++;
                else if (*seg_end == ')' && depth > 0) depth--;
                else if (*seg_end == ',' && depth == 0) break;
            }
            seg_end++;
        }
        char *seg = xstrndup(p, (size_t)(seg_end - p));
        char *q = seg;
        for (;;) {
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '(') {
                char *close = sudoers_strchr_unescaped(q, ')');
                if (!close) break;
                char *inner = xstrndup(q + 1, (size_t)(close - q - 1));
                runas_root = sudoers_runas_list_root(ctx, inner);
                runas_explicit = 1;
                free(inner);
                q = close + 1;
                continue;
            }
            /* deep34 B-P2-4：带值 TAG（CWD=/tmp:）剥离 */
            {
                char *eq = sudoers_strchr_unescaped(q, '=');
                char *tc = eq ? sudoers_strchr_unescaped(eq, ':') : NULL;
                if (eq && tc && eq > q) {
                    int name_ok = 1;
                    for (char *c = q; c < eq; c++)
                        if (!isupper((unsigned char)*c) && *c != '_')
                            name_ok = 0;
                    if (name_ok) { q = tc + 1; continue; }
                }
            }
            /* TAG: 前缀（大写词+冒号，无斜杠） */
            char *colon = sudoers_strchr_unescaped(q, ':');
            char *sp = q;
            while (*sp && !((*sp == ' ' || *sp == '\t') &&
                            !sudoers_escaped(q, sp))) sp++;
            char *slash = sudoers_strchr_unescaped(q, '/');
            if (colon && colon < sp &&
                (!slash || slash > colon)) {
                int tag_ok = colon > q;
                for (char *c = q; c < colon; c++)
                    if (!isupper((unsigned char)*c) && *c != '_')
                        tag_ok = 0;
                if (tag_ok) {
                    size_t tl = (size_t)(colon - q);
                    if (tl == 8 && strncmp(q, "NOPASSWD", 8) == 0)
                        nopasswd = 1;
                    else if (tl == 6 && strncmp(q, "PASSWD", 6) == 0)
                        nopasswd = 0;
                    q = colon + 1; continue;
                }
            }
            break;
        }
        while (*q == ' ' || *q == '\t') q++;
        char cmd[256];
        size_t cl = 0;
        while (q[cl] && cl < sizeof(cmd) - 1 &&
               !((q[cl] == ' ' || q[cl] == '\t') &&
                 !sudoers_escaped(q, q + cl))) {
            cmd[cl] = q[cl];
            cl++;
        }
        cmd[cl] = '\0';
        if (strcmp(cmd, "ALL") == 0) {
            if (runas_root) {
                ctx->grant = 1;
                ctx->grant_nopasswd = nopasswd;
                if (runas_explicit) ctx->grant_explicit_root = 1;
            }
        } else if (strcmp(cmd, "!ALL") == 0) {
            /* deep37 B-P2：!ALL 只否决 runas root 授权；
             * (other) !ALL 不撤销既有 root ALL（旧口径
             * 无条件否决低估可用） */
            if (runas_root) {
                ctx->grant = 0;
                ctx->grant_nopasswd = 0;
            }
        } else if (cmd[0] == '!' && cmd[1] && cmd[1] != '/') {
            /* deep37 B-P2：!Cmnd_Alias 含 ALL 且 runas
             * root 时否决（旧口径忽略否定别名，高估
             * 可用管理员锁死方向） */
            int alias_np = -1;
            if (runas_root &&
                sudoers_cmnd_alias_all_rec(ctx, cmd + 1, NULL,
                                           0, &alias_np)) {
                ctx->grant = 0;
                ctx->grant_nopasswd = 0;
            }
        } else if (cmd[0] && cmd[0] != '/' && cmd[0] != '!') {
            int alias_np = -1;
            if (sudoers_cmnd_alias_all_rec(ctx, cmd, NULL, 0,
                                           &alias_np) &&
                runas_root) {
                ctx->grant = 1;
                if (runas_explicit) ctx->grant_explicit_root = 1;
                /* deep33 B-P1-5：别名内 PASSWD 标签压过外层
                 * NOPASSWD（高估方向），别名未定才沿用外层。 */
                ctx->grant_nopasswd =
                    alias_np >= 0 ? alias_np : nopasswd;
            }
        }
        free(seg);
        p = *seg_end == ',' ? seg_end + 1 : seg_end;
    }
}
static void sudoers_eval_text(struct sudoers_ctx *ctx, const char *text);
/* deep38 B-P2-8：drop-in/include 语法坏全局 syntax_bad
 * （sudo 对任一 included 文件 parse error 全拒，
 * deep37 的回滚跳文件高估可用）；权限坏仍只跳该
 * 文件（sudo 跳过权限坏 drop-in 继续）。 */
/* deep38 B-P2-8：drop-in 语法可疑判定——解析模型外
 * 构造（引号/反引号/$/;、括号不平衡）visudo 缺失时
 * fail-closed。Defaults 行值可含引号跳过；注释/
 * include 行跳过。普通授权行不触发。 */
static int sudoers_text_suspicious(const char *text)
{
    int n = 0;
    char **lines = split_lines(text, &n);
    int suspicious = 0;
    for (int i = 0; i < n && !suspicious; i++) {
        char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (!*q || *q == '#') continue;
        if (strncmp(q, "Defaults", 8) == 0) continue;
        if (strncmp(q, "@include", 8) == 0) continue;
        int paren = 0, bracket = 0;
        for (char *p = q; *p; p++) {
            if (sudoers_escaped(q, p)) continue;
            if (*p == '(') paren++;
            else if (*p == ')') paren--;
            else if (*p == '[') bracket++;
            else if (*p == ']') bracket--;
            else if (*p == '"' || *p == '\'' || *p == '`' ||
                     *p == '$' || *p == ';')
                suspicious = 1;
            if (paren < 0 || bracket < 0) suspicious = 1;
        }
        if (paren != 0 || bracket != 0) suspicious = 1;
    }
    free_lines(lines, n);
    return suspicious;
}
static void sudoers_eval_file2(struct sudoers_ctx *ctx,
                               const char *orig_path, int is_include)
{
    if (ctx->depth > 8) { ctx->syntax_bad = 1; return; }
    for (int i = 0; i < ctx->n_exclude_files; i++)
        if (strcmp(ctx->exclude_files[i], orig_path) == 0)
            return; /* P0-1 终态模拟：该文件全部授权不存在 */
    int is_main = strcmp(orig_path, "/etc/sudoers") == 0;
    /* deep27 B-P1-6：属主非 root（真实根）或组/他人可写时
     * sudo 拒绝加载该文件，授权不计；沙箱夹具属主为测试
     * 用户只判 mode 位。deep37：非主文件权限坏只跳
     * 该文件不毒化全局。 */
    {
        struct stat fst;
        if (stat(RP(orig_path), &fst) == 0) {
            const char *root = ccs_audit_root();
            int sandbox = root && *root;
            if ((fst.st_mode & 0022) ||
                (!sandbox && fst.st_uid != 0)) {
                if (is_main) ctx->syntax_bad = 1;
                return;
            }
        }
    }
    char *c = NULL;
    if (eng_read(RP(orig_path), &c, NULL) != 0 || !c) {
        free(c);
        /* deep39 B-P1-3：@include 目标缺失/不可读
         * fail-closed（sudo parse error 全拒口径）；
         * 主文件缺失由调用方 have 判定 */
        if (is_include) ctx->syntax_bad = 1;
        return;
    }
    /* deep35 B-P2-3：相对 @include/@includedir 按包含文件
     * 所在目录解析（sudo 语义），不按进程 CWD */
    char saved_dir[PATH_MAX];
    snprintf(saved_dir, sizeof(saved_dir), "%s", ctx->cur_dir);
    {
        const char *slash = strrchr(orig_path, '/');
        if (slash && slash != orig_path)
            snprintf(ctx->cur_dir, sizeof(ctx->cur_dir), "%.*s",
                     (int)(slash - orig_path), orig_path);
        else if (slash)
            snprintf(ctx->cur_dir, sizeof(ctx->cur_dir), "/");
    }
    if (!is_main && sudoers_text_suspicious(c))
        ctx->dropin_suspicious = 1;
    ctx->depth++;
    sudoers_eval_text(ctx, c);
    ctx->depth--;
    snprintf(ctx->cur_dir, sizeof(ctx->cur_dir), "%s", saved_dir);
    free(c);
    /* deep38 B-P2-8：语法坏不回滚不清——全局 syntax_bad
     * 使授权全拒，与 sudo 真实行为一致。 */
}
static void sudoers_eval_file(struct sudoers_ctx *ctx,
                              const char *orig_path)
{
    sudoers_eval_file2(ctx, orig_path, 0);
}
static void sudoers_eval_dir(struct sudoers_ctx *ctx, const char *dir_orig)
{
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP(dir_orig), &names, &nn) != 0) return;
    for (size_t i = 0; i < nn; i++) {
        if (names[i][0] == '.' || strchr(names[i], '.') ||
            names[i][strlen(names[i]) - 1] == '~') continue;
        char *path = str_fmt("%s/%s", dir_orig, names[i]);
        sudoers_eval_file(ctx, path);
        free(path);
    }
    eng_listdir_free(names, nn);
}
/* Defaults 行：rootpw/targetpw/runaspw（及 ! 前缀取消）作用域
 * 判定。无作用域或 :user/%group 命中本用户才生效；@host/!cmd/
 * >runas 作用域保守跳过（不因他机/单命令 Defaults 否决）。 */
static void sudoers_eval_defaults(struct sudoers_ctx *ctx, const char *q)
{
    const char *p = q + 8; /* "Defaults" */
    int applies = 1;
    if (*p == ':' || *p == '@' || *p == '!' || *p == '>') {
        /* deep47 B-P1-1: dynamic scope - a long user
         * list must not truncate away the candidate or
         * the parameters (visudo syntax-ok cannot
         * excuse a parser that did not model the line) */
        char *scope = xmalloc(strlen(q) + 2);
        size_t scope_cap = strlen(q) + 2;
        size_t sl = 0;
        while (p[sl] &&
               !((p[sl] == ' ' || p[sl] == '\t') &&
                 !sudoers_escaped(p, p + sl))) {
            scope[sl] = p[sl];
            sl++;
        }
        scope[sl] = '\0';
        p += sl;
        /* deep35 B-P2-3：作用域列表逗号后空格续接
         * （Defaults:alice, bob rootpw 的 bob 仍是作用域，
         * 不是参数）。scope 以逗号结尾或下一非空字符为
         * 逗号时继续吞下一 token 拼入 scope。 */
        for (;;) {
            const char *nx = p;
            while (*nx == ' ' || *nx == '\t') nx++;
            int cont = sl > 0 && scope[sl - 1] == ',' &&
                       !sudoers_escaped(scope, scope + sl - 1);
            if (!cont && *nx == ',') {
                if (sl + 1 < scope_cap) {
                    scope[sl++] = ',';
                    scope[sl] = '\0';
                } else ctx->parser_truncated = 1;
                nx++;
                while (*nx == ' ' || *nx == '\t') nx++;
                cont = 1;
            }
            if (!cont || !*nx) break;
            const char *ts = nx;
            while (*nx && !((*nx == ' ' || *nx == '\t') &&
                            !sudoers_escaped(q, nx))) nx++;
            size_t tl = (size_t)(nx - ts);
            if (sl + tl >= scope_cap) {
                ctx->parser_truncated = 1;
                break;
            }
            memcpy(scope + sl, ts, tl);
            sl += tl;
            scope[sl] = '\0';
            p = nx;
        }
        if (scope[0] == ':') {
            applies = 0;
            char *copy = xstrdup(scope + 1);
            for (char *save = NULL, *m = sudoers_tok_r(copy, ",", &save); m;
                 m = sudoers_tok_r(NULL, ",", &save))
                if (sudoers_subject_ok(ctx, m)) applies = 1;
            free(copy);
        } else if (scope[0] == '@') {
            /* deep34 B-P2-4：@host 作用域按本机判定 */
            applies = sudoers_host_ok(ctx, scope + 1);
        } else if (scope[0] == '>') {
            char *copy = xstrdup(scope + 1);
            applies = sudoers_runas_list_root(ctx, copy);
            free(copy);
        } else if (scope[0] == '!') {
            /* !cmd 作用域：ALL/Cmnd_Alias 含 ALL 时影响完整授权 */
            int np = -1;
            applies = strcmp(scope + 1, "ALL") == 0 ||
                sudoers_cmnd_alias_all_rec(ctx, scope + 1,
                                           NULL, 0, &np);
        } else {
            applies = 0;
        }
        free(scope);
    }
    if (!applies) return;
    char *copy = xstrdup(p);
    for (char *save = NULL, *tok = sudoers_tok_r(copy, ", \t", &save); tok;
         tok = sudoers_tok_r(NULL, ", \t", &save)) {
        int neg = tok[0] == '!';
        const char *name = neg ? tok + 1 : tok;
        char *eq = sudoers_strchr_unescaped((char *)name, '=');
        char key[64];
        snprintf(key, sizeof(key), "%.*s",
                 eq ? (int)(eq - name) : (int)strlen(name), name);
        if (strcmp(key, "rootpw") == 0 || strcmp(key, "targetpw") == 0 ||
            strcmp(key, "runaspw") == 0) {
            /* deep47 B-P1-2: each switch last-value;
             * !targetpw must not clear a live rootpw */
            int val = !neg;
            if (eq) {
                int b;
                if (ccs_parse_bool(eq + 1, &b)) val = b;
            }
            if (strcmp(key, "rootpw") == 0) ctx->rootpw_f = val;
            else if (strcmp(key, "targetpw") == 0)
                ctx->targetpw_f = val;
            else ctx->runaspw_f = val;
            ctx->rootpw = ctx->rootpw_f || ctx->targetpw_f ||
                          ctx->runaspw_f;
        } else if (strcmp(key, "pam_session") == 0) {
            int val = !neg;
            if (eq) {
                int b;
                if (ccs_parse_bool(eq + 1, &b)) val = b;
            }
            ctx->pam_session_off = !val;
        } else if (strcmp(key, "authenticate") == 0) {
            int val = !neg;
            if (eq) {
                int b;
                if (ccs_parse_bool(eq + 1, &b)) val = b;
            }
            ctx->auth_off = !val;
            ctx->noauth = ctx->auth_off ||
                          ctx->verifypw_never ||
                          ctx->exempt_hit;
        } else if (strcmp(key, "runas_default") == 0 && eq) {
            /* deep45 B-P1-1: non-root default revokes
             * implicit-runas grants */
            char *v = xstrdup(eq + 1);
            size_t vl = strlen(v);
            if (vl >= 2 && v[0] == '"' && v[vl - 1] == '"') {
                memmove(v, v + 1, vl - 2);
                v[vl - 2] = '\0';
            }
            ctx->runas_default_nonroot =
                !sudoers_runas_list_root(ctx, v);
            free(v);
        } else if (strcmp(key, "verifypw") == 0 && eq) {
            if (strcmp(eq + 1, "never") == 0)
                ctx->verifypw_never = 1;
            else if (strcmp(eq + 1, "all") == 0 ||
                     strcmp(eq + 1, "any") == 0)
                ctx->verifypw_never = 0;
            ctx->noauth = ctx->auth_off ||
                          ctx->verifypw_never ||
                          ctx->exempt_hit;
        } else if (strcmp(key, "exempt_group") == 0 && eq) {
            /* last exempt_group wins; a non-hit clears */
            ctx->exempt_hit = 0;
            char *copy2 = xstrdup(eq + 1);
            for (char *sv2 = NULL,
                 *m = sudoers_tok_r(copy2, ":", &sv2); m;
                 m = sudoers_tok_r(NULL, ":", &sv2))
                if (sudoers_in_group(ctx, m))
                    ctx->exempt_hit = 1;
            free(copy2);
            ctx->noauth = ctx->auth_off ||
                          ctx->verifypw_never ||
                          ctx->exempt_hit;
        }
    }
    free(copy);
}
static void sudoers_eval_text(struct sudoers_ctx *ctx, const char *text)
{
    int n = 0;
    char **lines = split_lines(text, &n);
    /* deep27 B-P1-6：续行合并后做基本语法检查——数据行无
     * '=' 且非 Defaults/别名/include 时 sudo 整文件 parse
     * error 全拒，授权不得计。 */
    for (int i = 0; i < n; i++) {
        size_t ll = strlen(lines[i]);
        /* deep38 B-P1-4：行尾奇数反斜杠才续行（\\ 是
         * 转义反斜杠字面，不是续行） */
        while (ll > 0 && i + 1 < n &&
               sudoers_escaped(lines[i], lines[i] + ll)) {
            char *joined = str_fmt("%s%s", lines[i], lines[i + 1]);
            joined[ll - 1] = ' ';
            free(lines[i]);
            lines[i] = joined;
            free(lines[i + 1]);
            lines[i + 1] = xstrdup("");
            ll = strlen(lines[i]);
        }
    }
    /* deep39 B-P1-3：Defaults/授权/别名行注释 token
     * 不得求值（注释内 rootpw/ALL/!ALL 不生效）；
     * include 指令行在 include 解析处截注释 */
    for (int i = 0; i < n; i++) {
        char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (strncmp(q, "@include", 8) == 0 ||
            strncmp(q, "#include", 8) == 0)
            continue;
        sudoers_strip_comment(lines[i]);
    }
    for (int i = 0; i < n && !ctx->syntax_bad; i++) {
        char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (!*q || *q == '#') continue;
        /* deep28 B-P2-10：形态判定收紧——DefaultsXYZ 前缀、
         * 别名行无 =、含 = 的垃圾行（左侧无 subject/host
         * 分隔或右侧为空）都判语法坏，授权不计。 */
        if (strncmp(q, "Defaults", 8) == 0) {
            if (q[8] && q[8] != ' ' && q[8] != '\t' && q[8] != ':' &&
                q[8] != '@' && q[8] != '!' && q[8] != '>')
                ctx->syntax_bad = 1;
            continue;
        }
        if (strncmp(q, "@include", 8) == 0 ||
            strncmp(q, "#include", 8) == 0)
            continue;
        if (strncmp(q, "User_Alias", 10) == 0 ||
            strncmp(q, "Runas_Alias", 11) == 0 ||
            strncmp(q, "Host_Alias", 10) == 0 ||
            strncmp(q, "Cmnd_Alias", 10) == 0) {
            if (!sudoers_strchr_unescaped(q, '=')) ctx->syntax_bad = 1;
            continue;
        }
        {
            char *eq = sudoers_strchr_unescaped(q, '=');
            if (!eq || !eq[1]) { ctx->syntax_bad = 1; continue; }
            int lhs_space = 0;
            for (char *p2 = q; p2 < eq; p2++)
                if ((*p2 == ' ' || *p2 == '\t') &&
                    !sudoers_escaped(q, p2)) lhs_space = 1;
            if (!lhs_space) ctx->syntax_bad = 1;
        }
    }
    if (ctx->syntax_bad) { free_lines(lines, n); return; }
    for (int i = 0; i < n; i++) {
        char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (!*q) continue;
        if (strncmp(q, "Defaults", 8) == 0 &&
            (q[8] == ' ' || q[8] == '\t' || q[8] == ':' || q[8] == '@' ||
             q[8] == '!' || q[8] == '>')) {
            sudoers_eval_defaults(ctx, q);
            continue;
        }
        const char *inc = NULL;
        int inc_dir = 0;
        if (strncmp(q, "@includedir", 11) == 0 || strncmp(q, "#includedir", 11) == 0) {
            inc = q + 11; inc_dir = 1;
        } else if (strncmp(q, "@include", 8) == 0 || strncmp(q, "#include", 8) == 0) {
            inc = q + 8;
        }
        if (inc) {
            /* deep39 B-P1-3：include 路径单 token 解析——
             * 行尾注释截断、引号路径去引号；空路径/未闭
             * 引号/多余 token/通配符解析失败 fail-closed */
            while (*inc == ' ' || *inc == '\t') inc++;
            char path[PATH_MAX];
            const char *rest = NULL;
            if (*inc == '"' || *inc == '\'') {
                char quote = *inc++;
                const char *end = strchr(inc, quote);
                if (!end || end == inc) {
                    ctx->syntax_bad = 1;
                    continue;
                }
                snprintf(path, sizeof(path), "%.*s",
                         (int)(end - inc), inc);
                rest = end + 1;
            } else {
                const char *end = inc;
                while (*end && *end != ' ' && *end != '\t') end++;
                if (end == inc) {
                    ctx->syntax_bad = 1;
                    continue;
                }
                snprintf(path, sizeof(path), "%.*s",
                         (int)(end - inc), inc);
                rest = end;
            }
            while (*rest == ' ' || *rest == '\t') rest++;
            if (*rest && *rest != '#') {
                ctx->syntax_bad = 1;
                continue;
            }
            if (strchr(path, '*') || strchr(path, '?') ||
                strchr(path, '[')) {
                ctx->syntax_bad = 1; /* 通配 include 不支持 */
                continue;
            }
            {
                char joined[PATH_MAX];
                const char *use = path;
                if (path[0] != '/' && ctx->cur_dir[0]) {
                    if (snprintf(joined, sizeof(joined), "%s/%s",
                                 ctx->cur_dir, path) >=
                        (int)sizeof(joined)) {
                        ctx->syntax_bad = 1;
                        continue;
                    }
                    use = joined;
                }
                if (inc_dir) sudoers_eval_dir(ctx, use);
                else sudoers_eval_file2(ctx, use, 1);
            }
            continue;
        }
        if (*q == '#') continue;
        int alias_kind = 0; /* 1 user 2 cmnd 3 runas 4 host */
        int alias_kw = 0;
        if (strncmp(q, "User_Alias", 10) == 0 &&
            (q[10] == ' ' || q[10] == '\t')) { alias_kind = 1; alias_kw = 10; }
        else if (strncmp(q, "Cmnd_Alias", 10) == 0 &&
                 (q[10] == ' ' || q[10] == '\t')) { alias_kind = 2; alias_kw = 10; }
        else if (strncmp(q, "Runas_Alias", 11) == 0 &&
                 (q[11] == ' ' || q[11] == '\t')) { alias_kind = 3; alias_kw = 11; }
        else if (strncmp(q, "Host_Alias", 10) == 0 &&
                 (q[10] == ' ' || q[10] == '\t')) { alias_kind = 4; alias_kw = 10; }
        if (alias_kind) {
            /* deep34 B-P2-4：同行多定义以顶层 ':' 分隔，
             * 逐定义登记（末定义胜由查找序保证） */
            char *rest = xstrdup(q + alias_kw);
            char *seg_start = rest;
            for (char *p2 = rest;; p2++) {
                int at_end = *p2 == '\0';
                int at_sep = 0;
                if (*p2 == ':' && p2 > seg_start &&
                    !sudoers_escaped(rest, p2) &&
                    sudoers_strchr_unescaped(seg_start, '=') != NULL &&
                    sudoers_strchr_unescaped(seg_start, '=') < p2) {
                    /* 分隔冒号后须是 NAME = 形态（防 TAG: 误切） */
                    const char *nx = p2 + 1;
                    while (*nx == ' ' || *nx == '\t') nx++;
                    /* 跨类段首别名关键字跳过 */
                    {
                        static const char *const akws[] = {
                            "User_Alias", "Cmnd_Alias",
                            "Runas_Alias", "Host_Alias", NULL
                        };
                        for (int ki = 0; akws[ki]; ki++) {
                            size_t kl = strlen(akws[ki]);
                            if (strncmp(nx, akws[ki], kl) == 0 &&
                                (nx[kl] == ' ' || nx[kl] == '\t')) {
                                nx += kl;
                                while (*nx == ' ' || *nx == '\t')
                                    nx++;
                                break;
                            }
                        }
                    }
                    const char *ns = nx;
                    while (isupper((unsigned char)*nx) ||
                           isdigit((unsigned char)*nx) || *nx == '_')
                        nx++;
                    while (*nx == ' ' || *nx == '\t') nx++;
                    at_sep = nx > ns && *nx == '=' &&
                             !sudoers_escaped(rest, nx);
                }
                if (at_end || at_sep) {
                    char save_c = *p2;
                    *p2 = '\0';
                    /* 跨类多定义：段首可再带别名关键字 */
                    {
                        char *ss = trim(seg_start);
                        struct { const char *kw; int kind; } kws[] = {
                            {"User_Alias", 1}, {"Cmnd_Alias", 2},
                            {"Runas_Alias", 3}, {"Host_Alias", 4},
                        };
                        for (int ki = 0; ki < 4; ki++) {
                            size_t kl = strlen(kws[ki].kw);
                            if (strncmp(ss, kws[ki].kw, kl) == 0 &&
                                (ss[kl] == ' ' || ss[kl] == '\t')) {
                                alias_kind = kws[ki].kind;
                                seg_start = ss + kl;
                                break;
                            }
                        }
                    }
                    char *eq = sudoers_strchr_unescaped(seg_start, '=');
                    if (eq) {
                        *eq = '\0';
                        char *tn = trim(seg_start);
                        char *comma = sudoers_strchr_unescaped(tn, ',');
                        if (comma) *comma = '\0';
                        tn = trim(tn);
                        struct strvec *names =
                            alias_kind == 1 ? &ctx->alias_names :
                            alias_kind == 2 ? &ctx->cmnd_names :
                            alias_kind == 3 ? &ctx->runas_names :
                                              &ctx->host_names;
                        struct strvec *members =
                            alias_kind == 1 ? &ctx->alias_members :
                            alias_kind == 2 ? &ctx->cmnd_members :
                            alias_kind == 3 ? &ctx->runas_members :
                                              &ctx->host_members;
                        if (*tn) {
                            sv_push_dup(names, tn);
                            sv_push_dup(members, trim(eq + 1));
                        }
                    }
                    if (at_end) break;
                    *p2 = save_c;
                    seg_start = p2 + 1;
                }
            }
            free(rest);
            continue;
        }
        /* deep35 B-P1-3：同行多 Host_Spec 段逐段求值
         * （alice h1 = ALL : h2 = NOPASSWD: ALL）。顶层
         * 冒号分隔：冒号后到首个 '=' 之间须形如 hostlist
         * （无括号/冒号、host 字符集），排除 TAG 冒号
         * （NOPASSWD: ALL 后是冒号非 '='）与 runas 括号
         * 内冒号。首段 subjects+host，后续段只换 host，
         * host 与 subject 均命中才求值该段命令，末匹配胜。 */
        {
            char *line = xstrdup(q);
            /* 找段界。deep36 B-P2：段上限 256，超限整行
             * fail-closed（旧 16 段截断后段 !ALL 被吞，
             * 高估可用管理员） */
            int seg_bounds[256];
            int nseg = 1;
            seg_bounds[0] = 0;
            int depth = 0, seen_eq = 0;
            for (int k = 0; line[k]; k++) {
                char ch = line[k];
                if (sudoers_escaped(line, line + k)) continue;
                if (ch == '(') depth++;
                else if (ch == ')' && depth > 0) depth--;
                else if (ch == '=' && depth == 0) seen_eq = 1;
                else if (ch == ':' && depth == 0 && seen_eq &&
                         !(k > 0 && line[k - 1] == ':')) {
                    /* second colon of :: is address, not bound */
                    /* 候选：冒号后 hostlist = 形态 */
                    const char *nx = line + k + 1;
                    const char *eq2 = sudoers_strchr_unescaped((char *)nx, '=');
                    if (!eq2) continue;
                    int ok = eq2 > nx;
                    int any_host = 0;
                    /* deep36 B-P2：IPv6 hostlist 含冒号——
                     * hostlist 含 "::" 或多冒号时冒号作
                     * 地址字符，不作段界/TAG 误判 */
                    int ipv6 = strstr(nx, "::") != NULL &&
                               strstr(nx, "::") < eq2;
                    /* TAG/segment colon is followed by space;
                     * IPv6 colon never is (NOPASSWD: ALL : ::1
                     * must not read as one IPv6 hostlist) */
                    if (ipv6) {
                        for (const char *p3 = nx; p3 < eq2; p3++)
                            if (p3[0] == ':' &&
                                (p3[1] == ' ' || p3[1] == '\t'))
                                ipv6 = 0;
                    }
                    for (const char *p2 = nx; p2 < eq2 && ok; p2++) {
                        unsigned char c2 = (unsigned char)*p2;
                        if ((c2 == ':' && !ipv6) || c2 == '(' ||
                            c2 == ')')
                            ok = 0;
                        else if (isalnum(c2) || c2 == '_' ||
                                 c2 == '.' || c2 == '-' ||
                                 c2 == ',' || c2 == '!' ||
                                 c2 == '%' || c2 == '+' ||
                                 c2 == '@' || c2 == '#' ||
                                 c2 == '*' || c2 == '/')
                            any_host = 1;
                        else if (c2 == ':' && ipv6)
                            ; /* IPv6 address colon */
                        else if (c2 != ' ' && c2 != '\t')
                            ok = 0;
                    }
                    if (ok && any_host) {
                        if (nseg >= 256) {
                            ctx->syntax_bad = 1;
                            break;
                        }
                        seg_bounds[nseg++] = k + 1;
                        line[k] = '\0';
                        seen_eq = 0;
                    }
                }
            }
            int subj_ok = -1; /* 首段定 */
            for (int si = 0; si < nseg; si++) {
                char *seg = line + seg_bounds[si];
                char *eq = sudoers_strchr_unescaped(seg, '=');
                if (!eq) continue;
                char *lhs = xstrndup(seg, (size_t)(eq - seg));
                char *lhs_trim = trim(lhs);
                const char *hostlist;
                if (si == 0) {
                    /* deep36 B-P1：spaced hostlist——旧末空格
                     * 切分把 "alice host1, ALL" 的 ALL 吞进
                     * subject 误判全员授权。sudoers 列表以
                     * 逗号续接：边界是首个「前一 token 不以
                     * 逗号结尾」的 token（subject 列表与
                     * host 列表各自逗号续接，空格后逗号
                     * 独立 token 同理合并判定）。 */
                    char *bound = NULL;
                    {
                        char *p = lhs_trim;
                        int first = 1, prev_comma = 0;
                        while (*p) {
                            while (*p == ' ' || *p == '\t') p++;
                            if (!*p) break;
                            char *ts = p;
                            while (*p && !((*p == ' ' || *p == '\t') &&
                                           !sudoers_escaped(lhs_trim, p)))
                                p++;
                            size_t tl = (size_t)(p - ts);
                            if (!first && !prev_comma &&
                                !(tl == 1 && ts[0] == ',')) {
                                bound = ts;
                                break;
                            }
                            prev_comma = tl > 0 &&
                                ts[tl - 1] == ',' &&
                                !sudoers_escaped(lhs_trim, ts + tl - 1);
                            first = 0;
                        }
                    }
                    if (!bound) { free(lhs); subj_ok = 0; continue; }
                    /* bound 前空白截断 subject 段 */
                    {
                        char *e = bound;
                        while (e > lhs_trim &&
                               (e[-1] == ' ' || e[-1] == '\t')) e--;
                        *e = '\0';
                    }
                    hostlist = bound;
                    subj_ok = 0;
                    char *subjects = xstrdup(lhs_trim);
                    for (char *save = NULL,
                         *m = sudoers_tok_r(subjects, ", \t", &save); m;
                         m = sudoers_tok_r(NULL, ", \t", &save)) {
                        int neg = m[0] == '!';
                        if (sudoers_subject_ok(ctx, neg ? m + 1 : m))
                            subj_ok = !neg;
                    }
                    free(subjects);
                } else {
                    hostlist = lhs_trim;
                }
                if (subj_ok == 1 && sudoers_host_ok(ctx, hostlist))
                    sudoers_eval_cmnds(ctx, eq + 1);
                free(lhs);
            }
            free(line);
        }
    }
    free_lines(lines, n);
}
/* deep28 B-P2-10：visudo -c 真实校验（只读，真实根且
 * visudo 在场时；沙箱夹具不查宿主 sudoers）。结果缓存，
 * grants_full 多次调用不重复跑。返回 1=语法坏。 */
/* 返回 1=visudo 确认语法好，-1=确认坏，0=缺失/沙箱
 * 未确认。deep38 B-P2-8：用已确认绝对路径执行，
 * 不走 PATH 查找（PATH 劫持面）。 */
/* deep39 B-P2：visudo 缓存指纹失效——sudoers/drop-in
 * 任一文件 inode/mtime/size 变化或 visudo 在场变化即
 * 重查（旧口径进程内永久缓存，fix 中途改 sudoers 后
 * 仍用旧结论）。 */
/* deep41 B-P2: fingerprint = content hash + stat
 * (ino/mtime-nsec/ctime-nsec/size/mode) of sudoers and
 * every @include/@includedir target, recursively
 * (nested includes in drop-ins, includedir expanded
 * per file), depth-limited with cycle guard. Missing/
 * unreadable files hash as distinct state. */
static uint64_t fp_mix(uint64_t h, uint64_t v)
{ return h * 33 + v; }
static uint64_t fp_mix_str(uint64_t h, const char *s)
{
    for (; s && *s; s++) h = h * 33 + (unsigned char)*s;
    return h * 33 + 0xffULL;
}
static uint64_t sudoers_fp_file(const char *abs, int depth,
                                     char **visited, int *nvis,
                                     int maxvis)
{
    uint64_t h = fp_mix_str(5381, abs);
    for (int i = 0; i < *nvis; i++)
        if (strcmp(visited[i], abs) == 0)
            return fp_mix(h, 0xc7c1eULL); /* cycle */
    if (*nvis < maxvis) visited[(*nvis)++] = xstrdup(abs);
    struct stat st;
    if (stat(RP(abs), &st) != 0) return fp_mix(h, 0x9e37ULL);
    h = fp_mix(h, (uint64_t)st.st_ino);
    h = fp_mix(h, (uint64_t)st.st_mtime);
    h = fp_mix(h, (uint64_t)st.st_ctime);
    h = fp_mix(h, (uint64_t)st.st_size);
    h = fp_mix(h, (uint64_t)st.st_mode);
#ifndef _WIN32
    h = fp_mix(h, (uint64_t)st.st_mtim.tv_nsec);
    h = fp_mix(h, (uint64_t)st.st_ctim.tv_nsec);
#endif
    char *c = NULL;
    if (eng_read(RP(abs), &c, NULL) != 0 || !c) {
        free(c);
        return fp_mix(h, 0x51abULL);
    }
    h = fp_mix_str(h, c);
    if (depth < 8) {
        int nl = 0;
        char **lines = split_lines(c, &nl);
        for (int i = 0; i < nl; i++) {
            char *q = trim(lines[i]);
            const char *inc = NULL;
            int is_dir = 0;
            if (strncmp(q, "@includedir ", 12) == 0) {
                inc = q + 12; is_dir = 1;
            } else if (strncmp(q, "#includedir ", 12) == 0) {
                inc = q + 12; is_dir = 1;
            } else if (strncmp(q, "@include ", 9) == 0) {
                inc = q + 9;
            } else if (strncmp(q, "#include ", 9) == 0) {
                inc = q + 9;
            }
            if (!inc) continue;
            char incbuf[CCS_LINUX_PATH_BUF];
            if (!sudoers_include_target(inc, incbuf,
                                        sizeof(incbuf)))
                continue;
            char ipath[CCS_LINUX_PATH_BUF];
            if (incbuf[0] == '/')
                snprintf(ipath, sizeof(ipath), "%s", incbuf);
            else {
                char dir[CCS_LINUX_PATH_BUF];
                snprintf(dir, sizeof(dir), "%s", abs);
                char *slash = strrchr(dir, '/');
                if (slash) *slash = '\0';
                snprintf(ipath, sizeof(ipath), "%.500s/%.500s",
                         dir, incbuf);
            }
            if (!is_dir) {
                h ^= sudoers_fp_file(ipath, depth + 1,
                                     visited, nvis, maxvis);
            } else {
                char **names = NULL;
                size_t nn = 0;
                if (eng_listdir(RP(ipath), &names, &nn) == 0) {
                    for (size_t k = 0; k < nn; k++) {
                        char child[CCS_LINUX_PATH_BUF];
                        snprintf(child, sizeof(child),
                                 "%.3800s/%.200s", ipath, names[k]);
                        h ^= sudoers_fp_file(
                            child, depth + 1, visited, nvis,
                            maxvis);
                    }
                    eng_listdir_free(names, nn);
                } else h = fp_mix(h, 0xd12ULL);
            }
        }
        free_lines(lines, nl);
    }
    free(c);
    return h;
}
static uint64_t sudoers_fingerprint(void)
{
    uint64_t h = 5381;
    const char *root = ccs_audit_root();
    if (root) h = fp_mix_str(h, root);
    char *visited[256];
    int nvis = 0;
    h ^= sudoers_fp_file("/etc/sudoers", 0, visited, &nvis,
                         256);
    /* sudoers.d even when no includedir line names it
     * (visudo -c still parses via include in practice;
     * fingerprint conservatively covers it) */
    {
        char **names = NULL;
        size_t nn = 0;
        if (eng_listdir(RP("/etc/sudoers.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                char path[PATH_MAX];
                snprintf(path, sizeof(path),
                         "/etc/sudoers.d/%s", names[i]);
                h ^= sudoers_fp_file(path, 1, visited, &nvis,
                                     256);
            }
            eng_listdir_free(names, nn);
        }
    }
    for (int i = 0; i < nvis; i++) free(visited[i]);
    return h;
}
static int sudoers_visudo_state(void)
{
    static int cached = -2;
    static uint64_t cached_fp = 0;
    uint64_t fp = sudoers_fingerprint();
    if (cached != -2 && fp == cached_fp) return cached;
    cached_fp = fp;
    cached = 0;
    const char *root = ccs_audit_root();
    if (root && *root) return cached;
    const char *visudo = NULL;
    if (eng_is_executable_file("/usr/sbin/visudo"))
        visudo = "/usr/sbin/visudo";
    else if (eng_is_executable_file("/usr/bin/visudo"))
        visudo = "/usr/bin/visudo";
    if (!visudo) return cached;
    const char *av[] = { visudo, "-c", "-f", "/etc/sudoers", NULL };
    EngResult r = eng_shell_argv(av);
    cached = r.rc != 0 ? -1 : 1;
    eng_result_free(&r);
    /* visudo 执行期间文件再变则下次指纹不同重查 */
    cached_fp = sudoers_fingerprint();
    return cached;
}
static int sudoers_visudo_bad(void)
{
    return sudoers_visudo_state() < 0;
}
static int sudoers_grants_full_np(const char *user, long uid,
                               char **groups, int n_groups,
                               long *gids, int n_gids,
                               int in_admin_group, int root_pw_usable,
                               char **exclude_files, int n_exclude_files,
                               int *nopasswd_out)
{
    if (nopasswd_out) *nopasswd_out = 0;
    struct sudoers_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.user = user;
    ctx.uid = uid;
    ctx.groups = groups;
    ctx.n_groups = n_groups;
    ctx.gids = gids;
    ctx.n_gids = n_gids;
    ctx.in_admin_group = in_admin_group;
    ctx.root_pw_usable = root_pw_usable;
    ctx.exclude_files = exclude_files;
    ctx.n_exclude_files = n_exclude_files;
    int have = eng_is_regular_file(RP("/etc/sudoers"));
    /* P0-2：drop-in 只在 includedir 实际位置展开，不无条件重读
     * sudoers.d（无 includedir 时 sudo 根本不读 drop-in）。 */
    if (have) sudoers_eval_file(&ctx, "/etc/sudoers");
    int grant = ctx.grant;
    int grant_np = ctx.grant_nopasswd || ctx.noauth;
    int rootpw = ctx.rootpw;
    int dropin_suspicious = ctx.dropin_suspicious;
    sv_free(&ctx.alias_names);
    sv_free(&ctx.alias_members);
    sv_free(&ctx.cmnd_names);
    sv_free(&ctx.cmnd_members);
    sv_free(&ctx.runas_names);
    sv_free(&ctx.runas_members);
    sv_free(&ctx.host_names);
    sv_free(&ctx.host_members);
    if (!have) {
        /* 无 sudoers：sudo 二进制在场则无授权；两者皆缺的最小
         * 夹具/无 sudo 系统回落管理员组判定。 */
        if (eng_is_regular_file(RP("/usr/bin/sudo")) ||
            eng_is_regular_file(RP("/bin/sudo")))
            return 0;
        return in_admin_group;
    }
    if (ctx.syntax_bad) return 0; /* deep27 B-P1-6 */
    if (sudoers_visudo_bad()) return 0; /* deep28 B-P2-10 */
    /* deep38 B-P2-8：drop-in 语法可疑且 visudo 未确认
     * 好（缺失/沙箱）fail-closed */
    if (dropin_suspicious && sudoers_visudo_state() != 1)
        return 0;
    if (ctx.parser_truncated) return 0; /* deep47 B-P1-1 */
    /* deep37 B-P1-2：sudoers 在场也查 sudo 二进制——
     * 真实根下候选路径须存在常规文件、root 属主、
     * setuid、可执行，任一通过即可；二进制缺失/非
     * setuid 时授权不可执行，不得计可用管理员（锁死
     * 方向）。沙箱夹具（audit root 非空）跳过，夹具
     * 无真 sudo。UID0 直登路径不查（不经 sudo）。 */
    {
        const char *root = ccs_audit_root();
        if (!root || !*root) {
            static const char *const sudo_bins[] = {
                "/usr/bin/sudo", "/bin/sudo",
                "/usr/local/bin/sudo", NULL
            };
            int bin_ok = 0;
            for (int i = 0; sudo_bins[i] && !bin_ok; i++) {
                struct stat bst;
                if (stat(sudo_bins[i], &bst) == 0 &&
                    S_ISREG(bst.st_mode) && bst.st_uid == 0 &&
                    (bst.st_mode & S_ISUID) &&
                    mode_exec_for(&bst, uid, gids, n_gids) &&
                    path_searchable_for(sudo_bins[i], uid,
                                        gids, n_gids))
                    bin_ok = 1;
            }
            if (!bin_ok) return 0;
        }
    }
    /* deep45 B-P1-1: Defaults after grant line still
     * changes implicit runas target */
    if (grant && ctx.runas_default_nonroot &&
        !ctx.grant_explicit_root)
        grant = 0;
    /* deep45 B-P2-1: NOPASSWD/noauth means no password
     * prompt at all; rootpw only gates prompted auth */
    if (grant && !grant_np && rootpw && !root_pw_usable)
        return 0;
    if (nopasswd_out) *nopasswd_out = grant && grant_np;
    return grant;
}

/* faillock 生效配置（common-auth preauth 行 > faillock.conf >
 * 默认 deny=3/unlock=600/dir=/var/run/faillock）。 */
struct faillock_eff {
    long deny, unlock, root_unlock, fail_interval;
    int even_deny_root;
    char dirs[8][256];  /* deep34 B-P2-3：全部 dir= 都查 */
    int ndirs;
    int dir_explicit;
    char admin_groups[8][128]; /* deep35 B-P2-2：admin_group 豁免 */
    int n_admin_groups;
    int admin_exempt_broken; /* deep36 B-P1：跨栈不全局豁免 */
    int table_overflow; /* deep46 B-P2-2: fixed-table
                           overflow = unproven, fail-closed */
};
static void faillock_add_admin_group(struct faillock_eff *fe,
                                     const char *grp)
{
    if (!grp || !*grp) return;
    for (int i = 0; i < fe->n_admin_groups; i++)
        if (strcmp(fe->admin_groups[i], grp) == 0) return;
    if (strlen(grp) >= 128) fe->table_overflow = 1;
    if (fe->n_admin_groups < 8)
        snprintf(fe->admin_groups[fe->n_admin_groups++], 128,
                 "%.127s", grp);
    else fe->table_overflow = 1;
}
static void faillock_add_dir(struct faillock_eff *fe, const char *dir)
{
    if (!dir || !*dir) return;
    for (int i = 0; i < fe->ndirs; i++)
        if (strcmp(fe->dirs[i], dir) == 0) return;
    if (strlen(dir) >= 256) fe->table_overflow = 1;
    if (fe->ndirs < 8)
        snprintf(fe->dirs[fe->ndirs++], 256, "%s", dir);
    else fe->table_overflow = 1;
    fe->dir_explicit = 1;
}
struct faillock_collect {
    long line_deny, line_unlock, line_root_unlock, line_interval;
    int line_deny_zero, line_even;
    int lines_no_conf, lines_with_conf, line_admin;
    char confs[8][256];
    int nconfs;
    int overflow; /* deep46 B-P2-2 */
};
static void faillock_scan_file(const char *path, struct faillock_eff *fe,
                               struct faillock_collect *col, int depth,
                               char **visited, int n_visited)
{
    /* deep48 B-P2: depth/visited overflow is unproven,
     * fail-closed (never silently skip a stack) */
    if (depth > 8) { fe->table_overflow = 1; return; }
    if (n_visited >= 15) { fe->table_overflow = 1; return; }
    for (int i = 0; i < n_visited; i++)
        if (strcmp(visited[i], path) == 0) return;
    char *auth = NULL;
    if (eng_read(RP(path), &auth, NULL) != 0 || !auth) {
        free(auth);
        return;
    }
    char *nvisited[16];
    for (int i = 0; i < n_visited && i < 15; i++)
        nvisited[i] = visited[i];
    nvisited[n_visited] = (char *)path;
    int n = 0;
    char **lines = ccs_pam_logical_lines(auth, &n);
    for (int i = 0; i < n; i++) {
        /* include/substack/@include 递归（DM 专属栈不漏） */
        char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        const char *inc = NULL;
        char incbuf[512] = "";
        if (strncmp(q, "@include", 8) == 0 &&
            (q[8] == ' ' || q[8] == '\t')) {
            /* deep49 B-P1-1: over-long include token
             * must not truncate into a wrong file */
            const char *tp = q + 8;
            while (*tp == ' ' || *tp == '\t') tp++;
            size_t tl = strcspn(tp, " \t");
            if (tl >= sizeof(incbuf))
                fe->table_overflow = 1;
            else if (sscanf(q + 8, "%511s", incbuf) == 1)
                inc = incbuf;
        }
        struct pam_line pl;
        int parsed = pam_parse_line(lines[i], &pl);
        /* deep48 B-P2: truncated faillock/include line
         * cannot be modelled - fail-closed */
        if (parsed && pl.truncated &&
            (strstr(lines[i], "faillock") ||
             strstr(lines[i], "include") ||
             strstr(lines[i], "substack")))
            fe->table_overflow = 1;
        if (!inc && parsed &&
            (strcmp(pl.control, "include") == 0 ||
             strcmp(pl.control, "substack") == 0)) {
            snprintf(incbuf, sizeof(incbuf), "%s", pl.module);
            inc = incbuf;
        }
        if (inc) {
            char tpath[CCS_LINUX_PATH_BUF];
            if (inc[0] == '/')
                snprintf(tpath, sizeof(tpath), "%s", inc);
            else
                snprintf(tpath, sizeof(tpath), "/etc/pam.d/%s", inc);
            faillock_scan_file(tpath, fe, col, depth + 1,
                               nvisited, n_visited + 1);
            continue;
        }
        if (!parsed) continue;
        if (strcmp(pl.type, "auth") != 0 &&
            strcmp(pl.type, "account") != 0)
            continue;
        if (!pam_module_is(&pl, "pam_faillock.so")) continue;
        long v;
        /* deep34 B-P2-3：deny 取全部 faillock 行最小正数
         * （authfail 行 deny 是锁定阈值，preauth 未写时
         * 保守按 authfail 阈值判定，不高估可用性）。 */
        int locking_line = 1;
        if (locking_line && pam_arg_long(&pl, "deny", &v)) {
            if (v > 0 && (col->line_deny < 0 || v < col->line_deny))
                col->line_deny = v;
            else if (v == 0)
                col->line_deny_zero = 1;
        }
        /* deep44 B-P2-2: unlock takes max (0 = never,
         * i.e. infinity) - min overestimates usability */
        if (locking_line &&
            pam_arg_long(&pl, "unlock_time", &v) && v >= 0) {
            if (col->line_unlock < 0 || col->line_unlock == 0)
                { if (col->line_unlock < 0) col->line_unlock = v; }
            else if (v == 0 || v > col->line_unlock)
                col->line_unlock = v;
        }
        if (locking_line &&
            pam_arg_long(&pl, "root_unlock_time", &v) && v >= 0) {
            if (col->line_root_unlock < 0)
                col->line_root_unlock = v;
            else if (col->line_root_unlock != 0 &&
                     (v == 0 || v > col->line_root_unlock))
                col->line_root_unlock = v;
        }
        if (locking_line &&
            pam_arg_long(&pl, "fail_interval", &v) && v > 0 &&
            v > col->line_interval)
            col->line_interval = v;
        {
            /* deep46 B-P2-2: overlong dir=/conf= rejected
             * (overflow flag), never truncated-used */
            char big[1024] = "";
            pam_arg_value(&pl, "dir", big, sizeof(big));
            if (strlen(big) >= 256) fe->table_overflow = 1;
            else faillock_add_dir(fe, big);
        }
        {
            char cbuf[1024] = "";
            pam_arg_value(&pl, "conf", cbuf, sizeof(cbuf));
            if (strlen(cbuf) >= 240) col->overflow = 1;
            if (cbuf[0]) col->lines_with_conf++;
            else col->lines_no_conf++;
            if (cbuf[0] && strlen(cbuf) < 240) {
                char full[256];
                if (cbuf[0] == '/')
                    strcpy(full, cbuf);
                else {
                    strcpy(full, "/etc/security/");
                    strcat(full, cbuf);
                }
                int dup = 0;
                for (int k = 0; k < col->nconfs; k++)
                    if (strcmp(col->confs[k], full) == 0) dup = 1;
                if (!dup && col->nconfs < 8)
                    snprintf(col->confs[col->nconfs++], 256, "%s", full);
                else if (!dup) col->overflow = 1;
            }
        }
        {
            /* deep36 B-P1：行级 admin_group 只豁免该栈，
             * 不得跨栈全局豁免（sudo 栈 admin_group 不
             * 证明 login 栈也豁免）。只记录，不入全局
             * 豁免集；全局豁免只认 faillock.conf。 */
            char gbuf[128] = "";
            pam_arg_value(&pl, "admin_group", gbuf, sizeof(gbuf));
            if (gbuf[0]) col->line_admin = 1;
        }
        if (pam_arg_token(&pl, "even_deny_root")) col->line_even = 1;
        {
            char ebuf[32] = "";
            if (pam_arg_value(&pl, "even_deny_root", ebuf,
                              sizeof(ebuf)) &&
                strcmp(ebuf, "0") != 0 &&
                strcasecmp(ebuf, "false") != 0 &&
                strcasecmp(ebuf, "no") != 0)
                col->line_even = 1;
        }
    }
    ccs_pam_free_lines(lines, n);
    free(auth);
}
static void faillock_eff_config(struct faillock_eff *fe)
{
    memset(fe, 0, sizeof(*fe));
    fe->deny = 3;
    fe->unlock = 600;
    fe->root_unlock = -1;
    fe->fail_interval = 900;
    struct faillock_collect col;
    memset(&col, 0, sizeof(col));
    col.line_deny = col.line_unlock = col.line_root_unlock = -1;
    /* 实际登录/DM/sudo/su 路径文件 + include 递归 */
    static const char *const auth_files[] = {
        "/etc/pam.d/common-auth", "/etc/pam.d/common-account",
        "/etc/pam.d/system-auth", "/etc/pam.d/login",
        "/etc/pam.d/lightdm", "/etc/pam.d/gdm", "/etc/pam.d/gdm3",
        "/etc/pam.d/sddm", "/etc/pam.d/sudo", "/etc/pam.d/su",
        "/etc/pam.d/lightdm-autologin", "/etc/pam.d/gdm-autologin",
        "/etc/pam.d/sddm-autologin", "/etc/pam.d/other",
        /* deep45 B-P2-5 */
        "/etc/pam.d/sshd", "/etc/pam.d/sudo-i", "/etc/pam.d/su-l",
        "/etc/pam.d/runuser", "/etc/pam.d/polkit-1",
        "/etc/pam.d/gdm-password", NULL
    };
    for (int f = 0; auth_files[f]; f++)
        faillock_scan_file(auth_files[f], fe, &col, 0, NULL, 0);
    if (col.overflow) fe->table_overflow = 1;
    /* 默认 conf + 全部 conf= 自定义文件，严格合并 */
    long conf_deny = -1, conf_unlock = -1, conf_root_unlock = -1;
    int conf_deny_zero = 0;
    char all_confs[9][256];
    int nall = 0;
    snprintf(all_confs[nall++], 256, "/etc/security/faillock.conf");
    for (int i = 0; i < col.nconfs; i++)
        snprintf(all_confs[nall++], 256, "%s", col.confs[i]);
    for (int ci = 0; ci < nall; ci++) {
        char *fc = NULL;
        int conf_declared_admin = 0;
        if (eng_read(RP(all_confs[ci]), &fc, NULL) != 0 || !fc) {
            free(fc);
            /* deep36 B-P1：默认 conf 缺失且有无 conf= 的
             * faillock 行时，那些栈无 admin_group 豁免 */
            if (ci == 0 && col.lines_no_conf > 0)
                fe->admin_exempt_broken = 1;
            if (ci > 0) fe->admin_exempt_broken = 1;
            continue;
        }
        int n = 0;
        char **lines = split_lines(fc, &n);
        for (int i = 0; i < n; i++) {
            char *q = trim(lines[i]);
            if (!*q || *q == '#') continue;
            char key[64], val[256];
            const char *e = q;
            while (*e && *e != ' ' && *e != '\t' && *e != '=') e++;
            if (e == q || (size_t)(e - q) >= sizeof(key)) continue;
            memcpy(key, q, (size_t)(e - q));
            key[e - q] = '\0';
            while (*e == ' ' || *e == '\t' || *e == '=') e++;
            /* deep45 B-P2-5: trailing comment */
            {
                char *hash = strstr(e, " #");
                if (hash) *hash = '\0';
                hash = strstr(e, "\t#");
                if (hash) *hash = '\0';
            }
            long v;
            if (strcmp(key, "deny") == 0 && parse_long_strict(e, &v)) {
                if (v > 0 && (conf_deny < 0 || v < conf_deny))
                    conf_deny = v;
                else if (v == 0)
                    conf_deny_zero = 1;
            } else if (strcmp(key, "unlock_time") == 0 &&
                       parse_long_strict(e, &v) && v >= 0) {
                if (conf_unlock < 0) conf_unlock = v;
                else if (conf_unlock != 0 &&
                         (v == 0 || v > conf_unlock))
                    conf_unlock = v;
            } else if (strcmp(key, "root_unlock_time") == 0 &&
                       parse_long_strict(e, &v) && v >= 0) {
                if (conf_root_unlock < 0) conf_root_unlock = v;
                else if (conf_root_unlock != 0 &&
                         (v == 0 || v > conf_root_unlock))
                    conf_root_unlock = v;
            }
            else if (strcmp(key, "fail_interval") == 0 &&
                     parse_long_strict(e, &v) && v > 0 &&
                     v > fe->fail_interval)
                fe->fail_interval = v;
            else if (strcmp(key, "dir") == 0 &&
                     sscanf(e, "%255s", val) == 1) {
                /* deep45 B-P1-7: truncated dir fail-closed */
                if (strlen(e) > strlen(val) &&
                    e[strlen(val)] != ' ' &&
                    e[strlen(val)] != '\t')
                    fe->admin_exempt_broken = 1;
                faillock_add_dir(fe, val);
            } else if (strcmp(key, "admin_group") == 0 &&
                     sscanf(e, "%255s", val) == 1) {
                if (strlen(val) >= 128)
                    fe->admin_exempt_broken = 1;
                else {
                    faillock_add_admin_group(fe, val);
                    conf_declared_admin = 1;
                }
            }
            else if (strcmp(key, "even_deny_root") == 0) {
                /* 带值形态按值判定（=0/false/no 不启用） */
                if (!*e || (strcmp(e, "0") != 0 &&
                            strcasecmp(e, "false") != 0 &&
                            strcasecmp(e, "no") != 0))
                    fe->even_deny_root = 1;
            }
        }
        free_lines(lines, n);
        free(fc);
        /* deep36 B-P1：任一实际被引用的 conf 未声明
         * admin_group，该 conf 的栈不豁免，破全局豁免；
         * 默认 conf 只在有无 conf= 行时才相关 */
        if (!conf_declared_admin &&
            (ci > 0 || col.lines_no_conf > 0))
            fe->admin_exempt_broken = 1;
    }
    if (conf_unlock >= 0) fe->unlock = conf_unlock;
    if (conf_root_unlock >= 0) fe->root_unlock = conf_root_unlock;
    /* deep35 B-P1-4：deny=0 不跨栈/跨来源全局清零。保守
     * 口径正数优先：行正数（最小）> conf 正数 > 任一 zero
     * > 默认 3。某栈 deny=0 只在无任何正数来源时禁用，
     * 不得掩盖其他栈的锁定阈值（高估可用性方向）。 */
    if (col.line_deny > 0) fe->deny = col.line_deny;
    else if (conf_deny > 0) fe->deny = conf_deny;
    else if (col.line_deny_zero || conf_deny_zero) fe->deny = 0;
    if (col.line_unlock >= 0) {
        if (fe->unlock == 0 || col.line_unlock == 0)
            fe->unlock = 0;
        else if (col.line_unlock > fe->unlock)
            fe->unlock = col.line_unlock;
    }
    if (col.line_root_unlock >= 0) {
        if (fe->root_unlock < 0)
            fe->root_unlock = col.line_root_unlock;
        else if (fe->root_unlock != 0 &&
                 (col.line_root_unlock == 0 ||
                  col.line_root_unlock > fe->root_unlock))
            fe->root_unlock = col.line_root_unlock;
    }
    if (col.line_interval > fe->fail_interval)
        fe->fail_interval = col.line_interval;
    if (col.line_even) fe->even_deny_root = 1;
    /* deep44 B-P1-2: root_unlock_time implies
     * even_deny_root (faillock.conf(5)) */
    if (fe->root_unlock >= 0) fe->even_deny_root = 1;
    /* deep37 B-P2：无 pam_faillock 行时 tally 文件 alone
     * 不锁（faillock.conf 单独存在不生效，模块未挂载
     * 不查 tally）——旧口径默认 deny=3 把残留 tally
     * 误判锁定，低估可用管理员。 */
    if (col.lines_no_conf + col.lines_with_conf == 0 &&
        !fe->table_overflow)
        fe->deny = 0;
    if (fe->ndirs == 0) {
        snprintf(fe->dirs[0], 256, "/var/run/faillock");
        fe->ndirs = 1;
    }
}
/* tally 判定：deny<=0 禁用不锁；root 未 even_deny_root
 * 不锁；unlock=0 永不自动解；年龄 >= unlock 已解。记录数
 * 按 tally 记录大小估算（72B），大小不合格式保守锁定。
 * 残余：不逐条解析记录时间戳（格式无公开稳定布局保证），
 * fail_interval 只作配置面收集，判定仍保守。 */
static int faillock_locked(const char *user, int is_root_uid,
                           char **groups, int n_groups)
{
    struct faillock_eff fe;
    faillock_eff_config(&fe);
    /* deep49 B-P1-1: overflow first - a truncated
     * include chain may hide the pam_faillock line
     * (deny counted 0) and even_deny_root is unknown,
     * so root is unproven too */
    if (fe.table_overflow) return 1;
    if (fe.deny <= 0) return 0;
    /* deep35 B-P2-2：admin_group 豁免——保守口径须同时属于
     * 全部收集到的 admin_group 才不锁（任一栈的豁免组
     * 不证明其他栈也豁免）。 */
    int admin_member = 0;
    if (fe.n_admin_groups > 0 && !fe.admin_exempt_broken &&
        groups) {
        int all = 1;
        for (int i = 0; i < fe.n_admin_groups && all; i++) {
            int member = 0;
            for (int g = 0; g < n_groups; g++)
                if (strcmp(groups[g], fe.admin_groups[i]) == 0)
                    member = 1;
            if (!member) all = 0;
        }
        admin_member = all;
    }
    /* deep44 B-P1-2: admin_group exemption does not apply
     * under even_deny_root - members are treated as root
     * (root_unlock_time applies, lockable). */
    if (admin_member && !fe.even_deny_root) return 0;
    if (is_root_uid && !fe.even_deny_root) return 0;
    long unlock = fe.unlock;
    if ((is_root_uid || (admin_member && fe.even_deny_root)) &&
        fe.root_unlock >= 0)
        unlock = fe.root_unlock;
    for (int i = 0; i < fe.ndirs + 1; i++) {
        const char *dir = i < fe.ndirs ? fe.dirs[i] :
                          (!fe.dir_explicit ? "/run/faillock" : NULL);
        if (!dir) break;
        char *p = str_fmt("%s/%s", dir, user);
        char *rp = rp_alloc(p);
        struct stat st;
        int locked = 0;
        if (stat(rp, &st) == 0 && st.st_size > 0) {
            long age = (long)time(NULL) - (long)st.st_mtime;
            /* run #35 linux FAIL：tally mtime 在未来（runner 时钟
             * 回拨/文件系统时间戳超前）时 age<0，旧口径判未锁，
             * 高估可用管理员（防锁死守卫 fail-open）。未来 mtime
             * 按新鲜处理（仍在 unlock 窗口内），fail-closed。 */
            int fresh = unlock == 0 || age < unlock;
            if (fresh) {
                if (st.st_size % 72 == 0)
                    locked = st.st_size / 72 >= fe.deny;
                else
                    locked = 1;
            }
        }
        free(rp); free(p);
        if (locked) return 1;
    }
    return 0;
}
/* deep44 B-P1-2: semantic even_deny_root presence -
 * non-comment line naming even_deny_root or
 * root_unlock_time (implies even). Comment mentions
 * do not count. */
static int faillock_text_even(const char *content)
{
    if (!content) return 0;
    int n = 0, hit = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n && !hit; i++) {
        char *q = trim(lines[i]);
        if (!*q || *q == '#') continue;
        /* strip trailing comment */
        char *hash = strchr(q, '#');
        if (hash) *hash = '\0';
        if (strstr(q, "even_deny_root") ||
            strstr(q, "root_unlock_time"))
            hit = 1;
    }
    free_lines(lines, n);
    return hit;
}
/* pam_access 建模（P0-2）：首条匹配胜；主体 user/ALL/(group)/
 * @group，EXCEPT 取反；origin 只认 ALL/LOCAL（本地登录面），
 * 其他 origin 规则不匹配本地路径。无法解析的行保守跳过。 */
static int pam_access_subject_match(const char *field, const char *user,
                                    char **groups, int n_groups)
{
    /* field 形如 "ALL EXCEPT root" / "(wheel) EXCEPT alice" */
    char *copy = xstrdup(field);
    int result = 0, except_mode = 0, seen_except = 0;
    for (char *save = NULL, *tok = strtok_r(copy, " \t,", &save); tok;
         tok = strtok_r(NULL, " \t,", &save)) {
        if (strcmp(tok, "EXCEPT") == 0) {
            except_mode = 1;
            seen_except = 1;
            continue;
        }
        int m = 0;
        size_t tl = strlen(tok);
        if (strcmp(tok, "ALL") == 0) m = 1;
        else if (strcmp(tok, user) == 0) m = 1;
        else if (tl > 2 && tok[0] == '(' && tok[tl - 1] == ')') {
            tok[tl - 1] = '\0';
            for (int i = 0; i < n_groups; i++)
                if (strcmp(groups[i], tok + 1) == 0) m = 1;
        } else if (tok[0] == '@') {
            for (int i = 0; i < n_groups; i++)
                if (strcmp(groups[i], tok + 1) == 0) m = 1;
        }
        if (!except_mode) {
            if (m) result = 1;
        } else if (m) {
            result = 0;
        }
    }
    free(copy);
    (void)seen_except;
    return result;
}
/* deep34 B-P1-2：origin 按路径区分（tty/dm/sudo），file=
 * 自定义规则文件按该文件求值；只在实际 PAM 栈含
 * pam_access 时由 pam_module_success_result 调用，
 * 不再无条件套用默认 access.conf。 */
enum pam_origin { PAM_ORIGIN_TTY, PAM_ORIGIN_DM, PAM_ORIGIN_SUDO };
static int pam_access_denied_file(const char *user, char **groups,
                                  int n_groups, const char *file,
                                  int origin)
{
    char *c = NULL;
    if (eng_read(RP(file), &c, NULL) != 0 || !c) {
        free(c);
        return 0;
    }
    int denied = 0, decided = 0, n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n && !decided; i++) {
        char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (!*q || *q == '#') continue;
        char *copy = xstrdup(q);
        char *f[3];
        if (ccs_split_colon(copy, f, 3) == 3) {
            char *perm = trim(f[0]);
            char *users = trim(f[1]);
            char *origins = trim(f[2]);
            /* deep33 B-P2-7：origin EXCEPT 解析——
             * "ALL EXCEPT LOCAL" 不匹配本地（旧口径 EXCEPT
             * 前 ALL 即判本地拒绝，保守假锁死）。 */
            int origin_local = 0, origin_except = 0;
            char *ocopy = xstrdup(origins);
            for (char *save = NULL, *tok = strtok_r(ocopy, " \t,", &save);
                 tok; tok = strtok_r(NULL, " \t,", &save)) {
                if (strcmp(tok, "EXCEPT") == 0) {
                    origin_except = 1;
                    continue;
                }
                int m = strcmp(tok, "ALL") == 0 ||
                        strcmp(tok, "LOCAL") == 0 ||
                        (origin != PAM_ORIGIN_DM &&
                         strncmp(tok, "tty", 3) == 0) ||
                        (origin == PAM_ORIGIN_DM &&
                         (tok[0] == ':' ||
                          strstr(tok, "display") != NULL));
                if (m) {
                    if (origin_except) origin_local = 0;
                    else origin_local = 1;
                }
            }
            free(ocopy);
            if (origin_local &&
                pam_access_subject_match(users, user, groups, n_groups)) {
                decided = 1;
                denied = perm[0] == '-';
            }
        }
        free(copy);
    }
    free_lines(lines, n);
    free(c);
    return denied;
}

struct group_all {
    char **names;
    long *gids;
    char ***members; /* 每组成员名数组（NULL 结尾） */
    int n;
};
static void group_all_load(struct group_all *ga)
{
    memset(ga, 0, sizeof(*ga));
    char *content = NULL;
    if (eng_read(RP("/etc/group"), &content, NULL) != 0) return;
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        char *copy = xstrdup(lines[i]);
        char *f[4];
        if (ccs_split_colon(copy, f, 4) != 4 || !f[0][0]) {
            free(copy);
            continue;
        }
        long gid;
        if (!parse_long_strict(f[2], &gid)) { free(copy); continue; }
        ga->names = xrealloc(ga->names, (size_t)(ga->n + 1) * sizeof(char *));
        ga->gids = xrealloc(ga->gids, (size_t)(ga->n + 1) * sizeof(long));
        ga->members = xrealloc(ga->members,
                               (size_t)(ga->n + 1) * sizeof(char **));
        ga->names[ga->n] = xstrdup(f[0]);
        ga->gids[ga->n] = gid;
        struct strvec mem = {0};
        char *msave = NULL;
        for (char *m = strtok_r(f[3], ",", &msave); m;
             m = strtok_r(NULL, ",", &msave))
            if (*m) sv_push_dup(&mem, m);
        sv_push(&mem, NULL);
        ga->members[ga->n] = mem.v;
        ga->n++;
        free(copy);
    }
    free_lines(lines, n);
    free(content);
}
static void group_all_free(struct group_all *ga)
{
    for (int i = 0; i < ga->n; i++) {
        free(ga->names[i]);
        for (int j = 0; ga->members[i][j]; j++) free(ga->members[i][j]);
        free(ga->members[i]);
    }
    free(ga->names);
    free(ga->gids);
    free(ga->members);
    memset(ga, 0, sizeof(*ga));
}
/* 用户组面：主组 + 附加组（名与 gid 并行数组，调用方释放）。 */
static void user_group_face(const struct group_all *ga, const char *user,
                            long primary_gid,
                            char ***names_out, long **gids_out, int *n_out)
{
    struct strvec names = {0};
    long *gids = NULL;
    int n = 0;
    for (int i = 0; i < ga->n; i++) {
        int member = ga->gids[i] == primary_gid;
        if (!member)
            for (int j = 0; ga->members[i][j]; j++)
                if (strcmp(ga->members[i][j], user) == 0) member = 1;
        if (!member) continue;
        sv_push_dup(&names, ga->names[i]);
        gids = xrealloc(gids, (size_t)(n + 1) * sizeof(long));
        gids[n++] = ga->gids[i];
    }
    *names_out = names.v;
    *gids_out = gids;
    *n_out = n;
}
static long *user_all_gids(const char *user, long primary_gid,
                           int *n_out)
{
    struct group_all ga;
    group_all_load(&ga);
    char **names = NULL;
    long *gids = NULL;
    int n = 0;
    user_group_face(&ga, user ? user : "", primary_gid,
                    &names, &gids, &n);
    for (int i = 0; i < n; i++) free(names[i]);
    free(names);
    group_all_free(&ga);
    if (n == 0) {
        gids = xmalloc(sizeof(long));
        gids[0] = primary_gid;
        n = 1;
    }
    *n_out = n;
    return gids;
}
/* deep26 A-P0-5：口令可用性纯判定。过期口令（lastchg+maxage<=today，
 * 未到 inactive 也一样：DM/sudo 路径强制改密常走不通）与未来
 * lastchg 均不计可用管理员，防终态模拟假阳性放行组合锁死。 */
/* deep37 B-P1-3：口令字段须已知哈希形态才计可用——明文/
 * x/NP/不完整或未知 $id$ 形态 pam_unix 无法验证，不得
 * 高估可用管理员。已知 crypt id 前缀 + 后续 $ 分隔与非空
 * 体，或传统 DES 恰 13 字符 [./0-9A-Za-z]。夹具短哈希
 * $6$x/$6$salt$hash 仍通过（只查形态不查长度强度）。 */
static int shadow_pw_hash_form_ok(const char *pw)
{
    static const char *const ids[] = {
        "$1$", "$5$", "$6$", "$7$", "$y$", "$gy$",
        "$2a$", "$2b$", "$2x$", "$2y$", NULL
    };
    if (pw[0] == '$') {
        for (int i = 0; ids[i]; i++) {
            size_t il = strlen(ids[i]);
            if (strncmp(pw, ids[i], il) != 0) continue;
            const char *rest = pw + il;
            if (!*rest) return 0;
            /* $6$salt$hash 形态须再有 $ 分隔且尾非空；
             * $6$x 单段短体夹具形态放行（salt 即体） */
            const char *d = strchr(rest, '$');
            if (d && !d[1]) return 0;
            return 1;
        }
        return 0; /* 未知 crypt id */
    }
    if (strlen(pw) == 13) {
        for (int i = 0; i < 13; i++) {
            char ch = pw[i];
            if (!(ch == '.' || ch == '/' ||
                  (ch >= '0' && ch <= '9') ||
                  (ch >= 'A' && ch <= 'Z') ||
                  (ch >= 'a' && ch <= 'z')))
                return 0;
        }
        return 1; /* DES */
    }
    return 0;
}
int ccs_shadow_pw_usable_days(const char *pw, long lastchg, long maxage,
                              long inactive, long expire, long today)
{
    if (!pw || !pw[0] || pw[0] == '!' || pw[0] == '*') return 0;
    if (!shadow_pw_hash_form_ok(pw)) return 0;
    if (lastchg == 0) return 0; /* 强制改密不计可用 */
    if (lastchg > today) return 0; /* 未来 lastchg：时钟/篡改面，不可证明 */
    /* deep37 B-P1-3：expire=0 是 1970-01-01 已过期（-1/空
     * 才是未设），旧 >0 口径把 expire=0 误计可用 */
    if (expire >= 0 && expire <= today) return 0;
    /* deep26 A-P0-5：单独过期（lastchg+maxage<=today）但
     * inactive 未超限时，pam_unix account 返回
     * NEW_AUTHTOK_REQD，tty/ssh/sudo/DM 均可登录强制改密，
     * 仍计可用；inactive 超限（下方）才真锁定。与审查
     * 「过期不计」有意偏差，理由见 fix-report-2026-12-14ad。 */
    if (inactive >= 0 && maxage > 0 && lastchg > 0 &&
        lastchg + maxage + inactive <= today)
        return 0;
    return 1;
}
static int shadow_pw_usable(const struct sh_ent *e, long today)
{
    return ccs_shadow_pw_usable_days(e->pw, e->lastchg, e->maxage,
                                     e->inactive, e->expire, today);
}
/* deep26 A-P0-5：NSS 非 files 来源（sss/winbind/ldap/nis 等）时
 * passwd/shadow/group 文件面与实际登录面不一致，可用管理员
 * 不可证明 -> 保守返回不可用，批量动作改 MANUAL。files/systemd
 * （动态用户）不影响本地账户判定。 */
int ccs_nsswitch_nonfiles(void)
{
    char *c = NULL;
    if (eng_read(RP("/etc/nsswitch.conf"), &c, NULL) != 0 || !c) {
        free(c);
        return 0;
    }
    int bad = 0, n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n && !bad; i++) {
        char *q = trim(lines[i]);
        if (!*q || *q == '#') continue;
        char *colon = strchr(q, ':');
        if (!colon) continue;
        *colon = '\0';
        char *db = trim(q);
        if (strcmp(db, "passwd") != 0 && strcmp(db, "group") != 0 &&
            strcmp(db, "shadow") != 0)
            continue;
        char *copy = xstrdup(colon + 1);
        for (char *save = NULL, *tok = strtok_r(copy, " \t", &save); tok;
             tok = strtok_r(NULL, " \t", &save)) {
            if (tok[0] == '[') continue; /* 状态动作子句 */
            if (strcmp(tok, "files") != 0 && strcmp(tok, "systemd") != 0)
                bad = 1;
        }
        free(copy);
    }
    free_lines(lines, n);
    free(c);
    return bad;
}
/* deep26 A-P0-5：家目录面。空/相对路径不可用；真实根下家目录
 * 缺失、非目录、属主非本人（root 除外）时 DM 会话起不来，不计
 * 可用。沙箱夹具家目录常未建/属主为测试用户，只判形态不判
 * 存在与属主，避免夹具面假阴性。 */
/* deep43 B-P2-2: effective permission bits for pe on st,
 * supplementary groups included (group face, not just
 * primary gid). Sandbox: owner bits represent the mode. */
static int home_eff_bits(const struct pw_ent *pe,
                         const struct stat *st, int sandbox,
                         const long *gids, int n_gids)
{
    if (sandbox) return (int)((st->st_mode >> 6) & 7);
    if ((long)st->st_uid == pe->uid)
        return (int)((st->st_mode >> 6) & 7);
    for (int i = 0; i < n_gids; i++)
        if ((long)st->st_gid == gids[i])
            return (int)((st->st_mode >> 3) & 7);
    if ((long)st->st_gid == pe->gid)
        return (int)((st->st_mode >> 3) & 7);
    return (int)(st->st_mode & 7);
}
/* deep43 B-P2-2: home on a noexec/nosuid mount cannot
 * run session scripts / setuid helpers from home.
 * Longest-prefix mountpoint in /proc/mounts wins. */
static int home_mount_restricted(const char *home)
{
    char *c = NULL;
    if (eng_read(RP("/proc/mounts"), &c, NULL) != 0 || !c) {
        free(c);
        return 0;
    }
    int restricted = 0;
    size_t best = 0;
    int n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        char *copy = xstrdup(lines[i]);
        char *save = NULL;
        char *dev = strtok_r(copy, " ", &save);
        char *mnt = strtok_r(NULL, " ", &save);
        char *fst = strtok_r(NULL, " ", &save);
        char *opts = strtok_r(NULL, " ", &save);
        (void)dev; (void)fst;
        if (mnt && opts) {
            /* unescape \040 space in mountpoint */
            char mbuf[PATH_MAX];
            size_t mi = 0;
            for (size_t k = 0; mnt[k] && mi + 1 < sizeof(mbuf); k++) {
                if (mnt[k] == '\\' && mnt[k + 1] == '0' &&
                    mnt[k + 2] == '4' && mnt[k + 3] == '0') {
                    mbuf[mi++] = ' ';
                    k += 3;
                } else mbuf[mi++] = mnt[k];
            }
            mbuf[mi] = '\0';
            size_t ml = strlen(mbuf);
            int prefix = ml == 1 && mbuf[0] == '/'
                ? 1
                : (strncmp(home, mbuf, ml) == 0 &&
                   (home[ml] == '\0' || home[ml] == '/'));
            if (prefix && ml >= best) {
                best = ml;
                restricted = 0;
                char *ocopy = xstrdup(opts);
                for (char *osave = NULL,
                         *tok = strtok_r(ocopy, ",", &osave);
                     tok; tok = strtok_r(NULL, ",", &osave))
                    if (strcmp(tok, "noexec") == 0 ||
                        strcmp(tok, "nosuid") == 0)
                        restricted = 1;
                free(ocopy);
            }
        }
        free(copy);
    }
    free_lines(lines, n);
    free(c);
    return restricted;
}
static int home_usable(const struct pw_ent *pe)
{
    if (!pe->home || pe->home[0] != '/') return 0;
    const char *root = ccs_audit_root();
    int sandbox = root && *root;
    /* supplementary groups for group-bit evaluation */
    struct group_all ga = {0};
    group_all_load(&ga);
    char **gnames = NULL;
    long *ggids = NULL;
    int ng = 0;
    user_group_face(&ga, pe->name, pe->gid, &gnames, &ggids, &ng);
    char *rp = rp_alloc(pe->home);
    struct stat st;
    int ok = 1;
    if (stat(rp, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) ok = 0;
        else if (!sandbox && pe->uid != 0 &&
                 (long)st.st_uid != pe->uid && st.st_uid != 0)
            ok = 0;
        /* deep42 B-P2-8: home mode -- effective rwx required
         * (000/500 home: DM session cannot start/write);
         * deep43 B-P2-2 supplementary groups count */
        if (ok && pe->uid != 0 &&
            home_eff_bits(pe, &st, sandbox, ggids, ng) != 7)
            ok = 0;
    } else if (!sandbox) {
        ok = 0;
    }
    /* deep43 B-P2-2: every ancestor needs effective x
     * (a 700 /home/<parent> locks the session out even
     * with a perfect home mode) */
    if (ok && pe->uid != 0) {
        char buf[PATH_MAX];
        snprintf(buf, sizeof(buf), "%s", pe->home);
        for (char *p = buf + 1; *p && ok; p++) {
            if (*p != '/') continue;
            *p = '\0';
            struct stat ast;
            char *arp = rp_alloc(buf);
            if (stat(arp, &ast) == 0) {
                if (!S_ISDIR(ast.st_mode) ||
                    !(home_eff_bits(pe, &ast, sandbox,
                                    ggids, ng) & 1))
                    ok = 0;
            } else if (!sandbox) {
                ok = 0;
            }
            free(arp);
            *p = '/';
        }
    }
    /* deep44 B-P2-4: noexec/nosuid home is common CIS
     * hardening; login/sudo do not exec from home, so it
     * must not veto usability (was losing whole rounds).
     * home_mount_restricted kept for diagnostics. */
    (void)home_mount_restricted;
    free(rp);
    for (int i = 0; i < ng; i++) free(gnames[i]);
    free(gnames);
    free(ggids);
    group_all_free(&ga);
    return ok;
}
/* deep26 A-P0-5：pam_listfile / pam_succeed_if / pam_time 静态
 * 拒绝建模（common-auth/system-auth/login/lightdm/sudo/sshd 的
 * auth 栈）。只认能静态证明拒绝本用户的形态；无法解析不否决。 */
/* deep32 P0-1：PAM 成功路径模拟。旧建模只认 pam_unix/permit
 * sufficient 为成功终止行，工具自己 pam_lockout 写的 canonical
 * faillock 布局（unix success=1 跳 authfail、sufficient
 * faillock authsucc 终止、其后 pam_deny 不可达）被误判全员
 * 拒绝，毒化整轮防锁死守卫。现按 libpam control 语义模拟
 * "口令正确"路径：模块成功/失败/忽略三值，required/requisite/
 * sufficient/optional 与 bracket done/ok/bad/die/ignore/reset/
 * 跳行完整求值；跳过/终止之后的 listfile/succeed_if/time/deny
 * 均不可达不否决；success=ok 不是终止（deep32 P1-1）。 */
static int pam_listfile_result(const struct pam_line *pl, const char *user,
                               char **groups, int n_groups)
{
    /* 返回 1 成功 / 0 失败 / -1 未知（忽略） */
    char sense[32] = "", file[PATH_MAX] = "", item[32] = "";
    /* deep45 B-P2-4: apply= restricts by account type;
     * unmodeled values fail closed */
    {
        char apply[64] = "";
        if (pam_arg_value(pl, "apply", apply, sizeof(apply)) &&
            apply[0] && strcmp(apply, "user") != 0 &&
            strcmp(apply, "group") != 0)
            return -2;
    }
    pam_arg_value(pl, "sense", sense, sizeof(sense));
    pam_arg_value(pl, "file", file, sizeof(file));
    pam_arg_value(pl, "item", item, sizeof(item));
    if (!file[0]) return -2; /* deep34 未建模形态保守 */
    int deny_sense = strcmp(sense, "deny") == 0;
    int allow_sense = strcmp(sense, "allow") == 0;
    if (!deny_sense && !allow_sense) return -2;
    char *c = NULL;
    if (eng_read(RP(file), &c, NULL) != 0 || !c) {
        free(c);
        /* deep40 B-P1-4: onerr=fail and legacy err=fail */
        char onerr[32] = "", errv[32] = "";
        pam_arg_value(pl, "onerr", onerr, sizeof(onerr));
        pam_arg_value(pl, "err", errv, sizeof(errv));
        return (strcmp(onerr, "fail") == 0 ||
                strcmp(errv, "fail") == 0) ? 0 : 1;
    }
    int found = 0, n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (!*t || *t == '#') continue;
        /* deep40 B-P1-4: list entries are fnmatch
         * patterns (pam_listfile matches with fnmatch) */
        if (strcmp(item, "group") == 0) {
            for (int g = 0; g < n_groups; g++)
                if (fnmatch(t, groups[g], 0) == 0) found = 1;
        } else if (item[0] == '\0' || strcmp(item, "user") == 0) {
            if (fnmatch(t, user, 0) == 0) found = 1;
        } else {
            free_lines(lines, n);
            free(c);
            return -2; /* tty/host 等 item 不建模，保守 */
        }
    }
    free_lines(lines, n);
    free(c);
    int ok = deny_sense ? !found : found;
    return ok ? 1 : 0;
}
static int pam_succeed_if_result(const struct pam_line *pl,
                                 const char *user, long uid,
                                 char **groups, int n_groups)
{
    /* deep40 B-P2: colon separates OR condition sets
     * (uid = 0:uid >= 1000); use_uid/quiet/debug/audit
     * are options not conditions; shell/home modeled
     * from passwd (link target resolved for shell). */
    char *copy = xstrdup(pl->args);
    for (char *q = copy; *q; q++)
        if (*q == ':') *q = ' ';
    /* re-mark OR boundaries: original colons lost above,
     * so re-tokenize from args with colon as own token */
    free(copy);
    copy = xmalloc(strlen(pl->args) * 3 + 2);
    {
        char *w = copy;
        for (const char *q = pl->args; *q; q++) {
            if (*q == ':') { *w++ = ' '; *w++ = ':'; *w++ = ' '; }
            else *w++ = *q;
        }
        *w = '\0';
    }
    /* deep45 B-P1-8: no silent token drop */
    char *toks[512];
    int nt = 0, tok_overflow = 0;
    for (char *save = NULL, *tok = strtok_r(copy, " \t", &save);
         tok; tok = strtok_r(NULL, " \t", &save)) {
        if (nt < 512) toks[nt++] = tok;
        else tok_overflow = 1;
    }
    if (tok_overflow) { free(copy); return -2; }
    /* passwd face for shell/home */
    char pw_shell[PATH_MAX] = "", pw_home[PATH_MAX] = "";
    long pw_gid = -1;
    {
        struct pw_list pw = {0};
        if (pw_load(&pw) == 0) {
            for (int i = 0; i < pw.n; i++)
                if (strcmp(pw.v[i].name, user) == 0) {
                    snprintf(pw_shell, sizeof(pw_shell), "%s",
                             pw.v[i].shell ? pw.v[i].shell : "");
                    snprintf(pw_home, sizeof(pw_home), "%s",
                             pw.v[i].home ? pw.v[i].home : "");
                    pw_gid = pw.v[i].gid;
                    break;
                }
        }
        /* pw entries leak-free path: use pw_free if present */
        for (int i = 0; i < pw.n; i++) {
            free(pw.v[i].name); free(pw.v[i].passwd);
            free(pw.v[i].home); free(pw.v[i].shell);
        }
        free(pw.v);
    }
    int any_set_ok = 0, any_set_seen = 0, any_unmodeled = 0;
    int set_seen = 0, set_ok = 1, set_unmodeled = 0;
    for (int i = 0; i <= nt; i++) {
        if (i == nt || strcmp(toks[i], ":") == 0) {
            if (set_seen) {
                any_set_seen = 1;
                if (set_ok && !set_unmodeled) any_set_ok = 1;
                if (set_unmodeled) any_unmodeled = 1;
            }
            set_seen = 0; set_ok = 1; set_unmodeled = 0;
            continue;
        }
        static const char *const opts[] = {
            "use_uid", "quiet", "debug", "audit", NULL
        };
        int is_opt = 0;
        for (int k = 0; opts[k]; k++)
            if (strcmp(toks[i], opts[k]) == 0) is_opt = 1;
        if (is_opt) continue;
        static const char *const unmod[] = {
            "service", "tty", "host", "ruser",
            "rhost", NULL
        };
        int is_unmod = 0;
        for (int k = 0; unmod[k]; k++)
            if (strcmp(toks[i], unmod[k]) == 0)
                is_unmod = 1;
        if (is_unmod) {
            set_unmodeled = 1;
            /* deep41 B-P2: triple step 3 */
            if (i + 2 < nt && strcmp(toks[i + 2], ":") != 0)
                i += 2;
            continue;
        }
        if (i + 2 >= nt) continue;
        const char *f = toks[i], *op = toks[i + 1],
                   *v = toks[i + 2];
        if (strcmp(v, ":") == 0) continue;
        if ((strcmp(op, "in") == 0 ||
             strcmp(op, "notin") == 0) &&
            (strcmp(f, "user") == 0 || strcmp(f, "uid") == 0 ||
             strcmp(f, "gid") == 0 ||
             strcmp(f, "shell") == 0 ||
             strcmp(f, "home") == 0)) {
            /* deep47 B-P1-3: colon list for every field */
            char cand[PATH_MAX];
            int cand_ok = 1;
            if (strcmp(f, "user") == 0)
                snprintf(cand, sizeof(cand), "%s", user);
            else if (strcmp(f, "uid") == 0)
                snprintf(cand, sizeof(cand), "%ld", uid);
            else if (strcmp(f, "gid") == 0) {
                if (pw_gid < 0) cand_ok = 0;
                snprintf(cand, sizeof(cand), "%ld", pw_gid);
            } else if (strcmp(f, "shell") == 0) {
                if (!pw_shell[0]) cand_ok = 0;
                snprintf(cand, sizeof(cand), "%s", pw_shell);
            } else {
                if (!pw_home[0]) cand_ok = 0;
                snprintf(cand, sizeof(cand), "%s", pw_home);
            }
            set_seen = 1;
            if (!cand_ok) set_unmodeled = 1;
            int found = cand_ok && strcmp(v, cand) == 0;
            int j = i + 3;
            while (j + 1 < nt && strcmp(toks[j], ":") == 0 &&
                   strcmp(toks[j + 1], ":") != 0 &&
                   !(j + 2 < nt &&
                     (strcmp(toks[j + 2], "=") == 0 ||
                      strcmp(toks[j + 2], "!=") == 0 ||
                      strcmp(toks[j + 2], "in") == 0 ||
                      strcmp(toks[j + 2], "notin") == 0 ||
                      strcmp(toks[j + 2], "ingroup") == 0 ||
                      strcmp(toks[j + 2], "notingroup") == 0 ||
                      strcmp(toks[j + 2], ">=") == 0 ||
                      strcmp(toks[j + 2], "<=") == 0 ||
                      strcmp(toks[j + 2], ">") == 0 ||
                      strcmp(toks[j + 2], "<") == 0))) {
                if (cand_ok && strcmp(toks[j + 1], cand) == 0)
                    found = 1;
                j += 2;
            }
            if (cand_ok && strcmp(op, "in") == 0 && !found)
                set_ok = 0;
            if (cand_ok && strcmp(op, "notin") == 0 && found)
                set_ok = 0;
            i = j - 3;
        } else if (strcmp(f, "user") == 0 &&
            strcmp(op, "=") == 0) {
            set_seen = 1;
            if (strcmp(v, user) != 0) set_ok = 0;
        } else if (strcmp(f, "user") == 0 &&
                   strcmp(op, "!=") == 0) {
            set_seen = 1;
            if (strcmp(v, user) == 0) set_ok = 0;
        } else if (strcmp(f, "user") == 0 &&
                   (strcmp(op, "in") == 0 ||
                    strcmp(op, "notin") == 0)) {
            /* deep45 B-P1-8: colon list continuation
             * (bare names after ':' with no operator) */
            set_seen = 1;
            int found = strcmp(v, user) == 0;
            int j = i + 3;
            while (j + 1 < nt && strcmp(toks[j], ":") == 0 &&
                   strcmp(toks[j + 1], ":") != 0 &&
                   !(j + 2 < nt &&
                     (strcmp(toks[j + 2], "=") == 0 ||
                      strcmp(toks[j + 2], "!=") == 0 ||
                      strcmp(toks[j + 2], "in") == 0 ||
                      strcmp(toks[j + 2], "notin") == 0 ||
                      strcmp(toks[j + 2], "ingroup") == 0 ||
                      strcmp(toks[j + 2], "notingroup") == 0 ||
                      strcmp(toks[j + 2], ">=") == 0 ||
                      strcmp(toks[j + 2], "<=") == 0))) {
                if (strcmp(toks[j + 1], user) == 0) found = 1;
                j += 2;
            }
            if (strcmp(op, "in") == 0 && !found) set_ok = 0;
            if (strcmp(op, "notin") == 0 && found) set_ok = 0;
            i = j - 3; /* loop i+=2 lands past list */
        } else if (strcmp(f, "user") == 0 &&
                   (strcmp(op, "ingroup") == 0 ||
                    strcmp(op, "notingroup") == 0)) {
            set_seen = 1;
            int in = 0;
            for (int g = 0; g < n_groups; g++)
                if (strcmp(groups[g], v) == 0) in = 1;
            if (strcmp(op, "ingroup") == 0 && !in) set_ok = 0;
            if (strcmp(op, "notingroup") == 0 && in) set_ok = 0;
        } else if (strcmp(f, "gid") == 0) {
            long vv;
            if (pw_gid < 0) {
                set_unmodeled = 1;
            } else if (!parse_long_strict(v, &vv)) {
                set_seen = 1;
                set_unmodeled = 1;
            } else if (parse_long_strict(v, &vv)) {
                set_seen = 1;
                if (strcmp(op, ">=") == 0 && pw_gid < vv) set_ok = 0;
                if (strcmp(op, ">") == 0 && pw_gid <= vv) set_ok = 0;
                if (strcmp(op, "<=") == 0 && pw_gid > vv) set_ok = 0;
                if (strcmp(op, "<") == 0 && pw_gid >= vv) set_ok = 0;
                if (strcmp(op, "=") == 0 && pw_gid != vv) set_ok = 0;
                if (strcmp(op, "!=") == 0 && pw_gid == vv) set_ok = 0;
            }
        } else if (strcmp(f, "uid") == 0) {
            long vv;
            if (!parse_long_strict(v, &vv)) {
                set_seen = 1;
                set_unmodeled = 1;
            } else if (parse_long_strict(v, &vv)) {
                set_seen = 1;
                if (strcmp(op, ">=") == 0 && uid < vv) set_ok = 0;
                if (strcmp(op, ">") == 0 && uid <= vv) set_ok = 0;
                if (strcmp(op, "<=") == 0 && uid > vv) set_ok = 0;
                if (strcmp(op, "<") == 0 && uid >= vv) set_ok = 0;
                if (strcmp(op, "=") == 0 && uid != vv) set_ok = 0;
                if (strcmp(op, "!=") == 0 && uid == vv) set_ok = 0;
            }
        } else if (strcmp(f, "shell") == 0 ||
                   strcmp(f, "home") == 0) {
            const char *have = strcmp(f, "shell") == 0
                                   ? pw_shell : pw_home;
            if (!have[0]) {
                set_unmodeled = 1;
                i += 2;
                continue;
            }
            set_seen = 1;
            /* deep41 B-P2: pam_succeed_if compares the
             * pw_shell string itself; symlink basename
             * equivalence overestimates (sh -> dash does
             * not make shell = /bin/dash true) */
            int eq = strcmp(have, v) == 0;
            if (strcmp(op, "=") == 0 && !eq) set_ok = 0;
            else if (strcmp(op, "!=") == 0 && eq) set_ok = 0;
            else if (strcmp(op, "=") != 0 &&
                     strcmp(op, "!=") != 0)
                set_unmodeled = 1; /* deep47 B-P1-3 */
        }
        /* deep47 B-P1-3: unknown field/operator inside a
         * condition set is unmodeled, never ignored */
        if (strcmp(f, "user") != 0 && strcmp(f, "uid") != 0 &&
            strcmp(f, "gid") != 0 &&
            strcmp(f, "shell") != 0 && strcmp(f, "home") != 0) {
            set_seen = 1;
            set_unmodeled = 1;
            i += 2;
        } else if ((strcmp(f, "user") == 0 &&
                    strcmp(op, "=") != 0 &&
                    strcmp(op, "!=") != 0 &&
                    strcmp(op, "in") != 0 &&
                    strcmp(op, "notin") != 0 &&
                    strcmp(op, "ingroup") != 0 &&
                    strcmp(op, "notingroup") != 0) ||
                   ((strcmp(f, "uid") == 0 ||
                     strcmp(f, "gid") == 0) &&
                    strcmp(op, "=") != 0 &&
                    strcmp(op, "!=") != 0 &&
                    strcmp(op, ">=") != 0 &&
                    strcmp(op, "<=") != 0 &&
                    strcmp(op, ">") != 0 &&
                    strcmp(op, "<") != 0 &&
                    strcmp(op, "in") != 0 &&
                    strcmp(op, "notin") != 0)) {
            set_seen = 1;
            set_unmodeled = 1;
            i += 2;
        } else {
            i += 2;
        }
    }
    free(copy);
    if (any_set_ok) return 1;
    if (any_set_seen && !any_unmodeled) return 0;
    return -2;
}
/* deep48 B-P2: real overnight-window evaluation.
 * Window a-b with b<=a wraps midnight: the part
 * after midnight belongs to the window that started
 * yesterday, so day matching uses yesterday there.
 * b=2400 is end-of-day. */
int ccs_pam_time_window_hit(int day_today, int day_yesterday,
                            int a, int b, int now_hhmm)
{
    if (a < 0 || a > 2400 || b < 0 || b > 2400) return 0;
    if (b > a)
        return day_today && now_hhmm >= a && now_hhmm < b;
    /* overnight (incl a==b = full day starting a) */
    if (now_hhmm >= a) return day_today;
    if (now_hhmm < b) return day_yesterday;
    return 0;
}
static int pam_time_denied_file(const char *user, char **groups, 
                                int n_groups, const char *path,
                                int origin)
{
    char *c = NULL;
    if (eng_read(RP(path), &c, NULL) != 0 || !c) {
        free(c);
        return 0;
    }
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    int now_hhmm = tmv.tm_hour * 100 + tmv.tm_min;
    /* tm_wday 0=Sun..6=Sat */
    static const char *const day_codes[] = {
        "Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"
    };
    int denied = 0, n = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n && !denied; i++) {
        char *q = trim(lines[i]);
        if (!*q || *q == '#') continue;
        char *copy = xstrdup(q);
        char *f[4];
        /* time.conf fields are semicolon-separated */
        int nf = 0;
        {
            char *p = copy;
            f[nf++] = p;
            for (; *p && nf < 4; p++)
                if (*p == ';') { *p = '\0'; f[nf++] = p + 1; }
        }
        if (nf == 4) {
            char *services = trim(f[0]);
            char *ttys = trim(f[1]);
            char *users = trim(f[2]);
            char *times = trim(f[3]);
            /* deep33 B-P2-7：service/tty 字段建模——sshd 专属
             * 规则不否决本地路径；tty 非 ALL 且不含 tty 时
             * 不匹配本地终端。 */
            /* deep40 B-P1-3: negated field elements
             * (!alice, !sshd, !tty1, !@group): a field
             * with only negations matches everything not
             * negated; negation of ALL never matches. */
            /* deep44 B-P2-5: service field matched against
             * this path's services only (sudo rule must not
             * veto login/DM and vice versa). */
            int svc_local = 0, svc_pos = 0, svc_neg_hit = 0;
            {
                static const char *const tty_svc[] = {
                    "login", "su", "systemd-user", "other", NULL
                };
                static const char *const dm_svc[] = {
                    "lightdm", "gdm", "gdm3", "sddm",
                    "lightdm-autologin", "gdm-autologin",
                    "sddm-autologin", "systemd-user",
                    "other", NULL
                };
                static const char *const sudo_svc[] = {
                    "sudo", "other", NULL
                };
                const char *const *mine =
                    origin == PAM_ORIGIN_SUDO ? sudo_svc
                    : origin == PAM_ORIGIN_DM ? dm_svc
                                              : tty_svc;
                char *sc = xstrdup(services);
                for (char *save = NULL, *tok = strtok_r(sc, " \t,", &save);
                     tok; tok = strtok_r(NULL, " \t,", &save)) {
                    int neg = tok[0] == '!';
                    const char *nm = neg ? tok + 1 : tok;
                    int hit = strcmp(nm, "ALL") == 0;
                    for (int k = 0; mine[k]; k++)
                        if (strcmp(nm, mine[k]) == 0) hit = 1;
                    if (neg) { if (hit) svc_neg_hit = 1; }
                    else {
                        svc_pos = 1;
                        if (hit) svc_local = 1;
                    }
                }
                free(sc);
                if (!svc_pos && !svc_neg_hit) svc_local = 1;
                if (svc_neg_hit) svc_local = 0;
            }
            int tty_local = 0, tty_pos = 0, tty_neg_all = 0;
            {
                char *tc2 = xstrdup(ttys);
                for (char *save = NULL, *tok = strtok_r(tc2, " \t,", &save);
                     tok; tok = strtok_r(NULL, " \t,", &save)) {
                    int neg = tok[0] == '!';
                    const char *nm = neg ? tok + 1 : tok;
                    if (neg && strcmp(nm, "ALL") == 0)
                        tty_neg_all = 1;
                    if (!neg) {
                        tty_pos = 1;
                        if (strcmp(nm, "ALL") == 0 ||
                            strcmp(nm, "*") == 0 ||
                            strstr(nm, "tty") || strstr(nm, "pts"))
                            tty_local = 1;
                    }
                }
                free(tc2);
                if (!tty_pos && !tty_neg_all) tty_local = 1;
                if (tty_neg_all) tty_local = 0;
            }
            int umatch = 0, u_pos = 0, u_neg_hit = 0;
            char *uc = xstrdup(users);
            for (char *save = NULL, *tok = strtok_r(uc, " \t,", &save);
                 tok; tok = strtok_r(NULL, " \t,", &save)) {
                int neg = tok[0] == '!';
                const char *nm = neg ? tok + 1 : tok;
                int hit = strcmp(nm, "ALL") == 0 ||
                          strcmp(nm, user) == 0;
                if (nm[0] == '@')
                    for (int g = 0; g < n_groups; g++)
                        if (strcmp(groups[g], nm + 1) == 0)
                            hit = 1;
                if (neg) { if (hit) u_neg_hit = 1; }
                else { u_pos = 1; if (hit) umatch = 1; }
            }
            free(uc);
            if (!u_pos && !u_neg_hit) umatch = 1;
            if (u_neg_hit) umatch = 0;
            if (svc_local && tty_local && umatch) {
                /* 时段段（| 分隔）：[!]星期码HHMM-HHMM。
                 * 星期码 Al/Wk/Wd/Mo..Su 可连写。命中否定段
                 * 即拒绝；有正段且无一命中当前时刻即拒绝。 */
                int has_pos = 0, pos_hit = 0;
                char *tc = xstrdup(times);
                for (char *save = NULL, *seg = strtok_r(tc, "|", &save);
                     seg && !denied;
                     seg = strtok_r(NULL, "|", &save)) {
                    char *t = trim(seg);
                    int neg = 0;
                    if (*t == '!') { neg = 1; t++; }
                    /* 星期码前缀（字母）与时段数字分界 */
                    const char *d = t;
                    while (*d && isalpha((unsigned char)*d)) d++;
                    int day_hit = 0, day_hit_y = 0;
                    int wday_y = (tmv.tm_wday + 6) % 7;
                    if (d == t) { day_hit = 1; day_hit_y = 1; }
                    else {
                        for (const char *p = t; p + 1 < d; p += 2) {
                            char code[3] = { p[0], p[1], '\0' };
                            if (strcmp(code, "Al") == 0) {
                                day_hit = 1; day_hit_y = 1;
                            } else if (strcmp(code, "Wk") == 0) {
                                if (tmv.tm_wday >= 1 &&
                                    tmv.tm_wday <= 5) day_hit = 1;
                                if (wday_y >= 1 && wday_y <= 5)
                                    day_hit_y = 1;
                            } else if (strcmp(code, "Wd") == 0) {
                                if (tmv.tm_wday == 0 ||
                                    tmv.tm_wday == 6) day_hit = 1;
                                if (wday_y == 0 || wday_y == 6)
                                    day_hit_y = 1;
                            } else {
                                if (strcmp(code,
                                        day_codes[tmv.tm_wday]) == 0)
                                    day_hit = 1;
                                if (strcmp(code,
                                        day_codes[wday_y]) == 0)
                                    day_hit_y = 1;
                            }
                        }
                    }
                    const char *dash = strchr(d, '-');
                    if (!dash || dash < d + 4) continue;
                    int a = atoi(dash - 4), b = atoi(dash + 1);
                    int in_window = ccs_pam_time_window_hit(
                        day_hit, day_hit_y, a, b, now_hhmm);
                    if (neg) {
                        if (in_window) denied = 1;
                    } else {
                        has_pos = 1;
                        if (in_window) pos_hit = 1;
                    }
                }
                free(tc);
                if (has_pos && !pos_hit) denied = 1;
            }
        }
        free(copy);
    }
    free_lines(lines, n);
    free(c);
    return denied;
}
/* 模块在"口令正确、账户未锁"路径上的结果：1 成功 0 失败 -1 忽略/未知 */
static int pam_module_success_result(const struct pam_line *pl,
                                     const char *user, long uid,
                                     char **groups, int n_groups,
                                     int origin)
{
    if (pam_module_is(pl, "pam_deny.so")) return 0;
    if (pam_module_is(pl, "pam_limits.so")) {
        /* deep47 B-P1-5: limits.conf then limits.d conf files
         * in C-locale order, concatenated semantics -
         * last applying value per item wins. conf= path
         * overrides the default and limits.d is NOT
         * parsed (pam_limits(8)). */
        long last_maxlogins = -1, last_maxsys = -1;
        char confpath[PATH_MAX] = "";
        int have_conf = pam_arg_value(pl, "conf", confpath,
                                      sizeof(confpath)) &&
                        confpath[0];
        struct strvec lfiles = {0};
        if (have_conf) {
            sv_push_dup(&lfiles, confpath);
        } else {
            sv_push_dup(&lfiles, "/etc/security/limits.conf");
            char **names = NULL;
            size_t nn = 0;
            if (eng_listdir(RP("/etc/security/limits.d"),
                            &names, &nn) == 0) {
                /* C-locale sort */
                for (size_t a = 0; a < nn; a++)
                    for (size_t b = a + 1; b < nn; b++)
                        if (strcmp(names[a], names[b]) > 0) {
                            char *tmp = names[a];
                            names[a] = names[b];
                            names[b] = tmp;
                        }
                for (size_t a = 0; a < nn; a++) {
                    size_t nl2 = strlen(names[a]);
                    if (nl2 > 5 &&
                        strcmp(names[a] + nl2 - 5, ".conf") == 0) {
                        char *path = str_fmt(
                            "/etc/security/limits.d/%s",
                            names[a]);
                        sv_push_dup(&lfiles, path);
                        free(path);
                    }
                }
                eng_listdir_free(names, nn);
            }
        }
        for (size_t fi = 0; fi < lfiles.n; fi++) {
            char *lc = NULL;
            if (eng_read(RP(lfiles.v[fi]), &lc, NULL) != 0 ||
                !lc) {
                free(lc);
                continue;
            }
            int ln = 0;
            char **ll = split_lines(lc, &ln);
            for (int i = 0; i < ln; i++) {
                char dom[128], typ[32], item[64], val[64];
                if (sscanf(ll[i], "%127s %31s %63s %63s",
                           dom, typ, item, val) != 4)
                    continue;
                if (dom[0] == '#') continue;
                if (strcmp(typ, "hard") != 0 &&
                    strcmp(typ, "-") != 0)
                    continue;
                int is_max = strcmp(item, "maxlogins") == 0;
                int is_sys = strcmp(item, "maxsyslogins") == 0;
                if (!is_max && !is_sys) continue;
                int applies = strcmp(dom, "*") == 0 ||
                    strcmp(dom, user) == 0;
                if (dom[0] == '@' || dom[0] == '%')
                    for (int g = 0; g < n_groups; g++)
                        if (strcmp(groups[g], dom + 1) == 0)
                            applies = 1;
                long lv;
                if (applies && parse_long_strict(val, &lv)) {
                    if (is_max) last_maxlogins = lv;
                    else last_maxsys = lv;
                }
            }
            free_lines(ll, ln);
            free(lc);
        }
        sv_free(&lfiles);
        return (last_maxlogins == 0 || last_maxsys == 0)
                   ? 0 : 1;
    }
    if (pam_module_is(pl, "pam_permit.so") ||
        pam_module_is(pl, "pam_unix.so") ||
        pam_module_is(pl, "pam_env.so") ||
        pam_module_is(pl, "pam_systemd.so") ||
        pam_module_is(pl, "pam_umask.so") ||
        pam_module_is(pl, "pam_mail.so") ||
        pam_module_is(pl, "pam_motd.so") ||
        pam_module_is(pl, "pam_lastlog.so") ||
        pam_module_is(pl, "pam_group.so") ||
        pam_module_is(pl, "pam_faildelay.so") ||
        pam_module_is(pl, "pam_gnome_keyring.so") ||
        pam_module_is(pl, "pam_pwquality.so") ||
        pam_module_is(pl, "pam_pwhistory.so") ||
        pam_module_is(pl, "pam_selinux.so") ||
        pam_module_is(pl, "pam_keyinit.so") ||
        pam_module_is(pl, "pam_namespace.so") ||
        pam_module_is(pl, "pam_cap.so") ||
        pam_module_is(pl, "pam_echo.so") ||
        pam_module_is(pl, "pam_warn.so") ||
        pam_module_is(pl, "pam_xauth.so") ||
        pam_module_is(pl, "pam_ck_connector.so") ||
        pam_module_is(pl, "pam_loginuid.so") ||
        pam_module_is(pl, "pam_tty_audit.so") ||
        pam_module_is(pl, "pam_localuser.so") ||
        pam_module_is(pl, "pam_mkhomedir.so"))
        return 1;
    /* deep34 B-P2-2：pam_nologin/pam_securetty 不再恒成功。
     * nologin 文件在场且非 root 即拒绝（root 豁免）；
     * securetty 只限 root：文件缺失放行，文件在场须含
     * tty/console 条目才证明 root tty 路径存在。 */
    if (pam_module_is(pl, "pam_nologin.so")) {
        if (uid == 0) return 1;
        return (eng_exists(RP("/etc/nologin")) ||
                eng_exists(RP("/var/run/nologin")) ||
                eng_exists(RP("/run/nologin"))) ? 0 : 1;
    }
    if (pam_module_is(pl, "pam_securetty.so")) {
        if (uid != 0) return 1;
        char *c = NULL;
        if (eng_read(RP("/etc/securetty"), &c, NULL) != 0 || !c) {
            free(c);
            return 1;
        }
        int ok = 0, n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            char *t = trim(lines[i]);
            if (strncmp(t, "tty", 3) == 0 ||
                strcmp(t, "console") == 0)
                ok = 1;
        }
        free_lines(lines, n);
        free(c);
        return ok;
    }
    if (pam_module_is(pl, "pam_faillock.so")) {
        /* authfail 正常返回 IGNORE；preauth/authsucc/account
         * 未锁时成功（tally 锁定另由 faillock_locked 判定） */
        if (pam_arg_token(pl, "authfail")) return -1;
        return 1;
    }
    if (pam_module_is(pl, "pam_rootok.so"))
        return uid == 0 ? 1 : 0;
    if (pam_module_is(pl, "pam_listfile.so"))
        return pam_listfile_result(pl, user, groups, n_groups);
    if (pam_module_is(pl, "pam_succeed_if.so"))
        return pam_succeed_if_result(pl, user, uid, groups, n_groups);
    if (pam_module_is(pl, "pam_time.so")) {
        /* deep35 B-P2-2：file= 自定义规则文件同查 */
        char tfile[PATH_MAX] = "/etc/security/time.conf";
        char tcustom[PATH_MAX] = "";
        if (pam_arg_value(pl, "file", tcustom, sizeof(tcustom)) &&
            tcustom[0]) {
            if (tcustom[0] == '/')
                snprintf(tfile, sizeof(tfile), "%s", tcustom);
            else
                snprintf(tfile, sizeof(tfile),
                         "/etc/security/%s", tcustom);
        }
        return pam_time_denied_file(user, groups, n_groups,
                                    tfile, origin) ? 0 : 1;
    }
    if (pam_module_is(pl, "pam_access.so")) {
        char afile[PATH_MAX] = "/etc/security/access.conf";
        char custom[PATH_MAX] = "";
        if (pam_arg_value(pl, "file", custom, sizeof(custom)) &&
            custom[0])
            snprintf(afile, sizeof(afile), "%s", custom);
        return pam_access_denied_file(user, groups, n_groups,
                                      afile, origin) ? 0 : 1;
    }
    if (pam_module_is(pl, "pam_wheel.so")) {
        /* deep33 B-P1-6：pam_wheel 建模（sudo/su 栈限组）。
         * group= 缺省 wheel；deny 反转；use_uid 时查调用者
         * （即候选本人）。不在组且 required 即实际被拒。 */
        char grp[128] = "wheel";
        char gcustom[128] = "";
        if (pam_arg_value(pl, "group", gcustom, sizeof(gcustom)) &&
            gcustom[0])
            snprintf(grp, sizeof(grp), "%s", gcustom);
        int member = 0;
        for (int g = 0; g < n_groups; g++)
            if (strcmp(groups[g], grp) == 0) member = 1;
        if (uid == 0 && !pam_arg_token(pl, "use_uid")) return 1;
        /* deep45 B-P2-4: root_only only gates root target;
         * non-sudo origins here evaluate the candidate */
        if (pam_arg_token(pl, "root_only") &&
            origin != PAM_ORIGIN_SUDO && uid != 0)
            return 1;
        int ok = pam_arg_token(pl, "deny") ? !member : member;
        return ok ? 1 : 0;
    }
    if (pam_module_is(pl, "pam_tally2.so")) {
        /* deep33 B-P1-6：pam_tally2 无 tally 判定面——tally
         * 文件不存在/为空判成功，存在非空状态未知保守失败
         * （required 时否决，optional/sufficient 不终止）。 */
        char tf[PATH_MAX] = "/var/log/tallylog";
        char tcustom[PATH_MAX] = "";
        if (pam_arg_value(pl, "file", tcustom, sizeof(tcustom)) &&
            tcustom[0])
            snprintf(tf, sizeof(tf), "%s", tcustom);
        struct stat st;
        if (stat(RP(tf), &st) != 0 || st.st_size == 0) return 1;
        return 0;
    }
    /* deep33 B-P2-7：已知 2FA/exec/目录模块 required 时
     * 无法静态证明成功，判失败（sufficient 不终止、optional
     * 忽略，unix 后续成功仍可达；required 则否决）。 */
    if (pam_module_is(pl, "pam_google_authenticator.so") ||
        pam_module_is(pl, "pam_oath.so") ||
        pam_module_is(pl, "pam_exec.so") ||
        pam_module_is(pl, "pam_yubico.so") ||
        pam_module_is(pl, "pam_duo.so") ||
        pam_module_is(pl, "pam_sss.so") ||
        pam_module_is(pl, "pam_krb5.so") ||
        pam_module_is(pl, "pam_ldap.so") ||
        pam_module_is(pl, "pam_winbind.so"))
        return 0;
    /* deep34 B-P1-1：未知模块返回 -2，调用方按控制字段
     * 保守处理（required/requisite/bracket 否决，
     * sufficient/optional 不终止不否决）。 */
    return -2;
}
/* bracket control 中取 key 的动作；返回动作串或 NULL。
 * 重复键末值胜。 */
static const char *pam_bracket_lookup(const char *control, const char *key,
                                      char *buf, size_t bufsz)
{
    size_t kl = strlen(key);
    const char *found = NULL;
    size_t found_len = 0;
    for (const char *p = control; *p; p++) {
        if ((p == control || p[-1] == '[' || p[-1] == ' ' ||
             p[-1] == '\t') &&
            strncmp(p, key, kl) == 0 && p[kl] == '=') {
            const char *v = p + kl + 1;
            size_t vl = 0;
            while (v[vl] && v[vl] != ' ' && v[vl] != '\t' && v[vl] != ']')
                vl++;
            found = v;
            found_len = vl;
        }
    }
    if (!found) return NULL;
    if (found_len >= bufsz) found_len = bufsz - 1;
    memcpy(buf, found, found_len);
    buf[found_len] = '\0';
    return buf;
}
/* deep33 B-P1-4：PAM 路径析取建模。可用性语义是「任一
 * 登录路径可达」，旧口径六文件合取（未启用 DM 的 pam.d
 * 文件含 deny 即否决、UID0 被 sudo 栈否决、残留
 * system-auth 与 common-auth 双查）假锁死整类修复。
 * 路径：tty（login+common）、DM（实际 DM 文件+common）、
 * sudo（sudo+common，仅非 UID0 需口令时）。common 面：
 * common-auth 存在时只认它（残留 system-auth 不查），
 * 缺失时回落 system-auth（Fedora 形态）。 */
/* deep34 B-P1-1：单栈（auth 或 account）求值，include/
 * substack/@include 递归展开（深度上限 8 + 环路保护，
 * 目标缺失/成环保守否决）；bracket 跳行只在同栈内生效；
 * 未知模块 required/requisite/bracket 保守否决，
 * sufficient/optional 不终止。auth 与 account 分栈模拟
 * 后合取（sufficient 成功不得跨栈终止另一栈）。 */
/* deep35 B-P2-1：模块失败的具体 PAM 返回码（bracket
 * 具体码优先于 default，旧口径先查 default 后查 auth_err
 * 优先级反）。未知模块失败码 module_unknown。 */
static const char *pam_fail_code(const struct pam_line *pl)
{
    if (pam_module_is(pl, "pam_access.so") ||
        pam_module_is(pl, "pam_listfile.so") ||
        pam_module_is(pl, "pam_wheel.so") ||
        pam_module_is(pl, "pam_securetty.so") ||
        pam_module_is(pl, "pam_localuser.so"))
        return "perm_denied";
    if (pam_module_is(pl, "pam_time.so"))
        return "acct_expired";
    if (pam_module_is(pl, "pam_nologin.so"))
        return "auth_err";
    return "auth_err";
}
/* deep36 B-P1/P2：PAM impression 语义完整建模。
 * bracket ok/done/jump(N) 把模块结果记入 impression：
 * 成功记成功、失败记失败（旧口径 [auth_err=done] 终止
 * 却不记失败，高估可用）；done 终止、jump 跳行。
 * optional-only/全 ignore 栈无成功 impression 即失败。
 * include 是内联展开（done/jump 跨文件传播），substack
 * 是子栈（done 只终止子栈，结果作一个模块并入父栈）。
 * 模块 .so 缺失按 module_unknown（安全目录存在时才判，
 * 沙箱夹具无 security 目录不误判）。 */
struct pam_stack_result {
    int denied, bad, terminated, success_imp, modules;
    int skip_remaining;
};
/* deep38 B-P2-7：模块须常规文件且有读位——同名目录/
 * FIFO/设备/0000 文件不是可加载模块（旧口径存在即算）。 */
static int pam_module_file_ok(const char *abs)
{
    struct stat st;
    return stat(RP(abs), &st) == 0 && S_ISREG(st.st_mode) &&
           (st.st_mode & 0444) != 0;
}
static int pam_module_exists(const struct pam_line *pl)
{
    if (!pl->module[0]) return 0;
    if (pl->module[0] == '/')
        return pam_module_file_ok(pl->module);
    static const char *const dirs[] = {
        "/lib/x86_64-linux-gnu/security",
        "/usr/lib/x86_64-linux-gnu/security",
        "/lib/aarch64-linux-gnu/security",
        "/usr/lib/aarch64-linux-gnu/security",
        "/lib/security", "/usr/lib/security",
        "/lib64/security", "/usr/lib64/security",
        "/usr/lib64/pam", NULL
    };
    /* deep37 B-P2：相对子路径（如 security/pam_unix.so）
     * 按模块目录解析——依次试 /<module>、各 security
     * 目录/<module>、各目录父级/<module>（security/ 前缀
     * 形态）；任一 security 目录存在且全不中才判缺失，
     * 无目录的夹具不判。旧口径 stat(RP(module)) 把相对
     * 子路径误判 module_unknown 否决可用管理员。 */
    if (strchr(pl->module, '/')) {
        char *rooted = str_fmt("/%s", pl->module);
        int ok = pam_module_file_ok(rooted);
        free(rooted);
        if (ok) return 1;
    }
    int any_dir = 0;
    for (int i = 0; dirs[i]; i++) {
        struct stat st;
        if (stat(RP(dirs[i]), &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        any_dir = 1;
        char *path = str_fmt("%s/%s", dirs[i], pl->module);
        int ok = pam_module_file_ok(path);
        free(path);
        if (ok) return 1;
        if (strchr(pl->module, '/')) {
            const char *slash = strrchr(dirs[i], '/');
            if (slash && slash != dirs[i]) {
                char *pp = str_fmt("%.*s/%s",
                                   (int)(slash - dirs[i]),
                                   dirs[i], pl->module);
                ok = pam_module_file_ok(pp);
                free(pp);
                if (ok) return 1;
            }
        }
    }
    return !any_dir; /* 无安全目录的夹具不判缺失 */
}
static int pam_stack_denied_rec2(const char *path, const char *type,
                                 const char *user, long uid,
                                 char **groups, int n_groups,
                                 int origin, int depth,
                                 char **visited, int n_visited,
                                 int *exists,
                                 struct pam_stack_result *out)
{
    memset(out, 0, sizeof(*out));
    if (depth > 8) { out->denied = 1; return 1; }
    for (int i = 0; i < n_visited; i++) {
        char key[CCS_LINUX_PATH_BUF];
        snprintf(key, sizeof(key), "%s|%s", path, type);
        if (strcmp(visited[i], key) == 0) {
            out->denied = 1;
            return 1; /* 环路 */
        }
    }
    char *c = NULL;
    if (eng_read(RP(path), &c, NULL) != 0 || !c) {
        free(c);
        if (exists) *exists = 0;
        out->denied = depth > 0;
        return out->denied; /* include 目标缺失保守否决 */
    }
    if (exists) *exists = 1;
    char *key = str_fmt("%s|%s", path, type);
    char *nvisited[16];
    for (int i = 0; i < n_visited && i < 15; i++)
        nvisited[i] = visited[i];
    nvisited[n_visited] = key;
    int n = 0;
    char **lines = ccs_pam_logical_lines(c, &n);
    int bad = 0, skip = 0, terminated = 0, denied = 0;
    int success_imp = 0, modules = 0;
    for (int i = 0; i < n && !terminated && !denied; i++) {
        /* @include target：内联展开，终止/跳行传播 */
        {
            char *q = lines[i];
            while (*q == ' ' || *q == '\t') q++;
            if (strncmp(q, "@include", 8) == 0 &&
                (q[8] == ' ' || q[8] == '\t')) {
                if (skip > 0) { skip--; continue; }
                char target[512];
                if (sscanf(q + 8, "%511s", target) != 1) {
                    bad = 1;
                    continue;
                }
                char tpath[CCS_LINUX_PATH_BUF];
                if (target[0] == '/')
                    snprintf(tpath, sizeof(tpath), "%s", target);
                else
                    snprintf(tpath, sizeof(tpath), "/etc/pam.d/%s",
                             target);
                struct pam_stack_result sub;
                pam_stack_denied_rec2(tpath, type, user, uid,
                                      groups, n_groups, origin,
                                      depth + 1, nvisited,
                                      n_visited + 1, NULL, &sub);
                modules += sub.modules;
                if (sub.success_imp) success_imp = 1;
                if (sub.bad) bad = 1;
                if (sub.denied) denied = 1;
                if (sub.terminated) terminated = 1;
                if (sub.skip_remaining > 0)
                    skip = sub.skip_remaining;
                continue;
            }
        }
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, type) != 0) continue;
        if (skip > 0) { skip--; continue; }
        if (strcmp(pl.control, "include") == 0 ||
            strcmp(pl.control, "substack") == 0) {
            int is_sub = strcmp(pl.control, "substack") == 0;
            char tpath[CCS_LINUX_PATH_BUF];
            if (pl.module[0] == '/')
                snprintf(tpath, sizeof(tpath), "%s", pl.module);
            else
                snprintf(tpath, sizeof(tpath), "/etc/pam.d/%s",
                         pl.module);
            struct pam_stack_result sub;
            pam_stack_denied_rec2(tpath, type, user, uid,
                                  groups, n_groups, origin,
                                  depth + 1, nvisited,
                                  n_visited + 1, NULL, &sub);
            if (is_sub) {
                /* substack 结果作一个模块：子栈失败记 bad
                 * 不终止父栈，done 不传播 */
                modules += 1;
                if (sub.denied || sub.bad) bad = 1;
                else if (sub.success_imp) success_imp = 1;
            } else {
                modules += sub.modules;
                if (sub.success_imp) success_imp = 1;
                if (sub.bad) bad = 1;
                if (sub.denied) denied = 1;
                if (sub.terminated) terminated = 1;
                if (sub.skip_remaining > 0)
                    skip = sub.skip_remaining;
            }
            continue;
        }
        modules++;
        /* deep45 B-P1-7: truncated line = unknown module */
        int res = pl.truncated ? -2 :
            pam_module_success_result(&pl, user, uid,
                                            groups, n_groups, origin);
        /* deep36 B-P2：.so 缺失 = module_unknown */
        if (res != -2 && !pam_module_exists(&pl)) res = -2;
        if (res == -1) continue; /* IGNORE（如 faillock authfail） */
        const char *ctl = pl.control;
        if (res == -2) {
            /* 未知/未建模模块：required/requisite/bracket 否决 */
            if (strcmp(ctl, "required") == 0) bad = 1;
            else if (strcmp(ctl, "requisite") == 0) denied = 1;
            else if (ctl[0] == '[') {
                char act[32] = "";
                const char *a = pam_bracket_lookup(
                    ctl, "module_unknown", act, sizeof(act));
                if (!a)
                    a = pam_bracket_lookup(ctl, "default",
                                           act, sizeof(act));
                /* deep37 B-P2：未知模块 bracket 无
                 * module_unknown/default 动作 = ignore
                 * （PAM 语义），旧口径无动作记 bad 否决；
                 * ok/bad/reset/end 与已知模块同口径记
                 * 失败 impression。 */
                if (!a || strcmp(a, "ignore") == 0) { }
                else if (strcmp(a, "die") == 0) denied = 1;
                else if (strcmp(a, "done") == 0 ||
                         strcmp(a, "end") == 0) {
                    bad = 1; terminated = 1;
                } else if (strcmp(a, "ok") == 0 ||
                           strcmp(a, "bad") == 0) bad = 1;
                else if (strcmp(a, "reset") == 0) {
                    bad = 0; success_imp = 0;
                } else if (isdigit((unsigned char)a[0])) {
                    bad = 1; skip = atoi(a);
                } else bad = 1;
            }
            /* sufficient/optional 未知不终止不记 impression */
            continue;
        }
        if (ctl[0] == '[') {
            char act[32] = "";
            /* deep35 B-P2-1：具体返回码优先于 default */
            const char *a = pam_bracket_lookup(
                ctl, res ? "success" : pam_fail_code(&pl),
                act, sizeof(act));
            if (!a)
                a = pam_bracket_lookup(ctl, "default",
                                       act, sizeof(act));
            if (!a) continue; /* 无动作 = ignore */
            if (strcmp(a, "done") == 0 || strcmp(a, "end") == 0) {
                if (res) success_imp = 1; else bad = 1;
                terminated = 1;
            } else if (strcmp(a, "ok") == 0) {
                if (res) success_imp = 1; else bad = 1;
            } else if (strcmp(a, "die") == 0)
                denied = 1;
            else if (strcmp(a, "bad") == 0)
                bad = 1;
            else if (strcmp(a, "reset") == 0) {
                bad = 0;
                success_imp = 0;
            } else if (isdigit((unsigned char)a[0])) {
                if (res) success_imp = 1; else bad = 1;
                skip = atoi(a);
            }
            /* ignore：不记 impression */
        } else if (strcmp(ctl, "required") == 0) {
            if (res) success_imp = 1; else bad = 1;
        } else if (strcmp(ctl, "requisite") == 0) {
            if (res) success_imp = 1; else denied = 1;
        } else if (strcmp(ctl, "sufficient") == 0) {
            if (res) {
                success_imp = 1;
                if (!bad) terminated = 1;
            }
        } else if (strcmp(ctl, "optional") == 0) {
            if (res) success_imp = 1;
        }
    }
    ccs_pam_free_lines(lines, n);
    free(c);
    free(key);
    /* deep36 B-P2：有模块却无成功 impression（optional
     * 全失败/全 ignore）整体失败；空栈（夹具缺面）不判 */
    if (modules > 0 && !success_imp && !denied) bad = 1;
    out->denied = denied;
    out->bad = bad;
    out->terminated = terminated;
    out->success_imp = success_imp;
    out->modules = modules;
    out->skip_remaining = skip;
    return denied || bad;
}
static int pam_dm_name(char *buf, size_t buf_sz);
/* deep37 B-P1-1/B-P2：按 type 单栈求值。service 文件
 * 缺失回落 other 同 type 栈；common- 星/system-auth/
 * password-auth 是 include 目标不套 other。exists 报
 * 原文件存在性。common 只经 service 栈实际 include/
 * substack/@include 展开合取，不再无条件额外合取
 * （service 未 include common 时 common 拒绝不否决，
 * 与真实 PAM 一致）。 */
static int pam_file_denied_type(const char *path, const char *type,
                                const char *user, long uid,
                                char **groups, int n_groups,
                                int origin, int *exists)
{
    int ex = 0;
    struct pam_stack_result res;
    int denied = pam_stack_denied_rec2(path, type, user, uid,
                                       groups, n_groups, origin,
                                       0, NULL, 0, &ex, &res);
    if (exists) *exists = ex;
    /* deep38 B-P1-3：service 文件存在但该 type 栈
     * modules==0（只有 auth 无 account 等）同样回落
     * other 同 type——真实 PAM 空栈走 other，旧口径
     * 文件存在即不回落，other 的 account deny 被绕。 */
    if (denied) return 1;
    if (ex && res.modules > 0) return denied;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (strcmp(base, "other") != 0 &&
        strncmp(base, "common-", 7) != 0 &&
        strcmp(base, "system-auth") != 0 &&
        strcmp(base, "password-auth") != 0) {
        int oex = 0;
        struct pam_stack_result ores;
        int odenied = pam_stack_denied_rec2(
            "/etc/pam.d/other", type, user, uid,
            groups, n_groups, origin, 0, NULL, 0, &oex, &ores);
        if (oex && ores.modules > 0) return odenied;
        /* service+other 双缺失/双空：真实根判 denied
         * （PAM 无栈即拒绝，与 autologin 口径一致）；
         * 沙箱夹具保留宽松（最小夹具无 pam.d）。 */
        {
            const char *root = ccs_audit_root();
            if (!root || !*root) return 1;
        }
        return 0;
    }
    if (ex) return denied;
    {
        const char *root = ccs_audit_root();
        if (!root || !*root) return 1;
    }
    return 0; /* 沙箱缺失：无拒绝证据（最小夹具口径） */
}
/* deep43 B-P2-1: expired password (forced change on
 * login) only stays usable if the password stack can
 * actually change it; shadow first entry, same today
 * calibre as usable_admin. */
static int user_pw_expired_needs_change(const char *user)
{
    if (!user || !*user) return 0;
    struct sh_list sh = {0};
    if (sh_load(&sh) != 0) return 0;
    long today = (long)(time(NULL) / 86400);
    int expired = 0;
    for (int i = 0; i < sh.n; i++) {
        if (strcmp(sh.v[i].name, user) != 0) continue;
        if (sh.v[i].lastchg == 0) expired = 1;
        else if (sh.v[i].lastchg > 0 && sh.v[i].maxage > 0 &&
                 sh.v[i].lastchg + sh.v[i].maxage <= today)
            expired = 1;
        break; /* first entry wins */
    }
    sh_free(&sh);
    return expired;
}
static int pam_file_denied(const char *path, const char *user, long uid,
                           char **groups, int n_groups, int origin,
                           int *exists)
{
    int ex = 0;
    if (pam_file_denied_type(path, "auth", user, uid, groups,
                             n_groups, origin, &ex)) {
        if (exists) *exists = ex;
        return 1;
    }
    if (pam_file_denied_type(path, "account", user, uid,
                             groups, n_groups, origin, NULL)) {
        if (exists) *exists = ex;
        return 1;
    }
    /* deep43 B-P2-1 + deep44 B-P2-3: login and sudo
     * (pam_session default on) open a PAM session; a
     * denied session stack blocks after auth. */
    if (origin != PAM_ORIGIN_SUDO &&
        pam_file_denied_type(path, "session", user, uid,
                             groups, n_groups, origin, NULL)) {
        if (exists) *exists = ex;
        return 1;
    }
    /* deep43 B-P2-1: expired password forces a change
     * through the password stack; denied there = locked */
    if (user_pw_expired_needs_change(user) &&
        pam_file_denied_type(path, "password", user, uid,
                             groups, n_groups, origin, NULL)) {
        if (exists) *exists = ex;
        return 1;
    }
    if (exists) *exists = ex;
    return 0;
}
/* deep35 B-P1-2：autologin 专用 PAM service 判定。实际
 * autologin 走 <dm>-autologin service（lightdm-autologin/
 * gdm-autologin/sddm-autologin），不是 DM 本体 pam 文件；
 * service 缺失回落 other，两者皆缺则不可达（不得恒可达）。
 * 只评 autologin service 文件本身（其内 include 自行
 * 展开），不额外合取 common。dm_hint 为候选来源 DM。 */
static int pam_autologin_reachable(const char *user, long uid,
                                   char **groups, int n_groups,
                                   const char *dm_hint)
{
    char dm[128] = "";
    if (dm_hint && *dm_hint)
        snprintf(dm, sizeof(dm), "%s", dm_hint);
    else if (!pam_dm_name(dm, sizeof(dm)))
        return 0;
    const char *svc = NULL;
    if (strstr(dm, "lightdm")) svc = "lightdm-autologin";
    else if (strstr(dm, "gdm")) svc = "gdm-autologin";
    else if (strstr(dm, "sddm")) svc = "sddm-autologin";
    else return 0;
    char path[256];
    snprintf(path, sizeof(path), "/etc/pam.d/%s", svc);
    int exists = 0;
    int denied = pam_file_denied(path, user, uid, groups,
                                 n_groups, PAM_ORIGIN_DM,
                                 &exists);
    if (exists) return !denied;
    /* service 缺失：other 在场才按 other 判定（pam_file_denied
     * 已回落），other 也缺失不可达 */
    if (eng_exists(RP("/etc/pam.d/other"))) return !denied;
    return 0;
}
/* 实际 DM 的 pam.d 名（display-manager.service 链接目标
 * 或 /etc/X11/default-display-manager 内容）；未知返回 0。 */
static int dm_name_known_or_pam_exists(const char *name)
{
    static const char *const known[] = {
        "gdm", "gdm3", "lightdm", "sddm", "xdm", "lxdm",
        "slim", "mdm", "kdm", "entrance", "greetd", "ly",
        "nodm", "wdm", "lemurs", NULL
    };
    for (int i = 0; known[i]; i++)
        if (strcmp(name, known[i]) == 0) return 1;
    char path[256];
    snprintf(path, sizeof(path), "/etc/pam.d/%s", name);
    return eng_exists(RP(path));
}
static int dm_masked_link(const char *path)
{
    char target[512];
    ssize_t n = readlink(RP(path), target, sizeof(target) - 1);
    if (n <= 0) return 0;
    target[n] = '\0';
    return strcmp(target, "/dev/null") == 0;
}
static int pam_dm_name(char *buf, size_t buf_sz)
{
    /* deep39 B-P1-1：masked DM 否决其它证据（ddm 残留
     * 不得复活已 mask 的 DM）；只认已知 DM 名或实际
     * 存在 PAM service 文件的名字（null/任意串不认） */
    if (dm_masked_link("/etc/systemd/system/display-manager.service"))
        return 0;
    char link[128] = "";
    if (ccs_dm_link_target(link, sizeof(link)) && link[0]) {
        snprintf(buf, buf_sz, "%s", link);
        char *dot = strstr(buf, ".service");
        if (dot) *dot = '\0';
        if (buf[0] && dm_name_known_or_pam_exists(buf)) return 1;
        buf[0] = '\0';
        return 0;
    }
    char *c = NULL;
    if (eng_read(RP("/etc/X11/default-display-manager"), &c, NULL) == 0 &&
        c) {
        char *t = trim(c);
        const char *base = strrchr(t, '/');
        base = base ? base + 1 : t;
        char tmp[128];
        snprintf(tmp, sizeof(tmp), "%s", base);
        tmp[strcspn(tmp, " \t\r\n")] = '\0';
        free(c);
        c = NULL;
        if (tmp[0] && dm_name_known_or_pam_exists(tmp)) {
            snprintf(buf, buf_sz, "%s", tmp);
            return 1;
        }
    }
    free(c);
    return 0;
}
/* 登录路径可达（tty 或 DM 任一）；dm_only=1 只看 DM 路径
 * （autologin）。文件缺失=无拒绝证据，该路径按可达计
 * （最小夹具口径与旧模型一致）；DM 未知且无 DM pam 文件
 * 时 DM 路径不可达（tty 仍可达），dm_only 时按可达计
 * （autologin 候选本就源自 DM 配置）。 */
static int pam_login_reachable(const char *user, long uid,
                               char **groups, int n_groups,
                               int dm_only)
{
    /* deep37 B-P2：common 只在 login/DM service 栈实际
     * include 时合取（栈内展开），不无条件额外合取 */
    if (!dm_only &&
        !pam_file_denied("/etc/pam.d/login", user, uid,
                         groups, n_groups, PAM_ORIGIN_TTY, NULL))
        return 1;
    char dm[128] = "";
    if (pam_dm_name(dm, sizeof(dm))) {
        /* deep39 B-P1-1：gdm/gdm3 别名缺失不借 other——
         * 任一别名文件在场时只评在场别名栈本身（不回落
         * other），缺失别名的 other 放行不得绕过在场
         * 别名的 deny；双缺失才走 other 口径 */
        if (strcmp(dm, "gdm") == 0 || strcmp(dm, "gdm3") == 0) {
            int any_alias = 0;
            const char *aliases[] = {"gdm", "gdm3", NULL};
            for (int k = 0; aliases[k]; k++) {
                char path[256];
                snprintf(path, sizeof(path), "/etc/pam.d/%s",
                         aliases[k]);
                if (!eng_exists(RP(path))) continue;
                any_alias = 1;
                int ex = 0;
                struct pam_stack_result res;
                int denied = pam_stack_denied_rec2(
                    path, "auth", user, uid, groups, n_groups,
                    PAM_ORIGIN_DM, 0, NULL, 0, &ex, &res);
                if (!denied)
                    denied = pam_stack_denied_rec2(
                        path, "account", user, uid, groups,
                        n_groups, PAM_ORIGIN_DM, 0, NULL, 0,
                        &ex, &res);
                /* deep43 B-P2-1: DM login session stack +
                 * expired-password stack, same alias file */
                if (!denied)
                    denied = pam_stack_denied_rec2(
                        path, "session", user, uid, groups,
                        n_groups, PAM_ORIGIN_DM, 0, NULL, 0,
                        &ex, &res);
                if (!denied &&
                    user_pw_expired_needs_change(user))
                    denied = pam_stack_denied_rec2(
                        path, "password", user, uid, groups,
                        n_groups, PAM_ORIGIN_DM, 0, NULL, 0,
                        &ex, &res);
                if (!denied) return 1;
            }
            if (any_alias) return 0;
        }
        char path[256];
        snprintf(path, sizeof(path), "/etc/pam.d/%s", dm);
        if (!pam_file_denied(path, user, uid, groups, n_groups,
                             PAM_ORIGIN_DM, NULL))
            return 1;
        return 0;
    }
    static const char *const dm_files[] = {
        "/etc/pam.d/lightdm", "/etc/pam.d/gdm3", "/etc/pam.d/gdm",
        "/etc/pam.d/sddm", NULL
    };
    int any_exists = 0, any_denied = 0;
    for (int i = 0; dm_files[i]; i++) {
        int exists = 0;
        int denied = pam_file_denied(dm_files[i], user, uid,
                                     groups, n_groups,
                                     PAM_ORIGIN_DM, &exists);
        if (denied) any_denied = 1;
        if (exists) {
            any_exists = 1;
            if (!denied) return 1;
        }
    }
    /* deep38 B-P1-3：DM 文件缺失但 other 拒绝（或真实根
     * 双缺失判 denied）不得因文件不存在被忽略 */
    return dm_only && !any_exists && !any_denied;
}
/* deep37 B-P1-1：sudo PAM 拆 auth/account——NOPASSWD
 * 只绕 auth（免密），account 栈拒绝（pam_access/
 * pam_time/账户过期类）照常否决；旧口径 grant_np
 * 整栈绕过把 account 拒绝的管理员误计可用（锁死
 * 方向）。common 同样只经 sudo 栈 include 合取。 */

/* deep47 B-P1-4: pam_session via the main sudoers
 * parser (include expansion, all scope kinds,
 * comma-space continuation) instead of a subset
 * re-parse that missed drop-ins and mis-scoped
 * @host/!cmd Defaults. */
static int sudoers_pam_session_off(const char *user, long uid,
                                   char **groups, int n_groups)
{
    struct sudoers_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.user = user;
    ctx.uid = uid;
    ctx.groups = groups;
    ctx.n_groups = n_groups;
    if (eng_is_regular_file(RP("/etc/sudoers")))
        sudoers_eval_file(&ctx, "/etc/sudoers");
    int off = ctx.pam_session_off && !ctx.syntax_bad &&
              !ctx.parser_truncated;
    sv_free(&ctx.alias_names);
    sv_free(&ctx.alias_members);
    sv_free(&ctx.cmnd_names);
    sv_free(&ctx.cmnd_members);
    sv_free(&ctx.runas_names);
    sv_free(&ctx.runas_members);
    sv_free(&ctx.host_names);
    sv_free(&ctx.host_members);
    return off;
}
static int pam_sudo_denied_type(const char *type, const char *user,
                                long uid, char **groups,
                                int n_groups)
{
    /* deep43 B-P2-1: sudo is not session-checked, but an
     * expired password must change through the sudo
     * password stack - fold it into the account verdict */
    if (pam_file_denied_type("/etc/pam.d/sudo", type, user,
                             uid, groups, n_groups,
                             PAM_ORIGIN_SUDO, NULL))
        return 1;
    if (strcmp(type, "account") == 0 &&
        user_pw_expired_needs_change(user) &&
        pam_file_denied_type("/etc/pam.d/sudo",
                             "password", user, uid,
                             groups, n_groups,
                             PAM_ORIGIN_SUDO, NULL))
        return 1;
    /* deep44 B-P2-3: sudo pam_session defaults on;
     * session stack denial vetoes sudo unless sudoers
     * explicitly disables pam_session. */
    if (strcmp(type, "account") == 0) {
        if (!sudoers_pam_session_off(user, uid, groups,
                                     n_groups) &&
            pam_file_denied_type("/etc/pam.d/sudo",
                                 "session", user, uid,
                                 groups, n_groups,
                                 PAM_ORIGIN_SUDO, NULL))
            return 1;
    }
    return 0;
}
/* deep34 B-P2-5：同名重复 passwd/shadow 只认首条
 * （NSS 首条匹配，后条可用不得掩盖首条锁定）。 */
static const struct pw_ent *pw_first(const struct pw_list *pw,
                                     const char *name)
{
    for (int j = 0; j < pw->n; j++)
        if (strcmp(pw->v[j].name, name) == 0) return &pw->v[j];
    return NULL;
}
static const struct sh_ent *sh_first(const struct sh_list *sh,
                                     const char *name)
{
    for (int j = 0; j < sh->n; j++)
        if (strcmp(sh->v[j].name, name) == 0) return &sh->v[j];
    return NULL;
}
/* deep35 B-P1-2：SDDM 配置 [Autologin] 段 User=（末值胜，
 * 空值取消返回空串）。段感知，[General] User 不误取。 */
/* deep48 B-P1-1/B-P2: shared DM config file lists.
 * GDM: only the distro-effective file counts
 * (Debian daemon.conf, else custom.conf) - same
 * gdm_effective_conf as scan, dead config never
 * proves a usable admin. SDDM search order:
 * /usr/lib/sddm/sddm.conf.d, /etc/sddm.conf.d,
 * /etc/sddm.conf (later overrides earlier). */
static const char *gdm_effective_conf(void);
static void sddm_conf_files(struct strvec *out)
{
    static const char *const dirs[2] = {
        "/usr/lib/sddm/sddm.conf.d", "/etc/sddm.conf.d"
    };
    for (int d = 0; d < 2; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(dirs[d]), &names, &nn) != 0)
            continue;
        for (size_t a = 0; a < nn; a++)
            for (size_t b = a + 1; b < nn; b++)
                if (strcmp(names[a], names[b]) > 0) {
                    char *tmp = names[a];
                    names[a] = names[b];
                    names[b] = tmp;
                }
        for (size_t i = 0; i < nn; i++) {
            size_t ln = strlen(names[i]);
            if (ln < 5 ||
                strcmp(names[i] + ln - 5, ".conf") != 0)
                continue;
            char *path = str_fmt("%s/%s", dirs[d], names[i]);
            sv_push_dup(out, path);
            free(path);
        }
        eng_listdir_free(names, nn);
    }
    sv_push_dup(out, "/etc/sddm.conf");
}
static char *sddm_autologin_user(const char *content)
{
    int in_auto = 0;
    char *result = NULL;
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        char *q = trim(lines[i]);
        if (!*q || *q == '#' || *q == ';') continue;
        if (*q == '[') {
            in_auto = strncasecmp(q, "[Autologin]", 11) == 0;
            continue;
        }
        if (!in_auto) continue;
        if (strncasecmp(q, "User", 4) == 0) {
            const char *p = q + 4;
            while (*p == ' ' || *p == '\t') p++;
            if (*p != '=') continue;
            p++;
            while (*p == ' ' || *p == '\t') p++;
            char val[128];
            snprintf(val, sizeof(val), "%s", p);
            val[strcspn(val, " \t\r\n#;")] = '\0';
            free(result);
            result = xstrdup(val);
        }
    }
    free_lines(lines, n);
    return result;
}
/* deep38 B-P1-5：autologin 候选逐 DM 启用证据——陈旧
 * DM 配置（已切走的 lightdm autologin-user）不得计
 * 可用管理员。证据：display-manager.service 链接
 * 目标、graphical wants 链接、multi-user/graphical
 * wants 的 <dm>.service 链接、/etc/X11/default-
 * display-manager、display-manager.service 常规文件
 * ExecStart。masked（->/dev/null）不算证据。 */
static int dm_target_matches(const char *target, const char *dm)
{
    const char *base = strrchr(target, '/');
    base = base ? base + 1 : target;
    char want[64];
    snprintf(want, sizeof(want), "%s.service", dm);
    if (strcmp(base, want) == 0) return 1;
    if (strcmp(dm, "gdm") == 0 && strcmp(base, "gdm3.service") == 0)
        return 1;
    return 0;
}
static int dm_link_names(const char *path, const char *dm)
{
    char target[512];
    ssize_t n = readlink(RP(path), target, sizeof(target) - 1);
    if (n <= 0) return 0;
    target[n] = '\0';
    if (strcmp(target, "/dev/null") == 0) return 0;
    return dm_target_matches(target, dm);
}
/* deep39 B-P1-2：unit 文件 [Service] ExecStart 严格解析：
 * 只认 [Service] 段 ExecStart=（ExecStartPre/Post 不算），
 * 末值胜，空值重置。返回 1 且 bin 填二进制 basename；
 * 无有效 ExecStart 返回 0。 */
static int unit_execstart_bin(const char *path, char *bin,
                              size_t bin_sz, char *full,
                              size_t full_sz)
{
    char *c = NULL;
    if (eng_read(RP(path), &c, NULL) != 0 || !c) {
        free(c);
        return 0;
    }
    int n = 0, in_service = 0, have = 0;
    char last[512] = "";
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        char *q = trim(lines[i]);
        if (!*q || *q == '#' || *q == ';') continue;
        if (*q == '[') {
            in_service = strncasecmp(q, "[Service]", 9) == 0;
            continue;
        }
        if (!in_service) continue;
        if (strncmp(q, "ExecStart", 9) != 0) continue;
        const char *p = q + 9;
        while (*p == ' ' || *p == '\t') p++;
        if (*p != '=') continue; /* ExecStartPre/Post 等 */
        p++;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) { /* 空值重置 */
            have = 0;
            last[0] = '\0';
            continue;
        }
        snprintf(last, sizeof(last), "%s", p);
        have = 1;
    }
    free_lines(lines, n);
    free(c);
    if (!have) return 0;
    char *v = last;
    while (*v == '-' || *v == '+' || *v == '!' || *v == '@' ||
           *v == ':')
        v++;
    v[strcspn(v, " \t")] = '\0';
    if (full && full_sz) snprintf(full, full_sz, "%s", v);
    const char *base = strrchr(v, '/');
    base = base ? base + 1 : v;
    snprintf(bin, bin_sz, "%s", base);
    return bin[0] != '\0';
}
static int dm_bin_matches(const char *bin, const char *dm)
{
    return strcmp(bin, dm) == 0 ||
           (strcmp(dm, "gdm") == 0 && strcmp(bin, "gdm3") == 0);
}
/* 真实根上 DM 二进制/unit 须实际存在（沙箱夹具保留宽松，
 * 与 pam other 回落同口径）；masked 一律否决。 */
static int dm_binary_exists(const char *dm)
{
    const char *root = ccs_audit_root();
    if (root && *root) return 1; /* 沙箱最小夹具口径 */
    static const char *const dirs[] = {
        "/usr/sbin", "/usr/bin", "/sbin", "/bin", NULL
    };
    for (int i = 0; dirs[i]; i++) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/%s", dirs[i], dm);
        if (eng_exists(RP(path))) return 1;
        if (strcmp(dm, "gdm") == 0) {
            snprintf(path, sizeof(path), "%s/gdm3", dirs[i]);
            if (eng_exists(RP(path))) return 1;
        }
    }
    static const char *const unit_dirs[] = {
        "/etc/systemd/system", "/lib/systemd/system",
        "/usr/lib/systemd/system", NULL
    };
    for (int i = 0; unit_dirs[i]; i++) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/%s.service",
                 unit_dirs[i], dm);
        if (eng_exists(RP(path))) return 1;
        if (strcmp(dm, "gdm") == 0) {
            snprintf(path, sizeof(path), "%s/gdm3.service",
                     unit_dirs[i]);
            if (eng_exists(RP(path))) return 1;
        }
    }
    return 0;
}
/* 权威 DM 选择：display-manager.service 链接目标优先，
 * 其次 default-display-manager。多 DM 证据并存时只有
 * 权威 DM 计证据，陈旧 DM wants/ddm 不复活。masked
 * 返回 -1（全否决），无权威返回 0，命中填 name 返回 1。 */
static int dm_authoritative(char *name, size_t name_sz)
{
    if (dm_masked_link("/etc/systemd/system/display-manager.service"))
        return -1;
    char link[128] = "";
    if (ccs_dm_link_target(link, sizeof(link)) && link[0]) {
        snprintf(name, name_sz, "%s", link);
        char *dot = strstr(name, ".service");
        if (dot) *dot = '\0';
        return name[0] ? 1 : 0;
    }
    char *c = NULL;
    if (eng_read(RP("/etc/X11/default-display-manager"),
                 &c, NULL) == 0 && c) {
        char *t = trim(c);
        t[strcspn(t, " \t\r\n")] = '\0';
        const char *base = strrchr(t, '/');
        base = base ? base + 1 : t;
        if (*base) {
            snprintf(name, name_sz, "%s", base);
            free(c);
            return 1;
        }
    }
    free(c);
    return 0;
}
/* deep41 B-P1-2: autologin only counts when the default
 * target actually boots graphical. multi-user/rescue/
 * emergency default means DM never starts, stale autologin
 * config must not count as usable admin. Unparseable/
 * missing/custom target fail-closed (regular file counts
 * only with explicit Wants/Requires graphical.target or
 * display-manager.service). */
static int default_target_graphical(void)
{
    static const char *const paths[] = {
        "/etc/systemd/system/default.target",
        "/run/systemd/system/default.target",
        "/lib/systemd/system/default.target",
        "/usr/lib/systemd/system/default.target", NULL
    };
    for (int i = 0; paths[i]; i++) {
        struct stat st;
        if (lstat(RP(paths[i]), &st) != 0) continue;
        if (S_ISLNK(st.st_mode)) {
            char target[512];
            ssize_t n = readlink(RP(paths[i]), target,
                                 sizeof(target) - 1);
            if (n <= 0) return 0;
            target[n] = '\0';
            const char *base = strrchr(target, '/');
            base = base ? base + 1 : target;
            return strcmp(base, "graphical.target") == 0;
        }
        if (S_ISREG(st.st_mode)) {
            char *c = NULL;
            if (eng_read(RP(paths[i]), &c, NULL) != 0 || !c) {
                free(c);
                return 0;
            }
            int ok = 0;
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int j = 0; j < n; j++) {
                char *q = trim(lines[j]);
                if (strncmp(q, "Wants=", 6) == 0 ||
                    strncmp(q, "Requires=", 9) == 0) {
                    if (strstr(q, "graphical.target") ||
                        strstr(q, "display-manager.service"))
                        ok = 1;
                }
            }
            free_lines(lines, n);
            free(c);
            return ok;
        }
        return 0;
    }
    return 0;
}
static int dm_enable_evidence(const char *dm)
{
    if (!default_target_graphical()) return 0;
    /* masked 否决：display-manager 或本 DM unit 被 mask
     * 时其它证据（wants/ddm/ExecStart）一律不算 */
    if (dm_masked_link("/etc/systemd/system/display-manager.service"))
        return 0;
    {
        char path[PATH_MAX];
        snprintf(path, sizeof(path),
                 "/etc/systemd/system/%s.service", dm);
        if (dm_masked_link(path)) return 0;
        if (strcmp(dm, "gdm") == 0 &&
            dm_masked_link("/etc/systemd/system/gdm3.service"))
            return 0;
        if (dm_masked_link("/etc/systemd/system/graphical.target.wants/"
                           "display-manager.service"))
            return 0;
    }
    /* 多 DM 口径：权威选择存在时只有权威 DM 计证据 */
    {
        char auth[128] = "";
        int ar = dm_authoritative(auth, sizeof(auth));
        if (ar < 0) return 0;
        if (ar > 0)
            return dm_bin_matches(auth, dm) &&
                   dm_binary_exists(dm);
    }
    if (dm_link_names("/etc/systemd/system/display-manager.service", dm))
        return dm_binary_exists(dm);
    if (dm_link_names("/etc/systemd/system/graphical.target.wants/"
                      "display-manager.service", dm))
        return dm_binary_exists(dm);
    static const char *const want_dirs[] = {
        "/etc/systemd/system/multi-user.target.wants",
        "/etc/systemd/system/graphical.target.wants", NULL
    };
    for (int i = 0; want_dirs[i]; i++) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/%s.service", want_dirs[i], dm);
        if (dm_masked_link(path)) continue;
        if (dm_link_names(path, dm)) return dm_binary_exists(dm);
        /* wants 常规文件：有 ExecStart 时二进制须匹配，
         * 无 ExecStart 沙箱夹具口径计数、真实根须二进制 */
        {
            struct stat wst;
            if (lstat(RP(path), &wst) == 0 && S_ISREG(wst.st_mode)) {
                char bin[128] = "", full[512] = "";
                if (unit_execstart_bin(path, bin, sizeof(bin),
                                       full, sizeof(full)))
                    return dm_bin_matches(bin, dm) &&
                           dm_binary_exists(dm);
                return dm_binary_exists(dm);
            }
        }
        if (strcmp(dm, "gdm") == 0) {
            snprintf(path, sizeof(path), "%s/gdm3.service", want_dirs[i]);
            if (dm_masked_link(path)) continue;
            if (dm_link_names(path, dm)) return dm_binary_exists(dm);
            struct stat wst;
            if (lstat(RP(path), &wst) == 0 && S_ISREG(wst.st_mode)) {
                char bin[128] = "", full[512] = "";
                if (unit_execstart_bin(path, bin, sizeof(bin),
                                       full, sizeof(full)))
                    return dm_bin_matches(bin, dm) &&
                           dm_binary_exists(dm);
                return dm_binary_exists(dm);
            }
        }
    }
    {
        /* 常规文件 display-manager.service：[Service]
         * ExecStart 末值定 DM，二进制须存在（真实根） */
        struct stat st;
        if (lstat(RP("/etc/systemd/system/display-manager.service"),
                  &st) == 0 && S_ISREG(st.st_mode)) {
            char bin[128] = "", full[512] = "";
            if (unit_execstart_bin(
                    "/etc/systemd/system/display-manager.service",
                    bin, sizeof(bin), full, sizeof(full)) &&
                dm_bin_matches(bin, dm)) {
                const char *root = ccs_audit_root();
                if (root && *root) return 1;
                return full[0] && eng_exists(RP(full));
            }
        }
    }
    return 0;
}
/* deep38 B-P1-5：LightDM autologin-user 只认
 * [Seat:*]/[Seat:seat0] 段（段外/[LightDM]/[Seat:seat1]
 * 不生效）；seat0 覆盖 star（含空值取消），同文件与
 * 跨文件末值胜由调用方序合并。 */
static void lightdm_autologin_scan(const char *content,
                                   char **star, char **seat0)
{
    int n = 0, sect = 0; /* 1 star 2 seat0 */
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        char *q = trim(lines[i]);
        if (!*q || *q == '#' || *q == ';') continue;
        if (*q == '[') {
            sect = 0;
            if (strncasecmp(q, "[Seat:*]", 8) == 0) sect = 1;
            else if (strncasecmp(q, "[Seat:seat0]", 12) == 0) sect = 2;
            continue;
        }
        if (!sect) continue;
        if (strncasecmp(q, "autologin-user", 14) != 0) continue;
        const char *v = q + 14;
        while (*v == ' ' || *v == '\t') v++;
        if (*v != '=') continue;
        v++;
        while (*v == ' ' || *v == '\t') v++;
        char val[128];
        snprintf(val, sizeof(val), "%s", v);
        val[strcspn(val, " \t\r\n#;")] = '\0';
        char **dst = sect == 2 ? seat0 : star;
        free(*dst);
        *dst = xstrdup(val);
    }
    free_lines(lines, n);
}
static int usable_admin_impl(char **exclude, int n_exclude,
                             int exclude_autologin,
                             char **exclude_files, int n_exclude_files)
{
    if (ccs_nsswitch_nonfiles()) return 0; /* deep26 A-P0-5 不可证明 */
    struct sh_list sh = {0};
    if (sh_load(&sh) != 0) return 0;
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) { sh_free(&sh); return 0; }
    struct group_all ga;
    group_all_load(&ga);
    if (ga.n == 0) { pw_free(&pw); sh_free(&sh); return 0; }
    long today = (long)(time(NULL) / 86400);
    /* root 口令可用性（Defaults rootpw/targetpw 前提） */
    int root_pw_usable = 0;
    {
        const struct sh_ent *rsh = sh_first(&sh, "root");
        const struct pw_ent *pe = pw_first(&pw, "root");
        if (rsh && pe && pe->uid == 0 &&
            shadow_pw_usable(rsh, today) &&
            !(exclude && cfg_list_has(exclude, n_exclude, "root")))
            root_pw_usable = 1;
        /* deep40 B-P1-5: rootpw path also needs root not
         * faillock-locked (even_deny_root tally) */
        if (root_pw_usable && pe) {
            char **rgn = NULL;
            long *rgg = NULL;
            int rng = 0;
            user_group_face(&ga, "root", pe->gid, &rgn, &rgg,
                            &rng);
            if (faillock_locked("root", 1, rgn, rng))
                root_pw_usable = 0;
            /* deep42 B-P2-8: rootpw path authenticates as
             * root through sudo PAM; pam_listfile/pam_access
             * denying root in sudo auth/account stacks voids
             * it (previously only the invoking user was
             * checked) */
            if (root_pw_usable &&
                (pam_sudo_denied_type("auth", "root", 0,
                                      rgn, rng) ||
                 pam_sudo_denied_type("account", "root", 0,
                                      rgn, rng)))
                root_pw_usable = 0;
            for (int k = 0; k < rng; k++) free(rgn[k]);
            free(rgn);
            free(rgg);
        }
    }
    int usable = 0;
    for (int i = 0; i < sh.n && !usable; i++) {
        const char *name = sh.v[i].name;
        if (sh_first(&sh, name) != &sh.v[i]) continue; /* 首条 */
        if (exclude && cfg_list_has(exclude, n_exclude, name)) continue;
        if (!shadow_pw_usable(&sh.v[i], today)) continue;
        const struct pw_ent *pe = pw_first(&pw, name);
        if (!pe || !shell_login_ok(pe->shell, pe->name, pe->uid, pe->gid)) continue;
        if (!home_usable(pe)) continue;
        char **gnames = NULL;
        long *ggids = NULL;
        int ng = 0;
        user_group_face(&ga, name, pe->gid, &gnames, &ggids, &ng);
        /* deep33 B-P1-4：路径析取——UID0 只需登录路径可达
         * （不查 sudo 栈）；非 UID0 需登录可达 + sudo 授权，
         * sudo 口令栈仅 PASSWD 授权时否决（NOPASSWD 不被
         * sudo 口令栈 deny 否决）。 */
        /* deep34 B-P1-2：pam_access 只经实际 PAM 栈判定 */
        int denied = !pam_login_reachable(name, pe->uid, gnames, ng, 0);
        int locked = faillock_locked(name, pe->uid == 0,
                                     gnames, ng);
        if (!denied && !locked) {
            if (pe->uid == 0) {
                usable = 1; /* UID=0 直登（名不限） */
            } else {
                int in_admin = 0;
                for (int k = 0; k < ng; k++)
                    if (strcmp(gnames[k], "sudo") == 0 ||
                        strcmp(gnames[k], "wheel") == 0 ||
                        strcmp(gnames[k], "admin") == 0)
                        in_admin = 1;
                int grant_np = 0;
                if (sudoers_grants_full_np(name, pe->uid, gnames, ng,
                                        ggids, ng, in_admin,
                                        root_pw_usable, exclude_files,
                                        n_exclude_files, &grant_np) &&
                    /* deep37 B-P1-1：NOPASSWD 只绕 auth */
                    ((grant_np ||
                      !pam_sudo_denied_type("auth", name, pe->uid,
                                            gnames, ng)) &&
                     !pam_sudo_denied_type("account", name,
                                           pe->uid, gnames, ng)))
                    usable = 1;
            }
        }
        for (int k = 0; k < ng; k++) free(gnames[k]);
        free(gnames);
        free(ggids);
    }
    if (!usable && !exclude_autologin) {
        /* deep38 B-P1-5：逐 DM 实际启用证据，无证据 DM
         * 不取 autologin 候选（陈旧配置不计可用） */
        /* deep40 B-P2: DM evidence merged -- authoritative
         * DM computed once; only it can carry evidence */
        int ev_lightdm = 0, ev_gdm = 0, ev_sddm = 0;
        {
            char auth[128] = "";
            int ar = dm_authoritative(auth, sizeof(auth));
            if (ar > 0) {
                if (dm_bin_matches(auth, "lightdm"))
                    ev_lightdm = dm_enable_evidence("lightdm");
                else if (dm_bin_matches(auth, "gdm"))
                    ev_gdm = dm_enable_evidence("gdm");
                else if (dm_bin_matches(auth, "sddm"))
                    ev_sddm = dm_enable_evidence("sddm");
            } else if (ar == 0) {
                ev_lightdm = dm_enable_evidence("lightdm");
                ev_gdm = dm_enable_evidence("gdm");
                ev_sddm = dm_enable_evidence("sddm");
            }
        }
        if (ev_lightdm || ev_gdm || ev_sddm) {
            /* autologin 用户须真实存在、shell 可登录、且为 UID0
             * 或有完整 sudo 授权（组名 alone 不再证明）。 */
            /* deep27 B-P1-7：只取最终生效的一个 autologin-user
             * （旧口径全部出现过的值并集判可用，被覆盖的旧
             * 管理员仍计可用放行批量摘组/删用户）。LightDM：
             * conf.d 字典序合并、主文件覆盖、空值取消；GDM：
             * custom.conf 优先于 daemon.conf、enable 与 user
             * 同文件判定。链接目标已知时只认该 DM。 */
            struct strvec candidates = {0};
            struct strvec cand_dm = {0}; /* deep35 B-P1-2 来源 DM */
            int want_lightdm = ev_lightdm;
            int want_gdm = ev_gdm;
            int want_sddm = ev_sddm;
            if (want_gdm) {
                /* deep48 B-P1-1: only the distro-effective
                 * file (scan calibre); dead config in the
                 * ignored file must not prove usable */
                const char *gfiles[1] = { gdm_effective_conf() };
                char env[64] = "", uv[128] = "";
                int have_en = 0, have_u = 0;
                for (int i = 0; i < 1; i++) {
                    char *c = NULL;
                    if (eng_read(RP(gfiles[i]), &c, NULL) != 0 || !c) {
                        free(c);
                        continue;
                    }
                    /* deep38 B-P1-5：GDM 只认 [daemon] 段 */
                    char tenv[64] = "", tuv[128] = "";
                    if (ccs_ini_get(c, "daemon",
                                    "AutomaticLoginEnable",
                                    tenv, sizeof(tenv))) {
                        snprintf(env, sizeof(env), "%s", tenv);
                        have_en = 1;
                    }
                    if (ccs_ini_get(c, "daemon",
                                    "AutomaticLogin",
                                    tuv, sizeof(tuv))) {
                        snprintf(uv, sizeof(uv), "%s", tuv);
                        have_u = 1;
                    }
                    free(c);
                }
                uv[strcspn(uv, " \t\r\n#;")] = '\0';
                int en_ok = have_en &&
                    (strcasecmp(env, "true") == 0 ||
                     strcmp(env, "1") == 0);
                if (en_ok && have_u && *uv) {
                    sv_push_dup(&candidates, uv);
                    sv_push_dup(&cand_dm, "gdm");
                }
            }
            if (want_lightdm) {
                /* deep41 B-P2: shared full LightDM file
                 * list (usr/share + xdg + etc conf.d,
                 * main last) same as checks_mint */
                char *star_u = NULL, *seat0_u = NULL;
                char *final_u = NULL;
                struct strvec lfiles = {0};
                ccs_lightdm_conf_files(&lfiles);
                for (size_t i = 0; i < lfiles.n; i++) {
                    char *dc = NULL;
                    if (eng_read(RP(lfiles.v[i]), &dc, NULL) == 0 &&
                        dc)
                        lightdm_autologin_scan(dc, &star_u,
                                               &seat0_u);
                    free(dc);
                }
                sv_free(&lfiles);
                /* seat0 优先（含空值取消），否则 star */
                final_u = seat0_u ? seat0_u : star_u;
                if (final_u && *final_u) {
                    sv_push_dup(&candidates, final_u);
                    sv_push_dup(&cand_dm, "lightdm");
                }
                free(star_u);
                free(seat0_u);
            }
            if (want_sddm) {
                /* deep48 B-P2: shared ordered SDDM list
                 * incl /usr/lib/sddm/sddm.conf.d */
                char *final_u = NULL;
                struct strvec sfiles = {0};
                sddm_conf_files(&sfiles);
                for (size_t i = 0; i < sfiles.n; i++) {
                    char *dc = NULL;
                    if (eng_read(RP(sfiles.v[i]), &dc, NULL) == 0 &&
                        dc) {
                        char *u = sddm_autologin_user(dc);
                        if (u) { free(final_u); final_u = u; }
                    }
                    free(dc);
                }
                sv_free(&sfiles);
                if (final_u && *final_u) {
                    sv_push_dup(&candidates, final_u);
                    sv_push_dup(&cand_dm, "sddm");
                }
                free(final_u);
            }
            for (size_t ci = 0; ci < candidates.n && !usable; ci++) {
                const char *u = candidates.v[ci];
                if (exclude && cfg_list_has(exclude, n_exclude, u))
                    continue;
                const struct pw_ent *pe = pw_first(&pw, u);
                if (!pe || !shell_login_ok(pe->shell, pe->name, pe->uid, pe->gid)) continue;
                /* deep27 B-P1-7：autologin 不绕 account 段——
                 * 账户 expire/inactive 锁定或 PAM 静态拒绝时
                 * 不计可用 */
                {
                    int acct_bad = 0;
                    {
                        const struct sh_ent *ue = sh_first(&sh, u);
                        if (ue) {
                            if (ue->expire >= 0 && ue->expire <= today) /* deep37 B-P1-3 */
                                acct_bad = 1;
                            if (ue->inactive >= 0 && ue->maxage > 0 &&
                                ue->lastchg > 0 &&
                                ue->lastchg + ue->maxage +
                                        ue->inactive <= today)
                                acct_bad = 1;
                        }
                    }
                    if (acct_bad) continue;
                }
                if (pe->uid == 0) {
                    /* deep33 B-P2-7：UID0 autologin 同查 home/
                     * faillock（even_deny_root）/PAM DM 路径/
                     * access，不再只查 expire/inactive。 */
                    char **gn0 = NULL;
                    long *gg0 = NULL;
                    int ng0 = 0;
                    user_group_face(&ga, u, pe->gid, &gn0, &gg0, &ng0);
                    if (home_usable(pe) &&
                        !faillock_locked(u, 1, gn0, ng0) &&
                        pam_autologin_reachable(u, 0, gn0, ng0,
                                                cand_dm.v[ci]))
                        usable = 1;
                    for (int k = 0; k < ng0; k++) free(gn0[k]);
                    free(gn0);
                    free(gg0);
                    continue;
                }
                /* deep28 B-P1-7：autologin 非 UID0 候选补齐主
                 * 路径检查——home 可用、faillock 未锁、PAM
                 * access/static 不拒绝；口令可用性在下方与
                 * NOPASSWD 授权二选一（PASSWD 型 sudo 遇锁
                 * 口令过不去，不计可用）。 */
                if (!home_usable(pe)) continue;
                int pw_usable = 0;
                {
                    const struct sh_ent *ue = sh_first(&sh, u);
                    if (ue && shadow_pw_usable(ue, today))
                        pw_usable = 1;
                }
                char **gnames = NULL;
                long *ggids = NULL;
                int ng = 0;
                user_group_face(&ga, u, pe->gid, &gnames, &ggids, &ng);
                int in_admin = 0;
                for (int k = 0; k < ng; k++)
                    if (strcmp(gnames[k], "sudo") == 0 ||
                        strcmp(gnames[k], "wheel") == 0 ||
                        strcmp(gnames[k], "admin") == 0)
                        in_admin = 1;
                int grant_np = 0;
                if (!faillock_locked(u, 0, gnames, ng) &&
                    pam_autologin_reachable(u, pe->uid, gnames, ng,
                                            cand_dm.v[ci]) &&
                    sudoers_grants_full_np(u, pe->uid, gnames, ng,
                                        ggids, ng, in_admin,
                                        root_pw_usable, exclude_files,
                                        n_exclude_files, &grant_np) &&
                    /* deep37 B-P1-1：autologin 同拆 */
                    ((grant_np ||
                      !pam_sudo_denied_type("auth", u, pe->uid,
                                            gnames, ng)) &&
                     !pam_sudo_denied_type("account", u, pe->uid,
                                           gnames, ng)) &&
                    (pw_usable || grant_np))
                    usable = 1;
                for (int k = 0; k < ng; k++) free(gnames[k]);
                free(gnames);
                free(ggids);
            }
            sv_free(&candidates);
            sv_free(&cand_dm);
        }
    }
    group_all_free(&ga);
    pw_free(&pw);
    sh_free(&sh);
    return usable;
}
int ccs_usable_admin_path_excluding(char **exclude, int n_exclude,
                                    int exclude_autologin)
{
    return usable_admin_impl(exclude, n_exclude, exclude_autologin, NULL, 0);
}
/* P0-1：模拟整文件隔离（排除该 sudoers 文件全部授权）后是否
 * 仍有可用管理员。orig_path 为绝对路径（/etc/sudoers.d/...）。 */
static int usable_admin_excluding_files(char **orig_paths, int n)
{
    return usable_admin_impl(NULL, 0, 1, orig_paths, n);
}
int ccs_usable_admin_path(const char *exclude_user, int exclude_autologin)
{
    char *one[1];
    one[0] = (char *)exclude_user;
    return ccs_usable_admin_path_excluding(exclude_user ? one : NULL,
                                           exclude_user ? 1 : 0,
                                           exclude_autologin);
}
/* 空密码锁定守卫：操作用户本人、或锁后无可用管理员路径时跳过
 * （改 MANUAL）。root 空密码在有其他管理员时照锁（Mint AK）。 */
static int empty_lock_guard_skip(const char *name)
{
    if (ccs_operator_protected(name)) return 1; /* P1-2 并集 */
    return !ccs_usable_admin_path(name, 0);
}
/* deep15 P0-2: batch guard for locking all empty-password
 * accounts at once (autologin path may depend on one of them). */
static int empty_lock_batch_safe(struct sh_list *sh)
{
    struct strvec batch = {0};
    for (int i = 0; i < sh->n; i++)
        if (sh->v[i].pw && sh->v[i].pw[0] == '\0')
            sv_push_dup(&batch, sh->v[i].name);
    int safe = batch.n == 0 ||
        ccs_usable_admin_path_excluding(batch.v, (int)batch.n, 0);
    sv_free(&batch);
    return safe;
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

/* Q5 弱密码用户清单（scan 与 fix 共用）：shadow 口令字段为空、哈希
 * 命中 known_passwords，或操作员在 scenario.weak_password_users /
 * force_password_reset_users 显式声明（deep13 A：ReadMe 写明某账户
 * 口令过短如 rbaratheon 9 字符，哈希本身看不出长度，只能靠声明）。
 * 声明者仅当 shadow 有未锁定口令时入列：锁定账户 chpasswd 重置会
 * 把它解锁（攻击面反而变大），root 重置会与 root_lock 冲突——
 * 两者都只走 scan 手动清单，绝不进自动重置。返回个数。 */
static int weak_password_users(struct strvec *out)
{
    int nknown = 0;
    char **known = cfg_get_list("linux.accounts", "known_passwords", &nknown);
    int ndecl = 0;
    char **decl = ccs_scenario_weak_password_users(&ndecl);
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
            int decl_hit = cfg_list_has(decl, ndecl, sh.v[i].name) &&
                           strcmp(sh.v[i].name, "root") != 0 &&
                           sh.v[i].pw && sh.v[i].pw[0] != '\0' &&
                           sh.v[i].pw[0] != '!' && sh.v[i].pw[0] != '*';
            if ((empty_pw || known_hit || decl_hit) &&
                !cfg_list_has(out->v, (int)out->n, sh.v[i].name)) {
                sv_push_dup(out, sh.v[i].name); n++;
            }
        }
        sh_free(&sh);
    }
    cfg_free_list(known, nknown);
    cfg_free_list(decl, ndecl);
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
    /* deep14：cp-mint 正式轮 PASS_MIN_DAYS=7 为 AK 项（工具基线
     * pass_min_days=1 冲突），scope=min-days-only 时只该键 FAIL/
     * 写回，MAX/WARN 仍 WARN 不写（Mint AK 不判、勿串台 Debian）。 */
    int ld_min_only = ev_is("passwd_policy", "login_defs_scope", "min-days-only");
    int ld_fail = ld_warn_only ? F_WARN : F_FAIL;
    int ld_max_fail = (ld_warn_only || ld_min_only) ? F_WARN : F_FAIL;
    /* login.defs 三键一律用末行生效取值（见 login_defs_value）：注释行
     * 与重复行不得欺骗判定；重复且取值冲突时另告警。 */
    int cnt = 0, conf = 0;
    char *v = login_defs_value(content, "PASS_MAX_DAYS", &cnt, &conf);
    if (conf) findings_add(out, F_WARN, "login.defs 中 PASS_MAX_DAYS 重复定义且取值不一致（以后行为准）");
    if (!v) findings_add(out, ld_max_fail, "PASS_MAX_DAYS 未设置（密码永不过期）");
    else {
        /* A-P2-7：非数字/0/负值不是有效策略（旧 strtol 把 abc
         * 解析为 0 并判 PASS）。 */
        long x;
        if (!parse_long_strict(v, &x))
            findings_add(out, ld_max_fail, "PASS_MAX_DAYS=%s 不是有效整数（目标 1..%ld）", v, tmax);
        else if (x <= 0 || x > tmax) findings_add(out, ld_max_fail, "PASS_MAX_DAYS=%ld（目标 1..%ld）", x, tmax);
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
                    findings_add(out, F_FAIL, "空密码账户 %s（无口令即可登录；手动：%s，fix 默认不自动写口令）",
                                 sh.v[i].name,
                                 strcmp(sh.v[i].name, "root") == 0
                                     ? "sudo passwd -l root 锁定 root（root_lock/empty_password_fields fix 亦会锁定）"
                                     : "sudo passwd 该用户 设置强口令，或 sudo usermod -L 该用户 锁定");
            sh_free(&sh);
        }
    }
    /* deep13 A：scenario 声明的弱密码用户手动清单。哈希看不出明文
     * 长度，ReadMe 说某账户口令过短（如 rbaratheon）只能靠声明判定；
     * fix 默认不自动写口令（generate-unique 显式配置才重置，root 与
     * 锁定账户永不自动重置），故逐人给出可执行手动命令。改完后须
     * 从 weak_password_users 声明中移除该用户再复扫（工具无法从
     * 哈希验证新口令长度，声明在即持续 MANUAL，防假收敛；
     * deep28 A-P1-3：声明弱密码报 F_MANUAL 不报 F_FAIL，
     * 自动面修完后 fix 计 partial 不计失败，空口令仍 F_FAIL）。 */
    {
        int ndecl = 0;
        char **decl = ccs_scenario_weak_password_users(&ndecl);
        if (decl && ndecl > 0) {
            struct sh_list sh = {0};
            int have_sh = sh_load(&sh) == 0;
            for (int i = 0; i < ndecl; i++) {
                const char *pw = NULL;
                if (have_sh)
                    for (int j = 0; j < sh.n; j++)
                        if (strcmp(sh.v[j].name, decl[i]) == 0) pw = sh.v[j].pw;
                if (!have_sh)
                    findings_add(out, F_WARN, "人工处理：弱密码声明用户 %s 无法核对 shadow（需 root）；手动：sudo passwd %s 设置 ≥%ld 位强口令，改完从 weak_password_users 移除后复扫",
                                 decl[i], decl[i], tlen);
                else if (!pw)
                    findings_add(out, F_WARN, "弱密码声明用户 %s 不存在于 /etc/shadow（声明可能有误，请核对 ReadMe）", decl[i]);
                else if (pw[0] == '!' || pw[0] == '*')
                    findings_add(out, F_WARN, "弱密码声明用户 %s 口令已锁定（不可登录）；如需启用先 sudo passwd %s 设置 ≥%ld 位强口令，改完从 weak_password_users 移除后复扫",
                                 decl[i], decl[i], tlen);
                else if (pw[0] == '\0')
                    findings_add(out, F_FAIL, "人工处理：弱密码声明用户 %s 口令为空；手动：%s，处理完从 weak_password_users 移除后复扫",
                                 decl[i],
                                 strcmp(decl[i], "root") == 0
                                     ? "sudo passwd -l root 锁定 root"
                                     : "sudo passwd 该用户 设置强口令");
                else
                    findings_add(out, F_MANUAL, "人工处理：弱密码用户 %s（scenario 声明，哈希无法验证长度）；手动：sudo passwd %s 设置 ≥%ld 位强口令，改完从 weak_password_users 移除后复扫",
                                 decl[i], decl[i], tlen);
            }
            sh_free(&sh);
        }
        cfg_free_list(decl, ndecl);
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
        int ld_min_only = ev_is("passwd_policy", "login_defs_scope",
                                "min-days-only");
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
            {"PASS_MAX_DAYS", tmax, !ld_min_only &&
             (cur_max == -2 || cur_max <= 0 || cur_max > tmax)},
            {"PASS_MIN_DAYS", tmin, cur_min != tmin},
            {"PASS_WARN_AGE", twarn, !ld_min_only &&
             (cur_warn == -2 || cur_warn < twarn)},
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
    /* deep24 弱密码 MANUAL 明示：已知弱/空/声明用户默认不
     * 自动重置（未声明用户绝不自动改密），fix 汇总 partial
     * 清单逐人列出手动步；scenario 已声明账户基线但未声明
     * weak_password_users 时提示对照 ReadMe（哈希看不出
     * 口令长度，rbaratheon 类弱口令只能靠声明判定，
     * deep23 TR2 未声明即静默漏改）。 */
    if (nweak > 0 && !gen_unique) {
        struct sbuf wb; sb_init(&wb);
        for (int i = 0; i < nweak; i++) {
            if (i) sb_add(&wb, " ");
            sb_add(&wb, weak.v[i]);
        }
        char msg[640];
        snprintf(msg, sizeof(msg),
                 "passwd_policy MANUAL 清单：弱密码用户 %s 须人工改密"
                 "（sudo passwd <用户> 设置强口令），fix 未自动重置；"
                 "改完从 weak_password_users 移除后复扫",
                 wb.buf ? wb.buf : "");
        ccs_fix_skip_reason_set(msg);
        sb_free(&wb);
    } else if (nweak == 0) {
        int nauth = 0, ndecl = 0;
        char **auth = cfg_get_list("scenario", "authorized_users", &nauth);
        char **decl = ccs_scenario_weak_password_users(&ndecl);
        if (nauth > 0 && ndecl == 0)
            ccs_fix_skip_reason_set(
                "passwd_policy MANUAL 核对：scenario 未声明 "
                "weak_password_users，哈希无法判定口令长度；"
                "ReadMe 若提到弱/短口令用户，请声明 "
                "weak_password_users=<用户> 后人工改密复扫"
                "（fix 不自动重置未声明用户密码）");
        cfg_free_list(auth, nauth);
        cfg_free_list(decl, ndecl);
    }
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
    /* deep13 A：授权基线 = expected_users ∪ scenario authorized/admins */
    char **expected = ccs_scenario_authorized_users(&nexp);
    if (expected && nexp > 0) {
        for (int i = 0; i < pw.n; i++) {
            if (pw.v[i].uid >= 1000 && strcmp(pw.v[i].name, "nobody") != 0 &&
                !cfg_list_has(expected, nexp, pw.v[i].name) &&
                !ccs_required_group_member_user(pw.v[i].name))
                findings_add(out, F_FAIL, "基线外普通用户：%s（uid=%ld）", pw.v[i].name, pw.v[i].uid);
            else if (pw.v[i].uid >= 1000 &&
                     !cfg_list_has(expected, nexp, pw.v[i].name) &&
                     ccs_required_group_member_user(pw.v[i].name))
                findings_add(out, F_WARN,
                    "用户 %s 仅在 required_group_members 声明中（不在 authorized 基线）：fix 保留不删（P1-8 豁免集）",
                    pw.v[i].name);
            /* A-P2-4：UID 1-999 可登录且不在基线内同样 FAIL（evil uid=999） */
            if (pw.v[i].uid >= 1 && pw.v[i].uid < 1000 &&
                is_login_shell(pw.v[i].shell) &&
                !cfg_list_has(expected, nexp, pw.v[i].name) &&
                !ccs_required_group_member_user(pw.v[i].name))
                findings_add(out, F_FAIL, "基线外系统段可登录用户：%s（uid=%ld，shell=%s）",
                             pw.v[i].name, pw.v[i].uid, pw.v[i].shell);
        }
        for (int i = 0; i < nexp; i++) {
            int found = 0;
            for (int j = 0; j < pw.n; j++) if (strcmp(pw.v[j].name, expected[i]) == 0) found = 1;
            if (!found) {
                findings_add(out, F_FAIL, "期望用户缺失：%s", expected[i]);
                /* deep16 A-P1-1 创建刹车：创建前 WARN 进报告。 */
                if (!scenario_ident_ok(expected[i]))
                    findings_add(out, F_WARN,
                        "期望用户名 %s 不合法（标识字符集外），fix 不会创建，请对照 ReadMe 修正拼写",
                        expected[i]);
                else {
                    const char *near_name = NULL;
                    for (int j = 0; j < pw.n; j++)
                        if (name_edit_distance_1(expected[i], pw.v[j].name))
                            near_name = pw.v[j].name;
                    if (near_name)
                        findings_add(out, F_WARN,
                            "期望用户 %s 与现存用户 %s 仅差一字符，疑似 authorized_users 拼错：fix 将拒绝创建 %s，请对照 ReadMe 核对",
                            expected[i], near_name, expected[i]);
                    else
                        findings_add(out, F_WARN,
                            "fix 将创建缺失期望用户 %s（useradd -m）：请先对照 ReadMe 核对拼写无误",
                            expected[i]);
                }
            }
        }
        /* deep16 A-P1-1：只写 admins 不得删人——明示删除门状态。 */
        if (ccs_scenario_declared_trusted("admins") &&
            !ccs_scenario_declared_trusted("authorized_users"))
            findings_add(out, F_WARN,
                "scenario 只声明了 admins 未声明 authorized_users：基线外用户删除已禁用（admins 只管管理员组面），补 authorized_users 完整清单后才可删除");
        if (ccs_scenario_key_present_trusted(
                "authorized_users") &&
            !ccs_scenario_declared_trusted(
                "authorized_users"))
            findings_add(out, F_WARN,
                "authorized_users 显式空声明：仅 admins 基线内用户受保护，其余普通用户为基线外；fix 不批量删除（零基线安全门），须人工确认");
        {
            int nop = 0;
            char **ops = ccs_operator_users(&nop);
            for (int i = 0; i < nop; i++)
                if (!cfg_list_has(expected, nexp, ops[i]))
                    findings_add(out, F_WARN, "当前操作用户 %s 不在授权清单内：fix 将拒绝删除任何用户（清单可能不全，请对照 ReadMe 补全 authorized_users/admins 后再修）", ops[i]);
            cfg_free_list(ops, nop);
        }
    } else if (ccs_scenario_key_present_trusted(
                   "authorized_users")) {
        /* deep50 A-P2-1: explicit empty = zero baseline;
         * deep51 B-P2-7: required_group_members-only
         * user exempt like the normal branch, UID
         * 1-999 login-shell system user FAILs */
        int humans = 0, sys_fail = 0;
        for (int i = 0; i < pw.n; i++) {
            if (pw.v[i].uid >= 1000 &&
                strcmp(pw.v[i].name, "nobody") != 0) {
                if (ccs_required_group_member_user(
                        pw.v[i].name)) {
                    findings_add(out, F_WARN,
                        "用户 %s 仅在 required_group_members 声明中（authorized 零基线）：fix 保留不删（豁免集）",
                        pw.v[i].name);
                    continue;
                }
                humans++;
                findings_add(out, F_FAIL,
                    "authorized_users 显式空声明（零基线），基线外普通用户：%s（uid=%ld）；fix 不批量删除，须人工确认",
                    pw.v[i].name, pw.v[i].uid);
            }
            if (pw.v[i].uid >= 1 && pw.v[i].uid < 1000 &&
                is_login_shell(pw.v[i].shell) &&
                !ccs_required_group_member_user(pw.v[i].name)) {
                sys_fail++;
                findings_add(out, F_FAIL,
                    "authorized_users 显式空声明（零基线），基线外系统段可登录用户：%s（uid=%ld，shell=%s）",
                    pw.v[i].name, pw.v[i].uid, pw.v[i].shell);
            }
        }
        /* deep52 B-P2-5: PASS only when no system-segment
         * FAIL either (was PASS+FAIL simultaneously) */
        if (!humans && !sys_fail && !uid0_bad)
            findings_add(out, F_PASS,
                "authorized_users 显式空声明（零基线），无普通用户，符合基线");
        else if (!humans)
            findings_add(out, F_WARN,
                "authorized_users 显式空声明（零基线），无普通用户，但有系统段/UID0 异常见上 FAIL");
    } else {
        int humans = 0;
        for (int i = 0; i < pw.n; i++) if (pw.v[i].uid >= 1000) humans++;
        /* A-S-4：有 FAIL 时 PASS 明细不得写“检查通过”。 */
        if (uid0_bad)
            findings_add(out, F_WARN, "未配置 expected_users/scenario authorized_users 基线（普通用户 %d 个）；UID0 异常见上", humans);
        else
            findings_add(out, F_WARN, "未配置 expected_users/scenario authorized_users 基线，未授权用户无法判定（普通用户 %d 个；对照 ReadMe 用 --scenario 声明后复扫，见 scenario_baseline TIP）", humans);
    }
    cfg_free_list(expected, nexp);
    /* deep52 B-P2-11: malformed/compat passwd lines
     * surfaced, never silently skipped */
    if (pw.skipped > 0)
        findings_add(out, F_WARN,
            "/etc/passwd 有 %d 行畸形（字段数/uid/gid 非法）被跳过判定，须人工核查",
            pw.skipped);
    if (pw.compat > 0)
        findings_add(out, F_WARN,
            "/etc/passwd 有 %d 行 NIS compat（+/-）条目，账户经 nsswitch 引入不在基线判定内，须人工核查",
            pw.compat);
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
    char **expected = ccs_scenario_authorized_users(&nexp);
    /* 删除门：旧路 remove_unexpected_users+destructive，或 deep13 A
     * 新路——操作员可信声明 scenario authorized_users/admins 本身即
     * 显式意图（baked 钉死 destructive=false，旧路在 baked 形态下
     * 永远打不开，athorne/pbaelish/jonas 因此删不掉）。无声明绝不
     * 盲删；高危确认仍在 main 层（users=RISK_HIGH，TTY 逐项确认 /
     * 非 TTY 须 --yes）。 */
    /* deep16 A-P1-1：scenario 删除门要求 authorized_users 本身
     * 声明；只写 admins（管理员名单）不得删基线外普通用户——
     * admins 清单天然不含普通授权用户，据此删人必误删。 */
    int gate_del = (cfg_get_bool("linux.accounts", "remove_unexpected_users", 0) &&
                    cfg_get_bool("core", "destructive", 0)) ||
                   ccs_scenario_declared_trusted("authorized_users");
    int op_unlisted = 0;
    {
        int nop = 0;
        char **ops = ccs_operator_users(&nop);
        for (int i = 0; i < nop; i++)
            if (nexp > 0 && !cfg_list_has(expected, nexp, ops[i]))
                op_unlisted = 1;
        cfg_free_list(ops, nop);
    }
    if (op_unlisted) gate_del = 0; /* 清单不全时整批拒绝删除，防锁死自己 */
    if (ccs_scenario_key_present_trusted("authorized_users") &&
        !ccs_scenario_declared_trusted("authorized_users"))
        ccs_fix_skip_reason_set(
            "users MANUAL：authorized_users 显式空声明（零基线），fix 不批量删除基线外用户，须人工确认后处理");
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
    #define PUSH_STEP(av) do { \
        if (nsteps == capsteps) { capsteps = capsteps ? capsteps * 2 : 8; \
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step)); } \
        memset(&steps[nsteps], 0, sizeof(struct txn_step)); \
        steps[nsteps].argv = (av); steps[nsteps].onfail = ONFAIL_CONTINUE; nsteps++; \
    } while (0)
    /* 注意：steps 里 argv 指针指向的数组由调用方在本函数内持有（堆），
     * txn_queue_run_steps 会深拷贝；排队返回后调用方释放自己的 av 数组
     * 与其 xstrdup 的用户名串（av[3]；av[0..2] 是字面量，不释放）。 */
    if (expected) {
        for (int i = 0; i < nexp; i++) {
            int found = 0;
            for (int j = 0; j < pw.n; j++) if (strcmp(pw.v[j].name, expected[i]) == 0) found = 1;
            if (!found && scenario_ident_ok(expected[i])) {
                /* deep16 A-P1-1 拼错刹车：与现存用户差一字符者拒绝
                 * 创建（疑似拼错），skip_reason 明示；其余缺失照常建。 */
                const char *near_name = NULL;
                for (int j = 0; j < pw.n; j++)
                    if (name_edit_distance_1(expected[i], pw.v[j].name))
                        near_name = pw.v[j].name;
                if (near_name) {
                    char msg[256];
                    snprintf(msg, sizeof(msg),
                        "期望用户 %s 与现存用户 %s 仅差一字符，疑似 authorized_users 拼错，已拒绝创建（MANUAL：对照 ReadMe 核对）",
                        expected[i], near_name);
                    ccs_fix_skip_reason_set(msg);
                    continue;
                }
                /* D4-P2-17：用户名是数据，置 "--" 之后（数组扩一位）。 */
                const char **av = xmalloc(5 * sizeof(char *));
                av[0] = "useradd"; av[1] = "-m"; av[2] = "--"; av[3] = xstrdup(expected[i]); av[4] = NULL;
                PUSH_STEP((const char **)av);
            }
        }
        if (gate_del) {
            /* deep15 P0-2 batch final-state for user deletion */
            struct strvec del_batch = {0};
            for (int i = 0; i < pw.n; i++)
                if (pw.v[i].uid >= 1000 && pw.v[i].uid < 65534 &&
                    strcmp(pw.v[i].name, "nobody") != 0 &&
                    !ccs_operator_protected(pw.v[i].name) &&
                    !ccs_required_group_member_user(pw.v[i].name) &&
                    scenario_ident_ok(pw.v[i].name) &&
                    !cfg_list_has(expected, nexp, pw.v[i].name))
                    sv_push_dup(&del_batch, pw.v[i].name);
            int del_safe = del_batch.n == 0 ||
                ccs_usable_admin_path_excluding(del_batch.v,
                                                (int)del_batch.n, 0);
            if (!del_safe)
                ccs_fix_skip_reason_set("batch user deletion would leave no usable admin (final-state simulation); skipped deletions MANUAL");
            sv_free(&del_batch);
            for (int i = 0; i < pw.n; i++) {
                if (del_safe &&
                    pw.v[i].uid >= 1000 && pw.v[i].uid < 65534 &&
                    strcmp(pw.v[i].name, "nobody") != 0 &&
                    !ccs_operator_protected(pw.v[i].name) &&
                    !ccs_required_group_member_user(pw.v[i].name) &&
                    scenario_ident_ok(pw.v[i].name) &&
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
        if (expected && nexp > 0 && !cfg_list_has(expected, nexp, pw.v[i].name) &&
            !ccs_required_group_member_user(pw.v[i].name)) {
            if ((!gate_del || ccs_operator_protected(pw.v[i].name) ||
                 !scenario_ident_ok(pw.v[i].name)) &&
                pw.v[i].uid >= 1000 && pw.v[i].uid < 65534 &&
                strcmp(pw.v[i].name, "nobody") != 0) unfixable = 1;
            if (pw.v[i].uid >= 1 && pw.v[i].uid < 1000 &&
                is_login_shell(pw.v[i].shell)) unfixable = 1;
        }
    }
    /* deep29 A-P1-5：账户批量步 CONTINUE——一个 userdel/useradd
     * 失败不拖垮整批，残余由复扫 FAIL 暴露（与 group_members 同口径） */
    if (nsteps > 1)
        ccs_fix_skip_reason_set("users 批量账户动作逐个执行（单步失败不回滚整批），残余以复扫为准");
    if (nsteps > 0) txn_queue_run_steps(t, steps, nsteps, 0);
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
        ccs_fix_skip_reason_set(op_unlisted
            ? "当前操作用户不在授权清单内，拒绝删除任何用户：请对照 ReadMe 补全 scenario authorized_users/admins 后再修"
            : "users 存在 fix 不自动处理的问题（UID0 隐藏 root/删除门未开的基线外用户/系统段可登录账户），须人工处理，auto 不会收敛");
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
        } else if (deny_explicit && pp->deny[i] < 3) {
            /* deep18 A P1-3：deny=1/2 过严，误输即锁死管理员 */
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 生效 deny=%ld 过严（下限 3，目标 %ld）",
                     FAILLOCK_ACTIONS[i], pp->deny[i], max_deny);
        } else if (deny_explicit && ev_deny[i] > 0 &&
                   pp->deny[i] != ev_deny[i]) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 生效 deny=%ld 不等于期望精确值 %ld",
                     FAILLOCK_ACTIONS[i], pp->deny[i], ev_deny[i]);
        } else if (deny_explicit && pp->deny[i] > max_deny) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 生效 deny=%ld 大于期望 %ld，锁定过弱",
                     FAILLOCK_ACTIONS[i], pp->deny[i], max_deny);
        } else if (unlock_explicit &&
                   (pp->unlock[i] == 0 ||
                    (pp->unlock[i] > 3600 &&
                     !(ev_unlock[i] > 3600 &&
                       pp->unlock[i] == ev_unlock[i])))) {
            /* deep18 A P1-3：unlock 上限 3600（0=永不解锁、超大
             * 等同长期锁死）；EV 精确值大于 3600 时以 EV 为准。 */
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 生效 unlock_time=%ld 过严（上限 3600，目标 %ld）",
                     FAILLOCK_ACTIONS[i], pp->unlock[i],
                     ev_unlock[i] > 0 ? ev_unlock[i] : 900);
        } else if (pp->unlock[i] < 0 ||
                   (unlock_explicit && ev_unlock[i] > 0 &&
                    pp->unlock[i] != ev_unlock[i])) {
            pp->bad = 1;
            snprintf(pp->why, sizeof(pp->why),
                     "faillock %s 生效 unlock_time=%ld 不等于期望精确值 %ld",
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
        /* dz: unknown terminating module between preauth
         * and pam_unix bypasses lockout counting */
        if (fl->mod_idx[0] >= 0 && e->mod_idx > fl->mod_idx[0] &&
            e->mod_idx < fl->unix_mod && !known_neutral &&
            strcmp(e->module, "pam_unix.so") != 0 && terminates &&
            !(jump > 0 && e->mod_idx + 1 + jump == succ_mod)) {
            *why = "preauth 与 pam_unix 之间存在 sufficient/done 未知模块，可绕过锁定计数";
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

static int pam_module_so_present(const char *mod);
/* deep26 A-P1-8：未 include common-auth/system-auth 的 auth
 * 服务文件清单（faillock 保护不到的登录面）。 */
static void pam_service_no_common(struct strvec *out)
{
    static const char *const svc[] = {
        "sshd", "login", "sudo", "su", "lightdm", "gdm", "gdm3",
        "gdm-password", "sddm", NULL
    };
    for (int i = 0; svc[i]; i++) {
        char *path = str_fmt("/etc/pam.d/%s", svc[i]);
        char *c = NULL;
        if (eng_read(RP(path), &c, NULL) == 0 && c) {
            int has_auth = 0;
            int n = 0;
            char **lines = ccs_pam_logical_lines(c, &n);
            for (int j = 0; j < n; j++) {
                struct pam_line pl;
                if (pam_parse_line(lines[j], &pl) &&
                    strcmp(pl.type, "auth") == 0)
                    has_auth = 1;
            }
            ccs_pam_free_lines(lines, n);
            if (has_auth && !strstr(c, "common-auth") &&
                !strstr(c, "system-auth") &&
                !strstr(c, "pam_faillock"))
                sv_push_dup(out, path);
        }
        free(c);
        free(path);
    }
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
    {
        struct strvec noc = {0};
        pam_service_no_common(&noc);
        if (noc.n) {
            struct sbuf jb;
            sb_init(&jb);
            for (size_t i = 0; i < noc.n && i < 8; i++) {
                if (i) sb_add(&jb, ", ");
                sb_add(&jb, noc.v[i]);
            }
            char *j = jb.buf ? jb.buf : xstrdup("");
            findings_add(out, F_MANUAL,
                         "MANUAL：以下 PAM 服务文件未 include common-auth 且无 pam_faillock（锁定保护不到该登录面，fix 不自动改服务 PAM 文件，人工核对后在该文件 auth 段加 @include common-auth）：%s", j);
            sb_free(&jb);
        }
        sv_free(&noc);
    }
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
    /* deep14 F CIS 5.3.3.1.3/5.2.3.1.3：faillock 锁定应含 root
     * （even_deny_root）。只审计 WARN 不自动修：root 可能是唯一
     * 可用管理员路径，自动加 even_deny_root 有组合锁死风险
     * （可用管理员不变量优先于 CIS 条文）。 */
    if (any_faillock && !faillock_text_even(content)) {
        char *fc = NULL;
        int conf_root = eng_read(RP("/etc/security/faillock.conf"), &fc, NULL) == 0 &&
                        fc && faillock_text_even(fc);
        free(fc);
        /* root 口令锁定/无 shadow 可读时 even_deny_root 无对象，
         * 不报 WARN 噪声（CP root 锁定口径）；root 口令可用才提示。 */
        int root_usable = 0;
        struct sh_list sh2 = {0};
        if (sh_load(&sh2) == 0) {
            for (int i = 0; i < sh2.n; i++)
                if (strcmp(sh2.v[i].name, "root") == 0 && sh2.v[i].pw &&
                    sh2.v[i].pw[0] && sh2.v[i].pw[0] != '!' &&
                    sh2.v[i].pw[0] != '*')
                    root_usable = 1;
            sh_free(&sh2);
        }
        if (!conf_root && root_usable)
            findings_add(out, F_WARN,
                         "faillock 未含 even_deny_root（CIS 要求锁定含 root；"
                         "防锁死考量只审计不自动修，确认另有可用管理员后人工添加）");
    }
    /* deep14 同类扫：faillock 行已挂但模块 .so 缺失时 libpam 加载
     * 失败、认证栈异常（required 行尤甚）；只 WARN 明示装包，
     * 不因假根夹具无 .so 误判 FAIL。 */
    if (any_faillock && !ccs_audit_root() &&
        !pam_module_so_present("pam_faillock.so"))
        findings_add(out, F_WARN,
                     "pam_faillock 行已挂载但模块文件 pam_faillock.so 未在 PAM 模块目录找到"
                     "（请确认 libpam-modules 已安装，否则认证栈加载失败）");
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
                                     long exact_deny, long exact_unlock,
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
    if (has_deny || (act < 2 && !have_src) || exact_deny > 0) {
        /* P1-3：EV 精确值优先；无 EV 时 deny 下限 3、域内保留 */
        long use_deny = exact_deny > 0 ? exact_deny
                        : (cur_deny >= 3 && cur_deny <= deny) ? cur_deny
                                                              : deny;
        if (use_deny < 3) use_deny = 3;
        sb_addf(&sb, " deny=%ld", use_deny);
    }
    if (has_unlock || (act < 2 && !have_src) || exact_unlock > 0) {
        /* P1-3：EV 精确值优先；无 EV 时 unlock 上限 3600 */
        long use_unlock = exact_unlock > 0 ? exact_unlock
                          : (cur_unlock > 0 && cur_unlock <= 3600 &&
                             cur_unlock >= unlock)
                                ? cur_unlock : unlock;
        if (use_unlock <= 0 || use_unlock > 3600)
            use_unlock = unlock > 0 && unlock <= 3600 ? unlock : 900;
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
 * account 栈首。deep18 A P1-3：保留既有 account 行（或同文件
 * auth faillock 行）的 dir=/conf= 参数，丢弃会使 account 阶段
 * 查默认 tally、与 auth 计数面脱节。返回 malloc'd 新内容。 */
static char *faillock_account_rewrite(const char *content)
{
    int n = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    char dir_val[256] = "", conf_val[256] = "";
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            if (!pam_parse_line(lines[i], &pl)) continue;
            if (!pam_module_is(&pl, "pam_faillock.so")) continue;
            if (pass == 0 && strcmp(pl.type, "account") != 0) continue;
            if (pass == 1 && strcmp(pl.type, "auth") != 0) continue;
            if (!dir_val[0])
                pam_arg_value(&pl, "dir", dir_val, sizeof(dir_val));
            if (!conf_val[0])
                pam_arg_value(&pl, "conf", conf_val, sizeof(conf_val));
        }
        if (dir_val[0] && conf_val[0]) break;
    }
    char acct_line[640];
    snprintf(acct_line, sizeof(acct_line),
             "account required pam_faillock.so%s%s%s%s",
             dir_val[0] ? " dir=" : "", dir_val,
             conf_val[0] ? " conf=" : "", conf_val);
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
            sv_push_dup(&outv, acct_line);
            inserted = 1;
        }
        sv_push_dup(&outv, lines[i]);
    }
    if (!inserted) sv_push_dup(&outv, acct_line);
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
    if (fc.deny_set && (fc.deny < 3 || fc.deny > deny)) {
        txn_queue_fs_comment(t, path, "^[[:space:]]*deny([[:space:]=]|$)");
        char *line = str_fmt("deny = %ld", deny);
        txn_queue_fs_set(t, path, "deny", line);
        free(line);
    }
    if (fc.unlock_set &&
        (fc.unlock <= 0 || fc.unlock > 3600 || fc.unlock < unlock)) {
        txn_queue_fs_comment(t, path,
                             "^[[:space:]]*unlock_time([[:space:]=]|$)");
        char *line = str_fmt("unlock_time = %ld", unlock);
        txn_queue_fs_set(t, path, "unlock_time", line);
        free(line);
    }
    free(path);
}

/* deep14 P2：PAM 重写后语法校验——每数据行须可解析为合法
 * type 行或 @include，且 pam_unix 仍在；不过则整项拒绝排队，
 * 绝不写出 libpam 整栈拒绝的栈。 */
static int pam_content_syntax_ok(const char *content)
{
    int n = 0, unix_seen = 0;
    char **lines = ccs_pam_logical_lines(content, &n);
    int ok = 1;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') continue;
        if (strncmp(p, "@include", 8) == 0) continue;
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl) ||
            (strcmp(pl.type, "auth") != 0 &&
             strcmp(pl.type, "account") != 0 &&
             strcmp(pl.type, "password") != 0 &&
             strcmp(pl.type, "session") != 0)) {
            /* 未知自定义行保留场景：不因它整项拒绝（scan 明示），
             * 但 faillock 碎片残留说明重写失败，拒绝。 */
            if (strncmp(p, "authfail", 8) == 0 ||
                strncmp(p, "preauth", 7) == 0 ||
                strncmp(p, "authsucc", 8) == 0)
                ok = 0;
            continue;
        }
        if (pam_module_is(&pl, "pam_unix.so")) unix_seen = 1;
    }
    ccs_pam_free_lines(lines, n);
    return ok && unix_seen;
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
    /* deep26 A-P1-8：已有 tally 记录且排除已锁定账户后无可用
     * 管理员时，先 MANUAL 明示 reset 顺序，不直接写入 faillock
     * （生效即锁死其余管理员路径）。 */
    {
        int tally_present = 0;
        static const char *const tdirs[] = {
            "/var/run/faillock", "/run/faillock", NULL
        };
        for (int d = 0; tdirs[d] && !tally_present; d++) {
            char **names = NULL; size_t nn = 0;
            if (eng_listdir(RP(tdirs[d]), &names, &nn) == 0) {
                if (nn > 0) tally_present = 1;
                eng_listdir_free(names, nn);
            }
        }
        if (tally_present && !ccs_usable_admin_path(NULL, 1)) {
            ccs_fix_skip_reason_set(
                "faillock tally 已有记录且无可用管理员路径，未写入 faillock 配置（防生效即锁死）："
                "MANUAL 先 faillock --reset 并确认管理员可登录后重跑");
            free(content);
            return 2;
        }
    }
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
    /* deep16 A-P1-6：挂 faillock 行前先确认模块存在。真机 .so
     * 缺失时先排队安装 libpam-modules（必需步，装包失败整项
     * 回滚，绝不先写 required 行再发现模块不存在）；非 apt
     * 平台拒绝改 PAM 并明示。沙箱假根无 .so 属夹具常态，不门控。 */
    if (!ccs_audit_root() && !pam_module_so_present("pam_faillock.so")) {
        if (eng_probe()->pkg == PKG_APT) {
            const char *pkgs[] = {"libpam-modules"};
            const char *ldd = cfg_get("core", "local_deb_dir");
            ccs_queue_pkg_install_guarded(t, pkgs, 1,
                                  (ldd && *ldd) ? ldd : NULL, 0, 1);
        } else {
            ccs_fix_skip_reason_set("pam_lockout：pam_faillock.so 缺失且当前非 apt 平台，拒绝写入 faillock PAM 行（请人工安装 libpam-modules 等价包后重跑）");
            faillock_layout_free(&fl);
            free(content);
            return 2;
        }
    }
    long deny = cfg_get_int("linux.password", "lockout_attempts", 5);
    long unlock = cfg_get_int("linux.password", "lockout_unlock_time", 900);
    if (deny < 3) deny = 5;
    if (unlock <= 0 || unlock > 3600) unlock = 900;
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
                                          ev_deny[i], ev_unlock[i],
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
                             strcmp(pl.type, "session") != 0))) {
                /* deep14 P2：只删 faillock 续行碎片型孤儿（authfail/
                 * preauth/authsucc 开头或带 deny=/unlock_time=）；
                 * 合法自定义模块的未知行保留不删，避免整栈语义
                 * 被无校验改写（scan 仍报孤儿 FAIL 待人工确认）。 */
                if (strncmp(p, "authfail", 8) == 0 ||
                    strncmp(p, "preauth", 7) == 0 ||
                    strncmp(p, "authsucc", 8) == 0 ||
                    strstr(p, "deny=") || strstr(p, "unlock_time="))
                    continue;
            }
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
        /* dz: unknown terminating auth between preauth and
         * unix -> [success=N default=ignore] landing on
         * authsucc (sss success still resets faillock) */
        {
            int pre_i = -1, unix_i = -1, succ_i = -1, modn = 0;
            int mod_of[512];
            for (size_t i = 0; i < outv.n && i < 512; i++) {
                mod_of[i] = -1;
                struct pam_line pl;
                if (!pam_parse_line(outv.v[i], &pl)) continue;
                if (strcmp(pl.type, "auth") != 0) continue;
                mod_of[i] = modn++;
                int act = faillock_action_of(&pl);
                if (act == 0) pre_i = (int)i;
                if (act == 2) succ_i = mod_of[i];
                if (pam_module_is(&pl, "pam_unix.so")) unix_i = (int)i;
            }
            if (pre_i >= 0 && unix_i > pre_i && succ_i >= 0) {
                for (int i = pre_i + 1; i < unix_i; i++) {
                    struct pam_line pl;
                    if (!pam_parse_line(outv.v[i], &pl)) continue;
                    if (strcmp(pl.type, "auth") != 0) continue;
                    if (faillock_action_of(&pl) >= 0) continue;
                    if (strcmp(pl.module, "pam_rootok.so") == 0) continue;
                    long jump = 0;
                    if (!pam_control_terminates_on_success(pl.control, &jump))
                        continue;
                    if (jump > 0 && mod_of[i] + 1 + jump == succ_i)
                        continue;
                    long want_jump = (long)(succ_i - mod_of[i] - 1);
                    if (want_jump < 0) continue;
                    char *nl = str_fmt("auth [success=%ld default=ignore] %s%s%s",
                                       want_jump, pl.module,
                                       pl.args[0] ? " " : "", pl.args);
                    free(outv.v[i]);
                    outv.v[i] = nl;
                }
            }
        }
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
    if (final_content && !pam_content_syntax_ok(final_content)) {
        fprintf(stderr, "pam_lockout: 重写后 PAM 语法校验未过，拒绝排队 %s\n", path);
        free(final_content);
        faillock_layout_free(&fl);
        free(content);
        return 1;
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
    {
        long cdeny = ev_deny[0] > 0 ? ev_deny[0] : deny;
        long cunlock = ev_unlock[0] > 0 ? ev_unlock[0] : unlock;
        faillock_conf_fix(t, "/etc/security/faillock.conf", cdeny, cunlock);
    }
    for (int i = 0; i < 3; i++)
        if (fl.conf_val[i][0] &&
            strcmp(fl.conf_val[i], "/etc/security/faillock.conf") != 0)
            faillock_conf_fix(t, fl.conf_val[i], deny, unlock);
    /* deep15: even_deny_root 仅当排除 root 后仍有可用管理员
     * 路径才自动加（faillock.conf 一行，幂等）；否则保持 WARN。 */
    {
        char *fc = NULL;
        int has_edr = faillock_text_even(content) ||
            (eng_read(RP("/etc/security/faillock.conf"), &fc, NULL) == 0 &&
             fc && faillock_text_even(fc));
        free(fc);
        char *excl[] = {(char *)"root"};
        if (!has_edr && ccs_usable_admin_path_excluding(excl, 1, 1)) {
            char *sd = rp_alloc("/etc/security");
            const char *av[] = {"mkdir", "-p", sd, NULL};
            struct txn_step st; memset(&st, 0, sizeof(st));
            st.argv = av; st.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &st, 1, 1);
            free(sd);
            txn_queue_fs_append(t, RP("/etc/security/faillock.conf"),
                                "even_deny_root");
        }
    }
    /* pam-auth-update profile 同步（A-P1-4） */
    pam_faillock_profile_ensure(t,
                                ev_deny[0] > 0 ? ev_deny[0] : deny,
                                ev_unlock[0] > 0 ? ev_unlock[0] : unlock);
    /* deep14 P0：faillock 写入后 reset 操作用户 tally——轮次中
     * 累积的失败计数不得当场锁操作用户。沙箱真实执行不排
     * （faillock 不感知假根，会动宿主）；dry 预览排队可见。 */
    if (!ccs_audit_root() || txn_is_dry_run(t)) {
        /* P1-2：声明 operator ∪ SUDO_USER 并集逐个 reset */
        int nop = 0;
        char **ops = ccs_operator_users(&nop);
        /* deep26 A-P1-8：scenario 管理员 tally 一并 reset */
        {
            int nadm = 0;
            char **adm = ccs_scenario_admins(&nadm);
            for (int i = 0; i < nadm; i++) {
                int dup = 0;
                for (int k = 0; k < nop; k++)
                    if (strcmp(ops[k], adm[i]) == 0) dup = 1;
                if (!dup) {
                    ops = xrealloc(ops, (size_t)(nop + 1) * sizeof(char *));
                    ops[nop++] = xstrdup(adm[i]);
                }
            }
            cfg_free_list(adm, nadm);
        }
        if (nop == 0) {
            ccs_fix_skip_reason_set("pam_lockout：操作用户未证明，未重置任何 tally（防清攻击者计数）；请 scenario 声明 operator_user 后人工 faillock --user <op> --reset");
        } else {
            const char *fdir = NULL;
            for (int i = 0; i < 3; i++)
                if (fl.dir_val[i][0]) fdir = fl.dir_val[i];
            for (int k = 0; k < nop; k++) {
                const char **av = xmalloc(7 * sizeof(char *));
                int ai = 0;
                av[ai++] = "faillock";
                if (fdir) { av[ai++] = "--dir"; av[ai++] = fdir; }
                av[ai++] = "--user";
                av[ai++] = ops[k];
                av[ai++] = "--reset";
                av[ai] = NULL;
                struct txn_step st;
                memset(&st, 0, sizeof(st));
                st.argv = av;
                /* deep29 A-P2-13：tally reset 失败不回滚整项 PAM
                 * 写入（faillock 缺失/管理员不存在时旧 ABORT 全丢） */
                st.onfail = ONFAIL_CONTINUE;
                txn_queue_run_steps(t, &st, 1, 0);
                free((void *)av);
            }
        }
        cfg_free_list(ops, nop);
    }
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
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        const char *q = lines[i];
        while ((q = strstr(q, "NOPASSWD")) != NULL) {
            const char *r = q + 8;
            while (*r == ' ' || *r == '\t') r++;
            if (*r == ':') { hits++; break; }
            q += 8;
        }
    }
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

/* deep26 A-P0-4：sudoers 文件清单与 sudo 实际 include 口径对齐：
 * 从 /etc/sudoers 出发跟随 @include/@includedir（及 # 形态、相对
 * 路径），includedir 跳过含 '.'/以 '~' 结尾的 sudo 忽略文件；
 * 另保留 /etc/sudoers.d 合法名文件（评分面常直接查 drop-in，
 * 且 includedir 后加时即生效），去重、防环（深度上限）。 */
static int sudo_name_cmp2(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}
static void collect_sudo_file_rec(struct strvec *out, const char *orig,
                                  int depth)
{
    if (depth > 8 || !orig || !*orig) return;
    char *rp = rp_alloc(orig);
    for (size_t i = 0; i < out->n; i++)
        if (strcmp(out->v[i], rp) == 0) { free(rp); return; }
    sv_push(out, rp);
    char *content = NULL;
    if (eng_read(rp, &content, NULL) != 0 || !content) {
        free(content);
        return;
    }
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        const char *arg = NULL;
        int is_dir = 0;
        if (strncmp(q, "@includedir", 11) == 0 ||
            strncmp(q, "#includedir", 11) == 0) { arg = q + 11; is_dir = 1; }
        else if (strncmp(q, "@include", 8) == 0 ||
                 strncmp(q, "#include", 8) == 0) arg = q + 8;
        if (!arg || (*arg != ' ' && *arg != '\t')) continue;
        char tbuf[PATH_MAX];
        if (!sudoers_include_target(arg, tbuf, sizeof(tbuf)))
            continue;
        char *target = xstrdup(tbuf);
        char *t = target;
        char *abs = NULL;
        if (t[0] == '/') abs = xstrdup(t);
        else {
            char *dup = xstrdup(orig);
            char *sl = strrchr(dup, '/');
            if (sl) *sl = '\0';
            abs = str_fmt("%s/%s", dup, t);
            free(dup);
        }
        if (!is_dir) {
            collect_sudo_file_rec(out, abs, depth + 1);
        } else {
            char **names = NULL; size_t nn = 0;
            if (eng_listdir(RP(abs), &names, &nn) == 0) {
                qsort(names, nn, sizeof(char *), sudo_name_cmp2);
                for (size_t k = 0; k < nn; k++) {
                    size_t l = strlen(names[k]);
                    if (names[k][0] == '.' || strchr(names[k], '.') ||
                        (l > 0 && names[k][l - 1] == '~'))
                        continue;
                    char *child = str_fmt("%s/%s", abs, names[k]);
                    collect_sudo_file_rec(out, child, depth + 1);
                    free(child);
                }
                eng_listdir_free(names, nn);
            }
        }
        free(abs);
        free(target);
    }
    free_lines(lines, n);
    free(content);
}
static void collect_sudo_files(struct strvec *out)
{
    collect_sudo_file_rec(out, "/etc/sudoers", 0);
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/sudoers.d"), &names, &nn) == 0) {
        qsort(names, nn, sizeof(char *), sudo_name_cmp2);
        for (size_t i = 0; i < nn; i++) {
            size_t l = strlen(names[i]);
            if (names[i][0] == '.' || strchr(names[i], '.') ||
                (l > 0 && names[i][l - 1] == '~'))
                continue; /* sudo 忽略文件不判定、不改写 */
            char *p = str_fmt("/etc/sudoers.d/%s", names[i]);
            collect_sudo_file_rec(out, p, 1);
            free(p);
        }
        eng_listdir_free(names, nn);
    }
}
/* deep26 A-P0-4：Defaults 危险键判定（纯函数，回归可直调）。
 * verifypw/listpw 关闭、exempt_group、env_keep 危险变量、
 * secure_path 可写段、runas_default、env_reset 关闭。 */
int ccs_sudo_defaults_dangerous(const char *line)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "Defaults", 8) != 0) return 0;
    p += 8;
    if (*p != ' ' && *p != '\t' && *p != ':' && *p != '@' &&
        *p != '!' && *p != '>')
        return 0;
    p = defaults_opts_offset(p);
    static const char *const danger_env[] = {
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH",
        "PERL5LIB", "RUBYLIB", "NODE_PATH", "BASH_ENV", "ENV",
        "ZDOTDIR", NULL
    };
    const char *q = p;
    while (*q) {
        while (*q == ' ' || *q == '\t' || *q == ',') q++;
        const char *st = q;
        int inq = 0;
        while (*q && (*q != ',' || inq)) {
            if (*q == '"') inq = !inq;
            q++;
        }
        size_t len = (size_t)(q - st);
        while (len > 0 && (st[len - 1] == ' ' || st[len - 1] == '\t')) len--;
        if (len == 0) continue;
        /* deep49 B-P2-2: overlong token judged, not
         * skipped (long env_keep hiding LD_PRELOAD) */
        char *tok = xstrndup(st, len);
        char *t = trim(tok);
        int neg = t[0] == '!';
        const char *name = neg ? t + 1 : t;
        char key[64];
        size_t kl = 0;
        while (name[kl] && name[kl] != '=' && name[kl] != '+' &&
               name[kl] != '-' && name[kl] != ' ' && name[kl] != '\t' &&
               kl < sizeof(key) - 1) {
            key[kl] = name[kl];
            kl++;
        }
        key[kl] = '\0';
        const char *eq = strchr(name, '=');
        int val = -1;
        if (eq) {
            char *v = xstrdup(eq + 1);
            char *vt = trim(v);
            size_t vl = strlen(vt);
            if (vl >= 2 && vt[0] == '"' && vt[vl - 1] == '"') {
                vt[vl - 1] = '\0'; vt++;
            }
            ccs_parse_bool(vt, &val);
            if (strcmp(key, "secure_path") == 0) {
                static const char *const writable[] = {
                    "/tmp", "/var/tmp", "/dev/shm", "/home/", NULL
                };
                for (int i = 0; writable[i]; i++)
                    if (strstr(vt, writable[i])) { free(v); free(tok); return 1; }
            }
            if (strcmp(key, "env_keep") == 0)
                for (int i = 0; danger_env[i]; i++)
                    if (strstr(vt, danger_env[i])) { free(v); free(tok); return 1; }
            free(v);
        }
        if ((strcmp(key, "verifypw") == 0 || strcmp(key, "listpw") == 0) &&
            (neg || val == 0 ||
             (eq && !strstr(name, "=always") && !strstr(name, "=all"))))
            { free(tok); return 1; }
        if (strcmp(key, "env_reset") == 0 && (neg || val == 0))
            { free(tok); return 1; }
        if (strcmp(key, "exempt_group") == 0 && eq)
            { free(tok); return 1; }
        if (strcmp(key, "runas_default") == 0 && eq)
            { free(tok); return 1; }
        free(tok);
    }
    return 0;
}

/* deep14：Defaults !authenticate / authenticate=false 免密判定
 * （全局与作用域同判；注释行不计）。 */
static int sudo_line_noauth(const char *line)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "Defaults", 8) != 0) return 0;
    p += 8;
    if (*p != ' ' && *p != '\t' && *p != ':' && *p != '@' &&
        *p != '!' && *p != '>')
        return 0;
    p = defaults_opts_offset(p);
    /* 选项串逐 comma token 判定，防子串误伤（如 logfile 路径） */
    const char *q = p;
    while (*q) {
        while (*q == ' ' || *q == '\t' || *q == ',') q++;
        const char *st = q;
        int inq = 0;
        while (*q && (*q != ',' || inq)) {
            if (*q == '"') inq = !inq;
            q++;
        }
        size_t len = (size_t)(q - st);
        while (len > 0 && (st[len - 1] == ' ' || st[len - 1] == '\t')) len--;
        char *tok = xstrndup(st, len);
        char *t = trim(tok);
        if (strcmp(t, "!authenticate") == 0) {
            free(tok);
            return 1;
        }
        if (strncmp(t, "authenticate", 12) == 0) {
            const char *r = t + 12;
            while (*r == ' ' || *r == '\t') r++;
            if (*r == '=') {
                int b;
                if (ccs_parse_bool(trim((char *)r + 1), &b) && b == 0) {
                    free(tok);
                    return 1;
                }
            }
        }
        free(tok);
    }
    return 0;
}
static int sudo_line_nopasswd_tag(const char *line)
{
    const char *p = line;
    while ((p = strstr(p, "NOPASSWD")) != NULL) {
        const char *r = p + 8;
        while (*r == ' ' || *r == '\t') r++;
        if (*r == ':') return 1;
        p += 8;
    }
    return 0;
}
/* 整文件重写：删 NOPASSWD: 标签与 !authenticate 选项；Defaults
 * 行选项删空则注释整行。变化才排队。 */
static int sudo_file_strip_noauth_ex(struct txn *t, const char *path,
                                     int strip_tags)
{
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return 0;
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb;
    sb_init(&sb);
    int changed = 0;
    for (int i = 0; i < n; i++) {
        char *line = lines[i];
        if (!line_is_data(line)) {
            sb_add(&sb, line); sb_add(&sb, "\n"); continue;
        }
        char *work = xstrdup(line);
        /* 删 NOPASSWD\s*: 标签 */
        for (; strip_tags;) {
            char *hit = strstr(work, "NOPASSWD");
            if (!hit) break;
            char *r = hit + 8;
            while (*r == ' ' || *r == '\t') r++;
            if (*r != ':') break;
            memmove(hit, r + 1, strlen(r + 1) + 1);
            changed = 1;
        }
        if (sudo_line_noauth(work) || ccs_sudo_defaults_dangerous(work)) {
            /* 重组 Defaults 行：保留作用域前缀与非 authenticate 选项 */
            char *p = work;
            while (*p == ' ' || *p == '\t') p++;
            char *opts_at = (char *)defaults_opts_offset(p + 8);
            struct sbuf kept;
            sb_init(&kept);
            char *opts = xstrdup(opts_at);
            char *save = NULL;
            for (char *tk = sudoers_tok_r(opts, ",", &save); tk;
                 tk = sudoers_tok_r(NULL, ",", &save)) {
                char *tt = trim(tk);
                if (!*tt) continue;
                if (strcmp(tt, "!authenticate") == 0) continue;
                /* deep26 A-P0-4：危险 Defaults token 同趟删除 */
                {
                    char *probe = str_fmt("Defaults %s", tt);
                    int dg = ccs_sudo_defaults_dangerous(probe);
                    free(probe);
                    if (dg) continue;
                }
                if (strncmp(tt, "authenticate", 12) == 0) {
                    const char *r = tt + 12;
                    while (*r == ' ' || *r == '\t') r++;
                    if (*r == '=') {
                        int b;
                        if (ccs_parse_bool(trim((char *)r + 1), &b) && b == 0)
                            continue;
                    }
                }
                if (kept.buf) sb_add(&kept, ", ");
                sb_add(&kept, tt);
            }
            free(opts);
            char *nl;
            if (kept.buf && *kept.buf)
                nl = str_fmt("%.*s %s", (int)(opts_at - work), work, kept.buf);
            else
                nl = str_fmt("%.*s authenticate",
                             (int)(opts_at - work), work);
            sb_free(&kept);
            free(work);
            work = nl;
            changed = 1;
        }
        sb_add(&sb, work);
        sb_add(&sb, "\n");
        free(work);
    }
    free_lines(lines, n);
    free(content);
    if (changed) txn_queue_fs_write(t, path, sb.buf ? sb.buf : "");
    sb_free(&sb);
    return changed;
}
static int sudo_file_strip_noauth(struct txn *t, const char *path)
{
    return sudo_file_strip_noauth_ex(t, path, 1);
}
static int sudo_is_mintupdate_file(const char *path)
{
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strcmp(base, "mintupdate") == 0;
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
            if (!line_is_data(lines[j])) continue;
            if (sudo_line_nopasswd_tag(lines[j])) {
                findings_add(out, F_FAIL, "%s:%d 含 NOPASSWD 免密授权%s",
                             files.v[i], j + 1,
                             sudo_is_mintupdate_file(files.v[i])
                                 ? "（/etc/sudoers.d/mintupdate，fix 终态模拟安全时整文件隔离，否则只剥标签）"
                                 : "");
                total++;
            } else if (sudo_line_noauth(lines[j])) {
                findings_add(out, F_FAIL,
                             "%s:%d 含 Defaults !authenticate 免密（fix 将删除，恢复 sudo 认证）",
                             files.v[i], j + 1);
                total++;
            } else if (ccs_sudo_defaults_dangerous(lines[j])) {
                findings_add(out, F_FAIL,
                             "%s:%d 含危险 Defaults（verifypw/exempt_group/env_keep 危险变量/secure_path 可写段/runas_default/env_reset 关闭，fix 将删除该 token）",
                             files.v[i], j + 1);
                total++;
            }
        }
        free_lines(lines, n);
        free(content);
    }
    if (total == 0) findings_add(out, F_PASS, "sudoers 及 sudoers.d 未发现 NOPASSWD/!authenticate，sudo 需认证");
    sv_free(&files);
    return 0;
}

/* RP 后路径还原为原始绝对路径（终态模拟按原始路径排除）。 */
static char *sudo_orig_path(const char *path)
{
    const char *root = ccs_audit_root();
    if (root && *root && strncmp(path, root, strlen(root)) == 0)
        return xstrdup(path + strlen(root));
    return xstrdup(path);
}
static int fix_nopasswd_sudo(struct txn *t)
{
    struct strvec files = {0};
    collect_sudo_files(&files);
    int quarantine_on = ccs_quarantine_or_cp();
    char droot_buf[PATH_MAX];
    snprintf(droot_buf, sizeof(droot_buf), "%s", RP("/etc/sudoers.d"));
    const char *droot = droot_buf; /* deep34 B-P2-12 存储型路径不持 RP 轮换缓冲 */
    size_t drootlen = strlen(droot);
    int queued = 0;
    /* deep14 P0：无口令型可用管理员路径时剥 NOPASSWD 会组合
     * 锁死提权，改 MANUAL。 */
    int no_pw_admin = !ccs_usable_admin_path(NULL, 1);
    /* deep18 A P0-1：整文件隔离前终态模拟——排除候选文件全部
     * 授权后仍须有可用管理员，否则只剥 NOPASSWD: token 保留
     * 授权行。mintupdate 同口径（文件被改写成唯一 ALL 授权时
     * 不得按文件名整删）。多候选贪心增量模拟防互相掩护。 */
    struct strvec quarantined_orig = {0};
    for (size_t i = 0; i < files.n; i++) {
        int hits = sudo_file_has_nopasswd(files.v[i]);
        int is_mint = sudo_is_mintupdate_file(files.v[i]) && hits > 0;
        int want_quarantine = is_mint ||
            (hits > 0 && quarantine_on &&
             strncmp(files.v[i], droot, drootlen) == 0 &&
             sudo_file_all_nopasswd(files.v[i]));
        if (want_quarantine) {
            char *orig = sudo_orig_path(files.v[i]);
            struct strvec sim = {0};
            for (size_t k = 0; k < quarantined_orig.n; k++)
                sv_push_dup(&sim, quarantined_orig.v[k]);
            sv_push_dup(&sim, orig);
            int safe = usable_admin_excluding_files(sim.v, (int)sim.n);
            sv_free(&sim);
            if (safe) {
                sv_push_dup(&quarantined_orig, orig);
                if (is_mint &&
                    !cfg_get_bool("core", "quarantine_enabled", 1)) {
                    char *c = NULL;
                    if (eng_read(files.v[i], &c, NULL) == 0) {
                        int ln = 0;
                        char **ls = split_lines(c, &ln);
                        struct sbuf sb;
                        sb_init(&sb);
                        for (int j = 0; j < ln; j++) {
                            if (line_is_data(ls[j])) sb_add(&sb, "#");
                            sb_add(&sb, ls[j]);
                            sb_add(&sb, "\n");
                        }
                        txn_queue_fs_write(t, files.v[i],
                                           sb.buf ? sb.buf : "");
                        sb_free(&sb);
                        free_lines(ls, ln);
                        free(c);
                    }
                } else {
                    txn_queue_quarantine_independent(t, files.v[i]);
                }
                queued = 1;
                free(orig);
                continue;
            }
            free(orig);
            /* 隔离会删唯一授权：降级只剥 token 保留授权行 */
            if (no_pw_admin) {
                ccs_fix_skip_reason_set(
                    "NOPASSWD 文件为唯一 sudo 授权且无口令型可用管理员，未隔离也未剥离（防锁死）："
                    "MANUAL 先给管理员设置强口令后重跑");
                continue;
            }
            ccs_fix_skip_reason_set(
                "NOPASSWD drop-in 为唯一 sudo 授权，未整文件隔离，仅剥除 NOPASSWD 标签保留授权行");
            if (sudo_file_strip_noauth(t, files.v[i])) queued = 1;
            continue;
        }
        if (no_pw_admin) {
            if (hits > 0)
                ccs_fix_skip_reason_set(
                    "无口令型可用管理员路径，未剥离 NOPASSWD/!authenticate（防组合锁死提权）："
                    "MANUAL 先给 sudo 管理员设置强口令后重跑");
            continue;
        }
        if (sudo_file_strip_noauth(t, files.v[i])) queued = 1;
    }
    sv_free(&quarantined_orig);
    sv_free(&files);
    return queued ? 0 : 2;
}

/* ================= 5/6. persistence 持久化取证 ================= */
static const char *const SUSPICIOUS_MARKERS[] = {
    "/tmp/", "/dev/shm/", "/var/tmp/", "curl ", "wget ", "base64", "/dev/tcp/", "nc -",
    "chmod +x", "python -c", "perl -e", "sh -i",
    /* deep14 B 同类全扫：ncat/socat 监听执行、python 载荷路径、
     * HISTFILE 抹痕、kneel/zod 载荷、mkfifo 反弹管道 */
    "ncat ", "netcat ", "socat ", "HISTFILE=/dev/null",
    "/usr/libexec/gvfs", "kneelB4zod", "/usr/share/zod", "mkfifo",
    "bash -i", "/dev/udp/", NULL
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
    /* deep14 B：vsftpd/apache2/postfix/samba 不硬编码关键——
     * scenario/profile required 声明才保（下方 req/EV 判定）。 */
    static const char *const crit[] = {
        "ssh", "sshd", "NetworkManager", "network-manager",
        "lightdm", "gdm", "gdm3", "sddm", "dbus", "cron", "rsyslog",
        "systemd-journald", "systemd-logind", "systemd-udevd",
        /* deep43 B-P2-7 (systemd- prefix below also covers
         * udevd sockets/networkd/resolved) */
        "wpa_supplicant", NULL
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
    /* deep23：不再直读 EV required——ccs_required_services_list
     * 已含覆盖口径（scenario 声明覆盖 EV，未声明回落 EV），
     * 直读 EV 会把被覆盖的 baked 服务继续当关键保护。 */
    return hit;
}

/* deep26 A-P0-1：systemd 持久化基线面。枚举系统/用户/run/local
 * 全部单元后缀 + *.d drop-in + generator；critical 只豁免停用
 * 动作不豁免报告；无标记但 Exec 指向非系统路径的管理员单元
 * 进 WARN 清单（required 声明豁免）；masked（->/dev/null）不判。
 * strong/weak/critical 均为原始绝对路径。 */
static int unit_suffix_ok(const char *name)
{
    static const char *const suf[] = {
        ".service", ".timer", ".socket", ".path", ".mount",
        ".automount", ".target", ".slice", ".scope", NULL
    };
    for (int i = 0; suf[i]; i++)
        if (ends_with(name, suf[i])) return 1;
    return 0;
}
static int path_is_masked(const char *rp)
{
    char buf[PATH_MAX];
    ssize_t n = readlink(rp, buf, sizeof(buf) - 1);
    if (n < 0) return 0;
    buf[n] = '\0';
    return strcmp(buf, "/dev/null") == 0;
}
/* Exec 与 EnvironmentFile 行目标路径分级：2=可写/临时目录，
 * 1=非系统目录（/usr/local、/opt、家目录），0=系统路径。 */
static int unit_exec_level(const char *content)
{
    int level = 0, n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == ';' || !*p) continue;
        const char *eq = strchr(p, '=');
        if (!eq) continue;
        int is_exec = strncmp(p, "Exec", 4) == 0;
        int is_envf = strncmp(p, "EnvironmentFile=", 16) == 0;
        if (!is_exec && !is_envf) continue;
        const char *v = eq + 1;
        while (*v == ' ' || *v == '\t' || *v == '-' || *v == '+' ||
               *v == '!' || *v == '@' || *v == ':')
            v++;
        char tok[PATH_MAX];
        size_t tl = 0;
        while (v[tl] && v[tl] != ' ' && v[tl] != '\t' &&
               tl < sizeof(tok) - 1) {
            tok[tl] = v[tl];
            tl++;
        }
        tok[tl] = '\0';
        if (tok[0] != '/') continue;
        if (strncmp(tok, "/tmp/", 5) == 0 ||
            strncmp(tok, "/var/tmp/", 9) == 0 ||
            strncmp(tok, "/dev/shm/", 9) == 0)
            level = 2;
        else if (strncmp(tok, "/usr/local/", 11) == 0 ||
                 strncmp(tok, "/opt/", 5) == 0 ||
                 strncmp(tok, "/home/", 6) == 0 ||
                 strncmp(tok, "/root/", 6) == 0) {
            if (level < 1) level = 1;
        }
    }
    free_lines(lines, n);
    return level;
}
struct unit_hits {
    struct strvec strong, weak, critical;
};
static void unit_hits_free(struct unit_hits *h)
{
    sv_free(&h->strong); sv_free(&h->weak); sv_free(&h->critical);
}
static void unit_consider(struct unit_hits *h, const char *orig,
                          const char *unit_name, int is_dropin)
{
    char *rp = rp_alloc(orig);
    if (path_is_masked(rp)) { free(rp); return; }
    char *content = NULL;
    if (eng_read(rp, &content, NULL) != 0 || !content) {
        free(content); free(rp);
        return;
    }
    int lv = content_suspicious_level(content);
    int el = unit_exec_level(content);
    if (el == 2) lv = 2;
    else if (el == 1 && lv < 1) lv = 1;
    /* drop-in 含 Exec 覆盖本身即基线异常：关键单元 FAIL、
     * 非关键至少 WARN 清单。 */
    if (is_dropin && strstr(content, "Exec") && lv < 1) lv = 1;
    free(content);
    free(rp);
    if (lv == 0) return;
    if (unit_is_critical(unit_name)) {
        if (lv == 2 || is_dropin) sv_push_dup(&h->critical, orig);
        else sv_push_dup(&h->weak, orig);
    } else if (lv == 2) sv_push_dup(&h->strong, orig);
    else sv_push_dup(&h->weak, orig);
}
static void unit_scan_dir(struct unit_hits *h, const char *dir_orig)
{
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP(dir_orig), &names, &nn) != 0) return;
    for (size_t i = 0; i < nn; i++) {
        char *orig = str_fmt("%s/%s", dir_orig, names[i]);
        char *rp = rp_alloc(orig);
        if (eng_is_directory(rp) && ends_with(names[i], ".d")) {
            /* drop-in 目录：单元名 = 去 .d */
            char uname[256];
            snprintf(uname, sizeof(uname), "%s", names[i]);
            uname[strlen(uname) - 2] = '\0';
            char **subs = NULL; size_t sn = 0;
            if (eng_listdir(rp, &subs, &sn) == 0) {
                for (size_t k = 0; k < sn; k++) {
                    if (!ends_with(subs[k], ".conf")) continue;
                    char *sub = str_fmt("%s/%s", orig, subs[k]);
                    unit_consider(h, sub, uname, 1);
                    free(sub);
                }
                eng_listdir_free(subs, sn);
            }
        } else if (unit_suffix_ok(names[i])) {
            unit_consider(h, orig, names[i], 0);
        }
        free(rp);
        free(orig);
    }
    eng_listdir_free(names, nn);
}
static int find_suspicious_units3(struct unit_hits *h)
{
    memset(h, 0, sizeof(*h));
    /* deep26: /etc/systemd/system 缺失不整项 unsupported，
     * user 单元/generator 面仍须判定；全无才 -1。 */
    if (!eng_is_directory(RP("/etc/systemd/system")) &&
        !eng_is_directory(RP("/etc/systemd/user")) &&
        !eng_is_directory(RP("/etc/systemd/system-generators")) &&
        !eng_is_directory(RP("/usr/local/lib/systemd/system")))
        return -1;
    static const char *const dirs[] = {
        "/etc/systemd/system", "/usr/local/lib/systemd/system",
        "/run/systemd/system", "/etc/systemd/user",
        "/usr/local/lib/systemd/user", NULL
    };
    for (int d = 0; dirs[d]; d++) unit_scan_dir(h, dirs[d]);
    /* 用户级单元（linger/登录触发）：真实用户 + root 家目录 */
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        for (int i = 0; i < pw.n; i++) {
            if (!pw.v[i].home || pw.v[i].home[0] != '/') continue;
            if (pw.v[i].uid != 0 && pw.v[i].uid < 1000) continue;
            if (!shell_login_ok(pw.v[i].shell, pw.v[i].name, pw.v[i].uid, pw.v[i].gid)) continue;
            char *dir = str_fmt("%s/.config/systemd/user", pw.v[i].home);
            unit_scan_dir(h, dir);
            free(dir);
        }
    }
    pw_free(&pw);
    /* generator：开机生成单元，管理员放置即异常面 */
    static const char *const gdirs[] = {
        "/etc/systemd/system-generators",
        "/usr/local/lib/systemd/system-generators",
        "/etc/systemd/user-generators", NULL
    };
    for (int d = 0; gdirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(gdirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *orig = str_fmt("%s/%s", gdirs[d], names[i]);
            char *rp = rp_alloc(orig);
            if (eng_is_executable_file(rp)) {
                char *content = NULL;
                int strong = 0;
                if (eng_read(rp, &content, NULL) == 0 && content)
                    strong = content_suspicious_level(content) == 2 ||
                             suspicious_marker_hit(content);
                free(content);
                (void)strong; sv_push_dup(&h->strong, orig); /* 管理员 generator 即强证据 */
            }
            free(rp);
            free(orig);
        }
        eng_listdir_free(names, nn);
    }
    return (int)h->strong.n;
}

static int scan_persistence_systemd(struct findings *out)
{
    struct unit_hits h;
    if (find_suspicious_units3(&h) < 0) {
        findings_add(out, F_UNSUPPORTED, "无 /etc/systemd/system 目录，无法判定 systemd 持久化");
        unit_hits_free(&h);
        return 0;
    }
    for (size_t i = 0; i < h.strong.n; i++)
        findings_add(out, F_FAIL, "可疑 systemd 持久化单元/drop-in/generator：%s（Exec 含临时目录/下载执行特征或指向可写目录）", h.strong.v[i]);
    for (size_t i = 0; i < h.critical.n; i++)
        findings_add(out, F_FAIL, "关键服务单元被覆盖/drop-in 劫持：%s（fix 只隔离 drop-in/覆盖层，绝不停关键服务；无包内本体可回落时 MANUAL）", h.critical.v[i]);
    for (size_t i = 0; i < h.weak.n && i < 20; i++)
        findings_add(out, F_WARN, "systemd 管理员单元清单（非包路径/Exec 指向非系统目录/弱标记，人工核对，required 声明可豁免）：%s", h.weak.v[i]);
    if (h.weak.n > 20)
        findings_add(out, F_WARN, "systemd 管理员单元清单另有 %llu 项未展开", (unsigned long long)(h.weak.n - 20));
    if (!h.strong.n && !h.critical.n && !h.weak.n)
        findings_add(out, F_PASS, "未发现可疑 systemd 持久化单元（系统/用户/drop-in/generator 面已查）");
    else if (!h.strong.n && !h.critical.n)
        findings_add(out, F_PASS, "无强命中可疑 systemd 单元（管理员单元清单见 WARN）");
    unit_hits_free(&h);
    return 0;
}

static int fix_persistence_systemd(struct txn *t)
{
    struct unit_hits h;
    if (find_suspicious_units3(&h) < 0) { unit_hits_free(&h); return 1; }
    if (!h.strong.n && !h.critical.n) { unit_hits_free(&h); return 2; }
    int destructive = ccs_destructive_gate_class("persistence");
    int quarantine_on = cfg_get_bool("core", "quarantine_enabled", 1);
    if (!destructive) {
        ccs_fix_skip_reason_set("destructive 未开启，systemd 可疑单元停用/隔离被门控跳过（scan 已列清单）");
        unit_hits_free(&h);
        return 2;
    }
    int queued = 0;
    for (size_t i = 0; i < h.strong.n; i++) {
        const char *orig = h.strong.v[i];
        const char *base = strrchr(orig, '/');
        base = base ? base + 1 : orig;
        int top_system = strncmp(orig, "/etc/systemd/system/", 20) == 0 &&
                         !strchr(orig + 20, '/') && unit_suffix_ok(base);
        if (top_system) {
            txn_queue_svc_independent(t, ENGSVC_KILL, base);
            txn_queue_svc_independent(t, ENGSVC_STOP, base);
            txn_queue_svc_independent(t, ENGSVC_DISABLE, base);
        }
        if (quarantine_on) {
            char *rp = rp_alloc(orig);
            txn_queue_quarantine_independent(t, rp);
            free(rp);
            queued = 1;
        }
    }
    for (size_t i = 0; i < h.critical.n; i++) {
        const char *orig = h.critical.v[i];
        int is_dropin = strstr(orig, ".d/") != NULL;
        const char *base = strrchr(orig, '/');
        base = base ? base + 1 : orig;
        /* 覆盖本体：包内本体在场才隔离覆盖层回落包版；否则
         * 隔离即删服务，MANUAL。drop-in 隔离不影响本体。 */
        int safe = is_dropin;
        if (!safe) {
            char *p1 = str_fmt("/lib/systemd/system/%s", base);
            char *p2 = str_fmt("/usr/lib/systemd/system/%s", base);
            safe = eng_is_regular_file(RP(p1)) ||
                   eng_is_regular_file(RP(p2));
            free(p1); free(p2);
        }
        if (safe && quarantine_on) {
            char *rp = rp_alloc(orig);
            txn_queue_quarantine_independent(t, rp);
            free(rp);
            queued = 1;
        } else {
            ccs_fix_skip_reason_set(
                "关键服务单元覆盖层无包内本体可回落，未自动隔离（防停关键服务）：MANUAL 核对 Exec 后人工处置");
        }
    }
    unit_hits_free(&h);
    if (!queued) return 2;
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
/* deep13 B：已知后门载荷行（Mint zod：/usr/share/zod/kneelB4zod.py）。
 * 通用标记表不含 zod，旧 scan 对 zod cron 行漏报、fix 无从处置。 */
static int cron_line_is_zod_backdoor(const char *line)
{
    if (!line || cron_line_is_comment(line)) return 0;
    return strstr(line, "kneelB4zod") != NULL ||
           strstr(line, "/usr/share/zod") != NULL;
}
/* deep14 B：已知后门形态全扫（物理删行+杀进程+隔离载荷口径）。
 * Mint 真机：python /usr/libexec/gvfs 监听 11762 且 HISTFILE=/dev/null
 * 抹痕，旧标记表（python -c）不命中整行漏检；Debian：ncat -lk -p
 * 7990 -e /bin/bash。覆盖 socat EXEC/TCP-LISTEN、/dev/tcp 反弹、
 * curl|wget 管道 shell、python/perl/ruby/php socket 反弹、
 * mkfifo+nc 管道、HISTFILE 抹痕+解释器/nc 组合。 */
static int cron_line_is_known_backdoor(const char *line)
{
    if (!line || cron_line_is_comment(line)) return 0;
    if (cron_line_is_nc_backdoor(line, NULL, NULL)) return 1;
    if (cron_line_is_zod_backdoor(line)) return 1;
    if (strstr(line, "/usr/libexec/gvfs")) return 1;
    if (strstr(line, "HISTFILE=/dev/null") &&
        (strstr(line, "python") || strstr(line, "ncat") ||
         strstr(line, "socat") || strstr(line, "nc ") ||
         strstr(line, "/bin/sh") || strstr(line, "/bin/bash")))
        return 1;
    if (strstr(line, "socat") &&
        (strstr(line, "EXEC:") || strstr(line, "SYSTEM:") ||
         strstr(line, "TCP-LISTEN") || strstr(line, "TCP4-LISTEN") ||
         strstr(line, "/bin/sh") || strstr(line, "/bin/bash")))
        return 1;
    if (strstr(line, "/dev/tcp/") || strstr(line, "/dev/udp/")) return 1;
    if ((strstr(line, "curl ") || strstr(line, "wget ")) &&
        (strstr(line, "| sh") || strstr(line, "|sh") ||
         strstr(line, "| bash") || strstr(line, "|bash") ||
         strstr(line, "| /bin/sh") || strstr(line, "| /bin/bash")))
        return 1;
    if (strstr(line, "mkfifo") &&
        (strstr(line, "nc ") || strstr(line, "ncat") || strstr(line, "netcat")))
        return 1;
    if ((strstr(line, "python") || strstr(line, "perl") ||
         strstr(line, "ruby") || strstr(line, "php")) &&
        strstr(line, "socket") &&
        (strstr(line, "connect") || strstr(line, "bind") ||
         strstr(line, "listen")))
        return 1;
    if ((strstr(line, "bash -i") || strstr(line, "sh -i")) &&
        (strstr(line, "/dev/tcp") || strstr(line, ">&") ||
         strstr(line, "nc ") || strstr(line, "ncat")))
        return 1;
    return 0;
}

/* deep26 A-P0-2：cron 环境赋值行劫持（PATH 前置可写/相对段、
 * SHELL 指向非标准 shell、LD_PRELOAD/BASH_ENV/ENV 注入）。 */
int ccs_cron_env_line_dangerous(const char *line)
{
    if (!line || cron_line_is_comment(line)) return 0;
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    char key[32];
    size_t kl = 0;
    while ((isalnum((unsigned char)p[kl]) || p[kl] == '_') &&
           kl < sizeof(key) - 1) {
        key[kl] = p[kl];
        kl++;
    }
    key[kl] = '\0';
    const char *q = p + kl;
    while (*q == ' ' || *q == '\t') q++;
    if (*q != '=') return 0;
    q++;
    while (*q == ' ' || *q == '\t' || *q == '"' || *q == '\'') q++;
    char val[PATH_MAX];
    snprintf(val, sizeof(val), "%s", q);
    char *vt = trim(val);
    size_t vl = strlen(vt);
    if (vl && (vt[vl - 1] == '"' || vt[vl - 1] == '\'')) vt[vl - 1] = '\0';
    if (strcmp(key, "LD_PRELOAD") == 0 || strcmp(key, "BASH_ENV") == 0 ||
        strcmp(key, "ENV") == 0 || strcmp(key, "ZDOTDIR") == 0)
        return *vt != '\0';
    if (strcmp(key, "SHELL") == 0) {
        static const char *const shells[] = {
            "/bin/sh", "/bin/bash", "/usr/bin/bash", "/bin/dash",
            "/usr/bin/sh", "/bin/zsh", "/usr/bin/zsh", "/bin/false",
            "/usr/sbin/nologin", "/sbin/nologin", NULL
        };
        for (int i = 0; shells[i]; i++)
            if (strcmp(vt, shells[i]) == 0) return 0;
        return 1;
    }
    if (strcmp(key, "PATH") == 0) {
        char *copy = xstrdup(vt);
        int bad = 0;
        char *save = NULL;
        for (char *seg = strtok_r(copy, ":", &save); seg;
             seg = strtok_r(NULL, ":", &save)) {
            if (seg[0] != '/' ||
                strncmp(seg, "/tmp", 4) == 0 ||
                strncmp(seg, "/var/tmp", 8) == 0 ||
                strncmp(seg, "/dev/shm", 8) == 0 ||
                strncmp(seg, "/home/", 6) == 0)
                bad = 1;
        }
        if (vt[0] == ':' || (vl && vt[vl - 1] == ':') ||
            strstr(vt, "::"))
            bad = 1; /* 空段 = 当前目录 */
        free(copy);
        return bad;
    }
    if (strcmp(key, "HOME") == 0)
        return strncmp(vt, "/tmp", 4) == 0 ||
               strncmp(vt, "/dev/shm", 8) == 0;
    return 0;
}
static int cron_line_suspicious(const char *line)
{
    if (cron_line_is_comment(line)) return 0;
    if (ccs_cron_env_line_dangerous(line)) return 1;
    if (cron_line_is_known_backdoor(line)) return 1;
    if (!suspicious_marker_hit(line)) return 0;
    /* 只含 "nc -" 标记的行：若无其他标记，即为良性探针，不计入。 */
    static const char *const others[] = {
        "/tmp/", "/dev/shm/", "/var/tmp/", "curl ", "wget ", "base64",
        "/dev/tcp/", "chmod +x", "python -c", "perl -e", "sh -i",
        "ncat ", "netcat ", "socat ", "HISTFILE=/dev/null",
        "/usr/libexec/gvfs", "kneelB4zod", "/usr/share/zod", "mkfifo",
        "bash -i", "/dev/udp/", NULL
    };
    for (int i = 0; others[i]; i++)
        if (strstr(line, others[i])) return 1;
    return 0;
}

/* deep26 A-P0-2 基线分级：2=可疑（FAIL/fix），1=命令指向
 * 非系统目录的活动条目（WARN 清单，人工核对不自动动），0=无。
 * 命令 token 定位：@daily 形取第 2/3 token，普通形取第 6/7。 */
int ccs_cron_line_level(const char *line)
{
    if (cron_line_suspicious(line)) return 2;
    if (cron_line_is_comment(line)) return 0;
    char *copy = xstrdup(line);
    char *toks[16];
    int nt = 0;
    for (char *save = NULL, *tok = strtok_r(copy, " \t", &save);
         tok && nt < 16; tok = strtok_r(NULL, " \t", &save))
        toks[nt++] = tok;
    int level = 0;
    int idxs[2] = {-1, -1};
    if (nt > 0 && toks[0][0] == '@') { idxs[0] = 1; idxs[1] = 2; }
    else { idxs[0] = 5; idxs[1] = 6; }
    for (int k = 0; k < 2 && !level; k++) {
        int i = idxs[k];
        if (i < 0 || i >= nt) continue;
        const char *cmd = toks[i];
        if (cmd[0] != '/') continue;
        if (strncmp(cmd, "/usr/local/", 11) == 0 ||
            strncmp(cmd, "/opt/", 5) == 0 ||
            strncmp(cmd, "/home/", 6) == 0 ||
            strncmp(cmd, "/root/", 6) == 0)
            level = 1;
        break; /* 首个绝对命令 token 定级，不看参数路径 */
    }
    free(copy);
    return level;
}
/* deep26 A-P2-5：token 清洗尾随 shell 元字符/引号，载荷隔离
 * 与 pkill 定位共用（/tmp/x.sh; 不再因带 ; 漏隔离）。 */
static char *cron_clean_token(char *tok)
{
    while (*tok == '(' || *tok == '"' || *tok == '\'') tok++;
    size_t l = strlen(tok);
    while (l > 0 && strchr(";&|)'\",", tok[l - 1])) tok[--l] = '\0';
    return tok;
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

/* cron 命中收集：crontab 格式文件（逐行）与脚本文件（整文件）分开 */
static void cron_collect_ex(struct strvec *line_files,
                            struct strvec *script_files,
                            struct strvec *hit_lines,
                            struct strvec *warn_lines);
static void cron_collect(struct strvec *line_files, struct strvec *script_files,
                         struct strvec *hit_lines)
{
    cron_collect_ex(line_files, script_files, hit_lines, NULL);
}
static void cron_collect_ex(struct strvec *line_files,
                            struct strvec *script_files,
                            struct strvec *hit_lines,
                            struct strvec *warn_lines)
{
    const char *cfiles[] = {"/etc/crontab", "/etc/anacrontab", NULL};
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
        if (warn_lines) {
            int n = 0; char **lines = split_lines(content, &n);
            for (int j = 0; j < n; j++)
                if (ccs_cron_line_level(lines[j]) == 1)
                    sv_push_dup(warn_lines, lines[j]);
            free_lines(lines, n);
        }
        free(content);
    }
    /* deep26 A-P0-2：incron 表与 at 队列一并采集 */
    const char *dirs[] = {"/etc/cron.d", "/var/spool/cron/crontabs",
                          "/etc/incron.d", "/var/spool/incron", NULL};
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(dirs[d]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", RP(dirs[d]), names[i]);
            char *content = NULL;
            if (eng_read(p, &content, NULL) == 0) {
                /* cron.d 含 '.' 文件名被 cron 忽略：只 WARN 不 FAIL/fix */
                if (strcmp(dirs[d], "/etc/cron.d") == 0 &&
                    strchr(names[i], '.')) {
                    if (warn_lines && cron_content_has_active_hit(content)) {
                        char *w = str_fmt("%s（cron 忽略的含点文件名，内含可疑行）", p);
                        sv_push(warn_lines, w);
                    }
                    free(content);
                    free(p);
                    continue;
                }
                if (warn_lines) {
                    int n2 = 0; char **ls2 = split_lines(content, &n2);
                    for (int j = 0; j < n2; j++)
                        if (ccs_cron_line_level(ls2[j]) == 1)
                            sv_push_dup(warn_lines, ls2[j]);
                    free_lines(ls2, n2);
                }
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
    const char *sdirs[] = {"/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly",
                           "/var/spool/cron/atjobs", "/var/spool/at", NULL};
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
    struct strvec lf = {0}, sf = {0}, hits = {0}, warns = {0};
    cron_collect_ex(&lf, &sf, &hits, &warns);
    for (size_t i = 0; i < warns.n && i < 10; i++)
        findings_add(out, F_WARN, "cron 基线清单（命令指向非系统目录/被忽略文件，人工核对）：%s", warns.v[i]);
    for (size_t i = 0; i < hits.n && i < 10; i++) {
        int bare = 0;
        if (cron_line_is_nc_backdoor(hits.v[i], NULL, &bare))
            findings_add(out, F_FAIL, "netcat 后门 cron 行：%s%s", hits.v[i],
                         bare ? "（nc 为裸命令，未定位二进制路径，fix 不隔离二进制）" : "");
        else if (cron_line_is_zod_backdoor(hits.v[i]))
            findings_add(out, F_FAIL, "zod 后门 cron 行：%s", hits.v[i]);
        else
            findings_add(out, F_FAIL, "可疑 cron 行：%s", hits.v[i]);
    }
    for (size_t i = 0; i < sf.n; i++)
        findings_add(out, F_FAIL, "可疑 cron 脚本文件：%s", sf.v[i]);
    /* deep13 B：已知后门载荷文件本身（无 cron 行时进程/文件仍在，
     * AK 判定看文件与进程消失）。 */
    int payload = 0;
    if (eng_is_regular_file(RP("/usr/share/zod/kneelB4zod.py"))) {
        findings_add(out, F_FAIL, "zod 后门载荷文件存在：/usr/share/zod/kneelB4zod.py");
        payload = 1;
    }
    if (eng_lexists(RP("/usr/bin/nc.traditional"))) {
        findings_add(out, F_FAIL, "netcat 后门二进制存在：/usr/bin/nc.traditional");
        payload = 1;
    }
    if (hits.n == 0 && sf.n == 0 && !payload)
        findings_add(out, F_PASS, "crontab/cron.d/cron.*/anacrontab/at/incron 未发现可疑持久化条目%s",
                     warns.n ? "（基线清单见 WARN）" : "");
    sv_free(&lf); sv_free(&sf); sv_free(&hits); sv_free(&warns);
    return 0;
}

/* deep13 B：cp 画像 EV cp_backdoor=true 时后门处置可达——cp 画像
 * persistence_cron fix_tier_override 已由 audit-only 改 cp-core
 * （旧门使 netcat/zod 后门在 cp 下永不修复，真机 5 分全灭），
 * 本 EV 再放行 pkill/载荷隔离/cron 行物理删除（AK 判定看行与
 * 文件消失，注释残留子串可能仍被判未清除）。非 cp 画像保持
 * destructive 门 + 注释停用口径不变。 */
static int cron_cp_backdoor(void)
{
    const char *ev = profile_expected_value("persistence_cron", "cp_backdoor");
    int b;
    return ev && ccs_parse_bool(ev, &b) && b;
}

static void queue_pkill_pattern(struct txn *t, const char *pat)
{
    char *esc = ere_escape_dup(pat);
    const char *av[] = {"pkill", "-f", esc, NULL};
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av;
    st.onfail = ONFAIL_CONTINUE; /* 无进程可杀不算失败 */
    txn_queue_run_steps(t, &st, 1, 0);
    free(esc);
}

static int fix_persistence_cron(struct txn *t)
{
    struct strvec lf = {0}, sf = {0}, hits = {0};
    cron_collect(&lf, &sf, &hits);
    int cp_bd = cron_cp_backdoor();
    int destructive = cfg_get_bool("core", "destructive", 0);
    int quarantine_on = cfg_get_bool("core", "quarantine_enabled", 1);
    /* 1) cron 文件单趟重写：已知后门行（nc/zod）cp 下物理删行、
     * 其余可疑行注释停用（# 直接前缀，与旧 FS_COMMENT 形态一致）。
     * 单趟避免 FS_COMMENT+FS_WRITE 同文件多动作互相覆盖。 */
    for (size_t i = 0; i < lf.n; i++) {
        char *content = NULL;
        if (eng_read(lf.v[i], &content, NULL) != 0) continue;
        int n = 0;
        char **lines = split_lines(content, &n);
        struct sbuf sb; sb_init(&sb);
        int changed = 0;
        for (int j = 0; j < n; j++) {
            if (cp_bd && cron_line_is_known_backdoor(lines[j])) {
                changed = 1;
                continue; /* 物理删行 */
            }
            if (cron_line_suspicious(lines[j])) {
                sb_addf(&sb, "#%s\n", lines[j]);
                changed = 1;
            } else {
                sb_add(&sb, lines[j]);
                sb_add(&sb, "\n");
            }
        }
        free_lines(lines, n);
        free(content);
        if (changed)
            txn_queue_fs_write(t, lf.v[i], sb.buf ? sb.buf : "");
        sb_free(&sb);
    }
    if (quarantine_on)
        for (size_t i = 0; i < sf.n; i++)
            txn_queue_quarantine_independent(t, sf.v[i]);
    /* 2) 终止后门进程（destructive 或 cp_backdoor）：nc 调用子串、
     * zod 载荷、命中行 /tmp|/dev/shm 路径，去重后 pkill -f 转义模式。 */
    int kneel_pkill_queued = 0;
    if ((destructive || cp_bd) && hits.n > 0) {
        struct strvec seen = {0};
        for (size_t i = 0; i < hits.n; i++) {
            char *inv = NULL;
            const char *pat = NULL;
            if (cron_line_is_nc_backdoor(hits.v[i], &inv, NULL)) pat = inv;
            else if (cron_line_is_zod_backdoor(hits.v[i])) pat = "kneelB4zod.py";
            if (pat) {
                int dup = 0;
                for (size_t j = 0; j < seen.n; j++)
                    if (strcmp(seen.v[j], pat) == 0) dup = 1;
                if (!dup) {
                    sv_push_dup(&seen, pat);
                    queue_pkill_pattern(t, pat);
                    if (strcmp(pat, "kneelB4zod.py") == 0)
                        kneel_pkill_queued = 1;
                }
            }
            free(inv);
            char *copy = xstrdup(hits.v[i]);
            char *save = NULL;
            for (char *tok0 = strtok_r(copy, " \t", &save); tok0;
                 tok0 = strtok_r(NULL, " \t", &save)) {
                char *tok = cron_clean_token(tok0);
                if (tok[0] != '/') continue;
                if (!strstr(tok, "/tmp/") && !strstr(tok, "/dev/shm/")) continue;
                int dup = 0;
                for (size_t j = 0; j < seen.n; j++)
                    if (strcmp(seen.v[j], tok) == 0) dup = 1;
                if (dup) continue;
                sv_push_dup(&seen, tok);
                queue_pkill_pattern(t, tok);
            }
            free(copy);
        }
        sv_free(&seen);
    }
    /* 3) 隔离载荷（quarantine，可 undo，不是直接 rm）：命中行绝对
     * 路径 token 中的 nc 副本//tmp/脚本；发行版自带 nc/nc.openbsd
     * 永不隔离（审查 P1），但 cp 下 nc.traditional/ncat/netcat 即
     * AK 明示删除的后门二进制，系统目录内也隔离（文件消失满足
     * AK，undo 可还原）。已知载荷文件无 cron 行时同样处置。 */
    if (quarantine_on) {
        struct strvec qseen = {0};
        for (size_t i = 0; i < hits.n; i++) {
            char *copy = xstrdup(hits.v[i]);
            char *save = NULL;
            for (char *tok0 = strtok_r(copy, " \t", &save); tok0;
                 tok0 = strtok_r(NULL, " \t", &save)) {
                char *tok = cron_clean_token(tok0);
                if (tok[0] != '/') continue;
                int is_nc = cron_token_is_nc(tok);
                const char *base = strrchr(tok, '/');
                base = base ? base + 1 : tok;
                int distro_nc = strcmp(base, "nc") == 0 ||
                                strcmp(base, "nc.openbsd") == 0;
                /* 发行版 nc 只豁免系统目录内本体；/tmp 等处的 nc 副本
                 * 是后门载荷，照隔离。 */
                if (is_nc && distro_nc && path_in_system_bin_dirs(tok)) continue;
                /* cp 下 zod 整目录隔离在下方统一排队，目录内文件 token
                 * 不再单独隔离（先隔离文件会在 quarantine 镜像里建出
                 * 同名目录，整目录隔离随即因目标已存在失败回滚）。 */
                if (cp_bd && strncmp(tok, "/usr/share/zod/", 15) == 0) continue;
                if (is_nc && path_in_system_bin_dirs(tok) && !cp_bd) continue;
                int is_tmp = strstr(tok, "/tmp/") != NULL ||
                             strstr(tok, "/dev/shm/") != NULL;
                size_t tl = strlen(tok);
                int is_script = (tl > 3 && strcmp(tok + tl - 3, ".sh") == 0) ||
                                (tl > 3 && strcmp(tok + tl - 3, ".py") == 0) ||
                                (tl > 3 && strcmp(tok + tl - 3, ".pl") == 0) ||
                                (tl > 3 && strcmp(tok + tl - 3, ".rb") == 0) ||
                                (tl > 4 && strcmp(tok + tl - 4, ".php") == 0);
                if (!is_nc && !is_tmp && !is_script) continue;
                char *rp = rp_alloc(tok);
                int dup = 0;
                for (size_t j = 0; j < qseen.n; j++)
                    if (strcmp(qseen.v[j], rp) == 0) dup = 1;
                if (!dup && eng_lexists(rp)) {
                    sv_push_dup(&qseen, rp);
                    txn_queue_quarantine_independent(t, rp);
                }
                free(rp);
            }
            free(copy);
        }
        if (cp_bd) {
            /* zod 整目录隔离（AK rm 载荷文件；目录残留同样处置），
             * nc.traditional 隔离；进程先杀（无 cron 行时 hits 为空，
             * 上方 pkill 未排队，此处补）。 */
            if (eng_is_directory(RP("/usr/share/zod"))) {
                if (!kneel_pkill_queued)
                    queue_pkill_pattern(t, "kneelB4zod.py");
                txn_queue_quarantine(t, RP("/usr/share/zod"));
            } else if (eng_is_regular_file(RP("/usr/share/zod/kneelB4zod.py"))) {
                if (!kneel_pkill_queued)
                    queue_pkill_pattern(t, "kneelB4zod.py");
                txn_queue_quarantine(t, RP("/usr/share/zod/kneelB4zod.py"));
            }
            if (eng_lexists(RP("/usr/bin/nc.traditional")) &&
                !svc_list_has(qseen.v, (int)qseen.n, RP("/usr/bin/nc.traditional")))
                txn_queue_quarantine(t, RP("/usr/bin/nc.traditional"));
        }
        sv_free(&qseen);
    }
    sv_free(&lf); sv_free(&sf); sv_free(&hits);
    return 0;
}

/* ================= 7. authorized_keys ================= */
/* 白名单判定走 util.c 的 ccs_ssh_key_authorized：只匹配完整 key blob 或
 * MD5 指纹（条目可带 "MD5:" 前缀），注释永不参与判定，无法解析的行视为
 * 未授权（fail-closed）。旧 key_line_authorized 的 strstr 子串匹配已删除
 * （注释里夹带白名单片段即可绕过）。 */

/* deep14：root authorized_keys 残留清理——root 密钥默认不合法，
 * 仅白名单命中或场景声明豁免（[scenario] root_authorized_keys =
 * exempt，可信来源；或 [linux.ssh] allow_root_authorized_keys=true）
 * 才保留。普通用户仍按白名单口径（无白名单不判定、不 wipe）。 */
static int root_authorized_keys_exempt(void)
{
    if (cfg_get_bool("linux.ssh", "allow_root_authorized_keys", 0))
        return 1;
    if (!ccs_scenario_declared_trusted("root_authorized_keys"))
        return 0;
    int n = 0;
    char **list = cfg_get_list("scenario", "root_authorized_keys", &n);
    int ok = list && (cfg_list_has(list, n, "exempt") ||
                      cfg_list_has(list, n, "allow") ||
                      cfg_list_has(list, n, "true"));
    cfg_free_list(list, n);
    return ok;
}
/* deep26 A-P1-3：密钥行 options 前缀（command=/environment=
 * 强制命令/环境注入，白名单命中也须剥除）。返回 key type
 * token 在行内的偏移（无 options 时为首 token 偏移），
 * *dangerous 置位表示含危险 options。 */
int ccs_ak_options_dangerous(const char *line)
{
    static const char *const ktypes[] = {
        "ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-rsa-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
        NULL
    };
    char *copy = xstrdup(line);
    int dangerous = 0, seen_key = 0;
    for (char *save = NULL, *tok = strtok_r(copy, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        int is_key = 0;
        for (int i = 0; ktypes[i]; i++)
            if (strcmp(tok, ktypes[i]) == 0) is_key = 1;
        if (is_key) { seen_key = 1; break; }
        if (strncmp(tok, "command=", 8) == 0 ||
            strncmp(tok, "environment=", 12) == 0)
            dangerous = 1;
    }
    free(copy);
    return seen_key && dangerous;
}
static const char *ak_key_type_at(const char *line)
{
    static const char *const ktypes[] = {
        "ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-rsa-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
        NULL
    };
    const char *p = line;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - st);
        for (int i = 0; ktypes[i]; i++)
            if (strlen(ktypes[i]) == len &&
                strncmp(st, ktypes[i], len) == 0)
                return st;
    }
    return NULL;
}
static int scan_authorized_keys(struct findings *out)
{
    int nwl = 0;
    char **wl = cfg_get_list("linux.ssh", "authorized_keys_whitelist", &nwl);
    int have_wl = wl && nwl > 0;
    int root_exempt = root_authorized_keys_exempt();
    if (!have_wl)
        findings_add(out, F_WARN, "未配置 authorized_keys 白名单（[linux.ssh] authorized_keys_whitelist），普通用户密钥不判定（root 残留仍判定）");
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        cfg_free_list(wl, nwl);
        return 0;
    }
    int bad = 0, total = 0;
    for (int i = 0; i < pw.n; i++) {
      int is_root = strcmp(pw.v[i].name, "root") == 0;
      int user_keys = 0;
      /* deep26 A-P1-3：authorized_keys2 全用户同查；无白名单时
       * 普通用户密钥只做清单 WARN + options 危险判定，不静默。 */
      for (int kf = 0; kf < 2; kf++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        char *full = str_fmt("%s/.ssh/authorized_keys%s", pw.v[i].home,
                             kf ? "2" : "");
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
            user_keys++;
            int authorized = (is_root && root_exempt) ||
                             (have_wl &&
                              ccs_ssh_key_authorized(lines[j], wl, nwl)) ||
                             (!have_wl && !is_root);
            if (ccs_ak_options_dangerous(lines[j])) {
                findings_add(out, F_FAIL,
                             "authorized_keys 含 command=/environment= 强制 options：%s 第 %d 行（fix 剥除 options）",
                             path, j + 1);
                bad++;
            } else if (!authorized) {
                char comment[128] = "";
                line_token(lines[j], 2, comment, sizeof(comment));
                findings_add(out, F_FAIL, "%s SSH 密钥：%s 第 %d 行（%s%s）",
                             is_root ? "root 残留未授权" : "未授权",
                             path, j + 1, comment[0] ? "注释 " : "无注释", comment);
                bad++;
            }
        }
        free_lines(lines, n);
        free(content);
        free(path);
      }
      if (!have_wl && !is_root && user_keys > 0)
          findings_add(out, F_WARN, "用户 %s 有 %d 把 SSH 密钥（无白名单，清单供人工核对）",
                       pw.v[i].name, user_keys);
    }
    if (bad == 0 && have_wl) findings_add(out, F_PASS, "authorized_keys 共 %d 把密钥，全部在白名单内", total);
    else if (bad == 0) findings_add(out, F_PASS, "root 无 authorized_keys 残留");
    pw_free(&pw);
    cfg_free_list(wl, nwl);
    return 0;
}

static int fix_authorized_keys(struct txn *t)
{
    int nwl = 0;
    char **wl = cfg_get_list("linux.ssh", "authorized_keys_whitelist", &nwl);
    int have_wl = wl && nwl > 0;
    int root_exempt = root_authorized_keys_exempt();
    /* 无白名单不 wipe 普通用户密钥；root 残留仍清理（豁免除外） */
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) { cfg_free_list(wl, nwl); return 1; }
    int queued_any = 0;
    int guard_skipped = 0; /* 属主/目录写前校验跳过（复扫仍 FAIL） */
    for (int i = 0; i < pw.n; i++) {
      int is_root = strcmp(pw.v[i].name, "root") == 0;
      for (int kf = 0; kf < 2; kf++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        char *full = str_fmt("%s/.ssh/authorized_keys%s", pw.v[i].home,
                             kf ? "2" : "");
        char *path = rp_alloc(full);
        free(full);
        /* 写前校验，任一不满足则跳过该用户（不排队写、不报错，复扫报 FAIL）：
         * (a) lstat 须为普通文件且非符号链接；(b) 属主须为该用户或 root；
         * (c) 父目录 ~/.ssh 须存在、为目录且非符号链接、属主为该用户或
         * root、mode & 022 == 0。 */
        struct stat kst;
        if (lstat(path, &kst) != 0 || !S_ISREG(kst.st_mode)) { free(path); continue; }
        if (kst.st_uid != (uid_t)pw.v[i].uid && kst.st_uid != 0) { guard_skipped = 1; free(path); continue; }
        char *sdir = str_fmt("%s/.ssh", pw.v[i].home);
        char *dpath = rp_alloc(sdir);
        free(sdir);
        struct stat dst;
        int dok = (lstat(dpath, &dst) == 0 && S_ISDIR(dst.st_mode) &&
                   (dst.st_uid == (uid_t)pw.v[i].uid || dst.st_uid == 0) &&
                   (dst.st_mode & 022) == 0);
        free(dpath);
        if (!dok) { guard_skipped = 1; free(path); continue; }
        char *content = NULL;
        if (eng_read(path, &content, NULL) != 0) { free(path); continue; }
        int n = 0;
        char **lines = split_lines(content, &n);
        struct sbuf sb;
        sb_init(&sb);
        int removed = 0;
        for (int j = 0; j < n; j++) {
            int authorized = (is_root && root_exempt) ||
                             (have_wl &&
                              ccs_ssh_key_authorized(lines[j], wl, nwl)) ||
                             (!have_wl && !is_root);
            if (line_is_data(lines[j]) && !authorized) { removed++; continue; }
            if (line_is_data(lines[j]) &&
                ccs_ak_options_dangerous(lines[j])) {
                const char *kt = ak_key_type_at(lines[j]);
                if (kt) {
                    sb_add(&sb, kt);
                    sb_add(&sb, "\n");
                    removed++;
                    continue;
                }
            }
            sb_add(&sb, lines[j]);
            sb_add(&sb, "\n");
        }
        free_lines(lines, n);
        free(content);
        if (removed > 0) {
            txn_queue_fs_write_nofollow(t, path, sb.buf ? sb.buf : "");
            queued_any = 1;
        }
        sb_free(&sb);
        free(path);
      }
    }
    pw_free(&pw);
    cfg_free_list(wl, nwl);
    if (!queued_any && guard_skipped)
        /* 旧文案一律报"无残留需清理"，与复扫 FAIL 矛盾、掩盖属主
         * 校验跳过（如非 root 假根属主≠root）；如实明示 MANUAL。 */
        ccs_fix_skip_reason_set(
            "authorized_keys MANUAL：部分密钥文件因属主/~/.ssh 目录"
            "写前校验未通过被跳过（未清理，复扫仍 FAIL），"
            "请人工核对属主后处置");
    else if (!queued_any)
        ccs_fix_skip_reason_set("authorized_keys：无未授权/root 残留密钥需清理");
    return queued_any ? 0 : 2;
}

/* deep25 A-P2-3：scenario 明示 prohibited 且未声明 required
 * 时，baked/EV 豁免（Mint apache2 硬编码、required 回落、
 * 业务白名单）同步让位，deny 照常判定/处置。 */
int ccs_apache_waived(void)
{
    return ccs_scenario_prohibited_has("apache2") &&
           !ccs_scenario_required_has("apache2") &&
           !ccs_scenario_required_has("httpd");
}
static int deny_exempt_waived(const char *name)
{
    /* deep52 B-P2-1: apache2/httpd alias pair shares
     * the waiver predicate */
    if (strcmp(name, "apache2") == 0 ||
        strcmp(name, "httpd") == 0)
        return ccs_apache_waived();
    return ccs_scenario_prohibited_has(name) &&
           !ccs_scenario_required_has(name);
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
    /* deep18 B 速度：deny 本体+socket/timer/path 伴随一次
     * systemctl show 批量预取，逐项 eng_service 查询合并为
     * 缓存命中（epoch 内与 required/strict 共享）。 */
    if (deny && nd > 0) {
        char **units = xmalloc((size_t)(4 * nd) * sizeof(char *));
        char (*comps)[300] = xmalloc((size_t)(3 * nd) * sizeof(*comps));
        static const char *const sfx[] = {".socket", ".timer", ".path"};
        for (int i = 0; i < nd; i++) {
            units[4 * i] = deny[i];
            char base[256];
            snprintf(base, sizeof(base), "%s", deny[i]);
            char *dot = strrchr(base, '.');
            if (dot && (strcmp(dot, ".service") == 0 ||
                        strcmp(dot, ".socket") == 0 ||
                        strcmp(dot, ".timer") == 0 ||
                        strcmp(dot, ".path") == 0)) *dot = '\0';
            for (int k = 0; k < 3; k++) {
                snprintf(comps[3 * i + k], sizeof(comps[3 * i + k]),
                         "%s%s", base, sfx[k]);
                units[4 * i + 1 + k] = comps[3 * i + k];
            }
        }
        ccs_svc_state_prefetch(units, 4 * nd);
        free(comps);
        free(units);
    }
    if (!deny || nd == 0) {
        findings_add(out, F_WARN, "未配置 deny_services 清单");
        cfg_free_list(deny, nd); cfg_free_list(biz, nb); cfg_free_list(req, nr);
        return 0;
    }
    for (int i = 0; i < nd; i++) {
        if (mint && svc_name_eq(deny[i], "apache2") &&
            !deny_exempt_waived(deny[i])) {
            /* deep14 B：Apache 在 Mint 为必需服务，绝不关停（只加固配置）；
             * deep25 A-P2-3：scenario prohibited 明示时破豁免 */
            findings_add(out, F_PASS, "服务 apache2 在 Mint 豁免禁用（必需服务，存活由 required_services 验证）");
            continue;
        }
        if (biz && svc_list_has_family(biz, nb, deny[i]) &&
            !deny_exempt_waived(deny[i])) {
            findings_add(out, F_WARN, "服务 %s 在业务白名单内豁免禁用（未验证存活）", deny[i]);
            continue;
        }
        if (req && svc_list_has_family(req, nr, deny[i]) &&
            !deny_exempt_waived(deny[i])) {
            findings_add(out, F_PASS, "服务 %s 为场景必需服务豁免禁用（存活由 required_services 验证）", deny[i]);
            continue;
        }
        /* 缓存命中免子进程；未命中回落 eng_service（en/ac
         * 语义：0=是 1=否 <0=未知，与缓存 1/0 互转） */
        int cen0 = ccs_svc_enabled_state_cached(deny[i]);
        int cac0 = ccs_svc_active_state_cached(deny[i]);
        int en = cen0 == 1 || cen0 == 2 || cen0 == 4 ||
                         cen0 == 5 ? 0
                 : cen0 == 0 || cen0 == 3 ? 1
                 : eng_service(ENGSVC_IS_ENABLED, deny[i], NULL);
        int ac = cac0 == 1 ? 0 : cac0 == 0 ? 1
                 : eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
        /* A-P2-2：socket/timer/path 激活同样能拉起服务，逐个查伴随单元 */
        int companion_bad = 0, companion_unknown = 0;
        char comp_name[300] = "";
        {
            char base[256];
            snprintf(base, sizeof(base), "%s", deny[i]);
            char *dot = strrchr(base, '.');
            if (dot && (strcmp(dot, ".service") == 0 || strcmp(dot, ".socket") == 0 ||
                        strcmp(dot, ".timer") == 0 || strcmp(dot, ".path") == 0)) *dot = '\0';
            static const char *const suffixes[] = {".socket", ".timer", ".path", NULL};
            for (int k = 0; suffixes[k]; k++) {
                char unit[300];
                snprintf(unit, sizeof(unit), "%s%s", base, suffixes[k]);
                if (strcmp(unit, deny[i]) == 0) continue;
                int cen_c = ccs_svc_enabled_state_cached(unit);
                int cac_c = ccs_svc_active_state_cached(unit);
                int cen = cen_c == 1 || cen_c == 2 ||
                                  cen_c == 4 || cen_c == 5 ? 0
                          : cen_c == 0 || cen_c == 3 ? 1
                          : eng_service(ENGSVC_IS_ENABLED, unit, NULL);
                int cac = cac_c == 1 ? 0 : cac_c == 0 ? 1
                          : eng_service(ENGSVC_IS_ACTIVE, unit, NULL);
                if (cen == 0 || cac == 0) {
                    companion_bad = 1;
                    snprintf(comp_name, sizeof(comp_name), "%s", unit);
                } else if (cen < 0 || cac < 0) {
                    /* deep36 B-P2：伴随未知不报 PASS */
                    companion_unknown = 1;
                    if (!comp_name[0])
                        snprintf(comp_name, sizeof(comp_name),
                                 "%s", unit);
                }
            }
        }
        const char *ppkg = cp_purge_pkg_for(deny[i]);
        if (ppkg && cp_pkg_installed(ppkg))
            findings_add(out, F_FAIL, "服务 %s 软件包 %s 已安装（cp 画像应 purge+mask，含 socket）", deny[i], ppkg);
        else if (cen0 == 2 && ac != 0)
            /* deep38 B-P2-1：static 不是 enabled，但可被
             * 依赖拉起，未 mask 即 FAIL（fix 排 stop+mask） */
            findings_add(out, F_FAIL, "危险服务 %s 为 static 单元（可被依赖拉起，未 mask）", deny[i]);
        else if (cen0 == 4)
            findings_add(out, F_FAIL, "危险服务 %s 仅 masked-runtime（运行时屏蔽非持久 mask，重启后恢复），须持久 mask", deny[i]);
        else if (cen0 == 5)
            findings_add(out, F_FAIL, "危险服务 %s 为 enabled-runtime（运行时启用，可被激活），须 disable --runtime 并 mask", deny[i]);
        else if (en == 0 || ac == 0)
            findings_add(out, F_FAIL, "危险服务 %s 处于%s状态", deny[i], en == 0 ? "已启用" : "运行中");
        else if (companion_bad)
            findings_add(out, F_FAIL, "危险服务 %s 本体未启用，但伴随单元 %s 已启用/运行（可被激活拉起）",
                         deny[i], comp_name);
        else if (en == 1 && ac == 1 && companion_unknown)
            findings_add(out, F_WARN, "危险服务 %s 本体未启用未运行，但伴随单元 %s 状态无法判定", deny[i], comp_name);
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


/* deep17 P1-2 + deep18 B P2：purge/full-upgrade 连带删除守卫。
 * 保护集 = 关键包 + required_services（规范名、包映射、家族
 * 伴随包）+ required_software。ccs_apt_removals_bad 为纯解析器
 * （Remv/Purg 行逐 token、剥 :arch）：strict_any=1（purge）时
 * allowed 之外连带删任何额外包即坏——旧守卫只拦保护集，purge
 * avahi 连带删 libnss-mdns/systemd-resolved 依赖链之外的包
 * 无人拦，删错包比 mask 残留代价大得多；跳过 purge 只
 * stop/disable/mask，人工确认依赖后再 purge。allowed 含目标
 * 本身与同批 deny/不安全客户端包（本就要 purge 的不算连带）。 */
/* deep20 P1-5 + deep21 P1-3：保护集分两层。
 * hard = 精确关键包清单 + required_services/required_software
 * 声明（删即硬拦）；meta = 已知元包精确形态 mint-meta-* /
 * task-*-desktop / 已知发行版 *-desktop 元包名 /
 * openjdk-<ver>-jre 精确结尾（正常升级中元包被替换删除常见，
 * 删元包本身不删桌面/Java 运行时，旧口径一律硬拦会把整批
 * full-upgrade 拦下、安全更新全丢）。deep21 收窄：旧
 * openjdk- 前缀+含 -jre 把 openjdk-*-jre-headless 真实运行时
 * 降 WARN、旧 *-desktop 通配把 mate-desktop/cinnamon-desktop
 * 类真实库包降 WARN，均改归 hard/非 meta。meta 仅当删除集
 * 同时含 hard 包时随整批硬拦（bad_out 报 hard 包），单独
 * 出现只 WARN 明示（warn_out）。ccs_pkg_protected 保留
 * hard||meta 旧口径供 allowed 构造过滤。 */
static void pkg_bare_name(const char *pkg, char *bare, size_t bare_sz)
{
    snprintf(bare, bare_sz, "%s", pkg ? pkg : "");
    char *colon = strchr(bare, ':');
    if (colon) *colon = '\0';
}
int ccs_pkg_meta_pattern(const char *pkg)
{
    if (!pkg || !*pkg) return 0;
    char bare[256];
    pkg_bare_name(pkg, bare, sizeof(bare));
    size_t bl = strlen(bare);
    if (strncmp(bare, "mint-meta-", 10) == 0) return 1;
    /* 已知桌面元包精确名（deep21 P1-3：不再 *-desktop 通配，
     * mate-desktop/cinnamon-desktop 等真实库包不降 WARN） */
    static const char *const desktop_meta[] = {
        "ubuntu-desktop", "kubuntu-desktop", "xubuntu-desktop",
        "lubuntu-desktop", "edubuntu-desktop", "ubuntu-mate-desktop",
        "ubuntu-budgie-desktop", "ubuntustudio-desktop",
        "ubuntu-unity-desktop", "ubuntu-kylin-desktop", NULL
    };
    for (int i = 0; desktop_meta[i]; i++)
        if (strcmp(bare, desktop_meta[i]) == 0) return 1;
    if (strncmp(bare, "task-", 5) == 0 && bl > 13 &&
        strcmp(bare + bl - 8, "-desktop") == 0) return 1;
    /* openjdk-<ver>-jre 精确结尾才是元包；-jre-headless 是含
     * java 二进制的真实运行时，归 hard（见 protected_hard） */
    if (strncmp(bare, "openjdk-", 8) == 0 && bl > 12 &&
        strcmp(bare + bl - 4, "-jre") == 0) return 1;
    return 0;
}
/* required 声明面（服务名/包映射/家族伴随/required_software）：
 * purge 目标豁免（P2-8）不适用于声明包，声明即硬保护。 */
int ccs_pkg_required_declared(const char *pkg)
{
    if (!pkg || !*pkg) return 0;
    char bare[256];
    pkg_bare_name(pkg, bare, sizeof(bare));
    int nr = 0, nsw = 0, hit = 0;
    char **req = ccs_required_services_list(&nr);
    char **rsw = ccs_required_software_list(&nsw);
    for (int i = 0; i < nr && !hit; i++) {
        if (strcmp(bare, req[i]) == 0) hit = 1;
        else if (strcmp(bare, ccs_svc_pkg_for(req[i])) == 0) hit = 1;
        else {
            char fam[64];
            ccs_svc_family(req[i], fam, sizeof(fam));
            if (fam[0]) {
                static const struct { const char *fam, *pkg; } FP[] = {
                    {"samba", "samba"}, {"samba", "smbd"},
                    {"samba", "winbind"}, {"nfs", "nfs-kernel-server"},
                    {"nfs", "nfs-common"}, {"nfs", "rpcbind"},
                    {"bind", "bind9"}, {"postfix", "postfix"},
                    {"ssh", "openssh-server"}, {"apache", "apache2"},
                    {NULL, NULL}};
                for (int j = 0; FP[j].fam; j++)
                    if (strcmp(fam, FP[j].fam) == 0 &&
                        strcmp(bare, FP[j].pkg) == 0) hit = 1;
            }
        }
    }
    for (int i = 0; i < nsw && !hit; i++)
        if (strcmp(bare, rsw[i]) == 0) hit = 1;
    cfg_free_list(req, nr);
    cfg_free_list(rsw, nsw);
    return hit;
}
int ccs_pkg_protected_hard(const char *pkg)
{
    if (!pkg || !*pkg) return 0;
    char bare[256];
    pkg_bare_name(pkg, bare, sizeof(bare));
    /* deep25 A-P2-3：apache2 baked 硬保护破豁免——scenario
     * 明示 prohibited 且未声明 required 时让位（只放 apache2，
     * sudo/systemd 等系统关键包不因 scenario 声明放行）。 */
    if ((strcmp(bare, "apache2") == 0 ||
         strcmp(bare, "httpd") == 0) &&
        ccs_apache_waived())
        return 0;
    static const char *const crit[] = {
        "postfix", "gdm3", "lightdm", "sddm", "apache2", "nginx",
        "chromium", "chromium-browser", "google-chrome-stable",
        "firefox", "firefox-esr", "openssh-server", "ssh", "vsftpd",
        "cinnamon", "cinnamon-session", "bind9", "mariadb-server",
        /* deep22 P2-10：mate-desktop/cinnamon-desktop 是真实
         * 桌面库包，deep21 收窄后既非 meta 也非 hard、连带
         * 删除无保护无 WARN；入 hard 精确表硬拦。 */
        "mate-desktop", "cinnamon-desktop",
        "mysql-server", "postgresql", "dovecot-core", "dovecot-imapd",
        "smbd", "samba", "nfs-kernel-server", "rpcbind",
        "display-manager", "network-manager", "systemd", "dbus",
        "sudo", "libpam-modules", "libpam-runtime", "passwd",
        /* deep19 A P1-14：桌面/会话/系统基础（full-upgrade
         * 非 strict 连带删桌面元包/会话包不拦截 = 桌面没了、
         * CCS 依赖的会话/Java 运行时被删） */
        "gnome-shell", "gnome-session", "xserver-xorg",
        "xserver-xorg-core", "accountsservice", "polkitd",
        "policykit-1", "udisks2", "libpam-systemd",
        "lightdm-gtk-greeter", "network-manager-gnome",
        /* deep26 B-P1-2：Mint 桌面/更新面（slick-greeter 是
         * Mint 默认 greeter，删之登录界面起不来） */
        "slick-greeter", "liblightdm-gobject-1-0", "mintupdate",
        "timeshift", "nemo", "muffin", "cinnamon-screensaver",
        "lightdm-settings", "openssh-client", "apache2-bin",
        "mint-common", "cinnamon-control-center",
        "xfce4-session", "mate-session-manager", "lxsession",
        "plasma-workspace", "kwin-x11", "mutter", "cinnamon-core",
        "ubuntu-session", "xorg", "xinit", "dbus-x11",
        "default-jre", "default-jdk", "openjdk-17-jre",
        "openjdk-21-jre", "openjdk-11-jre", "openjdk-8-jre",
        /* deep21 P1-3：headless 是真实 Java 运行时，硬拦 */
        "openjdk-17-jre-headless", "openjdk-21-jre-headless",
        "openjdk-11-jre-headless", "openjdk-8-jre-headless",
        "systemd-sysv", "init", "udev", "kmod", "util-linux",
        "coreutils", "bash", "dash", "libc6", "dpkg", "apt",
        "login", "cron", "rsyslog", "systemd-journal-remote",
        /* deep45 B-P1-9 */
        "initramfs-tools", "dracut", "wpasupplicant",
        "systemd-resolved", "libpam0g", "base-files",
        "base-passwd", "e2fsprogs", "mount", "netplan.io",
        "ifupdown", "tzdata", "locales", "console-setup",
        "grub-common", "grub-pc", "grub-efi-amd64",
        "grub-efi-amd64-signed", "shim-signed", "efibootmgr",
        "linux-image-generic", "systemd-timesyncd",
        "libnss-systemd", "libpam-modules-bin", NULL};
    for (int i = 0; crit[i]; i++)
        if (strcmp(bare, crit[i]) == 0) return 1;
    /* deep21 P1-3：任意版本 openjdk-*-jre-headless 均为真实
     * 运行时（不只 crit 精确四版），连带删除硬拦 */
    /* deep45 B-P1-9: kernel image/modules family */
    if (strncmp(bare, "linux-image-", 12) == 0 ||
        strncmp(bare, "linux-modules-", 14) == 0 ||
        strncmp(bare, "linux-modules-extra-", 20) == 0)
        return 1;
    {
        size_t bl = strlen(bare);
        if (strncmp(bare, "openjdk-", 8) == 0 && bl > 21 &&
            strcmp(bare + bl - 13, "-jre-headless") == 0)
            return 1;
    }
    return ccs_pkg_required_declared(bare);
}
int ccs_pkg_protected(const char *pkg)
{
    return ccs_pkg_protected_hard(pkg) || ccs_pkg_meta_pattern(pkg);
}
static int pkg_in_allowed(const char *pkg, const char *const *allowed,
                          int nallowed)
{
    for (int i = 0; i < nallowed; i++) {
        if (!allowed[i]) continue;
        char abare[256];
        pkg_bare_name(allowed[i], abare, sizeof(abare));
        if (strcmp(pkg, abare) == 0) return 1;
    }
    return 0;
}

/* deep24 家族包判定（P1-1 + 真机 wireshark 残留）：purge 目标的
 * 家族成员级联删除是预期动作，不是误伤——旧 strict 口径
 * allowed 只有目标本身，purge wireshark-common 级联删
 * wireshark/wireshark-qt 被判额外删除整包跳过，只 purge 了
 * 元包、-common/-qt 残留。家族 = 子包（target-*）、父包
 * （pkg 是 target 的 '-' 前缀段）、已知根兄弟（avahi/cups/
 * wireshark/squid/transmission/tigervnc 同根）、策展伴随
 * （avahi-daemon 的 avahi-utils/ipp-usb、bluez 的 bluez-cups）。
 * 放行仍受 protected-first 约束：家族成员是 hard/required
 * 声明包时照样硬拦（见 removals 判定第一遍）。 */
int ccs_pkg_family_related(const char *target, const char *pkg)
{
    if (!target || !pkg || !*target || !*pkg) return 0;
    char tb[256], pb[256];
    pkg_bare_name(target, tb, sizeof(tb));
    pkg_bare_name(pkg, pb, sizeof(pb));
    if (strcmp(tb, pb) == 0) return 1;
    size_t tl = strlen(tb), pl = strlen(pb);
    if (pl > tl && strncmp(pb, tb, tl) == 0 && pb[tl] == '-') return 1;
    static const char *const roots[] = {
        "avahi", "cups", "wireshark", "squid", "transmission",
        "tigervnc", "openvpn", "rsync", "bluez", NULL
    };
    /* deep25 A-P2-5：父包方向收窄——pkg 是 target 的 '-' 前缀
     * 父包时只认策展根（wireshark-common->wireshark 等）。
     * 旧任意前缀放行 purge gnome-games 级联删 gnome 元包、
     * steam-installer 级联删 steam，元包级联无人拦。 */
    if (tl > pl && strncmp(tb, pb, pl) == 0 && tb[pl] == '-') {
        for (int i = 0; roots[i]; i++)
            if (strcmp(pb, roots[i]) == 0) return 1;
    }
    for (int i = 0; roots[i]; i++) {
        size_t rl = strlen(roots[i]);
        int t_root = strncmp(tb, roots[i], rl) == 0 &&
                     (tb[rl] == '-' || tb[rl] == '\0');
        int p_root = strncmp(pb, roots[i], rl) == 0 &&
                     (pb[rl] == '-' || pb[rl] == '\0');
        if (t_root && p_root) return 1;
    }
    static const struct { const char *a, *b; } pairs[] = {
        {"avahi-daemon", "avahi-utils"}, {"avahi-daemon", "ipp-usb"},
        {"avahi-utils", "ipp-usb"}, {"bluez", "bluez-cups"},
        {"bluetooth", "bluez"}, {"bluetooth", "bluez-cups"},
        {"ModemManager", "modemmanager"}, {NULL, NULL}
    };
    for (int i = 0; pairs[i].a; i++)
        if ((strcmp(tb, pairs[i].a) == 0 && strcmp(pb, pairs[i].b) == 0) ||
            (strcmp(tb, pairs[i].b) == 0 && strcmp(pb, pairs[i].a) == 0))
            return 1;
    return 0;
}
static int pkg_family_of_any(const char *pkg, const char *const *roots,
                             int nroots)
{
    for (int i = 0; i < nroots; i++)
        if (roots[i] && ccs_pkg_family_related(roots[i], pkg)) return 1;
    return 0;
}
/* deep24 updates DM/boot Inst 解析：Inst pkg [旧版] (新版) =
 * 已装升级；Inst pkg (新版) = 新装。Conf 无对应升级 Inst =
 * 待配置（中断残留），按新装硬拦。 */
/* deep52 B-P1-4: versioned kernel package (suffix
 * starts with a digit; generic meta excluded) */
static int kernel_versioned_pkg(const char *bare)
{
    static const char *const pre[] = {
        "linux-image-unsigned-", "linux-modules-extra-",
        "linux-image-", "linux-modules-", NULL
    };
    for (int i = 0; pre[i]; i++) {
        size_t pl = strlen(pre[i]);
        if (strncmp(bare, pre[i], pl) == 0 &&
            isdigit((unsigned char)bare[pl]))
            return 1;
    }
    return 0;
}
int ccs_apt_dm_boot_upgrades(const char *sim_out, struct strvec *upgrades,
                             char *new_out, size_t new_sz)
{
    if (new_out && new_sz) new_out[0] = '\0';
    if (!sim_out) return 1;
    struct strvec confs = {0};
    int bad = 0;
    char *copy = xstrdup(sim_out);
    for (char *save = NULL, *line = strtok_r(copy, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char verb[16], pkg[256], third[64];
        int ntok = sscanf(line, "%15s %255s %63s", verb, pkg, third);
        if (ntok < 2) continue;
        if (!txn_dm_pkg_forbidden(pkg) && !txn_boot_pkg_forbidden(pkg))
            continue;
        char bare[256];
        pkg_bare_name(pkg, bare, sizeof(bare));
        if (strcmp(verb, "Inst") == 0) {
            if (ntok >= 3 && third[0] == '[') {
                if (upgrades &&
                    !cfg_list_has(upgrades->v, (int)upgrades->n, bare))
                    sv_push_dup(upgrades, bare);
            } else if (kernel_versioned_pkg(bare)) {
                /* deep52 B-P1-4: new versioned kernel Inst
                 * joins the hold list (with the generic
                 * meta) instead of blocking the whole
                 * security batch; Conf-only stays bad */
                if (upgrades) {
                    if (!cfg_list_has(upgrades->v,
                                      (int)upgrades->n, bare))
                        sv_push_dup(upgrades, bare);
                    if (!cfg_list_has(upgrades->v,
                                      (int)upgrades->n,
                                      "linux-image-generic"))
                        sv_push_dup(upgrades,
                                    "linux-image-generic");
                }
            } else {
                bad = 1;
                if (new_out && new_sz && !new_out[0])
                    snprintf(new_out, new_sz, "%s", bare);
            }
        } else if (strcmp(verb, "Conf") == 0) {
            sv_push_dup(&confs, bare);
        }
    }
    free(copy);
    for (size_t i = 0; i < confs.n; i++) {
        int is_upgrade = upgrades &&
            cfg_list_has(upgrades->v, (int)upgrades->n, confs.v[i]);
        if (!is_upgrade) {
            bad = 1;
            if (new_out && new_sz && !new_out[0])
                snprintf(new_out, new_sz, "%s", confs.v[i]);
        }
    }
    sv_free(&confs);
    return bad;
}
static int apt_removals_bad_impl(const char *sim_out,
                            const char *const *allowed, int nallowed,
                            int strict_any, int exempt_allowed_targets,
                            char *bad_out, size_t bad_sz,
                            char *warn_out, size_t warn_sz,
                            const char *const *family_roots, int nfamily,
                            int dm_boot_upgrade_ok)
{
    if (bad_out && bad_sz) bad_out[0] = '\0';
    if (warn_out && warn_sz) warn_out[0] = '\0';
    if (!sim_out) return 1; /* 无模拟输出 fail-closed */
    struct strvec removed = {0};
    char *copy = xstrdup(sim_out);
    for (char *save = NULL, *line = strtok_r(copy, "\n", &save);
         line; line = strtok_r(NULL, "\n", &save)) {
        char verb[16], pkg[256];
        if (sscanf(line, "%15s %255s", verb, pkg) != 2) continue;
        /* deep23：模拟显示将新装/升级 display manager 包即
         * 硬拦整步——新装 DM 经 debconf 切默认 DM 并重启
         * 登录界面（TR2 锁死实测），升级 DM 维护脚本亦可
         * 重启 DM 踢掉会话。Inst 行无论新装（无 [旧版]）或
         * 升级（带 [旧版]）一律拦，人工处理。 */
        /* deep23 收尾残余 3：Conf 行 = 待配置包将跑维护
         * 脚本，DM/引导包 Conf 与 Inst 同拦（只看 Inst 会
         * 漏掉已解包未配置的 gdm3/grub 在本步被配置）。 */
        if ((strcmp(verb, "Inst") == 0 || strcmp(verb, "Conf") == 0) &&
            (txn_dm_pkg_forbidden(pkg) || txn_boot_pkg_forbidden(pkg)) &&
            !(dm_boot_upgrade_ok &&
              /* deep24：已 hold 的 DM/boot 升级 Inst（带 [旧版]）
               * 与其 Conf 不硬拦；新装 Inst（无 [旧版]）仍拦。
               * Conf 单独出现时守卫已先用 ccs_apt_dm_boot_upgrades
               * 区分待配置残留，此处放行 Conf 不绕新装面。 */
              (strcmp(verb, "Conf") == 0 ||
               /* 旧版括号紧跟包名（Inst pkg [old] (new)）；
                * 新装行尾 [amd64] 不算（deep24 回归实测） */
               (line[5 + strlen(pkg)] == ' ' &&
                line[6 + strlen(pkg)] == '[')))) {
            char bare[256];
            pkg_bare_name(pkg, bare, sizeof(bare));
            if (bad_out && bad_sz) snprintf(bad_out, bad_sz, "%s", bare);
            sv_free(&removed);
            free(copy);
            return 1;
        }
        if (strcmp(verb, "Purg") != 0 && strcmp(verb, "Remv") != 0)
            continue;
        /* deep23：删除真实 DM/引导包同样硬拦（删当前 DM/引导器
         * 锁死），不走 allowed/目标豁免。桌面元包单独级联删除
         * 不切 DM，走下方 meta 收窄口径（WARN/strict 判定）。 */
        if (txn_dm_actual_pkg_forbidden(pkg) ||
            txn_boot_pkg_forbidden(pkg)) {
            char bare[256];
            pkg_bare_name(pkg, bare, sizeof(bare));
            if (bad_out && bad_sz) snprintf(bad_out, bad_sz, "%s", bare);
            sv_free(&removed);
            free(copy);
            return 1;
        }
        char bare[256];
        pkg_bare_name(pkg, bare, sizeof(bare));
        sv_push_dup(&removed, bare);
    }
    free(copy);
    int bad = 0;
    /* 第一遍 hard：精确桌面/会话/关键/声明包维持硬拦，
     * allowed 永不放行（deep19 P1-12 protected-first）；
     * 例外 deep20 P2-8：purge 目标本身（exempt_allowed_targets
     * 且在 allowed 内、且非 required 声明）豁免——目标在受
     * 保护清单时旧口径永远 purge 不掉且原因误导。连带集仍全查。 */
    for (size_t i = 0; i < removed.n && !bad; i++) {
        const char *pkg = removed.v[i];
        if (exempt_allowed_targets &&
            pkg_in_allowed(pkg, allowed, nallowed) &&
            !ccs_pkg_required_declared(pkg))
            continue;
        if (ccs_pkg_protected_hard(pkg)) {
            bad = 1;
            if (bad_out && bad_sz) snprintf(bad_out, bad_sz, "%s", pkg);
        }
    }
    /* 第二遍 meta：strict（purge 级联）时连带删元包仍算额外
     * 删除硬拦（目标豁免同上）；非 strict（full-upgrade/
     * install）单独删元包不拦，只 WARN 明示首个元包。 */
    for (size_t i = 0; i < removed.n && !bad; i++) {
        const char *pkg = removed.v[i];
        if (!ccs_pkg_meta_pattern(pkg)) continue;
        if (exempt_allowed_targets &&
            (pkg_in_allowed(pkg, allowed, nallowed) ||
             pkg_family_of_any(pkg, family_roots, nfamily)) &&
            !ccs_pkg_required_declared(pkg) &&
            !ccs_pkg_protected_hard(pkg))
            continue;
        if (strict_any) {
            bad = 1;
            if (bad_out && bad_sz) snprintf(bad_out, bad_sz, "%s", pkg);
        } else if (warn_out && warn_sz) {
            /* deep26 B-P1-2：删除集清单全列，不只首个元包 */
            size_t cur = strlen(warn_out);
            if (cur + strlen(pkg) + 2 < warn_sz)
                snprintf(warn_out + cur, warn_sz - cur, "%s%s",
                         cur ? "," : "", pkg);
        }
    }
    /* 第三遍 strict 额外删除（allowed/家族之外任何包；家族
     * 成员已过第一遍 hard/required 硬拦，此处放行） */
    for (size_t i = 0; i < removed.n && !bad; i++) {
        const char *pkg = removed.v[i];
        if (pkg_in_allowed(pkg, allowed, nallowed)) continue;
        if (pkg_family_of_any(pkg, family_roots, nfamily)) continue;
        if (strict_any) {
            bad = 1;
            if (bad_out && bad_sz) snprintf(bad_out, bad_sz, "%s", pkg);
        }
    }
    sv_free(&removed);
    return bad;
}
int ccs_apt_removals_bad_ex(const char *sim_out,
                            const char *const *allowed, int nallowed,
                            int strict_any, int exempt_allowed_targets,
                            char *bad_out, size_t bad_sz,
                            char *warn_out, size_t warn_sz)
{
    return apt_removals_bad_impl(sim_out, allowed, nallowed, strict_any,
                                 exempt_allowed_targets, bad_out, bad_sz,
                                 warn_out, warn_sz, NULL, 0, 0);
}
int ccs_apt_purge_batch_removals_bad(const char *sim_out,
                                     const char *const *targets,
                                     int ntargets,
                                     char *bad_out, size_t bad_sz)
{
    return apt_removals_bad_impl(sim_out, targets, ntargets, 1, 1,
                                 bad_out, bad_sz, NULL, 0,
                                 targets, ntargets, 0);
}
int ccs_apt_upgrade_removals_bad(const char *sim_out,
                                 char *bad_out, size_t bad_sz,
                                 char *warn_out, size_t warn_sz)
{
    return apt_removals_bad_impl(sim_out, NULL, 0, 0, 0,
                                 bad_out, bad_sz, warn_out, warn_sz,
                                 NULL, 0, 1);
}
/* deep26 B-P1-2/B-P1-5：install（含离线闭包）strict 删除集：
 * allowed=目标，家族成员放行，受保护/额外删除硬拦。 */
/* deep38 B-P2-5：autoremove 守卫保护集口径——删除孤儿包
 * 是其本职，只拦连带删 required/关键/DM/boot（hard +
 * DM/boot Inst/Remv 硬拦），普通删除放行、元包 WARN。
 * 旧口径走 install strict，任何删除都拦，autoremove
 * 永不可执行。 */
int ccs_apt_autoremove_removals_bad(const char *sim_out,
                                    char *bad_out, size_t bad_sz,
                                    char *warn_out, size_t warn_sz)
{
    return apt_removals_bad_impl(sim_out, NULL, 0, 0, 0,
                                 bad_out, bad_sz, warn_out, warn_sz,
                                 NULL, 0, 0);
}
int ccs_apt_install_removals_bad(const char *sim_out,
                                 const char *const *targets, int ntargets,
                                 char *bad_out, size_t bad_sz)
{
    return apt_removals_bad_impl(sim_out, targets, ntargets, 1, 0,
                                 bad_out, bad_sz, NULL, 0,
                                 targets, ntargets, 0);
}
int ccs_apt_removals_bad(const char *sim_out, const char *const *allowed,
                         int nallowed, int strict_any,
                         char *bad_out, size_t bad_sz)
{
    return ccs_apt_removals_bad_ex(sim_out, allowed, nallowed,
                                   strict_any, 0, bad_out, bad_sz,
                                   NULL, 0);
}
int ccs_apt_purge_removals_bad(const char *sim_out, const char *target,
                               char *bad_out, size_t bad_sz)
{
    /* allowed = 目标 + 同批本就要 purge 的 deny 包/不安全
     * 客户端（连带删它们不算误伤）；构造 allowed 时剔除受
     * 保护的同批包（双保险），目标本身经 exempt 豁免
     * protected-first（P2-8，required 声明目标仍硬拦）。 */
    static const char *const clients[] = {
        "nis", "rsh-client", "talk", "telnet", "ldap-utils",
        "ftp", "prelink", "whoopsie", NULL};
    const char *allowed[64];
    int na = 0;
    if (target) allowed[na++] = target;
    for (int i = 0; clients[i] && na < 60; i++)
        if (!ccs_pkg_protected(clients[i])) allowed[na++] = clients[i];
    int nd = 0;
    char **deny = deny_services_list(&nd);
    for (int i = 0; i < nd && na < 63; i++) {
        const char *dp = cp_purge_pkg_for(deny[i]);
        if (dp && !ccs_pkg_protected(dp)) allowed[na++] = dp;
    }
    const char *roots[1] = { target };
    int bad = apt_removals_bad_impl(sim_out, allowed, na, 1, 1,
                                    bad_out, bad_sz, NULL, 0,
                                    target ? roots : NULL,
                                    target ? 1 : 0, 0);
    cfg_free_list(deny, nd);
    return bad;
}
int ccs_apt_purge_cascade_bad(const char *ppkg)
{
    if (!ppkg || ccs_audit_root()) return 0;
    /* P2-6：模拟带锁等待+300 秒（旧 60 秒无锁，apt-daily
     * 占锁即误判模拟失败跳过 purge） */
    const char *sav[] = {"apt-get", "-s", "purge", "-y",
                         "-o", "DPkg::Lock::Timeout=120",
                         "--", ppkg, NULL};
    EngResult sr = eng_shell_argv_long(sav, NULL,
                                       txn_deadline_capped_timeout(300, 30));
    int bad = sr.rc != 0 || sr.truncated || !sr.out;
    if (!bad)
        bad = ccs_apt_purge_removals_bad(sr.out, ppkg, NULL, 0);
    eng_result_free(&sr);
    return bad;
}

/* deep38 B-P2-1/P2-2：deny 单元四态排队——static 排
 * stop+mask（disable 对 static 必失败）；masked+
 * inactive 已收敛跳过（旧口径每轮重复排 disable
 * 必失败）；masked+active 只 stop；enabled/disabled
 * stop+disable+mask；未知态伴随 MANUAL skip，本体
 * active 时 stop+mask+MANUAL、否则 MANUAL skip。
 * 返回实际排队动作数。 */
static int queue_svc_deny_unit(struct txn *t, const char *unit,
                               int is_companion)
{
    int en = ccs_svc_enabled_state(unit);
    int ac = ccs_svc_active_state(unit);
    if (en == 3 && ac == 0) return 0; /* masked+inactive 收敛 */
    if (en < 0) {
        char msg[512];
        snprintf(msg, sizeof(msg),
                 "services_deny：%s%s状态未知，未自动停用，MANUAL 确认",
                 unit, is_companion ? "（伴随单元）" : "");
        ccs_fix_skip_reason_set(msg);
        if (is_companion || ac != 1) return 0;
        int n = 0;
        if (txn_queue_svc_independent(t, ENGSVC_STOP, unit) == 0) n++;
        if (txn_queue_svc_independent(t, ENGSVC_MASK, unit) == 0) n++;
        return n;
    }
    int want = 0, n = 0;
    if (txn_queue_svc_independent(t, ENGSVC_STOP, unit) == 0) n++;
    want++;
    if (en == 0 || en == 1 || en == 5) {
        if (txn_queue_svc_independent(t, ENGSVC_DISABLE, unit) == 0) n++;
        want++;
    }
    if (en == 5) {
        /* deep50 A-P1-2: runtime enablement layer */
        const char *av[] = {"systemctl", "disable",
                            "--runtime", "--", unit, NULL};
        struct txn_step st; memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_CONTINUE;
        if (txn_queue_run_steps(t, &st, 1, 0) == 0) n++;
        want++;
    }
    if (en != 3) {
        if (txn_queue_svc_independent(t, ENGSVC_MASK, unit) == 0) n++;
        want++;
    }
    if (en == 4) {
        /* persistent mask queued above; drop runtime
         * layer so state converges to masked (3) */
        const char *av[] = {"systemctl", "unmask",
                            "--runtime", "--", unit, NULL};
        struct txn_step st; memset(&st, 0, sizeof(st));
        st.argv = av; st.onfail = ONFAIL_CONTINUE;
        if (txn_queue_run_steps(t, &st, 1, 0) == 0) n++;
        want++;
    }
    if (n < want) {
        char msg[512];
        snprintf(msg, sizeof(msg),
                 "服务 %s 停用/禁用/mask 排队被中央防线拒绝（danger/关键服务），未自动变更，MANUAL 确认",
                 unit);
        ccs_fix_skip_reason_set(msg);
    }
    return n;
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
            if (mint && svc_name_eq(deny[i], "apache2") &&
                !deny_exempt_waived(deny[i])) continue;
            if (biz && svc_list_has_family(biz, nb, deny[i]) &&
                !deny_exempt_waived(deny[i])) continue;
            if (req && svc_list_has_family(req, nr, deny[i]) &&
                !deny_exempt_waived(deny[i])) continue;
            const char *ppkg = cp_purge_pkg_for(deny[i]);
            int before_item = txn_action_count(t);
            if (ppkg) {
                /* deep14 B：purge+mask service 与 socket（disable 后
                 * socket 仍监听 5353/631 的真机残留）；逐包容错。 */
                int installed = cp_pkg_installed(ppkg);
                /* deep24 P0-2 + deep25 A-P2-4：伴随单元
                 * socket/timer/path 同口径处置（旧 cp_purge 分支
                 * 只管 .socket，.timer/.path 激活残留永不收敛）。
                 * 无对应单元（bluetooth/ModemManager/squid）不得
                 * 无条件排动作——systemd 报 unit 不存在失败；
                 * 仅 unit 文件存在或确在启用/运行时排；全部
                 * deny SVC 独立提交，单项失败不回滚同批。 */
                {
                    char base[256];
                    snprintf(base, sizeof(base), "%s", deny[i]);
                    char *dot = strrchr(base, '.');
                    if (dot && (strcmp(dot, ".service") == 0 ||
                                strcmp(dot, ".socket") == 0 ||
                                strcmp(dot, ".timer") == 0 ||
                                strcmp(dot, ".path") == 0)) *dot = '\0';
                    static const char *const csfx[] = {
                        ".socket", ".timer", ".path", NULL
                    };
                    for (int k = 0; csfx[k]; k++) {
                        char unit[300];
                        snprintf(unit, sizeof(unit), "%s%s", base, csfx[k]);
                        if (strcmp(unit, deny[i]) == 0) continue;
                        int uexists = ccs_unit_named_file_exists(unit);
                        int uen = ccs_svc_enabled_state(unit);
                        int uac = ccs_svc_active_state(unit);
                        if (uexists || uen == 1 || uen == 2 || uen == 4 ||
                            uen == 5 || uac == 1)
                            queue_svc_deny_unit(t, unit, 1);
                    }
                }
                int en2 = ccs_svc_enabled_state(deny[i]);
                int ac2 = ccs_svc_active_state(deny[i]);
                if (installed || en2 == 1 || en2 == 2 || en2 == 4 ||
                    en2 == 5 || ac2 == 1)
                    queue_svc_deny_unit(t, deny[i], 0);
                if (installed && ccs_apt_purge_cascade_bad(ppkg)) {
                    char msg[512];
                    snprintf(msg, sizeof(msg),
                             "services_deny：purge %s 依赖模拟显示会连带删除 required/关键包或模拟失败/截断，已跳过 purge（仅停用/mask，人工确认依赖后 purge）",
                             ppkg);
                    ccs_fix_skip_reason_set(msg);
                    /* deep27 A-P1-3：已排 stop/disable/mask 必须
                     * 计 queued，否则 fix 返回 2 整项动作被丢弃 */
                    if (txn_action_count(t) > before_item) queued = 1;
                    continue;
                }
                if (installed) {
                    /* deep18 B P1-6：统一 apt helper（≥900 秒+
                     * 锁超时），旧步无 timeout 被 60 秒全局杀 */
                    const char *av[] = {"apt-get", "purge", "-y",
                                        ppkg, NULL};
                    ccs_queue_apt_step(t, av, ONFAIL_CONTINUE, 0, 900);
                }
                if (txn_action_count(t) > before_item) queued = 1;
                continue;
            }
            int en = ccs_svc_enabled_state(deny[i]);
            int ac = ccs_svc_active_state(deny[i]);
            /* 伴随 socket/timer/path 一并停用禁用（A-P2-2） */
            char base[256];
            snprintf(base, sizeof(base), "%s", deny[i]);
            char *dot = strrchr(base, '.');
            if (dot && (strcmp(dot, ".service") == 0 || strcmp(dot, ".socket") == 0 ||
                        strcmp(dot, ".timer") == 0 || strcmp(dot, ".path") == 0)) *dot = '\0';
            static const char *const suffixes[] = {".socket", ".timer", ".path", NULL};
            int any = (en == 1 || en == 2 || en == 4 || en == 5 ||
                   ac == 1);
            for (int k = 0; suffixes[k]; k++) {
                char unit[300];
                snprintf(unit, sizeof(unit), "%s%s", base, suffixes[k]);
                if (strcmp(unit, deny[i]) == 0) continue;
                int cen = ccs_svc_enabled_state(unit);
                int cac = ccs_svc_active_state(unit);
                if (cen == 1 || cen == 2 || cen == 4 || cen == 5 ||
                    cac == 1) {
                    queue_svc_deny_unit(t, unit, 1);
                    any = 1;
                } else if ((cen < 0 || cac < 0) &&
                           ccs_unit_named_file_exists(unit)) {
                    /* deep38 B-P2-1：伴随未知态 MANUAL skip */
                    char msg[512];
                    snprintf(msg, sizeof(msg),
                             "services_deny：伴随单元 %s 状态未知，未自动停用，MANUAL 确认",
                             unit);
                    ccs_fix_skip_reason_set(msg);
                }
            }
            if (!any) {
                /* deep34 B-P2-7：状态未知不静默跳过 */
                if (en < 0 || ac < 0) {
                    char msg[512];
                    snprintf(msg, sizeof(msg),
                             "services_deny：%s 状态未知（enabled=%d active=%d），未自动停用，MANUAL 确认",
                             deny[i], en, ac);
                    ccs_fix_skip_reason_set(msg);
                }
                continue;
            }
            queue_svc_deny_unit(t, deny[i], 0);
            if (txn_action_count(t) > before_item)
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
    /* deep26 A-P0-1：timer/socket/path 启用面一并枚举 */
    /* deep50 A-P1-2: enabled-runtime is enablement too */
    static const char *const states[] = {
        "--state=enabled", "--state=enabled-runtime", NULL
    };
    for (int si = 0; states[si]; si++) {
        const char *argv[] = {"systemctl", "list-unit-files",
                              states[si], "--no-legend",
                              "--no-pager", NULL};
        EngResult r = eng_shell_argv(argv);
        /* deep16 B-P1-8：截断的服务列表不完整，不得判“全部在白名单”。 */
        if (r.rc != 0 || r.truncated) {
            eng_result_free(&r); return -1;
        }
        int n = 0;
        char **lines = split_lines(r.out, &n);
        for (int i = 0; i < n; i++) {
            char name[256];
            if (line_token(lines[i], 0, name,
                           sizeof(name)) == 0) {
                strip_service_suffix(name);
                int dup = 0;
                for (size_t k = 0; k < out->n; k++)
                    if (strcmp(out->v[k], name) == 0) dup = 1;
                if (!dup) sv_push_dup(out, name);
            }
        }
        free_lines(lines, n);
        eng_result_free(&r);
    }
    return 0;
}

static int in_allowlist(char **allow, int na, char **biz, int nb, const char *name)
{
    /* deep17 P1-6：别名归一同口径（allowlist 写 apache 亦保 apache2） */
    for (int i = 0; i < na; i++)
        if (ccs_svc_family_eq(allow[i], name)) return 1;
    for (int i = 0; i < nb; i++)
        if (ccs_svc_family_eq(biz[i], name)) return 1;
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
        if (in_default_allowlist(enabled.v[i])) continue; /* P2-5 并集 */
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
        if (in_default_allowlist(enabled.v[i])) continue; /* P2-5 并集 */
        if (in_allowlist(req, nr, NULL, 0, enabled.v[i])) continue; /* 必需服务永不停用 */
        /* deep34 B-P2-6：已有 unit 后缀原样使用，target 跳过 */
        const char *nm = enabled.v[i];
        size_t nl = strlen(nm);
        if (nl > 7 && strcmp(nm + nl - 7, ".target") == 0) {
            char msg[512];
            snprintf(msg, sizeof(msg),
                     "services_strict：%s 为 target 单元，不自动停用，MANUAL 确认", nm);
            ccs_fix_skip_reason_set(msg);
            continue;
        }
        static const char *const sfx[] = {
            ".service", ".socket", ".timer", ".path", ".mount",
            ".automount", ".swap", ".slice", ".scope", NULL
        };
        int has_sfx = 0;
        for (int k = 0; sfx[k]; k++) {
            size_t sl = strlen(sfx[k]);
            if (nl > sl && strcmp(nm + nl - sl, sfx[k]) == 0)
                has_sfx = 1;
        }
        char *unit = has_sfx ? xstrdup(nm)
                             : str_fmt("%s.service", nm);
        queue_svc_deny_unit(t, unit, 0);
        free(unit);
    }
    cfg_free_list(allow, na);
    cfg_free_list(biz, nb);
    cfg_free_list(req, nr);
    sv_free(&enabled);
    return 0;
}

/* ================= 10. firewall_rules ================= */
static int g_ufw_truncated;
static int ufw_status(char **out_content)
{
    const char *argv[] = {"ufw", "status", "verbose", NULL};
    EngResult r = eng_shell_argv(argv);
    if (r.rc < 0) { eng_result_free(&r); return -1; }
    g_ufw_truncated = r.truncated;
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
    if (g_ufw_truncated)
        findings_add(out, F_WARN, "ufw status 输出已截断，规则判定可能不完整");
    int active = strstr(status, "Status: active") != NULL;
    if (!active) findings_add(out, F_FAIL, "ufw 未启用");
    /* deep14 F CIS 4.1.3-4.1.5（Debian）/4.1.3-4.1.4（Mint）：
     * ufw 默认策略 incoming=deny、outgoing=allow、routed=deny。
     * status verbose 的 Default 行判定；缺失（旧版/未启用输出无
     * Default 行）只 WARN 不 FAIL。fix 在 enable 前排队 default
     * 命令（关键端口已先放行，deny incoming 不封关键服务）。 */
    {
        /* deep19 A P1-11：outgoing 与 fix_firewall「出站不
         * 盲改」统一——allow (outgoing) 为 CIS 目标 PASS，
         * 非 allow 只 WARN 不 FAIL、fix 不改回（出站 deny
         * 可能是场景策略，盲改 allow 等于拆墙）。 */
        static const struct { const char *label, *want; int hard; } defs[] = {
            {"incoming", "deny (incoming)", 1},
            {"outgoing", "allow (outgoing)", 0},
            {"routed", "deny (routed)", 1}, {NULL, NULL, 0}
        };
        const char *dl = strstr(status, "Default:");
        if (!dl)
            findings_add(out, F_WARN, "ufw status 无 Default 行，默认策略无法判定（目标 deny incoming/allow outgoing/deny routed）");
        else
            for (int i = 0; defs[i].label; i++) {
                /* deep31 A-P2-6：routed deny/disabled 均 PASS */
                if (strstr(dl, defs[i].want) ||
                    (strcmp(defs[i].label, "routed") == 0 &&
                     strstr(dl, "disabled (routed)")))
                    findings_add(out, F_PASS, "ufw 默认策略 %s 符合 CIS（%s）",
                                 defs[i].label, defs[i].want);
                else
                    findings_add(out, defs[i].hard ? F_FAIL : F_WARN,
                                 "ufw 默认策略 %s 不符合 CIS（目标 %s%s）",
                                 defs[i].label, defs[i].want,
                                 defs[i].hard ? "" :
                                     "；出站不盲改，人工确认场景策略");
            }
    }
    int nr = 0;
    char **rules = fw_rules_list(&nr);
    if (rules) {
        for (int i = 0; i < nr; i++) {
            int restricted = 0;
            if (ccs_ufw_deny_before_allow(status, rules[i]))
                findings_add(out, F_FAIL,
                             "防火墙规则 %s 前有 DENY/REJECT IN Anywhere，"
                             "ALLOW 按序不生效（fix 将 insert 1 allow）",
                             rules[i]);
            else if (ccs_ufw_rule_present(status, rules[i], &restricted))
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
            if (ccs_ufw_deny_before_allow(status, crit.v[i]))
                findings_add(out, F_FAIL,
                             "关键服务端口 %s 前有 DENY/REJECT IN "
                             "Anywhere，ALLOW 按序不生效（fix 将 "
                             "insert 1 allow）", crit.v[i]);
            else if (ccs_ufw_rule_present(status, crit.v[i], &restricted))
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
    {
        struct strvec unk = {0};
        if (ccs_fw_unknown_required(&unk) > 0)
            for (size_t i = 0; i < unk.n; i++)
                findings_add(out, F_MANUAL,
                    "必需服务 %s 无已知端口映射，防火墙放行无法自动判定；MANUAL：在 [linux.firewall] allow_ports 声明其实际端口（如 allow_ports = 8080/tcp）后复扫",
                    unk.v[i]);
        sv_free(&unk);
    }
    /* deep14 C CP 口径：22 开放本身不判危险——SSH 为场景必需
     * （required_services 含 ssh/sshd）时 PASS 明示；非必需时
     * WARN 人工确认（不 FAIL、不自动关，防锁死）。23/3389 同类
     * 敏感端口开放且非必需 WARN。 */
    {
        static const struct { const char *rule, *svc, *label; } sens[] = {
            {"allow 22/tcp", "ssh", "SSH 22/tcp"},
            {"allow 23/tcp", "telnet", "Telnet 23/tcp"},
            {"allow 3389/tcp", "xrdp", "RDP 3389/tcp"},
            {NULL, NULL, NULL}
        };
        for (int i = 0; sens[i].rule; i++) {
            int restricted = 0;
            if (!ccs_ufw_rule_present(status, sens[i].rule, &restricted))
                continue;
            int required = ccs_required_service_has(sens[i].svc) ||
                (strcmp(sens[i].svc, "ssh") == 0 &&
                 ccs_required_service_has("sshd")) ||
                (strcmp(sens[i].svc, "ssh") == 0 &&
                 ccs_required_service_has("openssh-server"));
            if (required)
                findings_add(out, F_PASS,
                             "%s 已放行且为场景必需服务，不判危险", sens[i].label);
            else
                findings_add(out, F_WARN,
                             "%s 已放行但未声明为必需服务，请人工确认（不自动关闭）",
                             sens[i].label);
        }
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

/* deep19 A P1-11：DENY/REJECT 在 ALLOW 之前时 append allow
 * 无效，须 insert 1 allow（不删用户 DENY 规则）；无 DENY
 * 在先且未放行才普通 ADD。rule 形如 "allow 80/tcp"。 */
static void fw_queue_allow_rule(struct txn *t, const char *status,
                                const char *rule)
{
    if (ccs_ufw_deny_before_allow(status, rule)) {
        char target[64] = "";
        if (sscanf(rule, "%*63s %63s", target) == 1 && target[0]) {
            const char *av[] = {"ufw", "insert", "1", "allow",
                                target, NULL};
            struct txn_step st;
            memset(&st, 0, sizeof(st));
            st.argv = av;
            st.onfail = ONFAIL_CONTINUE;
            txn_queue_run_steps(t, &st, 1, 0);
            return;
        }
    }
    if (!ccs_ufw_rule_present(status, rule, NULL))
        txn_queue_fw(t, ENGFW_ADD, rule);
}
static int fix_firewall_rules(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->fw != FW_UFW) return 2;
    char *status = NULL;
    if (ufw_status(&status) != 0) return 1;
    if (g_ufw_truncated)
        ccs_fix_skip_reason_set("firewall_rules：ufw status 输出已截断，部分规则判定可能不完整");
    /* B-P1-1：先放行关键服务端口 + 配置规则，再启用 UFW。 */
    struct strvec crit = {0};
    fw_critical_rules(&crit);
    for (size_t i = 0; i < crit.n; i++)
        fw_queue_allow_rule(t, status, crit.v[i]);
    sv_free(&crit);
    {
        struct strvec unk = {0};
        if (ccs_fw_unknown_required(&unk) > 0) {
            char msg[512];
            snprintf(msg, sizeof(msg),
                     "firewall_rules MANUAL：必需服务 %s 无已知端口映射，未自动放行其端口（UFW 启用照常），请在 [linux.firewall] allow_ports 声明实际端口",
                     unk.v[0]);
            ccs_fix_skip_reason_set(msg);
        }
        sv_free(&unk);
    }
    int nr = 0;
    char **rules = fw_rules_list(&nr);
    if (rules) {
        for (int i = 0; i < nr; i++)
            fw_queue_allow_rule(t, status, rules[i]);
        cfg_free_list(rules, nr);
    }
    /* E-P1-4：被动段钉回 vsftpd.conf，与防火墙放行段一致。 */
    ccs_vsftpd_pin_pasv(t);
    /* E-P1-8：IPV6=yes 须在 enable 前写入 /etc/default/ufw，否则
     * enable 时 ufw 不管理 ip6tables，改配置不 reload 不生效。 */
    if (eng_exists(RP("/etc/default/ufw")))
        txn_queue_fs_set(t, RP("/etc/default/ufw"), "IPV6", "IPV6=yes");
    /* deep14 F：默认策略收敛（enable 前；已 active 时 default 命令
     * 即时生效不需 reload）。只在 Default 行明确不合规时排队，
     * 幂等：已合规不重复执行。 */
    {
        /* P1-11：outgoing 不盲改（与 fix_firewall 统一），
         * 只收敛 incoming/routed；allow (outgoing) 目标由
         * scan WARN 明示人工确认 */
        static const struct { const char *want, *policy, *dir; } defs[] = {
            {"deny (incoming)", "deny", "incoming"},
            {"deny (routed)", "deny", "routed"}, {NULL, NULL, NULL}
        };
        const char *dl = strstr(status, "Default:");
        if (!dl) {
            /* dy: inactive/no Default line - set defaults
             * before enable, never enable with ACCEPT */
            for (int i = 0; defs[i].want; i++) {
                const char *av[] = {"ufw", "default", defs[i].policy,
                                    defs[i].dir, NULL};
                struct txn_step st;
                memset(&st, 0, sizeof(st));
                st.argv = av;
                st.onfail = ONFAIL_CONTINUE;
                txn_queue_run_steps(t, &st, 1, 0);
            }
        } else
            for (int i = 0; defs[i].want; i++)
                /* deep31 A-P2-6：routed 只在 allow 时改 deny */
                if (!strstr(dl, defs[i].want) &&
                    !(strcmp(defs[i].dir, "routed") == 0 &&
                      !strstr(dl, "allow (routed)"))) {
                    const char *av[] = {"ufw", "default", defs[i].policy,
                                        defs[i].dir, NULL};
                    struct txn_step st;
                    memset(&st, 0, sizeof(st));
                    st.argv = av;
                    st.onfail = ONFAIL_CONTINUE;
                    txn_queue_run_steps(t, &st, 1, 0);
                }
    }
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
#define SSHD_INCLUDE_MAX_DEPTH 16
/* deep17 P2-4：Include 展开不完整标记（深度超限/目标存在但
 * 读不了）。每次 sshd_effective_content/key_source 前清零，
 * 调用方须紧随读取。 */
static int g_sshd_include_incomplete;

/* 把 path 的内容按 Include 展开后追加到 lines/srcs（同一索引配对；
 * srcs[i] 为 lines[i] 的来源文件）。path 须为已 RP 化路径。 */
static void sshd_expand_lines(struct strvec *lines, struct strvec *srcs,
                              const char *path, int depth, struct strvec *seen)
{
    if (depth > SSHD_INCLUDE_MAX_DEPTH) {
        g_sshd_include_incomplete = 1;
        return;
    }
    for (size_t i = 0; i < seen->n; i++)
        if (strcmp(seen->v[i], path) == 0) return;
    sv_push_dup(seen, path);
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) {
        if (depth > 0 && eng_lexists(path)) g_sshd_include_incomplete = 1;
        return;
    }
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
            /* deep17 P2-4：一行多个 Include 模式逐个展开
             *（与防火墙侧 fw_sshd_expand 同口径；旧代码整行
             * 当一个 glob，多模式全漏）。尾注释 # 起忽略。 */
            char *rest = xstrdup(pp);
            char *hash = strstr(rest, " #");
            if (hash) *hash = '\0';
            for (char *save = NULL, *pat = strtok_r(rest, " \t", &save);
                 pat; pat = strtok_r(NULL, " \t", &save)) {
                if (pat[0] == '#') break;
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
                            /* dx: glob leading-dot rule */
                            if (names[k][0] == '.' && base[0] != '.') continue;
                            if (fnmatch(base, names[k], 0) != 0) continue;
                            char *fp = str_fmt("%s/%s", dir, names[k]);
                            sshd_expand_lines(lines, srcs, fp, depth + 1, seen);
                            free(fp);
                        }
                        eng_listdir_free(names, nn);
                    } else if (strchr(base, '*') == NULL &&
                               strchr(base, '?') == NULL &&
                               eng_lexists(full_pat)) {
                        g_sshd_include_incomplete = 1;
                    }
                    free(dir);
                }
                free(full_pat);
            }
            free(rest);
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
    g_sshd_include_incomplete = 0;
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
    g_sshd_include_incomplete = 0;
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


/* ---- deep17 P1-1 Apache Options 行级解析 ----
 * Apache 2.4 禁止同一 Options 行混写带符号与不带符号选项
 *（"Options -Indexes FollowSymLinks" configtest 直接报错，
 * 整项 txn 回滚）。旧 fix 对裸 Indexes 一律加 '-' 正制造此
 * 非法形态。行级规则：带符号行 +Indexes/裸 Indexes -> -Indexes；
 * 无符号行删 Indexes token（删空 -> Options None）；注释行与
 * 非 Options 指令不动。 */
static int apache_tok_eq(const char *tok, size_t len, const char *word)
{
    return strlen(word) == len && strncasecmp(tok, word, len) == 0;
}
/* 返回 1=该行 Options 含启用 Indexes（裸或 +） */
static int apache_options_line_bad(const char *line)
{
    const char *q = line;
    while (*q == ' ' || *q == '\t') q++;
    if (*q == '#') return 0;
    if (strncasecmp(q, "Options", 7) != 0) return 0;
    q += 7;
    if (*q != ' ' && *q != '\t' && *q != '=') return 0;
    while (*q) {
        while (*q == ' ' || *q == '\t' || *q == '=') q++;
        if (!*q || *q == '#') break;
        const char *st = q;
        while (*q && *q != ' ' && *q != '\t' && *q != '#') q++;
        if (apache_tok_eq(st, (size_t)(q - st), "Indexes") ||
            apache_tok_eq(st, (size_t)(q - st), "+Indexes"))
            return 1;
    }
    return 0;
}
static int apache_options_bad(const char *content)
{
    if (!content) return 0;
    const char *q = content;
    while (*q) {
        const char *eol = strchr(q, '\n');
        size_t len = eol ? (size_t)(eol - q) : strlen(q);
        char *line = xstrndup(q, len);
        int bad = apache_options_line_bad(line);
        free(line);
        if (bad) return 1;
        if (!eol) break;
        q = eol + 1;
    }
    return 0;
}
static int apache_options_has_minus_indexes(const char *content)
{
    if (!content) return 0;
    const char *q = content;
    while (*q) {
        const char *eol = strchr(q, '\n');
        size_t len = eol ? (size_t)(eol - q) : strlen(q);
        char *line = xstrndup(q, len);
        const char *t = line;
        while (*t == ' ' || *t == '\t') t++;
        int hit = *t != '#' && strncasecmp(t, "Options", 7) == 0 &&
                  strstr(t, "-Indexes") != NULL;
        free(line);
        if (hit) return 1;
        if (!eol) break;
        q = eol + 1;
    }
    return 0;
}
/* 变换单行；返回 malloc 新行（无换行），*changed 置位 */
static char *apache_fix_options_line(const char *line, int *changed)
{
    const char *q = line;
    while (*q == ' ' || *q == '\t') q++;
    if (*q == '#' || strncasecmp(q, "Options", 7) != 0 ||
        (q[7] != ' ' && q[7] != '\t' && q[7] != '='))
        return xstrdup(line);
    /* 收集 token 与尾注释 */
    struct strvec toks = {0};
    const char *comment = NULL;
    const char *r = q + 7;
    int signed_mode = 0;
    while (*r) {
        while (*r == ' ' || *r == '\t' || *r == '=') r++;
        if (!*r) break;
        if (*r == '#') { comment = r; break; }
        const char *st = r;
        while (*r && *r != ' ' && *r != '\t' && *r != '#') r++;
        char *tok = xstrndup(st, (size_t)(r - st));
        if (tok[0] == '+' || tok[0] == '-') signed_mode = 1;
        sv_push(&toks, tok);
    }
    struct strvec out = {0};
    for (size_t i = 0; i < toks.n; i++) {
        if (strcasecmp(toks.v[i], "Indexes") == 0 ||
            strcasecmp(toks.v[i], "+Indexes") == 0) {
            *changed = 1;
            if (signed_mode) sv_push_dup(&out, "-Indexes");
            /* 无符号行：删 token，不混写 */
            continue;
        }
        sv_push_dup(&out, toks.v[i]);
    }
    sv_free(&toks);
    struct sbuf nb; sb_init(&nb);
    sb_addn(&nb, line, (size_t)(q - line));
    sb_add(&nb, "Options");
    if (out.n == 0) sb_add(&nb, " None");
    for (size_t i = 0; i < out.n; i++) { sb_add(&nb, " "); sb_add(&nb, out.v[i]); }
    if (comment) { sb_add(&nb, " "); sb_add(&nb, comment); }
    sv_free(&out);
    char *res = nb.buf ? nb.buf : xstrdup("");
    return res;
}
static char *apache_fix_options_content(const char *content, int *changed)
{
    *changed = 0;
    struct sbuf nb; sb_init(&nb);
    const char *q = content;
    while (*q) {
        const char *eol = strchr(q, '\n');
        size_t len = eol ? (size_t)(eol - q) : strlen(q);
        char *line = xstrndup(q, len);
        int ch = 0;
        char *nl = apache_fix_options_line(line, &ch);
        if (ch) *changed = 1;
        sb_add(&nb, nl);
        if (eol) sb_add(&nb, "\n");
        free(line); free(nl);
        if (!eol) break;
        q = eol + 1;
    }
    return nb.buf ? nb.buf : xstrdup("");
}
/* 收集生效 Apache 配置：apache2.conf + conf-enabled 下 .conf +
 * sites-enabled 下 .conf + /var/www 下 .htaccess（深度 6、
 * 20000 封顶置 truncated）。orig 路径入 vec。 */
static void apache_htaccess_walk(const char *dir, int depth,
                                 struct strvec *out, int *truncated)
{
    if (depth > 6) { *truncated = 1; return; }
    char **names = NULL; size_t nn = 0;
    char *rd = rp_alloc(dir);
    if (eng_listdir(rd, &names, &nn) != 0) { free(rd); return; }
    free(rd);
    for (size_t i = 0; i < nn; i++) {
        if (out->n >= 20000) { *truncated = 1; break; }
        if (strcmp(names[i], ".") == 0 || strcmp(names[i], "..") == 0)
            continue;
        char *orig = str_fmt("%s/%s", dir, names[i]);
        char *rp = rp_alloc(orig);
        struct stat st;
        if (lstat(rp, &st) == 0 && !S_ISLNK(st.st_mode)) {
            if (S_ISDIR(st.st_mode))
                apache_htaccess_walk(orig, depth + 1, out, truncated);
            else if (strcmp(names[i], ".htaccess") == 0)
                sv_push_dup(out, orig);
        }
        free(rp); free(orig);
    }
    eng_listdir_free(names, nn);
}
static void apache_collect_files(struct strvec *out, int *truncated)
{
    *truncated = 0;
    if (eng_exists(RP("/etc/apache2/apache2.conf")))
        sv_push_dup(out, "/etc/apache2/apache2.conf");
    static const char *const dirs[] = {
        "/etc/apache2/conf-enabled", "/etc/apache2/sites-enabled", NULL};
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        char *rd = rp_alloc(dirs[d]);
        if (eng_listdir(rd, &names, &nn) != 0) { free(rd); continue; }
        free(rd);
        /* eng_listdir 已排序 */
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(names[i], ".conf")) continue;
            char *orig = str_fmt("%s/%s", dirs[d], names[i]);
            sv_push(out, orig);
        }
        eng_listdir_free(names, nn);
    }
    if (eng_is_directory(RP("/var/www")))
        apache_htaccess_walk("/var/www", 0, out, truncated);
}

/* deep18 B P2 Apache 生效判定：conf-enabled/security.conf 是
 * 普通文件（非指向 conf-available 的链接）时它才是生效文件，
 * 旧 scan/fix 只读/只写 conf-available/security.conf 假收敛；
 * 后加载的 conf-enabled/zzz.conf、sites-enabled 文件覆盖
 * security.conf 的 ServerTokens 等键，旧判定亦漏。生效值 =
 * apache2.conf + conf-enabled 下 .conf（字典序）+ sites-enabled 下
 * *.conf（字典序）逐文件合并、文件内末值胜、后文件覆盖先文件，
 * 并记录末次设定文件供 fix 原地改（改 conf-available 对普通
 * 文件/后加载覆盖均无效）。 */
static char *kv_find_ci_last(const char *content, const char *key)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *result = NULL;
    size_t kl = strlen(key);
    int vhost_depth = 0;
    for (int i = 0; i < n; i++) {
        const char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        /* deep29 A-P2-9：ServerTokens 只许 server context，
         * VirtualHost 内的行不计生效值（fix 注释之并写
         * security.conf，旧口径原地改 vhost 行致 configtest
         * 失败整项回滚） */
        if (strncasecmp(q, "<VirtualHost", 12) == 0) { vhost_depth++; continue; }
        if (strncasecmp(q, "</VirtualHost", 13) == 0) {
            if (vhost_depth > 0) vhost_depth--;
            continue;
        }
        if (vhost_depth > 0 && strcasecmp(key, "ServerTokens") == 0)
            continue;
        if (*q == '#' || *q == '\0' || *q == '<') continue;
        if (strncmp(q, key, kl) != 0) continue;
        const char *v = q + kl;
        if (*v != ' ' && *v != '\t' && *v != '=') continue;
        while (*v == ' ' || *v == '\t' || *v == '=') v++;
        const char *ve = v;
        while (*ve && *ve != ' ' && *ve != '\t' && *ve != '#') ve++;
        free(result);
        result = xstrndup(v, (size_t)(ve - v));
        /* 值后注释/多余 token 只取首 token */
        char *sp = result;
        while (*sp && *sp != ' ' && *sp != '\t') sp++;
        *sp = '\0';
    }
    free_lines(lines, n);
    return result;
}
static void apache_conf_files(struct strvec *out)
{
    if (eng_exists(RP("/etc/apache2/apache2.conf")))
        sv_push_dup(out, "/etc/apache2/apache2.conf");
    static const char *const dirs[] = {
        "/etc/apache2/conf-enabled", "/etc/apache2/sites-enabled", NULL};
    for (int d = 0; dirs[d]; d++) {
        char **names = NULL; size_t nn = 0;
        char *rd = rp_alloc(dirs[d]);
        if (eng_listdir(rd, &names, &nn) != 0) { free(rd); continue; }
        free(rd);
        for (size_t i = 0; i < nn; i++)
            if (ends_with(names[i], ".conf"))
                sv_push(out, str_fmt("%s/%s", dirs[d], names[i]));
        eng_listdir_free(names, nn);
    }
}
/* ea: Apache Include-order expansion - directives after
 * an Include in the main file win over included files. */
static void apache_kv_walk(const char *orig, const char *key,
                           char **result, char **src_out, int depth)
{
    if (depth > 5) return;
    char *rp = rp_alloc(orig);
    char *content = NULL;
    if (eng_read(rp, &content, NULL) != 0 || !content) {
        free(rp); free(content);
        return;
    }
    free(rp);
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf seg;
    sb_init(&seg);
    for (int i = 0; i <= n; i++) {
        const char *q = i < n ? lines[i] : NULL;
        const char *inc = NULL;
        if (q) {
            while (*q == ' ' || *q == '\t') q++;
            if (strncasecmp(q, "IncludeOptional", 15) == 0 &&
                (q[15] == ' ' || q[15] == '\t'))
                inc = q + 15;
            else if (strncasecmp(q, "Include", 7) == 0 &&
                     (q[7] == ' ' || q[7] == '\t'))
                inc = q + 7;
        }
        if (i == n || inc) {
            if (seg.buf) {
                char *v = kv_find_ci_last(seg.buf, key);
                if (v) {
                    free(*result);
                    *result = v;
                    if (src_out) {
                        free(*src_out);
                        *src_out = xstrdup(orig);
                    }
                }
            }
            sb_free(&seg);
            sb_init(&seg);
            if (i == n) break;
            while (*inc == ' ' || *inc == '\t') inc++;
            char pat[PATH_MAX];
            size_t pl = 0;
            while (inc[pl] && inc[pl] != ' ' && inc[pl] != '\t' &&
                   inc[pl] != '#' && pl < sizeof(pat) - 1) {
                pat[pl] = inc[pl];
                pl++;
            }
            pat[pl] = '\0';
            if (!pat[0]) continue;
            char full[PATH_MAX];
            if (pat[0] == '/')
                snprintf(full, sizeof(full), "%s", pat);
            else
                snprintf(full, sizeof(full), "/etc/apache2/%.4000s", pat);
            char *slash = strrchr(full, '/');
            if (!slash) continue;
            *slash = '\0';
            const char *base_pat = slash + 1;
            char **names = NULL; size_t nn = 0;
            char *rd = rp_alloc(full);
            if (eng_listdir(rd, &names, &nn) == 0) {
                for (size_t k = 0; k < nn; k++) {
                    if (names[k][0] == '.' && base_pat[0] != '.')
                        continue;
                    if (fnmatch(base_pat, names[k], 0) != 0) continue;
                    char *fp = str_fmt("%s/%s", full, names[k]);
                    apache_kv_walk(fp, key, result, src_out, depth + 1);
                    free(fp);
                }
                eng_listdir_free(names, nn);
            }
            free(rd);
            continue;
        }
        sb_add(&seg, lines[i]);
        sb_add(&seg, "\n");
    }
    sb_free(&seg);
    free_lines(lines, n);
    free(content);
}
/* 返回生效值（malloc，可 NULL）；src_out 填末次设定文件 orig 路径 */
static char *apache_effective_kv(const char *key, char **src_out)
{
    if (src_out) *src_out = NULL;
    char *result = NULL;
    if (eng_exists(RP("/etc/apache2/apache2.conf"))) {
        apache_kv_walk("/etc/apache2/apache2.conf", key,
                       &result, src_out, 0);
        /* no Include in main (fixture/minimal): fall back
         * to conf-enabled/sites-enabled after main */
        char *mc = NULL;
        int has_include = 0;
        if (eng_read(RP("/etc/apache2/apache2.conf"), &mc, NULL) == 0 && mc) {
            has_include = strcasestr(mc, "Include") != NULL;
            free(mc);
        }
        if (!has_include) {
            struct strvec files = {0};
            apache_conf_files(&files);
            for (size_t i = 0; i < files.n; i++) {
                if (strcmp(files.v[i], "/etc/apache2/apache2.conf") == 0)
                    continue;
                apache_kv_walk(files.v[i], key, &result, src_out, 0);
            }
            sv_free(&files);
        }
    } else {
        struct strvec files = {0};
        apache_conf_files(&files);
        for (size_t i = 0; i < files.n; i++)
            apache_kv_walk(files.v[i], key, &result, src_out, 0);
        sv_free(&files);
    }
    return result;
}
/* security 键默认落点：conf-enabled/security.conf 已存在（普通
 * 文件或链接）即写其解析目标；不存在才写 conf-available 并建链。 */
static char *apache_security_target(void)
{
    char *enabled = rp_alloc("/etc/apache2/conf-enabled/security.conf");
    struct stat st;
    if (lstat(enabled, &st) == 0) {
        char realbuf[PATH_MAX];
        if (S_ISLNK(st.st_mode) &&
            eng_realpath(enabled, realbuf, sizeof(realbuf)) == 0) {
            free(enabled);
            return xstrdup(realbuf);
        }
        return enabled; /* 普通文件：它本身生效 */
    }
    free(enabled);
    return rp_alloc("/etc/apache2/conf-available/security.conf");
}

static int scan_svc_config(struct findings *out)
{
    int any = 0;
    char *sshd = NULL;
    char sshd_path_buf[PATH_MAX];
    snprintf(sshd_path_buf, sizeof(sshd_path_buf), "%s", RP("/etc/ssh/sshd_config"));
    const char *sshd_path = sshd_path_buf; /* deep34 B-P2-12 存储型路径不持 RP 轮换缓冲 */
    if (eng_read(sshd_path, &sshd, NULL) == 0) {
        any = 1;
        /* Include 展开后的生效内容（审查 P1：旧代码只读主文件，drop-in
         * 里的值被无视，判定与 sshd 实际生效值不一致）。 */
        char *merged = sshd_effective_content(sshd_path);
        int sshd_incomplete = g_sshd_include_incomplete;
        free(sshd);
        sshd = merged;
        if (sshd_incomplete)
            findings_add(out, F_WARN,
                         "sshd Include 展开不完整（深度超限或目标不可读），生效值判定可能不完整");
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
            long x = 0;
            int valid = parse_long_strict(v, &x);
            char *ma_src = sshd_key_source_file(sshd_path, "MaxAuthTries");
            if (!valid || x < 1)
                findings_add(out, scoped ? F_WARN : F_FAIL, "sshd MaxAuthTries=%s 为非法值（须 1..%ld 整数，生效于 %s）", v, tma, ma_src);
            else if (x > tma) findings_add(out, scoped ? F_WARN : F_FAIL, "sshd MaxAuthTries=%ld（目标 ≤%ld，生效于 %s）", x, tma, ma_src);
            else findings_add(out, F_PASS, "sshd MaxAuthTries=%ld 符合目标 ≤%ld", x, tma);
            free(ma_src);
            free(v);
        }
        free(sshd);
    }
    /* deep25 A-P2-3：scenario prohibited apache2 破豁免时
     * apache_harden 让位（deny/prohibited 面判定处置，
     * 此处不再加固一个明示要删的服务） */
    if (eng_is_directory(RP("/etc/apache2")) &&
        !ccs_apache_waived()) {
        /* deep51 B-P2-9/deep52 B-P2-1: shared predicate */
        any = 1;
        char *sec = NULL;
        char secpath_buf[PATH_MAX];
    snprintf(secpath_buf, sizeof(secpath_buf), "%s", RP("/etc/apache2/conf-available/security.conf"));
    const char *secpath = secpath_buf; /* deep34 B-P2-12 存储型路径不持 RP 轮换缓冲 */
        if (eng_read(secpath, &sec, NULL) != 0) sec = NULL;
        /* deep50 A-P2-4: required apache hardens even
         * without EV (scenario declaration drives) */
        int ah = ev_bool("svc_config", "apache_harden") ||
                 ccs_scenario_required_has("apache2") ||
                 ccs_scenario_required_has("httpd");
        struct { const char *key, *want; } akeys[] = {
            {"ServerTokens", "Prod"}, {"ServerSignature", "Off"}, {"TraceEnable", "Off"}, {NULL, NULL}
        };
        for (int i = 0; akeys[i].key; i++) {
            /* deep18 B P2：生效合并值（conf-enabled 普通文件/
             * 后加载覆盖），不再只看 conf-available */
            char *srcf = NULL;
            char *v = apache_effective_kv(akeys[i].key, &srcf);
            /* conf-enabled/security.conf 已存在（普通文件/链接）
             * 时 conf-available 的值不生效，不得回落假 PASS；
             * 未启用时回落读 available 并由下方未启用 FAIL 兜底 */
            if (!v && sec &&
                !eng_exists(RP("/etc/apache2/conf-enabled/security.conf")))
                v = kv_find_ci(sec, akeys[i].key);
            if (!v) findings_add(out, ah ? F_FAIL : F_WARN, "apache %s 未设置（目标 %s）", akeys[i].key, akeys[i].want);
            else if (strcasecmp(v, akeys[i].want) == 0)
                findings_add(out, F_PASS, "apache %s=%s 符合目标", akeys[i].key, v);
            else findings_add(out, (!ah && (ev_is("svc_config", "scope", "permitrootlogin-only") ||
                                    ev_is("svc_config", "scope", "warn-only"))) ? F_WARN : F_FAIL,
                              "apache %s=%s（目标 %s，生效于 %s）", akeys[i].key, v, akeys[i].want,
                              srcf ? srcf : "/etc/apache2/conf-available/security.conf");
            free(srcf);
            free(v);
        }
        free(sec);
        /* deep17 P1-1：Indexes 查全部生效配置（apache2.conf +
         * conf-enabled + sites-enabled + .htaccess），行级解析
         * 不误报注释；security.conf 未启用（conf-enabled 无
         * 链接）时 conf-available 的值不生效，不得假收敛。 */
        {
            struct strvec files = {0};
            int trunc = 0;
            apache_collect_files(&files, &trunc);
            int idx_bad = 0;
            for (size_t i = 0; i < files.n; i++) {
                char *ac = NULL;
                char *rp = rp_alloc(files.v[i]);
                if (eng_read(rp, &ac, NULL) == 0 && ac &&
                    apache_options_bad(ac)) {
                    findings_add(out, ah ? F_FAIL : F_WARN,
                                 "apache %s Options 含 Indexes（目录列表，目标去除/-Indexes）",
                                 files.v[i]);
                    idx_bad = 1;
                }
                free(ac); free(rp);
            }
            sv_free(&files);
            if (trunc)
                findings_add(out, F_WARN,
                             "apache .htaccess 扫描已截断（深度/条目上限），Indexes 判定可能不完整");
            else if (!idx_bad && ah)
                findings_add(out, F_PASS, "apache Options 无 Indexes 目录列表（全部生效配置）");
            if (!eng_exists(RP("/etc/apache2/conf-enabled/security.conf")))
                findings_add(out, ah ? F_FAIL : F_WARN,
                             "apache security.conf 未启用（conf-enabled/security.conf 缺失，conf-available 的值不生效）");
        }
    }
    if (!any) findings_add(out, F_UNSUPPORTED, "未发现 sshd_config 或 apache2 配置，无可加固对象");
    return 0;
}

/* deep19 A P1-5：把 FS_SET 意图应用进整文件新内容（替换首个
 * 数据行首 token==key 的行，无则追加），与 txn FS_SET 语义
 * 一致。Apache 同文件先 FS_SET 后 FS_WRITE 整写覆盖的合并用。 */
static char *apply_set_line(const char *content, const char *key,
                            const char *line)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb; sb_init(&sb);
    int done = 0;
    size_t kl = strlen(key);
    int vhost_depth = 0;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, "<VirtualHost", 12) == 0) vhost_depth++;
        if (strncasecmp(p, "</VirtualHost", 13) == 0 && vhost_depth > 0)
            vhost_depth--;
        if (!done && *p && *p != '#' &&
            !(vhost_depth > 0 && strcasecmp(key, "ServerTokens") == 0) &&
            strncasecmp(p, key, kl) == 0 &&
            (p[kl] == ' ' || p[kl] == '\t' || p[kl] == '=')) {
            sb_add(&sb, line); sb_add(&sb, "\n");
            done = 1;
            continue;
        }
        sb_add(&sb, lines[i]); sb_add(&sb, "\n");
    }
    if (!done) { sb_add(&sb, line); sb_add(&sb, "\n"); }
    free_lines(lines, n);
    return sb.buf ? sb.buf : xstrdup("");
}
/* deep31 A-P2-12：排队前预检——当前配置已坏（sshd -t /
 * apachectl configtest 失败）时跳过该面 MANUAL，另一面照常
 * 修（旧口径两面同事务 validate ABORT 整项回滚连累）。
 * 沙箱/工具缺失跳过预检。返回 1=当前配置已坏。 */
static int svc_config_precheck_bad(const char *const *av)
{
    const char *root = ccs_audit_root();
    if (root && *root) return 0;
    if (!eng_is_executable_file(av[0])) return 0;
    EngResult r = eng_shell_argv((const char **)av);
    int bad = r.rc != 0;
    eng_result_free(&r);
    return bad;
}
static int fix_svc_config(struct txn *t)
{
    /* A-S-3：只写与目标不符的键；无文件变更不 validate/reload
     * 关键服务（WARN-only 不触发服务动作）。 */
    int queued = 0;
    char sshd_path_buf[PATH_MAX];
    snprintf(sshd_path_buf, sizeof(sshd_path_buf), "%s", RP("/etc/ssh/sshd_config"));
    const char *sshd_path = sshd_path_buf; /* deep34 B-P2-12 存储型路径不持 RP 轮换缓冲 */
    int scope_only = ev_is("svc_config", "scope", "permitrootlogin-only");
    int scope_warn = ev_is("svc_config", "scope", "warn-only");
    int sshd_precheck_bad = 0;
    {
        static const char *const sshd_t[] = {"/usr/sbin/sshd", "-t", NULL};
        sshd_precheck_bad = svc_config_precheck_bad(sshd_t);
        if (sshd_precheck_bad) {
            ccs_fix_skip_reason_set(
                "svc_config MANUAL：sshd 当前配置 sshd -t 已失败，"
                "跳过 sshd 面（不连累 apache 面），请人工修复 sshd 配置后重跑");
            queued = 1;
        }
    }
    if (eng_is_regular_file(sshd_path) && !scope_warn && !sshd_precheck_bad) {
        char *merged = sshd_effective_content(sshd_path);
        if (g_sshd_include_incomplete)
            ccs_fix_skip_reason_set("svc_config：sshd Include 展开不完整，深层 drop-in 的值可能未处理");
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
            long x = -1;
            int ok = v && parse_long_strict(v, &x) &&
                     x >= 1 && x <= tma;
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
            /* 沙箱下不排宿主 sshd -t validate：验的是宿主配置而非
             * 假根文件，宿主配置/属主/privsep 目录因素失败会
             * ONFAIL_ABORT 回滚假根修复（同 apache 分支门控）。 */
            if (!ccs_audit_root() &&
                eng_is_executable_file("/usr/sbin/sshd")) {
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
    int apache_harden = (ev_bool("svc_config", "apache_harden") ||
                         ccs_scenario_required_has("apache2") ||
                         ccs_scenario_required_has("httpd")) &&
        !ccs_apache_waived();
    /* deep14 B：apache_harden EV（cp-mint）越过 scope=warn-only 只加固
     * Apache 配置、绝不关停；cp 画像无此 EV（cp-debian）不碰 Apache。 */
    int apache_precheck_bad = 0;
    {
        const char *ctl = eng_is_executable_file("/usr/sbin/apachectl") ?
                          "/usr/sbin/apachectl" :
                          eng_is_executable_file("/usr/sbin/apache2ctl") ?
                          "/usr/sbin/apache2ctl" : NULL;
        if (ctl) {
            const char *av[] = {ctl, "configtest", NULL};
            apache_precheck_bad = svc_config_precheck_bad(av);
        }
        if (apache_precheck_bad) {
            ccs_fix_skip_reason_set(
                "svc_config MANUAL：apache 当前配置 configtest 已失败，"
                "跳过 apache 面（不连累 sshd 面），请人工修复 apache 配置后重跑");
            queued = 1;
        }
    }
    if (eng_is_directory(RP("/etc/apache2")) &&
        (apache_harden || (!scope_only && !scope_warn)) &&
        !(ccs_cp_destructive() && !apache_harden) &&
        !apache_precheck_bad) {
        char secpath_buf[PATH_MAX];
    snprintf(secpath_buf, sizeof(secpath_buf), "%s", RP("/etc/apache2/conf-available/security.conf"));
    const char *secpath = secpath_buf; /* deep34 B-P2-12 存储型路径不持 RP 轮换缓冲 */
        char *sec = NULL;
        int have_sec = eng_read(secpath, &sec, NULL) == 0;
        struct { const char *key; const char *want; } akeys[] = {
            {"ServerTokens", "Prod"}, {"ServerSignature", "Off"},
            {"TraceEnable", "Off"}, {NULL, NULL}
        };
        int apache_queued = 0;
        char *sec_target = apache_security_target();
        /* deep29 A-P2-9：VirtualHost 内 ServerTokens 行注释掉
         * （server-context 键写进 vhost 使 configtest 失败），
         * 好值落 security.conf（下方 pend 逻辑） */
        {
            struct strvec vfiles = {0};
            apache_conf_files(&vfiles);
            for (size_t i = 0; i < vfiles.n; i++) {
                char *ac = NULL;
                char *rp = rp_alloc(vfiles.v[i]);
                if (eng_read(rp, &ac, NULL) == 0 && ac) {
                    int ln = 0, depth = 0, bad = 0;
                    char **ls = split_lines(ac, &ln);
                    for (int j = 0; j < ln; j++) {
                        const char *q = ls[j];
                        while (*q == ' ' || *q == '\t') q++;
                        if (strncasecmp(q, "<VirtualHost", 12) == 0) depth++;
                        else if (strncasecmp(q, "</VirtualHost", 13) == 0 && depth > 0) depth--;
                        else if (depth > 0 &&
                                 strncasecmp(q, "ServerTokens", 12) == 0 &&
                                 (q[12] == ' ' || q[12] == '\t'))
                            bad = 1;
                    }
                    free_lines(ls, ln);
                    if (bad) {
                        /* 整文件变换：只注释 vhost 内 ServerTokens 行 */
                        int ln2 = 0, d2 = 0;
                        char **ls2 = split_lines(ac, &ln2);
                        struct sbuf nb; sb_init(&nb);
                        for (int j = 0; j < ln2; j++) {
                            const char *q = ls2[j];
                            while (*q == ' ' || *q == '\t') q++;
                            if (strncasecmp(q, "<VirtualHost", 12) == 0) d2++;
                            else if (strncasecmp(q, "</VirtualHost", 13) == 0 && d2 > 0) d2--;
                            else if (d2 > 0 &&
                                     strncasecmp(q, "ServerTokens", 12) == 0 &&
                                     (q[12] == ' ' || q[12] == '\t'))
                                sb_add(&nb, "#");
                            sb_add(&nb, ls2[j]);
                            sb_add(&nb, "\n");
                        }
                        free_lines(ls2, ln2);
                        struct stat vst;
                        char realbuf[PATH_MAX];
                        const char *target = rp;
                        if (lstat(rp, &vst) == 0 && S_ISLNK(vst.st_mode) &&
                            eng_realpath(rp, realbuf, sizeof(realbuf)) == 0)
                            target = realbuf;
                        txn_queue_fs_write_nofollow(t, target,
                                                    nb.buf ? nb.buf : "");
                        sb_free(&nb);
                        apache_queued = 1;
                        ccs_fix_skip_reason_set(
                            "svc_config：VirtualHost 内 ServerTokens 已注释"
                            "（server-context 键），好值写入 security.conf");
                    }
                }
                free(ac); free(rp);
            }
            sv_free(&vfiles);
        }
        /* P1-5：akeys 先收集意图，Options 整写同文件时合并
         * 进新内容，未被整写覆盖的意图最后照常 FS_SET */
        struct { char *target, *key, *line; int consumed; } pend[3];
        int npend = 0;
        memset(pend, 0, sizeof(pend));
        for (int i = 0; akeys[i].key; i++) {
            /* deep18 B P2：按生效合并判定，改末次设定文件
             * （后加载覆盖文件/普通 conf-enabled 文件），
             * 无设定时落 security 生效落点 */
            char *srcf = NULL;
            char *v = apache_effective_kv(akeys[i].key, &srcf);
            int enabled_exists =
                eng_exists(RP("/etc/apache2/conf-enabled/security.conf"));
            if (!v && have_sec && !enabled_exists)
                v = kv_find_ci(sec, akeys[i].key);
            int ok = v && strcasecmp(v, akeys[i].want) == 0 &&
                     enabled_exists;
            free(v);
            if (ok) { free(srcf); continue; }
            char *line = str_fmt("%s %s", akeys[i].key, akeys[i].want);
            if (srcf) {
                char *rp = rp_alloc(srcf);
                struct stat st2;
                char realbuf[PATH_MAX];
                const char *target = rp;
                if (lstat(rp, &st2) == 0 && S_ISLNK(st2.st_mode) &&
                    eng_realpath(rp, realbuf, sizeof(realbuf)) == 0)
                    target = realbuf;
                pend[npend].target = xstrdup(target);
                free(rp);
            } else {
                pend[npend].target = xstrdup(sec_target);
            }
            pend[npend].key = xstrdup(akeys[i].key);
            pend[npend].line = line;
            npend++;
            free(srcf);
            apache_queued = 1;
        }
        int have_minus_indexes = 0;
        {
            struct strvec cfiles = {0};
            apache_conf_files(&cfiles);
            for (size_t i = 0; i < cfiles.n && !have_minus_indexes; i++) {
                char *ac = NULL;
                char *rp = rp_alloc(cfiles.v[i]);
                if (eng_read(rp, &ac, NULL) == 0 && ac &&
                    apache_options_has_minus_indexes(ac))
                    have_minus_indexes = 1;
                free(ac); free(rp);
            }
            sv_free(&cfiles);
            if (!have_minus_indexes && sec &&
                !eng_exists(RP("/etc/apache2/conf-enabled/security.conf")))
                have_minus_indexes = apache_options_has_minus_indexes(sec);
        }
        free(sec);
        /* deep17 P1-1：Indexes 收紧覆盖全部生效配置 + conf-available/
         * security.conf 本体；行级变换不混写 +/-。sites-enabled 等
         * 链接文件写解析后的真实目标（nofollow 写链接本身会失败）。 */
        {
            struct strvec files = {0};
            int trunc = 0;
            apache_collect_files(&files, &trunc);
            sv_push_dup(&files, "/etc/apache2/conf-available/security.conf");
            for (size_t i = 0; i < files.n; i++) {
                char *ac = NULL;
                char *rp = rp_alloc(files.v[i]);
                if (eng_read(rp, &ac, NULL) != 0 || !ac) {
                    free(ac); free(rp); continue;
                }
                int changed = 0;
                char *nc = apache_fix_options_content(ac, &changed);
                if (changed) {
                    struct stat st;
                    char realbuf[PATH_MAX];
                    const char *target = rp;
                    if (lstat(rp, &st) == 0 && S_ISLNK(st.st_mode) &&
                        eng_realpath(rp, realbuf, sizeof(realbuf)) == 0)
                        target = realbuf;
                    /* P1-5：同文件 akeys 意图合并进整写内容，
                     * 不再被基于原文的 FS_WRITE 覆盖撤销 */
                    for (int pi = 0; pi < npend; pi++) {
                        if (pend[pi].consumed) continue;
                        if (strcmp(pend[pi].target, target) != 0 &&
                            strcmp(pend[pi].target, rp) != 0) continue;
                        char *merged = apply_set_line(nc, pend[pi].key,
                                                      pend[pi].line);
                        free(nc);
                        nc = merged;
                        pend[pi].consumed = 1;
                    }
                    /* deep29 A-P2-9 同文件冲突：Options 整写基于
                     * 原文，会覆盖先排的 vhost ServerTokens 注释
                     * 写；整写内容再跑一遍 vhost 注释变换合并 */
                    {
                        int ln3 = 0, d3 = 0;
                        char **ls3 = split_lines(nc, &ln3);
                        struct sbuf nb3; sb_init(&nb3);
                        for (int j = 0; j < ln3; j++) {
                            const char *q = ls3[j];
                            while (*q == ' ' || *q == '\t') q++;
                            if (strncasecmp(q, "<VirtualHost", 12) == 0) d3++;
                            else if (strncasecmp(q, "</VirtualHost", 13) == 0 && d3 > 0) d3--;
                            else if (d3 > 0 &&
                                     strncasecmp(q, "ServerTokens", 12) == 0 &&
                                     (q[12] == ' ' || q[12] == '\t'))
                                sb_add(&nb3, "#");
                            sb_add(&nb3, ls3[j]);
                            sb_add(&nb3, "\n");
                        }
                        free_lines(ls3, ln3);
                        if (nb3.buf) { free(nc); nc = nb3.buf; }
                        else sb_free(&nb3);
                    }
                    txn_queue_fs_write_nofollow(t, target, nc);
                    apache_queued = 1;
                }
                free(nc); free(ac); free(rp);
            }
            sv_free(&files);
            /* 未被整写合并的 akeys 意图照常 FS_SET */
            for (int pi = 0; pi < npend; pi++) {
                if (!pend[pi].consumed)
                    txn_queue_fs_set(t, pend[pi].target, pend[pi].key,
                                     pend[pi].line);
                free(pend[pi].target);
                free(pend[pi].key);
                free(pend[pi].line);
            }
            if (trunc)
                ccs_fix_skip_reason_set("svc_config：.htaccess 扫描已截断，深层 .htaccess 的 Indexes 可能未处理");
            if (!have_minus_indexes) {
                txn_queue_fs_set(t, sec_target, "Options", "Options -Indexes");
                apache_queued = 1;
            }
            /* security.conf 启用链接缺失本身即排队（旧代码仅在
             * 其他变更时顺带 ln 且 CONTINUE 吞错、沙箱跳过，
             * scan 读 conf-available 假收敛）。 */
            if (!eng_exists(RP("/etc/apache2/conf-enabled/security.conf"))) {
                char *dirpath = rp_alloc("/etc/apache2/conf-enabled");
                char *linkpath = rp_alloc("/etc/apache2/conf-enabled/security.conf");
                const char *avm[] = {"mkdir", "-p", dirpath, NULL};
                const char *av[] = {"ln", "-sf",
                                    "../conf-available/security.conf",
                                    linkpath, NULL};
                struct txn_step stm; memset(&stm, 0, sizeof(stm));
                stm.argv = avm; stm.onfail = ONFAIL_ABORT;
                txn_queue_run_steps(t, &stm, 1, 1);
                struct txn_step st; memset(&st, 0, sizeof(st));
                st.argv = av; st.onfail = ONFAIL_ABORT;
                txn_queue_run_steps(t, &st, 1, 1);
                free(dirpath);
                free(linkpath);
                apache_queued = 1;
            }
        }
        if (apache_queued) {
            /* configtest 验证后才 reload */
            const char *ctl = eng_is_executable_file(RP("/usr/sbin/apachectl")) ?
                              "/usr/sbin/apachectl" :
                              eng_is_executable_file(RP("/usr/sbin/apache2ctl")) ?
                              "/usr/sbin/apache2ctl" : NULL;
            if (ctl && !ccs_audit_root()) {
                const char *av[] = {ctl, "configtest", NULL};
                struct txn_step vs; memset(&vs, 0, sizeof(vs));
                vs.argv = av; vs.onfail = ONFAIL_ABORT;
                txn_queue_validate_steps(t, &vs, 1);
            }
            if (!ccs_audit_root() &&
                eng_service(ENGSVC_IS_ACTIVE, "apache2", NULL) == 0)
                txn_queue_svc(t, ENGSVC_RELOAD, "apache2");
            queued = 1;
        }
        free(sec_target);
    }
    return queued ? 0 : 2;
}

/* ================= 12. permissions 权限基线 ================= */
struct mode_ent { const char *path; unsigned mode; int optional; };
static const struct mode_ent DEFAULT_MODES[] = {
    {"/etc/shadow", 0640, 0}, {"/etc/gshadow", 0640, 0},
    {"/etc/passwd", 0644, 0}, {"/etc/group", 0644, 0},
    {"/etc/crontab", 0644, 0},
    /* deep14：sshd_config 与账户库备份/grub.cfg 一律 0600
     * （备份含哈希、grub.cfg 可含口令哈希；缺失可选不 FAIL）。 */
    {"/etc/ssh/sshd_config", 0600, 1},
    {"/etc/passwd-", 0600, 1}, {"/etc/group-", 0600, 1},
    {"/etc/shadow-", 0600, 1}, {"/etc/gshadow-", 0600, 1},
    {"/boot/grub/grub.cfg", 0600, 1}, {"/boot/grub2/grub.cfg", 0600, 1},
    {"/etc/sudoers", 0440, 0},
    /* D-P2-17：hosts/profile/resolv.conf 补入基线（0666 可被任意
     * 用户改写解析/shell 环境）。optional：缺失不 FAIL（部分镜像
     * 无 profile/resolv.conf），存在则查模式/属主；resolv.conf
     * 常为指向 systemd stub 的链接，按目标判定。 */
    {"/etc/hosts", 0644, 1}, {"/etc/profile", 0644, 1},
    {"/etc/resolv.conf", 0644, 1},
    /* deep14 F CIS 对照补齐：shells/opasswd/横幅文件（Debian
     * 1.6.6-1.6.8/7.1.9/7.1.10，Mint 1.6.4-1.6.6/7.1.9/7.1.10）与
     * apt 密钥/源目录（Debian 1.2.1.4/1.2.1.5/1.2.1.7/1.2.1.8；
     * 目录内文件由 cis_file_access 覆盖）。optional：缺失不 FAIL；
     * 只收紧不放宽（scan/fix 既有口径）。 */
    {"/etc/shells", 0644, 1}, {"/etc/security/opasswd", 0600, 1},
    {"/etc/motd", 0644, 1}, {"/etc/issue", 0644, 1},
    {"/etc/issue.net", 0644, 1},
    {"/etc/apt/trusted.gpg.d", 0755, 1},
    {"/etc/apt/auth.conf.d", 0750, 1},
    {"/usr/share/keyrings", 0755, 1},
    {"/etc/apt/sources.list.d", 0755, 1},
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
                arr[n].optional = 0;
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
                arr[n].optional = 0;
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
/* cosmocc libc 无 getxattr 符号：Linux 走 syscall 直调，
 * 其余平台弱声明（glibc/musl 均有）。 */
static ssize_t ccs_getxattr(const char *path, const char *name,
                            void *buf, size_t sz)
{
#if defined(_WIN32)
    /* Windows 无 POSIX xattr：诚实失败，调用方按无 ACL/capability
     * 处理（Linux 检查在 Windows 宿主上不执行，仅供链接完整）。 */
    (void)path; (void)name; (void)buf; (void)sz;
    errno = ENOSYS;
    return -1;
#elif defined(SYS_getxattr)
    return (ssize_t)syscall(SYS_getxattr, path, name, buf, sz);
#elif defined(__COSMOPOLITAN__)
    /* cosmocc 无 SYS_getxattr 宏：Linux 号 x86_64=191 aarch64=8 */
#if defined(__aarch64__)
    return (ssize_t)syscall(8, path, name, buf, sz);
#else
    return (ssize_t)syscall(191, path, name, buf, sz);
#endif
#else
    extern ssize_t getxattr(const char *, const char *, void *, size_t);
    return getxattr(path, name, buf, sz);
#endif
}
static int perm_has_acl(const char *path)
{
#ifdef __linux__
    /* POSIX ACL 以 system.posix_acl_access xattr 存在；只判存在性
     * 并 WARN 人工核（不解析 ACL 条目）。getxattr 声明在 sys/xattr.h，
     * 本文件未包含时用弱声明避免新增头文件依赖面。 */
    return ccs_getxattr(path, "system.posix_acl_access", NULL, 0) > 0;
#else
    (void)path;
    return 0;
#endif
}
static int perm_bootloader_path(const char *path)
{
    return path &&
           (strcmp(path, "/boot/grub/grub.cfg") == 0 ||
            strcmp(path, "/boot/grub2/grub.cfg") == 0);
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
            findings_add(out, F_FAIL, "%s 权限 %04o 宽于基线 %04o%s",
                         arr[i].path, cur, arr[i].mode,
                         perm_bootloader_path(arr[i].path)
                             ? "（grub/bootloader 只查不改，audit-only，MANUAL 处理）"
                             : "");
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
            findings_add(out, F_FAIL, "%s 属主 uid=%u（应为 root）%s",
                         arr[i].path, (unsigned)st.st_uid,
                         perm_bootloader_path(arr[i].path)
                             ? "（grub/bootloader 只查不改，audit-only，MANUAL 处理）"
                             : "");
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
    int skipped_bootloader = 0;
    /* 排队一步 argv（深拷贝语义同旧代码：av 数组与 av[2] 路径串
     * 由调用方在排队后释放，av[1] 模式串仅 chmod 时释放）。 */
    for (int i = 0; i < n; i++) {
        char *path = rp_alloc(arr[i].path);
        struct stat st;
        if (stat(path, &st) != 0) { free(path); continue; }
        /* deep23：grub/bootloader 只查不改。grub.cfg 权限/属主
         * 不排 chmod/chown（txn 中央亦拦），且不得因它整批
         * 拒绝其余权限修复；跳过并 MANUAL 明示。 */
        if (perm_bootloader_path(arr[i].path)) {
            unsigned cur0 = (unsigned)(st.st_mode & 07777);
            char gname0[64] = "";
            if ((cur0 & ~arr[i].mode) || st.st_uid != 0 ||
                perm_group_bad(arr[i].path, cur0, (long)st.st_gid,
                               gname0, sizeof(gname0)))
                skipped_bootloader = 1;
            free(path);
            continue;
        }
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
            av[1] = str_fmt("%o", cur & arr[i].mode);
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
    if (skipped_bootloader)
        ccs_fix_skip_reason_set(
            "permissions：grub.cfg 权限/属主属 grub/bootloader 类，"
            "只查不改（audit-only），未排 chmod/chown；请人工核对后处理");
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
    "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin",
    "/usr/local/sbin", "/usr/lib", "/usr/libexec", "/opt", "/srv",
    "/home", "/var", NULL
};

struct suid_hit { char *orig; unsigned mode; unsigned long long key;
                  int caps; unsigned uid; };
/* security.capability xattr 解析（vfs_cap_data）：permitted 集含
 * 危险能力（setuid/setgid/dac_override/sys_admin/sys_module/
 * sys_ptrace/setfcap 等）返回 1。cap_net_raw/ipc_lock 等发行版
 * 常见能力不算危险。无 xattr 支持时返回 0。 */
int ccs_cap_xattr_dangerous(const unsigned char *buf, size_t len)
{
    if (!buf || len < 12) return 0;
    unsigned permitted0, permitted1 = 0;
    memcpy(&permitted0, buf + 4, 4);
    if (len >= 20) memcpy(&permitted1, buf + 16, 4);
    static const int danger[] = {
        1, 2, 3, 6, 7, 16, 17, 18, 19, 21, 25, 27, 31, -1
    };
    for (int i = 0; danger[i] >= 0; i++) {
        int bit = danger[i];
        if (bit < 32 && (permitted0 & (1u << bit))) return 1;
        if (bit >= 32 && (permitted1 & (1u << (bit - 32)))) return 1;
    }
    return 0;
}
static int file_caps_dangerous(const char *real)
{
#ifndef _WIN32
    unsigned char buf[64];
    ssize_t n = ccs_getxattr(real, "security.capability", buf, sizeof(buf));
    if (n <= 0) return 0;
    return ccs_cap_xattr_dangerous(buf, (size_t)n);
#else
    (void)real;
    return 0;
#endif
}
struct suid_hits { struct suid_hit *v; int n, cap; int incomplete; };

static void suid_walk(const char *real_base, const char *orig_base, int depth, struct suid_hits *hits)
{
    if (depth > 6) { hits->incomplete = 1; return; }
    DIR *d = opendir(real_base);
    if (!d) { if (errno != ENOENT) hits->incomplete = 1; return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *real = str_fmt("%s/%s", real_base, de->d_name);
        char *orig = str_fmt("%s/%s", orig_base, de->d_name);
        struct stat st;
        if (lstat(real, &st) != 0) hits->incomplete = 1;
        if (lstat(real, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                suid_walk(real, orig, depth + 1, hits);
            } else if (S_ISREG(st.st_mode) &&
                       ((st.st_mode & 06000) ||
                        ((st.st_mode & 0111) &&
                         file_caps_dangerous(real)))) {
                /* usrmerge 系统 /bin 是 /usr/bin 的链接：按 (dev,ino) 去重，
                 * 避免同一文件以 /bin 与 /usr/bin 两条路径重复上报/误判 */
                /* LLP64/大 inode：完整 64 位混合，勿先截断 32 位再拼键 */
                unsigned long long key =
                    ((unsigned long long)st.st_dev * 1099511628211ULL) ^
                    ((unsigned long long)st.st_ino * 1469598103934665603ULL);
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
                    hits->v[hits->n].caps =
                        (st.st_mode & 0111) && file_caps_dangerous(real);
                    hits->v[hits->n].uid = (unsigned)st.st_uid;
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

/* deep14 C 速度：setuid 遍历扫描 epoch 内缓存（scan 与同 epoch
 * 复查共享），epoch 外直走。 */
static struct suid_hits g_suid_cache = {0};
static char *g_suid_cache_key = NULL;
static void suid_collect(struct suid_hits *hits)
{
    const char *root = ccs_audit_root();
    char *key = str_fmt("%s|%ld", root ? root : "", ccs_walk_epoch_gen());
    if (ccs_walk_cache_active() && g_suid_cache_key &&
        strcmp(g_suid_cache_key, key) == 0) {
        for (int i = 0; i < g_suid_cache.n; i++) {
            if (hits->n == hits->cap) {
                hits->cap = hits->cap ? hits->cap * 2 : 32;
                hits->v = xrealloc(hits->v,
                                   (size_t)hits->cap * sizeof(struct suid_hit));
            }
            hits->v[hits->n] = g_suid_cache.v[i];
            hits->v[hits->n].orig = xstrdup(g_suid_cache.v[i].orig);
            hits->n++;
        }
        hits->incomplete = g_suid_cache.incomplete;
        free(key);
        return;
    }
    ccs_walk_count_inc();
    for (int i = 0; SUID_WALK_DIRS[i]; i++) {
        char *real = rp_alloc(SUID_WALK_DIRS[i]);
        suid_walk(real, SUID_WALK_DIRS[i], 0, hits);
        free(real);
    }
    if (ccs_walk_cache_active()) {
        for (int i = 0; i < g_suid_cache.n; i++) free(g_suid_cache.v[i].orig);
        free(g_suid_cache.v);
        memset(&g_suid_cache, 0, sizeof(g_suid_cache));
        g_suid_cache.incomplete = hits->incomplete;
        for (int i = 0; i < hits->n; i++) {
            if (g_suid_cache.n == g_suid_cache.cap) {
                g_suid_cache.cap = g_suid_cache.cap ? g_suid_cache.cap * 2 : 32;
                g_suid_cache.v = xrealloc(g_suid_cache.v,
                    (size_t)g_suid_cache.cap * sizeof(struct suid_hit));
            }
            g_suid_cache.v[g_suid_cache.n] = hits->v[i];
            g_suid_cache.v[g_suid_cache.n].orig = xstrdup(hits->v[i].orig);
            g_suid_cache.n++;
        }
        free(g_suid_cache_key);
        g_suid_cache_key = key;
    } else {
        free(key);
        free(g_suid_cache_key);
        g_suid_cache_key = NULL;
    }
}

static int scan_setuid(struct findings *out)
{
    struct suid_hits hits = {0};
    suid_collect(&hits);
    int nextra = 0;
    char **extra = cfg_get_list("linux.setuid", "allowed_suid", &nextra);
    int bad = 0;
    for (int i = 0; i < hits.n; i++) {
        /* dx: baseline path still needs root owner, no
         * group/world write, no dangerous caps */
        if (suid_allowed(hits.v[i].orig, extra, nextra) &&
            (hits.v[i].uid != 0 || (hits.v[i].mode & 0022) ||
             hits.v[i].caps)) {
            findings_add(out, F_FAIL,
                         "基线 SUID 文件完整性异常：%s（uid=%u mode=%04o%s）",
                         hits.v[i].orig, hits.v[i].uid, hits.v[i].mode,
                         hits.v[i].caps ? " 危险capability" : "");
            bad++;
        } else if (!suid_allowed(hits.v[i].orig, extra, nextra)) {
            if (hits.v[i].caps && !(hits.v[i].mode & 06000))
                findings_add(out, F_FAIL, "危险文件能力（cap_setuid 类，无 SUID 位的提权面）：%s（fix setcap -r）", hits.v[i].orig);
            else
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
    if (hits.incomplete)
        findings_add(out, F_WARN, "SUID/SGID 遍历不完整（深度上限/权限跳过/条目消失），结果不得计通过，须人工复核未覆盖目录");
    else if (bad == 0) findings_add(out, F_PASS, "SUID/SGID 扫描共 %d 个文件，全部在基线内", hits.n);
    for (int i = 0; i < hits.n; i++) free(hits.v[i].orig);
    free(hits.v);
    cfg_free_list(extra, nextra);
    return 0;
}

static int fix_setuid(struct txn *t)
{
    /* B-P1-3：chmod -s 不可回滚，需 destructive 门；未开门只 scan 列清单 */
    if (!ccs_destructive_gate_class("permissions")) {
        ccs_fix_skip_reason_set("permissions 类门未开启（[core] destructive / confirm_permissions_fix / cp_permissions），setuid chmod -s 被门控跳过（scan 已列基线外清单，上限 64/次）");
        return 2;
    }
    struct suid_hits hits = {0};
    suid_collect(&hits);
    int nextra = 0;
    char **extra = cfg_get_list("linux.setuid", "allowed_suid", &nextra);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
    for (int i = 0; i < hits.n && nsteps < 64; i++) {
        if (suid_allowed(hits.v[i].orig, extra, nextra) &&
            hits.v[i].uid == 0 && !(hits.v[i].mode & 0022) &&
            !hits.v[i].caps)
            continue;
        if (suid_allowed(hits.v[i].orig, extra, nextra)) {
            /* baseline integrity repair, keep suid bit */
            if (hits.v[i].caps) {
                const char **av = xmalloc(4 * sizeof(char *));
                av[0] = "setcap"; av[1] = "-r";
                av[2] = rp_alloc(hits.v[i].orig); av[3] = NULL;
                if (nsteps == capsteps) {
                    capsteps = capsteps ? capsteps * 2 : 8;
                    steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
                }
                memset(&steps[nsteps], 0, sizeof(struct txn_step));
                steps[nsteps].argv = (const char **)av;
                steps[nsteps].onfail = ONFAIL_ABORT;
                nsteps++;
            }
            if (hits.v[i].mode & 0022) {
                const char **av = xmalloc(4 * sizeof(char *));
                av[0] = "chmod"; av[1] = "go-w";
                av[2] = rp_alloc(hits.v[i].orig); av[3] = NULL;
                if (nsteps == capsteps) {
                    capsteps = capsteps ? capsteps * 2 : 8;
                    steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
                }
                memset(&steps[nsteps], 0, sizeof(struct txn_step));
                steps[nsteps].argv = (const char **)av;
                steps[nsteps].onfail = ONFAIL_ABORT;
                nsteps++;
            }
            if (hits.v[i].uid != 0) {
                const char **av = xmalloc(4 * sizeof(char *));
                av[0] = "chown"; av[1] = "root";
                av[2] = rp_alloc(hits.v[i].orig); av[3] = NULL;
                if (nsteps == capsteps) {
                    capsteps = capsteps ? capsteps * 2 : 8;
                    steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
                }
                memset(&steps[nsteps], 0, sizeof(struct txn_step));
                steps[nsteps].argv = (const char **)av;
                steps[nsteps].onfail = ONFAIL_ABORT;
                nsteps++;
            }
            continue;
        }
        if (nsteps == capsteps) {
            capsteps = capsteps ? capsteps * 2 : 8;
            steps = xrealloc(steps, (size_t)capsteps * sizeof(struct txn_step));
        }
        const char **av = xmalloc(4 * sizeof(char *));
        if (hits.v[i].caps && !(hits.v[i].mode & 06000)) {
            av[0] = "setcap"; av[1] = "-r";
        } else {
            av[0] = "chmod"; av[1] = "-s";
        }
        av[2] = rp_alloc(hits.v[i].orig); av[3] = NULL;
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
    /* deep14 B 基线补齐 */
    "net.ipv4.tcp_syncookies=1",
    "?net.ipv4.conf.default.rp_filter=1",
    "?net.ipv4.conf.default.accept_redirects=0",
    "?net.ipv4.conf.default.accept_source_route=0",
    "?net.ipv4.conf.default.send_redirects=0",
    "?net.ipv4.conf.all.secure_redirects=0",
    "?fs.protected_fifos=1",
    "?fs.protected_regular=2",
    "?net.ipv6.conf.all.accept_redirects=0",
    "?net.ipv6.conf.all.accept_source_route=0",
    /* deep14 F CIS 对照补齐（Debian 3.3.x / Mint 3.3.x）：forwarding
     * all/default、bogus icmp、secure_redirects/log_martians default、
     * IPv6 forwarding/accept_ra 全组。'?' 可选：IPv6 关闭的机器缺失
     * 静默跳过；forwarding 与 ip_forward 同口径（路由场景经配置
     * [linux.sysctl] params 同键覆盖放行）。 */
    "?net.ipv4.conf.all.forwarding=0",
    "?net.ipv4.conf.default.forwarding=0",
    "?net.ipv4.icmp_ignore_bogus_error_responses=1",
    "?net.ipv4.conf.default.secure_redirects=0",
    "?net.ipv4.conf.default.log_martians=1",
    "?net.ipv6.conf.all.forwarding=0",
    "?net.ipv6.conf.default.forwarding=0",
    "?net.ipv6.conf.default.accept_redirects=0",
    "?net.ipv6.conf.default.accept_source_route=0",
    "?net.ipv6.conf.all.accept_ra=0",
    "?net.ipv6.conf.default.accept_ra=0",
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
#ifndef CCS_NO_SELFTEST
int ccs_test_sysctl_entry_ok(const char *entry, const char *cur, int *optional_out)
{
    char key[128], want[64];
    int optional, minimum;
    sysctl_parse_entry(entry, key, sizeof(key), want, sizeof(want), &optional, &minimum);
    if (optional_out) *optional_out = optional;
    return sysctl_value_ok(cur, want, minimum);
}
#endif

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
        "net.ipv4.tcp_rfc1337", "kernel.randomize_va_space", NULL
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
    int bad = 0, warned = 0;
    for (size_t i = 0; i < params.n; i++) {
        char key[128], want[64], cur[128];
        int optional, minimum;
        sysctl_parse_entry(params.v[i], key, sizeof(key), want, sizeof(want), &optional, &minimum);
        if (sysctl_current(key, cur, sizeof(cur)) != 0) {
            if (!optional) {
                findings_add(out, F_WARN, "内核参数不存在：%s", key);
                warned++;
            }
            continue;
        }
        if (!sysctl_value_ok(cur, want, minimum)) {
            findings_add(out, F_FAIL, "%s = %s（目标 %s%s）", key, cur, minimum ? "不低于 " : "", want);
            bad++;
        }
        /* deep17 P2-6：全部基线键落盘核对（旧仅 EV+ASLR，运行时
         * 对但未落盘的基线参数假 PASS、重启回退）。 */
        {
            char pv[128] = "";
            if (!sysctl_persistent_value(key, pv, sizeof(pv))) {
                findings_add(out, F_WARN, "%s 未落盘持久化（sysctl.d/sysctl.conf 无此键，重启回退）", key);
                warned++;
            } else if (!sysctl_value_ok(pv, want, minimum)) {
                findings_add(out, F_FAIL, "%s 落盘值 %s（目标 %s%s，重启后生效）",
                             key, pv, minimum ? "不低于 " : "", want);
                bad++;
            }
        }
    }
    if (bad == 0 && warned == 0) findings_add(out, F_PASS, "%d 个内核参数全部符合基线（含落盘）", (int)params.n);
    sv_free(&params);
    return 0;
}

/* 落盘修复排队：99 文件 + sysctl.conf + 字典序更靠后的坏值文件。 */
static void queue_sysctl_persist_fix(struct txn *t, const char *key,
                                     const char *want, int minimum)
{
    char *line = str_fmt("%s = %s", key, want);
    txn_queue_fs_set(t, RP("/etc/sysctl.d/99-hardening.conf"), key, line);
    txn_queue_fs_set(t, RP("/etc/sysctl.d/99-ccs-audit.conf"), key, line);
    if (eng_is_regular_file(RP("/etc/sysctl.conf")))
        txn_queue_fs_set(t, RP("/etc/sysctl.conf"), key, line);
    struct sysctl_file_ent *ents = NULL;
    int ne = sysctl_collect_files(&ents);
    for (int e = 0; e < ne; e++) {
        if (strcmp(ents[e].base, "99-hardening.conf") <= 0) continue;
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
        if (sysctl_current(key, cur, sizeof(cur)) != 0) {
            if (!optional)
                ccs_fix_skip_reason_set("sysctl：部分内核参数不存在，无法设置（见 scan 明细）");
            continue;
        }
        char pv[128] = "";
        int have_pv = sysctl_persistent_value(key, pv, sizeof(pv));
        int runtime_ok = sysctl_value_ok(cur, want, minimum);
        int persist_ok = have_pv && sysctl_value_ok(pv, want, minimum);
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
    int installed = r.rc == 0 && !r.truncated && r.out && strstr(r.out, "install ok installed");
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
    /* deep19 A P1-10：50unattended-upgrades 危险键。旧 scan
     * 只查包+Periodic 两行，Automatic-Reboot/Remove-Unused-
     * Dependencies=true 时比赛期间 apt-daily-upgrade 可自动
     * 重启机器/autoremove 删包，工具反报 PASS。 */
    {
        static const struct { const char *key, *what; } danger[] = {
            {"Unattended-Upgrade::Automatic-Reboot",
             "自动升级后可自动重启机器"},
            {"Unattended-Upgrade::Remove-Unused-Dependencies",
             "自动升级可 autoremove 删包"},
            {"Unattended-Upgrade::Remove-Unused-Kernel-Packages",
             "自动升级可删旧内核包"},
            {NULL, NULL}};
        for (int i = 0; danger[i].key; i++) {
            char vb[32];
            const char *v = apt_periodic_effective(danger[i].key,
                                                   vb, sizeof(vb));
            if (v && (strcasecmp(v, "true") == 0 ||
                      strcmp(v, "1") == 0 ||
                      strcasecmp(v, "yes") == 0))
                findings_add(out, F_WARN,
                             "%s=\"%s\"（%s；fix 将在 "
                             "99zzz-ccs-auto-upgrades 收敛为 false）",
                             danger[i].key, v, danger[i].what);
        }
        /* Allowed-Origins 通配全开（origin 通配/archive 通配） */
        char **names = NULL; size_t nn = 0;
        char *dir = rp_alloc("/etc/apt/apt.conf.d");
        int wild = 0;
        if (eng_listdir(dir, &names, &nn) == 0) {
            for (size_t i = 0; i < nn && !wild; i++) {
                if (!apt_confd_name_ok(names[i])) continue;
                char *fp = str_fmt("%s/%s", dir, names[i]);
                char *fc = NULL;
                if (eng_read(fp, &fc, NULL) == 0 && fc) {
                    char *clean = apt_strip_comments(fc);
                    const char *ao = strstr(clean, "Allowed-Origins");
                    if (ao && (strstr(ao, "origin=*") ||
                               strstr(ao, "archive=*")))
                        wild = 1;
                    free(clean);
                }
                free(fc);
                free(fp);
            }
            eng_listdir_free(names, nn);
        }
        free(dir);
        if (wild)
            findings_add(out, F_WARN,
                         "Unattended-Upgrade::Allowed-Origins 含通配"
                         "（origin=*/archive=*），自动升级范围全开，"
                         "请人工收敛到 security 源（MANUAL）");
    }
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
    /* deep13 B：包已安装时不排队装包。旧实现无条件装包，装包失败
     * （lists 过期/60 秒超时）整项回滚，连 20auto-upgrades 的
     * Update-Package-Lists "1" 写入一并撤销（真机每日自动更新
     * 检查 4 分全灭根因）。AK Q17 只要求该行，包在不在不影响判定
     * 行本身；未安装时仍装包（scan 对缺包 FAIL）。 */
    {
        const char *argv[] = {"dpkg-query", "-W", "-f=${Status}",
                              "unattended-upgrades", NULL};
        EngResult r = eng_shell_argv(argv);
        int installed = r.rc == 0 && !r.truncated && r.out &&
                        strstr(r.out, "install ok installed") != NULL;
        eng_result_free(&r);
        if (!installed) {
            const char *pkgs[] = {"unattended-upgrades"};
            const char *ldd = cfg_get("core", "local_deb_dir");
            ccs_queue_pkg_install_guarded(t, pkgs, 1, (ldd && *ldd) ? ldd : NULL, 1, 0);
        }
    }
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
    char path_buf[PATH_MAX];
    snprintf(path_buf, sizeof(path_buf), "%s", RP("/etc/apt/apt.conf.d/20auto-upgrades"));
    const char *path = path_buf; /* deep34 B-P2-12 存储型路径不持 RP 轮换缓冲 */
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
        /* deep19 A P1-10：字典序覆盖 50unattended-upgrades 的
         * 危险键（不改 50 本体，undo 还原 99zzz 即还原） */
        sb_add(&zb, "Unattended-Upgrade::Automatic-Reboot \"false\";\n");
        sb_add(&zb, "Unattended-Upgrade::Remove-Unused-Dependencies \"false\";\n");
        sb_add(&zb, "Unattended-Upgrade::Remove-Unused-Kernel-Packages \"false\";\n");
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
                /* deep26 B-P2-4：99zzz 之后文件重开危险键同删 */
                int bad_danger = 0;
                if (strcmp(names[i], "99zzz-ccs-auto-upgrades") > 0) {
                    static const char *const dkeys[] = {
                        "Unattended-Upgrade::Automatic-Reboot",
                        "Unattended-Upgrade::Remove-Unused-Dependencies",
                        "Unattended-Upgrade::Remove-Unused-Kernel-Packages",
                        NULL
                    };
                    for (int k = 0; dkeys[k]; k++)
                        if (apt_periodic_value(fc, dkeys[k], vb, sizeof(vb)) &&
                            strcmp(vb, "false") != 0)
                            bad_danger = 1;
                }
                if (bad_upl || bad_uu || bad_danger) {
                    int ln = 0;
                    char **ll = split_lines(fc, &ln);
                    struct sbuf fb; sb_init(&fb);
                    for (int k = 0; k < ln; k++) {
                        int drop = 0;
                        if (line_is_data(ll[k])) {
                            if (bad_upl && strstr(ll[k], "Update-Package-Lists")) drop = 1;
                            /* 只删 Periodic 键行，不误删
                             * Unattended-Upgrade::Automatic-Reboot/
                             * Allowed-Origins 等同前缀行 */
                            if (bad_uu && strstr(ll[k], "Unattended-Upgrade") &&
                                !strstr(ll[k], "::Automatic") &&
                                !strstr(ll[k], "::Remove") &&
                                !strstr(ll[k], "::Allowed"))
                                drop = 1;
                            if (bad_danger &&
                                (strstr(ll[k], "Automatic-Reboot") ||
                                 strstr(ll[k], "Remove-Unused")))
                                drop = 1;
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
    /* dz: /etc/group handled in merged rewrite below */
    const char *nis_files[] = {"/etc/passwd", "/etc/shadow", NULL};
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
            long ggid;
            if (nf == 4 && parse_long_strict(f[2], &ggid) &&
                ggid == 0 && f[3][0]) {
                char *msave = NULL;
                for (char *m = strtok_r(f[3], ",", &msave); m; m = strtok_r(NULL, ",", &msave))
                    if (strcmp(m, "root") != 0 &&
                        !ccs_required_group_member_pair(m, f[0]))
                        findings_add(out, F_FAIL, "GID 0 组（%s）含额外成员：%s", f[0], m);
                    else if (strcmp(m, "root") != 0)
                        findings_add(out, F_WARN,
                            "GID 0 组（%s）成员 %s 在 required_group_members 声明中，fix 保留（P1-8）",
                            f[0], m);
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
    /* deep14 F CIS 7.2.3/7.2.4/5.4.1.6/5.4.3.1（Debian 编号）：
     * passwd 主组须存在于 group；shadow 组须为空；最后改密日
     * 不得在未来；nologin 不得列入 /etc/shells。shadow 组/nologin
     * fix 可安全自动修（见 fix）；主组缺失/未来改密只审计
     * （建组 gid 归属与改密日重置均属人工决策）。 */
    {
        char *gc = NULL;
        if (eng_read(RP("/etc/group"), &gc, NULL) == 0 && gc) {
            int n = 0;
            char **lines = split_lines(gc, &n);
            for (int i = 0; i < pw.n; i++) {
                int found = 0;
                for (int j = 0; j < n && !found; j++) {
                    char *copy = xstrdup(lines[j]);
                    char *f[4];
                    long ggid;
                    if (ccs_split_colon(copy, f, 4) == 4 &&
                        parse_long_strict(f[2], &ggid) &&
                        ggid == pw.v[i].gid)
                        found = 1;
                    free(copy);
                }
                if (!found)
                    findings_add(out, F_FAIL,
                                 "用户 %s 主组 gid=%ld 不存在于 /etc/group（CIS 7.2.3，只审计）",
                                 pw.v[i].name, pw.v[i].gid);
            }
            for (int j = 0; j < n; j++) {
                char *copy = xstrdup(lines[j]);
                char *f[4];
                if (ccs_split_colon(copy, f, 4) == 4 &&
                    strcmp(f[0], "shadow") == 0 && f[3][0]) {
                    char *msave = NULL;
                    for (char *m = strtok_r(f[3], ",", &msave); m;
                         m = strtok_r(NULL, ",", &msave))
                        if (ccs_required_group_member_pair(m, "shadow"))
                            findings_add(out, F_WARN,
                                "shadow 组成员 %s 在 required_group_members 声明中，fix 保留（P1-8）", m);
                        else
                            findings_add(out, F_FAIL,
                                "shadow 组含成员 %s（CIS 7.2.4 应为空，fix 将清空非声明成员）", m);
                }
                free(copy);
            }
            free_lines(lines, n);
            free(gc);
        }
        char *sc = NULL;
        if (eng_read(RP("/etc/shadow"), &sc, NULL) == 0 && sc) {
            long today = (long)(time(NULL) / 86400);
            int n = 0;
            char **lines = split_lines(sc, &n);
            for (int i = 0; i < n; i++) {
                char *copy = xstrdup(lines[i]);
                char *f[9];
                int nf = ccs_split_colon(copy, f, 9);
                if (nf >= 3 && f[2][0]) {
                    long last;
                    if (parse_long_strict(f[2], &last) &&
                        last > today)
                        findings_add(out, F_WARN,
                                     "用户 %s 最后改密日在未来（shadow 第 3 字段 %ld > 今日 %ld；CIS 5.4.1.6，只审计）",
                                     f[0], last, today);
                }
                free(copy);
            }
            free_lines(lines, n);
            free(sc);
        }
        char *shc = NULL;
        if (eng_read(RP("/etc/shells"), &shc, NULL) == 0 && shc) {
            int n = 0;
            char **lines = split_lines(shc, &n);
            for (int i = 0; i < n; i++) {
                char *t = trim(lines[i]);
                size_t l = strlen(t);
                if (l >= 8 && strcmp(t + l - 8, "/nologin") == 0)
                    findings_add(out, F_FAIL,
                                 "/etc/shells 列有 nologin（%s；CIS 5.4.3.1，fix 将移除该行）",
                                 t);
            }
            free_lines(lines, n);
            free(shc);
        }
    }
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
            /* deep14 P0：操作用户/唯一管理员空密码不自动锁（组合
             * 锁死），改 MANUAL：先设强口令或建第二管理员。 */
            if (empty_lock_guard_skip(sh.v[i].name) || !empty_lock_batch_safe(&sh)) {
                ccs_fix_skip_reason_set(
                    "空密码账户为操作用户或唯一可用管理员路径，未自动锁定（防组合锁死）："
                    "MANUAL 先 sudo passwd 设置强口令或新增第二管理员后重跑");
                continue;
            }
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
            if (lines[i][0] == '+') { changed = 1; continue; }
            /* gid==0 行：第 4 字段成员只保留 root（冒号分隔解析，空成员段保留） */
            char *copy = xstrdup(lines[i]);
            char *f[4];
            int nf = ccs_split_colon(copy, f, 4);
            /* deep14 F：shadow 组一并清空（CIS 7.2.4） */
            if (nf == 4 && strcmp(f[0], "shadow") == 0 && f[3][0]) {
                /* P1-8：required_group_members 声明成员保留 */
                struct sbuf members;
                sb_init(&members);
                int kept = 0;
                char *msave = NULL;
                for (char *m = strtok_r(f[3], ",", &msave); m;
                     m = strtok_r(NULL, ",", &msave)) {
                    if (!ccs_required_group_member_pair(m, "shadow")) {
                        changed = 1;
                        continue;
                    }
                    if (kept) sb_add(&members, ",");
                    sb_add(&members, m);
                    kept = 1;
                }
                sb_addf(&sb, "%s:%s:%s:%s\n", f[0], f[1], f[2],
                        members.buf ? members.buf : "");
                sb_free(&members);
            } else if (nf == 4 && gid_field_is_zero(f[2])) {
                struct sbuf members;
                sb_init(&members);
                int kept = 0;
                char *msave = NULL;
                for (char *m = strtok_r(f[3], ",", &msave); m; m = strtok_r(NULL, ",", &msave)) {
                    if (strcmp(m, "root") != 0 &&
                        !ccs_required_group_member_pair(m, f[0])) {
                        changed = 1;
                        continue;
                    }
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
    /* deep14 F：/etc/shells 移除 nologin 行（整文件过滤重写，
     * 幂等；不触碰其他 shell 行） */
    {
        char *shc = NULL;
        if (eng_read(RP("/etc/shells"), &shc, NULL) == 0 && shc) {
            int n = 0, changed = 0;
            char **lines = split_lines(shc, &n);
            struct sbuf sb;
            sb_init(&sb);
            for (int i = 0; i < n; i++) {
                char *copy = xstrdup(lines[i]);
                char *t = trim(copy);
                size_t l = strlen(t);
                if (l >= 8 && strcmp(t + l - 8, "/nologin") == 0) {
                    changed = 1;
                    free(copy);
                    continue;
                }
                free(copy);
                sb_add(&sb, lines[i]);
                sb_add(&sb, "\n");
            }
            free_lines(lines, n);
            if (changed)
                txn_queue_fs_write(t, RP("/etc/shells"), sb.buf ? sb.buf : "");
            sb_free(&sb);
            free(shc);
        }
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

/* deep53 P2-1: systemd drop-in effective value: *.conf.d
 * in dict order overrides main file, last wins; empty
 * value resets (treated as unset). Returns malloc'd or NULL. */
static char *v2_kv_last(const char *abs, const char *key)
{
    char *content = NULL;
    if (v2_read(abs, &content) != 0) return NULL;
    char *v = kv_find_last(content, key);
    free(content);
    return v;
}
static char *v2_dropin_kv(const char *dir, const char *key)
{
    char **names = NULL; size_t nn = 0;
    char *rd = rp_alloc(dir);
    if (eng_listdir(rd, &names, &nn) != 0) { free(rd); return NULL; }
    free(rd);
    for (size_t a = 0; a < nn; a++)
        for (size_t b = a + 1; b < nn; b++)
            if (strcmp(names[a], names[b]) > 0) {
                char *tmp = names[a]; names[a] = names[b]; names[b] = tmp;
            }
    char *result = NULL;
    for (size_t i = 0; i < nn; i++) {
        if (!ends_with(names[i], ".conf")) continue;
        char *orig = str_fmt("%s/%s", dir, names[i]);
        char *v = v2_kv_last(orig, key);
        free(orig);
        if (v) { free(result); result = v; }
    }
    eng_listdir_free(names, nn);
    return result;
}

/* cy：systemd 配置有效值——分节 + 全层。旧 v2_effective_kv
 * 只看 /etc 且不分节：键写在错误节假 PASS，/run、/usr/lib
 * 的坏 drop-in 看不见。systemd 语义：主文件 /etc > /run >
 * /usr/lib > /lib 首个存在者；drop-in 四层同名高优先级掩盖、
 * 字典序合并后值胜；空值重置为默认（不回落主文件）。 */
static char *systemd_kv_in_section(const char *content, const char *section,
                                   const char *key, int *found)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *result = NULL;
    *found = 0;
    int in_section = 0;
    size_t kl = strlen(key);
    for (int i = 0; i < n; i++) {
        const char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (*q == '[') {
            const char *e = strchr(q, ']');
            if (e) {
                size_t sl = (size_t)(e - q - 1);
                in_section = strlen(section) == sl &&
                             strncmp(q + 1, section, sl) == 0;
                continue;
            }
        }
        if (!in_section) continue;
        if (*q == '#' || *q == ';' || *q == '\0') continue;
        if (strncasecmp(q, key, kl) != 0) continue;
        const char *v = q + kl;
        while (*v == ' ' || *v == '\t') v++;
        if (*v != '=') continue;
        v++;
        while (*v == ' ' || *v == '\t') v++;
        const char *ve = v + strlen(v);
        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t' || ve[-1] == '\r')) ve--;
        free(result);
        result = xstrndup(v, (size_t)(ve - v));
        *found = 1;
    }
    free_lines(lines, n);
    return result;
}

char *ccs_systemd_effective_kv(const char *conf_name,
                                     const char *section, const char *key)
{
    static const char *const roots[] = {
        "/etc/systemd", "/run/systemd", "/usr/lib/systemd",
        "/lib/systemd", NULL
    };
    char *result = NULL;
    int have = 0;
    /* 主文件：首个存在层 */
    for (int r = 0; roots[r]; r++) {
        char *path = str_fmt("%s/%s", roots[r], conf_name);
        char *content = NULL;
        int ok = v2_read(path, &content) == 0;
        free(path);
        if (!ok) continue;
        int found = 0;
        char *v = systemd_kv_in_section(content, section, key, &found);
        free(content);
        if (found) { result = v; have = 1; }
        break;
    }
    /* drop-in：同名掩盖（高优先级先登记），字典序应用 */
    struct strvec names = {0}, paths = {0};
    for (int r = 0; roots[r]; r++) {
        char *dir = str_fmt("%s/%s.d", roots[r], conf_name);
        char **list = NULL;
        size_t nn = 0;
        char *rd = rp_alloc(dir);
        int rc = eng_listdir(rd, &list, &nn);
        free(rd);
        if (rc == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(list[i], ".conf")) continue;
                int masked = 0;
                for (size_t k = 0; k < names.n; k++)
                    if (strcmp(names.v[k], list[i]) == 0) masked = 1;
                if (masked) continue;
                sv_push_dup(&names, list[i]);
                sv_push(&paths, str_fmt("%s/%s", dir, list[i]));
            }
            eng_listdir_free(list, nn);
        }
        free(dir);
    }
    for (size_t a = 0; a < names.n; a++)
        for (size_t b = a + 1; b < names.n; b++)
            if (strcmp(names.v[a], names.v[b]) > 0) {
                char *tmp = names.v[a]; names.v[a] = names.v[b]; names.v[b] = tmp;
                tmp = paths.v[a]; paths.v[a] = paths.v[b]; paths.v[b] = tmp;
            }
    for (size_t i = 0; i < paths.n; i++) {
        char *content = NULL;
        if (v2_read(paths.v[i], &content) != 0) continue;
        int found = 0;
        char *v = systemd_kv_in_section(content, section, key, &found);
        free(content);
        if (found) {
            free(result);
            if (v && *v) { result = v; have = 1; }
            else { free(v); result = NULL; have = 0; } /* 空值重置 */
        }
    }
    sv_free(&names);
    sv_free(&paths);
    return have ? result : NULL;
}

int ccs_ini_get(const char *content, const char *section, const char *key,
                char *val, size_t vsz)
{
    if (!content) return 0;
    int n = 0, found = 0, in = !section || !*section;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (*q == '[') {
            const char *e = strchr(q, ']');
            if (e) {
                size_t sl = (size_t)(e - q - 1);
                in = strlen(section) == sl &&
                     strncasecmp(q + 1, section, sl) == 0;
                continue;
            }
        }
        if (!in || !line_is_data(lines[i])) continue;
        q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        size_t kl = strlen(key);
        if (strncasecmp(q, key, kl) != 0) continue;
        const char *v = q + kl;
        while (*v == ' ' || *v == '\t') v++;
        if (*v != '=') continue;
        v++;
        while (*v == ' ' || *v == '\t') v++;
        char *tmp = xstrdup(v);
        snprintf(val, vsz, "%s", trim(tmp));
        free(tmp);
        found = 1; /* 末值胜 */
    }
    free_lines(lines, n);
    return found;
}

int ccs_comment_later_dropins(struct txn *t, const char *dir_orig,
                              const char *our_name, const char *suffix,
                              const char *bad_ere)
{
    char **names = NULL; size_t nn = 0;
    char *rd = rp_alloc(dir_orig);
    if (eng_listdir(rd, &names, &nn) != 0) { free(rd); return 0; }
    free(rd);
    int queued = 0;
    for (size_t i = 0; i < nn; i++) {
        if (strcmp(names[i], our_name) <= 0) continue;
        if (suffix && !ends_with(names[i], suffix)) continue;
        char *orig = str_fmt("%s/%s", dir_orig, names[i]);
        char *c = NULL;
        char *rp = rp_alloc(orig);
        if (eng_read(rp, &c, NULL) == 0 && c) {
            int n = 0, bad = 0;
            char **lines = split_lines(c, &n);
            for (int j = 0; j < n; j++)
                if (line_is_data(lines[j]) && ere_match(bad_ere, lines[j], 1))
                    bad = 1;
            free_lines(lines, n);
            if (bad) {
                txn_queue_fs_comment(t, rp, bad_ere);
                queued = 1;
            }
        }
        free(c); free(rp); free(orig);
    }
    eng_listdir_free(names, nn);
    return queued;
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
    /* deep51 B-P1-6: masked/masked-runtime units queue
     * both unmask layers before enable */
    ccs_queue_svc_ensure_enabled(t, unit, 0);
}

/* modprobe 禁用判定（cx 重写）：kmod 语义——/etc/modprobe.d >
 * /run/modprobe.d > /usr/lib/modprobe.d（同名文件高优先级掩盖），
 * 全部 *.conf 按字典序合并、后出现的 install 覆盖先出现的；
 * /etc/modprobe.conf 最先读。旧实现子串判定：/bin/falsey、
 * "install cramfs /sbin/modprobe cramfs # /bin/true" 都假 PASS，
 * 且只看 /etc 一层。禁用 = 有效 install 命令首 token 精确为
 * true/false（/bin、/usr/bin 或裸名）且无额外参数。模块名
 * '-'/'_' 等价归一。 */
static int mod_name_eq(const char *a, const char *b)
{
    while (*a && *b) {
        char ca = *a == '-' ? '_' : *a;
        char cb = *b == '-' ? '_' : *b;
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == *b;
}

/* 解析一行 install 指令：命中 mod 时返回命令首 token 是否
 * true/false 且无参（1=禁用，0=未禁用），未命中返回 -1。 */
static int modprobe_line_state(const char *line, const char *mod)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '#' || *p == '\0') return -1;
    if (strncmp(p, "install", 7) != 0) return -1;
    p += 7;
    if (*p != ' ' && *p != '\t') return -1;
    while (*p == ' ' || *p == '\t') p++;
    const char *me = p;
    while (*me && *me != ' ' && *me != '\t') me++;
    char name[128];
    size_t nl = (size_t)(me - p);
    if (nl == 0 || nl >= sizeof(name)) return -1;
    memcpy(name, p, nl);
    name[nl] = '\0';
    if (!mod_name_eq(name, mod)) return -1;
    p = me;
    while (*p == ' ' || *p == '\t') p++;
    const char *ce = p;
    while (*ce && *ce != ' ' && *ce != '\t' && *ce != '#') ce++;
    char cmd[PATH_MAX];
    size_t cl = (size_t)(ce - p);
    if (cl == 0 || cl >= sizeof(cmd)) return 0;
    memcpy(cmd, p, cl);
    cmd[cl] = '\0';
    const char *base = strrchr(cmd, '/');
    base = base ? base + 1 : cmd;
    if (strcmp(base, "true") != 0 && strcmp(base, "false") != 0) return 0;
    if (strcmp(cmd, "true") != 0 && strcmp(cmd, "false") != 0 &&
        strcmp(cmd, "/bin/true") != 0 && strcmp(cmd, "/bin/false") != 0 &&
        strcmp(cmd, "/usr/bin/true") != 0 && strcmp(cmd, "/usr/bin/false") != 0)
        return 0;
    /* dx: shell compound after true is not disabled
     * (kmod runs install via shell) */
    {
        const char *rest = ce;
        while (*rest && *rest != '#') {
            if (strchr(";|&$`><\n", *rest)) return 0;
            rest++;
        }
    }
    return 1;
}

static int modprobe_file_state(const char *abs, const char *mod, int *state)
{
    char *content = NULL;
    if (v2_read(abs, &content) != 0) return 0;
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        int st = modprobe_line_state(lines[i], mod);
        if (st >= 0) *state = st;
    }
    free_lines(lines, n);
    free(content);
    return 1;
}

static int v2_module_disabled(const char *mod)
{
    int state = 0;
    modprobe_file_state("/etc/modprobe.conf", mod, &state);
    static const char *const dirs[] = {
        "/etc/modprobe.d", "/run/modprobe.d",
        "/usr/local/lib/modprobe.d",
        "/usr/lib/modprobe.d", "/lib/modprobe.d", NULL
    };
    /* 收集未被掩盖的 *.conf：同名只取最高优先级目录的一份。 */
    struct strvec names = {0}, paths = {0};
    for (int d = 0; dirs[d]; d++) {
        char **list = NULL;
        size_t nn = 0;
        char *rd = rp_alloc(dirs[d]);
        int rc = eng_listdir(rd, &list, &nn);
        free(rd);
        if (rc != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(list[i], ".conf")) continue;
            int masked = 0;
            for (size_t k = 0; k < names.n; k++)
                if (strcmp(names.v[k], list[i]) == 0) masked = 1;
            if (masked) continue;
            sv_push_dup(&names, list[i]);
            char *path = str_fmt("%s/%s", dirs[d], list[i]);
            sv_push(&paths, path);
        }
        eng_listdir_free(list, nn);
    }
    /* 字典序合并，后者覆盖。 */
    for (size_t a = 0; a < names.n; a++)
        for (size_t b = a + 1; b < names.n; b++)
            if (strcmp(names.v[a], names.v[b]) > 0) {
                char *tmp = names.v[a]; names.v[a] = names.v[b]; names.v[b] = tmp;
                tmp = paths.v[a]; paths.v[a] = paths.v[b]; paths.v[b] = tmp;
            }
    for (size_t i = 0; i < paths.n; i++)
        modprobe_file_state(paths.v[i], mod, &state);
    sv_free(&names);
    sv_free(&paths);
    return state;
}

static void v2_fix_modules(struct txn *t, const char *const *mods)
{
    /* dx: comment install lines in files sorting after
     * 99-zzz-ccs-audit.conf (they would override ours) */
    {
        static const char *const dirs[] = {
            "/etc/modprobe.d", "/run/modprobe.d",
            "/usr/local/lib/modprobe.d",
            "/usr/lib/modprobe.d", "/lib/modprobe.d", NULL };
        for (int d = 0; dirs[d]; d++) {
            char **names = NULL; size_t nn = 0;
            char *rd = rp_alloc(dirs[d]);
            if (eng_listdir(rd, &names, &nn) == 0) {
                for (size_t i = 0; i < nn; i++) {
                    if (!ends_with(names[i], ".conf")) continue;
                    if (strcmp(names[i], "99-zzz-ccs-audit.conf") <= 0)
                        continue;
                    char *path = str_fmt("%s/%s", dirs[d], names[i]);
                    for (int m = 0; mods[m]; m++) {
                        if (v2_module_disabled(mods[m])) continue;
                        char *pat = str_fmt(
                            "^[[:space:]]*install[[:space:]]+%s([[:space:]]|$)",
                            mods[m]);
                        txn_queue_fs_comment(t, RP(path), pat);
                        free(pat);
                    }
                    free(path);
                }
                eng_listdir_free(names, nn);
            }
            free(rd);
        }
    }
    for (int i = 0; mods[i]; i++) {
        if (v2_module_disabled(mods[i])) continue;
        char *line = str_fmt("install %s /bin/true", mods[i]);
        /* 99-zzz 字典序靠后，避免被后排序文件的 install 覆盖。 */
        txn_queue_fs_append(t, RP("/etc/modprobe.d/99-zzz-ccs-audit.conf"), line);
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
struct v2_hits { struct v2_hit *v; int n, cap; int truncated;
                 int cap_start; /* deep16 B-P2-5：本顶层目录 cap 起点 */ };

static void v2_hits_free(struct v2_hits *h)
{
    for (int i = 0; i < h->n; i++) free(h->v[i].orig);
    free(h->v);
    h->v = NULL; h->n = 0; h->cap = 0;
}

/* deep14 C：v2_walk 原无条目上限，大树可拖死全轮；现 20000 封顶
 * 并置 truncated，消费方 WARN 不得假 PASS（fail-closed）。 */
#define V2_WALK_CAP 20000
static void v2_walk(const char *orig_base, int depth, struct v2_hits *hits)
{
    /* deep16 B-P2-5：cap 按顶层目录分别预算（/home 吃满不得饿死
     * /srv）；depth 超限先探目录——空目录无遗漏不算截断，
     * 有非点条目被跳过才算。 */
    if (depth == 0) hits->cap_start = hits->n;
    if (hits->n - hits->cap_start >= V2_WALK_CAP) {
        hits->truncated = 1;
        return;
    }
    char *real = rp_alloc(orig_base);
    DIR *d = opendir(real);
    free(real);
    if (!d) { if (errno != ENOENT) hits->truncated = 1; return; }
    if (depth > 4) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 ||
                strcmp(de->d_name, "..") == 0) continue;
            hits->truncated = 1;
            break;
        }
        closedir(d);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (hits->n - hits->cap_start >= V2_WALK_CAP) {
            hits->truncated = 1;
            break;
        }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *orig = str_fmt("%s/%s", orig_base, de->d_name);
        char *rp = rp_alloc(orig);
        struct stat st;
        if (lstat(rp, &st) != 0) hits->truncated = 1;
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
        /* cz：disk_full/error 缺省 suspend 静默停审计，ignore
         * 同；halt/single 停机类与 CP 冲突不认，fix 写 syslog */
        {"disk_full_action", (const char *const []){"syslog", "exec", "rotate", NULL}},
        {"disk_error_action", (const char *const []){"syslog", "exec", "rotate", NULL}},
        {NULL, NULL}
    };
    for (int i = 0; keys[i].key; i++) {
        char *v = v2_kv_last("/etc/audit/auditd.conf", keys[i].key);
        if (!v || !*v) {
            findings_add(out, F_FAIL, "auditd %s 未设置", keys[i].key);
            free(v);
            continue;
        }
        if (!keys[i].ok) {
            /* cz：action_mail_acct 须为账户名或邮箱形态，
             * 任意非空（含空格/特殊字符）不算已设置 */
            int acct_ok = 1;
            for (const char *q = v; *q; q++) {
                char ch = *q;
                if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
                      ch == '-' || ch == '@' || ch == '+'))
                    acct_ok = 0;
            }
            if (acct_ok) findings_add(out, F_PASS, "auditd %s=%s 已设置", keys[i].key, v);
            else findings_add(out, F_FAIL, "auditd %s=%s 不是合法账户/邮箱", keys[i].key, v);
        } else {
            int ok = 0;
            for (int j = 0; keys[i].ok[j]; j++)
                if (strcasecmp(v, keys[i].ok[j]) == 0) ok = 1;
            if (ok) findings_add(out, F_PASS, "auditd %s=%s 符合目标", keys[i].key, v);
            else findings_add(out, F_FAIL, "auditd %s=%s 不符合目标", keys[i].key, v);
        }
        free(v);
    }
    /* deep14 F CIS 6.2.2.x：日志量数值键（max_log_file>=8 MB、
     * num_logs>=5、space_left/admin_space_left 已设）。只查下限/
     * 已设，不写死 CIS 示例值；admin_space_left_action=halt 类
     * 停机动作与 CP 冲突维持 syslog（见 fix 注释），6.2.2.3
     * 对照表标不适用。 */
    {
        static const struct { const char *key; long min; } nums[] = {
            {"max_log_file", 8}, {"num_logs", 5},
            {"space_left", 1}, {"admin_space_left", 1}, {NULL, 0}
        };
        for (int i = 0; nums[i].key; i++) {
            char *v = v2_kv_last("/etc/audit/auditd.conf", nums[i].key);
            long x = -1;
            if (v) { char *e = NULL; long y = strtol(v, &e, 10);
                     if (e != v && e && !*e) x = y; }
            if (x >= nums[i].min)
                findings_add(out, F_PASS, "auditd %s=%ld 符合目标（>=%ld）",
                             nums[i].key, x, nums[i].min);
            else
                findings_add(out, F_FAIL, "auditd %s=%s 不符合目标（>=%ld）",
                             nums[i].key, v ? v : "未设置", nums[i].min);
            free(v);
        }
    }
    {
        char *a = v2_kv_last("/etc/audit/auditd.conf", "space_left");
        char *b = v2_kv_last("/etc/audit/auditd.conf", "admin_space_left");
        long av = a ? strtol(a, NULL, 10) : -1;
        long bv = b ? strtol(b, NULL, 10) : -1;
        if (av > 0 && bv > 0 && av <= bv)
            findings_add(out, F_FAIL,
                "auditd space_left=%ld 须大于 admin_space_left=%ld（阈值关系，fix 将抬高 space_left）",
                av, bv);
        free(a); free(b);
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
    if (!rules) {
        findings_add(out, F_WARN, "未发现 audit 规则文件，建议按 CIS 4.1.3 配置 rules.d");
    } else {
        /* cz：规则内容判定——空/全注释不算，-e 0 生效值
         * （rules.d 字典序合并、后值胜）= 审计被禁用 FAIL。
         * audit.rules 与 rules.d 并存时 augenrules 以 rules.d
         * 生成 audit.rules，此处两处都读、-e 取最后出现。 */
        int rule_lines = 0, e_val = -1;
        struct strvec rfiles = {0};
        if (v2_exists("/etc/audit/audit.rules"))
            sv_push_dup(&rfiles, "/etc/audit/audit.rules");
        {
            char **names = NULL; size_t nn = 0;
            char *rd = rp_alloc("/etc/audit/rules.d");
            if (eng_listdir(rd, &names, &nn) == 0) {
                for (size_t a = 0; a < nn; a++)
                    for (size_t b = a + 1; b < nn; b++)
                        if (strcmp(names[a], names[b]) > 0) {
                            char *tmp = names[a]; names[a] = names[b]; names[b] = tmp;
                        }
                for (size_t i = 0; i < nn; i++)
                    if (ends_with(names[i], ".rules"))
                        sv_push(&rfiles, str_fmt("/etc/audit/rules.d/%s", names[i]));
                eng_listdir_free(names, nn);
            }
            free(rd);
        }
        for (size_t f = 0; f < rfiles.n; f++) {
            char *rc2 = NULL;
            if (v2_read(rfiles.v[f], &rc2) != 0) continue;
            int rn = 0;
            char **rl = split_lines(rc2, &rn);
            for (int i = 0; i < rn; i++) {
                if (!line_is_data(rl[i])) continue;
                const char *q = rl[i];
                while (*q == ' ' || *q == '\t') q++;
                if (strncmp(q, "-e", 2) == 0 &&
                    (q[2] == ' ' || q[2] == '\t'))
                    e_val = atoi(q + 2);
                else if (strncmp(q, "-D", 2) == 0 &&
                         (q[2] == '\0' || q[2] == ' ' || q[2] == '\t'))
                    rule_lines = 0; /* dw: -D deletes prior rules */
                else if (*q == '-')
                    rule_lines++;
            }
            free_lines(rl, rn);
            free(rc2);
        }
        sv_free(&rfiles);
        if (e_val == 0)
            findings_add(out, F_FAIL, "audit 规则含生效 -e 0（审计被禁用）");
        else if (rule_lines == 0)
            findings_add(out, F_WARN, "audit 规则文件存在但无实际规则（空/全注释）");
        else
            findings_add(out, F_PASS, "audit 规则已配置（%d 条规则%s）", rule_lines,
                         e_val == 2 ? "，-e 2 不可变" : "");
    }
    int en = v2_svc_enabled("auditd");
    if (en == 1) findings_add(out, F_PASS, "auditd 服务已启用");
    else findings_add(out, F_WARN, "auditd 服务未启用或状态无法判定（enabled=%d）", en);
    return 0;
}

static int fix_auditd_config(struct txn *t)
{
    if (!v2_dir_exists("/etc/audit")) {
        /* deep14 B：auditd 缺失容错装包（失败不回滚配置写入） */
        if (eng_probe()->pkg != PKG_APT) return 2;
        const char *pkgs[] = {"auditd", "audispd-plugins"};
        const char *ldd = cfg_get("core", "local_deb_dir");
        ccs_queue_pkg_install_guarded(t, pkgs, 2, (ldd && *ldd) ? ldd : NULL, 1, 0);
    }
    /* deep15 P1-13: 只补缺失/不合规，不降级已有合规值
     * （email/exec/rotate 等保留）；halt 停机动作改 syslog。 */
    {
        const struct { const char *key, *line;
                              const char *const *ok; } kv[] = {
            {"space_left_action", "space_left_action = syslog",
             (const char *const []){"email", "syslog", "exec", NULL}},
            {"admin_space_left_action", "admin_space_left_action = syslog",
             (const char *const []){"syslog", "email", "exec", "rotate", NULL}},
            {"max_log_file_action", "max_log_file_action = keep_logs",
             (const char *const []){"rotate", "keep_logs", NULL}},
            {"disk_full_action", "disk_full_action = syslog",
             (const char *const []){"syslog", "exec", "rotate", NULL}},
            {"disk_error_action", "disk_error_action = syslog",
             (const char *const []){"syslog", "exec", "rotate", NULL}},
            {NULL, NULL, NULL}
        };
        for (int i = 0; kv[i].key; i++) {
            char *v = v2_kv_last("/etc/audit/auditd.conf", kv[i].key);
            int ok = 0;
            if (v && *v)
                for (int j = 0; kv[i].ok[j]; j++)
                    if (strcasecmp(v, kv[i].ok[j]) == 0) ok = 1;
            free(v);
            if (!ok)
                txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"),
                                 kv[i].key, kv[i].line);
        }
        char *v = v2_kv_last("/etc/audit/auditd.conf", "action_mail_acct");
        int acct_ok = v && *v;
        if (acct_ok)
            for (const char *q = v; *q; q++) {
                char ch = *q;
                if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
                      ch == '-' || ch == '@' || ch == '+'))
                    acct_ok = 0;
            }
        if (!acct_ok)
            txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"),
                             "action_mail_acct", "action_mail_acct = root");
        free(v);
    }
    /* deep14 F：数值键只补缺失/过小（不下调已有更大值，幂等） */
    {
        static const struct { const char *key; long min; const char *line; } nums[] = {
            {"max_log_file", 8, "max_log_file = 32"},
            {"num_logs", 5, "num_logs = 5"}, {NULL, 0, NULL}
        };
        for (int i = 0; nums[i].key; i++) {
            char *v = v2_kv_last("/etc/audit/auditd.conf", nums[i].key);
            long x = -1;
            if (v) { char *e = NULL; long y = strtol(v, &e, 10);
                     if (e != v && e && !*e) x = y; }
            free(v);
            if (x < nums[i].min)
                txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"),
                                 nums[i].key, nums[i].line);
        }
        /* deep16 B-P1-7：space_left > admin_space_left 关系收敛。
         * 旧 fix 只补下限，60/75 永不收敛。先算最终值再各写一次：
         * 缺失/无效取默认 75/50；关系不成立时 space=admin+25
         *（且不低于默认 75）。 */
        long sp = -1, ad = -1;
        char *vs = v2_kv_last("/etc/audit/auditd.conf", "space_left");
        char *va = v2_kv_last("/etc/audit/auditd.conf", "admin_space_left");
        if (vs) { char *e = NULL; long y = strtol(vs, &e, 10);
                  if (e != vs && e && !*e) sp = y; }
        if (va) { char *e = NULL; long y = strtol(va, &e, 10);
                  if (e != va && e && !*e) ad = y; }
        free(vs); free(va);
        long fsp = sp >= 1 ? sp : 75;
        long fad = ad >= 1 ? ad : 50;
        if (fsp <= fad) fsp = fad + 25 > 75 ? fad + 25 : 75;
        if (fsp != sp) {
            char line[64];
            snprintf(line, sizeof(line), "space_left = %ld", fsp);
            txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"),
                             "space_left", line);
        }
        if (fad != ad) {
            char line[64];
            snprintf(line, sizeof(line), "admin_space_left = %ld", fad);
            txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"),
                             "admin_space_left", line);
        }
    }
    {
        /* cz：-e 0 行注释掉（audit.rules 与 rules.d 全扫）；
         * 无实际规则时补一条 identity 规则。 */
        struct strvec rfiles = {0};
        if (v2_exists("/etc/audit/audit.rules"))
            sv_push_dup(&rfiles, "/etc/audit/audit.rules");
        char **names = NULL; size_t nn = 0;
        char *rd = rp_alloc("/etc/audit/rules.d");
        if (eng_listdir(rd, &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++)
                if (ends_with(names[i], ".rules"))
                    sv_push(&rfiles, str_fmt("/etc/audit/rules.d/%s", names[i]));
            eng_listdir_free(names, nn);
        }
        free(rd);
        int rule_lines = 0;
        for (size_t f = 0; f < rfiles.n; f++) {
            char *rc2 = NULL;
            if (v2_read(rfiles.v[f], &rc2) == 0) {
                int rn = 0;
                char **rl = split_lines(rc2, &rn);
                for (int i = 0; i < rn; i++) {
                    if (!line_is_data(rl[i])) continue;
                    const char *q = rl[i];
                    while (*q == ' ' || *q == '\t') q++;
                    if (strncmp(q, "-D", 2) == 0 &&
                        (q[2] == '\0' || q[2] == ' ' || q[2] == '\t'))
                        rule_lines = 0;
                    else if (*q == '-' && strncmp(q, "-e", 2) != 0) rule_lines++;
                }
                free_lines(rl, rn);
                free(rc2);
            }
            txn_queue_fs_comment(t, RP(rfiles.v[f]),
                                 "^[[:space:]]*-e[[:space:]]+0([[:space:]]|$)");
            /* dw: trailing -D wipes rules; comment -D lines
             * (initial -D loss only affects reload clearing) */
            if (rule_lines == 0)
                txn_queue_fs_comment(t, RP(rfiles.v[f]),
                                     "^[[:space:]]*-D([[:space:]]|$)");
        }
        sv_free(&rfiles);
        if (rule_lines == 0) {
            char *rd2 = rp_alloc("/etc/audit/rules.d");
            const char *av[] = {"mkdir", "-p", rd2, NULL};
            struct txn_step st; memset(&st, 0, sizeof(st));
            st.argv = av; st.onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t, &st, 1, 1);
            free(rd2);
            txn_queue_fs_append(t, RP("/etc/audit/rules.d/ccs-audit.rules"), "-w /etc/passwd -p wa -k identity");
        }
    }
    v2_queue_svc_enable(t, "auditd");
    return 0;
}

/* ================= v2-2. cron_at_permissions cron/at 权限 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.1.1-5.1.9 */
static const struct mode_ent V2_CRON_MODES[] = {
    {"/etc/crontab", 0600, 1}, {"/etc/cron.hourly", 0700, 1},
    {"/etc/cron.daily", 0700, 1}, {"/etc/cron.weekly", 0700, 1},
    {"/etc/cron.monthly", 0700, 1}, {"/etc/cron.yearly", 0700, 1},
    {"/etc/cron.d", 0700, 1},
    {"/etc/cron.allow", 0640, 1}, {"/etc/cron.deny", 0640, 1},
    {"/etc/at.allow", 0640, 1}, {"/etc/at.deny", 0640, 1}, {NULL, 0, 0}
};

/* deep14：cron.allow/at.allow 只留 root（缺失=默认全员可用或
 * deny 语义，正式轮收敛为显式 root-only）。返回 1 内容已是
 * 仅 root、0 需修、-1 缺失。 */
/* deep26 A-P1-6：scenario 声明必需 cron/at 用户时 allow 文件
 * 保留 root+声明用户（分层按配置），未声明维持 root-only。 */
static char **cron_at_required_users(const char *path, int *n_out)
{
    const char *key = strstr(path, "at.allow")
                          ? "required_at_users" : "required_cron_users";
    if (!ccs_scenario_declared_trusted(key)) { *n_out = 0; return NULL; }
    return cfg_get_list("scenario", key, n_out);
}
static int cron_allow_root_only(const char *path)
{
    char *c = NULL;
    if (v2_read(path, &c) != 0) return -1;
    int nreq = 0;
    char **req = cron_at_required_users(path, &nreq);
    int n = 0, seen_root = 0, bad = 0;
    char **lines = split_lines(c, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *t = trim(lines[i]);
        if (strcmp(t, "root") == 0) seen_root = 1;
        else if (!(req && cfg_list_has(req, nreq, t))) bad = 1;
    }
    /* 声明用户缺席同样未收敛（必需任务会被打死） */
    for (int i = 0; i < nreq; i++) {
        int seen = 0;
        for (int j = 0; j < n; j++)
            if (line_is_data(lines[j]) &&
                strcmp(trim(lines[j]), req[i]) == 0)
                seen = 1;
        if (!seen) bad = 1;
    }
    free_lines(lines, n);
    free(c);
    cfg_free_list(req, nreq);
    return seen_root && !bad ? 1 : 0;
}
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
    {
        static const char *const allow_files[2] = {
            "/etc/cron.allow", "/etc/at.allow"
        };
        for (int i = 0; i < 2; i++) {
            int st = cron_allow_root_only(allow_files[i]);
            checked++;
            if (st == 1)
                findings_add(out, F_PASS, "%s 仅含 root", allow_files[i]);
            else if (st == 0) {
                findings_add(out, F_FAIL,
                             "%s 含 root 之外用户或为空（目标只留 root）",
                             allow_files[i]);
                bad++;
            } else {
                findings_add(out, F_FAIL,
                             "%s 缺失（目标显式只留 root，fix 将创建）",
                             allow_files[i]);
                bad++;
            }
        }
    }
    if (checked == 0) {
        findings_add(out, F_UNSUPPORTED, "未发现任何 cron/at 基线路径，无法判定");
        return 0;
    }
    /* deep14 F CIS 2.4.1.1：cron 守护进程须启用（审计/完整性
     * 定期任务依赖）。只 enable 不 start 抢跑（fix 同口径）。 */
    if (v2_svc_enabled("cron") == 1)
        findings_add(out, F_PASS, "cron 服务已启用");
    else {
        findings_add(out, F_FAIL, "cron 服务未启用（CIS 2.4.1.1，fix 将 enable）");
        bad++;
    }
    if (bad == 0) findings_add(out, F_PASS, "cron/at 基线 %d 个路径权限全部符合", checked);
    return 0;
}

static int fix_cron_at_permissions(struct txn *t)
{
    int queued = 0;
    {
        static const char *const allow_files[2] = {
            "/etc/cron.allow", "/etc/at.allow"
        };
        for (int i = 0; i < 2; i++) {
            if (cron_allow_root_only(allow_files[i]) != 1) {
                int nreq = 0;
                char **req = cron_at_required_users(allow_files[i], &nreq);
                struct sbuf sb;
                sb_init(&sb);
                sb_add(&sb, "root\n");
                for (int k = 0; k < nreq; k++) {
                    if (strcmp(req[k], "root") == 0) continue;
                    sb_add(&sb, req[k]);
                    sb_add(&sb, "\n");
                }
                txn_queue_fs_write(t, RP(allow_files[i]),
                                   sb.buf ? sb.buf : "root\n");
                sb_free(&sb);
                cfg_free_list(req, nreq);
                char *rp = rp_alloc(allow_files[i]);
                v2_queue_chmod_octal(t, rp, 0640);
                free(rp);
                queued = 1;
            }
        }
    }
    for (int i = 0; V2_CRON_MODES[i].path; i++) {
        struct stat st;
        if (v2_stat(V2_CRON_MODES[i].path, &st) != 0) continue;
        unsigned cur = (unsigned)(st.st_mode & 07777);
        if (cur & ~V2_CRON_MODES[i].mode) {
            char *rp = rp_alloc(V2_CRON_MODES[i].path);
            v2_queue_chmod_octal(t, rp, cur & V2_CRON_MODES[i].mode);
            free(rp);
            queued = 1;
        }
    }
    if (v2_svc_enabled("cron") != 1) {
        v2_queue_svc_enable(t, "cron");
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= v2-3. coredump_disabled 核心转储禁用 =================
 * 来源：CIS 1.5.2 / systemd coredump.conf 文档 / limits.conf 最佳实践 */
static int v2_dir_data_contains(const char *, const char *, const char *);

/* de：pam_limits core 有效值模型——limits.conf 后 limits.d
 * *.conf 字典序、行序后胜；* 不覆盖 root，须分别判定；
 * type hard 或 -；具体用户/组域 hard core 非 0 即该主体
 * 可转储。旧子串 "hard core 0" 把 alice 行、01、后行覆盖
 * 全误判。返回 bitmask：1=* 未 0，2=root 未 0，4=具体域坏。 */
static int limits_core_bad_mask(void)
{
    int star = -2, root = -2, specific_bad = 0; /* -2 未设 */
    struct strvec files = {0};
    sv_push_dup(&files, "/etc/security/limits.conf");
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/security/limits.d"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++)
            for (size_t j = i + 1; j < nn; j++)
                if (strcmp(names[i], names[j]) > 0) {
                    char *tmp = names[i]; names[i] = names[j]; names[j] = tmp;
                }
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(names[i], ".conf")) continue;
            char *path = str_fmt("/etc/security/limits.d/%s", names[i]);
            sv_push_dup(&files, path);
            free(path);
        }
        eng_listdir_free(names, nn);
    }
    for (size_t f = 0; f < files.n; f++) {
        char *content = NULL;
        if (v2_read(files.v[f], &content) != 0) continue;
        int n = 0;
        char **lines = split_lines(content, &n);
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i])) continue;
            char dom[128], typ[32], item[32], val[64];
            if (line_token(lines[i], 0, dom, sizeof(dom)) != 0 ||
                line_token(lines[i], 1, typ, sizeof(typ)) != 0 ||
                line_token(lines[i], 2, item, sizeof(item)) != 0 ||
                line_token(lines[i], 3, val, sizeof(val)) != 0)
                continue;
            if (strcmp(item, "core") != 0) continue;
            if (strcmp(typ, "hard") != 0 && strcmp(typ, "-") != 0)
                continue;
            int v;
            if (strcasecmp(val, "unlimited") == 0 ||
                strcasecmp(val, "infinity") == 0 || strcmp(val, "-1") == 0)
                v = -1;
            else {
                char *end = NULL;
                long x = strtol(val, &end, 10);
                if (!end || *end) continue;
                v = x > 0 ? 1 : 0;
            }
            if (strcmp(dom, "*") == 0) star = v;
            else if (strcmp(dom, "root") == 0) root = v;
            else if (v != 0) specific_bad = 1;
            else if (specific_bad) {
                /* 具体域后行 0 不能证明前坏行被同域覆盖，
                 * 保守保留（fix 注释全部坏行后收敛） */
            }
        }
        free_lines(lines, n);
        free(content);
    }
    sv_free(&files);
    int mask = 0;
    if (star != 0) mask |= 1;
    if (root != 0) mask |= 2;
    if (specific_bad) mask |= 4;
    return mask;
}

static int scan_coredump_disabled(struct findings *out)
{
    char *v = ccs_systemd_effective_kv("coredump.conf", "Coredump", "Storage");
    if (v && strcasecmp(v, "none") == 0) findings_add(out, F_PASS, "coredump Storage=none");
    else findings_add(out, F_FAIL, "coredump Storage 未设为 none（当前 %s）", v ? v : "未设置");
    free(v);
    v = ccs_systemd_effective_kv("coredump.conf", "Coredump", "ProcessSizeMax");
    if (v && strcmp(v, "0") == 0) findings_add(out, F_PASS, "coredump ProcessSizeMax=0");
    else findings_add(out, F_FAIL, "coredump ProcessSizeMax 未设为 0（当前 %s）", v ? v : "未设置");
    free(v);
    int lim_mask = limits_core_bad_mask();
    if (lim_mask == 0)
        findings_add(out, F_PASS, "limits hard core 有效值：* 与 root 均为 0、无具体域放行");
    else
        findings_add(out, F_FAIL,
                     "limits hard core 未全 0（%s%s%s）",
                     lim_mask & 1 ? "* 未 0 " : "",
                     lim_mask & 2 ? "root 未 0（* 不覆盖 root）" : "",
                     lim_mask & 4 ? "具体用户/组域 core 非 0" : "");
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
    if (limits_core_bad_mask() != 0) {
        /* de：注释全部坏 core 行（limits.conf+limits.d），
         * 再写 99-zzz drop-in 钉 * 与 root 0 */
        txn_queue_fs_comment(t, RP("/etc/security/limits.conf"),
            "^[[:space:]]*[^#[:space:]][^[:space:]]*[[:space:]]+(hard|-)[[:space:]]+core[[:space:]]+(unlimited|infinity|-1|[1-9][0-9]*)");
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP("/etc/security/limits.d"), &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".conf")) continue;
                if (strcmp(names[i], "99-zzz-ccs-audit-core.conf") == 0)
                    continue;
                char *path = str_fmt("/etc/security/limits.d/%s", names[i]);
                char *rp = rp_alloc(path);
                txn_queue_fs_comment(t, rp,
                    "^[[:space:]]*[^#[:space:]][^[:space:]]*[[:space:]]+(hard|-)[[:space:]]+core[[:space:]]+(unlimited|infinity|-1|[1-9][0-9]*)");
                free(rp);
                free(path);
            }
            eng_listdir_free(names, nn);
        }
        txn_queue_fs_write(t, RP("/etc/security/limits.d/99-zzz-ccs-audit-core.conf"),
                           "* hard core 0\nroot hard core 0\n");
        ccs_comment_later_dropins(t, "/etc/security/limits.d",
            "99-zzz-ccs-audit-core.conf", ".conf",
            "core[[:space:]]+(unlimited|infinity|-1|[1-9])");
    }
    txn_queue_fs_write(t, RP("/etc/systemd/coredump.conf.d/99-zzz-ccs-audit.conf"),
                       "[Coredump]\nStorage=none\nProcessSizeMax=0\n");
    ccs_comment_later_dropins(t, "/etc/systemd/coredump.conf.d",
        "99-zzz-ccs-audit.conf", ".conf",
        "^[[:space:]]*(Storage|ProcessSizeMax)[[:space:]]*=");
    ccs_comment_later_dropins(t, "/run/systemd/coredump.conf.d",
        "99-zzz-ccs-audit.conf", ".conf",
        "^[[:space:]]*(Storage|ProcessSizeMax)[[:space:]]*=");
    ccs_comment_later_dropins(t, "/usr/lib/systemd/coredump.conf.d",
        "99-zzz-ccs-audit.conf", ".conf",
        "^[[:space:]]*(Storage|ProcessSizeMax)[[:space:]]*=");
    ccs_comment_later_dropins(t, "/lib/systemd/coredump.conf.d",
        "99-zzz-ccs-audit.conf", ".conf",
        "^[[:space:]]*(Storage|ProcessSizeMax)[[:space:]]*=");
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
            txn_queue_fs_append(t, RP("/etc/modprobe.d/99-zzz-ccs-audit.conf"), line);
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
/* deep14 F CIS 对照补齐：/home、/var、/var/log、/var/log/audit 的
 * nodev/nosuid（log/audit 另 noexec；Debian/Mint 1.1.2.3-1.1.2.7）。
 * 无独立 fstab 条目时不报（分区布局归 separate_partitions
 * audit-only，避免单分区机器重复噪声）；有条目才查/修，fix 只改
 * fstab 不重挂（重启生效）。 */
static const struct { const char *mp; const char *opts[4]; } V2_MOUNT_EXTRA[] = {
    {"/home", {"nodev", "nosuid", NULL}},
    {"/var", {"nodev", "nosuid", NULL}},
    {"/var/log", {"nodev", "nosuid", "noexec", NULL}},
    {"/var/log/audit", {"nodev", "nosuid", "noexec", NULL}},
    {NULL, {NULL}}
};

static int v2_fstab_opts(const char *content, const char *mp, char *opts, size_t osz)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    int found = 0;
    for (int i = 0; i < n && !found; i++) {
        if (!line_is_data(lines[i])) continue;
        char mnt[512];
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
    const char *opp = NULL;
    if (strcmp(want, "noexec") == 0) opp = "exec";
    else if (strcmp(want, "nosuid") == 0) opp = "suid";
    else if (strcmp(want, "nodev") == 0) opp = "dev";
    else if (strcmp(want, "rw") == 0) opp = "ro";
    else if (strcmp(want, "ro") == 0) opp = "rw";
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (strcmp(tok, want) == 0) found = 1;
        else if (opp && strcmp(tok, opp) == 0) found = 0;
    }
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
    {
        /* deep15 P2-7 重复 fstab 挂载点 WARN/MANUAL */
        static const char *const allmp[] = {"/tmp", "/var/tmp", "/dev/shm",
            "/home", "/var", "/var/log", "/var/log/audit", NULL};
        for (int i = 0; allmp[i]; i++) {
            int cnt = 0, nn = 0;
            char **ls = split_lines(content, &nn);
            for (int j = 0; j < nn; j++) {
                char mnt[128];
                if (line_is_data(ls[j]) &&
                    line_token(ls[j], 1, mnt, sizeof(mnt)) == 0 &&
                    strcmp(mnt, allmp[i]) == 0) cnt++;
            }
            free_lines(ls, nn);
            if (cnt > 1)
                findings_add(out, F_FAIL,
                    "%s 在 fstab 重复 %d 条（fix 保留首条加固、注释后续重复）",
                    allmp[i], cnt);
        }
        /* 当前挂载面核对：fstab 已写但未重挂/重启不算生效 */
        char *pm = NULL;
        if (v2_read("/proc/mounts", &pm) == 0 && pm) {
            for (int i = 0; V2_MOUNT_POINTS[i]; i++) {
                int nn = 0;
                char **ls = split_lines(pm, &nn);
                char last_op[1024] = "";
                int seen = 0;
                for (int j = 0; j < nn; j++) {
                    char mnt[512], op[1024];
                    if (line_token(ls[j], 1, mnt, sizeof(mnt)) == 0 &&
                        strcmp(mnt, V2_MOUNT_POINTS[i]) == 0 &&
                        line_token(ls[j], 3, op, sizeof(op)) == 0) {
                        seen = 1; /* 叠挂取末条 */
                        snprintf(last_op, sizeof(last_op), "%s", op);
                    }
                }
                free_lines(ls, nn);
                if (seen && (!v2_opts_has(last_op, "nosuid") ||
                             !v2_opts_has(last_op, "nodev") ||
                             !v2_opts_has(last_op, "noexec")))
                    findings_add(out, F_WARN,
                        "%s 当前挂载选项 %s 未含 nodev/nosuid/noexec（fstab 修复须重挂或重启才生效）",
                        V2_MOUNT_POINTS[i], last_op);
            }
            free(pm);
        }
    }
    for (int i = 0; V2_MOUNT_POINTS[i]; i++) {
        char opts[1024] = "";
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
    for (int i = 0; V2_MOUNT_EXTRA[i].mp; i++) {
        char opts[1024] = "";
        if (!v2_fstab_opts(content, V2_MOUNT_EXTRA[i].mp, opts, sizeof(opts)))
            continue; /* 无独立条目：separate_partitions 已报告 */
        for (int j = 0; V2_MOUNT_EXTRA[i].opts[j]; j++) {
            if (v2_opts_has(opts, V2_MOUNT_EXTRA[i].opts[j]))
                findings_add(out, F_PASS, "%s 挂载选项含 %s",
                             V2_MOUNT_EXTRA[i].mp, V2_MOUNT_EXTRA[i].opts[j]);
            else
                findings_add(out, F_FAIL, "%s 挂载选项缺 %s（当前 %s）",
                             V2_MOUNT_EXTRA[i].mp, V2_MOUNT_EXTRA[i].opts[j], opts);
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
    struct strvec seen_targets = {0};
    for (int i = 0; i < n; i++) {
        char mnt[512] = "";
        int is_target = 0;
        const char *const *want_opts = V2_MOUNT_OPTS;
        if (line_is_data(lines[i]) && line_token(lines[i], 1, mnt, sizeof(mnt)) == 0) {
            for (int k = 0; V2_MOUNT_POINTS[k]; k++)
                if (strcmp(mnt, V2_MOUNT_POINTS[k]) == 0) is_target = 1;
            for (int k = 0; V2_MOUNT_EXTRA[k].mp; k++)
                if (strcmp(mnt, V2_MOUNT_EXTRA[k].mp) == 0) {
                    is_target = 1;
                    want_opts = V2_MOUNT_EXTRA[k].opts;
                }
        }
        if (!is_target) { sb_add(&sb, lines[i]); sb_add(&sb, "\n"); continue; }
        if (cfg_list_has(seen_targets.v, (int)seen_targets.n, mnt)) {
            sb_add(&sb, "# ccs-audit duplicate mountpoint: ");
            sb_add(&sb, lines[i]); sb_add(&sb, "\n");
            changed = 1;
            continue;
        }
        sv_push_dup(&seen_targets, mnt);
        /* deep16 B-P2-6：缓冲放大 + 截断绝不整行写回。任一字段
         * 截断（line_token 返回 1）即原样保留该行并明示，
         * 防长设备名/选项串被截断后写回 fstab 损坏挂载。 */
        char f0[1024], f1[512], f2[128], f3[1024], f4[64], f5[64];
        int r0 = line_token(lines[i], 0, f0, sizeof(f0));
        int r1 = line_token(lines[i], 1, f1, sizeof(f1));
        int r2 = line_token(lines[i], 2, f2, sizeof(f2));
        int r3 = line_token(lines[i], 3, f3, sizeof(f3));
        int r4 = line_token(lines[i], 4, f4, sizeof(f4));
        int r5 = line_token(lines[i], 5, f5, sizeof(f5));
        int nf = (r0 == 0) + (r1 == 0) + (r2 == 0) + (r3 == 0);
        int has4 = r4 == 0;
        int has5 = r5 == 0;
        if (r0 == 1 || r1 == 1 || r2 == 1 || r3 == 1 ||
            r4 == 1 || r5 == 1) {
            ccs_fix_skip_reason_set("mount_options：fstab 目标行字段超长，拒绝截断写回，该行原样保留（partial/MANUAL：请人工补挂载选项）");
            sb_add(&sb, lines[i]); sb_add(&sb, "\n"); continue;
        }
        if (nf < 4) { sb_add(&sb, lines[i]); sb_add(&sb, "\n"); continue; }
        struct sbuf nopts;
        sb_init(&nopts);
        sb_add(&nopts, f3);
        for (int j = 0; want_opts[j]; j++) {
            if (!v2_opts_has(f3, want_opts[j])) {
                sb_add(&nopts, ",");
                sb_add(&nopts, want_opts[j]);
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
    sv_free(&seen_targets);
    /* deep17 P2-7：extra 点 remount 生效；core 点运行时未加固
     * 明示 partial（noexec 立即 remount 可能破安装器，重启生效）。 */
    if (!ccs_audit_root()) {
        for (int i = 0; V2_MOUNT_EXTRA[i].mp; i++) {
            char *pm = NULL;
            int mounted = 0;
            if (v2_read("/proc/mounts", &pm) == 0 && pm) {
                int nn = 0;
                char **ls = split_lines(pm, &nn);
                for (int j = 0; j < nn; j++) {
                    char mnt[512];
                    if (line_token(ls[j], 1, mnt, sizeof(mnt)) == 0 &&
                        strcmp(mnt, V2_MOUNT_EXTRA[i].mp) == 0) mounted = 1;
                }
                free_lines(ls, nn);
                free(pm);
            }
            if (mounted && changed) {
                const char *av[] = {"mount", "-o", "remount",
                                    V2_MOUNT_EXTRA[i].mp, NULL};
                struct txn_step st; memset(&st, 0, sizeof(st));
                st.argv = av; st.onfail = ONFAIL_CONTINUE;
                txn_queue_run_steps(t, &st, 1, 0);
            }
        }
    }
    {
        char *pm = NULL;
        if (v2_read("/proc/mounts", &pm) == 0 && pm) {
            for (int i = 0; V2_MOUNT_POINTS[i]; i++) {
                int nn = 0;
                char **ls = split_lines(pm, &nn);
                char last_op[1024] = "";
                int seen = 0;
                for (int j = 0; j < nn; j++) {
                    char mnt[512], op[1024];
                    if (line_token(ls[j], 1, mnt, sizeof(mnt)) == 0 &&
                        strcmp(mnt, V2_MOUNT_POINTS[i]) == 0 &&
                        line_token(ls[j], 3, op, sizeof(op)) == 0) {
                        seen = 1;
                        snprintf(last_op, sizeof(last_op), "%s", op);
                    }
                }
                free_lines(ls, nn);
                if (seen && (!v2_opts_has(last_op, "nosuid") ||
                             !v2_opts_has(last_op, "nodev") ||
                             !v2_opts_has(last_op, "noexec")))
                    ccs_fix_skip_reason_set("mount_options：核心挂载点运行时选项未加固，fstab 已写，须重挂或重启生效");
            }
            free(pm);
        }
    }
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
        if (pam_module_is(&pl, "pam_pwhistory.so") &&
            st->has_pwquality && !pam_arg_token(&pl, "use_authtok") &&
            !st->hist_bad) {
            /* deep14：pwquality 已设 authtok，pwhistory 缺 use_authtok
             * 会二次提示新口令、历史检查对象漂移。 */
            st->hist_bad = 1;
            snprintf(st->why, sizeof(st->why),
                     "pam_pwhistory 在 pam_pwquality 之后但缺 use_authtok（二次提示、历史检查漂移）");
        }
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
            } else if (!(st->has_pwquality &&
                         !pam_arg_token(&pl, "use_authtok"))) {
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
/* remember 目标：profile EV（cp-mint AK Q12 remember=5）优先，
 * 其次 [linux.password] pwhistory_remember，缺省 5。 */
static long pwhistory_remember_expected(void)
{
    const char *ev = profile_expected_value("pam_pwhistory", "remember");
    long v;
    if (ev && *ev && parse_long_strict(ev, &v) && v > 0) return v;
    return cfg_get_int("linux.password", "pwhistory_remember", 5);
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
    long want = pwhistory_remember_expected();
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
    long want = pwhistory_remember_expected();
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

/* deep13：libpam-pwquality 是否已装（模块文件在任一 PAM 模块目录，
 * 或 common-password 已有 pam_pwquality 行——后者证明模块可加载）。
 * Debian AK Q8 明确要求 apt install libpam-pwquality 后在
 * pam_pwquality 行加 minlen；旧实现无此判定：passwd_policy 先把
 * minlen 写到 pam_unix 行后，本项 scan 转 PASS、fix 返 2 只报
 * “前置条件不适用”，模块缺失无人提示、scorer 若查 pwquality 行
 * 即丢分。cp-debian 以 EV require_module=true 声明该要求；
 * cp-mint AK minlen 落 pam_unix 行，不声明、不装包。 */
static int pwquality_module_present(void)
{
    static const char *const dirs[] = {
        "/lib/x86_64-linux-gnu/security", "/usr/lib/x86_64-linux-gnu/security",
        "/lib/aarch64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security",
        "/lib/security", "/usr/lib/security", "/lib64/security",
        "/usr/lib64/security", NULL
    };
    for (int i = 0; dirs[i]; i++) {
        char *p = str_fmt("%s/pam_pwquality.so", dirs[i]);
        int ok = v2_exists(p);
        free(p);
        if (ok) return 1;
    }
    char *cp = NULL;
    int found = 0;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) == 0) {
        int n = 0;
        char **lines = ccs_pam_logical_lines(cp, &n);
        for (int i = 0; i < n && !found; i++) {
            struct pam_line pl;
            if (pam_parse_line(lines[i], &pl) &&
                strcmp(pl.type, "password") == 0 &&
                pam_module_is(&pl, "pam_pwquality.so"))
                found = 1;
        }
        ccs_pam_free_lines(lines, n);
        free(cp);
    }
    return found;
}
static int pwquality_require_module(void)
{
    return ev_is("pwquality_config", "require_module", "true");
}

/* deep14：pwquality 包已装但未挂 common-password（Debian/Mint 正式
 * 镜像都中：.so 在、password 栈无 pam_pwquality 行，minlen/credit
 * 写进 conf/unix 行也无人消费质量策略）。拆分 .so 存在与行挂载
 * 两个判定；fix 插入 requisite 行（minlen>=max(期望,12) +
 * dcredit/ucredit/lcredit/ocredit=-1），已有行只补缺失/弱参数
 * 不重复插（幂等），并给其后 pwhistory/unix 行补 use_authtok。 */
static int pam_module_so_present_fwd(const char *mod)
{
    static const char *const dirs[] = {
        "/lib/x86_64-linux-gnu/security", "/usr/lib/x86_64-linux-gnu/security",
        "/lib/aarch64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security",
        "/lib/security", "/usr/lib/security", "/lib64/security",
        "/usr/lib64/security", NULL
    };
    for (int i = 0; dirs[i]; i++) {
        char *path = str_fmt("%s/%s", dirs[i], mod);
        int ok = v2_exists(path);
        free(path);
        if (ok) return 1;
    }
    return 0;
}
static int pam_module_so_present(const char *mod)
{
    return pam_module_so_present_fwd(mod);
}
static int pwquality_line_present(void)
{
    char *cp = NULL;
    int found = 0;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) == 0) {
        int n = 0;
        char **lines = ccs_pam_logical_lines(cp, &n);
        for (int i = 0; i < n && !found; i++) {
            struct pam_line pl;
            if (pam_parse_line(lines[i], &pl) &&
                strcmp(pl.type, "password") == 0 &&
                pam_module_is(&pl, "pam_pwquality.so"))
                found = 1;
        }
        ccs_pam_free_lines(lines, n);
        free(cp);
    }
    return found;
}
/* pwquality 行参数是否齐全（minlen>=want_len 且四 credit<=-1，
 * 且控制字段强制、enforcing 未关）。无行返回 0。 */
static int pwquality_line_params_ok(long want_len)
{
    char *cp = NULL;
    int ok = 0;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) != 0)
        return 0;
    int n = 0;
    char **lines = ccs_pam_logical_lines(cp, &n);
    static const char *const credits[4] = {
        "dcredit", "ucredit", "lcredit", "ocredit"
    };
    for (int i = 0; i < n && !ok; i++) {
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "password") != 0) continue;
        if (!pam_module_is(&pl, "pam_pwquality.so")) continue;
        if (!pam_control_enforcing(pl.control)) continue;
        long v;
        if (pam_arg_long(&pl, "enforcing", &v) && v == 0) continue;
        /* 行 token 缺失时 pwquality.conf 生效（pam_pwquality 语义）：
         * conf 已达标不判行参数不齐；行内弱 token 覆盖 conf 仍判坏 */
        if (pam_arg_long(&pl, "minlen", &v)) {
            if (v < want_len) continue;
        } else {
            char *cv = v2_kv("/etc/security/pwquality.conf", "minlen");
            long cnum = cv ? strtol(cv, NULL, 10) : 0;
            free(cv);
            if (cnum < want_len) continue;
        }
        ok = 1;
        for (int k = 0; k < 4; k++) {
            if (pam_arg_long(&pl, credits[k], &v)) {
                if (v > -1) ok = 0;
            } else {
                char *cv = v2_kv("/etc/security/pwquality.conf", credits[k]);
                long cnum = cv ? strtol(cv, NULL, 10) : 0;
                int have_cv = cv != NULL;
                free(cv);
                if (!have_cv || cnum > -1) ok = 0;
            }
        }
    }
    ccs_pam_free_lines(lines, n);
    free(cp);
    return ok;
}
/* 挂载/补参整文件重写：无 pwquality 行时插到首个 pwhistory/unix
 * password 行之前（无锚点追加）；已有行剥弱 minlen/credit/
 * enforcing=0 token 后补齐（强于目标者保留原 token 不下调）。
 * 其后 pwhistory/unix 行缺 use_authtok 时补上。变化才排队，
 * 返回 1 已排队、0 无变化/不适用。 */
/* pwquality 挂载位置判定（P2）：1=pwquality 在首个 pam_unix
 * password 行之后（sufficient unix 先终止/已改密，质量检查
 * 永不生效），2=重复 pwquality 行。 */
static int pwquality_placement_bad(void)
{
    char *cp = NULL;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) != 0 || !cp) {
        free(cp);
        return 0;
    }
    int n = 0, bad = 0, pq_count = 0, pq_before_unix = 0, seen_unix = 0;
    char **lines = ccs_pam_logical_lines(cp, &n);
    for (int i = 0; i < n; i++) {
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "password") != 0) continue;
        if (pam_module_is(&pl, "pam_unix.so")) seen_unix = 1;
        if (pam_module_is(&pl, "pam_pwquality.so")) {
            pq_count++;
            if (!seen_unix) pq_before_unix = 1;
            else if (!pq_before_unix) bad |= 1;
        }
    }
    if (pq_count > 1) bad |= 2;
    ccs_pam_free_lines(lines, n);
    free(cp);
    return bad;
}
static int queue_pwquality_mount(struct txn *t, long want_len)
{
    if (!pam_module_so_present("pam_pwquality.so")) return 0;
    char *cp = NULL;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) != 0)
        return 0;
    int n = 0;
    char **lines = ccs_pam_logical_lines(cp, &n);
    int pq_before_unix = 0, seen_unix_pre = 0;
    for (int i = 0; i < n; i++) {
        struct pam_line pl;
        if (!pam_parse_line(lines[i], &pl)) continue;
        if (strcmp(pl.type, "password") != 0) continue;
        if (pam_module_is(&pl, "pam_unix.so")) seen_unix_pre = 1;
        if (pam_module_is(&pl, "pam_pwquality.so") && !seen_unix_pre)
            pq_before_unix = 1;
    }
    struct strvec outv = {0};
    /* P2：pwquality 只在 unix 之后时视为未挂载，插入规范行到
     * unix 前并删除错位/重复行 */
    int inserted = pq_before_unix;
    int seen_pq = 0;
    static const char *const credits[4] = {
        "dcredit", "ucredit", "lcredit", "ocredit"
    };
    for (int i = 0; i < n; i++) {
        struct pam_line pl;
        int parsed = pam_parse_line(lines[i], &pl);
        int is_pw = parsed && strcmp(pl.type, "password") == 0;
        if (!inserted && is_pw &&
            (pam_module_is(&pl, "pam_pwhistory.so") ||
             pam_module_is(&pl, "pam_unix.so"))) {
            sv_push(&outv, str_fmt(
                "password requisite pam_pwquality.so retry=3 minlen=%ld "
                "dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1", want_len));
            inserted = 1;
            seen_pq = 1;
        }
        if (is_pw && pam_module_is(&pl, "pam_pwquality.so")) {
            if (seen_pq) continue; /* 重复行清理（弱行/冗余行） */
            if (!pq_before_unix) continue; /* 错位行删除，规范行已插入 */
            seen_pq = 1;
            if (pwquality_line_params_ok(want_len)) {
                sv_push_dup(&outv, lines[i]);
                continue;
            }
            /* 补参：保留强 token，剥弱/缺失后追加目标 token */
            long v;
            int keep_min = pam_arg_long(&pl, "minlen", &v) && v >= want_len;
            const char *prefixes[8];
            int np = 0;
            if (!keep_min) prefixes[np++] = "minlen=";
            prefixes[np++] = "enforcing=0";
            int keep_credit[4];
            for (int k = 0; k < 4; k++) {
                keep_credit[k] = pam_arg_long(&pl, credits[k], &v) && v <= -1;
                if (!keep_credit[k]) {
                    /* 前缀串须活到 rebuild 调用：用静态表 */
                    static const char *const cpref[4] = {
                        "dcredit=", "ucredit=", "lcredit=", "ocredit="
                    };
                    prefixes[np++] = cpref[k];
                }
            }
            prefixes[np] = NULL;
            struct sbuf add;
            sb_init(&add);
            if (!pam_arg_present(&pl, "retry")) sb_add(&add, "retry=3");
            if (!keep_min) sb_addf(&add, "%sminlen=%ld",
                                   add.buf ? " " : "", want_len);
            for (int k = 0; k < 4; k++)
                if (!keep_credit[k])
                    sb_addf(&add, "%s%s=-1", add.buf ? " " : "", credits[k]);
            char *args = pam_args_rebuild(pl.args, prefixes, NULL,
                                          add.buf ? add.buf : NULL);
            sb_free(&add);
            const char *ctrl = pam_control_enforcing(pl.control)
                                   ? pl.control : "requisite";
            sv_push(&outv, str_fmt("password %s %s%s%s", ctrl, pl.module,
                                   *args ? " " : "", args));
            free(args);
            continue;
        }
        if (seen_pq && is_pw &&
            (pam_module_is(&pl, "pam_pwhistory.so") ||
             pam_module_is(&pl, "pam_unix.so")) &&
            !pam_arg_token(&pl, "use_authtok")) {
            char *args = pam_args_rebuild(pl.args, NULL, NULL, "use_authtok");
            sv_push(&outv, str_fmt("password %s %s%s%s", pl.control,
                                   pl.module, *args ? " " : "", args));
            free(args);
            continue;
        }
        sv_push_dup(&outv, lines[i]);
    }
    if (!inserted) {
        sv_push(&outv, str_fmt(
            "password requisite pam_pwquality.so retry=3 minlen=%ld "
            "dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1", want_len));
    }
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < outv.n; i++) {
        sb_add(&sb, outv.v[i]);
        sb_add(&sb, "\n");
    }
    int changed = !cp || strcmp(sb.buf ? sb.buf : "", cp) != 0;
    if (changed)
        txn_queue_fs_write(t, RP("/etc/pam.d/common-password"),
                           sb.buf ? sb.buf : "");
    sb_free(&sb);
    sv_free(&outv);
    ccs_pam_free_lines(lines, n);
    free(cp);
    if (changed) {
        /* profile 同步：pwquality profile 行补 minlen（再生保留） */
        char *tok = str_fmt("minlen=%ld", want_len);
        ccs_pam_profile_password_token(t, "pam_pwquality.so", "minlen=", tok);
        free(tok);
    }
    return changed;
}

/* deep26 A-P2-4：pwquality.conf 键解析（首 token 精确匹配，
 * 注释/其他键值含子串不算已设置）。 */
int ccs_pwquality_key_present(const char *line, const char *key)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    size_t kl = strlen(key);
    if (strncmp(p, key, kl) != 0) return 0;
    char nx = p[kl];
    return nx == '\0' || nx == ' ' || nx == '\t' || nx == '=' ||
           nx == '\r' || nx == '\n';
}

/* df：pwquality 布尔键有效值（主文件+drop-in 字典序末胜；
 * 裸键=1，=0 关，=非零开；未设 -1）。旧 enforce_for_root
 * 只查主文件存在：drop-in 单独设置假 FAIL、=0 假 PASS。 */
static int pwquality_bool_effective(const char *key)
{
    int out = -1;
    struct strvec files = {0};
    sv_push_dup(&files, "/etc/security/pwquality.conf");
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/security/pwquality.conf.d"), &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++)
            for (size_t j = i + 1; j < nn; j++)
                if (strcmp(names[i], names[j]) > 0) {
                    char *tmp = names[i]; names[i] = names[j]; names[j] = tmp;
                }
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(names[i], ".conf")) continue;
            char *path = str_fmt("/etc/security/pwquality.conf.d/%s", names[i]);
            sv_push_dup(&files, path);
            free(path);
        }
        eng_listdir_free(names, nn);
    }
    for (size_t f = 0; f < files.n; f++) {
        char *content = NULL;
        if (v2_read(files.v[f], &content) != 0) continue;
        int n = 0;
        char **lines = split_lines(content, &n);
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i]) ||
                !ccs_pwquality_key_present(lines[i], key))
                continue;
            const char *q = lines[i];
            while (*q == ' ' || *q == '\t') q++;
            q += strlen(key);
            while (*q == ' ' || *q == '\t' || *q == '=') q++;
            if (!*q || *q == '#') { out = 1; continue; }
            char tok[64];
            long v;
            if (line_token(q, 0, tok, sizeof(tok)) == 0 &&
                parse_long_strict(tok, &v))
                out = v != 0;
        }
        free_lines(lines, n);
        free(content);
    }
    sv_free(&files);
    return out;
}
/* df：PAM 行弱化 token（difok=0 等覆盖 conf 好值）。 */
static int pwquality_pam_token_zero(const char *key)
{
    char *cp = NULL;
    int zero = 0;
    if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) == 0) {
        int n = 0;
        char **lines = ccs_pam_logical_lines(cp, &n);
        for (int i = 0; i < n; i++) {
            struct pam_line pl;
            if (!pam_parse_line(lines[i], &pl)) continue;
            if (strcmp(pl.type, "password") != 0) continue;
            if (!pam_module_is(&pl, "pam_pwquality.so")) continue;
            long v;
            if (pam_arg_long_last(&pl, key, &v) && v == 0) zero = 1;
        }
        ccs_pam_free_lines(lines, n);
        free(cp);
    }
    return zero;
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
    if (pwquality_require_module() && !pwquality_module_present())
        findings_add(out, F_FAIL, "libpam-pwquality 未安装（pam_pwquality 模块缺失，Answer Key 要求先 "
                                  "apt install libpam-pwquality 再设 minlen；fix 将排队安装）");
    /* deep14：包已装未挂载 / 行参数不齐（正式镜像实测）。行目标
     * minlen>=max(期望,12) + 四 credit=-1，conf/unix 行达标不替代。 */
    {
        long want_len = tlen < 12 ? 12 : tlen;
        if (pam_module_so_present("pam_pwquality.so") &&
            !pwquality_line_present())
            findings_add(out, F_FAIL,
                         "pam_pwquality 模块已安装但未挂载到 /etc/pam.d/common-password"
                         "（password 栈无 pam_pwquality 行，质量策略无人消费；fix 将插入 requisite 行 minlen=%ld + credit=-1）",
                         want_len);
        else if (pwquality_line_present() &&
                 !pwquality_line_params_ok(want_len))
            findings_add(out, F_FAIL,
                         "pam_pwquality 行参数不齐（目标 minlen>=%ld 且 dcredit/ucredit/lcredit/ocredit=-1、控制字段强制；fix 只补参数不重复插行）",
                         want_len);
        else if (pwquality_line_present())
            findings_add(out, F_PASS,
                         "pam_pwquality 已挂载 common-password 且行参数齐全（minlen>=%ld、credit=-1）",
                         want_len);
        int placement = pwquality_placement_bad();
        if (placement & 1)
            findings_add(out, F_FAIL,
                         "pam_pwquality 行在 pam_unix 之后（sufficient unix 先终止/已改密，质量检查不生效；fix 将移至 pam_unix 前）");
        if (placement & 2)
            findings_add(out, F_FAIL,
                         "pam_pwquality 行重复（重复弱行可绕过/漂移策略；fix 将只保留首行并补齐参数）");
        if (pwquality_line_present() && !ccs_audit_root() &&
            !pam_module_so_present("pam_pwquality.so"))
            findings_add(out, F_FAIL,
                         "pam_pwquality 行已挂载但模块文件缺失（密码栈加载失败；fix 将安装 libpam-pwquality 后保留挂载）");
    }
    /* A-P1-3：enforcing=0 使全部质量键失效；dictcheck/usercheck/
     * gecoscheck/difok 关闭同类弱化，至少 WARN 明示。 */
    if (pwquality_enforcing_state() == 1)
        findings_add(out, F_FAIL, "pwquality enforcing=0：质量策略只警告不强制（minlen/credit 实际失效）");
    else if (pwquality_enforcing_state() == -1)
        findings_add(out, F_WARN, "pwquality.conf 含 enforcing=0（当前无 pam_pwquality 消费者，启用后策略将失效）");
    {
        static const char *const weaken[] = {"dictcheck", "usercheck", "gecoscheck", "difok", NULL};
        for (int i = 0; weaken[i]; i++) {
            if (pwquality_conf_long(weaken[i], 1) == 0)
                findings_add(out, F_WARN, "pwquality %s=0：该项质量检查被关闭", weaken[i]);
            if (pwquality_pam_token_zero(weaken[i]))
                findings_add(out, F_WARN,
                             "pam_pwquality 行 %s=0 覆盖 conf：该项质量检查被关闭（fix 剥 token）",
                             weaken[i]);
        }
    }
    struct { const char *key; long want; int is_min; } req[] = {
        {"dcredit", -1, 0}, {"ucredit", -1, 0},
        {"lcredit", -1, 0}, {"ocredit", -1, 0}, {"maxrepeat", 3, 2},
        /* deep14 F CIS 5.3.3.2.x：difok>=2（is_min=1 下限）、
         * maxsequence 1..4（is_min=2 上限）、dictcheck=1。
         * cp 画像 credit_severity=warn 同口径降 WARN、fix 不写。 */
        {"difok", 2, 1}, {"maxsequence", 4, 2}, {"dictcheck", 1, 1},
        {NULL, 0, 0}
    };
    char *content = NULL;
    int have_conf = v2_read("/etc/security/pwquality.conf", &content) == 0;
    for (int i = 0; req[i].key; i++) {
        int cnt = 0, conf = 0;
        char *v = have_conf ? pwquality_value(content, req[i].key, &cnt, &conf) : NULL;
        if (conf)
            findings_add(out, F_WARN, "pwquality.conf 中 %s 重复定义且取值不一致（以后行为准）", req[i].key);
        if (!v) {
            long eff0 = pwquality_conf_long(req[i].key, 999999L);
            if (eff0 != 999999L) {
                int ok0 = (req[i].is_min == 2 ? (eff0 >= 1 && eff0 <= req[i].want)
                          : req[i].is_min == 1 ? (eff0 >= req[i].want)
                                               : (eff0 <= req[i].want));
                if (ok0) findings_add(out, F_PASS, "pwquality %s=%ld 符合目标（drop-in）", req[i].key, eff0);
                else findings_add(out, credit_sev, "pwquality %s=%ld 不符合目标 %ld（drop-in）", req[i].key, eff0, req[i].want);
                continue;
            }
            /* deep14 F 新键在 cp 画像（credit_warn）缺失不报：
             * AK 完整夹具不得因 CIS 额外项降 WARN；显式弱值仍报。 */
            if (credit_warn &&
                (strcmp(req[i].key, "difok") == 0 ||
                 strcmp(req[i].key, "maxsequence") == 0 ||
                 strcmp(req[i].key, "dictcheck") == 0))
                continue;
            findings_add(out, credit_sev, "pwquality %s 未设置（目标 %s%ld%s）",
                         req[i].key, req[i].is_min == 2 ? "≤" : req[i].is_min == 1 ? "≥" : "=", req[i].want,
                         credit_warn ? "；cp 画像额外建议，非 Answer Key 要求" : "");
            continue;
        }
        long x = 0;
        int valid = parse_long_strict(v, &x);
        {
            long eff = pwquality_conf_long(req[i].key, 999999L);
            if (eff != 999999L) { x = eff; valid = 1; }
        }
        int ok = valid && (req[i].is_min == 2 ? (x >= 1 && x <= req[i].want)
                 : req[i].is_min == 1 ? (x >= req[i].want)
                                      : (x <= req[i].want));
        if (ok) findings_add(out, F_PASS, "pwquality %s=%ld 符合目标", req[i].key, x);
        else if (!valid) findings_add(out, credit_sev, "pwquality %s=%s 为非法值（须整数）", req[i].key, v);
        else findings_add(out, credit_sev, "pwquality %s=%ld 不符合目标 %ld", req[i].key, x, req[i].want);
        free(v);
    }
    free(content);
    /* deep14 F CIS 5.3.3.2.8：pwquality 质量检查须对 root 强制
     * （pwquality.conf enforce_for_root）。cp 画像同 credit
     * 口径降 WARN、fix 不写。 */
    {
        int has = pwquality_bool_effective("enforce_for_root") == 1;
        if (has)
            findings_add(out, F_PASS, "pwquality enforce_for_root 已设置（root 质量强制）");
        else if (!credit_warn)
            findings_add(out, credit_sev,
                         "pwquality enforce_for_root 未设置（CIS 5.3.3.2.8 root 质量强制%s）",
                         credit_warn ? "；cp 画像额外建议" : "");
    }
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
    /* deep13：EV require_module 且模块缺失时排队安装（apt 平台；
     * 安装触发 pam-auth-update 再生 common-*，minlen 已落
     * pwquality.conf + profile 同步，再生后仍生效；nullok 由
     * 依赖序在其后的 pam_unix_hardening 剥除）。非 apt 平台
     * 不装包、明示跳过原因，不再笼统“前置条件不适用”。 */
    if ((pwquality_require_module() && !pwquality_module_present()) ||
        (pwquality_line_present() &&
         !pam_module_so_present("pam_pwquality.so") &&
         !ccs_audit_root())) {
        if (eng_probe()->pkg == PKG_APT) {
            const char *pkgs[] = {"libpam-pwquality"};
            const char *ldd = cfg_get("core", "local_deb_dir");
            ccs_queue_pkg_install_guarded(t, pkgs, 1, (ldd && *ldd) ? ldd : NULL, 0, 1);
            queued = 1;
        } else {
            ccs_fix_skip_reason_set("pwquality_config：libpam-pwquality 未安装且当前非 apt 平台，"
                                    "无法自动安装，请人工安装 pam_pwquality 模块后重跑");
        }
    }
    /* deep14：先挂载/补参（.so 在而行缺失或参数不齐时整文件重写），
     * 再走 minlen conf/profile 收敛；两路同排 FS_WRITE 时后排者
     * 基于原文件内容、会覆盖先排重写——故挂载已排队时跳过
     * queue_minlen_fix 的 PAM 行重写面，只补 conf minlen。 */
    {
        long want_len = tlen < 12 ? 12 : tlen;
        int mounted = queue_pwquality_mount(t, want_len);
        if (mounted) queued = 1;
        if (passwd_current_minlen() < tlen || !minlen_profile_ok(tlen)) {
            if (mounted) {
                if (eng_is_regular_file(RP("/etc/security/pwquality.conf")))
                    txn_queue_fs_comment(t, RP("/etc/security/pwquality.conf"),
                                         "^[[:space:]]*minlen([[:space:]=]|$)");
                char *line = str_fmt("minlen = %ld", want_len);
                txn_queue_fs_set(t, RP("/etc/security/pwquality.conf"),
                                 "minlen", line);
                free(line);
            } else {
                queue_minlen_fix(t, tlen);
            }
            queued = 1;
        } else if (!mounted && queue_enforcing_fix(t)) {
            queued = 1;
        }
    }
    if (!credit_warn) {
        struct { const char *key; long val; int is_min; } set[] = {
            {"dcredit", -1, 0}, {"ucredit", -1, 0},
            {"lcredit", -1, 0}, {"ocredit", -1, 0}, {"maxrepeat", 3, 2},
            {"difok", 2, 1}, {"maxsequence", 4, 2}, {"dictcheck", 1, 1},
            {NULL, 0, 0}
        };
        char *content = NULL;
        int have_content = v2_read("/etc/security/pwquality.conf", &content) == 0;
        int file_exists = v2_exists("/etc/security/pwquality.conf");
        for (int i = 0; set[i].key; i++) {
            int need = 1;
            {
                long eff = pwquality_conf_long(set[i].key, 999999L);
                if (eff != 999999L && (set[i].is_min == 2 ? (eff >= 1 && eff <= set[i].val)
                    : set[i].is_min == 1 ? (eff >= set[i].val) : (eff <= set[i].val)))
                    need = 0;
            }
            if (have_content) {
                char *v = pwquality_value(content, set[i].key, NULL, NULL);
                if (v) {
                    long x = 0;
                    int ok = parse_long_strict(v, &x) &&
                             (set[i].is_min == 2 ? (x >= 1 && x <= set[i].val)
                             : set[i].is_min == 1 ? (x >= set[i].val)
                                                  : (x <= set[i].val));
                    {
                        long eff = pwquality_conf_long(set[i].key, 999999L);
                        if (eff != 999999L)
                            ok = (set[i].is_min == 2 ? (eff >= 1 && eff <= set[i].val)
                                 : set[i].is_min == 1 ? (eff >= set[i].val)
                                                      : (eff <= set[i].val));
                    }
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
            {
                char **names = NULL; size_t nn = 0;
                if (eng_listdir(RP("/etc/security/pwquality.conf.d"), &names, &nn) == 0) {
                    for (size_t k = 0; k < nn; k++) {
                        if (!ends_with(names[k], ".conf")) continue;
                        char *orig = str_fmt("/etc/security/pwquality.conf.d/%s", names[k]);
                        char *pat = str_fmt("^[[:space:]]*%s([[:space:]=]|$)", set[i].key);
                        txn_queue_fs_comment(t, RP(orig), pat);
                        free(pat); free(orig);
                    }
                    eng_listdir_free(names, nn);
                }
            }
            char *line = str_fmt("%s = %ld", set[i].key, set[i].val);
            txn_queue_fs_set(t, RP("/etc/security/pwquality.conf"), set[i].key, line);
            free(line);
            queued = 1;
        }
        free(content);
        /* df：剥 PAM 弱化 token（conf 好值重新生效） */
        {
            static const char *const weaken[] = {"dictcheck", "usercheck", "gecoscheck", "difok", NULL};
            for (int i = 0; weaken[i]; i++) {
                if (!pwquality_pam_token_zero(weaken[i])) continue;
                char *tok = str_fmt("%s=*", weaken[i]);
                txn_queue_fs_strip_token(t, RP("/etc/pam.d/common-password"),
                                         "^password[[:space:]].*pam_pwquality\\.so",
                                         tok);
                ccs_pam_profile_strip_token(t, "pam_pwquality.so", tok);
                free(tok);
                queued = 1;
            }
        }
        /* enforce_for_root 有效值补齐：注释 drop-in 坏值后写主文件 */
        if (pwquality_bool_effective("enforce_for_root") != 1) {
            char **names = NULL; size_t nn = 0;
            if (eng_listdir(RP("/etc/security/pwquality.conf.d"), &names, &nn) == 0) {
                for (size_t k = 0; k < nn; k++) {
                    if (!ends_with(names[k], ".conf")) continue;
                    char *orig = str_fmt("/etc/security/pwquality.conf.d/%s", names[k]);
                    txn_queue_fs_comment(t, RP(orig),
                        "^[[:space:]]*enforce_for_root([[:space:]=]|$)");
                    free(orig);
                }
                eng_listdir_free(names, nn);
            }
            txn_queue_fs_comment(t, RP("/etc/security/pwquality.conf"),
                "^[[:space:]]*enforce_for_root([[:space:]=]|$)");
            txn_queue_fs_append(t, RP("/etc/security/pwquality.conf"),
                                "enforce_for_root");
            queued = 1;
        }
    }
    return queued ? 0 : 2;
}

/* ================= v2-10. default_umask 默认 umask =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.2.5（umask 027）/ Arch Wiki Umask */
static int scan_default_umask(struct findings *out)
{
    const char *want = cfg_get("linux.system", "umask");
    if (!want || !*want) want = "027";
    char *v = v2_kv_last("/etc/login.defs", "UMASK");
    int defs_ok = v && (strcmp(v, want) == 0 || strcmp(v, "0027") == 0 ||
                        (strcmp(want, "027") == 0 && strcmp(v, "027") == 0));
    if (defs_ok) findings_add(out, F_PASS, "login.defs UMASK=%s", v);
    else findings_add(out, F_FAIL, "login.defs UMASK=%s（目标 %s）", v ? v : "未设置", want);
    free(v);
    char *pv = v2_kv_last("/etc/profile", "umask");
    int prof = pv && (strcmp(pv, want) == 0 ||
                      (strcmp(want, "027") == 0 && strcmp(pv, "0027") == 0));
    if (prof) findings_add(out, F_PASS, "/etc/profile 已设置 umask %s", want);
    else findings_add(out, F_FAIL, "/etc/profile 未设置 umask %s（末值 %s）", want, pv ? pv : "未设置");
    free(pv);
    return 0;
}

static int fix_default_umask(struct txn *t)
{
    const char *want = cfg_get("linux.system", "umask");
    if (!want || !*want) want = "027";
    char *line = str_fmt("UMASK %s", want);
    txn_queue_fs_set(t, RP("/etc/login.defs"), "UMASK", line);
    free(line);
    {
        char *pv = v2_kv_last("/etc/profile", "umask");
        int prof_ok = pv && (strcmp(pv, want) == 0 ||
                      (strcmp(want, "027") == 0 && strcmp(pv, "0027") == 0));
        free(pv);
        if (!prof_ok) {
        char *aline = str_fmt("umask %s", want);
        txn_queue_fs_append(t, RP("/etc/profile"), aline);
        free(aline);
        }
    }
    return 0;
}

/* ================= v2-11. world_writable_files 全局可写文件 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 6.1.11（world writable files） */
/* deep14 C 速度：world_writable_files/dirs_sticky/unowned 三项共用
 * 同一遍历——扫描 epoch 内只走一次（计数 ccs_walk_count_inc），
 * epoch 外直走不读陈旧。 */
static struct v2_hits g_ww_cache = {0};
static char *g_ww_cache_key = NULL;
static void v2_hits_copy(struct v2_hits *dst, const struct v2_hits *src)
{
    dst->truncated = src->truncated;
    for (int i = 0; i < src->n; i++) {
        if (dst->n == dst->cap) {
            dst->cap = dst->cap ? dst->cap * 2 : 64;
            dst->v = xrealloc(dst->v, (size_t)dst->cap * sizeof(struct v2_hit));
        }
        dst->v[dst->n] = src->v[i];
        dst->v[dst->n].orig = xstrdup(src->v[i].orig);
        dst->n++;
    }
}
static void v2_collect_ww(struct v2_hits *hits)
{
    int n = 0;
    char **cfg = cfg_get_list("linux.files", "world_writable_scan_dirs", &n);
    struct sbuf kb; sb_init(&kb);
    const char *root = ccs_audit_root();
    sb_addf(&kb, "%s|%ld|", root ? root : "", ccs_walk_epoch_gen());
    if (cfg && n > 0)
        for (int i = 0; i < n; i++) { sb_add(&kb, cfg[i]); sb_add(&kb, ","); }
    else
        for (int i = 0; V2_WW_DIRS[i]; i++) { sb_add(&kb, V2_WW_DIRS[i]); sb_add(&kb, ","); }
    char *key = kb.buf ? kb.buf : xstrdup("");
    if (ccs_walk_cache_active() && g_ww_cache_key &&
        strcmp(g_ww_cache_key, key) == 0) {
        v2_hits_copy(hits, &g_ww_cache);
        free(key);
        cfg_free_list(cfg, n);
        return;
    }
    ccs_walk_count_inc();
    if (cfg && n > 0) {
        for (int i = 0; i < n; i++) v2_walk(cfg[i], 0, hits);
    } else {
        for (int i = 0; V2_WW_DIRS[i]; i++) v2_walk(V2_WW_DIRS[i], 0, hits);
    }
    cfg_free_list(cfg, n);
    if (ccs_walk_cache_active()) {
        v2_hits_free(&g_ww_cache);
        memset(&g_ww_cache, 0, sizeof(g_ww_cache));
        v2_hits_copy(&g_ww_cache, hits);
        free(g_ww_cache_key);
        g_ww_cache_key = key;
    } else {
        free(key);
        free(g_ww_cache_key);
        g_ww_cache_key = NULL;
        v2_hits_free(&g_ww_cache);
        memset(&g_ww_cache, 0, sizeof(g_ww_cache));
    }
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
    if (bad == 0 && hits.truncated)
        findings_add(out, F_WARN, "全局可写扫描已截断（20000 条目上限），结果可能不完整，不得计通过");
    else if (bad == 0) findings_add(out, F_PASS, "扫描目录内未发现全局可写文件");
    if (bad > 0 && hits.truncated)
        findings_add(out, F_WARN, "全局可写扫描已截断（20000 条目上限），实际可能更多");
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
    if (bad == 0 && hits.truncated)
        findings_add(out, F_WARN, "全局可写目录扫描已截断（20000 条目上限），结果可能不完整，不得计通过");
    else if (bad == 0) findings_add(out, F_PASS, "全局可写目录均已设置粘滞位");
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
    if (bad == 0 && hits.truncated)
        findings_add(out, F_WARN, "无属主扫描已截断（20000 条目上限），结果可能不完整，不得计通过");
    else if (bad == 0) findings_add(out, F_PASS, "扫描目录内文件均有属主账户");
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
            findings_add(out, F_FAIL, "空口令账户：%s（shadow 第二字段为空；手动：%s，fix 会锁定该账户）",
                             sh.v[i].name,
                             strcmp(sh.v[i].name, "root") == 0
                                 ? "sudo passwd -l root"
                                 : "sudo passwd 该用户 设置强口令或 sudo usermod -L 该用户");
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
        if (empty_lock_guard_skip(sh.v[i].name) || !empty_lock_batch_safe(&sh)) {
            ccs_fix_skip_reason_set(
                "空密码账户为操作用户或唯一可用管理员路径，未自动锁定（防组合锁死）："
                "MANUAL 先 sudo passwd 设置强口令或新增第二管理员后重跑");
            continue;
        }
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
        txn_queue_quarantine_independent(t, rp);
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
                v2_queue_chmod_octal(t, rp, cur & 0600u);
                free(rp);
                queued = 1;
            } else if (is_pub && (cur & 0133)) {
                char *rp = rp_alloc(full);
                v2_queue_chmod_octal(t, rp, cur & 0644u);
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

static int banner_has_authorized(const char *content)
{
    if (!content) return 0;
    for (const char *p = content; *p; p++)
        if (strncasecmp(p, "authorized", 10) == 0) return 1;
    return 0;
}
static int scan_login_banners(struct findings *out)
{
    v2_banner_check(out, "/etc/issue", 1);
    v2_banner_check(out, "/etc/issue.net", 1);
    /* deep14 C：/etc/motd 同口径——缺失/无授权文案 WARN（motd 可含
     * 场景信息不整文件覆写，fix 追加文案保留原文）；转义仍 FAIL。 */
    char *motd = NULL;
    if (v2_read("/etc/motd", &motd) != 0 || !motd || !motd[0])
        findings_add(out, F_WARN, "/etc/motd 缺失或为空，登录后横幅未设置");
    else if (!banner_has_authorized(motd))
        findings_add(out, F_WARN, "/etc/motd 未包含授权警告横幅文本（fix 追加，保留原文）");
    else
        v2_banner_check(out, "/etc/motd", 0);
    free(motd);
    /* deep14 F CIS Debian 1.6.4/1.6.9：pam_motd 须挂载且其文件
     * （/etc/motd）权限合规（权限面由 permissions 覆盖）。
     * 只审计 WARN 不自动改 PAM session 栈（pam-auth-update
     * profile 同步面复杂，误改影响登录会话）。 */
    {
        char *c = NULL;
        int has = 0;
        if (v2_read("/etc/pam.d/common-session", &c) == 0 && c) {
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int i = 0; i < n; i++)
                if (line_is_data(lines[i]) && strstr(lines[i], "pam_motd.so"))
                    has = 1;
            free_lines(lines, n);
            free(c);
        }
        if (has) findings_add(out, F_PASS, "pam_motd 已挂载 common-session");
        else if (v2_exists("/etc/pam.d/common-session"))
            findings_add(out, F_WARN, "pam_motd 未挂载 common-session（CIS 1.6.4；fix 追加 session optional pam_motd.so）");
    }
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
    if (v2_read("/etc/motd", &motd) != 0 || !motd || !motd[0]) {
        txn_queue_fs_write(t, RP("/etc/motd"), V2_BANNER_TEXT);
        queued = 1;
    } else if (!banner_has_authorized(motd) &&
               !strstr(motd, "\\m") && !strstr(motd, "\\r") &&
               !strstr(motd, "\\s") && !strstr(motd, "\\v")) {
        struct sbuf sb; sb_init(&sb);
        sb_add(&sb, motd);
        if (sb.buf && sb.buf[0] && sb.buf[strlen(sb.buf) - 1] != '\n')
            sb_add(&sb, "\n");
        sb_add(&sb, V2_BANNER_TEXT);
        txn_queue_fs_write(t, RP("/etc/motd"), sb.buf ? sb.buf : "");
        sb_free(&sb);
        queued = 1;
    }
    if (motd && motd[0]) {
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
            if (!banner_has_authorized(sb.buf ? sb.buf : "")) {
                if (sb.buf && sb.buf[0] && sb.buf[strlen(sb.buf) - 1] != '\n')
                    sb_add(&sb, "\n");
                sb_add(&sb, V2_BANNER_TEXT);
            }
            txn_queue_fs_write(t, RP("/etc/motd"), sb.buf ? sb.buf : "");
            sb_free(&sb);
            queued = 1;
        }
        free(motd);
    }
    /* deep16 B audit-only 自动修：pam_motd optional 追加。
     * optional 控制下模块缺失不阻断登录；但真机 .so 缺失时先
     * 装 libpam-modules，避免 scan 假 PASS。沙箱夹具可预置 .so。 */
    {
        char *c = NULL;
        int has = 0;
        if (v2_read("/etc/pam.d/common-session", &c) == 0 && c) {
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int i = 0; i < n; i++)
                if (line_is_data(lines[i]) && strstr(lines[i], "pam_motd.so"))
                    has = 1;
            free_lines(lines, n);
            free(c);
        }
        if (!has && v2_exists("/etc/pam.d/common-session")) {
            if (!ccs_audit_root() &&
                !pam_module_so_present("pam_motd.so") &&
                eng_probe()->pkg == PKG_APT) {
                const char *pkgs[] = {"libpam-modules"};
                const char *ldd = cfg_get("core", "local_deb_dir");
                ccs_queue_pkg_install_guarded(t, pkgs, 1,
                                      (ldd && *ldd) ? ldd : NULL, 1, 1);
            }
            txn_queue_fs_append(t, RP("/etc/pam.d/common-session"),
                                "session optional pam_motd.so");
            queued = 1;
        }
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

/* deep17 P2-3：段感知取值（v2_kv 段盲首命中：[xdmcp] 段的
 * Enable 类键/注释段会误判）。 */
static char *v2_ini_kv(const char *abs, const char *section, const char *key)
{
    char *c = NULL;
    if (v2_read(abs, &c) != 0) return NULL;
    char v[512];
    char *r = ccs_ini_get(c, section, key, v, sizeof(v)) ? xstrdup(v) : NULL;
    free(c);
    return r;
}
static char *v2_lightdm_kv(const char *abs, const char *key)
{
    /* SeatDefaults < Seat:* < Seat:seat0（具体 seat 最后胜） */
    /* 无节头残留行也判（fail-closed，scorer grep 口径）；节内值优先 */
    static const char *const secs[] = {"", "SeatDefaults", "Seat:*", "Seat:seat0", NULL};
    char *r = NULL;
    for (int i = 0; secs[i]; i++) {
        char *v = v2_ini_kv(abs, secs[i], key);
        if (v) { free(r); r = v; }
    }
    return r;
}

/* 检查一个 LightDM 风格文件的来宾键；命中返回 1 并产出 FAIL */
/* deep29 A-P2-8：与 lightdm_slick_security 同 EV 豁免口径 */
static int desktop_guest_exempt(void)
{
    /* deep36 B-P2：scenario 可信声明覆盖 EV（空/false
     * 不回落），同 Mint lightdm_exemptions 口径 */
    if (ccs_scenario_key_present_trusted("allow_guest")) {
        const char *v = cfg_get("scenario", "allow_guest");
        int gb;
        return v && ccs_parse_bool(v, &gb) && gb;
    }
    const char *ev = profile_expected_value("lightdm_slick_security",
                                            "allow_guest");
    return v2_truthy(ev);
}
static int v2_lightdm_guest_check(struct findings *out, const char *path)
{
    static const char *const gkeys[] = {
        "autologin-guest", "allow-guest", "greeter-allow-guest", NULL
    };
    int bad = 0;
    for (int i = 0; gkeys[i]; i++) {
        char *v = v2_lightdm_kv(path, gkeys[i]);
        if (v2_truthy(v) && desktop_guest_exempt() &&
            strcmp(gkeys[i], "allow-guest") == 0) {
            findings_add(out, F_PASS,
                         "LightDM guest 登录为场景要求（EV allow_guest=true），保留（%s）",
                         path);
            free(v);
            continue;
        }
        if (v2_truthy(v)) {
            findings_add(out, F_FAIL, "LightDM 已启用来宾登录（%s：%s=true）", path, gkeys[i]);
            bad = 1;
        }
        free(v);
    }
    /* deep14 同类：greeter-hide-users=false 暴露用户列表 */
    char *hv = v2_lightdm_kv(path, "greeter-hide-users");
    if (hv && *hv && !v2_truthy(hv)) {
        findings_add(out, F_FAIL,
                     "LightDM greeter-hide-users 未开启（%s：%s）", path, hv);
        bad = 1;
    }
    free(hv);
    return bad;
}

/* 检查一个 LightDM 风格文件的 autologin-user（允许清单口径同主扫描） */
static int v2_lightdm_autologin_check(struct findings *out, const char *path,
                                      char **allow, int nallow, int *found_any)
{
    char *usr = v2_lightdm_kv(path, "autologin-user");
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
static int gdm_is_debian(void) { return ccs_distro_kind() == 2; }
static const char *gdm_effective_conf(void)
{
    return gdm_is_debian() ? "/etc/gdm3/daemon.conf" : "/etc/gdm3/custom.conf";
}
static const char *gdm_ignored_conf(void)
{
    return gdm_is_debian() ? "/etc/gdm3/custom.conf" : "/etc/gdm3/daemon.conf";
}

static char **desktop_allow_list(int *n_out)
{
    /* deep36 B-P2：scenario allow_autologin_user 可信
     * 声明覆盖 cfg/EV（空声明 = 无允许用户不回落） */
    if (ccs_scenario_key_present_trusted("allow_autologin_user")) {
        const char *v = cfg_get("scenario", "allow_autologin_user");
        char **allow = NULL;
        int n = 0;
        if (v && *v) {
            char tmp[128];
            snprintf(tmp, sizeof(tmp), "%s", v);
            char *t = trim(tmp);
            char *sp = t;
            while (*sp && *sp != ' ' && *sp != '\t' && *sp != ',')
                sp++;
            *sp = '\0';
            if (*t) {
                allow = xmalloc(sizeof(char *));
                allow[n++] = xstrdup(t);
            }
        }
        *n_out = n;
        return allow;
    }
    int n = 0;
    char **allow = cfg_get_list("linux.accounts",
                                "desktop_autologin_users", &n);
    const char *ev = profile_expected_value("lightdm_slick_security",
                                            "allow_autologin_user");
    if (ev && *ev && !(allow && cfg_list_has(allow, n, ev))) {
        allow = xrealloc(allow, (size_t)(n + 1) * sizeof(char *));
        allow[n++] = xstrdup(ev);
    }
    *n_out = n;
    return allow;
}
/* deep44 B-P1-4: console/other-DM autologin scan.
 * Returns count of bad findings added. */
/* deep49 B-P2-3: collect ALL autologin users,
 * line-based, comment lines skipped; greetd user=
 * anchored inside [initial_session] only. Returns
 * count found; users[] filled up to maxu. */
static int autologin_collect(const char *content,
                             char users[][128], int maxu)
{
    int found = 0;
    int in_initial = 0;
    const char *p = content;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        if (ll >= sizeof(line)) ll = sizeof(line) - 1;
        memcpy(line, p, ll);
        line[ll] = '\0';
        p = eol ? eol + 1 : p + strlen(p);
        char *q = line;
        while (*q == ' ' || *q == '\t') q++;
        if (*q == '#' || *q == ';' || !*q) continue;
        if (*q == '[') {
            in_initial =
                strncmp(q, "[initial_session]", 17) == 0;
            continue;
        }
        /* agetty forms, every hit on the line */
        const char *cur = q;
        for (;;) {
            const char *hit = strstr(cur, "--autologin");
            const char *hit_a = strstr(cur, "agetty -a");
            const char *use = NULL;
            if (hit && (!hit_a || hit < hit_a))
                use = hit + strlen("--autologin");
            else if (hit_a)
                use = hit_a + strlen("agetty -a");
            if (!use) break;
            if (*use == '=') use++;
            while (*use == ' ' || *use == '\t') use++;
            size_t n = strcspn(use, " \t\r\n\"';");
            if (n && n < 128) {
                if (found < maxu) {
                    memcpy(users[found], use, n);
                    users[found][n] = '\0';
                }
                found++;
            } else if (n >= 128) {
                found++; /* unmodelled user: counts bad */
                if (found <= maxu)
                    snprintf(users[found - 1], 128, "%s",
                             "\x01overlong");
            }
            cur = use + (n ? n : 1);
        }
        if (in_initial && strncmp(q, "user", 4) == 0) {
            const char *r = q + 4;
            while (*r == ' ' || *r == '\t') r++;
            if (*r == '=') {
                r++;
                while (*r == ' ' || *r == '\t' ||
                       *r == '"' || *r == '\'')
                    r++;
                size_t n = strcspn(r, " \t\r\n\"';");
                if (n && n < 128) {
                    if (found < maxu) {
                        memcpy(users[found], r, n);
                        users[found][n] = '\0';
                    }
                    found++;
                }
            }
        }
    }
    return found;
}
static int autologin_content_has(const char *content)
{
    if (!content) return 0;
    char users[16][128];
    return autologin_collect(content, users, 16) > 0;
}
static int autologin_user_allowed(char **allow, int nallow,
                                  const char *content)
{
    if (!allow || !content) return 0;
    char users[64][128];
    int found = autologin_collect(content, users, 64);
    if (found == 0 || found > 64) return 0;
    for (int u = 0; u < found; u++) {
        int ok = 0;
        for (int i = 0; i < nallow; i++)
            if (allow[i] && strcmp(allow[i], users[u]) == 0)
                ok = 1;
        if (!ok) return 0; /* every user must be allowed */
    }
    return 1;
}
static int scan_extra_autologin(struct findings *out, char **allow,
                                int nallow, int *found_any)
{
    int bad = 0;
    /* getty/serial-getty drop-ins */
    static const char *const roots[] = {
        "/etc/systemd/system", "/run/systemd/system", NULL
    };
    for (int r = 0; roots[r]; r++) {
        char **names = NULL; size_t nn = 0;
        if (eng_listdir(RP(roots[r]), &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            if (!strstr(names[i], "getty@") ||
                !ends_with(names[i], ".service.d"))
                continue;
            char *dir = str_fmt("%s/%s", roots[r], names[i]);
            char **fn = NULL; size_t nf = 0;
            if (eng_listdir(RP(dir), &fn, &nf) == 0) {
                for (size_t k = 0; k < nf; k++) {
                    if (!ends_with(fn[k], ".conf")) continue;
                    char *p = str_fmt("%s/%s", dir, fn[k]);
                    char *c = NULL;
                    if (v2_read(p, &c) == 0 && c &&
                        autologin_content_has(c)) {
                        *found_any = 1;
                        if (autologin_user_allowed(allow, nallow, c))
                            findings_add(out, F_PASS,
                                "getty 自动登录用户在允许清单内（%s）", p);
                        else {
                            findings_add(out, F_FAIL,
                                "console getty 自动登录已启用（%s）", p);
                            bad = 1;
                        }
                    }
                    free(c); free(p);
                }
                eng_listdir_free(fn, nf);
            }
            free(dir);
        }
        eng_listdir_free(names, nn);
    }
    /* inittab respawn autologin */
    {
        char *c = NULL;
        if (v2_read("/etc/inittab", &c) == 0 && c &&
            autologin_content_has(c)) {
            *found_any = 1;
            if (!autologin_user_allowed(allow, nallow, c)) {
                findings_add(out, F_FAIL,
                    "inittab 含 getty 自动登录（/etc/inittab）");
                bad = 1;
            }
        }
        free(c);
    }
    /* lxdm / slim / nodm / greetd */
    {
        char *v = v2_kv_last("/etc/lxdm/lxdm.conf", "autologin");
        if (v && *v) {
            *found_any = 1;
            if (allow && cfg_list_has(allow, nallow, v))
                findings_add(out, F_PASS,
                    "LXDM 自动登录用户 %s 在允许清单内", v);
            else {
                findings_add(out, F_FAIL,
                    "LXDM 已启用自动登录：%s", v);
                bad = 1;
            }
        }
        free(v);
        char *c = NULL;
        if (v2_read("/etc/slim.conf", &c) == 0 && c) {
            char *al = v2_kv_last("/etc/slim.conf", "auto_login");
            char *du = v2_kv_last("/etc/slim.conf", "default_user");
            if (v2_truthy(al) && du && *du) {
                *found_any = 1;
                if (!(allow && cfg_list_has(allow, nallow, du))) {
                    findings_add(out, F_FAIL,
                        "SLiM 已启用自动登录：%s", du);
                    bad = 1;
                }
            }
            free(al); free(du);
        }
        free(c); c = NULL;
        if (v2_read("/etc/default/nodm", &c) == 0 && c) {
            char *en = v2_kv_last("/etc/default/nodm", "NODM_ENABLED");
            char *nu = v2_kv_last("/etc/default/nodm", "NODM_USER");
            if (v2_truthy(en)) {
                *found_any = 1;
                if (!(nu && allow &&
                      cfg_list_has(allow, nallow, nu))) {
                    findings_add(out, F_FAIL,
                        "nodm 已启用自动登录：%s",
                        nu && *nu ? nu : "(未指定用户)");
                    bad = 1;
                }
            }
            free(en); free(nu);
        }
        free(c); c = NULL;
        if (v2_read("/etc/greetd/config.toml", &c) == 0 && c &&
            autologin_content_has(c)) {
            *found_any = 1;
            if (!autologin_user_allowed(allow, nallow, c)) {
                findings_add(out, F_FAIL,
                    "greetd initial_session 自动登录已配置"
                    "（/etc/greetd/config.toml）");
                bad = 1;
            }
        }
        free(c);
    }
    return bad;
}
static int scan_desktop_autologin(struct findings *out)
{
    int nallow = 0;
    char **allow = desktop_allow_list(&nallow);
    int bad = 0, found_any = 0;
    /* GDM 生效文件按发行版取（审查 P1）：Debian 的 gdm3 只读 daemon.conf
     *（man gdm3），Ubuntu/上游只读 custom.conf；另一文件的值不生效，
     * 只作“死配置”WARN，不判 FAIL、不修。 */
    const char *eff = gdm_effective_conf();
    const char *ign = gdm_ignored_conf();
    /* deep14：AllowRoot = true（带空格）容忍空格解析；AutomaticLogin/
     * TimedLogin 残留行即使 Enable=false 也判（scorer 查残留行，
     * 且 Enable 被改回即复活）。保留 GDM 本身只清配置。 */
    {
        char *ar = v2_ini_kv(eff, "security", "AllowRoot");
        if (v2_truthy(ar)) {
            findings_add(out, F_FAIL,
                         "GDM AllowRoot=true（%s，允许 root 图形登录）", eff);
            bad = 1; found_any = 1;
        }
        free(ar);
        ar = v2_ini_kv(ign, "security", "AllowRoot");
        if (v2_truthy(ar))
            findings_add(out, F_WARN,
                         "GDM AllowRoot=true 写在 %s，但本发行版 GDM 不读该文件（不生效）", ign);
        free(ar);
    }
    char *en = v2_ini_kv(eff, "daemon", "AutomaticLoginEnable");
    char *usr = v2_ini_kv(eff, "daemon", "AutomaticLogin");
    if (usr && *usr) {
        found_any = 1;
        if (allow && cfg_list_has(allow, nallow, usr))
            findings_add(out, F_PASS, "GDM 自动登录用户 %s 在允许清单内", usr);
        else if (v2_truthy(en)) {
            findings_add(out, F_FAIL, "GDM 已启用自动登录：%s（不在 desktop_autologin_users 清单）", usr);
            bad = 1;
        } else {
            findings_add(out, F_FAIL,
                         "GDM AutomaticLogin 残留行：%s（Enable 已关但残留行须清理）", usr);
            bad = 1;
        }
    }
    free(en); free(usr);
    en = v2_ini_kv(eff, "daemon", "TimedLoginEnable");
    usr = v2_ini_kv(eff, "daemon", "TimedLogin");
    if (usr && *usr && !(allow && cfg_list_has(allow, nallow, usr))) {
        found_any = 1;
        findings_add(out, F_FAIL, "GDM TimedLogin %s行：%s",
                     v2_truthy(en) ? "已启用" : "残留", usr);
        bad = 1;
    }
    free(en); free(usr);
    en = v2_ini_kv(ign, "daemon", "AutomaticLoginEnable");
    usr = v2_ini_kv(ign, "daemon", "AutomaticLogin");
    if (v2_truthy(en) && usr && *usr)
        findings_add(out, F_WARN, "GDM 自动登录 %s 写在 %s，但本发行版 GDM 不读该文件（不生效）", usr, ign);
    free(en); free(usr);
    /* LightDM 全清单（deep41 B-P2 共用 ccs_lightdm_
     * conf_files：usr/share + xdg + etc conf.d + 主文件） */
    {
        struct strvec lfiles = {0};
        ccs_lightdm_conf_files(&lfiles);
        for (size_t i = 0; i < lfiles.n; i++) {
            if (v2_lightdm_autologin_check(out, lfiles.v[i],
                                           allow, nallow,
                                           &found_any))
                bad = 1;
            if (v2_lightdm_guest_check(out, lfiles.v[i]))
                bad = 1;
        }
        sv_free(&lfiles);
    }
    /* deep48 B-P2: SDDM shared ordered list incl
     * /usr/lib/sddm/sddm.conf.d (scan/usable/fix) */
    {
        struct strvec sfiles = {0};
        sddm_conf_files(&sfiles);
        for (size_t i = 0; i < sfiles.n; i++) {
            char *u2 = v2_ini_kv(sfiles.v[i], "Autologin", "User");
            if (u2 && *u2) {
                found_any = 1;
                if (allow && cfg_list_has(allow, nallow, u2))
                    findings_add(out, F_PASS, "SDDM 自动登录用户 %s 在允许清单内（%s）", u2, sfiles.v[i]);
                else {
                    findings_add(out, F_FAIL, "SDDM 已启用自动登录：%s（%s）", u2, sfiles.v[i]);
                    bad = 1;
                }
            }
            free(u2);
        }
        sv_free(&sfiles);
    }
    if (scan_extra_autologin(out, allow, nallow, &found_any))
        bad = 1;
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
/* deep44 B-P2-6: comment User= only inside [Autologin],
 * tolerating leading whitespace. NULL if unchanged. */
static char *sddm_comment_autologin_user(const char *content)
{
    int n = 0, in_auto = 0, changed = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb; sb_init(&sb);
    for (int i = 0; i < n; i++) {
        const char *q = lines[i];
        while (*q == ' ' || *q == '\t') q++;
        if (*q == '[') {
            in_auto = strncasecmp(q, "[Autologin]", 11) == 0;
        } else if (in_auto && strncasecmp(q, "User", 4) == 0) {
            const char *p = q + 4;
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '=') {
                sb_add(&sb, "#");
                changed = 1;
            }
        }
        sb_add(&sb, lines[i]);
        sb_add(&sb, "\n");
    }
    free_lines(lines, n);
    if (!changed) { sb_free(&sb); return NULL; }
    char *res = xstrdup(sb.buf ? sb.buf : "");
    sb_free(&sb);
    return res;
}
/* deep44 B-P1-4: strip agetty --autologin <user> / -a
 * <user> from a getty override, keeping ExecStart. */
static char *strip_agetty_autologin(const char *content)
{
    /* deep49 B-P2-3: per-line, comment lines preserved
     * verbatim, every hit on a data line stripped */
    struct sbuf sb;
    sb_init(&sb);
    int changed = 0;
    const char *p = content;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        char *line = xstrndup(p, ll);
        p = eol ? eol + 1 : p + strlen(p);
        char *q = line;
        while (*q == ' ' || *q == '\t') q++;
        if (*q != '#' && *q != ';') {
            for (;;) {
                char *hit = strstr(line, "--autologin");
                char *hit_a = strstr(line, "agetty -a ");
                char *use = NULL;
                int alen = 0;
                if (hit && (!hit_a || hit < hit_a)) {
                    use = hit;
                    alen = 11;
                } else if (hit_a) {
                    use = hit_a + 7;
                    alen = 2;
                }
                if (!use) break;
                char *e = use + alen;
                while (*e == ' ' || *e == '\t') e++;
                if (*e == '=') e++;
                while (*e && *e != ' ' && *e != '\t')
                    e++;
                memmove(use, e, strlen(e) + 1);
                changed = 1;
            }
        }
        sb_add(&sb, line);
        if (eol) sb_add(&sb, "\n");
        free(line);
    }
    if (!changed) { sb_free(&sb); return NULL; }
    char *res = xstrdup(sb.buf ? sb.buf : "");
    sb_free(&sb);
    return res;
}
static int fix_desktop_autologin(struct txn *t)
{
    int queued = 0;
    int nallow = 0;
    char **allow = desktop_allow_list(&nallow);
    const char *eff = gdm_effective_conf();
    char *content = NULL;
    /* deep14 P0：关 autologin 前模拟——无口令型管理员路径时
     * autologin 会话可能是唯一登录路径，跳过关闭改 MANUAL
     * （AllowRoot/guest 等不依赖会话的项照修）。 */
    int close_autologin_ok = ccs_usable_admin_path(NULL, 1);
    if (!close_autologin_ok)
        ccs_fix_skip_reason_set(
            "无口令型可用管理员路径，未关闭桌面自动登录（防组合锁死）："
            "MANUAL 先给管理员设置强口令后重跑");
    if (v2_read(eff, &content) == 0 && content) {
        char *usr = v2_ini_kv(eff, "daemon", "AutomaticLogin");
        int allowed = usr && allow && cfg_list_has(allow, nallow, usr);
        free(usr);
        char *cur = xstrdup(content);
        if (!allowed && close_autologin_ok) {
            /* 注释 AutomaticLogin/TimedLogin 残留行（容忍行首空格），
             * 保留 GDM 文件与服务本身 */
            int n = 0;
            char **lines = split_lines(cur, &n);
            struct sbuf sb; sb_init(&sb);
            for (int i = 0; i < n; i++) {
                const char *q = lines[i];
                while (*q == ' ' || *q == '\t') q++;
                if ((strncmp(q, "AutomaticLogin", 14) == 0 &&
                     q[14] != 'E') ||
                    (strncmp(q, "TimedLogin", 10) == 0 && q[10] != 'E'))
                    sb_add(&sb, "#");
                sb_add(&sb, lines[i]);
                sb_add(&sb, "\n");
            }
            free_lines(lines, n);
            free(cur);
            cur = xstrdup(sb.buf ? sb.buf : "");
            sb_free(&sb);
            char *c1 = ini_section_set(cur, "daemon", "AutomaticLoginEnable", "false");
            char *c2 = ini_section_set(c1, "daemon", "TimedLoginEnable", "false");
            free(cur); free(c1);
            cur = c2;
        }
        char *c3 = ini_section_set(cur, "security", "AllowRoot", "false");
        free(cur);
        if (strcmp(c3, content) != 0) {
            txn_queue_fs_write(t, RP(eff), c3);
            queued = 1;
        }
        free(c3);
        free(content); content = NULL;
    }
    /* deep14 B：Mint 上 lightdm.conf 单一写入方=lightdm_slick_security，
     * desktop_autologin 不再双写同一文件（顺序/覆盖竞态）。 */
    if (ccs_distro_kind() != 1 &&
        v2_read("/etc/lightdm/lightdm.conf", &content) == 0 && content) {
        char *usr = v2_lightdm_kv("/etc/lightdm/lightdm.conf", "autologin-user");
        int allowed = usr && *usr && allow && cfg_list_has(allow, nallow, usr);
        free(usr);
        char *cur = content;
        if (!allowed && close_autologin_ok) {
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
        }
        char *c1 = desktop_guest_exempt()
            ? xstrdup(cur)
            : ini_section_set(cur, "Seat:*", "allow-guest", "false");
        char *c2 = ini_section_set(c1, "Seat:*", "greeter-allow-guest", "false");
        char *c3 = ini_section_set(c2, "Seat:*", "autologin-guest", "false");
        char *c4 = ini_section_set(c3, "Seat:*", "greeter-hide-users", "true");
        char *c5 = ini_section_set(c4, "Seat:*", "greeter-show-manual-login", "true");
        if (strcmp(c5, content) != 0) {
            txn_queue_fs_write(t, RP("/etc/lightdm/lightdm.conf"), c5);
            queued = 1;
        }
        free(c1); free(c2); free(c3); free(c4); free(c5);
        if (cur != content) free(cur);
        free(content);
        content = NULL;
    }
    {
        /* deep17 P2-3 + deep44 B-P1-5: fix covers the
         * full scan list (usr/share + xdg + etc conf.d);
         * main file handled above (Mint: slick writer),
         * skipped here to avoid double-write. */
        struct strvec lfiles = {0};
        ccs_lightdm_conf_files(&lfiles);
        {
            for (size_t i = 0; i < lfiles.n; i++) {
                char *orig = xstrdup(lfiles.v[i]);
                if (strcmp(orig, "/etc/lightdm/lightdm.conf") == 0) {
                    free(orig);
                    continue;
                }
                char *usr = v2_lightdm_kv(orig, "autologin-user");
                int allowed = usr && *usr && allow &&
                              cfg_list_has(allow, nallow, usr);
                free(usr);
                char *c = NULL;
                int bad = 0;
                if (v2_read(orig, &c) == 0 && c) {
                    const char *pat = desktop_guest_exempt()
                        ? ((allowed || !close_autologin_ok)
                            ? "^[[:space:]]*((autologin-guest|greeter-allow-guest)[[:space:]]*=[[:space:]]*(true|yes|1)|greeter-hide-users[[:space:]]*=[[:space:]]*(false|no|0))"
                            : "^[[:space:]]*(autologin-user[[:space:]]*=[[:space:]]*[^[:space:]#]|(autologin-guest|greeter-allow-guest)[[:space:]]*=[[:space:]]*(true|yes|1)|greeter-hide-users[[:space:]]*=[[:space:]]*(false|no|0))")
                        : ((allowed || !close_autologin_ok)
                            ? "^[[:space:]]*((autologin-guest|allow-guest|greeter-allow-guest)[[:space:]]*=[[:space:]]*(true|yes|1)|greeter-hide-users[[:space:]]*=[[:space:]]*(false|no|0))"
                            : "^[[:space:]]*(autologin-user[[:space:]]*=[[:space:]]*[^[:space:]#]|(autologin-guest|allow-guest|greeter-allow-guest)[[:space:]]*=[[:space:]]*(true|yes|1)|greeter-hide-users[[:space:]]*=[[:space:]]*(false|no|0))");
                    int n = 0;
                    char **lines = split_lines(c, &n);
                    for (int j = 0; j < n; j++)
                        if (line_is_data(lines[j]) && ere_match(pat, lines[j], 1))
                            bad = 1;
                    free_lines(lines, n);
                    if (bad) {
                        char *rp = rp_alloc(orig);
                        txn_queue_fs_comment(t, rp, pat);
                        free(rp);
                        queued = 1;
                    }
                }
                free(c);
                free(orig);
            }
        }
        sv_free(&lfiles);
    }
    {
        /* deep48 B-P2: fix same shared SDDM list */
        struct strvec sfiles = {0};
        sddm_conf_files(&sfiles);
        for (size_t i = 0; i < sfiles.n; i++) {
            const char *orig = sfiles.v[i];
            if (v2_contains(orig, "[Autologin]") != 1) continue;
            char *usr = v2_ini_kv(orig, "Autologin", "User");
            int allowed = usr && *usr && allow &&
                          cfg_list_has(allow, nallow, usr);
            free(usr);
            if (!allowed && close_autologin_ok) {
                char *c = NULL;
                if (v2_read(orig, &c) == 0 && c) {
                    char *nc = sddm_comment_autologin_user(c);
                    if (nc) {
                        char *rp = rp_alloc(orig);
                        txn_queue_fs_write(t, rp, nc);
                        free(rp); free(nc);
                        queued = 1;
                    }
                }
                free(c);
            }
        }
        sv_free(&sfiles);
    }
    /* deep44 B-P1-4: getty/lxdm/slim/nodm fix;
     * greetd MANUAL (initial_session semantics). */
    if (close_autologin_ok) {
        static const char *const roots[] = {
            "/etc/systemd/system", "/run/systemd/system", NULL
        };
        for (int r = 0; roots[r]; r++) {
            char **names = NULL; size_t nn = 0;
            if (eng_listdir(RP(roots[r]), &names, &nn) != 0)
                continue;
            for (size_t i = 0; i < nn; i++) {
                if (!strstr(names[i], "getty@") ||
                    !ends_with(names[i], ".service.d"))
                    continue;
                char *dir = str_fmt("%s/%s", roots[r], names[i]);
                char **fn = NULL; size_t nf = 0;
                if (eng_listdir(RP(dir), &fn, &nf) == 0) {
                    for (size_t k = 0; k < nf; k++) {
                        if (!ends_with(fn[k], ".conf")) continue;
                        char *p = str_fmt("%s/%s", dir, fn[k]);
                        char *c = NULL;
                        if (v2_read(p, &c) == 0 && c &&
                            !autologin_user_allowed(allow, nallow, c)) {
                            char *nc = strip_agetty_autologin(c);
                            if (nc) {
                                char *rp = rp_alloc(p);
                                txn_queue_fs_write(t, rp, nc);
                                free(rp); free(nc);
                                queued = 1;
                            }
                        }
                        free(c); free(p);
                    }
                    eng_listdir_free(fn, nf);
                }
                free(dir);
            }
            eng_listdir_free(names, nn);
        }
        {
            char *v = v2_kv_last("/etc/lxdm/lxdm.conf", "autologin");
            if (v && *v &&
                !(allow && cfg_list_has(allow, nallow, v))) {
                txn_queue_fs_comment(
                    t, RP("/etc/lxdm/lxdm.conf"),
                    "^[[:space:]]*autologin[[:space:]]*=");
                queued = 1;
            }
            free(v);
            char *al = v2_kv_last("/etc/slim.conf", "auto_login");
            char *du = v2_kv_last("/etc/slim.conf", "default_user");
            if (v2_truthy(al) &&
                !(du && allow && cfg_list_has(allow, nallow, du))) {
                txn_queue_fs_comment(
                    t, RP("/etc/slim.conf"),
                    "^[[:space:]]*auto_login");
                queued = 1;
            }
            free(al); free(du);
            char *en = v2_kv_last("/etc/default/nodm", "NODM_ENABLED");
            char *nu = v2_kv_last("/etc/default/nodm", "NODM_USER");
            if (v2_truthy(en) &&
                !(nu && allow && cfg_list_has(allow, nallow, nu))) {
                txn_queue_fs_set(t, RP("/etc/default/nodm"),
                                 "NODM_ENABLED",
                                 "NODM_ENABLED=false");
                queued = 1;
            }
            free(en); free(nu);
            char *c = NULL;
            if (v2_read("/etc/greetd/config.toml", &c) == 0 && c &&
                autologin_content_has(c) &&
                !autologin_user_allowed(allow, nallow, c))
                ccs_fix_skip_reason_set(
                    "greetd initial_session 自动登录：MANUAL "
                    "移除 [initial_session] 段后重跑");
            free(c);
            c = NULL;
            if (v2_read("/etc/inittab", &c) == 0 && c &&
                !autologin_user_allowed(allow, nallow, c)) {
                char *nc = strip_agetty_autologin(c);
                if (nc) {
                    txn_queue_fs_write(t, RP("/etc/inittab"), nc);
                    free(nc);
                    queued = 1;
                }
            }
            free(c);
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
    /* deep19 A P1-1：已有任一扫描器（scan PASS 口径）不重装
     * clamav 双包——旧无条件 install 是顺带升级+重启通道 */
    for (int i = 0; V2_SCANNER_PATHS[i]; i++)
        if (v2_exec_exists(V2_SCANNER_PATHS[i])) return 2;
    const char *pkgs[] = {"clamav", "clamav-daemon"};
    const char *ldd = cfg_get("core", "local_deb_dir");
    return ccs_queue_pkg_install_guarded(t, pkgs, 2,
                                         (ldd && *ldd) ? ldd : NULL,
                                         1, 0) > 0 ? 0 : 2;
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
/* cx：只判最高优先级的那一份 rescue.service（/etc > /run >
 * /lib > /usr/lib，systemd 单元搜索序），旧实现任一含 sulogin
 * 子串即 PASS——/etc 已覆盖为免密 shell、/lib 旧文件含 sulogin
 * 时假 PASS，注释里写 sulogin 也 PASS。解析 [Service] ExecStart
 * （含 rescue.service.d drop-in，空 ExecStart= 重置）：有效
 * 命令集须含 sulogin 且不含 shell。emergency.service 同判。 */
static int execstart_state(const char *content, int *has_sulogin, int *has_shell)
{
    int n = 0, in_service = 0, any = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '[') {
            in_service = strncasecmp(p, "[Service]", 9) == 0;
            continue;
        }
        if (!in_service || !line_is_data(lines[i])) continue;
        if (strncmp(p, "ExecStart", 9) != 0) continue;
        const char *v = p + 9;
        while (*v == ' ' || *v == '\t') v++;
        if (*v != '=') continue;
        v++;
        while (*v == ' ' || *v == '\t') v++;
        if (*v == '\0') { /* 重置 */
            *has_sulogin = 0;
            *has_shell = 0;
            any = 0;
            continue;
        }
        /* systemd 前缀字符 - @ + ! : 跳过 */
        while (*v == '-' || *v == '@' || *v == '+' || *v == '!' || *v == ':') v++;
        const char *e = v;
        while (*e && *e != ' ' && *e != '\t') e++;
        char cmd[PATH_MAX];
        size_t cl = (size_t)(e - v);
        if (cl >= sizeof(cmd)) cl = sizeof(cmd) - 1;
        memcpy(cmd, v, cl);
        cmd[cl] = '\0';
        const char *base = strrchr(cmd, '/');
        base = base ? base + 1 : cmd;
        if (*base == '-') base++;
        any = 1;
        if (strcmp(base, "sulogin") == 0 ||
            strcmp(base, "systemd-sulogin-shell") == 0) *has_sulogin = 1;
        if (strcmp(base, "sh") == 0 || strcmp(base, "bash") == 0 ||
            strcmp(base, "dash") == 0 || strcmp(base, "zsh") == 0 ||
            strcmp(base, "ash") == 0 || strcmp(base, "ksh") == 0)
            *has_shell = 1;
    }
    free_lines(lines, n);
    return any;
}

static int scan_one_rescue_unit(struct findings *out, const char *unit)
{
    static const char *const dirs[] = {
        "/etc/systemd/system", "/run/systemd/system",
        "/lib/systemd/system", "/usr/lib/systemd/system", NULL
    };
    const char *main_path = NULL;
    char main_buf[PATH_MAX];
    for (int d = 0; dirs[d] && !main_path; d++) {
        snprintf(main_buf, sizeof(main_buf), "%s/%s", dirs[d], unit);
        if (v2_exists(main_buf)) main_path = main_buf;
    }
    if (!main_path) return -1;
    int has_sulogin = 0, has_shell = 0;
    char *content = NULL;
    if (v2_read(main_path, &content) == 0) {
        execstart_state(content, &has_sulogin, &has_shell);
        free(content);
    }
    /* drop-in：低→高优先级目录，目录内字典序；同名高优先级掩盖。 */
    struct strvec seen = {0};
    for (int d = 3; d >= 0; d--) {
        char dir[PATH_MAX];
        snprintf(dir, sizeof(dir), "%s/%s.d", dirs[d], unit);
        char **list = NULL;
        size_t nn = 0;
        char *rd = rp_alloc(dir);
        int rc = eng_listdir(rd, &list, &nn);
        free(rd);
        if (rc != 0) continue;
        for (size_t a = 0; a < nn; a++)
            for (size_t b = a + 1; b < nn; b++)
                if (strcmp(list[a], list[b]) > 0) {
                    char *tmp = list[a]; list[a] = list[b]; list[b] = tmp;
                }
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(list[i], ".conf")) continue;
            /* 高优先级同名掩盖需先知全集；此处低→高处理时同名
             * 后处理者覆盖 ExecStart 状态近似掩盖语义（重置行
             * 才会真正清掉，见汇报残余）。 */
            char *path = str_fmt("%s/%s", dir, list[i]);
            char *c2 = NULL;
            if (v2_read(path, &c2) == 0) {
                execstart_state(c2, &has_sulogin, &has_shell);
                free(c2);
            }
            free(path);
            (void)seen;
        }
        eng_listdir_free(list, nn);
    }
    sv_free(&seen);
    if (has_sulogin && !has_shell) {
        findings_add(out, F_PASS, "%s 使用 sulogin 单用户认证", main_path);
        return 0;
    }
    findings_add(out, F_FAIL, "%s 未使用 sulogin（或含免密 shell），单用户模式可能免密", main_path);
    return 1;
}

static int scan_single_user_auth(struct findings *out)
{
    int rescue = scan_one_rescue_unit(out, "rescue.service");
    int emergency = scan_one_rescue_unit(out, "emergency.service");
    if (rescue >= 0 || emergency >= 0) return 0;
    if (v2_contains("/etc/sysconfig/init", "SULOGIN") == 1 ||
        v2_contains("/etc/sysconfig/init", "sulogin") == 1) {
        findings_add(out, F_PASS, "/etc/sysconfig/init 已配置 sulogin");
        return 0;
    }
    findings_add(out, F_UNSUPPORTED, "未发现 rescue.service，无法判定单用户模式认证");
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
    struct { const char *key, *want; } req[] = {
        {"Storage", "persistent"}, {"Compress", "yes"},
        /* deep14 F：ForwardToSyslog 平台分叉——Debian CIS 6.1.1.3
         * journald 转 rsyslog=yes；Mint CIS 6.1.2.2 禁用=no。不串台。 */
        {"ForwardToSyslog", is_mint_distro() ? "no" : "yes"}, {NULL, NULL}
    };
    for (int i = 0; req[i].key; i++) {
        char *v = ccs_systemd_effective_kv("journald.conf", "Journal", req[i].key);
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
                           is_mint_distro()
                               ? "[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=no\n"
                               : "[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=yes\n");
    } else {
    txn_queue_fs_set(t, RP("/etc/systemd/journald.conf"), "Storage", "Storage=persistent");
    txn_queue_fs_set(t, RP("/etc/systemd/journald.conf"), "Compress", "Compress=yes");
    /* deep14 F：与 scan 同口径平台分叉（Debian yes / Mint no）；
     * 只写配置不重启 journald（下次启动/服务重启生效）。 */
    txn_queue_fs_set(t, RP("/etc/systemd/journald.conf"), "ForwardToSyslog",
                     is_mint_distro() ? "ForwardToSyslog=no" : "ForwardToSyslog=yes");
    }
    txn_queue_fs_write(t, RP("/etc/systemd/journald.conf.d/99-zzz-ccs-audit.conf"),
                       is_mint_distro()
                           ? "[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=no\n"
                           : "[Journal]\nStorage=persistent\nCompress=yes\nForwardToSyslog=yes\n");
    ccs_comment_later_dropins(t, "/etc/systemd/journald.conf.d",
        "99-zzz-ccs-audit.conf", ".conf",
        "^[[:space:]]*(Storage|Compress|ForwardToSyslog)[[:space:]]*=");
    ccs_comment_later_dropins(t, "/run/systemd/journald.conf.d",
        "99-zzz-ccs-audit.conf", ".conf",
        "^[[:space:]]*(Storage|Compress|ForwardToSyslog)[[:space:]]*=");
    ccs_comment_later_dropins(t, "/usr/lib/systemd/journald.conf.d",
        "99-zzz-ccs-audit.conf", ".conf",
        "^[[:space:]]*(Storage|Compress|ForwardToSyslog)[[:space:]]*=");
    ccs_comment_later_dropins(t, "/lib/systemd/journald.conf.d",
        "99-zzz-ccs-audit.conf", ".conf",
        "^[[:space:]]*(Storage|Compress|ForwardToSyslog)[[:space:]]*=");
    return 0;
}

/* ================= v2-27. logrotate_config 日志轮转配置 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 4.2.3 对照 / logrotate 最佳实践 */
/* cx：按行解析全局段（花括号深度 0），旧纯子串判定注释行、
 * stanza 内 rotate 0、路径含 daily 都假 PASS；include 多空格/
 * tab/尾斜杠假 WARN 且 fix 重复追加（duplicate log entry）。
 * fix 把缺失全局行插入首个 include/stanza 之前，rotate 0 改 4。 */
struct logrotate_state {
    int rotate;      /* 全局 rotate 值，-1 未设 */
    int period;      /* weekly/daily/monthly/hourly/yearly */
    int include_d;   /* include /etc/logrotate.d[/] */
    int insert_at;   /* 首个 include 或 stanza 起始行下标，-1=文件尾 */
};

static void logrotate_parse(char **lines, int n, struct logrotate_state *st)
{
    st->rotate = -1;
    st->period = 0;
    st->include_d = 0;
    st->insert_at = -1;
    int depth = 0;
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (depth == 0 && st->insert_at < 0 && *p && *p != '#') {
            /* stanza 起始：行尾 { 或下一非空行是 { 的路径行；
             * include 行也是插入点（全局行须在 include 前生效
             * 于被包含 stanza）。 */
            char tok[128] = "";
            sscanf(p, "%127s", tok);
            static const char *const globals[] = {
                "weekly", "daily", "monthly", "hourly", "yearly",
                "rotate", "create", "compress", "delaycompress",
                "missingok", "notifempty", "sharedscripts", "su",
                "dateext", "dateformat", "extension", "copytruncate",
                "nocopytruncate", "mail", "nomail", "olddir", "noolddir",
                "size", "minsize", "maxsize", "shred", "noshred",
                "tabooext", "taboopat", "nocompress", "ifempty",
                "copy", "nocopy", "renamecopy", NULL
            };
            int is_global = 0;
            for (int g = 0; globals[g]; g++)
                if (strcmp(tok, globals[g]) == 0) is_global = 1;
            if (!is_global) st->insert_at = i; /* include 或 stanza 路径行 */
        }
        if (depth == 0 && line_is_data(lines[i])) {
            char tok1[128] = "", tok2[PATH_MAX] = "";
            if (sscanf(p, "%127s %4095s", tok1, tok2) >= 1) {
                if (strcmp(tok1, "rotate") == 0 && tok2[0])
                    st->rotate = atoi(tok2);
                else if (strcmp(tok1, "weekly") == 0 || strcmp(tok1, "daily") == 0 ||
                         strcmp(tok1, "monthly") == 0 || strcmp(tok1, "hourly") == 0 ||
                         strcmp(tok1, "yearly") == 0)
                    st->period = 1;
                else if (strcmp(tok1, "include") == 0 &&
                         (strcmp(tok2, "/etc/logrotate.d") == 0 ||
                          strcmp(tok2, "/etc/logrotate.d/") == 0))
                    st->include_d = 1;
            }
        }
        for (const char *q = lines[i]; *q; q++) {
            if (*q == '{') depth++;
            else if (*q == '}' && depth > 0) depth--;
        }
    }
}

static int scan_logrotate_config(struct findings *out)
{
    char *content = NULL;
    if (v2_read("/etc/logrotate.conf", &content) != 0) {
        findings_add(out, F_FAIL, "/etc/logrotate.conf 不存在，日志轮转未配置");
        return 0;
    }
    int n = 0;
    char **lines = split_lines(content, &n);
    struct logrotate_state st;
    logrotate_parse(lines, n, &st);
    free_lines(lines, n);
    free(content);
    if (st.rotate >= 1) findings_add(out, F_PASS, "logrotate.conf 已配置 rotate %d 保留策略", st.rotate);
    else if (st.rotate == 0) findings_add(out, F_FAIL, "logrotate.conf 全局 rotate 0（不保留轮转日志）");
    else findings_add(out, F_FAIL, "logrotate.conf 未配置全局 rotate 保留份数");
    if (st.period) findings_add(out, F_PASS, "logrotate.conf 已配置轮转周期");
    else findings_add(out, F_FAIL, "logrotate.conf 未配置全局轮转周期（weekly/daily/monthly）");
    if (st.include_d) findings_add(out, F_PASS, "logrotate.conf 已 include /etc/logrotate.d");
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
    int n = 0;
    char **lines = split_lines(content, &n);
    struct logrotate_state st;
    logrotate_parse(lines, n, &st);
    if (st.rotate >= 1 && st.period && st.include_d) {
        free_lines(lines, n);
        free(content);
        return 2;
    }
    struct sbuf sb;
    sb_init(&sb);
    int insert_at = st.insert_at >= 0 ? st.insert_at : n;
    int depth = 0;
    for (int i = 0; i <= n; i++) {
        if (i == insert_at) {
            if (!st.period) sb_addf(&sb, "weekly\n");
            if (st.rotate < 0) sb_addf(&sb, "rotate 4\n");
            if (!st.include_d && st.insert_at >= 0)
                sb_addf(&sb, "include /etc/logrotate.d\n");
        }
        if (i == n) break;
        /* 全局 rotate 0 就地改 4（深度 0 的 rotate 行）。 */
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (depth == 0 && st.rotate == 0 && strncmp(p, "rotate", 6) == 0 &&
            (p[6] == ' ' || p[6] == '\t')) {
            sb_addf(&sb, "rotate 4\n");
            continue;
        }
        sb_addf(&sb, "%s\n", lines[i]);
        for (const char *q = lines[i]; *q; q++) {
            if (*q == '{') depth++;
            else if (*q == '}' && depth > 0) depth--;
        }
    }
    if (!st.include_d && st.insert_at < 0)
        sb_addf(&sb, "include /etc/logrotate.d\n");
    free_lines(lines, n);
    free(content);
    txn_queue_fs_write(t, RP("/etc/logrotate.conf"), sb.buf ? sb.buf : "");
    sb_free(&sb);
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
    char *v = v2_kv_last("/etc/rsyslog.conf", "$FileCreateMode");
    if (!v) findings_add(out, F_WARN, "rsyslog $FileCreateMode 未设置（默认 0644，建议 0640）");
    else {
        char *mend = NULL;
        errno = 0;
        long m = strtol(v, &mend, 8);
        if (errno == ERANGE || mend == v || *mend != '\0' ||
            (m & 0137)) findings_add(out, F_FAIL, "rsyslog $FileCreateMode=%s 过宽（目标 ≤0640）", v);
        else findings_add(out, F_PASS, "rsyslog $FileCreateMode=%s 符合目标", v);
        free(v);
    }
    {
        /* deep53 P2-4: rsyslog.d bad $FileCreateMode overrides */
        char *dv = v2_dropin_kv("/etc/rsyslog.d", "$FileCreateMode");
        if (dv) {
            char *mend = NULL; errno = 0;
            long m = strtol(dv, &mend, 8);
            if (errno == ERANGE || mend == dv || *mend != '\0' || (m & 0137))
                findings_add(out, F_FAIL, "rsyslog.d $FileCreateMode=%s 过宽（目标 ≤0640）", dv);
            free(dv);
        }
    }
    int en = v2_svc_enabled("rsyslog");
    if (en == 1) findings_add(out, F_PASS, "rsyslog 服务已启用");
    else findings_add(out, F_WARN, "rsyslog 服务未启用或状态无法判定（enabled=%d）", en);
    /* deep14 F CIS Debian 6.1.2.6：rsyslog 不得接收远程日志
     * （imtcp/imudp 输入模块）。远程转发/gtls（6.1.2.5/6.1.2.8-
     * 6.1.2.10）需远程日志主机，CP 无此设施，对照表标不适用。 */
    {
        char *c = NULL;
        if (v2_read("/etc/rsyslog.conf", &c) == 0 && c) {
            int recv = 0, n = 0;
            char **lines = split_lines(c, &n);
            for (int i = 0; i < n; i++) {
                if (!line_is_data(lines[i])) continue;
                if (strstr(lines[i], "imtcp") || strstr(lines[i], "imudp") ||
                    strstr(lines[i], "$ModLoad imtcp") ||
                    strstr(lines[i], "$ModLoad imudp"))
                    recv = 1;
            }
            free_lines(lines, n);
            /* deep53 P2-4: rsyslog.d drop-ins also load modules */
            if (v2_dir_data_contains("/etc/rsyslog.d", ".conf", "imtcp") ||
                v2_dir_data_contains("/etc/rsyslog.d", ".conf", "imudp"))
                recv = 1;
            if (recv)
                findings_add(out, F_FAIL, "rsyslog 配置了 imtcp/imudp 远程接收（CIS 要求不接收远程日志，fix 将注释）");
            else
                findings_add(out, F_PASS, "rsyslog 未配置远程日志接收（无 imtcp/imudp）");
            free(c);
        }
    }
    return 0;
}

static int fix_rsyslog_enabled(struct txn *t)
{
    if (!v2_exists("/etc/rsyslog.conf")) return 2;
    txn_queue_fs_set(t, RP("/etc/rsyslog.conf"), "$FileCreateMode", "$FileCreateMode 0640");
    /* deep14 F：注释远程接收行（只写配置不重启 rsyslog） */
    txn_queue_fs_comment(t, RP("/etc/rsyslog.conf"),
                         "imtcp|imudp");
    {
        char **names = NULL; size_t nn = 0;
        char *rd = rp_alloc("/etc/rsyslog.d");
        if (eng_listdir(rd, &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".conf")) continue;
                char *orig = str_fmt("/etc/rsyslog.d/%s", names[i]);
                if (v2_data_line_contains(orig, "imtcp") == 1 ||
                    v2_data_line_contains(orig, "imudp") == 1)
                    txn_queue_fs_comment(t, RP(orig), "imtcp|imudp");
                {
                    char *fv = v2_kv_last(orig, "$FileCreateMode");
                    if (fv) {
                        char *mend = NULL; errno = 0;
                        long m = strtol(fv, &mend, 8);
                        if (errno == ERANGE || mend == fv || *mend != '\0' || (m & 0137))
                            txn_queue_fs_set(t, RP(orig), "$FileCreateMode",
                                             "$FileCreateMode 0640");
                        free(fv);
                    }
                }
                free(orig);
            }
            eng_listdir_free(names, nn);
        }
        free(rd);
    }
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
    if (hits.truncated)
        findings_add(out, F_WARN, "/var/log 遍历已截断，日志权限判定不完整");
    else if (bad == 0) findings_add(out, F_PASS, "/var/log 共 %d 个文件权限全部 ≤0640", checked);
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
/* deep53 P3-3: drop-in dirs (chrony sources.d/conf.d,
 * timesyncd.conf.d) are real config; scan them too. */
static int v2_dir_data_contains(const char *dir, const char *suffix,
                                const char *needle)
{
    char **names = NULL; size_t nn = 0;
    char *rd = rp_alloc(dir);
    if (eng_listdir(rd, &names, &nn) != 0) { free(rd); return 0; }
    free(rd);
    int found = 0;
    for (size_t i = 0; i < nn && !found; i++) {
        if (suffix && !ends_with(names[i], suffix)) continue;
        char *orig = str_fmt("%s/%s", dir, names[i]);
        if (v2_data_line_contains(orig, needle) == 1) found = 1;
        free(orig);
    }
    eng_listdir_free(names, nn);
    return found;
}


/* dn: chrony source = pool/server/peer directive whose
 * options lack noselect/offline. Substring match counted
 * comments/other keys and noselect-only sources. */
static int chrony_file_has_source(const char *abs)
{
    char *content = NULL;
    if (v2_read(abs, &content) != 0) return 0;
    int n = 0, found = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n && !found; i++) {
        if (!line_is_data(lines[i])) continue;
        char t0[32];
        if (line_token(lines[i], 0, t0, sizeof(t0)) != 0) continue;
        if (strcmp(t0, "pool") != 0 && strcmp(t0, "server") != 0 &&
            strcmp(t0, "peer") != 0)
            continue;
        int bad = 0;
        for (int k = 1; k < 16; k++) {
            char tk[64];
            if (line_token(lines[i], k, tk, sizeof(tk)) != 0) break;
            if (strcmp(tk, "noselect") == 0 ||
                strcmp(tk, "offline") == 0)
                bad = 1;
        }
        if (!bad) found = 1;
    }
    free_lines(lines, n);
    free(content);
    return found;
}
static int chrony_dir_has_source(const char *dir, const char *suffix)
{
    char **names = NULL; size_t nn = 0;
    char *rd = rp_alloc(dir);
    if (eng_listdir(rd, &names, &nn) != 0) { free(rd); return 0; }
    free(rd);
    int found = 0;
    for (size_t i = 0; i < nn && !found; i++) {
        if (suffix && !ends_with(names[i], suffix)) continue;
        char *orig = str_fmt("%s/%s", dir, names[i]);
        if (chrony_file_has_source(orig)) found = 1;
        free(orig);
    }
    eng_listdir_free(names, nn);
    return found;
}
static int chrony_configured(void)
{
    return chrony_file_has_source("/etc/chrony/chrony.conf") ||
           chrony_file_has_source("/etc/chrony.conf") ||
           chrony_dir_has_source("/etc/chrony/sources.d", ".sources") ||
           chrony_dir_has_source("/etc/chrony/conf.d", ".conf");
}

static int v2_timesync_configured(void)
{
    if (chrony_configured()) return 1;
    char *v = ccs_systemd_effective_kv("timesyncd.conf", "Time", "NTP");
    int ok = v && *v;
    free(v);
    if (!ok) {
        v = ccs_systemd_effective_kv("timesyncd.conf", "Time", "FallbackNTP");
        ok = v && *v;
        free(v);
    }
    return ok;
}

static int scan_time_synchronization(struct findings *out)
{
    if (v2_timesync_configured())
        findings_add(out, F_PASS, "时间同步已配置时间源（chrony pool/server 或 timesyncd NTP）");
    else
        findings_add(out, F_FAIL, "未配置时间同步源（chrony.conf 无 pool/server 且 timesyncd 无 NTP）");
    int en_chrony = v2_svc_enabled("chrony");
    if (en_chrony != 1) en_chrony = v2_svc_enabled("chronyd");
    int en_ts = v2_svc_enabled("systemd-timesyncd");
    int en = (en_chrony == 1 || en_ts == 1) ? 1 : -1;
    if (en == 1) findings_add(out, F_PASS, "时间同步服务已启用");
    else findings_add(out, F_WARN, "时间同步服务未启用或状态无法判定");
    /* deep14 F CIS 2.3.1.1：单一时间同步守护进程。双开只审计
     * WARN 不自动停任一（停错会跳时钟/断同步，人工择一）。
     * chrony 运行用户（Debian CIS 2.3.3.2 _chrony）同只审计：
     * 改 user 指令需重启 chrony 且属主迁移，人工处理。 */
    if (en_chrony == 1 && en_ts == 1)
        findings_add(out, F_WARN,
                     "chrony 与 systemd-timesyncd 同时启用（CIS 要求单一时间同步守护进程；只审计不自动停，人工择一）");
    if (en_chrony == 1) {
        char *u = v2_kv("/etc/chrony/chrony.conf", "user");
        if (!u) u = v2_kv("/etc/chrony.conf", "user");
        if (u && strcmp(u, "_chrony") != 0)
            findings_add(out, F_WARN, "chrony user=%s（CIS 目标 _chrony；改用户需重启与属主迁移，只审计）", u);
        free(u);
    }
    return 0;
}

static int fix_time_synchronization(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return 2;
    /* deep19 A P1-1：chrony 与 systemd-timesyncd/ntp 互斥，
     * install chrony 会连带删 timesyncd。已有任一时间源
     * 配置时只 enable 对应服务，不装 chrony 制造互斥删除。 */
    int chrony_cfg = chrony_configured();
    if (chrony_cfg) {
        v2_queue_svc_enable(t, "chrony");
        return 0;
    }
    {
        char *v = ccs_systemd_effective_kv("timesyncd.conf", "Time", "NTP");
        int ts_cfg = v && *v;
        free(v);
        if (ts_cfg) {
            v2_queue_svc_enable(t, "systemd-timesyncd");
            return 0;
        }
    }
    const char *pkgs[] = {"chrony"};
    const char *ldd = cfg_get("core", "local_deb_dir");
    ccs_queue_pkg_install_guarded(t, pkgs, 1, (ldd && *ldd) ? ldd : NULL,
                                  1, 0);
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
    /* cy：只有 aide.db 本体算基线；.new 未 mv、.gz 压缩件
     * aide --check 都读不到，旧判定假 PASS。 */
    {
        struct stat dst;
        int db_ok = stat(RP("/var/lib/aide/aide.db"), &dst) == 0 && dst.st_size > 0;
        if (db_ok)
            findings_add(out, F_PASS, "AIDE 基线数据库已初始化");
        else if (v2_exists("/var/lib/aide/aide.db.new"))
            findings_add(out, F_WARN, "AIDE 基线只有 aide.db.new 未启用（需 mv 为 aide.db）");
        else
            findings_add(out, F_WARN, "AIDE 基线数据库未初始化（需 aideinit）");
    }
    /* deep14 F CIS 6.3.2：文件系统完整性须定期检查（cron 或
     * systemd timer）。只审计 WARN：自动排 aide --check 的
     * 周期/告警通道属站点策略，CP 轮次内长扫描亦不合时宜。
     * 6.3.3 审计工具加密保护同为 MANUAL（对照表标注）。 */
    if (v2_exists("/etc/cron.daily/aide") || v2_exists("/etc/cron.d/aide") ||
        v2_exists("/etc/systemd/system/aidecheck.timer") ||
        v2_exists("/lib/systemd/system/aidecheck.timer") ||
        v2_exists("/usr/lib/systemd/system/aidecheck.timer"))
        findings_add(out, F_PASS, "AIDE 定期检查已配置（cron/timer）");
    else
        findings_add(out, F_WARN, "AIDE 未配置定期检查（无 cron.daily/aide 与 aidecheck.timer；CIS 6.3.2，fix 写 aidecheck systemd timer 并启用）");
    return 0;
}

static int fix_aide_integrity(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return 2;
    int queued = 0;
    if (v2_exec_exists("/usr/bin/aide") || v2_exec_exists("/usr/sbin/aide")) {
        if (!v2_exists("/var/lib/aide/aide.db")) {
            if (v2_exists("/var/lib/aide/aide.db.new")) {
                /* cy：.new 已生成只差启用，mv 而非重跑 aideinit */
                static const char *mv_av[] = {"mv", "/var/lib/aide/aide.db.new",
                                              "/var/lib/aide/aide.db", NULL};
                struct txn_step st; memset(&st, 0, sizeof(st));
                st.argv = mv_av; st.onfail = ONFAIL_CONTINUE;
                txn_queue_run_steps(t, &st, 1, 0);
            } else {
                const char *av[] = {"aideinit", "-y", "-f", NULL};
                struct txn_step st; memset(&st, 0, sizeof(st));
                st.argv = av; st.onfail = ONFAIL_CONTINUE;
                txn_queue_run_steps(t, &st, 1, 0);
            }
            queued = 1;
        }
    } else {
        const char *pkgs[] = {"aide", "aide-common"};
        const char *ldd = cfg_get("core", "local_deb_dir");
        ccs_queue_pkg_install_guarded(t, pkgs, 2,
                                       (ldd && *ldd) ? ldd : NULL, 1, 0);
        queued = 1;
    }
    /* deep16 B audit-only 自动修：aidecheck systemd timer。
     * DB 已存在也不再直接 return 2——定期检查缺失照常补。 */
    if (!v2_exists("/etc/cron.daily/aide") &&
        !v2_exists("/etc/cron.d/aide") &&
        !v2_exists("/etc/systemd/system/aidecheck.timer") &&
        !v2_exists("/lib/systemd/system/aidecheck.timer") &&
        !v2_exists("/usr/lib/systemd/system/aidecheck.timer")) {
        txn_queue_fs_write(t, RP("/etc/systemd/system/aidecheck.service"),
            "[Unit]\n"
            "Description=AIDE file integrity check\n"
            "After=network.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/usr/bin/aide --check\n");
        txn_queue_fs_write(t, RP("/etc/systemd/system/aidecheck.timer"),
            "[Unit]\n"
            "Description=Daily AIDE file integrity check\n\n"
            "[Timer]\n"
            "OnCalendar=daily\n"
            "Persistent=true\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n");
        v2_queue_svc_enable(t, "aidecheck.timer");
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= v2-32. account_inactivity_lock 账户不活动锁定 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.1.4（/etc/default/useradd INACTIVE ≤30） */
static int scan_account_inactivity_lock(struct findings *out)
{
    long want = cfg_get_int("linux.password", "inactive_days", 30);
    char *v = v2_kv_last("/etc/default/useradd", "INACTIVE");
    if (!v) {
        findings_add(out, F_FAIL, "/etc/default/useradd INACTIVE 未设置（新账户永不因不活动禁用）");
        return 0;
    }
    long x = 0;
    int valid = parse_long_strict(v, &x);
    if (!valid)
        findings_add(out, F_FAIL, "INACTIVE=%s 为非法值（须 0..%ld 整数）", v, want);
    free(v);
    if (!valid) return 0;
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
            char tok[64];
            size_t li = 0;
            const char *s = hit + strlen("TMOUT=");
            /* deep51 B-P2-8: shell assignment lexing -
             * quoted '900'/"900" is the value; unquoted
             * 900#x keeps the # (not a comment) and
             * fails strict parse; 900 # comment is 900 */
            int tmout_bad = 0;
            if (*s == '\'' || *s == '"') {
                char qc = *s++;
                while (s[li] && s[li] != qc &&
                       li < sizeof(tok) - 1) {
                    tok[li] = s[li]; li++;
                }
                if (s[li] != qc) li = 0;
                else {
                    /* deep52 B-P2-6: '900'x shell value is
                     * 900x (non-numeric, inert) - tail after
                     * closing quote must be blank/;/comment */
                    const char *tail = s + li + 1;
                    while (*tail == ' ' || *tail == '\t')
                        tail++;
                    if (*tail && *tail != ';' && *tail != '#')
                        tmout_bad = 1;
                }
            } else {
                while (s[li] && !strchr(" \t;\"", s[li]) &&
                       li < sizeof(tok) - 1) {
                    tok[li] = s[li]; li++;
                }
                /* truncation: token continues past buffer */
                if (s[li] && !strchr(" \t;\"", s[li]))
                    tmout_bad = 1;
            }
            if (tmout_bad) li = 0;
            tok[li] = '\0';
            long tv = -1;
            *out_val = parse_long_strict(tok, &tv) ? tv : -1;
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
    txn_queue_fs_write(t, RP("/etc/profile.d/zzz-ccs-timeout.sh"), content);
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
                if (!parse_long_strict(f[2], &gid)) gid = -1;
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
    int authenticate;     /* deep14：全局 authenticate 生效值（缺省 1） */
    long timestamp_timeout; /* -2 未设置（sudo 缺省 15），-1=永不过期 */
    long passwd_tries;    /* -2 未设置（sudo 缺省 3） */
    int scoped_noauth;    /* 作用域 Defaults !authenticate 条数 */
    int scoped;           /* 作用域 Defaults 条数 */
    char scoped_example[160];
    int saw_include;      /* 主文件是否含任何 include 指令 */
};
static void sudo_state_init(struct sudo_state *st)
{
    memset(st, 0, sizeof(*st));
    st->authenticate = 1;
    st->timestamp_timeout = -2;
    st->passwd_tries = -2;
}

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
        if (strcmp(name, "use_pty") == 0 || strcmp(name, "logfile") == 0) {
            const char *eq = strchr(opt, '=');
            int val = neg ? 0 : 1;
            if (eq) {
                char *vv = trim((char *)eq + 1);
                int b;
                if (ccs_parse_bool(vv, &b)) val = neg ? !b : b;
                else if (!*vv || strcmp(vv, "\"\"") == 0 || strcmp(vv, "''") == 0) val = 0;
            }
            if (name[0] == 'u') st->pty = val; else st->logfile = val;
        }
        else if (strcmp(name, "authenticate") == 0) {
            /* !authenticate / authenticate=false 均免密（deep14） */
            const char *eq = strchr(opt, '=');
            int val = neg ? 0 : 1;
            if (eq) {
                char *vv = trim((char *)eq + 1);
                int b;
                if (ccs_parse_bool(vv, &b)) val = neg ? !b : b;
            }
            st->authenticate = val;
        } else if (strcmp(name, "timestamp_timeout") == 0 ||
                   strcmp(name, "passwd_tries") == 0) {
            const char *eq = strchr(opt, '=');
            long v;
            if (eq && parse_long_strict(trim((char *)eq + 1), &v)) {
                if (name[0] == 't') st->timestamp_timeout = v;
                else st->passwd_tries = v;
            } else if (name[0] == 't') st->timestamp_timeout = -3;
            else st->passwd_tries = -3;
        }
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
                /* deep14：作用域 !authenticate 同样免密，单独计数判 FAIL。
                 * 作用域规格到首个空白为止，其后为选项串。 */
                {
                    const char *sp = ln + 8;
                    while (*sp && *sp != ' ' && *sp != '\t') sp++;
                    if (*sp) {
                        struct sudo_state tmp;
                        sudo_state_init(&tmp);
                        char *opts = xstrdup(sp);
                        sudo_apply_defaults_opts(&tmp, opts);
                        free(opts);
                        if (!tmp.authenticate) st->scoped_noauth++;
                    }
                }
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
    sudo_state_init(&st);
    sudo_process_file("/etc/sudoers", &st, 0, 1);
    if (!st.authenticate)
        findings_add(out, F_FAIL, "sudoers 全局 Defaults !authenticate（sudo 免密，fix 将删除并恢复认证）");
    else if (st.scoped_noauth > 0)
        findings_add(out, F_FAIL, "sudoers 存在 %d 条作用域 Defaults !authenticate（特定用户/主机/命令免密，fix 将删除）",
                     st.scoped_noauth);
    else
        findings_add(out, F_PASS, "sudo 需认证（无全局/作用域 !authenticate）");
    if (st.timestamp_timeout == -2)
        findings_add(out, F_FAIL, "sudoers 未设置 Defaults timestamp_timeout（目标显式 <=15 分钟，fix 将补 15）");
    else if (st.timestamp_timeout < 0 || st.timestamp_timeout > 15)
        findings_add(out, F_FAIL, "sudoers Defaults timestamp_timeout=%ld（目标 0..15，-1 为永不过期）",
                     st.timestamp_timeout);
    else
        findings_add(out, F_PASS, "sudoers Defaults timestamp_timeout=%ld 符合目标 <=15",
                     st.timestamp_timeout);
    if (st.passwd_tries != 3)
        findings_add(out, F_FAIL, "sudoers Defaults passwd_tries=%s（目标显式 =3，fix 将补齐）",
                     st.passwd_tries == -2 ? "未设置" : "非 3");
    else
        findings_add(out, F_PASS, "sudoers Defaults passwd_tries=3");
    {
        struct stat dst;
        if (lstat(RP("/etc/sudoers.d"), &dst) == 0 && S_ISDIR(dst.st_mode)) {
            unsigned cur = (unsigned)(dst.st_mode & 07777);
            if (cur != 0750)
                findings_add(out, F_FAIL, "/etc/sudoers.d 权限 %04o（目标 0750）", cur);
            else
                findings_add(out, F_PASS, "/etc/sudoers.d 权限 0750");
        }
    }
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
    sudo_state_init(&st);
    sudo_process_file("/etc/sudoers", &st, 0, 1);
    struct stat dst;
    unsigned dir_cur = lstat(RP("/etc/sudoers.d"), &dst) == 0 &&
                  S_ISDIR(dst.st_mode)
                  ? (unsigned)(dst.st_mode & 07777) : 0;
    int dir_bad = dir_cur && (dir_cur & ~0750u);
    int need_auth = !st.authenticate || st.scoped_noauth > 0;
    int need_ts = st.timestamp_timeout == -2 ||
                  st.timestamp_timeout < 0 || st.timestamp_timeout > 15;
    int need_tries = st.passwd_tries != 3;
    if (st.pty && st.logfile && !need_auth && !need_ts && !need_tries &&
        !dir_bad)
        return 2;   /* 已生效：不重复追加 */
    /* deep26 A-P0-6/P2-2：need_auth 先过与 nopasswd 相同的防锁死
     * 门（无口令型可用管理员时追加 authenticate 会覆盖唯一免密
     * 提权路径）；修复改源行删除（作用域 !authenticate 计数才
     * 收敛、重复 fix 不再反复追加），删不到源行才追加补齐。 */
    if (need_auth && !ccs_usable_admin_path(NULL, 1)) {
        ccs_fix_skip_reason_set(
            "无口令型可用管理员路径，未恢复 sudo authenticate（防组合锁死提权）："
            "MANUAL 先给 sudo 管理员设置强口令后重跑");
        need_auth = 0;
    }
    if (need_auth) {
        struct strvec files = {0};
        collect_sudo_files(&files);
        int stripped = 0;
        for (size_t i = 0; i < files.n; i++)
            if (sudo_file_strip_noauth_ex(t, files.v[i], 0)) stripped = 1;
        sv_free(&files);
        if (!stripped)
            txn_queue_fs_append(t, RP("/etc/sudoers"),
                                "Defaults authenticate");
    }
    if (need_ts)
        txn_queue_fs_append(t, RP("/etc/sudoers"),
                            "Defaults timestamp_timeout=15");
    if (need_tries)
        txn_queue_fs_append(t, RP("/etc/sudoers"), "Defaults passwd_tries=3");
    if (!st.pty) txn_queue_fs_append(t, RP("/etc/sudoers"), "Defaults use_pty");
    if (!st.logfile) txn_queue_fs_append(t, RP("/etc/sudoers"), "Defaults logfile=\"/var/log/sudo.log\"");
    if (dir_bad) {
        char *rp = rp_alloc("/etc/sudoers.d");
        v2_queue_chmod_octal(t, rp, dir_cur & 0750u);
        free(rp);
    }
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
        ccs_queue_pkg_install_guarded(t, pkgs, 2, (ldd && *ldd) ? ldd : NULL, 1, 0);
    }
    v2_queue_svc_enable(t, "apparmor");
    return 0;
}

/* ================= v2-37. password_hashing_algorithm 口令加密算法 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.1.3 / login.defs（ENCRYPT_METHOD 应为 YESCRYPT/SHA512） */
static int scan_password_hashing_algorithm(struct findings *out)
{
    char *v = v2_kv_last("/etc/login.defs", "ENCRYPT_METHOD");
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
    /* deep29 A-P2-10：已有 scenario 声明时，可选键未声明的 TIP
     * 降 F_MANUAL（信息提示），不使退出码恒 3；全无声明时
     * 仍 WARN（真缺输入）。 */
    int any_scenario = 0;
    for (size_t i = 0; i < SCENARIO_BASELINE_NKEYS; i++) {
        int nn = 0;
        char **ll = cfg_get_list("scenario", SCENARIO_BASELINE_KEYS[i], &nn);
        if ((ll && nn > 0) ||
            ccs_scenario_key_present_trusted(
                SCENARIO_BASELINE_KEYS[i]))
            any_scenario = 1;
        cfg_free_list(ll, nn);
    }
    for (size_t i = 0; i < SCENARIO_BASELINE_NKEYS; i++) {
        int n = 0;
        char **list = cfg_get_list("scenario", SCENARIO_BASELINE_KEYS[i], &n);
        if (list && n > 0 &&
            strcmp(SCENARIO_BASELINE_KEYS[i], "remote_access") == 0) {
            /* deep21 P1-2：remote_access 在 Linux 无消费方
             * （sshd/firewall 不读任意字符串声明），旧口径报
             * PASS「已声明」等于没声明还误以为已覆盖。改 WARN
             * 明示不生效、不计入已声明数。 */
            findings_add(out, F_WARN,
                         "已声明 remote_access（%d 项）但 Linux 本平台无消费方，"
                         "此声明在 Debian/Mint 不生效——远程访问限制须靠 "
                         "sshd/firewall 检查面与 required_services 核对，"
                         "请勿据此以为已覆盖", n);
        } else if (list && n > 0 &&
                   strcmp(SCENARIO_BASELINE_KEYS[i], "prohibited_items") == 0) {
            /* deep21 P1-2：prohibited_items 已并入 Linux
             * prohibited_software 按包名精确匹配消费（见
             * checks_v1.c prohib_collect），PASS 带口径明示。 */
            findings_add(out, F_PASS,
                         "已声明：prohibited_items（%d 项，Linux 按包名精确匹配"
                         "并入 prohibited_software；非包名条目不生效，"
                         "请核对条目为 dpkg 包名）", n);
            declared++;
        } else if (list && n > 0 &&
                   (strcmp(SCENARIO_BASELINE_KEYS[i], "authorized_users") == 0 ||
                    strcmp(SCENARIO_BASELINE_KEYS[i], "admins") == 0) &&
                   !ccs_scenario_declared_trusted(SCENARIO_BASELINE_KEYS[i])) {
            /* deep22 P1-3：非法标识符/占位名单不得报 PASS——
             * 删除/摘组门不开，明示按未声明处理。来源不可信
             * （ambient）同此口径。 */
            findings_add(out, F_WARN,
                         "已声明 %s（%d 项）但含非法标识符/占位或来源不可信，"
                         "按未声明处理：删除/摘组门不开，请对照 ReadMe 写真实"
                         "账户名", SCENARIO_BASELINE_KEYS[i], n);
        } else if (list && n > 0) {
            /* deep28 A-P2-3：报名字不只报计数（写错但合法的
             * 名字靠计数看不出，确认屏须逐字核对） */
            struct sbuf nb; sb_init(&nb);
            for (int j = 0; j < n; j++) {
                if (j) sb_add(&nb, ",");
                sb_add(&nb, list[j]);
            }
            findings_add(out, F_PASS, "已声明：%s（%d 项）：%s",
                         SCENARIO_BASELINE_KEYS[i], n,
                         nb.buf ? nb.buf : "");
            sb_free(&nb);
            declared++;
        } else if (ccs_scenario_key_present_trusted(
                       SCENARIO_BASELINE_KEYS[i])) {
            /* deep50 A-P2-1: explicit empty is declared */
            findings_add(out, F_PASS,
                         "已声明：%s（显式空声明，0 项零基线）",
                         SCENARIO_BASELINE_KEYS[i]);
            declared++;
        } else if (strcmp(SCENARIO_BASELINE_KEYS[i], "authorized_users") == 0) {
            /* 实测反馈：baked 无场景时未授权用户无人报。TIP 附当前
             * 普通用户清单，操作员对照 ReadMe 快速注入 [scenario]。 */
            struct pw_list pw = {0};
            struct strvec users = {0};
            if (pw_load(&pw) == 0) {
                for (int j = 0; j < pw.n; j++)
                    if (pw.v[j].uid >= 1000 && pw.v[j].uid < 65534)
                        sv_push_dup(&users, pw.v[j].name);
                pw_free(&pw);
            }
            struct sbuf jb; sb_init(&jb);
            for (size_t j2 = 0; j2 < users.n && j2 < 40; j2++) {
                if (j2) sb_add(&jb, " ");
                sb_add(&jb, users.v[j2]);
            }
            char *j = jb.buf ? jb.buf : xstrdup("");
            findings_add(out, F_WARN,
                         "TIP：未声明 authorized_users，场景相关基线无法判定——当前普通用户：%s；请对照 ReadMe 写 scenario 文件后以 --scenario 注入，例如：[scenario] authorized_users = <授权用户> / admins = <管理员> / required_group_members = <user:group> / required_groups = <组> / weak_password_users = <弱密码用户>，再跑 scan/fix --scenario <文件>（声明后未授权用户删除、非管理员摘 sudo、建组加成员才可执行，高危项仍逐项确认）",
                         users.n ? j : "（无）");
            free(j);
            sv_free(&users);
        } else {
            int optional = strcmp(SCENARIO_BASELINE_KEYS[i], "required_software") == 0 ||
                           strcmp(SCENARIO_BASELINE_KEYS[i], "prohibited_items") == 0 ||
                           strcmp(SCENARIO_BASELINE_KEYS[i], "remote_access") == 0;
            findings_add(out, (any_scenario && optional) ? F_MANUAL : F_WARN,
                         "TIP：未声明 %s，场景相关基线无法判定——请在 [scenario] 中声明或人工确认%s",
                         SCENARIO_BASELINE_KEYS[i],
                         (any_scenario && optional)
                             ? "（可选键，显式声明空值/确认无此要求后可忽略）" : "");
        }
        cfg_free_list(list, n);
    }
    /* deep21 P1-2 同类全扫：SCENARIO_KEYS 中 Windows/Server
     * 专用键在 Linux 无消费方，声明了静默无效。逐键 WARN
     * 明示（required/allowed_shares 已并入 samba_shares、
     * allowed_hosts/expected_default_browser/mail 三键/
     * allowed_paths/media_exempt_paths Linux 有消费，
     * 不在此列；deep22 P1-2 交叉核对 checks_v1 豁免表）。 */
    {
        static const char *const win_only_keys[] = {
            "rdp_requirement", "required_roles", "prohibited_roles",
            "required_features", "prohibited_features",
            "required_apps", "prohibited_apps", "allowed_services",
            "prohibited_services", "allowed_listeners",
            "allowed_everyone_paths", "repair_paths", "allowed_rules",
            "prohibited_rules", "allowed_extensions",
            "prohibited_extensions", "expected_remote_desktop_users",
            "expected_backup_operators", "expected_power_users",
            "exempt_holders", "expected_block_rules", "exempt_rules",
            "exempt_volumes", "exempt_listeners", "allowed_debuggers",
            "allowed_appinit_dlls", "allowed_proxies",
            "allowed_dns_servers",
            "allowed_app_pools", "allowed_iis_sites",
            "expected_account_operators", "expected_server_operators",
            "expected_print_operators",
            "expected_network_configuration_operators",
            "expected_hyperv_administrators",
            "expected_remote_management_users", NULL
        };
        for (int i = 0; win_only_keys[i]; i++) {
            int n = 0;
            char **list = cfg_get_list("scenario", win_only_keys[i], &n);
            if (list && n > 0)
                findings_add(out, F_WARN,
                             "已声明 %s（%d 项）但 Linux 本平台无消费方，"
                             "此声明在 Debian/Mint 不生效（Windows/Server 键），"
                             "请勿据此以为已覆盖", win_only_keys[i], n);
            cfg_free_list(list, n);
        }
    }
    /* deep22 P1-2：allowed_paths/media_exempt_paths 在 Linux
     * 有真实消费方（checks_v1 media_path_never_touch 媒体永不
     * 处置豁免前缀），deep21 误列 win_only 报无消费会诱导
     * 操作员删掉保护性声明。移出 win_only 并 PASS 明示。 */
    {
        static const char *const media_keys[] = {
            "allowed_paths", "media_exempt_paths", NULL
        };
        for (int i = 0; media_keys[i]; i++) {
            int n = 0;
            char **list = cfg_get_list("scenario", media_keys[i], &n);
            if (list && n > 0)
                findings_add(out, F_PASS,
                             "已声明：%s（%d 项，Linux 媒体豁免前缀，"
                             "命中路径永不进媒体处置集，请保留此声明）",
                             media_keys[i], n);
            cfg_free_list(list, n);
        }
    }
    if (declared == 0)
        findings_add(out, F_WARN, "TIP：未提供任何场景输入，本次仅执行通用安全基线");
    /* deep13 A：账户组任务声明汇总 + 手动清单（只在已声明/确有
     * 手动项时出现，不改变六键齐备性计数口径）。 */
    {
        static const char *const extra_keys[] = {
            "required_group_members", "required_groups", NULL
        };
        for (int i = 0; extra_keys[i]; i++) {
            int n = 0;
            char **list = cfg_get_list("scenario", extra_keys[i], &n);
            if (list && n > 0) {
                struct sbuf nb; sb_init(&nb);
                for (int j = 0; j < n; j++) {
                    if (j) sb_add(&nb, ",");
                    sb_add(&nb, list[j]);
                }
                findings_add(out, F_PASS, "已声明：%s（%d 项）：%s",
                             extra_keys[i], n, nb.buf ? nb.buf : "");
                sb_free(&nb);
            }
            cfg_free_list(list, n);
        }
        int nweak = 0;
        char **weak = ccs_scenario_weak_password_users(&nweak);
        for (int i = 0; i < nweak; i++)
            findings_add(out, F_MANUAL, "MANUAL 清单：弱密码用户 %s 须人工改密（sudo passwd %s），改完从 weak_password_users 移除后复扫；详见 passwd_policy",
                         weak[i], weak[i]);
        /* deep24：未声明弱密码入口明示（scenario 已有声明时） */
        int raw_declared = declared;
        if (raw_declared == 0) {
            static const char *const rk[] = {
                "authorized_users", "admins", "required_services", NULL};
            for (int i = 0; rk[i] && raw_declared == 0; i++) {
                int rn = 0;
                char **rl = cfg_get_list("scenario", rk[i], &rn);
                if (rl && rn > 0) raw_declared = 1;
                cfg_free_list(rl, rn);
            }
        }
        if (nweak == 0 && raw_declared > 0)
            findings_add(out, F_MANUAL,
                         "TIP：未声明 weak_password_users，哈希无法判定口令长度——"
                         "ReadMe 若提到弱/短口令用户，请在 [scenario] 声明 "
                         "weak_password_users = <用户>（fix 不自动重置未声明"
                         "用户密码，声明后进 MANUAL 改密清单，改完移除声明复扫）");
        cfg_free_list(weak, nweak);
        struct sh_list sh = {0};
        if (sh_load(&sh) == 0) {
            int nknown = 0;
            char **known = cfg_get_list("linux.accounts",
                                        "known_passwords", &nknown);
            for (int i = 0; i < sh.n; i++) {
                if (sh.v[i].pw && sh.v[i].pw[0] == '\0') {
                    if (strcmp(sh.v[i].name, "root") == 0)
                        findings_add(out, F_MANUAL, "MANUAL 清单：root 空密码须锁定（sudo passwd -l root；root_lock/empty_password_fields fix 亦会锁定）");
                    else
                        findings_add(out, F_MANUAL, "MANUAL 清单：空密码用户 %s 须人工改密或锁定（sudo passwd %s / sudo usermod -L %s）",
                                     sh.v[i].name, sh.v[i].name, sh.v[i].name);
                } else if (known && nknown > 0 &&
                           shadow_pw_is_known(sh.v[i].pw, known, nknown)) {
                    findings_add(out, F_MANUAL, "MANUAL 清单：已知弱密码用户 %s（命中 known_passwords）须人工改密（sudo passwd %s）",
                                 sh.v[i].name, sh.v[i].name);
                }
            }
            cfg_free_list(known, nknown);
            sh_free(&sh);
        }
    }
    /* deep28 A-P1-4：baked 保护性豁免靠「省略」关不掉——
     * scenario 已注入但未明示 prohibited 时，EV 豁免仍生效
     * （wireshark 不 purge、apache2 不停+防火墙开洞、sshd
     * 端口开洞）。逐项 WARN 明示当前生效豁免，要求对照
     * ReadMe：禁用须写 prohibited_items 破豁免。 */
    if (declared > 0) {
        int npro = 0, nreq = 0;
        char **pro = cfg_get_list("scenario", "prohibited_items", &npro);
        char **req = cfg_get_list("scenario", "required_services", &nreq);
        const char *allow_pkg = profile_expected_value(
            "prohibited_software", "allowed_packages");
        if (allow_pkg && *allow_pkg &&
            !(pro && cfg_list_has(pro, npro, allow_pkg)))
            findings_add(out, F_MANUAL,
                "baked 豁免生效中：allowed_packages=%s 豁免 prohibited purge"
                "（scenario 省略不关豁免）；ReadMe 若禁用 %s，须写 "
                "prohibited_items=%s 破豁免，否则保留不 purge",
                allow_pkg, allow_pkg, allow_pkg);
        const char *ev_req = profile_expected_value(
            "required_services", "required_services");
        if (ev_req && strstr(ev_req, "apache2") &&
            !(req && cfg_list_has(req, nreq, "apache2")) &&
            !(pro && cfg_list_has(pro, npro, "apache2")))
            findings_add(out, F_MANUAL,
                "baked 豁免生效中：画像预声明 apache2（scenario 未声明 "
                "required_services 含 apache2、也未 prohibited）：Apache "
                "不停用且防火墙补 80/443；ReadMe 若禁用 Apache 须写 "
                "prohibited_items=apache2，必需则写进 required_services");
        if (eng_exists(RP("/etc/ssh/sshd_config")) &&
            !(req && (cfg_list_has(req, nreq, "ssh") ||
                      cfg_list_has(req, nreq, "sshd"))) &&
            !(pro && (cfg_list_has(pro, npro, "ssh") ||
                      cfg_list_has(pro, npro, "openssh-server"))))
            findings_add(out, F_MANUAL,
                "防火墙 SSH 开洞提示：scenario 未声明 required_services "
                "含 ssh/sshd、也未 prohibited ssh，sshd_config 存在时 "
                "firewall fix 仍补 SSH 端口放行；ReadMe 若禁用 SSH，"
                "请核对防火墙规则并写 prohibited_items=openssh-server");
        cfg_free_list(pro, npro);
        cfg_free_list(req, nreq);
    }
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
