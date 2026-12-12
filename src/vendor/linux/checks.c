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

/* 在 "key<空白/=>value" 型配置文件里查 key（大小写敏感），返回 malloc'd value 或 NULL */
static char *kv_find(const char *content, const char *key)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char *result = NULL;
    size_t kl = strlen(key);
    for (int i = 0; i < n && !result; i++) {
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

/* 当前生效 minlen（pwquality.conf 优先，其次 common-password 的 pam 行）；未配置返回 -1。
 * 两处均为末行生效：pwquality.conf 的 libpwquality 覆盖语义、common-password 里
 * 后出现的 pam_pwquality 行覆盖先出现的行。首匹配（旧 kv_find/strstr）会把
 * “先写强值、后写弱值”误判为强（审查 P1，E 变异缺口）；注释行永不计入。 */
static long passwd_current_minlen(void)
{
    long minlen = -1;
    char *pqc = NULL;
    if (eng_read(RP("/etc/security/pwquality.conf"), &pqc, NULL) == 0) {
        char *mv = kv_find_last(pqc, "minlen");
        if (mv) {
            char *end = NULL;
            long v = strtol(mv, &end, 10);
            if (end != mv) minlen = v;
            free(mv);
        }
        free(pqc);
    }
    if (minlen < 0) {
        char *cp = NULL;
        if (eng_read(RP("/etc/pam.d/common-password"), &cp, NULL) == 0) {
            int n = 0;
            char **lines = split_lines(cp, &n);
            for (int i = 0; i < n; i++) {
                if (!line_is_data(lines[i])) continue;
                char *hit = NULL;
                for (char *p = lines[i]; (p = strstr(p, "minlen=")) != NULL; p++)
                    hit = p;
                if (hit) {
                    const char *num = hit + strlen("minlen=");
                    char *end = NULL;
                    long v = strtol(num, &end, 10);
                    if (end != num) minlen = v;
                }
            }
            free_lines(lines, n);
            free(cp);
        }
    }
    return minlen;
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
    "dbus", "network-manager", "systemd-udevd", NULL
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
    if (!shell || !*shell) return 0;
    if (strstr(shell, "nologin")) return 0;
    if (strcmp(shell, "/bin/false") == 0) return 0;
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
    /* login.defs 三键一律用末行生效取值（见 login_defs_value）：注释行
     * 与重复行不得欺骗判定；重复且取值冲突时另告警。 */
    int cnt = 0, conf = 0;
    char *v = login_defs_value(content, "PASS_MAX_DAYS", &cnt, &conf);
    if (conf) findings_add(out, F_WARN, "login.defs 中 PASS_MAX_DAYS 重复定义且取值不一致（以后行为准）");
    if (!v) findings_add(out, F_FAIL, "PASS_MAX_DAYS 未设置（密码永不过期）");
    else {
        long x = strtol(v, NULL, 10);
        if (x < 0 || x > tmax) findings_add(out, F_FAIL, "PASS_MAX_DAYS=%ld（目标 ≤%ld）", x, tmax);
        else findings_add(out, F_PASS, "PASS_MAX_DAYS=%ld 符合目标 ≤%ld", x, tmax);
        free(v);
    }
    v = login_defs_value(content, "PASS_MIN_DAYS", &cnt, &conf);
    if (conf) findings_add(out, F_WARN, "login.defs 中 PASS_MIN_DAYS 重复定义且取值不一致（以后行为准）");
    if (!v) findings_add(out, F_FAIL, "PASS_MIN_DAYS 未设置");
    else {
        long x = strtol(v, NULL, 10);
        /* CP19 Q7：精确等于期望值（缺省 7），不是 >=。 */
        if (x != tmin) findings_add(out, F_FAIL, "PASS_MIN_DAYS=%ld（目标精确为 %ld）", x, tmin);
        else findings_add(out, F_PASS, "PASS_MIN_DAYS=%ld 符合目标（精确为 %ld）", x, tmin);
        free(v);
    }
    v = login_defs_value(content, "PASS_WARN_AGE", &cnt, &conf);
    if (conf) findings_add(out, F_WARN, "login.defs 中 PASS_WARN_AGE 重复定义且取值不一致（以后行为准）");
    if (!v) findings_add(out, F_WARN, "PASS_WARN_AGE 未设置");
    else {
        long x = strtol(v, NULL, 10);
        if (x < twarn) findings_add(out, F_WARN, "PASS_WARN_AGE=%ld（目标 ≥%ld）", x, twarn);
        else findings_add(out, F_PASS, "PASS_WARN_AGE=%ld 符合目标 ≥%ld", x, twarn);
        free(v);
    }
    free(content);

    /* pwquality minlen：pwquality.conf 优先，其次 common-password 的 pam 行 */
    long minlen = passwd_current_minlen();
    if (minlen < 0) findings_add(out, F_FAIL, "pwquality minlen 未配置（默认 8，目标 ≥%ld）", tlen);
    else if (minlen < tlen) findings_add(out, F_FAIL, "pwquality minlen=%ld（目标 ≥%ld）", minlen, tlen);
    else findings_add(out, F_PASS, "pwquality minlen=%ld 符合目标 ≥%ld", minlen, tlen);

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
    /* login.defs 三键：先注释全部现存数据行，再 FS_SET 追加期望值。
     * FS_SET 只替换首个匹配行；重复定义时旧行会留下并继续生效（末行
     * 胜出），故必须先注释再写，否则 fix 在重复行场景下不收敛。 */
    char *login_defs = rp_alloc("/etc/login.defs");
    char *pat, *line;
    pat = str_fmt("^PASS_MAX_DAYS([[:space:]=]|$)");
    txn_queue_fs_comment(t, login_defs, pat); free(pat);
    line = str_fmt("PASS_MAX_DAYS %ld", tmax);
    txn_queue_fs_set(t, login_defs, "PASS_MAX_DAYS", line); free(line);
    pat = str_fmt("^PASS_MIN_DAYS([[:space:]=]|$)");
    txn_queue_fs_comment(t, login_defs, pat); free(pat);
    line = str_fmt("PASS_MIN_DAYS %ld", tmin);
    txn_queue_fs_set(t, login_defs, "PASS_MIN_DAYS", line); free(line);
    pat = str_fmt("^PASS_WARN_AGE([[:space:]=]|$)");
    txn_queue_fs_comment(t, login_defs, pat); free(pat);
    line = str_fmt("PASS_WARN_AGE %ld", twarn);
    txn_queue_fs_set(t, login_defs, "PASS_WARN_AGE", line); free(line);
    free(login_defs);
    /* minlen 只上调不下调：当前生效值已达期望时不排队任何写入。
     * 先注释全部现存 minlen 数据行再写：FS_SET 只替换首个匹配行，
     * 重复定义时末行旧值会继续生效，fix 不收敛（与 login.defs 三键
     * 同款处理，审查 P1）。 */
    long cur_minlen = passwd_current_minlen();
    if (cur_minlen < tlen) {
        char *pat = str_fmt("^minlen([[:space:]=]|$)");
        txn_queue_fs_comment(t, RP("/etc/security/pwquality.conf"), pat); free(pat);
        line = str_fmt("minlen = %ld", tlen);
        txn_queue_fs_set(t, RP("/etc/security/pwquality.conf"), "minlen", line); free(line);
        /* P2-29/疑似5 落点按 Key 方法：Mint Q11 minlen 写 pam_unix.so
         * 行；Debian Q8 写 pam_pwquality.so 行。先剥旧 minlen token
         * 再追加，避免弱值残留（token_append 同键判重会跳过）。 */
        if (eng_is_regular_file(RP("/etc/pam.d/common-password"))) {
            char *tok = str_fmt("minlen=%ld", tlen);
            if (is_mint_distro()) {
                txn_queue_fs_strip_token(t, RP("/etc/pam.d/common-password"),
                                         "pam_unix\\.so", "minlen=*");
                txn_queue_fs_token_append(t, RP("/etc/pam.d/common-password"),
                                          "pam_unix\\.so", "minlen=", tok);
            } else {
                txn_queue_fs_token_append(t, RP("/etc/pam.d/common-password"),
                                          "pam_pwquality\\.so", "minlen=", tok);
            }
            free(tok);
        }
    }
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
    for (int i = 0; i < pw.n; i++)
        if (pw.v[i].uid == 0 && strcmp(pw.v[i].name, "root") != 0)
            findings_add(out, F_FAIL, "UID 0 账户不是 root：%s", pw.v[i].name);
    int nexp = 0;
    char **expected = cfg_get_list("linux.accounts", "expected_users", &nexp);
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
    return 0;
}

/* ================= 3. pam_lockout PAM 登录锁定 ================= */
static const char *pam_auth_path(char *buf, size_t n)
{
    if (eng_is_regular_file(RP("/etc/pam.d/common-auth"))) { snprintf(buf, n, "%s", RP("/etc/pam.d/common-auth")); return buf; }
    if (eng_is_regular_file(RP("/etc/pam.d/system-auth"))) { snprintf(buf, n, "%s", RP("/etc/pam.d/system-auth")); return buf; }
    return NULL;
}

/* 空白归一化：首尾去空白，内部连续空白折叠为单个空格（PAM 行比对用）。 */
static char *norm_ws(const char *s)
{
    struct sbuf sb;
    sb_init(&sb);
    int pending_space = 0, started = 0;
    for (const char *p = s; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            if (started) pending_space = 1;
        } else {
            if (pending_space) sb_addn(&sb, " ", 1);
            pending_space = 0;
            started = 1;
            sb_addn(&sb, p, 1);
        }
    }
    return sb.buf ? sb.buf : xstrdup("");
}

/* 数据行中与期望行空白归一化后完全相同的行的下标（-1=缺失）；
 * 顺序校验用（PAM 是顺序敏感的，只判存在不判顺序会漏报）。 */
static int pam_exact_line_index(const char *content, const char *want_raw)
{
    char *want = norm_ws(want_raw);
    int idx = -1;
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *norm = norm_ws(lines[i]);
        if (strcmp(norm, want) == 0) idx = i;
        free(norm);
        if (idx >= 0) break;
    }
    free_lines(lines, n);
    free(want);
    return idx;
}

/* 首个含 pam_unix.so 的数据行下标（-1=无）；顺序校验与 fix 锚点共用。 */
static int pam_unix_line_index(const char *content)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    int idx = -1;
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        if (strstr(lines[i], "pam_unix.so")) { idx = i; break; }
    }
    free_lines(lines, n);
    return idx;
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
    /* CP19 三件套期望（M2-D，§7.3 Q9）：任一 EV 已设置即按精确行比对
     * （空白归一化后整行相等）；未设置任何 EV 时保留旧的
     * pam_faillock 子串判定。
     * 注意：设计 §7.3 称三件套为 "(authfail/authsucc/notify)"，"notify"
     * 未解——此处三件套取 preauth/authfail/authsucc（Debian
     * libpam-runtime faillock-profile 的三行），若真实 CP19 键不同，
     * 只需改模板值，不改代码。 */
    static const char *const ev_keys[] = {
        "faillock_preauth", "faillock_authfail", "faillock_authsucc", NULL
    };
    const char *evval[3] = {NULL, NULL, NULL};
    int any_ev = 0;
    for (int i = 0; ev_keys[i]; i++) {
        evval[i] = profile_expected_value("pam_lockout", ev_keys[i]);
        if (evval[i] && *evval[i]) any_ev = 1;
    }
    if (any_ev) {
        int idx[3] = { -1, -1, -1 };
        for (int i = 0; ev_keys[i]; i++) {
            if (!evval[i] || !*evval[i]) continue;
            idx[i] = pam_exact_line_index(content, evval[i]);
        }
        int unix = pam_unix_line_index(content);
        for (int i = 0; ev_keys[i]; i++) {
            if (!evval[i] || !*evval[i]) continue;
            if (idx[i] < 0) {
                findings_add(out, F_FAIL, "%s 缺失期望行 %s（期望值 %s）", path, ev_keys[i], evval[i]);
                continue;
            }
            /* 顺序校验（PAM 是顺序敏感的）：preauth 须在 pam_unix 前，
             * authfail/authsucc 须在 pam_unix 后，且 authsucc 在
             * authfail 后；行齐全但顺序错等于未锁定（审查 P1）。 */
            const char *order_err = NULL;
            if (unix < 0) order_err = "未找到 pam_unix.so 行，无法判定顺序";
            else if (i == 0 && idx[0] > unix) order_err = "preauth 行在 pam_unix.so 之后（须在其前）";
            else if (i == 1 && idx[1] < unix) order_err = "authfail 行在 pam_unix.so 之前（须在其后）";
            else if (i == 2 && idx[2] < unix) order_err = "authsucc 行在 pam_unix.so 之前（须在其后）";
            else if (i == 2 && idx[1] >= 0 && idx[2] < idx[1]) order_err = "authsucc 行在 authfail 行之前（须在其后）";
            if (order_err)
                findings_add(out, F_FAIL, "%s %s 顺序错误：%s", path, ev_keys[i], order_err);
            else
                findings_add(out, F_PASS, "%s 含期望行 %s", path, ev_keys[i]);
        }
        free(content);
        return 0;
    }
    if (strstr(content, "pam_faillock")) findings_add(out, F_PASS, "%s 已配置 pam_faillock 登录失败锁定", path);
    else if (strstr(content, "pam_tally2")) findings_add(out, F_WARN, "%s 使用旧 pam_tally2（建议迁移 pam_faillock）", path);
    else findings_add(out, F_FAIL, "%s 未配置登录失败锁定（pam_faillock 缺失）", path);
    free(content);
    return 0;
}

static int fix_pam_lockout(struct txn *t)
{
    char path[PATH_MAX];
    if (!pam_auth_path(path, sizeof(path))) return 1;
    const char *ev_pre = profile_expected_value("pam_lockout", "faillock_preauth");
    const char *ev_af = profile_expected_value("pam_lockout", "faillock_authfail");
    const char *ev_as = profile_expected_value("pam_lockout", "faillock_authsucc");
    int any_ev = (ev_pre && *ev_pre) || (ev_af && *ev_af) || (ev_as && *ev_as);
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return 1;
    int has_faillock = strstr(content, "pam_faillock") != NULL;
    /* 锚点校验：auth 段插入动作锚定 pam_unix.so 行；文件里没有该行时
     * 插入全部是无操作，fix 会“成功”却什么都没改（审查 P1：锚点缺失
     * 必须大声失败，不得静默成功）。只在确实需要插入 auth 行时校验；
     * 仅补 account 段时不依赖该锚点。 */
    if ((any_ev || !has_faillock) && pam_unix_line_index(content) < 0) {
        fprintf(stderr, "pam_lockout: %s 未找到 pam_unix.so 行，无法插入 faillock 配置\n", path);
        free(content);
        return 1;
    }
    free(content);
    if (any_ev) {
        /* 按期望值逐行插入。FS_INSERT_* 自带精确行幂等（已存在不重复），
         * 故无需 has_faillock 门：部分配置也能逐行补齐收敛。
         * 锚点：preauth 在 pam_unix 行前；authfail 在 pam_unix 行后；
         * authsucc 在 authfail 行之后。 */
        if (ev_pre && *ev_pre) {
            char *pre = xstrdup(ev_pre);
            txn_queue_fs_insert_before(t, path, "pam_unix\\.so", pre);
            free(pre);
        }
        if (ev_af && *ev_af) {
            char *af = xstrdup(ev_af);
            txn_queue_fs_insert_after(t, path, "pam_unix\\.so", af);
            free(af);
        }
        if (ev_as && *ev_as) {
            char *as = xstrdup(ev_as);
            txn_queue_fs_insert_after(t, path, "pam_faillock\\.so authfail", as);
            free(as);
        }
        /* FS_BUMP_SUCCESS 事故语义要求执行时 pam_unix 行的下一行已是
         * faillock authfail 行，故 bump 必须排在 insert_after 之后；
         * 布局不符时它自身是无操作。 */
        txn_queue_fs_bump_success(t, path, "pam_unix\\.so", 1);
    } else if (!has_faillock) {
        long deny = cfg_get_int("linux.password", "lockout_attempts", 5);
        long unlock = cfg_get_int("linux.password", "lockout_unlock_time", 900);
        char *pre = str_fmt("auth required pam_faillock.so preauth silent deny=%ld unlock_time=%ld", deny, unlock);
        txn_queue_fs_insert_before(t, path, "pam_unix\\.so", pre);
        free(pre);
        char *af = str_fmt("auth [default=die] pam_faillock.so authfail deny=%ld unlock_time=%ld", deny, unlock);
        txn_queue_fs_insert_after(t, path, "pam_unix\\.so", af);
        free(af);
        /* FS_BUMP_SUCCESS 事故语义要求执行时 pam_unix 行的下一行已是
         * faillock authfail 行，故 bump 必须排在 insert_after 之后 */
        txn_queue_fs_bump_success(t, path, "pam_unix\\.so", 1);
    }
    /* account 段补 faillock */
    const char *acct = NULL;
    char acctbuf[PATH_MAX];
    if (eng_is_regular_file(RP("/etc/pam.d/common-account"))) acct = RP("/etc/pam.d/common-account");
    else if (strstr(path, "system-auth")) acct = path;
    if (acct) {
        snprintf(acctbuf, sizeof(acctbuf), "%s", acct);
        char *ac = NULL;
        if (eng_read(acctbuf, &ac, NULL) == 0) {
            if (!strstr(ac, "pam_faillock"))
                txn_queue_fs_append(t, acctbuf, "account required pam_faillock.so");
            free(ac);
        }
    }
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
    int quarantine_on = cfg_get_bool("core", "quarantine_enabled", 1);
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

static int content_suspicious(const char *content)
{
    for (int i = 0; SUSPICIOUS_MARKERS[i]; i++)
        if (strstr(content, SUSPICIOUS_MARKERS[i])) return 1;
    return 0;
}

/* 收集可疑 systemd 单元名（.service/.timer），返回个数 */
static int find_suspicious_units(struct strvec *names_out)
{
    char **names = NULL; size_t nn = 0;
    if (eng_listdir(RP("/etc/systemd/system"), &names, &nn) != 0) return -1;
    int count = 0;
    for (size_t i = 0; i < nn; i++) {
        if (!ends_with(names[i], ".service") && !ends_with(names[i], ".timer")) continue;
        char *p = str_fmt("%s/%s", RP("/etc/systemd/system"), names[i]);
        char *content = NULL;
        if (eng_read(p, &content, NULL) == 0) {
            if (content_suspicious(content)) { sv_push_dup(names_out, names[i]); count++; }
            free(content);
        }
        free(p);
    }
    eng_listdir_free(names, nn);
    return count;
}

static int scan_persistence_systemd(struct findings *out)
{
    if (!eng_is_directory(RP("/etc/systemd/system"))) {
        findings_add(out, F_UNSUPPORTED, "无 /etc/systemd/system 目录，无法判定 systemd 持久化");
        return 0;
    }
    struct strvec bad = {0};
    int cnt = find_suspicious_units(&bad);
    if (cnt < 0) {
        findings_add(out, F_UNSUPPORTED, "无法枚举 /etc/systemd/system");
        return 0;
    }
    for (size_t i = 0; i < bad.n; i++)
        findings_add(out, F_FAIL, "可疑 systemd 持久化单元：%s（ExecStart 含临时目录/下载执行特征）", bad.v[i]);
    if (cnt == 0) findings_add(out, F_PASS, "未发现可疑 systemd 持久化单元");
    sv_free(&bad);
    return 0;
}

static int fix_persistence_systemd(struct txn *t)
{
    struct strvec bad = {0};
    if (find_suspicious_units(&bad) < 0) { sv_free(&bad); return 1; }
    int destructive = cfg_get_bool("core", "destructive", 0);
    int quarantine_on = cfg_get_bool("core", "quarantine_enabled", 1);
    for (size_t i = 0; i < bad.n; i++) {
        if (destructive) txn_queue_svc(t, ENGSVC_KILL, bad.v[i]);
        txn_queue_svc(t, ENGSVC_STOP, bad.v[i]);
        txn_queue_svc(t, ENGSVC_DISABLE, bad.v[i]);
        if (quarantine_on) {
            char *p = str_fmt("%s/%s", RP("/etc/systemd/system"), bad.v[i]);
            txn_queue_quarantine(t, p);
            free(p);
        }
    }
    sv_free(&bad);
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
    if (!content_suspicious(line)) return 0;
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
    char **req = cfg_get_list("scenario", "required_services", &nr);
    int mint = is_mint_distro();
    if (!deny || nd == 0) {
        findings_add(out, F_WARN, "未配置 deny_services 清单");
        cfg_free_list(deny, nd); cfg_free_list(biz, nb); cfg_free_list(req, nr);
        return 0;
    }
    for (int i = 0; i < nd; i++) {
        if (mint && svc_name_eq(deny[i], "vsftpd")) {
            findings_add(out, F_PASS,
                         "服务 vsftpd 在 Mint 为关键服务（停用惩罚 -5），豁免禁用");
            continue;
        }
        if (biz && svc_list_has(biz, nb, deny[i])) {
            findings_add(out, F_PASS, "服务 %s 在业务白名单内，豁免", deny[i]);
            continue;
        }
        if (req && svc_list_has(req, nr, deny[i])) {
            findings_add(out, F_PASS, "服务 %s 为场景必需服务，豁免禁用", deny[i]);
            continue;
        }
        EngResult diag = {0, NULL, NULL};
        int en = eng_service(ENGSVC_IS_ENABLED, deny[i], &diag);
        int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
        eng_result_free(&diag);
        if (en == 0 || ac == 0)
            findings_add(out, F_FAIL, "危险服务 %s 处于%s状态", deny[i], en == 0 ? "已启用" : "运行中");
        else if (en == 1 && ac == 1)
            findings_add(out, F_PASS, "危险服务 %s 未启用未运行", deny[i]);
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
    char **req = cfg_get_list("scenario", "required_services", &nr);
    int mint = is_mint_distro();
    int queued = 0;
    if (deny) {
        for (int i = 0; i < nd; i++) {
            if (mint && svc_name_eq(deny[i], "vsftpd")) continue;
            if (biz && svc_list_has(biz, nb, deny[i])) continue;
            if (req && svc_list_has(req, nr, deny[i])) continue;
            int en = eng_service(ENGSVC_IS_ENABLED, deny[i], NULL);
            int ac = eng_service(ENGSVC_IS_ACTIVE, deny[i], NULL);
            if (en != 0 && ac != 0) continue;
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
        if (strcmp(b2, buf) == 0) return 1;
    }
    for (int i = 0; i < nb; i++) {
        char b2[256];
        snprintf(b2, sizeof(b2), "%s", biz[i]);
        strip_service_suffix(b2);
        if (strcmp(b2, buf) == 0) return 1;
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
    char **req = cfg_get_list("scenario", "required_services", &nr);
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
    char **req = cfg_get_list("scenario", "required_services", &nr);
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

/* 规则 "allow 22/tcp" 是否出现在 ufw status 输出中 */
static int ufw_rule_present(const char *status, const char *rule)
{
    char action[32] = "", target[64] = "";
    if (line_token(rule, 0, action, sizeof(action)) != 0) return 0;
    if (line_token(rule, 1, target, sizeof(target)) != 0) return 0;
    for (char *c = action; *c; c++) *c = (char)toupper((unsigned char)*c);
    int n = 0;
    char **lines = split_lines(status, &n);
    int found = 0;
    for (int i = 0; i < n && !found; i++) {
        /* 状态行形如 "22/tcp  ALLOW IN  Anywhere"：首列必须精确等于目标，
         * 防止目标 22/tcp 被 222/tcp 的子串关系误判为已放行。 */
        char t2[64] = "", a2[32] = "";
        if (line_token(lines[i], 0, t2, sizeof(t2)) != 0 || strcmp(t2, target) != 0) continue;
        if (line_token(lines[i], 1, a2, sizeof(a2)) == 0 && strcmp(a2, action) == 0) found = 1;
    }
    free_lines(lines, n);
    return found;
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
            if (ufw_rule_present(status, rules[i]))
                findings_add(out, F_PASS, "防火墙规则已存在：%s", rules[i]);
            else
                findings_add(out, F_FAIL, "缺少防火墙规则：%s", rules[i]);
        }
        cfg_free_list(rules, nr);
    }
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
    if (!strstr(status, "Status: active")) txn_queue_fw(t, ENGFW_ENABLE, NULL);
    int nr = 0;
    char **rules = fw_rules_list(&nr);
    if (rules) {
        for (int i = 0; i < nr; i++)
            if (!ufw_rule_present(status, rules[i]))
                txn_queue_fw(t, ENGFW_ADD, rules[i]);
        cfg_free_list(rules, nr);
    }
    free(status);
    return 0;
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
        if (strncasecmp(p, "Include", 7) == 0 && (p[7] == ' ' || p[7] == '\t')) {
            const char *pat = trim((char *)p + 7);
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
    for (size_t i = 0; i < lines.n; i++) {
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
    for (int i = 0; i < n && !result; i++) {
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
        findings_add(out, F_FAIL, "sshd %s=%s（目标 %s，生效于 %s）", key, v, want, srcfile);
    else
        findings_add(out, F_FAIL, "sshd %s=%s（目标 %s）", key, v, want);
    free(v);
}

/* FS_SET 定位到关键字生效的文件（drop-in 在前时只改主文件无效，见上）。 */
static void sshd_queue_fs_set(struct txn *t, const char *sshd_path, const char *key, const char *line)
{
    char *src = sshd_key_source_file(sshd_path, key);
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
        char *prl_src = sshd_key_source_file(sshd_path, "PermitRootLogin");
        sshd_check_key(out, sshd, "PermitRootLogin", prl_want, (prl_ev && *prl_ev) ? 1 : 0, prl_src);
        free(prl_src);
        char *pep_src = sshd_key_source_file(sshd_path, "PermitEmptyPasswords");
        sshd_check_key(out, sshd, "PermitEmptyPasswords", "no", 0, pep_src);
        free(pep_src);
        char *x11_src = sshd_key_source_file(sshd_path, "X11Forwarding");
        sshd_check_key(out, sshd, "X11Forwarding", "no", 0, x11_src);
        free(x11_src);
        long tma = cfg_get_int("linux.ssh", "max_auth_tries", 4);
        char *v = kv_find_ci(sshd, "MaxAuthTries");
        if (!v) findings_add(out, F_FAIL, "sshd MaxAuthTries 未设置（默认 6，目标 ≤%ld）", tma);
        else {
            long x = strtol(v, NULL, 10);
            char *ma_src = sshd_key_source_file(sshd_path, "MaxAuthTries");
            if (x > tma) findings_add(out, F_FAIL, "sshd MaxAuthTries=%ld（目标 ≤%ld，生效于 %s）", x, tma, ma_src);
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
            else findings_add(out, F_FAIL, "apache %s=%s（目标 %s）", akeys[i].key, v, akeys[i].want);
            free(v);
        }
        free(sec);
    }
    if (!any) findings_add(out, F_UNSUPPORTED, "未发现 sshd_config 或 apache2 配置，无可加固对象");
    return 0;
}

static int fix_svc_config(struct txn *t)
{
    int queued = 0;
    const char *sshd_path = RP("/etc/ssh/sshd_config");
    if (eng_is_regular_file(sshd_path)) {
        const char *prl_want = profile_expected_value("svc_config", "PermitRootLogin");
        if (!prl_want || !*prl_want) prl_want = "no";
        char *prl_line = str_fmt("PermitRootLogin %s", prl_want);
        sshd_queue_fs_set(t, sshd_path, "PermitRootLogin", prl_line);
        free(prl_line);
        sshd_queue_fs_set(t, sshd_path, "PermitEmptyPasswords", "PermitEmptyPasswords no");
        sshd_queue_fs_set(t, sshd_path, "X11Forwarding", "X11Forwarding no");
        long tma = cfg_get_int("linux.ssh", "max_auth_tries", 4);
        char *line = str_fmt("MaxAuthTries %ld", tma);
        sshd_queue_fs_set(t, sshd_path, "MaxAuthTries", line);
        free(line);
        queued = 1;
        /* VALIDATE 必须先于 RELOAD：无效配置不得先经过 reload 尝试。 */
        if (eng_is_executable_file("/usr/sbin/sshd")) {
            const char *av[] = {"/usr/sbin/sshd", "-t", NULL};
            struct txn_step vs[1];
            memset(vs, 0, sizeof(vs));
            vs[0].argv = av;
            vs[0].onfail = ONFAIL_ABORT;
            txn_queue_validate_steps(t, vs, 1);
        }
        /* 沙箱根（selftest）下不排队：避免对宿主真实服务发 reload。 */
        if (!ccs_audit_root()) txn_queue_svc(t, ENGSVC_RELOAD, "sshd");
    }
    if (eng_is_directory(RP("/etc/apache2"))) {
        const char *secpath = RP("/etc/apache2/conf-available/security.conf");
        txn_queue_fs_set(t, secpath, "ServerTokens", "ServerTokens Prod");
        txn_queue_fs_set(t, secpath, "ServerSignature", "ServerSignature Off");
        txn_queue_fs_set(t, secpath, "TraceEnable", "TraceEnable off");
        if (!ccs_audit_root()) txn_queue_svc(t, ENGSVC_RELOAD, "apache2");
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= 12. permissions 权限基线 ================= */
struct mode_ent { const char *path; unsigned mode; };
static const struct mode_ent DEFAULT_MODES[] = {
    {"/etc/shadow", 0640}, {"/etc/gshadow", 0640}, {"/etc/passwd", 0644},
    {"/etc/group", 0644}, {"/etc/crontab", 0600}, {"/etc/ssh/sshd_config", 0600},
    {"/etc/sudoers", 0440}, {NULL, 0}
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

static int scan_permissions(struct findings *out)
{
    struct mode_ent *arr = NULL;
    int n = collect_modes(&arr);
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
    if (bad == 0) findings_add(out, F_PASS, "权限基线 %d 个文件全部符合", checked);
    free_modes(arr, n);
    return 0;
}

static int fix_permissions(struct txn *t)
{
    struct mode_ent *arr = NULL;
    int n = collect_modes(&arr);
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
            /* 文件名是动态值 → argv 直传，含空格/分号的文件名不会注入（P1-1 类别）；
             * txn 排队时深拷贝 argv，故 path 的所有权仍在调用方，排队后释放。 */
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
    /* txn 已深拷贝每步的 argv 数组与字符串；释放调用方自己的副本
     *（av[1] 是 str_fmt 的模式串，av[2] 是 rp_alloc 的路径；av[0] 是字面量）。 */
    for (int k = 0; k < nsteps; k++) {
        const char **av = steps[k].argv;
        free((void *)av[1]);
        free((void *)av[2]);
        free((void *)av);
    }
    free(steps);
    free_modes(arr, n);
    return 0;
}

/* ================= 13. setuid SUID 基线 ================= */
static const char *const SUID_BASELINE[] = {
    "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/chsh", "/usr/bin/chfn",
    "/usr/bin/newgrp", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/pkexec",
    "/usr/bin/fusermount", "/usr/bin/fusermount3", "/usr/bin/crontab", "/usr/bin/at",
    "/usr/bin/chage", "/usr/bin/expiry", "/usr/bin/gpasswd", "/usr/bin/wall", "/usr/bin/write",
    "/usr/bin/newuidmap", "/usr/bin/newgidmap", "/usr/bin/ssh-agent",
    "/usr/sbin/unix_chkpwd", "/usr/sbin/pam_extrausers_chkpwd",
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
    if (bad == 0) findings_add(out, F_PASS, "SUID/SGID 扫描共 %d 个文件，全部在基线内", hits.n);
    for (int i = 0; i < hits.n; i++) free(hits.v[i].orig);
    free(hits.v);
    cfg_free_list(extra, nextra);
    return 0;
}

static int fix_setuid(struct txn *t)
{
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
    return 0;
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
    }
    if (bad == 0) findings_add(out, F_PASS, "%d 个内核参数全部符合基线", (int)params.n);
    sv_free(&params);
    return 0;
}

static int fix_sysctl(struct txn *t)
{
    struct strvec params = {0};
    collect_sysctl(&params);
    struct txn_step *steps = NULL;
    int nsteps = 0, capsteps = 0;
    for (size_t i = 0; i < params.n; i++) {
        char key[128], want[64], cur[128];
        int optional, minimum;
        sysctl_parse_entry(params.v[i], key, sizeof(key), want, sizeof(want), &optional, &minimum);
        (void)optional;
        if (sysctl_current(key, cur, sizeof(cur)) != 0) continue;
        if (sysctl_value_ok(cur, want, minimum)) continue;
        char *line = str_fmt("%s = %s", key, want);
        txn_queue_fs_set(t, RP("/etc/sysctl.d/99-ccs-audit.conf"), key, line);
        free(line);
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
    return 0;
}

/* ================= 15. unattended_upgrades 自动更新 ================= */
/* 20auto-upgrades 精确行取值（M2-D）：仅统计数据行（跳过注释/空行），
 * 键取末个数据行；值须为带引号的字面量加分号（APT 语法），如 "1"。
 * 返回 buf（值不含引号），未找到返回 NULL。 */
static const char *apt_periodic_value(const char *content, const char *key, char *buf, size_t bufsz)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    const char *hit = NULL;
    size_t klen = strlen(key);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *t = trim(lines[i]);
        if (strncmp(t, key, klen) != 0) continue;
        const char *rest = t + klen;
        if (*rest != ' ' && *rest != '\t') continue; /* 键后须有空白分隔 */
        while (*rest == ' ' || *rest == '\t') rest++;
        if (*rest != '"') continue;
        const char *q = strchr(rest + 1, '"');
        if (!q) continue;
        const char *tail = q + 1;
        while (*tail == ' ' || *tail == '\t') tail++;
        if (*tail != ';') continue;
        tail++;
        while (*tail == ' ' || *tail == '\t') tail++;
        if (*tail != '\0' && strncmp(tail, "//", 2) != 0) continue;
        size_t vlen = (size_t)(q - (rest + 1));
        if (vlen >= bufsz) vlen = bufsz - 1;
        memcpy(buf, rest + 1, vlen);
        buf[vlen] = '\0';
        hit = buf;
    }
    free_lines(lines, n);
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
    int have = eng_read(RP("/etc/apt/apt.conf.d/20auto-upgrades"), &content, NULL) == 0;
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
    const char *upl = have ? apt_periodic_value(content, "APT::Periodic::Update-Package-Lists", vu, sizeof(vu)) : NULL;
    const char *uu = have ? apt_periodic_value(content, "APT::Periodic::Unattended-Upgrade", vv, sizeof(vv)) : NULL;
    if (!upl) findings_add(out, F_FAIL, "APT::Periodic::Update-Package-Lists 未设置精确值 \"%s\"（文件缺失或仅有注释行）", ev_upl);
    else if (strcmp(upl, ev_upl) != 0) findings_add(out, F_FAIL, "APT::Periodic::Update-Package-Lists=\"%s\"（目标 \"%s\"）", upl, ev_upl);
    else findings_add(out, F_PASS, "APT::Periodic::Update-Package-Lists=\"%s\" 符合目标", upl);
    if (!uu) findings_add(out, uu_strict ? F_FAIL : F_WARN, "APT::Periodic::Unattended-Upgrade 未设置精确值 \"%s\"（文件缺失或仅有注释行%s）", ev_uu, uu_strict ? "" : "；Answer Key 只要求 Update-Package-Lists，此为额外建议");
    else if (strcmp(uu, ev_uu) != 0) findings_add(out, uu_strict ? F_FAIL : F_WARN, "APT::Periodic::Unattended-Upgrade=\"%s\"（目标 \"%s\"%s）", uu, ev_uu, uu_strict ? "" : "；额外建议，非 Answer Key 要求");
    else findings_add(out, F_PASS, "APT::Periodic::Unattended-Upgrade=\"%s\" 符合目标", uu);
    if (upl && uu && strcmp(upl, ev_upl) == 0 && strcmp(uu, ev_uu) == 0)
        findings_add(out, F_PASS, "APT 周期性自动更新已启用");
    free(content);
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
    if (!ev_uu || !*ev_uu) ev_uu = "1";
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
                    apt_line_is_key(tt, "APT::Periodic::Unattended-Upgrade")) continue;
            }
            sb_add(&sb, lines[i]);
            sb_add(&sb, "\n");
        }
        free_lines(lines, n);
        free(content);
    }
    sb_addf(&sb, "APT::Periodic::Update-Package-Lists \"%s\";\n", ev_upl);
    sb_addf(&sb, "APT::Periodic::Unattended-Upgrade \"%s\";\n", ev_uu);
    txn_queue_fs_write(t, path, sb.buf ? sb.buf : "");
    free(sb.buf);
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
        {"admin_space_left_action", (const char *const []){"halt", NULL}},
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
    txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"), "space_left_action", "space_left_action = email");
    txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"), "action_mail_acct", "action_mail_acct = root");
    txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"), "admin_space_left_action", "admin_space_left_action = halt");
    txn_queue_fs_set(t, RP("/etc/audit/auditd.conf"), "max_log_file_action", "max_log_file_action = keep_logs");
    if (!v2_exists("/etc/audit/audit.rules"))
        txn_queue_fs_append(t, RP("/etc/audit/rules.d/ccs-audit.rules"), "-w /etc/passwd -p wa -k identity");
    v2_queue_svc_enable(t, "auditd");
    return 0;
}

/* ================= v2-2. cron_at_permissions cron/at 权限 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.1.1-5.1.9 */
static const struct mode_ent V2_CRON_MODES[] = {
    {"/etc/crontab", 0600}, {"/etc/cron.hourly", 0700}, {"/etc/cron.daily", 0700},
    {"/etc/cron.weekly", 0700}, {"/etc/cron.monthly", 0700}, {"/etc/cron.d", 0700},
    {"/etc/cron.allow", 0640}, {"/etc/cron.deny", 0640},
    {"/etc/at.allow", 0640}, {"/etc/at.deny", 0640}, {NULL, 0}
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
    if (v2_data_line_contains("/etc/sysctl.conf", "kernel.randomize_va_space") == 1)
        return 1;
    char **names = NULL; size_t nn = 0;
    char *dir = rp_alloc("/etc/sysctl.d");
    int found = 0;
    if (eng_listdir(dir, &names, &nn) == 0) {
        for (size_t i = 0; i < nn && !found; i++) {
            if (!ends_with(names[i], ".conf")) continue;
            char *p = str_fmt("%s/%s", dir, names[i]);
            char *content = NULL;
            if (eng_read(p, &content, NULL) == 0) {
                if (strstr(content, "kernel.randomize_va_space=2") ||
                    strstr(content, "kernel.randomize_va_space = 2") ||
                    strstr(content, "kernel.randomize_va_space 2")) found = 1;
                free(content);
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    free(dir);
    return found;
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
    txn_queue_fs_set(t, RP("/etc/sysctl.d/99-ccs-audit.conf"),
                     "kernel.randomize_va_space", "kernel.randomize_va_space = 2");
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

static int scan_usb_storage_disabled(struct findings *out)
{
    v2_scan_modules(out, V2_USB_MODS, "USB 大容量存储应禁用");
    return 0;
}

static int fix_usb_storage_disabled(struct txn *t)
{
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
        sb_add(&sb, "\n");
    }
    free_lines(lines, n);
    free(content);
    if (changed) txn_queue_fs_write(t, RP("/etc/fstab"), sb.buf ? sb.buf : "");
    sb_free(&sb);
    return changed ? 0 : 2;
}

/* ================= v2-8. pam_pwhistory 密码历史 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.3.2（pam_pwhistory remember）/ Arch Wiki PAM */
static long v2_pwhistory_remember(const char *content)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    long val = -1;
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *hit = strstr(lines[i], "pam_pwhistory.so");
        int is_hist = hit != NULL;
        if (!hit) hit = strstr(lines[i], "pam_unix.so"); /* Mint Key 落点 */
        if (!hit) continue;
        char *r = strstr(hit, "remember=");
        if (r) val = strtol(r + strlen("remember="), NULL, 10);
        else if (is_hist && val < 0) val = 0;
    }
    free_lines(lines, n);
    return val;
}

static int scan_pam_pwhistory(struct findings *out)
{
    char path[PATH_MAX];
    if (!pam_auth_path(path, sizeof(path))) {
        /* pwhistory 在 password 段文件：common-password */
        if (!v2_exists("/etc/pam.d/common-password")) {
            findings_add(out, F_UNSUPPORTED, "未找到 PAM password 配置文件");
            return 0;
        }
        snprintf(path, sizeof(path), "%s", RP("/etc/pam.d/common-password"));
    } else {
        /* pam_auth_path 给的是 auth 文件；password 段优先 common-password */
        if (v2_exists("/etc/pam.d/common-password"))
            snprintf(path, sizeof(path), "%s", RP("/etc/pam.d/common-password"));
    }
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 %s", path);
        return 0;
    }
    long want = cfg_get_int("linux.password", "pwhistory_remember", 5);
    long cur = v2_pwhistory_remember(content);
    free(content);
    if (cur < 0) findings_add(out, F_FAIL, "%s 未配置密码历史 remember（pam_pwhistory/pam_unix）", path);
    else if (cur < want) findings_add(out, F_FAIL, "密码历史 remember=%ld（目标 ≥%ld）", cur, want);
    else findings_add(out, F_PASS, "密码历史 remember=%ld 符合目标 ≥%ld", cur, want);
    return 0;
}

static int fix_pam_pwhistory(struct txn *t)
{
    char path[PATH_MAX];
    if (v2_exists("/etc/pam.d/common-password"))
        snprintf(path, sizeof(path), "%s", RP("/etc/pam.d/common-password"));
    else if (!pam_auth_path(path, sizeof(path)))
        return 1;
    long want = cfg_get_int("linux.password", "pwhistory_remember", 5);
    char *content = NULL;
    if (eng_read(path, &content, NULL) != 0) return 1;
    long cur = v2_pwhistory_remember(content);
    int has_unix = strstr(content, "pam_unix.so") != NULL;
    free(content);
    if (cur >= want) return 2;
    /* P2-29/疑似5：Mint Q12 remember 写 pam_unix.so 行（Key 方法）；
     * 其余平台写 pam_pwhistory.so 行。 */
    if (is_mint_distro() && has_unix) {
        txn_queue_fs_strip_token(t, path, "pam_unix\\.so", "remember=*");
        char *tok = str_fmt("remember=%ld", want);
        txn_queue_fs_token_append(t, path, "pam_unix\\.so", "remember=", tok);
        free(tok);
    } else if (cur < 0) {
        char *line = str_fmt("password required pam_pwhistory.so remember=%ld use_authtok", want);
        txn_queue_fs_insert_after(t, path, "pam_pwquality\\.so", line);
        free(line);
    } else {
        txn_queue_fs_strip_token(t, path, "pam_pwhistory\\.so", "remember=*");
        char *tok = str_fmt("remember=%ld", want);
        txn_queue_fs_token_append(t, path, "pam_pwhistory\\.so", "remember=", tok);
        free(tok);
    }
    return 0;
}

/* ================= v2-9. pwquality_config 密码复杂度 =================
 * 来源：CIS Ubuntu 22.04 Benchmark 5.3.1（pwquality.conf）/ pwquality.conf(5) */
/* pwquality minlen 期望值：profile EV → [linux.password] pass_min_len → 14。 */
static long pwquality_minlen_expected(void)
{
    long v;
    const char *ev = profile_expected_value("pwquality_config", "minlen");
    if (ev && *ev && parse_long_strict(ev, &v)) return v;
    const char *cfgv = cfg_get("linux.password", "pass_min_len");
    if (cfgv && *cfgv && parse_long_strict(cfgv, &v)) return v;
    return 14;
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
    if (!v2_exists("/etc/security/pwquality.conf")) {
        findings_add(out, F_FAIL, "/etc/security/pwquality.conf 不存在，密码复杂度未配置");
        return 0;
    }
    long tlen = pwquality_minlen_expected();
    struct { const char *key; long want; int is_min; } req[] = {
        {"minlen", tlen, 1}, {"dcredit", -1, 0}, {"ucredit", -1, 0},
        {"lcredit", -1, 0}, {"ocredit", -1, 0}, {"maxrepeat", 3, 2}, {NULL, 0, 0}
    };
    char *content = NULL;
    if (v2_read("/etc/security/pwquality.conf", &content) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/security/pwquality.conf");
        return 0;
    }
    for (int i = 0; req[i].key; i++) {
        int cnt = 0, conf = 0;
        char *v = pwquality_value(content, req[i].key, &cnt, &conf);
        if (conf)
            findings_add(out, F_WARN, "pwquality.conf 中 %s 重复定义且取值不一致（以后行为准）", req[i].key);
        if (!v) {
            findings_add(out, F_FAIL, "pwquality %s 未设置（目标 %s%ld）",
                         req[i].key, req[i].is_min == 1 ? "≥" : (req[i].is_min == 2 ? "≤" : "="), req[i].want);
            continue;
        }
        long x = strtol(v, NULL, 10);
        int ok = req[i].is_min == 1 ? (x >= req[i].want)
               : req[i].is_min == 2 ? (x >= 1 && x <= req[i].want)
               : (x <= req[i].want);
        if (ok) findings_add(out, F_PASS, "pwquality %s=%ld 符合目标", req[i].key, x);
        else findings_add(out, F_FAIL, "pwquality %s=%ld 不符合目标 %ld", req[i].key, x, req[i].want);
        free(v);
    }
    free(content);
    return 0;
}

static int fix_pwquality_config(struct txn *t)
{
    long tlen = pwquality_minlen_expected();
    struct { const char *key; long val; int is_min; } set[] = {
        {"minlen", tlen, 1}, {"dcredit", -1, 0}, {"ucredit", -1, 0},
        {"lcredit", -1, 0}, {"ocredit", -1, 0}, {"maxrepeat", 3, 2}, {NULL, 0, 0}
    };
    /* 只修未达标的键，永不下调：已达期望（minlen 更强、credit 更负、
     * maxrepeat 更小）时不排队任何写入。需修的键先注释全部现存数据行
     * 再 FS_SET 追加（FS_SET 只替换首行，重复定义会留下旧行继续生效）。 */
    char *content = NULL;
    int have_content = v2_read("/etc/security/pwquality.conf", &content) == 0;
    int file_exists = v2_exists("/etc/security/pwquality.conf");
    for (int i = 0; set[i].key; i++) {
        int need = 1;
        if (have_content) {
            char *v = pwquality_value(content, set[i].key, NULL, NULL);
            if (v) {
                long x = strtol(v, NULL, 10);
                int ok = set[i].is_min == 1 ? (x >= set[i].val)
                       : set[i].is_min == 2 ? (x >= 1 && x <= set[i].val)
                       : (x <= set[i].val);
                if (ok) need = 0;
                free(v);
            }
        }
        if (!need) continue;
        if (file_exists) {
            char *pat = str_fmt("^%s([[:space:]=]|$)", set[i].key);
            txn_queue_fs_comment(t, RP("/etc/security/pwquality.conf"), pat);
            free(pat);
        }
        char *line = str_fmt("%s = %ld", set[i].key, set[i].val);
        txn_queue_fs_set(t, RP("/etc/security/pwquality.conf"), set[i].key, line);
        free(line);
    }
    free(content);
    return 0;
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
    else if (bad > 20) findings_add(out, F_FAIL, "全局可写文件共 %d 个（仅列前 20）", bad);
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
    txn_queue_fs_write(t, RP("/etc/issue"), V2_BANNER_TEXT);
    txn_queue_fs_write(t, RP("/etc/issue.net"), V2_BANNER_TEXT);
    txn_queue_fs_write(t, RP("/etc/motd"), V2_BANNER_TEXT);
    return 0;
}

/* ================= v2-21. desktop_autologin 桌面自动登录 =================
 * 来源：行业最佳实践 / Lynis AUTH 对照；允许清单消费既有键 desktop_autologin_users。
 * v1 差集（bash desktop）：LightDM 来宾键（autologin-guest/allow-guest/
 * greeter-allow-guest）、lightdm.conf.d 与 sddm.conf.d 下的 .conf 文件、
 * GDM daemon.conf 一并纳入；ctrl-alt-del 由 ctrl_alt_del_disabled 覆盖。 */
static int v2_truthy(const char *v)
{
    return v && (strcasecmp(v, "true") == 0 || strcasecmp(v, "yes") == 0 ||
                 strcmp(v, "1") == 0);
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
    if (en && strcasecmp(en, "true") == 0 && usr && *usr) {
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
    if (en && strcasecmp(en, "true") == 0 && usr && *usr)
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

static int fix_desktop_autologin(struct txn *t)
{
    int queued = 0;
    /* 只写生效文件（审查 P1）：另一文件的值不生效，写了也白写。 */
    const char *eff = gdm_effective_conf();
    if (v2_exists(eff)) {
        txn_queue_fs_set(t, RP(eff), "AutomaticLoginEnable", "AutomaticLoginEnable=false");
        txn_queue_fs_set(t, RP(eff), "TimedLoginEnable", "TimedLoginEnable=false");
        queued = 1;
    }
    if (v2_exists("/etc/lightdm/lightdm.conf")) {
        txn_queue_fs_comment(t, RP("/etc/lightdm/lightdm.conf"), "^autologin-user");
        /* v1 差集：来宾键显式置 false（bash fix 口径） */
        txn_queue_fs_set(t, RP("/etc/lightdm/lightdm.conf"), "allow-guest", "allow-guest=false");
        txn_queue_fs_set(t, RP("/etc/lightdm/lightdm.conf"), "greeter-allow-guest", "greeter-allow-guest=false");
        txn_queue_fs_set(t, RP("/etc/lightdm/lightdm.conf"), "autologin-guest", "autologin-guest=false");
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
        checked++;
        if (hits.v[i].mode & 0137) {
            if (bad < 20) findings_add(out, F_FAIL, "日志文件权限过宽：%s（%04o，目标 ≤0640）",
                                       hits.v[i].orig, hits.v[i].mode);
            bad++;
        }
    }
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
        if (hits.v[i].mode & 0137) {
            char *rp = rp_alloc(hits.v[i].orig);
            v2_queue_chmod_octal(t, rp, 0640);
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
 * 来源：CIS Ubuntu 22.04 Benchmark 5.4.3 / Arch Wiki（pam_wheel 限制 su） */
static int scan_su_wheel_restriction(struct findings *out)
{
    if (!v2_exists("/etc/pam.d/su")) {
        findings_add(out, F_UNSUPPORTED, "未发现 /etc/pam.d/su，无法判定 su 限制");
        return 0;
    }
    if (v2_data_line_contains("/etc/pam.d/su", "pam_wheel.so") == 1)
        findings_add(out, F_PASS, "/etc/pam.d/su 已启用 pam_wheel 限制 su 使用");
    else
        findings_add(out, F_FAIL, "/etc/pam.d/su 未启用 pam_wheel.so（任意用户可尝试 su）");
    return 0;
}

static int fix_su_wheel_restriction(struct txn *t)
{
    if (!v2_exists("/etc/pam.d/su")) return 2;
    if (v2_data_line_contains("/etc/pam.d/su", "pam_wheel.so") != 1)
        txn_queue_fs_append(t, RP("/etc/pam.d/su"), "auth required pam_wheel.so use_uid");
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
