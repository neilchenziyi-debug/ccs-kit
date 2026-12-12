/* checks_v1.c — v1 完整移植：bash 版（mint-audit.sh）59 项中尚未迁移的 39 项。
 *
 * v1 的定义性范围 = bash 全部功能在 vendor/linux 的等价实现（用户
 * 2026-11-19 指示）。语义来源为只读研读的 mint-audit.sh 中各 chk 与 fix
 * 函数及配置模板；实现沿用本项目通则：
 * - scan 只读（eng_read/eng_listdir/eng_shell_argv 查询 + C 解析）；
 * - fix 只向 txn 排队动作，动态值一律 argv 步骤，绝不拼 shell 串；
 * - 文件路径经 RP() 加前缀（CCS_AUDIT_ROOT 仅供 selftest 沙箱/离线验证）；
 * - 判定与 detail 措辞尽量与 bash 版对齐；确有架构性差异处在函数头注释
 *   与 docs/v1-port-report.md 中逐项说明，不静默偏离。
 * 与 v2 已覆盖的 4 项（empty_passwd/world_writable/apparmor/desktop）的
 * 差集补齐在 checks.c 的对应 v2 项内完成，本文件不重复实现。
 */
#include "checks.h"
#include "../../config.h"
#include "../../core/txn.h"
#include "../../engine/engine.h"
#include "../../util.h"

extern const char *profile_expected_value(const char *check_id, const char *key);

#include <ctype.h>
#if defined(__has_include) && __has_include(<fnmatch.h>)
#include <fnmatch.h>
#else
#include "../../compat.h" /* 平台缺 fnmatch.h（如 MinGW）：用 compat 实现 */
#define fnmatch ccs_fnmatch
#endif
#include <limits.h>
#include <errno.h>
#if defined(__has_include) && __has_include(<regex.h>)
#include <regex.h>
#else
#include "../../compat.h" /* 平台缺 regex.h（如 MinGW）：用 compat 实现 */
#define regcomp ccs_regcomp
#define regexec ccs_regexec
#define regfree ccs_regfree
#define regex_t ccs_regex_t
#define regmatch_t ccs_regmatch_t
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>
#include <time.h>

#ifdef _WIN32
/* MinGW 无 gethostname：GetComputerNameA 等价（本文件仅 hosts_parse
 * 取本机名做比对；该检查项在 Windows 宿主上不会被注册表选中执行） */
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

/* ---------- 通用辅助（与 checks.c 同名静态函数的本 TU 副本） ---------- */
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


/* ERE 转义字面量（U1 审计：配置清单条目是字面量，不得当正则模式）。 */
static char *ere_escape_dup_v1(const char *s)
{
    struct sbuf sb; sb_init(&sb);
    for (const char *p = s; *p; p++) {
        if (strchr(".[]()*+?{}|^$\\", *p)) sb_add(&sb, "\\");
        char tmp[2] = {*p, '\0'};
        sb_add(&sb, tmp);
    }
    char *r = xstrdup(sb.buf ? sb.buf : "");
    sb_free(&sb);
    return r;
}

static int line_is_data(const char *line)
{
    while (*line == ' ' || *line == '\t') line++;
    return *line != '\0' && *line != '#';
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

/* "key<空白/=>value" 查找（大小写敏感）；last=1 时取最后一个匹配（bash tail -1 语义） */
static char *kv_find2(const char *content, const char *key, int last)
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
        if (!last && result) continue;
        free(result);
        result = xstrdup(trim((char *)v));
        if (!last) break;
    }
    free_lines(lines, n);
    return result;
}

static int list_has(char **list, int n, const char *s)
{
    for (int i = 0; i < n; i++) if (list[i] && strcmp(list[i], s) == 0) return 1;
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

/* POSIX ERE 匹配（bash grep -E 等价）；icase!=0 时不分大小写。编译失败按不匹配处理。 */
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

/* 不分大小写 fnmatch（FNM_CASEFOLD 需 _GNU_SOURCE，构建口径下不可用） */
static int fnmatch_ci(const char *pat, const char *str)
{
    char *p = xstrdup(pat), *s = xstrdup(str);
    for (char *q = p; *q; q++) *q = (char)tolower((unsigned char)*q);
    for (char *q = s; *q; q++) *q = (char)tolower((unsigned char)*q);
    int m = fnmatch(p, s, 0) == 0;
    free(p); free(s);
    return m;
}

/* 运行 argv 命令并捕获 stdout；返回退出码，spawn 失败返回 -1。out 可为 NULL。 */
static int run_cap(const char *const *argv, char **out)
{
    if (out) *out = NULL;
    EngResult r = eng_shell_argv((const char **)argv);
    if (r.rc < 0) { eng_result_free(&r); return -1; }
    if (out) { *out = r.out; r.out = NULL; }
    int rc = r.rc; /* 必须在 eng_result_free 之前保存：free 会把 rc 清零（高-1） */
    eng_result_free(&r);
    return rc;
}

/* 自检钩子（tests/selftest_linux3.c，高-1 回归）：run_cap 是 static，
 * 经此转发供自检断言「子进程非 0 退出码不被 eng_result_free 清零」。
 * 生产路径不调用本函数。 */
int ccs_test_run_cap(const char *const *argv, char **out)
{
    return run_cap(argv, out);
}

static int pkg_installed(const char *pkg)
{
    char *out = NULL;
    const char *av[] = {"dpkg-query", "-W", "-f=${Status}", pkg, NULL};
    if (run_cap(av, &out) != 0 || !out) { free(out); return 0; }
    int ok = strstr(out, "install ok installed") != NULL;
    free(out);
    return ok;
}

/* 排队一条 argv RUN 步骤；txn_queue_run_steps 深拷贝 argv 数组与每个
 * 字符串，排队返回后调用方即可释放自己的 argv 数组（元素是字面量或调用
 * 方字符串时不释放元素；堆分配的元素字符串由调用方负责释放）。 */
static void q_step(struct txn *t, const char **argv, int onfail, int required)
{
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = argv;
    st.onfail = (unsigned char)onfail;
    txn_queue_run_steps(t, &st, 1, required);
}

/* txn 的 FS_WRITE 不建父目录；写新文件前先 mkdir -p（rpath 为 RP 后路径）。
 * 与 checks.c fix_home_directory_perms 的 mkdir 步骤先例一致。 */
static void q_mkdir_p(struct txn *t, const char *rdir)
{
    const char *av[4];
    av[0] = "mkdir"; av[1] = "-p"; av[2] = rdir; av[3] = NULL;
    q_step(t, av, ONFAIL_ABORT, 1);
}

static void q_step2(struct txn *t, const char *a0, const char *a1, int onfail, int required)
{
    const char **av = xmalloc(3 * sizeof(char *));
    av[0] = a0; av[1] = a1; av[2] = NULL;
    q_step(t, av, onfail, required);
    free((void *)av); /* txn 已深拷贝数组与字符串；元素是字面量/调用方字符串，不释放元素 */
}

static void q_step3(struct txn *t, const char *a0, const char *a1, const char *a2,
                    int onfail, int required)
{
    const char **av = xmalloc(4 * sizeof(char *));
    av[0] = a0; av[1] = a1; av[2] = a2; av[3] = NULL;
    q_step(t, av, onfail, required);
    free((void *)av);
}

static void q_step4(struct txn *t, const char *a0, const char *a1, const char *a2,
                    const char *a3, int onfail, int required)
{
    const char **av = xmalloc(5 * sizeof(char *));
    av[0] = a0; av[1] = a1; av[2] = a2; av[3] = a3; av[4] = NULL;
    q_step(t, av, onfail, required);
    free((void *)av);
}

/* D4-P2-17：五参数变体——数据参数前的 "--"（防选项注入）须占一位，
 * 如 usermod -aG sudo -- <user>。 */
static void q_step5(struct txn *t, const char *a0, const char *a1, const char *a2,
                    const char *a3, const char *a4, int onfail, int required)
{
    const char **av = xmalloc(6 * sizeof(char *));
    av[0] = a0; av[1] = a1; av[2] = a2; av[3] = a3; av[4] = a4; av[5] = NULL;
    q_step(t, av, onfail, required);
    free((void *)av);
}

static int destructive(void) { return cfg_get_bool("core", "destructive", 0); }
static int quarantine_ok(void)
{
    return destructive() && cfg_get_bool("core", "quarantine_enabled", 1);
}
/* P2-17：门控跳过时写明原因（main 计划/汇总读取），不再静默 return 2。 */
static int gate_skip_destructive(void)
{
    ccs_fix_skip_reason_set("destructive 未开启（[core] destructive=false），破坏性修复被门控跳过");
    return 2;
}
static int gate_skip_quarantine(void)
{
    if (!destructive())
        ccs_fix_skip_reason_set("destructive 未开启（[core] destructive=false），隔离类修复被门控跳过");
    else
        ccs_fix_skip_reason_set("quarantine_enabled 未开启，隔离类修复被门控跳过");
    return 2;
}

/* M2（2026-12-06 深度审查）：删除一律先走隔离；隔离不可用时才排队
 * rm -rf，执行期由 txn 递归操作确认门把关（txn.c
 * txn_recursive_op_guard）：隔离关闭且无双重确认（配置
 * [core] allow_recursive_delete=true + 本次 --confirm-recursive-delete）
 * 时拒绝执行。调用点不得直接排队 rm -rf，必须走本函数。 */
static void queue_recursive_delete(struct txn *t, const char *path, int onfail, int required)
{
    if (quarantine_ok()) txn_queue_quarantine(t, path);
    else q_step3(t, "rm", "-rf", path, onfail, required);
}

/* bash safe_ident：来自 passwd/group 等被审计文件的标识符在进入 fix argv 前必须校验 */
static int safe_ident(const char *s)
{
    if (!s || !*s) return 0;
    if (s[0] == '-' || s[0] == '.') return 0;
    if (strstr(s, "..")) return 0;
    for (const char *p = s; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '.' && *p != '_' && *p != '-') return 0;
    return 1;
}

/* 列表展示（bash cap_list 风格）：前 max 个 + "…等 N 项" */
static char *cap_join(char **v, int n, int max)
{
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < n && i < max; i++) {
        if (i) sb_add(&sb, " ");
        sb_add(&sb, v[i]);
    }
    if (n > max) sb_addf(&sb, " …等 %d 项", n);
    return sb.buf ? sb.buf : xstrdup("");
}

static int read_file(const char *abs, char **out) { return eng_read(RP(abs), out, NULL); }
/* U4：file_exists 只认普通文件（目录同名不算配置文件存在）；
 * 目录语义用 dir_exists，可执行体用 exec_exists，符号链接本身
 * （systemd wants）用 link_exists。 */
static int file_exists(const char *abs) { return eng_is_regular_file(RP(abs)); }

/* deep10：profile EV scope 判定 + sshd Match 状态（与 checks.c 同口径） */
static int ev_is_v1(const char *check, const char *key, const char *want)
{
    const char *ev = profile_expected_value(check, key);
    return ev && *ev && strcmp(ev, want) == 0;
}
/* B-P1-1 关键服务端口：统一走 ccs_fw_critical_ports（checks_m2.c，
 * deep11 E-P1-3/4/5、E-P2-1/2），本 TU 不再保留副本。返回端口串
 * vec（"21/tcp" 形，ufw allow 参数）。 */
static void fw_critical_ports_v1(struct strvec *out)
{
    ccs_fw_critical_ports(out);
}

static int dir_exists(const char *abs) { return eng_is_directory(RP(abs)); }
static int exec_exists(const char *abs) { return eng_is_executable_file(RP(abs)); }
static int link_exists(const char *abs)
{
    struct stat st;
    return lstat(RP(abs), &st) == 0;
}

/* ---- passwd / shadow / group 解析 ---- */
struct pw_ent { char *name, *home, *shell; long uid, gid; };
struct pw_list { struct pw_ent *v; int n; };

static void pw_free(struct pw_list *l)
{
    for (int i = 0; i < l->n; i++) { free(l->v[i].name); free(l->v[i].home); free(l->v[i].shell); }
    free(l->v);
    l->v = NULL; l->n = 0;
}

/* 冒号切分走 util.h 的 ccs_split_colon（保留空字段；strtok_r 会吞掉
 * "::" 空段导致字段错位，真实 passwd/group 常见空 gecos）。 */

static int pw_load(struct pw_list *l)
{
    char *content = NULL;
    if (read_file("/etc/passwd", &content) != 0) return -1;
    memset(l, 0, sizeof(*l));
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int i = 0; i < n; i++) {
        char *line = lines[i];
        if (!line_is_data(line)) continue;
        /* 恰好 7 段且末段不含 ':'（多余字段视为畸形行）；uid/gid 严格数字；name 非空。 */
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
    if (read_file("/etc/shadow", &content) != 0) return -1;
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

struct gr_ent { char *name; long gid; char **members; int nmem; };
struct gr_list { struct gr_ent *v; int n; };

static void gr_free(struct gr_list *l)
{
    for (int i = 0; i < l->n; i++) {
        free(l->v[i].name);
        for (int j = 0; j < l->v[i].nmem; j++) free(l->v[i].members[j]);
        free(l->v[i].members);
    }
    free(l->v);
    l->v = NULL; l->n = 0;
}

static int gr_load(struct gr_list *l)
{
    char *content = NULL;
    if (read_file("/etc/group", &content) != 0) return -1;
    memset(l, 0, sizeof(*l));
    int n = 0;
    char **lines = split_lines(content, &n);
    free(content);
    for (int i = 0; i < n; i++) {
        char *line = lines[i];
        if (!line_is_data(line)) continue;
        char *fields[4];
        int nf = ccs_split_colon(line, fields, 4);
        if (nf < 3) continue;
        l->v = xrealloc(l->v, (size_t)(l->n + 1) * sizeof(struct gr_ent));
        struct gr_ent *e = &l->v[l->n++];
        memset(e, 0, sizeof(*e));
        e->name = xstrdup(fields[0]);
        /* S3：gid 严格数字校验（与 pw_load 同口径）——旧代码直接
         * strtol，"abc" 得 0 即 root 组；非数字/负数/空名行直接跳过。 */
        if (!fields[0][0]) { free(e->name); l->n--; continue; }
        {
            char *end = NULL;
            long gid = strtol(fields[2], &end, 10);
            if (end == fields[2] || *end != '\0' || !isdigit((unsigned char)fields[2][0]) || gid < 0) {
                free(e->name);
                l->n--;
                continue;
            }
            e->gid = gid;
        }
        if (nf == 4 && fields[3] && *fields[3]) {
            char *save2 = NULL;
            for (char *m = strtok_r(fields[3], ",", &save2); m; m = strtok_r(NULL, ",", &save2)) {
                e->members = xrealloc(e->members, (size_t)(e->nmem + 1) * sizeof(char *));
                e->members[e->nmem++] = xstrdup(m);
            }
        }
    }
    free_lines(lines, n);
    return 0;
}

static const struct gr_ent *gr_find(const struct gr_list *l, const char *name)
{
    for (int i = 0; i < l->n; i++)
        if (strcmp(l->v[i].name, name) == 0) return &l->v[i];
    return NULL;
}

/* group_members 专用：只认 /etc/group 成员表（AK 用 gpasswd/adduser 写成员表，
 * 判分查成员表）；主组只对 admins/sudo 语义成立，两处口径分离（A-P2-4）。 */
static char **group_members_table(const struct gr_list *gl, const char *gname, int *n_out)
{
    /* A-P2-9：重复 group 行 initgroups 读全部行，成员表须合并
     * 全部同名行（旧 gr_find 只取首行漏报 wells 类成员）。 */
    struct strvec sv = {0};
    int found = 0;
    for (int gi = 0; gi < gl->n; gi++) {
        if (strcmp(gl->v[gi].name, gname) != 0) continue;
        found = 1;
        for (int i = 0; i < gl->v[gi].nmem; i++) {
            int dup = 0;
            for (size_t j = 0; j < sv.n; j++) if (strcmp(sv.v[j], gl->v[gi].members[i]) == 0) dup = 1;
            if (!dup) sv_push_dup(&sv, gl->v[gi].members[i]);
        }
    }
    if (!found) { *n_out = 0; return NULL; }
    *n_out = (int)sv.n;
    return sv.v;
}

/* 组成员 = group 附加成员 + 以该组为主组的用户（bash get_group_users，去重保序） */
static char **group_users(const struct gr_list *gl, const struct pw_list *pw,
                          const char *gname, int *n_out)
{
    struct strvec sv = {0};
    int found = 0;
    for (int gi = 0; gi < gl->n; gi++) {
        const struct gr_ent *g = &gl->v[gi];
        if (strcmp(g->name, gname) != 0) continue;
        found = 1;
        for (int i = 0; i < g->nmem; i++) {
            int dup = 0;
            for (size_t j = 0; j < sv.n; j++) if (strcmp(sv.v[j], g->members[i]) == 0) dup = 1;
            if (!dup) sv_push_dup(&sv, g->members[i]);
        }
        for (int i = 0; i < pw->n; i++) {
            if (pw->v[i].gid != g->gid) continue;
            int dup = 0;
            for (size_t j = 0; j < sv.n; j++) if (strcmp(sv.v[j], pw->v[i].name) == 0) dup = 1;
            if (!dup) sv_push_dup(&sv, pw->v[i].name);
        }
    }
    if (!found) { *n_out = 0; return NULL; }
    *n_out = (int)sv.n;
    return sv.v;
}

static int is_login_shell_v1(const char *shell)
{
    /* A-P2-9：空 shell 默认 /bin/sh 可登录；basename 精确判定。 */
    if (!shell || !*shell) return 1;
    const char *base = strrchr(shell, '/');
    base = base ? base + 1 : shell;
    return strcmp(base, "nologin") != 0 && strcmp(base, "false") != 0 &&
           strcmp(base, "sync") != 0 && strcmp(base, "shutdown") != 0 &&
           strcmp(base, "halt") != 0;
}

/* bash real_users：UID>=1000、非 nobody(65534)、shell 可登录 */
static int is_real_user(const struct pw_ent *e)
{
    return e->uid >= 1000 && e->uid != 65534 && is_login_shell_v1(e->shell);
}

/* ---- 目录遍历（不跟随符号链接；记录 orig 路径/类型/属主/大小/链接目标） ---- */
struct v1_ent {
    char *orig;
    unsigned mode;
    unsigned uid, gid;
    long long size;
    int is_dir, is_link;
    char target[PATH_MAX];
};
struct v1_hits { struct v1_ent *v; int n, cap; };

static void v1_hits_free(struct v1_hits *h)
{
    for (int i = 0; i < h->n; i++) free(h->v[i].orig);
    free(h->v);
    h->v = NULL; h->n = 0; h->cap = 0;
}

/* prune_names：目录名命中（路径任一组件）则不进入（bash -not -path 风格的近似：
 * 按目录 basename 匹配）。maxdepth<=0 表示不限（内部仍以 32 层封顶防环）。 */
static void v1_walk_rec(const char *orig, int depth, int maxdepth,
                        char **prune, int nprune, struct v1_hits *hits, int cap)
{
    if (hits->n >= cap) return;
    if (maxdepth > 0 && depth > maxdepth) return;
    if (depth > 32) return;
    char *real = rp_alloc(orig);
    DIR *d = opendir(real);
    free(real);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (hits->n >= cap) break;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *child = str_fmt("%s/%s", orig, de->d_name);
        char *rp = rp_alloc(child);
        struct stat st;
        if (lstat(rp, &st) != 0) { free(rp); free(child); continue; }
        if (hits->n == hits->cap) {
            hits->cap = hits->cap ? hits->cap * 2 : 64;
            hits->v = xrealloc(hits->v, (size_t)hits->cap * sizeof(struct v1_ent));
        }
        struct v1_ent *e = &hits->v[hits->n++];
        memset(e, 0, sizeof(*e));
        e->orig = child;
        e->mode = (unsigned)(st.st_mode & 07777);
        e->uid = (unsigned)st.st_uid;
        e->gid = (unsigned)st.st_gid;
        e->size = (long long)st.st_size;
        e->is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
        e->is_link = S_ISLNK(st.st_mode) ? 1 : 0;
        if (e->is_link) {
            ssize_t r = readlink(rp, e->target, sizeof(e->target) - 1);
            if (r >= 0) e->target[r] = '\0';
        }
        free(rp);
        if (e->is_dir) {
            int pruned = 0;
            for (int i = 0; i < nprune; i++)
                if (strcmp(de->d_name, prune[i]) == 0) pruned = 1;
            if (!pruned) v1_walk_rec(e->orig, depth + 1, maxdepth, prune, nprune, hits, cap);
        }
    }
    closedir(d);
}

static void v1_walk(const char *orig_base, int maxdepth, char **prune, int nprune,
                    struct v1_hits *hits, int cap)
{
    v1_walk_rec(orig_base, 1, maxdepth, prune, nprune, hits, cap);
}

/* 列目录文件名（排序由 eng_listdir 保证） */
static int list_names(const char *abs, char ***names, size_t *n)
{
    return eng_listdir(RP(abs), names, n);
}

/* 枚举目录下匹配后缀的文件原路径（orig 口径） */
static void collect_dir_files(const char *dir, const char *suffix,
                              struct strvec *out, int cap)
{
    char **names = NULL;
    size_t nn = 0;
    if (list_names(dir, &names, &nn) != 0) return;
    for (size_t i = 0; i < nn && (int)out->n < cap; i++) {
        if (suffix && !ends_with(names[i], suffix)) continue;
        sv_push(out, str_fmt("%s/%s", dir, names[i]));
    }
    eng_listdir_free(names, nn);
}

/* ================= v1-2. admins 管理组与危险组监督 =================
 * bash chk_admins：管理组成员与 expected_admins 基线比对（sudo 全量 diff，
 * 其他组只报多余）；未配基线时仅列现状 WARN。powerful_groups 中出现
 * root/白名单之外成员 → WARN。 */
/* A-P1-7：adm 是日志读取组而非管理员组，首用户常在 adm；
 * 默认管理员/高权组不再含 adm（显式配置仍可加入）。 */
static const char *const DEF_ADMIN_GROUPS[] = {"sudo", "wheel", NULL};
static const char *const DEF_POWERFUL_GROUPS[] = {"shadow", "disk", "docker", "lxd", NULL};
static const char *const DEF_POWERFUL_MEMBERS[] = {"root", NULL};

struct admins_state {
    struct strvec missing;   /* sudo 基线缺失（fix 补齐） */
    struct strvec extra;     /* "user:group" 基线外成员（fix 移出） */
};

static void admins_collect(struct admins_state *st, char **expected, int nexp,
                           char **groups, int ngroups,
                           const struct gr_list *gl, const struct pw_list *pw)
{
    memset(st, 0, sizeof(*st));
    for (int gi = 0; gi < ngroups; gi++) {
        int nmem = 0;
        char **mem = group_users(gl, pw, groups[gi], &nmem);
        if (!mem || nmem == 0) { cfg_free_list(mem, nmem); continue; }
        if (nexp == 0) { cfg_free_list(mem, nmem); continue; }
        if (strcmp(groups[gi], "sudo") == 0) {
            for (int i = 0; i < nexp; i++)
                if (!list_has(mem, nmem, expected[i]))
                    sv_push_dup(&st->missing, expected[i]);
        }
        for (int i = 0; i < nmem; i++)
            if (!list_has(expected, nexp, mem[i]))
                sv_push(&st->extra, str_fmt("%s:%s", mem[i], groups[gi]));
        cfg_free_list(mem, nmem);
    }
}

static int scan_admins(struct findings *out)
{
    struct pw_list pw = {0};
    struct gr_list gl = {0};
    if (pw_load(&pw) != 0 || gr_load(&gl) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd 或 /etc/group");
        pw_free(&pw); gr_free(&gl);
        return 0;
    }
    int nexp = 0, ngroups = 0, npow = 0, npmem = 0;
    char **expected = cfg_get_list("linux.accounts", "expected_admins", &nexp);
    if (!expected) nexp = 0;
    char **groups = load_list_or("linux.accounts", "admin_groups", DEF_ADMIN_GROUPS, &ngroups);
    char **powg = load_list_or("linux.accounts", "powerful_groups", DEF_POWERFUL_GROUPS, &npow);
    char **powm = load_list_or("linux.accounts", "powerful_groups_members", DEF_POWERFUL_MEMBERS, &npmem);

    for (int gi = 0; gi < ngroups; gi++) {
        int nmem = 0;
        char **mem = group_users(&gl, &pw, groups[gi], &nmem);
        if (!mem || nmem == 0) { cfg_free_list(mem, nmem); continue; }
        if (nexp == 0) {
            char *j = cap_join(mem, nmem, 10);
            findings_add(out, F_WARN, "未配置 expected_admins 基线，%s 组当前成员：%s", groups[gi], j);
            free(j);
        } else if (strcmp(groups[gi], "sudo") == 0) {
            struct strvec extra = {0}, missing = {0};
            for (int i = 0; i < nmem; i++)
                if (!list_has(expected, nexp, mem[i])) sv_push_dup(&extra, mem[i]);
            for (int i = 0; i < nexp; i++)
                if (!list_has(mem, nmem, expected[i])) sv_push_dup(&missing, expected[i]);
            if (extra.n) {
                char *j = cap_join(extra.v, (int)extra.n, 10);
                findings_add(out, F_FAIL, "sudo 组存在基线外管理员（可提权到 root）：%s", j);
                free(j);
            }
            if (missing.n) {
                char *j = cap_join(missing.v, (int)missing.n, 10);
                findings_add(out, F_WARN, "sudo 组缺少基线管理员：%s", j);
                free(j);
            }
            if (!extra.n && !missing.n)
                findings_add(out, F_PASS, "管理组 sudo 成员与基线一致");
            sv_free(&extra); sv_free(&missing);
        } else {
            struct strvec extra = {0};
            for (int i = 0; i < nmem; i++)
                if (!list_has(expected, nexp, mem[i])) sv_push_dup(&extra, mem[i]);
            if (extra.n) {
                char *j = cap_join(extra.v, (int)extra.n, 10);
                findings_add(out, F_FAIL, "%s 组存在基线外成员：%s", groups[gi], j);
                free(j);
            }
            sv_free(&extra);
        }
        cfg_free_list(mem, nmem);
    }
    for (int gi = 0; gi < npow; gi++) {
        int nmem = 0;
        char **mem = group_users(&gl, &pw, powg[gi], &nmem);
        if (!mem) continue;
        for (int i = 0; i < nmem; i++) {
            if (strcmp(mem[i], "root") == 0) continue;
            if (list_has(powm, npmem, mem[i])) continue;
            findings_add(out, F_WARN, "高权组 %s 含非预期成员 %s（该组权限接近 root）",
                         powg[gi], mem[i]);
        }
        cfg_free_list(mem, nmem);
    }
    cfg_free_list(expected, nexp);
    cfg_free_list(groups, ngroups);
    cfg_free_list(powg, npow);
    cfg_free_list(powm, npmem);
    pw_free(&pw); gr_free(&gl);
    return 0;
}

/* A-P1-7：组移除排队。primary group 成员 gpasswd -d 必失败且
 * ONFAIL_ABORT 拖垮整批：先把主组改到安全回落组（同名组/users/
 * nogroup），移除步改 ONFAIL_CONTINUE，失败由复扫暴露；同
 * user:group 去重（admins 与 powerful 双路不重复排队）。 */
static int queue_group_remove(struct txn *t, const struct pw_list *pw,
                              const struct gr_list *gl,
                              const char *user, const char *grp,
                              struct strvec *done)
{
    if (!safe_ident(user) || !safe_ident(grp)) return 0;
    char *tag = str_fmt("%s:%s", user, grp);
    for (size_t i = 0; i < done->n; i++)
        if (strcmp(done->v[i], tag) == 0) { free(tag); return 0; }
    sv_push(done, tag);
    long user_gid = -1;
    for (int i = 0; i < pw->n; i++)
        if (strcmp(pw->v[i].name, user) == 0) user_gid = pw->v[i].gid;
    int is_primary = 0;
    if (user_gid >= 0)
        for (int i = 0; i < gl->n; i++)
            if (strcmp(gl->v[i].name, grp) == 0 && gl->v[i].gid == user_gid)
                is_primary = 1;
    if (is_primary) {
        const char *fallback = NULL;
        static const char *const cands[] = {NULL, "users", "nogroup", NULL};
        for (int i = 0; i < 3 && !fallback; i++) {
            const char *cand = i == 0 ? user : cands[i];
            if (strcmp(cand, grp) == 0) continue;
            if (gr_find(gl, cand)) fallback = cand;
        }
        if (!fallback) return 0; /* 无安全回落组：不排必失败的 gpasswd */
        q_step5(t, "usermod", "-g", fallback, "--", user, ONFAIL_CONTINUE, 0);
    }
    q_step4(t, "gpasswd", "-d", user, grp, ONFAIL_CONTINUE, 0);
    return 1;
}
static int fix_admins(struct txn *t)
{
    struct pw_list pw = {0};
    struct gr_list gl = {0};
    if (pw_load(&pw) != 0 || gr_load(&gl) != 0) { pw_free(&pw); gr_free(&gl); return 1; }
    int nexp = 0, ngroups = 0, npow = 0, npmem = 0;
    char **expected = cfg_get_list("linux.accounts", "expected_admins", &nexp);
    if (!expected) nexp = 0;
    char **groups = load_list_or("linux.accounts", "admin_groups", DEF_ADMIN_GROUPS, &ngroups);
    char **powg = load_list_or("linux.accounts", "powerful_groups", DEF_POWERFUL_GROUPS, &npow);
    char **powm = load_list_or("linux.accounts", "powerful_groups_members", DEF_POWERFUL_MEMBERS, &npmem);
    int queued = 0;
    struct strvec done_rm = {0}; /* admins/powerful 双路去重 */
    if (nexp > 0) {
        struct admins_state st;
        admins_collect(&st, expected, nexp, groups, ngroups, &gl, &pw);
        for (size_t i = 0; i < st.missing.n; i++) {
            int exists = 0;
            for (int j = 0; j < pw.n; j++)
                if (strcmp(pw.v[j].name, st.missing.v[i]) == 0) exists = 1;
            if (!exists || !safe_ident(st.missing.v[i])) continue;
            /* D4-P2-17：用户名是数据，置 "--" 之后，防 "-x" 开头被当作选项。 */
            q_step5(t, "usermod", "-aG", "sudo", "--", st.missing.v[i], ONFAIL_ABORT, 1);
            queued = 1;
        }
        int gate = cfg_get_bool("linux.accounts", "remove_unexpected_admins", 0) && destructive();
        if (gate) {
            for (size_t i = 0; i < st.extra.n; i++) {
                char *colon = strchr(st.extra.v[i], ':');
                if (!colon) continue;
                char *user = xstrndup(st.extra.v[i], (size_t)(colon - st.extra.v[i]));
                const char *grp = colon + 1;
                if (queue_group_remove(t, &pw, &gl, user, grp, &done_rm))
                    queued = 1;
                free(user);
            }
        }
        sv_free(&st.missing); sv_free(&st.extra);
    }
    if (destructive()) {
        for (int gi = 0; gi < npow; gi++) {
            int nmem = 0;
            char **mem = group_users(&gl, &pw, powg[gi], &nmem);
            if (!mem) continue;
            for (int i = 0; i < nmem; i++) {
                if (strcmp(mem[i], "root") == 0 || list_has(powm, npmem, mem[i])) continue;
                if (queue_group_remove(t, &pw, &gl, mem[i], powg[gi], &done_rm))
                    queued = 1;
            }
            cfg_free_list(mem, nmem);
        }
    }
    sv_free(&done_rm);
    cfg_free_list(expected, nexp);
    cfg_free_list(groups, ngroups);
    cfg_free_list(powg, npow);
    cfg_free_list(powm, npmem);
    pw_free(&pw); gr_free(&gl);
    return queued ? 0 : 2;
}

/* ================= v1-3. group_members 关键组成员基线 ================= */
static int scan_group_members(struct findings *out)
{
    int nreq = 0;
    char **req = cfg_get_list("linux.accounts", "required_group_members", &nreq);
    if (!req || nreq == 0) {
        findings_add(out, F_PASS, "未配置 required_group_members，跳过关键组成员比对");
        cfg_free_list(req, nreq);
        return 0;
    }
    struct pw_list pw = {0};
    struct gr_list gl = {0};
    if (pw_load(&pw) != 0 || gr_load(&gl) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd 或 /etc/group");
        cfg_free_list(req, nreq);
        pw_free(&pw); gr_free(&gl);
        return 0;
    }
    int bad = 0;
    for (int i = 0; i < nreq; i++) {
        char *colon = strchr(req[i], ':');
        if (!colon || colon == req[i]) {
            findings_add(out, F_WARN, "required_group_members 条目格式错误（应为 user:group）：%s", req[i]);
            continue;
        }
        char *user = xstrndup(req[i], (size_t)(colon - req[i]));
        const char *grp = colon + 1;
        /* A-P2-9：ghost 成员（组表有名字但 passwd 无此用户）
         * 不算满足基线。 */
        int user_exists = 0;
        for (int j = 0; j < pw.n; j++)
            if (strcmp(pw.v[j].name, user) == 0) user_exists = 1;
        if (!user_exists) {
            findings_add(out, F_FAIL, "关键组成员 %s 不存在于 /etc/passwd（ghost 成员不算满足 %s 组基线）",
                         user, grp);
            bad = 1;
        } else if (!gr_find(&gl, grp)) {
            findings_add(out, F_FAIL, "关键组 %s 不存在（基线要求 %s 加入）", grp, user);
            bad = 1;
        } else {
            int nmem = 0;
            char **mem = group_members_table(&gl, grp, &nmem);
            if (!list_has(mem, nmem, user)) {
                findings_add(out, F_FAIL, "关键组成员缺失：%s 应属于 %s 组", user, grp);
                bad = 1;
            }
            cfg_free_list(mem, nmem);
        }
        free(user);
    }
    if (!bad) findings_add(out, F_PASS, "关键组成员符合基线");
    cfg_free_list(req, nreq);
    pw_free(&pw); gr_free(&gl);
    return 0;
}

static int fix_group_members(struct txn *t)
{
    int nreq = 0;
    char **req = cfg_get_list("linux.accounts", "required_group_members", &nreq);
    if (!req || nreq == 0) { cfg_free_list(req, nreq); return 2; }
    struct pw_list pw = {0};
    struct gr_list gl = {0};
    if (pw_load(&pw) != 0 || gr_load(&gl) != 0) {
        cfg_free_list(req, nreq);
        pw_free(&pw); gr_free(&gl);
        return 1;
    }
    int queued = 0;
    for (int i = 0; i < nreq; i++) {
        char *colon = strchr(req[i], ':');
        if (!colon || colon == req[i]) continue;
        char *user = xstrndup(req[i], (size_t)(colon - req[i]));
        const char *grp = colon + 1;
        if (!safe_ident(user) || !safe_ident(grp)) { free(user); continue; }
        int exists = gr_find(&gl, grp) != NULL;
        int nmem = 0;
        char **mem = exists ? group_members_table(&gl, grp, &nmem) : NULL;
        int member = mem && list_has(mem, nmem, user);
        cfg_free_list(mem, nmem);
        if (member) { free(user); continue; }
        /* A-P2-9：不存在用户 usermod 必失败且 ABORT 拖垮整项；
         * 跳过并明示，复扫 FAIL 暴露。 */
        int user_exists = 0;
        for (int j = 0; j < pw.n; j++)
            if (strcmp(pw.v[j].name, user) == 0) user_exists = 1;
        if (!user_exists) {
            ccs_fix_skip_reason_set("required_group_members 用户不存在于 /etc/passwd，须先建账户或改基线");
            free(user);
            continue;
        }
        /* D4-P2-17：组名/用户名是数据，置 "--" 之后。 */
        if (!exists) q_step3(t, "groupadd", "--", grp, ONFAIL_CONTINUE, 0);
        q_step5(t, "usermod", "-aG", grp, "--", user, ONFAIL_CONTINUE, 0);
        queued = 1;
        free(user);
    }
    cfg_free_list(req, nreq);
    pw_free(&pw); gr_free(&gl);
    return queued ? 0 : 2;
}

/* ================= v1-4. uid0 隐藏 root 账户 ================= */
static int scan_uid0(struct findings *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    int bad = 0;
    for (int i = 0; i < pw.n; i++)
        if (pw.v[i].uid == 0 && strcmp(pw.v[i].name, "root") != 0) {
            findings_add(out, F_FAIL, "存在 UID=0 的非 root 账户（隐藏 root）：%s", pw.v[i].name);
            bad = 1;
        }
    if (!bad) findings_add(out, F_PASS, "仅 root 拥有 UID 0");
    pw_free(&pw);
    return 0;
}

static int fix_uid0(struct txn *t)
{
    if (!destructive()) return gate_skip_destructive();
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 1;
    int queued = 0;
    for (int i = 0; i < pw.n; i++)
        if (pw.v[i].uid == 0 && strcmp(pw.v[i].name, "root") != 0 && safe_ident(pw.v[i].name)) {
            /* D4-P2-17：用户名是数据，置 "--" 之后。 */
            q_step4(t, "userdel", "-f", "--", pw.v[i].name, ONFAIL_ABORT, 1);
            queued = 1;
        }
    pw_free(&pw);
    return queued ? 0 : 2;
}

/* ================= v1-5. hidden_users 系统段可登录账户 ================= */
static const char *const DEF_STD_SYS_USERS[] = {
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "backup", "list", "irc", "gnats", "nobody",
    "systemd-network", "systemd-resolve", "systemd-timesync", "messagebus",
    "sshd", "_apt", "Debian-exim", NULL
};
static const char *const DEF_HIDDEN_WHITELIST[] = {"postgres", NULL};

static int scan_hidden_users(struct findings *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    struct sh_list sh = {0};
    int have_sh = sh_load(&sh) == 0;
    int nwl = 0, nstd = 0;
    char **wl = load_list_or("linux.accounts", "hidden_users_whitelist", DEF_HIDDEN_WHITELIST, &nwl);
    char **stdl = load_list_or("linux.accounts", "std_sys_users", DEF_STD_SYS_USERS, &nstd);
    int any = 0;
    for (int i = 0; i < pw.n; i++) {
        struct pw_ent *e = &pw.v[i];
        if (e->uid < 1 || e->uid > 999) continue;
        if (list_has(wl, nwl, e->name)) continue;
        if (is_login_shell_v1(e->shell)) {
            const char *state = "";
            if (have_sh) {
                for (int j = 0; j < sh.n; j++)
                    if (strcmp(sh.v[j].name, e->name) == 0) {
                        state = (sh.v[j].pw[0] == '!' || sh.v[j].pw[0] == '*')
                                ? "（密码已锁定）" : "（密码未锁定）";
                        break;
                    }
            }
            findings_add(out, strstr(state, "未锁定") ? F_FAIL : F_WARN,
                         "系统账户 %s (uid %ld) 拥有可登录 shell %s%s",
                         e->name, e->uid, e->shell, state);
            any = 1;
        }
    }
    for (int i = 0; i < pw.n; i++) {
        struct pw_ent *e = &pw.v[i];
        if (e->uid < 1 || e->uid > 999) continue;
        if (list_has(wl, nwl, e->name) || list_has(stdl, nstd, e->name)) continue;
        findings_add(out, F_WARN, "非标准系统账户：%s (uid %ld)，请核对是否为业务所需", e->name, e->uid);
        any = 1;
    }
    if (!any) findings_add(out, F_PASS, "系统 UID 段无可登录/非标准账户");
    cfg_free_list(wl, nwl);
    cfg_free_list(stdl, nstd);
    sh_free(&sh);
    pw_free(&pw);
    return 0;
}

static int fix_hidden_users(struct txn *t)
{
    if (!destructive()) return gate_skip_destructive();
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 1;
    int nwl = 0;
    char **wl = load_list_or("linux.accounts", "hidden_users_whitelist", DEF_HIDDEN_WHITELIST, &nwl);
    int queued = 0;
    for (int i = 0; i < pw.n; i++) {
        struct pw_ent *e = &pw.v[i];
        if (e->uid < 1 || e->uid > 999) continue;
        if (list_has(wl, nwl, e->name)) continue;
        if (!is_login_shell_v1(e->shell) || !safe_ident(e->name)) continue;
        /* D4-P2-17：用户名是数据，置 "--" 之后（数组扩一位）。 */
        const char **av = xmalloc(8 * sizeof(char *));
        av[0] = "usermod"; av[1] = "-s"; av[2] = "/usr/sbin/nologin";
        av[3] = "-p"; av[4] = "!"; av[5] = "--"; av[6] = xstrdup(e->name); av[7] = NULL;
        q_step(t, av, ONFAIL_ABORT, 1);
        /* q_step/txn 已深拷贝 argv 数组与字符串；释放调用方自己的副本
         *（av[6] 是 xstrdup 的用户名；其余元素是字面量，不释放）。 */
        free((void *)av[6]);
        free((void *)av);
        queued = 1;
    }
    cfg_free_list(wl, nwl);
    pw_free(&pw);
    return queued ? 0 : 2;
}

/* ================= v1-10. root_lock root 密码锁定 ================= */
static int scan_root_lock(struct findings *out)
{
    if (!cfg_get_bool("linux.accounts", "require_root_locked", 1)) {
        findings_add(out, F_PASS, "未要求锁定 root（require_root_locked=false），跳过");
        return 0;
    }
    struct sh_list sh = {0};
    if (sh_load(&sh) != 0) {
        findings_add(out, F_WARN, "无法读取 /etc/shadow（需 root），无法判定 root 锁定状态");
        return 0;
    }
    const char *rp = NULL;
    int nroot = 0;
    for (int i = 0; i < sh.n; i++)
        if (strcmp(sh.v[i].name, "root") == 0) { if (!rp) rp = sh.v[i].pw; nroot++; }
    if (nroot > 1)
        findings_add(out, F_FAIL, "shadow 中 root 条目重复 %d 行（glibc 取首行；须人工删除重复行，auto fix 不会收敛）", nroot);
    if (!rp) {
        findings_add(out, F_WARN, "shadow 中无 root 条目，无法判定 root 锁定状态");
    } else if (rp[0] == '!' || rp[0] == '*') {
        findings_add(out, F_PASS, "root 密码已锁定（passwd -S 状态 L）");
    } else if (rp[0] == '\0') {
        findings_add(out, F_FAIL, "root 密码为空且未锁定（任何人可直接登录 root）");
    } else {
        findings_add(out, F_FAIL, "root 密码未锁定（Mint 惯例：root 应锁定，管理走 sudo）");
    }
    sh_free(&sh);
    return 0;
}

static int fix_root_lock(struct txn *t)
{
    if (!cfg_get_bool("linux.accounts", "require_root_locked", 1)) return 2;
    int nfr = 0;
    char **fr = cfg_get_list("linux.accounts", "force_password_reset_users", &nfr);
    if (fr && list_has(fr, nfr, "root")) {
        cfg_free_list(fr, nfr);
        return 2; /* root 在强制改密清单中：改密优先于锁定（bash 同语义） */
    }
    cfg_free_list(fr, nfr);
    struct sh_list sh = {0};
    if (sh_load(&sh) != 0) return 1;
    int locked = 0, seen_root = 0, nroot = 0;
    for (int i = 0; i < sh.n; i++)
        if (strcmp(sh.v[i].name, "root") == 0) {
            nroot++;
            if (!seen_root) {
                seen_root = 1;
                if (sh.v[i].pw[0] == '!' || sh.v[i].pw[0] == '*') locked = 1;
            }
        }
    sh_free(&sh);
    if (locked) {
        if (nroot > 1)
            ccs_fix_skip_reason_set("shadow 中 root 条目重复，须人工删除重复行（auto 不收敛）");
        return 2;
    }
    q_step3(t, "passwd", "-l", "root", ONFAIL_ABORT, 1);
    return 0;
}

/* ================= v1-12. kernel_modules 危险内核模块 ================= */
static const char *const DEF_DANGEROUS_MODULES[] = {
    "cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "udf", "squashfs",
    "tipc", "rds", "sctp", "dccp", "usb-storage",
    /* v2 补充（CIS）：firewire-core（DMA 攻击面）、atm、can（桌面/服务器几乎不用）。
     * overlay 不进默认清单：容器运行时（Docker/Podman）依赖 overlayfs，默认拉黑会直接
     * 弄坏容器宿主；需要时经 [linux.system] dangerous_modules 显式加入。 */
    "firewire-core", "atm", "can", NULL
};

static int modprobe_blacklisted(const char *mod)
{
    char **names = NULL;
    size_t nn = 0;
    int found = 0;
    if (list_names("/etc/modprobe.d", &names, &nn) == 0) {
        for (size_t i = 0; i < nn && !found; i++) {
            if (!ends_with(names[i], ".conf")) continue;
            char *p = str_fmt("/etc/modprobe.d/%s", names[i]);
            char *content = NULL;
            if (read_file(p, &content) != 0) { free(p); continue; }
            int n = 0;
            char **lines = split_lines(content, &n);
            for (int j = 0; j < n; j++) {
                char t0[64], t1[128];
                if (!line_is_data(lines[j])) continue;
                if (line_token(lines[j], 0, t0, sizeof(t0)) == 0 &&
                    line_token(lines[j], 1, t1, sizeof(t1)) == 0 &&
                    strcmp(t0, "blacklist") == 0 && strcmp(t1, mod) == 0) found = 1;
            }
            free_lines(lines, n);
            free(content);
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    return found;
}

/* B-P1-8：cp 画像下 usb-storage/squashfs/udf 只 WARN（U 盘取证/snap/ISO
 * 依赖），不进黑名单、不 rmmod；其余画像保持 CIS 口径。 */
static int kernel_cp_warn_only(const char *mod)
{
    const char *ev = profile_expected_value("kernel_modules", "cp_kernel");
    int b;
    if (!ev || !ccs_parse_bool(ev, &b) || !b) return 0;
    return strcmp(mod, "usb-storage") == 0 || strcmp(mod, "squashfs") == 0 ||
           strcmp(mod, "udf") == 0;
}

static int scan_kernel_modules(struct findings *out)
{
    int nd = 0;
    char **danger = load_list_or("linux.system", "dangerous_modules", DEF_DANGEROUS_MODULES, &nd);
    int bad = 0;
    /* /etc/modules 持久加载 */
    char *content = NULL;
    if (read_file("/etc/modules", &content) == 0) {
        int n = 0;
        char **lines = split_lines(content, &n);
        struct strvec hits = {0};
        for (int i = 0; i < n; i++) {
            char t0[128];
            if (!line_is_data(lines[i])) continue;
            if (line_token(lines[i], 0, t0, sizeof(t0)) != 0) continue;
            if (list_has(danger, nd, t0)) sv_push_dup(&hits, t0);
        }
        if (hits.n) {
            struct strvec hard = {0}, soft = {0};
            for (size_t k = 0; k < hits.n; k++)
                sv_push_dup(kernel_cp_warn_only(hits.v[k]) ? &soft : &hard, hits.v[k]);
            if (hard.n) {
                char *j = cap_join(hard.v, (int)hard.n, 8);
                findings_add(out, F_FAIL, "/etc/modules 持久加载危险模块：%s", j);
                free(j); bad = 1;
            }
            if (soft.n) {
                char *j = cap_join(soft.v, (int)soft.n, 8);
                findings_add(out, F_WARN, "cp 画像仅提示：/etc/modules 持久加载 %s（usb-storage/squashfs/udf 不自动禁用）", j);
                free(j);
            }
            sv_free(&hard); sv_free(&soft);
        }
        sv_free(&hits);
        free_lines(lines, n);
        free(content);
    }
    /* 当前已加载（lsmod 为宿主机状态，离线沙箱下仅作参考） */
    char *lsout = NULL;
    const char *lsav[] = {"lsmod", NULL};
    if (run_cap(lsav, &lsout) == 0 && lsout) {
        int n = 0;
        char **lines = split_lines(lsout, &n);
        struct strvec hits = {0};
        for (int i = 0; i < n; i++) {
            char t0[128];
            if (line_token(lines[i], 0, t0, sizeof(t0)) != 0) continue;
            if (strcmp(t0, "Module") == 0) continue;
            if (list_has(danger, nd, t0)) sv_push_dup(&hits, t0);
        }
        if (hits.n) {
            struct strvec hard = {0}, soft = {0};
            for (size_t k = 0; k < hits.n; k++)
                sv_push_dup(kernel_cp_warn_only(hits.v[k]) ? &soft : &hard, hits.v[k]);
            if (hard.n) {
                char *j = cap_join(hard.v, (int)hard.n, 8);
                findings_add(out, F_FAIL, "危险模块当前已加载：%s", j);
                free(j); bad = 1;
            }
            if (soft.n) {
                char *j = cap_join(soft.v, (int)soft.n, 8);
                findings_add(out, F_WARN, "cp 画像仅提示：模块 %s 当前已加载（不 rmmod，保 U 盘/snap/ISO）", j);
                free(j);
            }
            sv_free(&hard); sv_free(&soft);
        }
        sv_free(&hits);
        free_lines(lines, n);
    }
    free(lsout);
    /* 黑名单缺失 */
    struct strvec miss = {0};
    for (int i = 0; i < nd; i++)
        if (!kernel_cp_warn_only(danger[i]) && !modprobe_blacklisted(danger[i]))
            sv_push_dup(&miss, danger[i]);
    if (miss.n) {
        char *j = cap_join(miss.v, (int)miss.n, 8);
        findings_add(out, F_WARN, "危险模块未加入 modprobe 黑名单：%s", j);
        free(j);
    }
    /* P2-13：sv_free 会清零 miss.n，判定必须在 free 前读计数。 */
    int nmiss = (int)miss.n;
    sv_free(&miss);
    if (!bad && !nmiss) findings_add(out, F_PASS, "危险内核模块均已黑名单且未加载");
    else if (!bad) findings_add(out, F_PASS, "危险模块未持久加载且当前未加载（黑名单缺失见上 WARN）");
    cfg_free_list(danger, nd);
    return 0;
}

static int fix_kernel_modules(struct txn *t)
{
    int nd0 = 0;
    char **danger0 = load_list_or("linux.system", "dangerous_modules", DEF_DANGEROUS_MODULES, &nd0);
    struct strvec keep = {0};
    for (int i = 0; i < nd0; i++)
        if (!kernel_cp_warn_only(danger0[i])) sv_push_dup(&keep, danger0[i]);
    cfg_free_list(danger0, nd0);
    char **danger = keep.v;
    int nd = (int)keep.n;
    struct sbuf sb;
    sb_init(&sb);
    sb_add(&sb, "# ccs-audit 写入：危险模块黑名单（v1 移植 bash 规则）\n");
    for (int i = 0; i < nd; i++)
        sb_addf(&sb, "blacklist %s\ninstall %s /bin/true\n", danger[i], danger[i]);
    q_mkdir_p(t, RP("/etc/modprobe.d"));
    txn_queue_fs_write(t, RP("/etc/modprobe.d/mint-audit-blacklist.conf"),
                       sb.buf ? sb.buf : "");
    sb_free(&sb);
    /* 卸载已加载的危险模块（失败不回滚：模块可能被占用） */
    char *lsout = NULL;
    const char *lsav[] = {"lsmod", NULL};
    if (run_cap(lsav, &lsout) == 0 && lsout) {
        int n = 0;
        char **lines = split_lines(lsout, &n);
        for (int i = 0; i < n; i++) {
            char t0[128];
            if (line_token(lines[i], 0, t0, sizeof(t0)) != 0) continue;
            if (list_has(danger, nd, t0))
                q_step2(t, "rmmod", xstrdup(t0), ONFAIL_CONTINUE, 0);
        }
        free_lines(lines, n);
    }
    free(lsout);
    /* 注释 /etc/modules 中的持久加载行 */
    struct sbuf pat;
    sb_init(&pat);
    sb_add(&pat, "^[[:space:]]*(");
    for (int i = 0; i < nd; i++) {
        if (i) sb_add(&pat, "|");
        char *esc = ere_escape_dup_v1(danger[i]);
        sb_add(&pat, esc);
        free(esc);
    }
    sb_add(&pat, ")([[:space:]]|$)");
    if (file_exists("/etc/modules"))
        txn_queue_fs_comment(t, RP("/etc/modules"), pat.buf ? pat.buf : "");
    sb_free(&pat);
    sv_free(&keep);
    return 0;
}

/* ================= v1-13. umask / PATH / TMOUT ================= */
/* 检查单个 shell 文件的 umask 与 PATH 行；bad_umask/bad_path 输出命中标记 */
static void umask_check_file(const char *path, int *bad_umask, int *bad_path)
{
    char *content = NULL;
    if (read_file(path, &content) != 0) return;
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#') continue;
        char t0[64], t1[64];
        if (line_token(p, 0, t0, sizeof(t0)) == 0 && strcmp(t0, "umask") == 0 &&
            line_token(p, 1, t1, sizeof(t1)) == 0) {
            int numeric = 1;
            for (const char *q = t1; *q; q++) if (!isdigit((unsigned char)*q)) numeric = 0;
            if (numeric) {
                /* S2：strtol 饱和（ERANGE）或超限值须判坏——旧代码只看
                 * (v & 0020)/(v & 0002)：LONG_MAX 两位恒为 1，会把天文
                 * 数字 umask 判为“正常”。合法 umask ≤ 07777。 */
                errno = 0;
                long v = strtol(t1, NULL, 8);
                if (errno == ERANGE || v < 0 || v > 07777) *bad_umask = 1;
                else if ((v & 0020) == 0 || (v & 0002) == 0) *bad_umask = 1;
            } else if (strstr(t1, "g+w") || strstr(t1, "o+w") || strstr(t1, "a+w")) {
                *bad_umask = 1; /* 符号式 umask 显式放开组/其他写权限 */
            }
        }
        const char *pe = strstr(p, "PATH=");
        if (pe && (pe == p || *(pe - 1) == ' ' || *(pe - 1) == '\t')) {
            const char *v = pe + 5;
            char val[512];
            size_t vi = 0;
            while (*v && *v != ' ' && *v != '\t' && *v != '"' && *v != '\'' && vi < sizeof(val) - 1)
                val[vi++] = *v++;
            val[vi] = '\0';
            if (val[0] == ':' || (vi > 0 && val[vi - 1] == ':') || strstr(val, "::"))
                *bad_path = 1;
            char *copy = xstrdup(val);
            char *save = NULL;
            for (char *seg = strtok_r(copy, ":", &save); seg; seg = strtok_r(NULL, ":", &save))
                if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0 ||
                    strcmp(seg, "/tmp") == 0 || strncmp(seg, "/tmp/", 5) == 0)
                    *bad_path = 1;
            free(copy);
        }
    }
    free_lines(lines, n);
    free(content);
}

static void umask_shell_files(struct strvec *files)
{
    static const char *const fixed[] = {
        "/etc/profile", "/etc/bash.bashrc", "/etc/environment",
        "/etc/zsh/zshenv", "/etc/zsh/zshrc",
        "/etc/skel/.profile", "/etc/skel/.bashrc",
        "/root/.bashrc", "/root/.profile", NULL
    };
    for (int i = 0; fixed[i]; i++)
        if (file_exists(fixed[i])) sv_push_dup(files, fixed[i]);
    struct strvec d = {0};
    collect_dir_files("/etc/profile.d", ".sh", &d, 64);
    for (size_t i = 0; i < d.n; i++) sv_push(files, d.v[i]);
    free(d.v);
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        for (int i = 0; i < pw.n; i++) {
            if (!pw.v[i].home || !pw.v[i].home[0]) continue;
            char *p = str_fmt("%s/.bashrc", pw.v[i].home);
            if (file_exists(p)) sv_push(files, p);
            else free(p);
        }
    }
    pw_free(&pw);
}

static int scan_umask(struct findings *out)
{
    const char *want = cfg_get("linux.system", "default_umask");
    if (!want || !*want) want = "027";
    char *content = NULL;
    if (read_file("/etc/login.defs", &content) == 0) {
        char *v = kv_find2(content, "UMASK", 0);
        if (!v || strcmp(v, want) != 0)
            findings_add(out, F_FAIL, "login.defs UMASK=%s（应为 %s）", v ? v : "未设置", want);
        else
            findings_add(out, F_PASS, "login.defs UMASK=%s 符合基线", want);
        free(v);
        free(content);
    } else {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/login.defs");
    }
    struct strvec files = {0};
    umask_shell_files(&files);
    for (size_t i = 0; i < files.n; i++) {
        int bu = 0, bp = 0;
        umask_check_file(files.v[i], &bu, &bp);
        if (bu) findings_add(out, F_FAIL, "%s 含过宽 umask（组/其他可写未屏蔽）", files.v[i]);
        if (bp) findings_add(out, F_FAIL, "%s 的 PATH 含当前目录/空段/临时目录（可被劫持）", files.v[i]);
    }
    sv_free(&files);
    /* TMOUT：bash require_tmout（C 键 linux.shell.tmout_seconds；显式置空 = 跳过） */
    const char *tm_raw = cfg_get("linux.shell", "tmout_seconds");
    long tm_want = tm_raw ? strtol(tm_raw, NULL, 10) : 900;
    int tm_skip = (tm_raw && !*tm_raw);
    if (!tm_skip) {
        static const char *const tmfiles[] = {"/etc/profile", "/etc/bash.bashrc", NULL};
        long found = -1;
        for (int i = 0; tmfiles[i] && found < 0; i++) {
            char *c = NULL;
            if (read_file(tmfiles[i], &c) != 0) continue;
            char *v = kv_find2(c, "TMOUT", 0);
            if (v) { found = strtol(v, NULL, 10); free(v); }
            free(c);
        }
        if (found < 0) {
            struct strvec d = {0};
            collect_dir_files("/etc/profile.d", ".sh", &d, 64);
            for (size_t i = 0; i < d.n && found < 0; i++) {
                char *c = NULL;
                if (read_file(d.v[i], &c) != 0) continue;
                char *v = kv_find2(c, "TMOUT", 0);
                if (v) { found = strtol(v, NULL, 10); free(v); }
                free(c);
            }
            sv_free(&d);
        }
        if (found < 0)
            findings_add(out, F_FAIL, "未设置 TMOUT（shell 空闲不自动注销）");
        else if (found == 0 || found > tm_want)
            findings_add(out, F_FAIL, "TMOUT=%ld 过大或为 0（应 ≤ %ld）", found, tm_want);
        else
            findings_add(out, F_PASS, "TMOUT=%ld 符合基线", found);
    }
    return 0;
}

static int fix_umask(struct txn *t)
{
    const char *want = cfg_get("linux.system", "default_umask");
    if (!want || !*want) want = "027";
    int queued = 0;
    struct strvec files = {0};
    umask_shell_files(&files);
    for (size_t i = 0; i < files.n; i++) {
        int bu = 0, bp = 0;
        umask_check_file(files.v[i], &bu, &bp);
        (void)bp; /* bash fix 不处理 PATH 行（仅报告），保持一致 */
        if (bu) {
            char *rp = rp_alloc(files.v[i]);
            /* 文件列表含用户家目录 ~/.bashrc：不用跟随符号链接的变体 */
            txn_queue_fs_comment_nofollow(t, rp, "^[[:space:]]*umask[[:space:]]");
            free(rp);
            queued = 1;
        }
    }
    sv_free(&files);
    char *line = str_fmt("UMASK %s", want);
    txn_queue_fs_set(t, RP("/etc/login.defs"), "UMASK", line);
    free(line);
    queued = 1;
    const char *tm_raw = cfg_get("linux.shell", "tmout_seconds");
    if (!(tm_raw && !*tm_raw)) {
        long tm_want = tm_raw ? strtol(tm_raw, NULL, 10) : 900;
        char *tl = str_fmt("TMOUT=%ld; export TMOUT; readonly TMOUT", tm_want);
        q_mkdir_p(t, RP("/etc/profile.d"));
        txn_queue_fs_set(t, RP("/etc/profile.d/zz-mint-audit-timeout.sh"), "TMOUT", tl);
        free(tl);
    }
    return queued ? 0 : 2;
}

/* ================= v1-17. mounts 挂载点与挂载选项 ================= */
static const char *const DEF_HARD_POINTS[] = {"/tmp", "/var/tmp", "/dev/shm", NULL};
static const char *const DEF_NODEV_POINTS[] = {"/home", "/var", "/var/log", NULL};

struct fstab_line {
    char *raw;
    char *dev, *point, *type, *opts;
    int data;
};

static void fstab_parse(char *content, struct fstab_line **out, int *n_out)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    struct fstab_line *arr = xmalloc(sizeof(struct fstab_line) * (size_t)(n > 0 ? n : 1));
    int m = 0;
    for (int i = 0; i < n; i++) {
        struct fstab_line *L = &arr[m];
        memset(L, 0, sizeof(*L));
        L->raw = lines[i];
        if (line_is_data(lines[i])) {
            char d[256], p[256], ty[64], o[512];
            if (line_token(lines[i], 0, d, sizeof(d)) == 0 &&
                line_token(lines[i], 1, p, sizeof(p)) == 0 &&
                line_token(lines[i], 2, ty, sizeof(ty)) == 0 &&
                line_token(lines[i], 3, o, sizeof(o)) == 0) {
                L->data = 1;
                L->dev = xstrdup(d); L->point = xstrdup(p);
                L->type = xstrdup(ty); L->opts = xstrdup(o);
            }
        }
        m++;
    }
    free(lines);
    *out = arr;
    *n_out = m;
}

static void fstab_free(struct fstab_line *arr, int n)
{
    for (int i = 0; i < n; i++) {
        free(arr[i].raw); free(arr[i].dev); free(arr[i].point);
        free(arr[i].type); free(arr[i].opts);
    }
    free(arr);
}

static int opts_has(const char *opts, const char *tok)
{
    char *copy = xstrdup(opts);
    int found = 0;
    char *save = NULL;
    for (char *t = strtok_r(copy, ",", &save); t; t = strtok_r(NULL, ",", &save))
        if (strcmp(t, tok) == 0) found = 1;
    free(copy);
    return found;
}

static const struct fstab_line *fstab_find(struct fstab_line *arr, int n, const char *point)
{
    for (int i = 0; i < n; i++)
        if (arr[i].data && strcmp(arr[i].point, point) == 0) return &arr[i];
    return NULL;
}

static int scan_mounts(struct findings *out)
{
    int nh = 0, nn = 0;
    char **hard = load_list_or("linux.system", "mount_hard_points", DEF_HARD_POINTS, &nh);
    char **nodev = load_list_or("linux.system", "mount_nodev_points", DEF_NODEV_POINTS, &nn);
    char *content = NULL;
    if (read_file("/etc/fstab", &content) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/fstab");
        cfg_free_list(hard, nh); cfg_free_list(nodev, nn);
        return 0;
    }
    struct fstab_line *arr = NULL;
    int n = 0;
    fstab_parse(content, &arr, &n);
    free(content);
    int need_fix = 0;
    /* 强硬化挂载点 */
    for (int i = 0; i < nh; i++) {
        const struct fstab_line *L = fstab_find(arr, n, hard[i]);
        if (!L) {
            if (strcmp(hard[i], "/dev/shm") == 0) {
                findings_add(out, F_FAIL, "/dev/shm 无 fstab 条目（默认 rw,suid,exec，需显式加固）");
                need_fix = 1;
            } else {
                findings_add(out, F_PASS, "%s 未单独挂载（继承根分区选项）", hard[i]);
            }
            continue;
        }
        struct strvec miss = {0};
        if (!opts_has(L->opts, "nodev")) sv_push_dup(&miss, "nodev");
        if (!opts_has(L->opts, "nosuid")) sv_push_dup(&miss, "nosuid");
        if (!opts_has(L->opts, "noexec")) sv_push_dup(&miss, "noexec");
        if (miss.n) {
            char *j = cap_join(miss.v, (int)miss.n, 4);
            findings_add(out, F_FAIL, "挂载点 %s 缺少加固选项：%s（当前 %s）", hard[i], j, L->opts);
            free(j);
            need_fix = 1;
        }
        sv_free(&miss);
        /* 运行时选项（/proc/mounts 为宿主机实时状态） */
        char *pm = NULL;
        if (eng_read("/proc/mounts", &pm, NULL) == 0) {
            int pn = 0;
            char **plines = split_lines(pm, &pn);
            for (int j = 0; j < pn; j++) {
                char pp[256], po[512];
                if (line_token(plines[j], 1, pp, sizeof(pp)) == 0 && strcmp(pp, hard[i]) == 0 &&
                    line_token(plines[j], 3, po, sizeof(po)) == 0) {
                    if (!opts_has(po, "nodev") || !opts_has(po, "nosuid") || !opts_has(po, "noexec"))
                        findings_add(out, F_WARN, "挂载点 %s 运行时选项未完全加固（fstab 已改需重挂载/重启生效）", hard[i]);
                }
            }
            free_lines(plines, pn);
            free(pm);
        }
    }
    /* nodev 挂载点 */
    for (int i = 0; i < nn; i++) {
        const struct fstab_line *L = fstab_find(arr, n, nodev[i]);
        if (!L) continue;
        if (!opts_has(L->opts, "nodev") || !opts_has(L->opts, "nosuid")) {
            findings_add(out, F_FAIL, "挂载点 %s 缺少 nodev/nosuid（当前 %s）", nodev[i], L->opts);
            need_fix = 1;
        }
    }
    /* 逐行问题 */
    for (int i = 0; i < n; i++) {
        if (!arr[i].data) continue;
        if (strcmp(arr[i].type, "tmpfs") == 0 &&
            (opts_has(arr[i].opts, "mode=0777") || opts_has(arr[i].opts, "mode=0770") ||
             opts_has(arr[i].opts, "mode=0775")))
            findings_add(out, F_FAIL, "tmpfs %s 使用过宽 mode（%s，应带粘滞位如 1777）",
                         arr[i].point, arr[i].opts);
        if (strncmp(arr[i].dev, "/dev/nonexistent", 16) == 0 ||
            strncmp(arr[i].dev, "/dev/null", 9) == 0)
            findings_add(out, F_FAIL, "fstab 含失效设备条目：%s %s", arr[i].dev, arr[i].point);
        if (opts_has(arr[i].opts, "user") || opts_has(arr[i].opts, "users"))
            findings_add(out, F_FAIL, "fstab %s 含 user/users 选项（普通用户可挂载）", arr[i].point);
        for (int j = i + 1; j < n; j++)
            if (arr[j].data && strcmp(arr[j].point, arr[i].point) == 0) {
                findings_add(out, F_FAIL, "fstab 挂载点重复：%s", arr[i].point);
                break;
            }
    }
    /* 挂载目录权限 */
    for (int i = 0; i < nh; i++) {
        char *rp = rp_alloc(hard[i]);
        struct stat st;
        if (lstat(rp, &st) == 0 && S_ISDIR(st.st_mode)) {
            unsigned mode = (unsigned)(st.st_mode & 07777);
            if (strcmp(hard[i], "/tmp") == 0 || strcmp(hard[i], "/var/tmp") == 0 ||
                strcmp(hard[i], "/dev/shm") == 0) {
                if (mode != 01777 && mode != 0755) {
                    findings_add(out, F_FAIL, "%s 目录权限 %04o（应为 1777）", hard[i], mode);
                    need_fix = 1;
                }
            } else if (mode & 0002) {
                findings_add(out, F_WARN, "挂载目录 %s 全局可写（%04o）", hard[i], mode);
            }
        }
        free(rp);
    }
    for (int i = 0; i < nn; i++) {
        char *rp = rp_alloc(nodev[i]);
        struct stat st;
        if (lstat(rp, &st) == 0 && S_ISDIR(st.st_mode) && ((st.st_mode & 0002) != 0))
            findings_add(out, F_WARN, "挂载目录 %s 全局可写（%04o）", nodev[i],
                         (unsigned)(st.st_mode & 07777));
        free(rp);
    }
    if (!need_fix) findings_add(out, F_PASS, "挂载点选项与权限合规");
    fstab_free(arr, n);
    cfg_free_list(hard, nh); cfg_free_list(nodev, nn);
    return 0;
}

static int fix_mounts(struct txn *t)
{
    if (!cfg_get_bool("linux.system", "enable_fix_fstab", 1)) return 2;
    int nh = 0, nn = 0;
    char **hard = load_list_or("linux.system", "mount_hard_points", DEF_HARD_POINTS, &nh);
    char **nodev = load_list_or("linux.system", "mount_nodev_points", DEF_NODEV_POINTS, &nn);
    char *content = NULL;
    if (read_file("/etc/fstab", &content) != 0) {
        cfg_free_list(hard, nh); cfg_free_list(nodev, nn);
        return 1;
    }
    struct fstab_line *arr = NULL;
    int n = 0;
    fstab_parse(content, &arr, &n);
    int changed = 0, queued = 0;
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < n; i++) {
        struct fstab_line *L = &arr[i];
        if (!L->data) { sb_add(&sb, L->raw); sb_add(&sb, "\n"); continue; }
        int dead = strncmp(L->dev, "/dev/nonexistent", 16) == 0 ||
                   strncmp(L->dev, "/dev/null", 9) == 0;
        if (dead) { sb_add(&sb, "# "); sb_add(&sb, L->raw); sb_add(&sb, "\n"); changed = 1; continue; }
        /* 计算该行需要补齐的选项 */
        struct strvec add = {0};
        if (list_has(hard, nh, L->point)) {
            if (!opts_has(L->opts, "nodev")) sv_push_dup(&add, "nodev");
            if (!opts_has(L->opts, "nosuid")) sv_push_dup(&add, "nosuid");
            if (!opts_has(L->opts, "noexec")) sv_push_dup(&add, "noexec");
        } else if (list_has(nodev, nn, L->point)) {
            if (!opts_has(L->opts, "nodev")) sv_push_dup(&add, "nodev");
            if (!opts_has(L->opts, "nosuid")) sv_push_dup(&add, "nosuid");
        }
        int strip_user = opts_has(L->opts, "user") || opts_has(L->opts, "users");
        int fix_mode = strcmp(L->type, "tmpfs") == 0 &&
                       (opts_has(L->opts, "mode=0777") || opts_has(L->opts, "mode=0770") ||
                        opts_has(L->opts, "mode=0775"));
        if (!add.n && !strip_user && !fix_mode) {
            sb_add(&sb, L->raw); sb_add(&sb, "\n");
            sv_free(&add);
            continue;
        }
        /* 重组 opts：去 user/users、修 tmpfs mode、追加缺失项 */
        struct strvec toks = {0};
        char *copy = xstrdup(L->opts);
        char *save = NULL;
        for (char *tk = strtok_r(copy, ",", &save); tk; tk = strtok_r(NULL, ",", &save)) {
            if (strip_user && (strcmp(tk, "user") == 0 || strcmp(tk, "users") == 0)) continue;
            if (fix_mode && strncmp(tk, "mode=0", 6) == 0 && strlen(tk) == 9) {
                /* bash sed：mode=0([0-7])7([0-7]) → mode=1\17\2（加粘滞位） */
                char *nt = str_fmt("mode=1%c7%c", tk[6], tk[8]);
                sv_push(&toks, nt);
                continue;
            }
            sv_push_dup(&toks, tk);
        }
        free(copy);
        for (size_t k = 0; k < add.n; k++) sv_push_dup(&toks, add.v[k]);
        struct sbuf ob;
        sb_init(&ob);
        for (size_t k = 0; k < toks.n; k++) {
            if (k) sb_add(&ob, ",");
            sb_add(&ob, toks.v[k]);
        }
        /* 保留原行的 dump/pass 字段及第 7+ 字段与行尾注释（B-P2-9） */
        char f5[16] = "0", f6[16] = "0";
        line_token(L->raw, 4, f5, sizeof(f5));
        line_token(L->raw, 5, f6, sizeof(f6));
        sb_addf(&sb, "%s %s %s %s %s %s", L->dev, L->point, L->type,
                ob.buf ? ob.buf : "", f5, f6);
        {
            /* 跳过前 6 个 token，余下原文（含注释）原样保留 */
            const char *rp2 = L->raw;
            for (int tk = 0; tk < 6 && *rp2; tk++) {
                while (*rp2 == ' ' || *rp2 == '\t') rp2++;
                while (*rp2 && *rp2 != ' ' && *rp2 != '\t') rp2++;
            }
            while (*rp2 == ' ' || *rp2 == '\t') rp2++;
            if (*rp2) sb_addf(&sb, " %s", rp2);
        }
        sb_add(&sb, "\n");
        sb_free(&ob);
        sv_free(&toks);
        sv_free(&add);
        changed = 1;
    }
    if (!fstab_find(arr, n, "/dev/shm") && list_has(hard, nh, "/dev/shm")) {
        sb_add(&sb, "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n");
        changed = 1;
    }
    if (changed) {
        txn_queue_fs_write(t, RP("/etc/fstab"), sb.buf ? sb.buf : "");
        queued = 1;
    }
    sb_free(&sb);
    /* 目录权限 */
    for (int i = 0; i < nh; i++) {
        char *rp = rp_alloc(hard[i]);
        struct stat st;
        if (lstat(rp, &st) == 0 && S_ISDIR(st.st_mode)) {
            unsigned mode = (unsigned)(st.st_mode & 07777);
            int core3 = strcmp(hard[i], "/tmp") == 0 || strcmp(hard[i], "/var/tmp") == 0 ||
                        strcmp(hard[i], "/dev/shm") == 0;
            if (core3 && mode != 01777 && mode != 0755) {
                q_step3(t, "chmod", "1777", rp, ONFAIL_ABORT, 1);
                queued = 1;
            } else if (!core3 && (mode & 0002)) {
                q_step3(t, "chmod", "o-w", rp, ONFAIL_ABORT, 1);
                queued = 1;
            }
        }
        free(rp);
    }
    /* 运行时重挂载（沙箱内跳过：/proc/mounts 与挂载点均为宿主机） */
    if (!in_sandbox() && changed) {
        for (int i = 0; i < nh; i++) {
            /* /tmp 等 noexec 立即 remount 可能破正在运行的安装器：只落盘，
             * 重启生效；其余挂载点 remount。 */
            if (strcmp(hard[i], "/tmp") == 0 || strcmp(hard[i], "/var/tmp") == 0 ||
                strcmp(hard[i], "/dev/shm") == 0) continue;
            if (fstab_find(arr, n, hard[i]))
                q_step4(t, "mount", "-o", "remount", hard[i], ONFAIL_CONTINUE, 0);
        }
    }
    fstab_free(arr, n);
    free(content);
    cfg_free_list(hard, nh); cfg_free_list(nodev, nn);
    return queued ? 0 : 2;
}

/* ================= v1-18. grub 内核启动参数 ================= */
static const char *const DEF_KERNEL_CMDLINE[] = {
    "audit=1", "slab_nomerge", "init_on_alloc=1", "init_on_free=1",
    "page_poison=1", "vsyscall=none", NULL
};
static const char *const DEF_KERNEL_CMDLINE_DANGER[] = {
    "apparmor=0", "audit=0", "noaudit", "pti=off", "nosmep", "nokaslr", NULL
};

static int scan_grub(struct findings *out)
{
    char *content = NULL;
    if (read_file("/etc/default/grub", &content) != 0) {
        findings_add(out, F_PASS, "无 /etc/default/grub（非 GRUB 引导或无配置文件），跳过");
        return 0;
    }
    const char *var = "GRUB_CMDLINE_LINUX_DEFAULT";
    char *v = kv_find2(content, var, 0);
    if (!v) { var = "GRUB_CMDLINE_LINUX"; v = kv_find2(content, var, 0); }
    if (!v) {
        findings_add(out, F_PASS, "grub 未设置内核启动参数变量，跳过");
        free(content);
        return 0;
    }
    /* 去引号 */
    char *val = xstrdup(v);
    free(v);
    free(content);
    size_t vl = strlen(val);
    if (vl >= 2 && ((val[0] == '"' && val[vl - 1] == '"') ||
                    (val[0] == '\'' && val[vl - 1] == '\''))) {
        val[vl - 1] = '\0';
        memmove(val, val + 1, vl - 1);
    }
    int nd = 0, nr = 0;
    char **danger = load_list_or("linux.system", "kernel_cmdline_danger",
                                 DEF_KERNEL_CMDLINE_DANGER, &nd);
    char **req = load_list_or("linux.system", "kernel_cmdline", DEF_KERNEL_CMDLINE, &nr);
    struct strvec toks = {0};
    {
        char *copy = xstrdup(val);
        char *save = NULL;
        for (char *tk = strtok_r(copy, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save))
            sv_push_dup(&toks, tk);
        free(copy);
    }
    struct strvec hit = {0}, miss = {0};
    for (size_t i = 0; i < toks.n; i++)
        if (list_has(danger, nd, toks.v[i])) sv_push_dup(&hit, toks.v[i]);
    for (int i = 0; i < nr; i++)
        if (!list_has(toks.v, (int)toks.n, req[i])) sv_push_dup(&miss, req[i]);
    if (hit.n) {
        char *j = cap_join(hit.v, (int)hit.n, 8);
        findings_add(out, F_FAIL, "GRUB 启动参数含危险项（关闭安全机制）：%s", j);
        free(j);
    }
    if (miss.n) {
        char *j = cap_join(miss.v, (int)miss.n, 8);
        findings_add(out, F_FAIL, "GRUB 启动参数缺少加固项：%s", j);
        free(j);
    }
    if (!hit.n && !miss.n)
        findings_add(out, F_PASS, "GRUB 启动参数合规（%s）", val);
    sv_free(&hit); sv_free(&miss); sv_free(&toks);
    /* 运行时参数（宿主机 /proc/cmdline） */
    char *pc = NULL;
    if (eng_read("/proc/cmdline", &pc, NULL) == 0) {
        struct strvec rt = {0};
        char *save = NULL;
        for (char *tk = strtok_r(pc, " \t\n", &save); tk; tk = strtok_r(NULL, " \t\n", &save))
            if (list_has(danger, nd, tk)) sv_push_dup(&rt, tk);
        if (rt.n) {
            char *j = cap_join(rt.v, (int)rt.n, 8);
            findings_add(out, F_WARN, "当前运行内核参数含危险项（改 grub 后需重启生效）：%s", j);
            free(j);
        }
        sv_free(&rt);
        free(pc);
    }
    cfg_free_list(danger, nd);
    cfg_free_list(req, nr);
    free(val);
    return 0;
}

static int fix_grub(struct txn *t)
{
    if (!cfg_get_bool("linux.system", "enable_fix_grub", 1)) return 2;
    char *content = NULL;
    if (read_file("/etc/default/grub", &content) != 0) return 2;
    const char *var = "GRUB_CMDLINE_LINUX_DEFAULT";
    char *v = kv_find2(content, var, 0);
    if (!v) { var = "GRUB_CMDLINE_LINUX"; v = kv_find2(content, var, 0); }
    free(content);
    if (!v) return 2;
    char *val = xstrdup(v);
    free(v);
    size_t vl = strlen(val);
    if (vl >= 2 && ((val[0] == '"' && val[vl - 1] == '"') ||
                    (val[0] == '\'' && val[vl - 1] == '\''))) {
        val[vl - 1] = '\0';
        memmove(val, val + 1, vl - 1);
    }
    int nd = 0, nr = 0;
    char **danger = load_list_or("linux.system", "kernel_cmdline_danger",
                                 DEF_KERNEL_CMDLINE_DANGER, &nd);
    char **req = load_list_or("linux.system", "kernel_cmdline", DEF_KERNEL_CMDLINE, &nr);
    struct strvec toks = {0};
    {
        char *copy = xstrdup(val);
        char *save = NULL;
        for (char *tk = strtok_r(copy, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save))
            if (!list_has(danger, nd, tk)) sv_push_dup(&toks, tk);
        free(copy);
    }
    if (cfg_get_bool("linux.system", "enable_grub_add_params", 0))
        for (int i = 0; i < nr; i++)
            if (!list_has(toks.v, (int)toks.n, req[i])) sv_push_dup(&toks, req[i]);
    struct sbuf sb;
    sb_init(&sb);
    for (size_t i = 0; i < toks.n; i++) {
        if (i) sb_add(&sb, " ");
        sb_add(&sb, toks.v[i]);
    }
    int changed = strcmp(sb.buf ? sb.buf : "", val) != 0;
    if (changed) {
        char *line = str_fmt("%s=\"%s\"", var, sb.buf ? sb.buf : "");
        txn_queue_fs_set(t, RP("/etc/default/grub"), var, line);
        free(line);
        const char **ug = xmalloc(2 * sizeof(char *));
        ug[0] = "update-grub"; ug[1] = NULL;
        q_step(t, ug, ONFAIL_CONTINUE, 0); /* bash：update-grub || true */
        free((void *)ug); /* 元素是字面量，只释放数组本体 */
    }
    sb_free(&sb);
    sv_free(&toks);
    cfg_free_list(danger, nd);
    cfg_free_list(req, nr);
    free(val);
    return changed ? 0 : 2;
}

/* ================= v1-21. pkg_tamper 系统二进制完整性（仅扫描） ================= */
static int scan_pkg_tamper(struct findings *out)
{
    if (!cfg_get_bool("linux.system", "enable_dpkg_verify", 0)) {
        findings_add(out, F_PASS, "未开启 dpkg 校验（enable_dpkg_verify=false），跳过");
        return 0;
    }
    char *vout = NULL;
    const char *av[] = {"dpkg", "--verify", NULL};
    int rc = run_cap(av, &vout);
    if (rc < 0 || !vout) {
        findings_add(out, F_PASS, "无 dpkg（或不可用），跳过二进制完整性校验");
        free(vout);
        return 0;
    }
    int n = 0;
    char **lines = split_lines(vout, &n);
    struct strvec hits = {0};
    for (int i = 0; i < n && (int)hits.n < 20; i++) {
        char flags[32], path[PATH_MAX], extra[8];
        if (line_token(lines[i], 0, flags, sizeof(flags)) != 0) continue;
        if (line_token(lines[i], 1, path, sizeof(path)) != 0) continue;
        if (line_token(lines[i], 2, extra, sizeof(extra)) == 0) continue; /* bash awk NF==2 */
        if (!(strlen(flags) >= 3 && flags[2] == '5')) continue;
        if (!ere_match("^/(usr/)?(s?bin|lib|lib64|libexec)/", path, 0)) continue;
        sv_push_dup(&hits, path);
    }
    if (hits.n) {
        char *j = cap_join(hits.v, (int)hits.n, 8);
        findings_add(out, F_WARN, "关键路径二进制校验和与包记录不符（可能被替换）：%s", j);
        free(j);
    } else {
        findings_add(out, F_PASS, "dpkg --verify 关键路径无校验和不符");
    }
    sv_free(&hits);
    free_lines(lines, n);
    free(vout);
    return 0;
}

static int fix_pkg_tamper(struct txn *t)
{
    (void)t;
    return 2; /* bash 无 fix：校验和不符需人工/重装处置 */
}

/* ---------- 服务状态（本 TU 版）：沙箱下查 wants 链接，其余走 eng_service ---------- */
static int svc_enabled_v1(const char *unit)
{
    if (in_sandbox()) {
        char *w = str_fmt("/etc/systemd/system/multi-user.target.wants/%s.service", unit);
        int ex = link_exists(w);
        free(w);
        if (ex) return 1;
        w = str_fmt("/etc/systemd/system/timers.target.wants/%s.service", unit);
        ex = file_exists(w);
        free(w);
        return ex ? 1 : 0;
    }
    int rc = eng_service(ENGSVC_IS_ENABLED, unit, NULL);
    if (rc == 0) return 1;
    if (rc == 1) return 0;
    return -1;
}

static int svc_active_v1(const char *unit)
{
    int rc = eng_service(ENGSVC_IS_ACTIVE, unit, NULL);
    if (rc == 0) return 1;
    if (rc == 1) return 0;
    return -1;
}

/* ================= v1-23. system_hardening 系统加固面 ================= */
static const char *DEF_STATOVERRIDE_RE =
    "/usr/bin/plocate|/usr/bin/crontab|/etc/ssl/private|/usr/lib/dbus-1.0/dbus-daemon-launch-helper|/var/lib/php/sessions|/etc/redis";

struct hardening_state {
    struct strvec diversions;   /* 被 divert 的原路径 */
    struct strvec statover;     /* 非白名单 statoverride 路径 */
    struct strvec dpkgcfg;      /* 含 path-exclude 的 dpkg 配置文件（orig 路径） */
    struct strvec badcrts;      /* 非包提供的本地 CA 证书（orig 路径） */
    struct strvec hookfiles;    /* 含 APT Invoke 钩子的文件（orig 路径） */
    struct strvec logrot;       /* 含过宽 create 模式的 logrotate 文件（orig 路径） */
    int timers_missing;
};

static void hardening_collect(struct hardening_state *st)
{
    memset(st, 0, sizeof(*st));
    /* dpkg-divert */
    char *out = NULL;
    const char *dav[] = {"dpkg-divert", "--list", NULL};
    if (run_cap(dav, &out) == 0 && out) {
        int n = 0;
        char **lines = split_lines(out, &n);
        for (int i = 0; i < n && (int)st->diversions.n < 10; i++) {
            const char *pre = "local diversion of ";
            const char *p = strstr(lines[i], pre);
            if (!p) continue;
            p += strlen(pre);
            const char *to = strstr(p, " to ");
            if (!to) continue;
            sv_push(&st->diversions, xstrndup(p, (size_t)(to - p)));
        }
        free_lines(lines, n);
    }
    free(out);
    /* dpkg-statoverride */
    const char *re = cfg_get("linux.system", "statoverride_whitelist_re");
    if (!re || !*re) re = DEF_STATOVERRIDE_RE;
    out = NULL;
    const char *sav[] = {"dpkg-statoverride", "--list", NULL};
    if (run_cap(sav, &out) == 0 && out) {
        int n = 0;
        char **lines = split_lines(out, &n);
        for (int i = 0; i < n && (int)st->statover.n < 5; i++) {
            char path[PATH_MAX];
            /* 格式：owner group mode path（path 为最后一列） */
            const char *sp = strrchr(lines[i], ' ');
            if (!sp) continue;
            snprintf(path, sizeof(path), "%s", sp + 1);
            if (!ere_match(re, path, 0)) sv_push_dup(&st->statover, path);
        }
        free_lines(lines, n);
    }
    free(out);
    /* dpkg path-exclude */
    struct strvec cfgfiles = {0};
    if (file_exists("/etc/dpkg/dpkg.cfg")) sv_push_dup(&cfgfiles, "/etc/dpkg/dpkg.cfg");
    struct strvec dd = {0};
    collect_dir_files("/etc/dpkg/dpkg.cfg.d", NULL, &dd, 64);
    for (size_t i = 0; i < dd.n; i++) sv_push(&cfgfiles, dd.v[i]);
    free(dd.v);
    for (size_t i = 0; i < cfgfiles.n; i++) {
        char *c = NULL;
        if (read_file(cfgfiles.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        int has = 0;
        for (int j = 0; j < n; j++)
            if (line_is_data(lines[j]) && strstr(lines[j], "path-exclude")) has = 1;
        free_lines(lines, n);
        free(c);
        if (has) sv_push_dup(&st->dpkgcfg, cfgfiles.v[i]);
    }
    sv_free(&cfgfiles);
    /* 本地 CA 证书归属（dpkg -S；无 dpkg 时跳过该子项，与 bash maybe_not_owned 一致） */
    {
        const char *tav[] = {"dpkg-query", "-W", "-f=${Status}", "dpkg", NULL};
        char *tout = NULL;
        int have_dpkg = run_cap(tav, &tout) >= 0;
        free(tout);
        if (have_dpkg) {
            struct strvec crts = {0};
            collect_dir_files("/usr/local/share/ca-certificates", ".crt", &crts, 128);
            for (size_t i = 0; i < crts.n; i++) {
                const char *qav[] = {"dpkg", "-S", crts.v[i], NULL};
                char *qout = NULL;
                int rc = run_cap(qav, &qout);
                free(qout);
                if (rc != 0) sv_push_dup(&st->badcrts, crts.v[i]);
            }
            sv_free(&crts);
        }
    }
    /* APT 钩子 */
    struct strvec aptfiles = {0};
    if (file_exists("/etc/apt/apt.conf")) sv_push_dup(&aptfiles, "/etc/apt/apt.conf");
    struct strvec ad = {0};
    collect_dir_files("/etc/apt/apt.conf.d", NULL, &ad, 128);
    for (size_t i = 0; i < ad.n; i++) {
        if (strstr(ad.v[i], "docker")) { free(ad.v[i]); continue; }
        sv_push(&aptfiles, ad.v[i]);
    }
    free(ad.v);
    for (size_t i = 0; i < aptfiles.n; i++) {
        char *c = NULL;
        if (read_file(aptfiles.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        int has = 0;
        for (int j = 0; j < n; j++)
            if (line_is_data(lines[j]) && ere_match("APT::.*(Pre|Post)-Invoke", lines[j], 0)) has = 1;
        free_lines(lines, n);
        free(c);
        if (has) sv_push_dup(&st->hookfiles, aptfiles.v[i]);
    }
    sv_free(&aptfiles);
    /* logrotate 过宽 create */
    struct strvec lr = {0};
    collect_dir_files("/etc/logrotate.d", NULL, &lr, 128);
    for (size_t i = 0; i < lr.n; i++) {
        char *c = NULL;
        if (read_file(lr.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        int has = 0;
        for (int j = 0; j < n; j++)
            if (ere_match("create[[:space:]]+0?6[67][67]", lines[j], 0)) has = 1;
        free_lines(lines, n);
        free(c);
        if (has) sv_push_dup(&st->logrot, lr.v[i]);
    }
    sv_free(&lr);
    /* apt-daily timers */
    if (eng_probe()->svc == SVC_SYSTEMD) {
        if (svc_enabled_v1("apt-daily") != 1) st->timers_missing++;
        if (svc_enabled_v1("apt-daily-upgrade") != 1) st->timers_missing++;
    }
}

static void hardening_free(struct hardening_state *st)
{
    sv_free(&st->diversions); sv_free(&st->statover); sv_free(&st->dpkgcfg);
    sv_free(&st->badcrts); sv_free(&st->hookfiles); sv_free(&st->logrot);
}

static int scan_system_hardening(struct findings *out)
{
    /* systemd 全局环境注入 */
    char *c = NULL;
    if (read_file("/etc/systemd/system.conf", &c) == 0) {
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++)
            if (line_is_data(lines[i]) && strstr(lines[i], "DefaultEnvironment="))
                findings_add(out, F_FAIL, "systemd system.conf 含 DefaultEnvironment（全局环境注入面）");
        free_lines(lines, n);
        free(c);
    }
    struct hardening_state st;
    hardening_collect(&st);
    if (st.diversions.n) {
        char *j = cap_join(st.diversions.v, (int)st.diversions.n, 5);
        findings_add(out, F_FAIL, "存在本地 dpkg diversion（可劫持系统文件）：%s", j);
        free(j);
    }
    if (st.statover.n) {
        char *j = cap_join(st.statover.v, (int)st.statover.n, 5);
        findings_add(out, F_WARN, "存在非白名单 dpkg-statoverride（权限覆盖）：%s", j);
        free(j);
    }
    for (size_t i = 0; i < st.dpkgcfg.n; i++) {
        char *cc = NULL;
        int danger = 0;
        if (read_file(st.dpkgcfg.v[i], &cc) == 0) {
            int n = 0;
            char **lines = split_lines(cc, &n);
            for (int j = 0; j < n; j++)
                if (line_is_data(lines[j]) && strstr(lines[j], "path-exclude") &&
                    ere_match("(bin|sbin|lib)/", lines[j], 0)) danger = 1;
            free_lines(lines, n);
            free(cc);
        }
        if (danger)
            findings_add(out, F_FAIL, "%s 的 path-exclude 覆盖 bin/sbin/lib（可隐藏植入文件）", st.dpkgcfg.v[i]);
        else
            findings_add(out, F_WARN, "%s 含 path-exclude（dpkg 不安装被排除路径）", st.dpkgcfg.v[i]);
    }
    /* limits core */
    if (read_file("/etc/security/limits.conf", &c) == 0) {
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i])) continue;
            char t2[64], t3[64];
            if (line_token(lines[i], 2, t2, sizeof(t2)) == 0 && strcmp(t2, "core") == 0 &&
                line_token(lines[i], 3, t3, sizeof(t3)) == 0 &&
                (strcmp(t3, "unlimited") == 0 || strcmp(t3, "-1") == 0))
                findings_add(out, F_FAIL, "limits.conf 允许无限 core dump（%s）", lines[i]);
        }
        free_lines(lines, n);
        free(c);
    }
    if (st.logrot.n) {
        char *j = cap_join(st.logrot.v, (int)st.logrot.n, 5);
        findings_add(out, F_FAIL, "logrotate 配置含过宽 create 模式（066x）：%s", j);
        free(j);
    }
    if (st.badcrts.n) {
        char *j = cap_join(st.badcrts.v, (int)st.badcrts.n, 5);
        findings_add(out, F_FAIL, "本地 CA 证书不属于任何软件包（可 MITM 全站 TLS）：%s", j);
        free(j);
    }
    if (st.hookfiles.n) {
        char *j = cap_join(st.hookfiles.v, (int)st.hookfiles.n, 5);
        findings_add(out, F_FAIL, "APT 配置含 Pre/Post-Invoke 钩子（装包时任意命令执行）：%s", j);
        free(j);
    }
    if (st.timers_missing)
        findings_add(out, F_WARN, "apt-daily/apt-daily-upgrade 定时器未全部启用（自动更新链断裂）");
    /* securetty */
    if (read_file("/etc/securetty", &c) == 0) {
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            const char *p = lines[i];
            while (*p == ' ' || *p == '\t') p++;
            if (strncmp(p, "pts/", 4) == 0)
                findings_add(out, F_FAIL, "/etc/securetty 含 pts 条目（允许 root 从伪终端登录）");
        }
        free_lines(lines, n);
        free(c);
    }
    /* coredump */
    if (file_exists("/etc/systemd/coredump.conf")) {
        char *cc = NULL;
        if (read_file("/etc/systemd/coredump.conf", &cc) == 0) {
            char *storage = kv_find2(cc, "Storage", 1);
            char *pmax = kv_find2(cc, "ProcessSizeMax", 1);
            if (!storage || strcmp(storage, "none") != 0 ||
                (pmax && strcmp(pmax, "0") != 0))
                findings_add(out, F_FAIL, "coredump.conf 未禁用转储落盘（Storage=%s）",
                             storage ? storage : "默认");
            free(storage); free(pmax);
            free(cc);
        }
    }
    /* apache status/info */
    static const char *const apf[] = {
        "/etc/apache2/mods-enabled/status.conf", "/etc/apache2/mods-enabled/info.conf", NULL
    };
    for (int i = 0; apf[i]; i++) {
        char *cc = NULL;
        if (read_file(apf[i], &cc) != 0) continue;
        int n = 0;
        char **lines = split_lines(cc, &n);
        for (int j = 0; j < n; j++)
            if (line_is_data(lines[j]) && strstr(lines[j], "Require all granted"))
                findings_add(out, F_FAIL, "%s 对状态页放行所有来源（Require all granted）", apf[i]);
        free_lines(lines, n);
        free(cc);
    }
    hardening_free(&st);
    return 0;
}

static int fix_system_hardening(struct txn *t)
{
    int queued = 0;
    if (file_exists("/etc/systemd/system.conf")) {
        txn_queue_fs_comment(t, RP("/etc/systemd/system.conf"),
                             "^[[:space:]]*DefaultEnvironment=");
        queued = 1;
    }
    struct hardening_state st;
    hardening_collect(&st);
    if (destructive()) {
        for (size_t i = 0; i < st.diversions.n; i++) {
            if (!safe_ident(st.diversions.v[i]) && st.diversions.v[i][0] != '/') continue;
            q_step3(t, "rm", "-f", st.diversions.v[i], ONFAIL_CONTINUE, 0);
            q_step4(t, "dpkg-divert", "--remove", "--rename", st.diversions.v[i],
                    ONFAIL_ABORT, 1);
            queued = 1;
        }
        for (size_t i = 0; i < st.statover.n; i++) {
            q_step3(t, "dpkg-statoverride", "--remove", st.statover.v[i], ONFAIL_ABORT, 1);
            q_step3(t, "chmod", "0755", st.statover.v[i], ONFAIL_CONTINUE, 0);
            queued = 1;
        }
    }
    for (size_t i = 0; i < st.dpkgcfg.n; i++) {
        char *rp = rp_alloc(st.dpkgcfg.v[i]);
        txn_queue_fs_comment(t, rp, "path-exclude");
        free(rp);
        queued = 1;
    }
    /* limits core */
    {
        char *c = NULL;
        if (read_file("/etc/security/limits.conf", &c) == 0) {
            int n = 0;
            char **lines = split_lines(c, &n);
            int bad = 0;
            for (int i = 0; i < n; i++) {
                if (!line_is_data(lines[i])) continue;
                char t2[64], t3[64];
                if (line_token(lines[i], 2, t2, sizeof(t2)) == 0 && strcmp(t2, "core") == 0 &&
                    line_token(lines[i], 3, t3, sizeof(t3)) == 0 &&
                    (strcmp(t3, "unlimited") == 0 || strcmp(t3, "-1") == 0)) bad = 1;
            }
            free_lines(lines, n);
            free(c);
            if (bad) {
                txn_queue_fs_comment(t, RP("/etc/security/limits.conf"), "core.*(unlimited|-1)");
                txn_queue_fs_append(t, RP("/etc/security/limits.conf"), "* hard core 0");
                queued = 1;
            }
        }
    }
    /* logrotate create 模式收紧到 0640 */
    for (size_t i = 0; i < st.logrot.n; i++) {
        char *c = NULL;
        if (read_file(st.logrot.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int j = 0; j < n; j++) {
            if (!ere_match("create[[:space:]]+0?6[67][67]", lines[j], 0)) continue;
            char mode[32], o1[64] = "", o2[64] = "";
            if (line_token(lines[j], 1, mode, sizeof(mode)) != 0) continue;
            line_token(lines[j], 2, o1, sizeof(o1));
            line_token(lines[j], 3, o2, sizeof(o2));
            char *nl = str_fmt("create 0640 %s %s", o1, o2);
            /* 尾部多余空格裁掉 */
            size_t L = strlen(nl);
            while (L > 0 && nl[L - 1] == ' ') nl[--L] = '\0';
            char *rp = rp_alloc(st.logrot.v[i]);
            txn_queue_fs_set(t, rp, "create", nl);
            free(rp);
            free(nl);
            queued = 1;
        }
        free_lines(lines, n);
        free(c);
    }
    if (quarantine_ok()) {
        int any = 0;
        for (size_t i = 0; i < st.badcrts.n; i++) {
            char *rp = rp_alloc(st.badcrts.v[i]);
            txn_queue_quarantine(t, rp);
            free(rp);
            any = 1;
        }
        if (any) {
            q_step2(t, "update-ca-certificates", "--fresh", ONFAIL_CONTINUE, 0);
            queued = 1;
        }
    }
    for (size_t i = 0; i < st.hookfiles.n; i++) {
        char *rp = rp_alloc(st.hookfiles.v[i]);
        txn_queue_fs_comment(t, rp, "APT::.*(Pre|Post)-Invoke");
        free(rp);
        queued = 1;
    }
    if (!in_sandbox() && st.timers_missing) {
        static const char *const timers[] = {"apt-daily", "apt-daily-upgrade", NULL};
        for (int i = 0; timers[i]; i++) {
            if (svc_enabled_v1(timers[i]) == 1) continue;
            q_step3(t, "systemctl", "unmask", timers[i], ONFAIL_CONTINUE, 0);
            q_step3(t, "systemctl", "enable", timers[i], ONFAIL_CONTINUE, 0);
        }
        queued = 1;
    }
    if (file_exists("/etc/securetty")) {
        txn_queue_fs_comment(t, RP("/etc/securetty"), "^[[:space:]]*pts/");
        queued = 1;
    }
    if (file_exists("/etc/systemd/coredump.conf")) {
        txn_queue_fs_set(t, RP("/etc/systemd/coredump.conf"), "Storage", "Storage=none");
        txn_queue_fs_set(t, RP("/etc/systemd/coredump.conf"), "ProcessSizeMax", "ProcessSizeMax=0");
        queued = 1;
    }
    static const char *const apf[] = {
        "/etc/apache2/mods-enabled/status.conf", "/etc/apache2/mods-enabled/info.conf", NULL
    };
    for (int i = 0; apf[i]; i++) {
        char *c = NULL;
        if (read_file(apf[i], &c) != 0) continue;
        if (!strstr(c, "Require all granted")) { free(c); continue; }
        struct sbuf sb;
        sb_init(&sb);
        const char *p = c;
        const char *needle = "Require all granted";
        size_t nl2 = strlen(needle);
        const char *hitp;
        while ((hitp = strstr(p, needle)) != NULL) {
            sb_addn(&sb, p, (size_t)(hitp - p));
            sb_add(&sb, "Require local");
            p = hitp + nl2;
        }
        sb_add(&sb, p);
        char *rp = rp_alloc(apf[i]);
        txn_queue_fs_write(t, rp, sb.buf ? sb.buf : "");
        free(rp);
        sb_free(&sb);
        free(c);
        queued = 1;
    }
    hardening_free(&st);
    return queued ? 0 : 2;
}

/* ================= v1-25. log_health 日志健康 ================= */
static int rsyslog_fwd_file(const char *path)
{
    char *c = NULL;
    if (read_file(path, &c) != 0) return 0;
    int n = 0;
    char **lines = split_lines(c, &n);
    int has = 0;
    for (int i = 0; i < n; i++)
        if (ere_match("^[^#]*@@?[0-9A-Za-z.]+:[0-9]+", lines[i], 0)) has = 1;
    free_lines(lines, n);
    free(c);
    return has;
}

static void rsyslog_files(struct strvec *files)
{
    if (file_exists("/etc/rsyslog.conf")) sv_push_dup(files, "/etc/rsyslog.conf");
    struct strvec d = {0};
    collect_dir_files("/etc/rsyslog.d", ".conf", &d, 64);
    for (size_t i = 0; i < d.n; i++) sv_push(files, d.v[i]);
    free(d.v);
}

static int scan_log_health(struct findings *out)
{
    /* 超大文件（>99MiB，bash find -size +99M） */
    static const char *const roots[] = {"/var", "/home", "/root", "/tmp", NULL};
    struct strvec huge = {0};
    for (int i = 0; roots[i]; i++) {
        struct v1_hits hits = {0};
        v1_walk(roots[i], 0, NULL, 0, &hits, 20000);
        for (int j = 0; j < hits.n; j++)
            if (!hits.v[j].is_dir && !hits.v[j].is_link &&
                hits.v[j].size > 99LL * 1024 * 1024)
                sv_push_dup(&huge, hits.v[j].orig);
        v1_hits_free(&hits);
    }
    if (huge.n) {
        for (size_t i = 0; i < huge.n && i < 3; i++)
            findings_add(out, F_FAIL, "超大文件（>99MiB，可能为日志爆量/藏匿数据）：%s", huge.v[i]);
        if (huge.n > 3)
            findings_add(out, F_FAIL, "超大文件共 %d 个（仅列前 3）", (int)huge.n);
    }
    sv_free(&huge);
    /* journald */
    char *c = NULL;
    if (read_file("/etc/systemd/journald.conf", &c) == 0) {
        char *v = kv_find2(c, "Storage", 1);
        if (v && (strcmp(v, "volatile") == 0 || strcmp(v, "none") == 0))
            findings_add(out, F_FAIL, "journald Storage=%s（日志不落盘，重启即失）", v);
        free(v);
        free(c);
    }
    /* rsyslog 转发与 FileCreateMode */
    struct strvec files = {0};
    rsyslog_files(&files);
    char *fcm = NULL;
    for (size_t i = 0; i < files.n; i++) {
        if (rsyslog_fwd_file(files.v[i]))
            findings_add(out, F_FAIL, "%s 含远程转发规则（日志外传）", files.v[i]);
        char *cc = NULL;
        if (!fcm && read_file(files.v[i], &cc) == 0) {
            fcm = kv_find2(cc, "$FileCreateMode", 0);
            free(cc);
        }
    }
    if (fcm) {
        if (strcmp(fcm, "0640") != 0)
            findings_add(out, F_FAIL, "rsyslog $FileCreateMode=%s（应为 0640）", fcm);
        free(fcm);
    } else if (files.n) {
        findings_add(out, F_WARN, "rsyslog 未显式设置 $FileCreateMode（默认可能过宽）");
    }
    sv_free(&files);
    /* aliases root 外发 */
    if (read_file("/etc/aliases", &c) == 0) {
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++)
            if (ere_match("^[[:space:]]*root:.*@", lines[i], 1))
                findings_add(out, F_FAIL, "/etc/aliases 将 root 邮件转发到外部地址");
        free_lines(lines, n);
        free(c);
    }
    return 0;
}

static int fix_log_health(struct txn *t)
{
    int queued = 0;
    if (file_exists("/etc/systemd/journald.conf")) {
        txn_queue_fs_set(t, RP("/etc/systemd/journald.conf"), "Storage", "Storage=persistent");
        queued = 1;
    }
    struct strvec files = {0};
    rsyslog_files(&files);
    int fcm_seen = 0;
    for (size_t i = 0; i < files.n; i++) {
        if (rsyslog_fwd_file(files.v[i])) {
            char *rp = rp_alloc(files.v[i]);
            txn_queue_fs_comment(t, rp, "^[^#]*@@?[0-9A-Za-z.]+:[0-9]+");
            free(rp);
            queued = 1;
        }
        char *cc = NULL;
        if (read_file(files.v[i], &cc) == 0) {
            char *v = kv_find2(cc, "$FileCreateMode", 0);
            if (v) fcm_seen = 1;
            free(v);
            free(cc);
        }
    }
    sv_free(&files);
    if (file_exists("/etc/rsyslog.conf")) {
        txn_queue_fs_set(t, RP("/etc/rsyslog.conf"), "$FileCreateMode", "$FileCreateMode 0640");
        queued = 1;
        (void)fcm_seen;
    }
    if (file_exists("/etc/aliases")) {
        txn_queue_fs_comment(t, RP("/etc/aliases"), "^[[:space:]]*[Rr]oot:.*@");
        queued = 1;
    }
    if (!in_sandbox()) {
        q_step3(t, "systemctl", "restart", "systemd-journald", ONFAIL_CONTINUE, 0);
        q_step3(t, "systemctl", "restart", "rsyslog", ONFAIL_CONTINUE, 0);
        const char **na = xmalloc(2 * sizeof(char *));
        na[0] = "newaliases"; na[1] = NULL;
        q_step(t, na, ONFAIL_CONTINUE, 0);
    }
    return queued ? 0 : 2;
}

/* ================= v1-27. orphan_files 无主文件 ================= */
static const char *const DEF_ORPHAN_DIRS[] = {
    "/home", "/tmp", "/var/tmp", "/srv", "/opt", "/var/spool", NULL
};

static void orphan_collect(struct strvec *hits)
{
    const char *raw = cfg_get("linux.files", "orphan_scan_dirs");
    int nd = 0;
    char **dirs;
    if (raw && !*raw) return; /* 显式置空 = 禁用 */
    dirs = load_list_or("linux.files", "orphan_scan_dirs", DEF_ORPHAN_DIRS, &nd);
    struct pw_list pw = {0};
    struct gr_list gl = {0};
    if (pw_load(&pw) != 0 || gr_load(&gl) != 0) {
        cfg_free_list(dirs, nd);
        pw_free(&pw); gr_free(&gl);
        return;
    }
    for (int i = 0; i < nd && (int)hits->n < 50; i++) {
        struct v1_hits wh = {0};
        v1_walk(dirs[i], 0, NULL, 0, &wh, 20000);
        for (int j = 0; j < wh.n && (int)hits->n < 50; j++) {
            if (wh.v[j].is_dir) continue; /* 链接按 lstat 属主计入 */
            int uid_ok = 0, gid_ok = 0;
            for (int k = 0; k < pw.n; k++) if ((long)wh.v[j].uid == pw.v[k].uid) uid_ok = 1;
            for (int k = 0; k < gl.n; k++) if ((long)wh.v[j].gid == gl.v[k].gid) gid_ok = 1;
            if (!uid_ok || !gid_ok) sv_push_dup(hits, wh.v[j].orig);
        }
        v1_hits_free(&wh);
    }
    cfg_free_list(dirs, nd);
    pw_free(&pw); gr_free(&gl);
}

static int scan_orphan_files(struct findings *out)
{
    const char *raw = cfg_get("linux.files", "orphan_scan_dirs");
    if (raw && !*raw) {
        findings_add(out, F_PASS, "未配置扫描目录（orphan_scan_dirs 为空），跳过");
        return 0;
    }
    struct strvec hits = {0};
    orphan_collect(&hits);
    if (hits.n) {
        for (size_t i = 0; i < hits.n && i < 10; i++)
            findings_add(out, F_FAIL, "无主文件（属主用户/组已删除）：%s", hits.v[i]);
        if (hits.n > 10)
            findings_add(out, F_FAIL, "无主文件共 %d 个（仅列前 10）", (int)hits.n);
    } else {
        findings_add(out, F_PASS, "扫描目录内无无主文件");
    }
    sv_free(&hits);
    return 0;
}

static int fix_orphan_files(struct txn *t)
{
    if (!quarantine_ok()) return gate_skip_quarantine();
    struct strvec hits = {0};
    orphan_collect(&hits);
    int queued = 0;
    for (size_t i = 0; i < hits.n; i++) {
        char *rp = rp_alloc(hits.v[i]);
        txn_queue_quarantine(t, rp);
        free(rp);
        queued = 1;
    }
    sv_free(&hits);
    return queued ? 0 : 2;
}

/* ================= v1-30. listening_ports 监听端口（仅扫描） ================= */
static const char *DEF_LISTENER_PROCS =
    "nc nc\\.openbsd nc\\.traditional ncat netcat socat python3? perl ruby php[0-9.]* bash sh dash zsh node lua";

/* /proc 关联（M2-D）：pid 的属主用户名与 systemd 单元名。仅宿主 /proc
 * 有效；读不到一律 unknown，不报错。用户名经 /etc/passwd 按 uid 解析
 *（不用 getpwuid，保持与本文件其余部分的跨平台口径一致）。 */
static void listener_owner(long pid, char *user, size_t usz, char *unit, size_t nsz)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "/proc/%ld/status", pid);
    char *c = NULL;
    if (eng_read(path, &c, NULL) == 0 && c) {
        /* Uid: <real> <effective> ... */
        char *u = strstr(c, "Uid:");
        long uid = -1;
        if (u) uid = strtol(u + 4, NULL, 10);
        free(c);
        c = NULL;
        if (uid >= 0) {
            char *pw = NULL;
            if (eng_read("/etc/passwd", &pw, NULL) == 0 && pw) {
                int n = 0;
                char **lines = split_lines(pw, &n);
                for (int i = 0; i < n; i++) {
                    /* name:passwd:uid:gid:... */
                    char *c1 = strchr(lines[i], ':');
                    if (!c1) continue;
                    char *c2 = strchr(c1 + 1, ':');
                    if (!c2) continue;
                    if (strtol(c2 + 1, NULL, 10) == uid) {
                        snprintf(user, usz, "%.*s", (int)(c1 - lines[i]), lines[i]);
                        break;
                    }
                }
                free_lines(lines, n);
                free(pw);
            }
            if (strcmp(user, "unknown") == 0) snprintf(user, usz, "%ld", uid);
        }
    }
    snprintf(path, sizeof(path), "/proc/%ld/cgroup", pid);
    c = NULL;
    if (eng_read(path, &c, NULL) == 0 && c) {
        /* 行形如 0::/system.slice/sshd.service：取末个含 .service 的段 */
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n && strcmp(unit, "unknown") == 0; i++) {
            char *last_slash = strrchr(lines[i], '/');
            const char *seg = last_slash ? last_slash + 1 : lines[i];
            size_t sl = strlen(seg);
            if (sl > 8 && strcmp(seg + sl - 8, ".service") == 0)
                snprintf(unit, nsz, "%s", seg);
        }
        free_lines(lines, n);
        free(c);
    }
}

static int scan_listening_ports(struct findings *out)
{
    char *sout = NULL;
    int use_ss = 0;
    const char *fixture = ccs_audit_root_active() ? getenv("CCS_TEST_LISTENING_PORTS_FIXTURE") : NULL;
    if (fixture && *fixture && eng_read(fixture, &sout, NULL) == 0 && sout) {
        use_ss = 1;
    } else {
    const char *sav[] = {"ss", "-tulpnH", NULL};
    int rc = run_cap(sav, &sout);
    use_ss = (rc >= 0 && sout);
    if (!use_ss) {
        free(sout);
        sout = NULL;
        const char *nav[] = {"netstat", "-tulpn", NULL};
        rc = run_cap(nav, &sout);
        if (rc < 0 || !sout) {
            findings_add(out, F_UNSUPPORTED, "无 ss/netstat，无法判定监听端口");
            free(sout);
            return 0;
        }
    }
    }
    const char *pat = cfg_get("linux.network", "listener_suspicious_procs");
    if (!pat || !*pat) pat = DEF_LISTENER_PROCS;
    int npat = 0;
    char **frags = NULL;
    {
        char *copy = xstrdup(pat);
        struct strvec sv = {0};
        char *save = NULL;
        for (char *tk = strtok_r(copy, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save))
            sv_push_dup(&sv, tk);
        free(copy);
        frags = sv.v;
        npat = (int)sv.n;
    }
    int n = 0;
    char **lines = split_lines(sout, &n);
    struct strvec ports = {0}, listeners = {0};
    for (int i = 0; i < n; i++) {
        char local[128];
        int lk = use_ss ? 4 : 3;
        if (line_token(lines[i], lk, local, sizeof(local)) != 0) continue;
        const char *colon = strrchr(local, ':');
        if (!colon || !colon[1]) continue;
        const char *port = colon + 1;
        if (!list_has(ports.v, (int)ports.n, port)) sv_push_dup(&ports, port);
        /* 进程名与 PID：ss 的 users:(("name",pid=N,...)) 或 netstat 第 7 列 PID/name */
        struct strvec names = {0}, pids = {0};
        if (use_ss) {
            const char *p = lines[i];
            while ((p = strstr(p, "((\"")) != NULL) {
                p += 3;
                const char *q = strchr(p, '"');
                if (!q) break;
                sv_push(&names, xstrndup(p, (size_t)(q - p)));
                long pidv = -1;
                const char *s = q;
                while (*s && *s != ')' && strncmp(s, "pid=", 4) != 0) s++;
                if (strncmp(s, "pid=", 4) == 0) pidv = strtol(s + 4, NULL, 10);
                char pidbuf[32];
                snprintf(pidbuf, sizeof(pidbuf), "%ld", pidv);
                sv_push_dup(&pids, pidbuf);
                p = q;
            }
        } else {
            char col[256];
            if (line_token(lines[i], 6, col, sizeof(col)) == 0) {
                char *slash = strchr(col, '/');
                if (slash && slash[1] && slash[1] != '-') {
                    sv_push_dup(&names, slash + 1);
                    char pidbuf[32];
                    snprintf(pidbuf, sizeof(pidbuf), "%.*s", (int)(slash - col), col);
                    sv_push_dup(&pids, pidbuf);
                }
            }
        }
        /* 逐监听器记录（去重）："port\tproc\tpid"，无进程信息时 proc 为空、pid 为 -1 */
        if (names.n == 0) {
            char *rec = str_fmt("%s\t\t-1", port);
            if (!list_has(listeners.v, (int)listeners.n, rec)) sv_push(&listeners, rec);
            else free(rec);
        } else {
            for (size_t j = 0; j < names.n; j++) {
                char *rec = str_fmt("%s\t%s\t%s", port, names.v[j], pids.v[j]);
                if (!list_has(listeners.v, (int)listeners.n, rec)) sv_push(&listeners, rec);
                else free(rec);
            }
        }
        sv_free(&names);
        sv_free(&pids);
    }
    free_lines(lines, n);
    free(sout);
    int nexp = 0;
    char **expected = cfg_get_list("linux.network", "expected_listen_ports", &nexp);
    /* ---- 逐监听器分类（M2-D） ----
     * 场景必需：端口在 expected_listen_ports 内，或进程在 [scenario]
     * required_services 内 → F_PASS；
     * 高风险：进程命中可疑进程模式 → F_FAIL；
     * 未知：其余 → F_WARN。
     * 一个监听器只得一个定论：基线段不再对基线外端口另判 FAIL（此前
     * 同一监听器既得 WARN“未知”又得 FAIL“基线外”，判定矛盾，审查
     * P1）；可疑进程汇总行亦已并入逐项 FAIL，不再重复出。
     * 用户/单元关联只在无 fake root 时读宿主 /proc；fake root 下宿主
     * pid 无意义，一律 unknown。 */
    {
        int nr = 0;
        char **req = ccs_required_services_list(&nr);
        for (size_t i = 0; i < listeners.n; i++) {
            char *rec = listeners.v[i];
            char *tab1 = strchr(rec, '\t');
            char *tab2 = tab1 ? strchr(tab1 + 1, '\t') : NULL;
            if (!tab1 || !tab2) continue;
            char port[64], proc[128];
            size_t pl = (size_t)(tab1 - rec);
            if (pl >= sizeof(port)) pl = sizeof(port) - 1;
            memcpy(port, rec, pl);
            port[pl] = '\0';
            size_t ql = (size_t)(tab2 - (tab1 + 1));
            if (ql >= sizeof(proc)) ql = sizeof(proc) - 1;
            memcpy(proc, tab1 + 1, ql);
            proc[ql] = '\0';
            long pid = strtol(tab2 + 1, NULL, 10);
            int suspicious = 0;
            if (proc[0]) {
                for (int k = 0; k < npat && !suspicious; k++) {
                    char *anch = str_fmt("^(%s)$", frags[k]);
                    int m = ere_match(anch, proc, 0);
                    free(anch);
                    if (m) suspicious = 1;
                }
            }
            int required = 0;
            if (expected && list_has(expected, nexp, port)) required = 1;
            if (proc[0] && req && list_has(req, nr, proc)) required = 1;
            char user[64], unit[128];
            snprintf(user, sizeof(user), "unknown");
            snprintf(unit, sizeof(unit), "unknown");
            if (!ccs_audit_root_active() && pid > 0)
                listener_owner(pid, user, sizeof(user), unit, sizeof(unit));
            const char *proc_disp = proc[0] ? proc : "进程未知";
            if (suspicious)
                findings_add(out, F_FAIL, "监听 %s（%s，用户 %s，单元 %s）：高风险——可疑进程在监听（疑似反弹 shell）",
                             port, proc_disp, user, unit);
            else if (required)
                findings_add(out, F_PASS, "监听 %s（%s，用户 %s，单元 %s）：场景必需", port, proc_disp, user, unit);
            else
                findings_add(out, F_WARN, "监听 %s（%s，用户 %s，单元 %s）：未知——不在基线端口与必需服务内",
                             port, proc_disp, user, unit);
        }
        cfg_free_list(req, nr);
    }
    if (!expected || nexp == 0) {
        char *j = cap_join(ports.v, (int)ports.n, 20);
        findings_add(out, F_PASS, "当前监听端口：%s", j);
        free(j);
    } else {
        /* 基线段只判“缺失”（期望端口未监听，逐项分类覆盖不到）；基线外
         * 端口的定论已在逐项分类里（可疑→FAIL，未知→WARN），此处不再
         * 另判 FAIL；“一致” PASS 只在既无缺失也无基线外端口时出。 */
        struct strvec missing = {0};
        for (int i = 0; i < nexp; i++)
            if (!list_has(ports.v, (int)ports.n, expected[i])) sv_push_dup(&missing, expected[i]);
        if (missing.n) {
            char *j = cap_join(missing.v, (int)missing.n, 10);
            findings_add(out, F_FAIL, "基线端口未监听（业务服务可能未启动）：%s", j);
            free(j);
        }
        int has_extra = 0;
        for (size_t i = 0; i < ports.n; i++)
            if (!list_has(expected, nexp, ports.v[i])) { has_extra = 1; break; }
        if (!missing.n && !has_extra)
            findings_add(out, F_PASS, "监听端口与基线一致");
        sv_free(&missing);
    }
    cfg_free_list(expected, nexp);
    cfg_free_list(frags, npat);
    sv_free(&ports);
    sv_free(&listeners);
    return 0;
}

static int fix_listening_ports(struct txn *t)
{
    (void)t;
    /* M2-D：fix 仍返回 2、不直接 kill 进程；逐监听器分类只在 scan 报告，
     * 处置由人工按“场景必需/未知/高风险”确认后执行。 */
    return 2; /* bash 无 fix：监听面需人工确认业务后处置 */
}

/* ================= v1-31. prohibited_software 禁用软件 ================= */
static const char DEF_PROHIB_HACKING_RE[] =
    "^(john|john-data|hydra|hydra-gtk|aircrack-ng|ophcrack|hashcat|nikto|sqlmap|wireshark.*|tshark|ettercap.*|kismet|dsniff|metasploit-framework|armitage|nmap|zenmap|ncat|medusa|ncrack|crunch|fcrackzip|pdfcrack|reaver|wifite|bettercap|responder|yersinia|masscan|zmap|hping3|patator|brutespray|netcat-traditional|netcat|cryptcat|macchanger|proxychains4?|mitmproxy|sslstrip|thc-hydra|burpsuite|zaproxy|exploitdb|weevely|chntpw|samdump2|python3-impacket|impacket-scripts|doona|xprobe)$";
static const char DEF_PROHIB_GAMES_RE[] =
    "^(aisleriot|gnome-mines|gnome-sudoku|gnome-mahjongg|gnome-chess|gnome-robots|gnome-tetravex|gnome-nibbles|gnome-klotski|gnome-taquin|gnome-games|four-in-a-row|five-or-more|hitori|iagno|lightsoff|quadrapassel|swell-foop|tali|sgt-puzzles|minetest.*|supertux.*|supertuxkart|0ad|freeciv.*|wesnoth.*|openttd|frozen-bubble|pingus|neverball|neverputt|xonotic|armagetronad|teeworlds|hedgewars|scummvm|dosbox|openarena|nethack.*|bsdgames|steam|steam-installer|steam-launcher|lutris|playonlinux|kpat|ksudoku|kmines|gnuchess|xboard|warzone2100|retroarch)$";
static const char DEF_PROHIB_P2P_RE[] =
    "^(transmission.*|deluge.*|qbittorrent.*|ktorrent|amule.*|nicotine|gtk-gnutella|rtorrent|tixati|fragments|biglybt|utorrent|bittorrent|limewire|frostwire)$";
static const char DEF_PROHIB_REMOTE_RE[] =
    "^(teamviewer|anydesk|rustdesk|x11vnc|tightvncserver|tigervnc.*|vino|xrdp|realvnc-vnc-server|nomachine)$";
static const char *const DEF_PROHIB_LOOSE[] = {
    "nc", "ncat", "netcat", "nmap", "john", "hydra", "hashcat", "msfconsole",
    "msfvenom", "linpeas*", "pspy*", "chisel", "mimikatz*", "xmrig*",
    "*keylog*", "*backdoor*", "*rootkit*", "*reverse*shell*",
    /* P1-10（Mint Q22）：pyrdp 归档（/usr/games/pyrdp-master.zip） */
    "pyrdp*", "doona", "xprobe",
    /* A-P2-10：AK 定向散落物（/usr/share/zod/kneelB4zod.py、
     * /usr/bin/nc.traditional） */
    "kneel*", "*zod*", "nc.traditional", NULL
};

struct prohib_state { struct strvec pkgs, loose; int dpkg_rc; };

static void prohib_collect(struct prohib_state *st)
{
    memset(st, 0, sizeof(*st));
    static const struct { const char *key; const char *def; } res[] = {
        {"prohibited_hacking_re", DEF_PROHIB_HACKING_RE},
        {"prohibited_games_re", DEF_PROHIB_GAMES_RE},
        {"prohibited_p2p_re", DEF_PROHIB_P2P_RE},
        {"prohibited_remote_re", DEF_PROHIB_REMOTE_RE},
        {NULL, NULL}
    };
    char *out = NULL;
    const char *av[] = {"dpkg-query", "-W", "-f=${Package} ${Status}\n", NULL};
    st->dpkg_rc = run_cap(av, &out);
    if (st->dpkg_rc == 0 && out) {
        int n = 0;
        char **lines = split_lines(out, &n);
        for (int i = 0; i < n; i++) {
            char pkg[128], status[64];
            if (line_token(lines[i], 0, pkg, sizeof(pkg)) != 0) continue;
            /* Status 须为 "install ok installed" 精确形态：
             * half-installed 等以 installed 结尾但非已安装。 */
            if (!strstr(lines[i], " install ok installed")) continue;
            (void)status;
            for (int k = 0; res[k].key; k++) {
                const char *pat = cfg_get("linux.services", res[k].key);
                if (!pat || !*pat) pat = res[k].def;
                if (ere_match(pat, pkg, 0)) {
                    if (!list_has(st->pkgs.v, (int)st->pkgs.n, pkg))
                        sv_push_dup(&st->pkgs, pkg);
                    break;
                }
            }
        }
        free_lines(lines, n);
    }
    free(out);
    /* 业务保留豁免 */
    int nkeep = 0;
    char **keep = cfg_get_list("linux.services", "expected_server_packages", &nkeep);
    int nports = 0;
    char **aports = cfg_get_list("linux.firewall", "allow_ports", &nports);
    struct strvec kept = {0};
    for (size_t i = 0; i < st->pkgs.n; i++) {
        int exempt = keep && list_has(keep, nkeep, st->pkgs.v[i]);
        if (!exempt && strcmp(st->pkgs.v[i], "xrdp") == 0 &&
            aports && list_has(aports, nports, "3389")) exempt = 1;
        if (!exempt) sv_push(&kept, st->pkgs.v[i]);
        else free(st->pkgs.v[i]);
    }
    /* kept 接管了未豁免的元素串；原 pkgs.v 数组本身不再被引用，释放它
     *（只释放数组，不释放已移交的元素）。 */
    free(st->pkgs.v);
    st->pkgs.v = kept.v; st->pkgs.n = kept.n; st->pkgs.cap = kept.cap;
    cfg_free_list(keep, nkeep);
    cfg_free_list(aports, nports);
    /* 散落程序文件 */
    int nloose = 0;
    char **loose = load_list_or("linux.services", "prohibited_loose_names",
                                DEF_PROHIB_LOOSE, &nloose);
    if (loose && nloose > 0) {
        static const char *const dirs[] = {
            "/usr/local/bin", "/usr/local/sbin", "/opt", "/root",
            "/home", "/tmp", "/var/tmp", "/srv", "/usr/games",
            "/usr/share/zod", NULL
        };
        for (int d = 0; dirs[d]; d++) {
            struct v1_hits hits = {0};
            v1_walk(dirs[d], 4, NULL, 0, &hits, 20000);
            for (int j = 0; j < hits.n && (int)st->loose.n < 50; j++) {
                if (hits.v[j].is_dir) continue; /* 链接按链接名计入 */
                const char *base = strrchr(hits.v[j].orig, '/');
                base = base ? base + 1 : hits.v[j].orig;
                for (int k = 0; k < nloose; k++)
                    if (fnmatch(loose[k], base, 0) == 0) {
                        sv_push_dup(&st->loose, hits.v[j].orig);
                        break;
                    }
            }
            v1_hits_free(&hits);
        }
    }
    cfg_free_list(loose, nloose);
    /* /usr/bin 不整目录扫（正常 nc 链接会误报），只查定向名。 */
    {
        struct stat lst;
        if (lstat(RP("/usr/bin/nc.traditional"), &lst) == 0)
        if (!list_has(st->loose.v, (int)st->loose.n, "/usr/bin/nc.traditional"))
            sv_push_dup(&st->loose, "/usr/bin/nc.traditional");
    }
}

static int scan_prohibited_software(struct findings *out)
{
    struct prohib_state st;
    prohib_collect(&st);
    if (st.pkgs.n) {
        char *j = cap_join(st.pkgs.v, (int)st.pkgs.n, 15);
        findings_add(out, F_FAIL, "禁用软件包已安装：%s", j);
        free(j);
    }
    if (st.loose.n) {
        char *j = cap_join(st.loose.v, (int)st.loose.n, 10);
        findings_add(out, F_FAIL, "发现禁用工具散落文件：%s", j);
        free(j);
    }
    /* A-P2-10：dpkg-query 失败不可用 ≠ PASS。 */
    if (st.dpkg_rc != 0)
        findings_add(out, F_UNSUPPORTED,
                     "dpkg-query 失败 rc=%d，无法判定禁用软件包（散落文件判定照常）", st.dpkg_rc);
    else if (!st.pkgs.n && !st.loose.n)
        findings_add(out, F_PASS, "未发现禁用软件");
    sv_free(&st.pkgs); sv_free(&st.loose);
    return 0;
}

static int fix_prohibited_software(struct txn *t)
{
    if (!destructive()) return gate_skip_destructive();
    struct prohib_state st;
    prohib_collect(&st);
    int queued = 0;
    if (st.pkgs.n) {
        const char **av = xmalloc((st.pkgs.n + 4) * sizeof(char *));
        av[0] = "apt-get"; av[1] = "purge"; av[2] = "-y";
        for (size_t i = 0; i < st.pkgs.n; i++) av[3 + i] = st.pkgs.v[i];
        av[3 + st.pkgs.n] = NULL;
        q_step(t, av, ONFAIL_ABORT, 1);
        /* q_step/txn 已深拷贝 argv；只释放数组本体——元素串仍归 st.pkgs
         * 所有，稍后由 sv_free 释放，不得在此释放。 */
        free((void *)av);
        q_step3(t, "apt-get", "autoremove", "-y", ONFAIL_CONTINUE, 0);
        queued = 1;
    }
    for (size_t i = 0; i < st.loose.n; i++) {
        char *rp = rp_alloc(st.loose.v[i]);
        q_step3(t, "rm", "-f", rp, ONFAIL_ABORT, 1);
        /* q_step3 只释放它自己建的 av 数组，不释放元素串；rp 归调用方，
         * txn 已深拷贝，排队后释放。 */
        free(rp);
        queued = 1;
    }
    sv_free(&st.pkgs); sv_free(&st.loose);
    return queued ? 0 : 2;
}

/* ================= v1-26. web_root Web 根高危文件 ================= */
static const char *WEBROOT_CLEAN_PAGE =
    "<!DOCTYPE html>\n<html lang=\"zh\">\n<head><meta charset=\"utf-8\">"
    "<title>Intranet</title></head>\n<body><h1>Welcome</h1></body>\n</html>\n";

struct webroot_state {
    struct strvec defaced, bad, shells;
};

static int webroot_bad_name(const char *base)
{
    static const char *const exact[] = {
        "info.php", "shell.php", ".htpasswd", ".env", "id_rsa",
        "authorized_keys", "backup.sql", "db.sql", "package-lock.json", NULL
    };
    static const char *const suffix[] = {
        ".php.bak", ".pem", ".phtml", ".bak", ".old", ".orig", ".swp", NULL
    };
    for (int i = 0; exact[i]; i++) if (strcmp(base, exact[i]) == 0) return 1;
    for (int i = 0; suffix[i]; i++) if (ends_with(base, suffix[i])) return 1;
    return 0;
}

static void webroot_collect(struct webroot_state *st)
{
    memset(st, 0, sizeof(*st));
    static const char *const idx[] = {
        "/var/www/html/index.html", "/var/www/html/index.php", NULL
    };
    for (int i = 0; idx[i]; i++) {
        char *c = NULL;
        if (read_file(idx[i], &c) != 0) continue;
        if (ere_match("(hacked|pwned|owned by|0wn3d|defaced|0x?dead)", c, 1))
            sv_push_dup(&st->defaced, idx[i]);
        free(c);
    }
    struct v1_hits hits = {0};
    v1_walk("/var/www", 4, NULL, 0, &hits, 20000);
    for (int j = 0; j < hits.n; j++) {
        const char *base = strrchr(hits.v[j].orig, '/');
        base = base ? base + 1 : hits.v[j].orig;
        if (hits.v[j].is_dir) {
            if (strcmp(base, ".git") == 0) sv_push_dup(&st->bad, hits.v[j].orig);
            continue;
        }
        /* 链接按链接名判坏名（只报不跟随）；内容扫描只对普通文件 */
        if (webroot_bad_name(base)) sv_push_dup(&st->bad, hits.v[j].orig);
        if (!hits.v[j].is_link && ends_with(base, ".php")) {
            char *c = NULL;
            char *rp = rp_alloc(hits.v[j].orig);
            if (eng_read(rp, &c, NULL) == 0 && c) {
                if (ere_match("(eval|assert)[[:space:]]*\\([[:space:]]*(base64_decode|\\$_(GET|POST|REQUEST))", c, 0))
                    sv_push_dup(&st->shells, hits.v[j].orig);
                free(c);
            }
            free(rp);
        }
    }
    v1_hits_free(&hits);
}

static int scan_web_root(struct findings *out)
{
    if (!dir_exists("/var/www")) {
        findings_add(out, F_PASS, "无 /var/www（未部署 Web 服务），跳过");
        return 0;
    }
    struct webroot_state st;
    webroot_collect(&st);
    for (size_t i = 0; i < st.defaced.n; i++)
        findings_add(out, F_FAIL, "首页疑似被篡改（deface 特征）：%s", st.defaced.v[i]);
    /* 非包提供的首页仅 WARN（dpkg -S 判定；无 dpkg 时跳过） */
    static const char *const idx[] = {
        "/var/www/html/index.html", "/var/www/html/index.php", NULL
    };
    for (int i = 0; idx[i]; i++) {
        if (!file_exists(idx[i])) continue;
        const char *av[] = {"dpkg", "-S", idx[i], NULL};
        char *o = NULL;
        int rc = run_cap(av, &o);
        free(o);
        if (rc > 0) findings_add(out, F_WARN, "首页文件不属于任何软件包：%s", idx[i]);
    }
    if (st.bad.n) {
        char *j = cap_join(st.bad.v, (int)st.bad.n, 10);
        findings_add(out, F_FAIL, "Web 根存在高危文件（.git/.env/私钥/备份等）：%s", j);
        free(j);
    }
    for (size_t i = 0; i < st.shells.n; i++)
        findings_add(out, F_FAIL, "PHP 文件含 webshell 特征：%s", st.shells.v[i]);
    if (!st.defaced.n && !st.bad.n && !st.shells.n)
        findings_add(out, F_PASS, "Web 根无高危文件");
    sv_free(&st.defaced); sv_free(&st.bad); sv_free(&st.shells);
    return 0;
}

static int fix_web_root(struct txn *t)
{
    struct webroot_state st;
    webroot_collect(&st);
    int queued = 0;
    for (size_t i = 0; i < st.defaced.n; i++) {
        char *rp = rp_alloc(st.defaced.v[i]);
        txn_queue_fs_write_nofollow(t, rp, WEBROOT_CLEAN_PAGE);
        free(rp);
        queued = 1;
    }
    /* B-P2-8：不再 chown -R root + chmod 644 全站（.env/.htpasswd 变世界
     * 可读、www-data 可写目录被收回）；只把已命中的高危文件收紧到 600，
     * 其余文件属主/权限不动。删除仍走下方 destructive 门。 */
    {
        struct strvec all = {0};
        for (size_t i = 0; i < st.bad.n; i++) sv_push_dup(&all, st.bad.v[i]);
        for (size_t i = 0; i < st.shells.n; i++) sv_push_dup(&all, st.shells.v[i]);
        for (size_t i = 0; i < all.n; i++) {
            int dup = 0;
            for (size_t j = 0; j < i; j++) if (strcmp(all.v[j], all.v[i]) == 0) dup = 1;
            if (dup) continue;
            char *rp = rp_alloc(all.v[i]);
            struct stat wst;
            if (lstat(rp, &wst) == 0 && S_ISREG(wst.st_mode) && (wst.st_mode & 0077))
                q_step3(t, "chmod", "600", rp, ONFAIL_CONTINUE, 0);
            free(rp);
            queued = 1;
        }
        sv_free(&all);
    }
    if (destructive()) {
        /* bash 用 sort -u 合并坏文件与 webshell 两表后统一隔离/删除：
         * 同一文件（如 shell.php）只处理一次，否则第二次隔离必失败回滚。 */
        struct strvec all = {0};
        for (size_t i = 0; i < st.bad.n; i++) sv_push_dup(&all, st.bad.v[i]);
        for (size_t i = 0; i < st.shells.n; i++) sv_push_dup(&all, st.shells.v[i]);
        for (size_t i = 0; i < all.n; i++) {
            int dup = 0;
            for (size_t j = 0; j < i; j++)
                if (strcmp(all.v[j], all.v[i]) == 0) dup = 1;
            if (dup) continue;
            char *rp = rp_alloc(all.v[i]);
            queue_recursive_delete(t, rp, ONFAIL_ABORT, 1);
            free(rp);
            queued = 1;
        }
        sv_free(&all);
    }
    sv_free(&st.defaced); sv_free(&st.bad); sv_free(&st.shells);
    return queued ? 0 : 2;
}

/* ================= v1-24. client_hygiene 客户端卫生 ================= */
struct hygiene_state {
    struct strvec ssh_bad, git_bad, creds, logins;
};

static void hygiene_collect(struct hygiene_state *st)
{
    memset(st, 0, sizeof(*st));
    struct strvec sshfiles = {0}, gitfiles = {0};
    if (file_exists("/etc/ssh/ssh_config")) sv_push_dup(&sshfiles, "/etc/ssh/ssh_config");
    struct strvec d = {0};
    collect_dir_files("/etc/ssh/ssh_config.d", ".conf", &d, 64);
    for (size_t i = 0; i < d.n; i++) sv_push(&sshfiles, d.v[i]);
    free(d.v);
    if (file_exists("/root/.ssh/config")) sv_push_dup(&sshfiles, "/root/.ssh/config");
    if (file_exists("/etc/gitconfig")) sv_push_dup(&gitfiles, "/etc/gitconfig");
    if (file_exists("/root/.gitconfig")) sv_push_dup(&gitfiles, "/root/.gitconfig");
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        for (int i = 0; i < pw.n; i++) {
            if (!is_real_user(&pw.v[i])) continue;
            const char *home = pw.v[i].home;
            char *p;
            p = str_fmt("%s/.ssh/config", home);
            if (file_exists(p)) sv_push(&sshfiles, p); else free(p);
            p = str_fmt("%s/.gitconfig", home);
            if (file_exists(p)) sv_push(&gitfiles, p); else free(p);
            p = str_fmt("%s/.git-credentials", home);
            if (file_exists(p)) sv_push(&st->creds, p); else free(p);
            /* 浏览器登录数据 */
            char *cdir = str_fmt("%s/.config/chromium", home);
            struct v1_hits hits = {0};
            v1_walk(cdir, 2, NULL, 0, &hits, 5000);
            for (int j = 0; j < hits.n; j++) {
                const char *base = strrchr(hits.v[j].orig, '/');
                base = base ? base + 1 : hits.v[j].orig;
                if (!hits.v[j].is_dir && strcmp(base, "Login Data") == 0)
                    sv_push_dup(&st->logins, hits.v[j].orig);
            }
            v1_hits_free(&hits);
            free(cdir);
            char *mdir = str_fmt("%s/.mozilla", home);
            struct v1_hits mh = {0};
            v1_walk(mdir, 3, NULL, 0, &mh, 5000);
            for (int j = 0; j < mh.n; j++) {
                const char *base = strrchr(mh.v[j].orig, '/');
                base = base ? base + 1 : mh.v[j].orig;
                if (!mh.v[j].is_dir && strcmp(base, "logins.json") == 0)
                    sv_push_dup(&st->logins, mh.v[j].orig);
            }
            v1_hits_free(&mh);
            free(mdir);
        }
    }
    pw_free(&pw);
    for (size_t i = 0; i < sshfiles.n; i++) {
        char *c = NULL;
        if (read_file(sshfiles.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        int bad = 0;
        for (int j = 0; j < n; j++) {
            if (!line_is_data(lines[j])) continue;
            if (ere_match("StrictHostKeyChecking[[:space:]]+no", lines[j], 1) ||
                ere_match("UserKnownHostsFile[[:space:]]+/dev/null", lines[j], 1) ||
                ere_match("ForwardAgent[[:space:]]+yes", lines[j], 1)) bad = 1;
        }
        free_lines(lines, n);
        free(c);
        if (bad) sv_push_dup(&st->ssh_bad, sshfiles.v[i]);
    }
    sv_free(&sshfiles);
    for (size_t i = 0; i < gitfiles.n; i++) {
        char *c = NULL;
        if (read_file(gitfiles.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        int bad = 0;
        for (int j = 0; j < n; j++) {
            if (!line_is_data(lines[j])) continue;
            if (ere_match("helper[[:space:]]*=[[:space:]]*store", lines[j], 1) ||
                ere_match("sslVerify[[:space:]]*=[[:space:]]*false", lines[j], 1)) bad = 1;
        }
        free_lines(lines, n);
        free(c);
        if (bad) sv_push_dup(&st->git_bad, gitfiles.v[i]);
    }
    sv_free(&gitfiles);
}

static int scan_client_hygiene(struct findings *out)
{
    struct hygiene_state st;
    hygiene_collect(&st);
    for (size_t i = 0; i < st.ssh_bad.n; i++)
        findings_add(out, F_FAIL, "SSH 客户端配置不安全（关主机校验/转发 agent）：%s", st.ssh_bad.v[i]);
    for (size_t i = 0; i < st.git_bad.n; i++)
        findings_add(out, F_FAIL, "git 配置不安全（明文存凭据/关 SSL 校验）：%s", st.git_bad.v[i]);
    for (size_t i = 0; i < st.creds.n; i++)
        findings_add(out, F_FAIL, "存在明文 git 凭据文件：%s", st.creds.v[i]);
    for (size_t i = 0; i < st.logins.n; i++)
        findings_add(out, F_FAIL, "存在浏览器登录数据库（可被窃取）：%s", st.logins.v[i]);
    if (!st.ssh_bad.n && !st.git_bad.n && !st.creds.n && !st.logins.n)
        findings_add(out, F_PASS, "客户端配置与凭据卫生合规");
    sv_free(&st.ssh_bad); sv_free(&st.git_bad);
    sv_free(&st.creds); sv_free(&st.logins);
    return 0;
}

static int fix_client_hygiene(struct txn *t)
{
    struct hygiene_state st;
    hygiene_collect(&st);
    int queued = 0;
    for (size_t i = 0; i < st.ssh_bad.n; i++) {
        char *rp = rp_alloc(st.ssh_bad.v[i]);
        /* 目标可能在用户家目录（~/.ssh/config）：不用跟随符号链接的变体 */
        txn_queue_fs_comment_nofollow(t, rp,
            "([Ss]trictHostKeyChecking[[:space:]]+[Nn]o|[Uu]serKnownHostsFile[[:space:]]+/dev/null|[Ff]orwardAgent[[:space:]]+[Yy]es)");
        free(rp);
        queued = 1;
    }
    for (size_t i = 0; i < st.git_bad.n; i++) {
        char *rp = rp_alloc(st.git_bad.v[i]);
        /* 目标可能在用户家目录（~/.gitconfig）：不用跟随符号链接的变体 */
        txn_queue_fs_comment_nofollow(t, rp,
            "([Hh]elper[[:space:]]*=[[:space:]]*store|[Ss]slVerify[[:space:]]*=[[:space:]]*false)");
        free(rp);
        queued = 1;
    }
    if (quarantine_ok()) {
        for (size_t i = 0; i < st.creds.n; i++) {
            char *rp = rp_alloc(st.creds.v[i]);
            txn_queue_quarantine(t, rp);
            free(rp);
            queued = 1;
        }
        for (size_t i = 0; i < st.logins.n; i++) {
            char *rp = rp_alloc(st.logins.v[i]);
            txn_queue_quarantine(t, rp);
            free(rp);
            queued = 1;
        }
    }
    /* 浏览器配置目录收紧权限 */
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        static const char *const subs[] = {".mozilla", ".config/chromium", ".thunderbird", NULL};
        for (int i = 0; i < pw.n; i++) {
            if (!is_real_user(&pw.v[i])) continue;
            for (int k = 0; subs[k]; k++) {
                char *p = str_fmt("%s/%s", pw.v[i].home, subs[k]);
                char *rp = rp_alloc(p);
                /* 只对真实目录排队 chmod：符号链接或非目录直接跳过。
                 * file_exists() 用 stat 会跟随链接，不能做此判断。 */
                struct stat bst;
                if (lstat(rp, &bst) == 0 && S_ISDIR(bst.st_mode)) {
                    q_step3(t, "chmod", "go-rwx", rp, ONFAIL_CONTINUE, 0);
                    queued = 1;
                }
                free(rp);
                free(p);
            }
        }
    }
    pw_free(&pw);
    sv_free(&st.ssh_bad); sv_free(&st.git_bad);
    sv_free(&st.creds); sv_free(&st.logins);
    return queued ? 0 : 2;
}

/* ================= v1-57. autostart 桌面自启项 ================= */
static void autostart_collect(struct strvec *bad, struct strvec *info_names,
                              struct strvec *info_execs)
{
    int nwl = 0, nbl = 0;
    char **wl = cfg_get_list("linux.services", "autostart_whitelist", &nwl);
    char **bl = cfg_get_list("linux.services", "autostart_baseline", &nbl);
    struct strvec files = {0};
    collect_dir_files("/etc/xdg/autostart", ".desktop", &files, 256);
    for (size_t i = 0; i < files.n; i++) {
        const char *base = strrchr(files.v[i], '/');
        base = base ? base + 1 : files.v[i];
        if (wl && list_has(wl, nwl, base)) continue;
        if (bl && nbl > 0) {
            if (!list_has(bl, nbl, base)) sv_push_dup(bad, files.v[i]);
        } else if (info_names) {
            char *c = NULL;
            char exec[256] = "";
            if (read_file(files.v[i], &c) == 0) {
                char *v = kv_find2(c, "Exec", 0);
                if (v) { snprintf(exec, sizeof(exec), "%s", v); free(v); }
                free(c);
            }
            sv_push_dup(info_names, base);
            sv_push_dup(info_execs, exec);
        }
    }
    sv_free(&files);
    if (cfg_get_bool("linux.services", "autostart_scan_user_homes", 1)) {
        struct pw_list pw = {0};
        if (pw_load(&pw) == 0) {
            for (int i = 0; i < pw.n; i++) {
                if (!is_real_user(&pw.v[i])) continue;
                char *dir = str_fmt("%s/.config/autostart", pw.v[i].home);
                struct strvec uf = {0};
                collect_dir_files(dir, ".desktop", &uf, 256);
                for (size_t j = 0; j < uf.n; j++) {
                    const char *base = strrchr(uf.v[j], '/');
                    base = base ? base + 1 : uf.v[j];
                    if (wl && list_has(wl, nwl, base)) { continue; }
                    sv_push(bad, uf.v[j]);
                    uf.v[j] = NULL;
                }
                sv_free(&uf);
                free(dir);
            }
        }
        pw_free(&pw);
    }
    cfg_free_list(wl, nwl);
    cfg_free_list(bl, nbl);
}

static int scan_autostart(struct findings *out)
{
    struct strvec bad = {0}, names = {0}, execs = {0};
    autostart_collect(&bad, &names, &execs);
    for (size_t i = 0; i < names.n; i++)
        findings_add(out, F_PASS, "系统自启项：%s → %s", names.v[i], execs.v[i]);
    if (bad.n) {
        char *j = cap_join(bad.v, (int)bad.n, 10);
        findings_add(out, F_WARN, "基线外自启项（用户自启默认全量报告）：%s", j);
        free(j);
    } else if (!names.n) {
        findings_add(out, F_PASS, "无桌面自启项");
    }
    sv_free(&bad); sv_free(&names); sv_free(&execs);
    return 0;
}

static int fix_autostart(struct txn *t)
{
    if (!quarantine_ok()) return gate_skip_quarantine();
    struct strvec bad = {0};
    autostart_collect(&bad, NULL, NULL);
    int queued = 0;
    for (size_t i = 0; i < bad.n; i++) {
        char *rp = rp_alloc(bad.v[i]);
        txn_queue_quarantine(t, rp);
        free(rp);
        queued = 1;
    }
    sv_free(&bad);
    return queued ? 0 : 2;
}

/* ================= v1-35. persistence_shell shell/ld.so/PAM 持久化 ================= */
static const char *DEF_PERSISTENCE_RE =
    "(\\bnc\\b|\\bncat\\b|\\bnetcat\\b|/dev/tcp/|/dev/udp/|bash -i|sh -i|\\bmkfifo\\b|\\bsocat\\b|(curl|wget)[^|]*\\|[[:space:]]*(sudo )?(ba)?sh|base64 (-d|--decode)|xxd -r|python[0-9.]* -c|perl -e|php -r|ruby -e|chmod [ugoa]*\\+s|\\bnohup\\b|\\bxmrig\\b|\\bminerd\\b|cryptonight|/tmp/\\.|/dev/shm/|/usr/local/lib/\\.|\\.kworker|\\.sysupdate|--checkpoint|checkpoint-action)";
static const char *DEF_PERSISTENCE_RE_EXCLUDE =
    "profile\\.d/(vte|bash_completion|apps-bin-path)|completion\\.d/";

/* P1-14：\b（词边界）翻译而非剥除。glibc regcomp 支持 GNU \b，但
 * cosmopolitan 的 regex 实现不保证；旧版直接剥掉使 \bnc\b 退化为裸
 * 子串 nc，命中 stock bash.bashrc 的 "function" 并排队注释合法行。
 * 现把每个 \b 翻译为 (^|[^A-Za-z0-9_]|$)：边界组须消费一个非词
 * 字符（或锚定行首/行尾），"function" 中的 nc 前后均为词字符，
 * 无法匹配；"nc -l"、"/usr/bin/nc"、";nc" 仍命中。FS_COMMENT 按行
 * 匹配，消费分隔符无副作用。 */
static char *ere_strip_b(const char *pat)
{
    struct sbuf sb;
    sb_init(&sb);
    for (const char *p = pat; *p; p++) {
        if (p[0] == '\\' && p[1] == 'b') {
            sb_add(&sb, "(^|[^A-Za-z0-9_]|$)");
            p++;
            continue;
        }
        sb_addn(&sb, p, 1);
    }
    return sb.buf ? sb.buf : xstrdup("");
}

/* persistence 可疑模式（scan/fix 共用同一构造，避免口径漂移）。
 * PROMPT_COMMAND / LD_PRELOAD 只认赋值形态（行首或 ;/&/| 后，可带
 * export/declare/local 前缀）：裸子串会把 echo "$PROMPT_COMMAND"
 * 等合法引用误报为持久化。 */
static char *persistence_pattern(void)
{
    const char *re_raw = cfg_get("linux.persistence", "persistence_re");
    if (!re_raw || !*re_raw) re_raw = DEF_PERSISTENCE_RE;
    char *re = ere_strip_b(re_raw);
    struct sbuf sus;
    sb_init(&sus);
    sb_add(&sus, re);
    free(re);
    sb_add(&sus, "|^[[:space:]]*alias[[:space:]]+(sudo|su|passwd|ssh|id|whoami)="
                 "|(^|[;&|][[:space:]]*)(export[[:space:]]+|declare[[:space:]]+[^=]*[[:space:]]|local[[:space:]]+)?"
                 "(LD_PRELOAD|PROMPT_COMMAND)[[:space:]]*\\+?=");
    return sus.buf ? sus.buf : xstrdup("");
}

static void persistence_rc_files(struct strvec *files)
{
    static const char *const fixed[] = {
        "/etc/profile", "/etc/bash.bashrc", "/etc/environment",
        "/root/.bashrc", "/root/.profile", NULL
    };
    for (int i = 0; fixed[i]; i++)
        if (file_exists(fixed[i])) sv_push_dup(files, fixed[i]);
    struct strvec d = {0};
    collect_dir_files("/etc/profile.d", ".sh", &d, 64);
    for (size_t i = 0; i < d.n; i++) sv_push(files, d.v[i]);
    free(d.v);
    static const char *const rcs[] = {
        ".bashrc", ".profile", ".bash_profile", ".bash_aliases", ".zshrc", NULL
    };
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        for (int i = 0; i < pw.n; i++) {
            if (!is_real_user(&pw.v[i])) continue;
            for (int k = 0; rcs[k]; k++) {
                char *p = str_fmt("%s/%s", pw.v[i].home, rcs[k]);
                if (file_exists(p)) sv_push(files, p);
                else free(p);
            }
        }
    }
    pw_free(&pw);
}

struct persist_state {
    struct strvec rc_hits, pam_hits, shadow;
    char *preload_content; /* NULL = 无/空 */
    struct strvec odd_ldconf;
};

static void persist_collect(struct persist_state *st)
{
    memset(st, 0, sizeof(*st));
    const char *ex_raw = cfg_get("linux.persistence", "persistence_re_exclude");
    if (!ex_raw) ex_raw = DEF_PERSISTENCE_RE_EXCLUDE;
    char *sus_pat = persistence_pattern();
    char *excl = ere_strip_b(ex_raw);
    struct strvec files = {0};
    persistence_rc_files(&files);
    for (size_t i = 0; i < files.n; i++) {
        if (ere_match(excl, files.v[i], 0)) continue;
        char *c = NULL;
        if (read_file(files.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        int bad = 0;
        for (int j = 0; j < n; j++)
            if (line_is_data(lines[j]) && ere_match(sus_pat, lines[j], 0)) bad = 1;
        free_lines(lines, n);
        free(c);
        if (bad) sv_push_dup(&st->rc_hits, files.v[i]);
    }
    sv_free(&files);
    free(sus_pat);
    /* ld.so.preload */
    char *pc = NULL;
    if (read_file("/etc/ld.so.preload", &pc) == 0) {
        char *trimmed = xstrdup(pc);
        if (*trim(trimmed)) st->preload_content = pc;
        else free(pc);
        free(trimmed);
    }
    /* ld.so.conf.d 非包文件 */
    {
        const char *tav[] = {"dpkg-query", "-W", "-f=${Status}", "dpkg", NULL};
        char *tout = NULL;
        int have_dpkg = run_cap(tav, &tout) >= 0;
        free(tout);
        if (have_dpkg) {
            struct strvec lf = {0};
            collect_dir_files("/etc/ld.so.conf.d", ".conf", &lf, 64);
            for (size_t i = 0; i < lf.n; i++) {
                const char *av[] = {"dpkg", "-S", lf.v[i], NULL};
                char *o = NULL;
                int rc = run_cap(av, &o);
                free(o);
                if (rc != 0) sv_push_dup(&st->odd_ldconf, lf.v[i]);
            }
            sv_free(&lf);
        }
    }
    /* PAM 后门 */
    struct strvec pf = {0};
    collect_dir_files("/etc/pam.d", NULL, &pf, 128);
    for (size_t i = 0; i < pf.n; i++) {
        char *c = NULL;
        if (read_file(pf.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        int bad = 0;
        for (int j = 0; j < n; j++) {
            if (!line_is_data(lines[j])) continue;
            /* pam_exec 须为模块 token（deep10 同类全扫：子串命中
             * 行尾注释/参数里的 pam_exec.so 是假阳性） */
            if (ere_match("^[[:space:]]*auth[[:space:]]+(sufficient|\\[success=done[^]]*\\])[[:space:]]+pam_permit\\.so", lines[j], 0) ||
                ere_match("^[[:space:]]*-?(auth|password|session|account)[[:space:]]+(\\[[^]]*\\]|[^[:space:]]+)[[:space:]]+([^[:space:]]*/)?pam_exec\\.so([[:space:]]|$)", lines[j], 0)) bad = 1;
        }
        free_lines(lines, n);
        free(c);
        if (bad) sv_push_dup(&st->pam_hits, pf.v[i]);
    }
    sv_free(&pf);
    free(excl);
    /* /usr/local 命令影子 */
    static const char *const localdirs[] = {"/usr/local/bin", "/usr/local/sbin", NULL};
    static const char *const sysdirs[] = {"/usr/bin", "/bin", "/usr/sbin", "/sbin", NULL};
    for (int d = 0; localdirs[d]; d++) {
        char **names = NULL;
        size_t nn = 0;
        if (list_names(localdirs[d], &names, &nn) != 0) continue;
        for (size_t i = 0; i < nn; i++) {
            for (int s = 0; sysdirs[s]; s++) {
                char *p = str_fmt("%s/%s", sysdirs[s], names[i]);
                int ex = exec_exists(p);
                free(p);
                if (ex) {
                    char *full = str_fmt("%s/%s", localdirs[d], names[i]);
                    if (!list_has(st->shadow.v, (int)st->shadow.n, full))
                        sv_push(&st->shadow, full);
                    else
                        free(full);
                    break;
                }
            }
        }
        eng_listdir_free(names, nn);
    }
}

static int scan_persistence_shell(struct findings *out)
{
    struct persist_state st;
    persist_collect(&st);
    if (st.rc_hits.n) {
        char *j = cap_join(st.rc_hits.v, (int)st.rc_hits.n, 8);
        findings_add(out, F_FAIL, "shell 启动文件含可疑命令（反弹 shell/挖矿/下载执行）：%s", j);
        free(j);
    }
    if (st.preload_content) {
        int n = 0;
        char **lines = split_lines(st.preload_content, &n);
        struct strvec libs = {0};
        for (int i = 0; i < n; i++)
            if (line_is_data(lines[i])) sv_push_dup(&libs, trim(lines[i]));
        char *j = cap_join(libs.v, (int)libs.n, 5);
        findings_add(out, F_FAIL, "/etc/ld.so.preload 非空（全局库注入）：%s", j);
        free(j);
        sv_free(&libs);
        free_lines(lines, n);
    }
    if (st.odd_ldconf.n) {
        char *j = cap_join(st.odd_ldconf.v, (int)st.odd_ldconf.n, 5);
        findings_add(out, F_FAIL, "ld.so.conf.d 含非包提供的配置（可劫持库路径）：%s", j);
        free(j);
    }
    if (st.pam_hits.n) {
        char *j = cap_join(st.pam_hits.v, (int)st.pam_hits.n, 5);
        findings_add(out, F_FAIL, "PAM 配置含 pam_permit/pam_exec 后门特征：%s", j);
        free(j);
    }
    if (st.shadow.n) {
        char *j = cap_join(st.shadow.v, (int)st.shadow.n, 8);
        findings_add(out, F_WARN, "/usr/local 下存在与系统命令同名的程序（PATH 影子）：%s", j);
        free(j);
    }
    if (!st.rc_hits.n && !st.preload_content && !st.odd_ldconf.n && !st.pam_hits.n)
        findings_add(out, F_PASS, "shell 启动文件/ld.so/PAM 无持久化后门特征");
    sv_free(&st.rc_hits); sv_free(&st.pam_hits); sv_free(&st.shadow);
    sv_free(&st.odd_ldconf);
    free(st.preload_content);
    return 0;
}

static int fix_persistence_shell(struct txn *t)
{
    struct persist_state st;
    persist_collect(&st);
    int queued = 0;
    char *sus_pat = persistence_pattern();
    for (size_t i = 0; i < st.rc_hits.n; i++) {
        char *rp = rp_alloc(st.rc_hits.v[i]);
        /* rc 文件含用户家目录 ~/.bashrc 等：不用跟随符号链接的变体 */
        txn_queue_fs_comment_nofollow(t, rp, sus_pat);
        free(rp);
        queued = 1;
    }
    free(sus_pat);
    for (size_t i = 0; i < st.pam_hits.n; i++) {
        char *rp = rp_alloc(st.pam_hits.v[i]);
        txn_queue_fs_comment(t, rp,
            "(pam_permit\\.so|pam_exec\\.so)");
        free(rp);
        queued = 1;
    }
    if (destructive()) {
        if (st.preload_content) {
            char *rp = rp_alloc("/etc/ld.so.preload");
            char *dst = str_fmt("%s.disabled-by-mint-audit", rp);
            q_step3(t, "mv", rp, dst, ONFAIL_ABORT, 1);
            /* q_step3 只释放它自己建的 av 数组，不释放元素串；rp/dst 归
             * 调用方，txn 已深拷贝，排队后释放。 */
            free(rp);
            free(dst);
            int n = 0;
            char **lines = split_lines(st.preload_content, &n);
            for (int i = 0; i < n; i++) {
                char *lib = trim(lines[i]);
                if (!line_is_data(lines[i])) continue;
                if (strncmp(lib, "/tmp/", 5) == 0 || strncmp(lib, "/home/", 6) == 0 ||
                    strncmp(lib, "/dev/shm/", 9) == 0 || strncmp(lib, "/usr/local/", 11) == 0) {
                    char *lrp = rp_alloc(lib);
                    q_step3(t, "rm", "-f", lrp, ONFAIL_CONTINUE, 0);
                    free(lrp);
                }
            }
            free_lines(lines, n);
            queued = 1;
        }
        for (size_t i = 0; i < st.odd_ldconf.n; i++) {
            char *rp = rp_alloc(st.odd_ldconf.v[i]);
            char *dst = str_fmt("%s.disabled-by-mint-audit", rp);
            q_step3(t, "mv", rp, dst, ONFAIL_ABORT, 1);
            free(rp);
            free(dst);
            queued = 1;
        }
        if ((st.preload_content || st.odd_ldconf.n) && !in_sandbox()) {
            const char **av = xmalloc(2 * sizeof(char *));
            av[0] = "ldconfig"; av[1] = NULL;
            q_step(t, av, ONFAIL_CONTINUE, 0);
            free((void *)av); /* 元素是字面量，只释放数组本体 */
        }
    }
    sv_free(&st.rc_hits); sv_free(&st.pam_hits); sv_free(&st.shadow);
    sv_free(&st.odd_ldconf);
    free(st.preload_content);
    return queued ? 0 : 2;
}

/* ================= v1-37. updates 待安装更新与 hold ================= */
/* A-P1-4/B-P1-6：apt 模拟必须查 rc（源损坏 rc=100 不得报无更新）；
 * 计数用 full-upgrade 模拟（含需新依赖的 kept-back 包，AK 口径）；
 * kept-back 单报；lists 过旧 WARN；fix 与 scan 同口径、不 unhold 全部。 */
struct apt_sim { int rc; int inst; int kept; char err[256]; struct strvec kept_names; };
static void apt_simulate(struct apt_sim *sim)
{
    memset(sim, 0, sizeof(*sim));
    sim->rc = -1;
    const char *av[] = {"apt-get", "-s", "full-upgrade", NULL};
    EngResult r = eng_shell_argv((const char **)av);
    sim->rc = r.rc;
    const char *err = (r.err && *r.err) ? r.err : (r.out ? r.out : "");
    /* stderr 摘要：取首个非空行，截断 */
    while (*err == '\n' || *err == '\r') err++;
    size_t el = strcspn(err, "\n\r");
    if (el >= sizeof(sim->err)) el = sizeof(sim->err) - 1;
    memcpy(sim->err, err, el);
    sim->err[el] = '\0';
    if (r.out) {
        int n = 0, in_kept = 0;
        char **lines = split_lines(r.out, &n);
        for (int i = 0; i < n; i++) {
            if (strncmp(lines[i], "Inst ", 5) == 0) sim->inst++;
            if (strstr(lines[i], "have been kept back")) { in_kept = 1; continue; }
            if (in_kept) {
                if (lines[i][0] != ' ' && lines[i][0] != '\t') { in_kept = 0; continue; }
                char *copy = xstrdup(lines[i]);
                char *save = NULL;
                for (char *tk = strtok_r(copy, " \t", &save); tk;
                     tk = strtok_r(NULL, " \t", &save)) {
                    sim->kept++;
                    sv_push_dup(&sim->kept_names, tk);
                }
                free(copy);
            }
        }
        free_lines(lines, n);
    }
    eng_result_free(&r);
}
/* lists 新鲜度：/var/lib/apt/lists 下最新文件 mtime；-1=无 lists/无法判定 */
static long apt_lists_age_days(void)
{
    char **names = NULL; size_t nn = 0;
    char *dir = rp_alloc("/var/lib/apt/lists");
    long newest = -1;
    if (eng_listdir(dir, &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("%s/%s", dir, names[i]);
            struct stat st;
            if (stat(p, &st) == 0 && (long)st.st_mtime > newest)
                newest = (long)st.st_mtime;
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    free(dir);
    if (newest < 0) return -1;
    long age = (long)time(NULL) - newest;
    return age < 0 ? 0 : age / 86400;
}

static void apt_holds(struct strvec *holds)
{
    char *out = NULL;
    const char *av[] = {"apt-mark", "showhold", NULL};
    if (run_cap(av, &out) != 0 || !out) { free(out); return; }
    int n = 0;
    char **lines = split_lines(out, &n);
    for (int i = 0; i < n; i++)
        if (line_is_data(lines[i])) sv_push_dup(holds, trim(lines[i]));
    free_lines(lines, n);
    free(out);
}

/* A-P2-4：kept-back 全部由 hold 造成时 auto 无法收敛（不
 * unhold 钉版），scan 降 WARN、fix 不反复 full-upgrade。 */
static int apt_kept_all_held(const struct apt_sim *sim, const struct strvec *holds)
{
    if (sim->kept == 0 || sim->kept_names.n == 0) return 0;
    for (size_t i = 0; i < sim->kept_names.n; i++) {
        const char *name = sim->kept_names.v[i];
        int held = 0;
        for (size_t j = 0; j < holds->n; j++) {
            /* hold 名可带 :arch，kept 名亦然，剥 arch 比对 */
            const char *h = holds->v[j];
            size_t hl = strcspn(h, ":");
            size_t nl = strcspn(name, ":");
            if (hl == nl && strncmp(h, name, hl) == 0) held = 1;
        }
        if (!held) return 0;
    }
    return 1;
}
static int scan_updates(struct findings *out)
{
    if (!cfg_get_bool("linux.updates", "update_check", 1)) {
        findings_add(out, F_PASS, "更新检查已关闭（update_check=false），跳过");
        return 0;
    }
    struct apt_sim sim;
    apt_simulate(&sim);
    struct strvec holds0 = {0};
    apt_holds(&holds0);
    int kept_held = sim.rc == 0 && apt_kept_all_held(&sim, &holds0);
    if (sim.rc != 0)
        findings_add(out, F_FAIL,
                     "apt-get -s full-upgrade 模拟失败 rc=%d（源损坏/依赖破裂，无法判定更新）：%s",
                     sim.rc, sim.err[0] ? sim.err : "无 stderr");
    else if (sim.inst > 0)
        findings_add(out, F_FAIL, "存在待安装更新 %d 个（full-upgrade 模拟）", sim.inst);
    else if (sim.kept == 0)
        findings_add(out, F_PASS, "无待安装更新（full-upgrade 模拟）");
    /* A-S-4：kept FAIL 时不再同屏 PASS「无待安装更新」。 */
    if (sim.rc == 0 && sim.kept > 0) {
        if (kept_held)
            findings_add(out, F_WARN, "另有 %d 个包被 kept back 且全部被 hold 锁定（疑似场景钉版，auto 不 unhold，请人工确认）", sim.kept);
        else
            findings_add(out, F_FAIL, "另有 %d 个包被 kept back（需新依赖，普通 upgrade 不会安装）", sim.kept);
    }
    sv_free(&holds0);
    sv_free(&sim.kept_names);
    long age = apt_lists_age_days();
    if (age < 0)
        findings_add(out, F_WARN, "apt lists 不存在/为空，未 apt update 前更新判定不可信");
    else if (age > 7)
        findings_add(out, F_WARN, "apt lists 已 %ld 天未刷新（>7 天），更新判定可能过期，请 apt update", age);
    struct strvec holds = {0};
    apt_holds(&holds);
    if (holds.n) {
        char *j = cap_join(holds.v, (int)holds.n, 10);
        findings_add(out, F_WARN, "存在被 hold 锁定的包（fix 不自动 unhold，请人工确认是否为场景钉版）：%s", j);
        free(j);
    }
    sv_free(&holds);
    return 0;
}

static int fix_updates(struct txn *t)
{
    /* B-P1-6：不 unhold 全部（hold 可能是场景钉版）；cp/通用同口径：
     * 先 update 再 full-upgrade（与 scan 模拟一致，kept-back 也装）。
     * 模拟失败不静默跳过：仍排队 update+full-upgrade 让 apt 大声失败，
     * 或无更新时返回 2 明示。update_mode=off 时不做。 */
    const char *mode = cfg_get("linux.updates", "update_mode");
    if (mode && strcmp(mode, "off") == 0) return 2;
    struct apt_sim sim;
    apt_simulate(&sim);
    if (sim.rc == 0 && sim.inst == 0 && sim.kept == 0) {
        long age = apt_lists_age_days();
        if (age >= 0 && age <= 7) { sv_free(&sim.kept_names); return 2; }
    }
    /* A-P2-4：kept 全部被 hold 时 full-upgrade 永不收敛，
     * 不反复排队，明示跳过。 */
    if (sim.rc == 0 && sim.inst == 0 && sim.kept > 0) {
        struct strvec holds = {0};
        apt_holds(&holds);
        int all_held = apt_kept_all_held(&sim, &holds);
        sv_free(&holds);
        if (all_held) {
            sv_free(&sim.kept_names);
            ccs_fix_skip_reason_set("kept-back 包全部被 hold 锁定，auto 不 unhold，请人工确认钉版");
            return 2;
        }
    }
    sv_free(&sim.kept_names);
    q_step2(t, "apt-get", "update", ONFAIL_ABORT, 1);
    q_step3(t, "apt-get", "full-upgrade", "-y", ONFAIL_ABORT, 1);
    return 0;
}

/* ================= v1-39. apt_sources 软件源 ================= */
struct aptsrc_range { char *file; int start; int end; int strip_types_line; };
struct aptsrc_state {
    struct strvec bad_trusted, bad_cdrom, bad_debsrc, bad_auth;
    struct strvec bad_enabled; /* Enabled 值无法识别（V2 fail-closed 按停用 + WARN） */
    int has_security;
    struct aptsrc_range *ranges; /* .sources 坏段（P1-7 整段注释/改 Types） */
    int n_ranges, cap_ranges;
};

static void aptsrc_note_file(struct strvec *v, const char *file)
{
    for (size_t i = 0; i < v->n; i++)
        if (strcmp(v->v[i], file) == 0) return;
    sv_push_dup(v, file);
}
static void aptsrc_note_range(struct aptsrc_state *st, const char *file,
                              int start, int end, int strip_types_line)
{
    for (int i = 0; i < st->n_ranges; i++)
        if (strcmp(st->ranges[i].file, file) == 0 && st->ranges[i].start == start) return;
    if (st->n_ranges == st->cap_ranges) {
        st->cap_ranges = st->cap_ranges ? st->cap_ranges * 2 : 8;
        st->ranges = xrealloc(st->ranges, (size_t)st->cap_ranges * sizeof(*st->ranges));
    }
    st->ranges[st->n_ranges].file = xstrdup(file);
    st->ranges[st->n_ranges].start = start;
    st->ranges[st->n_ranges].end = end;
    st->ranges[st->n_ranges].strip_types_line = strip_types_line;
    st->n_ranges++;
}
static void aptsrc_free_ranges(struct aptsrc_state *st)
{
    for (int i = 0; i < st->n_ranges; i++) free(st->ranges[i].file);
    free(st->ranges);
    st->ranges = NULL;
    st->n_ranges = st->cap_ranges = 0;
}
static int apt_token_list_has(const char *list, const char *want)
{
    if (!list) return 0;
    char *copy = xstrdup(list);
    char *save = NULL;
    int found = 0;
    for (char *tk = strtok_r(copy, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save))
        if (strcmp(tk, want) == 0) { found = 1; break; }
    free(copy);
    return found;
}
static int apt_kv_colon(const char *line, const char *key, char *val, size_t vsz)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    size_t kl = strlen(key);
    if (strncasecmp(p, key, kl) != 0 || p[kl] != ':') return 0; /* V4：deb822 字段名大小写不敏感 */
    p += kl + 1;
    while (*p == ' ' || *p == '\t') p++;
    snprintf(val, vsz, "%s", p);
    char *e = val + strlen(val);
    while (e > val && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = '\0';
    return 1;
}

/* legacy .list 行的 [选项] 里 trusted 布尔判定（V2/V4 同类）：
 * 选项键大小写不敏感、值走 apt 全取值集（trusted=on/enable/with 同
 * trusted=yes）；无法识别的值 fail-closed 按 trusted 判。无 trusted
 * 选项或假值返回 0。只看 deb/deb-src 行首个 [...] 选项组。 */
static int apt_legacy_trusted_bad(const char *line)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    int is_src = strncmp(p, "deb-src", 7) == 0;
    if (!is_src && strncmp(p, "deb", 3) != 0) return 0;
    p += is_src ? 7 : 3;
    if (*p != ' ' && *p != '\t') return 0;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '[') return 0;
    const char *close = strchr(p, ']');
    if (!close) return 0;
    char *opts = xstrndup(p + 1, (size_t)(close - p - 1));
    int bad = 0;
    char *save = NULL;
    for (char *tk = strtok_r(opts, " \t", &save); tk; tk = strtok_r(NULL, " \t", &save)) {
        char *eq = strchr(tk, '=');
        size_t kl = eq ? (size_t)(eq - tk) : strlen(tk);
        if (kl != 7 || strncasecmp(tk, "trusted", 7) != 0) continue;
        int b;
        if (!eq || !ccs_parse_bool(eq + 1, &b) || b == 1) bad = 1;
    }
    free(opts);
    return bad;
}

/* apt.conf.d 危险布尔开关判定（V2 同类）：键大小写不敏感、值走 apt
 * 全取值集（可带引号）；Allow* 类真值危险、Verify-* 类假值危险；
 * 无法识别的值 fail-closed 按危险判。返回 1=命中危险开关。 */
static int apt_conf_bool_bad(const char *line)
{
    static const struct { const char *key; int danger_when_true; } keys[] = {
        { "AllowUnauthenticated", 1 },
        { "AllowInsecureRepositories", 1 },
        { "AllowDowngradeToInsecureRepositories", 1 },
        { "Verify-Peer", 0 },
        { "Verify-Host", 0 },
        { NULL, 0 }
    };
    for (int i = 0; keys[i].key; i++) {
        size_t kl = strlen(keys[i].key);
        for (const char *p = line; *p; p++) {
            if (strncasecmp(p, keys[i].key, kl) != 0) continue;
            /* 键边界：前须为行首/空白/':'（APT::Get::Key 形态），
             * 后须为空白（防 AllowUnauthenticatedX 误命中）。 */
            if (p > line && p[-1] != ' ' && p[-1] != '\t' && p[-1] != ':') continue;
            const char *q = p + kl;
            if (*q != ' ' && *q != '\t') continue;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '"' || *q == '\'') q++;
            char val[32];
            size_t vl = 0;
            while (q[vl] && q[vl] != '"' && q[vl] != '\'' && q[vl] != ';' &&
                   q[vl] != ' ' && q[vl] != '\t' && vl < sizeof(val) - 1) {
                val[vl] = q[vl];
                vl++;
            }
            val[vl] = '\0';
            int b;
            if (!ccs_parse_bool(val, &b)) return 1; /* 无法识别：fail-closed */
            return b == keys[i].danger_when_true;
        }
    }
    return 0;
}

/* A-P2-11：security 源判定按 suite token 精确匹配（token 以
 * -security 结尾，剥 exact-path 尾斜杠），URI/注释里的
 * security 子串不算。 */
static int apt_suite_is_security(const char *tok)
{
    size_t l = strlen(tok);
    while (l && tok[l - 1] == '/') l--;
    const char *suf = "-security";
    size_t sl = strlen(suf);
    return l > sl && strncasecmp(tok + l - sl, suf, sl) == 0;
}
static int apt_suites_has_security(const char *suites)
{
    char *copy = xstrdup(suites);
    char *save = NULL;
    int hit = 0;
    for (char *tk = strtok_r(copy, " \t", &save); tk;
         tk = strtok_r(NULL, " \t", &save))
        if (apt_suite_is_security(tk)) hit = 1;
    free(copy);
    return hit;
}
static int apt_legacy_line_has_security(const char *line)
{
    /* deb [选项] URI suite 组件...：suite 为 URI 后首 token。 */
    char *copy = xstrdup(line);
    char *save = NULL;
    int idx = 0, hit = 0;
    for (char *tk = strtok_r(copy, " \t", &save); tk;
         tk = strtok_r(NULL, " \t", &save)) {
        if (idx == 0) {
            if (strcmp(tk, "deb") != 0) break;
            idx = 1;
            continue;
        }
        if (idx == 1 && tk[0] == '[') continue; /* 选项组（可含空格时近似跳过） */
        if (idx == 1) { idx = 2; continue; }    /* URI */
        hit = apt_suite_is_security(tk);
        break;
    }
    free(copy);
    return hit;
}
/* deb822 .sources：按段判定（P1-7/P1-8 同类）。Enabled 假值段跳过；
 * cdrom/Trusted 坏段整段注释；Types 含 deb-src 时只剥该 token
 *（仅 deb-src 段整段注释），绝不只注释 URIs/Suites/Types 一行
 * 留下缺必填键的段让 apt 拒绝整个文件。 */
static void aptsrc_collect_sources(struct aptsrc_state *st, const char *content,
                                   const char *file, int f_trusted, int f_cdrom, int f_debsrc)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    char uris[1024] = "", suites[1024] = "", types[1024] = "", trusted[1024] = "";
    int enabled = 1, stanza_start = -1, types_line = -1, last_key = 0, trusted_set = 0;
    for (int i = 0; i <= n; i++) {
        int blank = (i == n) || strspn(lines[i], " \t\r") == strlen(lines[i]);
        if (blank) {
            if (stanza_start >= 0 && enabled) {
                int has_cdrom = 0;
                {
                    char *copy = xstrdup(uris); char *save = NULL;
                    for (char *u = strtok_r(copy, " \t", &save); u; u = strtok_r(NULL, " \t", &save))
                        if (strncmp(u, "cdrom:", 6) == 0) has_cdrom = 1;
                    free(copy);
                }
                /* Trusted 走 apt 全取值集；无法识别 fail-closed 按 trusted。 */
                int tb, has_trusted = 0;
                if (trusted_set)
                    has_trusted = !ccs_parse_bool(trusted, &tb) || tb == 1;
                int has_debsrc = apt_token_list_has(types, "deb-src");
                if (apt_suites_has_security(suites))
                    st->has_security = 1;
                if (f_cdrom && has_cdrom) aptsrc_note_file(&st->bad_cdrom, file);
                if (f_trusted && has_trusted) aptsrc_note_file(&st->bad_trusted, file);
                if (f_debsrc && has_debsrc) aptsrc_note_file(&st->bad_debsrc, file);
                if ((f_cdrom && has_cdrom) || (f_trusted && has_trusted))
                    aptsrc_note_range(st, file, stanza_start, i - 1, -1);
                else if (f_debsrc && has_debsrc) {
                    if (apt_token_list_has(types, "deb"))
                        aptsrc_note_range(st, file, stanza_start, i - 1, types_line);
                    else
                        aptsrc_note_range(st, file, stanza_start, i - 1, -1);
                }
            }
            stanza_start = -1;
            uris[0] = suites[0] = types[0] = trusted[0] = '\0';
            trusted_set = 0;
            enabled = 1;
            types_line = -1;
            last_key = 0;
            continue;
        }
        if (stanza_start < 0) stanza_start = i;
        char v[1024];
        if (apt_kv_colon(lines[i], "URIs", v, sizeof(v))) { snprintf(uris, sizeof(uris), "%s", v); last_key = 1; }
        else if (apt_kv_colon(lines[i], "Suites", v, sizeof(v))) { snprintf(suites, sizeof(suites), "%s", v); last_key = 2; }
        else if (apt_kv_colon(lines[i], "Types", v, sizeof(v))) { snprintf(types, sizeof(types), "%s", v); types_line = i; last_key = 3; }
        else if (apt_kv_colon(lines[i], "Trusted", v, sizeof(v))) { snprintf(trusted, sizeof(trusted), "%s", v); trusted_set = 1; last_key = 0; }
        else if (apt_kv_colon(lines[i], "Enabled", v, sizeof(v))) {
            /* 无法识别的值 fail-closed 按停用（V2），记文件供 WARN。 */
            int b;
            if (ccs_parse_bool(v, &b)) enabled = b;
            else {
                enabled = 0;
                aptsrc_note_file(&st->bad_enabled, file);
            }
            last_key = 0;
        } else if ((lines[i][0] == ' ' || lines[i][0] == '\t') && last_key != 0) {
            const char *cv = lines[i];
            while (*cv == ' ' || *cv == '\t') cv++;
            char *dst = last_key == 1 ? uris : last_key == 2 ? suites : types;
            size_t dl = strlen(dst), cl = strlen(cv);
            int join_direct = dl > 0 && (dst[dl - 1] == '.' || dst[dl - 1] == '/' || dst[dl - 1] == '-');
            if (dl + 1 + cl < 1024) {
                if (join_direct) snprintf(dst + dl, 1024 - dl, "%s", cv);
                else { dst[dl] = ' '; snprintf(dst + dl + 1, 1024 - dl - 1, "%s", cv); }
            }
        } else last_key = 0;
    }
    free_lines(lines, n);
}

static void aptsrc_collect(struct aptsrc_state *st)
{
    memset(st, 0, sizeof(*st));
    struct strvec files = {0};
    if (file_exists("/etc/apt/sources.list")) sv_push_dup(&files, "/etc/apt/sources.list");
    struct strvec d = {0};
    collect_dir_files("/etc/apt/sources.list.d", ".list", &d, 128);
    for (size_t i = 0; i < d.n; i++) {
        const char *base = strrchr(d.v[i], '/');
        base = base ? base + 1 : d.v[i];
        if (strcmp(base, "mint-audit-offline.list") == 0) continue;
        sv_push(&files, d.v[i]);
        d.v[i] = NULL;
    }
    sv_free(&d);
    struct strvec d2 = {0};
    collect_dir_files("/etc/apt/sources.list.d", ".sources", &d2, 128);
    for (size_t i = 0; i < d2.n; i++) sv_push(&files, d2.v[i]);
    free(d2.v);
    int f_trusted = cfg_get_bool("linux.updates", "apt_flag_trusted", 1);
    int f_cdrom = cfg_get_bool("linux.updates", "apt_flag_cdrom", 1);
    int f_debsrc = cfg_get_bool("linux.updates", "apt_flag_debsrc", 1);
    for (size_t i = 0; i < files.n; i++) {
        char *c = NULL;
        if (read_file(files.v[i], &c) != 0) continue;
        if (ends_with(files.v[i], ".sources")) {
            aptsrc_collect_sources(st, c, files.v[i], f_trusted, f_cdrom, f_debsrc);
            free(c);
            continue;
        }
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int j = 0; j < n; j++) {
            if (!line_is_data(lines[j])) continue;
            if (apt_legacy_line_has_security(lines[j])) st->has_security = 1;
            if (f_trusted && apt_legacy_trusted_bad(lines[j])) {
                aptsrc_note_file(&st->bad_trusted, files.v[i]);
                aptsrc_note_range(st, files.v[i], j, j, -1);
            }
            const char *p = lines[j];
            while (*p == ' ' || *p == '\t') p++;
            int is_src = strncmp(p, "deb-src", 7) == 0;
            if (f_debsrc && is_src) {
                aptsrc_note_file(&st->bad_debsrc, files.v[i]);
                aptsrc_note_range(st, files.v[i], j, j, -1);
            }
            if (f_cdrom && (strncmp(p, "deb ", 4) == 0 || strncmp(p, "deb\t", 4) == 0 ||
                            strncmp(p, "deb-src ", 8) == 0 || strncmp(p, "deb-src\t", 8) == 0)) {
                /* URI token（跳过 [选项]）以 cdrom: 开头才算 */
                const char *q = p + (is_src ? 7 : 3);
                while (*q == ' ' || *q == '\t') q++;
                if (*q == '[') {
                    const char *close = strchr(q, ']');
                    if (close) { q = close + 1; while (*q == ' ' || *q == '\t') q++; }
                }
                if (strncmp(q, "cdrom:", 6) == 0) {
                    aptsrc_note_file(&st->bad_cdrom, files.v[i]);
                    aptsrc_note_range(st, files.v[i], j, j, -1);
                }
            }
        }
        free_lines(lines, n);
        free(c);
    }
    sv_free(&files);
    char **names = NULL;
    size_t nn = 0;
    char *adir = rp_alloc("/etc/apt/auth.conf.d");
    if (eng_listdir(adir, &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            char *p = str_fmt("/etc/apt/auth.conf.d/%s", names[i]);
            char *rp = rp_alloc(p);
            struct stat sb;
            if (lstat(rp, &sb) == 0 && S_ISREG(sb.st_mode) &&
                (sb.st_mode & 07777) != 0600)
                sv_push_dup(&st->bad_auth, p);
            free(rp);
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    free(adir);
}

static int scan_apt_sources(struct findings *out)
{
    /* 本地 rogue 包（local/now 且非发行版组件） */
    char *aout = NULL;
    const char *aav[] = {"apt", "list", "--installed", NULL};
    if (run_cap(aav, &aout) == 0 && aout) {
        int n = 0;
        char **lines = split_lines(aout, &n);
        struct strvec rogue = {0};
        for (int i = 0; i < n; i++) {
            if (!strstr(lines[i], "local") && !strstr(lines[i], ",now")) continue;
            char name[128];
            if (line_token(lines[i], 0, name, sizeof(name)) != 0) continue;
            char *slash = strchr(name, '/');
            if (slash) *slash = '\0';
            /* A-P2-11：豁免按包名精确/前缀判定，不再整行子串
             * （evil-mint-backdoor 类不再被 mint 子串豁免）。 */
            if (strcmp(name, "hexchat") == 0 ||
                strcmp(name, "local-apt-repo") == 0 ||
                strncmp(name, "mint-", 5) == 0 ||
                strcmp(name, "mint") == 0) continue;
            sv_push_dup(&rogue, name);
        }
        if (rogue.n) {
            char *j = cap_join(rogue.v, (int)rogue.n, 8);
            findings_add(out, F_WARN, "存在本地安装的非仓库包（rogue local）：%s", j);
            free(j);
        }
        sv_free(&rogue);
        free_lines(lines, n);
    }
    free(aout);
    struct aptsrc_state st;
    aptsrc_collect(&st);
    if (st.bad_trusted.n)
        findings_add(out, F_FAIL, "软件源含 trusted=yes 类选项（绕过签名校验）：%s",
                     st.bad_trusted.v[0]);
    for (size_t i = 0; i < st.bad_enabled.n; i++)
        findings_add(out, F_WARN, "软件源 Enabled 值无法识别：%s（已按停用处理、该段不计入有效源，请人工确认）",
                     st.bad_enabled.v[i]);
    if (st.bad_cdrom.n)
        findings_add(out, F_FAIL, "软件源含 cdrom: 条目（离线介质源）：%s", st.bad_cdrom.v[0]);
    if (st.bad_debsrc.n)
        findings_add(out, F_FAIL, "软件源启用了 deb-src（源码源）：%s", st.bad_debsrc.v[0]);
    if (cfg_get_bool("linux.updates", "apt_require_security", 1) && !st.has_security)
        findings_add(out, F_WARN, "软件源中无 security 安全更新源");
    /* apt.conf.d 危险开关 */
    struct strvec cf = {0};
    collect_dir_files("/etc/apt/apt.conf.d", NULL, &cf, 128);
    for (size_t i = 0; i < cf.n; i++) {
        char *c = NULL;
        if (read_file(cf.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int j = 0; j < n; j++) {
            if (!line_is_data(lines[j])) continue;
            if (apt_conf_bool_bad(lines[j]))
                findings_add(out, F_FAIL, "%s 含关闭包校验的 APT 开关", cf.v[i]);
        }
        free_lines(lines, n);
        free(c);
    }
    sv_free(&cf);
    if (st.bad_auth.n) {
        char *j = cap_join(st.bad_auth.v, (int)st.bad_auth.n, 5);
        findings_add(out, F_FAIL, "apt 凭据文件权限不为 600：%s", j);
        free(j);
    }
    /* trusted.gpg.d 非包文件 */
    {
        const char *tav[] = {"dpkg-query", "-W", "-f=${Status}", "dpkg", NULL};
        char *tout = NULL;
        int have_dpkg = run_cap(tav, &tout) >= 0;
        free(tout);
        if (have_dpkg) {
            struct strvec gf = {0};
            collect_dir_files("/etc/apt/trusted.gpg.d", NULL, &gf, 64);
            for (size_t i = 0; i < gf.n; i++) {
                const char *av[] = {"dpkg", "-S", gf.v[i], NULL};
                char *o = NULL;
                int rc = run_cap(av, &o);
                free(o);
                if (rc != 0)
                    findings_add(out, F_WARN, "APT 信任密钥不属于任何软件包：%s", gf.v[i]);
            }
            sv_free(&gf);
        }
    }
    if (!st.bad_trusted.n && !st.bad_cdrom.n && !st.bad_debsrc.n && !st.bad_auth.n &&
        !st.bad_enabled.n)
        findings_add(out, F_PASS, "软件源无异常");
    sv_free(&st.bad_trusted); sv_free(&st.bad_cdrom);
    sv_free(&st.bad_debsrc); sv_free(&st.bad_auth); sv_free(&st.bad_enabled);
    aptsrc_free_ranges(&st);
    return 0;
}

static int fix_apt_sources(struct txn *t)
{
    struct aptsrc_state st;
    aptsrc_collect(&st);
    int queued = 0;
    /* .list：静态锚定模式注释整行；.sources：按段范围整段注释或
     * 剥 Types 的 deb-src token（P1-7，绝不单行注释损坏段）。 */
    /* trusted 坏行/坏段一律走下方行范围整行/整段注释（V2：trusted=on
     * 等取值与大小写变体无法用静态 ERE 穷举，按解析行号精确注释）。 */
    /* cdrom/deb-src/trusted 坏行与坏段一律走下方行范围注释：
     * 同一文件只排一个整文件 FS_WRITE，避免 FS_COMMENT 与 FS_WRITE
     * 同文件多动作互相覆盖（2026-12-12m V2 同类修复时实测）。 */
    struct strvec done = {0};
    for (int i = 0; i < st.n_ranges; i++) {
        const char *f = st.ranges[i].file;
        int seen = 0;
        for (size_t k = 0; k < done.n; k++)
            if (strcmp(done.v[k], f) == 0) seen = 1;
        if (seen) continue;
        char *c = NULL;
        if (read_file(f, &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        struct sbuf sb; sb_init(&sb);
        for (int j = 0; j < n; j++) {
            int comment = 0, strip_types = 0;
            for (int r = 0; r < st.n_ranges; r++) {
                if (strcmp(st.ranges[r].file, f) != 0) continue;
                if (st.ranges[r].strip_types_line == j) strip_types = 1;
                else if (st.ranges[r].strip_types_line < 0 &&
                         j >= st.ranges[r].start && j <= st.ranges[r].end) comment = 1;
            }
            if (strip_types) {
                /* Types: deb deb-src -> Types: deb */
                char *copy = xstrdup(lines[j]);
                struct sbuf nb; sb_init(&nb);
                sb_add(&nb, "Types:");
                char *colon = strchr(copy, ':');
                char *save = NULL;
                for (char *tk = strtok_r(colon ? colon + 1 : copy, " \t", &save);
                     tk; tk = strtok_r(NULL, " \t", &save))
                    if (strcmp(tk, "deb-src") != 0) sb_addf(&nb, " %s", tk);
                sb_addf(&sb, "%s\n", nb.buf ? nb.buf : "Types: deb");
                sb_free(&nb);
                free(copy);
            } else if (comment && line_is_data(lines[j])) {
                sb_addf(&sb, "#%s\n", lines[j]);
            } else {
                sb_addf(&sb, "%s\n", lines[j]);
            }
        }
        free_lines(lines, n);
        free(c);
        if (sb.buf) {
            char *rp = rp_alloc(f);
            txn_queue_fs_write_nofollow(t, rp, sb.buf);
            free(rp);
            sv_push_dup(&done, f);
            queued = 1;
        }
        sb_free(&sb);
    }
    sv_free(&done);
    for (size_t i = 0; i < st.bad_auth.n; i++) {
        char *rp = rp_alloc(st.bad_auth.v[i]);
        q_step3(t, "chmod", "600", rp, ONFAIL_ABORT, 1);
        free(rp);
        queued = 1;
    }
    sv_free(&st.bad_trusted); sv_free(&st.bad_cdrom);
    sv_free(&st.bad_debsrc); sv_free(&st.bad_auth); sv_free(&st.bad_enabled);
    aptsrc_free_ranges(&st);
    return queued ? 0 : 2;
}

/* ================= v1-40. firewall 防火墙启用与默认策略 ================= */
/* P1-13：CP Answer Key（Debian Q13 / Mint Q17）明确要求 UFW 本身
 * 启用，nftables/iptables 活跃不能替代。require_ufw 由 CP profile
 * expected_values 或 [linux.firewall] require_ufw 声明；未声明时
 * 保持通用语义（任一后端活跃即 PASS）。 */
static int firewall_require_ufw(void)
{
    const char *ev = profile_expected_value("firewall", "require_ufw");
    int def = 0;
    if (ev && *ev) { int b; if (ccs_parse_bool(ev, &b)) def = b; }
    return cfg_get_bool("linux.firewall", "require_ufw", def);
}

static int scan_firewall(struct findings *out)
{
    const char *backend = cfg_get("linux.firewall", "backend");
    if (!backend || !*backend) backend = "auto";
    int require_ufw = firewall_require_ufw() || strcmp(backend, "ufw") == 0;
    int try_ufw = strcmp(backend, "auto") == 0 || strcmp(backend, "ufw") == 0;
    int try_nft = strcmp(backend, "auto") == 0 || strcmp(backend, "nftables") == 0;
    int try_ipt = strcmp(backend, "auto") == 0 || strcmp(backend, "iptables") == 0;
    if (try_ufw) {
        char *sout = NULL;
        const char *av[] = {"ufw", "status", NULL};
        int rc = run_cap(av, &sout);
        /* A-P2-10：rc≠0 或无行首 Status: 行（非 root/本地化）→ UNSUPPORTED，
         * 不误报未启用；判定锚定行首，子串不算。 */
        int has_status = 0, is_active = 0;
        if (sout) {
            int nl = 0; char **ls = split_lines(sout, &nl);
            for (int i = 0; i < nl; i++) {
                if (strncmp(ls[i], "Status:", 7) == 0) {
                    has_status = 1;
                    const char *v = ls[i] + 7;
                    while (*v == ' ' || *v == '\t') v++;
                    if (strncmp(v, "active", 6) == 0 &&
                        (v[6] == '\0' || v[6] == ' ' || v[6] == '\t')) is_active = 1;
                }
            }
            free_lines(ls, nl);
        }
        if (rc != 0 || !has_status) {
            if (file_exists("/usr/sbin/ufw") || file_exists("/usr/bin/ufw")) {
                findings_add(out, F_UNSUPPORTED,
                             "ufw status 无法判定（rc=%d%s，需 root 且 LC_ALL=C 输出）",
                             rc, has_status ? "" : "，无 Status 行");
                free(sout);
                return 0;
            }
            /* ufw 未安装：落入下方 FAIL 路径，fix 才会安装+启用 */
            free(sout);
            sout = NULL;
        }
        if (sout) {
            if (is_active)
                findings_add(out, F_PASS, "ufw 已启用");
            else
                findings_add(out, F_FAIL, "ufw 未启用（Status 非 active）");
            free(sout);
            char *vout = NULL;
            const char *vv[] = {"ufw", "status", "verbose", NULL};
            if (run_cap(vv, &vout) == 0 && vout) {
                const char *din = cfg_get("linux.firewall", "default_incoming");
                if (!din || !*din) din = "deny";
                const char *dout = cfg_get("linux.firewall", "default_outgoing");
                if (!dout || !*dout) dout = "allow";
                /* "Default: deny (incoming), allow (outgoing), ..."
                 * A-P1-10：策略词与括号间有空格，先跳过空格再向左
                 * 取词（旧代码提取恒空，default allow 假 PASS）。 */
                const char *dp = strstr(vout, "Default:");
                if (dp) {
                    char inb[32] = "", outb[32] = "", rout[32] = "";
                    const char *marks[3] = {"(incoming)", "(outgoing)", "(routed)"};
                    char *dsts[3] = {inb, outb, rout};
                    for (int mi = 0; mi < 3; mi++) {
                        const char *ip = strstr(dp, marks[mi]);
                        if (!ip) continue;
                        const char *e = ip;
                        while (e > dp && (e[-1] == ' ' || e[-1] == '\t')) e--;
                        const char *st = e;
                        while (st > dp && st[-1] != ' ' && st[-1] != '\t' &&
                               st[-1] != ':' && st[-1] != ',') st--;
                        size_t wl = (size_t)(e - st);
                        if (wl > 31) wl = 31;
                        memcpy(dsts[mi], st, wl);
                        dsts[mi][wl] = '\0';
                    }
                    if (*inb && strcasecmp(inb, din) != 0)
                        findings_add(out, F_FAIL, "ufw 默认入站策略为 %s（基线 %s）", inb, din);
                    if (*outb && strcasecmp(outb, dout) != 0)
                        findings_add(out, F_WARN, "ufw 默认出站策略为 %s（基线 %s）", outb, dout);
                    const char *drout = cfg_get("linux.firewall", "default_routed");
                    if (!drout || !*drout) drout = "disabled";
                    if (*rout && strcasecmp(rout, drout) != 0)
                        findings_add(out, F_WARN, "ufw 默认转发策略为 %s（基线 %s）", rout, drout);
                    if (!*inb)
                        findings_add(out, F_WARN, "ufw Default 行无法解析入站策略，须人工核查");
                }
                if (!strstr(vout, "Logging: on"))
                    findings_add(out, F_WARN, "ufw 日志未开启（Logging 非 on）");
                free(vout);
            }
            char *v6 = NULL;
            char *defc = NULL;
            if (read_file("/etc/default/ufw", &defc) == 0) {
                v6 = kv_find2(defc, "IPV6", 0);
                if (!v6 || strcmp(v6, "yes") != 0)
                    findings_add(out, F_WARN, "/etc/default/ufw 未设置 IPV6=yes（IPv6 可能绕过规则）");
                free(v6);
                free(defc);
            }
            return 0;
        }
        free(sout);
        if (strcmp(backend, "ufw") == 0 && !firewall_require_ufw()) {
            findings_add(out, F_FAIL, "指定 ufw 后端但 ufw 不可用");
            return 0;
        }
        /* require_ufw 时不 return：继续收集 nft/iptables 次要证据，
         * 最终仍 FAIL（见下方），fix 才会安装+启用 ufw。 */
    }
    if (try_nft) {
        char *nout = NULL;
        const char *av[] = {"nft", "list", "ruleset", NULL};
        int rc = run_cap(av, &nout);
        if (rc >= 0 && nout) {
            int hooks = 0;
            const char *p = nout;
            while ((p = strstr(p, "hook input")) != NULL) { hooks++; p += 10; }
            if (hooks > 0 && !require_ufw)
                findings_add(out, F_PASS, "nftables 已加载含 input 钩子的规则集");
            else if (hooks > 0)
                findings_add(out, F_WARN, "nftables 规则集活跃（次要证据），但 Answer Key 要求 UFW 本身启用");
            else
                findings_add(out, F_WARN, "nftables 规则集无 input 钩子（未实际过滤入站）");
            free(nout);
            if (!require_ufw) return 0;
            findings_add(out, F_FAIL, "UFW 未启用/不可用（require_ufw：nftables 活跃不能替代 UFW）");
            return 0;
        }
        free(nout);
    }
    if (try_ipt) {
        char *iout = NULL;
        const char *av[] = {"iptables", "-L", "INPUT", "-n", NULL};
        int rc = run_cap(av, &iout);
        if (rc >= 0 && iout) {
            if ((strstr(iout, "policy DROP") || strstr(iout, "policy REJECT")) && !require_ufw)
                findings_add(out, F_PASS, "iptables INPUT 链默认策略为 DROP/REJECT");
            else if (strstr(iout, "policy DROP") || strstr(iout, "policy REJECT"))
                findings_add(out, F_WARN, "iptables INPUT 策略为 DROP/REJECT（次要证据），但 Answer Key 要求 UFW 本身启用");
            else
                findings_add(out, F_WARN, "iptables INPUT 链默认策略非 DROP/REJECT");
            free(iout);
            if (!require_ufw) return 0;
            findings_add(out, F_FAIL, "UFW 未启用/不可用（require_ufw：iptables 活跃不能替代 UFW）");
            return 0;
        }
        free(iout);
    }
    findings_add(out, F_FAIL, require_ufw ? "UFW 未启用/不可用（require_ufw），且未检测到 nftables/iptables 次要证据" : "未检测到任何防火墙（ufw/nftables/iptables）");
    return 0;
}

static int fix_firewall(struct txn *t)
{
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) return 2;
    /* 注：bash fix_firewall 先调用 fix_firewall_rules 清理宽松规则；
     * C 版 firewall_rules 为独立检查项，此处不跨项调用（报告中注明）。 */
    const char *pkgs[] = {"ufw"};
    const char *ldd = cfg_get("core", "local_deb_dir");
    txn_queue_pkg_install(t, pkgs, 1, (ldd && *ldd) ? ldd : NULL);
    const char *din = cfg_get("linux.firewall", "default_incoming");
    if (!din || !*din) din = "deny";
    const char *dout = cfg_get("linux.firewall", "default_outgoing");
    if (!dout || !*dout) dout = "allow";
    q_step4(t, "ufw", "default", din, "incoming", ONFAIL_ABORT, 1);
    q_step4(t, "ufw", "default", dout, "outgoing", ONFAIL_ABORT, 1);
    txn_queue_fs_set(t, RP("/etc/default/ufw"), "DEFAULT_FORWARD_POLICY",
                     "DEFAULT_FORWARD_POLICY=\"DROP\"");
    /* B-P1-1：启用前放行关键服务端口（sshd 实际端口、Mint vsftpd
     * 21+被动段、required_services 映射、配置 allow_ports），
     * 不再只放行 22/tcp 就 --force enable 封死关键服务。 */
    struct strvec all = {0};
    fw_critical_ports_v1(&all);
    for (size_t i = 0; i < all.n; i++)
        q_step3(t, "ufw", "allow", all.v[i], ONFAIL_ABORT, 1);
    sv_free(&all);
    /* E-P1-4：被动段钉回 vsftpd.conf，与放行段一致。 */
    ccs_vsftpd_pin_pasv(t);
    /* E-P1-8：IPV6=yes 须在 enable 前写入，否则 enable 时 ufw 不
     * 管理 ip6tables，事后改配置不 reload 时 IPv6 面未受管而
     * scan 按配置报 PASS。enable 后再 reload 一次兜底已 active
     * 情形（reload 幂等）。 */
    if (eng_exists(RP("/etc/default/ufw")))
        txn_queue_fs_set(t, RP("/etc/default/ufw"), "IPV6", "IPV6=yes");
    q_step3(t, "ufw", "logging", "on", ONFAIL_CONTINUE, 0);
    q_step3(t, "ufw", "--force", "enable", ONFAIL_ABORT, 1);
    q_step2(t, "ufw", "reload", ONFAIL_CONTINUE, 0);
    return 0;
}

/* ================= v1-42. hosts 劫持与期望条目 ================= */
static void hosts_parse(struct findings *out, struct strvec *missing,
                        struct strvec *watch_lines, int *allow_bad)
{
    int nwatch = 0, nextra = 0;
    char **watch = cfg_get_list("linux.network", "hosts_watch_domains", &nwatch);
    char **extra_names = cfg_get_list("linux.network", "hosts_allow_extra_names", &nextra);
    const char *raw = cfg_get("linux.network", "hosts_expected_lines");
    struct strvec expected = {0};
    if (raw && *raw) {
        char *copy = xstrdup(raw);
        char *save = NULL;
        for (char *tk = strtok_r(copy, ";", &save); tk; tk = strtok_r(NULL, ";", &save)) {
            char *tt = trim(tk);
            if (*tt) sv_push_dup(&expected, tt);
        }
        free(copy);
    }
    char *content = NULL;
    if (read_file("/etc/hosts", &content) != 0) content = xstrdup("");
    int n = 0;
    char **lines = split_lines(content, &n);
    for (size_t i = 0; i < expected.n; i++) {
        int found = 0;
        for (int j = 0; j < n; j++) {
            char *a = xstrdup(expected.v[i]);
            char *b = xstrdup(lines[j]);
            if (strcmp(trim(a), trim(b)) == 0) found = 1;
            free(a); free(b);
        }
        if (!found) sv_push_dup(missing, expected.v[i]);
    }
    char hostname[256] = "";
    gethostname(hostname, sizeof(hostname) - 1);
    struct strvec uncon = {0};
    for (int j = 0; j < n; j++) {
        if (!line_is_data(lines[j])) continue;
        char tok[256];
        int k = 1;
        while (line_token(lines[j], k, tok, sizeof(tok)) == 0) {
            k++;
            if (tok[0] == '#') break;
            if (watch && list_has(watch, nwatch, tok)) {
                sv_push_dup(watch_lines, lines[j]);
                continue;
            }
            int allowed = strcmp(tok, "localhost") == 0 ||
                          strcmp(tok, "localhost.localdomain") == 0 ||
                          strcmp(tok, "broadcasthost") == 0 ||
                          strncmp(tok, "ip6-", 4) == 0 ||
                          (hostname[0] && strcmp(tok, hostname) == 0) ||
                          (extra_names && list_has(extra_names, nextra, tok));
            if (!allowed) sv_push_dup(&uncon, lines[j]);
        }
    }
    int uncon_n = (int)uncon.n;
    if (out) {
        if (missing->n) {
            char *j = cap_join(missing->v, (int)missing->n, 5);
            findings_add(out, F_WARN, "/etc/hosts 缺少期望条目：%s", j);
            free(j);
        }
        if (watch_lines->n) {
            char *j = cap_join(watch_lines->v, (int)watch_lines->n, 5);
            findings_add(out, F_FAIL, "/etc/hosts 含被劫持域名解析：%s", j);
            free(j);
        } else if (uncon_n) {
            char *j = cap_join(uncon.v, uncon_n, 5);
            findings_add(out, F_WARN, "/etc/hosts 含非常规条目（请人工核对）：%s", j);
            free(j);
        }
    }
    sv_free(&uncon);
    /* hosts.allow 全放行 */
    *allow_bad = 0;
    char *ac = NULL;
    if (read_file("/etc/hosts.allow", &ac) == 0) {
        int an = 0;
        char **alines = split_lines(ac, &an);
        for (int j = 0; j < an; j++)
            if (line_is_data(alines[j]) &&
                ere_match("^[[:space:]]*(ALL|sshd)[[:space:]]*:[[:space:]]*ALL", alines[j], 0))
                *allow_bad = 1;
        free_lines(alines, an);
        free(ac);
    }
    if (out && *allow_bad)
        findings_add(out, F_FAIL, "/etc/hosts.allow 含 (ALL|sshd): ALL 全放行规则");
    if (out && !missing->n && !watch_lines->n && !uncon_n && !*allow_bad)
        findings_add(out, F_PASS, "/etc/hosts 无劫持与异常条目");
    free_lines(lines, n);
    free(content);
    sv_free(&expected);
    cfg_free_list(watch, nwatch);
    cfg_free_list(extra_names, nextra);
}

static int scan_hosts(struct findings *out)
{
    struct strvec missing = {0}, watch_lines = {0};
    int allow_bad = 0;
    hosts_parse(out, &missing, &watch_lines, &allow_bad);
    sv_free(&missing); sv_free(&watch_lines);
    return 0;
}

static int fix_hosts(struct txn *t)
{
    struct strvec missing = {0}, watch_lines = {0};
    int allow_bad = 0;
    hosts_parse(NULL, &missing, &watch_lines, &allow_bad);
    int queued = 0;
    for (size_t i = 0; i < missing.n; i++) {
        txn_queue_fs_append(t, RP("/etc/hosts"), missing.v[i]);
        queued = 1;
    }
    if (destructive() && watch_lines.n) {
        int nwatch = 0;
        char **watch = cfg_get_list("linux.network", "hosts_watch_domains", &nwatch);
        struct sbuf pat;
        sb_init(&pat);
        sb_add(&pat, "^([^#]*[[:space:]])(");
        for (int i = 0; i < nwatch; i++) {
            if (i) sb_add(&pat, "|");
            char *esc = ere_escape_dup_v1(watch[i]);
            sb_add(&pat, esc);
            free(esc);
        }
        sb_add(&pat, ")([[:space:]]|$)");
        txn_queue_fs_comment(t, RP("/etc/hosts"), pat.buf ? pat.buf : "");
        sb_free(&pat);
        cfg_free_list(watch, nwatch);
        queued = 1;
    }
    if (destructive() && allow_bad) {
        txn_queue_fs_comment(t, RP("/etc/hosts.allow"),
                             "^[[:space:]]*(ALL|sshd)[[:space:]]*:[[:space:]]*ALL");
        queued = 1;
    }
    sv_free(&missing); sv_free(&watch_lines);
    return queued ? 0 : 2;
}

/* ================= v1-43. resolv DNS 配置比对 ================= */
static int scan_resolv(struct findings *out)
{
    int nexp = 0;
    char **expected = cfg_get_list("linux.network", "expected_dns", &nexp);
    if (!expected || nexp == 0) {
        /* D-P2-17：无基线未比对不得计 PASS（checklist 通过数虚高）。 */
        findings_add(out, F_WARN, "未配置 expected_dns 基线，未做 DNS 比对（不计通过）");
        cfg_free_list(expected, nexp);
        return 0;
    }
    struct strvec actual = {0};
    char *c = NULL;
    if (read_file("/etc/resolv.conf", &c) == 0) {
        int n = 0;
        char **lines = split_lines(c, &n);
        for (int i = 0; i < n; i++) {
            char t0[32], t1[128];
            if (line_token(lines[i], 0, t0, sizeof(t0)) == 0 &&
                strcmp(t0, "nameserver") == 0 &&
                line_token(lines[i], 1, t1, sizeof(t1)) == 0)
                sv_push_dup(&actual, t1);
        }
        free_lines(lines, n);
        free(c);
    }
    struct strvec extra = {0}, missing = {0};
    for (size_t i = 0; i < actual.n; i++)
        if (!list_has(expected, nexp, actual.v[i])) sv_push_dup(&extra, actual.v[i]);
    for (int i = 0; i < nexp; i++)
        if (!list_has(actual.v, (int)actual.n, expected[i])) sv_push_dup(&missing, expected[i]);
    if (extra.n) {
        char *j = cap_join(extra.v, (int)extra.n, 5);
        findings_add(out, F_WARN, "存在基线外 DNS 服务器：%s", j);
        free(j);
    }
    if (missing.n) {
        char *j = cap_join(missing.v, (int)missing.n, 5);
        findings_add(out, F_WARN, "缺少基线 DNS 服务器：%s", j);
        free(j);
    }
    if (!extra.n && !missing.n)
        findings_add(out, F_PASS, "DNS 配置与基线一致");
    sv_free(&extra); sv_free(&missing); sv_free(&actual);
    cfg_free_list(expected, nexp);
    return 0;
}

static int fix_resolv(struct txn *t)
{
    int nexp = 0;
    char **expected = cfg_get_list("linux.network", "expected_dns", &nexp);
    if (!expected || nexp == 0) { cfg_free_list(expected, nexp); return 2; }
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < nexp; i++) sb_addf(&sb, "nameserver %s\n", expected[i]);
    txn_queue_fs_write(t, RP("/etc/resolv.conf"), sb.buf ? sb.buf : "");
    sb_free(&sb);
    cfg_free_list(expected, nexp);
    return 0;
}

/* ================= v1-44. sshd 配置基线 ================= */
static const char *SSHD_BANNER_TEXT =
    "Authorized access only. All activity on this system may be monitored and reported.\n";

struct sshd_param { const char *name; const char *def; };
static const struct sshd_param SSHD_PARAMS[] = {
    {"PermitRootLogin", "no"}, {"PasswordAuthentication", "no"},
    {"KbdInteractiveAuthentication", "no"}, {"PermitEmptyPasswords", "no"},
    {"X11Forwarding", "no"}, {"MaxAuthTries", "4"},
    {"ClientAliveInterval", "300"}, {"ClientAliveCountMax", "2"},
    {"AllowTcpForwarding", "no"}, {"HostbasedAuthentication", "no"},
    {"IgnoreRhosts", "yes"}, {"LoginGraceTime", "60"},
    {"PermitUserEnvironment", "no"}, {"AllowAgentForwarding", "no"},
    {"UsePAM", "yes"}, {"UseDNS", "no"}, {"PermitTunnel", "no"},
    {"GatewayPorts", "no"}, {"PrintMotd", "no"}, {"StrictModes", "yes"},
    {"GSSAPIAuthentication", "no"}, {"KerberosAuthentication", "no"},
    {"LogLevel", "INFO"}, {"MaxStartups", "10:30:60"},
    {"TCPKeepAlive", "no"}, {"MaxSessions", "10"}, {"Banner", "/etc/issue.net"},
    {"AllowUsers", ""}, {"AllowGroups", ""}, {"DenyUsers", ""}, {"DenyGroups", ""},
    {NULL, NULL}
};
#define SSHD_NPARAMS 31

/* want 解析：配置键 sshd_<Param> 存在（含空）时以配置为准，缺失用 bash 默认；
 * want 为空串表示该参数不判定。返回 malloc'd（可能为空串），调用方 free。 */
static char *sshd_want(const struct sshd_param *p)
{
    char key[64];
    snprintf(key, sizeof(key), "sshd_%s", p->name);
    const char *raw = cfg_get("linux.ssh", key);
    if (raw) return xstrdup(raw);
    return xstrdup(p->def);
}

/* sshd 配置按 Include 实际展开（deep11 E-P1-3/E-P2-4）：旧口径
 * 无条件 dropins 在前、主文件在后，无 Include 时误读 dropin、
 * Include 在文件尾时误判首值、fix 写 00-mint-audit.conf 排不赢
 * 00-aaa.conf。现按 sshd 语义在 Include 行处内联展开（glob 字典
 * 序、相对模式按当前文件目录、递归 ≤4 层、防环），关键字首现
 * 生效，fix 改写生效源文件本身。路径均为未 RP 化的绝对路径。 */
struct sshd_entry {
    char *line;
    char *src;
    int src_line; /* 在 src 文件内的行下标 */
};
static void sshd_expand_v1(struct sshd_entry **ents, int *n, int *cap,
                           const char *path, int depth, struct strvec *seen)
{
    if (depth > 4) return;
    for (size_t i = 0; i < seen->n; i++)
        if (strcmp(seen->v[i], path) == 0) return;
    sv_push_dup(seen, path);
    char *content = NULL;
    if (read_file(path, &content) != 0) return;
    int nl = 0;
    char **lines = split_lines(content, &nl);
    for (int i = 0; i < nl; i++) {
        const char *p = lines[i];
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, "Include", 7) == 0 &&
            (p[7] == ' ' || p[7] == '\t' || p[7] == '=')) {
            const char *pat = p + 7;
            while (*pat == ' ' || *pat == '\t' || *pat == '=') pat++;
            char patbuf[PATH_MAX];
            snprintf(patbuf, sizeof(patbuf), "%s", pat);
            char *t = trim(patbuf);
            char *save = NULL;
            for (char *one = strtok_r(t, " \t", &save); one;
                 one = strtok_r(NULL, " \t", &save)) {
                char *full = NULL;
                if (one[0] == '/') full = xstrdup(one);
                else {
                    const char *slash = strrchr(path, '/');
                    full = slash
                        ? str_fmt("%.*s/%s", (int)(slash - path), path, one)
                        : xstrdup(one);
                }
                char *slash = strrchr(full, '/');
                if (slash && strpbrk(slash + 1, "*?[") != NULL) {
                    char *dir = xstrndup(full, (size_t)(slash - full));
                    const char *base = slash + 1;
                    char **names = NULL;
                    size_t nn = 0;
                    if (eng_listdir(RP(dir), &names, &nn) == 0) {
                        for (size_t k = 0; k < nn; k++) {
                            if (fnmatch(base, names[k], 0) != 0) continue;
                            char *fp = str_fmt("%s/%s", dir, names[k]);
                            sshd_expand_v1(ents, n, cap, fp, depth + 1, seen);
                            free(fp);
                        }
                        eng_listdir_free(names, nn);
                    }
                    free(dir);
                } else {
                    sshd_expand_v1(ents, n, cap, full, depth + 1, seen);
                }
                free(full);
            }
            continue;
        }
        if (*n == *cap) {
            *cap = *cap ? *cap * 2 : 64;
            *ents = xrealloc(*ents, (size_t)*cap * sizeof(struct sshd_entry));
        }
        (*ents)[*n].line = xstrdup(lines[i]);
        (*ents)[*n].src = xstrdup(path);
        (*ents)[*n].src_line = i;
        (*n)++;
    }
    free_lines(lines, nl);
    free(content);
}
static int sshd_entries_load(struct sshd_entry **ents_out)
{
    struct sshd_entry *ents = NULL;
    int n = 0, cap = 0;
    struct strvec seen = {0};
    sshd_expand_v1(&ents, &n, &cap, "/etc/ssh/sshd_config", 0, &seen);
    sv_free(&seen);
    *ents_out = ents;
    return n;
}
static void sshd_entries_free(struct sshd_entry *ents, int n)
{
    for (int i = 0; i < n; i++) {
        free(ents[i].line);
        free(ents[i].src);
    }
    free(ents);
}
/* 关键字/值切分： "Key value" 与 "Key=value" 均合法。val 为整段
 * trim 后文本（malloc'd 经 val_out，调用方 free）；注释/空行返回 0。 */
static int sshd_kv_v1(const char *line, char *key, size_t ksz, char **val_out)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    const char *st = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '=') p++;
    if (p == st) return 0;
    snprintf(key, ksz, "%.*s", (int)(p - st), st);
    while (*p == ' ' || *p == '\t' || *p == '=') p++;
    if (val_out) *val_out = xstrdup(trim((char *)p));
    return 1;
}

/* 全局首现值（Include 展开序、Match 内不计）；返回 malloc'd 或 NULL */
static char *sshd_static_value(const char *param)
{
    struct sshd_entry *ents = NULL;
    int n = sshd_entries_load(&ents);
    char *result = NULL;
    int in_match = 0;
    for (int i = 0; i < n && !result; i++) {
        char key[64];
        char *val = NULL;
        if (!sshd_kv_v1(ents[i].line, key, sizeof(key), &val)) continue;
        if (strcasecmp(key, "Match") == 0) {
            in_match = strcasecmp(val, "all") != 0;
            free(val);
            continue;
        }
        if (!in_match && strcasecmp(key, param) == 0) result = val;
        else free(val);
    }
    sshd_entries_free(ents, n);
    return result;
}
/* 全局首现的生效源文件（malloc'd）或 NULL（未设置） */
static char *sshd_param_source(const char *param)
{
    struct sshd_entry *ents = NULL;
    int n = sshd_entries_load(&ents);
    char *result = NULL;
    int in_match = 0;
    for (int i = 0; i < n && !result; i++) {
        char key[64];
        char *val = NULL;
        if (!sshd_kv_v1(ents[i].line, key, sizeof(key), &val)) continue;
        if (strcasecmp(key, "Match") == 0) {
            in_match = strcasecmp(val, "all") != 0;
            free(val);
            continue;
        }
        free(val);
        if (!in_match && strcasecmp(key, param) == 0)
            result = xstrdup(ents[i].src);
    }
    sshd_entries_free(ents, n);
    return result;
}

/* sshd -T 输出（仅在线模式、root、配置允许时）；返回 malloc'd 或 NULL */
static char *sshd_t_output(void)
{
    if (in_sandbox()) return NULL;
    if (!cfg_get_bool("linux.ssh", "sshd_use_t", 1)) return NULL;
    if (geteuid() != 0) return NULL;
    char *out = NULL;
    const char *av1[] = {"/usr/sbin/sshd", "-T", NULL};
    if (run_cap(av1, &out) == 0 && out) return out;
    free(out);
    out = NULL;
    const char *av2[] = {"sshd", "-T", NULL};
    if (run_cap(av2, &out) == 0 && out) return out;
    free(out);
    return NULL;
}

static char *sshd_effective(const char *param, const char *t_out)
{
    if (t_out) {
        int n = 0;
        char **lines = split_lines(t_out, &n);
        char *result = NULL;
        for (int i = 0; i < n && !result; i++) {
            char key[64];
            char *val = NULL;
            if (!sshd_kv_v1(lines[i], key, sizeof(key), &val)) continue;
            if (strcasecmp(key, param) == 0) result = val;
            else free(val);
        }
        free_lines(lines, n);
        return result;
    }
    return sshd_static_value(param);
}

static const char *sshd_default_for(const char *param)
{
    if (strcmp(param, "PermitRootLogin") == 0) return "prohibit-password";
    if (strcmp(param, "PasswordAuthentication") == 0 ||
        strcmp(param, "X11Forwarding") == 0 ||
        strcmp(param, "AllowTcpForwarding") == 0 ||
        strcmp(param, "AllowAgentForwarding") == 0 ||
        strcmp(param, "PermitUserEnvironment") == 0) return "yes";
    return NULL;
}

static void str_lower(char *s)
{
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

static void strip_quotes(char *s)
{
    size_t L = strlen(s);
    if (L >= 2 && ((s[0] == '"' && s[L - 1] == '"') || (s[0] == '\'' && s[L - 1] == '\''))) {
        memmove(s, s + 1, L - 2);
        s[L - 2] = '\0';
    }
}

#define SSHD_WEAK_RE "(cbc|arcfour|blowfish|hmac-md5|hmac-sha1-96|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|3des|ssh-rsa|ssh-dss)"

static int sshd_is_algo_param(const char *t0)
{
    return strcasecmp(t0, "Ciphers") == 0 || strcasecmp(t0, "MACs") == 0 ||
           strcasecmp(t0, "KexAlgorithms") == 0 ||
           strcasecmp(t0, "HostKeyAlgorithms") == 0 ||
           strcasecmp(t0, "PubkeyAcceptedAlgorithms") == 0;
}
static int sshd_akf_bad(const char *val)
{
    return !strstr(val, "authorized_keys");
}

static int scan_sshd(struct findings *out)
{
    if (!file_exists("/etc/ssh/sshd_config") && !exec_exists("/usr/sbin/sshd")) {
        findings_add(out, F_PASS, "未安装 sshd 且无 sshd_config，跳过");
        return 0;
    }
    char *t_out = sshd_t_output();
    struct strvec bad = {0};
    char *banner_want = NULL;
    /* deep10 A-P1-7/B-P1-2 + deep11 E-P1-7：cp scope 收窄覆盖
     * 参数面与 AuthorizedKeysFile/弱算法面——scope 下 AKF/弱算法
     * 只 WARN 且 fix 不写（中央 authorized_keys 布局被注释会把
     * 密钥只在中央文件的用户锁在 SSH 外）；AuthorizedKeysCommand
     * 任意发钥保留 FAIL 并明示与 scope 的关系。 */
    int scope_only = ev_is_v1("sshd", "scope", "permitrootlogin-only");
    int scope_warn = ev_is_v1("sshd", "scope", "warn-only");
    int scoped = scope_only || scope_warn;
    for (int i = 0; SSHD_PARAMS[i].name; i++) {
        if (scoped &&
            strcmp(SSHD_PARAMS[i].name, "PermitRootLogin") != 0 &&
            strcmp(SSHD_PARAMS[i].name, "PasswordAuthentication") != 0 &&
            strcmp(SSHD_PARAMS[i].name, "KbdInteractiveAuthentication") != 0)
            continue;
        char *want = sshd_want(&SSHD_PARAMS[i]);
        if (!*want) { free(want); continue; }
        if (strcmp(SSHD_PARAMS[i].name, "Banner") == 0) banner_want = xstrdup(want);
        char *cur = sshd_effective(SSHD_PARAMS[i].name, t_out);
        char curbuf[256];
        if (!cur) {
            const char *d = sshd_default_for(SSHD_PARAMS[i].name);
            snprintf(curbuf, sizeof(curbuf), "%s", d ? d : "(默认)");
        } else {
            snprintf(curbuf, sizeof(curbuf), "%s", cur);
        }
        free(cur);
        strip_quotes(curbuf);
        char wl[256], cl[256];
        snprintf(wl, sizeof(wl), "%s", want);
        snprintf(cl, sizeof(cl), "%s", curbuf);
        str_lower(wl); str_lower(cl);
        if (strcmp(wl, cl) != 0) {
            int warn_only = scope_warn ||
                (scoped && strcmp(SSHD_PARAMS[i].name, "PermitRootLogin") != 0);
            if (warn_only)
                findings_add(out, F_WARN, "sshd %s=%s（基线 %s；cp 画像只提示不修复，避免锁死 SSH）",
                             SSHD_PARAMS[i].name, curbuf, want);
            else
                sv_push(&bad, str_fmt("%s=%s（应 %s）", SSHD_PARAMS[i].name, curbuf, want));
        }
        free(want);
    }
    if (bad.n) {
        char *j = cap_join(bad.v, (int)bad.n, 15);
        findings_add(out, F_FAIL, "SSH 配置不符合基线：%s", j);
        free(j);
    } else if (scope_warn) {
        /* 建议17：warn-only 不得同屏 WARN 与 PASS「符合基线」矛盾 */
        findings_add(out, F_PASS, "SSH 配置 cp 画像只提示（warn-only），未判定基线符合，fix 不写 sshd 参数");
    } else if (scope_only) {
        findings_add(out, F_PASS, "SSH 配置 PermitRootLogin 符合 cp 基线（其余参数只提示）");
    } else {
        findings_add(out, F_PASS, "SSH 配置符合基线");
    }
    sv_free(&bad);
    /* AuthorizedKeysCommand / AuthorizedKeysFile / 弱算法：
     * 只看 Include 实际展开到的文件（无 Include 的 dropin 不生效）。 */
    {
        struct sshd_entry *ents = NULL;
        int n = sshd_entries_load(&ents);
        int in_match = 0;
        for (int i = 0; i < n; i++) {
            char key[64];
            char *val = NULL;
            if (!sshd_kv_v1(ents[i].line, key, sizeof(key), &val)) continue;
            if (strcasecmp(key, "Match") == 0) {
                in_match = strcasecmp(val, "all") != 0;
                free(val);
                continue;
            }
            if (strcasecmp(key, "AuthorizedKeysCommand") == 0 &&
                strcasecmp(val, "none") != 0)
                findings_add(out, F_FAIL,
                             "%s 设置了 AuthorizedKeysCommand（可绕过 authorized_keys 任意发钥%s）",
                             ents[i].src,
                             scoped ? "；cp scope 下仍判 FAIL 并修复" : "");
            if (!in_match && strcasecmp(key, "AuthorizedKeysFile") == 0 &&
                sshd_akf_bad(val))
                findings_add(out, scoped ? F_WARN : F_FAIL,
                             "%s 的 AuthorizedKeysFile 指向非标准位置（%s）%s",
                             ents[i].src, val,
                             scoped ? "；cp 画像只提示不修复，避免中央密钥用户被锁在 SSH 外" : "");
            if (sshd_is_algo_param(key) && ere_match(SSHD_WEAK_RE, val, 1))
                findings_add(out, scoped ? F_WARN : F_FAIL,
                             "%s 启用了弱算法：%s %s%s",
                             ents[i].src, key, val,
                             scoped ? "；cp 画像只提示不修复" : "");
            /* drop-in 覆盖提示（生效源非主文件且非本工具文件） */
            if (!in_match && strcmp(ents[i].src, "/etc/ssh/sshd_config") != 0 &&
                !strstr(ents[i].src, "00-mint-audit.conf")) {
                for (int k = 0; SSHD_PARAMS[k].name; k++) {
                    if (scoped &&
                        strcmp(SSHD_PARAMS[k].name, "PermitRootLogin") != 0)
                        continue;
                    if (strcasecmp(key, SSHD_PARAMS[k].name) == 0) {
                        char *w = sshd_want(&SSHD_PARAMS[k]);
                        if (*w)
                            findings_add(out, F_WARN, "drop-in %s 设置了 %s（可能覆盖基线）",
                                         ents[i].src, SSHD_PARAMS[k].name);
                        free(w);
                    }
                }
            }
            free(val);
        }
        sshd_entries_free(ents, n);
    }
    if (banner_want && *banner_want && !file_exists(banner_want))
        findings_add(out, F_FAIL, "sshd Banner 指向的文件不存在：%s", banner_want);
    free(banner_want);
    const char *mustnot = cfg_get("linux.ssh", "issue_must_not_contain");
    static const char *const issuef[] = {"/etc/issue", "/etc/issue.net", "/etc/motd", NULL};
    for (int i = 0; issuef[i]; i++) {
        char *c = NULL;
        if (read_file(issuef[i], &c) != 0) continue;
        if (mustnot && *mustnot && ere_match(mustnot, c, 1))
            findings_add(out, F_FAIL, "%s 含禁止内容（issue_must_not_contain 命中）", issuef[i]);
        free(c);
    }
    static const char *const issuef2[] = {"/etc/issue", "/etc/issue.net", NULL};
    for (int i = 0; issuef2[i]; i++) {
        char *c = NULL;
        if (read_file(issuef2[i], &c) != 0) continue;
        if (ere_match("(debian|ubuntu|mint|linux [0-9]|bookworm|bullseye|trixie)", c, 1))
            findings_add(out, F_WARN, "%s 泄露发行版/版本信息", issuef2[i]);
        free(c);
    }
    free(t_out);
    return 0;
}

/* fix 的逐文件编辑缓冲：同一文件多处改动合并为一次 FS_WRITE，
 * 避免多次整文件写互相覆盖。 */
struct sshd_edit {
    char *path;
    struct strvec lines;
    int changed;
};
static struct sshd_edit *sshd_edit_for(struct sshd_edit **edits, int *n,
                                       int *cap, const char *path)
{
    for (int i = 0; i < *n; i++)
        if (strcmp((*edits)[i].path, path) == 0) return &(*edits)[i];
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *edits = xrealloc(*edits, (size_t)*cap * sizeof(struct sshd_edit));
    }
    struct sshd_edit *e = &(*edits)[(*n)++];
    memset(e, 0, sizeof(*e));
    e->path = xstrdup(path);
    char *content = NULL;
    if (read_file(path, &content) == 0) {
        int nl = 0;
        char **ls = split_lines(content, &nl);
        for (int i = 0; i < nl; i++) sv_push_dup(&e->lines, ls[i]);
        free_lines(ls, nl);
        free(content);
    }
    return e;
}
static void sshd_edit_set_line(struct sshd_edit *e, int idx, const char *line)
{
    if (idx < 0 || idx >= (int)e->lines.n) return;
    if (strcmp(e->lines.v[idx], line) == 0) return;
    free(e->lines.v[idx]);
    e->lines.v[idx] = xstrdup(line);
    e->changed = 1;
}
static void sshd_edit_comment_line(struct sshd_edit *e, int idx)
{
    if (idx < 0 || idx >= (int)e->lines.n) return;
    const char *p = e->lines.v[idx];
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '#') return;
    char *nl = str_fmt("#%s", e->lines.v[idx]);
    free(e->lines.v[idx]);
    e->lines.v[idx] = nl;
    e->changed = 1;
}

static int fix_sshd(struct txn *t)
{
    int queued = 0;
    int scope_only = ev_is_v1("sshd", "scope", "permitrootlogin-only");
    int scope_warn = ev_is_v1("sshd", "scope", "warn-only");
    int scoped = scope_only || scope_warn;
    struct sshd_edit *edits = NULL;
    int n_edits = 0, cap_edits = 0;

    /* AKC（任意 scope 注释）/ AKF / 弱算法（cp scope 不写，E-P1-7）。
     * 弱算法只剥弱 token，同行强算法保留；全弱则注释整行。 */
    {
        struct sshd_entry *ents = NULL;
        int n = sshd_entries_load(&ents);
        int in_match = 0;
        for (int i = 0; i < n; i++) {
            char key[64];
            char *val = NULL;
            if (!sshd_kv_v1(ents[i].line, key, sizeof(key), &val)) continue;
            if (strcasecmp(key, "Match") == 0) {
                in_match = strcasecmp(val, "all") != 0;
                free(val);
                continue;
            }
            if (strcasecmp(key, "AuthorizedKeysCommand") == 0 &&
                strcasecmp(val, "none") != 0) {
                struct sshd_edit *e = sshd_edit_for(&edits, &n_edits,
                                                    &cap_edits, ents[i].src);
                sshd_edit_comment_line(e, ents[i].src_line);
                if (destructive() && val[0]) {
                    char tgt[PATH_MAX];
                    if (line_token(val, 0, tgt, sizeof(tgt)) == 0) {
                        if (strncmp(tgt, "/tmp/", 5) == 0 ||
                            strncmp(tgt, "/home/", 6) == 0 ||
                            strncmp(tgt, "/dev/shm/", 9) == 0 ||
                            strncmp(tgt, "/usr/local/", 11) == 0)
                            q_step3(t, "rm", "-f", tgt, ONFAIL_ABORT, 1);
                        else if (strncmp(tgt, "/etc/ssh/keys", 13) == 0) {
                            char *rpkeys = rp_alloc("/etc/ssh/keys");
                            queue_recursive_delete(t, rpkeys, ONFAIL_ABORT, 1);
                            free(rpkeys);
                        }
                    }
                }
            } else if (!scoped && !in_match &&
                       strcasecmp(key, "AuthorizedKeysFile") == 0 &&
                       sshd_akf_bad(val)) {
                struct sshd_edit *e = sshd_edit_for(&edits, &n_edits,
                                                    &cap_edits, ents[i].src);
                sshd_edit_comment_line(e, ents[i].src_line);
            } else if (!scoped && sshd_is_algo_param(key) &&
                       ere_match(SSHD_WEAK_RE, val, 1)) {
                struct sbuf kept;
                sb_init(&kept);
                char *copy = xstrdup(val);
                char *save = NULL;
                for (char *tok = strtok_r(copy, ",", &save); tok;
                     tok = strtok_r(NULL, ",", &save)) {
                    char *tt = trim(tok);
                    if (!*tt || ere_match(SSHD_WEAK_RE, tt, 1)) continue;
                    if (kept.buf) sb_add(&kept, ",");
                    sb_add(&kept, tt);
                }
                free(copy);
                struct sshd_edit *e = sshd_edit_for(&edits, &n_edits,
                                                    &cap_edits, ents[i].src);
                if (kept.buf) {
                    char *nl = str_fmt("%s %s", key, kept.buf);
                    sshd_edit_set_line(e, ents[i].src_line, nl);
                    free(nl);
                } else {
                    sshd_edit_comment_line(e, ents[i].src_line);
                }
                sb_free(&kept);
            }
            free(val);
        }
        sshd_entries_free(ents, n);
    }

    /* Banner / issue（cp scope 不写 Banner） */
    if (!scoped) {
        char *banner_want = NULL;
        for (int i = 0; SSHD_PARAMS[i].name; i++)
            if (strcmp(SSHD_PARAMS[i].name, "Banner") == 0) {
                banner_want = sshd_want(&SSHD_PARAMS[i]);
                break;
            }
        if (banner_want && *banner_want && !file_exists(banner_want)) {
            char *rp = rp_alloc(banner_want);
            txn_queue_fs_write(t, rp, SSHD_BANNER_TEXT);
            free(rp);
            queued = 1;
        }
        free(banner_want);
    }
    const char *mustnot = cfg_get("linux.ssh", "issue_must_not_contain");
    if (mustnot && *mustnot) {
        static const char *const issuef[] = {"/etc/issue", "/etc/issue.net", "/etc/motd", NULL};
        for (int i = 0; issuef[i]; i++) {
            char *c = NULL;
            if (read_file(issuef[i], &c) != 0) continue;
            int bad = ere_match(mustnot, c, 1);
            free(c);
            if (bad) {
                char *rp = rp_alloc(issuef[i]);
                txn_queue_fs_write(t, rp, SSHD_BANNER_TEXT);
                free(rp);
                queued = 1;
            }
        }
    }

    /* 参数基线（E-P2-4）：改写生效源文件的首现行，未设置时写主
     * 文件全局段（Match 前）。不再写 00-mint-audit.conf 猜排序——
     * 00-aaa.conf 抢先或 Include 在文件尾时单独 --only sshd 也收敛。 */
    if (!scope_warn) {
        for (int i = 0; SSHD_PARAMS[i].name; i++) {
            if (scope_only && strcmp(SSHD_PARAMS[i].name, "PermitRootLogin") != 0)
                continue;
            char *want = sshd_want(&SSHD_PARAMS[i]);
            if (!*want) { free(want); continue; }
            char *cur = sshd_static_value(SSHD_PARAMS[i].name);
            int same = 0;
            if (cur) {
                char cb[256], wb[256];
                snprintf(cb, sizeof(cb), "%s", cur);
                snprintf(wb, sizeof(wb), "%s", want);
                strip_quotes(cb);
                str_lower(cb);
                str_lower(wb);
                same = strcmp(cb, wb) == 0;
            }
            free(cur);
            if (same) { free(want); continue; }
            char *line = str_fmt("%s %s", SSHD_PARAMS[i].name, want);
            char *src = sshd_param_source(SSHD_PARAMS[i].name);
            if (src) {
                struct sshd_edit *e = sshd_edit_for(&edits, &n_edits,
                                                    &cap_edits, src);
                int in_match = 0, done = 0;
                for (size_t j = 0; j < e->lines.n && !done; j++) {
                    char key[64];
                    char *val = NULL;
                    if (!sshd_kv_v1(e->lines.v[j], key, sizeof(key), &val))
                        continue;
                    if (strcasecmp(key, "Match") == 0) {
                        in_match = strcasecmp(val, "all") != 0;
                        free(val);
                        continue;
                    }
                    free(val);
                    if (!in_match &&
                        strcasecmp(key, SSHD_PARAMS[i].name) == 0) {
                        sshd_edit_set_line(e, (int)j, line);
                        done = 1;
                    }
                }
                if (!done) {
                    sv_push_dup(&e->lines, line);
                    e->changed = 1;
                }
                free(src);
            } else {
                struct sshd_edit *e = sshd_edit_for(&edits, &n_edits,
                                                    &cap_edits,
                                                    "/etc/ssh/sshd_config");
                int insert_at = -1;
                for (size_t j = 0; j < e->lines.n; j++) {
                    char key[64];
                    if (sshd_kv_v1(e->lines.v[j], key, sizeof(key), NULL) &&
                        strcasecmp(key, "Match") == 0) {
                        insert_at = (int)j;
                        break;
                    }
                }
                if (insert_at >= 0) {
                    sv_push_dup(&e->lines, "");
                    for (int j = (int)e->lines.n - 1; j > insert_at; j--) {
                        free(e->lines.v[j]);
                        e->lines.v[j] = xstrdup(e->lines.v[j - 1]);
                    }
                    free(e->lines.v[insert_at]);
                    e->lines.v[insert_at] = xstrdup(line);
                } else {
                    sv_push_dup(&e->lines, line);
                }
                e->changed = 1;
            }
            free(line);
            free(want);
        }
    }

    for (int i = 0; i < n_edits; i++) {
        if (!edits[i].changed) continue;
        struct sbuf sb;
        sb_init(&sb);
        for (size_t j = 0; j < edits[i].lines.n; j++) {
            sb_add(&sb, edits[i].lines.v[j]);
            sb_add(&sb, "\n");
        }
        char *rp = rp_alloc(edits[i].path);
        txn_queue_fs_write(t, rp, sb.buf ? sb.buf : "");
        free(rp);
        sb_free(&sb);
        queued = 1;
    }
    for (int i = 0; i < n_edits; i++) {
        free(edits[i].path);
        sv_free(&edits[i].lines);
    }
    free(edits);

    if (queued && !in_sandbox()) {
        const char **iv = xmalloc(6 * sizeof(char *));
        iv[0] = "install"; iv[1] = "-d"; iv[2] = "-m"; iv[3] = "0755";
        iv[4] = "/run/sshd"; iv[5] = NULL;
        q_step(t, iv, ONFAIL_CONTINUE, 0);
        const char **vv = xmalloc(3 * sizeof(char *));
        vv[0] = "sshd"; vv[1] = "-t"; vv[2] = NULL;
        struct txn_step vst;
        memset(&vst, 0, sizeof(vst));
        vst.argv = vv;
        vst.onfail = ONFAIL_ABORT;
        txn_queue_validate_steps(t, &vst, 1);
        q_step3(t, "systemctl", "reload", "ssh", ONFAIL_CONTINUE, 0);
        q_step3(t, "systemctl", "reload", "sshd", ONFAIL_CONTINUE, 0);
    }
    return queued ? 0 : 2;
}

/* ================= v1-46. security_tools 必需安全组件 ================= */
static const char *const DEF_SECURITY_TOOLS[] = {
    "apparmor", "auditd", "rsyslog", "fail2ban", NULL
};

static void security_missing(struct strvec *missing)
{
    int nt = 0;
    char **tools = load_list_or("linux.security", "required_security_tools",
                                DEF_SECURITY_TOOLS, &nt);
    int systemd = eng_probe()->svc == SVC_SYSTEMD;
    for (int i = 0; i < nt; i++) {
        int ok;
        if (systemd) ok = svc_active_v1(tools[i]) == 1;
        else ok = pkg_installed(tools[i]);
        if (!ok) sv_push_dup(missing, tools[i]);
    }
    cfg_free_list(tools, nt);
}

static int scan_security_tools(struct findings *out)
{
    struct strvec missing = {0};
    security_missing(&missing);
    if (missing.n) {
        char *j = cap_join(missing.v, (int)missing.n, 8);
        findings_add(out, F_FAIL, "必需安全组件未运行/未安装：%s", j);
        free(j);
    } else {
        findings_add(out, F_PASS, "必需安全组件均在运行");
    }
    sv_free(&missing);
    return 0;
}

static int fix_security_tools(struct txn *t)
{
    struct strvec missing = {0};
    security_missing(&missing);
    if (!missing.n) { sv_free(&missing); return 2; }
    const struct eng_platform *p = eng_probe();
    if (p->pkg != PKG_APT) { sv_free(&missing); return 2; }
    const char **pkgs = xmalloc((missing.n + 1) * sizeof(char *));
    for (size_t i = 0; i < missing.n; i++) pkgs[i] = missing.v[i];
    pkgs[missing.n] = NULL;
    const char *ldd = cfg_get("core", "local_deb_dir");
    txn_queue_pkg_install(t, pkgs, (int)missing.n, (ldd && *ldd) ? ldd : NULL);
    free(pkgs);
    for (size_t i = 0; i < missing.n; i++)
        q_step4(t, "systemctl", "enable", "--now", missing.v[i], ONFAIL_CONTINUE, 0);
    sv_free(&missing);
    return 0;
}

/* ================= v1-47. auditd_rules 审计规则 ================= */
static const char *AUDITD_RULES_CONTENT =
    "# ccs-audit 写入（v1 移植 bash 规则集）\n"
    "-w /etc/passwd -p wa -k identity\n"
    "-w /etc/group -p wa -k identity\n"
    "-w /etc/shadow -p wa -k identity\n"
    "-w /etc/gshadow -p wa -k identity\n"
    "-w /etc/sudoers -p wa -k sudoers\n"
    "-w /etc/sudoers.d/ -p wa -k sudoers\n"
    "-w /etc/ssh/sshd_config -p wa -k auth_config\n"
    "-w /etc/pam.d/ -p wa -k auth_config\n"
    "-w /etc/crontab -p wa -k cron\n"
    "-w /etc/cron.d/ -p wa -k cron\n"
    "-w /var/spool/cron/ -p wa -k cron\n"
    "-w /etc/hosts -p wa -k network\n"
    "-w /var/log/lastlog -p wa -k logins\n"
    "-w /var/log/faillog -p wa -k logins\n"
    "-w /var/log/wtmp -p wa -k logins\n"
    "-w /var/log/btmp -p wa -k logins\n";

static int scan_auditd_rules(struct findings *out)
{
    if (!cfg_get_bool("linux.security", "enable_audit_rules", 1)) {
        findings_add(out, F_PASS, "审计规则已关闭（enable_audit_rules=false），跳过");
        return 0;
    }
    if (!dir_exists("/etc/audit") && !pkg_installed("auditd")) {
        findings_add(out, F_PASS, "auditd 未安装（见 security_tools），跳过规则检查");
        return 0;
    }
    if (file_exists("/etc/audit/rules.d/50-mint-audit.rules"))
        findings_add(out, F_PASS, "已部署审计规则集 50-mint-audit.rules");
    else
        findings_add(out, F_WARN, "未部署审计规则集（/etc/audit/rules.d/50-mint-audit.rules 不存在）");
    return 0;
}

static int fix_auditd_rules(struct txn *t)
{
    if (!cfg_get_bool("linux.security", "enable_audit_rules", 1)) return 2;
    q_mkdir_p(t, RP("/etc/audit/rules.d"));
    txn_queue_fs_write(t, RP("/etc/audit/rules.d/50-mint-audit.rules"), AUDITD_RULES_CONTENT);
    if (!in_sandbox()) q_step2(t, "augenrules", "--load", ONFAIL_CONTINUE, 0);
    return 0;
}

/* ================= v1-48. fail2ban SSH 防爆破 ================= */
static int fail2ban_installed(void)
{
    return pkg_installed("fail2ban") || dir_exists("/etc/fail2ban");
}

static int scan_fail2ban(struct findings *out)
{
    int nt = 0;
    char **tools = load_list_or("linux.security", "required_security_tools",
                                DEF_SECURITY_TOOLS, &nt);
    int required = tools && list_has(tools, nt, "fail2ban");
    cfg_free_list(tools, nt);
    if (!required && !fail2ban_installed()) {
        findings_add(out, F_PASS, "fail2ban 未在必需清单且未安装，跳过");
        return 0;
    }
    if (!fail2ban_installed()) {
        findings_add(out, F_FAIL, "fail2ban 在必需清单中但未安装");
        return 0;
    }
    if (svc_active_v1("fail2ban") != 1)
        findings_add(out, F_FAIL, "fail2ban 服务未运行");
    char *sout = NULL;
    const char *av[] = {"fail2ban-client", "status", "sshd", NULL};
    int rc = run_cap(av, &sout);
    if (rc == 0 && sout) {
        const char *bp = strstr(sout, "Currently banned:");
        long banned = bp ? strtol(bp + strlen("Currently banned:"), NULL, 10) : 0;
        findings_add(out, F_PASS, "fail2ban sshd jail 生效中（当前封禁 %ld 个 IP）", banned);
    } else {
        findings_add(out, F_FAIL, "fail2ban sshd jail 未生效（fail2ban-client status sshd 失败）");
    }
    free(sout);
    /* jail 后端与 bantime */
    struct strvec jf = {0};
    if (file_exists("/etc/fail2ban/jail.local")) sv_push_dup(&jf, "/etc/fail2ban/jail.local");
    struct strvec jd = {0};
    collect_dir_files("/etc/fail2ban/jail.d", NULL, &jd, 64);
    for (size_t i = 0; i < jd.n; i++) sv_push(&jf, jd.v[i]);
    free(jd.v);
    int has_systemd_backend = 0;
    char *bantime = NULL;
    for (size_t i = 0; i < jf.n; i++) {
        char *c = NULL;
        if (read_file(jf.v[i], &c) != 0) continue;
        char *b = kv_find2(c, "backend", 1);
        if (b && strcmp(b, "systemd") == 0) has_systemd_backend = 1;
        free(b);
        char *bt = kv_find2(c, "bantime", 1);
        if (bt) { free(bantime); bantime = bt; }
        free(c);
    }
    sv_free(&jf);
    if (!has_systemd_backend && !file_exists("/var/log/auth.log"))
        findings_add(out, F_WARN, "fail2ban jail 未配置 backend=systemd 且无 /var/log/auth.log（Debian 12 默认无 auth.log，jail 可能不工作）");
    long want_bt = cfg_get_int("linux.security", "fail2ban_bantime", 3600);
    if (bantime && strtol(bantime, NULL, 10) < want_bt)
        findings_add(out, F_WARN, "fail2ban bantime=%s 小于基线 %ld", bantime, want_bt);
    free(bantime);
    return 0;
}

static int fix_fail2ban(struct txn *t)
{
    int queued = 0;
    if (!fail2ban_installed()) {
        const struct eng_platform *p = eng_probe();
        if (p->pkg == PKG_APT) {
            const char *pkgs[] = {"fail2ban"};
            const char *ldd = cfg_get("core", "local_deb_dir");
            txn_queue_pkg_install(t, pkgs, 1, (ldd && *ldd) ? ldd : NULL);
            queued = 1;
        }
    }
    long bt = cfg_get_int("linux.security", "fail2ban_bantime", 3600);
    long ft = cfg_get_int("linux.security", "fail2ban_findtime", 600);
    long mr = cfg_get_int("linux.security", "fail2ban_maxretry", 5);
    int nig = 0;
    char **ig = cfg_get_list("linux.security", "fail2ban_ignoreip", &nig);
    struct sbuf sb;
    sb_init(&sb);
    sb_add(&sb, "# ccs-audit 写入（Debian 12 无 auth.log，显式 systemd 后端）\n");
    sb_add(&sb, "[DEFAULT]\n");
    sb_addf(&sb, "bantime  = %ld\nfindtime = %ld\nmaxretry = %ld\n", bt, ft, mr);
    sb_add(&sb, "backend  = systemd\n");
    sb_add(&sb, "ignoreip = 127.0.0.1/8 ::1");
    for (int i = 0; i < nig; i++) { sb_add(&sb, " "); sb_add(&sb, ig[i]); }
    sb_add(&sb, "\n\n[sshd]\nenabled = true\n");
    q_mkdir_p(t, RP("/etc/fail2ban/jail.d"));
    txn_queue_fs_write(t, RP("/etc/fail2ban/jail.d/mint-audit.local"),
                       sb.buf ? sb.buf : "");
    sb_free(&sb);
    cfg_free_list(ig, nig);
    queued = 1;
    const char **vv = xmalloc(3 * sizeof(char *));
    vv[0] = "fail2ban-client"; vv[1] = "-t"; vv[2] = NULL;
    struct txn_step vst;
    memset(&vst, 0, sizeof(vst));
    vst.argv = vv;
    vst.onfail = ONFAIL_ABORT;
    txn_queue_validate_steps(t, &vst, 1);
    free((void *)vv); /* txn 已深拷贝；元素是字面量，只释放数组本体 */
    q_step4(t, "systemctl", "enable", "--now", "fail2ban", ONFAIL_CONTINUE, 0);
    q_step3(t, "systemctl", "restart", "fail2ban", ONFAIL_CONTINUE, 0);
    return queued ? 0 : 2;
}

/* ================= v1-49. ssh_brute 暴力破解痕迹（仅扫描） ================= */
struct ip_count { char ip[64]; int count; };

static void tally_ip(struct ip_count *arr, int *n, int cap, const char *ip)
{
    if (!ere_match("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", ip, 0)) return;
    for (int i = 0; i < *n; i++)
        if (strcmp(arr[i].ip, ip) == 0) { arr[i].count++; return; }
    if (*n < cap) {
        snprintf(arr[*n].ip, sizeof(arr[*n].ip), "%s", ip);
        arr[*n].count = 1;
        (*n)++;
    }
}

static char *top_ips_str(struct ip_count *arr, int n, int top)
{
    /* 简单选择排序取前 top */
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (arr[j].count > arr[i].count) {
                struct ip_count tmp = arr[i];
                arr[i] = arr[j];
                arr[j] = tmp;
            }
    struct sbuf sb;
    sb_init(&sb);
    for (int i = 0; i < n && i < top; i++) {
        if (i) sb_add(&sb, " ");
        sb_addf(&sb, "%s(%d)", arr[i].ip, arr[i].count);
    }
    return sb.buf ? sb.buf : xstrdup("");
}

static int scan_ssh_brute(struct findings *out)
{
    long threshold = cfg_get_int("linux.ssh", "ssh_max_failed", 100);
    long count = 0;
    struct ip_count ips[64];
    int nips = 0;
    char *lout = NULL;
    const char *av[] = {"lastb", "-a", NULL};
    if (run_cap(av, &lout) == 0 && lout) {
        int n = 0;
        char **lines = split_lines(lout, &n);
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i])) continue;
            if (strncmp(lines[i], "btmp", 4) == 0) continue;
            count++;
            /* 来源 = 末列 */
            const char *p = lines[i] + strlen(lines[i]);
            while (p > lines[i] && *(p - 1) != ' ' && *(p - 1) != '\t') p--;
            tally_ip(ips, &nips, 64, p);
        }
        free_lines(lines, n);
    }
    free(lout);
    if (count == 0) {
        char *jout = NULL;
        const char *jav[] = {"journalctl", "_COMM=sshd", "--no-pager", NULL};
        if (run_cap(jav, &jout) == 0 && jout) {
            int n = 0;
            char **lines = split_lines(jout, &n);
            for (int i = 0; i < n; i++)
                if (ere_match("failed password|invalid user", lines[i], 1)) count++;
            free_lines(lines, n);
        }
        free(jout);
    }
    if (count > threshold) {
        char *tops = top_ips_str(ips, nips, 3);
        findings_add(out, F_FAIL, "SSH 失败登录 %ld 次（超过阈值 %ld），主要来源：%s",
                     count, threshold, tops);
        free(tops);
    } else if (count > 0) {
        char *tops = top_ips_str(ips, nips, 3);
        findings_add(out, F_WARN, "SSH 失败登录 %ld 次，主要来源：%s", count, tops);
        free(tops);
    } else {
        findings_add(out, F_PASS, "无 SSH 失败登录记录");
    }
    /* 最近成功登录来源（信息项） */
    char *okout = NULL;
    const char *oav[] = {"last", "-a", "-n", "30", NULL};
    if (run_cap(oav, &okout) == 0 && okout) {
        struct ip_count ok[64];
        int nok = 0;
        int n = 0;
        char **lines = split_lines(okout, &n);
        for (int i = 0; i < n; i++) {
            if (!line_is_data(lines[i])) continue;
            if (strncmp(lines[i], "wtmp", 4) == 0 || strncmp(lines[i], "reboot", 6) == 0) continue;
            const char *p = lines[i] + strlen(lines[i]);
            while (p > lines[i] && *(p - 1) != ' ' && *(p - 1) != '\t') p--;
            tally_ip(ok, &nok, 64, p);
        }
        free_lines(lines, n);
        if (nok > 0) {
            char *tops = top_ips_str(ok, nok, 5);
            findings_add(out, F_PASS, "最近成功登录来源（核对是否预期）：%s", tops);
            free(tops);
        }
    }
    free(okout);
    return 0;
}

static int fix_ssh_brute(struct txn *t)
{
    (void)t;
    return 2; /* bash 无 fix：爆破痕迹靠 fail2ban/基线项处置 */
}

/* ================= v1-19. media_files 媒体文件清查 ================= */
static const char *const DEF_MEDIA_DIRS[] = {
    "/home", "/root", "/srv", "/var/www", "/tmp", "/var/tmp", "/opt",
    "/media", "/mnt", NULL
};
static const char *const DEF_MEDIA_EXT[] = {
    "mp3", "mp4", "m4a", "m4v", "wav", "wma", "wmv", "flac", "aac", "ogg",
    "oga", "ogv", "opus", "avi", "mkv", "mov", "flv", "mpg", "mpeg", "webm",
    "3gp", "aiff", "mid", "midi", "torrent", "ape", "mpc", "wv", "amr",
    "ra", "rmvb", "ts", "m2ts", "vob", NULL
};
static const char *const DEF_MEDIA_IMG_EXT[] = {
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "heic", "svg", "tiff", NULL
};
static const char *const DEF_MEDIA_EXCL_DIRS[] = {
    ".cache", ".config", ".local", ".thumbnails", ".mozilla", ".vscode",
    "node_modules", NULL
};
static const char *const DEF_MEDIA_EXCL_PATHS[] = {"/opt/CyberPatriot", NULL};

/* A-P1-6/B-P1-5：cp 画像（EV cp_media）只判音频/视频，图片降 WARN，
 * 排除 /srv 与 Desktop（取证图/公共 FTP），fix 拒 quarantine /srv；
 * 符号链接按链接名扩展名计入（只报不跟随，fix 只隔离链接本身）。
 * 非 cp 画像保持原口径（图片仍计入 FAIL 集合）。 */
static int media_cp_mode(void)
{
    const char *ev = profile_expected_value("media_files", "cp_media");
    int b;
    return ev && ccs_parse_bool(ev, &b) && b;
}
static int media_path_excluded_cp(const char *orig)
{
    if (strncmp(orig, "/srv/", 5) == 0 || strcmp(orig, "/srv") == 0) return 1;
    /* 任一路径组件为 Desktop（取证证据目录） */
    const char *p = orig;
    while ((p = strstr(p, "/Desktop")) != NULL) {
        if (p[8] == '/' || p[8] == '\0') return 1;
        p += 8;
    }
    return 0;
}
/* 返回 1 表示结果已截断。hits=FAIL 集合，imgs=图片 WARN 集合，
 * excl_warn=cp 排除区（Desktop//srv）媒体 WARN 集合（均可 NULL）。
 * A-P2-12：排除区媒体不再静默 PASS，明示 WARN 人工确认。 */
static int media_collect2(struct strvec *hits, struct strvec *imgs,
                          struct strvec *excl_warn)
{
    int truncated = 0;
    int cp = media_cp_mode();
    const char *raw = cfg_get("linux.files", "media_scan_dirs");
    if (raw && !*raw) return 0;
    int nd = 0, ne = 0, ni = 0, nx = 0, np = 0;
    char **dirs = load_list_or("linux.files", "media_scan_dirs", DEF_MEDIA_DIRS, &nd);
    char **exts = load_list_or("linux.files", "media_ext", DEF_MEDIA_EXT, &ne);
    char **iexts = load_list_or("linux.files", "media_image_ext", DEF_MEDIA_IMG_EXT, &ni);
    char **excl = load_list_or("linux.files", "media_exclude_dirs", DEF_MEDIA_EXCL_DIRS, &nx);
    char **exclp = load_list_or("linux.files", "media_exclude_paths", DEF_MEDIA_EXCL_PATHS, &np);
    for (int d = 0; d < nd && !truncated; d++) {
        /* 排除区目录仍遍历以收集 WARN 明示（不进 FAIL 集合）。 */
        struct v1_hits wh = {0};
        v1_walk(dirs[d], 0, excl, nx, &wh, 20000);
        if (wh.n >= 20000) truncated = 1;
        for (int j = 0; j < wh.n; j++) {
            if (wh.v[j].is_dir) continue; /* 符号链接按链接名计入，不跟随 */
            int in_excl_zone = cp && media_path_excluded_cp(wh.v[j].orig);
            int excluded = 0;
            for (int k = 0; k < np; k++) {
                size_t L = strlen(exclp[k]);
                if (strcmp(wh.v[j].orig, exclp[k]) == 0 ||
                    (strncmp(wh.v[j].orig, exclp[k], L) == 0 && wh.v[j].orig[L] == '/'))
                    excluded = 1;
            }
            if (excluded) continue;
            const char *base = strrchr(wh.v[j].orig, '/');
            base = base ? base + 1 : wh.v[j].orig;
            const char *dot = strrchr(base, '.');
            if (!dot) continue;
            /* A-P2-12：纯扩展名文件（.mp3）也算媒体。 */
            char ext[16];
            snprintf(ext, sizeof(ext), "%s", dot + 1);
            str_lower(ext);
            int is_media = list_has(exts, ne, ext);
            int is_img = list_has(iexts, ni, ext);
            if (in_excl_zone) {
                if ((is_media || is_img) && excl_warn &&
                    (int)excl_warn->n < 300)
                    sv_push_dup(excl_warn, wh.v[j].orig);
                continue;
            }
            if (is_media || (is_img && !cp)) {
                if ((int)hits->n < 300) sv_push_dup(hits, wh.v[j].orig);
                else { truncated = 1; break; }
            } else if (is_img && cp && imgs) {
                if ((int)imgs->n < 300) sv_push_dup(imgs, wh.v[j].orig);
            }
        }
        v1_hits_free(&wh);
    }
    if (!in_sandbox() && hits->n) {
        const char *tav[] = {"dpkg-query", "-W", "-f=${Status}", "dpkg", NULL};
        char *tout = NULL;
        int have_dpkg = run_cap(tav, &tout) >= 0;
        free(tout);
        if (have_dpkg) {
            struct strvec kept = {0};
            for (size_t i = 0; i < hits->n; i++) {
                /* 符号链接不查 dpkg（链接本身非包文件口径，保留上报） */
                char *rp = rp_alloc(hits->v[i]);
                struct stat lst;
                int is_link = lstat(rp, &lst) == 0 && S_ISLNK(lst.st_mode);
                free(rp);
                if (is_link) { sv_push(&kept, hits->v[i]); continue; }
                const char *av[] = {"dpkg", "-S", hits->v[i], NULL};
                char *o = NULL;
                int rc = run_cap(av, &o);
                free(o);
                if (rc != 0) sv_push(&kept, hits->v[i]);
                else free(hits->v[i]);
            }
            free(hits->v);
            hits->v = kept.v; hits->n = kept.n; hits->cap = kept.cap;
        }
    }
    cfg_free_list(dirs, nd); cfg_free_list(exts, ne); cfg_free_list(iexts, ni);
    cfg_free_list(excl, nx); cfg_free_list(exclp, np);
    return truncated;
}
static int media_collect(struct strvec *hits) { return media_collect2(hits, NULL, NULL); }

static int scan_media_files(struct findings *out)
{
    const char *raw = cfg_get("linux.files", "media_scan_dirs");
    if (raw && !*raw) {
        findings_add(out, F_PASS, "未配置扫描目录（media_scan_dirs 为空），跳过");
        return 0;
    }
    struct strvec hits = {0}, imgs = {0}, exclw = {0};
    int truncated = media_collect2(&hits, &imgs, &exclw);
    if (hits.n) {
        char *j = cap_join(hits.v, (int)hits.n, 8);
        if (truncated)
            findings_add(out, F_FAIL, "发现至少 %d 个媒体文件（已截断，实际更多，修复后请复扫）：%s", (int)hits.n, j);
        else
            findings_add(out, F_FAIL, "发现 %d 个媒体文件：%s", (int)hits.n, j);
        free(j);
    } else if (truncated) {
        findings_add(out, F_WARN, "媒体扫描已截断（遍历上限），结果可能不完整");
    } else {
        findings_add(out, F_PASS, "扫描目录内无媒体文件");
    }
    if (imgs.n) {
        char *j = cap_join(imgs.v, (int)imgs.n, 8);
        findings_add(out, F_WARN, "图片文件 %d 个（cp 画像只提示不判媒体，可能是取证证据）：%s",
                     (int)imgs.n, j);
        free(j);
    }
    if (exclw.n) {
        char *j = cap_join(exclw.v, (int)exclw.n, 8);
        findings_add(out, F_WARN,
                     "排除区（Desktop//srv）媒体 %d 个未隔离（取证证据区，人工确认是否应删）：%s",
                     (int)exclw.n, j);
        free(j);
    }
    sv_free(&hits); sv_free(&imgs); sv_free(&exclw);
    return 0;
}

static int fix_media_files(struct txn *t)
{
    struct strvec hits = {0};
    int truncated = media_collect(&hits);
    (void)truncated; /* 上限 300 明示见 scan；fix 先处置已收集部分 */
    if (!hits.n) { sv_free(&hits); return 2; }
    const char *action = cfg_get("linux.files", "media_action");
    if (!action || !*action) action = "quarantine";
    int queued = 0;
    if (strcmp(action, "delete") == 0) {
        if (!destructive()) { sv_free(&hits); return gate_skip_destructive(); }
        for (size_t i = 0; i < hits.n; i++) {
            if (media_cp_mode() && media_path_excluded_cp(hits.v[i])) continue;
            char *rp = rp_alloc(hits.v[i]);
            q_step3(t, "rm", "-f", rp, ONFAIL_ABORT, 1);
            free(rp);
            queued = 1;
        }
    } else {
        if (!quarantine_ok()) { sv_free(&hits); return gate_skip_quarantine(); }
        for (size_t i = 0; i < hits.n; i++) {
            if (media_cp_mode() && media_path_excluded_cp(hits.v[i])) continue;
            char *rp = rp_alloc(hits.v[i]);
            txn_queue_quarantine(t, rp);
            free(rp);
            queued = 1;
        }
    }
    sv_free(&hits);
    return queued ? 0 : 2;
}

/* ---- 取证工作流入口（M2-D） ----
 * 发现 README / Forensics / Scored Questions 类文件：扫描各用户家目录
 * （/etc/passwd）及其 Desktop 子目录，文件名大小写不敏感含 readme /
 * forensic / scored / question 任一词即计入。scan 只告警（先保存证据），
 * fix 在未确认已保存证据时阻断（返回 1）。本项绝不推导答案：fix 只写
 * 入操作者已在配置中写明的答案（见 fix_answer_files）。 */
static int forensics_name_matches(const char *name)
{
    static const char *const keys[] = {"readme", "forensic", "scored", "question", NULL};
    for (int i = 0; keys[i]; i++) {
        size_t kl = strlen(keys[i]);
        size_t nl = strlen(name);
        if (kl > nl) continue;
        for (size_t j = 0; j + kl <= nl; j++) {
            size_t k = 0;
            while (k < kl && tolower((unsigned char)name[j + k]) == keys[i][k]) k++;
            if (k == kl) return 1;
        }
    }
    return 0;
}

static void forensics_scan_dir(const char *dir, struct strvec *out)
{
    char **names = NULL;
    size_t nn = 0;
    if (list_names(dir, &names, &nn) != 0) return;
    for (size_t i = 0; i < nn; i++) {
        if (!forensics_name_matches(names[i])) continue;
        char *p = str_fmt("%s/%s", dir, names[i]);
        if (!list_has(out->v, (int)out->n, p)) sv_push(out, p);
        else free(p);
    }
    eng_listdir_free(names, nn);
}

/* 发现取证证据类文件，返回个数（out 为去重后的绝对路径）。 */
static int forensics_evidence_files(struct strvec *out)
{
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 0;
    for (int i = 0; i < pw.n; i++) {
        if (!pw.v[i].home || !pw.v[i].home[0]) continue;
        forensics_scan_dir(pw.v[i].home, out);
        char *desk = str_fmt("%s/Desktop", pw.v[i].home);
        forensics_scan_dir(desk, out);
        free(desk);
    }
    pw_free(&pw);
    return (int)out->n;
}

/* ================= v1-20. answer_files 取证答案文件 ================= */
struct answer_ent { char *path, *answer; };

static int answer_parse(struct answer_ent **out, int *n_out)
{
    *out = NULL; *n_out = 0;
    const char *raw = cfg_get("linux.files", "answer_files");
    if (!raw || !*raw) return 0;
    struct strvec parts = {0};
    char *copy = xstrdup(raw);
    char *save = NULL;
    for (char *tk = strtok_r(copy, ";", &save); tk; tk = strtok_r(NULL, ";", &save))
        sv_push_dup(&parts, tk);
    free(copy);
    struct answer_ent *arr = xmalloc(sizeof(struct answer_ent) * (parts.n ? parts.n : 1));
    int m = 0;
    for (size_t i = 0; i < parts.n; i++) {
        char *e = trim(parts.v[i]);
        if (!*e) continue;
        char *bar = strchr(e, '|');
        if (bar) {
            *bar = '\0';
            arr[m].path = xstrdup(trim(e));
            arr[m].answer = xstrdup(trim(bar + 1));
        } else {
            arr[m].path = xstrdup(e);
            arr[m].answer = NULL;
        }
        m++;
    }
    sv_free(&parts);
    *out = arr;
    *n_out = m;
    return 0;
}

static void answer_free(struct answer_ent *arr, int n)
{
    for (int i = 0; i < n; i++) { free(arr[i].path); free(arr[i].answer); }
    free(arr);
}

static int answer_file_done(const char *path, const char *answer)
{
    char *c = NULL;
    if (read_file(path, &c) != 0) return -1;
    int n = 0;
    char **lines = split_lines(c, &n);
    int done = 0;
    for (int i = 0; i < n; i++)
        if (strcmp(lines[i], answer) == 0) done = 1;
    free_lines(lines, n);
    free(c);
    return done;
}

static int scan_answer_files(struct findings *out)
{
    /* 取证工作流入口（M2-D）：先提示保存证据。无论 answer_files 是否
     * 配置，发现即告警；答案本身绝不由本项推导。 */
    struct strvec ev = {0};
    int nev = forensics_evidence_files(&ev);
    for (int i = 0; i < nev; i++)
        findings_add(out, F_WARN, "取证证据文件（README/Forensics/Scored Questions）：%s——请先保存证据副本再作答/修复", ev.v[i]);
    sv_free(&ev);
    struct answer_ent *arr = NULL;
    int n = 0;
    answer_parse(&arr, &n);
    if (n == 0) {
        findings_add(out, F_PASS, "未配置 answer_files，跳过答案文件检查");
        answer_free(arr, n);
        return 0;
    }
    for (int i = 0; i < n; i++) {
        if (!arr[i].answer) {
            findings_add(out, F_WARN, "answer_files 条目格式错误（应为 path|answer）：%s", arr[i].path);
            continue;
        }
        int done = answer_file_done(arr[i].path, arr[i].answer);
        if (done < 0)
            findings_add(out, F_WARN, "答案文件不存在：%s", arr[i].path);
        else if (done)
            findings_add(out, F_PASS, "答案文件已作答：%s", arr[i].path);
        else
            findings_add(out, F_FAIL, "答案文件未作答（无一行等于配置答案）：%s", arr[i].path);
    }
    answer_free(arr, n);
    return 0;
}

static int fix_answer_files(struct txn *t)
{
    /* 阻断式确认（M2-D）：发现取证证据文件且操作者未确认已保存证据时，
     * 拒绝修复（返回 1），避免作答/改写破坏取证现场。确认方式：
     *   [linux.files] forensics_evidence_saved = true
     * 无证据文件时走既有行为。本 fix 只写入操作者已在配置中写明的答案，
     * 绝不推导答案。 */
    struct strvec ev = {0};
    int nev = forensics_evidence_files(&ev);
    sv_free(&ev);
    if (nev > 0 && !cfg_get_bool("linux.files", "forensics_evidence_saved", 0))
        return 1;
    struct answer_ent *arr = NULL;
    int n = 0;
    answer_parse(&arr, &n);
    int queued = 0;
    for (int i = 0; i < n; i++) {
        if (!arr[i].answer) continue;
        if (answer_file_done(arr[i].path, arr[i].answer) != 0) continue;
        char *c = NULL;
        if (read_file(arr[i].path, &c) != 0) continue;
        /* 替换全部 <Type Answer Here> 占位；仍无答案行则追加 Answer: 行。
         * 与 bash 的逐行 sed 规避不同：C 版用 FS_WRITE 整文件重写（txn 自带
         * 快照备份，等价于 bash 的 BACKUP_DIR 备份 + 原地改写）。 */
        struct sbuf sb;
        sb_init(&sb);
        const char *ph = "<Type Answer Here>";
        size_t phl = strlen(ph);
        const char *p = c;
        const char *hitp;
        while ((hitp = strstr(p, ph)) != NULL) {
            sb_addn(&sb, p, (size_t)(hitp - p));
            sb_add(&sb, arr[i].answer);
            p = hitp + phl;
        }
        sb_add(&sb, p);
        free(c);
        char *nc = sb.buf ? sb.buf : xstrdup("");
        /* 检查替换后是否有答案行 */
        int nn = 0;
        char **lines = split_lines(nc, &nn);
        int has = 0;
        for (int j = 0; j < nn; j++)
            if (strcmp(lines[j], arr[i].answer) == 0) has = 1;
        free_lines(lines, nn);
        if (!has) {
            struct sbuf sb2;
            sb_init(&sb2);
            sb_add(&sb2, nc);
            size_t L = strlen(nc);
            if (L && nc[L - 1] != '\n') sb_add(&sb2, "\n");
            sb_addf(&sb2, "Answer: %s\n", arr[i].answer);
            free(nc);
            nc = sb2.buf ? sb2.buf : xstrdup("");
        }
        char *rp = rp_alloc(arr[i].path);
        txn_queue_fs_write(t, rp, nc);
        free(rp);
        free(nc);
        queued = 1;
    }
    answer_free(arr, n);
    return queued ? 0 : 2;
}

/* ================= v1-50. chrome_policies Chrome/Chromium 策略 ================= */
static const char *DEF_CHROME_POLICY_JSON =
    "{\"DefaultPopupsSetting\":2,\"DefaultNotificationsSetting\":2,\"SafeBrowsingProtectionLevel\":1}";
static const char *DEF_FIREFOX_POLICY_JSON =
    "{\"policies\":{\"DisableTelemetry\":true,\"DisablePocket\":true,\"PopupBlocking\":{\"Default\":true}}}";

struct chrome_variant { const char *pkg; const char *prefix; };
static const struct chrome_variant CHROME_VARIANTS[] = {
    {"google-chrome-stable", "/etc/opt/chrome"},
    {"google-chrome-beta", "/etc/opt/chrome"},
    {"chromium", "/etc/chromium"},
    {"chromium-browser", "/etc/chromium-browser"},
    {NULL, NULL}
};

/* 极简 JSON 取值（Chromium Preferences 键名稳定；结构化子串匹配，
 * 与 bash 的 python json 解析在判定口径上等价，格式容错更宽）
 * D4-P2-08：三 helper 旧实现是首个 strstr 匹配，键名出现在字符串值里
 * 会被误读；现统一复用 json_find_key_value 做结构化定位（跳过字符串
 * 字面量，只认真正的 "key": value 对）。json_find_key_value 定义在
 * 后方，此处先前置声明。 */
static int json_find_key_value(const char *s, size_t lo, size_t hi, const char *key,
                               size_t *vstart, size_t *vend);

static long json_num_after(const char *content, const char *key, int *found)
{
    /* D4-P2-05：NULL guard（照 json_str_after 同款；调用方已核对非
     * NULL，目前不可触发，纵深防御）。 */
    if (!content || !key || !found) return 0;
    *found = 0;
    size_t vs = 0, ve = 0;
    if (!json_find_key_value(content, 0, strlen(content), key, &vs, &ve)) return 0;
    if (content[vs] == '"' || content[vs] == '{') return 0; /* 字符串/对象不是数字 */
    errno = 0;
    char *end = NULL;
    long v = strtol(content + vs, &end, 10);
    if (errno == ERANGE) return 0;
    if (end == content + vs) return 0;
    if ((size_t)(end - content) > ve) return 0; /* 数字须落在定位的值区间内 */
    *found = 1;
    return v;
}

static int json_bool_after(const char *content, const char *key, int *found)
{
    /* D4-P2-05：NULL guard（同上）。 */
    if (!content || !key || !found) return -1;
    *found = 0;
    size_t vs = 0, ve = 0;
    if (!json_find_key_value(content, 0, strlen(content), key, &vs, &ve)) return -1;
    if (ve - vs == 4 && memcmp(content + vs, "true", 4) == 0) { *found = 1; return 1; }
    if (ve - vs == 5 && memcmp(content + vs, "false", 5) == 0) { *found = 1; return 0; }
    return -1;
}

static int json_str_after(const char *content, const char *key, char *buf, size_t bufsz)
{
    /* 2026-12-06d：bufsz==0 时 `L = bufsz - 1` 会下溢成 SIZE_MAX
     *（B 分片审计发现；既有调用方均传 32/512，未触发）。 */
    if (!content || !key || !buf || bufsz == 0) return 0;
    size_t vs = 0, ve = 0;
    if (!json_find_key_value(content, 0, strlen(content), key, &vs, &ve)) return 0;
    if (content[vs] != '"') return 0;
    /* D4-P2-08：值区间为 "..."（ve 在闭合引号之后，json_skip_string
     * 口径）；拷内容原文（不做转义展开，与旧实现同口径）。 */
    size_t L = ve - vs - 2;
    if (L >= bufsz) L = bufsz - 1;
    memcpy(buf, content + vs + 1, L);
    buf[L] = '\0';
    return 1;
}

static void prefs_issues(const char *content, struct strvec *issues)
{
    int f = 0;
    if (json_num_after(content, "popups", &f) == 1 && f) sv_push_dup(issues, "弹窗被允许");
    if (json_num_after(content, "notifications", &f) == 1 && f) sv_push_dup(issues, "通知被允许");
    if (json_num_after(content, "geolocation", &f) == 1 && f) sv_push_dup(issues, "定位被允许");
    const char *sb = strstr(content, "\"safebrowsing\"");
    if (sb) {
        char window[512];
        snprintf(window, sizeof(window), "%.*s", 400, sb);
        int f2 = 0;
        if (json_bool_after(window, "enabled", &f2) == 0 && f2)
            sv_push_dup(issues, "SafeBrowsing 已关闭");
    }
    if (json_bool_after(content, "credentials_enable_service", &f) == 1 && f)
        sv_push_dup(issues, "凭据服务开启");
    if (json_bool_after(content, "password_manager_enabled", &f) == 1 && f)
        sv_push_dup(issues, "密码管理器开启");
    if (json_bool_after(content, "credit_card_enabled", &f) == 1 && f)
        sv_push_dup(issues, "信用卡自动填充开启");
    char vmin[32];
    if (json_str_after(content, "version_min", vmin, sizeof(vmin)) &&
        (strcmp(vmin, "tls1") == 0 || strcmp(vmin, "tls1.0") == 0 ||
         strcmp(vmin, "tls1.1") == 0))
        sv_push_dup(issues, "TLS 最低版本过低");
    char ddir[PATH_MAX];
    if (json_str_after(content, "default_directory", ddir, sizeof(ddir)) &&
        strcmp(ddir, "/tmp") == 0)
        sv_push_dup(issues, "下载目录指向 /tmp");
}

struct chrome_state {
    struct strvec pref_files;   /* 有问题的 Preferences（orig） */
    struct strvec tb_files;     /* socketType=0 的 prefs.js（orig） */
    struct strvec weak_json;    /* 弱策略 managed json（orig） */
    int variants[4];
    int any_variant;
};

static void chrome_collect(struct chrome_state *st)
{
    memset(st, 0, sizeof(*st));
    for (int i = 0; CHROME_VARIANTS[i].pkg; i++) {
        st->variants[i] = pkg_installed(CHROME_VARIANTS[i].pkg) ||
                          dir_exists(CHROME_VARIANTS[i].prefix);
        if (st->variants[i]) st->any_variant = 1;
    }
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        for (int i = 0; i < pw.n; i++) {
            if (!is_real_user(&pw.v[i])) continue;
            char *cdir = str_fmt("%s/.config/chromium", pw.v[i].home);
            struct v1_hits hits = {0};
            v1_walk(cdir, 2, NULL, 0, &hits, 5000);
            for (int j = 0; j < hits.n; j++) {
                const char *base = strrchr(hits.v[j].orig, '/');
                base = base ? base + 1 : hits.v[j].orig;
                if (hits.v[j].is_dir || strcmp(base, "Preferences") != 0) continue;
                char *c = NULL;
                char *rp = rp_alloc(hits.v[j].orig);
                if (eng_read(rp, &c, NULL) != 0) { free(rp); continue; }
                free(rp);
                struct strvec iss = {0};
                prefs_issues(c, &iss);
                if (iss.n) sv_push_dup(&st->pref_files, hits.v[j].orig);
                sv_free(&iss);
                free(c);
            }
            v1_hits_free(&hits);
            free(cdir);
            char *tdir = str_fmt("%s/.thunderbird", pw.v[i].home);
            struct v1_hits th = {0};
            v1_walk(tdir, 3, NULL, 0, &th, 5000);
            for (int j = 0; j < th.n; j++) {
                const char *base = strrchr(th.v[j].orig, '/');
                base = base ? base + 1 : th.v[j].orig;
                if (th.v[j].is_dir || strcmp(base, "prefs.js") != 0) continue;
                char *c = NULL;
                char *rp = rp_alloc(th.v[j].orig);
                if (eng_read(rp, &c, NULL) != 0) { free(rp); continue; }
                free(rp);
                int n = 0;
                char **lines = split_lines(c, &n);
                int bad = 0;
                for (int k = 0; k < n; k++)
                    if (strstr(lines[k], "socketType") &&
                        (strstr(lines[k], ", 0)") || strstr(lines[k], ",0)"))) bad = 1;
                free_lines(lines, n);
                free(c);
                if (bad) sv_push_dup(&st->tb_files, th.v[j].orig);
            }
            v1_hits_free(&th);
            free(tdir);
        }
    }
    pw_free(&pw);
    /* 弱 managed 策略 */
    for (int i = 0; CHROME_VARIANTS[i].pkg; i++) {
        if (!st->variants[i]) continue;
        char *mdir = str_fmt("%s/policies/managed", CHROME_VARIANTS[i].prefix);
        struct strvec jf = {0};
        collect_dir_files(mdir, ".json", &jf, 64);
        for (size_t j = 0; j < jf.n; j++) {
            char *c = NULL;
            if (read_file(jf.v[j], &c) != 0) continue;
            int f = 0;
            long pv = json_num_after(c, "DefaultPopupsSetting", &f);
            int weak = (f && pv == 1);
            long sv2 = json_num_after(c, "SafeBrowsingProtectionLevel", &f);
            if (f && sv2 == 0) weak = 1;
            free(c);
            if (weak && !list_has(st->weak_json.v, (int)st->weak_json.n, jf.v[j]))
                sv_push_dup(&st->weak_json, jf.v[j]);
        }
        sv_free(&jf);
        free(mdir);
    }
}

static int scan_chrome_policies(struct findings *out)
{
    struct chrome_state st;
    chrome_collect(&st);
    if (!st.any_variant && !st.pref_files.n && !st.tb_files.n) {
        findings_add(out, F_PASS, "未检测到 Chrome/Chromium，跳过");
        sv_free(&st.pref_files); sv_free(&st.tb_files); sv_free(&st.weak_json);
        return 0;
    }
    for (size_t i = 0; i < st.pref_files.n; i++) {
        char *c = NULL;
        struct strvec iss = {0};
        char *rp = rp_alloc(st.pref_files.v[i]);
        if (eng_read(rp, &c, NULL) == 0 && c) { prefs_issues(c, &iss); free(c); }
        free(rp);
        char *j = cap_join(iss.v, (int)iss.n, 8);
        findings_add(out, F_FAIL, "Chromium 用户配置不安全（%s）：%s", j, st.pref_files.v[i]);
        free(j);
        sv_free(&iss);
    }
    for (size_t i = 0; i < st.tb_files.n; i++)
        findings_add(out, F_FAIL, "Thunderbird 账户 socketType=0（明文连接）：%s", st.tb_files.v[i]);
    for (int i = 0; CHROME_VARIANTS[i].pkg; i++) {
        if (!st.variants[i]) continue;
        char *mdir = str_fmt("%s/policies/managed", CHROME_VARIANTS[i].prefix);
        struct strvec jf = {0};
        collect_dir_files(mdir, ".json", &jf, 64);
        int ok = 0;
        for (size_t j = 0; j < jf.n; j++) {
            char *c = NULL;
            if (read_file(jf.v[j], &c) != 0) continue;
            if (strstr(c, "DefaultPopupsSetting")) ok = 1;
            free(c);
        }
        sv_free(&jf);
        if (ok)
            findings_add(out, F_PASS, "%s 已部署 managed 策略", CHROME_VARIANTS[i].pkg);
        else
            findings_add(out, F_FAIL, "%s 未部署 managed 策略（%s/policies/managed 无含 DefaultPopupsSetting 的策略）",
                         CHROME_VARIANTS[i].pkg, CHROME_VARIANTS[i].prefix);
        free(mdir);
    }
    sv_free(&st.pref_files); sv_free(&st.tb_files); sv_free(&st.weak_json);
    return 0;
}


/* ---- 事务内 JSON 文本变换辅助（避免 python3/sed 在 RUN 中直接改文件） ----
 * 这是面向本项目受控键的最小 JSON 对象编辑器：解析字符串/转义与花括号嵌套，
 * 保留未知成员原文，序列化时只替换/插入目标键。不是通用 JSON 库。 */
static int json_skip_string(const char *s, size_t i)
{
    if (!s || s[i] != '"') return -1;
    i++;
    while (s[i]) {
        if (s[i] == '\\') { if (!s[i + 1]) return -1; i += 2; continue; }
        if (s[i] == '"') return (int)i + 1;
        i++;
    }
    return -1;
}
static int json_match_brace(const char *s, size_t open)
{
    /* H2 纵深：调用方曾把 strchr(s,'{')==NULL 时的非法 open 传入，
     * 此处读 s[open] 即越界。入口即校验，杜绝任何非法下标进入循环。 */
    if (!s || open >= strlen(s) || s[open] != '{') return -1;
    int depth = 0;
    for (size_t i = open; s[i]; i++) {
        if (s[i] == '"') {
            int e = json_skip_string(s, i);
            if (e < 0) return -1;
            i = (size_t)e - 1;
        } else if (s[i] == '{') depth++;
        else if (s[i] == '}' && --depth == 0) return (int)i;
    }
    return -1;
}
static int json_find_key_value(const char *s, size_t lo, size_t hi, const char *key,
                               size_t *vstart, size_t *vend)
{
    char pat[160];
    if (!s || !key || !vstart || !vend) return 0;
    /* 越界守卫：调用方传入的界本应 ≤ strlen(s)，此处钳制后 lo>strlen
     * 亦不再读 s[lo]。 */
    size_t sl = strlen(s);
    if (lo > sl) return 0;
    if (hi > sl) hi = sl;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    size_t pl = strlen(pat);
    for (size_t i = lo; i < hi && s[i]; i++) {
        if (strncmp(s + i, pat, pl) != 0) {
            /* 键名出现在字符串值里时不得误认：跳过整个字符串字面量。
             * 未闭合字符串则无法信任其后内容，直接判无匹配。 */
            if (s[i] == '"') {
                int e = json_skip_string(s, i);
                if (e < 0) return 0;
                i = (size_t)e - 1;
            }
            continue;
        }
        size_t j = i + pl;
        while (j < hi && isspace((unsigned char)s[j])) j++;
        if (j >= hi || s[j] != ':') continue;
        j++;
        while (j < hi && isspace((unsigned char)s[j])) j++;
        if (j >= hi) continue; /* 冒号后界内无值，不是合法键值对 */
        size_t e = j;
        if (s[j] == '"') {
            int x = json_skip_string(s, j);
            if (x < 0) return 0;
            e = (size_t)x;
        } else if (s[j] == '{') {
            int x = json_match_brace(s, j);
            if (x < 0) return 0;
            e = (size_t)x + 1;
        } else {
            while (e < hi && s[e] && s[e] != ',' && s[e] != '}' && !isspace((unsigned char)s[e])) e++;
        }
        *vstart = j; *vend = e;
        return 1;
    }
    return 0;
}
static char *replace_range(const char *s, size_t a, size_t b, const char *rep)
{
    /* D4-P2-04：入口校验（b<a 或 b>sl 时 `sl - (b - a)` 会 size_t 下溢，
     * 导致巨额分配 → 进程 abort；5 个调用点已核对均安全，目前不可触发，
     * 纵深防御）。 */
    if (!s || !rep || a > b) return NULL;
    size_t sl = strlen(s);
    if (b > sl) return NULL;
    size_t rl = strlen(rep);
    char *out = xmalloc(sl - (b - a) + rl + 1);
    memcpy(out, s, a);
    memcpy(out + a, rep, rl);
    strcpy(out + a + rl, s + b);
    return out;
}
/* 在指定对象键（不存在则创建到 root）内 upsert 一个 scalar/对象字面量。
 * 所有权：本函数不释放输入 s（成功返回新分配串，失败返回 NULL，s 始终
 * 归调用方）；中间串 work（objkey 不存在时新建）由本函数管理。
 * 旧代码在各路径上时而 free(s) 时而不 free，调用方又无条件 free(c)，
 * 导致正常合并路径与 else 分支失败路径双双 double-free（ASan 实测）。 */
static char *json_upsert_in_object(char *s, const char *objkey, const char *key, const char *literal)
{
    if (!s || !key || !literal) return NULL;
    /* H2：先判 strchr(s,'{') 是否为 NULL，再算下标、再调
     * json_match_brace；旧代码顺序颠倒，strchr==NULL 时已把非法
     * root_open 传进 json_match_brace 读 s[open] 越界。 */
    const char *openp = strchr(s, '{');
    if (!openp) return NULL;
    size_t root_open = (size_t)(openp - s);
    int root_close_i = json_match_brace(s, root_open);
    if (root_close_i < 0) return NULL;
    size_t root_close = (size_t)root_close_i;
    size_t vs = 0, ve = 0, ostart = root_open, oend = root_close;
    char *work = s; /* 当前工作串；work != s 时 work 为本函数所有 */
    if (objkey) {
        if (json_find_key_value(s, root_open + 1, root_close, objkey, &vs, &ve) && s[vs] == '{') {
            int oe = json_match_brace(s, vs);
            if (oe < 0) return NULL;
            ostart = vs; oend = (size_t)oe;
        } else {
            char *frag = str_fmt("%s\"%s\":{}", root_close > root_open + 1 && memchr(s + root_open + 1, '"', root_close - root_open - 1) ? "," : "", objkey);
            char *n = replace_range(s, root_close, root_close, frag);
            free(frag);
            if (!n) return NULL;
            work = n; /* 不释放 s：输入所有权仍归调用方 */
            /* 同 H2：插入后重算 root；此处 '{' 理论上必存在（原 root
             * '{' 未动），仍先判 NULL，杜绝非法下标。 */
            openp = strchr(work, '{');
            if (!openp) { free(work); return NULL; }
            root_open = (size_t)(openp - work);
            root_close_i = json_match_brace(work, root_open);
            if (root_close_i < 0 || !json_find_key_value(work, root_open + 1, (size_t)root_close_i, objkey, &vs, &ve)) { free(work); return NULL; }
            /* 审计发现：旧代码把 json_match_brace 的 -1 直接 cast 成
             * size_t（SIZE_MAX），随后 memchr 以该长度越界读；当
             * "policies" 只在嵌套对象或字符串值里以标量值出现时必走
             * 此路。现显式判 -1，安全失败。 */
            int oe2 = json_match_brace(work, vs);
            if (oe2 < 0) { free(work); return NULL; }
            ostart = vs; oend = (size_t)oe2;
        }
    }
    size_t kvs = 0, kve = 0;
    if (json_find_key_value(work, ostart + 1, oend, key, &kvs, &kve)) {
        char *out = replace_range(work, kvs, kve, literal);
        if (work != s) free(work);
        return out;
    }
    int nonempty = memchr(work + ostart + 1, '"', oend - ostart - 1) != NULL;
    char *frag = str_fmt("%s\"%s\":%s", nonempty ? "," : "", key, literal);
    char *out = replace_range(work, oend, oend, frag);
    free(frag);
    if (work != s) free(work);
    return out;
}
/* 全局键替换（Chrome 这些键名在 Preferences 中语义唯一；用于收缩不安全值）。 */
static char *json_replace_scalar_all(char *s, const char *key, const char *literal)
{
    size_t vs, ve;
    while (json_find_key_value(s, 0, strlen(s), key, &vs, &ve)) {
        char *n = replace_range(s, vs, ve, literal);
        free(s);
        s = n;
        if (!s) return NULL;
        break; /* 键在 Chrome Preferences 中唯一；避免重复插入/替换造成无效 JSON */
    }
    return s;
}
static char *chrome_prefs_transform(const char *in)
{
    char *s = xstrdup(in);
    struct { const char *obj,*key,*lit; } ops[] = {
        {"default_content_setting_values","popups","2"},
        {"default_content_setting_values","notifications","2"},
        {"default_content_setting_values","geolocation","2"},
        {"safebrowsing","enabled","true"},
        {"profile","credentials_enable_service","false"},
        {"profile","password_manager_enabled","false"},
        {"autofill","credit_card_enabled","false"},
        {NULL,NULL,NULL}
    };
    for (int i = 0; ops[i].key; i++) {
        /* dcs/profile/autofill 在 Chrome JSON 中均嵌套；按对象全局定位足够覆盖本工具管理的键 */
        size_t vs, ve;
        if (json_find_key_value(s, 0, strlen(s), ops[i].obj, &vs, &ve) && s[vs] == '{') {
            size_t kvs,kve;
            int oe=json_match_brace(s,vs);
            if (oe>=0 && json_find_key_value(s,vs+1,(size_t)oe,ops[i].key,&kvs,&kve)) {
                char *n=replace_range(s,kvs,kve,ops[i].lit); free(s); s=n;
            } else if (oe>=0) {
                int nonempty=memchr(s+vs+1,'"',(size_t)oe-vs-1)!=NULL;
                char *frag=str_fmt("%s\"%s\":%s",nonempty?",":"",ops[i].key,ops[i].lit);
                char *n=replace_range(s,(size_t)oe,(size_t)oe,frag); free(frag); free(s); s=n;
            }
        }
        if (!s) return NULL;
    }
    /* 只在弱值存在时升级 TLS/下载目录，不凭空改变语义 */
    int f=0; json_str_after(s,"version_min",(char[32]){0},32);
    if (strstr(s,"\"version_min\":\"tls1\"") || strstr(s,"\"version_min\":\"tls1.0\"") || strstr(s,"\"version_min\":\"tls1.1\""))
        s=json_replace_scalar_all(s,"version_min","\"tls1.2\"");
    if (strstr(s,"\"default_directory\":\"/tmp\"")) s=json_replace_scalar_all(s,"default_directory","\"~/Downloads\"");
    (void)f;
    return s;
}
static char *text_replace_all_dup(const char *in, const char *needle, const char *rep)
{
    /* D4-P2-06：空 needle 时 strstr 恒命中同一位置、pos 不前进，死循环
     * 挂起（唯一调用方传非空常量，目前不可触发，纵深防御）。空输入
     * 返回 NULL；空 needle 返回原串拷贝（无替换可做）。 */
    if (!in) return NULL;
    if (!needle || !*needle) return xstrdup(in);
    struct sbuf out; sb_init(&out);
    size_t nl=strlen(needle),pos=0; const char *hit;
    while ((hit=strstr(in+pos,needle))) {
        sb_addn(&out,in+pos,(size_t)(hit-(in+pos))); sb_add(&out,rep); pos=(size_t)(hit-in)+nl;
    }
    sb_add(&out,in+pos);
    return out.buf;
}

/* bash 原 python 逻辑已改写为排队期 C 文本变换 + FS_WRITE（事务快照可回滚）。 */
static int fix_chrome_policies(struct txn *t)
{
    struct chrome_state st;
    chrome_collect(&st);
    int queued = 0;
    for (size_t i = 0; i < st.pref_files.n; i++) {
        char *rp = rp_alloc(st.pref_files.v[i]);
        char *c = NULL;
        if (eng_read(rp, &c, NULL) == 0 && c) {
            char *fixed = chrome_prefs_transform(c);
            if (fixed) { txn_queue_fs_write_nofollow(t, rp, fixed); queued = 1; free(fixed); }
            free(c);
        }
        free(rp);
    }
    for (size_t i = 0; i < st.weak_json.n; i++) {
        char *rp = rp_alloc(st.weak_json.v[i]);
        txn_queue_quarantine(t, rp);
        free(rp);
        queued = 1;
    }
    for (size_t i = 0; i < st.tb_files.n; i++) {
        char *rp = rp_alloc(st.tb_files.v[i]);
        char *c = NULL;
        if (eng_read(rp, &c, NULL) == 0 && c) {
            char *fixed = text_replace_all_dup(c, "socketType\", 0", "socketType\", 3");
            if (fixed && strcmp(fixed,c)!=0) { txn_queue_fs_write_nofollow(t, rp, fixed); queued = 1; }
            free(fixed); free(c);
        }
        free(rp);
    }
    const char *pol = cfg_get("linux.apps", "chrome_policy_json");
    if (!pol || !*pol) pol = DEF_CHROME_POLICY_JSON;
    for (int i = 0; CHROME_VARIANTS[i].pkg; i++) {
        if (!st.variants[i]) continue;
        char *path = str_fmt("%s/policies/managed/mint-audit.json", CHROME_VARIANTS[i].prefix);
        char *dir = str_fmt("%s/policies/managed", CHROME_VARIANTS[i].prefix);
        char *rdir = rp_alloc(dir);
        q_mkdir_p(t, rdir);
        free(rdir);
        free(dir);
        char *rp = rp_alloc(path);
        txn_queue_fs_write(t, rp, pol);
        free(rp);
        free(path);
        queued = 1;
    }
    sv_free(&st.pref_files); sv_free(&st.tb_files); sv_free(&st.weak_json);
    return queued ? 0 : 2;
}

/* ================= v1-51. firefox_policies Firefox 策略 ================= */
struct ff_variant { const char *name; const char *policy; };
static const struct ff_variant FF_VARIANTS[] = {
    {"firefox", "/etc/firefox/policies/policies.json"},
    {"firefox-esr", "/etc/firefox-esr/policies/policies.json"},
    {NULL, NULL}
};

static int ff_variant_active(const struct ff_variant *v)
{
    if (strcmp(v->name, "firefox") == 0 && pkg_installed("firefox-esr")) return 0;
    if (pkg_installed(v->name)) return 1;
    char *bin = str_fmt("/usr/bin/%s", v->name);
    int ex = exec_exists(bin);
    free(bin);
    if (ex) return 1;
    /* 策略文件所在目录存在也算变体存在（bash dirname 口径） */
    char *dir = xstrdup(v->policy);
    char *slash = strrchr(dir, '/');
    if (slash) *slash = '\0';
    int dex = dir_exists(dir);
    free(dir);
    return dex;
}

static int scan_firefox_policies(struct findings *out)
{
    int any = 0;
    for (int i = 0; FF_VARIANTS[i].name; i++) {
        if (!ff_variant_active(&FF_VARIANTS[i])) continue;
        any = 1;
        char *c = NULL;
        if (read_file(FF_VARIANTS[i].policy, &c) != 0) {
            findings_add(out, F_FAIL, "%s 未部署策略文件（%s 不存在）",
                         FF_VARIANTS[i].name, FF_VARIANTS[i].policy);
            continue;
        }
        if (strstr(c, "PopupBlocking"))
            findings_add(out, F_PASS, "%s 已部署含 PopupBlocking 的策略", FF_VARIANTS[i].name);
        else
            findings_add(out, F_WARN, "%s 策略文件存在但缺少 PopupBlocking", FF_VARIANTS[i].name);
        free(c);
    }
    if (!any) findings_add(out, F_PASS, "未检测到 Firefox，跳过");
    return 0;
}

static int fix_firefox_policies(struct txn *t)
{
    const char *pol = cfg_get("linux.apps", "firefox_policy_json");
    if (!pol || !*pol) pol = DEF_FIREFOX_POLICY_JSON;
    int queued = 0;
    for (int i = 0; FF_VARIANTS[i].name; i++) {
        if (!ff_variant_active(&FF_VARIANTS[i])) continue;
        char *c = NULL;
        if (read_file(FF_VARIANTS[i].policy, &c) != 0) {
            char *dir = xstrdup(FF_VARIANTS[i].policy);
            char *slash = strrchr(dir, '/');
            if (slash) *slash = '\0';
            char *rdir = rp_alloc(dir);
            q_mkdir_p(t, rdir);
            free(rdir);
            free(dir);
            char *rp = rp_alloc(FF_VARIANTS[i].policy);
            txn_queue_fs_write(t, rp, pol);
            free(rp);
            queued = 1;
            continue;
        }
        int has = strstr(c, "PopupBlocking") != NULL;
        if (!has) {
            /* 最小合并：在 policies 对象内加入 PopupBlocking/DisableTelemetry。
             * 保持其余键原文；对象结构损坏时放弃该项而不是让 RUN/python 绕过事务。 */
            char *merged = json_upsert_in_object(c, "policies", "PopupBlocking", "{\"Default\":true}");
            if (merged) {
                char *m2 = json_upsert_in_object(merged, "policies", "DisableTelemetry", "true");
                /* upsert 不接管输入所有权：m2 成功时旧 merged 须由调用方释放 */
                if (m2) { free(merged); merged = m2; }
                char *rp = rp_alloc(FF_VARIANTS[i].policy);
                txn_queue_fs_write(t, rp, merged);
                free(rp);
                free(merged);
                queued = 1;
            }
        }
        free(c);
    }
    return queued ? 0 : 2;
}

/* ================= v1-52. user_apps 用户默认程序对比（仅扫描） ================= */
static void mimeapps_defaults(const char *path, struct strvec *keys, struct strvec *vals)
{
    char *c = NULL;
    if (read_file(path, &c) != 0) return;
    int n = 0;
    char **lines = split_lines(c, &n);
    int in_sec = 0;
    for (int i = 0; i < n; i++) {
        char *line = trim(lines[i]);
        if (line[0] == '[') { in_sec = strcmp(line, "[Default Applications]") == 0; continue; }
        if (!in_sec) continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        sv_push(keys, xstrndup(line, (size_t)(eq - line)));
        sv_push_dup(vals, eq + 1);
    }
    free_lines(lines, n);
    free(c);
}

static int scan_user_apps(struct findings *out)
{
    if (!cfg_get_bool("linux.apps", "apps_compare_homes", 1)) {
        findings_add(out, F_PASS, "用户应用对比已关闭（apps_compare_homes=false），跳过");
        return 0;
    }
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd");
        return 0;
    }
    struct strvec users = {0}, homes = {0};
    for (int i = 0; i < pw.n; i++)
        if (is_real_user(&pw.v[i])) {
            sv_push_dup(&users, pw.v[i].name);
            sv_push_dup(&homes, pw.v[i].home);
        }
    pw_free(&pw);
    if (!users.n) {
        findings_add(out, F_PASS, "无普通用户，跳过");
        sv_free(&users); sv_free(&homes);
        return 0;
    }
    const char *base_cfg = cfg_get("linux.apps", "apps_baseline_user");
    int bi = 0;
    if (base_cfg && *base_cfg)
        for (size_t i = 0; i < users.n; i++)
            if (strcmp(users.v[i], base_cfg) == 0) bi = (int)i;
    char *bpath = str_fmt("%s/.config/mimeapps.list", homes.v[bi]);
    struct strvec bk = {0}, bv = {0};
    mimeapps_defaults(bpath, &bk, &bv);
    free(bpath);
    int all_same = 1;
    for (size_t i = 0; i < users.n; i++) {
        /* 自装应用清单（信息） */
        char *adir = str_fmt("%s/.local/share/applications", homes.v[i]);
        struct strvec apps = {0};
        collect_dir_files(adir, ".desktop", &apps, 128);
        if (apps.n) {
            struct strvec names = {0};
            for (size_t j = 0; j < apps.n; j++) {
                const char *b = strrchr(apps.v[j], '/');
                sv_push_dup(&names, b ? b + 1 : apps.v[j]);
            }
            char *j = cap_join(names.v, (int)names.n, 10);
            findings_add(out, F_PASS, "用户 %s 自装应用：%s", users.v[i], j);
            free(j);
            sv_free(&names);
        }
        sv_free(&apps);
        free(adir);
        if ((int)i == bi) continue;
        char *mpath = str_fmt("%s/.config/mimeapps.list", homes.v[i]);
        struct strvec k = {0}, v = {0};
        mimeapps_defaults(mpath, &k, &v);
        free(mpath);
        struct strvec diff = {0};
        for (size_t j = 0; j < bk.n; j++) {
            int idx = -1;
            for (size_t m = 0; m < k.n; m++)
                if (strcmp(k.v[m], bk.v[j]) == 0) idx = (int)m;
            if (idx < 0 || strcmp(v.v[idx], bv.v[j]) != 0)
                sv_push_dup(&diff, bk.v[j]);
        }
        for (size_t j = 0; j < k.n; j++)
            if (!list_has(bk.v, (int)bk.n, k.v[j])) sv_push_dup(&diff, k.v[j]);
        if (diff.n) {
            char *j = cap_join(diff.v, (int)diff.n, 8);
            findings_add(out, F_WARN, "用户 %s 的默认程序与基线 %s 不同：%s",
                         users.v[i], users.v[bi], j);
            free(j);
            all_same = 0;
        }
        sv_free(&diff);
        sv_free(&k); sv_free(&v);
    }
    if (all_same) findings_add(out, F_PASS, "各用户默认程序与基线一致");
    sv_free(&bk); sv_free(&bv);
    sv_free(&users); sv_free(&homes);
    return 0;
}

static int fix_user_apps(struct txn *t)
{
    (void)t;
    return 2; /* bash 无 fix：默认程序差异由用户自行确认 */
}

/* ================= v1-53. default_browser 默认浏览器基线 ================= */
static int scan_default_browser(struct findings *out)
{
    const char *req = cfg_get("linux.apps", "default_browser_required");
    if (!req || !*req) {
        findings_add(out, F_PASS, "未配置 default_browser_required，跳过");
        return 0;
    }
    char cur[PATH_MAX];
    snprintf(cur, sizeof(cur), "/usr/bin/x-www-browser");
    char finalp[PATH_MAX] = "";
    int ok = 0;
    for (int hop = 0; hop < 5; hop++) {
        char *rp = rp_alloc(cur);
        struct stat st;
        if (lstat(rp, &st) != 0) { free(rp); break; }
        if (!S_ISLNK(st.st_mode)) {
            snprintf(finalp, sizeof(finalp), "%s", cur);
            ok = 1;
            free(rp);
            break;
        }
        char tgt[PATH_MAX];
        ssize_t r = readlink(rp, tgt, sizeof(tgt) - 1);
        free(rp);
        if (r < 0) break;
        tgt[r] = '\0';
        if (tgt[0] == '/') {
            snprintf(cur, sizeof(cur), "%s", tgt);
        } else {
            char dir[PATH_MAX];
            snprintf(dir, sizeof(dir), "%s", cur);
            char *slash = strrchr(dir, '/');
            if (slash) *slash = '\0';
            char *joined = str_fmt("%s/%s", dir, tgt);
            snprintf(cur, sizeof(cur), "%s", joined);
            free(joined);
        }
        snprintf(finalp, sizeof(finalp), "%s", cur);
        ok = 1;
    }
    if (!ok || !finalp[0])
        findings_add(out, F_FAIL, "/usr/bin/x-www-browser 不存在或链接损坏");
    else if (!strstr(finalp, req))
        findings_add(out, F_FAIL, "默认浏览器为 %s（基线要求含 %s）", finalp, req);
    else
        findings_add(out, F_PASS, "默认浏览器 %s 符合基线", finalp);
    /* 用户级 mimeapps */
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        static const char *const keys[] = {
            "text/html", "x-scheme-handler/http", "x-scheme-handler/https", NULL
        };
        for (int i = 0; i < pw.n; i++) {
            if (!is_real_user(&pw.v[i])) continue;
            char *mpath = str_fmt("%s/.config/mimeapps.list", pw.v[i].home);
            struct strvec k = {0}, v = {0};
            mimeapps_defaults(mpath, &k, &v);
            free(mpath);
            int baduser = 0;
            for (int m = 0; keys[m]; m++) {
                for (size_t j = 0; j < k.n; j++)
                    if (strcmp(k.v[j], keys[m]) == 0 && !strstr(v.v[j], req))
                        baduser = 1;
            }
            if (baduser)
                findings_add(out, F_WARN, "用户 %s 的浏览器类默认程序未指向 %s",
                             pw.v[i].name, req);
            sv_free(&k); sv_free(&v);
        }
    }
    pw_free(&pw);
    return 0;
}

static int fix_default_browser(struct txn *t)
{
    const char *req = cfg_get("linux.apps", "default_browser_required");
    if (!req || !*req) return 2;
    int queued = 0;
    static const char *const bindirs[] = {"/usr/bin", "/usr/local/bin", "/snap/bin", NULL};
    char bin[PATH_MAX] = "";
    for (int i = 0; bindirs[i] && !bin[0]; i++) {
        char *p = str_fmt("%s/%s", bindirs[i], req);
        if (exec_exists(p)) snprintf(bin, sizeof(bin), "%s", p);
        free(p);
    }
    if (bin[0]) {
        const char **av = xmalloc(7 * sizeof(char *));
        av[0] = "update-alternatives"; av[1] = "--install";
        av[2] = "/usr/bin/x-www-browser"; av[3] = "x-www-browser";
        av[4] = xstrdup(bin); av[5] = "100"; av[6] = NULL;
        q_step(t, av, ONFAIL_ABORT, 1);
        q_step4(t, "update-alternatives", "--set", "x-www-browser", bin, ONFAIL_ABORT, 1);
        queued = 1;
    }
    /* /etc/xdg/mimeapps.list */
    static const char *const keys[] = {
        "text/html", "x-scheme-handler/http", "x-scheme-handler/https", NULL
    };
    char *c = NULL;
    if (read_file("/etc/xdg/mimeapps.list", &c) != 0) {
        q_mkdir_p(t, RP("/etc/xdg"));
        txn_queue_fs_write(t, RP("/etc/xdg/mimeapps.list"),
                           "[Default Applications]\n"
                           "text/html=x-www-browser.desktop\n"
                           "x-scheme-handler/http=x-www-browser.desktop\n"
                           "x-scheme-handler/https=x-www-browser.desktop\n");
        queued = 1;
    } else {
        if (!strstr(c, "[Default Applications]"))
            txn_queue_fs_append(t, RP("/etc/xdg/mimeapps.list"), "[Default Applications]");
        for (int m = 0; keys[m]; m++) {
            char *pat = str_fmt("%s=", keys[m]);
            if (!strstr(c, pat)) {
                char *line = str_fmt("%s=x-www-browser.desktop", keys[m]);
                txn_queue_fs_append(t, RP("/etc/xdg/mimeapps.list"), line);
                free(line);
            }
            free(pat);
        }
        free(c);
        queued = 1;
    }
    return queued ? 0 : 2;
}

/* ================= v1-54. runtimes 运行时清点（仅扫描） ================= */
static const char *const DEF_RUNTIMES[] = {
    "node", "npm", "python3", "pip3", "ruby", "php", "java", "go", NULL
};

static int run_cap2(const char *const *argv, char **out)
{
    *out = NULL;
    EngResult r = eng_shell_argv((const char **)argv);
    if (r.rc < 0) { eng_result_free(&r); return -1; }
    struct sbuf sb;
    sb_init(&sb);
    if (r.out) sb_add(&sb, r.out);
    if (r.err) sb_add(&sb, r.err);
    int rc = r.rc; /* 必须在 eng_result_free 之前保存：free 会把 rc 清零（高-1） */
    eng_result_free(&r);
    *out = sb.buf ? sb.buf : xstrdup("");
    return rc;
}

static int scan_runtimes(struct findings *out)
{
    int nr = 0;
    char **rts = load_list_or("linux.apps", "watch_runtimes", DEF_RUNTIMES, &nr);
    long node_min = cfg_get_int("linux.apps", "node_min_major", 18);
    long py_min = cfg_get_int("linux.apps", "python_min_minor", 8);
    for (int i = 0; i < nr; i++) {
        /* D4-P2-17：watch_runtimes 条目直接当 argv[0] 与 which 参数——
         * 只接受裸命令名：非空、不含 '/'（禁路径）、不以 '-' 开头（禁
         * 选项注入）；非法条目跳过并报 WARN（配置错误须可见）。 */
        if (!rts[i] || !*rts[i] || strchr(rts[i], '/') || rts[i][0] == '-') {
            findings_add(out, F_WARN, "watch_runtimes 条目无效（须为不含 / 且不以 - 开头的命令名），已跳过：%s",
                         rts[i] ? rts[i] : "(空)");
            continue;
        }
        const char *av[] = {rts[i], "--version", NULL};
        char *vout = NULL;
        int rc = run_cap2(av, &vout);
        if (rc < 0 || !vout || !*vout) { free(vout); continue; }
        char ver[128];
        {
            int n = 0;
            char **lines = split_lines(vout, &n);
            snprintf(ver, sizeof(ver), "%s", n > 0 ? trim(lines[0]) : "");
            free_lines(lines, n);
        }
        free(vout);
        char *pout = NULL;
        const char *wav[] = {"which", "--", rts[i], NULL};
        const char *path = rts[i];
        char pathbuf[PATH_MAX] = "";
        if (run_cap(wav, &pout) == 0 && pout && *pout) {
            int n = 0;
            char **lines = split_lines(pout, &n);
            if (n > 0) snprintf(pathbuf, sizeof(pathbuf), "%s", trim(lines[0]));
            free_lines(lines, n);
            if (pathbuf[0]) path = pathbuf;
        }
        free(pout);
        findings_add(out, F_PASS, "%s: %s（%s）", rts[i], ver, path);
        if (strcmp(rts[i], "node") == 0) {
            const char *v = strchr(ver, 'v');
            long major = v ? strtol(v + 1, NULL, 10) : 0;
            if (major > 0 && major < node_min)
                findings_add(out, F_WARN, "node 主版本 %ld 低于基线 %ld", major, node_min);
        }
        if (strcmp(rts[i], "python3") == 0) {
            const char *v = strstr(ver, "3.");
            if (v) {
                long minor = strtol(v + 2, NULL, 10);
                if (minor < py_min)
                    findings_add(out, F_WARN, "python3 次版本 3.%ld 低于基线 3.%ld", minor, py_min);
            }
        }
    }
    findings_add(out, F_PASS, "运行时清点完成（详见上方）");
    cfg_free_list(rts, nr);
    return 0;
}

static int fix_runtimes(struct txn *t)
{
    (void)t;
    return 2; /* bash 无 fix：运行时版本由业务决定 */
}

/* ================= v1-56. screen_lock 系统级锁屏 ================= */
static const char *SCREENLOCK_KEYS =
    "# ccs-audit 写入（v1 移植 bash 版）\n"
    "[org/gnome/desktop/screensaver]\n"
    "lock-enabled=true\n"
    "lock-delay=uint32 0\n"
    "\n"
    "[org/gnome/desktop/session]\n"
    "idle-delay=uint32 900\n"
    "\n"
    "[org/cinnamon/desktop/screensaver]\n"
    "lock-enabled=true\n"
    "lock-delay=uint32 0\n"
    "\n"
    "[org/cinnamon/desktop/session]\n"
    "idle-delay=uint32 900\n"
    "\n"
    "[org/mate/screensaver]\n"
    "lock-enabled=true\n"
    "\n"
    "[org/gnome/desktop/media-handling]\n"
    "automount=false\n"
    "automount-open=false\n"
    "autorun-never=true\n"
    "\n"
    "[org/cinnamon/desktop/media-handling]\n"
    "automount=false\n"
    "automount-open=false\n"
    "autorun-never=true\n";
static const char *SCREENLOCK_LOCKS =
    "/org/gnome/desktop/screensaver/lock-enabled\n"
    "/org/gnome/desktop/screensaver/lock-delay\n"
    "/org/gnome/desktop/session/idle-delay\n"
    "/org/cinnamon/desktop/screensaver/lock-enabled\n"
    "/org/cinnamon/desktop/screensaver/lock-delay\n"
    "/org/cinnamon/desktop/session/idle-delay\n"
    "/org/gnome/desktop/media-handling/automount\n"
    "/org/gnome/desktop/media-handling/automount-open\n"
    "/org/gnome/desktop/media-handling/autorun-never\n"
    "/org/cinnamon/desktop/media-handling/automount\n"
    "/org/cinnamon/desktop/media-handling/automount-open\n"
    "/org/cinnamon/desktop/media-handling/autorun-never\n";

static int scan_screen_lock(struct findings *out)
{
    if (!cfg_get_bool("linux.desktop", "enable_fix_desktop_lock", 1)) {
        findings_add(out, F_PASS, "系统级锁屏已关闭（enable_fix_desktop_lock=false），跳过");
        return 0;
    }
    char *c = NULL;
    if (read_file("/etc/dconf/db/local.d/00-mint-audit-screenlock", &c) == 0 &&
        strstr(c, "lock-enabled=true"))
        findings_add(out, F_PASS, "已部署系统级锁屏策略（dconf local.d）");
    else
        findings_add(out, F_WARN, "未部署系统级锁屏策略（dconf 00-mint-audit-screenlock 缺失或未启用锁定）");
    free(c);
    return 0;
}

static int fix_screen_lock(struct txn *t)
{
    if (!cfg_get_bool("linux.desktop", "enable_fix_desktop_lock", 1)) return 2;
    q_mkdir_p(t, RP("/etc/dconf/profile"));
    q_mkdir_p(t, RP("/etc/dconf/db/local.d/locks"));
    /* B-P2-9：dconf profile 不整文件覆写（丢 ibus 等其他 db）；保留原行，
     * 只补缺失的 user-db:user / system-db:local 两行。 */
    {
        char *prof = NULL;
        struct sbuf pb; sb_init(&pb);
        int have_user = 0, have_local = 0;
        if (read_file("/etc/dconf/profile/user", &prof) == 0 && prof) {
            sb_add(&pb, prof);
            if (pb.buf && pb.buf[0] && pb.buf[strlen(pb.buf) - 1] != '\n') sb_add(&pb, "\n");
            have_user = strstr(prof, "user-db:user") != NULL;
            have_local = strstr(prof, "system-db:local") != NULL;
            free(prof);
        }
        if (!have_user) sb_add(&pb, "user-db:user\n");
        if (!have_local) sb_add(&pb, "system-db:local\n");
        txn_queue_fs_write(t, RP("/etc/dconf/profile/user"), pb.buf ? pb.buf : "");
        sb_free(&pb);
    }
    txn_queue_fs_write(t, RP("/etc/dconf/db/local.d/00-mint-audit-screenlock"), SCREENLOCK_KEYS);
    txn_queue_fs_write(t, RP("/etc/dconf/db/local.d/locks/00-mint-audit-screenlock"),
                       SCREENLOCK_LOCKS);
    if (!in_sandbox()) {
        const char **av = xmalloc(3 * sizeof(char *));
        av[0] = "dconf"; av[1] = "update"; av[2] = NULL;
        q_step(t, av, ONFAIL_CONTINUE, 0); /* dconf CLI 缺失时不算失败（bash 同语义） */
    }
    return 0;
}

/* ================= v1-58. suspicious_files 可疑文件清查 ================= */
static const char *const DEF_SUSP_EXTS[] = {
    "sh", "pl", "cgi", "bat", "vbs", "ps1", "exe", NULL
};
static const char *const DEF_SUSP_NAMES[] = {
    "*password*", "*passwd*", "*--checkpoint*", "rockyou*", "*wordlist*",
    "*.pcap", "*.pcapng", "*.kdbx", "*.exe", "*.AppImage", "*.iso",
    "*minecraft*", "*2048*", "*-chpasswd*", "user-passwords*", "id_rsa",
    "*.pem", NULL
};
static const char *const DEF_SUSP_DIRS[] = {
    "/tmp", "/dev/shm", "/var/tmp", "/home", "/root", "/srv", "/opt",
    "/usr/local", "/var/www", "/usr/games", NULL
};
static const char *const DEF_SUSP_EXCL[] = {
    ".cache", "node_modules", ".venv", "venv", "site-packages", ".npm",
    ".cargo", ".mozilla", "thunderbird", ".config", ".local", NULL
};

static void suspicious_collect(struct strvec *hits)
{
    const char *raw = cfg_get("linux.files", "suspicious_scan_dirs");
    if (raw && !*raw) return;
    int nd = 0, ne = 0, nn2 = 0, nx = 0, nl = 0;
    char **dirs = load_list_or("linux.files", "suspicious_scan_dirs", DEF_SUSP_DIRS, &nd);
    char **exts = load_list_or("linux.files", "suspicious_extensions", DEF_SUSP_EXTS, &ne);
    char **names = load_list_or("linux.files", "suspicious_names", DEF_SUSP_NAMES, &nn2);
    char **excl = load_list_or("linux.files", "suspicious_exclude_dirs", DEF_SUSP_EXCL, &nx);
    char **loose = load_list_or("linux.services", "prohibited_loose_names",
                                DEF_PROHIB_LOOSE, &nl);
    long maxkb = cfg_get_int("linux.files", "suspicious_max_kb", 100);
    struct strvec globs = {0};
    for (int i = 0; i < nn2; i++) sv_push_dup(&globs, names[i]);
    for (int i = 0; i < nl; i++) sv_push_dup(&globs, loose[i]);
    /* 集合 1：小脚本文件（按后缀+大小） */
    for (int d = 0; d < nd && (int)hits->n < 100; d++) {
        struct v1_hits wh = {0};
        v1_walk(dirs[d], 0, excl, nx, &wh, 20000);
        for (int j = 0; j < wh.n && (int)hits->n < 100; j++) {
            if (wh.v[j].is_dir) continue; /* 链接按链接名计入 */
            if (!wh.v[j].is_link && wh.v[j].size >= maxkb * 1024) continue;
            const char *base = strrchr(wh.v[j].orig, '/');
            base = base ? base + 1 : wh.v[j].orig;
            const char *dot = strrchr(base, '.');
            if (!dot || dot == base) continue;
            char ext[16];
            snprintf(ext, sizeof(ext), "%s", dot + 1);
            str_lower(ext);
            if (list_has(exts, ne, ext) &&
                !list_has(hits->v, (int)hits->n, wh.v[j].orig))
                sv_push_dup(hits, wh.v[j].orig);
        }
        v1_hits_free(&wh);
    }
    /* 集合 2：敏感文件名（固定目录，深度 ≤5） */
    static const char *const namedirs[] = {
        "/home", "/root", "/srv", "/opt", "/usr/local", "/tmp", "/var/tmp",
        "/dev/shm", "/usr/games", NULL
    };
    for (int d = 0; namedirs[d] && (int)hits->n < 100; d++) {
        struct v1_hits wh = {0};
        v1_walk(namedirs[d], 5, excl, nx, &wh, 20000);
        for (int j = 0; j < wh.n && (int)hits->n < 100; j++) {
            if (wh.v[j].is_dir) continue; /* 链接按链接名计入 */
            const char *base = strrchr(wh.v[j].orig, '/');
            base = base ? base + 1 : wh.v[j].orig;
            for (size_t k = 0; k < globs.n; k++)
                if (fnmatch(globs.v[k], base, 0) == 0) {
                    if (!list_has(hits->v, (int)hits->n, wh.v[j].orig))
                        sv_push_dup(hits, wh.v[j].orig);
                    break;
                }
        }
        v1_hits_free(&wh);
    }
    /* 集合 3：/home 下的 Trash/Games/游戏目录 */
    {
        struct v1_hits wh = {0};
        v1_walk("/home", 3, NULL, 0, &wh, 20000);
        for (int j = 0; j < wh.n && (int)hits->n < 100; j++) {
            if (!wh.v[j].is_dir) continue;
            const char *base = strrchr(wh.v[j].orig, '/');
            base = base ? base + 1 : wh.v[j].orig;
            if (strcmp(base, "Trash") == 0 || strcmp(base, "Games") == 0 ||
                strcmp(base, "2048") == 0 || fnmatch_ci("*minecraft*", base))
                if (!list_has(hits->v, (int)hits->n, wh.v[j].orig))
                    sv_push_dup(hits, wh.v[j].orig);
        }
        v1_hits_free(&wh);
    }
    cfg_free_list(dirs, nd); cfg_free_list(exts, ne); cfg_free_list(names, nn2);
    cfg_free_list(excl, nx); cfg_free_list(loose, nl);
    sv_free(&globs);
}

static int scan_suspicious_files(struct findings *out)
{
    const char *raw = cfg_get("linux.files", "suspicious_scan_dirs");
    if (raw && !*raw) {
        findings_add(out, F_PASS, "未配置扫描目录（suspicious_scan_dirs 为空），跳过");
        return 0;
    }
    struct strvec hits = {0};
    suspicious_collect(&hits);
    if (hits.n) {
        char *j = cap_join(hits.v, (int)hits.n, 10);
        findings_add(out, F_FAIL, "发现可疑/敏感文件 %d 个（上限 100，修复后请复扫）：%s", (int)hits.n, j);
        free(j);
    } else {
        findings_add(out, F_PASS, "扫描目录内无可疑文件");
    }
    sv_free(&hits);
    return 0;
}

static int fix_suspicious_files(struct txn *t)
{
    if (!quarantine_ok()) return gate_skip_quarantine();
    struct strvec hits = {0};
    suspicious_collect(&hits);
    int queued = 0;
    for (size_t i = 0; i < hits.n; i++) {
        char *rp = rp_alloc(hits.v[i]);
        txn_queue_quarantine(t, rp);
        free(rp);
        queued = 1;
    }
    sv_free(&hits);
    return queued ? 0 : 2;
}

/* ================= v1-59. symlinks 符号链接检查 ================= */
static const char *const DEF_SYMLINK_DIRS[] = {"/etc", "/usr/local", "/opt", NULL};

static void symlink_collect(struct strvec *broken, struct strvec *susp)
{
    int nd = 0;
    char **dirs = load_list_or("linux.files", "symlink_scan_dirs", DEF_SYMLINK_DIRS, &nd);
    for (int d = 0; d < nd; d++) {
        struct v1_hits wh = {0};
        v1_walk(dirs[d], 0, NULL, 0, &wh, 20000);
        for (int j = 0; j < wh.n; j++) {
            if (!wh.v[j].is_link) continue;
            char *rp = rp_alloc(wh.v[j].orig);
            struct stat st;
            if (stat(rp, &st) != 0 && (int)broken->n < 50)
                sv_push_dup(broken, wh.v[j].orig);
            free(rp);
            if (strncmp(wh.v[j].orig, "/usr/local/bin/", 15) == 0 ||
                strncmp(wh.v[j].orig, "/usr/local/sbin/", 16) == 0) {
                const char *tg = wh.v[j].target;
                if (strncmp(tg, "/tmp/", 5) == 0 || strncmp(tg, "/home/", 6) == 0 ||
                    strncmp(tg, "/dev/shm/", 9) == 0)
                    sv_push_dup(susp, wh.v[j].orig);
            }
        }
        v1_hits_free(&wh);
    }
    cfg_free_list(dirs, nd);
}

static int scan_symlinks(struct findings *out)
{
    struct strvec broken = {0}, susp = {0};
    symlink_collect(&broken, &susp);
    if (broken.n) {
        char *j = cap_join(broken.v, (int)broken.n, 10);
        findings_add(out, F_WARN, "存在失效符号链接：%s", j);
        free(j);
    }
    if (susp.n) {
        char *j = cap_join(susp.v, (int)susp.n, 10);
        findings_add(out, F_FAIL, "/usr/local 下符号链接指向临时/用户目录（可劫持）：%s", j);
        free(j);
    }
    if (!susp.n) findings_add(out, F_PASS, "系统目录符号链接正常");
    sv_free(&broken); sv_free(&susp);
    return 0;
}

static int fix_symlinks(struct txn *t)
{
    if (!destructive()) return gate_skip_destructive();
    struct strvec broken = {0}, susp = {0};
    symlink_collect(&broken, &susp);
    int queued = 0;
    for (size_t i = 0; i < susp.n; i++) {
        char *rp = rp_alloc(susp.v[i]);
        q_step3(t, "rm", "-f", rp, ONFAIL_ABORT, 1);
        free(rp); /* q_step3 不释放元素串；txn 已深拷贝，排队后释放 */
        queued = 1;
    }
    sv_free(&broken); sv_free(&susp);
    return queued ? 0 : 2;
}

/* ================= v1 注册表（本 TU 的 39 项；全局顺序由 registry 合并） ================= */
const struct check_item linux_v1_checks[] = {
    {"admins",              "管理组成员",         "accounts",    RISK_HIGH, scan_admins,              fix_admins},
    {"group_members",       "关键组成员",         "accounts",    RISK_LOW,  scan_group_members,       fix_group_members},
    {"uid0",                "隐藏 root 账户",     "accounts",    RISK_HIGH, scan_uid0,                fix_uid0},
    {"hidden_users",        "系统段可登录账户",   "accounts",    RISK_HIGH, scan_hidden_users,        fix_hidden_users},
    {"root_lock",           "root 密码锁定",      "accounts",    RISK_HIGH, scan_root_lock,           fix_root_lock},
    {"kernel_modules",      "危险内核模块",       "system",      RISK_LOW,  scan_kernel_modules,      fix_kernel_modules},
    {"umask",               "默认 umask 与 shell 环境", "system", RISK_MED, scan_umask,               fix_umask},
    {"mounts",              "挂载点与挂载选项",   "system",      RISK_HIGH, scan_mounts,              fix_mounts},
    {"grub",                "GRUB 启动参数",      "system",      RISK_MED,  scan_grub,                fix_grub},
    {"media_files",         "媒体文件清查",       "files",       RISK_HIGH, scan_media_files,         fix_media_files},
    {"answer_files",        "取证答案文件",       "files",       RISK_LOW,  scan_answer_files,        fix_answer_files},
    {"pkg_tamper",          "系统二进制完整性",   "system",      RISK_LOW,  scan_pkg_tamper,          fix_pkg_tamper},
    {"system_hardening",    "系统加固面",         "system",      RISK_MED,  scan_system_hardening,    fix_system_hardening},
    {"client_hygiene",      "客户端卫生",         "apps",        RISK_MED,  scan_client_hygiene,      fix_client_hygiene},
    {"log_health",          "日志健康",           "system",      RISK_MED,  scan_log_health,          fix_log_health},
    {"web_root",            "Web 根高危文件",     "services",    RISK_HIGH, scan_web_root,            fix_web_root},
    {"orphan_files",        "无主文件",           "system",      RISK_HIGH, scan_orphan_files,        fix_orphan_files},
    {"listening_ports",     "监听端口",           "services",    RISK_LOW,  scan_listening_ports,     fix_listening_ports},
    {"prohibited_software", "禁用软件",           "services",    RISK_HIGH, scan_prohibited_software, fix_prohibited_software},
    {"persistence_shell",   "shell 持久化",       "persistence", RISK_HIGH, scan_persistence_shell,   fix_persistence_shell},
    {"updates",             "待安装更新",         "updates",     RISK_HIGH, scan_updates,             fix_updates},
    {"apt_sources",         "软件源",             "updates",     RISK_MED,  scan_apt_sources,         fix_apt_sources},
    {"firewall",            "防火墙启用状态",     "network",     RISK_MED,  scan_firewall,            fix_firewall},
    {"hosts",               "hosts 文件",         "network",     RISK_MED,  scan_hosts,               fix_hosts},
    {"resolv",              "DNS 配置",           "network",     RISK_MED,  scan_resolv,              fix_resolv},
    {"sshd",                "sshd 配置基线",      "ssh",         RISK_MED,  scan_sshd,                fix_sshd},
    {"security_tools",      "必需安全组件",       "security",    RISK_MED,  scan_security_tools,      fix_security_tools},
    {"auditd_rules",        "auditd 监控规则",    "security",    RISK_MED,  scan_auditd_rules,        fix_auditd_rules},
    {"fail2ban",            "fail2ban 防爆破",    "security",    RISK_MED,  scan_fail2ban,            fix_fail2ban},
    {"ssh_brute",           "SSH 爆破痕迹",       "ssh",         RISK_LOW,  scan_ssh_brute,           fix_ssh_brute},
    {"chrome_policies",     "Chrome 管控策略",    "apps",        RISK_LOW,  scan_chrome_policies,     fix_chrome_policies},
    {"firefox_policies",    "Firefox 管控策略",   "apps",        RISK_LOW,  scan_firefox_policies,    fix_firefox_policies},
    {"user_apps",           "用户默认程序对比",   "apps",        RISK_LOW,  scan_user_apps,           fix_user_apps},
    {"default_browser",     "默认浏览器基线",     "apps",        RISK_LOW,  scan_default_browser,     fix_default_browser},
    {"runtimes",            "运行时清点",         "apps",        RISK_LOW,  scan_runtimes,            fix_runtimes},
    {"screen_lock",         "系统级锁屏",         "desktop",     RISK_LOW,  scan_screen_lock,         fix_screen_lock},
    {"autostart",           "桌面自启项",         "services",    RISK_HIGH, scan_autostart,           fix_autostart},
    {"suspicious_files",    "可疑文件清查",       "files",       RISK_HIGH, scan_suspicious_files,    fix_suspicious_files},
    {"symlinks",            "符号链接检查",       "files",       RISK_MED,  scan_symlinks,            fix_symlinks},
};
const int linux_v1_checks_count = (int)(sizeof(linux_v1_checks) / sizeof(linux_v1_checks[0]));
