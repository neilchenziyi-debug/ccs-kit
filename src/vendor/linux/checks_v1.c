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

/* deep17 P2-11：动态 token（长字段不截断/不整行忽略） */
static char *line_token_dyn(const char *line, int k)
{
    const char *p = line;
    for (int i = 0; i <= k; i++) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) return NULL;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (i == k) return xstrndup(st, (size_t)(p - st));
    }
    return NULL;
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
    /* deep16 B-P1-8：输出截断不得按完整解析（dpkg 全表/监听列表等
     * 缺条目会被误判 PASS）；返回 -2，调用方按查询失败处理。 */
    if (r.truncated) { eng_result_free(&r); return -2; }
    if (out) { *out = r.out; r.out = NULL; }
    int rc = r.rc; /* 必须在 eng_result_free 之前保存：free 会把 rc 清零（高-1） */
    eng_result_free(&r);
    return rc;
}

/* 自检钩子（tests/selftest_linux3.c，高-1 回归）：run_cap 是 static，
 * 经此转发供自检断言「子进程非 0 退出码不被 eng_result_free 清零」。
 * 生产路径不调用本函数。 */
#ifndef CCS_NO_SELFTEST
int ccs_test_run_cap(const char *const *argv, char **out)
{
    return run_cap(argv, out);
}
#endif

/* deep14 C/P1-5：扫描 epoch 内 dpkg-query 全表只查一次（旧实现逐包
 * 子进程，全轮数十次）；epoch 外（fix 期装包后）直查不读陈旧表。 */
static long g_walk_epoch_gen_fwd(void);
static struct strvec g_pkg_table = {0};
static int g_pkg_table_loaded = 0;
static int g_pkg_query_failed = 0;
CCS_WEAK int ccs_pkg_query_failed(void) { return g_pkg_query_failed; }
static long g_pkg_epoch_seen = -1;
CCS_WEAK int ccs_pkg_installed(const char *pkg)
{
    if (ccs_walk_cache_active()) {
        if (g_pkg_epoch_seen != g_walk_epoch_gen_fwd()) {
            g_pkg_epoch_seen = g_walk_epoch_gen_fwd();
            g_pkg_table_loaded = 0;
            sv_free(&g_pkg_table);
        }
        if (!g_pkg_table_loaded) {
            g_pkg_table_loaded = 1;
            char *out = NULL;
            char *admin = NULL;
            const char *av[6]; int nav = 0;
            av[nav++] = "dpkg-query";
            if (in_sandbox()) {
                admin = str_fmt("--admindir=%s", RP("/var/lib/dpkg"));
                av[nav++] = admin;
            }
            av[nav++] = "-W";
            av[nav++] = "-f=${Package} ${Status}\n";
            av[nav] = NULL;
            g_pkg_query_failed = 0;
            if (run_cap(av, &out) == 0 && out) {
                int n = 0;
                char **lines = split_lines(out, &n);
                for (int i = 0; i < n; i++)
                    if (strstr(lines[i], " install ok installed")) {
                        char name[256];
                        if (line_token(lines[i], 0, name, sizeof(name)) == 0) {
                            char *colon = strchr(name, ':');
                            if (colon) *colon = '\0'; /* multiarch */
                            sv_push_dup(&g_pkg_table, name);
                        }
                    }
                free_lines(lines, n);
            }
            else g_pkg_query_failed = 1;
            free(out);
            free(admin);
        }
        {
            char bare[256];
            snprintf(bare, sizeof(bare), "%s", pkg);
            char *colon = strchr(bare, ':');
            if (colon) *colon = '\0';
            return list_has(g_pkg_table.v, (int)g_pkg_table.n, bare);
        }
    }
    g_pkg_table_loaded = 0;
    sv_free(&g_pkg_table);
    char *out = NULL;
    char *admin = NULL;
    const char *av[7]; int nav = 0;
    av[nav++] = "dpkg-query";
    if (in_sandbox()) {
        admin = str_fmt("--admindir=%s", RP("/var/lib/dpkg"));
        av[nav++] = admin;
    }
    av[nav++] = "-W"; av[nav++] = "-f=${Status}"; av[nav++] = pkg;
    av[nav] = NULL;
    int qrc = run_cap(av, &out);
    free(admin);
    if (qrc == -2) g_pkg_query_failed = 1; /* deep16 B-P1-8 截断 */
    if (qrc != 0 || !out) { free(out); return 0; }
    int ok = strstr(out, "install ok installed") != NULL;
    free(out);
    return ok;
}

static int pkg_installed(const char *pkg) { return ccs_pkg_installed(pkg); }

/* 排队一条 argv RUN 步骤；txn_queue_run_steps 深拷贝 argv 数组与每个
 * 字符串，排队返回后调用方即可释放自己的 argv 数组（元素是字面量或调用
 * 方字符串时不释放元素；堆分配的元素字符串由调用方负责释放）。 */
/* deep24 P0-1：q_step 返回排队结果。中央拦截拒绝入队时
 * 调用方不得再 txn_mark_last_finally 误标队尾既有动作
 * （full-upgrade 被误标 finally 绕 apt 守卫的铁律旁路）。 */
static int q_step(struct txn *t, const char **argv, int onfail, int required)
{
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = argv;
    st.onfail = (unsigned char)onfail;
    return txn_queue_run_steps(t, &st, 1, required);
}

/* deep13 B 长耗时步已统一走 ccs_queue_apt_step（deep18 B
 * P1-6：≥900+锁超时，checks_m2.c 实现），本 TU 不再自备。 */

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
/* deep14 B P0-1：cp_destructive EV 与 destructive 同门（隔离/后门类） */
static int destructive_or_cp(void) { return ccs_destructive_or_cp(); }
static int quarantine_ok(void) { return ccs_quarantine_or_cp(); }
/* P2-17：门控跳过时写明原因（main 计划/汇总读取），不再静默 return 2。 */
static int gate_skip_destructive(void)
{
    ccs_fix_skip_reason_set("destructive/cp_destructive 未开启，破坏性修复被门控跳过");
    return 2;
}
static int gate_skip_quarantine(void)
{
    if (!destructive_or_cp())
        ccs_fix_skip_reason_set("destructive/cp_destructive 未开启，隔离类修复被门控跳过");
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
        if (i) sb_add(&sb, ", "); /* deep16 A-P2：名单分隔清晰 */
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
struct v1_hits {
    struct v1_ent *v; int n, cap;
    int truncated;     /* deep17 P2-2：cap/深度32/不可读截断 */
    int depth_limited; /* maxdepth 外仍有条目被跳过 */
};

static void v1_hits_free(struct v1_hits *h)
{
    for (int i = 0; i < h->n; i++) free(h->v[i].orig);
    free(h->v);
    h->v = NULL; h->n = 0; h->cap = 0; h->truncated = 0; h->depth_limited = 0;
}

/* prune_names：目录名命中（路径任一组件）则不进入（bash -not -path 风格的近似：
 * 按目录 basename 匹配）。maxdepth<=0 表示不限（内部仍以 32 层封顶防环）。 */
static void v1_walk_rec(const char *orig, int depth, int maxdepth,
                        char **prune, int nprune, struct v1_hits *hits, int cap)
{
    if (hits->n >= cap) { hits->truncated = 1; return; }
    if (depth > 32) { hits->truncated = 1; return; }
    char *real = rp_alloc(orig);
    char **names = NULL; size_t nn = 0;
    int lrc = eng_listdir(real, &names, &nn); /* 已排序，确定性 */
    if (lrc != 0) {
        /* 目录存在但读不了 = 不完整；不存在静默（与旧口径一致） */
        struct stat dst;
        if (stat(real, &dst) == 0 && S_ISDIR(dst.st_mode))
            hits->truncated = 1;
        free(real);
        return;
    }
    free(real);
    if (maxdepth > 0 && depth > maxdepth) {
        for (size_t i = 0; i < nn; i++)
            if (strcmp(names[i], ".") != 0 && strcmp(names[i], "..") != 0)
                hits->depth_limited = 1;
        eng_listdir_free(names, nn);
        return;
    }
    for (size_t ni = 0; ni < nn; ni++) {
        if (hits->n >= cap) { hits->truncated = 1; break; }
        const char *dname = names[ni];
        if (strcmp(dname, ".") == 0 || strcmp(dname, "..") == 0) continue;
        char *child = str_fmt("%s/%s", orig, dname);
        char *rp = rp_alloc(child);
        struct stat st;
        if (lstat(rp, &st) != 0) {
            hits->truncated = 1;
            free(rp); free(child); continue;
        }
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
                if (strcmp(dname, prune[i]) == 0) pruned = 1;
            if (!pruned) v1_walk_rec(e->orig, depth + 1, maxdepth, prune, nprune, hits, cap);
        }
    }
    eng_listdir_free(names, nn);
}

/* deep14 C：扫描期共享遍历缓存（epoch 由 main 初扫循环 begin/end）。
 * media/suspicious/symlinks/chrome 等对 /home、/tmp 等同目录同深度
 * 同 prune 的重复遍历在 epoch 内只走一次；epoch 外（fix/复扫/单测
 * 直调）行为与旧版逐字一致，绝不读陈旧清单。缓存条目深拷贝进出，
 * 调用方仍按 v1_hits_free 释放自己的副本。 */
CCS_WEAK int ccs_g_walk_epoch = 0;
CCS_WEAK long ccs_g_walk_epoch_gen = 0;
CCS_WEAK long ccs_g_walk_count = 0;
#define g_walk_epoch ccs_g_walk_epoch
#define g_walk_epoch_gen ccs_g_walk_epoch_gen
#define g_walk_count ccs_g_walk_count
struct v1_walk_cache_ent { char *key; struct v1_hits hits;
    /* deep18 B 速度：缓存键放宽共享——记录 base/深度/cap/prune，
     * 深遍历结果可过滤出浅遍历（同 base 同 prune、缓存深度与
     * cap 均不小于请求时复用，旧键含深度/cap 致 /home 深度
     * 4/5/6/不限各走一遍） */
    char *base; int maxdepth; int cap; char *prune_key; };
CCS_WEAK struct v1_walk_cache_ent *ccs_g_walk_cache = NULL;
CCS_WEAK int ccs_g_walk_cache_n = 0, ccs_g_walk_cache_cap = 0;
#define g_walk_cache ccs_g_walk_cache
#define g_walk_cache_n ccs_g_walk_cache_n
#define g_walk_cache_cap ccs_g_walk_cache_cap

static long g_walk_epoch_gen_fwd(void) { return g_walk_epoch_gen; }
CCS_WEAK void ccs_walk_cache_begin(void)
{
    for (int i = 0; i < g_walk_cache_n; i++) {
        free(g_walk_cache[i].key);
        free(g_walk_cache[i].base);
        free(g_walk_cache[i].prune_key);
        v1_hits_free(&g_walk_cache[i].hits);
    }
    g_walk_cache_n = 0;
    g_walk_epoch = 1;
    g_walk_epoch_gen++;
}
CCS_WEAK void ccs_walk_cache_end(void)
{
    ccs_walk_cache_begin();
    g_walk_epoch = 0;
}
CCS_WEAK int ccs_walk_cache_active(void) { return g_walk_epoch; }
CCS_WEAK long ccs_walk_count(void) { return g_walk_count; }
CCS_WEAK long ccs_walk_epoch_gen(void) { return g_walk_epoch_gen; }
CCS_WEAK void ccs_walk_count_reset(void) { g_walk_count = 0; }
CCS_WEAK void ccs_walk_count_inc(void) { g_walk_count++; }

static char *v1_walk_key(const char *base, int maxdepth, char **prune,
                         int nprune, int cap)
{
    struct sbuf sb; sb_init(&sb);
    const char *root = ccs_audit_root();
    sb_addf(&sb, "%s|%s|%d|%d|", root ? root : "", base, maxdepth, cap);
    for (int i = 0; i < nprune; i++) { sb_add(&sb, prune[i]); sb_add(&sb, ","); }
    return sb.buf ? sb.buf : xstrdup("");
}
static void v1_hits_copy(struct v1_hits *dst, const struct v1_hits *src)
{
    if (src->truncated) dst->truncated = 1;
    if (src->depth_limited) dst->depth_limited = 1;
    for (int i = 0; i < src->n; i++) {
        if (dst->n == dst->cap) {
            dst->cap = dst->cap ? dst->cap * 2 : 64;
            dst->v = xrealloc(dst->v, (size_t)dst->cap * sizeof(struct v1_ent));
        }
        dst->v[dst->n] = src->v[i];
        dst->v[dst->n].orig = xstrdup(src->v[i].orig);
        dst->n++;
    }
}
static char *v1_prune_key(char **prune, int nprune)
{
    /* prune 集合序无关：排序后拼接 */
    struct strvec sv = {0};
    for (int i = 0; i < nprune; i++) sv_push_dup(&sv, prune[i]);
    for (size_t i = 0; i < sv.n; i++)
        for (size_t j = i + 1; j < sv.n; j++)
            if (strcmp(sv.v[i], sv.v[j]) > 0) {
                char *tmp = sv.v[i]; sv.v[i] = sv.v[j]; sv.v[j] = tmp;
            }
    struct sbuf sb; sb_init(&sb);
    for (size_t i = 0; i < sv.n; i++) { sb_add(&sb, sv.v[i]); sb_add(&sb, ","); }
    sv_free(&sv);
    return sb.buf ? sb.buf : xstrdup("");
}
static int v1_rel_depth(const char *base, const char *orig)
{
    size_t bl = strlen(base);
    if (strncmp(orig, base, bl) != 0 || orig[bl] != '/') return 999;
    int d = 1;
    for (const char *q = orig + bl + 1; *q; q++)
        if (*q == '/') d++;
    return d;
}
static void v1_walk(const char *orig_base, int maxdepth, char **prune, int nprune,
                    struct v1_hits *hits, int cap)
{
    if (!g_walk_epoch || hits->n > 0) {
        g_walk_count++;
        v1_walk_rec(orig_base, 1, maxdepth, prune, nprune, hits, cap);
        return;
    }
    char *key = v1_walk_key(orig_base, maxdepth, prune, nprune, cap);
    char *pkey = v1_prune_key(prune, nprune);
    const char *root = ccs_audit_root();
    char *base_key = str_fmt("%s|%s", root ? root : "", orig_base);
    for (int i = 0; i < g_walk_cache_n; i++) {
        struct v1_walk_cache_ent *e = &g_walk_cache[i];
        if (strcmp(e->key, key) == 0) {
            v1_hits_copy(hits, &e->hits);
            free(key); free(pkey); free(base_key);
            return;
        }
        /* 放宽共享：同 base、同 prune 集、缓存深度/cap 覆盖请求 */
        int depth_ok = (e->maxdepth == 0) ||
                       (maxdepth > 0 && e->maxdepth >= maxdepth);
        if (!depth_ok || e->cap < cap) continue;
        if (!e->base || strcmp(e->base, base_key) != 0) continue;
        if (!e->prune_key || strcmp(e->prune_key, pkey) != 0) continue;
        for (int j = 0; j < e->hits.n; j++) {
            int rd = v1_rel_depth(orig_base, e->hits.v[j].orig);
            if (maxdepth > 0 && rd > maxdepth) {
                hits->depth_limited = 1;
                continue;
            }
            if (hits->n >= cap) { hits->truncated = 1; break; }
            struct v1_hits one = {0};
            one.v = &e->hits.v[j]; one.n = 1;
            v1_hits_copy(hits, &one);
        }
        if (e->hits.truncated && hits->n >= cap) hits->truncated = 1;
        if (e->hits.depth_limited && maxdepth > 0 &&
            (e->maxdepth == 0 || e->maxdepth >= maxdepth))
            hits->depth_limited = 1;
        free(key); free(pkey); free(base_key);
        return;
    }
    g_walk_count++;
    struct v1_hits fresh = {0};
    v1_walk_rec(orig_base, 1, maxdepth, prune, nprune, &fresh, cap);
    if (g_walk_cache_n == g_walk_cache_cap) {
        g_walk_cache_cap = g_walk_cache_cap ? g_walk_cache_cap * 2 : 16;
        g_walk_cache = xrealloc(g_walk_cache,
                                (size_t)g_walk_cache_cap * sizeof(*g_walk_cache));
    }
    struct v1_walk_cache_ent *ne = &g_walk_cache[g_walk_cache_n++];
    memset(ne, 0, sizeof(*ne));
    ne->key = key;
    ne->base = base_key;
    ne->maxdepth = maxdepth;
    ne->cap = cap;
    ne->prune_key = pkey;
    v1_hits_copy(&ne->hits, &fresh);
    v1_hits_copy(hits, &fresh);
    v1_hits_free(&fresh);
}

/* 列目录文件名（排序由 eng_listdir 保证） */
static int list_names(const char *abs, char ***names, size_t *n)
{
    return eng_listdir(RP(abs), names, n);
}

/* 枚举目录下匹配后缀的文件原路径（orig 口径）。
 * deep17 P1-4：返回截断标记（旧 void 静默 cap，aaa-* 填充可把
 * zzz-evil 挤出 cap 假 PASS）。有效上限 = cap*16（封顶 4096），
 * 超出置 1，调用方必须 WARN/partial，不得静默。 */
static int collect_dir_files(const char *dir, const char *suffix,
                             struct strvec *out, int cap)
{
    char **names = NULL;
    size_t nn = 0;
    if (list_names(dir, &names, &nn) != 0) return 0;
    int eff = cap * 16;
    if (eff > 4096) eff = 4096;
    int truncated = 0;
    for (size_t i = 0; i < nn; i++) {
        if (suffix && !ends_with(names[i], suffix)) continue;
        if ((int)out->n >= eff) { truncated = 1; break; }
        sv_push(out, str_fmt("%s/%s", dir, names[i]));
    }
    eng_listdir_free(names, nn);
    return truncated;
}

/* ================= v1-2. admins 管理组与危险组监督 =================
 * bash chk_admins：管理组成员与 expected_admins 基线比对（sudo 全量 diff，
 * 其他组只报多余）；未配基线时仅列现状 WARN。powerful_groups 中出现
 * root/白名单之外成员 → WARN。 */
/* A-P1-7：adm 是日志读取组而非管理员组，首用户常在 adm；
 * 默认管理员/高权组不再含 adm（显式配置仍可加入）。 */
static const char *const DEF_ADMIN_GROUPS[] = {"sudo", "wheel", NULL};
static const char *const DEF_POWERFUL_GROUPS[] = {"shadow", "disk", "docker", "lxd", "libvirt", "lpadmin", NULL};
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
        if (nexp == 0) { cfg_free_list(mem, nmem); continue; }
        /* deep13 A：sudo 组为空/不存在时基线管理员全缺失，fix 须补齐
         * （旧实现整组跳过，空 sudo 永不收敛）。 */
        if (!mem) nmem = 0;
        if (strcmp(groups[gi], "sudo") == 0) {
            for (int i = 0; i < nexp; i++)
                if (!list_has(mem, nmem, expected[i]))
                    sv_push_dup(&st->missing, expected[i]);
        }
        for (int i = 0; i < nmem; i++)
            if (!list_has(expected, nexp, mem[i]) &&
                !ccs_required_group_member_pair(mem[i], groups[gi]))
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
    /* deep13 A：管理员基线 = expected_admins ∪ scenario admins */
    char **expected = ccs_scenario_admins(&nexp);
    char **groups = load_list_or("linux.accounts", "admin_groups", DEF_ADMIN_GROUPS, &ngroups);
    char **powg = load_list_or("linux.accounts", "powerful_groups", DEF_POWERFUL_GROUPS, &npow);
    char **powm = load_list_or("linux.accounts", "powerful_groups_members", DEF_POWERFUL_MEMBERS, &npmem);

    for (int gi = 0; gi < ngroups; gi++) {
        int nmem = 0;
        char **mem = group_users(&gl, &pw, groups[gi], &nmem);
        if (!mem) nmem = 0;
        if (nmem == 0 && !(nexp > 0 && strcmp(groups[gi], "sudo") == 0)) {
            cfg_free_list(mem, nmem); continue;
        }
        if (nexp == 0 &&
            ccs_scenario_key_present_trusted("admins")) {
            /* deep50 A-P2-1: explicit empty zero baseline */
            char *j = cap_join(mem, nmem, 10);
            findings_add(out, F_FAIL, "admins 显式空声明（零基线），%s 组基线外成员：%s；fix 不自动摘除（防锁死），须人工确认", groups[gi], j);
            free(j);
        } else if (nexp == 0) {
            char *j = cap_join(mem, nmem, 10);
            findings_add(out, F_WARN, "未配置 expected_admins/scenario admins 基线，非管理员无法判定，%s 组当前成员：%s（对照 ReadMe 用 --scenario 声明 admins 后复扫）", groups[gi], j);
            free(j);
        } else if (strcmp(groups[gi], "sudo") == 0) {
            struct strvec extra = {0}, missing = {0};
            for (int i = 0; i < nmem; i++)
                if (!list_has(expected, nexp, mem[i]) &&
                    !ccs_required_group_member_pair(mem[i], groups[gi]))
                    sv_push_dup(&extra, mem[i]);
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
                if (!list_has(expected, nexp, mem[i]) &&
                    !ccs_required_group_member_pair(mem[i], groups[gi]))
                    sv_push_dup(&extra, mem[i]);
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
            if (ccs_required_group_member_pair(mem[i], powg[gi])) continue;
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
    char **expected = ccs_scenario_admins(&nexp);
    char **groups = load_list_or("linux.accounts", "admin_groups", DEF_ADMIN_GROUPS, &ngroups);
    char **powg = load_list_or("linux.accounts", "powerful_groups", DEF_POWERFUL_GROUPS, &npow);
    char **powm = load_list_or("linux.accounts", "powerful_groups_members", DEF_POWERFUL_MEMBERS, &npmem);
    int queued = 0;
    struct strvec done_rm = {0}; /* admins/powerful 双路去重 */
    if (nexp == 0 &&
        ccs_scenario_key_present_trusted("admins"))
        ccs_fix_skip_reason_set(
            "admins MANUAL：admins 显式空声明（零基线），fix 不自动摘除管理员组成员（防锁死），须人工确认");
    if (nexp > 0) {
        struct admins_state st;
        admins_collect(&st, expected, nexp, groups, ngroups, &gl, &pw);
        if (st.missing.n > 0 && !gr_find(&gl, "sudo"))
            q_step3(t, "groupadd", "--", "sudo", ONFAIL_CONTINUE, 0);
        for (size_t i = 0; i < st.missing.n; i++) {
            int exists = 0;
            for (int j = 0; j < pw.n; j++)
                if (strcmp(pw.v[j].name, st.missing.v[i]) == 0) exists = 1;
            if (!exists || !safe_ident(st.missing.v[i])) continue;
            /* D4-P2-17：用户名是数据，置 "--" 之后，防 "-x" 开头被当作选项。 */
            q_step5(t, "usermod", "-aG", "sudo", "--", st.missing.v[i], ONFAIL_CONTINUE, 0); /* deep29 A-P1-5 同类 */
            queued = 1;
        }
        /* 摘组门：旧路 remove_unexpected_admins+destructive，或
         * deep13 A 新路——可信声明 scenario admins 本身即显式意图
         * （baked 钉死 destructive=false，jlannister/wells 旧路摘不掉；
         * 高危确认仍在 main 层）。无声明绝不摘。 */
        int gate = (cfg_get_bool("linux.accounts", "remove_unexpected_admins", 0) &&
                    destructive()) ||
                   ccs_scenario_declared_trusted("admins");
        /* 防锁死：声明的管理员无一存在于 passwd 时不摘任何人（摘完
         * sudo 为空、无人能提权）；操作用户本人永不摘。 */
        int declared_exist = 0;
        for (int i = 0; i < nexp; i++)
            for (int j = 0; j < pw.n; j++)
                if (strcmp(pw.v[j].name, expected[i]) == 0) declared_exist = 1;
        if (gate && !declared_exist && st.extra.n > 0)
            ccs_fix_skip_reason_set("声明的管理员无一存在于 /etc/passwd，拒绝摘除现有管理员（防 sudo 为空锁死），请核对 scenario admins");
        if (gate && declared_exist) {
            /* deep15 P0-2 batch final-state: simulate removing ALL
             * sudo/wheel extras at once; per-user checks let two
             * extras cover for each other and strip both. If the
             * final state has no usable admin, skip the whole
             * sudo/wheel batch (MANUAL), other groups still fix. */
            /* P1-8：批量模拟覆盖 admin_groups 全部组（自定义
             * 管理组同样可能承载唯一 sudoers 授权） */
            struct strvec batch = {0};
            for (size_t i = 0; i < st.extra.n; i++) {
                char *colon = strchr(st.extra.v[i], ':');
                if (!colon) continue;
                const char *grp = colon + 1;
                if (!list_has(groups, ngroups, grp)) continue;
                char *user = xstrndup(st.extra.v[i],
                                      (size_t)(colon - st.extra.v[i]));
                if (!ccs_operator_protected(user) &&
                    !list_has(batch.v, (int)batch.n, user))
                    sv_push_dup(&batch, user);
                free(user);
            }
            int batch_safe = batch.n == 0 ||
                ccs_usable_admin_path_excluding(batch.v, (int)batch.n, 0);
            if (!batch_safe)
                ccs_fix_skip_reason_set("batch admin removal would leave no usable admin (final-state simulation); skipped admin-group removals, MANUAL ensure declared admin password/shell/sudoers usable first");
            sv_free(&batch);
            for (size_t i = 0; i < st.extra.n; i++) {
                char *colon = strchr(st.extra.v[i], ':');
                if (!colon) continue;
                char *user = xstrndup(st.extra.v[i], (size_t)(colon - st.extra.v[i]));
                const char *grp = colon + 1;
                int admin_grp = list_has(groups, ngroups, grp);
                if (admin_grp && !batch_safe) { free(user); continue; }
                if (!ccs_operator_protected(user) &&
                    !ccs_required_group_member_pair(user, grp) &&
                    queue_group_remove(t, &pw, &gl, user, grp, &done_rm))
                    queued = 1;
                free(user);
            }
        }
        sv_free(&st.missing); sv_free(&st.extra);
    }
    if (ccs_destructive_gate_class("accounts")) {
        for (int gi = 0; gi < npow; gi++) {
            int nmem = 0;
            char **mem = group_users(&gl, &pw, powg[gi], &nmem);
            if (!mem) continue;
            for (int i = 0; i < nmem; i++) {
                if (strcmp(mem[i], "root") == 0 || list_has(powm, npmem, mem[i]) ||
                    ccs_operator_protected(mem[i]) ||
                    ccs_required_group_member_pair(mem[i], powg[gi]) ||
                    (expected && list_has(expected, nexp, mem[i]))) continue;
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
    int nreq = 0, ngrps = 0;
    /* deep13 A：组任务 = linux.accounts ∪ scenario 同名键 */
    char **req = ccs_scenario_group_members(&nreq);
    char **grps = ccs_scenario_required_groups(&ngrps);
    if ((!req || nreq == 0) && (!grps || ngrps == 0) &&
        (ccs_scenario_key_present_trusted(
             "required_group_members") ||
         ccs_scenario_key_present_trusted(
             "required_groups"))) {
        /* deep51 B-P2-7: either key explicit-empty with
         * the other absent/empty is zero baseline */
        findings_add(out, F_PASS, "required_group_members/required_groups 显式空声明（零基线），无组任务");
        cfg_free_list(req, nreq);
        cfg_free_list(grps, ngrps);
        return 0;
    }
    if ((!req || nreq == 0) && (!grps || ngrps == 0)) {
        findings_add(out, F_WARN, "未配置 required_group_members/required_groups，组任务无法判定（ReadMe 有建组/加成员要求时用 --scenario 声明，如 required_group_members = bselmy:queensguard）");
        cfg_free_list(req, nreq);
        cfg_free_list(grps, ngrps);
        return 0;
    }
    struct pw_list pw = {0};
    struct gr_list gl = {0};
    if (pw_load(&pw) != 0 || gr_load(&gl) != 0) {
        findings_add(out, F_UNSUPPORTED, "无法读取 /etc/passwd 或 /etc/group");
        cfg_free_list(req, nreq);
        cfg_free_list(grps, ngrps);
        pw_free(&pw); gr_free(&gl);
        return 0;
    }
    int bad = 0;
    for (int i = 0; i < ngrps; i++)
        if (!gr_find(&gl, grps[i])) {
            findings_add(out, F_FAIL, "关键组 %s 不存在（基线要求创建）", grps[i]);
            bad = 1;
        }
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
    cfg_free_list(grps, ngrps);
    pw_free(&pw); gr_free(&gl);
    return 0;
}

static int fix_group_members(struct txn *t)
{
    int nreq = 0, ngrps = 0;
    char **req = ccs_scenario_group_members(&nreq);
    char **grps = ccs_scenario_required_groups(&ngrps);
    if ((!req || nreq == 0) && (!grps || ngrps == 0)) {
        cfg_free_list(req, nreq); cfg_free_list(grps, ngrps); return 2;
    }
    struct pw_list pw = {0};
    struct gr_list gl = {0};
    if (pw_load(&pw) != 0 || gr_load(&gl) != 0) {
        cfg_free_list(req, nreq);
        cfg_free_list(grps, ngrps);
        pw_free(&pw); gr_free(&gl);
        return 1;
    }
    int queued = 0;
    struct strvec groupadd_done = {0}; /* 同组多成员只排一次 groupadd */
    for (int i = 0; i < ngrps; i++) {
        if (!safe_ident(grps[i]) || gr_find(&gl, grps[i])) continue;
        if (list_has(groupadd_done.v, (int)groupadd_done.n, grps[i])) continue;
        sv_push_dup(&groupadd_done, grps[i]);
        q_step3(t, "groupadd", "--", grps[i], ONFAIL_CONTINUE, 0);
        queued = 1;
    }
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
        /* D4-P2-17：组名/用户名是数据，置 "--" 之后。同组多成员
         * （marketing 四人）只排一次 groupadd，重复排队必失败噪音。 */
        if (!exists && !list_has(groupadd_done.v, (int)groupadd_done.n, grp)) {
            sv_push_dup(&groupadd_done, grp);
            q_step3(t, "groupadd", "--", grp, ONFAIL_CONTINUE, 0);
        }
        q_step5(t, "usermod", "-aG", grp, "--", user, ONFAIL_CONTINUE, 0);
        queued = 1;
        free(user);
    }
    sv_free(&groupadd_done);
    cfg_free_list(req, nreq);
    cfg_free_list(grps, ngrps);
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
            findings_add(out, F_FAIL,
                         "存在 UID=0 的非 root 账户（隐藏 root）：%s"
                         "（fix 将移除 passwd/shadow/group/gshadow 行，"
                         "不用 userdel——正式轮隐藏账户被 process 1 占用时 userdel 失败）",
                         pw.v[i].name);
            bad = 1;
        }
    if (!bad) findings_add(out, F_PASS, "仅 root 拥有 UID 0");
    pw_free(&pw);
    return 0;
}

/* deep14：隐藏 UID-0 安全移除——整文件过滤重写四文件
 * （txn FS_WRITE 自带备份/原子写/回滚），不用 userdel（正式
 * Mint 隐藏账户被 process 1 占用，userdel -f 亦失败）。
 * 绝不动 root 本人行；操作用户本人/场景声明管理员/唯一可用
 * 管理员路径时跳过（防锁死）。门控：destructive 或 CP 画像
 * EV checks.uid0.expected_values.cp_remove=true（cp-debian/
 * cp-mint 共同正式经验，非串台项）。 */
static char *uid0_filter_file(const char *content, const char *name,
                              int is_group_file)
{
    int n = 0;
    char **lines = split_lines(content, &n);
    struct sbuf sb; sb_init(&sb);
    size_t nl = strlen(name);
    int have_root_group = 0;
    if (is_group_file)
        for (int i = 0; i < n; i++)
            if (strncmp(lines[i], "root:", 5) == 0) have_root_group = 1;
    for (int i = 0; i < n; i++) {
        char *line = lines[i];
        char *colon = strchr(line, ':');
        int name_match = colon && (size_t)(colon - line) == nl &&
                         strncmp(line, name, nl) == 0;
        if (name_match && strcmp(name, "root") != 0) {
            if (!is_group_file) continue; /* passwd/shadow 整行删 */
            /* group/gshadow：gid=0 同名行是 root 主组，只删成员；
             * gid 非 0 同名组整行删 */
            char *copy = xstrdup(line);
            char *f[4];
            int nf = ccs_split_colon(copy, f, 4);
            long gid = -1;
            if (nf == 4) { char *e = NULL; long g = strtol(f[2], &e, 10); if (e != f[2] && *e == '\0') gid = g; }
            if (gid != 0 || have_root_group) { free(copy); continue; }
            /* 落到成员过滤 */
            free(copy);
        }
        if (is_group_file && colon) {
            /* 成员列表（第 4 字段）删该成员 token */
            char *copy = xstrdup(line);
            char *f[4];
            int nf = ccs_split_colon(copy, f, 4);
            if (nf == 4 && f[3][0]) {
                struct sbuf mb; sb_init(&mb);
                char *msave = NULL;
                int first = 1;
                for (char *m = strtok_r(f[3], ",", &msave); m;
                     m = strtok_r(NULL, ",", &msave)) {
                    if (strcmp(m, name) == 0) continue;
                    if (!first) sb_add(&mb, ",");
                    sb_add(&mb, m);
                    first = 0;
                }
                sb_addf(&sb, "%s:%s:%s:%s\n", f[0], f[1], f[2],
                        mb.buf ? mb.buf : "");
                sb_free(&mb);
                free(copy);
                continue;
            }
            free(copy);
        }
        sb_add(&sb, line);
        sb_add(&sb, "\n");
    }
    free_lines(lines, n);
    return sb.buf ? sb.buf : xstrdup("");
}
static int fix_uid0(struct txn *t)
{
    const char *ev = profile_expected_value("uid0", "cp_remove");
    int cp_remove = ev && (strcmp(ev, "true") == 0 || strcmp(ev, "1") == 0);
    if (!ccs_destructive_gate_class("accounts") && !cp_remove) return gate_skip_destructive();
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 1;
    int have_root = 0;
    for (int i = 0; i < pw.n; i++)
        if (strcmp(pw.v[i].name, "root") == 0 && pw.v[i].uid == 0)
            have_root = 1;
    if (!have_root) {
        ccs_fix_skip_reason_set("passwd 中无 root UID=0 行，拒绝移除隐藏 UID-0（防删掉唯一 root 入口）");
        pw_free(&pw);
        return 2;
    }
    int nauth = 0;
    char **auth = ccs_scenario_authorized_users(&nauth);
    int nadm = 0;
    char **adm = ccs_scenario_admins(&nadm);
    static const char *const files[4] = {
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"
    };
    int queued = 0;
    char *contents[4] = {NULL, NULL, NULL, NULL};
    char *originals[4] = {NULL, NULL, NULL, NULL};
    for (int f = 0; f < 4; f++) {
        if (read_file(files[f], &contents[f]) == 0)
            originals[f] = xstrdup(contents[f]);
    }
    for (int i = 0; i < pw.n; i++) {
        if (pw.v[i].uid != 0 || strcmp(pw.v[i].name, "root") == 0 ||
            !safe_ident(pw.v[i].name))
            continue;
        const char *name = pw.v[i].name;
        if (ccs_operator_protected(name)) {
            ccs_fix_skip_reason_set("隐藏 UID-0 为操作用户本人，未移除（防锁死）：MANUAL 切换到其他管理员后处理");
            continue;
        }
        if (list_has(auth, nauth, name) || list_has(adm, nadm, name) ||
            ccs_required_group_member_user(name)) {
            ccs_fix_skip_reason_set("隐藏 UID-0 在场景 authorized/admins 声明中，未移除（声明豁免）");
            continue;
        }
        {
            /* deep15 P0-2 batch: simulate removing every hidden
             * UID-0 candidate together, not one at a time. */
            struct strvec batch = {0};
            for (int k = 0; k < pw.n; k++)
                if (pw.v[k].uid == 0 && strcmp(pw.v[k].name, "root") != 0)
                    sv_push_dup(&batch, pw.v[k].name);
            int safe = ccs_usable_admin_path_excluding(batch.v,
                                                       (int)batch.n, 0);
            sv_free(&batch);
            if (!safe) {
                ccs_fix_skip_reason_set("hidden UID-0 batch is the only usable admin path; not removed (MANUAL create normal sudo admin first)");
                continue;
            }
        }
        for (int f = 0; f < 4; f++) {
            if (!contents[f]) continue;
            char *filtered = uid0_filter_file(contents[f], name, f >= 2);
            free(contents[f]);
            contents[f] = filtered;
        }
        queued = 1;
    }
    if (queued)
        for (int f = 0; f < 4; f++)
            if (contents[f] && originals[f] &&
                strcmp(contents[f], originals[f]) != 0)
                txn_queue_fs_write(t, RP(files[f]), contents[f]);
    for (int f = 0; f < 4; f++) { free(contents[f]); free(originals[f]); }
    cfg_free_list(auth, nauth);
    cfg_free_list(adm, nadm);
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

/* deep18 A P1-1：required 服务运行账户判定——required_services
 * 声明服务的已知运行用户，或其 systemd unit 的 User= 指向该
 * 账户。锁 shell+口令会打死服务，豁免改 MANUAL。 */
static int hidden_required_service_account(const char *user)
{
    int nreq = 0;
    char **req = ccs_required_services_list(&nreq);
    static const struct { const char *svc; const char *users; } map[] = {
        {"apache2", "www-data"}, {"nginx", "www-data nginx"},
        {"lighttpd", "www-data"}, {"postfix", "postfix"},
        {"dovecot", "dovecot"}, {"mysql", "mysql"},
        {"mariadb", "mysql"}, {"postgresql", "postgres"},
        {"postgres", "postgres"}, {"redis", "redis"},
        {"mongodb", "mongodb"}, {"bind9", "bind"},
        {"named", "bind"}, {"vsftpd", "ftp"},
        {"proftpd", "proftpd"}, {"samba", "samba"},
        {"smbd", "samba"}, {"cups", "lp"}, {"sshd", "sshd"},
        {"ssh", "sshd"}, {NULL, NULL}
    };
    int hit = 0;
    for (int i = 0; i < nreq && !hit; i++) {
        for (int k = 0; map[k].svc; k++) {
            if (!ccs_svc_name_eq(req[i], map[k].svc)) continue;
            char *copy = xstrdup(map[k].users);
            for (char *save = NULL, *m = strtok_r(copy, " ", &save); m;
                 m = strtok_r(NULL, " ", &save))
                if (strcmp(m, user) == 0) hit = 1;
            free(copy);
        }
        /* unit User= 证据 */
        static const char *const unit_dirs[] = {
            "/etc/systemd/system", "/lib/systemd/system",
            "/usr/lib/systemd/system", NULL
        };
        for (int d = 0; unit_dirs[d] && !hit; d++) {
            char *path = str_fmt("%s/%s.service", unit_dirs[d], req[i]);
            char *c = NULL;
            if (read_file(path, &c) == 0 && c) {
                int ln = 0;
                char **lines = split_lines(c, &ln);
                for (int j = 0; j < ln; j++) {
                    char *q = lines[j];
                    while (*q == ' ' || *q == '\t') q++;
                    if (strncmp(q, "User=", 5) != 0) continue;
                    char val[128];
                    if (sscanf(q + 5, "%127s", val) == 1 &&
                        strcmp(val, user) == 0)
                        hit = 1;
                }
                free_lines(lines, ln);
            }
            free(c);
            free(path);
        }
    }
    cfg_free_list(req, nreq);
    return hit;
}
static int hidden_user_declared(const char *user)
{
    int n = 0, hit = 0;
    char **auth = ccs_scenario_authorized_users(&n);
    hit = list_has(auth, n, user);
    cfg_free_list(auth, n);
    if (!hit) {
        char **adm = ccs_scenario_admins(&n);
        hit = list_has(adm, n, user);
        cfg_free_list(adm, n);
    }
    if (!hit) hit = ccs_required_group_member_user(user);
    return hit;
}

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
            /* P1-1：声明授权/管理员/rgm/required 服务账户降 WARN，
             * fix 不锁（MANUAL 核对业务需要） */
            int declared = hidden_user_declared(e->name) ||
                           hidden_required_service_account(e->name) ||
                           ccs_operator_protected(e->name);
            findings_add(out,
                         declared ? F_WARN
                                  : (strstr(state, "未锁定") ? F_FAIL : F_WARN),
                         "系统账户 %s (uid %ld) 拥有可登录 shell %s%s%s",
                         e->name, e->uid, e->shell, state,
                         declared ? "（场景声明/required 服务账户，fix 豁免不锁，MANUAL 核对）" : "");
            any = 1;
        }
    }
    for (int i = 0; i < pw.n; i++) {
        struct pw_ent *e = &pw.v[i];
        if (e->uid < 1 || e->uid > 999) continue;
        if (list_has(wl, nwl, e->name) || list_has(stdl, nstd, e->name)) continue;
        if (hidden_user_declared(e->name)) continue;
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
    if (!ccs_destructive_gate_class("accounts")) return gate_skip_destructive();
    struct pw_list pw = {0};
    if (pw_load(&pw) != 0) return 1;
    int nwl = 0;
    char **wl = load_list_or("linux.accounts", "hidden_users_whitelist", DEF_HIDDEN_WHITELIST, &nwl);
    int queued = 0;
    /* P1-1 终态不变量：贪心增量模拟——已排队锁定集 + 本候选
     * 排除后仍须有可用管理员，否则跳过该候选改 MANUAL。 */
    struct strvec lock_batch = {0};
    for (int i = 0; i < pw.n; i++) {
        struct pw_ent *e = &pw.v[i];
        if (e->uid < 1 || e->uid > 999) continue;
        if (list_has(wl, nwl, e->name)) continue;
        if (!is_login_shell_v1(e->shell) || !safe_ident(e->name)) continue;
        if (ccs_operator_protected(e->name)) {
            ccs_fix_skip_reason_set("系统段可登录账户为操作用户本人，未锁 shell（防锁死）");
            continue;
        }
        if (hidden_user_declared(e->name)) {
            ccs_fix_skip_reason_set("系统段可登录账户在 scenario authorized/admins/required_group_members 声明中，未锁 shell+口令（声明豁免，MANUAL 核对）");
            continue;
        }
        if (hidden_required_service_account(e->name)) {
            ccs_fix_skip_reason_set("系统段可登录账户为 required 服务运行账户，未锁 shell+口令（防打死服务，MANUAL 核对）");
            continue;
        }
        {
            struct strvec sim = {0};
            for (size_t k = 0; k < lock_batch.n; k++)
                sv_push_dup(&sim, lock_batch.v[k]);
            sv_push_dup(&sim, e->name);
            int safe = ccs_usable_admin_path_excluding(sim.v, (int)sim.n, 0);
            sv_free(&sim);
            if (!safe) {
                ccs_fix_skip_reason_set("锁定系统段账户后无可用管理员路径，未锁 shell+口令（终态模拟，MANUAL 先建可用管理员）");
                continue;
            }
        }
        sv_push_dup(&lock_batch, e->name);
        const char **av = xmalloc(8 * sizeof(char *));
        av[0] = "usermod"; av[1] = "-s"; av[2] = "/usr/sbin/nologin";
        av[3] = "-p"; av[4] = "!"; av[5] = "--"; av[6] = xstrdup(e->name); av[7] = NULL;
        q_step(t, av, ONFAIL_ABORT, 1);
        free((void *)av[6]);
        free((void *)av);
        queued = 1;
    }
    sv_free(&lock_batch);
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
        findings_add(out, F_FAIL, "root 密码为空且未锁定（任何人可直接登录 root；手动：sudo passwd -l root，fix 亦会执行锁定）");
    } else {
        findings_add(out, F_FAIL, "root 密码未锁定（Mint 惯例：root 应锁定，管理走 sudo；手动：sudo passwd -l root）");
    }
    sh_free(&sh);
    return 0;
}

static int fix_root_lock(struct txn *t)
{
    if (!cfg_get_bool("linux.accounts", "require_root_locked", 1)) return 2;
    int nfr = 0;
    char **fr = ccs_scenario_weak_password_users(&nfr);
    int root_declared_weak = fr && list_has(fr, nfr, "root");
    cfg_free_list(fr, nfr);
    struct sh_list sh = {0};
    if (sh_load(&sh) != 0) return 1;
    int locked = 0, seen_root = 0, nroot = 0, root_empty = 0;
    for (int i = 0; i < sh.n; i++)
        if (strcmp(sh.v[i].name, "root") == 0) {
            nroot++;
            if (!seen_root) {
                seen_root = 1;
                if (sh.v[i].pw[0] == '!' || sh.v[i].pw[0] == '*') locked = 1;
                if (sh.v[i].pw[0] == '\0') root_empty = 1;
            }
        }
    sh_free(&sh);
    /* root 在改密清单中：改密优先于锁定（bash 同语义）；但 root
     * 空密码是紧急项（Mint AK 即 passwd -l），声明弱密码不得挡住
     * 锁定——先锁，再由操作员决定是否设密。 */
    if (root_declared_weak && !locked && !root_empty) {
        ccs_fix_skip_reason_set("root 在弱密码/强制改密清单中，fix 不锁定也不自动改密：手动 sudo passwd root 设置强口令，或 sudo passwd -l root 锁定");
        return 2;
    }
    if (locked) {
        if (nroot > 1)
            ccs_fix_skip_reason_set("shadow 中 root 条目重复，须人工删除重复行（auto 不收敛）");
        return 2;
    }
    /* deep14 P0：锁 root 后无可用管理员路径（无 sudo 成员口令/
     * autologin 管理员）则跳过——与 nopasswd 剥离/关 autologin
     * 组合锁死。root 空密码同理：先建管理员再锁。 */
    if (!ccs_usable_admin_path("root", 0)) {
        ccs_fix_skip_reason_set("锁 root 后无可用管理员路径，未锁定（防组合锁死）：MANUAL 先给 sudo 管理员设置强口令后重跑");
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

/* deep26 A-P1-1：模块名 -/_ 等价归一 */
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
static int mod_list_has(char **list, int n, const char *mod)
{
    for (int i = 0; i < n; i++)
        if (mod_name_eq(list[i], mod)) return 1;
    return 0;
}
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
                    strcmp(t0, "blacklist") == 0 && mod_name_eq(t1, mod)) found = 1;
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
            if (mod_list_has(danger, nd, t0)) sv_push_dup(&hits, t0);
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
            if (mod_list_has(danger, nd, t0)) sv_push_dup(&hits, t0);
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
    /* deep26 A-P1-1：udev/modules-load/modprobe 劫持/extra/initramfs 面 */
    {
        struct strvec udev_bad = {0}, load_warn = {0}, probe_bad = {0};
        struct strvec extra_ko = {0}, initr = {0};
        struct strvec uf = {0};
        int kernel_trunc = 0;
        if (collect_dir_files("/etc/udev/rules.d", ".rules", &uf, 128))
            kernel_trunc = 1;
        for (size_t i = 0; i < uf.n; i++) {
            char *c = NULL;
            if (read_file(uf.v[i], &c) == 0 && c &&
                (strstr(c, "RUN+=") || strstr(c, "RUN:=") ||
                 strstr(c, "PROGRAM=")) &&
                ere_match("(/tmp/|/dev/shm/|/home/|/usr/local/|/opt/|curl|wget|bash -i)",
                          c, 0))
                sv_push_dup(&udev_bad, uf.v[i]);
            free(c);
        }
        sv_free(&uf);
        static const char *const mldirs[] = {
            "/etc/modules-load.d", "/usr/lib/modules-load.d", NULL
        };
        for (int d = 0; mldirs[d]; d++) {
            struct strvec mf = {0};
            if (collect_dir_files(mldirs[d], ".conf", &mf, 64))
                kernel_trunc = 1;
            for (size_t i = 0; i < mf.n; i++) {
                char *c = NULL;
                if (read_file(mf.v[i], &c) != 0 || !c) { free(c); continue; }
                int n2 = 0;
                char **ls = split_lines(c, &n2);
                for (int j = 0; j < n2; j++) {
                    char t0[128];
                    if (!line_is_data(ls[j])) continue;
                    if (line_token(ls[j], 0, t0, sizeof(t0)) != 0) continue;
                    if (mod_list_has(danger, nd, t0) &&
                        !kernel_cp_warn_only(t0)) {
                        findings_add(out, F_FAIL,
                                     "modules-load.d 持久加载危险模块 %s：%s",
                                     t0, mf.v[i]);
                        bad = 1;
                    } else {
                        char *w = str_fmt("%s (%s)", t0, mf.v[i]);
                        sv_push(&load_warn, w);
                    }
                }
                free_lines(ls, n2);
                free(c);
            }
            sv_free(&mf);
        }
        struct strvec pf2 = {0};
        if (collect_dir_files("/etc/modprobe.d", ".conf", &pf2, 128))
            kernel_trunc = 1;
        for (size_t i = 0; i < pf2.n; i++) {
            char *c = NULL;
            if (read_file(pf2.v[i], &c) != 0 || !c) { free(c); continue; }
            int n2 = 0;
            char **ls = split_lines(c, &n2);
            for (int j = 0; j < n2; j++) {
                char t0[64], t1[128], t2[256];
                if (!line_is_data(ls[j])) continue;
                if (line_token(ls[j], 0, t0, sizeof(t0)) != 0) continue;
                if (strcmp(t0, "install") == 0 &&
                    line_token(ls[j], 1, t1, sizeof(t1)) == 0 &&
                    line_token(ls[j], 2, t2, sizeof(t2)) == 0 &&
                    strcmp(t2, "/bin/true") != 0 &&
                    strcmp(t2, "/bin/false") != 0)
                    sv_push_dup(&probe_bad, pf2.v[i]);
                else if (strcmp(t0, "alias") == 0 ||
                         strcmp(t0, "softdep") == 0)
                    sv_push_dup(&load_warn, pf2.v[i]);
            }
            free_lines(ls, n2);
            free(c);
        }
        sv_free(&pf2);
        static const char *const modroots[] = {
            "/lib/modules", "/usr/lib/modules", NULL
        };
        for (int d = 0; modroots[d]; d++) {
            char **vers = NULL; size_t nv = 0;
            if (list_names(modroots[d], &vers, &nv) != 0) continue;
            for (size_t i = 0; i < nv; i++) {
                char *edir = str_fmt("%s/%s/extra", modroots[d], vers[i]);
                struct strvec ef = {0};
                if (collect_dir_files(edir, NULL, &ef, 64))
                    kernel_trunc = 1;
                for (size_t k = 0; k < ef.n; k++)
                    if (strstr(ef.v[k], ".ko"))
                        sv_push_dup(&extra_ko, ef.v[k]);
                sv_free(&ef);
                free(edir);
            }
            eng_listdir_free(vers, nv);
        }
        static const char *const idirs[] = {
            "/etc/initramfs-tools/hooks", "/etc/initramfs-tools/scripts",
            NULL
        };
        for (int d = 0; idirs[d]; d++) {
            struct strvec inf = {0};
            if (collect_dir_files(idirs[d], NULL, &inf, 64))
                kernel_trunc = 1;
            for (size_t i = 0; i < inf.n; i++)
                sv_push_dup(&initr, inf.v[i]);
            sv_free(&inf);
        }
        if (kernel_trunc) {
            findings_add(out, F_WARN,
                         "kernel 面目录枚举截断（udev/modules-load/modprobe/extra/initramfs 文件过多），判定不完整，不给 PASS");
            bad = 1;
        }
        if (udev_bad.n) {
            char *j = cap_join(udev_bad.v, (int)udev_bad.n, 5);
            findings_add(out, F_FAIL, "udev 规则含 RUN/PROGRAM 非系统执行：%s", j);
            free(j); bad = 1;
        }
        if (probe_bad.n) {
            char *j = cap_join(probe_bad.v, (int)probe_bad.n, 5);
            findings_add(out, F_FAIL, "modprobe.d install 劫持（非 /bin/true）：%s", j);
            free(j); bad = 1;
        }
        if (extra_ko.n) {
            char *j = cap_join(extra_ko.v, (int)extra_ko.n, 5);
            findings_add(out, F_FAIL, "非包内核模块文件（extra/）：%s", j);
            free(j); bad = 1;
        }
        if (load_warn.n) {
            char *j = cap_join(load_warn.v, (int)load_warn.n, 8);
            findings_add(out, F_WARN, "模块加载/alias/softdep 清单（人工核对）：%s", j);
            free(j);
        }
        if (initr.n) {
            char *j = cap_join(initr.v, (int)initr.n, 8);
            findings_add(out, F_WARN, "initramfs hooks/scripts 管理员文件清单（开机执行面，人工核对；不改 grub、不要求重启）：%s", j);
            free(j);
        }
        sv_free(&udev_bad); sv_free(&load_warn); sv_free(&probe_bad);
        sv_free(&extra_ko); sv_free(&initr);
    }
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
            if (mod_list_has(danger, nd, t0))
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
        /* dm: -/_ variant (scan mod_name_eq treats equal) */
        if (strchr(danger[i], '-') || strchr(danger[i], '_')) {
            char *alt = xstrdup(danger[i]);
            for (char *q = alt; *q; q++)
                if (*q == '-') *q = '_';
                else if (*q == '_') *q = '-';
            sb_add(&pat, "|");
            char *esc2 = ere_escape_dup_v1(alt);
            sb_add(&pat, esc2);
            free(esc2);
            free(alt);
        }
    }
    sb_add(&pat, ")([[:space:]]|$)");
    if (file_exists("/etc/modules"))
        txn_queue_fs_comment(t, RP("/etc/modules"), pat.buf ? pat.buf : "");
    sb_free(&pat);
    /* deep26 A-P1-1 fix：modules-load.d 危险行注释；udev/modprobe
     * 劫持与 extra .ko 隔离（quarantine 门）。不改 grub。 */
    {
        /* dm: comment install-hijack lines for danger mods
         * in modprobe.d (except our blacklist file) */
        struct sbuf ipat;
        sb_init(&ipat);
        sb_add(&ipat, "^[[:space:]]*install[[:space:]]+(");
        for (int i = 0; i < nd; i++) {
            if (i) sb_add(&ipat, "|");
            char *esc = ere_escape_dup_v1(danger[i]);
            sb_add(&ipat, esc);
            free(esc);
            if (strchr(danger[i], '-') || strchr(danger[i], '_')) {
                char *alt = xstrdup(danger[i]);
                for (char *q = alt; *q; q++)
                    if (*q == '-') *q = '_';
                    else if (*q == '_') *q = '-';
                sb_add(&ipat, "|");
                char *esc2 = ere_escape_dup_v1(alt);
                sb_add(&ipat, esc2);
                free(esc2);
                free(alt);
            }
        }
        sb_add(&ipat, ")[[:space:]]+(?!/bin/true([[:space:]]|$)|/usr/bin/true([[:space:]]|$)|true([[:space:]]|$)|/bin/false([[:space:]]|$))");
        static const char *const mpdirs[] = {
            "/etc/modprobe.d", "/run/modprobe.d",
            "/usr/lib/modprobe.d", "/lib/modprobe.d", NULL };
        for (int d = 0; mpdirs[d]; d++) {
            struct strvec mf = {0};
            collect_dir_files(mpdirs[d], ".conf", &mf, 64);
            for (size_t k = 0; k < mf.n; k++) {
                if (strstr(mf.v[k], "mint-audit-blacklist")) continue;
                char *rp = rp_alloc(mf.v[k]);
                txn_queue_fs_comment(t, rp, ipat.buf ? ipat.buf : "");
                free(rp);
            }
            sv_free(&mf);
        }
        sb_free(&ipat);
    }
    {
        struct sbuf pat2;
        sb_init(&pat2);
        sb_add(&pat2, "^[[:space:]]*(");
        for (int i = 0; i < nd; i++) {
            if (i) sb_add(&pat2, "|");
            char *esc = ere_escape_dup_v1(danger[i]);
            sb_add(&pat2, esc);
            free(esc);
            /* -/_ 变体 */
            if (strchr(danger[i], '-')) {
                char *alt = xstrdup(danger[i]);
                for (char *p = alt; *p; p++) if (*p == '-') *p = '_';
                sb_add(&pat2, "|");
                char *esc2 = ere_escape_dup_v1(alt);
                sb_add(&pat2, esc2);
                free(esc2);
                free(alt);
            }
        }
        sb_add(&pat2, ")([[:space:]]|$)");
        static const char *const mldirs[] = {
            "/etc/modules-load.d", "/usr/lib/modules-load.d", NULL
        };
        for (int d = 0; mldirs[d]; d++) {
            struct strvec mf = {0};
            if (collect_dir_files(mldirs[d], ".conf", &mf, 64))
                ccs_fix_skip_reason_set(
                    "kernel fix: modules-load.d 枚举截断，部分文件未处理（partial/MANUAL）");
            for (size_t i = 0; i < mf.n; i++) {
                char *rp = rp_alloc(mf.v[i]);
                txn_queue_fs_comment(t, rp, pat2.buf ? pat2.buf : "");
                free(rp);
            }
            sv_free(&mf);
        }
        sb_free(&pat2);
        if (quarantine_ok()) {
            struct strvec uf = {0};
            if (collect_dir_files("/etc/udev/rules.d", ".rules", &uf, 128))
                ccs_fix_skip_reason_set(
                    "kernel fix: udev rules.d 枚举截断，部分文件未处理（partial/MANUAL）");
            for (size_t i = 0; i < uf.n; i++) {
                char *c = NULL;
                if (read_file(uf.v[i], &c) == 0 && c &&
                    (strstr(c, "RUN+=") || strstr(c, "RUN:=") ||
                     strstr(c, "PROGRAM=")) &&
                    ere_match("(/tmp/|/dev/shm/|/home/|/usr/local/|/opt/|curl|wget|bash -i)",
                              c, 0)) {
                    char *rp = rp_alloc(uf.v[i]);
                    txn_queue_quarantine_independent(t, rp);
                    free(rp);
                }
                free(c);
            }
            sv_free(&uf);
            static const char *const modroots[] = {
                "/lib/modules", "/usr/lib/modules", NULL
            };
            for (int d = 0; modroots[d]; d++) {
                char **vers = NULL; size_t nv = 0;
                if (list_names(modroots[d], &vers, &nv) != 0) continue;
                for (size_t i = 0; i < nv; i++) {
                    char *edir = str_fmt("%s/%s/extra", modroots[d], vers[i]);
                    struct strvec ef = {0};
                    if (collect_dir_files(edir, NULL, &ef, 64))
                        ccs_fix_skip_reason_set(
                            "kernel fix: extra 模块目录枚举截断，部分文件未处理（partial/MANUAL）");
                    for (size_t k = 0; k < ef.n; k++)
                        if (strstr(ef.v[k], ".ko")) {
                            char *rp = rp_alloc(ef.v[k]);
                            txn_queue_quarantine_independent(t, rp);
                            free(rp);
                        }
                    sv_free(&ef);
                    free(edir);
                }
                eng_listdir_free(vers, nv);
            }
        }
    }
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

static void umask_shell_files(struct strvec *files, int *truncated)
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
    if (collect_dir_files("/etc/profile.d", ".sh", &d, 64) && truncated) *truncated = 1;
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
        char *v = kv_find2(content, "UMASK", 1);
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
    int trunc = 0;
    umask_shell_files(&files, &trunc);
    for (size_t i = 0; i < files.n; i++) {
        int bu = 0, bp = 0;
        umask_check_file(files.v[i], &bu, &bp);
        if (bu) findings_add(out, F_FAIL, "%s 含过宽 umask（组/其他可写未屏蔽）", files.v[i]);
        if (bp) findings_add(out, F_FAIL, "%s 的 PATH 含当前目录/空段/临时目录（可被劫持）", files.v[i]);
    }
    sv_free(&files);
    if (trunc)
        findings_add(out, F_WARN, "profile.d 枚举已截断，umask/PATH 判定可能不完整");
    /* TMOUT：bash require_tmout（C 键 linux.shell.tmout_seconds；显式置空 = 跳过） */
    const char *tm_raw = cfg_get("linux.shell", "tmout_seconds");
    long tm_want = tm_raw ? strtol(tm_raw, NULL, 10) : 900;
    int tm_skip = (tm_raw && !*tm_raw);
    if (!tm_skip) {
        /* dm: effective TMOUT by sourcing order - profile
         * then profile.d lex order, later wins (fix writes
         * zz- file; first-value scan never converged) */
        long found = -1;
        {
            char *c = NULL;
            if (read_file("/etc/profile", &c) == 0) {
                char *v = kv_find2(c, "TMOUT", 1);
                if (v) { found = strtol(v, NULL, 10); free(v); }
                free(c);
            }
            struct strvec d = {0};
            collect_dir_files("/etc/profile.d", ".sh", &d, 64);
            for (size_t i = 0; i < d.n; i++)
                for (size_t j = i + 1; j < d.n; j++)
                    if (strcmp(d.v[i], d.v[j]) > 0) {
                        char *tmp = d.v[i]; d.v[i] = d.v[j]; d.v[j] = tmp;
                    }
            for (size_t i = 0; i < d.n; i++) {
                char *c2 = NULL;
                if (read_file(d.v[i], &c2) != 0) continue;
                char *v = kv_find2(c2, "TMOUT", 1);
                if (v) { found = strtol(v, NULL, 10); free(v); }
                free(c2);
            }
            sv_free(&d);
            if (found < 0 && read_file("/etc/bash.bashrc", &c) == 0) {
                char *v = kv_find2(c, "TMOUT", 1);
                if (v) { found = strtol(v, NULL, 10); free(v); }
                free(c);
            }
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
    int trunc = 0;
    umask_shell_files(&files, &trunc);
    if (trunc)
        ccs_fix_skip_reason_set("umask：profile.d 枚举已截断，部分文件可能未处理");
    for (size_t i = 0; i < files.n; i++) {
        int bu = 0, bp = 0;
        umask_check_file(files.v[i], &bu, &bp);
        if (bp)
            ccs_fix_skip_reason_set("umask partial: PATH 含空段/./临时目录未自动改写（MANUAL 修 PATH 行）");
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
    int malformed; /* 数据行但字段不足 */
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
            L->dev = line_token_dyn(lines[i], 0);
            L->point = line_token_dyn(lines[i], 1);
            L->type = line_token_dyn(lines[i], 2);
            L->opts = line_token_dyn(lines[i], 3);
            if (L->dev && L->point && L->type && L->opts) L->data = 1;
            else L->malformed = 1;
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
/* dk: mount option effective value by order - defaults
 * expands to dev,suid,exec; later token wins. Presence
 * check false-PASSed "nodev,nosuid,noexec,defaults". */
static int opts_effective_no(const char *opts, const char *no_tok)
{
    const char *yes_tok = no_tok + 2; /* nodev->dev etc */
    char *copy = xstrdup(opts);
    int eff = 0;
    char *save = NULL;
    for (char *t = strtok_r(copy, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        if (strcmp(t, no_tok) == 0) eff = 1;
        else if (strcmp(t, yes_tok) == 0) eff = 0;
        else if (strcmp(t, "defaults") == 0) eff = 0;
    }
    free(copy);
    return eff;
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
        if (!opts_effective_no(L->opts, "nodev")) sv_push_dup(&miss, "nodev");
        if (!opts_effective_no(L->opts, "nosuid")) sv_push_dup(&miss, "nosuid");
        if (!opts_effective_no(L->opts, "noexec")) sv_push_dup(&miss, "noexec");
        if (miss.n) {
            char *j = cap_join(miss.v, (int)miss.n, 4);
            findings_add(out, F_FAIL, "挂载点 %s 缺少加固选项：%s（当前 %s）", hard[i], j, L->opts);
            free(j);
            need_fix = 1;
        }
        sv_free(&miss);
        /* 运行时选项：RP 读 /proc/mounts（沙箱可测），叠挂取末条 */
        char *pm = NULL;
        if (eng_read(RP("/proc/mounts"), &pm, NULL) == 0 && pm) {
            int pn = 0;
            char **plines = split_lines(pm, &pn);
            char *last_opts = NULL;
            for (int j = 0; j < pn; j++) {
                char *pp = line_token_dyn(plines[j], 1);
                char *po = line_token_dyn(plines[j], 3);
                if (pp && po && strcmp(pp, hard[i]) == 0) {
                    free(last_opts);
                    last_opts = po; po = NULL;
                }
                free(pp); free(po);
            }
            if (last_opts &&
                (!opts_effective_no(last_opts, "nodev") || !opts_effective_no(last_opts, "nosuid") ||
                 !opts_effective_no(last_opts, "noexec")))
                findings_add(out, F_WARN, "挂载点 %s 运行时选项 %s 未完全加固（fstab 已改需重挂载/重启生效）",
                             hard[i], last_opts);
            free(last_opts);
            free_lines(plines, pn);
            free(pm);
        }
    }
    /* nodev 挂载点 */
    for (int i = 0; i < nn; i++) {
        const struct fstab_line *L = fstab_find(arr, n, nodev[i]);
        if (!L) continue;
        if (!opts_effective_no(L->opts, "nodev") || !opts_effective_no(L->opts, "nosuid")) {
            findings_add(out, F_FAIL, "挂载点 %s 缺少 nodev/nosuid（当前 %s）", nodev[i], L->opts);
            need_fix = 1;
        }
    }
    /* 逐行问题 */
    for (int i = 0; i < n; i++) {
        if (arr[i].malformed) {
            findings_add(out, F_WARN, "fstab 数据行字段不足（无法解析，fix 原样保留）：%s", arr[i].raw);
            continue;
        }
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
        if (strcmp(arr[i].point, "none") != 0 && strcmp(arr[i].point, "swap") != 0)
            for (int j = i + 1; j < n; j++)
                if (arr[j].data && strcmp(arr[j].point, arr[i].point) == 0) {
                    findings_add(out, F_FAIL, "fstab 挂载点重复：%s（fix 保留首条加固、注释后续重复）", arr[i].point);
                    need_fix = 1;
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
                if (mode != 01777) {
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
        /* deep17 P2-7：重复挂载点保留首条、注释后续（none/swap 除外） */
        if (strcmp(L->point, "none") != 0 && strcmp(L->point, "swap") != 0) {
            int dup = 0;
            for (int j = 0; j < i; j++)
                if (arr[j].data && strcmp(arr[j].point, L->point) == 0) dup = 1;
            if (dup) {
                sb_add(&sb, "# ccs-audit duplicate mountpoint: ");
                sb_add(&sb, L->raw); sb_add(&sb, "\n");
                changed = 1;
                continue;
            }
        }
        int dead = strncmp(L->dev, "/dev/nonexistent", 16) == 0 ||
                   strncmp(L->dev, "/dev/null", 9) == 0;
        if (dead) { sb_add(&sb, "# "); sb_add(&sb, L->raw); sb_add(&sb, "\n"); changed = 1; continue; }
        /* 计算该行需要补齐的选项 */
        struct strvec add = {0};
        if (list_has(hard, nh, L->point)) {
            if (!opts_effective_no(L->opts, "nodev")) sv_push_dup(&add, "nodev");
            if (!opts_effective_no(L->opts, "nosuid")) sv_push_dup(&add, "nosuid");
            if (!opts_effective_no(L->opts, "noexec")) sv_push_dup(&add, "noexec");
        } else if (list_has(nodev, nn, L->point)) {
            if (!opts_effective_no(L->opts, "nodev")) sv_push_dup(&add, "nodev");
            if (!opts_effective_no(L->opts, "nosuid")) sv_push_dup(&add, "nosuid");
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
        /* 保留原行 dump/pass（动态取，缺失补 0）及第 7+ 字段 */
        char *f5 = line_token_dyn(L->raw, 4);
        char *f6 = line_token_dyn(L->raw, 5);
        sb_addf(&sb, "%s %s %s %s %s %s", L->dev, L->point, L->type,
                ob.buf ? ob.buf : "", f5 ? f5 : "0", f6 ? f6 : "0");
        free(f5); free(f6);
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
            if (core3 && mode != 01777) {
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
    "audit=1", "audit_backlog_limit=8192",
    "slab_nomerge", "init_on_alloc=1", "init_on_free=1",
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
        findings_add(out, F_FAIL, "GRUB 启动参数含危险项（关闭安全机制，audit-only 只查不改，MANUAL 处理）：%s", j);
        free(j);
    }
    if (miss.n) {
        char *j = cap_join(miss.v, (int)miss.n, 8);
        findings_add(out, F_FAIL, "GRUB 启动参数缺少加固项（audit-only 只查不改，MANUAL 处理）：%s", j);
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
    (void)t;
    /* deep23 补充：grub 类只查不改。旧 fix 会改
     * /etc/default/grub 并排 update-grub；引导面改错可使
     * 机器无法启动，且生效需重启，与“绝不重启”冲突。
     * enable_fix_grub/enable_grub_add_params 仅保留兼容
     * 解析，不再授权自动修改；scan 报告后人工处理。 */
    ccs_fix_skip_reason_set(
        "grub audit-only（只查不改）：未修改 /etc/default/grub、未运行 update-grub；"
        "如需调整启动参数请人工核对 ReadMe 后处理");
    return 2;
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
        /* deep19 A P2-3：unit 已带后缀（.timer）时不拼 .service */
        const char *suf = strchr(unit, '.') ? "" : ".service";
        char *w = str_fmt("/etc/systemd/system/multi-user.target.wants/%s%s", unit, suf);
        int ex = link_exists(w);
        free(w);
        if (ex) return 1;
        w = str_fmt("/etc/systemd/system/timers.target.wants/%s%s", unit, suf);
        ex = file_exists(w) || link_exists(w);
        free(w);
        return ex ? 1 : 0;
    }
    /* deep18 B 速度：批量缓存命中免子进程（epoch 内共享） */
    int c = ccs_svc_enabled_state_cached(unit);
    if (c == 1 || c == 2) return 1;
    if (c == 0 || c == 3) return 0;
    int rc = eng_service(ENGSVC_IS_ENABLED, unit, NULL);
    if (rc == 0) return 1;
    if (rc == 1) return 0;
    return -1;
}

static int svc_active_v1(const char *unit)
{
    int c = ccs_svc_active_state_cached(unit);
    if (c != -1) return c;
    int rc = eng_service(ENGSVC_IS_ACTIVE, unit, NULL);
    if (rc == 0) return 1;
    if (rc == 1) return 0;
    return -1;
}

/* ================= v1-23. system_hardening 系统加固面 ================= */
static const char *DEF_STATOVERRIDE_RE =
    "/usr/bin/plocate|/usr/bin/crontab|/etc/ssl/private|/usr/lib/dbus-1.0/dbus-daemon-launch-helper|/var/lib/php/sessions|/etc/redis";


/* deep44 B-P1-3: APT/DPkg hook detection - all Invoke
 * keys (APT::/DPkg:: Pre/Post-Invoke[-Success],
 * Pre-Install-Pkgs, Pre-Configure) incl. nested block
 * form. Distro hooks allowlisted by filename + command;
 * anything else is unknown (scan FAIL, apt guard blocks
 * install, fix comments). No filename substring skip. */

/* deep47 B-P1-7: allowlisted hook name is not enough -
 * lock argv templates so a same-named file cannot
 * borrow the distro hook name for rm -rf / arbitrary
 * dbus methods / touch anywhere. */
static int apt_hook_argv_ok(const char *fb, const char *seg)
{
    char *copy = xstrdup(seg);
    char *toks[64];
    int nt = 0;
    for (char *save = NULL, *t = strtok_r(copy, " \t", &save);
         t && nt < 64; t = strtok_r(NULL, " \t", &save))
        toks[nt++] = t;
    int ok = 1;
    if (strcmp(fb, "rm") == 0) {
        int paths = 0;
        for (int j = 1; j < nt && ok; j++) {
            if (toks[j][0] == '-') {
                for (const char *q = toks[j] + 1; *q; q++)
                    if (!strchr("frv", *q)) ok = 0;
            } else {
                paths++;
                if (strstr(toks[j], "..") ||
                    (strncmp(toks[j], "/var/cache/apt/", 15) != 0 &&
                     strncmp(toks[j], "/var/lib/packagekit", 19) != 0 &&
                     strncmp(toks[j], "/var/lib/apt/", 13) != 0))
                    ok = 0;
            }
        }
        if (!paths) ok = 0;
    } else if (strcmp(fb, "touch") == 0) {
        int paths = 0;
        for (int j = 1; j < nt && ok; j++) {
            if (toks[j][0] == '-') continue;
            paths++;
            if (strstr(toks[j], "..") ||
                (strncmp(toks[j], "/var/lib/apt/", 13) != 0 &&
                 strncmp(toks[j], "/var/lib/update-notifier/", 25) != 0 &&
                 strncmp(toks[j], "/var/cache/apt/", 15) != 0))
                ok = 0;
        }
        if (!paths) ok = 0;
    } else if (strcmp(fb, "test") == 0) {
        ok = 0;
        for (int j = 1; j + 1 < nt; j++) {
            if (strcmp(toks[j], "-x") == 0 ||
                strcmp(toks[j], "-w") == 0 ||
                strcmp(toks[j], "-f") == 0 ||
                strcmp(toks[j], "-e") == 0 ||
                strcmp(toks[j], "-d") == 0 ||
                strcmp(toks[j], "-r") == 0 ||
                strcmp(toks[j], "-s") == 0) {
                const char *pth = toks[j + 1];
                if (strncmp(pth, "/usr/", 5) == 0 ||
                    strncmp(pth, "/var/", 5) == 0 ||
                    strncmp(pth, "/etc/", 5) == 0 ||
                    strncmp(pth, "/bin/", 5) == 0 ||
                    strncmp(pth, "/lib/", 5) == 0)
                    ok = 1;
            }
        }
        if (nt == 2 && toks[1][0] == '/') ok = 0;
    } else if (strcmp(fb, "dbus-send") == 0) {
        ok = 0;
        for (int j = 1; j < nt; j++) {
            if (strncmp(toks[j], "--dest=", 7) == 0) {
                if (strcmp(toks[j] + 7,
                           "org.freedesktop.DBus") == 0)
                    ok = 1;
                else ok = 0;
            }
            if (strstr(toks[j], "org.freedesktop.DBus."))
                ok = 1;
            if (strchr(toks[j], '.') && toks[j][0] != '-' &&
                strstr(toks[j], "org.") &&
                !strstr(toks[j], "org.freedesktop.DBus"))
                ok = 0;
        }
    } else if (strcmp(fb, "dpkg-preconfigure") == 0) {
        for (int j = 1; j < nt; j++)
            if (strcmp(toks[j], "--apt") != 0) ok = 0;
    } else if (strcmp(fb, "appstreamcli") == 0 ||
               strcmp(fb, "pkcon") == 0) {
        ok = 0;
        for (int j = 1; j < nt; j++) {
            if (strcmp(toks[j], "refresh") == 0 ||
                strcmp(toks[j], "refresh-cache") == 0 ||
                strcmp(toks[j], "status") == 0 ||
                strcmp(toks[j], "get-updates") == 0 ||
                strcmp(toks[j], "update") == 0)
                ok = 1;
            if (toks[j][0] == '/' && strstr(toks[j], ".."))
                ok = 0;
        }
    } else if (strcmp(fb, "needrestart") == 0 ||
               strcmp(fb, "apt-pinvoke") == 0 ||
               strcmp(fb, "cnf-update-db") == 0 ||
               strcmp(fb, "update-success-stamp") == 0 ||
               strcmp(fb, "packagekitd") == 0 ||
               strcmp(fb, "packagekit") == 0 ||
               strcmp(fb, "update-notifier") == 0 ||
               strcmp(fb, "command-not-found") == 0 ||
               strcmp(fb, "appstream") == 0 ||
               strcmp(fb, "dbus") == 0) {
        for (int j = 1; j < nt; j++) {
            if (strstr(toks[j], "..")) ok = 0;
            /* bare path argument = not the distro form */
            if (toks[j][0] == '/' &&
                strcmp(fb, "command-not-found") != 0)
                ok = 0;
            if (toks[j][0] != '-' && toks[j][0] != '/' &&
                strlen(toks[j]) > 2 &&
                strcmp(fb, "needrestart") != 0)
                ok = 0;
        }
    }
    free(copy);
    return ok;
}
static int apt_hook_unknown(const char *path, const char *content)
{
    if (!content) return 0;
    /* deep45 B-P0-3: apt.conf keys are case-insensitive;
     * hook detection must be too (dpkg::pre-invoke). */
    int has_hook = 0;
    int n = 0;
    char **lines = split_lines(content, &n);
    for (int i = 0; i < n; i++) {
        if (!line_is_data(lines[i])) continue;
        char *low = xstrdup(lines[i]);
        for (char *p = low; *p; p++)
            *p = (char)tolower((unsigned char)*p);
        if (strstr(low, "invoke") ||
            strstr(low, "pre-install-pkgs") ||
            strstr(low, "pre-configure"))
            has_hook = 1;
        free(low);
    }
    free_lines(lines, n);
    if (!has_hook) return 0;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    /* Allowed first-token basenames per exact distro
     * file. Every shell segment (; && ||) of every
     * quoted command must start with an allowed token;
     * pipes/redirection/substitution/backticks reject.
     * Substring containment no longer passes
     * ("needrestart; reboot" / "echo needrestart"). */
    static const struct {
        const char *file;
        const char *cmds[6];
    } ALLOW[] = {
        {"99needrestart", {"needrestart", "apt-pinvoke", "test", NULL}},
        {"20packagekit", {"test", "packagekitd",
                          "packagekit", "pkcon", "rm", NULL}},
        {"50appstream", {"test", "appstreamcli",
                         "appstream", NULL}},
        {"70debconf", {"dpkg-preconfigure", NULL}},
        {"99update-notifier", {"test", "update-notifier",
                               NULL}},
        {"15update-stamp", {"touch", "update-success-stamp",
                            "test", NULL}},
        {"docker-clean", {"rm", NULL}},
        {"50command-not-found", {"test", "command-not-found",
                                 "cnf-update-db", NULL}},
        {"20dbus", {"test", "dbus-send", "dbus", NULL}},
        {NULL, {NULL}}
    };
    for (int i = 0; ALLOW[i].file; i++) {
        if (strcmp(base, ALLOW[i].file) != 0) continue;
        int any_cmd = 0, all_ok = 1;
        for (const char *p = content; *p; p++) {
            if (*p != '"' && *p != '\'') continue;
            char quote = *p;
            const char *e = strchr(p + 1, quote);
            if (!e) break;
            char *cmd = xstrndup(p + 1, (size_t)(e - p - 1));
            if (!strchr(cmd, ' ') && !strchr(cmd, '/')) {
                free(cmd);
                p = e;
                continue;
            }
            any_cmd = 1;
            /* || is segmenting, single | is a pipe */
            int single_pipe = 0;
            for (const char *pp = cmd; *pp; pp++)
                if (*pp == '|' && pp[1] != '|' &&
                    (pp == cmd || pp[-1] != '|'))
                    single_pipe = 1;
            if (single_pipe || strchr(cmd, '`') ||
                strstr(cmd, "$(") || strchr(cmd, '>') ||
                strchr(cmd, '<') || strchr(cmd, '\n'))
                all_ok = 0;
            /* split segments on ; and && */
            char *work = xstrdup(cmd);
            for (char *q = work; *q; q++) {
                if (*q == ';') *q = '\n';
                if (q[0] == '|' && q[1] == '|') {
                    q[0] = '\n'; q[1] = ' ';
                }
            }
            char *save = NULL;
            for (char *seg = strtok_r(work, "\n", &save);
                 seg && all_ok;
                 seg = strtok_r(NULL, "\n", &save)) {
                char *sub = seg;
                while (sub && all_ok) {
                    char *amp = strstr(sub, "&&");
                    if (amp) *amp = '\0';
                    while (*sub == ' ' || *sub == '\t')
                        sub++;
                    if (*sub) {
                        char first[256];
                        size_t fi = 0;
                        while (sub[fi] && sub[fi] != ' ' &&
                               sub[fi] != '\t' && fi < 255) {
                            first[fi] = sub[fi];
                            fi++;
                        }
                        first[fi] = '\0';
                        const char *fb = strrchr(first, '/');
                        fb = fb ? fb + 1 : first;
                        int ok = strcmp(fb, "true") == 0;
                        for (int k = 0; ALLOW[i].cmds[k]; k++)
                            if (strcmp(fb, ALLOW[i].cmds[k]) == 0)
                                ok = 1;
                        if (ok && strcmp(fb, "true") != 0 &&
                            !apt_hook_argv_ok(fb, sub))
                            ok = 0; /* deep47 B-P1-7 */
                        if (!ok) all_ok = 0;
                    }
                    sub = amp ? amp + 2 : NULL;
                }
            }
            free(work);
            free(cmd);
            p = e;
        }
        return (any_cmd && all_ok) ? 0 : 1;
    }
    return 1;
}

struct hardening_state {
    struct strvec diversions;   /* 被 divert 的原路径 */
    struct strvec statover;     /* 非白名单 statoverride 路径 */
    struct strvec dpkgcfg;      /* 含 path-exclude 的 dpkg 配置文件（orig 路径） */
    struct strvec badcrts;      /* 非包提供的本地 CA 证书（orig 路径） */
    struct strvec hookfiles;    /* 含 APT Invoke 钩子的文件（orig 路径） */
    struct strvec logrot;       /* 含过宽 create 模式的 logrotate 文件（orig 路径） */
    int timers_missing;
    int truncated; /* deep17 P1-4 collect 截断 */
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
    if (collect_dir_files("/etc/dpkg/dpkg.cfg.d", NULL, &dd, 64)) st->truncated = 1;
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
            if (collect_dir_files("/usr/local/share/ca-certificates", ".crt", &crts, 128)) st->truncated = 1;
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
    if (collect_dir_files("/etc/apt/apt.conf.d", NULL, &ad, 128)) st->truncated = 1;
    for (size_t i = 0; i < ad.n; i++)
        sv_push(&aptfiles, ad.v[i]);
    free(ad.v);
    for (size_t i = 0; i < aptfiles.n; i++) {
        char *c = NULL;
        if (read_file(aptfiles.v[i], &c) != 0) continue;
        if (apt_hook_unknown(aptfiles.v[i], c))
            sv_push_dup(&st->hookfiles, aptfiles.v[i]);
        free(c);
    }
    sv_free(&aptfiles);
    /* logrotate 过宽 create */
    struct strvec lr = {0};
    if (collect_dir_files("/etc/logrotate.d", NULL, &lr, 128)) st->truncated = 1;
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
    /* apt-daily timers（P2-3：查 .timer 本体 enabled+active；
     * 旧查 apt-daily 解析为 .service static 恒判已启用，
     * timer disable/mask 查不出） */
    if (eng_probe()->svc == SVC_SYSTEMD) {
        if (svc_enabled_v1("apt-daily.timer") != 1 ||
            svc_active_v1("apt-daily.timer") != 1) st->timers_missing++;
        if (svc_enabled_v1("apt-daily-upgrade.timer") != 1 ||
            svc_active_v1("apt-daily-upgrade.timer") != 1)
            st->timers_missing++;
    }
}

static void hardening_free(struct hardening_state *st)
{
    sv_free(&st->diversions); sv_free(&st->statover); sv_free(&st->dpkgcfg);
    sv_free(&st->badcrts); sv_free(&st->hookfiles); sv_free(&st->logrot);
}

static int scan_system_hardening(struct findings *out)
{
    char *c = NULL;
    /* systemd 全局环境注入（cy：有效值判定，全层 drop-in；
     * 旧只看 /etc 主文件+drop-in 子串，/run、/usr/lib 漏判，
     * 且空值重置后仍误报） */
    {
        char *de = ccs_systemd_effective_kv("system.conf", "Manager",
                                            "DefaultEnvironment");
        if (de) {
            findings_add(out, F_FAIL, "systemd DefaultEnvironment=%s（全局环境注入面）", de);
            free(de);
        }
    }
    struct hardening_state st;
    hardening_collect(&st);
    if (st.truncated)
        findings_add(out, F_WARN, "配置目录枚举已截断（dpkg.cfg.d/apt.conf.d/logrotate.d 等），判定可能不完整");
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
    /* coredump（cy：有效值，全层 drop-in 分节判定） */
    {
        char *storage = ccs_systemd_effective_kv("coredump.conf", "Coredump", "Storage");
        char *pmax = ccs_systemd_effective_kv("coredump.conf", "Coredump", "ProcessSizeMax");
        if (storage || pmax) {
            if (!storage || strcmp(storage, "none") != 0 ||
                (pmax && strcmp(pmax, "0") != 0))
                findings_add(out, F_FAIL, "coredump.conf 未禁用转储落盘（Storage=%s）",
                             storage ? storage : "默认");
        }
        free(storage); free(pmax);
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
    /* cy：注释 /etc 与 /run 的 DefaultEnvironment，并写重置
     * drop-in 覆盖 /usr/lib 等低层（空值重置为默认）。 */
    {
        static const char *const mains[] = {
            "/etc/systemd/system.conf", "/run/systemd/system.conf", NULL
        };
        for (int i = 0; mains[i]; i++) {
            if (file_exists(mains[i])) {
                txn_queue_fs_comment(t, RP(mains[i]),
                                     "^[[:space:]]*DefaultEnvironment=");
                queued = 1;
            }
        }
        static const char *const ddirs[] = {
            "/etc/systemd/system.conf.d", "/run/systemd/system.conf.d", NULL
        };
        for (int d = 0; ddirs[d]; d++) {
            char **names = NULL; size_t nn = 0;
            char *rd = rp_alloc(ddirs[d]);
            if (eng_listdir(rd, &names, &nn) == 0) {
                for (size_t i = 0; i < nn; i++) {
                    size_t ln = strlen(names[i]);
                    if (ln < 5 || strcmp(names[i] + ln - 5, ".conf") != 0) continue;
                    if (strcmp(names[i], "zzz-ccs-audit.conf") == 0) continue;
                    char *orig = str_fmt("%s/%s", ddirs[d], names[i]);
                    txn_queue_fs_comment(t, RP(orig),
                                         "^[[:space:]]*DefaultEnvironment=");
                    free(orig);
                    queued = 1;
                }
                eng_listdir_free(names, nn);
            }
            free(rd);
        }
        char *de = ccs_systemd_effective_kv("system.conf", "Manager",
                                            "DefaultEnvironment");
        if (de) {
            txn_queue_fs_write(t, RP("/etc/systemd/system.conf.d/zzz-ccs-audit.conf"),
                               "[Manager]\nDefaultEnvironment=\n");
            ccs_comment_later_dropins(t, "/etc/systemd/system.conf.d",
                "zzz-ccs-audit.conf", ".conf",
                "^[[:space:]]*DefaultEnvironment=");
            ccs_comment_later_dropins(t, "/run/systemd/system.conf.d",
                "zzz-ccs-audit.conf", ".conf",
                "^[[:space:]]*DefaultEnvironment=");
            queued = 1;
            free(de);
        }
    }
    struct hardening_state st;
    hardening_collect(&st);
    if (st.truncated)
        ccs_fix_skip_reason_set("system_hardening：配置目录枚举已截断，部分文件可能未处理");
    if (ccs_destructive_gate_class("permissions")) {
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
            txn_queue_quarantine_independent(t, rp);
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
        txn_queue_fs_comment(t, rp, "(APT|DPkg)::.*Invoke|Invoke|Pre-Install-Pkgs|Pre-Configure");
        free(rp);
        queued = 1;
    }
    if (!in_sandbox() && st.timers_missing) {
        /* P2-3：enable --now .timer 本体（旧 enable apt-daily
         * 解析为 static .service，无效） */
        static const char *const timers[] = {
            "apt-daily.timer", "apt-daily-upgrade.timer", NULL};
        for (int i = 0; timers[i]; i++) {
            if (svc_enabled_v1(timers[i]) == 1 &&
                svc_active_v1(timers[i]) == 1) continue;
            ccs_queue_svc_ensure_enabled(t, timers[i], 1);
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
    {
        char *storage = ccs_systemd_effective_kv("coredump.conf", "Coredump", "Storage");
        char *pmax = ccs_systemd_effective_kv("coredump.conf", "Coredump", "ProcessSizeMax");
        if (!storage || strcmp(storage, "none") != 0 ||
            (pmax && strcmp(pmax, "0") != 0)) {
            txn_queue_fs_write(t, RP("/etc/systemd/coredump.conf.d/99-zzz-ccs-audit.conf"),
                               "[Coredump]\nStorage=none\nProcessSizeMax=0\n");
            ccs_comment_later_dropins(t, "/etc/systemd/coredump.conf.d",
                "99-zzz-ccs-audit.conf", ".conf",
                "^[[:space:]]*(Storage|ProcessSizeMax)[[:space:]]*=");
            ccs_comment_later_dropins(t, "/run/systemd/coredump.conf.d",
                "99-zzz-ccs-audit.conf", ".conf",
                "^[[:space:]]*(Storage|ProcessSizeMax)[[:space:]]*=");
            queued = 1;
        }
        free(storage);
        free(pmax);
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

static void rsyslog_files(struct strvec *files, int *truncated)
{
    if (file_exists("/etc/rsyslog.conf")) sv_push_dup(files, "/etc/rsyslog.conf");
    struct strvec d = {0};
    if (collect_dir_files("/etc/rsyslog.d", ".conf", &d, 64) && truncated) *truncated = 1;
    for (size_t i = 0; i < d.n; i++) sv_push(files, d.v[i]);
    free(d.v);
}

static int scan_log_health(struct findings *out)
{
    /* 超大文件（>99MiB，bash find -size +99M） */
    static const char *const roots[] = {"/var", "/home", "/root", "/tmp", NULL};
    struct strvec huge = {0};
    int walk_truncated = 0;
    for (int i = 0; roots[i]; i++) {
        struct v1_hits hits = {0};
        v1_walk(roots[i], 0, NULL, 0, &hits, 20000);
        if (hits.truncated || hits.depth_limited) walk_truncated = 1;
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
    if (walk_truncated)
        findings_add(out, F_WARN, "超大文件扫描已截断（单根 20000 条目上限），结果可能不完整");
    /* journald（cy：有效值，全层 drop-in 分节判定） */
    char *c = NULL;
    {
        char *v = ccs_systemd_effective_kv("journald.conf", "Journal", "Storage");
        if (v && (strcmp(v, "volatile") == 0 || strcmp(v, "none") == 0))
            findings_add(out, F_FAIL, "journald Storage=%s（日志不落盘，重启即失）", v);
        free(v);
    }
    /* rsyslog 转发与 FileCreateMode */
    struct strvec files = {0};
    int trunc = 0;
    rsyslog_files(&files, &trunc);
    if (trunc)
        findings_add(out, F_WARN, "rsyslog.d 枚举已截断，转发/FileCreateMode 判定可能不完整");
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
    {
        char *v = ccs_systemd_effective_kv("journald.conf", "Journal", "Storage");
        if (v && (strcmp(v, "volatile") == 0 || strcmp(v, "none") == 0)) {
            /* 名字与 v2 journald_persistent 的 99-zzz-ccs-audit.conf
             * 区分且排序在其后，避免同轮互覆盖丢 Compress 等键 */
            txn_queue_fs_write(t, RP("/etc/systemd/journald.conf.d/99-zzza-ccs-audit.conf"),
                               "[Journal]\nStorage=persistent\n");
            ccs_comment_later_dropins(t, "/etc/systemd/journald.conf.d",
                "99-zzza-ccs-audit.conf", ".conf",
                "^[[:space:]]*Storage[[:space:]]*=");
            ccs_comment_later_dropins(t, "/run/systemd/journald.conf.d",
                "99-zzza-ccs-audit.conf", ".conf",
                "^[[:space:]]*Storage[[:space:]]*=");
            queued = 1;
        }
        free(v);
    }
    struct strvec files = {0};
    int trunc = 0;
    rsyslog_files(&files, &trunc);
    if (trunc)
        ccs_fix_skip_reason_set("log_health：rsyslog.d 枚举已截断，部分转发规则可能未处理");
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

static int orphan_collect(struct strvec *hits)
{
    const char *raw = cfg_get("linux.files", "orphan_scan_dirs");
    int nd = 0, truncated = 0;
    char **dirs;
    if (raw && !*raw) return 0; /* 显式置空 = 禁用 */
    dirs = load_list_or("linux.files", "orphan_scan_dirs", DEF_ORPHAN_DIRS, &nd);
    struct pw_list pw = {0};
    struct gr_list gl = {0};
    if (pw_load(&pw) != 0 || gr_load(&gl) != 0) {
        cfg_free_list(dirs, nd);
        pw_free(&pw); gr_free(&gl);
        return 0;
    }
    for (int i = 0; i < nd && (int)hits->n < 50; i++) {
        struct v1_hits wh = {0};
        v1_walk(dirs[i], 0, NULL, 0, &wh, 20000);
        if (wh.truncated || wh.depth_limited) truncated = 1;
        for (int j = 0; j < wh.n && (int)hits->n < 50; j++) {
            if (wh.v[j].is_dir) continue; /* 链接按 lstat 属主计入 */
            int uid_ok = 0, gid_ok = 0;
            for (int k = 0; k < pw.n; k++) if ((long)wh.v[j].uid == pw.v[k].uid) uid_ok = 1;
            for (int k = 0; k < gl.n; k++) if ((long)wh.v[j].gid == gl.v[k].gid) gid_ok = 1;
            if ((!uid_ok || !gid_ok) && !ccs_path_is_cp_client(wh.v[j].orig))
                sv_push_dup(hits, wh.v[j].orig);
        }
        v1_hits_free(&wh);
    }
    cfg_free_list(dirs, nd);
    pw_free(&pw); gr_free(&gl);
    return truncated;
}

static int scan_orphan_files(struct findings *out)
{
    const char *raw = cfg_get("linux.files", "orphan_scan_dirs");
    if (raw && !*raw) {
        findings_add(out, F_PASS, "未配置扫描目录（orphan_scan_dirs 为空），跳过");
        return 0;
    }
    struct strvec hits = {0};
    int truncated = orphan_collect(&hits);
    if (hits.n) {
        for (size_t i = 0; i < hits.n && i < 10; i++)
            findings_add(out, F_FAIL, "无主文件（属主用户/组已删除）：%s", hits.v[i]);
        if (hits.n > 10)
            findings_add(out, F_FAIL, "无主文件共 %d 个（仅列前 10）", (int)hits.n);
    } else if (truncated) {
        findings_add(out, F_WARN, "无主文件扫描已截断（单根 20000 条目上限），结果可能不完整，不得计通过");
    } else {
        findings_add(out, F_PASS, "扫描目录内无无主文件");
    }
    if (truncated && hits.n)
        findings_add(out, F_WARN, "无主文件扫描已截断（单根 20000 条目上限），实际可能更多");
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
        txn_queue_quarantine_independent(t, rp);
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
    /* deep31 A-P2-4：旧口径此处误置 updates 保活 skip_reason
     * 并整段跳过逐监听器分类（scan 不应写 fix reason，分类
     * 与保活无关）；分类恒执行。 */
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
            /* 实测反馈：必需服务名与进程名不一致（ssh 服务进程
             * sshd、cups 进程 cupsd）致关键服务 22 被报未知 WARN。
             * 别名表双向认；危险服务进程（services_deny 平台清单
             * 并集）在监听且未被场景声明必需时判 FAIL 而非 WARN
             * 未知（Mint vsftpd 已声明必需时 required 先行）。 */
            /* deep50 A-P2-2: shared alias/deny tables */
            int denied = 0;
            if (proc[0]) {
                if (req && ccs_svc_proc_alias_match(proc, req, nr))
                    required = 1;
                if (ccs_svc_proc_is_deny(proc) ||
                    strcmp(proc, "apache2") == 0 ||
                    strcmp(proc, "nginx") == 0)
                    denied = 1;
                /* deep31 A-P2-4：Mint apache2 平台豁免与
                 * services_deny 同口径——scenario 未 prohibited
                 * 破豁免时不判 FAIL（required 已声明时先行 PASS）。 */
                if (denied && strcmp(proc, "apache2") == 0 &&
                    ccs_distro_kind() == 1 &&
                    !ccs_apache_waived())
                    denied = 0;
            }
            char user[64], unit[128];
            snprintf(user, sizeof(user), "unknown");
            snprintf(unit, sizeof(unit), "unknown");
            if (!ccs_audit_root_active() && pid > 0)
                listener_owner(pid, user, sizeof(user), unit, sizeof(unit));
            const char *proc_disp = proc[0] ? proc : "进程未知";
            if (suspicious)
                findings_add(out, F_FAIL, "监听 %s（%s，用户 %s，单元 %s）：高风险——可疑进程在监听（疑似反弹 shell；可疑判定优先于 required，防冒名）",
                             port, proc_disp, user, unit);
            else if (required)
                findings_add(out, F_PASS, "监听 %s（%s，用户 %s，单元 %s）：场景必需", port, proc_disp, user, unit);
            else if (denied)
                findings_add(out, F_FAIL, "监听 %s（%s，用户 %s，单元 %s）：危险服务在监听，应停用并禁用（services_deny）",
                             port, proc_disp, user, unit);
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
    ccs_fix_skip_reason_set(
        "listening_ports MANUAL：监听面不自动 kill/停服；逐项按 scan 分类处置——场景必需补 required_services 声明，未知/高风险确认业务后关停对应服务");
    /* M2-D：fix 仍返回 2、不直接 kill 进程；逐监听器分类只在 scan 报告，
     * 处置由人工按“场景必需/未知/高风险”确认后执行。 */
    return 2; /* bash 无 fix：监听面需人工确认业务后处置 */
}

/* ================= v1-31. prohibited_software 禁用软件 ================= */
static const char DEF_PROHIB_HACKING_RE[] =
    "^(telnet|telnet-ssl|inetutils-telnet|ftp|ftp-ssl|tnftp|lftp|ncftp|tftp|atftp|john|john-data|hydra|hydra-gtk|aircrack-ng|ophcrack|hashcat|nikto|sqlmap|wireshark.*|tshark|ettercap.*|kismet|dsniff|metasploit-framework|armitage|nmap|zenmap|ncat|medusa|ncrack|crunch|fcrackzip|pdfcrack|reaver|wifite|bettercap|responder|yersinia|masscan|zmap|hping3|patator|brutespray|netcat-traditional|netcat|cryptcat|macchanger|proxychains4?|mitmproxy|sslstrip|thc-hydra|burpsuite|zaproxy|exploitdb|weevely|chntpw|samdump2|python3-impacket|impacket-scripts|doona|xprobe|ettercap-text-only|driftnet|tcpflow|tcpdump|ngrep|darkstat|iftop|nethogs|dsniff|arpspoof|urlsnarf)$";
static const char DEF_PROHIB_GAMES_RE[] =
    "^(aisleriot|gnome-mines|gnome-sudoku|gnome-mahjongg|gnome-chess|gnome-robots|gnome-tetravex|gnome-nibbles|gnome-klotski|gnome-taquin|gnome-games|four-in-a-row|five-or-more|hitori|iagno|lightsoff|quadrapassel|swell-foop|tali|sgt-puzzles|minetest.*|supertux.*|supertuxkart|0ad|freeciv.*|wesnoth.*|openttd|frozen-bubble|pingus|neverball|neverputt|xonotic|armagetronad|teeworlds|hedgewars|scummvm|dosbox|openarena|nethack.*|bsdgames|steam|steam-installer|steam-launcher|lutris|playonlinux|kpat|ksudoku|kmines|gnuchess|xboard|warzone2100|retroarch|gnome-2048|quadrapassel|iagno|lightsoff|swell-foop|tali|hitori|gnome-klotski|gnome-nibbles|gnome-robots|gnome-tetravex|five-or-more|four-in-a-row|aisleriot|solitaire|kmahjongg|kmines|kpat|ksudoku|supertux|pingus|frozen-bubble|wesnoth|openttd|minetest|xonotic|teeworlds|hedgewars)$";
static const char DEF_PROHIB_P2P_RE[] =
    "^(transmission.*|deluge.*|qbittorrent.*|ktorrent|amule.*|nicotine|gtk-gnutella|rtorrent|tixati|fragments|biglybt|utorrent|bittorrent|limewire|frostwire)$";
static const char DEF_PROHIB_REMOTE_RE[] =
    "^(teamviewer|anydesk|rustdesk|x11vnc.*|tightvncserver|tigervnc.*|vino|xrdp|realvnc-vnc-server|nomachine)$";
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

struct prohib_state { struct strvec pkgs, loose, rc_pkgs, broken; int dpkg_rc; int truncated; };
/* deep27 A-P1-4：scenario prohibited_items 家族语义与 EV
 * allowed 豁免同口径（tok 或 tok+"-" 前缀）——旧精确匹配使
 * prohibited_items=wireshark 撤不掉 wireshark-common/-qt 的
 * EV 豁免，复扫假 PASS。 */
static int prohib_pi_match(char **pi, int npi, const char *pkg)
{
    for (int i = 0; i < npi; i++) {
        size_t tl = strlen(pi[i]);
        if (strcmp(pkg, pi[i]) == 0 ||
            (strncmp(pkg, pi[i], tl) == 0 && pkg[tl] == '-'))
            return 1;
    }
    return 0;
}
/* deep25 A-P2-6：已装与 rc 残留共用同一豁免判定（keep/
 * required 家族/EV allowed_packages/scenario prohibited
 * 破 EV 豁免/xrdp 端口）。旧 rc 分支漏 EV allowed 与破
 * 豁免：Mint wireshark rc 残留被 purge、scenario 明示
 * 禁止的 rc 包反被 EV 豁免，口径不一致。 */
static int prohib_pkg_exempt(const char *pkg, char **keep, int nkeep,
                             char **rsw, int nrsw, char **rsv, int nrsv,
                             const char *ev_allow, char **pi, int npi,
                             char **aports, int nports)
{
    if (keep && list_has(keep, nkeep, pkg)) return 1;
#define PROHIB_MATCH(tok)                                     \
    (strcmp(pkg, (tok)) == 0 ||                               \
     (strncmp(pkg, (tok), strlen(tok)) == 0 &&                \
      pkg[strlen(tok)] == '-'))
    for (int e = 0; e < nrsw; e++)
        if (PROHIB_MATCH(rsw[e])) return 1;
    for (int e = 0; e < nrsv; e++)
        if (PROHIB_MATCH(rsv[e]) ||
            strcmp(pkg, ccs_svc_pkg_for(rsv[e])) == 0) return 1;
    /* scenario prohibited_items 明示禁止不吃 EV allowed 豁免 */
    if (ev_allow && *ev_allow && !prohib_pi_match(pi, npi, pkg)) {
        char *c = xstrdup(ev_allow);
        for (char *p = c; *p; p++) if (*p == ',') *p = ' ';
        char *save = NULL;
        int hit = 0;
        for (char *tok = strtok_r(c, " \t", &save); tok && !hit;
             tok = strtok_r(NULL, " \t", &save))
            if (PROHIB_MATCH(tok)) hit = 1;
        free(c);
        if (hit) return 1;
    }
#undef PROHIB_MATCH
    if (strcmp(pkg, "xrdp") == 0 && aports &&
        (list_has(aports, nports, "3389") ||
         list_has(aports, nports, "3389/tcp")))
        return 1;
    return 0;
}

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
    /* deep21 P1-2：prohibited_items 清单只读一次（逐包读会
     * 在数千 dpkg 行上反复分配） */
    int npi = 0;
    char **pi = ccs_scenario_key_present_trusted("prohibited_items")
                    ? cfg_get_list("scenario", "prohibited_items", &npi)
                    : NULL; /* deep27 B-P1-3 来源门 */
    char *out = NULL;
    const char *av[] = {"dpkg-query", "-W", "-f=${Package} ${Status}\n", NULL};
    struct strvec all_installed = {0}, rc_candidates = {0};
    st->dpkg_rc = run_cap(av, &out);
    if (st->dpkg_rc == 0 && out) {
        int n = 0;
        char **lines = split_lines(out, &n);
        for (int i = 0; i < n; i++) {
            char pkg[128], status[64];
            if (line_token(lines[i], 0, pkg, sizeof(pkg)) != 0) continue;
            /* Status 须为 "install ok installed" 精确形态：
             * half-installed 等以 installed 结尾但非已安装。
             * deep24 P1-1：deinstall ok config-files（rc 残留
             * 配置）单独收集——purge 失败/只 remove 的残留
             * 计分器以 dpkg -l 查名仍可能扣分，旧口径报 PASS
             * 假收敛。 */
            if (strstr(lines[i], " deinstall ok config-files")) {
                sv_push_dup(&rc_candidates, pkg);
                continue;
            }
            if (!strstr(lines[i], " install ok installed")) {
                /* deep27 A-P2-9：unpacked/half-* 等半配置状态的
                 * 禁用包不得漏报（旧口径 scan 可能 PASS 而 dpkg
                 * 状态已坏、禁用包在场） */
                if (strstr(lines[i], "unpacked") ||
                    strstr(lines[i], "half-configured") ||
                    strstr(lines[i], "half-installed") ||
                    strstr(lines[i], "triggers-pending") ||
                    strstr(lines[i], "triggers-awaited")) {
                    int hit = prohib_pi_match(pi, npi, pkg);
                    for (int k = 0; res[k].key && !hit; k++) {
                        const char *pat = cfg_get("linux.services", res[k].key);
                        if (!pat || !*pat) pat = res[k].def;
                        if (ere_match(pat, pkg, 0)) hit = 1;
                    }
                    if (hit && !list_has(st->broken.v, (int)st->broken.n, pkg))
                        sv_push_dup(&st->broken, pkg);
                }
                continue;
            }
            (void)status;
            sv_push_dup(&all_installed, pkg);
            for (int k = 0; res[k].key; k++) {
                const char *pat = cfg_get("linux.services", res[k].key);
                if (!pat || !*pat) pat = res[k].def;
                if (ere_match(pat, pkg, 0)) {
                    if (!list_has(st->pkgs.v, (int)st->pkgs.n, pkg))
                        sv_push_dup(&st->pkgs, pkg);
                    break;
                }
            }
            /* deep21 P1-2：scenario prohibited_items 并入消费
             * （旧口径 Linux 无消费方、基线却报 PASS）。只按
             * dpkg 包名精确匹配（非包名条目不生效，基线已
             * 明示）；required 豁免在下方统一过滤，矛盾声明
             * 时保留优先（schema 另有交叉警告）。 */
            if (prohib_pi_match(pi, npi, pkg) &&
                !list_has(st->pkgs.v, (int)st->pkgs.n, pkg))
                sv_push_dup(&st->pkgs, pkg);
        }
        free_lines(lines, n);
    }
    free(out);
    /* deep24 家族成员补收集：已命中禁用包的家族子包
     * （-common/-qt/-data/-gtk/-gui/-cli/-utils/-daemon/
     * -client/-server/-core/-bin/-libs/-plugins/-modules/
     * -tools/-runtime/-base）即使正则未覆盖也一并 purge，
     * 防只删元包残留（wireshark-common/-qt 真机面）。
     * required/allowed 豁免在下方统一过滤，不误伤。 */
    {
        static const char *const fam_sfx[] = {
            "-common", "-qt", "-data", "-gtk", "-gui", "-cli",
            "-utils", "-util", "-daemon", "-client", "-server",
            "-core", "-bin", "-libs", "-plugins", "-modules",
            "-tools", "-runtime", "-base", NULL
        };
        size_t base_n = st->pkgs.n;
        for (size_t i = 0; i < all_installed.n; i++) {
            const char *pkg = all_installed.v[i];
            if (list_has(st->pkgs.v, (int)st->pkgs.n, pkg)) continue;
            int fam = 0;
            for (size_t j = 0; j < base_n && !fam; j++) {
                if (!ccs_pkg_family_related(st->pkgs.v[j], pkg))
                    continue;
                for (int k = 0; fam_sfx[k]; k++) {
                    size_t pl = strlen(pkg), sl = strlen(fam_sfx[k]);
                    if (pl > sl &&
                        strcmp(pkg + pl - sl, fam_sfx[k]) == 0)
                        fam = 1;
                }
            }
            if (fam) sv_push_dup(&st->pkgs, pkg);
        }
        /* rc 残留：命中正则/prohibited_items/家族才计 */
        for (size_t i = 0; i < rc_candidates.n; i++) {
            const char *pkg = rc_candidates.v[i];
            int hit = prohib_pi_match(pi, npi, pkg);
            for (int k = 0; res[k].key && !hit; k++) {
                const char *pat = cfg_get("linux.services", res[k].key);
                if (!pat || !*pat) pat = res[k].def;
                if (ere_match(pat, pkg, 0)) hit = 1;
            }
            for (size_t j = 0; j < st->pkgs.n && !hit; j++)
                if (ccs_pkg_family_related(st->pkgs.v[j], pkg)) hit = 1;
            if (hit && !list_has(st->rc_pkgs.v, (int)st->rc_pkgs.n, pkg))
                sv_push_dup(&st->rc_pkgs, pkg);
        }
    }
    sv_free(&all_installed);
    sv_free(&rc_candidates);
    /* pi 保留到豁免判定后释放（deep23 EV 豁免须查 scenario
     * prohibited 明示） */
    /* 业务保留豁免 */
    int nkeep = 0;
    char **keep = cfg_get_list("linux.services", "expected_server_packages", &nkeep);
    int nports = 0;
    char **aports = cfg_get_list("linux.firewall", "allow_ports", &nports);
    struct strvec kept = {0};
    /* deep19 A P1-8：豁免统一走 scenario∪EV 的 required
     * 清单（ccs_required_software_list/services_list，旧只读
     * EV，scenario 声明 wireshark/nmap/ftp 仍被 purge）+
     * expected_server_packages + EV allowed_packages。
     * 匹配精确为主、家族前缀只认 tok+"-"（wireshark 豁免
     * wireshark-common；旧纯前缀 tok=ssh 豁免一切 ssh*）。 */
    const char *ev_allow = profile_expected_value("prohibited_software", "allowed_packages");
    int nrsw = 0, nrsv = 0;
    char **rsw = ccs_required_software_list(&nrsw);
    char **rsv = ccs_required_services_list(&nrsv);
    for (size_t i = 0; i < st->pkgs.n; i++) {
        const char *pkg = st->pkgs.v[i];
        if (!prohib_pkg_exempt(pkg, keep, nkeep, rsw, nrsw, rsv, nrsv,
                               ev_allow, pi, npi, aports, nports))
            sv_push(&kept, st->pkgs.v[i]);
        else free(st->pkgs.v[i]);
    }
    /* rc 残留同豁免口径（required/allowed 家族不 purge） */
    {
        struct strvec rc_kept = {0};
        for (size_t i = 0; i < st->rc_pkgs.n; i++) {
            const char *pkg = st->rc_pkgs.v[i];
            if (!prohib_pkg_exempt(pkg, keep, nkeep, rsw, nrsw,
                                   rsv, nrsv, ev_allow, pi, npi,
                                   aports, nports))
                sv_push(&rc_kept, st->rc_pkgs.v[i]);
            else free(st->rc_pkgs.v[i]);
        }
        free(st->rc_pkgs.v);
        st->rc_pkgs.v = rc_kept.v; st->rc_pkgs.n = rc_kept.n;
        st->rc_pkgs.cap = rc_kept.cap;
    }
    {
        struct strvec br_kept = {0};
        for (size_t i = 0; i < st->broken.n; i++) {
            const char *pkg = st->broken.v[i];
            if (!prohib_pkg_exempt(pkg, keep, nkeep, rsw, nrsw,
                                   rsv, nrsv, ev_allow, pi, npi,
                                   aports, nports))
                sv_push(&br_kept, st->broken.v[i]);
            else free(st->broken.v[i]);
        }
        free(st->broken.v);
        st->broken.v = br_kept.v; st->broken.n = br_kept.n;
        st->broken.cap = br_kept.cap;
    }
    cfg_free_list(rsw, nrsw);
    cfg_free_list(rsv, nrsv);
    cfg_free_list(pi, npi);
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
            v1_walk(dirs[d], 6, NULL, 0, &hits, 20000);
            if (hits.truncated || hits.depth_limited) st->truncated = 1;
            for (int j = 0; j < hits.n; j++) {
                if (hits.v[j].is_dir) continue; /* 链接按链接名计入 */
                if (ccs_path_is_cp_client(hits.v[j].orig)) continue;
                if (strncmp(hits.v[j].orig, "/opt/CyberPatriot/", 18) == 0)
                    continue;
                const char *base = strrchr(hits.v[j].orig, '/');
                base = base ? base + 1 : hits.v[j].orig;
                for (int k = 0; k < nloose; k++)
                    if (fnmatch(loose[k], base, 0) == 0) {
                        /* deep25 A-P2-10：50 上限只对确认命中
                         * 的文件计 truncated（旧口径达上限后
                         * 非匹配条目也置位，WARN 误报截断）；
                         * 重复路径不重复计。 */
                        if (list_has(st->loose.v, (int)st->loose.n,
                                     hits.v[j].orig))
                            break;
                        if ((int)st->loose.n >= 50) {
                            st->truncated = 1;
                            break;
                        }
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
    if (st.rc_pkgs.n) {
        char *j = cap_join(st.rc_pkgs.v, (int)st.rc_pkgs.n, 15);
        findings_add(out, F_FAIL, "禁用软件包残留配置状态（rc，deinstall ok config-files，fix 将 purge 残留）：%s", j);
        free(j);
    }
    if (st.loose.n) {
        char *j = cap_join(st.loose.v, (int)st.loose.n, 10);
        findings_add(out, F_FAIL, "发现禁用工具散落文件：%s", j);
        free(j);
    }
    if (st.broken.n) {
        char *j = cap_join(st.broken.v, (int)st.broken.n, 15);
        findings_add(out, F_FAIL, "禁用软件包处于半配置/未解包状态（dpkg 状态已坏，fix 将 purge 并与 dpkg 恢复协调）：%s", j);
        free(j);
    }
    /* A-P2-10：dpkg-query 失败不可用 ≠ PASS。 */
    if (st.dpkg_rc != 0)
        findings_add(out, F_UNSUPPORTED,
                     "dpkg-query 失败 rc=%d，无法判定禁用软件包（散落文件判定照常）", st.dpkg_rc);
    else if (!st.pkgs.n && !st.rc_pkgs.n && !st.loose.n && !st.broken.n && st.truncated)
        findings_add(out, F_WARN, "散落禁用工具扫描已截断（单根 20000 条目上限），结果可能不完整，不得计通过");
    else if (!st.pkgs.n && !st.rc_pkgs.n && !st.loose.n && !st.broken.n)
        findings_add(out, F_PASS, "未发现禁用软件");
    if (st.truncated && (st.pkgs.n || st.rc_pkgs.n || st.loose.n || st.broken.n))
        findings_add(out, F_WARN, "散落禁用工具扫描已截断（单根 20000 条目上限），实际可能更多");
    sv_free(&st.pkgs); sv_free(&st.loose); sv_free(&st.rc_pkgs); sv_free(&st.broken);
    return 0;
}

/* deep13 B：cp 画像 EV cp_purge=true 时 purge/散落文件删除可达
 * （baked destructive=false 曾使 aisleriot/wireshark/doona/xprobe/
 * pyrdp/nc.traditional 全部被门控跳过，真机 8+ 分全灭）。cp 下
 * 禁用软件清单即 AK 明示删除项，且 Mint wireshark 已由
 * allowed_packages 豁免、必需软件/服务已在 collect 豁免；
 * 非 cp 画像仍走 destructive 门。 */
static int prohib_cp_purge(void)
{
    const char *ev = profile_expected_value("prohibited_software", "cp_purge");
    int b;
    return ev && ccs_parse_bool(ev, &b) && b;
}

static int fix_prohibited_software(struct txn *t)
{
    if (!destructive() && !prohib_cp_purge()) return gate_skip_destructive();
    struct prohib_state st;
    prohib_collect(&st);
    int queued = 0;
    /* deep14 B：逐包容错 purge（单包失败不回滚其余）；不跑
     * autoremove（防连带卸载 required/桌面依赖，孤儿依赖不计分）。 */
    for (size_t i = 0; i < st.pkgs.n; i++) {
        /* deep27 A-P2-3：不再排队期级联预检——同批前序 purge
         * 执行后状态已变，预检看不到未来状态会误跳家族包；
         * 执行期 apt 守卫逐包 purge 前重模拟、判坏拦截。 */
        const char *av[] = {"apt-get", "purge", "-y",
                            st.pkgs.v[i], NULL};
        /* deep25 A-P1-1：被中央拦截（DM/boot 包）不计 queued，
         * skip_reason 已明示 MANUAL，防假成功 */
        if (ccs_queue_apt_step(t, av, ONFAIL_CONTINUE, 0, 900) == 0)
            queued = 1;
    }
    for (size_t i = 0; i < st.broken.n; i++) {
        const char *av[] = {"apt-get", "purge", "-y",
                            st.broken.v[i], NULL};
        if (ccs_queue_apt_step(t, av, ONFAIL_CONTINUE, 0, 900) == 0)
            queued = 1;
    }
    for (size_t i = 0; i < st.rc_pkgs.n; i++) {
        const char *av[] = {"apt-get", "purge", "-y",
                            st.rc_pkgs.v[i], NULL};
        if (ccs_queue_apt_step(t, av, ONFAIL_CONTINUE, 0, 900) == 0)
            queued = 1;
    }
    for (size_t i = 0; i < st.loose.n; i++) {
        if (ccs_path_is_cp_client(st.loose.v[i])) continue;
        char *rp = rp_alloc(st.loose.v[i]);
        /* loose 走 quarantine 可逆隔离，不再 rm -f */
        if (quarantine_ok()) txn_queue_quarantine_independent(t, rp);
        else q_step3(t, "rm", "-f", rp, ONFAIL_CONTINUE, 0);
        free(rp);
        queued = 1;
    }
    sv_free(&st.pkgs); sv_free(&st.loose); sv_free(&st.rc_pkgs); sv_free(&st.broken);
    return queued ? 0 : 2;
}

/* ================= v1-26. web_root Web 根高危文件 ================= */
static const char *WEBROOT_CLEAN_PAGE =
    "<!DOCTYPE html>\n<html lang=\"zh\">\n<head><meta charset=\"utf-8\">"
    "<title>Intranet</title></head>\n<body><h1>Welcome</h1></body>\n</html>\n";

struct webroot_state {
    struct strvec defaced, bad, shells;
    int truncated;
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
    v1_walk("/var/www", 8, NULL, 0, &hits, 20000);
    if (hits.truncated || hits.depth_limited) st->truncated = 1;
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
    if (st.truncated)
        findings_add(out, F_WARN, "Web 根遍历已截断（条目/深度上限），高危文件判定可能不完整");
    else if (!st.defaced.n && !st.bad.n && !st.shells.n)
        findings_add(out, F_PASS, "Web 根无高危文件");
    sv_free(&st.defaced); sv_free(&st.bad); sv_free(&st.shells);
    return 0;
}

static int fix_web_root(struct txn *t)
{
    struct webroot_state st;
    webroot_collect(&st);
    if (st.truncated)
        ccs_fix_skip_reason_set("web_root：遍历已截断，深层高危文件可能未处理，清理后重跑");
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
    if (ccs_destructive_gate_class("files")) {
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
    int truncated;
};

static void hygiene_collect(struct hygiene_state *st)
{
    memset(st, 0, sizeof(*st));
    struct strvec sshfiles = {0}, gitfiles = {0};
    if (file_exists("/etc/ssh/ssh_config")) sv_push_dup(&sshfiles, "/etc/ssh/ssh_config");
    struct strvec d = {0};
    if (collect_dir_files("/etc/ssh/ssh_config.d", ".conf", &d, 64)) st->truncated = 1;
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
            v1_walk(cdir, 4, NULL, 0, &hits, 5000);
            if (hits.truncated || hits.depth_limited) st->truncated = 1;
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
            v1_walk(mdir, 5, NULL, 0, &mh, 5000);
            if (mh.truncated || mh.depth_limited) st->truncated = 1;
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
    if (st.truncated)
        findings_add(out, F_WARN, "ssh_config.d/浏览器目录枚举或遍历已截断，卫生判定可能不完整");
    else if (!st.ssh_bad.n && !st.git_bad.n && !st.creds.n && !st.logins.n)
        findings_add(out, F_PASS, "客户端配置与凭据卫生合规");
    sv_free(&st.ssh_bad); sv_free(&st.git_bad);
    sv_free(&st.creds); sv_free(&st.logins);
    return 0;
}

static int fix_client_hygiene(struct txn *t)
{
    struct hygiene_state st;
    hygiene_collect(&st);
    if (st.truncated)
        ccs_fix_skip_reason_set("client_hygiene：枚举/遍历已截断，部分文件可能未处理");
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
            txn_queue_quarantine_independent(t, rp);
            free(rp);
            queued = 1;
        }
        for (size_t i = 0; i < st.logins.n; i++) {
            char *rp = rp_alloc(st.logins.v[i]);
            txn_queue_quarantine_independent(t, rp);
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
/* deep26 A-P2-1：Exec 路径分级 2=可写/临时 1=非系统 0=系统 */
static int autostart_exec_level(const char *path)
{
    char *c = NULL;
    if (read_file(path, &c) != 0 || !c) { free(c); return 1; }
    char *v = kv_find2(c, "Exec", 0);
    free(c);
    if (!v) return 1;
    char tok[PATH_MAX];
    size_t tl = 0;
    const char *p = v;
    while (*p == '"' || *p == '\'') p++;
    while (p[tl] && p[tl] != ' ' && p[tl] != '\t' && p[tl] != '"' &&
           tl < sizeof(tok) - 1) {
        tok[tl] = p[tl];
        tl++;
    }
    tok[tl] = '\0';
    /* dl: interpreter indirection - scan whole Exec for
     * writable-path arguments (sh -c /tmp/x, python3
     * /home/u/x.py, env /tmp/x) */
    {
        static const char *const bad_prefix[] = {
            "/tmp/", "/var/tmp/", "/dev/shm/", "/home/", NULL };
        const char *base_tok = strrchr(tok, '/');
        base_tok = base_tok ? base_tok + 1 : tok;
        int interp = strncmp(base_tok, "sh", 3) == 0 ||
                     strncmp(base_tok, "bash", 5) == 0 ||
                     strncmp(base_tok, "python", 6) == 0 ||
                     strncmp(base_tok, "perl", 4) == 0 ||
                     strncmp(base_tok, "env", 4) == 0 ||
                     strncmp(base_tok, "ruby", 4) == 0 ||
                     strncmp(base_tok, "node", 4) == 0;
        if (interp) {
            for (int k = 0; bad_prefix[k]; k++)
                if (strstr(v, bad_prefix[k])) { free(v); return 2; }
        }
    }
    free(v);
    if (strncmp(tok, "/tmp/", 5) == 0 ||
        strncmp(tok, "/var/tmp/", 9) == 0 ||
        strncmp(tok, "/dev/shm/", 9) == 0 ||
        strncmp(tok, "/home/", 6) == 0)
        return 2;
    if (tok[0] != '/' || strncmp(tok, "/usr/local/", 11) == 0 ||
        strncmp(tok, "/opt/", 5) == 0)
        return 1;
    return 0;
}
static int autostart_collect(struct strvec *bad, struct strvec *info_names,
                             struct strvec *info_execs)
{
    int truncated = 0;
    int nwl = 0, nbl = 0;
    char **wl = cfg_get_list("linux.services", "autostart_whitelist", &nwl);
    char **bl = cfg_get_list("linux.services", "autostart_baseline", &nbl);
    struct strvec files = {0};
    if (collect_dir_files("/etc/xdg/autostart", ".desktop", &files, 256)) truncated = 1;
    for (size_t i = 0; i < files.n; i++) {
        const char *base = strrchr(files.v[i], '/');
        base = base ? base + 1 : files.v[i];
        if (wl && list_has(wl, nwl, base)) continue;
        if (bl && nbl > 0) {
            if (!list_has(bl, nbl, base)) sv_push_dup(bad, files.v[i]);
        } else if (autostart_exec_level(files.v[i]) > 0) {
            /* 无 baseline 时系统自启 Exec 非系统/可写路径 FAIL 面 */
            sv_push_dup(bad, files.v[i]);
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
                if (collect_dir_files(dir, ".desktop", &uf, 256)) truncated = 1;
                for (size_t j = 0; j < uf.n; j++) {
                    const char *base = strrchr(uf.v[j], '/');
                    base = base ? base + 1 : uf.v[j];
                    if (wl && list_has(wl, nwl, base)) { continue; }
                    /* 用户自启按 Exec 证据分级：系统路径只清单
                     * WARN 不隔离，非系统/可写才进 bad */
                    if (autostart_exec_level(uf.v[j]) == 0) {
                        if (info_names) {
                            sv_push_dup(info_names, base);
                            sv_push_dup(info_execs, "(用户自启，系统路径)");
                        }
                        continue;
                    }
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
    return truncated;
}

static int scan_autostart(struct findings *out)
{
    struct strvec bad = {0}, names = {0}, execs = {0};
    int trunc = autostart_collect(&bad, &names, &execs);
    if (trunc)
        findings_add(out, F_WARN, "autostart 目录枚举已截断，自启项判定可能不完整");
    for (size_t i = 0; i < names.n; i++)
        findings_add(out, F_PASS, "系统自启项：%s → %s", names.v[i], execs.v[i]);
    if (bad.n) {
        int any_fail = 0;
        for (size_t i = 0; i < bad.n; i++)
            if (autostart_exec_level(bad.v[i]) == 2) any_fail = 1;
        char *j = cap_join(bad.v, (int)bad.n, 10);
        findings_add(out, any_fail ? F_FAIL : F_WARN,
                     "基线外自启项（Exec 指向非系统/可写路径，fix 隔离）：%s", j);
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
    if (autostart_collect(&bad, NULL, NULL))
        ccs_fix_skip_reason_set("autostart：目录枚举已截断，部分自启项可能未处理");
    int queued = 0;
    for (size_t i = 0; i < bad.n; i++) {
        char *rp = rp_alloc(bad.v[i]);
        txn_queue_quarantine_independent(t, rp);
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
                 "(LD_PRELOAD|PROMPT_COMMAND|BASH_ENV|ENV|ZDOTDIR)[[:space:]]*\\+?="
                 /* deep26 A-P1-5：启动行直接执行临时/可写目录载荷 */
                 "|^[[:space:]]*/(tmp|var/tmp|dev/shm)/[^[:space:]]+"
                 "|^[[:space:]]*(bind|bindkey)[[:space:]].*(/tmp/|/dev/shm/|curl|wget)");
    return sus.buf ? sus.buf : xstrdup("");
}

static void persistence_rc_files(struct strvec *files, int *truncated)
{
    static const char *const fixed[] = {
        "/etc/profile", "/etc/bash.bashrc", "/etc/environment",
        "/etc/zsh/zshenv", "/etc/zsh/zprofile", "/etc/zsh/zshrc",
        "/etc/zsh/zlogin", "/etc/fish/config.fish",
        "/etc/skel/.bashrc", "/etc/skel/.profile",
        "/etc/skel/.bash_profile", "/etc/skel/.zshrc",
        "/etc/security/pam_env.conf",
        "/root/.bashrc", "/root/.profile", "/root/.bash_profile",
        "/root/.bash_login", "/root/.zshrc", "/root/.zshenv",
        "/root/.pam_environment", "/root/.ssh/rc",
        "/root/.ssh/environment", NULL
    };
    for (int i = 0; fixed[i]; i++)
        if (file_exists(fixed[i])) sv_push_dup(files, fixed[i]);
    struct strvec d = {0};
    if (collect_dir_files("/etc/profile.d", NULL, &d, 64) && truncated) *truncated = 1;
    for (size_t i = 0; i < d.n; i++) sv_push(files, d.v[i]);
    free(d.v);
    static const char *const rcs[] = {
        ".bashrc", ".profile", ".bash_profile", ".bash_aliases",
        ".bash_login", ".zshrc", ".zprofile", ".zshenv", ".zlogin",
        ".config/fish/config.fish", ".inputrc", ".pam_environment",
        ".ssh/rc", ".ssh/environment", NULL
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
    struct strvec rc_hits, pam_hits, pam_warn, shadow;
    struct strvec trigger_hits, trigger_warn;
    char *preload_content; /* NULL = 无/空 */
    struct strvec odd_ldconf;
    int truncated;
};
/* deep26 A-P0-3：PAM 行强证据判定（scan/fix 共用）。
 * permit 放行（含路径形态/跳行 bracket）、pam_exec 指向非系统
 * 脚本、包外 include/substack、模块路径在标准 security 目录外、
 * succeed_if sufficient user= 放行。合法 session pam_exec 系统
 * 脚本不算强证据（只 WARN 清单）。 */
static const char *pam_mod_base(const char *mod)
{
    const char *b = strrchr(mod, '/');
    return b ? b + 1 : mod;
}
static int pam_module_path_bad(const char *mod)
{
    if (!strchr(mod, '/')) return 0;
    static const char *const ok[] = {
        "/lib/security/", "/usr/lib/security/",
        "/lib/x86_64-linux-gnu/security/",
        "/usr/lib/x86_64-linux-gnu/security/",
        "/lib/aarch64-linux-gnu/security/",
        "/usr/lib/aarch64-linux-gnu/security/",
        "/lib/i386-linux-gnu/security/", NULL
    };
    for (int i = 0; ok[i]; i++)
        if (strncmp(mod, ok[i], strlen(ok[i])) == 0) return 0;
    return 1;
}
static int pam_line_strong(const char *line)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') return 0;
    if (strncmp(p, "@include", 8) == 0) {
        const char *arg = p + 8;
        while (*arg == ' ' || *arg == '\t') arg++;
        /* pam.d 内相对/绝对 include 合法；包外路径强证据 */
        if (arg[0] == '/' && strncmp(arg, "/etc/pam.d/", 11) != 0)
            return 1;
        if (strstr(arg, "../")) return 1;
        return 0;
    }
    struct ccs_pam_line pl;
    if (!ccs_pam_parse_line(line, &pl)) return 0;
    const char *base = pam_mod_base(pl.module);
    if ((strcmp(pl.control, "substack") == 0 ||
         strcmp(pl.control, "include") == 0) &&
        pl.module[0] == '/' && strncmp(pl.module, "/etc/pam.d/", 11) != 0)
        return 1;
    if (pam_module_path_bad(pl.module)) return 1;
    if (strcmp(pl.type, "auth") == 0 &&
        strcmp(base, "pam_permit.so") == 0 &&
        (strcmp(pl.control, "sufficient") == 0 ||
         strstr(pl.control, "success=done") ||
         strstr(pl.control, "success=ok") ||
         strstr(pl.control, "success=1") ||
         strstr(pl.control, "success=2")))
        return 1;
    if (strcmp(base, "pam_exec.so") == 0) {
        /* args 中首个绝对路径为脚本；非系统/可写目录强证据 */
        char *copy = xstrdup(pl.args);
        int strong = 0;
        for (char *save = NULL, *tok = strtok_r(copy, " \t", &save); tok;
             tok = strtok_r(NULL, " \t", &save)) {
            if (tok[0] != '/') continue;
            if (strncmp(tok, "/usr/bin/", 9) != 0 &&
                strncmp(tok, "/bin/", 5) != 0 &&
                strncmp(tok, "/usr/sbin/", 10) != 0 &&
                strncmp(tok, "/sbin/", 6) != 0 &&
                strncmp(tok, "/usr/lib/", 9) != 0 &&
                strncmp(tok, "/usr/libexec/", 13) != 0 &&
                strncmp(tok, "/lib/", 5) != 0)
                strong = 1;
            break;
        }
        free(copy);
        return strong;
    }
    if (strcmp(pl.type, "auth") == 0 &&
        strcmp(base, "pam_succeed_if.so") == 0 &&
        strcmp(pl.control, "sufficient") == 0 &&
        strstr(pl.args, "user"))
        return 1;
    return 0;
}
static int pam_module_known(const char *base)
{
    static const char *const known[] = {
        "pam_unix.so", "pam_permit.so", "pam_deny.so", "pam_exec.so",
        "pam_faillock.so", "pam_pwquality.so", "pam_cracklib.so",
        "pam_pwhistory.so", "pam_env.so", "pam_limits.so",
        "pam_systemd.so", "pam_loginuid.so", "pam_motd.so",
        "pam_mail.so", "pam_umask.so", "pam_lastlog.so",
        "pam_lastlog2.so", "pam_securetty.so", "pam_nologin.so",
        "pam_succeed_if.so", "pam_listfile.so", "pam_access.so",
        "pam_time.so", "pam_rootok.so", "pam_wheel.so",
        "pam_group.so", "pam_shells.so", "pam_gnome_keyring.so",
        "pam_kwallet5.so", "pam_kwallet6.so", "pam_sss.so",
        "pam_ldap.so", "pam_krb5.so", "pam_winbind.so",
        "pam_cap.so", "pam_namespace.so", "pam_selinux.so",
        "pam_apparmor.so", "pam_keyinit.so", "pam_mkhomedir.so",
        "pam_mount.so", "pam_ecryptfs.so", "pam_fscrypt.so",
        "pam_tally2.so", "pam_echo.so", "pam_warn.so",
        "pam_tty_audit.so", "pam_xauth.so", "pam_localuser.so",
        "pam_usertype.so", "pam_extrausers.so", "pam_systemd_home.so",
        "pam_fprintd.so", "pam_pkcs11.so", "pam_google_authenticator.so",
        NULL
    };
    for (int i = 0; known[i]; i++)
        if (strcmp(base, known[i]) == 0) return 1;
    return 0;
}

static void persist_collect(struct persist_state *st)
{
    memset(st, 0, sizeof(*st));
    const char *ex_raw = cfg_get("linux.persistence", "persistence_re_exclude");
    if (!ex_raw) ex_raw = DEF_PERSISTENCE_RE_EXCLUDE;
    char *sus_pat = persistence_pattern();
    char *excl = ere_strip_b(ex_raw);
    struct strvec files = {0};
    persistence_rc_files(&files, &st->truncated);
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
    /* deep14 B：persistence_shell cp_backdoor EV 同门 */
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
            if (collect_dir_files("/etc/ld.so.conf.d", ".conf", &lf, 64)) st->truncated = 1;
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
    /* PAM 后门：结构审计（deep26 A-P0-3） */
    struct strvec pf = {0};
    if (collect_dir_files("/etc/pam.d", NULL, &pf, 128)) st->truncated = 1;
    for (size_t i = 0; i < pf.n; i++) {
        char *c = NULL;
        if (read_file(pf.v[i], &c) != 0) continue;
        const char *fname = strrchr(pf.v[i], '/');
        fname = fname ? fname + 1 : pf.v[i];
        int n = 0;
        char **lines = ccs_pam_logical_lines(c, &n);
        int bad = 0, warn = 0;
        int has_common = 0, has_unix = 0, has_auth = 0;
        for (int j = 0; j < n; j++) {
            if (pam_line_strong(lines[j])) bad = 1;
            if (strstr(lines[j], "common-auth") ||
                strstr(lines[j], "system-auth"))
                has_common = 1;
            struct ccs_pam_line pl;
            if (!ccs_pam_parse_line(lines[j], &pl)) continue;
            const char *base = pam_mod_base(pl.module);
            if (strcmp(pl.type, "auth") == 0) {
                has_auth = 1;
                if (strcmp(base, "pam_unix.so") == 0) has_unix = 1;
                if (strcmp(base, "pam_listfile.so") == 0 ||
                    strcmp(base, "pam_rootok.so") == 0 ||
                    strcmp(base, "pam_time.so") == 0)
                    warn = 1;
            }
            if (strcmp(base, "pam_exec.so") == 0 && !bad) warn = 1;
            if (!pam_module_known(base) &&
                strcmp(pl.control, "substack") != 0 &&
                strcmp(pl.control, "include") != 0)
                warn = 1; /* 自定义模块清单 */
        }
        ccs_pam_free_lines(lines, n);
        free(c);
        /* 服务专用文件未 include common-auth 且 auth 栈无
         * pam_unix：faillock/口令校验面缺失清单 */
        static const char *const svc_files[] = {
            "sshd", "login", "sudo", "su", "lightdm", "gdm",
            "gdm3", "gdm-password", "sddm", NULL
        };
        int is_svc = 0;
        for (int k = 0; svc_files[k]; k++)
            if (strcmp(fname, svc_files[k]) == 0) is_svc = 1;
        if (is_svc && has_auth && !has_common && !has_unix) warn = 1;
        if (bad) sv_push_dup(&st->pam_hits, pf.v[i]);
        else if (warn) sv_push_dup(&st->pam_warn, pf.v[i]);
    }
    sv_free(&pf);
    /* access.conf 全放行 + pam_env 注入 */
    {
        char *c = NULL;
        if (read_file("/etc/security/access.conf", &c) == 0 && c) {
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int j = 0; j < n; j++) {
                char *q = trim(lines[j]);
                if (q[0] == '+' && strstr(q, "ALL") &&
                    strstr(q, ":") && strstr(strchr(q, ':') + 1, "ALL"))
                    sv_push_dup(&st->pam_hits, "/etc/security/access.conf");
            }
            free_lines(lines, n);
            free(c);
        }
    }
    /* ld.so.conf 本体指向可写目录 */
    {
        char *c = NULL;
        if (read_file("/etc/ld.so.conf", &c) == 0 && c) {
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int j = 0; j < n; j++) {
                char *q = trim(lines[j]);
                if (strncmp(q, "/tmp", 4) == 0 ||
                    strncmp(q, "/home/", 6) == 0 ||
                    strncmp(q, "/dev/shm", 8) == 0)
                    sv_push_dup(&st->odd_ldconf, "/etc/ld.so.conf");
            }
            free_lines(lines, n);
            free(c);
        }
    }
    /* deep26 A-P1-2：其他开机/登录触发面清单。
     * 强证据（标记词/polkit YES/omprog/非系统 Exec）进
     * trigger_hits，fix 隔离；其余管理员文件进 WARN 清单。 */
    {
        static const char *const tdirs[] = {
            "/etc/NetworkManager/dispatcher.d", "/etc/network/if-up.d",
            "/etc/ppp/ip-up.d", "/etc/polkit-1/rules.d",
            "/usr/share/polkit-1/rules.d",
            "/usr/share/dbus-1/system-services",
            "/etc/dbus-1/system-services",
            "/etc/audit/plugins.d", "/etc/fail2ban/action.d",
            "/etc/kernel/postinst.d", "/etc/dpkg/dpkg.cfg.d",
            "/etc/apt/apt.conf.d", NULL
        };
        for (int d = 0; tdirs[d]; d++) {
            struct strvec tf = {0};
            if (collect_dir_files(tdirs[d], NULL, &tf, 128))
                st->truncated = 1;
            for (size_t i = 0; i < tf.n; i++) {
                char *c = NULL;
                if (read_file(tf.v[i], &c) != 0 || !c) {
                    free(c);
                    continue;
                }
                int strong = 0;
                if (strstr(tf.v[i], "polkit") &&
                    (strstr(c, "polkit.Result.YES") ||
                     strstr(c, "return \"yes\"") ||
                     strstr(c, "return 'yes'")))
                    strong = 1;
                if (strstr(c, "omprog")) strong = 1;
                if (ere_match("(curl|wget)[^|]*\\|[[:space:]]*(sudo )?(ba)?sh|/dev/tcp/|bash -i|\\bnc\\b[^\\n]*-l|/tmp/\\.|/dev/shm/",
                              c, 0))
                    strong = 1;
                /* dbus service Exec 非系统路径 */
                if (strstr(tf.v[i], "system-services")) {
                    char *v = kv_find2(c, "Exec", 0);
                    if (v && v[0] == '/' &&
                        strncmp(v, "/usr/bin/", 9) != 0 &&
                        strncmp(v, "/usr/sbin/", 10) != 0 &&
                        strncmp(v, "/usr/lib/", 9) != 0 &&
                        strncmp(v, "/bin/", 5) != 0)
                        strong = 1;
                    free(v);
                }
                /* apt.conf.d 钩子已由 apt 项判定，此处只清单外
                 * 目录计 WARN，避免 apt.conf.d 全量噪声 */
                if (strong) sv_push_dup(&st->trigger_hits, tf.v[i]);
                else if (!strstr(tf.v[i], "apt.conf.d") &&
                         !strstr(tf.v[i], "dpkg.cfg.d") &&
                         !strstr(tf.v[i], "fail2ban") &&
                         !strstr(tf.v[i], "system-services") &&
                         !strstr(tf.v[i], "polkit"))
                    sv_push_dup(&st->trigger_warn, tf.v[i]);
                free(c);
            }
            sv_free(&tf);
        }
        /* rsyslog omprog / logrotate postrotate 载荷 */
        static const char *const tfiles[] = {
            "/etc/rsyslog.conf", "/etc/logrotate.conf", NULL
        };
        for (int d = 0; tfiles[d]; d++) {
            char *c = NULL;
            if (read_file(tfiles[d], &c) == 0 && c &&
                (strstr(c, "omprog") ||
                 ere_match("postrotate[^\\n]*(/tmp/|/dev/shm/|curl|wget)",
                           c, 0)))
                sv_push_dup(&st->trigger_warn, tfiles[d]);
            free(c);
        }
        struct strvec lf2 = {0};
        if (collect_dir_files("/etc/logrotate.d", NULL, &lf2, 128))
            st->truncated = 1;
        for (size_t i = 0; i < lf2.n; i++) {
            char *c = NULL;
            if (read_file(lf2.v[i], &c) == 0 && c &&
                ere_match("postrotate", c, 0) &&
                ere_match("(/tmp/|/dev/shm/|curl[^|]*\\||wget[^|]*\\|)",
                          c, 0))
                sv_push_dup(&st->trigger_hits, lf2.v[i]);
            free(c);
        }
        sv_free(&lf2);
    }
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
        findings_add(out, F_FAIL, "PAM 配置含后门强证据（permit 放行/包外 include/自定义模块路径/pam_exec 非系统脚本/access 全放行）：%s", j);
        free(j);
    }
    if (st.pam_warn.n) {
        char *j = cap_join(st.pam_warn.v, (int)st.pam_warn.n, 5);
        findings_add(out, F_WARN, "PAM 清单（自定义模块/合法 pam_exec/服务文件未 include common-auth/listfile/rootok/time，人工核对）：%s", j);
        free(j);
    }
    if (st.trigger_hits.n) {
        char *j = cap_join(st.trigger_hits.v, (int)st.trigger_hits.n, 5);
        findings_add(out, F_FAIL, "开机/登录触发面强证据（dispatcher/polkit YES/dbus 非系统 Exec/omprog/logrotate 载荷）：%s", j);
        free(j);
    }
    if (st.trigger_warn.n) {
        char *j = cap_join(st.trigger_warn.v, (int)st.trigger_warn.n, 8);
        findings_add(out, F_WARN, "触发面管理员文件清单（dispatcher/if-up/audit 插件/kernel hooks 等，人工核对）：%s", j);
        free(j);
    }
    if (st.shadow.n) {
        char *j = cap_join(st.shadow.v, (int)st.shadow.n, 8);
        findings_add(out, F_WARN, "/usr/local 下存在与系统命令同名的程序（PATH 影子）：%s", j);
        free(j);
    }
    if (st.truncated)
        findings_add(out, F_WARN, "profile.d/pam.d/ld.so.conf.d 枚举已截断，持久化判定可能不完整");
    else if (!st.rc_hits.n && !st.preload_content && !st.odd_ldconf.n && !st.pam_hits.n && !st.trigger_hits.n)
        findings_add(out, F_PASS, "shell 启动文件/ld.so/PAM/触发面无持久化后门强证据（清单见 WARN）");
    sv_free(&st.rc_hits); sv_free(&st.pam_hits); sv_free(&st.pam_warn);
    sv_free(&st.trigger_hits); sv_free(&st.trigger_warn); sv_free(&st.shadow);
    sv_free(&st.odd_ldconf);
    free(st.preload_content);
    return 0;
}

static int fix_persistence_shell(struct txn *t)
{
    struct persist_state st;
    persist_collect(&st);
    if (st.truncated)
        ccs_fix_skip_reason_set("persistence_shell：配置目录枚举已截断，部分文件可能未处理");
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
        /* deep26 A-P0-3：只注释强证据行，合法 pam_exec 行保留 */
        char *c = NULL;
        if (read_file(st.pam_hits.v[i], &c) != 0 || !c) {
            free(c);
            continue;
        }
        int n = 0;
        char **lines = split_lines(c, &n);
        struct sbuf sb;
        sb_init(&sb);
        int changed = 0;
        for (int j = 0; j < n; j++) {
            if (pam_line_strong(lines[j]) ||
                (strstr(st.pam_hits.v[i], "access.conf") &&
                 trim(lines[j])[0] == '+')) {
                sb_add(&sb, "#");
                changed = 1;
            }
            sb_add(&sb, lines[j]);
            sb_add(&sb, "\n");
        }
        free_lines(lines, n);
        free(c);
        if (changed) {
            char *rp = rp_alloc(st.pam_hits.v[i]);
            txn_queue_fs_write(t, rp, sb.buf ? sb.buf : "");
            free(rp);
            queued = 1;
        }
        sb_free(&sb);
    }
    if (ccs_destructive_gate_class("persistence") &&
        cfg_get_bool("core", "quarantine_enabled", 1)) {
        for (size_t i = 0; i < st.trigger_hits.n; i++) {
            char *rp = rp_alloc(st.trigger_hits.v[i]);
            txn_queue_quarantine_independent(t, rp);
            free(rp);
            queued = 1;
        }
    }
    if (ccs_destructive_gate_class("persistence")) {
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
    sv_free(&st.rc_hits); sv_free(&st.pam_hits); sv_free(&st.pam_warn);
    sv_free(&st.trigger_hits); sv_free(&st.trigger_warn); sv_free(&st.shadow);
    sv_free(&st.odd_ldconf);
    free(st.preload_content);
    return queued ? 0 : 2;
}

/* ================= v1-37. updates 待安装更新与 hold ================= */
/* A-P1-4/B-P1-6：apt 模拟必须查 rc（源损坏 rc=100 不得报无更新）；
 * 计数用 full-upgrade 模拟（含需新依赖的 kept-back 包，AK 口径）；
 * kept-back 单报；lists 过旧 WARN；fix 与 scan 同口径、不 unhold 全部。 */
struct apt_sim { int rc; int inst; int kept; int truncated; char err[256];
                 struct strvec kept_names;
                 /* deep18 B P1-5：Remv/Purg 连带删除清单与首个
                  * 受保护包（旧模拟只数 Inst，full-upgrade 连带
                  * 删 postfix/openssh 无守卫） */
                 struct strvec removed; char protected_bad[256];
                 /* deep20 P1-5：元包单独删除只 WARN 不 FAIL */
                 char meta_warn[256]; };
static void apt_simulate(struct apt_sim *sim)
{
    memset(sim, 0, sizeof(*sim));
    sim->rc = -1;
    /* deep19 A P2-6：模拟带锁等待+300 秒（旧 60 秒无锁，
     * apt-daily 占锁即模拟失败误判 sim_unknown） */
    const char *av[] = {"apt-get", "-s", "full-upgrade", "-y",
                        "-o", "DPkg::Lock::Timeout=120", NULL};
    /* deep38 B-P2-4：排队模拟超时 min(300, deadline 剩余)，
     * 剩余 <30 秒不启动（sim_unknown 口径，fail-closed） */
    if (txn_round_deadline_is_set() &&
        txn_round_deadline_remaining() < 30) {
        snprintf(sim->err, sizeof(sim->err),
                 "deadline 剩余不足 30 秒，未启动排队模拟");
        return;
    }
    EngResult r = eng_shell_argv_long((const char **)av, NULL,
                                      txn_deadline_capped_timeout(300, 30));
    sim->rc = r.rc;
    sim->truncated = r.truncated;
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
            if (strncmp(lines[i], "Remv ", 5) == 0 ||
                strncmp(lines[i], "Purg ", 5) == 0) {
                char verb[16], pkg[256];
                if (sscanf(lines[i], "%15s %255s", verb, pkg) == 2) {
                    char *colon = strchr(pkg, ':');
                    if (colon) *colon = '\0';
                    sv_push_dup(&sim->removed, pkg);
                    if (!sim->protected_bad[0] &&
                        ccs_pkg_protected_hard(pkg))
                        snprintf(sim->protected_bad,
                                 sizeof(sim->protected_bad), "%s", pkg);
                    else if (!sim->meta_warn[0] &&
                             ccs_pkg_meta_pattern(pkg))
                        snprintf(sim->meta_warn,
                                 sizeof(sim->meta_warn), "%s", pkg);
                }
            }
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
/* lists 新鲜度：只看 Packages/InRelease/Release 类文件
 * （P2-1：lock/partial 的 mtime 不算刷新；未来 mtime 不算
 * 新鲜——时钟偏移使旧判定恒新鲜永不 update）。
 * -1=无 lists；未来时间戳返回 999 触发 update。 */
static long apt_lists_age_days(void)
{
    char **names = NULL; size_t nn = 0;
    char *dir = rp_alloc("/var/lib/apt/lists");
    long newest = -1, now = (long)time(NULL);
    int future_seen = 0;
    if (eng_listdir(dir, &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            /* deep49 B-P1-4: only _Packages proves
             * usable lists (InRelease fresh must not
             * mask missing/stale Packages) */
            if (!strstr(names[i], "_Packages"))
                continue;
            char *p = str_fmt("%s/%s", dir, names[i]);
            struct stat st;
            if (stat(p, &st) == 0) {
                if ((long)st.st_mtime > now + 3600) future_seen = 1;
                else if ((long)st.st_mtime > newest)
                    newest = (long)st.st_mtime;
            }
            free(p);
        }
        eng_listdir_free(names, nn);
    }
    free(dir);
    if (newest < 0) return future_seen ? 999 : -1;
    long age = now - newest;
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
/* deep14 C：apt cache 超大 .deb 清理口径——/var/cache/apt/archives
 * 总量超阈值（cfg linux.updates.apt_cache_max_mb，默认 1024MB）
 * scan WARN、fix 排队 apt-get clean（只清缓存包，不动已装软件）。 */
static long long apt_cache_deb_bytes(int *count_out)
{
    *count_out = 0;
    long long total = 0;
    char **names = NULL; size_t nn = 0;
    char *dir = rp_alloc("/var/cache/apt/archives");
    if (eng_listdir(dir, &names, &nn) == 0) {
        for (size_t i = 0; i < nn; i++) {
            if (!ends_with(names[i], ".deb")) continue;
            char *fp = str_fmt("%s/%s", dir, names[i]);
            struct stat st;
            if (stat(fp, &st) == 0 && S_ISREG(st.st_mode)) {
                total += (long long)st.st_size;
                (*count_out)++;
            }
            free(fp);
        }
        eng_listdir_free(names, nn);
    }
    free(dir);
    return total;
}
static int apt_cache_over(void)
{
    int cnt = 0;
    long long bytes = apt_cache_deb_bytes(&cnt);
    long maxmb = cfg_get_int("linux.updates", "apt_cache_max_mb", 1024);
    if (maxmb <= 0) return 0;
    return bytes > (long long)maxmb * 1024 * 1024;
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
    if (sim.truncated)
        findings_add(out, F_UNSUPPORTED,
                     "apt-get -s full-upgrade 模拟输出已截断，更新计数不可信（不得判无更新）");
    else if (sim.rc != 0)
        findings_add(out, F_FAIL,
                     "apt-get -s full-upgrade 模拟失败 rc=%d（源损坏/依赖破裂，无法判定更新）：%s",
                     sim.rc, sim.err[0] ? sim.err : "无 stderr");
    else if (sim.inst > 0)
        findings_add(out, F_FAIL, "存在待安装更新 %d 个（full-upgrade 模拟）", sim.inst);
    else if (sim.kept == 0 && sim.removed.n > 0)
        /* deep31 A-P2-13：删除集-only 不再 PASS——full-upgrade
         * 只删不装同样是待处理变更（可能删关键包）。 */
        findings_add(out, F_FAIL,
                     "full-upgrade 模拟无待安装更新但将删除 %d 个包（删除集-only，fix 不早退、守卫重模拟后判定）",
                     (int)sim.removed.n);
    else if (sim.kept == 0)
        findings_add(out, F_PASS, "无待安装更新（full-upgrade 模拟）");
    /* deep18 B P1-5：full-upgrade 连带删除受保护包单独 FAIL，
     * fix 将拦截不升级（只 apt update 刷新后重判） */
    if (sim.rc == 0 && sim.protected_bad[0])
        findings_add(out, F_FAIL,
                     "full-upgrade 模拟显示将连带删除受保护包 %s（共 %d 个删除），fix 拦截升级、须人工处理依赖",
                     sim.protected_bad, (int)sim.removed.n);
    else if (sim.rc == 0 && sim.meta_warn[0])
        findings_add(out, F_WARN,
                     "full-upgrade 模拟显示将删除元包 %s（共 %d 个删除；元包本身不删桌面/会话，fix 不拦截升级，升级后请确认桌面/Java 运行时仍在）",
                     sim.meta_warn, (int)sim.removed.n);
    /* A-S-4：kept FAIL 时不再同屏 PASS「无待安装更新」。 */
    if (sim.rc == 0 && sim.kept > 0) {
        if (kept_held)
            findings_add(out, F_WARN, "另有 %d 个包被 kept back 且全部被 hold 锁定（疑似场景钉版，auto 不 unhold，请人工确认）", sim.kept);
        else
            findings_add(out, F_FAIL, "另有 %d 个包被 kept back（需新依赖，普通 upgrade 不会安装）", sim.kept);
    }
    sv_free(&sim.kept_names); sv_free(&sim.removed);
    long age = apt_lists_age_days();
    if (age < 0)
        findings_add(out, F_WARN, "apt lists 不存在/为空，未 apt update 前更新判定不可信");
    else if (age > 7)
        findings_add(out, F_WARN, "apt lists 已 %ld 天未刷新（>7 天），更新判定可能过期，请 apt update", age);
    if (holds0.n) {
        /* deep29 A-P2-11：DM/boot 类 hold（工具 apt 守卫自钉或
         * 场景钉版）降 F_MANUAL 并明示 unhold 命令，不与真 WARN
         * 混排使退出码恒 3；其余 hold 仍 WARN。 */
        struct strvec dmholds = {0}, otherholds = {0};
        for (size_t i = 0; i < holds0.n; i++) {
            char bare[256];
            snprintf(bare, sizeof(bare), "%s", holds0.v[i]);
            char *colon = strchr(bare, ':');
            if (colon) *colon = '\0';
            if (txn_dm_pkg_forbidden(bare) || txn_boot_pkg_forbidden(bare))
                sv_push_dup(&dmholds, holds0.v[i]);
            else
                sv_push_dup(&otherholds, holds0.v[i]);
        }
        if (dmholds.n) {
            char *j = cap_join(dmholds.v, (int)dmholds.n, 10);
            findings_add(out, F_MANUAL,
                         "DM/boot 包被 hold 锁定（工具守卫防切 DM/改引导面自钉或场景钉版，"
                         "MANUAL：确认后人工 sudo apt-mark unhold %s 再升级）：%s", j, j);
            free(j);
        }
        if (otherholds.n) {
            char *j = cap_join(otherholds.v, (int)otherholds.n, 10);
            findings_add(out, F_WARN, "存在被 hold 锁定的包（fix 不自动 unhold，请人工确认是否为场景钉版）：%s", j);
            free(j);
        }
        sv_free(&dmholds); sv_free(&otherholds);
    }
    sv_free(&holds0);
    {
        int cnt = 0;
        long long bytes = apt_cache_deb_bytes(&cnt);
        long maxmb = cfg_get_int("linux.updates", "apt_cache_max_mb", 1024);
        if (maxmb > 0 && bytes > (long long)maxmb * 1024 * 1024)
            findings_add(out, F_WARN,
                         "apt cache .deb 共 %d 个约 %lld MB 超阈值 %ld MB，fix 将 apt-get autoclean（保留当前版 .deb 供离线重装）",
                         cnt, bytes / (1024 * 1024), maxmb);
    }
    return 0;
}


/* deep26 B-P1-8/B-P2-9：保活执行期重判回调。排队期 en/ac/
 * socket 快照在 apt 升级后失效（unit 可被升级改名/mask/
 * static 化）；回调在 finally 执行时现查再 unmask/enable/
 * start/validate。DM 只读 validate（is-active），不排任何
 * 变更，inactive 计失败明示 partial。 */
struct keepalive_ctx { char *svc; int dm; };
static void keepalive_ctx_free(void *p)
{
    struct keepalive_ctx *c = p;
    if (c) { free(c->svc); free(c); }
}
static int keepalive_cb(void *vctx, char *reason, size_t reason_sz)
{
    struct keepalive_ctx *c = vctx;
    const char *root = ccs_audit_root();
    if (root && *root) return 0; /* 沙箱不碰宿主 */
    /* deep34 B-P2-8：同 reqsvc，回调入口过中央 SVC 判定。 */
    if (!c->dm && txn_svc_op_forbidden(ENGSVC_START, c->svc)) {
        snprintf(reason, reason_sz,
                 "updates 保活 MANUAL：%s 为 danger unit，中央防线拒绝变更",
                 c->svc);
        return -1; /* deep42 B-P2-1 */
    }
    if (c->dm) {
        /* deep27 A-P1-6：同 reqsvc 口径核本体/链接/enabled */
        char link[128] = "";
        (void)ccs_dm_link_target(link, sizeof(link));
        int active = eng_service(ENGSVC_IS_ACTIVE, c->svc, NULL) == 0;
        return ccs_dm_validate_decide(c->svc, active,
                                      ccs_svc_enabled_state(c->svc),
                                      link, reason, reason_sz);
    }
    char sock[160], canon[128];
    snprintf(sock, sizeof(sock), "%s.socket", c->svc);
    ccs_svc_canonical(c->svc, canon, sizeof(canon));
    int sock_model = strcmp(canon, "ssh") == 0 ||
                     strcmp(canon, "cups") == 0;
    int sock_exists = ccs_unit_named_file_exists(sock);
    if (!ccs_unit_file_exists(c->svc) && !sock_exists) {
        snprintf(reason, reason_sz,
                 "updates 保活 MANUAL：required 服务 %s 执行期仍未安装，计 partial；装包面由 required_services 项判定",
                 c->svc);
        return -1; /* deep42 B-P2-1 */
    }
    int en_state = ccs_svc_unmask_all /* masked+static */(c->svc);
    if (en_state == 3 || en_state == 4) {
        snprintf(reason, reason_sz,
                 "updates 保活 MANUAL：required 服务 %s "
                 "masked%s 且 unmask 未解除，计 partial",
                 c->svc, en_state == 4 ? "-runtime" : "");
        return -1;
    }
    if (en_state == 2) {
        eng_service(ENGSVC_START, c->svc, NULL);
    } else {
        const char *av[] = {"systemctl", "enable", "--now", "--",
                            c->svc, NULL};
        /* deep42 B-P2-2: enable --now includes start; use the
         * 180s long budget like eng_service START, not 60s */
        EngResult r = eng_shell_argv_long(av, NULL, 180);
        eng_result_free(&r);
    }
    int active = eng_service(ENGSVC_IS_ACTIVE, c->svc, NULL) == 0;
    /* deep39 B-P1-8：UNMASK/ENABLE 后失效缓存复查
     * enabled state，active 但仍 masked/disabled 计
     * partial（socket 模型 service disabled 可豁免，
     * masked 不豁免，socket 本体须 enabled+active） */
    ccs_svc_state_cache_invalidate(c->svc);
    int en2 = ccs_svc_enabled_state(c->svc);
    int sock_ok = 0;
    if (sock_exists && sock_model && en2 != 3 && en2 != 4) {
        int sen = ccs_svc_enabled_state(sock);
        sock_ok = (sen == 1 || sen == 2) &&
                  eng_service(ENGSVC_IS_ACTIVE, sock, NULL) == 0;
        if (!active && sock_ok) active = 1;
    }
    int ok = active && (en2 == 1 || en2 == 2 || sock_ok);
    if (!ok)
        snprintf(reason, reason_sz,
                 "updates 保活失败：required 服务 %s 执行期重判后"
                 "仍未达标（active=%d en=%d，UNMASK/ENABLE "
                 "失败计 partial）",
                 c->svc, active, en2);
    return ok ? 0 : -1;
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
    /* deep31 A-P2-13：早退须删除集为空且无受保护包连带删除 */
    if (!sim.truncated && sim.rc == 0 && sim.inst == 0 && sim.kept == 0 &&
        sim.removed.n == 0 && !sim.protected_bad[0]) {
        long age = apt_lists_age_days();
        /* deep49 B-P1-4: early exit also requires the
         * per-source freshness verdict, not global age */
        if (age >= 0 && age <= 7 && eng_apt_lists_fresh()) {
            sv_free(&sim.kept_names); sv_free(&sim.removed);
            if (apt_cache_over()) {
                const char *cav[] = {"apt-get", "autoclean", NULL};
                ccs_queue_apt_step(t, cav, ONFAIL_CONTINUE, 0, 900);
                return 0;
            }
            return 2;
        }
    }
    /* A-P2-4：kept 全部被 hold 时 full-upgrade 永不收敛，
     * 不反复排队，明示跳过。 */
    if (sim.rc == 0 && sim.inst == 0 && sim.kept > 0) {
        struct strvec holds = {0};
        apt_holds(&holds);
        int all_held = apt_kept_all_held(&sim, &holds);
        sv_free(&holds);
        if (all_held) {
            sv_free(&sim.kept_names); sv_free(&sim.removed);
            ccs_fix_skip_reason_set("kept-back 包全部被 hold 锁定，auto 不 unhold，请人工确认钉版");
            return 2;
        }
    }
    /* deep19 A P0-1：排队期模拟（旧 lists）只用于无更新/
     * kept-held 早退判定，不再据此拦截/放行 full-upgrade。
     * update 独立先行，ccs_queue_apt_step 在 full-upgrade
     * 前自动排执行期守卫回调，用 update 之后的新 lists
     * 重模拟：命中受保护包/模拟失败才拦截升级（skip_rest，
     * update 本身不回滚），保活 finally 照常执行。 */
    int sim_inst = sim.inst;
    int sim_stale = sim.rc != 0 || sim.truncated;
    sv_free(&sim.kept_names); sv_free(&sim.removed);
    {
        long budget = cfg_get_int("linux.updates", "apt_budget_secs", 3600);
        int upd_to = 900, upg_to = 2700, install_to = 1800;
        /* deep33 B-P2-5：安装步预算随模拟 Inst 数缩放
         * （635 包级 dpkg 配置段 1800 秒仍可能被杀中途），
         * 下限 1800、上限 3600；总预算口径含安装步明示。 */
        install_to = 1800 + sim_inst * 2;
        if (install_to > 3600) install_to = 3600;
        /* deep35 B-P2-9：模拟失败/截断时 Inst 为 update 前
         * 旧估算（lists 陈旧时真实 Inst 只多不少），安装
         * 与下载预算取上限，不按旧 Inst 缩放欠配 */
        if (sim_stale) { install_to = 3600; upg_to = 3600; }
        if (budget <= 0) {
            /* deep35 B-P2-9：budget 非正不静默回落 */
            char msg[384];
            snprintf(msg, sizeof(msg),
                     "updates：apt_budget_secs=%ld 非正，已忽略该配置，"
                     "按默认三步预算执行（update %d + 下载 %d + "
                     "安装 %d 秒，Inst=%d 为 update 前估算%s）",
                     budget, upd_to, upg_to, install_to, sim_inst,
                     sim_stale ? "且模拟失败/截断，安装步取上限"
                               : "");
            ccs_fix_skip_reason_set(msg);
        }
        if (budget > 0) {
            upd_to = 900;
            upg_to = (int)(budget - upd_to - install_to);
            if (upg_to < 1200) upg_to = 1200;
            if (sim_stale && upg_to < 2700) upg_to = 2700;
            if (upg_to > 3600) upg_to = 3600;
            {
                /* deep34 B-P2-10：budget 为三步名义预算；
                 * 最坏上界另含 2 次执行期守卫模拟/hold
                 * （约 1200 秒）、autoclean 900 秒与保活
                 * systemctl 操作，明示不冒充整轮硬上限。 */
                int worst = upd_to + upg_to + install_to + 1200 + 900;
                char msg[512];
                snprintf(msg, sizeof(msg),
                         "updates：apt_budget_secs=%ld 为三步名义预算"
                         "（update %d + 下载 %d + 安装 %d = %d 秒）；"
                         "含守卫模拟/hold 与 autoclean 的最坏上界约 %d 秒"
                         "（另加保活 systemctl 操作），%s",
                         budget, upd_to, upg_to, install_to,
                         upd_to + upg_to + install_to, worst,
                         upd_to + upg_to + install_to > budget
                             ? "三步下限已超预算、按安全下限执行"
                             : "整轮 deadline 另行截断 apt 步");
                ccs_fix_skip_reason_set(msg);
            }
        }
        /* deep32 B-P2-1：流水线+重试+超时，只加网络步，
         * 不碰校验开关。 */
        const char *uav[] = {"apt-get", "update",
                             "-o", "APT::Update::Error-Mode=any",
                             "-o", "Acquire::http::Pipeline-Depth=5",
                             "-o", "Acquire::https::Pipeline-Depth=5",
                             "-o", "Acquire::Retries=3",
                             "-o", "Acquire::http::Timeout=30",
                             "-o", "Acquire::https::Timeout=30", NULL};
        /* deep30 A-P2-5：单个坏源使 update 非零时不再整项
         * ABORT——其余源已更新的 lists 仍可用，full-upgrade
         * 执行期守卫用现有 lists 重模拟（模拟失败/命中保护
         * 集仍硬拦），更新分不因一坏源全丢；update 失败本身
         * 在日志明示，复扫仍 FAIL 时先修源再重跑。 */
        ccs_queue_apt_step(t, uav, ONFAIL_CONTINUE, 1, upd_to);
        ccs_fix_skip_reason_set(
            "updates MANUAL：若 apt-get update 因个别坏源"
            "部分失败（partial，Error-Mode=any 下非零退出），"
            "本轮仍按现有 lists 尝试 full-upgrade（守卫重模拟），"
            "partial 不计 update 成功；"
            "复扫 updates 仍 FAIL 时先修 apt 源报错再重跑 fix");
        /* deep32 B-P1-1：下载/安装分片。download-only 超时
         * 被杀只留 partial 缓存、重跑续下，零 dpkg 风险；
         * 安装步本地解包独立预算，不再单步超时杀在 dpkg
         * 配置中途。两步都走 apt 守卫（DM/boot hold 在下载
         * 步前钉、安装步重模拟 hold 已存在不误 unhold）。 */
        const char *dav[] = {"apt-get", "full-upgrade", "-y",
                             "--download-only",
                             "-o", "Acquire::http::Pipeline-Depth=5",
                             "-o", "Acquire::https::Pipeline-Depth=5",
                             "-o", "Acquire::Retries=3",
                             "-o", "Acquire::http::Timeout=30",
                             "-o", "Acquire::https::Timeout=30", NULL};
        /* deep33 B-P2-5：下载步失败仍尝试安装步（安装步
         * apt 自行补下载，执行期守卫重模拟兜底），单源
         * 404 不再整项中止丢部分更新分。 */
        ccs_queue_apt_step(t, dav, ONFAIL_CONTINUE, 1, upg_to);
        const char *fav[] = {"apt-get", "full-upgrade", "-y",
                             "-o", "Dpkg::Options::=--force-confdef",
                             "-o", "Dpkg::Options::=--force-confold", NULL};
        ccs_queue_apt_step(t, fav, ONFAIL_ABORT, 1, install_to);
        /* deep26 B-P2-5：内核/systemd/dbus 升级面明示 */
        ccs_fix_skip_reason_set(
            "updates MANUAL：full-upgrade 的新版本化内核包与 linux-image-generic 元包会被 apt 守卫 apt-mark hold 钉住不装（deep52，其余安全更新照常执行），DM/boot 升级同样 hold；本工具绝不重启/不 daemon-reexec，人工确认后 apt-mark unhold 内核包再升级、择时重启生效；systemd/dbus/accountsservice 新版亦需人工择时重启");
        if (apt_cache_over()) {
            /* P2-6：autoclean 只删过期 .deb，保留当前版缓存
             * 供离线重装/回滚素材（旧 clean 全删） */
            const char *cav[] = {"apt-get", "autoclean", NULL};
            ccs_queue_apt_step(t, cav, ONFAIL_CONTINUE, 0, 900);
        }
    }
    /* deep19 A P0-2 + deep24 P0-1/P1-2：保活 finally——
     * update/full-upgrade 任一失败回滚后仍拉起 required 服务。
     * 铁律面：DM（lightdm/gdm3 等）只 audit 不排 enable
     * --now（中央拦截会拒绝入队，旧口径 q_step 吞返回值 +
     * mark_last_finally 误标 full-upgrade 为 finally 绕过
     * apt 守卫）；排队失败/计数未增长绝不 mark。未装服务
     * 只 MANUAL 明示不计保活失败（装包面由 required_services
     * 项负责）；static 单元 enable 必失败，改 start+validate。
     * validate：service 本体 active，或 socket 模型下
     * socket active 且本体未 masked——任一活即保活成功
     * （deep23 TR2 ssh.service 本体在跑、ssh.socket 未激活，
     * 旧口径只看 socket 文件存在就验 socket 假失败 crc=5）。 */
    /* deep27 A-P1-5：scenario 已注入未声明 required_services
     * 时保活只 MANUAL 明示、不排回调（旧口径回落 baked 清单
     * 直接 enable --now，违反覆盖不并集铁律）；无 scenario 时
     * 保留 CP 分组优化口径（与 fix_required_services 同门，
     * 且 required 名单本身已按 B-P1-2 收窄，此为双保险）。 */
    if (ccs_scenario_any_declared() &&
        !ccs_scenario_key_present_trusted("required_services")) {
        ccs_fix_skip_reason_set(
            "updates 保活 MANUAL：scenario 未声明 "
            "required_services，baked 预声明不驱动保活 "
            "enable/start；请对照 ReadMe 声明后重跑");
    } else {
        int nr = 0;
        char **req = ccs_required_services_list(&nr);
        for (int i = 0; i < nr; i++) {
            struct keepalive_ctx *kc = xmalloc(sizeof(*kc));
            kc->svc = xstrdup(req[i]);
            kc->dm = txn_dm_pkg_forbidden(req[i]);
            if (kc->dm) {
                char msg[320];
                snprintf(msg, sizeof(msg),
                         "updates 保活 MANUAL：required 服务 %s 为 "
                         "display manager，只 audit + 执行期只读 "
                         "validate，不自动 enable/start（绝不切 DM）",
                         req[i]);
                ccs_fix_skip_reason_set(msg);
            }
            char desc[192];
            if (kc->dm)
                snprintf(desc, sizeof(desc),
                         "keepalive dm validate-only exec-recheck");
            else
                snprintf(desc, sizeof(desc),
                         "enable --now %s exec-recheck", req[i]);
            int before = txn_action_count(t);
            if (txn_queue_callback(t, keepalive_cb, kc,
                                   keepalive_ctx_free, desc, 0) == 0 &&
                txn_action_count(t) == before + 1)
                txn_mark_last_finally(t, before + 1);
            else
                keepalive_ctx_free(kc);
        }
        cfg_free_list(req, nr);
    }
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
    int truncated;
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
/* deep21 P2-8：跨行块注释状态机。in_block 为调用方逐文件
 * 维护的状态（文件首行前置 0）：块注释中间行（不以 * 开头
 * 的示例危险键行）旧口径误判危险、拦截装包。状态跨行推进，
 * 块注释结束后同行真语句仍判定。 */
static int apt_conf_bool_bad(const char *raw_line, int *in_block)
{
    /* deep20 P2-5：apt.conf 注释语法含 // 与块注释（旧口径只认
     * #，示例行 `// Acquire::AllowInsecureRepositories "true";`
     * 被误判危险开关、拦截全部装包/升级）。先剥注释（引号内
     * 不剥），再做键判定。 */
    /* deep22 P2-10：行缓冲按原行长度动态分配——固定 2048
     * 截断会漏判 2048 字节后的危险键、或 in_block 残留吞掉
     * 后续真语句（planted 长行藏开关）。 */
    size_t line_cap = strlen(raw_line) + 1;
    char *line_buf = xmalloc(line_cap);
    {
        size_t o = 0;
        int in_q = 0;
        for (size_t i = 0; raw_line[i] && o + 1 < line_cap; i++) {
            char c = raw_line[i];
            if (in_block && *in_block) {
                if (c == '*' && raw_line[i + 1] == '/') {
                    *in_block = 0;
                    i++; /* 跳过 '/' */
                }
                continue;
            }
            if (c == '"' && (i == 0 || raw_line[i - 1] != '\\'))
                in_q = !in_q;
            if (!in_q && c == '/' && raw_line[i + 1] == '/') break;
            if (!in_q && c == '/' && raw_line[i + 1] == '*') {
                if (in_block) *in_block = 1;
                i++; /* 跳过星号，状态机续扫本行找块注释结束 */
                continue;
            }
            line_buf[o++] = c;
        }
        line_buf[o] = '\0';
    }
    const char *line = line_buf;
    static const struct { const char *key; int danger_when_true; } keys[] = {
        { "AllowUnauthenticated", 1 },
        { "AllowInsecureRepositories", 1 },
        { "AllowDowngradeToInsecureRepositories", 1 },
        { "Verify-Peer", 0 },
        { "Verify-Host", 0 },
        /* deep41 B-P2 */
        { "AllowWeakRepositories", 1 },
        { "Check-Valid-Until", 0 },
        { "AllowReleaseInfoChange", 1 },
        { NULL, 0 }
    };
    /* deep41 B-P2: per-statement scan -- a safe first
     * statement must not mask a dangerous later one on
     * the same line; subkey form Key::Suite value too */
    for (int i = 0; keys[i].key; i++) {
        size_t kl = strlen(keys[i].key);
        for (const char *p = line; *p; p++) {
            if (strncasecmp(p, keys[i].key, kl) != 0) continue;
            if (p > line && p[-1] != ' ' && p[-1] != '\t' && p[-1] != ':') continue;
            const char *q = p + kl;
            if (q[0] == ':' && q[1] == ':') {
                q += 2;
                while (isalnum((unsigned char)*q) ||
                       *q == '-' || *q == '_')
                    q++;
            }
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
            if (!ccs_parse_bool(val, &b)) { free(line_buf); return 1; }
            if (b == keys[i].danger_when_true) {
                free(line_buf);
                return 1;
            }
            /* safe match: keep scanning rest of line */
        }
    }
    free(line_buf);
    return 0;
}

/* deep19 A P1-7：apt.conf + apt.conf.d 是否仍含危险开关
 * （apt 守卫在装包/升级前调用，校验关闭状态下拦截）。 */
int ccs_apt_conf_danger_present(void)
{
    struct strvec cf = {0};
    if (file_exists("/etc/apt/apt.conf"))
        sv_push_dup(&cf, "/etc/apt/apt.conf");
    if (collect_dir_files("/etc/apt/apt.conf.d", NULL, &cf, 128))
        return 1; /* truncated: fail-closed, block install */
    int danger = 0;
    char sandbox_user[128] = "";
    int sandbox_seen = 0;
    for (size_t i = 0; i < cf.n && !danger; i++) {
        char *c = NULL;
        if (read_file(cf.v[i], &c) != 0 || !c) { free(c); continue; }
        int n = 0;
        char **lines = split_lines(c, &n);
        int in_block = 0; /* deep21 P2-8 逐文件块注释状态 */
        for (int j = 0; j < n; j++)
            if (apt_conf_bool_bad(lines[j], &in_block) &&
                line_is_data(lines[j]))
                danger = 1;
        /* deep44 B-P1-3: unknown DPkg/APT hook runs as
         * root during install - block like bool danger */
        if (apt_hook_unknown(cf.v[i], c)) danger = 1;
        /* deep47 B-P1-8: per-key/per-value parse (no
         * 256-byte windows, no substring masking).
         * Redirection family Dir::Etc/State/Cache/Bin
         * (bare or ::subkey) to a non-default location,
         * DPkg::Options force anywhere in its segment,
         * credentialed proxy value. Sandbox last-value
         * is judged after all files (below). */
        for (int j = 0; j < n && !danger; j++) {
            if (!line_is_data(lines[j])) continue;
            char *low = xstrdup(lines[j]);
            for (char *q = low; *q; q++)
                *q = (char)tolower((unsigned char)*q);
            char *q = low;
            while (*q == ' ' || *q == '\t') q++;
            char key[128];
            size_t kl = 0;
            while (q[kl] && (isalnum((unsigned char)q[kl]) ||
                             q[kl] == ':' || q[kl] == '-' ||
                             q[kl] == '_') &&
                   kl < sizeof(key) - 1) {
                key[kl] = q[kl];
                kl++;
            }
            key[kl] = '\0';
            const char *rest = q + kl;
            /* value: first quoted string or bare token */
            char val[512] = "";
            {
                const char *v = rest;
                while (*v == ' ' || *v == '\t' || *v == '=')
                    v++;
                if (*v == '"' || *v == '\'') {
                    char quote = *v++;
                    size_t vl = 0;
                    while (v[vl] && v[vl] != quote &&
                           vl < sizeof(val) - 1) {
                        val[vl] = v[vl];
                        vl++;
                    }
                    val[vl] = '\0';
                } else {
                    size_t vl = 0;
                    while (v[vl] && v[vl] != ';' &&
                           v[vl] != ' ' && v[vl] != '\t' &&
                           vl < sizeof(val) - 1) {
                        val[vl] = v[vl];
                        vl++;
                    }
                    val[vl] = '\0';
                }
            }
            int redir = strncmp(key, "dir::etc", 8) == 0 ||
                        strncmp(key, "dir::state", 10) == 0 ||
                        strncmp(key, "dir::cache", 10) == 0 ||
                        strncmp(key, "dir::bin", 8) == 0;
            if (redir && val[0]) {
                int def = strncmp(val, "/etc/apt", 8) == 0 ||
                    strncmp(val, "/var/lib/apt", 12) == 0 ||
                    strncmp(val, "/var/cache/apt", 14) == 0 ||
                    strncmp(val, "/usr/lib/apt", 12) == 0 ||
                    strncmp(val, "/usr/bin/", 9) == 0 ||
                    strncmp(val, "/bin/", 5) == 0 ||
                    (val[0] != '/' && !strstr(val, ".."));
                if (!def) danger = 1;
            }
            if (strcmp(key, "apt::sandbox::user") == 0 &&
                val[0]) {
                snprintf(sandbox_user, sizeof(sandbox_user),
                         "%s", val);
                sandbox_seen = 1;
            }
            if (strstr(key, "::proxy") ||
                strcmp(key, "proxy") == 0) {
                const char *sch = strstr(val, "://");
                if (sch) {
                    const char *at = strchr(sch + 3, '@');
                    const char *slash = strchr(sch + 3, '/');
                    if (at && (!slash || at < slash))
                        danger = 1;
                }
            }
            free(low);
        }
        /* DPkg::Options force: whole segment, any size */
        if (!danger) {
            char *low = xstrdup(c);
            for (char *q = low; *q; q++)
                *q = (char)tolower((unsigned char)*q);
            const char *p = low;
            while (!danger &&
                   (p = strstr(p, "dpkg::options")) != NULL) {
                const char *ls = p;
                while (ls > low && ls[-1] != '\n') ls--;
                while (*ls == ' ' || *ls == '\t') ls++;
                if (*ls != '#' &&
                    !(ls[0] == '/' && ls[1] == '/')) {
                    const char *seg_end = p + 13;
                    int depth = 0;
                    while (*seg_end) {
                        if (*seg_end == '{') depth++;
                        else if (*seg_end == '}') {
                            if (depth <= 1) break;
                            depth--;
                        } else if (*seg_end == ';' &&
                                   depth == 0)
                            break;
                        seg_end++;
                    }
                    char *seg = xstrndup(
                        p, (size_t)(seg_end - p));
                    if (strstr(seg, "force")) danger = 1;
                    free(seg);
                }
                p += 13;
            }
            free(low);
        }
        free_lines(lines, n);
        free(c);
    }
    sv_free(&cf);
    /* deep47 B-P1-8: sandbox last value across files;
     * only "_apt" is safe (root included) */
    if (!danger && sandbox_seen &&
        strcmp(sandbox_user, "_apt") != 0)
        danger = 1;
    /* deep45 B-P1-2: dpkg.cfg(.d) force/root redirection */
    if (!danger) {
        struct strvec df = {0};
        if (file_exists("/etc/dpkg/dpkg.cfg"))
            sv_push_dup(&df, "/etc/dpkg/dpkg.cfg");
        if (collect_dir_files("/etc/dpkg/dpkg.cfg.d",
                              NULL, &df, 64))
            danger = 1;
        for (size_t i = 0; i < df.n && !danger; i++) {
            char *c = NULL;
            if (read_file(df.v[i], &c) != 0 || !c) {
                free(c);
                continue;
            }
            int n = 0;
            char **lines = split_lines(c, &n);
            for (int j = 0; j < n; j++) {
                if (!line_is_data(lines[j])) continue;
                char *low = xstrdup(lines[j]);
                for (char *p = low; *p; p++)
                    *p = (char)tolower((unsigned char)*p);
                const char *t = low;
                while (*t == ' ' || *t == '\t') t++;
                static const char *const dk[] = {
                    "force-", "no-debsig", "instdir",
                    "root=", "root ", "admindir",
                    "path-exclude", "path-include", NULL
                };
                for (int k = 0; dk[k]; k++)
                    if (strncmp(t, dk[k], strlen(dk[k])) == 0)
                        danger = 1;
                free(low);
            }
            free_lines(lines, n);
            free(c);
        }
        sv_free(&df);
    }
    return danger;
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
                /* deep26 B-P2-2：将注释的坏段不计 has_security */
                if (apt_suites_has_security(suites) && !has_cdrom &&
                    !has_trusted && apt_token_list_has(types, "deb"))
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
    if (collect_dir_files("/etc/apt/sources.list.d", ".list", &d, 128)) st->truncated = 1;
    for (size_t i = 0; i < d.n; i++) {
        /* deep19 A P1-3：删死豁免（旧豁免 mint-audit-offline
         * 与实际 ccs-audit-offline 对不上）；离线源遗留文件
         * 不豁免，scan 报 trusted FAIL、fix 直接删除文件 */
        sv_push(&files, d.v[i]);
        d.v[i] = NULL;
    }
    sv_free(&d);
    struct strvec d2 = {0};
    if (collect_dir_files("/etc/apt/sources.list.d", ".sources", &d2, 128)) st->truncated = 1;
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
            if (apt_legacy_line_has_security(lines[j]) &&
                !apt_legacy_trusted_bad(lines[j]) &&
                !strstr(lines[j], "cdrom:"))
                st->has_security = 1;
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
    const char *aav[] = {"apt", "list", "--installed",
                         "-o", "DPkg::Lock::Timeout=120", NULL};
    /* P2-6：apt list 300 秒预算（旧 60 秒，慢机/占锁即失败） */
    {
        EngResult ar = eng_shell_argv_long(aav, NULL,
                                           txn_deadline_capped_timeout(300, 30));
        if (ar.rc == 0 && !ar.truncated && ar.out) {
            aout = ar.out; ar.out = NULL;
        }
        eng_result_free(&ar);
    }
    if (aout) {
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
        if (rogue.n > 50) {
            /* 实测反馈：lists 长期未刷新/缺源时全系统包被判 rogue
             * （1395 项假 WARN）。量级异常即判定不可靠，降级明示。 */
            findings_add(out, F_WARN,
                         "本地非仓库包判定不可靠：%d 项 local/now（apt lists 可能长期未刷新或软件源缺失，先 apt update 后复扫再判 rogue）",
                         (int)rogue.n);
        } else if (rogue.n) {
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
    if (collect_dir_files("/etc/apt/apt.conf.d", NULL, &cf, 128))
        findings_add(out, F_WARN, "apt.conf.d 枚举已截断，危险开关判定可能不完整");
    for (size_t i = 0; i < cf.n; i++) {
        char *c = NULL;
        if (read_file(cf.v[i], &c) != 0) continue;
        int n = 0;
        char **lines = split_lines(c, &n);
        int in_block = 0; /* deep21 P2-8 */
        for (int j = 0; j < n; j++) {
            int bad_line = apt_conf_bool_bad(lines[j], &in_block);
            if (!line_is_data(lines[j])) continue;
            if (bad_line)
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
            if (collect_dir_files("/etc/apt/trusted.gpg.d", NULL, &gf, 64))
                findings_add(out, F_WARN, "trusted.gpg.d 枚举已截断，信任密钥判定可能不完整");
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
    /* deep14 F CIS Debian 1.2.1.2：弱依赖（Install-Recommends/
     * Install-Suggests 应为 false）。只审计 WARN 不自动修：关
     * Recommends 会使 CP 必需软件/安全工具安装缺组件（正式轮
     * 实测面），与比赛目标冲突，人工权衡。 */
    {
        int rec_off = 0, sug_off = 0;
        struct strvec cf2 = {0};
        int cf2_trunc = collect_dir_files("/etc/apt/apt.conf.d", NULL, &cf2, 128);
        for (size_t i = 0; i < cf2.n; i++) {
            char *c = NULL;
            if (read_file(cf2.v[i], &c) != 0 || !c) continue;
            if (strstr(c, "Install-Recommends") &&
                (strstr(c, "\"false\"") || strstr(c, "\"0\"")))
                rec_off = 1;
            if (strstr(c, "Install-Suggests") &&
                (strstr(c, "\"false\"") || strstr(c, "\"0\"")))
                sug_off = 1;
            free(c);
        }
        sv_free(&cf2);
        if (cf2_trunc)
            findings_add(out, F_WARN, "apt.conf.d 枚举已截断，弱依赖判定可能不完整");
        else if (rec_off && sug_off)
            findings_add(out, F_PASS, "apt 弱依赖已关闭（Install-Recommends/Suggests=false）");
        else
            findings_add(out, F_WARN,
                         "apt 弱依赖未全关（CIS 1.2.1.2 目标 Install-Recommends/Suggests=false；"
                         "关 Recommends 影响必需软件安装，只审计不自动修）");
    }
    if (st.truncated)
        findings_add(out, F_WARN, "sources.list.d 枚举已截断，软件源判定可能不完整");
    else if (!st.bad_trusted.n && !st.bad_cdrom.n && !st.bad_debsrc.n && !st.bad_auth.n &&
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
    if (st.truncated)
        ccs_fix_skip_reason_set("apt_sources：sources.list.d 枚举已截断，部分源文件可能未处理");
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
    /* deep19 A P1-3：离线源遗留文件直接删除（trusted file:
     * 源长期留存=提权面；注释不够，文件本身是工具遗留）。
     * 上方 ranges 整写可能已排队同文件——删除步排在其后，
     * 最终文件不存在，undo 快照可还原。 */
    {
        static const char *const legacy[] = {
            "/etc/apt/sources.list.d/ccs-audit-offline.list",
            "/etc/apt/sources.list.d/mint-audit-offline.list", NULL};
        for (int i = 0; legacy[i]; i++)
            if (file_exists(legacy[i])) {
                char *rp = rp_alloc(legacy[i]);
                q_step3(t, "rm", "-f", rp, ONFAIL_CONTINUE, 0);
                free(rp);
                queued = 1;
            }
    }
    /* deep19 A P1-7：apt.conf.d 危险开关整文件注释（旧 fix
     * 不碰，scan FAIL 永不收敛、updates 在校验关闭下升级）。
     * 逐文件单次整写，防同文件多动作覆盖。 */
    {
        struct strvec cf = {0};
        if (file_exists("/etc/apt/apt.conf"))
            sv_push_dup(&cf, "/etc/apt/apt.conf");
        if (collect_dir_files("/etc/apt/apt.conf.d", NULL, &cf, 128)) {
            ccs_fix_skip_reason_set(
                "apt_sources fix: apt.conf.d 枚举截断，部分危险开关文件未处理（partial/MANUAL）");
            queued = 1;
        }
        for (size_t i = 0; i < cf.n; i++) {
            char *c = NULL;
            if (read_file(cf.v[i], &c) != 0 || !c) { free(c); continue; }
            int n = 0, changed = 0;
            char **lines = split_lines(c, &n);
            struct sbuf sb; sb_init(&sb);
            int in_block = 0; /* deep21 P2-8 */
            for (int j = 0; j < n; j++) {
                if (apt_conf_bool_bad(lines[j], &in_block) &&
                    line_is_data(lines[j])) {
                    sb_addf(&sb, "#%s\n", lines[j]);
                    changed = 1;
                } else {
                    sb_addf(&sb, "%s\n", lines[j]);
                }
            }
            free_lines(lines, n);
            free(c);
            if (changed && sb.buf) {
                char *rp = rp_alloc(cf.v[i]);
                txn_queue_fs_write_nofollow(t, rp, sb.buf);
                free(rp);
                queued = 1;
            }
            sb_free(&sb);
        }
        sv_free(&cf);
    }
    /* P1-7 同类降级 MANUAL：has_security 缺失（通用项不知
     * 发行版/代号，盲补 security 源可能写错源；Debian/Mint
     * 专用项负责补官方源）、trusted.gpg.d 非包密钥（删密钥
     * 可能断 vendor 源签名）。明示 skip_reason 计 partial，
     * 不静默不收敛。 */
    if (cfg_get_bool("linux.updates", "apt_require_security", 1) &&
        !st.has_security) {
        ccs_fix_skip_reason_set(
            "apt_sources：无 security 安全更新源（MANUAL：通用项"
            "不盲补，Debian/Mint 专用源项或人工补官方 security 源）");
        queued = 1;
    }
    {
        struct strvec gf = {0};
        int gf_trunc = collect_dir_files("/etc/apt/trusted.gpg.d",
                                         NULL, &gf, 64);
        int nonpkg = gf_trunc; /* truncated: MANUAL partial */
        if (gf_trunc) queued = 1;
        for (size_t i = 0; i < gf.n; i++) {
            const char *av[] = {"dpkg", "-S", gf.v[i], NULL};
            char *o = NULL;
            int rc = run_cap(av, &o);
            free(o);
            if (rc != 0) nonpkg = 1;
        }
        sv_free(&gf);
        if (nonpkg) {
            ccs_fix_skip_reason_set(
                "apt_sources：trusted.gpg.d 含非包信任密钥"
                "（MANUAL：删密钥可能断 vendor 源，人工核对来源后处理）");
            queued = 1;
        }
    }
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
                    if (*outb && strcasecmp(outb, dout) != 0) {
                        /* deep14 C CP 口径：出站默认 allow（更新/取证
                         * 需出站）；未显式配置时出站 deny 只 WARN
                         * （可能阻断更新），显式基线不符才 FAIL。 */
                        int explicit_out =
                            cfg_get("linux.firewall", "default_outgoing") != NULL;
                        findings_add(out, explicit_out ? F_FAIL : F_WARN,
                                     "ufw 默认出站策略为 %s（基线 %s%s）",
                                     outb, dout,
                                     explicit_out ? "" : "，出站受限可能阻断更新");
                    }
                    const char *drout = cfg_get("linux.firewall", "default_routed");
                    if (!drout || !*drout) drout = "disabled";
                    /* deep31 A-P2-6：routed 基线统一——deny 与
                     * disabled 均 PASS（与 firewall_rules 同
                     * 口径，旧口径两项互相打架永不收敛）。 */
                    int rout_ok = *rout &&
                        (((strcasecmp(rout, "deny") == 0 ||
                           strcasecmp(rout, "disabled") == 0) &&
                          (strcasecmp(drout, "deny") == 0 ||
                           strcasecmp(drout, "disabled") == 0)) ||
                         strcasecmp(rout, drout) == 0);
                    if (*rout && !rout_ok)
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
    int queued = 0;
    if (!pkg_installed("ufw") && !file_exists("/usr/sbin/ufw") &&
        !file_exists("/usr/bin/ufw")) {
        const char *pkgs[] = {"ufw"};
        const char *ldd = cfg_get("core", "local_deb_dir");
        ccs_queue_pkg_install_guarded(t, pkgs, 1,
                                      (ldd && *ldd) ? ldd : NULL, 0, 0);
        queued = 1;
    }
    /* deep31 A-P2-6：幂等——解析 status verbose，合规时不排
     * 动作（旧口径无条件 allow/default/logging/enable/reload，
     * 与 firewall_rules 重复执行且每轮都改系统）。allow 关键
     * 端口仍在 default/enable 之前（deep19 A P1-11 顺序）。 */
    char *status = NULL;
    const char *sav[] = {"ufw", "status", "verbose", NULL};
    (void)run_cap(sav, &status);
    int active = 0, logging_on = 0;
    char inb[32] = "", outb[32] = "", rout[32] = "";
    if (status) {
        if (strstr(status, "Status: active")) active = 1;
        if (strstr(status, "Logging: on")) logging_on = 1;
        const char *dp = strstr(status, "Default:");
        if (dp) {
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
        }
    }
    const char *din = cfg_get("linux.firewall", "default_incoming");
    if (!din || !*din) din = "deny";
    const char *dout = cfg_get("linux.firewall", "default_outgoing");
    /* 关键端口 allow（只排缺失/被 deny 压住者） */
    {
        struct strvec all = {0};
        fw_critical_ports_v1(&all);
        for (size_t i = 0; i < all.n; i++) {
            char rule[96];
            snprintf(rule, sizeof(rule), "allow %s", all.v[i]);
            int denied_first = status &&
                ccs_ufw_deny_before_allow(status, rule);
            int present = status &&
                ccs_ufw_rule_present(status, rule, NULL);
            if (present && !denied_first) continue;
            if (denied_first) {
                const char *av[] = {"ufw", "insert", "1", "allow",
                                    all.v[i], NULL};
                q_step(t, av, ONFAIL_ABORT, 1);
            } else {
                q_step3(t, "ufw", "allow", all.v[i], ONFAIL_ABORT, 1);
            }
            queued = 1;
        }
        sv_free(&all);
    }
    if (!*inb || strcasecmp(inb, din) != 0) {
        q_step4(t, "ufw", "default", din, "incoming", ONFAIL_ABORT, 1);
        queued = 1;
    }
    /* deep15 P1-5: 出站默认不盲改；仅显式配置且不符才写。 */
    if (dout && *dout && (!*outb || strcasecmp(outb, dout) != 0)) {
        q_step4(t, "ufw", "default", dout, "outgoing", ONFAIL_ABORT, 1);
        queued = 1;
    }
    /* deep31 A-P2-6：routed 只在 allow 时改 deny（disabled/
     * deny 均合规不改，与 scan/firewall_rules 统一）。 */
    if (strcasecmp(rout, "allow") == 0) {
        txn_queue_fs_set(t, RP("/etc/default/ufw"), "DEFAULT_FORWARD_POLICY",
                         "DEFAULT_FORWARD_POLICY=\"DROP\"");
        queued = 1;
    }
    if (queued) ccs_vsftpd_pin_pasv(t);
    if (eng_exists(RP("/etc/default/ufw"))) {
        char *defc = NULL, *v6 = NULL;
        int v6_yes = 0;
        if (read_file("/etc/default/ufw", &defc) == 0 && defc) {
            v6 = kv_find2(defc, "IPV6", 0);
            v6_yes = v6 && strcmp(v6, "yes") == 0;
        }
        free(v6);
        free(defc);
        if (!v6_yes) {
            txn_queue_fs_set(t, RP("/etc/default/ufw"), "IPV6", "IPV6=yes");
            queued = 1;
        }
    }
    if (!logging_on) {
        q_step3(t, "ufw", "logging", "on", ONFAIL_CONTINUE, 0);
        queued = 1;
    }
    if (!active) {
        q_step3(t, "ufw", "--force", "enable", ONFAIL_ABORT, 1);
        queued = 1;
    } else if (queued) {
        q_step2(t, "ufw", "reload", ONFAIL_CONTINUE, 0);
    }
    free(status);
    return queued ? 0 : 2;
}

/* ================= v1-42. hosts 劫持与期望条目 =================
 * deep14 C：场景内域名（wiki.arcfoundry.local 类）不误报——私网/
 * 回环 IP + .local/.internal/.lan/.home/.corp/.intranet 后缀或
 * wiki/intranet/portal 标签判场景内条目（PASS 明示）；scenario
 * allowed_hosts / EV hosts.allowed_hosts 声明名直接放行；公网 IP
 * 冒充内网后缀仍 WARN；watch 劫持域名仍 FAIL。fix 永不删非常规
 * 条目（只补期望行、注释 watch 行）。 */
static int hosts_ip_private(const char *ip)
{
    unsigned a, b;
    if (sscanf(ip, "%u.%u.", &a, &b) == 2) {
        if (a == 10 || a == 127) return 1;
        if (a == 172 && b >= 16 && b <= 31) return 1;
        if (a == 192 && b == 168) return 1;
        if (a == 169 && b == 254) return 1;
        return 0;
    }
    return strcmp(ip, "::1") == 0 || strncasecmp(ip, "fe80:", 5) == 0 ||
           strncasecmp(ip, "fc", 2) == 0 || strncasecmp(ip, "fd", 2) == 0;
}
static int hosts_name_internal(const char *tok)
{
    static const char *const suffixes[] = {
        ".local", ".internal", ".lan", ".home", ".corp", ".intranet",
        ".localdomain", NULL
    };
    size_t tl = strlen(tok);
    for (int i = 0; suffixes[i]; i++) {
        size_t sl = strlen(suffixes[i]);
        if (tl > sl && strcasecmp(tok + tl - sl, suffixes[i]) == 0) return 1;
    }
    static const char *const labels[] = {"wiki.", "intranet.", "portal.", NULL};
    for (int i = 0; labels[i]; i++)
        if (strncasecmp(tok, labels[i], strlen(labels[i])) == 0) return 1;
    return 0;
}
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
    int nscen = 0;
    /* deep27 A-P2-1/B-P1-3：来源可信才认；空声明=显式空基线、
     * 已注入未声明均不回落 EV 豁免 */
    char **scen_hosts = ccs_scenario_key_present_trusted("allowed_hosts")
        ? cfg_get_list("scenario", "allowed_hosts", &nscen) : NULL;
    const char *ev_raw = (ccs_scenario_key_present_trusted("allowed_hosts") ||
                          ccs_scenario_any_declared())
                             ? NULL
                             : profile_expected_value("hosts", "allowed_hosts");
    struct strvec ev_hosts = {0};
    if (ev_raw && *ev_raw) {
        char *copy = xstrdup(ev_raw);
        for (char *tk = strtok(copy, " ,"); tk; tk = strtok(NULL, " ,"))
            sv_push_dup(&ev_hosts, tk);
        free(copy);
    }
    struct strvec uncon = {0}, internal = {0};
    for (int j = 0; j < n; j++) {
        if (!line_is_data(lines[j])) continue;
        char *ip_dyn = line_token_dyn(lines[j], 0);
        const char *ip = ip_dyn ? ip_dyn : "";
        int k = 1;
        char *tok;
        while ((tok = line_token_dyn(lines[j], k)) != NULL) {
            k++;
            if (tok[0] == '#') { free(tok); break; }
            if (watch && list_has(watch, nwatch, tok)) {
                if (!list_has(watch_lines->v, (int)watch_lines->n, lines[j]))
                    sv_push_dup(watch_lines, lines[j]);
                free(tok);
                continue;
            }
            char host_local[300];
            snprintf(host_local, sizeof(host_local), "%s.local", hostname);
            int allowed = strcmp(tok, "localhost") == 0 ||
                          strcmp(tok, "localhost.localdomain") == 0 ||
                          strcmp(tok, "broadcasthost") == 0 ||
                          strncmp(tok, "ip6-", 4) == 0 ||
                          (hostname[0] && strcmp(tok, hostname) == 0) ||
                          (hostname[0] && strcasecmp(tok, host_local) == 0) ||
                          (extra_names && list_has(extra_names, nextra, tok)) ||
                          (scen_hosts && list_has(scen_hosts, nscen, tok)) ||
                          list_has(ev_hosts.v, (int)ev_hosts.n, tok);
            if (allowed) { free(tok); continue; }
            if (hosts_name_internal(tok) && hosts_ip_private(ip)) {
                if (!list_has(internal.v, (int)internal.n, lines[j]))
                    sv_push_dup(&internal, lines[j]);
                free(tok);
                continue;
            }
            if (!list_has(uncon.v, (int)uncon.n, lines[j]))
                sv_push_dup(&uncon, lines[j]);
            free(tok);
        }
        free(ip_dyn);
    }
    cfg_free_list(scen_hosts, nscen);
    sv_free(&ev_hosts);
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
            findings_add(out, F_WARN, "/etc/hosts 含非常规条目（请人工核对，非 FAIL）：%s", j);
            free(j);
        }
        if (internal.n) {
            char *j = cap_join(internal.v, (int)internal.n, 5);
            findings_add(out, F_PASS,
                         "/etc/hosts 场景内域名条目 %d 条（私网 wiki/.local 类，不判异常）：%s",
                         (int)internal.n, j);
            free(j);
        }
    }
    sv_free(&uncon);
    sv_free(&internal);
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
    if (ccs_destructive_gate_class("network") && watch_lines.n) {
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
    if (ccs_destructive_gate_class("network") && allow_bad) {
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
    /* deep14 F CIS Debian 5.1.6/5.1.8/5.1.12/5.1.15：DisableForwarding
     * 与强算法清单（Debian 12/Mint 21 的 OpenSSH 均支持；fix 有
     * sshd -t 校验兜底，cp scope 下只 WARN 不写）。PQ kex
     * （5.1.23 mlkem768）旧版 OpenSSH 不支持，对照表标不适用。 */
    {"DisableForwarding", "yes"},
    {"Ciphers", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com"},
    {"KexAlgorithms", "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256"},
    {"MACs", "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"},
    {NULL, NULL}
};
#define SSHD_NPARAMS 35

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
/* deep26 A-P1-2：AuthorizedKeysFile 路径白名单精确比对
 * （/opt/authorized_keys_evil 不再子串放行）。 */
int ccs_sshd_akf_bad(const char *val)
{
    static const char *const ok[] = {
        ".ssh/authorized_keys", ".ssh/authorized_keys2",
        "%h/.ssh/authorized_keys", "%h/.ssh/authorized_keys2",
        "/etc/ssh/authorized_keys/%u", NULL
    };
    char *copy = xstrdup(val);
    int bad = 1;
    for (char *save = NULL, *tok = strtok_r(copy, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        int tok_ok = 0;
        for (int i = 0; ok[i]; i++)
            if (strcmp(tok, ok[i]) == 0) tok_ok = 1;
        if (tok_ok) bad = 0;
        else bad = 1;
        if (bad) break;
    }
    free(copy);
    return bad;
}
static int sshd_akf_bad(const char *val) { return ccs_sshd_akf_bad(val); }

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
            /* dl: Match-block baseline relaxation */
            if (in_match) {
                for (int k = 0; SSHD_PARAMS[k].name; k++) {
                    if (strcasecmp(key, SSHD_PARAMS[k].name) != 0)
                        continue;
                    char *w = sshd_want(&SSHD_PARAMS[k]);
                    if (*w && strcasecmp(val, w) != 0)
                        findings_add(out, scoped ? F_WARN : F_FAIL,
                                     "%s Match 条件块放宽 %s=%s（基线 %s）",
                                     ents[i].src, key, val, w);
                    free(w);
                }
            }
            if (strcasecmp(key, "AuthorizedKeysCommand") == 0 &&
                strcasecmp(val, "none") != 0)
                findings_add(out, F_FAIL,
                             "%s 设置了 AuthorizedKeysCommand（可绕过 authorized_keys 任意发钥%s）",
                             ents[i].src,
                             scoped ? "；cp scope 下仍判 FAIL 并修复" : "");
            if (strcasecmp(key, "TrustedUserCAKeys") == 0 ||
                strcasecmp(key, "AuthorizedPrincipalsFile") == 0 ||
                strcasecmp(key, "AuthorizedPrincipalsCommand") == 0)
                findings_add(out, F_FAIL,
                             "%s 设置了 %s（证书/主体后门面：任意证书登录任意用户，fix 注释该行）",
                             ents[i].src, key);
            if (strcasecmp(key, "AuthorizedKeysFile") == 0 &&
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
        (void)in_match; /* AKF Match 块同判后仅留状态 */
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
                if (ccs_destructive_gate_class("network") && val[0]) {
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
            } else if (strcasecmp(key, "TrustedUserCAKeys") == 0 ||
                       strcasecmp(key, "AuthorizedPrincipalsFile") == 0 ||
                       strcasecmp(key, "AuthorizedPrincipalsCommand") == 0) {
                struct sshd_edit *e = sshd_edit_for(&edits, &n_edits,
                                                    &cap_edits, ents[i].src);
                sshd_edit_comment_line(e, ents[i].src_line);
            } else if (!scoped &&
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
    /* deep19 A P1-1：已装但 inactive 的工具只 enable --now，
     * 不重装（install 顺带升级+maintainer script 重启）；
     * 守卫装包内部亦过滤已装包，双保险 */
    const char **pkgs = xmalloc((missing.n + 1) * sizeof(char *));
    for (size_t i = 0; i < missing.n; i++) pkgs[i] = missing.v[i];
    pkgs[missing.n] = NULL;
    const char *ldd = cfg_get("core", "local_deb_dir");
    ccs_queue_pkg_install_guarded(t, pkgs, (int)missing.n,
                                  (ldd && *ldd) ? ldd : NULL, 1, 0);
    free(pkgs);
    for (size_t i = 0; i < missing.n; i++)
        ccs_queue_svc_ensure_enabled(t, missing.v[i], 1);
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
    "-w /var/log/btmp -p wa -k logins\n"
    /* deep14 F CIS 6.2.3.x syscall 组（b64；b32 在 64 位机无
     * 32 位审计面不写，augenrules 容错加载）：时间/主机名/
     * DAC 修改/挂载/删除/模块/权限滥用。-e 2 不可变不写
     * （需重启才能改规则，与 CP 轮次内迭代冲突，对照表标
     * 不适用）。特权命令（6.2.3.10）须逐机枚举 setuid 清单，
     * 只审计不在此静态生成。 */
    "-a always,exit -F arch=b64 -S execve -C auid!=uid -F auid>=1000 -F auid!=unset -k actions\n"
    "-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change\n"
    "-a always,exit -F arch=b64 -S clock_settime -k time-change\n"
    "-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale\n"
    "-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod\n"
    "-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod\n"
    "-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod\n"
    "-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts\n"
    "-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete\n"
    "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules\n"
    "-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access\n"
    "-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access\n";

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
    if (file_exists("/etc/audit/rules.d/50-ccs-audit.rules") || file_exists("/etc/audit/rules.d/50-mint-audit.rules")) {
        findings_add(out, F_PASS, "已部署审计规则集 50-ccs-audit.rules");
        /* deep14 F：CIS 6.2.3 关键组标记核查（旧版规则集缺组时
         * WARN 提示重跑 fix 升级，不 FAIL 避免与 auditd_config
         * 重复计数） */
        char *c = NULL;
        if ((read_file("/etc/audit/rules.d/50-ccs-audit.rules", &c) == 0 || read_file("/etc/audit/rules.d/50-mint-audit.rules", &c) == 0) && c) {
            static const char *const keys[] = {
                "-k identity", "-k sudoers", "-k time-change",
                "-k system-locale", "-k perm_mod", "-k mounts",
                "-k delete", "-k modules", "-k access", "-k logins",
                NULL
            };
            int missing = 0;
            for (int i = 0; keys[i]; i++)
                if (!strstr(c, keys[i])) missing++;
            if (missing)
                findings_add(out, F_WARN,
                             "审计规则集缺 %d 个 CIS 6.2.3 关键组标记（旧版规则集，fix 将升级）",
                             missing);
            else
                findings_add(out, F_PASS, "审计规则集含 CIS 6.2.3 关键组标记");
            free(c);
        }
    } else
        findings_add(out, F_WARN, "未部署审计规则集（/etc/audit/rules.d/50-ccs-audit.rules 不存在）");
    /* cz：后序 rules 文件 -e 0 使审计禁用，规则集在场也 FAIL
     * （与 auditd_config 同口径，字典序后值胜） */
    {
        char **names = NULL; size_t nn = 0;
        char *rd = rp_alloc("/etc/audit/rules.d");
        int e_val = -1;
        if (eng_listdir(rd, &names, &nn) == 0) {
            for (size_t a = 0; a < nn; a++)
                for (size_t b = a + 1; b < nn; b++)
                    if (strcmp(names[a], names[b]) > 0) {
                        char *tmp = names[a]; names[a] = names[b]; names[b] = tmp;
                    }
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".rules")) continue;
                char *orig = str_fmt("/etc/audit/rules.d/%s", names[i]);
                char *rc2 = NULL;
                if (read_file(orig, &rc2) == 0 && rc2) {
                    int rn = 0;
                    char **rl = split_lines(rc2, &rn);
                    for (int j = 0; j < rn; j++) {
                        if (!line_is_data(rl[j])) continue;
                        const char *q = rl[j];
                        while (*q == ' ' || *q == '\t') q++;
                        if (strncmp(q, "-e", 2) == 0 &&
                            (q[2] == ' ' || q[2] == '\t'))
                            e_val = atoi(q + 2);
                    }
                    free_lines(rl, rn);
                    free(rc2);
                }
                free(orig);
            }
            eng_listdir_free(names, nn);
        }
        free(rd);
        if (e_val == 0)
            findings_add(out, F_FAIL, "audit 规则含生效 -e 0（审计被禁用）");
    }
    return 0;
}

static int fix_auditd_rules(struct txn *t)
{
    if (!cfg_get_bool("linux.security", "enable_audit_rules", 1)) return 2;
    q_mkdir_p(t, RP("/etc/audit/rules.d"));
    /* deep14 F：条件 watch——路径存在才写（-w 不存在路径会使
     * augenrules 整集加载失败）。覆盖 CIS 6.2.3 的 sudo 日志/
     * issue/hosts/网络配置/opasswd/nsswitch/pam.conf/MAC 策略。 */
    struct sbuf sb;
    sb_init(&sb);
    sb_add(&sb, AUDITD_RULES_CONTENT);
    static const struct { const char *path, *key; } watches[] = {
        {"/var/log/sudo.log", "sudo_log"},
        {"/etc/issue", "system-locale"},
        {"/etc/issue.net", "system-locale"},
        {"/etc/hostname", "system-locale"},
        {"/etc/networks", "system-locale"},
        {"/etc/netplan", "system-locale"},
        {"/etc/security/opasswd", "identity"},
        {"/etc/nsswitch.conf", "identity"},
        {"/etc/pam.conf", "auth_config"},
        {"/etc/apparmor", "MAC-policy"},
        {"/etc/apparmor.d", "MAC-policy"},
        {"/etc/localtime", "time-change"},
        {NULL, NULL}
    };
    for (int i = 0; watches[i].path; i++)
        if (file_exists(watches[i].path) || dir_exists(watches[i].path))
            sb_addf(&sb, "-w %s -p wa -k %s\n", watches[i].path, watches[i].key);
    {
        /* deep15: 独立 drop-in，不覆盖本地规则文件；已有本地
         * 追加行（非 ccs 标记）时保留并在其后补 ccs 集。 */
        char *old = NULL;
        const char *body = sb.buf ? sb.buf : AUDITD_RULES_CONTENT;
        if (read_file("/etc/audit/rules.d/50-ccs-audit.rules", &old) == 0 &&
            old && !strstr(old, "ccs-audit 写入")) {
            char *merged = str_fmt("%s\n%s", old, body);
            txn_queue_fs_write(t, RP("/etc/audit/rules.d/50-ccs-audit.rules"),
                               merged);
            free(merged);
        } else {
            txn_queue_fs_write(t, RP("/etc/audit/rules.d/50-ccs-audit.rules"),
                               body);
        }
        free(old);
    }
    sb_free(&sb);
    /* cz：注释 rules.d 全部 -e 0 行（后序文件禁用审计） */
    {
        char **names = NULL; size_t nn = 0;
        char *rd = rp_alloc("/etc/audit/rules.d");
        if (eng_listdir(rd, &names, &nn) == 0) {
            for (size_t i = 0; i < nn; i++) {
                if (!ends_with(names[i], ".rules")) continue;
                char *orig = str_fmt("/etc/audit/rules.d/%s", names[i]);
                txn_queue_fs_comment(t, RP(orig),
                                     "^[[:space:]]*-e[[:space:]]+0([[:space:]]|$)");
                free(orig);
            }
            eng_listdir_free(names, nn);
        }
        free(rd);
    }
    if (!in_sandbox()) q_step2(t, "augenrules", "--load", ONFAIL_ABORT, 1);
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
    /* dm: real priority jail.conf, jail.d conf files,
     * jail.local, jail.d local files; lex order in dirs */
    struct strvec jf = {0};
    if (file_exists("/etc/fail2ban/jail.conf")) sv_push_dup(&jf, "/etc/fail2ban/jail.conf");
    struct strvec jd = {0};
    if (collect_dir_files("/etc/fail2ban/jail.d", NULL, &jd, 64))
        findings_add(out, F_WARN, "fail2ban jail.d 枚举已截断，jail 配置判定可能不完整");
    for (size_t i = 0; i < jd.n; i++)
        for (size_t j = i + 1; j < jd.n; j++)
            if (strcmp(jd.v[i], jd.v[j]) > 0) {
                char *tmp = jd.v[i]; jd.v[i] = jd.v[j]; jd.v[j] = tmp;
            }
    for (size_t i = 0; i < jd.n; i++)
        if (ends_with(jd.v[i], ".conf")) sv_push_dup(&jf, jd.v[i]);
    if (file_exists("/etc/fail2ban/jail.local")) sv_push_dup(&jf, "/etc/fail2ban/jail.local");
    for (size_t i = 0; i < jd.n; i++)
        if (ends_with(jd.v[i], ".local")) sv_push_dup(&jf, jd.v[i]);
    sv_free(&jd);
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
            ccs_queue_pkg_install_guarded(t, pkgs, 1, (ldd && *ldd) ? ldd : NULL, 1, 0);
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
    /* deep19 A P2-6：jail port 读 sshd 实际端口（旧不写
     * port，sshd 非 22 时封禁错端口）；无 Port 行用 ssh
     * 服务名（fail2ban 按 /etc/services 解析） */
    {
        struct strvec ports = {0};
        {
            struct sshd_entry *ents = NULL;
            int n = sshd_entries_load(&ents);
            for (int i = 0; i < n; i++) {
                if (!line_is_data(ents[i].line)) continue;
                char key[64], val[64];
                if (sscanf(ents[i].line, "%63s %63s", key, val) == 2 &&
                    strcasecmp(key, "Port") == 0) {
                    long pv = strtol(val, NULL, 10);
                    if (pv > 0 && pv < 65536) {
                        char pb[16];
                        snprintf(pb, sizeof(pb), "%ld", pv);
                        int dup = 0;
                        for (size_t k = 0; k < ports.n; k++)
                            if (strcmp(ports.v[k], pb) == 0) dup = 1;
                        if (!dup) sv_push_dup(&ports, pb);
                    }
                }
            }
            sshd_entries_free(ents, n);
        }
        sb_add(&sb, "port = ");
        if (ports.n) {
            for (size_t i = 0; i < ports.n; i++) {
                if (i) sb_add(&sb, ",");
                sb_add(&sb, ports.v[i]);
            }
        } else {
            sb_add(&sb, "ssh");
        }
        sb_add(&sb, "\n");
        sv_free(&ports);
    }
    q_mkdir_p(t, RP("/etc/fail2ban/jail.d"));
    txn_queue_fs_write(t, RP("/etc/fail2ban/jail.d/zzz-ccs-audit.local"),
                       sb.buf ? sb.buf : "");
    sb_free(&sb);
    cfg_free_list(ig, nig);
    queued = 1;
    /* P2-6：装包容错失败时 fail2ban-client 不存在，validate
     * ABORT 会回滚 jail 文件；二进制存在才 validate。
     * 本轮刚排队装包时二进制排队期不存在——用 sh 守卫步：
     * 存在才 -t，不存在明示跳过不回滚。沙箱下不排：-t 验宿主
     * jail 配置而非假根文件，宿主因素失败会回滚假根修复。 */
    if (!in_sandbox()) {
        const char *av[] = {
            "sh", "-c",
            "if command -v fail2ban-client >/dev/null 2>&1; then "
            "exec fail2ban-client -t; else "
            "echo 'fail2ban-client 不存在（装包未成功），跳过 jail "
            "validate' >&2; exit 0; fi",
            NULL};
        struct txn_step vst;
        memset(&vst, 0, sizeof(vst));
        vst.argv = av;
        vst.onfail = ONFAIL_ABORT;
        txn_queue_validate_steps(t, &vst, 1);
    }
    ccs_queue_svc_ensure_enabled(t, "fail2ban", 1);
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
    "ra", "rmvb", "ts", "m2ts", "vob", "mp2", "m4p", "f4v", "asf", "divx",
    "3gpp", "mts", "ogx", "spx", NULL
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
/* deep14 C：比赛背景图/系统目录/场景豁免永不进媒体处置集合（任一
 * 画像、quarantine 与 delete 同口径）。背景图 CP19_ImageBackground*.png
 * 类（文件名含 imagebackground，或 cp 前缀+background）；系统目录
 * /usr/share/backgrounds|wallpapers、/usr/lib、/usr/share（/usr/local
 * 除外，属用户自装）、/etc、/bin、/sbin、/lib*；场景豁免 =
 * [scenario] allowed_paths/media_exempt_paths 与 cfg
 * linux.files.media_exempt_paths 的路径前缀。 */
static int media_path_never_touch(const char *orig)
{
    const char *base = strrchr(orig, '/');
    base = base ? base + 1 : orig;
    char low[256];
    snprintf(low, sizeof(low), "%s", base);
    str_lower(low);
    if (strstr(low, "imagebackground")) return 1;
    if (strncmp(low, "cp19_", 5) == 0 && strstr(low, "background")) return 1;
    static const char *const sysdirs[] = {
        "/usr/share/backgrounds", "/usr/share/wallpapers", "/usr/lib",
        "/usr/share", "/etc", "/bin", "/sbin", "/lib", "/lib64",
        "/usr/libexec", NULL
    };
    for (int i = 0; sysdirs[i]; i++) {
        size_t L = strlen(sysdirs[i]);
        if (strncmp(orig, sysdirs[i], L) == 0 &&
            (orig[L] == '/' || orig[L] == '\0'))
            return 1;
    }
    static const struct { const char *sec, *key; } exempt_src[] = {
        {"scenario", "allowed_paths"}, {"scenario", "media_exempt_paths"},
        {"linux.files", "media_exempt_paths"}, {NULL, NULL}
    };
    for (int s = 0; exempt_src[s].sec; s++) {
        int n = 0;
        char **list = cfg_get_list(exempt_src[s].sec, exempt_src[s].key, &n);
        int hit = 0;
        for (int i = 0; i < n && !hit; i++) {
            size_t L = strlen(list[i]);
            if (L && strncmp(orig, list[i], L) == 0 &&
                (orig[L] == '/' || orig[L] == '\0'))
                hit = 1;
        }
        cfg_free_list(list, n);
        if (hit) return 1;
    }
    return 0;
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
        if (wh.truncated || wh.depth_limited) truncated = 1;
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
            if (!is_media && !is_img) continue;
            if (media_path_never_touch(wh.v[j].orig)) continue;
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
            /* deep14 C 速度：dpkg -S 一次批量查全部路径（旧实现每文件
             * 一个子进程，300 上限即 300 次 fork）。输出行
             * "pkg[, pkg]: /path"；路径含换行/冒号时回退逐个查，
             * 口径不变（包文件不计、链接不查保留上报）。 */
            struct strvec kept = {0};
            int weird = 0;
            for (size_t i = 0; i < hits->n; i++)
                if (strchr(hits->v[i], '\n') || strchr(hits->v[i], ':'))
                    weird = 1;
            char *batch_out = NULL;
            if (!weird && hits->n) {
                const char **av = xmalloc((hits->n + 3) * sizeof(char *));
                av[0] = "dpkg"; av[1] = "-S";
                for (size_t i = 0; i < hits->n; i++) av[2 + i] = hits->v[i];
                av[2 + hits->n] = NULL;
                run_cap(av, &batch_out);
                free((void *)av);
            }
            for (size_t i = 0; i < hits->n; i++) {
                char *rp = rp_alloc(hits->v[i]);
                struct stat lst;
                int is_link = lstat(rp, &lst) == 0 && S_ISLNK(lst.st_mode);
                free(rp);
                if (is_link) { sv_push(&kept, hits->v[i]); continue; }
                int owned = 0;
                if (batch_out) {
                    /* 行尾精确匹配 ": <path>\n"（防前缀路径误判） */
                    char *pat = str_fmt(": %s\n", hits->v[i]);
                    owned = strstr(batch_out, pat) != NULL;
                    if (!owned) {
                        size_t bl = strlen(batch_out);
                        char *pat2 = str_fmt(": %s", hits->v[i]);
                        size_t p2 = strlen(pat2);
                        if (bl >= p2 && strcmp(batch_out + bl - p2, pat2) == 0)
                            owned = 1;
                        free(pat2);
                    }
                    free(pat);
                } else {
                    const char *av[] = {"dpkg", "-S", hits->v[i], NULL};
                    char *o = NULL;
                    int rc = run_cap(av, &o);
                    free(o);
                    owned = (rc == 0);
                }
                if (!owned) sv_push(&kept, hits->v[i]);
                else free(hits->v[i]);
            }
            free(batch_out);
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
            if (media_path_never_touch(hits.v[i])) continue;
            if (media_cp_mode() && media_path_excluded_cp(hits.v[i])) continue;
            char *rp = rp_alloc(hits.v[i]);
            q_step3(t, "rm", "-f", rp, ONFAIL_ABORT, 1);
            free(rp);
            queued = 1;
        }
    } else {
        /* deep13 B：cp 画像（cp_media）下 quarantine 可达——隔离是
         * 可逆移动（undo 还原），非破坏性删除；baked
         * destructive=false 曾使 MP3/OGG 删除项被门控跳过全灭。
         * 排除区（Desktop//srv 取证/FTP）仍不隔离；media_action=
         * delete 的真删除仍走 destructive 门（上方分支）。 */
        int q_ok = quarantine_ok() ||
                   (media_cp_mode() &&
                    cfg_get_bool("core", "quarantine_enabled", 1));
        if (!q_ok) { sv_free(&hits); return gate_skip_quarantine(); }
        for (size_t i = 0; i < hits.n; i++) {
            if (media_path_never_touch(hits.v[i])) continue;
            if (media_cp_mode() && media_path_excluded_cp(hits.v[i])) continue;
            char *rp = rp_alloc(hits.v[i]);
            txn_queue_quarantine_independent(t, rp);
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
/* deep14 C：managed 策略补齐 SafeBrowsing/密码管理器/自动填充/
 * 定位（与 prefs_issues 判定口径对齐，策略层强制不靠用户 prefs）。 */
static const char *DEF_CHROME_POLICY_JSON =
    "{\"DefaultPopupsSetting\":2,\"DefaultNotificationsSetting\":2,"
    "\"DefaultGeolocationSetting\":2,\"SafeBrowsingProtectionLevel\":1,"
    "\"PasswordManagerEnabled\":false,\"AutofillCreditCardEnabled\":false,"
    "\"AutofillAddressEnabled\":false}";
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
    struct strvec login_data;   /* Login Data 文件（orig，deep14 C） */
    int variants[4];
    int any_variant;
    int truncated; /* collect/walk 截断 */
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
            /* deep14 C/P2-4：chromium 之外补 google-chrome 与 Brave
             * 配置目录（旧实现只查 chromium，Chrome 用户配置漏判）。 */
            static const char *const cfgdirs[] = {
                ".config/chromium", ".config/google-chrome",
                ".config/BraveSoftware/Brave-Browser", NULL
            };
            for (int cd = 0; cfgdirs[cd]; cd++) {
            char *cdir = str_fmt("%s/%s", pw.v[i].home, cfgdirs[cd]);
            struct v1_hits hits = {0};
            v1_walk(cdir, 4, NULL, 0, &hits, 5000);
            if (hits.truncated || hits.depth_limited) st->truncated = 1;
            for (int j = 0; j < hits.n; j++) {
                const char *base = strrchr(hits.v[j].orig, '/');
                base = base ? base + 1 : hits.v[j].orig;
                if (!hits.v[j].is_dir && strcmp(base, "Login Data") == 0 &&
                    hits.v[j].size > 0)
                    sv_push_dup(&st->login_data, hits.v[j].orig);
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
            }
            char *tdir = str_fmt("%s/.thunderbird", pw.v[i].home);
            struct v1_hits th = {0};
            v1_walk(tdir, 5, NULL, 0, &th, 5000);
            if (th.truncated || th.depth_limited) st->truncated = 1;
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
        if (collect_dir_files(mdir, ".json", &jf, 64)) st->truncated = 1;
        for (size_t j = 0; j < jf.n; j++) {
            char *c = NULL;
            if (read_file(jf.v[j], &c) != 0) continue;
            /* deep17 P2-8：弱值全集（任一弱键即弱文件） */
            int f = 0, weak = 0;
            static const char *const numkeys[] = {
                "DefaultPopupsSetting", "DefaultNotificationsSetting",
                "DefaultGeolocationSetting", NULL};
            for (int k = 0; numkeys[k]; k++) {
                long v = json_num_after(c, numkeys[k], &f);
                if (f && v != 2) weak = 1;
            }
            long sv2 = json_num_after(c, "SafeBrowsingProtectionLevel", &f);
            if (f && sv2 < 1) weak = 1;
            static const char *const boolkeys[] = {
                "PasswordManagerEnabled", "AutofillCreditCardEnabled",
                "AutofillAddressEnabled", NULL};
            for (int k = 0; boolkeys[k]; k++)
                if (json_bool_after(c, boolkeys[k], &f) == 1 && f) weak = 1;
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
    if (!st.any_variant && !st.pref_files.n && !st.tb_files.n &&
        !st.login_data.n) {
        findings_add(out, F_PASS, "未检测到 Chrome/Chromium，跳过");
        sv_free(&st.pref_files); sv_free(&st.tb_files); sv_free(&st.weak_json);
        sv_free(&st.login_data);
        return 0;
    }
    /* deep14 C：Login Data 含保存的登录凭据，只 WARN 明示；fix 默认
     * 不动（删之丢用户已存密码），仅 cfg chrome_clear_login_data=true
     * 时隔离 Login Data 本体，永不碰 Bookmarks/History/Cookies。 */
    for (size_t i = 0; i < st.login_data.n; i++)
        findings_add(out, F_WARN,
                     "Chromium 保存的登录凭据文件存在（%s）；默认不清理，"
                     "确需清除设 linux.apps.chrome_clear_login_data=true 后 fix 隔离",
                     st.login_data.v[i]);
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
    /* deep17 P2-8：弱 managed 文件逐个 FAIL（旧聚合任一强值即
     * PASS，弱文件被强文件掩盖）。 */
    for (size_t i = 0; i < st.weak_json.n; i++)
        findings_add(out, F_FAIL, "Chromium managed 策略含弱值（弹窗/通知/定位/SafeBrowsing/密码/自动填充）：%s",
                     st.weak_json.v[i]);
    if (st.truncated)
        findings_add(out, F_WARN, "Chromium/Thunderbird 目录遍历或 managed 枚举已截断，策略判定可能不完整");
    for (int i = 0; CHROME_VARIANTS[i].pkg; i++) {
        if (!st.variants[i]) continue;
        char *mdir = str_fmt("%s/policies/managed", CHROME_VARIANTS[i].prefix);
        struct strvec jf = {0};
        int jf_trunc = collect_dir_files(mdir, ".json", &jf, 64);
        /* deep17 P2-8：managed 合并按字典序后文件覆盖先文件，
         * 生效值取最后出现者；任一弱文件存在亦不 PASS。 */
        long eff_pop = -1, eff_sb = -1;
        for (size_t j = 0; j < jf.n; j++) {
            char *c = NULL;
            if (read_file(jf.v[j], &c) != 0) continue;
            int f = 0;
            long pv = json_num_after(c, "DefaultPopupsSetting", &f);
            if (f) eff_pop = pv;
            long sbv = json_num_after(c, "SafeBrowsingProtectionLevel", &f);
            if (f) eff_sb = sbv;
            free(c);
        }
        sv_free(&jf);
        int has_pop = eff_pop == 2, has_sb = eff_sb >= 1;
        if (jf_trunc)
            findings_add(out, F_WARN, "%s managed 策略枚举已截断，生效值判定可能不完整",
                         CHROME_VARIANTS[i].pkg);
        else if (has_pop && has_sb && !st.weak_json.n)
            findings_add(out, F_PASS, "%s 已部署 managed 策略（含 SafeBrowsing）",
                         CHROME_VARIANTS[i].pkg);
        else
            findings_add(out, F_FAIL,
                         "%s managed 策略不齐（%s/policies/managed：弹窗拦截%s SafeBrowsing%s）",
                         CHROME_VARIANTS[i].pkg, CHROME_VARIANTS[i].prefix,
                         has_pop ? "已设" : "未设", has_sb ? "已设" : "未设");
        free(mdir);
    }
    sv_free(&st.pref_files); sv_free(&st.tb_files); sv_free(&st.weak_json);
    sv_free(&st.login_data);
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
    if (st.truncated)
        ccs_fix_skip_reason_set("chrome_policies：目录遍历/managed 枚举已截断，部分配置可能未处理");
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
        /* 自有 mint-audit.json 下方整文件覆写，不隔离 */
        const char *base = strrchr(st.weak_json.v[i], '/');
        if (base && strcmp(base + 1, "mint-audit.json") == 0) continue;
        char *rp = rp_alloc(st.weak_json.v[i]);
        txn_queue_quarantine_independent(t, rp);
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
    /* deep14 C：Login Data 清理边界——仅显式 cfg 才隔离 Login Data
     * 本体及 journal/wal；Bookmarks/History/Cookies 永不在清理集。 */
    if (cfg_get_bool("linux.apps", "chrome_clear_login_data", 0) &&
        quarantine_ok()) {
        for (size_t i = 0; i < st.login_data.n; i++) {
            const char *base = strrchr(st.login_data.v[i], '/');
            base = base ? base + 1 : st.login_data.v[i];
            if (strcmp(base, "Login Data") != 0) continue;
            static const char *const sfx[] = {"", "-journal", "-wal", NULL};
            for (int k = 0; sfx[k]; k++) {
                char *p2 = str_fmt("%s%s", st.login_data.v[i], sfx[k]);
                char *rp = rp_alloc(p2);
                struct stat lst;
                if (lstat(rp, &lst) == 0 && S_ISREG(lst.st_mode)) {
                    txn_queue_quarantine_independent(t, rp);
                    queued = 1;
                }
                free(rp);
                free(p2);
            }
        }
    }
    sv_free(&st.pref_files); sv_free(&st.tb_files); sv_free(&st.weak_json);
    sv_free(&st.login_data);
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

/* deep17 P2-8：结构化判定 policies.PopupBlocking.Default==true
 * 且 DisableTelemetry==true（旧子串命中注释/false/坏 JSON 假 PASS）。 */
static int ff_policy_ok(const char *c)
{
    size_t vs, ve;
    if (!json_find_key_value(c, 0, strlen(c), "policies", &vs, &ve) ||
        c[vs] != '{') return 0;
    int pol_end = json_match_brace(c, vs);
    if (pol_end < 0) return 0;
    size_t pvs, pve;
    if (!json_find_key_value(c, vs + 1, (size_t)pol_end, "PopupBlocking",
                             &pvs, &pve) || c[pvs] != '{') return 0;
    int pb_end = json_match_brace(c, pvs);
    if (pb_end < 0) return 0;
    size_t dvs, dve;
    if (!json_find_key_value(c, pvs + 1, (size_t)pb_end, "Default",
                             &dvs, &dve)) return 0;
    if (!(dve - dvs == 4 && memcmp(c + dvs, "true", 4) == 0)) return 0;
    size_t tvs, tve;
    if (!json_find_key_value(c, vs + 1, (size_t)pol_end, "DisableTelemetry",
                             &tvs, &tve)) return 0;
    return tve - tvs == 4 && memcmp(c + tvs, "true", 4) == 0;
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
        if (ff_policy_ok(c))
            findings_add(out, F_PASS, "%s 已部署 PopupBlocking.Default=true 且 DisableTelemetry=true 策略", FF_VARIANTS[i].name);
        else
            findings_add(out, F_FAIL, "%s 策略不合规（须 PopupBlocking.Default=true 且 DisableTelemetry=true，注释/false/坏 JSON 不算）", FF_VARIANTS[i].name);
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
        int has = ff_policy_ok(c);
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
            } else {
                ccs_fix_skip_reason_set("firefox_policies：策略文件 JSON 结构损坏，无法合并，请人工修复");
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
    struct strvec diff_users = {0}; /* 实测反馈：逐用户 WARN 洪水，聚合一条 */
    for (size_t i = 0; i < users.n; i++) {
        /* 自装应用清单（信息） */
        char *adir = str_fmt("%s/.local/share/applications", homes.v[i]);
        struct strvec apps = {0};
        if (collect_dir_files(adir, ".desktop", &apps, 128))
            findings_add(out, F_WARN, "用户 %s 自装应用枚举已截断", users.v[i]);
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
            char *j = cap_join(diff.v, (int)diff.n, 4);
            char *rec = str_fmt("%s（%s）", users.v[i], j);
            sv_push(&diff_users, rec);
            free(j);
            all_same = 0;
        }
        sv_free(&diff);
        sv_free(&k); sv_free(&v);
    }
    if (all_same) findings_add(out, F_PASS, "各用户默认程序与基线一致");
    else {
        char *j = cap_join(diff_users.v, (int)diff_users.n, 8);
        findings_add(out, F_WARN, "%d 个用户的默认程序与基线 %s 不同：%s",
                     (int)diff_users.n, users.v[bi], j);
        free(j);
    }
    sv_free(&diff_users);
    sv_free(&bk); sv_free(&bv);
    sv_free(&users); sv_free(&homes);
    return 0;
}

static int fix_user_apps(struct txn *t)
{
    (void)t;
    return 2; /* bash 无 fix：默认程序差异由用户自行确认 */
}

/* ================= v1-53. default_browser 默认浏览器基线 =================
 * deep14 C：真机 Debian x-www-browser 指向 Firefox/无 alternative 而
 * 场景要求 Chromium 时旧 fix 永不生效——fix 只读 cfg
 * default_browser_required、忽略画像 EV（cp-mint firefox 同样中招），
 * mimeapps 只追加 x-www-browser.desktop（该 .desktop 常不存在）且
 * 已有错误值不改。现口径：要求来源优先级 scenario
 * required_software 中的浏览器 token / scenario
 * expected_default_browser > cfg > 画像 EV（cp-debian=chromium、
 * cp-mint=firefox，平台分开不串台）；fix 注册并设置 x-www-browser
 * 与 gnome-www-browser 两个 alternative、改写系统与用户 mimeapps
 * 浏览器键为真实 desktop id（xdg-settings default-web-browser 的
 * 落点即用户 mimeapps.list）。 */
static const struct { const char *tok, *bin, *desktop; } BROWSER_MAP[] = {
    {"chromium", "chromium", "chromium.desktop"},
    {"chromium-browser", "chromium", "chromium.desktop"},
    {"google-chrome", "google-chrome", "google-chrome.desktop"},
    {"google-chrome-stable", "google-chrome", "google-chrome.desktop"},
    {"chrome", "google-chrome", "google-chrome.desktop"},
    {"firefox", "firefox", "firefox.desktop"},
    {"firefox-esr", "firefox-esr", "firefox-esr.desktop"},
    {"brave", "brave-browser", "brave-browser.desktop"},
    {"brave-browser", "brave-browser", "brave-browser.desktop"},
    {NULL, NULL, NULL}
};
static const void *browser_map_lookup(const char *tok)
{
    if (!tok) return NULL;
    for (int i = 0; BROWSER_MAP[i].tok; i++)
        if (strcasecmp(tok, BROWSER_MAP[i].tok) == 0) return &BROWSER_MAP[i];
    return NULL;
}
/* deep31 A-P1-2：要求状态枚举——歧义（required_software 含
 * >=2 个不同 bin 的浏览器且无 expected）不再取首 token 抢
 * 默认；expected 显式空 = 显式空基线，不回落推断/baked；
 * expected 剥 .desktop 后缀归一。 */
enum db_state { DB_NONE = 0, DB_REQ, DB_AMBIG, DB_EXPLICIT_EMPTY };
static char *default_browser_required_bin2(int *state, char *ambig,
                                           size_t ambig_sz)
{
    *state = DB_NONE;
    if (ambig && ambig_sz) ambig[0] = '\0';
    /* deep29 A-P2-7：显式 expected_default_browser 优先于
     * required_software 推断（装 Chromium 但默认 Firefox 合法）。 */
    if (ccs_scenario_key_present_trusted("expected_default_browser")) {
        const char *expb = cfg_get("scenario", "expected_default_browser");
        char buf[256] = "";
        if (expb) snprintf(buf, sizeof(buf), "%s", expb);
        char *t = trim(buf);
        if (!*t) { *state = DB_EXPLICIT_EMPTY; return NULL; }
        size_t tl = strlen(t);
        if (tl > 8 && strcmp(t + tl - 8, ".desktop") == 0) t[tl - 8] = '\0';
        const struct { const char *tok, *bin, *desktop; } *m =
            browser_map_lookup(t);
        if (m) { *state = DB_REQ; return xstrdup(m->bin); }
        if (safe_ident(t)) { *state = DB_REQ; return xstrdup(t); }
        if (ambig && ambig_sz)
            snprintf(ambig, ambig_sz, "expected_default_browser=%s 非法", t);
        *state = DB_AMBIG;
        return NULL;
    }
    int n = 0;
    char **sw = ccs_scenario_key_present_trusted("required_software")
                    ? cfg_get_list("scenario", "required_software", &n)
                    : NULL; /* deep27 B-P1-3 来源门 */
    const char *bins[8]; int nb = 0;
    for (int i = 0; i < n; i++) {
        const struct { const char *tok, *bin, *desktop; } *m =
            browser_map_lookup(sw[i]);
        if (!m) continue;
        int seen = 0;
        for (int j = 0; j < nb; j++)
            if (strcmp(bins[j], m->bin) == 0) seen = 1;
        if (!seen && nb < 8) bins[nb++] = m->bin;
    }
    if (nb == 1) {
        char *r = xstrdup(bins[0]);
        cfg_free_list(sw, n);
        *state = DB_REQ;
        return r;
    }
    if (nb >= 2) {
        if (ambig && ambig_sz) {
            size_t off = 0;
            for (int j = 0; j < nb && off + 1 < ambig_sz; j++)
                off += (size_t)snprintf(ambig + off, ambig_sz - off,
                                        "%s%s", j ? "/" : "", bins[j]);
        }
        cfg_free_list(sw, n);
        *state = DB_AMBIG;
        return NULL;
    }
    cfg_free_list(sw, n);
    /* deep23 覆盖口径：scenario 已声明时不回落 baked 浏览器
     * 基线（哪怕只声明 required_services）。 */
    if (ccs_scenario_any_declared()) return NULL;
    const char *cand[2];
    cand[0] = cfg_get("linux.apps", "default_browser_required");
    cand[1] = profile_expected_value("default_browser", "default_browser");
    for (int i = 0; i < 2; i++) {
        if (!cand[i] || !*cand[i]) continue;
        const struct { const char *tok, *bin, *desktop; } *m =
            browser_map_lookup(cand[i]);
        if (m) { *state = DB_REQ; return xstrdup(m->bin); }
        if (safe_ident(cand[i])) { *state = DB_REQ; return xstrdup(cand[i]); }
        return NULL; /* 非法 token 不进 argv */
    }
    return NULL;
}
static const char *browser_desktop_id(const char *bin)
{
    for (int i = 0; BROWSER_MAP[i].tok; i++)
        if (strcmp(bin, BROWSER_MAP[i].bin) == 0) return BROWSER_MAP[i].desktop;
    return NULL;
}
/* 解析 alternative 链接链终点；不存在/损坏返回 0。 */
static int alt_resolve(const char *linkpath, char *finalp, size_t fsz)
{
    char cur[PATH_MAX];
    snprintf(cur, sizeof(cur), "%s", linkpath);
    finalp[0] = '\0';
    for (int hop = 0; hop < 8; hop++) {
        char *rp = rp_alloc(cur);
        struct stat st;
        if (lstat(rp, &st) != 0) { free(rp); return 0; }
        if (!S_ISLNK(st.st_mode)) {
            snprintf(finalp, fsz, "%s", cur);
            free(rp);
            return 1;
        }
        char tgt[PATH_MAX];
        ssize_t r = readlink(rp, tgt, sizeof(tgt) - 1);
        free(rp);
        if (r < 0) return 0;
        tgt[r] = '\0';
        if (tgt[0] == '/') snprintf(cur, sizeof(cur), "%s", tgt);
        else {
            char dir[PATH_MAX];
            snprintf(dir, sizeof(dir), "%s", cur);
            char *slash = strrchr(dir, '/');
            if (slash) *slash = '\0';
            char *joined = str_fmt("%s/%s", dir, tgt);
            snprintf(cur, sizeof(cur), "%s", joined);
            free(joined);
        }
        snprintf(finalp, fsz, "%s", cur);
    }
    return finalp[0] != '\0';
}
/* deep29 A-P2-7：alternative 终点按 basename 精确匹配
 * （firefox-esr 不冒充 firefox，chromium-browser 是 chromium
 * 的合法变体名单独认）。 */
static int browser_final_matches(const char *finalp, const char *req)
{
    const char *base = strrchr(finalp, '/');
    base = base ? base + 1 : finalp;
    if (strcmp(base, req) == 0) return 1;
    if (strcmp(req, "chromium") == 0 &&
        strcmp(base, "chromium-browser") == 0) return 1;
    if (strcmp(req, "google-chrome") == 0 &&
        strcmp(base, "google-chrome-stable") == 0) return 1;
    return 0;
}
static int mimeapps_value_matches(const char *val, const char *req)
{
    /* 值可为分号列表，逐项精确比 desktop id / bin.desktop */
    char *copy = xstrdup(val);
    char *save = NULL;
    int hit = 0;
    for (char *tk = strtok_r(copy, ";", &save); tk;
         tk = strtok_r(NULL, ";", &save)) {
        char *t = trim(tk);
        char want[256];
        snprintf(want, sizeof(want), "%s.desktop", req);
        if (strcmp(t, want) == 0) hit = 1;
        const char *desk = browser_desktop_id(req);
        if (desk && strcmp(t, desk) == 0) hit = 1;
        if (strcmp(req, "chromium") == 0 &&
            strcmp(t, "chromium-browser.desktop") == 0) hit = 1;
    }
    free(copy);
    return hit;
}
static int scan_default_browser(struct findings *out)
{
    int dbst = DB_NONE; char ambig[256] = "";
    char *req = default_browser_required_bin2(&dbst, ambig, sizeof(ambig));
    if (!req) {
        if (dbst == DB_AMBIG)
            findings_add(out, F_WARN,
                         "默认浏览器要求歧义（%s）：required_software 含多个不同浏览器且未声明 expected_default_browser，MANUAL 请显式声明 expected_default_browser 消歧，工具不猜首个",
                         ambig[0] ? ambig : "多浏览器");
        else if (dbst == DB_EXPLICIT_EMPTY)
            findings_add(out, F_PASS,
                         "expected_default_browser 显式空基线（scenario 声明无默认浏览器要求），跳过，不回落推断/baked");
        else
            findings_add(out, F_PASS, "未配置 default_browser_required，跳过");
        return 0;
    }
    static const char *const alts[] = {
        "/usr/bin/x-www-browser", "/usr/bin/gnome-www-browser", NULL
    };
    for (int a = 0; alts[a]; a++) {
        char finalp[PATH_MAX];
        if (!alt_resolve(alts[a], finalp, sizeof(finalp))) {
            /* gnome-www-browser 无 alternative 时桌面环境回退
             * x-www-browser，只 WARN；x-www-browser 缺失是 FAIL。 */
            findings_add(out, a == 0 ? F_FAIL : F_WARN,
                         "%s 不存在或链接损坏（无 alternative，fix 将注册 %s）",
                         alts[a], req);
        } else if (!browser_final_matches(finalp, req)) {
            findings_add(out, F_FAIL, "默认浏览器为 %s（%s，基线要求 %s）",
                         finalp, alts[a], req);
        } else {
            findings_add(out, F_PASS, "默认浏览器 %s 符合基线（%s）",
                         alts[a], finalp);
        }
    }
    /* 系统 + 用户 mimeapps（xdg-settings 落点） */
    const char *desk = browser_desktop_id(req);
    static const char *const keys[] = {
        "text/html", "x-scheme-handler/http", "x-scheme-handler/https", NULL
    };
    {
        struct strvec k = {0}, v = {0};
        mimeapps_defaults("/etc/xdg/mimeapps.list", &k, &v);
        for (int m = 0; keys[m]; m++)
            for (size_t j = 0; j < k.n; j++)
                if (strcmp(k.v[j], keys[m]) == 0 &&
                    !mimeapps_value_matches(v.v[j], req) &&
                    strcmp(v.v[j], "x-www-browser.desktop") != 0)
                    findings_add(out, F_FAIL,
                                 "/etc/xdg/mimeapps.list %s=%s 未指向 %s",
                                 keys[m], v.v[j], req);
        sv_free(&k); sv_free(&v);
    }
    (void)desk;
    /* deep31 A-P2-3：desktop-specific / legacy mimeapps 同查
     * （只查已存在文件；xdg 按 $XDG_CURRENT_DESKTOP 优先读
     * <desktop>-mimeapps.list，generic 合规不代表生效）。 */
    {
        static const char *const extra_sys[] = {
            "/etc/xdg/cinnamon-mimeapps.list",
            "/etc/xdg/mate-mimeapps.list",
            "/etc/xdg/xfce-mimeapps.list",
            "/etc/xdg/gnome-mimeapps.list",
            "/usr/share/applications/mimeapps.list", NULL
        };
        for (int e = 0; extra_sys[e]; e++) {
            struct strvec k = {0}, v = {0};
            mimeapps_defaults(extra_sys[e], &k, &v);
            for (int m = 0; keys[m]; m++)
                for (size_t j = 0; j < k.n; j++)
                    if (strcmp(k.v[j], keys[m]) == 0 &&
                        !mimeapps_value_matches(v.v[j], req) &&
                        strcmp(v.v[j], "x-www-browser.desktop") != 0)
                        findings_add(out, F_FAIL,
                                     "%s %s=%s 未指向 %s",
                                     extra_sys[e], keys[m], v.v[j], req);
            sv_free(&k); sv_free(&v);
        }
    }
    struct pw_list pw = {0};
    if (pw_load(&pw) == 0) {
        for (int i = 0; i < pw.n; i++) {
            if (!is_real_user(&pw.v[i])) continue;
            char *mpath = str_fmt("%s/.config/mimeapps.list", pw.v[i].home);
            struct strvec k = {0}, v = {0};
            mimeapps_defaults(mpath, &k, &v);
            free(mpath);
            int baduser = 0;
            for (int m = 0; keys[m]; m++)
                for (size_t j = 0; j < k.n; j++)
                    if (strcmp(k.v[j], keys[m]) == 0 && !mimeapps_value_matches(v.v[j], req))
                        baduser = 1;
            sv_free(&k); sv_free(&v);
            /* deep31 A-P2-3：用户 desktop-specific/legacy 同查 */
            {
                static const char *const urel[] = {
                    ".config/cinnamon-mimeapps.list",
                    ".config/mate-mimeapps.list",
                    ".config/xfce-mimeapps.list",
                    ".config/gnome-mimeapps.list",
                    ".local/share/applications/mimeapps.list", NULL
                };
                for (int e = 0; urel[e] && !baduser; e++) {
                    char *ep = str_fmt("%s/%s", pw.v[i].home, urel[e]);
                    struct strvec ek = {0}, ev = {0};
                    mimeapps_defaults(ep, &ek, &ev);
                    for (int m = 0; keys[m]; m++)
                        for (size_t j = 0; j < ek.n; j++)
                            if (strcmp(ek.v[j], keys[m]) == 0 &&
                                !mimeapps_value_matches(ev.v[j], req))
                                baduser = 1;
                    sv_free(&ek); sv_free(&ev);
                    free(ep);
                }
            }
            if (baduser)
                findings_add(out, F_WARN, "用户 %s 的浏览器类默认程序未指向 %s",
                             pw.v[i].name, req);
        }
    }
    pw_free(&pw);
    free(req);
    return 0;
}
/* 改写 mimeapps 内容：[Default Applications] 段内浏览器键设为 desk，
 * 其余行原样保留；无段则追加。返回 malloc'd。 */
static char *mimeapps_rewrite(const char *content, const char *desk)
{
    static const char *const keys[] = {
        "text/html", "x-scheme-handler/http", "x-scheme-handler/https", NULL
    };
    struct sbuf sb; sb_init(&sb);
    int n = 0, in_sec = 0, seen_sec = 0;
    int done[3] = {0, 0, 0};
    char **lines = content ? split_lines(content, &n) : NULL;
    for (int i = 0; i < n; i++) {
        char *t = trim(lines[i]);
        if (t[0] == '[') {
            if (in_sec)
                for (int m = 0; keys[m]; m++)
                    if (!done[m]) { sb_addf(&sb, "%s=%s\n", keys[m], desk); done[m] = 1; }
            in_sec = strcmp(t, "[Default Applications]") == 0;
            if (in_sec) seen_sec = 1;
            sb_add(&sb, lines[i]); sb_add(&sb, "\n");
            continue;
        }
        int replaced = 0;
        if (in_sec) {
            char *eq = strchr(t, '=');
            if (eq)
                for (int m = 0; keys[m]; m++) {
                    size_t kl = strlen(keys[m]);
                    if ((size_t)(eq - t) == kl &&
                        strncmp(t, keys[m], kl) == 0) {
                        if (!done[m]) {
                            sb_addf(&sb, "%s=%s\n", keys[m], desk);
                            done[m] = 1;
                        }
                        replaced = 1; /* 重复键行丢弃，只留首行改写值 */
                    }
                }
        }
        if (!replaced && lines[i][0]) { sb_add(&sb, lines[i]); sb_add(&sb, "\n"); }
    }
    if (lines) free_lines(lines, n);
    if (!seen_sec) sb_add(&sb, "[Default Applications]\n");
    for (int m = 0; keys[m]; m++)
        if (!done[m]) sb_addf(&sb, "%s=%s\n", keys[m], desk);
    return sb.buf ? sb.buf : xstrdup("");
}
static int fix_default_browser(struct txn *t)
{
    int dbst = DB_NONE; char ambig[256] = "";
    char *req = default_browser_required_bin2(&dbst, ambig, sizeof(ambig));
    if (!req) {
        if (dbst == DB_AMBIG)
            ccs_fix_skip_reason_set(
                "default_browser MANUAL：required_software 含多个不同浏览器且未声明 expected_default_browser，请显式声明消歧，工具不猜首个抢默认");
        return 2;
    }
    int queued = 0;
    static const char *const bindirs[] = {"/usr/bin", "/usr/local/bin", "/snap/bin", NULL};
    char bin[PATH_MAX] = "";
    /* bin 名变体：chromium 亦认 chromium-browser 可执行体 */
    const char *names[3] = {req, NULL, NULL};
    if (strcmp(req, "chromium") == 0) names[1] = "chromium-browser";
    if (strcmp(req, "google-chrome") == 0) names[1] = "google-chrome-stable";
    for (int ni = 0; names[ni] && !bin[0]; ni++)
        for (int i = 0; bindirs[i] && !bin[0]; i++) {
            char *p = str_fmt("%s/%s", bindirs[i], names[ni]);
            if (exec_exists(p)) snprintf(bin, sizeof(bin), "%s", p);
            free(p);
        }
    if (bin[0]) {
        static const char *const alts[] = {"x-www-browser", "gnome-www-browser", NULL};
        for (int a = 0; alts[a]; a++) {
            char *linkp = str_fmt("/usr/bin/%s", alts[a]);
            const char **av = xmalloc(7 * sizeof(char *));
            av[0] = "update-alternatives"; av[1] = "--install";
            av[2] = linkp; av[3] = alts[a];
            av[4] = xstrdup(bin); av[5] = "100"; av[6] = NULL;
            q_step(t, av, ONFAIL_ABORT, 1);
            free((void *)av[4]);
            free((void *)av);
            free(linkp);
            q_step4(t, "update-alternatives", "--set", alts[a], bin,
                    ONFAIL_ABORT, 1);
        }
        queued = 1;
    } else {
        ccs_fix_skip_reason_set("要求的默认浏览器可执行体未安装，alternative 未注册（先装浏览器再复跑）");
    }
    const char *desk = browser_desktop_id(req);
    char *desk_alloc = NULL;
    if (!desk) { desk_alloc = str_fmt("%s.desktop", req); desk = desk_alloc; }
    /* 系统 mimeapps */
    {
        char *c = NULL;
        read_file("/etc/xdg/mimeapps.list", &c);
        char *fixed = mimeapps_rewrite(c, desk);
        if (!c || strcmp(c, fixed) != 0) {
            q_mkdir_p(t, RP("/etc/xdg"));
            txn_queue_fs_write(t, RP("/etc/xdg/mimeapps.list"), fixed);
            queued = 1;
        }
        free(fixed);
        free(c);
    }
    /* deep31 A-P2-3：desktop-specific/legacy 系统 mimeapps
     * 只改已存在文件（不新建，避免给未装桌面落文件）。 */
    {
        static const char *const extra_sys[] = {
            "/etc/xdg/cinnamon-mimeapps.list",
            "/etc/xdg/mate-mimeapps.list",
            "/etc/xdg/xfce-mimeapps.list",
            "/etc/xdg/gnome-mimeapps.list",
            "/usr/share/applications/mimeapps.list", NULL
        };
        for (int e = 0; extra_sys[e]; e++) {
            char *c = NULL;
            if (read_file(extra_sys[e], &c) != 0 || !c) { free(c); continue; }
            char *fixed = mimeapps_rewrite(c, desk);
            if (strcmp(c, fixed) != 0) {
                char *rp = rp_alloc(extra_sys[e]);
                txn_queue_fs_write(t, rp, fixed);
                free(rp);
                queued = 1;
            }
            free(fixed);
            free(c);
        }
    }
    /* 用户 mimeapps（xdg-settings default-web-browser 落点） */
    {
        struct pw_list pw = {0};
        if (pw_load(&pw) == 0)
            for (int i = 0; i < pw.n; i++) {
                if (!is_real_user(&pw.v[i])) continue;
                char *mpath = str_fmt("%s/.config/mimeapps.list", pw.v[i].home);
                char *c = NULL;
                char *rp = rp_alloc(mpath);
                eng_read(rp, &c, NULL);
                char *fixed = mimeapps_rewrite(c, desk);
                if (!c || strcmp(c, fixed) != 0) {
                    char *cdir = str_fmt("%s/.config", pw.v[i].home);
                    char *rcdir = rp_alloc(cdir);
                    int cdir_existed = eng_is_directory(rcdir);
                    q_mkdir_p(t, rcdir);
                    txn_queue_fs_write_nofollow(t, rp, fixed);
                    /* deep29 A-P2-7：root 新建的 .config/mimeapps.list
                     * chown 回用户，否则用户改不了默认浏览器。 */
                    {
                        char *owner = str_fmt("%ld:%ld", pw.v[i].uid, pw.v[i].gid);
                        if (!cdir_existed)
                            q_step4(t, "chown", owner, rcdir, NULL,
                                    ONFAIL_CONTINUE, 0);
                        q_step4(t, "chown", owner, rp, NULL,
                                ONFAIL_CONTINUE, 0);
                        free(owner);
                    }
                    free(rcdir); free(cdir);
                    queued = 1;
                }
                free(fixed);
                free(c);
                free(rp);
                free(mpath);
            }
        pw_free(&pw);
    }
    free(desk_alloc);
    free(req);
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
    if (r.rc < 0 || r.truncated) { eng_result_free(&r); return -2; }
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

/* ================= v1-56. screen_lock 系统级锁屏 =================
 * deep14 C 平台分开不串台：桌面集来源 EV screen_lock.desktop /
 * cfg linux.desktop.screen_lock_desktops（cp-debian=gnome，
 * cp-mint=cinnamon,mate），无声明时按已装桌面探测（gnome-shell/
 * cinnamon/mate-session），都探测不到才全集。只写选中桌面的
 * dconf 键与 locks（旧实现三桌面全写，Mint 上落 GNOME 键串台，
 * 且 MATE 缺 idle 与 locks）。idle：GNOME/Cinnamon 900 秒，
 * MATE session idle-delay 单位分钟=15。 */
struct screenlock_de { const char *name, *keys, *locks, *probe_dir; };
static const struct screenlock_de SCREENLOCK_DES[] = {
    {"gnome",
     "[org/gnome/desktop/screensaver]\nlock-enabled=true\nlock-delay=uint32 0\n\n"
     "[org/gnome/desktop/session]\nidle-delay=uint32 900\n\n"
     "[org/gnome/desktop/media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true\n\n",
     "/org/gnome/desktop/screensaver/lock-enabled\n"
     "/org/gnome/desktop/screensaver/lock-delay\n"
     "/org/gnome/desktop/session/idle-delay\n"
     "/org/gnome/desktop/media-handling/automount\n"
     "/org/gnome/desktop/media-handling/automount-open\n"
     "/org/gnome/desktop/media-handling/autorun-never\n",
     "/usr/share/gnome-shell"},
    {"cinnamon",
     "[org/cinnamon/desktop/screensaver]\nlock-enabled=true\nlock-delay=uint32 0\n\n"
     "[org/cinnamon/desktop/session]\nidle-delay=uint32 900\n\n"
     "[org/cinnamon/desktop/media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true\n\n",
     "/org/cinnamon/desktop/screensaver/lock-enabled\n"
     "/org/cinnamon/desktop/screensaver/lock-delay\n"
     "/org/cinnamon/desktop/session/idle-delay\n"
     "/org/cinnamon/desktop/media-handling/automount\n"
     "/org/cinnamon/desktop/media-handling/automount-open\n"
     "/org/cinnamon/desktop/media-handling/autorun-never\n",
     "/usr/share/cinnamon"},
    {"mate",
     "[org/mate/screensaver]\nlock-enabled=true\nidle-activation-enabled=true\n\n"
     "[org/mate/desktop/session]\nidle-delay=15\n\n"
     "[org/mate/desktop/media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true\n\n",
     "/org/mate/screensaver/lock-enabled\n"
     "/org/mate/screensaver/idle-activation-enabled\n"
     "/org/mate/desktop/session/idle-delay\n"
     "/org/mate/desktop/media-handling/automount\n"
     "/org/mate/desktop/media-handling/automount-open\n"
     "/org/mate/desktop/media-handling/autorun-never\n",
     "/usr/share/mate-session"},
    {NULL, NULL, NULL, NULL}
};
#define SCREENLOCK_NDE 3
/* deep25 A-P2-8：Xfce 锁屏面（xfce4-screensaver/light-locker
 * xfconf）无 dconf 覆盖。旧口径 EV 声明 cinnamon,mate 时不
 * 探测实际桌面，Xfce Mint 写错桌面键假 PASS。 */
static int screenlock_xfce_present(void)
{
    return dir_exists("/usr/share/xfce4") ||
           eng_exists(RP("/usr/share/xsessions/xfce.desktop")) ||
           eng_exists(RP("/usr/bin/xfce4-session"));
}
static void screenlock_selected(int sel[SCREENLOCK_NDE])
{
    for (int i = 0; i < SCREENLOCK_NDE; i++) sel[i] = 0;
    int probed[SCREENLOCK_NDE];
    int any_probed = screenlock_xfce_present();
    for (int i = 0; i < SCREENLOCK_NDE; i++) {
        probed[i] = dir_exists(SCREENLOCK_DES[i].probe_dir);
        if (probed[i]) any_probed = 1;
    }
    const char *decl = profile_expected_value("screen_lock", "desktop");
    if (!decl || !*decl)
        decl = cfg_get("linux.desktop", "screen_lock_desktops");
    if (decl && *decl) {
        for (int i = 0; i < SCREENLOCK_NDE; i++)
            if (strstr(decl, SCREENLOCK_DES[i].name)) sel[i] = 1;
        if (sel[0] || sel[1] || sel[2]) {
            /* 有桌面证据时声明∩已装（Xfce 机不写 cinnamon 键）；
             * 无任何证据（沙箱夹具）保留声明兼容。 */
            if (any_probed)
                for (int i = 0; i < SCREENLOCK_NDE; i++)
                    sel[i] = sel[i] && probed[i];
            return;
        }
    }
    for (int i = 0; i < SCREENLOCK_NDE; i++) sel[i] = probed[i];
    if (!sel[0] && !sel[1] && !sel[2] && !screenlock_xfce_present())
        for (int i = 0; i < SCREENLOCK_NDE; i++) sel[i] = 1;
}
static char *screenlock_keys_text(const int sel[SCREENLOCK_NDE])
{
    struct sbuf sb; sb_init(&sb);
    sb_add(&sb, "# ccs-audit 写入（deep14 平台桌面集）\n");
    for (int i = 0; i < SCREENLOCK_NDE; i++)
        if (sel[i]) sb_add(&sb, SCREENLOCK_DES[i].keys);
    return sb.buf ? sb.buf : xstrdup("");
}
static char *screenlock_locks_text(const int sel[SCREENLOCK_NDE])
{
    struct sbuf sb; sb_init(&sb);
    for (int i = 0; i < SCREENLOCK_NDE; i++)
        if (sel[i]) sb_add(&sb, SCREENLOCK_DES[i].locks);
    return sb.buf ? sb.buf : xstrdup("");
}
/* deep31 A-P1-1：dconf 数值解析跳过 GVariant 类型前缀
 * （uint32/int32/uint64/int64），旧口径找首个数字把
 * "uint32 0" 解析成 32 假 PASS（idle=0 永不锁屏却合规）。
 * 返回 1 解析成功。 */
static int screenlock_parse_long(const char *v, long *out)
{
    const char *q = v;
    while (*q == ' ' || *q == '\t') q++;
    static const char *const pfx[] = {
        "uint32", "int32", "uint64", "int64", "uint16", "int16", NULL
    };
    for (int i = 0; pfx[i]; i++) {
        size_t n = strlen(pfx[i]);
        if (strncmp(q, pfx[i], n) == 0 &&
            (q[n] == ' ' || q[n] == '\t')) { q += n; break; }
    }
    while (*q == ' ' || *q == '\t') q++;
    if (!(*q >= '0' && *q <= '9') && *q != '-') return 0;
    char *end = NULL;
    long val = strtol(q, &end, 10);
    if (end == q) return 0;
    *out = val;
    return 1;
}
static int scan_screen_lock(struct findings *out)
{
    if (!cfg_get_bool("linux.desktop", "enable_fix_desktop_lock", 1)) {
        findings_add(out, F_PASS, "系统级锁屏已关闭（enable_fix_desktop_lock=false），跳过");
        return 0;
    }
    int sel[SCREENLOCK_NDE];
    screenlock_selected(sel);
    /* deep17 P2-3：生效值 = local.d 全部文件字典序合并（后者
     * 覆盖），不再只读自有 00 文件子串；locks 汇总全部 locks 文件。 */
    struct strvec files = {0};
    /* deep29 A-P2-1：全部 system db 按 profile 优先级低→高合并
     * （未列目录先、profile 逆序后），不再只读 local.d。 */
    int trunc = 0;
    {
        struct strvec order = {0};
        char *prof = NULL;
        if (read_file("/etc/dconf/profile/user", &prof) == 0 && prof) {
            int pn = 0; char **pl = split_lines(prof, &pn);
            for (int i = 0; i < pn; i++) {
                const char *q = pl[i];
                while (*q == ' ' || *q == '\t') q++;
                if (strncmp(q, "system-db:", 10) != 0) continue;
                q += 10;
                char nm[128]; size_t k = 0;
                while (q[k] && q[k] != ' ' && q[k] != '\t' && q[k] != '\r' &&
                       k + 1 < sizeof(nm)) { nm[k] = q[k]; k++; }
                nm[k] = '\0';
                if (nm[0] && !strchr(nm, '/')) sv_push_dup(&order, nm);
            }
            free_lines(pl, pn);
            free(prof);
        }
        char **dbdirs = NULL; size_t ndb = 0;
        char *dbroot = rp_alloc("/etc/dconf/db");
        if (eng_listdir(dbroot, &dbdirs, &ndb) == 0) {
            /* 未列目录（字母序由 listdir 顺序近似）先 */
            for (size_t i = 0; i < ndb; i++) {
                if (!ends_with(dbdirs[i], ".d")) continue;
                if (strcmp(dbdirs[i], "gdm.d") == 0) continue;
                char base[256];
                snprintf(base, sizeof(base), "%s", dbdirs[i]);
                base[strlen(base) - 2] = '\0';
                int listed = 0;
                for (size_t j = 0; j < order.n; j++)
                    if (strcmp(order.v[j], base) == 0) listed = 1;
                if (order.n && listed) continue;
                char *d = str_fmt("/etc/dconf/db/%s", dbdirs[i]);
                if (collect_dir_files(d, NULL, &files, 256)) trunc = 1;
                free(d);
            }
            eng_listdir_free(dbdirs, ndb);
        }
        free(dbroot);
        for (size_t i = order.n; i-- > 0;) {
            if (strcmp(order.v[i], "gdm") == 0) continue;
            char *d = str_fmt("/etc/dconf/db/%s.d", order.v[i]);
            if (collect_dir_files(d, NULL, &files, 256)) trunc = 1;
            free(d);
        }
        sv_free(&order);
    }
    struct strvec lockfiles = {0};
    {
        char **dbdirs = NULL; size_t ndb = 0;
        char *dbroot = rp_alloc("/etc/dconf/db");
        if (eng_listdir(dbroot, &dbdirs, &ndb) == 0) {
            for (size_t i = 0; i < ndb; i++) {
                if (!ends_with(dbdirs[i], ".d")) continue;
                char *d = str_fmt("/etc/dconf/db/%s/locks", dbdirs[i]);
                if (collect_dir_files(d, NULL, &lockfiles, 256)) trunc = 1;
                free(d);
            }
            eng_listdir_free(dbdirs, ndb);
        }
        free(dbroot);
    }
    struct sbuf lk; sb_init(&lk);
    for (size_t i = 0; i < lockfiles.n; i++) {
        char *c = NULL;
        if (read_file(lockfiles.v[i], &c) == 0 && c) { sb_add(&lk, c); free(c); }
    }
    sv_free(&lockfiles);
    int bad = 0;
    for (int i = 0; i < SCREENLOCK_NDE; i++) {
        if (!sel[i]) continue;
        char sec[96], sessec[96];
        snprintf(sec, sizeof(sec), "org/%s/%sscreensaver",
                 SCREENLOCK_DES[i].name,
                 strcmp(SCREENLOCK_DES[i].name, "mate") == 0 ? "" : "desktop/");
        snprintf(sessec, sizeof(sessec), "org/%s/desktop/session",
                 SCREENLOCK_DES[i].name);
        char lockv[64] = "", idlev[64] = "";
        char delayv[64] = "", automv[64] = "", autoov[64] = "";
        int have_lock = 0, have_idle = 0;
        int have_delay = 0, have_autom = 0, have_autoo = 0;
        char mhsec[96];
        snprintf(mhsec, sizeof(mhsec), "org/%s/desktop/media-handling",
                 SCREENLOCK_DES[i].name);
        for (size_t j = 0; j < files.n; j++) {
            char *c = NULL;
            if (read_file(files.v[j], &c) != 0 || !c) { free(c); continue; }
            char v[64];
            if (ccs_ini_get(c, sec, "lock-enabled", v, sizeof(v))) {
                snprintf(lockv, sizeof(lockv), "%s", v); have_lock = 1;
            }
            if (ccs_ini_get(c, sec, "lock-delay", v, sizeof(v))) {
                snprintf(delayv, sizeof(delayv), "%s", v); have_delay = 1;
            }
            if (ccs_ini_get(c, sessec, "idle-delay", v, sizeof(v))) {
                snprintf(idlev, sizeof(idlev), "%s", v); have_idle = 1;
            }
            if (ccs_ini_get(c, mhsec, "automount", v, sizeof(v))) {
                snprintf(automv, sizeof(automv), "%s", v); have_autom = 1;
            }
            if (ccs_ini_get(c, mhsec, "automount-open", v, sizeof(v))) {
                snprintf(autoov, sizeof(autoov), "%s", v); have_autoo = 1;
            }
            free(c);
        }
        long idle = -1;
        int idle_parsed = have_idle && screenlock_parse_long(idlev, &idle);
        /* deep31 A-P1-1：lock-delay 实际值（>60s 或非法判坏）、
         * automount/automount-open 实际值 true 判坏，不只查 locks。 */
        long delay = 0;
        int delay_bad = have_delay &&
            (!screenlock_parse_long(delayv, &delay) || delay < 0 || delay > 60);
        int autom_bad = (have_autom && strcmp(automv, "true") == 0) ||
                        (have_autoo && strcmp(autoov, "true") == 0);
        /* deep29 A-P2-2：idle 判 1..900（MATE 分钟 1..15），
         * locks 须含 idle-delay 与 automount，不只 lock-enabled。 */
        long idle_max = strcmp(SCREENLOCK_DES[i].name, "mate") == 0 ? 15 : 900;
        int ok = have_lock && strcmp(lockv, "true") == 0 &&
                 idle_parsed && idle >= 1 && idle <= idle_max &&
                 !delay_bad && !autom_bad;
        char lockp[128], idlep[128], autop[160];
        snprintf(lockp, sizeof(lockp), "/org/%s/%sscreensaver/lock-enabled",
                 SCREENLOCK_DES[i].name,
                 strcmp(SCREENLOCK_DES[i].name, "mate") == 0 ? "" : "desktop/");
        snprintf(idlep, sizeof(idlep), "/org/%s/desktop/session/idle-delay",
                 SCREENLOCK_DES[i].name);
        snprintf(autop, sizeof(autop),
                 "/org/%s/desktop/media-handling/automount",
                 SCREENLOCK_DES[i].name);
        int lok = lk.buf && strstr(lk.buf, lockp) &&
                  strstr(lk.buf, idlep) && strstr(lk.buf, autop);
        if (!ok || !lok) {
            findings_add(out, F_WARN,
                         "系统级锁屏策略不合规（%s 生效 lock-enabled=%s idle-delay=%s lock-delay=%s automount=%s automount-open=%s locks%s）",
                         SCREENLOCK_DES[i].name,
                         have_lock ? lockv : "未设",
                         have_idle ? idlev : "未设",
                         have_delay ? delayv : "未设",
                         have_autom ? automv : "未设",
                         have_autoo ? autoov : "未设",
                         lok ? "齐" : "缺");
            bad = 1;
        }
    }
    if (screenlock_xfce_present()) {
        findings_add(out, F_WARN, "检测到 Xfce 桌面：xfce4-screensaver/light-locker 锁屏面（xfconf）未覆盖，须人工确认 Xfce 锁屏已启用（dconf 键不作用于 Xfce）");
        bad = 1;
    }
    if (trunc)
        findings_add(out, F_WARN, "dconf local.d 枚举已截断，锁屏生效值判定可能不完整");
    else if (!bad && (sel[0] || sel[1] || sel[2]))
        findings_add(out, F_PASS, "已部署系统级锁屏策略（dconf local.d 生效值，选中桌面集）");
    sv_free(&files);
    sb_free(&lk);
    return 0;
}

static int fix_screen_lock(struct txn *t)
{
    if (!cfg_get_bool("linux.desktop", "enable_fix_desktop_lock", 1)) return 2;
    {
        int sel0[SCREENLOCK_NDE];
        screenlock_selected(sel0);
        if (screenlock_xfce_present())
            ccs_fix_skip_reason_set(
                "screen_lock MANUAL：Xfce 锁屏面（xfconf）未覆盖，"
                "请人工启用 xfce4-screensaver/light-locker 锁屏");
        if (!sel0[0] && !sel0[1] && !sel0[2])
            return 2; /* 只剩 Xfce：不写错桌面 dconf 键假收敛 */
    }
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
    int sel[SCREENLOCK_NDE];
    screenlock_selected(sel);
    char *keys = screenlock_keys_text(sel);
    char *locks = screenlock_locks_text(sel);
    txn_queue_fs_write(t, RP("/etc/dconf/db/local.d/99-zzz-ccs-audit-screenlock"), keys);
    ccs_comment_later_dropins(t, "/etc/dconf/db/local.d",
        "99-zzz-ccs-audit-screenlock", NULL,
        "^[[:space:]]*((lock-enabled|idle-activation-enabled)[[:space:]]*=[[:space:]]*false|idle-delay[[:space:]]*=)");
    txn_queue_fs_write(t, RP("/etc/dconf/db/local.d/locks/99-zzz-ccs-audit-screenlock"),
                       locks);
    free(keys);
    free(locks);
    if (!in_sandbox() && eng_is_executable_file("/usr/bin/dconf")) {
        const char **av = xmalloc(3 * sizeof(char *));
        av[0] = "dconf"; av[1] = "update"; av[2] = NULL;
        /* deep29 A-P2-2：dconf update 失败整项回滚明示，不假 PASS */
        q_step(t, av, ONFAIL_ABORT, 0);
        free((void *)av);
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

/* 实测反馈：工具自身目录（ccs-kit 源码/产物树）脚本被报可疑。
 * deep14 C 同类全扫：ccs-kit 组件、自身 exe 目录、任意路径下
 * tests 下 .sh 且其上层有 ccs-kit 源码标记（Makefile+src/vendor 或
 * ccs-audit 产物）、/opt/CyberPatriot（CCS Client，P1-4）、自身
 * 输出目录 ccs-audit-out（quarantine 副本不得自报）均豁免。 */
static int suspicious_is_own_tool(const char *path)
{
    if (ccs_path_is_cp_client(path)) return 1;
    if (strstr(path, "/ccs-kit/") || strstr(path, "/ccs-kit-v3/") ||
        strncmp(path, "ccs-kit/", 8) == 0 ||
        strncmp(path, "/opt/CyberPatriot/", 18) == 0 ||
        strcmp(path, "/opt/CyberPatriot") == 0 ||
        strstr(path, "/ccs-audit-out/"))
        return 1;
    const char *tests = strstr(path, "/tests/");
    if (tests && ends_with(path, ".sh")) {
        char *root = xstrndup(path, (size_t)(tests - path));
        char *m1 = str_fmt("%s/src/vendor/linux/checks_v1.c", root);
        char *m2 = str_fmt("%s/ccs-audit", root);
        char *r1 = rp_alloc(m1);
        char *r2 = rp_alloc(m2);
        struct stat st;
        int own = (stat(r1, &st) == 0) || (stat(r2, &st) == 0);
        free(r1); free(r2); free(m1); free(m2); free(root);
        if (own) return 1;
    }
    static char exe_dir[PATH_MAX] = "";
    static int exe_dir_done = 0;
    if (!exe_dir_done) {
        exe_dir_done = 1;
        char exe[PATH_MAX];
        ssize_t r = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
        if (r > 0) {
            exe[r] = '\0';
            char *slash = strrchr(exe, '/');
            if (slash && slash != exe)
                snprintf(exe_dir, sizeof(exe_dir), "%.*s",
                         (int)(slash - exe), exe);
        }
    }
    if (exe_dir[0]) {
        /* 仅当 exe 目录确为 ccs-kit 源码/产物树才整树豁免；
         * exe 落在 /tmp、/usr/local/bin 时不得豁免整目录。 */
        static int exe_tree_ok = -1;
        if (exe_tree_ok < 0) {
            char *m1 = str_fmt("%s/src/vendor/linux/checks_v1.c", exe_dir);
            char *m2 = str_fmt("%s/Makefile", exe_dir);
            struct stat st;
            exe_tree_ok = (stat(m1, &st) == 0 && stat(m2, &st) == 0);
            free(m1); free(m2);
        }
        size_t dl = strlen(exe_dir);
        if (exe_tree_ok && strncmp(path, exe_dir, dl) == 0 && path[dl] == '/')
            return 1;
    }
    return 0;
}
/* 相对 base 的路径分量数（深度口径与 v1_walk maxdepth 对齐）。 */
static int rel_components(const char *base, const char *path)
{
    size_t bl = strlen(base);
    if (strncmp(path, base, bl) != 0 || path[bl] != '/') return 999;
    int n = 1;
    for (const char *p = path + bl + 1; *p; p++)
        if (*p == '/') n++;
    return n;
}
/* deep14 C 速度：三集合单趟合并——union 目录各走一次（旧实现
 * 集合1/2/3 分别遍历，/home 走 3 次、全表 20 次），条目按深度
 * 分别套集合2（≤5）/集合3（/home ≤3 游戏目录）判据。返回截断旗。 */
static int suspicious_collect(struct strvec *hits)
{
    const char *raw = cfg_get("linux.files", "suspicious_scan_dirs");
    if (raw && !*raw) return 0;
    int truncated = 0;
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
    static const char *const namedirs[] = {
        "/home", "/root", "/srv", "/opt", "/usr/local", "/tmp", "/var/tmp",
        "/dev/shm", "/usr/games", NULL
    };
    struct strvec union_dirs = {0};
    struct strvec in_set1 = {0}; /* 与 union_dirs 同序的 "1"/"0" */
    for (int d = 0; d < nd; d++) {
        if (!list_has(union_dirs.v, (int)union_dirs.n, dirs[d])) {
            sv_push_dup(&union_dirs, dirs[d]);
            sv_push_dup(&in_set1, "1");
        }
    }
    for (int d = 0; namedirs[d]; d++)
        if (!list_has(union_dirs.v, (int)union_dirs.n, namedirs[d])) {
            sv_push_dup(&union_dirs, namedirs[d]);
            sv_push_dup(&in_set1, "0");
        }
    for (size_t d = 0; d < union_dirs.n && (int)hits->n < 100; d++) {
        struct v1_hits wh = {0};
        v1_walk(union_dirs.v[d], 0, excl, nx, &wh, 20000);
        if (wh.truncated || wh.depth_limited) truncated = 1;
        int is_named = list_has((char **)namedirs, 9, union_dirs.v[d]);
        int is_home = strcmp(union_dirs.v[d], "/home") == 0;
        for (int j = 0; j < wh.n && (int)hits->n < 100; j++) {
            if (suspicious_is_own_tool(wh.v[j].orig)) continue;
            const char *base = strrchr(wh.v[j].orig, '/');
            base = base ? base + 1 : wh.v[j].orig;
            int rel = rel_components(union_dirs.v[d], wh.v[j].orig);
            if (wh.v[j].is_dir) {
                if (is_home && rel <= 3 &&
                    (strcmp(base, "Trash") == 0 || strcmp(base, "Games") == 0 ||
                     strcmp(base, "2048") == 0 || fnmatch_ci("*minecraft*", base)) &&
                    !list_has(hits->v, (int)hits->n, wh.v[j].orig))
                    sv_push_dup(hits, wh.v[j].orig);
                continue;
            }
            int hit = 0;
            if (in_set1.v[d][0] == '1' &&
                (wh.v[j].is_link || wh.v[j].size < maxkb * 1024)) {
                const char *dot = strrchr(base, '.');
                if (dot && dot != base) {
                    char ext[16];
                    snprintf(ext, sizeof(ext), "%s", dot + 1);
                    str_lower(ext);
                    if (list_has(exts, ne, ext)) hit = 1;
                }
            }
            if (!hit && is_named && rel <= 5)
                for (size_t k = 0; k < globs.n; k++)
                    if (fnmatch(globs.v[k], base, 0) == 0) { hit = 1; break; }
            if (hit && !list_has(hits->v, (int)hits->n, wh.v[j].orig))
                sv_push_dup(hits, wh.v[j].orig);
        }
        v1_hits_free(&wh);
    }
    sv_free(&union_dirs);
    sv_free(&in_set1);
    cfg_free_list(dirs, nd); cfg_free_list(exts, ne); cfg_free_list(names, nn2);
    cfg_free_list(excl, nx); cfg_free_list(loose, nl);
    sv_free(&globs);
    return truncated;
}

static int scan_suspicious_files(struct findings *out)
{
    const char *raw = cfg_get("linux.files", "suspicious_scan_dirs");
    if (raw && !*raw) {
        findings_add(out, F_PASS, "未配置扫描目录（suspicious_scan_dirs 为空），跳过");
        return 0;
    }
    struct strvec hits = {0};
    int truncated = suspicious_collect(&hits);
    if (hits.n) {
        char *j = cap_join(hits.v, (int)hits.n, 10);
        findings_add(out, F_FAIL, "发现可疑/敏感文件 %d 个（上限 100，修复后请复扫）：%s", (int)hits.n, j);
        free(j);
    } else if (truncated) {
        findings_add(out, F_WARN, "可疑文件扫描已截断（单根 20000 条目上限），结果可能不完整，不得计通过");
    } else {
        findings_add(out, F_PASS, "扫描目录内无可疑文件");
    }
    if (truncated && hits.n)
        findings_add(out, F_WARN, "可疑文件扫描已截断（单根 20000 条目上限），实际可能更多");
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
        if (suspicious_is_own_tool(hits.v[i])) continue;
        char *rp = rp_alloc(hits.v[i]);
        txn_queue_quarantine_independent(t, rp);
        free(rp);
        queued = 1;
    }
    sv_free(&hits);
    return queued ? 0 : 2;
}


/* ================= v1-59. symlinks 符号链接检查 ================= */
static const char *const DEF_SYMLINK_DIRS[] = {"/etc", "/usr/local", "/opt", NULL};

/* deep14 C 失效链接清理口径：/etc/alternatives 由 update-alternatives
 * 管理不删；目标在 /proc//sys//dev 的运行时链接不算失效不删；
 * 其余系统目录失效链接 fix 在 destructive 门内删除（上限 50）。
 * 返回截断旗（单根 20000 上限，截断不得假 PASS）。 */
static int symlink_broken_removable(const char *orig, const char *target)
{
    if (strncmp(orig, "/etc/alternatives/", 18) == 0) return 0;
    if (strncmp(target, "/proc/", 6) == 0 ||
        strncmp(target, "/sys/", 5) == 0 ||
        strncmp(target, "/dev/", 5) == 0) return 0;
    return 1;
}
static int symlink_collect(struct strvec *broken, struct strvec *susp)
{
    int truncated = 0;
    int nd = 0;
    char **dirs = load_list_or("linux.files", "symlink_scan_dirs", DEF_SYMLINK_DIRS, &nd);
    for (int d = 0; d < nd; d++) {
        struct v1_hits wh = {0};
        v1_walk(dirs[d], 0, NULL, 0, &wh, 20000);
        if (wh.truncated || wh.depth_limited) truncated = 1;
        for (int j = 0; j < wh.n; j++) {
            if (!wh.v[j].is_link) continue;
            if (!symlink_broken_removable(wh.v[j].orig, wh.v[j].target) &&
                strncmp(wh.v[j].target, "/tmp/", 5) != 0 &&
                strncmp(wh.v[j].target, "/home/", 6) != 0 &&
                strncmp(wh.v[j].target, "/dev/shm/", 9) != 0)
                continue;
            char *rp = rp_alloc(wh.v[j].orig);
            struct stat st;
            if (stat(rp, &st) != 0 && (int)broken->n < 50 &&
                symlink_broken_removable(wh.v[j].orig, wh.v[j].target))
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
    return truncated;
}

static int scan_symlinks(struct findings *out)
{
    struct strvec broken = {0}, susp = {0};
    int truncated = symlink_collect(&broken, &susp);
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
    if (truncated)
        findings_add(out, F_WARN, "符号链接扫描已截断（单根 20000 条目上限），结果可能不完整");
    else if (!susp.n && !broken.n)
        findings_add(out, F_PASS, "系统目录符号链接正常");
    else if (!susp.n)
        findings_add(out, F_PASS, "无可劫持符号链接（失效链接见上，destructive 开启后 fix 清理）");
    sv_free(&broken); sv_free(&susp);
    return 0;
}

static int fix_symlinks(struct txn *t)
{
    if (!ccs_destructive_gate_class("files")) return gate_skip_destructive();
    struct strvec broken = {0}, susp = {0};
    symlink_collect(&broken, &susp);
    int queued = 0;
    for (size_t i = 0; i < broken.n; i++) {
        if (list_has(susp.v, (int)susp.n, broken.v[i])) continue;
        char *rp = rp_alloc(broken.v[i]);
        q_step3(t, "rm", "-f", rp, ONFAIL_ABORT, 1);
        free(rp);
        queued = 1;
    }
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
