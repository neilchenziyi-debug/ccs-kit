/* selftest_fix20261209j_small.c — deep7 分片 C（F3/F4/F5）回归自检
 *（审查报告 docs/review-v3-deep7-2026-12-09.md §F3/F4/F5，分片 C）。
 *
 * F3（DEBIAN_FRONTEND 失效回归）：eng_pkg_install 原先在父进程
 * setenv("DEBIAN_FRONTEND","noninteractive")，但 D5-P1-2 后子进程走
 * execve + 严格环境白名单，该变量永远到不了 apt-get。修复：白名单
 * 固定纳入 DEBIAN_FRONTEND=noninteractive（envp 5→6 槽），父进程
 * setenv 死代码删掉。本组直接读子进程 env（eng_shell_argv 跑
 * /bin/sh -c env）证明：父进程未设时子进程仍带固定值；父进程设
 * 恶意值（interactive）时子进程仍得固定值、父值不透传。
 *
 * F4（guesser.c 越界读）：gr_pattern_browser 里 cand[1]/cand[2]
 * 的 Windows 盘符分支在短 detail 下越界。修复：先判长度再索引。
 * 真实收集路径里 detail 恒为整行/SQL 行或 http(s) URL，<3 字符
 * 的 cand 本就不可达（见文件头注释），故本组走真实收集路径喂
 * 可达的最短边界：Chrome History 用真实 SQLite 库（sqlite3 CLI
 * 建），含 url='.sh'（3 字符，可疑扩展名最短形态）、'x'、''
 * 三行（时间 NULL、标题空，detail 行即 "\t<url>\t"）；另加一个
 * strings 回退 profile，含 12 字符最短 URL https://b.sh。断言
 * guesser --pattern browser_download 正常返回、含 .sh 候选；ASan
 * 下守卫分支内的任何越界读都会直接失败。
 *
 * F5（detect.c 溢出守卫）：cr->n_cond = n_top + n_any 在 int 溢出
 * 时回绕，cond_hit 按回绕长度分配、后续按真实下标写即堆越界。
 * 修复：相加前溢出守卫，溢出时 fail-closed（不分配、不求值，整轮
 * 返回 -1）。单份配置到不了溢出（parse_detect_key 拦 idx > 4096），
 * 故本组不走配置层，直接构造 struct profile（n_detect/n_detect_any
 * 取 INT_MAX），在 detect_select 层验证：单候选溢出、双候选溢出、
 * 溢出在第二候选（首候选已分配的 cond_hit 须随整轮失败释放）、
 * 小计数对照正常走通。
 *
 * 约定与 tests/selftest_fix20261208g_n4.c 一致：mkdtemp 沙箱 +
 * CCS_AUDIT_ROOT 假根（进出保存/恢复环境变量），自有计数器。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/core/detect.h"
#include "../src/core/facts.h"
#include "../src/core/guesser.h"
#include "../src/core/profile.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static int g_cfgseq = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define CHECK_LINUX(cond) do { \
    if (eng_probe()->os != OS_LINUX) { \
        g_skip++; printf("SKIP %s:%d (non-Linux)\n", __func__, __LINE__); \
    } else if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int fix20261209j_small_selftest_failures(void) { return g_fail; }
int fix20261209j_small_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261209j_small: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "jcfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) {
        fprintf(stderr, "selftest_fix20261209j_small: cfg_load failed\n");
        exit(1);
    }
    spath_release(p);
}

static char *capture_guesser(int argc, char **argv, int *rc_out)
{
    FILE *tmp = tmpfile();
    if (!tmp) { fprintf(stderr, "selftest_fix20261209j_small: tmpfile failed\n"); exit(1); }
    int rc = guesser_cmd(argc, argv, tmp);
    if (rc_out) *rc_out = rc;
    rewind(tmp);
    struct sbuf sb;
    sb_init(&sb);
    char buf[4096];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), tmp)) > 0) sb_addn(&sb, buf, r);
    fclose(tmp);
    return sb.buf;
}

/* ================= F3：DEBIAN_FRONTEND 到达子进程 ================= */

static void test_f3_debian_frontend(void)
{
#ifndef _WIN32
    char *saved = getenv("DEBIAN_FRONTEND") ? xstrdup(getenv("DEBIAN_FRONTEND")) : NULL;
    const char *av[] = { "/bin/sh", "-c", "env", NULL };

    /* 父进程未设：子进程仍带固定值（白名单固定纳入，非继承）。 */
    unsetenv("DEBIAN_FRONTEND");
    ccs_set_test_root_hooks(0);
    EngResult r = eng_shell_argv(av);
    ccs_set_test_root_hooks(1);
    CHECK(r.rc == 0 && r.out != NULL);
    CHECK(r.out && strstr(r.out, "DEBIAN_FRONTEND=noninteractive") != NULL);
    CHECK(r.out && strstr(r.out, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") != NULL);
    CHECK(r.out && strstr(r.out, "LC_ALL=C") != NULL);
    eng_result_free(&r);

    /* 父进程设恶意值：子进程仍得固定值，父值不透传。 */
    setenv("DEBIAN_FRONTEND", "interactive", 1);
    ccs_set_test_root_hooks(0);
    r = eng_shell_argv(av);
    ccs_set_test_root_hooks(1);
    CHECK(r.rc == 0 && r.out != NULL);
    CHECK(r.out && strstr(r.out, "DEBIAN_FRONTEND=noninteractive") != NULL);
    CHECK(r.out && strstr(r.out, "DEBIAN_FRONTEND=interactive") == NULL);
    eng_result_free(&r);

    if (saved) setenv("DEBIAN_FRONTEND", saved, 1);
    else unsetenv("DEBIAN_FRONTEND");
    free(saved);
#endif
}

/* ================= F4：浏览器短 detail 不崩 ================= */

/* 用 sqlite3 CLI 建真实 Chrome History 库（urls 表；时间 NULL、
 * 标题空，detail 行即 "\t<url>\t"）。sqlite3 不可用时返回 -1。 */
static int build_history_db(const char *dbpath)
{
    if (system("command -v sqlite3 >/dev/null 2>&1") != 0) return -1;
    char *sql = spath("hist.sql");
    wfile(sql, "CREATE TABLE urls(last_visit_time INTEGER, url TEXT, title TEXT);\n"
               "INSERT INTO urls VALUES (NULL, '.sh', '');\n"
               "INSERT INTO urls VALUES (NULL, 'x', '');\n"
               "INSERT INTO urls VALUES (NULL, '', '');\n"
               "INSERT INTO urls VALUES (NULL, 'https://e.example/a.sh', 't');\n");
    char *cmd = str_fmt("sqlite3 '%s' < '%s'", dbpath, sql);
    int rc = system(cmd);
    free(cmd);
    spath_release(sql);
    return rc == 0 ? 0 : -1;
}

static void test_f4_browser_short_detail(void)
{
#ifndef _WIN32
    cfg_reset();
    set_cfg("[profile.effective]\n"
            "checks.scenario_baseline.expected_values.expected_users = alice\n");
    char *p = spath("etc/passwd");
    wfile(p, "root:x:0:0:root:/root:/bin/bash\n"
             "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
             "athorne:x:1001:1001:Athorne:/home/athorne:/bin/bash\n");
    spath_release(p);

    /* sqlite 路径：最短可疑 detail（'.sh'）+ 1 字符 + 空串。 */
    p = spath("home/athorne/.config/google-chrome/Default/History");
    {
        char *dir = xstrdup(p);
        char *slash = strrchr(dir, '/');
        if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
        free(dir);
    }
    if (build_history_db(p) != 0) {
        SKIP("sqlite3 CLI 不可用，跳过 sqlite 路径（strings 回退仍测）");
        remove(p);
        wfile(p, "SQLite format 3 garbage https://b.sh end\n");
    }
    spath_release(p);
    /* strings 回退路径：第二个 profile 用非库文件，含 12 字符最短 URL。 */
    p = spath("home/athorne/.config/google-chrome/Default2/History");
    wfile(p, "SQLite format 3 garbage https://b.sh end\n");
    spath_release(p);

    char *argv[] = { "--pattern", "browser_download", "--limit", "5", NULL };
    int rc = -1;
    char *out = capture_guesser(4, argv, &rc);
    CHECK(rc == 0);
    CHECK(contains(out, "pattern: browser_download"));
    /* .sh 候选（sqlite 行与 strings 行至少其一）走过守卫分支并产出。 */
    CHECK(contains(out, ".sh"));
    free(out);
#endif
}

/* ================= F5：detect_select 溢出守卫 ================= */

static struct detect_pred mk_pred(int kind, char *target)
{
    struct detect_pred p;
    memset(&p, 0, sizeof(p));
    p.kind = kind;
    p.target = target;
    return p;
}

static struct profile mk_profile(char *name,
                                 struct detect_pred *det, int n_det,
                                 struct detect_pred *any, int n_any)
{
    struct profile pr;
    memset(&pr, 0, sizeof(pr));
    pr.name = name;
    pr.detect = det;
    pr.n_detect = n_det;
    pr.detect_any = any;
    pr.n_detect_any = n_any;
    return pr;
}

static void test_f5_detect_overflow(void)
{
    struct fact_set *fs = facts_collect();
    struct detect_select_result res;
    struct detect_pred pa[1], pb[1];

    /* 溢出：INT_MAX + 1 → -1，out 清零，不分配、不求值。 */
    struct profile p_big = mk_profile("big", NULL, INT_MAX, NULL, 1);
    const struct profile *c1[1] = { &p_big };
    CHECK(detect_select(c1, 1, fs, &res) == -1);
    CHECK(res.cands == NULL && res.n_cands == 0 && res.selected == NULL && res.ambiguous == 0);
    detect_select_result_free(&res);

    /* 溢出：INT_MAX + INT_MAX → -1。 */
    struct profile p_big2 = mk_profile("big2", NULL, INT_MAX, NULL, INT_MAX);
    const struct profile *c2[1] = { &p_big2 };
    CHECK(detect_select(c2, 1, fs, &res) == -1);
    CHECK(res.cands == NULL && res.n_cands == 0);
    detect_select_result_free(&res);

    /* 溢出在第二候选：首候选已分配的 cond_hit 须随整轮失败释放
     *（ASan 漏检会报；此处只断言 out 已清零）。 */
    pa[0] = mk_pred(2, "os.name");
    pa[0].expect = "Linux";
    struct profile p_ok = mk_profile("ok", pa, 1, NULL, 0);
    const struct profile *c3[2] = { &p_ok, &p_big };
    CHECK(detect_select(c3, 2, fs, &res) == -1);
    CHECK(res.cands == NULL && res.n_cands == 0);
    detect_select_result_free(&res);

    /* 对照：小计数正常走通，n_cond = 2（事实相关断言只在 Linux 下钉死）。 */
    pb[0] = mk_pred(2, "os.name");
    pb[0].expect = "NoSuchOS";
    struct profile p_small = mk_profile("small", pa, 1, pb, 1);
    const struct profile *c4[1] = { &p_small };
    CHECK(detect_select(c4, 1, fs, &res) == 0);
    CHECK(res.n_cands == 1 && res.cands[0].n_cond == 2);
    CHECK(res.cands[0].cond_hit != NULL);
    CHECK_LINUX(res.cands[0].cond_hit[0] == 1 && res.cands[0].cond_hit[1] == 0);
    CHECK_LINUX(res.cands[0].matched == 0);
    detect_select_result_free(&res);

    facts_free(fs);
}

void run_fix20261209j_small_selftests(void)
{
    char tmpl[] = "/tmp/fix20261209j-small-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261209j_small: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    const char *old = getenv("CCS_AUDIT_ROOT");
    char old_root[PATH_MAX];
    int had_old_root = 0;
    if (old) {
        snprintf(old_root, sizeof(old_root), "%s", old);
        had_old_root = 1;
    }
    setenv("CCS_AUDIT_ROOT", g_sandbox, 1);

    test_f3_debian_frontend();
    test_f4_browser_short_detail();
    test_f5_detect_overflow();
    cfg_reset();

    if (had_old_root) setenv("CCS_AUDIT_ROOT", old_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    printf("selftest_fix20261209j_small: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
}
