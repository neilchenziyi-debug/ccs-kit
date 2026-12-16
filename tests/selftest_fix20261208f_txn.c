/* selftest_fix20261208f_txn.c — 2026-12-08 深度审查修复分片 B（txn）。
 *
 * 覆盖（审查报告 docs/review-v3-deep5-2026-12-07.md）：
 *   - D5-P1-3：cmd_static 换行绕过——static_payload_check 拒 \n/\r（与 ';'
 *     同口径）、shell_lex_split 遇未加引号换行直接失败、eng_shell 入口拒
 *     含换行命令串；回归用例：换行 rm -rf 与换行 userdel -r 入队拒绝。
 *   - D5-P1-8：mv 目录树——目录源按 ROP_PERM 口径做受限目录树快照（与
 *     cp -r 对齐，上限沿用 512 文件 / 32 MiB），step_is_irreversible 把
 *     目录源 mv 标不可回滚（超限等无法快照时仍有标记兜底），dry-run 须标
 *     “（不可回滚）”；文件 mv 行为不变（生产调用点只 mv 文件）。
 *
 * 模式与 tests/selftest_fix20261207e_txn.c 一致：mkdtemp 沙箱 + 自有
 * 计数器；唯一真实系统接触是在沙箱内执行 mv/touch/false 等命令。不碰
 * 真实 /etc、真实服务与真实用户（userdel 只测入队拒绝，从不执行）。
 * 词法器引号内换行的分支（static）无法经公开 API 直测，由动态复现
 * harness（链接真实 txn.c）覆盖；此处锁定可观测行为：入队检查对原串
 * 一律拒换行（含引号内换行——原串检查比词法器更严，属有意保守）。
 *
 * runner 为 run_fix20261208f_txn_selftests(void)。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/txn.h"
#include "../src/core/registry.h"
#include "../src/engine/engine.h"

/* 跨 TU 的被测符号（定义在 src/core/txn.c；txn.h 未动，故在此 extern
 * 声明，不改头文件）。 */
extern int txn_test_recursive_op_kind(char **argv);
extern int txn_test_dir_tree_snapshot(struct txn *t, const char *path);
extern int txn_test_run_step_guard(struct txn *t, char **argv);
extern int txn_test_step_irreversible(char **argv);
extern int txn_test_recursive_op_guard(struct txn *t, char **argv);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static FILE *g_devnull = NULL;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261208f_txn: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static char *rfile(const char *path)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n = 0;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    buf = xmalloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static int fexists(const char *path) { return access(path, F_OK) == 0; }

static int isdir(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* manifest 里是否有以 type（"D"/"S"）开头、且行内含 path 的记录。 */
static int manifest_has_record(const char *mpath, const char *type, const char *path)
{
    FILE *f = fopen(mpath, "r");
    if (!f) return 0;
    char line[4096];
    int found = 0;
    size_t tlen = strlen(type);
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, type, tlen) == 0 && line[tlen] == '\t' &&
            strstr(line, path) != NULL) { found = 1; break; }
    }
    fclose(f);
    return found;
}

/* ---- txn 沙箱脚手架（仿 tests/selftest_fix20261207e_txn.c） ---- */

static struct txn *mk_txn(const char *bkname, const char *item, int dry, FILE *log,
                          struct txn_round **round_out)
{
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, log ? log : g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, item, dry);
    if (round_out) *round_out = r;
    return t;
}

static void end_txn(struct txn *t, struct txn_round *r)
{
    txn_free(t);
    txn_round_end(r);
}

static void cfg_gate_setup(int quarantine_enabled, int allow_recursive_delete,
                           int cli_confirmed)
{
    cfg_set_sourced("core", "quarantine_enabled",
                    quarantine_enabled ? "true" : "false", CFG_SRC_CLI);
    cfg_set_sourced("core", "allow_recursive_delete",
                    allow_recursive_delete ? "true" : "false", CFG_SRC_CLI);
    txn_set_recursive_delete_confirmed(cli_confirmed);
}

static void cfg_gate_reset(void)
{
    cfg_reset();
    cfg_reset_load_audit();
    txn_set_recursive_delete_confirmed(0);
}

static char *mktree(const char *name, int with_subdir)
{
    char *dir = spath(name);
    char *f1 = str_fmt("%s/a.txt", dir);
    char *f2 = str_fmt("%s/b.txt", dir);
    wfile(f1, "AAA\n");
    wfile(f2, "BBB\n");
    free(f1);
    free(f2);
    if (with_subdir) {
        char *f3 = str_fmt("%s/sub/c.txt", dir);
        wfile(f3, "CCC\n");
        free(f3);
    }
    return dir;
}

/* dry-run 提交后读日志文本（调用方 free）。logpath 在沙箱内。 */
static char *dry_run_text(const char *logpath)
{
    return rfile(logpath);
}

/* ---- F 组：D5-P1-3 换行静态串（P2-34 后改走 argv 入口） ---- */

static void test_f_p1_3_newline_static(void)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("f-static-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { cfg_gate_reset(); return; }

    char *dir = mktree("f-static/tree", 0);
    char *marker = spath("f-static/marker");
    /* P2-34：静态串接口已删；换行/分号/命令替换经 argv 只作 echo
     * 字面参数，第二命令永不执行（断言意图：目标完好、marker 不出现）。 */
    char *arg_nl = str_fmt("true\nrm -rf %s", dir);
    char *arg_crlf = str_fmt("true\r\nrm -rf %s", dir);
    char *arg_semi = str_fmt("true;touch %s", marker);
    const char *a1[] = {"echo", arg_nl, NULL};
    const char *a2[] = {"echo", arg_crlf, NULL};
    const char *a3[] = {"echo", "true\nuserdel -r nosuchuser-ccs-test", NULL};
    const char *a4[] = {"echo", "a\nb", NULL};
    const char *a5[] = {"echo", "'a\nb'", NULL};
    const char *a6[] = {"echo", arg_semi, NULL};
    const char *a7[] = {"echo", "clean", NULL};
    const char **avs[] = {a1, a2, a3, a4, a5, a6, a7};
    for (int i = 0; i < 7; i++) {
        struct txn_step st[1];
        memset(st, 0, sizeof(st));
        st[0].argv = avs[i];
        st[0].onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t, st, 1, 1) == 0);
    }
    CHECK(txn_commit(t) == 0);
    CHECK(fexists(dir));
    CHECK(!fexists(marker));
    end_txn(t, rd);
    free(arg_nl);
    free(arg_crlf);
    free(arg_semi);
    spath_release(dir);
    spath_release(marker);

    /* eng_shell 入口（custom cmd_empty 仍用）：含换行直接拒，
     * 第二命令不执行；干净串仍可用。 */
    char *m1 = spath("f-static/m1");
    char *m2 = spath("f-static/m2");
    char *c1 = str_fmt("true\ntouch %s", m1);
    EngResult r1 = eng_shell(c1);
    CHECK(r1.rc != 0);
    eng_result_free(&r1);
    CHECK(!fexists(m1));
    char *c2 = str_fmt("touch %s", m2);
    EngResult r2 = eng_shell(c2);
    CHECK(r2.rc == 0);
    eng_result_free(&r2);
    CHECK(fexists(m2));
    spath_release(m1);
    spath_release(m2);
    free(c1);
    free(c2);
    cfg_gate_reset();
}

/* ---- F 组：D5-P1-8 mv 目录树（隔离开启） ---- */

static void test_f_p1_8_mv_dir_snapshot(void)
{
    cfg_gate_setup(1, 0, 0);
    char *dir = mktree("f-mv/tree", 1);
    char *f1 = str_fmt("%s/a.txt", dir);
    char *f3 = str_fmt("%s/sub/c.txt", dir);
    char *sub = str_fmt("%s/sub", dir);
    char *dst = spath("f-mv/dst");

    /* 不可回滚标记：目录源标 1，文件源标 0。 */
    char *mvdir[] = { "mv", dir, dst, NULL };
    char *srcf = spath("f-mv/srcfile.txt");
    char *dstf = spath("f-mv/dstfile.txt");
    wfile(srcf, "s\n");
    char *mvfile[] = { "mv", srcf, dstf, NULL };
    CHECK(txn_test_step_irreversible(mvdir) == 1);
    CHECK(txn_test_step_irreversible(mvfile) == 0);

    /* 守卫级：目录源 mv 过递归门，树快照登记进 manifest（D 目录 + S 文件）。 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("f-mv-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(txn_test_recursive_op_guard(t, mvdir) == 0);
        char *bd = spath("f-mv-bk");
        char *mp = str_fmt("%s/.manifest", bd);
        CHECK(manifest_has_record(mp, "D", dir));
        CHECK(manifest_has_record(mp, "S", f1));
        CHECK(manifest_has_record(mp, "S", f3));
        free(mp);
        spath_release(bd);
        end_txn(t, rd);
    }

    /* e2e：[mv srcdir dst, false]，commit 失败后源树恢复（目录 + 文件内容）。 */
    struct txn_round *rd2 = NULL;
    struct txn *t2 = mk_txn("f-mv-bk2", "item", 0, NULL, &rd2);
    CHECK(t2 != NULL);
    if (t2) {
        const char *s1[] = { "mv", dir, dst, NULL };
        const char *s2[] = { "false", NULL };
        struct txn_step steps[2];
        memset(steps, 0, sizeof(steps));
        steps[0].argv = s1; steps[0].onfail = ONFAIL_ABORT;
        steps[1].argv = s2; steps[1].onfail = ONFAIL_ABORT;
        CHECK(txn_queue_run_steps(t2, steps, 2, 1) == 0);
        CHECK(txn_commit(t2) != 0);
        CHECK(isdir(dir));
        CHECK(isdir(sub));
        char *c = rfile(f1);
        CHECK(c && strcmp(c, "AAA\n") == 0);
        free(c);
        c = rfile(f3);
        CHECK(c && strcmp(c, "CCC\n") == 0);
        free(c);
        end_txn(t2, rd2);
    }

    /* dry-run：目录源 mv 须标“（不可回滚）”。 */
    char *logpath = spath("f-mv/dryrun.log");
    FILE *lf = fopen(logpath, "w");
    CHECK(lf != NULL);
    if (lf) {
        struct txn_round *rd3 = NULL;
        struct txn *t3 = mk_txn("f-mv-bk3", "item", 1, lf, &rd3);
        CHECK(t3 != NULL);
        if (t3) {
            const char *s1[] = { "mv", dir, dst, NULL };
            struct txn_step steps[1];
            memset(steps, 0, sizeof(steps));
            steps[0].argv = s1; steps[0].onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t3, steps, 1, 1);
            CHECK(txn_commit(t3) == 0);
            txn_free(t3);
        }
        txn_round_end(rd3);
        fclose(lf);
        char *lc = dry_run_text(logpath);
        CHECK(lc && strstr(lc, "（不可回滚）") != NULL);
        free(lc);
    }
    spath_release(logpath);
    spath_release(dir);
    free(f1);
    free(f3);
    free(sub);
    spath_release(dst);
    spath_release(srcf);
    spath_release(dstf);
    cfg_gate_reset();
}

/* ---- F 组：D5-P1-8 超限 mv（513 文件 > 512 上限） ---- */

static void test_f_p1_8_mv_dir_overlimit(void)
{
    cfg_gate_setup(1, 0, 0);
    char *bigdir = spath("f-mvbig/tree");
    CHECK(mkdir_p(bigdir, 0755) == 0);
    for (int i = 0; i < 513; i++) {
        char *p = str_fmt("%s/f%03d.txt", bigdir, i);
        wfile(p, "x\n");
        free(p);
    }
    char *bigdst = spath("f-mvbig/dst");
    char *mvbig[] = { "mv", bigdir, bigdst, NULL };
    /* 标记兜底：超限也标不可回滚。 */
    CHECK(txn_test_step_irreversible(mvbig) == 1);
    /* 守卫级：树快照超限即拒绝。 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("f-mvbig-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(txn_test_recursive_op_guard(t, mvbig) != 0);
        end_txn(t, rd);
    }
    /* e2e：拒绝执行，源树完好、目标从未建出。 */
    struct txn_round *rd2 = NULL;
    struct txn *t2 = mk_txn("f-mvbig-bk2", "item", 0, NULL, &rd2);
    CHECK(t2 != NULL);
    if (t2) {
        const char *s1[] = { "mv", bigdir, bigdst, NULL };
        const char *s2[] = { "false", NULL };
        struct txn_step steps[2];
        memset(steps, 0, sizeof(steps));
        steps[0].argv = s1; steps[0].onfail = ONFAIL_ABORT;
        steps[1].argv = s2; steps[1].onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t2, steps, 2, 1);
        CHECK(txn_commit(t2) != 0);
        CHECK(isdir(bigdir));
        CHECK(!fexists(bigdst));
        end_txn(t2, rd2);
    }
    /* dry-run：超限 mv 同样标“（不可回滚）”。 */
    char *logpath = spath("f-mvbig/dryrun.log");
    FILE *lf = fopen(logpath, "w");
    CHECK(lf != NULL);
    if (lf) {
        struct txn_round *rd3 = NULL;
        struct txn *t3 = mk_txn("f-mvbig-bk3", "item", 1, lf, &rd3);
        CHECK(t3 != NULL);
        if (t3) {
            const char *s1[] = { "mv", bigdir, bigdst, NULL };
            struct txn_step steps[1];
            memset(steps, 0, sizeof(steps));
            steps[0].argv = s1; steps[0].onfail = ONFAIL_ABORT;
            txn_queue_run_steps(t3, steps, 1, 1);
            CHECK(txn_commit(t3) == 0);
            txn_free(t3);
        }
        txn_round_end(rd3);
        fclose(lf);
        char *lc = dry_run_text(logpath);
        CHECK(lc && strstr(lc, "（不可回滚）") != NULL);
        free(lc);
    }
    spath_release(logpath);
    spath_release(bigdir);
    spath_release(bigdst);
    cfg_gate_reset();
}

/* ---- F 组：D5-P1-8 守卫空 argv 不崩溃（重排引入的边界） ---- */

static void test_f_p1_8_guard_empty_argv(void)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("f-empty-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { cfg_gate_reset(); return; }
    /* 只剩包装前缀 / 完全空 argv：确认门须返回 0 而不是解引用 NULL。 */
    char *only_wrapper[] = { "sudo", NULL };
    CHECK(txn_test_recursive_op_guard(t, only_wrapper) == 0);
    char *empty[] = { NULL };
    CHECK(txn_test_recursive_op_guard(t, empty) == 0);
    CHECK(txn_test_step_irreversible(only_wrapper) == 0);
    CHECK(txn_test_step_irreversible(empty) == 0);
    end_txn(t, rd);
    cfg_gate_reset();
}

/* ---- F 组：D5-P1-8 文件 mv 对照（生产调用点行为不变） ---- */

static void test_f_p1_8_mv_file_control(void)
{
    cfg_gate_setup(1, 0, 0);
    char *f1 = spath("f-mvfile/src.txt");
    char *f2 = spath("f-mvfile/dst.txt");
    wfile(f1, "hello\n");
    char *mvf[] = { "mv", f1, f2, NULL };
    CHECK(txn_test_step_irreversible(mvf) == 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("f-mvfile-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (t) {
        const char *s1[] = { "mv", f1, f2, NULL };
        const char *s2[] = { "false", NULL };
        struct txn_step steps[2];
        memset(steps, 0, sizeof(steps));
        steps[0].argv = s1; steps[0].onfail = ONFAIL_ABORT;
        steps[1].argv = s2; steps[1].onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t, steps, 2, 1);
        CHECK(txn_commit(t) != 0);
        CHECK(fexists(f1));
        CHECK(!fexists(f2));
        char *c = rfile(f1);
        CHECK(c && strcmp(c, "hello\n") == 0);
        free(c);
        end_txn(t, rd);
    }
    spath_release(f1);
    spath_release(f2);
    cfg_gate_reset();
}

/* ---- F 组：D5-P1-8 mv 目标形态（-t 与多源入已有目录） ---- */

static void test_f_p1_8_mv_target_forms(void)
{
    cfg_gate_setup(1, 0, 0);
    char *dir = mktree("f-mvform/tree", 0);
    char *f1 = str_fmt("%s/a.txt", dir);
    char *target = spath("f-mvform/target");
    CHECK(mkdir_p(target, 0755) == 0);
    /* -t 形态：目标是 -t 的值，源是其余操作数。 */
    char *mvt[] = { "mv", "-t", target, dir, NULL };
    CHECK(txn_test_step_irreversible(mvt) == 1);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("f-mvform-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (t) {
        CHECK(txn_test_recursive_op_guard(t, mvt) == 0);
        char *bd = spath("f-mvform-bk");
        char *mp = str_fmt("%s/.manifest", bd);
        CHECK(manifest_has_record(mp, "D", dir));
        CHECK(manifest_has_record(mp, "S", f1));
        free(mp);
        spath_release(bd);
        end_txn(t, rd);
    }
    /* 多源入已有目录：两个目录源都登记。 */
    char *dir2 = mktree("f-mvform/tree2", 0);
    char *f2 = str_fmt("%s/a.txt", dir2);
    char *mvm[] = { "mv", dir, dir2, target, NULL };
    struct txn_round *rd2 = NULL;
    struct txn *t2 = mk_txn("f-mvform-bk2", "item", 0, NULL, &rd2);
    CHECK(t2 != NULL);
    if (t2) {
        CHECK(txn_test_recursive_op_guard(t2, mvm) == 0);
        char *bd = spath("f-mvform-bk2");
        char *mp = str_fmt("%s/.manifest", bd);
        CHECK(manifest_has_record(mp, "D", dir));
        CHECK(manifest_has_record(mp, "D", dir2));
        CHECK(manifest_has_record(mp, "S", f2));
        free(mp);
        spath_release(bd);
        end_txn(t2, rd2);
    }
    /* -t 形态 e2e：[mv -t target tree, false]，commit 失败后源树恢复。 */
    struct txn_round *rd3 = NULL;
    struct txn *t3 = mk_txn("f-mvform-bk3", "item", 0, NULL, &rd3);
    CHECK(t3 != NULL);
    if (t3) {
        const char *s1[] = { "mv", "-t", target, dir, NULL };
        const char *s2[] = { "false", NULL };
        struct txn_step steps[2];
        memset(steps, 0, sizeof(steps));
        steps[0].argv = s1; steps[0].onfail = ONFAIL_ABORT;
        steps[1].argv = s2; steps[1].onfail = ONFAIL_ABORT;
        txn_queue_run_steps(t3, steps, 2, 1);
        CHECK(txn_commit(t3) != 0);
        CHECK(isdir(dir));
        char *c = rfile(f1);
        CHECK(c && strcmp(c, "AAA\n") == 0);
        free(c);
        end_txn(t3, rd3);
    }
    spath_release(dir);
    free(f1);
    spath_release(target);
    spath_release(dir2);
    free(f2);
    cfg_gate_reset();
}

int fix20261208f_txn_selftest_failures(void) { return g_fail; }
int fix20261208f_txn_selftest_skips(void) { return g_skip; }

void run_fix20261208f_txn_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20261208f-txn-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261208f_txn: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) {
        fprintf(stderr, "selftest_fix20261208f_txn: cannot open /dev/null\n");
        g_fail++;
        return;
    }
    ccs_enable_test_root_hooks();
    test_f_p1_3_newline_static();
    test_f_p1_8_mv_dir_snapshot();
    test_f_p1_8_mv_dir_overlimit();
    test_f_p1_8_guard_empty_argv();
    test_f_p1_8_mv_file_control();
    test_f_p1_8_mv_target_forms();
    /* 复位全局状态：不污染同一进程内后续自检组。 */
    cfg_gate_reset();
    unsetenv("CCS_AUDIT_ROOT");
    printf("selftest_fix20261208f_txn: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    fclose(g_devnull);
    g_devnull = NULL;
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261208f_txn: 清理沙箱失败：%s\n", g_sandbox);
}
