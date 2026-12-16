/* selftest_fix20261206d_txn.c — 2026-12-06 深度审查修复分片 F 自检。
 *
 * 覆盖：M2（递归删除/递归权限修改确认门 + 受限目录树快照）。
 *   - 递归操作分类（rm -rf / chmod -R / chown -R / find -exec / userdel -r）；
 *   - 默认行为：隔离开启时 rm -rf 照常执行（不拦截默认一键路径）；
 *   - 隔离关闭时：无确认 / 仅配置确认 / 仅 CLI 确认均拒绝执行且目标完好；
 *   - 隔离关闭 + 配置 + CLI 双确认后放行；
 *   - 非递归操作（rm -f）在隔离关闭、无确认时不受门拦截；
 *   - 目录树快照：文件数上限 / 总字节上限超限拒绝；快照内文件可在本项
 *     失败时按文件级快照还原（含被删目录重建）；
 *   - 两处真实 rm -rf 调用点（registry web_root / sshd，假根沙箱）：
 *     隔离关闭+无确认时被拒绝，目标完好；双确认后放行删除。
 *
 * 模式与 tests/selftest_fix20251205_high2.c 一致：mkdtemp 沙箱 + 自有
 * 计数器；唯一真实系统接触是在沙箱内执行 rm/chmod/find 等命令，以及
 * 只读检查真实 /etc/ssh/keys 是否存在（sshd 拒绝测试的对照，绝不写它）。
 * sshd 的 rm -rf 目标已走 RP 前缀（见 checks_v1.c M2 补丁），双确认测试
 * 只删沙箱内的 /etc/ssh/keys，不碰真实路径。
 *
 * 注意：本文件不碰 tests/selftest.c 的注册（由协调员统一做）；
 * runner 为 run_fix20261206d_txn_selftests(void)。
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

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/txn.h"
#include "../src/core/registry.h"

/* 跨 TU 的被测符号（定义在 src/core/txn.c；txn.h 未动，故在此 extern
 * 声明，不改头文件）。 */
extern int txn_test_recursive_op_kind(char **argv);
extern int txn_test_dir_tree_snapshot(struct txn *t, const char *path);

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
    if (!f) { fprintf(stderr, "selftest_fix20261206d_txn: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void wfile_big(const char *path, size_t bytes)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261206d_txn: cannot write %s\n", path); exit(1); }
    static char chunk[65536];
    memset(chunk, 'x', sizeof(chunk));
    size_t left = bytes;
    while (left > 0) {
        size_t n = left < sizeof(chunk) ? left : sizeof(chunk);
        if (fwrite(chunk, 1, n, f) != n) {
            fprintf(stderr, "selftest_fix20261206d_txn: short write %s\n", path);
            exit(1);
        }
        left -= n;
    }
    fclose(f);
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

static int file_mode(const char *path, mode_t *mode_out)
{
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    *mode_out = st.st_mode & 07777;
    return 0;
}

static int file_contains(const char *path, const char *needle)
{
    char *c = rfile(path);
    int found = c && strstr(c, needle) != NULL;
    free(c);
    return found;
}

/* ---- txn 沙箱脚手架（仿 tests/selftest.c 的 mk_txn/end_txn） ---- */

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

static void queue_rm_rf(struct txn *t, const char *path)
{
    const char *av[] = { "rm", "-rf", path, NULL };
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, st, 1, 1);
}

static void queue_rm_f(struct txn *t, const char *path)
{
    const char *av[] = { "rm", "-f", path, NULL };
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, st, 1, 1);
}

static void queue_chmod_r(struct txn *t, const char *mode, const char *path)
{
    const char *av[] = { "chmod", "-R", mode, path, NULL };
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, st, 1, 1);
}

static void queue_find_exec_chmod(struct txn *t, const char *root, const char *mode)
{
    const char *av[] = { "find", root, "-type", "f", "-exec", "chmod", mode, "{}", "+", NULL };
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, st, 1, 1);
}

static void queue_false_step(struct txn *t)
{
    const char *av[] = { "/bin/false", NULL };
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, st, 1, 1);
}

/* ---- 配置脚手架：每组用例显式设定三个相关键，结束时复位 ---- */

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

/* ---- A 组：递归操作分类 ---- */

static void test_d_classifier(void)
{
    char *a_rmrf[] = { "rm", "-rf", "/x", NULL };
    char *a_rmr[] = { "rm", "-r", "/x", NULL };
    char *a_rmrec[] = { "/bin/rm", "--recursive", "/x", NULL };
    char *a_rmf[] = { "rm", "-f", "/x", NULL };
    char *a_chmodr[] = { "chmod", "-R", "755", "/x", NULL };
    char *a_chmod[] = { "chmod", "755", "/x", NULL };
    char *a_chownr[] = { "chown", "-R", "root:root", "/x", NULL };
    char *a_chgrpr[] = { "chgrp", "-R", "root", "/x", NULL };
    char *a_find_exec[] = { "find", "/x", "-type", "f", "-exec", "chmod", "644", "{}", "+", NULL };
    char *a_find[] = { "find", "/x", "-type", "f", NULL };
    char *a_userdel_r[] = { "userdel", "-r", "someone", NULL };
    char *a_userdel[] = { "userdel", "someone", NULL };
    char *a_true[] = { "/bin/true", NULL };
    char *a_cp[] = { "cp", "-r", "/x", "/y", NULL };
    CHECK(txn_test_recursive_op_kind(a_rmrf) == 1);
    CHECK(txn_test_recursive_op_kind(a_rmr) == 1);
    CHECK(txn_test_recursive_op_kind(a_rmrec) == 1);
    CHECK(txn_test_recursive_op_kind(a_rmf) == 0);
    CHECK(txn_test_recursive_op_kind(a_chmodr) == 2);
    CHECK(txn_test_recursive_op_kind(a_chmod) == 0);
    CHECK(txn_test_recursive_op_kind(a_chownr) == 2);
    CHECK(txn_test_recursive_op_kind(a_chgrpr) == 2);
    CHECK(txn_test_recursive_op_kind(a_find_exec) == 3);
    CHECK(txn_test_recursive_op_kind(a_find) == 0);
    CHECK(txn_test_recursive_op_kind(a_userdel_r) == 1);
    CHECK(txn_test_recursive_op_kind(a_userdel) == 0);
    CHECK(txn_test_recursive_op_kind(a_true) == 0);
    /* D4-P1-4：cp -r 不再是 0——它不是权限修改，但其目标树与 chmod -R
     * 同样需要受限目录树快照才有还原覆盖（此前目录操作数被 snap_operand
     * 跳过，整棵复制目标树零快照）。故归为 ROP_PERM（=2）：门内跳过首
     * 操作数（源，不改），只对目标树做快照；隔离开启时同样快照。 */
    CHECK(txn_test_recursive_op_kind(a_cp) == 2);
    CHECK(txn_test_recursive_op_kind(NULL) == 0);
}

/* ---- B 组：确认门端到端（txn_commit 级） ---- */

static void test_d_quarantine_on_default(void)
{
    /* 隔离开启（默认）：rm -rf 照常执行，门不拦截默认一键路径。 */
    cfg_gate_setup(1, 0, 0);
    char *dir = mktree("d-qon/tree", 1);
    char *f1 = str_fmt("%s/a.txt", dir);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-qon-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_rm_rf(t, dir);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    CHECK(!fexists(dir));
    CHECK(!fexists(f1));
    free(f1);
    spath_release(dir);
    cfg_gate_reset();
}

static void test_d_refused_no_confirmation(void)
{
    /* 隔离关闭、无任何确认：拒绝执行，目标完好，且日志写明原因。 */
    cfg_gate_setup(0, 0, 0);
    char *dir = mktree("d-ref/tree", 1);
    char *f1 = str_fmt("%s/a.txt", dir);
    char *logp = spath("d-ref.log");
    FILE *log = fopen(logp, "w");
    CHECK(log != NULL);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-ref-bk", "item", 0, log, &rd);
    CHECK(t != NULL);
    queue_rm_rf(t, dir);
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    fclose(log);
    CHECK(fexists(dir));
    CHECK(fexists(f1));
    char *c = rfile(f1);
    CHECK(c && strcmp(c, "AAA\n") == 0);
    free(c);
    CHECK(file_contains(logp, "recursive-guard"));
    CHECK(file_contains(logp, "allow_recursive_delete"));
    CHECK(file_contains(logp, "--confirm-recursive-delete"));
    free(f1);
    spath_release(dir);
    spath_release(logp);
    cfg_gate_reset();
}

static void test_d_refused_config_only(void)
{
    /* 隔离关闭、仅配置确认：仍拒绝（缺 CLI 二次确认）。 */
    cfg_gate_setup(0, 1, 0);
    char *dir = mktree("d-conly/tree", 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-conly-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_rm_rf(t, dir);
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    CHECK(fexists(dir));
    spath_release(dir);
    cfg_gate_reset();
}

static void test_d_refused_cli_only(void)
{
    /* 隔离关闭、仅 CLI 确认：仍拒绝（缺配置确认）。 */
    cfg_gate_setup(0, 0, 1);
    char *dir = mktree("d-clionly/tree", 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-clionly-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_rm_rf(t, dir);
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    CHECK(fexists(dir));
    spath_release(dir);
    cfg_gate_reset();
}

static void test_d_dual_confirmed_allows(void)
{
    /* 隔离关闭、配置 + CLI 双确认：放行，目录被删。 */
    cfg_gate_setup(0, 1, 1);
    char *dir = mktree("d-dual/tree", 1);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-dual-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_rm_rf(t, dir);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    CHECK(!fexists(dir));
    spath_release(dir);
    cfg_gate_reset();
}

static void test_d_nonrecursive_not_gated(void)
{
    /* 非递归 rm -f：隔离关闭、无确认也不拦截。 */
    cfg_gate_setup(0, 0, 0);
    char *f = spath("d-nonrec/f.txt");
    wfile(f, "gone\n");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-nonrec-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_rm_f(t, f);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    CHECK(!fexists(f));
    spath_release(f);
    cfg_gate_reset();
}

static void test_d_chmod_recursive_gated(void)
{
    /* chmod -R：隔离关闭无确认时拒绝、模式不变；双确认后放行、模式改变。 */
    char *dir = mktree("d-chmod/tree", 1);
    char *f1 = str_fmt("%s/a.txt", dir);
    mode_t m = 0;
    CHECK(chmod(f1, 0600) == 0);

    cfg_gate_setup(0, 0, 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-chmod-bk1", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_chmod_r(t, "755", dir);
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    CHECK(file_mode(f1, &m) == 0 && m == 0600);

    cfg_gate_setup(0, 1, 1);
    t = mk_txn("d-chmod-bk2", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_chmod_r(t, "755", dir);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    CHECK(file_mode(f1, &m) == 0 && m == 0755);

    free(f1);
    spath_release(dir);
    cfg_gate_reset();
}

static void test_d_find_exec_gated(void)
{
    /* find -exec：隔离关闭无确认时拒绝；双确认后放行。 */
    char *dir = mktree("d-find/tree", 1);
    char *f1 = str_fmt("%s/a.txt", dir);
    mode_t m = 0;
    CHECK(chmod(f1, 0600) == 0);

    cfg_gate_setup(0, 0, 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-find-bk1", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_find_exec_chmod(t, dir, "644");
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    CHECK(file_mode(f1, &m) == 0 && m == 0600);

    cfg_gate_setup(0, 1, 1);
    t = mk_txn("d-find-bk2", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_find_exec_chmod(t, dir, "644");
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    CHECK(file_mode(f1, &m) == 0 && m == 0644);

    free(f1);
    spath_release(dir);
    cfg_gate_reset();
}

/* ---- C 组：目录树快照上限与失败还原 ---- */

static void test_d_tree_snapshot_limits(void)
{
    /* 直接钩子：小树可快照；超文件数 / 超总字节拒绝。 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-lim-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);

    char *small = mktree("d-lim/small", 1);
    CHECK(txn_test_dir_tree_snapshot(t, small) == 0);
    spath_release(small);

    /* 超文件数：513 个空文件（上限 512）。 */
    char *many = spath("d-lim/many");
    CHECK(mkdir_p(many, 0755) == 0);
    for (int i = 0; i < 513; i++) {
        char *p = str_fmt("%s/f%03d.txt", many, i);
        wfile(p, "x\n");
        free(p);
    }
    CHECK(txn_test_dir_tree_snapshot(t, many) != 0);
    spath_release(many);

    /* 超总字节：2 × 17 MiB = 34 MiB（上限 32 MiB）。 */
    char *big = spath("d-lim/big");
    char *b1 = str_fmt("%s/b1.bin", big);
    char *b2 = str_fmt("%s/b2.bin", big);
    wfile_big(b1, (size_t)17 * 1024 * 1024);
    wfile_big(b2, (size_t)17 * 1024 * 1024);
    CHECK(txn_test_dir_tree_snapshot(t, big) != 0);
    free(b1);
    free(b2);
    spath_release(big);

    /* 未超限对照：1 × 16 MiB 可快照。 */
    char *ok = spath("d-lim/ok");
    char *o1 = str_fmt("%s/o1.bin", ok);
    wfile_big(o1, (size_t)16 * 1024 * 1024);
    CHECK(txn_test_dir_tree_snapshot(t, ok) == 0);
    free(o1);
    spath_release(ok);

    /* 非目录 / 不存在：返回 0（单文件操作数走既有快照防线）。 */
    char *f = spath("d-lim/plain.txt");
    wfile(f, "plain\n");
    CHECK(txn_test_dir_tree_snapshot(t, f) == 0);
    char *missing = spath("d-lim/no-such-dir");
    CHECK(txn_test_dir_tree_snapshot(t, missing) == 0);
    spath_release(f);
    spath_release(missing);

    end_txn(t, rd);
    cfg_gate_reset();
}

static void test_d_tree_snapshot_over_limit_refuses_commit(void)
{
    /* 超限目录走完整提交路径：双确认也拒绝执行，目录完好。 */
    cfg_gate_setup(0, 1, 1);
    char *dir = spath("d-over/tree");
    CHECK(mkdir_p(dir, 0755) == 0);
    for (int i = 0; i < 513; i++) {
        char *p = str_fmt("%s/f%03d.txt", dir, i);
        wfile(p, "x\n");
        free(p);
    }
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-over-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_rm_rf(t, dir);
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    CHECK(fexists(dir));
    char *probe = str_fmt("%s/f000.txt", dir);
    CHECK(fexists(probe));
    free(probe);
    spath_release(dir);
    cfg_gate_reset();
}

static void test_d_tree_snapshot_restore(void)
{
    /* 双确认 rm -rf 后本项后续步骤失败：树内文件按文件级快照还原，
     * 含子目录与原模式（0600 文件还原后仍为 0600）。 */
    cfg_gate_setup(0, 1, 1);
    char *dir = mktree("d-restore/tree", 1);
    char *f1 = str_fmt("%s/a.txt", dir);
    char *f3 = str_fmt("%s/sub/c.txt", dir);
    CHECK(chmod(f1, 0600) == 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-restore-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    queue_rm_rf(t, dir);
    queue_false_step(t); /* 本项后续失败 → 触发本项失败还原 */
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    CHECK(fexists(dir));
    char *c = rfile(f1);
    CHECK(c && strcmp(c, "AAA\n") == 0);
    free(c);
    c = rfile(f3);
    CHECK(c && strcmp(c, "CCC\n") == 0);
    free(c);
    mode_t m = 0;
    CHECK(file_mode(f1, &m) == 0 && m == 0600);
    free(f1);
    free(f3);
    spath_release(dir);
    cfg_gate_reset();
}

/* ---- D 组：两处真实 rm -rf 调用点（registry + 假根沙箱） ---- */

static void test_d_webroot_real_callsite(void)
{
    /* web_root：隔离关闭、无确认时拒绝（.env 完好）；双确认后放行删除。
     * 夹具分两档：无 /var/www/html（只排队 rm -rf）与有 html（同时排队
     * chown -R / find -exec，验证同一确认门覆盖权限修复步骤）。 */
    const struct check_item *it = registry_find("web_root");
    CHECK(it != NULL);
    if (!it) { cfg_gate_reset(); return; }

    /* D1：无 html —— 只走 rm -rf 分支。 */
    char *vr = spath("d-web1");
    CHECK(mkdir_p(vr, 0755) == 0);
    setenv("CCS_AUDIT_ROOT", vr, 1);
    char *envf = str_fmt("%s/var/www/other/.env", vr);
    wfile(envf, "SECRET=x\n");

    cfg_gate_setup(0, 0, 0);
    cfg_set_sourced("core", "destructive", "true", CFG_SRC_CLI);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-web1-bk1", it->id, 0, NULL, &rd);
    CHECK(t != NULL);
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    CHECK(fexists(envf));
    char *c = rfile(envf);
    CHECK(c && strcmp(c, "SECRET=x\n") == 0);
    free(c);

    cfg_gate_setup(0, 1, 1);
    cfg_set_sourced("core", "destructive", "true", CFG_SRC_CLI);
    t = mk_txn("d-web1-bk2", it->id, 0, NULL, &rd);
    CHECK(t != NULL);
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    CHECK(!fexists(envf));
    free(envf);
    unsetenv("CCS_AUDIT_ROOT");
    cfg_gate_reset();

    /* D2：有 html —— chown -R / find -exec 与 rm -rf 同走确认门。 */
    char *vr2 = spath("d-web2");
    CHECK(mkdir_p(vr2, 0755) == 0);
    setenv("CCS_AUDIT_ROOT", vr2, 1);
    char *envf2 = str_fmt("%s/var/www/html/.env", vr2);
    char *idx = str_fmt("%s/var/www/html/index.html", vr2);
    wfile(envf2, "SECRET=y\n");
    wfile(idx, "<html>ok</html>\n");

    cfg_gate_setup(0, 0, 0);
    cfg_set_sourced("core", "destructive", "true", CFG_SRC_CLI);
    t = mk_txn("d-web2-bk1", it->id, 0, NULL, &rd);
    CHECK(t != NULL);
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    CHECK(fexists(envf2));

    cfg_gate_setup(0, 1, 1);
    cfg_set_sourced("core", "destructive", "true", CFG_SRC_CLI);
    t = mk_txn("d-web2-bk2", it->id, 0, NULL, &rd);
    CHECK(t != NULL);
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    CHECK(!fexists(envf2));
    free(envf2);
    free(idx);
    unsetenv("CCS_AUDIT_ROOT");
    cfg_gate_reset();
}

static void test_d_sshd_real_callsite(void)
{
    /* sshd：AuthorizedKeysCommand 指向 /etc/ssh/keys 时排队 rm -rf。
     * 目标已走 RP 前缀（checks_v1.c M2 补丁），沙箱内验证；真实
     * /etc/ssh/keys 只读对照，绝不写它。 */
    const struct check_item *it = registry_find("sshd");
    CHECK(it != NULL);
    if (!it) { cfg_gate_reset(); return; }
    CHECK(access("/etc/ssh/keys", F_OK) != 0); /* 本机无真实目标：对照基线 */

    char *vr = spath("d-sshd");
    CHECK(mkdir_p(vr, 0755) == 0);
    setenv("CCS_AUDIT_ROOT", vr, 1);
    char *conf = str_fmt("%s/etc/ssh/sshd_config", vr);
    wfile(conf, "AuthorizedKeysCommand /etc/ssh/keys/helper\n");
    char *keys = str_fmt("%s/etc/ssh/keys", vr);
    char *helper = str_fmt("%s/etc/ssh/keys/helper", vr);
    wfile(helper, "#!/bin/sh\nexit 0\n");

    /* 无确认：拒绝，沙箱 keys 目录完好，真实 /etc/ssh/keys 仍不存在，
     * 日志写明拒绝的是 /etc/ssh/keys 的递归操作。 */
    cfg_gate_setup(0, 0, 0);
    cfg_set_sourced("core", "destructive", "true", CFG_SRC_CLI);
    char *logp = spath("d-sshd.log");
    FILE *log = fopen(logp, "w");
    CHECK(log != NULL);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("d-sshd-bk1", it->id, 0, log, &rd);
    CHECK(t != NULL);
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) != 0);
    end_txn(t, rd);
    fclose(log);
    CHECK(fexists(keys));
    CHECK(fexists(helper));
    CHECK(access("/etc/ssh/keys", F_OK) != 0);
    CHECK(file_contains(logp, "recursive-guard"));
    CHECK(file_contains(logp, "/etc/ssh/keys"));

    /* 双确认：放行，沙箱 keys 目录被删，真实路径仍不受影响。 */
    cfg_gate_setup(0, 1, 1);
    cfg_set_sourced("core", "destructive", "true", CFG_SRC_CLI);
    t = mk_txn("d-sshd-bk2", it->id, 0, NULL, &rd);
    CHECK(t != NULL);
    CHECK(it->fix(t) == 0);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    CHECK(!fexists(keys));
    CHECK(access("/etc/ssh/keys", F_OK) != 0);

    free(conf);
    free(keys);
    free(helper);
    spath_release(logp);
    unsetenv("CCS_AUDIT_ROOT");
    cfg_gate_reset();
}

int fix20261206d_txn_selftest_failures(void) { return g_fail; }
int fix20261206d_txn_selftest_skips(void) { return g_skip; }

void run_fix20261206d_txn_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20261206d-txn-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261206d_txn: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) {
        fprintf(stderr, "selftest_fix20261206d_txn: cannot open /dev/null\n");
        g_fail++;
        return;
    }
    ccs_enable_test_root_hooks();
    test_d_classifier();
    test_d_quarantine_on_default();
    test_d_refused_no_confirmation();
    test_d_refused_config_only();
    test_d_refused_cli_only();
    test_d_dual_confirmed_allows();
    test_d_nonrecursive_not_gated();
    test_d_chmod_recursive_gated();
    test_d_find_exec_gated();
    test_d_tree_snapshot_limits();
    test_d_tree_snapshot_over_limit_refuses_commit();
    test_d_tree_snapshot_restore();
#ifndef _WIN32
    test_d_webroot_real_callsite();
    test_d_sshd_real_callsite();
#else
    SKIP("Windows：registry web_root/sshd 真实调用点组跳过（Linux 假根）");
#endif
    /* 复位全局状态：不污染同一进程内后续自检组。 */
    cfg_gate_reset();
    unsetenv("CCS_AUDIT_ROOT");
    printf("selftest_fix20261206d_txn: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    fclose(g_devnull);
    g_devnull = NULL;
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261206d_txn: 清理沙箱失败：%s\n", g_sandbox);
}
