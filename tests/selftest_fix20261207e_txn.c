/* selftest_fix20261207e_txn.c — 2026-12-07 深度审查修复分片 E（worker-A：txn）。
 *
 * 覆盖（审查报告 docs/review-v3-deep4-2026-12-06.md）：
 *   - D4-P0-1：install -d -m 0755 通过快照防线且真建出目录；-m/-o/-g 与
 *     --mode/--owner/--group 的值不是操作数；顺带审计 truncate -s、
 *     touch -d、chown/chmod --reference、cp -S；
 *   - D4-P1-4：递归分类器选项簇展开（rm -fr/-rfv、chmod -Rf、chown -RH、
 *     find -execdir/-delete/-ok/-fls、userdel -fr），cp -r 归为 ROP_PERM；
 *   - D4-P1-5：隔离开启时 ROP_PERM / ROP_FIND_EXEC 仍做受限目录树快照；
 *   - D4-P2-23：SVC 逆向恢复对称化（ENABLE→DISABLE、START→STOP、
 *     UNMASK→MASK），纯决策函数向量；
 *   - D4-P2-24：新建物还原失败计入 bad；目录型新建物尝试 rmdir；
 *   - D4-P2-25：单文件快照上限与 64 MiB 还原上限对齐（超限 fail-hard）；
 *   - D4-P2-26：目录树快照登记目录自身 mode/uid/gid（manifest D 记录），
 *     链接目标大小计入字节账；undo 可还原目录元数据；
 *   - D4-P2-27：静态串无条件拒绝 $( / 反引号 / ;，执行前过三道防线；
 *   - S4：sudo / env / busybox 包装前缀剥离；S5：隔离物还原路径校验；
 *     S6：find 多根快照。
 *
 * 模式与 tests/selftest_fix20261206d_txn.c 一致：mkdtemp 沙箱 + 自有
 * 计数器；唯一真实系统接触是在沙箱内执行 install/cp/chmod/find/rm 等
 * 命令。不碰真实 /etc、真实服务（SVC 只测纯决策函数，不调 systemctl）。
 *
 * runner 为 run_fix20261207e_txn_selftests(void)。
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

extern void txn_undo_set_allow_unregistered(int v); /* P1-17 夹具放行 */
#include "../src/core/registry.h"
#include "../src/engine/engine.h"

/* 跨 TU 的被测符号（定义在 src/core/txn.c；txn.h 未动，故在此 extern
 * 声明，不改头文件）。 */
extern int txn_test_recursive_op_kind(char **argv);
extern int txn_test_dir_tree_snapshot(struct txn *t, const char *path);
extern int txn_test_run_step_guard(struct txn *t, char **argv);
extern int txn_test_step_irreversible(char **argv);
extern int txn_test_svc_inverse_ops(int op, int prev_active, int prev_enabled,
                                    int *out0, int *out1);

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
    if (!f) { fprintf(stderr, "selftest_fix20261207e_txn: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void wfile_sparse(const char *path, off_t size)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { fprintf(stderr, "selftest_fix20261207e_txn: cannot create %s\n", path); exit(1); }
    if (ftruncate(fd, size) != 0) {
        fprintf(stderr, "selftest_fix20261207e_txn: ftruncate %s failed\n", path);
        exit(1);
    }
    close(fd);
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

/* ---- txn 沙箱脚手架（仿 tests/selftest_fix20261206d_txn.c） ---- */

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

static void queue_steps1(struct txn *t, const char **av, int onfail, int required)
{
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = onfail;
    txn_queue_run_steps(t, st, 1, required);
}

static void queue_false_step(struct txn *t)
{
    const char *av[] = { "/bin/false", NULL };
    queue_steps1(t, av, ONFAIL_ABORT, 1);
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

/* ---- E 组：D4-P0-1 快照防线按选项语义解析 ---- */

static void test_e_p0_guard_install(void)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("e-p0-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { cfg_gate_reset(); return; }

    char *sshd = spath("e-p0/run/sshd");
    char *existdir = spath("e-p0/exist");
    CHECK(mkdir_p(existdir, 0755) == 0);
    char *srcf = spath("e-p0/srcfile");
    char *dstf = spath("e-p0/dstfile");
    wfile(srcf, "x\n");
    char *truncf = spath("e-p0/truncfile");
    wfile(truncf, "data\n");
    char *touchf = spath("e-p0/touchfile");
    wfile(touchf, "t\n");
    char *reff = spath("e-p0/reffile");
    wfile(reff, "r\n");

    /* sshd 真实形态：install -d -m 0755 <dir> 必须通过防线。 */
    char *a1[] = { "install", "-d", "-m", "0755", sshd, NULL };
    CHECK(txn_test_run_step_guard(t, a1) == 0);
    /* 已存在目录同样通过（不登记、不拒绝）。 */
    char *a1b[] = { "install", "-d", "-m", "0755", existdir, NULL };
    CHECK(txn_test_run_step_guard(t, a1b) == 0);
    /* -o/-g 的值也不是操作数；--mode 附加形态本就是单 token。 */
    char *ogdir = spath("e-p0/ogdir");
    char *a1c[] = { "install", "-d", "-m", "0755", "-o", "root", "-g", "root", ogdir, NULL };
    CHECK(txn_test_run_step_guard(t, a1c) == 0);
    char *lmdir = spath("e-p0/lmdir");
    char *a1d[] = { "install", "--mode=0755", "-d", lmdir, NULL };
    CHECK(txn_test_run_step_guard(t, a1d) == 0);
    /* 同类 install -m 形态。 */
    char *a2[] = { "install", "-m", "0755", srcf, dstf, NULL };
    CHECK(txn_test_run_step_guard(t, a2) == 0);
    /* 顺带审计的其他带值选项命令。 */
    char *a3[] = { "truncate", "-s", "0", truncf, NULL };
    CHECK(txn_test_run_step_guard(t, a3) == 0);
    char *a3b[] = { "truncate", truncf, "-s", "0", NULL };
    CHECK(txn_test_run_step_guard(t, a3b) == 0);
    char *a4[] = { "touch", "-d", "2020-01-01", touchf, NULL };
    CHECK(txn_test_run_step_guard(t, a4) == 0);
    /* deep47: real GNU --reference form has no spec operand */
    char *a5[] = { "chown", "--reference", reff, dstf, NULL };
    CHECK(txn_test_run_step_guard(t, a5) == 0);
    char *a6[] = { "chmod", "--reference", reff, dstf, NULL };
    CHECK(txn_test_run_step_guard(t, a6) == 0);
    char *a7[] = { "cp", "-S", ".bak", srcf, dstf, NULL };
    CHECK(txn_test_run_step_guard(t, a7) == 0);
    /* S4：包装前缀下的 install 同样过防线（不整段旁路）。 */
    char *sudodir = spath("e-p0/sudo-dir");
    char *a8[] = { "sudo", "install", "-d", "-m", "0755", sudodir, NULL };
    CHECK(txn_test_run_step_guard(t, a8) == 0);
    char *envdir = spath("e-p0/env-dir");
    char *a9[] = { "env", "install", "-d", "-m", "0755", envdir, NULL };
    CHECK(txn_test_run_step_guard(t, a9) == 0);
    /* 否定对照：真正的相对路径操作数仍被拒绝（防线未变通）。 */
    char *a10[] = { "install", "-d", "-m", "0755", "e-p0-no-such-rel-dir", NULL };
    CHECK(txn_test_run_step_guard(t, a10) == -2);

    end_txn(t, rd);

    /* 端到端：install -d -m 0755 真建出目录（权限位 0755；setgid 位由
     * 父目录继承，GNU install 本身不清除，只比 0777 权限位）。 */
    struct txn_round *rd2 = NULL;
    struct txn *t2 = mk_txn("e-p0-bk2", "item", 0, NULL, &rd2);
    CHECK(t2 != NULL);
    if (t2) {
        char *sshd2 = spath("e-p0/run/sshd-e2e");
        const char *av[] = { "install", "-d", "-m", "0755", sshd2, NULL };
        queue_steps1(t2, av, ONFAIL_ABORT, 1);
        CHECK(txn_commit(t2) == 0);
        mode_t m = 0;
        CHECK(fexists(sshd2));
        CHECK(file_mode(sshd2, &m) == 0 && (m & 0777) == 0755);
        end_txn(t2, rd2);
        spath_release(sshd2);
    }
    spath_release(sshd);
    spath_release(existdir);
    spath_release(srcf);
    spath_release(dstf);
    spath_release(truncf);
    spath_release(touchf);
    spath_release(reff);
    spath_release(ogdir);
    spath_release(lmdir);
    spath_release(sudodir);
    spath_release(envdir);
    cfg_gate_reset();
}

/* ---- E 组：D4-P1-4 递归分类器簇展开 + S4 包装前缀 ---- */

static void test_e_p1_classifier(void)
{
    char *a_rmfr[] = { "rm", "-fr", "/x", NULL };
    char *a_rmrfv[] = { "rm", "-rfv", "/x", NULL };
    char *a_rmvrf[] = { "rm", "-vrf", "/x", NULL };
    char *a_chmodrf[] = { "chmod", "-Rf", "755", "/x", NULL };
    char *a_chownrh[] = { "chown", "-RH", "root:root", "/x", NULL };
    char *a_findexecdir[] = { "find", "/x", "-execdir", "chmod", "755", "{}", ";", NULL };
    char *a_finddel[] = { "find", "/x", "-delete", NULL };
    char *a_findok[] = { "find", "/x", "-ok", "rm", "{}", ";", NULL };
    char *a_findfls[] = { "find", "/x", "-fls", "/tmp/list", NULL };
    char *a_userdelfr[] = { "userdel", "-fr", "bob", NULL };
    char *a_rmrf[] = { "rm", "-rf", "/x", NULL };
    char *a_chmodr[] = { "chmod", "-R", "755", "/x", NULL };
    char *a_cp[] = { "cp", "-r", "/x", "/y", NULL };
    char *a_rmf[] = { "rm", "-f", "/x", NULL };
    char *a_chmod[] = { "chmod", "755", "/x", NULL };
    char *a_find[] = { "find", "/x", "-type", "f", NULL };
    /* 报告要求的 6 个向量。 */
    CHECK(txn_test_recursive_op_kind(a_rmfr) == 1);
    CHECK(txn_test_recursive_op_kind(a_rmrfv) == 1);
    CHECK(txn_test_recursive_op_kind(a_chmodrf) == 2);
    CHECK(txn_test_recursive_op_kind(a_findexecdir) == 3);
    CHECK(txn_test_recursive_op_kind(a_finddel) == 3);
    CHECK(txn_test_recursive_op_kind(a_userdelfr) == 1);
    /* 扩展向量：簇内其他位置、find 其余主词。 */
    CHECK(txn_test_recursive_op_kind(a_rmvrf) == 1);
    CHECK(txn_test_recursive_op_kind(a_chownrh) == 2);
    CHECK(txn_test_recursive_op_kind(a_findok) == 3);
    CHECK(txn_test_recursive_op_kind(a_findfls) == 3);
    /* 对照：既有精确形态不变，非递归仍为 0。 */
    CHECK(txn_test_recursive_op_kind(a_rmrf) == 1);
    CHECK(txn_test_recursive_op_kind(a_chmodr) == 2);
    CHECK(txn_test_recursive_op_kind(a_rmf) == 0);
    CHECK(txn_test_recursive_op_kind(a_chmod) == 0);
    CHECK(txn_test_recursive_op_kind(a_find) == 0);
    /* cp -r 归为 ROP_PERM（目标树需快照覆盖，见 D4-P1-4 修复说明）。 */
    CHECK(txn_test_recursive_op_kind(a_cp) == 2);
    /* "--" 之后的操作数不参与分类。 */
    char *a_rmdd[] = { "rm", "--", "-rf", NULL };
    CHECK(txn_test_recursive_op_kind(a_rmdd) == 0);
    /* S4：包装前缀剥离后同样识别。 */
    char *a_sudorm[] = { "sudo", "rm", "-fr", "/x", NULL };
    char *a_sudourm[] = { "sudo", "-u", "root", "rm", "-fr", "/x", NULL };
    char *a_envrm[] = { "env", "FOO=bar", "rm", "-rf", "/x", NULL };
    char *a_busyrm[] = { "busybox", "rm", "-rf", "/x", NULL };
    char *a_busychmod[] = { "busybox", "chmod", "-R", "755", "/x", NULL };
    char *a_sudofind[] = { "sudo", "find", "/x", "-delete", NULL };
    CHECK(txn_test_recursive_op_kind(a_sudorm) == 1);
    CHECK(txn_test_recursive_op_kind(a_sudourm) == 1);
    CHECK(txn_test_recursive_op_kind(a_envrm) == 1);
    CHECK(txn_test_recursive_op_kind(a_busyrm) == 1);
    CHECK(txn_test_recursive_op_kind(a_busychmod) == 2);
    CHECK(txn_test_recursive_op_kind(a_sudofind) == 3);
    /* step_is_irreversible 同口径。 */
    CHECK(txn_test_step_irreversible(a_rmfr) == 1);
    CHECK(txn_test_step_irreversible(a_finddel) == 1);
    CHECK(txn_test_step_irreversible(a_cp) == 1);
    CHECK(txn_test_step_irreversible(a_rmf) == 0);
    CHECK(txn_test_step_irreversible(a_sudorm) == 1);
}

/* ---- E 组：D4-P1-5 + D4-P2-26 + S6（隔离开启仍快照；目录元数据还原） ---- */

static void test_e_p1_perm_snapshot_quarantine_on(void)
{
    /* 隔离开启（默认）：chmod -R 仍做树快照，失败还原恢复文件与目录模式。 */
    cfg_gate_setup(1, 0, 0);
    char *dir = mktree("e-perm/tree", 1);
    char *f1 = str_fmt("%s/a.txt", dir);
    char *f2 = str_fmt("%s/b.txt", dir);
    char *sub = str_fmt("%s/sub", dir);
    char *f3 = str_fmt("%s/sub/c.txt", dir);
    CHECK(chmod(f1, 0600) == 0);
    CHECK(chmod(sub, 0700) == 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("e-perm-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    const char *av[] = { "chmod", "-R", "755", dir, NULL };
    queue_steps1(t, av, ONFAIL_ABORT, 1);
    queue_false_step(t); /* 本项后续失败 → 触发本项失败还原 */
    CHECK(txn_commit(t) != 0);
    mode_t m = 0;
    CHECK(file_mode(f1, &m) == 0 && m == 0600);
    CHECK(file_mode(f2, &m) == 0 && m == 0644);
    CHECK(file_mode(sub, &m) == 0 && m == 0700); /* P2-26：目录自身模式还原 */
    CHECK(file_mode(f3, &m) == 0 && m == 0644);
    char *c = rfile(f1);
    CHECK(c && strcmp(c, "AAA\n") == 0);
    free(c);
    /* manifest 里有子目录的 D 记录（mode 0700）。 */
    char *bd = spath("e-perm-bk");
    char *mp = str_fmt("%s/.manifest", bd);
    CHECK(file_contains(mp, "D\t700\t"));
    free(mp);
    spath_release(bd);
    end_txn(t, rd);
    free(f1);
    free(f2);
    free(sub);
    free(f3);
    spath_release(dir);
    cfg_gate_reset();
}

static void test_e_s6_find_multi_root(void)
{
    /* S6：find A B -exec 须快照全部根；旧实现只快照 argv[1]，B 树还原丢失。 */
    cfg_gate_setup(1, 0, 0);
    char *dirA = mktree("e-find6/A", 0);
    char *dirB = mktree("e-find6/B", 0);
    char *fa = str_fmt("%s/a.txt", dirA);
    char *fb = str_fmt("%s/a.txt", dirB);
    CHECK(chmod(fa, 0600) == 0);
    CHECK(chmod(fb, 0600) == 0);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("e-find6-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    const char *av[] = { "find", dirA, dirB, "-type", "f", "-exec",
                         "chmod", "755", "{}", "+", NULL };
    queue_steps1(t, av, ONFAIL_ABORT, 1);
    queue_false_step(t);
    CHECK(txn_commit(t) != 0);
    mode_t m = 0;
    CHECK(file_mode(fa, &m) == 0 && m == 0600);
    CHECK(file_mode(fb, &m) == 0 && m == 0600); /* 第二根同样还原 */
    end_txn(t, rd);
    free(fa);
    free(fb);
    spath_release(dirA);
    spath_release(dirB);
    cfg_gate_reset();
}

static void test_e_p2_undo_dir_meta(void)
{
    /* P2-26 整轮 undo：D 记录可把目录模式/属主还原回快照状态。 */
    cfg_gate_setup(1, 0, 0);
    char *dir = mktree("e-undo/tree", 1);
    char *f1 = str_fmt("%s/a.txt", dir);
    char *sub = str_fmt("%s/sub", dir);
    CHECK(chmod(f1, 0600) == 0);
    CHECK(chmod(sub, 0700) == 0);
    char *bd = spath("e-undo-bk");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("e-undo-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    const char *av[] = { "chmod", "-R", "755", dir, NULL };
    queue_steps1(t, av, ONFAIL_ABORT, 1);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    mode_t m = 0;
    CHECK(file_mode(sub, &m) == 0 && (m & 0777) == 0755);
    /* 模拟事后漂移，再整轮 undo。 */
    CHECK(chmod(sub, 0777) == 0);
    CHECK(chmod(f1, 0644) == 0);
    CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
    CHECK(file_mode(sub, &m) == 0 && m == 0700);
    CHECK(file_mode(f1, &m) == 0 && m == 0600);
    free(f1);
    free(sub);
    spath_release(dir);
    spath_release(bd);
    cfg_gate_reset();
}

/* ---- E 组：D4-P2-23 SVC 逆向决策 ---- */

static void test_e_p2_svc_inverse(void)
{
    int o0 = -1, o1 = -1;
    /* 新增三组对称逆向。 */
    CHECK(txn_test_svc_inverse_ops(ENGSVC_ENABLE, -1, 1, &o0, &o1) == 1 && o0 == ENGSVC_DISABLE);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_ENABLE, -1, 0, &o0, &o1) == 0);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_START, 1, -1, &o0, &o1) == 1 && o0 == ENGSVC_STOP);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_START, 0, -1, &o0, &o1) == 0);
    /* B-P2-4（deep10）：prev_masked 未知时 UNMASK 不凭空 MASK
     *（原 disabled 服务不得被回滚 mask）；原 masked 的情形见
     * selftest_fix20261212n_c 的 masked 钩子断言。 */
    CHECK(txn_test_svc_inverse_ops(ENGSVC_UNMASK, -1, 1, &o0, &o1) == 0);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_UNMASK, -1, 0, &o0, &o1) == 0);
    /* 未知位不恢复。 */
    CHECK(txn_test_svc_inverse_ops(ENGSVC_ENABLE, -1, -1, &o0, &o1) == 0);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_START, -1, -1, &o0, &o1) == 0);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_UNMASK, -1, -1, &o0, &o1) == 0);
    /* 既有口径原样保留。 */
    CHECK(txn_test_svc_inverse_ops(ENGSVC_DISABLE, 0, 0, &o0, &o1) == 2 &&
          o0 == ENGSVC_ENABLE && o1 == ENGSVC_START);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_DISABLE, 1, 0, &o0, &o1) == 1 && o0 == ENGSVC_ENABLE);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_DISABLE, 0, 1, &o0, &o1) == 1 && o0 == ENGSVC_START);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_MASK, 1, 0, &o0, &o1) == 1 && o0 == ENGSVC_UNMASK);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_STOP, 0, -1, &o0, &o1) == 1 && o0 == ENGSVC_START);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_KILL, 1, -1, &o0, &o1) == 0);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_RELOAD, 1, -1, &o0, &o1) == 1 && o0 == ENGSVC_STOP);
    CHECK(txn_test_svc_inverse_ops(ENGSVC_RELOAD, 0, -1, &o0, &o1) == 0);
}

/* ---- E 组：D4-P2-24 新建物还原 ---- */

static void test_e_p2_restore_new(void)
{
    /* 新建目录（install -d）：失败还原删空目录，快照目录随之清理。 */
    cfg_gate_setup(1, 0, 0);
    char *bd = spath("e-restore-bk");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("e-restore-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    char *nd = spath("e-restore/newdir");
    const char *av[] = { "install", "-d", "-m", "0755", nd, NULL };
    queue_steps1(t, av, ONFAIL_ABORT, 1);
    queue_false_step(t);
    CHECK(txn_commit(t) != 0);
    CHECK(!fexists(nd));
    char *snapd = str_fmt("%s/.txn-item", bd);
    CHECK(!fexists(snapd)); /* 还原全成功，本项快照目录被清理 */
    free(snapd);
    end_txn(t, rd);

    /* 新建普通文件：失败还原删除。 */
    struct txn_round *rd2 = NULL;
    struct txn *t2 = mk_txn("e-restore-bk2", "item", 0, NULL, &rd2);
    CHECK(t2 != NULL);
    char *srcf = spath("e-restore/src.txt");
    char *nf = spath("e-restore/newfile.txt");
    wfile(srcf, "hello\n");
    const char *av2[] = { "cp", srcf, nf, NULL };
    queue_steps1(t2, av2, ONFAIL_ABORT, 1);
    queue_false_step(t2);
    CHECK(txn_commit(t2) != 0);
    CHECK(!fexists(nf));
    end_txn(t2, rd2);

    /* 非空新建目录树（cp -r 落点）：还原删不掉，须诚实失败——目录残留，
     * 且本项快照目录被保留（供人工恢复），不得静默报成功。 */
    struct txn_round *rd3 = NULL;
    struct txn *t3 = mk_txn("e-restore-bk3", "item", 0, NULL, &rd3);
    CHECK(t3 != NULL);
    char *srcdir = mktree("e-restore/srcdir", 1);
    char *dstdir = spath("e-restore/dstdir");
    const char *av3[] = { "cp", "-r", srcdir, dstdir, NULL };
    queue_steps1(t3, av3, ONFAIL_ABORT, 1);
    queue_false_step(t3);
    CHECK(txn_commit(t3) != 0);
    CHECK(fexists(dstdir)); /* 非空树未被递归删，残留即诚实失败的证据 */
    char *bd3 = spath("e-restore-bk3");
    char *snapd3 = str_fmt("%s/.txn-item", bd3);
    CHECK(fexists(snapd3)); /* 还原有失败，快照目录保留 */
    free(snapd3);
    spath_release(bd3);
    end_txn(t3, rd3);

    spath_release(nd);
    spath_release(bd);
    spath_release(srcf);
    spath_release(nf);
    spath_release(srcdir);
    spath_release(dstdir);
    cfg_gate_reset();
}

/* ---- E 组：D4-P2-25 单文件快照上限 ---- */

static void test_e_p2_snapshot_cap(void)
{
    const off_t cap = (off_t)64 * 1024 * 1024; /* CCS_ENG_MAX_READ_BYTES */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("e-cap-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { cfg_gate_reset(); return; }
    /* 65 MiB：快照入口 fail-hard，防线拒绝。 */
    char *big = spath("e-cap/big.bin");
    wfile_sparse(big, cap + 1);
    char *dst = spath("e-cap/dst.bin");
    char *av[] = { "cp", big, dst, NULL };
    CHECK(txn_test_run_step_guard(t, av) == -2);
    /* 64 MiB 整：边界可快照。 */
    char *exact = spath("e-cap/exact.bin");
    wfile_sparse(exact, cap);
    char *dst2 = spath("e-cap/dst2.bin");
    char *av2[] = { "cp", exact, dst2, NULL };
    CHECK(txn_test_run_step_guard(t, av2) == 0);
    /* 链接目标同样受限：65 MiB 目标的链接快照失败。 */
    char *lnk = spath("e-cap/link.bin");
    CHECK(symlink(big, lnk) == 0);
    char *dst3 = spath("e-cap/dst3.bin");
    char *av3[] = { "cp", lnk, dst3, NULL };
    CHECK(txn_test_run_step_guard(t, av3) == -2);
    end_txn(t, rd);

    /* 完整提交路径：65 MiB 文件的 cp 步被拒，目标未建出。 */
    struct txn_round *rd2 = NULL;
    struct txn *t2 = mk_txn("e-cap-bk2", "item", 0, NULL, &rd2);
    CHECK(t2 != NULL);
    if (t2) {
        queue_steps1(t2, (const char **)av, ONFAIL_ABORT, 1);
        CHECK(txn_commit(t2) != 0);
        CHECK(!fexists(dst));
        end_txn(t2, rd2);
    }
    spath_release(big);
    spath_release(dst);
    spath_release(exact);
    spath_release(dst2);
    spath_release(lnk);
    spath_release(dst3);
    cfg_gate_reset();
}

/* ---- E 组：D4-P2-26 链接目标计入树快照字节账 ---- */

static void test_e_p2_tree_link_bytes(void)
{
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("e-link-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { cfg_gate_reset(); return; }
    /* 链接指向 40 MiB 稀疏文件：目标大小计入 32 MiB 总账 → 超限拒绝。 */
    char *tgt = spath("e-link/target.bin");
    wfile_sparse(tgt, (off_t)40 * 1024 * 1024);
    char *tree = spath("e-link/tree");
    CHECK(mkdir_p(tree, 0755) == 0);
    char *lnk = str_fmt("%s/link.bin", tree);
    CHECK(symlink(tgt, lnk) == 0);
    CHECK(txn_test_dir_tree_snapshot(t, tree) != 0);
    /* 对照：1 MiB 目标可快照。 */
    char *tgt2 = spath("e-link/target2.bin");
    wfile_sparse(tgt2, (off_t)1 * 1024 * 1024);
    char *tree2 = spath("e-link/tree2");
    CHECK(mkdir_p(tree2, 0755) == 0);
    char *lnk2 = str_fmt("%s/link.bin", tree2);
    CHECK(symlink(tgt2, lnk2) == 0);
    CHECK(txn_test_dir_tree_snapshot(t, tree2) == 0);
    end_txn(t, rd);
    spath_release(tgt);
    spath_release(tree);
    free(lnk);
    spath_release(tgt2);
    spath_release(tree2);
    free(lnk2);
    cfg_gate_reset();
}

/* ---- E 组：D4-P2-27 静态串（P2-34 后改走 argv 入口） ---- */

static void test_e_p2_static(void)
{
    /* P2-34：静态串接口已删；$( / 反引号 / ; 经 argv 只作字面参数，
     * 提交后 echo 原样输出、无第二命令执行（断言意图保留）。 */
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("e-static-bk", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { cfg_gate_reset(); return; }
    {
        const char *a1[] = {"echo", "$(id)", NULL};
        const char *a2[] = {"echo", "`id`", NULL};
        const char *a3[] = {"echo", "a; id", NULL};
        const char *a4[] = {"echo", "clean", NULL};
        queue_steps1(t, a1, ONFAIL_ABORT, 1);
        queue_steps1(t, a2, ONFAIL_ABORT, 1);
        queue_steps1(t, a3, ONFAIL_ABORT, 1);
        queue_steps1(t, a4, ONFAIL_ABORT, 1);
    }
    CHECK(txn_action_count(t) == 4);
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);

    /* 执行前过门：隔离关闭、无确认时 argv rm -rf 被拒，目标完好。 */
    cfg_gate_setup(0, 0, 0);
    char *dir = mktree("e-static/tree", 0);
    struct txn_round *rd2 = NULL;
    struct txn *t2 = mk_txn("e-static-bk2", "item", 0, NULL, &rd2);
    CHECK(t2 != NULL);
    {
        const char *av[] = {"rm", "-rf", dir, NULL};
        queue_steps1(t2, av, ONFAIL_ABORT, 1);
    }
    CHECK(txn_commit(t2) != 0);
    CHECK(fexists(dir));
    end_txn(t2, rd2);
    spath_release(dir);
    cfg_gate_reset();

    /* 隔离开启时 argv rm -rf 补树快照：执行删除后本项失败，树可还原。 */
    cfg_gate_setup(1, 0, 0);
    char *dir2 = mktree("e-static/tree2", 1);
    char *f1 = str_fmt("%s/a.txt", dir2);
    char *f3 = str_fmt("%s/sub/c.txt", dir2);
    struct txn_round *rd3 = NULL;
    struct txn *t3 = mk_txn("e-static-bk3", "item", 0, NULL, &rd3);
    CHECK(t3 != NULL);
    {
        const char *av[] = {"rm", "-rf", dir2, NULL};
        queue_steps1(t3, av, ONFAIL_ABORT, 1);
    }
    queue_false_step(t3);
    CHECK(txn_commit(t3) != 0);
    CHECK(fexists(dir2));
    char *c = rfile(f1);
    CHECK(c && strcmp(c, "AAA\n") == 0);
    free(c);
    c = rfile(f3);
    CHECK(c && strcmp(c, "CCC\n") == 0);
    free(c);
    end_txn(t3, rd3);
    free(f1);
    free(f3);
    spath_release(dir2);
    cfg_gate_reset();

    /* argv chmod -R 走树快照门：隔离开启、失败后模式还原。 */
    cfg_gate_setup(1, 0, 0);
    char *dir4 = mktree("e-static/tree4", 0);
    char *f4 = str_fmt("%s/a.txt", dir4);
    CHECK(chmod(f4, 0600) == 0);
    struct txn_round *rd4 = NULL;
    struct txn *t4 = mk_txn("e-static-bk4", "item", 0, NULL, &rd4);
    CHECK(t4 != NULL);
    {
        const char *av[] = {"chmod", "-R", "755", dir4, NULL};
        queue_steps1(t4, av, ONFAIL_ABORT, 1);
    }
    queue_false_step(t4);
    CHECK(txn_commit(t4) != 0);
    mode_t m = 0;
    CHECK(file_mode(f4, &m) == 0 && m == 0600);
    end_txn(t4, rd4);
    free(f4);
    spath_release(dir4);
    cfg_gate_reset();
}

/* ---- E 组：S5 隔离物还原路径校验 ---- */

static void test_e_s5_quarantine_unsafe_name(void)
{
    /* 隔离树里混入含换行符的名字：重建出的原路径不规范，须拒绝还原；
     * 正常隔离物仍可还原。 */
    char *bd = spath("e-s5-bk");
    CHECK(mkdir_p(bd, 0700) == 0);
    CHECK(chmod(bd, 0700) == 0);
    char *qdir = str_fmt("%s/quarantine", bd);
    CHECK(mkdir_p(qdir, 0700) == 0);
    char *evil = str_fmt("%s/a\nb", qdir);
    wfile(evil, "evil\n");
    /* 正常隔离物：原路径落在沙箱内（quarantine + 原绝对路径）。 */
    char *orig = spath("e-s5-gone.txt");
    char *qgood = str_fmt("%s%s", qdir, orig);
    wfile(qgood, "good\n");
    txn_undo_set_allow_unregistered(1); /* P1-17：夹具无 Q 登记，显式放行 */
    CHECK(txn_undo(bd, NULL, 0, g_devnull) == 1); /* 仅不安全那条失败 */
    txn_undo_set_allow_unregistered(0);
    CHECK(fexists(evil)); /* 未被移走 */
    CHECK(!fexists("/a\nb"));
    CHECK(fexists(orig));
    char *c = rfile(orig);
    CHECK(c && strcmp(c, "good\n") == 0);
    free(c);
    spath_release(bd);
    free(qdir);
    free(evil);
    spath_release(orig);
    free(qgood);
    cfg_gate_reset();
}

int fix20261207e_txn_selftest_failures(void) { return g_fail; }
int fix20261207e_txn_selftest_skips(void) { return g_skip; }

void run_fix20261207e_txn_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20261207e-txn-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261207e_txn: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) {
        fprintf(stderr, "selftest_fix20261207e_txn: cannot open /dev/null\n");
        g_fail++;
        return;
    }
    ccs_enable_test_root_hooks();
    test_e_p0_guard_install();
    test_e_p1_classifier();
    test_e_p1_perm_snapshot_quarantine_on();
    test_e_s6_find_multi_root();
    test_e_p2_undo_dir_meta();
    test_e_p2_svc_inverse();
    test_e_p2_restore_new();
    test_e_p2_snapshot_cap();
    test_e_p2_tree_link_bytes();
    test_e_p2_static();
    test_e_s5_quarantine_unsafe_name();
    /* 复位全局状态：不污染同一进程内后续自检组。 */
    cfg_gate_reset();
    unsetenv("CCS_AUDIT_ROOT");
    printf("selftest_fix20261207e_txn: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    fclose(g_devnull);
    g_devnull = NULL;
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261207e_txn: 清理沙箱失败：%s\n", g_sandbox);
}
