/* selftest_fix20251205b_minor345.c — 2026-12-05 独立复审新发现 3 之
 * 第 3、4、5 项次要问题回归自检（审查报告
 * docs/review-v3-verify-2026-12-05.md §二 新发现 3 之 3/4/5）。
 *
 * 覆盖：
 *  A 组（第 3 项）：txn sed -i 快照登记启发式。旧启发式把
 *      step_operands 的非选项参数一律当文件登记，-e/-f 的表达式/
 *      脚本值也混进来——表达式是相对路径，txn_path_safe 拒绝后整步
 *      被拒（sed -i -e … 形态实际不可用），-f 脚本文件只读、从不被
 *      -i 改写，快照它也不精确。修复后按 sed 选项语义精确切分，
 *      只登记 -i 真正改写的文件（见 src/core/txn.c sed_file_operands）。
 *  B 组（第 4 项）：账户删除类修复的家目录真实性校验。userdel -r /
 *      pw userdel -r 的删除面由 passwd 家目录字段决定；伪造家目录
 *      指向系统/共享路径时 -r 删除面扩大。事务层在执行前按目标
 *      passwd（与检查层同一 RP 前缀来源）解析家目录并校验：须在
 *      /home/ 之下、非系统/共享路径、非符号链接（含逐段解析后仍在
 *      /home/ 之下）；查不到用户 / 读不到 passwd / 家目录不合规一律
 *      拒绝执行（-2，回滚本项）。
 *  C 组（第 5 项）：smoke 清理口径。复审指出 /tmp/ccs-cwdtest2-
 *      injected-out2 在复审者 Mac 上残留——那是第一份审查在其机器
 *      上的复现残留，不是我方 smoke 目录；本组锁定：我方 smoke 不得
 *      创建固定路径残留，且本机 /tmp 下无该两处残留。清理机制本身
 *      （唯一临时目录 + finally 式清理）见 tests/cli-smoke.sh 的
 *      trap、Makefile cp-artifact smoke 的 trap、本文件 runner 的
 *      atexit 回兜（见 run_fix20251205b_minor345_selftests 末尾）。
 *
 * 模式与 tests/selftest_m6_bake.c 一致：mkdtemp 沙箱 + 自有计数器；
 * 沙箱清理除 runner 末尾显式 rm_rf 外，另有 atexit 回兜（wfile 等
 * 辅助函数失败时 exit(1) 也会触发清理，不留沙箱）。
 *
 * 注意：本文件不碰 tests/selftest.c 的注册（由协调员统一做）；
 * runner 为 run_fix20251205b_minor345_selftests(void)。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>

#include "../src/util.h"
#include "../src/core/txn.h"

/* 跨 TU 的被测符号（定义在 src/core/txn.c；txn.h 未动，故在此 extern
 * 声明，不改头文件——与 selftest_fix20251205_high2.c 同一惯例）。 */
extern int txn_home_dir_under_root(const char *home, const char *root);
extern int txn_account_delete_guard(struct txn *t, char **argv);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

static char *spath(const char *rel) { return str_fmt("%s/%s", g_sandbox, rel); }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20251205b_minor345: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

/* 文件全文（不存在返回 NULL，调用方 free）。 */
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

static int file_contains(const char *path, const char *needle)
{
    char *c = rfile(path);
    int found = (c && strstr(c, needle) != NULL);
    free(c);
    return found;
}

/* ---- A 组：sed -i 快照登记（真实 txn 提交路径） ---- */

/* 跑一条 sed RUN_REQ 步骤并提交；返回 txn_commit 的返回值。
 * 每例用独立备份目录，以便用 <bd>/.manifest 精确核对登记了哪些路径。 */
static int run_sed_commit(const char *tag, const char **argv)
{
    char *bd = spath(tag);
    char *man = str_fmt("%s/.manifest", bd);
    FILE *log = fopen("/dev/null", "w");
    struct txn_round *rd;
    struct txn *t;
    struct txn_step st;
    int rc;
    if (!log) { free(bd); free(man); return -99; }
    rd = txn_round_begin(bd, log);
    if (!rd) { fclose(log); free(bd); free(man); return -99; }
    t = txn_new(rd, "item", 0);
    if (!t) { txn_round_end(rd); fclose(log); free(bd); free(man); return -99; }
    memset(&st, 0, sizeof(st));
    st.argv = argv;
    st.onfail = ONFAIL_ABORT;
    if (txn_queue_run_steps(t, &st, 1, 1) != 0) {
        txn_free(t); txn_round_end(rd); fclose(log); free(bd); free(man);
        return -99;
    }
    rc = txn_commit(t);
    txn_free(t);
    txn_round_end(rd);
    fclose(log);
    free(bd);
    free(man);
    return rc;
}

/* 某例备份目录的 manifest 是否提及 needle（路径登记即留痕）。 */
static int manifest_mentions(const char *tag, const char *needle)
{
    char *bd = spath(tag);
    char *man = str_fmt("%s/.manifest", bd);
    int found = file_contains(man, needle);
    free(bd);
    free(man);
    return found;
}

static void test_sed_snapshot_guard(void)
{
    /* A1：-e 表达式不得被当文件登记；旧启发式下本例提交直接失败
     *（表达式是相对路径，txn_path_safe 拒绝 → 整步被拒）。 */
    {
        char *target = spath("a1/target.txt");
        const char *av[] = { "sed", "-i", "-e", "s/foo/bar/g", target, NULL };
        wfile(target, "foo foo\n");
        CHECK(run_sed_commit("a1/backup", av) == 0);
        CHECK(file_contains(target, "bar bar\n"));
        CHECK(manifest_mentions("a1/backup", target));
        CHECK(!manifest_mentions("a1/backup", "s/foo/bar/g"));
        free(target);
    }
    /* A2：无 -e 时首个非选项参数是脚本本身，只登记其余文件。 */
    {
        char *target = spath("a2/target.txt");
        const char *av[] = { "sed", "-i", "s/foo/bar/g", target, NULL };
        wfile(target, "foo foo\n");
        CHECK(run_sed_commit("a2/backup", av) == 0);
        CHECK(file_contains(target, "bar bar\n"));
        CHECK(manifest_mentions("a2/backup", target));
        CHECK(!manifest_mentions("a2/backup", "s/foo/bar/g"));
        free(target);
    }
    /* A3：多个 -e 表达式一律不得登记，只登记文件。 */
    {
        char *target = spath("a3/target.txt");
        const char *av[] = { "sed", "-i", "-e", "s/a/b/", "-e", "s/c/d/", target, NULL };
        wfile(target, "a c\n");
        CHECK(run_sed_commit("a3/backup", av) == 0);
        CHECK(file_contains(target, "b d\n"));
        CHECK(manifest_mentions("a3/backup", target));
        CHECK(!manifest_mentions("a3/backup", "s/a/b/"));
        CHECK(!manifest_mentions("a3/backup", "s/c/d/"));
        free(target);
    }
    /* A4：-f 脚本文件只读、从不被 -i 改写，不得登记；只登记目标。 */
    {
        char *script = spath("a4/script.sed");
        char *target = spath("a4/target.txt");
        const char *av[] = { "sed", "-i", "-f", script, target, NULL };
        wfile(script, "s/foo/bar/\n");
        wfile(target, "foo\n");
        CHECK(run_sed_commit("a4/backup", av) == 0);
        CHECK(file_contains(target, "bar\n"));
        CHECK(manifest_mentions("a4/backup", target));
        CHECK(!manifest_mentions("a4/backup", script));
        free(script);
        free(target);
    }
    /* A5：无 -i 时 sed 不改写文件，什么都不登记（文件内容也不变）。 */
    {
        char *target = spath("a5/target.txt");
        const char *av[] = { "sed", "-e", "s/foo/bar/", target, NULL };
        wfile(target, "foo\n");
        CHECK(run_sed_commit("a5/backup", av) == 0);
        CHECK(file_contains(target, "foo\n"));
        CHECK(!manifest_mentions("a5/backup", target));
        free(target);
    }
    /* A6：短选项簇 -ne：e 吃掉下一个参数（表达式），不得登记。
     * 表达式须带 p：GNU sed -i -n 下无 p/w 命令会写空文件（sed 语义，
     * 与守卫无关），带 p 才把改写行写回。 */
    {
        char *target = spath("a6/target.txt");
        const char *av[] = { "sed", "-i", "-ne", "s/foo/bar/p", target, NULL };
        wfile(target, "foo\n");
        CHECK(run_sed_commit("a6/backup", av) == 0);
        CHECK(file_contains(target, "bar\n"));
        CHECK(manifest_mentions("a6/backup", target));
        CHECK(!manifest_mentions("a6/backup", "s/foo/bar/p"));
        free(target);
    }
    /* A7：长选项 --expression 独立参数形态。 */
    {
        char *target = spath("a7/target.txt");
        const char *av[] = { "sed", "-i", "--expression", "s/foo/bar/", target, NULL };
        wfile(target, "foo\n");
        CHECK(run_sed_commit("a7/backup", av) == 0);
        CHECK(file_contains(target, "bar\n"));
        CHECK(manifest_mentions("a7/backup", target));
        CHECK(!manifest_mentions("a7/backup", "s/foo/bar/"));
        free(target);
    }
    /* A8：--in-place=.bak（长选项附值形态）+ -e；目标仍被登记。 */
    {
        char *target = spath("a8/target.txt");
        const char *av[] = { "sed", "--in-place=.bak", "-e", "s/foo/bar/", target, NULL };
        wfile(target, "foo\n");
        CHECK(run_sed_commit("a8/backup", av) == 0);
        CHECK(file_contains(target, "bar\n"));
        CHECK(manifest_mentions("a8/backup", target));
        CHECK(!manifest_mentions("a8/backup", "s/foo/bar/"));
        free(target);
    }
    /* A9：-- 之后全是文件（首个仍是脚本，无 -e/-f 时跳过它）。 */
    {
        char *target = spath("a9/target.txt");
        const char *av[] = { "sed", "-i", "--", "s/foo/bar/", target, NULL };
        wfile(target, "foo\n");
        CHECK(run_sed_commit("a9/backup", av) == 0);
        CHECK(file_contains(target, "bar\n"));
        CHECK(manifest_mentions("a9/backup", target));
        CHECK(!manifest_mentions("a9/backup", "s/foo/bar/"));
        free(target);
    }
    /* A10：-e + -- 组合：表达式不登记，-- 后的文件登记。 */
    {
        char *target = spath("a10/target.txt");
        const char *av[] = { "sed", "-i", "-e", "s/foo/bar/", "--", target, NULL };
        wfile(target, "foo\n");
        CHECK(run_sed_commit("a10/backup", av) == 0);
        CHECK(file_contains(target, "bar\n"));
        CHECK(manifest_mentions("a10/backup", target));
        CHECK(!manifest_mentions("a10/backup", "s/foo/bar/"));
        free(target);
    }
}

/* ---- B 组：家目录真实性校验 ---- */

/* 在 fake_root 下建 fake passwd（etc/passwd）与家目录树；
 * 返回 fake_root（调用方 free）。CCS_AUDIT_ROOT 指向它期间，
 * txn 层解析的就是这份 passwd（与检查层同一 RP 前缀来源）。 */
static char *setup_fake_root(void)
{
    char *root = spath("b/fakeroot");
    char *pw = str_fmt("%s/etc/passwd", root);
    char *alice_home = str_fmt("%s/home/alice", root);
    char *sym_home = str_fmt("%s/home/sym", root);
    char *etc_dir = str_fmt("%s/etc", root);
    wfile(pw,
          "root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
          "alice:x:1000:1000:alice:/home/alice:/bin/bash\n"
          "mallory:x:1001:1001:mallory:/etc:/bin/bash\n"
          "shared:x:1002:1002:shared:/home:/bin/bash\n"
          "sym:x:1003:1003:sym:/home/sym:/bin/bash\n"
          "ghost_home:x:1004:1004:ghost:/home/ghost:/bin/bash\n"
          "dotdot:x:1005:1005:dotdot:/home/../etc:/bin/bash\n");
    mkdir_p(alice_home, 0755);
    {
        char *keep = str_fmt("%s/.keep", alice_home);
        wfile(keep, "x\n");
        free(keep);
    }
    /* /home/sym 是指向 fake etc 的符号链接（逐段 symlink 攻击）。
     * setup_fake_root 会被调多次（守卫直调 + 端到端），先 unlink 保证幂等。 */
    mkdir_p(etc_dir, 0755);
    unlink(sym_home);
    if (symlink(etc_dir, sym_home) != 0) {
        fprintf(stderr, "selftest_fix20251205b_minor345: symlink 失败：%s\n", sym_home);
        exit(1);
    }
    /* /home/ghost 故意不存在：无删除面，字面校验通过即放行。 */
    free(pw);
    free(alice_home);
    free(sym_home);
    free(etc_dir);
    return root;
}

static void test_home_dir_under_root(void)
{
    char *root = spath("b/root");
    char *good = str_fmt("%s/home/alice", root);
    char *good_deep = str_fmt("%s/home/alice/docs", root);
    char *syslink = str_fmt("%s/home/sym", root);
    char *real_etc = str_fmt("%s/etc", root);
    char *home = str_fmt("%s/home", root);
    mkdir_p(good_deep, 0755);
    mkdir_p(real_etc, 0755);
    if (symlink(real_etc, syslink) != 0) {
        fprintf(stderr, "selftest_fix20251205b_minor345: symlink 失败：%s\n", syslink);
        exit(1);
    }
    /* 真实存在的合规家目录（含深层子目录）。 */
    CHECK(txn_home_dir_under_root(good, home) == 1);
    CHECK(txn_home_dir_under_root(good_deep, home) == 1);
    /* 不存在的家目录：字面合规即放行（无删除面）。 */
    {
        char *ghost = str_fmt("%s/home/ghost", root);
        CHECK(txn_home_dir_under_root(ghost, home) == 1);
        free(ghost);
    }
    /* 根本身、系统路径、共享路径一律拒绝。 */
    CHECK(txn_home_dir_under_root(home, home) == 0);
    CHECK(txn_home_dir_under_root("/", "/home") == 0);
    CHECK(txn_home_dir_under_root("/etc", "/home") == 0);
    CHECK(txn_home_dir_under_root("/usr/sbin", "/home") == 0);
    CHECK(txn_home_dir_under_root("/home", "/home") == 0);
    CHECK(txn_home_dir_under_root("/home/../etc", "/home") == 0);
    CHECK(txn_home_dir_under_root("/home//alice", "/home") == 0);
    CHECK(txn_home_dir_under_root("/home2/alice", "/home") == 0);
    CHECK(txn_home_dir_under_root("home/alice", "/home") == 0);
    CHECK(txn_home_dir_under_root("", "/home") == 0);
    CHECK(txn_home_dir_under_root(NULL, "/home") == 0);
    CHECK(txn_home_dir_under_root(good, NULL) == 0);
    /* 家目录本身是符号链接（指向 root 内合规目录也不行：逐段须真实）。 */
    CHECK(txn_home_dir_under_root(syslink, home) == 0);
    /* 家目录是普通文件，不是目录。 */
    {
        char *f = str_fmt("%s/home/afile", root);
        wfile(f, "x\n");
        CHECK(txn_home_dir_under_root(f, home) == 0);
        free(f);
    }
    free(root);
    free(good);
    free(good_deep);
    free(syslink);
    free(real_etc);
    free(home);
}

static void test_account_delete_guard(void)
{
    char *root = setup_fake_root();
    char *old_root = getenv("CCS_AUDIT_ROOT") ? xstrdup(getenv("CCS_AUDIT_ROOT")) : NULL;
    setenv("CCS_AUDIT_ROOT", root, 1);
    /* 合规家目录的 userdel -r：放行（返回 0 = 不拦截）。 */
    {
        char *av[] = { "userdel", "-r", "alice", NULL };
        CHECK(txn_account_delete_guard(NULL, av) == 0);
    }
    /* 家目录不存在但字面合规：放行（无删除面）。 */
    {
        char *av[] = { "userdel", "-r", "ghost_home", NULL };
        CHECK(txn_account_delete_guard(NULL, av) == 0);
    }
    /* 家目录指向系统路径 /etc、根 /home、符号链接、.. 逃逸：一律拒绝。 */
    {
        char *av[] = { "userdel", "-r", "mallory", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    {
        char *av[] = { "userdel", "-r", "shared", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    {
        char *av[] = { "userdel", "-r", "sym", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    {
        char *av[] = { "userdel", "-r", "dotdot", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    /* 系统用户（/root、/usr/sbin、/nonexistent）：拒绝。 */
    {
        char *av[] = { "userdel", "-r", "root", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    {
        char *av[] = { "userdel", "-r", "daemon", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    {
        char *av[] = { "userdel", "-r", "nobody", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    /* passwd 里查不到用户：fail-closed，拒绝。 */
    {
        char *av[] = { "userdel", "-r", "ccs-no-such-user-xyz", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    /* 无 -r 的 userdel（如 -f）：不删家目录，不在本校验范围，放行。 */
    {
        char *av[] = { "userdel", "-f", "mallory", NULL };
        CHECK(txn_account_delete_guard(NULL, av) == 0);
    }
    /* 绝对路径形态 + -rf 簇：同样拦截。 */
    {
        char *av[] = { "/usr/sbin/userdel", "-rf", "mallory", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    /* FreeBSD 形态 pw userdel -n <name> -r：同样拦截。 */
    {
        char *av[] = { "pw", "userdel", "-n", "mallory", "-r", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    {
        char *av[] = { "pw", "userdel", "-n", "alice", "-r", NULL };
        CHECK(txn_account_delete_guard(NULL, av) == 0);
    }
    /* pw userdel 无 -r：不删家目录，放行。 */
    {
        char *av[] = { "pw", "userdel", "-n", "mallory", NULL };
        CHECK(txn_account_delete_guard(NULL, av) == 0);
    }
    /* 其他命令不受影响。 */
    {
        char *av[] = { "useradd", "-m", "alice", NULL };
        CHECK(txn_account_delete_guard(NULL, av) == 0);
    }
    /* -R/--root chroot 形态：家目录解析口径不适用，fail-closed 拒绝。 */
    {
        char *av[] = { "userdel", "-r", "-R", "/mnt/target", "alice", NULL };
        CHECK(txn_account_delete_guard(NULL, av) != 0);
    }
    if (old_root) { setenv("CCS_AUDIT_ROOT", old_root, 1); free(old_root); }
    else unsetenv("CCS_AUDIT_ROOT");
    free(root);
}

/* 端到端：伪造家目录指向 /etc 的 userdel -r 经真实 txn 提交必须被
 * 拦截（commit 失败、回滚），且真实系统无任何用户被删（mallory 在
 * 真实 passwd 里不存在；即使守卫失效，userdel 也会因查无此人失败，
 * 双重安全）。 */
static void test_account_delete_guard_end_to_end(void)
{
    char *root = setup_fake_root();
    char *old_root = getenv("CCS_AUDIT_ROOT") ? xstrdup(getenv("CCS_AUDIT_ROOT")) : NULL;
    char *bd = spath("b/e2e-backup");
    FILE *log;
    struct txn_round *rd;
    struct txn *t;
    struct txn_step st;
    const char *av[] = { "userdel", "-r", "mallory", NULL };
    setenv("CCS_AUDIT_ROOT", root, 1);
    log = fopen("/dev/null", "w");
    CHECK(log != NULL);
    rd = txn_round_begin(bd, log);
    CHECK(rd != NULL);
    t = txn_new(rd, "item", 0);
    CHECK(t != NULL);
    memset(&st, 0, sizeof(st));
    st.argv = av;
    st.onfail = ONFAIL_ABORT;
    CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
    CHECK(txn_commit(t) != 0);
    txn_free(t);
    txn_round_end(rd);
    fclose(log);
    if (old_root) { setenv("CCS_AUDIT_ROOT", old_root, 1); free(old_root); }
    else unsetenv("CCS_AUDIT_ROOT");
    free(root);
    free(bd);
}

/* ---- C 组：第 5 项 smoke 清理口径 ---- */

static void test_smoke_cleanup_discipline(void)
{
    /* 复审报告 §二 新发现 3 之 5 提到的两处路径是第一份审查在其
     * 机器上的复现残留；我方 smoke 从不用固定路径——本机此刻须无
     * 此二残留（主聊 2026-12-05 已核实本机不存在，本组把它锁成回归）。 */
    CHECK(access("/tmp/ccs-cwdtest2-injected-out2", F_OK) != 0);
    CHECK(access("/tmp/evil-debs", F_OK) != 0);
    /* 本文件沙箱本身是 mkdtemp 唯一目录（非固定路径），且 runner 末尾
     * 显式 rm_rf + atexit 回兜；此处只锁定“沙箱确实存在且唯一”
     *（清理断言在 runner 末尾，见 run_fix20251205b_minor345_selftests）。 */
    CHECK(g_sandbox[0] != '\0' && strstr(g_sandbox, "ccs-fix20251205b-minor345-") != NULL);
    {
        struct stat st;
        CHECK(stat(g_sandbox, &st) == 0 && S_ISDIR(st.st_mode));
    }
}

int fix20251205b_minor345_selftest_failures(void) { return g_fail; }
int fix20251205b_minor345_selftest_skips(void) { return g_skip; }

static void cleanup_sandbox_atexit(void)
{
    if (g_sandbox[0] != '\0') rm_rf(g_sandbox);
}

void run_fix20251205b_minor345_selftests(void)
{
    char tmpl[] = "/tmp/ccs-fix20251205b-minor345-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205b_minor345: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    /* finally 式清理：wfile 等辅助失败时 exit(1) 也会走 atexit，不留沙箱。 */
    atexit(cleanup_sandbox_atexit);
    test_sed_snapshot_guard();
    test_home_dir_under_root();
    test_account_delete_guard();
    test_account_delete_guard_end_to_end();
    test_smoke_cleanup_discipline();
    printf("selftest_fix20251205b_minor345: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    /* 显式清理并断言沙箱确实消失（atexit 只是异常路径的回兜）。 */
    if (rm_rf(g_sandbox) != 0) {
        fprintf(stderr, "selftest_fix20251205b_minor345: 清理沙箱失败：%s\n", g_sandbox);
        g_fail++;
    } else {
        struct stat st;
        if (stat(g_sandbox, &st) == 0) {
            fprintf(stderr, "selftest_fix20251205b_minor345: 沙箱清理后仍存在：%s\n", g_sandbox);
            g_fail++;
        }
    }
    g_sandbox[0] = '\0';
}

/* 附：Makefile cp-artifact smoke 的 finally 式清理（协调员复核用，
 * 不在本文件内——原生进程内无 artifact）：
 *   SMOKE_DIR=$(mktemp -d /tmp/ccs-smoke-XXXXXX)（唯一目录）；
 *   trap 'rm -rf "$SMOKE_DIR"' EXIT，INT/TERM 的 trap 另带 exit 130/143
 *   （见 Makefile cp-artifact [3/4]），smoke 中途 exit 1 或被信号中断
 *   也会清理，不留 /tmp 残留。
 *   同款 trap 已进 tests/cli-smoke.sh。
 */
