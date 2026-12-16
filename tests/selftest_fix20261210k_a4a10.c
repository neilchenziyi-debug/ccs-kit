/* selftest_fix20261210k_a4a10.c — 2026-12-10 深度审查修复分片 C（A4/A10）回归自检
 *（审查报告 docs/review-v3-deep8-2026-12-10.md §A4/A10，分片 C）。
 *
 * A4（隔离区部分不可读时 undo 漏还原并返回 0）：undo_walk_quarantine
 * 原先列目录失败直接返回 0、父层忽略 rmdir 失败。修复：只将“可选隔离
 * 根不存在”视为无事可做；对已发现目录的访问/遍历错误累计失败、输出
 * 未还原路径，CLI 经 txn_undo 失败数返回非零。
 *   - T1：quarantine 本身是普通文件（listdir ENOTDIR）：root 下也能
 *     复现的确定性分支，断言失败数 1 且输出含“无法列出隔离目录”。
 *   - T2：隔离区含 chmod 000 子目录：root 时 fork 子进程 setgid/setuid
 *     nobody(65534) 跑 txn_undo（F8 同款降权子测）；夹具预先 chown 给
 *     nobody、备份目录 700。断言恰好 1 个失败（rmdir 余波不重复计数）、
 *     输出含未还原路径、锁内文件仍在隔离区、对照文件已还原。
 *   - T3：有 manifest、无 quarantine 根 = 无事可做（防矫枉过正）：
 *     真实 txn 建出整轮备份后整目录 undo 返回 0、文件还原。
 *   - T4：隔离物还原失败时 rmdir 余波不重复计数（原路径是被非空目录
 *     占住的文件）：断言失败数恰好 1。
 *
 * A10（回滚部分失败时 CLI 仍宣称“已按文件级快照还原本项”）：
 * txn_commit 返回码现区分动作失败/中断 × 回滚成功/未完全成功
 *（0 成功；1 动作失败+回滚成功；2 中断+回滚成功；3 动作失败+回滚
 * 未完全成功；4 中断+回滚未完全成功），txn_last_rollback_bad /
 * txn_last_rollback_snap_dir 传回失败数与保留的快照目录。
 *   - T1：FS_WRITE 应用后、提交内用 unlink 步骤删快照镜像（快照在执行时
 *     才生成，提交前删不到；unlink 绕过快照防线），再跑 /bin/false 触发
 *     回滚：断言返回 3、bad==1、保留快照目录存在、目标文件仍为修改后内容
 *     （未还原）。
 *   - T2：对照（镜像完好）：返回 1、bad==0、快照指针 NULL、文件已
 *     还原、快照目录已删。
 *   - T3：成功提交返回 0、bad==0、快照指针 NULL。
 *   - T4：提交前访问函数返回 0/NULL。
 * 中断分支（返回 2/4）需信号注入，不在本组覆盖，见 SUMMARY 残余。
 *
 * 模式与 tests/selftest_fix20261206d_txn.c 一致：mkdtemp 沙箱 + 自有
 * 计数器；唯一真实系统接触是在沙箱内跑 /bin/false 与改权限/属主。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/txn.h"

extern void txn_undo_set_allow_unregistered(int v); /* P1-17 夹具放行 */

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

int fix20261210k_a4a10_selftest_failures(void) { return g_fail; }
int fix20261210k_a4a10_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261210k_a4a10: cannot write %s\n", path); exit(1); }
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

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* 把 FILE*（tmpfile）全文读成 malloc 串。 */
static char *read_tmpfile(FILE *f)
{
    rewind(f);
    struct sbuf sb;
    sb_init(&sb);
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) sb_addn(&sb, buf, n);
    if (!sb.buf) return xstrdup("");
    return sb.buf;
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

static void queue_false_step(struct txn *t)
{
    const char *av[] = { "/bin/false", NULL };
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, st, 1, 1);
}

/* ================= A4 ================= */

/* T1：quarantine 本身是普通文件（listdir ENOTDIR）：root 下可复现。 */
static void test_a4_quarantine_root_is_file(void)
{
    char *bd = spath("a4t1");
    mkdir(bd, 0700);
    char *qf = str_fmt("%s/quarantine", bd);
    wfile(qf, "not a dir\n");
    FILE *out = tmpfile();
    int fails = txn_undo(bd, NULL, 0, out);
    char *text = read_tmpfile(out);
    fclose(out);
    CHECK(fails == 1);
    CHECK(contains(text, "无法列出隔离目录"));
    CHECK(contains(text, bd));
    free(text);
    free(qf);
    spath_release(bd);
}

/* T2 降权子进程体：跑 txn_undo，把 undo 输出写进备份目录内的结果文件
 *（备份目录属主 nobody，子进程可写），失败数折进退出码：
 * 0=恰好 1 个失败，1=undo 返回 0（旧 bug），2=失败数不是 1，3=异常。 */
static void test_a4_child_run(const char *bd)
{
    txn_undo_set_allow_unregistered(1); /* P1-17：夹具无 Q 登记，显式放行 */
    FILE *out = tmpfile();
    if (!out) _exit(3);
    int fails = txn_undo(bd, NULL, 0, out);
    fflush(out);
    char *text = read_tmpfile(out);
    fclose(out);
    char *rf = str_fmt("%s/child-out", bd);
    FILE *rfp = fopen(rf, "wb");
    if (rfp) { fputs(text ? text : "", rfp); fclose(rfp); }
    free(text);
    free(rf);
    _exit(fails == 1 ? 0 : (fails == 0 ? 1 : 2));
}

/* 递归 chown（不跟随链接）：降权子测的夹具须属主 nobody。 */
static void chown_tree(const char *path, uid_t uid, gid_t gid)
{
    int rc = lchown(path, uid, gid);
    (void)rc; /* 夹具 chown 失败时后续断言会暴露（子进程进不去/属主不对） */
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *child = str_fmt("%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) chown_tree(child, uid, gid);
        else { rc = lchown(child, uid, gid); (void)rc; }
        free(child);
    }
    closedir(d);
}

/* T2：隔离区含 chmod 000 子目录。root 时降权跑，非 root 时进程内跑。 */
static void test_a4_unreadable_subdir(void)
{
    char *bd = spath("a4t2");
    char *orig = spath("a4t2-orig");
    /* 隔离物布局：<bd>/quarantine + 绝对原路径 */
    char *qok = str_fmt("%s/quarantine%s/ok.txt", bd, orig);
    char *qsec = str_fmt("%s/quarantine%s/sub/secret.txt", bd, orig);
    char *qsub = str_fmt("%s/quarantine%s/sub", bd, orig);
    wfile(qok, "control-content\n");
    wfile(qsec, "secret-content\n");
    mkdir(orig, 0755);
    char *osub = str_fmt("%s/sub", orig);
    mkdir(osub, 0755);
    /* 夹具属主：降权子进程以 nobody 跑，备份目录须属主=nobody 且 700；
     * 沙箱祖先目录须放行遍历（mkdtemp 默认 0700，nobody 进不去）。 */
    chmod(g_sandbox, 0755);
    chmod(bd, 0700);
    chmod(orig, 0755);
    chmod(osub, 0755);
    chmod(qsub, 0000);
    if (chown(bd, 65534, 65534) != 0 || chown(orig, 65534, 65534) != 0) {
        SKIP("chown 夹具给 nobody 失败，无法跑降权子测");
        goto done;
    }
    /* 隔离区内的目录/文件也一并给 nobody（刚建时属主是 root）。 */
    chown_tree(bd, 65534, 65534);
    chown_tree(orig, 65534, 65534);
    chmod(qsub, 0000); /* chown 不改模式，锁目录保持无遍历权限 */

    int fails = -1;
    char *text = NULL;
    if (geteuid() != 0) {
        txn_undo_set_allow_unregistered(1);
        FILE *out = tmpfile();
        fails = txn_undo(bd, NULL, 0, out);
        txn_undo_set_allow_unregistered(0);
        text = read_tmpfile(out);
        fclose(out);
    } else {
        /* root：fork 子进程降权 nobody(65534) 跑。子进程把 undo 输出
         * 写进 <bd>.child-out，失败数折进退出码（0=恰好 1 个失败）。 */
        pid_t pid = fork();
        if (pid < 0) {
            SKIP("fork 失败，无法跑降权子测");
            goto done;
        }
        if (pid == 0) {
            if (setgid(65534) != 0 || setuid(65534) != 0) _exit(3);
            test_a4_child_run(bd);
            _exit(3); /* 不可达 */
        }
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
        if (!WIFEXITED(st)) {
            SKIP("降权子进程未能跑完 undo，未断言");
            goto done;
        }
        int code = WEXITSTATUS(st);
        if (code == 3) {
            SKIP("降权子进程 setuid/tmpfile 异常，未断言");
            goto done;
        }
        fails = (code == 0) ? 1 : (code == 1 ? 0 : 2);
        char *rf = str_fmt("%s/child-out", bd);
        text = rfile(rf);
        remove(rf);
        free(rf);
    }

    CHECK(fails == 1);
    CHECK(contains(text, "无法列出隔离目录"));
    CHECK(contains(text, "其中内容未还原"));
    /* 锁内文件仍在隔离区、对照文件已还原。P2-30：非 root（nobody
     * 本人）对 0000 目录无遍历权限，access(qsec) 恒 EACCES，旧断言
     * 注定 FAIL；undo 已结束，先恢复目录权限再核实文件仍在——
     * 验证的是同一事实（未被还原/删除），不是绕过。 */
    chmod(qsub, 0755);
    CHECK(fexists(qsec));
    {
        char *restored = str_fmt("%s/ok.txt", orig);
        char *c = rfile(restored);
        CHECK(c && strcmp(c, "control-content\n") == 0);
        free(c);
        free(restored);
    }
    free(text);
done:
    chmod(qsub, 0755); /* 恢复权限，沙箱清理（root rm_rf）才能删干净 */
    free(qok);
    free(qsec);
    free(qsub);
    free(osub);
    spath_release(bd);
    spath_release(orig);
}

/* T3：有 manifest、无 quarantine 根 = 无事可做（防矫枉过正）。 */
static void test_a4_missing_quarantine_root_is_noop(void)
{
    char *f = spath("a4t3.conf");
    wfile(f, "KEY orig\n");
    char *bd = spath("a4t3");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("a4t3", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { spath_release(f); spath_release(bd); return; }
    txn_queue_fs_set(t, f, "KEY", "KEY changed");
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    /* 整轮备份只有 .manifest，无 quarantine 目录。 */
    char *qdir = str_fmt("%s/quarantine", bd);
    CHECK(!fexists(qdir));
    free(qdir);
    char *c = rfile(f);
    CHECK(c && strcmp(c, "KEY changed\n") == 0);
    free(c);
    FILE *out = tmpfile();
    int fails = txn_undo(bd, NULL, 0, out);
    char *text = read_tmpfile(out);
    fclose(out);
    CHECK(fails == 0);
    CHECK(!contains(text, "无法列出隔离目录"));
    c = rfile(f);
    CHECK(c && strcmp(c, "KEY orig\n") == 0);
    free(c);
    free(text);
    spath_release(f);
    spath_release(bd);
}

/* T4：隔离物还原失败时 rmdir 余波不重复计数（原路径被非空目录占住）。 */
static void test_a4_restore_failure_no_double_count(void)
{
    char *bd = spath("a4t4");
    char *orig = spath("a4t4-orig");
    char *qf = str_fmt("%s/quarantine%s/sub/f.txt", bd, orig);
    wfile(qf, "quarantined\n");
    /* 原路径 f.txt 是非空目录：rename 文件到其上必失败。 */
    char *blocker = str_fmt("%s/sub/f.txt/keep.txt", orig);
    wfile(blocker, "block\n");
    chmod(bd, 0700); /* wfile 的 mkdir_p 已建出 bd（0755），收紧到 0700 */
    txn_undo_set_allow_unregistered(1); /* P1-17：夹具无 Q 登记 */
    FILE *out = tmpfile();
    int fails = txn_undo(bd, NULL, 0, out);
    txn_undo_set_allow_unregistered(0);
    char *text = read_tmpfile(out);
    fclose(out);
    CHECK(fails == 1);
    /* P1-17：目标已存在改为拒绝覆盖（旧 rename 失败口径），
     * 失败计数与不重复计数意图不变。 */
    CHECK(contains(text, "拒绝还原隔离物"));
    CHECK(!contains(text, "无法清理隔离子目录"));
    CHECK(fexists(qf)); /* 未还原的隔离物仍在原处 */
    free(text);
    free(qf);
    free(blocker);
    spath_release(bd);
    spath_release(orig);
}

/* ================= A10 ================= */

/* T1：回滚未完全成功：FS_WRITE 应用后删快照镜像，再跑 /bin/false 触发回滚。
 * 故障注入必须发生在提交内：快照在 FS_WRITE 执行时才生成，提交前镜像尚不
 * 存在（此前版本在提交前 remove() 镜像，remove 直接 ENOENT 失败、整组假红）。
 * unlink 步骤排在 FS_WRITE 与 /bin/false 之间；unlink 不在快照防线命令表内
 *（run_step_snapshot_guard 只覆盖 rm/mv/cp/install/ln/truncate/tee/touch/
 * chmod/chown/chgrp/sed），不会触发防线把镜像再快照回去；也不是递归操作，
 * 不触发递归确认门。 */
static void test_a10_rollback_incomplete(void)
{
    char *f = spath("a10t1.txt");
    wfile(f, "ORIGINAL\n");
    char *bd = spath("a10t1");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("a10t1", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { spath_release(f); spath_release(bd); return; }
    txn_queue_fs_write(t, f, "MODIFIED\n");
    /* 提交内删 .txn-<item> 下的快照镜像，模拟镜像损坏/丢失。 */
    char *mirror = str_fmt("%s/.txn-item%s", txn_round_dir(rd), f);
    const char *av[] = { "/usr/bin/unlink", mirror, NULL };
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, st, 1, 1); /* 深拷贝 argv，随后可释放 mirror */
    free(mirror);
    queue_false_step(t);
    /* 提交前访问函数应为 0/NULL。 */
    CHECK(txn_last_rollback_bad(t) == 0);
    CHECK(txn_last_rollback_snap_dir(t) == NULL);
    int rc = txn_commit(t);
    int bad = txn_last_rollback_bad(t);
    const char *snap = txn_last_rollback_snap_dir(t);
    char *snap_copy = snap ? xstrdup(snap) : NULL;
    CHECK(rc == 3);
    CHECK(bad == 1);
    CHECK(snap_copy != NULL);
    CHECK(snap_copy && fexists(snap_copy)); /* 保留的快照目录真实存在 */
    char *c = rfile(f);
    CHECK(c && strcmp(c, "MODIFIED\n") == 0); /* 未还原：仍是修改后内容 */
    free(c);
    free(snap_copy);
    end_txn(t, rd);
    spath_release(f);
    spath_release(bd);
}

/* T2：对照——镜像完好时回滚成功：返回 1、bad==0、快照已删、文件已还原。 */
static void test_a10_rollback_complete(void)
{
    char *f = spath("a10t2.txt");
    wfile(f, "ORIGINAL\n");
    char *bd = spath("a10t2");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("a10t2", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { spath_release(f); spath_release(bd); return; }
    txn_queue_fs_write(t, f, "MODIFIED\n");
    queue_false_step(t);
    int rc = txn_commit(t);
    int bad = txn_last_rollback_bad(t);
    const char *snap = txn_last_rollback_snap_dir(t);
    char *snapdir = str_fmt("%s/.txn-item", txn_round_dir(rd));
    CHECK(rc == 1);
    CHECK(bad == 0);
    CHECK(snap == NULL);
    CHECK(!fexists(snapdir)); /* 回滚成功后快照目录已删 */
    char *c = rfile(f);
    CHECK(c && strcmp(c, "ORIGINAL\n") == 0);
    free(c);
    free(snapdir);
    end_txn(t, rd);
    spath_release(f);
    spath_release(bd);
}

/* T3：成功提交返回 0、bad==0、快照指针 NULL。 */
static void test_a10_commit_success(void)
{
    char *f = spath("a10t3.txt");
    wfile(f, "ORIGINAL\n");
    char *bd = spath("a10t3");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("a10t3", "item", 0, NULL, &rd);
    CHECK(t != NULL);
    if (!t) { spath_release(f); spath_release(bd); return; }
    txn_queue_fs_write(t, f, "MODIFIED\n");
    int rc = txn_commit(t);
    CHECK(rc == 0);
    CHECK(txn_last_rollback_bad(t) == 0);
    CHECK(txn_last_rollback_snap_dir(t) == NULL);
    char *c = rfile(f);
    CHECK(c && strcmp(c, "MODIFIED\n") == 0);
    free(c);
    end_txn(t, rd);
    spath_release(f);
    spath_release(bd);
}

void run_fix20261210k_a4a10_selftests(void)
{
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = stderr;
    char tmpl[] = "/tmp/ccs-fix20261210k-a4a10-XXXXXX";
    if (!mkdtemp(tmpl)) { fprintf(stderr, "mkdtemp failed\n"); exit(1); }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_a4_quarantine_root_is_file();
    test_a4_unreadable_subdir();
    test_a4_missing_quarantine_root_is_noop();
    test_a4_restore_failure_no_double_count();
    test_a10_rollback_incomplete();
    test_a10_rollback_complete();
    test_a10_commit_success();
    spath_free_all();
    rm_rf(g_sandbox);
    if (g_devnull != stderr) fclose(g_devnull);
}
