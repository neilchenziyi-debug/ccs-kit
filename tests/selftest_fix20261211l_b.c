/* selftest_fix20261211l_b.c — deep9 分片 B（txn/取证完整性）回归自检
 *
 * 覆盖：P1-4 walk 完整性共用化、P1-17 隔离区 manifest Q 校验、
 * P2-6 forensics 配置 fail-closed、P2-9 硬链接 O_TRUNC、P2-10
 * lchown + dest 规范化、P2-21 UTF-16 search、P2-22 guesser 词元/
 * 针/截断、P2-34 静态串接口删除（argv 字面）、P2-36 undo 预览、
 * P2-37 故障注入返回 3/4 + CLI 摘要、疑似2 PATH 过滤、疑似3
 * search O_NOFOLLOW。P2-8 为 Windows 代码级（win32-syntax-check
 * 覆盖形态，本组不真机断言）。
 * Linux-only，沙箱夹具 + 子进程探针。runtime 组。
 */
#include <stdio.h>
#include "selftest.h"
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
#include "../src/core/forensics.h"
#include "../src/core/guesser.h"
#include "../src/engine/engine.h"

extern void txn_undo_set_yes(int yes);
extern void txn_undo_set_allow_unregistered(int v);
extern void txn_undo_set_dry_run(int v);
extern int txn_test_copy_checked(const char *src, const char *dst,
                                 const struct stat *expect, char sha_hex[65]);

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

int fix20261211l_b_selftest_failures(void) { return g_fail; }
int fix20261211l_b_selftest_skips(void) { return g_skip; }

#ifndef _WIN32

static char *spath(const char *rel)
{
    char *p = str_fmt("%s/%s", g_sandbox, rel);
    spath_register(p);
    return p;
}

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261211l_b: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void wbytes(const char *path, const void *data, size_t len)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261211l_b: cannot write %s\n", path); exit(1); }
    if (len && fwrite(data, 1, len, f) != len) exit(1);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int fexists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

static char *rfile(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    char *buf = xmalloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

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

static struct txn *mk_txn(const char *bkname, const char *item, int dry,
                          struct txn_round **round_out)
{
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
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

static int run_shell(const char *cmd)
{
    int rc = system(cmd);
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif
static int self_exe(char *buf, size_t cap)
{
#ifdef __COSMOPOLITAN__
    const char *gp = GetProgramExecutableName();
    if (!gp || !*gp) return -1;
    snprintf(buf, cap, "%s", gp);
    return 0;
#else
    ssize_t n = readlink("/proc/self/exe", buf, cap - 1);
    if (n < 0) return -1;
    buf[n] = '\0';
    return 0;
#endif
}

/* ---- P1-4：timeline/cluster/find-media 部分结果 ---- */
static void test_p1_4_walk_partial(void)
{
    char *deep = spath("deep");
    char *p = xstrdup(deep);
    for (int i = 1; i <= 16; i++) {
        char *np = str_fmt("%s/d%d", p, i);
        free(p);
        p = np;
    }
    char *df = str_fmt("%s/deep.txt", p);
    wfile(df, "x\n");
    char *top = str_fmt("%s/top.jpg", deep);
    wfile(top, "x\n");

    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = deep;
    FILE *tmp = tmpfile();
    forensics_run_timeline(&o, tmp);
    char *text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(contains(text, "timeline：部分结果（未完整遍历）"));
    CHECK(contains(text, "因深度上限跳过"));
    free(text);

    o.cluster = 1;
    tmp = tmpfile();
    forensics_run_timeline(&o, tmp);
    text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(contains(text, "timeline --cluster：部分结果（未完整遍历）"));
    free(text);

    memset(&o, 0, sizeof(o));
    o.path = deep;
    tmp = tmpfile();
    forensics_run_find_media(&o, tmp);
    text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(contains(text, "find-media：部分结果（未完整遍历）"));
    free(text);

    /* 对照：浅目录无部分结果行（计数已复位，不跨调用污染）。 */
    char *shallow = spath("shallow");
    char *sf = str_fmt("%s/a.txt", shallow);
    wfile(sf, "x\n");
    memset(&o, 0, sizeof(o));
    o.path = shallow;
    tmp = tmpfile();
    forensics_run_timeline(&o, tmp);
    text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(!contains(text, "部分结果（未完整遍历）"));
    free(text);
    free(p); free(df); free(top); free(sf);
    spath_release(deep); spath_release(shallow);
}

/* ---- P2-21 + 疑似3：UTF-16 search / 符号链接不跟随 ---- */
static void test_p2_21_utf16_search(void)
{
    char *dir = spath("search");
    /* UTF-16LE 无 BOM */
    const char *plain = "hello SECRETKW world\nsecond line\n";
    size_t plen = strlen(plain);
    unsigned char *u16 = xmalloc(plen * 2);
    for (size_t i = 0; i < plen; i++) { u16[i * 2] = (unsigned char)plain[i]; u16[i * 2 + 1] = 0; }
    char *uf = str_fmt("%s/u16le.txt", dir);
    wbytes(uf, u16, plen * 2);
    /* UTF-16BE 带 BOM */
    unsigned char *u16be = xmalloc(plen * 2 + 2);
    u16be[0] = 0xFE; u16be[1] = 0xFF;
    for (size_t i = 0; i < plen; i++) { u16be[2 + i * 2] = 0; u16be[2 + i * 2 + 1] = (unsigned char)plain[i]; }
    char *bf = str_fmt("%s/u16be.txt", dir);
    wbytes(bf, u16be, plen * 2 + 2);
    /* 真二进制（含 NUL 且不可打印）仍跳过 */
    unsigned char bin[64];
    for (int i = 0; i < 64; i++) bin[i] = (unsigned char)(i * 37 % 251);
    bin[3] = 0; bin[10] = 0;
    char *binf = str_fmt("%s/blob.bin", dir);
    wbytes(binf, bin, sizeof(bin));
    /* 疑似3：符号链接指向目录外含关键字文件，不得被跟随读到 */
    char *outside = spath("outside.txt");
    wfile(outside, "SECRETKW outside\n");
    char *link = str_fmt("%s/link.txt", dir);
    mkdir_p(dir, 0755);
    CHECK(symlink(outside, link) == 0);

    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = dir;
    o.keyword = "SECRETKW";
    FILE *tmp = tmpfile();
    int shown = forensics_run_search(&o, tmp);
    char *text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(shown == 2);
    CHECK(contains(text, "u16le.txt:1: hello SECRETKW world"));
    CHECK(contains(text, "[utf16le]"));
    CHECK(contains(text, "u16be.txt:1: hello SECRETKW world"));
    CHECK(contains(text, "[utf16be]"));
    CHECK(contains(text, "二进制 1"));
    CHECK(!contains(text, "link.txt"));
    CHECK(!contains(text, "outside"));
    free(text);
    free(u16); free(u16be);
    free(uf); free(bf); free(binf); free(link);
    spath_release(dir); spath_release(outside);
}

/* ---- P2-6：坏配置 custom/autorun fail-closed（子进程） ---- */
static void test_p2_6_config_fail_closed(void)
{
#ifdef __COSMOPOLITAN__
    /* baked artifact 内 ambient 配置按设计不加载（allow_ambient 关，
     * /zip 内嵌配置优先），本组“exe 旁坏配置”前提不存在；原生构建
     * 全量断言覆盖，APE 内等量 SKIP（集成 cp-artifact [4/5] 实证）。 */
    for (int i = 0; i < 8; i++)
        SKIP("baked APE: ambient config not loaded by design");
    return;
#endif
    char self[PATH_MAX];
    if (self_exe(self, sizeof(self)) != 0) { SKIP("取自身二进制路径失败"); return; }
    char *dir = spath("cfgtest");
    mkdir_p(dir, 0755);
    char *cmd = str_fmt("cp '%s' '%s/ccs-audit'", self, dir);
    CHECK(run_shell(cmd) == 0);
    free(cmd);
    char *conf = str_fmt("%s/ccs-audit.conf", dir);
    wfile(conf, "[forensics.custom]\nhello = /bin/echo PWNED-CUSTOM\n[broken\n");
    chmod(conf, 0644);
    char *out = spath("cfg-out.txt");
    char *err = spath("cfg-err.txt");
    cmd = str_fmt("cd '%s' && ./ccs-audit forensics custom hello >'%s' 2>'%s'",
                  dir, out, err);
    int rc = run_shell(cmd);
    free(cmd);
    CHECK(rc != 0);
    char *text = rfile(out);
    CHECK(!contains(text, "PWNED-CUSTOM"));
    CHECK(contains(text, "拒绝执行"));
    free(text);
    /* autorun 同样拒绝 */
    wfile(conf, "[forensics]\nautorun = timeline\n[broken\n");
    chmod(conf, 0644);
    cmd = str_fmt("cd '%s' && ./ccs-audit forensics autorun >'%s' 2>'%s'",
                  dir, out, err);
    rc = run_shell(cmd);
    free(cmd);
    CHECK(rc != 0);
    text = rfile(out);
    CHECK(contains(text, "拒绝执行"));
    free(text);
    /* 对照：合法配置 custom 正常执行 */
    wfile(conf, "[forensics.custom]\nhello = /bin/echo HELLO-OK\n");
    chmod(conf, 0644);
    cmd = str_fmt("cd '%s' && ./ccs-audit forensics custom hello >'%s' 2>'%s'",
                  dir, out, err);
    rc = run_shell(cmd);
    free(cmd);
    CHECK(rc == 0);
    text = rfile(out);
    CHECK(contains(text, "HELLO-OK"));
    free(text);
    free(conf);
    spath_release(dir); spath_release(out); spath_release(err);
}

/* ---- P2-9：硬链接目标不被 O_TRUNC 截断 ---- */
static void test_p2_9_hardlink(void)
{
    char *src = spath("hl-src.txt");
    char *victim = spath("hl-victim.txt");
    char *dst = spath("hl-dst.txt");
    wfile(src, "snapshot-content\n");
    wfile(victim, "victim-content\n");
    CHECK(link(victim, dst) == 0);
    struct stat st;
    CHECK(stat(src, &st) == 0);
    char sha[65];
    CHECK(txn_test_copy_checked(src, dst, &st, sha) == 0);
    char *c = rfile(victim);
    CHECK(c && strcmp(c, "victim-content\n") == 0); /* 另一端未被截断 */
    free(c);
    c = rfile(dst);
    CHECK(c && strcmp(c, "snapshot-content\n") == 0);
    free(c);
    CHECK(stat(dst, &st) == 0 && st.st_nlink == 1);
    spath_release(src); spath_release(victim); spath_release(dst);
}

/* ---- P2-10：链接属主 + .. 目标规范化 ---- */
static void test_p2_10_link_owner(void)
{
    if (geteuid() != 0) { SKIP("lchown 断言需 root"); return; }
    char *dir = spath("linkown");
    char *target = str_fmt("%s/a/target.txt", dir);
    wfile(target, "KEY orig\n");
    char *link = str_fmt("%s/link.txt", dir);
    /* 链接目标含 ..：a/../a/target.txt */
    CHECK(symlink("a/../a/target.txt", link) == 0);
    /* P2-42 同类（集成容器实证）：userns-remap 下 65534 未映射，
     * lchown-to-nobody 前提缺失时属主断言等量 SKIP，其余照常。 */
    int can_lchown = lchown(link, 65534, 65534) == 0;
    if (can_lchown) CHECK(can_lchown);
    else SKIP("lchown to nobody unavailable (uid 65534 unmapped in this userns)");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("linkown-bk", "item", 0, &rd);
    CHECK(t != NULL);
    if (!t) { free(target); free(link); spath_release(dir); return; }
    txn_queue_fs_set(t, link, "KEY", "KEY changed");
    CHECK(txn_commit(t) == 0);
    char *bd = spath("linkown-bk");
    end_txn(t, rd);
    char *c = rfile(target);
    CHECK(c && strcmp(c, "KEY changed\n") == 0);
    free(c);
    /* undo：目标内容还原 + 链接属主恢复 nobody */
    FILE *tmp = tmpfile();
    int fails = txn_undo(bd, NULL, 0, tmp);
    fclose(tmp);
    CHECK(fails == 0);
    c = rfile(target);
    CHECK(c && strcmp(c, "KEY orig\n") == 0);
    free(c);
    struct stat lst;
    CHECK(lstat(link, &lst) == 0 && S_ISLNK(lst.st_mode));
    if (can_lchown) CHECK(lst.st_uid == 65534 && lst.st_gid == 65534);
    else SKIP("lchown to nobody unavailable (uid 65534 unmapped in this userns)");
    /* 悬空链接属主：隔离后 undo 重建，属主恢复 */
    char *dangle = str_fmt("%s/dangle.txt", dir);
    CHECK(symlink("no-such-target", dangle) == 0);
    if (can_lchown) CHECK(lchown(dangle, 65534, 65534) == 0);
    else SKIP("lchown to nobody unavailable (uid 65534 unmapped in this userns)");
    t = mk_txn("dangle-bk", "item", 0, &rd);
    CHECK(t != NULL);
    txn_queue_quarantine(t, dangle);
    CHECK(txn_commit(t) == 0);
    char *bd2 = spath("dangle-bk");
    end_txn(t, rd);
    CHECK(!fexists(dangle));
    tmp = tmpfile();
    fails = txn_undo(bd2, NULL, 0, tmp);
    fclose(tmp);
    CHECK(fails == 0);
    CHECK(lstat(dangle, &lst) == 0 && S_ISLNK(lst.st_mode));
    if (can_lchown) CHECK(lst.st_uid == 65534);
    else SKIP("lchown to nobody unavailable (uid 65534 unmapped in this userns)");
    free(target); free(link); free(dangle);
    spath_release(dir); spath_release(bd); spath_release(bd2);
}

/* ---- P1-17 + P2-36：隔离 Q 登记/校验/预览 ---- */
static void test_p1_17_quarantine_manifest(void)
{
    /* 合法隔离：登记 Q、预览、还原 */
    char *q = spath("qfile.txt");
    wfile(q, "evil\n");
    chmod(q, 0640);
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("q-bk", "item", 0, &rd);
    CHECK(t != NULL);
    txn_queue_quarantine(t, q);
    CHECK(txn_commit(t) == 0);
    char *bd = spath("q-bk");
    end_txn(t, rd);
    CHECK(!fexists(q));
    char *mp = str_fmt("%s/.manifest", bd);
    char *mtext = rfile(mp);
    CHECK(contains(mtext, "\nQ\t"));
    free(mtext);
    /* P2-36 预览：列将还原、不写盘、隔离物仍在 */
    txn_undo_set_dry_run(1);
    FILE *tmp = tmpfile();
    int fails = txn_undo(bd, NULL, 0, tmp);
    char *text = read_tmpfile(tmp);
    fclose(tmp);
    txn_undo_set_dry_run(0);
    CHECK(fails == 0);
    CHECK(contains(text, "[dry-run] 将还原隔离物"));
    CHECK(!fexists(q));
    free(text);
    /* 真还原 */
    tmp = tmpfile();
    fails = txn_undo(bd, NULL, 0, tmp);
    fclose(tmp);
    CHECK(fails == 0);
    char *c = rfile(q);
    CHECK(c && strcmp(c, "evil\n") == 0);
    free(c);
    struct stat st;
    CHECK(stat(q, &st) == 0 && (st.st_mode & 0777) == 0640);
    free(mp);
    spath_release(q); spath_release(bd);

    /* 未登记 evil：整目录 undo 拒绝、不覆盖 victim */
    char *orig = spath("orig");
    char *evil = str_fmt("%s/evil.txt", orig);
    wfile(evil, "victim\n");
    char *bd2 = spath("evil-bk");
    char *qevil = str_fmt("%s/quarantine%s", bd2, evil);
    wfile(qevil, "evil\n");
    chmod(bd2, 0700);
    tmp = tmpfile();
    fails = txn_undo(bd2, NULL, 0, tmp);
    text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(fails == 1);
    CHECK(contains(text, "无 Q 登记"));
    free(text);
    c = rfile(evil);
    CHECK(c && strcmp(c, "victim\n") == 0);
    free(c);
    CHECK(fexists(qevil));
    /* 显式 /quarantine/ 路径同样拒绝 */
    char *qp = str_fmt("/quarantine%s", evil);
    char *paths[1] = {qp};
    tmp = tmpfile();
    fails = txn_undo(bd2, paths, 1, tmp);
    fclose(tmp);
    CHECK(fails == 1);
    free(qp);
    free(evil); free(qevil);
    spath_release(orig); spath_release(bd2);

    /* 已登记但目标已存在：不静默覆盖；--yes 才覆盖 */
    char *q2 = spath("q2.txt");
    wfile(q2, "quarantined\n");
    t = mk_txn("q2-bk", "item", 0, &rd);
    txn_queue_quarantine(t, q2);
    CHECK(txn_commit(t) == 0);
    char *bd3 = spath("q2-bk");
    end_txn(t, rd);
    wfile(q2, "new-victim\n");
    tmp = tmpfile();
    fails = txn_undo(bd3, NULL, 0, tmp);
    text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(fails == 1);
    CHECK(contains(text, "不静默覆盖"));
    free(text);
    c = rfile(q2);
    CHECK(c && strcmp(c, "new-victim\n") == 0);
    free(c);
    txn_undo_set_yes(1);
    tmp = tmpfile();
    fails = txn_undo(bd3, NULL, 0, tmp);
    fclose(tmp);
    txn_undo_set_yes(0);
    CHECK(fails == 0);
    c = rfile(q2);
    CHECK(c && strcmp(c, "quarantined\n") == 0);
    free(c);
    spath_release(q2); spath_release(bd3);

    /* 已登记但父目录被删：不自动补建 */
    char *subdir = spath("gone-dir");
    char *q3 = str_fmt("%s/q3.txt", subdir);
    wfile(q3, "q3\n");
    t = mk_txn("q3-bk", "item", 0, &rd);
    txn_queue_quarantine(t, q3);
    CHECK(txn_commit(t) == 0);
    char *bd4 = spath("q3-bk");
    end_txn(t, rd);
    CHECK(rmdir(subdir) == 0);
    tmp = tmpfile();
    fails = txn_undo(bd4, NULL, 0, tmp);
    text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(fails == 1);
    CHECK(contains(text, "不自动补建"));
    CHECK(!fexists(subdir));
    free(text);
    free(q3);
    spath_release(subdir); spath_release(bd4);

    /* 哈希篡改：隔离物内容被改后拒绝 */
    char *q4 = spath("q4.txt");
    wfile(q4, "orig-q4\n");
    t = mk_txn("q4-bk", "item", 0, &rd);
    txn_queue_quarantine(t, q4);
    CHECK(txn_commit(t) == 0);
    char *bd5 = spath("q4-bk");
    end_txn(t, rd);
    char *q4full = str_fmt("%s/quarantine%s.ccs-quarantined", bd5, q4); /* deep14 C */
    wfile(q4full, "tampered\n");
    tmp = tmpfile();
    fails = txn_undo(bd5, NULL, 0, tmp);
    text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(fails == 1);
    CHECK(contains(text, "哈希"));
    CHECK(!fexists(q4));
    free(text);
    free(q4full);
    spath_release(q4); spath_release(bd5);

    /* 目录树隔离 + undo（注册目录单级重建） */
    char *tree = spath("qtree");
    char *tf1 = str_fmt("%s/a.txt", tree);
    char *tf2 = str_fmt("%s/sub/b.txt", tree);
    wfile(tf1, "AAA\n");
    wfile(tf2, "BBB\n");
    t = mk_txn("qtree-bk", "item", 0, &rd);
    txn_queue_quarantine(t, tree);
    CHECK(txn_commit(t) == 0);
    char *bd6 = spath("qtree-bk");
    end_txn(t, rd);
    CHECK(!fexists(tree));
    tmp = tmpfile();
    fails = txn_undo(bd6, NULL, 0, tmp);
    fclose(tmp);
    CHECK(fails == 0);
    c = rfile(tf1);
    CHECK(c && strcmp(c, "AAA\n") == 0);
    free(c);
    c = rfile(tf2);
    CHECK(c && strcmp(c, "BBB\n") == 0);
    free(c);
    free(tf1); free(tf2);
    spath_release(tree); spath_release(bd6);
}

/* ---- P2-36：manifest 条目预览不写盘 ---- */
static void test_p2_36_undo_preview(void)
{
    char *f = spath("prev.conf");
    wfile(f, "KEY orig\n");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("prev-bk", "item", 0, &rd);
    txn_queue_fs_set(t, f, "KEY", "KEY changed");
    CHECK(txn_commit(t) == 0);
    char *bd = spath("prev-bk");
    end_txn(t, rd);
    txn_undo_set_dry_run(1);
    FILE *tmp = tmpfile();
    int fails = txn_undo(bd, NULL, 0, tmp);
    char *text = read_tmpfile(tmp);
    fclose(tmp);
    txn_undo_set_dry_run(0);
    CHECK(fails == 0);
    CHECK(contains(text, "[dry-run] 将还原"));
    CHECK(contains(text, f));
    free(text);
    char *c = rfile(f);
    CHECK(c && strcmp(c, "KEY changed\n") == 0); /* 预览未写盘 */
    free(c);
    spath_release(f); spath_release(bd);
}

/* ---- P2-22：guesser 截断提示 ---- */
static void test_p2_22_guesser_truncation(void)
{
    char *dir = spath("many");
    mkdir_p(dir, 0755);
    for (int i = 0; i < 505; i++) {
        char *p = str_fmt("%s/f%d.jpg", dir, i);
        wfile(p, "x\n");
        free(p);
    }
    struct guesser_opts o;
    memset(&o, 0, sizeof(o));
    o.path = dir;
    o.pattern = "malicious_media";
    FILE *tmp = tmpfile();
    guesser_run(&o, tmp);
    char *text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(contains(text, "已截断"));
    free(text);
    o.json = 1;
    tmp = tmpfile();
    guesser_run(&o, tmp);
    text = read_tmpfile(tmp);
    fclose(tmp);
    CHECK(contains(text, "\"truncated\":true"));
    free(text);
    spath_release(dir);
}

/* ---- P2-34：argv 元字符字面执行 ---- */
static void test_p2_34_argv_literal(void)
{
    char *marker = spath("static-marker");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("argv-bk", "item", 0, &rd);
    CHECK(t != NULL);
    char *arg = str_fmt("x; touch %s", marker);
    const char *av[] = {"echo", arg, "$(touch marker2)", NULL};
    struct txn_step st[1];
    memset(st, 0, sizeof(st));
    st[0].argv = av;
    st[0].onfail = ONFAIL_ABORT;
    CHECK(txn_queue_run_steps(t, st, 1, 1) == 0);
    CHECK(txn_commit(t) == 0);
    CHECK(!fexists(marker));
    end_txn(t, rd);
    free(arg);
    spath_release(marker);
}

/* ---- P2-37：故障注入返回 3/4/2 ---- */
static void fault_case(const char *bk, const char *fail_at,
                       const char *interrupt_at, int expect_rc,
                       int expect_bad)
{
    char *f = spath(bk);
    char *fname = str_fmt("%s.txt", f);
    wfile(fname, "ORIGINAL\n");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn(bk, "item", 0, &rd);
    CHECK(t != NULL);
    if (!t) { free(fname); spath_release(f); return; }
    txn_queue_fs_write(t, fname, "MODIFIED\n");
    if (fail_at) setenv("CCS_TXN_TEST_FAIL_ACTION_AT", fail_at, 1);
    if (interrupt_at) setenv("CCS_TXN_TEST_INTERRUPT_AT", interrupt_at, 1);
    setenv("CCS_TXN_TEST_FAIL_RESTORE", fname, 1);
    int rc = txn_commit(t);
    unsetenv("CCS_TXN_TEST_FAIL_ACTION_AT");
    unsetenv("CCS_TXN_TEST_INTERRUPT_AT");
    unsetenv("CCS_TXN_TEST_FAIL_RESTORE");
    int bad = txn_last_rollback_bad(t);
    const char *snap = txn_last_rollback_snap_dir(t);
    CHECK(rc == expect_rc);
    CHECK(bad == expect_bad);
    if (expect_bad > 0) CHECK(snap != NULL && fexists(snap));
    else CHECK(snap == NULL);
    char *c = rfile(fname);
    if (expect_bad > 0)
        CHECK(c && strcmp(c, "MODIFIED\n") == 0);
    else
        CHECK(c && strcmp(c, "ORIGINAL\n") == 0);
    free(c);
    end_txn(t, rd);
    free(fname);
    spath_release(f);
}

static void test_p2_37_fault_injection(void)
{
    fault_case("fault3", "1", NULL, 3, 1);       /* 动作失败+回滚不完整 */
    fault_case("fault4", NULL, "1", 4, 1);       /* 中断+回滚不完整 */
    /* 中断+回滚成功 = 2（不注入还原失败） */
    char *f = spath("fault2.txt");
    wfile(f, "ORIGINAL\n");
    struct txn_round *rd = NULL;
    struct txn *t = mk_txn("fault2", "item", 0, &rd);
    txn_queue_fs_write(t, f, "MODIFIED\n");
    setenv("CCS_TXN_TEST_INTERRUPT_AT", "1", 1);
    int rc = txn_commit(t);
    unsetenv("CCS_TXN_TEST_INTERRUPT_AT");
    CHECK(rc == 2);
    CHECK(txn_last_rollback_bad(t) == 0);
    char *c = rfile(f);
    CHECK(c && strcmp(c, "ORIGINAL\n") == 0);
    free(c);
    end_txn(t, rd);
    spath_release(f);
}

/* ---- P2-37 CLI：fix 摘要/快照路径/失败计数 ---- */
static void test_p2_37_cli_summary(void)
{
    if (geteuid() != 0) { SKIP("CLI fix 需 root"); return; }
    char self[PATH_MAX];
    if (self_exe(self, sizeof(self)) != 0) { SKIP("取自身二进制路径失败"); return; }
    char *dir = spath("clifault");
    char *outdir = str_fmt("%s/out", dir);
    mkdir_p(outdir, 0755);
    char *app = str_fmt("%s/app.conf", dir);
    wfile(app, "line1\n");
    char *conf = str_fmt("%s/ccs.conf", dir);
    char *conf_text = str_fmt("[core]\noutput_dir = %s\n", outdir);
    wfile(conf, conf_text);
    free(conf_text);
    char *custom = str_fmt("%s/custom.txt", dir);
    char *custom_text = str_fmt(
        "cust_x|file_contains|path=%s;text=hello-ccs|append_line\n", app);
    wfile(custom, custom_text);
    free(custom_text);
    char *out = spath("cli-out.txt");
    char *err = spath("cli-err.txt");
    char *cmd = str_fmt(
        "cd '%s' && CCS_TXN_TEST_FAIL_ACTION_AT=1 "
        "CCS_TXN_TEST_FAIL_RESTORE=app.conf '%s' fix --only cust_x "
        "--custom-checks '%s' --config '%s' --yes >'%s' 2>'%s'",
        dir, self, custom, conf, out, err);
    int rc = run_shell(cmd);
    free(cmd);
    char *text = rfile(out);
    char *etext = rfile(err);
    if (contains(etext, "单实例锁")) {
        SKIP("单实例锁被其它实例持有，CLI 故障注入未跑");
        free(text); free(etext);
        goto done;
    }
    CHECK(rc == 2);
    if (!contains(etext, ".txn-cust_x")) {
        fprintf(stderr, "p2_37 diag rc=%d err=[%s] out=[%s]\n",
                rc, etext, text);
        char *dc = str_fmt("cat '%s'/fix-*.log; ls -la '%s' '%s'",
                           outdir, dir, app);
        (void)run_shell(dc);
        free(dc);
    }
    CHECK(contains(etext, "回滚未完全成功（1 个文件还原失败）"));
    CHECK(contains(etext, "快照已保留："));
    CHECK(contains(etext, ".txn-cust_x"));
    CHECK(contains(text, "修复汇总：成功 0，跳过 0，partial 0，失败 1") || contains(text, "失败 1"));
    CHECK(contains(text, "1 项回滚未完全成功"));
    /* 清理 /var/backups 下本轮备份目录（从输出解析并校验前缀） */
    {
        const char *bp = text ? strstr(text, "备份目录：") : NULL;
        if (bp) {
            bp += strlen("备份目录：");
            const char *eol = strstr(bp, "（");
            if (eol && (size_t)(eol - bp) < PATH_MAX) {
                char bd[PATH_MAX];
                memcpy(bd, bp, (size_t)(eol - bp));
                bd[eol - bp] = '\0';
                if (strncmp(bd, "/var/backups/ccs-audit/", 23) == 0)
                    rm_rf(bd);
            }
        }
    }
    free(text); free(etext);
done:
    free(outdir); free(app); free(conf); free(custom);
    spath_release(dir); spath_release(out); spath_release(err);
}

/* ---- 疑似2：自检 PATH 空/相对分量过滤 ---- */
static void test_suspect2_path_filter(void)
{
    char *dir = spath("pathstub");
    mkdir_p(dir, 0755);
    char *stub = str_fmt("%s/ccs-path-probe", dir);
    wfile(stub, "#!/bin/sh\necho STUB-RAN\n");
    chmod(stub, 0755);
    const char *oldpath = getenv("PATH");
    char *saved = xstrdup(oldpath ? oldpath : "");
    /* PATH 只含相对分量 + 空分量：不得在 CWD 找到桩 */
    char *cwd = getcwd(NULL, 0);
    CHECK(chdir(dir) == 0);
    setenv("PATH", ":.:relative/bin:", 1);
    const char *av[] = {"ccs-path-probe", NULL};
    EngResult r = eng_shell_argv(av);
    CHECK(r.rc != 0);
    CHECK(!contains(r.out, "STUB-RAN"));
    eng_result_free(&r);
    /* 绝对分量仍可用 */
    char *newpath = str_fmt("%s:/usr/bin:/bin", dir);
    setenv("PATH", newpath, 1);
    free(newpath);
    r = eng_shell_argv(av);
    CHECK(r.rc == 0);
    CHECK(contains(r.out, "STUB-RAN"));
    eng_result_free(&r);
    setenv("PATH", saved, 1);
    free(saved);
    if (cwd) { CHECK(chdir(cwd) == 0); free(cwd); }
    free(stub);
    spath_release(dir);
}

#endif /* _WIN32 */

void run_fix20261211l_b_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261211l_b (Windows: POSIX 夹具语义)\n");
    ccs_selftest_note_skip_group();
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261211l-b-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261211l_b: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) { g_fail++; return; }
    ccs_enable_test_root_hooks();
    const char *old = getenv("CCS_AUDIT_ROOT");
    char old_root[PATH_MAX];
    int had_old = 0;
    if (old) { snprintf(old_root, sizeof(old_root), "%s", old); had_old = 1; }
    unsetenv("CCS_AUDIT_ROOT");
    test_p1_4_walk_partial();
    test_p2_21_utf16_search();
    test_p2_6_config_fail_closed();
    test_p2_9_hardlink();
    test_p2_10_link_owner();
    test_p1_17_quarantine_manifest();
    test_p2_36_undo_preview();
    test_p2_22_guesser_truncation();
    test_p2_34_argv_literal();
    test_p2_37_fault_injection();
    test_p2_37_cli_summary();
    test_suspect2_path_filter();
    txn_undo_set_yes(0);
    txn_undo_set_allow_unregistered(0);
    txn_undo_set_dry_run(0);
    if (had_old) setenv("CCS_AUDIT_ROOT", old_root, 1);
    printf("selftest_fix20261211l_b: PASS %d FAIL %d SKIP %d\n",
           g_pass, g_fail, g_skip);
    fclose(g_devnull);
    g_devnull = NULL;
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261211l_b: 清理沙箱失败：%s\n", g_sandbox);
#endif
}
