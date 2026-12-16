/* selftest_fix20261208f_ape.c — D5-P1-9 回归自检：已交付 APE 的
 * selftest-runtime 13 FAIL（审查报告 docs/review-v3-deep5-2026-12-07.md
 * D5-P1-9，分片 E）。
 *
 * 覆盖：
 *   P202 APE 分叉（真实分叉）：Cosmopolitan libc 的 PATH_MAX 只有 1024，
 *     而 Linux 合法路径最长 4095 字符；txn.c 旧代码以 PATH_MAX 定路径缓冲
 *     （realpath 目标、readlink 缓冲、mkstemp 模板、父目录缓冲），4094
 *     字符链接目标的 txn_commit 在 APE 上失败、原生通过。修复：路径缓冲
 *     一律以 CCS_TXN_PATH_MAX=4096 定长（src/core/txn.c）。本组在三个
 *     长度上断言提交成功，跨过旧 APE 的 1024 边界与 4094 报告用例：
 *       - 1100 字符目标（>1024，旧 APE 下 readlink 截断到 1023、快照拒）；
 *       - 2048 字符目标（>1024，另含整轮 undo 还原对照，走还原路径的
 *         长目标缓冲）；
 *       - 4094 字符目标（报告原用例，旧 APE 下 realpath ENAMETOOLONG、
 *         mkstemp 模板截断 EINVAL）。
 *     另保留 4095 字符目标拒绝用例（D4-P2-02 口径：readlink 返回
 *     4095 时无法区分“恰好这么长”与“被截断”，按失败处理；原生与 APE
 *     行为须一致）。
 *   P207/P1-2/P2-11 的 baked 感知分支：不另立组——分支本身即覆盖，
 *     由 tests/selftest_fix20261207e_parse.c（P207）与
 *     tests/selftest_fix20261207e_trust.c（P1-2/P2-11）在 APE 的
 *     selftest-runtime 里执行；原生全量自检跑原生分支。分支判定
 *     （/zip/ccs-audit.conf 存在即 baked）与 tests/selftest.c 的
 *     ccs_baked_artifact_present 同口径。
 *   M1 完整 pack 的 D2/D4（pack-from-baked 时缺件的陈旧内嵌条目残留）：
 *     修复在 src/main.c 的 pack_embed_extra（缺件时删旧条目），由既有
 *     tests/selftest_fix20261206d_pack.c 的 test_m1_full_pack D 组覆盖，
 *     本组不重复。
 *
 * 约定：mkdtemp 沙箱 + 自有计数器；全部文件操作只发生在沙箱内，不碰
 * 仓库根与 /etc。Linux-only 组、runtime 组（只用沙箱夹具，不读 CWD
 * 源码树、不依赖 env/CWD 画像通道，故 baked APE 内可跑）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "../src/util.h"
#include "../src/core/txn.h"
#include "selftest.h"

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
    if (!f) { fprintf(stderr, "selftest_fix20261208f_ape: cannot write %s\n", path); exit(1); }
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

/* ---- txn 沙箱（同 tests/selftest_fix20261207e_parse.c 的 mk_txn/end_txn） ---- */
static struct txn *mk_txn(const char *bkname, const char *item, struct txn_round **round_out)
{
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 0);
    if (round_out) *round_out = r;
    return t;
}

static void end_txn(struct txn *t, struct txn_round *r)
{
    txn_free(t);
    txn_round_end(r);
}

/* 构造恰好 total_len 字符的已存在绝对目标路径（末段为文件），返回 malloc'd 路径。
 * （同 tests/selftest_fix20261207e_parse.c 的 make_long_target。） */
static char *make_long_target(int total_len)
{
    char *base = spath("deep");
    mkdir_p(base, 0755);
    while ((int)strlen(base) + 251 + 2 <= total_len) {
        char seg[251];
        memset(seg, 'a', 250);
        seg[250] = '\0';
        char *nb = str_fmt("%s/%s", base, seg);
        mkdir(nb, 0755);
        spath_release(base);
        base = nb;
    }
    {
        int rem = total_len - (int)strlen(base) - 1; /* 末段文件名长度 */
        char *name, *file;
        CHECK(rem >= 1 && rem <= 255);
        name = xmalloc((size_t)rem + 1);
        memset(name, 'a', (size_t)rem);
        name[rem] = '\0';
        file = str_fmt("%s/%s", base, name);
        free(name);
        spath_release(base);
        wfile(file, "KEY orig\n");
        CHECK((int)strlen(file) == total_len);
        return file;
    }
}

/* 一个长度的完整用例：长目标链接的 FS_SET 提交成功、目标被改写、链接保持。 */
static void test_long_target_case(int total_len, const char *bkname, const char *linkname)
{
    char *target = make_long_target(total_len);
    char *link = spath(linkname);
    struct txn_round *rd = NULL;
    struct txn *t;
    struct stat st;
    unlink(link);
    CHECK(symlink(target, link) == 0);
    if (ccs_test_symlink_follow_blocked(g_sandbox)) {
        /* 用户可控命名空间沙箱 + 非 root：跟随断言前提缺失，
         * 等量 SKIP（commit/内容/lstat 3 条）。见 selftest.h。 */
        SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
        SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
        SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
        free(target);
        spath_release(link);
        return;
    }
    t = mk_txn(bkname, "item", &rd);
    txn_queue_fs_set(t, link, "KEY", "KEY newer");
    CHECK(txn_commit(t) == 0);
    end_txn(t, rd);
    {
        char *c = rfile(target);
        CHECK(c && strcmp(c, "KEY newer\n") == 0);
        free(c);
    }
    CHECK(lstat(link, &st) == 0 && S_ISLNK(st.st_mode));
    free(target);
    spath_release(link);
}

static void test_p202_ape_long_link_target(void)
{
    /* 1100 字符：跨过旧 APE 的 PATH_MAX=1024 边界（旧 APE 下 readlink
     * 只读 1023 字符，快照按截断拒绝；realpath 目标缓冲同样不足）。 */
    test_long_target_case(1100, "f1100", "f1100-link");
    /* 2048 字符：同上，另加整轮 undo 还原对照（走还原路径的长目标缓冲）。 */
    {
        char *target = make_long_target(2048);
        char *link = spath("f2048-link");
        char *bd = spath("f2048");
        struct txn_round *rd = NULL;
        struct txn *t;
        struct stat st;
        unlink(link);
        CHECK(symlink(target, link) == 0);
        if (ccs_test_symlink_follow_blocked(g_sandbox)) {
            /* 同上：commit/内容/lstat/undo/内容/lstat 6 条等量 SKIP。 */
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            SKIP("sandbox in user-controlled namespace, symlink-follow skipped");
            free(target);
            spath_release(link);
            spath_release(bd);
        } else {
        t = mk_txn("f2048", "item", &rd);
        txn_queue_fs_set(t, link, "KEY", "KEY newer");
        CHECK(txn_commit(t) == 0);
        end_txn(t, rd);
        {
            char *c = rfile(target);
            CHECK(c && strcmp(c, "KEY newer\n") == 0);
            free(c);
        }
        CHECK(lstat(link, &st) == 0 && S_ISLNK(st.st_mode));
        /* 整轮 undo：目标内容回到 KEY orig，链接本身保持。 */
        CHECK(txn_undo(bd, NULL, 0, g_devnull) == 0);
        {
            char *c = rfile(target);
            CHECK(c && strcmp(c, "KEY orig\n") == 0);
            free(c);
        }
        CHECK(lstat(link, &st) == 0 && S_ISLNK(st.st_mode));
        free(target);
        spath_release(link);
        spath_release(bd);
        }
    }
    /* 4094 字符：报告原用例（旧 APE 下 realpath ENAMETOOLONG、mkstemp
     * 模板截断 EINVAL、readlink 截断到 1023，三处同坏）。 */
    test_long_target_case(4094, "f4094", "f4094-link");
    /* 4095 字符：D4-P2-02 口径仍拒绝（readlink 返回 4095 无法区分截断）。 */
    {
        char *long4094 = make_long_target(4094);
        char *tgt4095 = str_fmt("%sa", long4094); /* 4095 字符，不存在也可 */
        char *link = spath("f4095-link");
        struct txn_round *rd = NULL;
        struct txn *t;
        CHECK((int)strlen(tgt4095) == 4095);
        unlink(link);
        CHECK(symlink(tgt4095, link) == 0);
        t = mk_txn("f4095", "item", &rd);
        txn_queue_fs_set(t, link, "KEY", "KEY newer");
        CHECK(txn_commit(t) != 0);
        end_txn(t, rd);
        free(tgt4095);
        spath_release(link);
        free(long4094);
    }
}

int fix20261208f_ape_selftest_failures(void) { return g_fail; }
int fix20261208f_ape_selftest_skips(void) { return g_skip; }

void run_fix20261208f_ape_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261208f_ape (Windows: POSIX symlink/txn 语义)\n");
    ccs_selftest_note_skip_group(); /* D4-P1-10：总行 SKIP-GROUP 组数记账 */
    g_skip++;
    return;
#else
    char tmpl[PATH_MAX];
    if (ccs_test_sandbox_mkdtemp(tmpl, sizeof(tmpl),
                                 "ccs-selftest-f-ape") != 0) {
        fprintf(stderr, "selftest_fix20261208f_ape: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = stderr;

    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("CCS_AUDIT_PROFILES_DIR");

    test_p202_ape_long_link_target();

    printf("selftest_fix20261208f_ape: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    if (g_skip) printf("，%d SKIP", g_skip);
    printf("\n");
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("CCS_AUDIT_PROFILES_DIR");
    rm_rf(g_sandbox);
    if (g_devnull != stderr) fclose(g_devnull);
#endif
}
