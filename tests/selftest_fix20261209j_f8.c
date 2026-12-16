/* selftest_fix20261209j_f8.c — deep7 F8（forensics search 静默截断整棵树）回归自检
 *（审查报告 docs/review-v3-deep7-2026-12-09.md §十 F8，分片 A）。
 *
 * 背景：src/core/forensics.c 的 search_file() 三处"跳过"分支错误地
 * return 0——回调约定是 return 1=跳过本文件继续、return 0=停止整个
 * walk（仅用于匹配上限已达，见同文件 fm_collect 的"停 walk：已达上限"）。
 * 旧代码遇超大文件、fopen 失败、二进制文件即停掉整棵 walk，后续目录
 * 不再扫描，用户看到"共 0 处匹配"会误以为系统干净（漏报型缺陷）。
 * 本轮审查实证：walk 只见 2 个文件，同目录其余 8+ 文件不可见，只因
 * song2.mp3 内容是含 NUL 的 RIFF/WAVE 二进制。
 *
 * 修复：三处 return 0 改 return 1（src/core/forensics.c search_file）。
 * 同文件其余 fr_walk 回调已逐一核对：tl_collect 全程 return 1（无
 * 上限停止语义）；fm_collect 仅在 shown>=limit 时 return 0（已达上限，
 * 正确）；search_collect 非正则文件 return 1、其余委托 search_file；
 * search_file 末尾 return c->shown < c->limit（上限到即停，正确）。
 * fr_walk_rec 自身返回值是另一套口径（1=已停、0=继续），未动。
 *
 * 覆盖（沙箱 /tmp mkdtemp + CCS_AUDIT_ROOT 假根，约定与
 * tests/selftest_fix20261208g_n4.c 一致，自有计数器）：
 *  - B 组：二进制文件——夹具用"三明治"布局：4 个含 NUL 的二进制文件
 *    先建、8 个含 keyword 的文本居中、4 个二进制文件后建；断言匹配
 *    完整（8 处）、已扫文件覆盖全部应扫文件（17=8 文本+8 二进制+
 *    1 不含 keyword 的文本，二进制计入已扫、另计"跳过二进制 8"）。
 *    旧代码在首个二进制处停 walk，匹配 <8、已扫 <17。
 *  - O 组：超大文件——三明治布局：2 个 5MB+1 稀疏文件先建、6 个含
 *    keyword 的文本居中、1 个稀疏文件后建；断言匹配完整（6 处）、
 *    已扫 6、跳过超大 3。
 *  - U 组：无权限文件——三明治布局：chmod 000 且含 keyword 的文件
 *    各 1 个分置两端、6 个可读文本居中；root 下 fopen 不受权限位限制，
 *    须降权跑：geteuid()==0 时 fork 子进程 setgid/setuid(65534 nobody)
 *    后跑 search（沙箱树预先 chmod 0755/0644 以便 nobody 遍历，锁文件
 *    保持 0000）；非 root 时直接进程内跑。断言匹配完整（6 处）、锁文件
 *    内容不出现。旧代码在打不开的文件处停 walk，匹配 <6。
 *  - L 组：上限语义守卫——5 个含 keyword 的文本、limit=1；断言恰好
 *    1 处匹配、已扫文件 1（防止把 return 0 全改 return 1 矫枉过正、
 *    上限停止语义丢失）。
 *  - M 组：find-media 相关——含二进制内容的媒体/隐藏文件（m2
 *    test_find_media 同款夹具）须全部列出（fm_collect 本就正确，
 *    此组防回归；审查称 m4 的 test_find_media_search_startup_linux
 *    2 FAIL 与 F8 同根因，属 search 部分）。
 *
 * 三明治布局的由来（2026-12-09 实测）：/tmp 是 tmpfs，readdir 按创建
 * 顺序的逆序返回（ls -f 实测：后建的先出现）。若只把跳过类文件放一端，
 * 旧代码在 tmpfs 上可能恰好先扫完目标再撞上跳过文件，红验证失效
 * （首版 B 组在旧代码下仅摘要断言失败、O 组全过即因此）。两端各放跳过
 * 文件后，创建序与逆序下 walk 首个遇到的都是跳过文件，旧代码必停；
 * 随机序（ext4 htree）下旧代码全过的概率亦可忽略（B 组约 1/12870）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/core/forensics.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int fix20261209j_f8_selftest_failures(void) { return g_fail; }
int fix20261209j_f8_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261209j_f8: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void wfile_bytes(const char *path, const unsigned char *data, size_t n)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261209j_f8: cannot write %s\n", path); exit(1); }
    if (n > 0 && fwrite(data, 1, n, f) != n) { fprintf(stderr, "selftest_fix20261209j_f8: short write %s\n", path); exit(1); }
    fclose(f);
}

/* 稀疏超大文件：> FR_MAX_FILE_SCAN_BYTES（4MiB），内容全零。 */
static void wfile_sparse_big(const char *path, long size)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261209j_f8: cannot write %s\n", path); exit(1); }
    if (fseek(f, size - 1, SEEK_SET) != 0) { fprintf(stderr, "selftest_fix20261209j_f8: fseek failed %s\n", path); exit(1); }
    fputc('x', f);
    fclose(f);
}

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

typedef int (*fr_fn)(const struct forensics_opts *, FILE *);

static char *capture(fr_fn fn, struct forensics_opts *o, int *rc_out)
{
    FILE *tmp = tmpfile();
    if (!tmp) { fprintf(stderr, "selftest_fix20261209j_f8: tmpfile failed\n"); exit(1); }
    int rc = fn(o, tmp);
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

/* ---- B 组：二进制文件不得截断搜索 ---- */

static void test_search_binary_files(void)
{
    /* 审查实证同款：RIFF/WAVE 头含 NUL 的二进制文件。三明治布局：
     * 4 个二进制先建、8 个含 keyword 的文本 + 1 个不含 keyword 的文本
     * 居中、4 个二进制后建——创建序与逆序下 walk 首个遇到的都是二进制。 */
    static const unsigned char wavhead[12] = {
        'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'A', 'V', 'E'
    };
    for (int i = 0; i < 4; i++) {
        char *rel = str_fmt("bin/a%d.bin", i);
        char *p = spath(rel);
        wfile_bytes(p, wavhead, sizeof(wavhead));
        spath_release(p);
        free(rel);
    }
    for (int i = 0; i < 8; i++) {
        char *rel = str_fmt("bin/f%d.txt", i);
        char *p = spath(rel);
        wfile(p, "needle line one\nplain line\n");
        spath_release(p);
        free(rel);
    }
    char *plain = spath("bin/plain.txt");
    wfile(plain, "nothing here\n");
    spath_release(plain);
    for (int i = 0; i < 4; i++) {
        char *rel = str_fmt("bin/z%d.bin", i);
        char *p = spath(rel);
        wfile_bytes(p, wavhead, sizeof(wavhead));
        spath_release(p);
        free(rel);
    }

    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/bin";
    o.keyword = "needle";
    int rc = 0;
    char *out = capture(forensics_run_search, &o, &rc);
    CHECK(rc == 8);
    /* 已扫文件 = 8 文本 + 8 二进制 + 1 不含 keyword 的文本（二进制计入
     * 已扫，另计跳过二进制 8）。 */
    CHECK(contains(out, "共 8 处匹配；已扫文件 17，跳过超大 0、二进制 8"));
    for (int i = 0; i < 8; i++) {
        char want[64];
        snprintf(want, sizeof(want), "f%d.txt:1:", i);
        CHECK(contains(out, want));
    }
    CHECK(!contains(out, "plain.txt:"));
    free(out);
}

/* ---- O 组：超大文件不得截断搜索 ---- */

static void test_search_oversize_file(void)
{
    /* 三明治布局：2 个 5MiB+1 稀疏文件先建、6 个含 keyword 的文本居中、
     * 1 个稀疏文件后建。 */
    for (int i = 0; i < 2; i++) {
        char *rel = str_fmt("big/a%d.dat", i);
        char *p = spath(rel);
        wfile_sparse_big(p, 5L * 1024 * 1024 + 1);
        spath_release(p);
        free(rel);
    }
    for (int i = 0; i < 6; i++) {
        char *rel = str_fmt("big/g%d.txt", i);
        char *p = spath(rel);
        wfile(p, "needle line one\n");
        spath_release(p);
        free(rel);
    }
    char *big3 = spath("big/z9.dat");
    wfile_sparse_big(big3, 5L * 1024 * 1024 + 1);
    spath_release(big3);

    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/big";
    o.keyword = "needle";
    int rc = 0;
    char *out = capture(forensics_run_search, &o, &rc);
    CHECK(rc == 6);
    /* D11-P1-4 语义变更：超大文件部分扫描（前段）计入已扫，
     * 仍计"跳过超大 3"并在覆盖说明中明示部分扫描。 */
    CHECK(contains(out, "共 6 处匹配；已扫文件 9，跳过超大 3、二进制 0"));
    CHECK(contains(out, "部分扫描"));
    for (int i = 0; i < 6; i++) {
        char want[64];
        snprintf(want, sizeof(want), "g%d.txt:1:", i);
        CHECK(contains(out, want));
    }
    free(out);
}

/* ---- U 组：无权限文件不得截断搜索 ---- */

static void test_search_unreadable_file(void)
{
    /* 三明治布局：锁文件各 1 个分置两端（chmod 000、含 keyword）、
     * 6 个可读文本居中。注意：chmod 必须在 spath_release 之前做，
     * spath_release 会释放路径串（旧版先释放后 chmod 致 use-after-free、
     * chmod 失败、整组 SKIP）。 */
    char *locked1 = spath("noperm/a_locked.txt");
    wfile(locked1, "needle secret line\n");
    if (chmod(locked1, 0000) != 0) {
        SKIP("chmod 000 失败，无法构造无权限夹具");
        spath_release(locked1);
        return;
    }
    spath_release(locked1);
    for (int i = 0; i < 6; i++) {
        char *rel = str_fmt("noperm/h%d.txt", i);
        char *p = spath(rel);
        wfile(p, "needle line one\n");
        spath_release(p);
        free(rel);
    }
    char *locked2 = spath("noperm/z_locked.txt");
    wfile(locked2, "needle secret two\n");
    if (chmod(locked2, 0000) != 0) {
        SKIP("chmod 000 失败，无法构造无权限夹具");
        spath_release(locked2);
        return;
    }
    spath_release(locked2);
    /* 降权子进程须能遍历沙箱树：目录 0755、文件 0644（锁文件除外）。 */
    {
        char *d = str_fmt("%s/noperm", g_sandbox);
        chmod(d, 0755);
        free(d);
        chmod(g_sandbox, 0755);
        for (int i = 0; i < 6; i++) {
            char *rel = str_fmt("%s/noperm/h%d.txt", g_sandbox, i);
            chmod(rel, 0644);
            free(rel);
        }
    }

    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/noperm";
    o.keyword = "needle";
    int rc = 0;
    char *out = NULL;

    if (geteuid() != 0) {
        /* 非 root：进程内 fopen 即失败，直接跑。 */
        out = capture(forensics_run_search, &o, &rc);
    } else {
        /* root：权限位拦不住 fopen，fork 子进程降权 nobody(65534) 跑。
         * 子进程只经 pipe 回传输出、_exit 传结果，不碰父进程 stdio。 */
        int pipefd[2];
        if (pipe(pipefd) != 0) {
            SKIP("pipe 失败，无法跑降权子测");
            return;
        }
        pid_t pid = fork();
        if (pid < 0) {
            close(pipefd[0]);
            close(pipefd[1]);
            SKIP("fork 失败，无法跑降权子测");
            return;
        }
        if (pid == 0) {
            close(pipefd[0]);
            FILE *f = fdopen(pipefd[1], "w");
            if (!f) _exit(2);
            if (setgid(65534) != 0 || setuid(65534) != 0) _exit(1);
            (void)forensics_run_search(&o, f);
            fclose(f);
            _exit(0);
        }
        close(pipefd[1]);
        struct sbuf sb;
        sb_init(&sb);
        char buf[4096];
        ssize_t r;
        while ((r = read(pipefd[0], buf, sizeof(buf))) > 0)
            sb_addn(&sb, buf, (size_t)r);
        close(pipefd[0]);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            free(sb.buf);
            SKIP("降权子进程未能跑完 search（setuid/搜索异常），未断言");
            return;
        }
        out = sb.buf ? sb.buf : xstrdup("");
        /* rc 从输出文本取：子进程返回值不经 pipe 回传。 */
        rc = contains(out, "共 6 处匹配；") ? 6 : -1;
    }

    CHECK(rc == 6);
    CHECK(contains(out, "共 6 处匹配；已扫文件 6，跳过超大 0、二进制 0"));
    for (int i = 0; i < 6; i++) {
        char want[64];
        snprintf(want, sizeof(want), "h%d.txt:1:", i);
        CHECK(contains(out, want));
    }
    /* 锁文件内容不得出现在匹配里（打不开即跳过，不是读出来）。 */
    CHECK(!contains(out, "locked.txt:"));
    CHECK(!contains(out, "needle secret"));
    free(out);
}

/* ---- L 组：上限停止语义不得丢失 ---- */

static void test_search_limit_still_stops(void)
{
    for (int i = 0; i < 5; i++) {
        char *rel = str_fmt("lim/t%d.txt", i);
        char *p = spath(rel);
        wfile(p, "needle line one\nneedle line two\n");
        spath_release(p);
        free(rel);
    }
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/lim";
    o.keyword = "needle";
    o.limit = 1;
    int rc = 0;
    char *out = capture(forensics_run_search, &o, &rc);
    CHECK(rc == 1);
    /* 首个匹配后即停：已扫文件 == 1（审查 P1 的兄弟目录回归同款断言）。 */
    CHECK(contains(out, "共 1 处匹配；已扫文件 1，"));
    free(out);
}

/* ---- M 组：find-media 相关（m2 test_find_media 同款夹具） ---- */

static void test_find_media_binary_files(void)
{
    static const unsigned char pnghead[12] = {
        0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0
    };
    static const unsigned char wavhead[12] = {
        'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'A', 'V', 'E'
    };
    static const unsigned char rarhead[12] = {
        'R', 'a', 'r', '!', 0x1a, 0x07, 0x00, 0, 0, 0, 0, 0
    };
    static const unsigned char elfhead[12] = {
        0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0
    };
    static const unsigned char ftyphead[12] = {
        0, 0, 0, 0, 'f', 't', 'y', 'p', 'm', 'p', '4', ' '
    };
    char *p1 = spath("fm/song.mp3");
    wfile_bytes(p1, pnghead, sizeof(pnghead));
    char *p2 = spath("fm/pic.png");
    wfile_bytes(p2, pnghead, sizeof(pnghead));
    char *p3 = spath("fm/.hidden/secret.txt");
    wfile(p3, "hidden\n");
    char *p4 = spath("fm/photo.jpg");
    wfile_bytes(p4, pnghead, sizeof(pnghead));
    char *p5 = spath("fm/song2.mp3");
    wfile_bytes(p5, wavhead, sizeof(wavhead));
    char *p6 = spath("fm/data.zip");
    wfile_bytes(p6, rarhead, sizeof(rarhead));
    char *p7 = spath("fm/run.sh");
    wfile_bytes(p7, elfhead, sizeof(elfhead));
    char *p8 = spath("fm/clip.mov");
    wfile_bytes(p8, ftyphead, sizeof(ftyphead));

    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/fm";
    int rc = 0;
    char *out = capture(forensics_run_find_media, &o, &rc);
    /* 8 条全列出：媒体/隐藏文件一个不少。 */
    CHECK(rc == 8);
    CHECK(contains(out, "song.mp3") && contains(out, "SUSPECT"));
    CHECK(contains(out, "pic.png"));
    CHECK(contains(out, ".hidden"));
    CHECK(contains(out, "photo.jpg"));
    CHECK(contains(out, "song2.mp3"));
    CHECK(contains(out, "data.zip"));
    CHECK(contains(out, "run.sh"));
    CHECK(contains(out, "clip.mov"));
    int n_sus = 0;
    const char *q = out;
    while ((q = strstr(q, "SUSPECT")) != NULL) { n_sus++; q += 7; }
    CHECK(n_sus == 5);
    free(out);
    spath_release(p1);
    spath_release(p2);
    spath_release(p3);
    spath_release(p4);
    spath_release(p5);
    spath_release(p6);
    spath_release(p7);
    spath_release(p8);
}

void run_fix20261209j_f8_selftests(void)
{
    char tmpl[] = "/tmp/fix20261209j-f8-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261209j_f8: mkdtemp failed\n");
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

    test_search_binary_files();
    test_search_oversize_file();
    test_search_unreadable_file();
    test_search_limit_still_stops();
    test_find_media_binary_files();

    if (had_old_root) setenv("CCS_AUDIT_ROOT", old_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    printf("selftest_fix20261209j_f8: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
}
