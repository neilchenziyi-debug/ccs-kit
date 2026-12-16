/* selftest_fix20261208f_forensics.c — 深度审查第五轮（deep5）取证/guesser
 * 修复回归自检（审查报告 docs/review-v3-deep5-2026-12-07.md，分片 C）。
 *
 * 覆盖：
 *   D5-P1-4 guesser 解析 CLUSTER-WINDOW 行时堆越界读：行尾截断的
 *         start=/end=（剩余行长 < 19）跳过该行不越界；正常行仍解析、
 *         峰内文件仍列为 planted_files_cluster 候选；
 *   D5-P1-5 fr_open_output_nofollow 中间段符号链接绕过：父路径中间分量
 *         为链接时拒绝、victim 完好；realpath 解析后命中 denylist
 *         （经链接解析到 /usr/bin/ 前缀）时拒绝且不建文件；直接父级
 *         即链接、无 --force 时的既有拒绝不回退；正常写/--force 覆盖
 *         仍放行。
 *   不修：D5-P2-07（forensics 时间线裸露换行文件名，P2）、D5-P2-17
 *         （atomic_write 同族，P2）、D5-P2-41（P2）。
 *
 * 约定：与 tests/selftest_fix20261207e_trust.c 一致（mkdtemp 沙箱 + 自有
 * 计数器；子进程探针只跑沙箱内文件与产物副本，不碰仓库根与 /etc——
 * 除 D5-P1-5 denylist 腿探针：仅 root 且 /usr/bin 可写时跑，以唯一名
 * 新建一个空探针文件并立即删除，事后断言其不存在；非 root 时 SKIP）。
 * Linux-only（fork/symlink 语义），runner 内打印 SKIP-GROUP 记账。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>
#include <utime.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/core/txn.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

#ifndef _WIN32
static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261208f_forensics: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n = 0;
    int found = 0;
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return 0; }
    buf = xmalloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return 0; }
    buf[n] = '\0';
    found = strstr(buf, needle) != NULL;
    free(buf);
    fclose(f);
    return found;
}

static int file_mode(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int)(st.st_mode & 07777);
}

/* 子进程复用路径：原生构建用 /proc/self/exe；APE 内 /proc/self/exe
 * 指向 loader，改用 GetProgramExecutableName()。与
 * selftest_fix20261207e_trust.c 同口径。 */
#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int f_self_exe(char *buf, size_t cap)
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

/* fork + exec 子进程并捕获合并的 stdout+stderr。argv 以 NULL 结尾；
 * cwd 为 NULL 则不 chdir。成功返回 0，*rc_out 为子进程退出码
 * （-1 表示未正常退出或启动失败）。 */
static int run_child_capture(char *const argv[], const char *cwd,
                             char **out, int *rc_out)
{
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        if (pfd[1] > 2) close(pfd[1]);
        unsetenv("CCS_AUDIT_PROFILES_DIR");
        if (cwd && chdir(cwd) != 0) _exit(127);
        execv(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    struct sbuf sb = {0};
    char tmp[4096];
    ssize_t n;
    while ((n = read(pfd[0], tmp, sizeof(tmp))) > 0)
        sb_addn(&sb, tmp, (size_t)n);
    close(pfd[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) { /* EINTR 重试 */ }
    *out = sb.buf ? sb.buf : xstrdup("");
    if (WIFEXITED(status)) *rc_out = WEXITSTATUS(status);
    else *rc_out = -1;
    return 0;
}

/* ================= D5-P1-4：截断 CLUSTER-WINDOW 行 ================= */
/* 审查报告复现：文件名含换行 + 截断的 CLUSTER-WINDOW 行。修前 ASan 报
 * heap-buffer-overflow READ of size 19（gr_parse_windows guesser.c:278）；
 * 修后行被跳过，guesser 正常退出且无候选（只有 1 个文件，形不成峰窗）。
 * 两个截断方向各一例：(a) start= 剩 1 字节（报告原例，首处 memcpy）；
 * (b) start= 完整、end= 剩 1 字节（第二处 memcpy）。 */
static void test_p1_4_truncated_cluster_window(void)
{
    char self[PATH_MAX];
    if (f_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *out = NULL;
    int rc = -1;

    /* (a) start= 截断。 */
    char *dir_a = spath("p1_4/trunc_a");
    mkdir_p(dir_a, 0755);
    char *evil_a = str_fmt("%s/x\nCLUSTER-WINDOW: end= files=1 score=1 status=ok start=X", dir_a);
    wfile(evil_a, "x");
    char *argv_a[] = { self, "guesser", "--path", dir_a, "--pattern", "planted_files_cluster", NULL };
    CHECK(run_child_capture(argv_a, NULL, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(out && strstr(out, "planted_files_cluster") != NULL);
    CHECK(out && strstr(out, "candidates: （无候选）") != NULL);
    free(out); out = NULL;

    /* (b) end= 截断（start= 完整 19 字节，end= 剩 1 字节）。 */
    char *dir_b = spath("p1_4/trunc_b");
    mkdir_p(dir_b, 0755);
    char *evil_b = str_fmt("%s/y\nCLUSTER-WINDOW: start=2020-01-02 03:04:05 files=1 score=1 status=ok end=X", dir_b);
    wfile(evil_b, "y");
    char *argv_b[] = { self, "guesser", "--path", dir_b, "--pattern", "planted_files_cluster", NULL };
    CHECK(run_child_capture(argv_b, NULL, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(out && strstr(out, "planted_files_cluster") != NULL);
    CHECK(out && strstr(out, "candidates: （无候选）") != NULL);
    free(out); out = NULL;

    spath_release(dir_a); free(evil_a); spath_release(dir_b); free(evil_b);
}

/* D5-P1-4 对照：正常行仍解析——6 个同 mtime 文件形成真实峰窗，
 * 峰内文件仍列为 planted_files_cluster 候选。mtime 取 2020-01-02，
 * 远离安装时间代理值（/etc/machine-id mtime），不被判为安装峰。 */
static void test_p1_4_normal_window_still_parses(void)
{
    char self[PATH_MAX];
    if (f_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *dir = spath("p1_4/normal");
    mkdir_p(dir, 0755);
    struct utimbuf ub;
    ub.actime = 1577935800;   /* 2020-01-02 03:30:00 UTC */
    ub.modtime = 1577935800;
    for (int i = 0; i < 6; i++) {
        char *f = str_fmt("%s/planted%d.txt", dir, i);
        wfile(f, "planted\n");
        if (utime(f, &ub) != 0) { SKIP("utime failed"); free(f); spath_release(dir); return; }
        free(f);
    }
    char *argv[] = { self, "guesser", "--path", dir, "--pattern", "planted_files_cluster", NULL };
    char *out = NULL;
    int rc = -1;
    CHECK(run_child_capture(argv, NULL, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(out && strstr(out, "planted_files_cluster") != NULL);
    CHECK(out && strstr(out, "candidate: ") != NULL);
    CHECK(out && strstr(out, "planted0.txt") != NULL);
    free(out);
    spath_release(dir);
}

/* ================= D5-P1-5：forensics 输出中间段链接 ================= */
static void test_p1_5_mid_link_refused(void)
{
    char self[PATH_MAX];
    if (f_self_exe(self, sizeof(self)) != 0) { SKIP("self exe unknown"); return; }
    char *root = spath("p1_5/root");
    mkdir_p(root, 0700);
    char *real = str_fmt("%s/real", root);
    char *sub = str_fmt("%s/real/sub", root);
    mkdir_p(sub, 0700);
    char *victim = str_fmt("%s/real/sub/victim.txt", root);
    wfile(victim, "SENTINEL\n");
    chmod(sub, 0700);
    chmod(real, 0700);
    char *linkdir = str_fmt("%s/linkdir", root);
    char *linkroot = str_fmt("%s/linkroot", root);
    char *mid = NULL, *direct = NULL, *plain = NULL;
    unlink(linkdir);
    if (symlink(real, linkdir) != 0) { SKIP("symlink() failed"); goto done; }
    unlink(linkroot);
    if (symlink("/", linkroot) != 0) { SKIP("symlink() failed"); goto done; }

    char *out = NULL;
    int rc = -1;

    /* 主例：中间段链接 + --force：拒绝，victim 完好（修前 rc=0、原内容销毁）。 */
    mid = str_fmt("%s/linkdir/sub/victim.txt", root);
    char *argv1[] = { self, "forensics", "report", "--output", mid, "--force", NULL };
    CHECK(run_child_capture(argv1, root, &out, &rc) == 0);
    CHECK(rc != 0);
    CHECK(file_contains(victim, "SENTINEL"));
    free(out); out = NULL;

    /* denylist 腿：经链接解析到 /usr/bin/ 前缀：拒绝且不建文件
     *（修前 rc=0 并在 /usr/bin 下新建文件）。仅 root 且 /usr/bin
     * 可写时跑；否则 SKIP（非 root 下父目录属主检查本身就会拒绝，
     * 测不到 denylist 腿）。 */
    if (geteuid() == 0 && access("/usr/bin", W_OK) == 0) {
        char *probe = str_fmt("/usr/bin/d5-p1-5-probe-%d", (int)getpid());
        char *probe_path = str_fmt("%s/linkroot/usr/bin/d5-p1-5-probe-%d", root, (int)getpid());
        unlink(probe);
        char *argv2[] = { self, "forensics", "report", "--output", probe_path, "--force", NULL };
        CHECK(run_child_capture(argv2, root, &out, &rc) == 0);
        CHECK(rc != 0);
        struct stat pst;
        CHECK(stat(probe, &pst) != 0);
        unlink(probe);
        free(out); out = NULL;
        free(probe); free(probe_path);
    } else {
        SKIP("denylist leg needs root + writable /usr/bin");
    }

    /* 对照：直接父级即链接：拒绝（既有行为，不得回退）。 */
    direct = str_fmt("%s/linkdir/victim2.txt", root);
    char *argv3[] = { self, "forensics", "report", "--output", direct, "--force", NULL };
    CHECK(run_child_capture(argv3, root, &out, &rc) == 0);
    CHECK(rc != 0);
    free(out); out = NULL;

    /* 对照：中间段链接、无 --force：拒绝，victim 完好（既有行为）。 */
    char *argv4[] = { self, "forensics", "report", "--output", mid, NULL };
    CHECK(run_child_capture(argv4, root, &out, &rc) == 0);
    CHECK(rc != 0);
    CHECK(file_contains(victim, "SENTINEL"));
    free(out); out = NULL;

    /* 对照：正常写仍放行（全新文件 + --force 覆盖）。 */
    plain = str_fmt("%s/real/sub/report.txt", root);
    char *argv5[] = { self, "forensics", "report", "--output", plain, NULL };
    CHECK(run_child_capture(argv5, root, &out, &rc) == 0);
    CHECK(rc == 0);
    CHECK(file_mode(plain) == 0600);
    free(out); out = NULL;
    char *argv6[] = { self, "forensics", "report", "--output", plain, "--force", NULL };
    CHECK(run_child_capture(argv6, root, &out, &rc) == 0);
    CHECK(rc == 0);
    free(out); out = NULL;

done:
    spath_release(root); free(real); free(sub); free(victim);
    free(linkdir); free(linkroot); free(mid); free(direct); free(plain);
}

void run_fix20261208f_forensics_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261208f_forensics (Windows: POSIX fork/symlink 语义)\n");
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261208f-forensics-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261208f_forensics: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_p1_4_truncated_cluster_window();
    test_p1_4_normal_window_still_parses();
    test_p1_5_mid_link_refused();
    printf("selftest_fix20261208f_forensics: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261208f_forensics: 清理沙箱失败：%s\n", g_sandbox);
    cfg_reset();
    cfg_reset_load_audit();
#endif
}

int fix20261208f_forensics_selftest_failures(void) { return g_fail; }
int fix20261208f_forensics_selftest_skips(void) { return g_skip; }
#endif /* _WIN32 */
