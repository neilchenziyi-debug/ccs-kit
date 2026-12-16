/* selftest_fix20251205b_minor12.c — 复审新发现 3 第 1、2 项次要问题回归自检
 * （审查报告 docs/review-v3-verify-2026-12-05.md §二 新发现 3-1/3-2）。
 *
 * 覆盖：
 *   A 组 模板/显式配置路径的 S_ISREG 拒绝（config.c cfg_parse_file_mode
 *       非信任分支）：/dev/null（字符设备）、目录、FIFO 均拒绝加载且不
 *       污染配置 store；普通文件两路来源（显式/模板）仍可加载且值进 store。
 *   A2 组 /dev/zero 显式配置拒绝：在 fork 子进程 + RLIMIT_AS + alarm 保
 *       护下测——修复前 getline 会无界增长内存，子进程会被 rlimit/alarm
 *       终结，父进程据此判 FAIL；修复后立即拒绝、子进程正常退出。
 *   B 组 custom_load_file 非普通文件拒绝：custom.c 已有同 fd 的 S_ISREG
 *       判定（High-1 的 cfg_privileged_fd_trust_ok），本组锁定行为，
 *       不改 custom.c；另有好文件阳性对照。
 *   C 组 run_argv pipe 失败不泄漏 fd（posix.c 新发现 3-1）：子进程关掉
 *       >2 的全部 fd 并把 RLIMIT_NOFILE 压到 6——第 1 个 pipe 占 3、4，
 *       第 2 个 pipe 无 fd 可分而失败（复审原文场景）；随后数 fd，
 *       修复前泄漏 2 个 fd（数为 5），修复后仍为 3。
 *
 * 约定：与 tests/selftest_fix20251205_high1.c 一致（mkdtemp 沙箱 +
 * 自有计数器）。Windows 构建下本组不执行（POSIX fork/rlimit/fstat
 * 语义），runner 内打印 SKIP-GROUP 记账。
 *
 * 覆盖边界（进程内测不到，见汇报）：
 *  - /zip 内嵌 baked 配置的 fstat S_ISREG 行为：原生进程内无 /zip，
 *    由 make cp-artifact 的 [3/4] smoke（隔离空目录 show-config，
 *    baked 值可见且来源标注 baked）覆盖。
 *  - fork() 失败路径的 fd 关闭：与 pipe 失败同一清理代码，fork 失败
 *    本身无法在自检中可靠诱发，由代码走查确认。
 *  - Windows 分支（config.c 的 fopen 路径）未加 S_ISREG：无 MinGW
 *    交叉工具链可验证，见汇报缺口。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
#include <limits.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/custom.h"
#include "../src/engine/engine.h"
#include "selftest.h" /* D4-P1-10：_WIN32 桩内 SKIP-GROUP 记账用 */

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
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20251205b_minor12: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void reset_cfg(void)
{
    cfg_reset();
    cfg_reset_load_audit();
}

/* ---- A 组：模板/显式配置路径的 S_ISREG 拒绝 ---- */

static void test_config_nonregular_rejected(void)
{
    char *good = spath("a-good.conf");
    wfile(good, "[minor12]\nprobe = explicit-ok\n");
    CHECK(cfg_load_layered(good, CFG_SRC_EXPLICIT) == 0);
    const char *v = cfg_get("minor12", "probe");
    CHECK(v && strcmp(v, "explicit-ok") == 0);
    /* 模板来源阳性对照：普通文件仍可加载且值进 store。 */
    char *good2 = spath("a-good-tpl.conf");
    wfile(good2, "[minor12]\nprobe2 = template-ok\n");
    CHECK(cfg_load_layered(good2, CFG_SRC_BUILTIN_TEMPLATE) == 0);
    v = cfg_get("minor12", "probe2");
    CHECK(v && strcmp(v, "template-ok") == 0);

    /* /dev/null：字符设备，两路来源均拒绝（修复前当空文件加载成功）。 */
    CHECK(cfg_load_layered("/dev/null", CFG_SRC_EXPLICIT) != 0);
    CHECK(cfg_load_layered("/dev/null", CFG_SRC_BUILTIN_TEMPLATE) != 0);
    /* 目录：open 成功但非普通文件，拒绝（修复前 getline EISDIR 即按空文件处理）。 */
    char *dir = spath("a-dir");
    CHECK(mkdir(dir, 0755) == 0);
    CHECK(cfg_load_layered(dir, CFG_SRC_EXPLICIT) != 0);
    /* FIFO：O_NONBLOCK 打开成功但非普通文件，拒绝（修复前按空文件处理）。
     * Cosmopolitan 头文件无 mkfifo 声明：该断言只在原生构建跑，APE 构建跳过。 */
#ifndef __COSMOPOLITAN__
    char *fifo = spath("a-fifo");
    CHECK(mkfifo(fifo, 0600) == 0);
    CHECK(cfg_load_layered(fifo, CFG_SRC_EXPLICIT) != 0);
#else
    SKIP("Cosmopolitan 无 mkfifo 声明：FIFO 拒绝断言跳过（原生自检覆盖）");
    SKIP("Cosmopolitan 无 mkfifo 声明：FIFO 拒绝断言跳过（原生自检覆盖）");
#endif
    /* 拒绝未污染 store：阳性对照的值仍在。 */
    v = cfg_get("minor12", "probe");
    CHECK(v && strcmp(v, "explicit-ok") == 0);
    v = cfg_get("minor12", "probe2");
    CHECK(v && strcmp(v, "template-ok") == 0);
    reset_cfg();
}

/* ---- A2 组：/dev/zero 显式配置拒绝（fork 子进程 + 有界内存保护） ---- */

static void test_config_devzero_rejected(void)
{
    pid_t pid = fork();
    if (pid < 0) { CHECK(0); return; }
    if (pid == 0) {
        struct rlimit rl;
        rl.rlim_cur = rl.rlim_max = (rlim_t)1024 * 1024 * 1024;
        (void)setrlimit(RLIMIT_AS, &rl);
        alarm(15);
        int rc = cfg_load_layered("/dev/zero", CFG_SRC_EXPLICIT);
        _exit(rc == 0 ? 0 : 1); /* 0=被加载（坏），1=被拒绝（好） */
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 1);
}

/* ---- B 组：custom_load_file 非普通文件拒绝（锁定已有保护） ---- */

static void test_custom_nonregular_rejected(void)
{
    /* custom.c 已有同 fd 的 S_ISREG 判定（High-1），本组只锁定行为。 */
    CHECK(custom_load_file("/dev/null") == -1);
    CHECK(custom_checks_count() == 0);
    char *good = spath("c-good.txt");
    wfile(good, "c1|file_absent|path=/tmp/minor12-absent-xyz|quarantine\n");
    CHECK(custom_load_file(good) == 0);
    CHECK(custom_checks_count() == 1);
    /* 拒绝加载后 specs 已清空（custom_load_file 入口 clear_specs 语义）。 */
    CHECK(custom_load_file("/dev/null") == -1);
    CHECK(custom_checks_count() == 0);
}

/* ---- C 组：run_argv pipe 失败不泄漏 fd ---- */

static int count_open_fds(void)
{
    int n = 0;
    for (int fd = 0; fd < 64; fd++) {
        if (fcntl(fd, F_GETFD) >= 0) n++;
    }
    return n;
}

static void test_pipe_failure_no_leak(void)
{
    /* 阳性对照：不限 fd 时 eng_shell_argv 正常执行。 */
    const char *argv_ok[] = { "true", NULL };
    EngResult ok = eng_shell_argv(argv_ok);
    CHECK(ok.rc == 0);
    eng_result_free(&ok);

    /* 故障注入：子进程关掉 >2 的全部 fd 并把 RLIMIT_NOFILE 压到 6——
     * 第 1 个 pipe 占 3、4，第 2 个 pipe 无 fd 可分而失败（复审原文
     * 场景）；随后数 fd，泄漏会多出 2 个。 */
    pid_t pid = fork();
    if (pid < 0) { CHECK(0); return; }
    if (pid == 0) {
        for (int fd = 3; fd < 64; fd++) close(fd);
        struct rlimit rl;
        rl.rlim_cur = rl.rlim_max = 6;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(2);
        if (count_open_fds() != 3) _exit(3);
        const char *argv[] = { "true", NULL };
        EngResult r = eng_shell_argv(argv);
        int failed_as_pipe = (r.rc == -1 && r.err && strstr(r.err, "pipe() failed") != NULL);
        eng_result_free(&r);
        if (!failed_as_pipe) _exit(4);
        _exit(count_open_fds() == 3 ? 0 : 5);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

#endif /* _WIN32 */

int fix20251205b_minor12_selftest_failures(void) { return g_fail; }
int fix20251205b_minor12_selftest_skips(void) { return g_skip; }

void run_fix20251205b_minor12_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20251205b_minor12 (Windows: POSIX fork/rlimit/fstat 语义)\n");
    ccs_selftest_note_skip_group(); /* D4-P1-10：总行 SKIP-GROUP 组数记账 */
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20251205b-minor12-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20251205b_minor12: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_config_nonregular_rejected();
    test_config_devzero_rejected();
    test_custom_nonregular_rejected();
    test_pipe_failure_no_leak();
    printf("selftest_fix20251205b_minor12: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    /* 清理沙箱：用进程内 rm_rf（与 m6_bake 同一原因，APE 内
     * system("rm -rf ...") 会命中 loader 的 rm 替代品）。 */
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20251205b_minor12: 清理沙箱失败：%s\n", g_sandbox);
    reset_cfg();
#endif
}
