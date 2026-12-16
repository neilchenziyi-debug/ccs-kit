/* selftest_fix20261208g_n2n5.c — 深度审查第六轮（deep6）N2+N5 修复回归自检
 *（审查报告 ~/workspace/user/files/res.md 第三节；对象为 deep4 修复后树）。
 *
 * 覆盖：
 *   N2  custom.c sysctl_read 绕过假根前缀——与主检查 sysctl_current
 *       （checks.c，经 RP() 读 <root>/proc/sys/...）同口径，改为经
 *       rooted() 读。夹具：宿主不存在的键 net.ipv4.ccs_fake_n2（夹具
 *       值 42，目标 42）+ net.ipv4.ip_forward（宿主值 0，夹具值 1，
 *       目标 1）；修前读宿主会得 F_UNSUPPORTED / F_FAIL，修后读夹具
 *       得 F_PASS；夹具翻转为 0 后复扫得 F_FAIL 并点名夹具值。
 *   N5  util.c ccs_fopen_nofollow fdopen 失败路径遗留空文件——失败时
 *       补 unlink（保留 fdopen 的 errno）。fdopen 失败只能由 malloc
 *       失败触发（ENOMEM）：子进程内设 RLIMIT_AS 后级联小块 malloc
 *       耗尽堆（4KB→512B→64B；只用 1MB 大块不够，大块走 mmap 而主
 *       arena 仍有小块空闲，fdopen 的小 malloc 照常成功，探针实测）
 *       再调 ccs_fopen_nofollow，断言无残留文件；ASan 构建下分配器被
 *       拦截、影子内存使 RLIMIT_AS 不可比，该子测 SKIP（见 test_n5
 *       内注释）。正常路径（新建 0600、可写、excl 语义）父进程直测。
 *
 * 约定：与 tests/selftest_fix20261208f_env.c 一致（mkdtemp 沙箱 + 自有
 * 计数器；只跑沙箱内文件，不碰仓库根与 /etc；Linux-only，runner 内
 * 打印 SKIP-GROUP 记账）。本组为 runtime 组（不读 CWD 源码树）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

#ifndef _WIN32
#include <sys/resource.h>
#endif

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/custom.h"
#include "../src/core/registry.h"

#if defined(__SANITIZE_ADDRESS__)
#define N2N5_HAVE_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define N2N5_HAVE_ASAN 1
#endif
#endif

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
    if (!f) { fprintf(stderr, "selftest_fix20261208g_n2n5: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

static int findings_detail_contains(const struct findings *f, const char *needle)
{
    for (int i = 0; i < f->n; i++)
        if (f->v[i].detail && strstr(f->v[i].detail, needle)) return 1;
    return 0;
}

/* N2：custom sysctl 检查须读假根 <root>/proc/sys/...，而非宿主 /proc/sys。 */
static void test_n2_custom_sysctl_fake_root(void)
{
    int hooks_saved = ccs_test_root_hooks_enabled();
    ccs_set_test_root_hooks(1);
    const char *old_root = getenv("CCS_AUDIT_ROOT");
    char *old_saved = old_root ? xstrdup(old_root) : NULL;

    char *root = spath("n2root");
    /* 键 A：宿主 /proc/sys 里不存在的键——修前读宿主得 F_UNSUPPORTED，
     * 修后读夹具得 F_PASS（最强区分）。键 B：宿主值为 0，夹具值 1。 */
    char *fake_key = str_fmt("%s/proc/sys/net/ipv4/ccs_fake_n2", root);
    wfile(fake_key, "42\n");
    char *fwd = str_fmt("%s/proc/sys/net/ipv4/ip_forward", root);
    wfile(fwd, "1\n");

    char *cf = spath("custom-n2.txt");
    wfile(cf, "cust_n2_fake|sysctl_equals|key=net.ipv4.ccs_fake_n2;value=42|sysctl_set\n"
              "cust_n2_fwd|sysctl_equals|key=net.ipv4.ip_forward;value=1|sysctl_set\n");
    chmod(cf, 0600);
    CHECK(custom_load_file(cf) == 0);
    CHECK(custom_checks_count() == 2);

    setenv("CCS_AUDIT_ROOT", root, 1);
    const struct check_item *it = registry_find("cust_n2_fake");
    CHECK(it != NULL);
    if (it) {
        struct findings f = {0};
        it->scan(&f);
        CHECK(findings_status(&f) == F_PASS);
        findings_free(&f);
    }
    it = registry_find("cust_n2_fwd");
    CHECK(it != NULL);
    if (it) {
        struct findings f = {0};
        it->scan(&f);
        CHECK(findings_status(&f) == F_PASS);
        findings_free(&f);
    }
    /* 夹具翻转为 0：复扫须读夹具值 0 判 F_FAIL 并点名（宿主值恰也是 0，
     * 本段只验 FAIL 路径读夹具、不作修前/修后区分）。 */
    wfile(fwd, "0\n");
    it = registry_find("cust_n2_fwd");
    if (it) {
        struct findings f = {0};
        it->scan(&f);
        CHECK(findings_status(&f) == F_FAIL);
        CHECK(findings_detail_contains(&f, "net.ipv4.ip_forward = 0"));
        findings_free(&f);
    } else {
        CHECK(0);
        CHECK(0);
    }

    if (old_saved) { setenv("CCS_AUDIT_ROOT", old_saved, 1); free(old_saved); }
    else unsetenv("CCS_AUDIT_ROOT");
    ccs_set_test_root_hooks(hooks_saved);
    spath_release(root); free(fake_key); free(fwd); spath_release(cf);
}

/* N5：ccs_fopen_nofollow fdopen 失败路径不得遗留空文件。
 * 子进程退出码：0=fdopen 失败且无残留（修后）；10=fdopen 失败但文件
 * 残留（bug 仍在）；11=fdopen 意外成功（未能迫使 malloc 失败，旧码，
 * 现由 21/22 细分）；12=malloc 始终未失败；13=setrlimit 失败；14=非
 * ENOMEM 的失败（open 等环节异常，非本测目标）；21=排空后 malloc(472)
 * 仍成功（排空策略不足）；22=malloc(472) 已失败但 fdopen 仍成功
 *（fdopen 未走堆 malloc）。11/12/13/14/21/22 一律由父进程记 SKIP。
 * 耗尽方式：先 4KB 吃掉 VM 余量，再扫全部小尺寸类（16..2048 步进 16），
 * 泄漏式只管分配不管释放。只用 1MB 大块不够：大块走 mmap，brk 主 arena
 * 仍有空闲小块，fdopen 的 FILE 结构（约 472B）小 malloc 照常成功；只
 * 排 4096/512/64 也不够：glibc tcache 按尺寸类分桶，其它类的空闲块
 *（如 472B 类）碰不到——实测排空后 fordblks 仅 8528B、hblks 不变，
 * malloc(472) 仍成功（usable_size=472），正是从 tcache 取的块。
 * n5_drain 只在非 ASan 分支使用：ASan 下它若留着会报 -Wunused-function，
 * 故与 fork 子测同条件编译（#ifndef N2N5_HAVE_ASAN 包裹）。 */
#ifndef N2N5_HAVE_ASAN
static long n5_drain(size_t sz, long maxiter)
{
    long n = 0;
    while (n < maxiter && malloc(sz)) n++;
    return n;
}
#endif

static void test_n5_fopen_nofollow_fdopen_failure(void)
{
    char *base = spath("n5fd");
    mkdir_p(base, 0755);

    /* 正常路径不受影响：新建 0600、可写、excl=1 拒绝已存在、excl=0 覆盖。 */
    char *fresh = str_fmt("%s/fresh.txt", base);
    FILE *f = ccs_fopen_nofollow(fresh, 1);
    CHECK(f != NULL);
    if (f) { fputs("OLD\n", f); fclose(f); }
    CHECK(file_contains(fresh, "OLD"));
    struct stat st;
    CHECK(stat(fresh, &st) == 0 && (st.st_mode & 07777) == 0600);
    f = ccs_fopen_nofollow(fresh, 1);
    CHECK(f == NULL);
    CHECK(file_contains(fresh, "OLD"));
    f = ccs_fopen_nofollow(fresh, 0);
    CHECK(f != NULL);
    if (f) { fputs("NEW\n", f); fclose(f); }
    CHECK(file_contains(fresh, "NEW"));
    CHECK(!file_contains(fresh, "OLD"));

#ifdef N2N5_HAVE_ASAN
    /* ASan 拦截 malloc 且影子内存占巨量虚拟地址，RLIMIT_AS 无法可靠
     * 迫使 fdopen 的 malloc 失败；该子测只在非 ASan 构建跑，本构建 SKIP。 */
    SKIP("ASan 下无法可靠迫使 fdopen malloc 失败（分配器拦截 + 影子内存）");
#else
    char *target = str_fmt("%s/target.txt", base);
    unlink(target);
    pid_t pid = fork();
    if (pid < 0) {
        SKIP("fork 失败，无法跑 fdopen 失败子测");
    } else if (pid == 0) {
        /* 子进程：只用 _exit 传结果，不碰 stdio（堆已耗尽）。 */
        struct rlimit rl;
        rl.rlim_cur = 512 * 1024 * 1024;
        rl.rlim_max = 512 * 1024 * 1024;
        if (setrlimit(RLIMIT_AS, &rl) != 0) _exit(13);
        /* 级联耗尽 brk arena：先 4KB 吃掉 VM 余量，再扫全部小尺寸类
         *（16..2048 步进 16）。只排 4096/512/64 不够：glibc 的 tcache
         * 按尺寸类分桶，churn 遗留的其它类空闲块（如 472B 类）排空碰
         * 不到，mallinfo2 的 fordblks 又不统计 tcache——实测排空后
         * fordblks 仅 8528B、hblks 不变，malloc(472) 仍成功且
         * usable_size=472，正是从 tcache 取的块。扫全尺寸类才能让
         * fdopen 的 FILE 结构分配真正失败。
         * 上限 2000 万次只是防呆：RLIMIT_AS（512MB）保证 malloc 终会
         * 失败，循环必终止；上限不能太小——父进程堆经数百组测试后高度
         * 碎片化，空闲小块可达数十万个（实测：64B 排空 30 万次仍未失败
         * 即 _exit(12)，只因上限太小而非限额未生效）。
         * 注意：每个排空的返回值必须参与 _exit(12) 判定——GCC -O2 会
         * 把返回值被丢弃的 malloc 循环整个优化掉（malloc 被当作无副
         * 作用的 builtin），排空 4096/512 的调用曾因此在产物里消失，
         * 只剩返回值被使用的 64B 循环。 */
        long dmax = n5_drain(4096, 20000000);
        for (size_t sz = 16; sz <= 2048; sz += 16) {
            long d = n5_drain(sz, 20000000);
            if (d > dmax) dmax = d;
        }
        if (dmax >= 20000000) _exit(12); /* 限额未生效 */
        /* 诊断探针：先直测 malloc(472)（fdopen 的 FILE 结构量级）。
         * 21=堆未耗尽（472B 仍可分配，排空策略不足）；22=malloc(472)
         * 已失败但 fdopen 仍成功（fdopen 未走堆 malloc，须另查）。 */
        void *probe = malloc(472);
        if (probe) _exit(21);
        FILE *cf = ccs_fopen_nofollow(target, 1);
        if (cf) { fclose(cf); _exit(22); } /* fdopen 意外成功 */
        if (errno != ENOMEM) _exit(14);
        _exit(access(target, F_OK) == 0 ? 10 : 0);
    } else {
        int rc = 0;
        while (waitpid(pid, &rc, 0) < 0 && errno == EINTR) { }
        if (!WIFEXITED(rc)) {
            CHECK(0); /* 子进程非正常退出 */
        } else if (WEXITSTATUS(rc) == 0) {
            CHECK(access(target, F_OK) != 0); /* 父进程再验：无残留 */
        } else if (WEXITSTATUS(rc) == 10) {
            CHECK(0); /* fdopen 失败后文件残留：N5 未修 */
        } else {
            /* 诊断：把真实退出码打出来（11=fdopen 意外成功、12=限额未
             * 生效、13=setrlimit 失败、14=非 ENOMEM 失败、21=排空后
             * malloc(472) 仍成功、22=malloc(472) 已失败但 fdopen 仍
             * 成功），便于定位。 */
            fprintf(stderr, "n2n5: N5 子进程退出码=%d（非 0/10，未能可靠迫使 fdopen 失败）\n",
                    WEXITSTATUS(rc));
            SKIP("未能可靠迫使 fdopen 失败（子进程退出码非 0/10）");
        }
    }
    free(target);
#endif
    spath_release(base); free(fresh);
}
#endif /* _WIN32 */

void run_fix20261208g_n2n5_selftests(void)
{
#ifdef _WIN32
    printf("SKIP-GROUP selftest_fix20261208g_n2n5 (Windows: POSIX fork/rlimit/sysctl 夹具语义)\n");
    g_skip++;
    return;
#else
    char tmpl[] = "/tmp/ccs-fix20261208g-n2n5-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261208g_n2n5: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    test_n2_custom_sysctl_fake_root();
    test_n5_fopen_nofollow_fdopen_failure();
    printf("selftest_fix20261208g_n2n5: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    if (rm_rf(g_sandbox) != 0)
        fprintf(stderr, "selftest_fix20261208g_n2n5: 清理沙箱失败：%s\n", g_sandbox);
#endif
}

int fix20261208g_n2n5_selftest_failures(void) { return g_fail; }
int fix20261208g_n2n5_selftest_skips(void) { return g_skip; }
