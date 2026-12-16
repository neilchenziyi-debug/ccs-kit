/* selftest_fix20261206d_forensics_budget.c — 第四轮深度审查（2026-12-06）
 * 分片 E 之 P2-5 回归自检：forensics report/chains 全局时间预算。
 *
 * 修复（设计见 src/core/forensics.h 的预算段注释）：
 *  (1) 一次顶层调用共享一个 deadline（单调时钟：Linux CLOCK_MONOTONIC /
 *      Windows GetTickCount64），默认 120 秒；CLI --time-budget <秒>
 *     （可带小数，0=不限）优先于环境变量
 *      CCS_AUDIT_FORENSICS_TIME_BUDGET（秒）；0/负数表示不限；
 *      无效 env 静默走默认；不用 [forensics] 配置项（forensics 分发
 *      路径不加载配置文件，CLI/env 在任何调用路径下都明确生效）。
 *  (2) 检查点在 fr_walk_rec：每次进入子目录 + 每 64 个目录项；
 *      超时即干净停止（停止信号逐层上传），已产出部分结果照常输出，
 *      并打印“forensics：时间预算耗尽，已停止遍历，已产出部分结果”。
 *  (3) 预算覆盖全部 walk 型收集器（timeline、timeline --cluster、
 *      find-media、search），从而覆盖 report（内含多次 walk）与
 *      chains（内含 7 个收集器）以及 antiforensics；顶层入口
 *      （forensics_cmd、report、chains、antiforensics）各起一个预算，
 *      已启用时保持原 deadline、不延长。
 *
 * 覆盖：
 *  (A) 解析口径：默认值 120000ms；结构体字段 >0/<0；env 的 0/负数/
 *      小数/无效/尾随杂字符/极大值；CLI 优先于 env。
 *  (B) 极小预算（1ms）下 timeline 干净停止：rc>=0（非错误）、输出含
 *      预算提示、只收集到部分文件（rc < 6000）。
 *  (C) 极小预算下 report 干净跑完（rc 0）：输出含预算提示与报告末尾
 *      汇总行，且机读条目数行仍在（已产出部分结果）。
 *  (D) 极小预算下 chains 干净停止：输出含预算提示，rc>=0。
 *  (E) 正常预算下完整跑完：小目录 timeline 全量、无预算提示；且
 *      在一次超时后、finish 后重建预算跑小目录仍无提示（无陈旧状态泄漏）。
 *  (F) 0/负数/极大值：字段 -1（不限）跑大目录全量；极大预算起后
 *      立即检查不过期；CLI --time-budget 0 跑大目录全量；
 *      CLI --time-budget 0.001 触发预算提示；env 0.001 经
 *      forensics_cmd 触发、CLI 120 秒覆盖 env 恢复全量；
 *      CLI --time-budget -1 / abc 返回用法错误 2。
 *  (G) start/expired/finish API：1ms 预算自旋至过期（置 exceeded
 *      标志、seconds() 为 0.001），finish 后标志与 seconds() 复位；
 *      不限预算自旋不过期。
 *
 * 模式与 tests/selftest_m5_deep_forensics.c 一致：mkdtemp 沙箱 +
 * CCS_AUDIT_ROOT 假根；大目录为 6000 个空文件（walk 耗时远超 1ms，
 * 每文件一次 readdir+lstat+malloc，1ms 内不可能走完）。
 * 只在 POSIX 跑（接线见 tests/selftest.c 的 ST_L_SUB 行）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/engine/engine.h"
#include "../src/core/forensics.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

void run_fix20261206d_forensics_budget_selftests(void);
int fix20261206d_forensics_budget_selftest_failures(void) { return g_fail; }
int fix20261206d_forensics_budget_selftest_skips(void) { return g_skip; }

static char g_sandbox[PATH_MAX];
static char g_old_root[PATH_MAX];
static int g_had_old_root = 0;
static char g_old_env[64];
static int g_had_old_env = 0;

#define N_BIG_FILES 6000
#define N_SMALL_FILES 8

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
    if (!f) { fprintf(stderr, "selftest_fix20261206d: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

typedef int (*fr_fn)(const struct forensics_opts *, FILE *);

static char *capture(fr_fn fn, struct forensics_opts *o, int *rc_out)
{
    FILE *tmp = tmpfile();
    if (!tmp) { fprintf(stderr, "selftest_fix20261206d: tmpfile failed\n"); exit(1); }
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

static char *capture_cmd(int argc, char **argv, int *rc_out)
{
    FILE *tmp = tmpfile();
    if (!tmp) { fprintf(stderr, "selftest_fix20261206d: tmpfile failed\n"); exit(1); }
    int rc = forensics_cmd(argc, argv, tmp);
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

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

static void save_env(void)
{
    const char *v = getenv(FORENSICS_TIME_BUDGET_ENV);
    if (v) { snprintf(g_old_env, sizeof(g_old_env), "%s", v); g_had_old_env = 1; }
    else g_had_old_env = 0;
}

static void restore_env(void)
{
    if (g_had_old_env) setenv(FORENSICS_TIME_BUDGET_ENV, g_old_env, 1);
    else unsetenv(FORENSICS_TIME_BUDGET_ENV);
}

static void set_budget_env(const char *v)
{
    if (v) setenv(FORENSICS_TIME_BUDGET_ENV, v, 1);
    else unsetenv(FORENSICS_TIME_BUDGET_ENV);
}

/* ---- (A) 解析口径 ---- */

static void test_resolver(void)
{
    save_env();
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));

    set_budget_env(NULL);
    CHECK(forensics_effective_budget_ms(&o) == FORENSICS_TIME_BUDGET_DEFAULT_MS);
    CHECK(forensics_effective_budget_ms(NULL) == FORENSICS_TIME_BUDGET_DEFAULT_MS);
    CHECK(FORENSICS_TIME_BUDGET_DEFAULT_MS == 120000L);

    o.time_budget_ms = 1;
    CHECK(forensics_effective_budget_ms(&o) == 1);
    o.time_budget_ms = 2500;
    CHECK(forensics_effective_budget_ms(&o) == 2500);
    o.time_budget_ms = -5;
    CHECK(forensics_effective_budget_ms(&o) == -1);
    memset(&o, 0, sizeof(o));

    set_budget_env("0");
    CHECK(forensics_effective_budget_ms(&o) == -1);
    set_budget_env("-3");
    CHECK(forensics_effective_budget_ms(&o) == -1);
    set_budget_env("2.5");
    CHECK(forensics_effective_budget_ms(&o) == 2500);
    set_budget_env("120");
    CHECK(forensics_effective_budget_ms(&o) == 120000);
    set_budget_env("abc");
    CHECK(forensics_effective_budget_ms(&o) == FORENSICS_TIME_BUDGET_DEFAULT_MS);
    set_budget_env("10x");
    CHECK(forensics_effective_budget_ms(&o) == FORENSICS_TIME_BUDGET_DEFAULT_MS);
    set_budget_env("  ");
    CHECK(forensics_effective_budget_ms(&o) == FORENSICS_TIME_BUDGET_DEFAULT_MS);
    /* LLP64：sec*1000 超 32 位 long 的预算拒绝，走默认 */
    set_budget_env("1000000000");
    CHECK(forensics_effective_budget_ms(&o) == FORENSICS_TIME_BUDGET_DEFAULT_MS);
    set_budget_env("2147483");
    CHECK(forensics_effective_budget_ms(&o) == 2147483000L);
    /* 结构体字段优先于 env */
    o.time_budget_ms = 5000;
    set_budget_env("0.001");
    CHECK(forensics_effective_budget_ms(&o) == 5000);
    memset(&o, 0, sizeof(o));
    restore_env();
}

/* ---- 夹具：大目录 6000 文件 / 小目录 8 文件（假根内 home 下） ---- */

static void make_fixtures(void)
{
    char *big = spath("home/athorne/big");
    mkdir_p(big, 0755);
    for (int i = 0; i < N_BIG_FILES; i++) {
        char *p = str_fmt("%s/f%04d.txt", big, i);
        wfile(p, "x\n");
        free(p);
    }
    spath_release(big);
    char *small = spath("home/athorne/small");
    mkdir_p(small, 0755);
    for (int i = 0; i < N_SMALL_FILES; i++) {
        char *p = str_fmt("%s/s%d.txt", small, i);
        wfile(p, "y\n");
        free(p);
    }
    spath_release(small);
}

/* ---- (B) 极小预算下 timeline 干净停止 ---- */

static void test_tiny_budget_timeline(void)
{
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/home/athorne/big";
    o.time_budget_ms = 1;
    forensics_budget_start(&o);
    int rc = -99;
    char *out = capture(forensics_run_timeline, &o, &rc);
    forensics_budget_finish();
    CHECK(rc >= 0); /* 干净停止，不是错误 */
    /* 只产出部分结果。rc==0 亦可：1ms 预算下调度抖动可让 walk 在首个
     * 检查点前就过期（提示已打出，仍是干净的预算停止，非错误）。 */
    CHECK(rc < N_BIG_FILES);
    CHECK(contains(out, "时间预算耗尽"));
    CHECK(contains(out, "已产出部分结果"));
    CHECK(contains(out, "已停止遍历"));
    CHECK(forensics_budget_exceeded_flag() == 0); /* finish 后复位 */
    free(out);
}

/* ---- (C) 极小预算下 report 干净跑完、部分结果 ---- */

static void test_tiny_budget_report(void)
{
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/home/athorne/big";
    o.time_budget_ms = 1;
    int rc = -99;
    char *out = capture(forensics_run_report, &o, &rc);
    CHECK(rc == 0);
    CHECK(contains(out, "时间预算耗尽"));
    CHECK(contains(out, "已产出部分结果"));
    CHECK(contains(out, "提前停止遍历")); /* 报告末尾汇总行 */
    CHECK(contains(out, "机读条目数")); /* 部分结果仍产出 */
    CHECK(forensics_budget_exceeded_flag() == 0); /* report 内 finish 已复位 */
    free(out);
}

/* ---- (D) 极小预算下 chains 干净停止 ---- */

static void test_tiny_budget_chains(void)
{
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/home/athorne/big";
    o.time_budget_ms = 1;
    int rc = -99;
    char *out = capture(forensics_run_chains, &o, &rc);
    CHECK(rc >= 0); /* 链数为 0 亦可（部分证据未必成链），关键是干净停止 */
    CHECK(contains(out, "时间预算耗尽"));
    CHECK(contains(out, "已产出部分结果"));
    CHECK(forensics_budget_exceeded_flag() == 0);
    free(out);
}

/* ---- (E) 正常预算完整跑完 + 超时后无陈旧状态泄漏 ---- */

static void test_normal_budget_completes(void)
{
    save_env();
    set_budget_env(NULL);
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/home/athorne/small";
    o.time_budget_ms = 120000;
    forensics_budget_start(&o);
    int rc = -99;
    char *out = capture(forensics_run_timeline, &o, &rc);
    forensics_budget_finish();
    CHECK(rc == N_SMALL_FILES);
    CHECK(!contains(out, "时间预算耗尽"));
    free(out);

    /* 默认预算（字段 0 + env 未设）跑 report：完整、无提示 */
    memset(&o, 0, sizeof(o));
    o.path = "/home/athorne/small";
    out = capture(forensics_run_report, &o, &rc);
    CHECK(rc == 0);
    CHECK(!contains(out, "时间预算耗尽"));
    free(out);
    restore_env();
}

/* ---- (F) 0/负数/极大值 + CLI/env 端到端 ---- */

static void test_zero_negative_huge(void)
{
    save_env();
    set_budget_env(NULL);
    struct forensics_opts o;
    int rc = -99;
    char *out;

    /* 字段 -1（不限）：大目录全量 */
    memset(&o, 0, sizeof(o));
    o.path = "/home/athorne/big";
    o.time_budget_ms = -1;
    forensics_budget_start(&o);
    out = capture(forensics_run_timeline, &o, &rc);
    forensics_budget_finish();
    CHECK(rc == N_BIG_FILES);
    CHECK(!contains(out, "时间预算耗尽"));
    free(out);

    /* 极大预算：起后立即检查不过期，且大目录全量 */
    memset(&o, 0, sizeof(o));
    o.time_budget_ms = LONG_MAX / 2;
    forensics_budget_start(&o);
    CHECK(forensics_budget_expired() == 0);
    CHECK(forensics_budget_seconds() > 0.0);
    o.path = "/home/athorne/big";
    out = capture(forensics_run_timeline, &o, &rc);
    forensics_budget_finish();
    CHECK(rc == N_BIG_FILES);
    CHECK(!contains(out, "时间预算耗尽"));
    free(out);

    /* CLI --time-budget 0（不限）：大目录全量 */
    char *argv0[] = { "timeline", "--time-budget", "0",
                      "--path", "/home/athorne/big", NULL };
    out = capture_cmd(5, argv0, &rc);
    CHECK(rc == 0);
    CHECK(!contains(out, "时间预算耗尽"));
    free(out);

    /* CLI --time-budget 0.001：触发预算提示 */
    char *argv1[] = { "timeline", "--time-budget", "0.001",
                      "--path", "/home/athorne/big", NULL };
    out = capture_cmd(5, argv1, &rc);
    CHECK(rc == 0); /* 干净停止，进程退出码仍为 0 */
    CHECK(contains(out, "时间预算耗尽"));
    CHECK(contains(out, "已产出部分结果"));
    free(out);

    /* env 0.001 经 forensics_cmd 触发 */
    set_budget_env("0.001");
    char *argv2[] = { "timeline", "--path", "/home/athorne/big", NULL };
    out = capture_cmd(3, argv2, &rc);
    CHECK(rc == 0);
    CHECK(contains(out, "时间预算耗尽"));
    free(out);

    /* CLI 120 秒覆盖 env 0.001：恢复全量 */
    char *argv3[] = { "timeline", "--time-budget", "120",
                      "--path", "/home/athorne/big", NULL };
    out = capture_cmd(5, argv3, &rc);
    CHECK(rc == 0);
    CHECK(!contains(out, "时间预算耗尽"));
    free(out);

    /* CLI 非法值：用法错误 2 */
    char *argv4[] = { "timeline", "--time-budget", "-1",
                      "--path", "/home/athorne/big", NULL };
    out = capture_cmd(5, argv4, &rc);
    CHECK(rc == 2);
    free(out);
    char *argv5[] = { "timeline", "--time-budget", "abc",
                      "--path", "/home/athorne/big", NULL };
    out = capture_cmd(5, argv5, &rc);
    CHECK(rc == 2);
    free(out);

    restore_env();
}

/* ---- (G) start/expired/finish API ---- */

static void test_budget_api(void)
{
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.time_budget_ms = 1;
    forensics_budget_start(&o);
    { double s = forensics_budget_seconds(); CHECK(s > 0.0 && s < 0.002); }
    int exp = 0;
    for (int i = 0; i < 1000000 && !exp; i++) exp = forensics_budget_expired();
    CHECK(exp == 1);
    CHECK(forensics_budget_exceeded_flag() == 1);
    forensics_budget_finish();
    CHECK(forensics_budget_exceeded_flag() == 0);
    CHECK(forensics_budget_seconds() == -1.0);
    CHECK(forensics_budget_expired() == 0);

    /* 不限预算自旋不过期 */
    memset(&o, 0, sizeof(o));
    o.time_budget_ms = -1;
    forensics_budget_start(&o);
    CHECK(forensics_budget_seconds() == -1.0);
    exp = 0;
    for (int i = 0; i < 100000 && !exp; i++) exp = forensics_budget_expired();
    CHECK(exp == 0);
    forensics_budget_finish();

    /* 未启用时 expired() 恒为 0（guesser 等直接调收集器的调用方不受影响） */
    CHECK(forensics_budget_expired() == 0);
    CHECK(forensics_budget_exceeded_flag() == 0);
}

void run_fix20261206d_forensics_budget_selftests(void)
{
    (void)g_skip;
    char tmpl[] = "/tmp/ccs-fix20261206d-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261206d: mkdtemp failed\n");
        exit(1);
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    const char *old = getenv("CCS_AUDIT_ROOT");
    if (old) { snprintf(g_old_root, sizeof(g_old_root), "%s", old); g_had_old_root = 1; }
    setenv("CCS_AUDIT_ROOT", g_sandbox, 1);

    make_fixtures();
    test_resolver();
    test_tiny_budget_timeline();
    test_tiny_budget_report();
    test_tiny_budget_chains();
    test_normal_budget_completes();
    test_zero_negative_huge();
    test_budget_api();

    /* 收尾：还原假根与 env，不毒化后续组；删沙箱（6000 文件/轮，
     * 不删会在反复跑时堆满 /tmp）。 */
    if (g_had_old_root) setenv("CCS_AUDIT_ROOT", g_old_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    restore_env();
    forensics_budget_finish();
    (void)rm_rf(g_sandbox); /* 树内 util.h 已有 rm_rf */
}
