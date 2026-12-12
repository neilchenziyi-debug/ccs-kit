/* selftest_fix20251205_med2.c — Medium-2 自检（审查报告 §二 Medium-2、
 * §五第 7 项）：子进程 stdout/stderr 捕获硬上限 + sbuf 容量上限与
 * 乘法溢出守卫。
 *
 * 覆盖：
 *  A 组：超大 stdout 被截断到上限且有截断标记（内容前缀完整）；
 *  B 组：超大 stderr 同样（标记位置 = 上限字节 + 换行分隔）；
 *  C 组：正常小输出不受影响（无截断标记、内容完整，stdout/stderr 各一例）；
 *  D 组：边界——恰好上限字节不截断，上限+1 字节截断；
 *  E 组：sbuf 溢出守卫——SIZE_MAX 级 reserve 请求返回失败不断言崩溃、
 *      不写缓冲；伪造 len 的超上限请求同样失败；正常增长与 sb_addf 不变；
 *  F 组：超时场景下截断仍生效（yes 洪水 + 2 秒超时：rc=-1、timeout
 *      注记与截断标记并存、stdout 仍截断到上限）。
 *
 * 定值（与实现同值，此处刻意写字面量：上限改动时本文件断言应同步变红，
 * 防静默漂移）：
 *  - 每流捕获上限 4 MiB：src/engine/posix.c 的 CCS_ENG_MAX_CAPTURE_BYTES；
 *  - sbuf 单缓冲上限 256 MiB：src/util.h 的 CCS_SBUF_MAX_CAP。
 *
 * 模式与 tests/selftest_m6_bake.c 一致：自有计数器 + CHECK 宏；
 * 引擎组只在 POSIX 跑（Windows 引擎 windows.c 不在本分片改动范围，
 * 见汇报），sbuf 组全平台跑。超时恢复：用后把 eng_set_cmd_timeout
 * 设回 60（与 tests/selftest.c 的 test_timeout_closed_pipes 同例）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include <unistd.h>

#include "../src/util.h"
#include "../src/engine/engine.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

/* 与 src/engine/posix.c 的 CCS_ENG_MAX_CAPTURE_BYTES 同值（4 MiB/流）。 */
#define MED2_CAP_BYTES (4u * 1024u * 1024u)
/* posix.c append_trunc_note 的定值 token；调用方用 strstr 查询同一串。 */
#define MED2_TRUNC_TOKEN "ccs-audit: output truncated"

static int all_bytes(const char *s, size_t n, char c)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (s[i] != c) return 0;
    return 1;
}

/* ---- A 组：超大 stdout 截断 ---- */

#ifndef _WIN32
static void test_capture_stdout_truncated(void)
{
    EngResult r = eng_shell("head -c 6000000 /dev/zero | tr '\\0' 'y'");
    CHECK(r.rc == 0);
    CHECK(r.out != NULL);
    CHECK(r.out && strlen(r.out) == MED2_CAP_BYTES);
    CHECK(r.out && all_bytes(r.out, MED2_CAP_BYTES, 'y'));
    CHECK(r.out && r.out[MED2_CAP_BYTES - 1] == 'y');
    /* 截断标记在 err（诊断通道），out 本身不掺标记行。 */
    CHECK(r.err && strstr(r.err, MED2_TRUNC_TOKEN) == r.err);
    CHECK(r.err && strstr(r.err, "stdout") != NULL);
    CHECK(r.err && strstr(r.err, "stderr") == NULL);
    CHECK(r.out && strstr(r.out, MED2_TRUNC_TOKEN) == NULL);
    eng_result_free(&r);
}

/* ---- B 组：超大 stderr 截断 ---- */

static void test_capture_stderr_truncated(void)
{
    EngResult r = eng_shell("head -c 6000000 /dev/zero | tr '\\0' 'e' 1>&2");
    CHECK(r.rc == 0);
    CHECK(r.out != NULL && r.out[0] == '\0');
    CHECK(r.err != NULL);
    /* err = 上限字节 'e' + '\n' + 截断标记：标记位置 = 上限 + 1。 */
    CHECK(r.err && all_bytes(r.err, MED2_CAP_BYTES, 'e'));
    CHECK(r.err && r.err[MED2_CAP_BYTES] == '\n');
    {
        const char *m = r.err ? strstr(r.err, MED2_TRUNC_TOKEN) : NULL;
        CHECK(m != NULL);
        CHECK(m && (size_t)(m - r.err) == (size_t)MED2_CAP_BYTES + 1);
    }
    CHECK(r.err && strstr(r.err, "stderr") != NULL);
    CHECK(r.err && strstr(r.err, "stdout") == NULL);
    eng_result_free(&r);
}

/* ---- C 组：正常小输出不受影响 ---- */

static void test_capture_small_intact(void)
{
    EngResult r = eng_shell("printf 'hello-med2'");
    CHECK(r.rc == 0);
    CHECK(r.out && strcmp(r.out, "hello-med2") == 0);
    CHECK(r.err && r.err[0] == '\0');
    CHECK(r.err && strstr(r.err, MED2_TRUNC_TOKEN) == NULL);
    eng_result_free(&r);

    EngResult r2 = eng_shell("printf 'warn-med2' 1>&2");
    CHECK(r2.rc == 0);
    CHECK(r2.out && r2.out[0] == '\0');
    CHECK(r2.err && strcmp(r2.err, "warn-med2") == 0);
    CHECK(r2.err && strstr(r2.err, MED2_TRUNC_TOKEN) == NULL);
    eng_result_free(&r2);
}

/* ---- D 组：边界——恰好上限不截断，上限+1 截断 ---- */

static void test_capture_boundary(void)
{
    EngResult r = eng_shell("head -c 4194304 /dev/zero | tr '\\0' 'y'");
    CHECK(r.rc == 0);
    CHECK(r.out && strlen(r.out) == MED2_CAP_BYTES);
    CHECK(r.err && strstr(r.err, MED2_TRUNC_TOKEN) == NULL);
    eng_result_free(&r);

    EngResult r2 = eng_shell("head -c 4194305 /dev/zero | tr '\\0' 'y'");
    CHECK(r2.rc == 0);
    CHECK(r2.out && strlen(r2.out) == MED2_CAP_BYTES);
    CHECK(r2.err && strstr(r2.err, MED2_TRUNC_TOKEN) != NULL);
    eng_result_free(&r2);
}

/* ---- F 组：超时场景下截断仍生效 ---- */

static void test_capture_timeout_truncated(void)
{
    time_t t0 = time(NULL);
    eng_set_cmd_timeout(2);
    EngResult r = eng_shell("yes");
    time_t dt = time(NULL) - t0;
    eng_set_cmd_timeout(60); /* 恢复默认：与 test_timeout_closed_pipes 同例 */
    CHECK(r.rc == -1);
    CHECK(dt < 10); /* 超时+进程组终止必须收敛，不悬挂 */
    CHECK(r.out && strlen(r.out) == MED2_CAP_BYTES);
    CHECK(r.out && strncmp(r.out, "y\ny\n", 4) == 0);
    /* 超时注记与截断标记并存：标记在前（err 空时无前导换行），超时注记在后。 */
    CHECK(r.err && strstr(r.err, MED2_TRUNC_TOKEN) == r.err);
    CHECK(r.err && strstr(r.err, "timeout") != NULL);
    CHECK(r.err && strstr(r.err, "stdout") != NULL);
    eng_result_free(&r);
}
#endif /* _WIN32 */

/* ---- E 组：sbuf 溢出守卫与容量上限（全平台） ---- */

static void test_sbuf_overflow_guard(void)
{
    struct sbuf sb;
    /* SIZE_MAX 级请求：旧 sb_reserve 会 wrap 后 memcpy 越界；新实现
     * 返回 -1，缓冲保持初始状态（buf NULL、len 0）。 */
    sb_init(&sb);
    CHECK(sb_addn(&sb, "x", SIZE_MAX) != 0);
    CHECK(sb.len == 0);
    CHECK(sb.buf == NULL);
    CHECK(sb_addn(&sb, "x", SIZE_MAX - 10) != 0);
    CHECK(sb.len == 0);
    CHECK(sb.buf == NULL);
    sb_free(&sb);

    /* 超上限请求（白盒：伪造 len，不实际分配 256 MiB）：
     * need = 200 MiB + 100 MiB + 1 > 256 MiB 上限 → 失败，buf/len 原样。 */
    {
        char *raw = xmalloc(128);
        sb_init(&sb);
        sb.buf = raw;
        sb.len = (size_t)200 * 1024u * 1024u;
        sb.cap = 128;
        CHECK(sb_addn(&sb, "y", (size_t)100 * 1024u * 1024u) != 0);
        CHECK(sb.len == (size_t)200 * 1024u * 1024u);
        CHECK(sb.buf == raw);
        sb_free(&sb); /* 只释放 raw 本身一次 */
    }

    /* len+extra 加法本身溢出（len 近 SIZE_MAX）：同样失败，不 wrap。 */
    sb_init(&sb);
    sb.buf = xstrdup("seed");
    sb.len = SIZE_MAX - 5;
    sb.cap = 5;
    CHECK(sb_addn(&sb, "y", 20) != 0);
    CHECK(sb.len == SIZE_MAX - 5);
    CHECK(sb.buf != NULL && strcmp(sb.buf, "seed") == 0);
    sb.len = 4; /* 恢复真实 len 再释放，避免 free 越界误读 */
    sb_free(&sb);
}

static void test_sbuf_normal_growth(void)
{
    struct sbuf sb;
    int i;
    sb_init(&sb);
    /* 正常倍增路径：64 KiB（1 KiB × 64 次），跨越初始 64 字节容量多次。 */
    {
        char chunk[1024];
        memset(chunk, 'a', sizeof(chunk));
        for (i = 0; i < 64; i++)
            CHECK(sb_addn(&sb, chunk, sizeof(chunk)) == 0);
    }
    CHECK(sb.len == 65536);
    CHECK(sb.buf && sb.buf[0] == 'a' && sb.buf[65535] == 'a');
    CHECK(sb.buf && sb.buf[sb.len] == '\0');
    /* sb_addf 正常格式化仍可用。 */
    CHECK(sb_addf(&sb, "-%d-", 42) == 0);
    CHECK(sb.len == 65540);
    CHECK(sb.buf && strcmp(sb.buf + sb.len - 4, "-42-") == 0);
    /* sb_add(NULL) 为 no-op 成功。 */
    CHECK(sb_add(&sb, NULL) == 0);
    CHECK(sb.len == 65540);
    sb_free(&sb);
    CHECK(sb.buf == NULL && sb.len == 0 && sb.cap == 0);
}

int fix20251205_med2_selftest_failures(void) { return g_fail; }
int fix20251205_med2_selftest_skips(void) { return g_skip; }

void run_fix20251205_med2_selftests(void)
{
#ifndef _WIN32
    test_capture_stdout_truncated();
    test_capture_stderr_truncated();
    test_capture_small_intact();
    test_capture_boundary();
    test_capture_timeout_truncated();
#else
    (void)0; /* Windows 引擎捕获上限不在本分片范围：见文件头说明 */
#endif
    test_sbuf_overflow_guard();
    test_sbuf_normal_growth();
    printf("selftest_fix20251205_med2: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    (void)g_skip;
}
