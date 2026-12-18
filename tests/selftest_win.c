/* selftest_win.c — winutil 纯函数自检（引号规则向量 + EncodedCommand 向量）。
 * 期望值按微软引号规则与 UTF-16LE→base64 定义手工推导/独立工具核对，
 * 不从被测实现反推。引号/编码/wevtutil 用例无系统接触，任何平台可跑；
 * D4 helpers 用例（test_d4_helpers）读 /dev/urandom 并在 /tmp 建临时
 * 目录做符号链接判定，仍无 Windows 接触。 */
#include "selftest_win.h"
#include "selftest.h"
#include "../src/engine/winutil.h"
#include "../src/util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0, g_fail = 0;

#define CHECK_STR(got_expr, want) do { \
    char *got_ = (got_expr); \
    if (got_ && strcmp(got_, (want)) == 0) { g_pass++; } \
    else { \
        g_fail++; \
        printf("FAIL %s:%d  got=[%s] want=[%s]\n", __func__, __LINE__, \
               got_ ? got_ : "(null)", (want)); \
        ccs_selftest_record_failf(__FILE__, __func__, __LINE__, \
                                  "got=[%s] want=[%s]", \
                                  got_ ? got_ : "(null)", (want)); \
    } \
    free(got_); \
} while (0)

static void test_quote(void)
{
    /* 普通串：无空格/引号 → 原样 */
    CHECK_STR(win_quote_arg("abc"), "abc");
    CHECK_STR(win_quote_arg("C:\\Windows\\System32\\net.exe"),
              "C:\\Windows\\System32\\net.exe");
    CHECK_STR(win_quote_arg("/minpwlen:14"), "/minpwlen:14");
    /* 空串与 NULL → 带引号空元素 */
    CHECK_STR(win_quote_arg(""), "\"\"");
    CHECK_STR(win_quote_arg(NULL), "\"\"");
    /* 含空格 → 整体加引号，内部反斜杠原样 */
    CHECK_STR(win_quote_arg("a b"), "\"a b\"");
    CHECK_STR(win_quote_arg("C:\\Program Files\\app.exe"),
              "\"C:\\Program Files\\app.exe\"");
    /* 含制表符同样触发引号 */
    CHECK_STR(win_quote_arg("a\tb"), "\"a\tb\"");
    /* 含引号 → \" 转义 */
    CHECK_STR(win_quote_arg("a\"b"), "\"a\\\"b\"");
    CHECK_STR(win_quote_arg("\""), "\"\\\"\"");
    /* 尾随反斜杠：无空格时不触发引号，原样（反斜杠不在引号前不加倍） */
    CHECK_STR(win_quote_arg("C:\\dir\\"), "C:\\dir\\");
    /* 尾随反斜杠 + 空格触发引号 → 闭合引号前反斜杠加倍 */
    CHECK_STR(win_quote_arg("C:\\Program Files\\"),
              "\"C:\\Program Files\\\\\"");
    CHECK_STR(win_quote_arg("a b\\"), "\"a b\\\\\"");
    CHECK_STR(win_quote_arg("a b\\\\"), "\"a b\\\\\\\\\"");
    /* 引号前反斜杠串：n 个 → 2n+1 个 */
    CHECK_STR(win_quote_arg("a\\\"b"), "\"a\\\\\\\"b\"");
    CHECK_STR(win_quote_arg("a\\\\\"b"), "\"a\\\\\\\\\\\"b\"");
    /* 中间反斜杠（后随普通字符）不加倍 */
    CHECK_STR(win_quote_arg("a\\b c"), "\"a\\b c\"");
}

#define CHECK_BUF(got, want) do { \
    if (strcmp((got), (want)) == 0) { g_pass++; } \
    else { \
        g_fail++; \
        printf("FAIL %s:%d  got=[%s] want=[%s]\n", __func__, __LINE__, \
               (got), (want)); \
        ccs_selftest_record_failf(__FILE__, __func__, __LINE__, \
                                  "got=[%s] want=[%s]", (got), (want)); \
    } \
} while (0)

#define CHECK_INT(got_expr, want) do { \
    long got_ = (long)(got_expr); \
    if (got_ == (long)(want)) { g_pass++; } \
    else { \
        g_fail++; \
        printf("FAIL %s:%d  got=%ld want=%ld\n", __func__, __LINE__, \
               got_, (long)(want)); \
        ccs_selftest_record_failf(__FILE__, __func__, __LINE__, \
                                  "got=%ld want=%ld", got_, (long)(want)); \
    } \
} while (0)

/* wevtutil /f:xml 样例（字段顺序与真实输出一致：EventID 在
 * TimeCreated 前；含一条无关事件 4625 与一条同 ID 的第二块，验证计数与
 * SystemTime 回填）。D4-P2-33：旧 /f:text 样本已删除，解析改为按
 * <EventID> 数字匹配（语言无关）。 */
static const char *const WEVT_SAMPLE =
    "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">"
    "<System><Provider Name=\"Microsoft-Windows-Eventlog\"/>"
    "<EventID>1102</EventID><Version>0</Version><Level>4</Level>"
    "<TimeCreated SystemTime=\"2026-03-04T05:06:07.000000000Z\"/>"
    "</System><EventData><Data>Security</Data></EventData></Event>"
    "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">"
    "<System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/>"
    "<EventID>4625</EventID><Version>0</Version><Level>0</Level>"
    "<TimeCreated SystemTime=\"2026-02-03T04:05:06.000000000Z\"/>"
    "</System></Event>"
    "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">"
    "<System><Provider Name=\"Microsoft-Windows-Eventlog\"/>"
    "<EventID>1102</EventID><Version>0</Version><Level>4</Level>"
    "<TimeCreated SystemTime=\"2026-01-02T03:04:05.000000000Z\"/>"
    "</System></Event>";

static void test_wevtutil(void)
{
    char date[80];
    /* 1102 命中 2 条，首条 SystemTime 为第一块的 TimeCreated */
    CHECK_INT(win_wevtutil_count_events(WEVT_SAMPLE, 1102, date, sizeof(date)), 2);
    CHECK_BUF(date, "2026-03-04T05:06:07.000000000Z");
    /* 无关 ID 命中 1 条；未出现 ID 命中 0 条且日期回填为空串 */
    CHECK_INT(win_wevtutil_count_events(WEVT_SAMPLE, 4625, date, sizeof(date)), 1);
    CHECK_INT(win_wevtutil_count_events(WEVT_SAMPLE, 104, date, sizeof(date)), 0);
    CHECK_BUF(date, "");
    /* deep10 D-21：空输出是 wevtutil 无匹配事件的真实形态，返回 0；
     * 非空无 <EventID> / 旧文本格式仍返回 -1（解析失败，调用方按
     * F_UNSUPPORTED 处理）；NULL 返回 -1；不带日期回填也可计数 */
    CHECK_INT(win_wevtutil_count_events("", 1102, NULL, 0), 0);
    CHECK_INT(win_wevtutil_count_events(NULL, 1102, date, sizeof(date)), -1);
    CHECK_INT(win_wevtutil_count_events(WEVT_SAMPLE, 1102, NULL, 0), 2);
    /* 旧 /f:text 形态无 <EventID>：解析失败 -1，不误报 0 */
    CHECK_INT(win_wevtutil_count_events("  Event ID: 11020\r\n", 1102, NULL, 0), -1);
    /* 数值不符（11020）不计入 1102：有 <EventID> 但无命中 → 0 */
    CHECK_INT(win_wevtutil_count_events("<Event><System><EventID>11020</EventID>"
                                        "<TimeCreated SystemTime=\"2026-01-02T03:04:05.000000000Z\"/>"
                                        "</System></Event>", 1102, NULL, 0), 0);
    /* 命中事件无 TimeCreated：计数 1，日期回填为空串（不谎报时间） */
    CHECK_INT(win_wevtutil_count_events("<Event><System><EventID>1102</EventID>"
                                        "</System></Event>", 1102, date, sizeof(date)), 1);
    CHECK_BUF(date, "");
}

static void test_build_cmdline(void)
{
    const char *const av1[] = {"net.exe", "accounts", "/minpwlen:14", NULL};
    CHECK_STR(win_build_cmdline(av1), "net.exe accounts /minpwlen:14");
    const char *const av2[] = {"C:\\Program Files\\tool.exe", "a b", "x\"y", NULL};
    CHECK_STR(win_build_cmdline(av2),
              "\"C:\\Program Files\\tool.exe\" \"a b\" \"x\\\"y\"");
    const char *const av3[] = {NULL};
    CHECK_STR(win_build_cmdline(av3), "");
    CHECK_STR(win_build_cmdline(NULL), "");
}

static void test_encoded(void)
{
    /* 期望值 = 脚本 UTF-16LE 字节流的标准 base64（独立核对） */
    CHECK_STR(win_ps_encoded_command(""), "");
    CHECK_STR(win_ps_encoded_command("A"), "QQA=");            /* 41 00 */
    CHECK_STR(win_ps_encoded_command("Hi"), "SABpAA==");       /* 48 00 69 00 */
    CHECK_STR(win_ps_encoded_command("Get-Date"),
              "RwBlAHQALQBEAGEAdABlAA==");
    CHECK_STR(win_ps_encoded_command("whoami"), "dwBoAG8AYQBtAGkA");
    /* 非 ASCII：中 = U+4E2D → LE 字节 2D 4E → "LU4=" */
    CHECK_STR(win_ps_encoded_command("\xE4\xB8\xAD"), "LU4=");
    /* 代理对：U+1F600 → D83D DE00 → LE 3D D8 00 DE → "PdgA3g==" */
    CHECK_STR(win_ps_encoded_command("\xF0\x9F\x98\x80"), "PdgA3g==");
    CHECK_STR(win_ps_encoded_command(NULL), "");
}

static int is_hexstr(const char *s, size_t n)
{
    size_t i;
    if (!s || strlen(s) != n) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

/* D4-P1-7 / D4-P2-30 helpers：ccs_random_hex 与 ccs_path_is_reparse_point。
 * Windows 分支（CryptGenRandom / GetFileAttributes）本机跑不到，此处只
 * 覆盖 POSIX 分支（/dev/urandom / lstat）；Windows 分支未在真机验证。 */
static void test_d4_helpers(void)
{
    char h1[25], h2[25];
    CHECK_INT(ccs_random_hex(h1, 24), 0);
    CHECK_INT(is_hexstr(h1, 24), 1);
    CHECK_INT(ccs_random_hex(h2, 24), 0);
    CHECK_INT(is_hexstr(h2, 24), 1);
    CHECK_INT(strcmp(h1, h2) != 0, 1); /* 两次不同（96 位随机） */
    CHECK_INT(ccs_random_hex(NULL, 24), -1);
    CHECK_INT(ccs_random_hex(h1, 23), -1); /* 奇数长度拒绝 */
    CHECK_INT(ccs_random_hex(h1, 0), -1);
    CHECK_INT(ccs_random_hex(h1, 130), -1); /* 超上限拒绝 */
    /* 重解析点判定：普通文件 0、符号链接 1、不存在 -1 */
    {
#ifdef _WIN32
        char dir[512];
        char td[256];
        if (ccs_win_temp_dir(td, sizeof(td)) != 0) return;
        /* 临时目录须盘符/UNC 绝对，不得回落 "."（CI run #27） */
        CHECK_INT(ccs_win_drive_abs_path(td), 1);
        snprintf(dir, sizeof(dir), "%s/ccs-win-d4-XXXXXX", td);
#else
        char dir[] = "/tmp/ccs-win-d4-XXXXXX";
#endif
        char fpath[768], lpath[768];
        char *d = mkdtemp(dir);
        FILE *f;
        CHECK_INT(d != NULL, 1);
        if (!d) return;
        snprintf(fpath, sizeof(fpath), "%s/f.txt", dir);
        snprintf(lpath, sizeof(lpath), "%s/l.txt", dir);
        f = fopen(fpath, "w");
        if (f) { fputs("x", f); fclose(f); }
        CHECK_INT(ccs_path_is_reparse_point(fpath), 0);
#ifdef _WIN32
        /* ccs_symlink 在 Windows 诚实失败（无 POSIX 链接语义），
         * 重解析点真判定留 junction 真机场景，此处只验普通/不存在。 */
        printf("SKIP test_d4_helpers symlink reparse (Windows: ccs_symlink 诚实失败)\n");
#else
        CHECK_INT(symlink("f.txt", lpath), 0);
        CHECK_INT(ccs_path_is_reparse_point(lpath), 1);
#endif
        CHECK_INT(ccs_path_is_reparse_point("/tmp/ccs-win-d4-no-such-file-xyz"), -1);
        CHECK_INT(ccs_path_is_reparse_point(NULL), -1);
        unlink(lpath);
        unlink(fpath);
        rmdir(dir);
    }
}

int run_win_selftests(void)
{
    test_quote();
    test_build_cmdline();
    test_encoded();
    test_wevtutil();
    test_d4_helpers();
    printf("win selftest: %d/%d PASS", g_pass, g_pass + g_fail);
    if (g_fail) printf("，%d FAIL", g_fail);
    printf("\n");
    return g_fail; /* 失败数（供主 selftest 合并计数） */
}
