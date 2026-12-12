/* selftest_fix20261212o_b.c — 2026-12-12o deep11 分片 B（CLI 语义与
 * 输出）回归组：B-P1-1..6、B-P2-1..14、建议 4/5/6 中可在进程内
 * 断言的部分（纯函数 + forensics/guesser 子解析器 + diff/ops）。
 * 主解析器二进制级行为（空 --only、重复并集、--opt=value、--、
 * 退出码、dry-run 副作用、/dev/full）由 tests/cli-smoke.sh 覆盖。
 * 全部夹具在 mkdtemp 沙箱内；forensics/guesser 调用设假根。 */
#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/ui.h"
#include "../src/diff.h"
#include "../src/ops.h"
#include "../src/core/forensics.h"
#include "../src/core/guesser.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

int fix20261212o_b_selftest_failures(void) { return g_fail; }
int fix20261212o_b_selftest_skips(void) { return g_skip; }

#ifndef _WIN32
#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

extern int ccs_zero_arg_should_fix(int json, int stdin_is_tty, const char *answer);

static void wfile(const char *rel, const char *content)
{
    char *p = str_fmt("%s/%s", g_sandbox, rel);
    FILE *f = fopen(p, "wb");
    if (!f) { fprintf(stderr, "o_b: cannot write %s\n", p); exit(1); }
    fputs(content, f);
    fclose(f);
    free(p);
}
static char *spath(const char *rel)
{
    return str_fmt("%s/%s", g_sandbox, rel);
}
static int contains_bytes(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* B-P2-5/6：sanitize_terminal 多字节面 */
static void test_sanitize(void)
{
    /* bidi 覆写 U+202E、隔离 U+2066、行分隔 U+2028 剥离 */
    char *s = sanitize_terminal("a\xe2\x80\xae" "b\xe2\x81\xa6" "c\xe2\x80\xa8" "d");
    CHECK(s && strcmp(s, "abcd") == 0);
    free(s);
    /* 无效 UTF-8 逐字节 U+FFFD，不原样透传 */
    s = sanitize_terminal("x\xff\xfe y");
    CHECK(s && contains_bytes(s, "\xef\xbf\xbd\xef\xbf\xbd"));
    CHECK(s && !contains_bytes(s, "\xff"));
    free(s);
    /* C1 控制 U+0085 剥离；合法中文保留 */
    s = sanitize_terminal("\xc2\x85\xe4\xb8\xad\xe6\x96\x87");
    CHECK(s && strcmp(s, "\xe4\xb8\xad\xe6\x96\x87") == 0);
    free(s);
    /* ESC/BEL/换行：line 版转义内嵌换行 */
    s = sanitize_terminal_line("bad\033[31mRED\007\n[PASS] fake\n");
    CHECK(s && contains_bytes(s, "badRED\\n[PASS] fake\n"));
    CHECK(s && !contains_bytes(s, "\033"));
    free(s);
    /* 零宽 U+200B、方向标记 U+200F、BOM 剥离 */
    s = sanitize_terminal("a\xe2\x80\x8b" "b\xe2\x80\x8f" "c\xef\xbb\xbf" "d");
    CHECK(s && strcmp(s, "abcd") == 0);
    free(s);
}

/* 建议 4：交互选择/确认 */
static void test_ui(void)
{
    int idx[8];
    CHECK(ui_parse_selection("1,3", 5, idx, 8) == 2 && idx[0] == 0 && idx[1] == 2);
    CHECK(ui_parse_selection("1abc", 5, idx, 8) == -2);
    CHECK(ui_parse_selection("1,1,2", 5, idx, 8) == 2); /* 去重 */
    CHECK(ui_parse_selection("9", 5, idx, 8) == -2);    /* 越界不静默 */
    CHECK(ui_parse_selection("x", 5, idx, 8) == -2);
    CHECK(ui_parse_selection("", 5, idx, 8) == -1);
    CHECK(ui_parse_selection("all", 3, idx, 8) == 3);
    CHECK(ui_parse_selection("all", 9, idx, 8) == -2);  /* 超上限不截断 */
    CHECK(ui_answer_is_yes("y") == 1);
    CHECK(ui_answer_is_yes(" yes \n") == 1);
    CHECK(ui_answer_is_yes("yolo") == 0);
    CHECK(ui_answer_is_yes("y please") == 0);
    CHECK(ccs_zero_arg_should_fix(0, 1, "yes") == 1);
    CHECK(ccs_zero_arg_should_fix(0, 1, "yolo") == 0);
    CHECK(ccs_zero_arg_should_fix(0, 1, "y\n") == 1);
}

/* 建议 5 + B-P2-5：diff 比 msg/条数、id 净化 */
static void test_diff(void)
{
    wfile("d1.json", "[{\"id\":\"a\",\"sev\":\"FAIL\",\"msg\":\"x\"}]");
    wfile("d2.json", "[{\"id\":\"a\",\"sev\":\"FAIL\",\"msg\":\"y\"}]");
    wfile("d3.json", "[{\"id\":\"a\",\"sev\":\"FAIL\",\"msg\":\"x\"},"
                     "{\"id\":\"a\",\"sev\":\"PASS\",\"msg\":\"x\"}]");
    wfile("d4.json", "[{\"id\":\"a\",\"sev\":\"FAIL\",\"msg\":\"x\"}]");
    char *p1 = spath("d1.json"), *p2 = spath("d2.json");
    char *p3 = spath("d3.json"), *p4 = spath("d4.json");
    FILE *nul = fopen("/dev/null", "w");
    CHECK(diff_scan_files(p1, p2, nul) == 1); /* msg 变 = 差异 */
    CHECK(diff_scan_files(p1, p3, nul) == 1); /* 条数变 = 差异 */
    CHECK(diff_scan_files(p1, p4, nul) == 0); /* 完全一致 */
    if (nul) fclose(nul);
    free(p1); free(p2); free(p3); free(p4);
    /* 注入 id 输出净化 */
    wfile("d5.json", "[{\"id\":\"a\\u001b[31mRED\",\"sev\":\"FAIL\",\"msg\":\"x\"}]");
    wfile("d6.json", "[]");
    char *p5 = spath("d5.json"), *p6 = spath("d6.json");
    FILE *tmp = tmpfile();
    CHECK(tmp != NULL);
    if (tmp) {
        CHECK(diff_scan_files(p5, p6, tmp) == 1);
        rewind(tmp);
        char buf[1024] = "";
        size_t r = fread(buf, 1, sizeof(buf) - 1, tmp);
        buf[r] = '\0';
        CHECK(!contains_bytes(buf, "\033"));
        CHECK(contains_bytes(buf, "aRED"));
        fclose(tmp);
    }
    free(p5); free(p6);
}

/* 建议 6 + B-P2-9：ops 语义 */
static void test_ops(void)
{
    CHECK(ops_recent("24abc", NULL) == 2);
    CHECK(ops_recent("0", g_sandbox) == 2);
    CHECK(ops_recent("-5", g_sandbox) == 2);
    CHECK(ops_recent("99999999999999999999", g_sandbox) == 2);
    CHECK(ops_recent("24", g_sandbox) == 0);
    CHECK(ops_recent(g_sandbox, NULL) == 0); /* 目录作首参 */
    CHECK(ops_recent(g_sandbox, g_sandbox) == 2); /* 双目录矛盾 */
    CHECK(ops_ff("", g_sandbox) == 2);
    CHECK(ops_ff("nomatch_xyz", g_sandbox) == 0); /* 无匹配完成即 0 */
    CHECK(ops_pkgs("-q") == 2); /* 模式选项注入拒绝 */
}

/* B-P1-2：空 NDJSON 不崩、返回空串 */
static void test_ndjson_empty(void)
{
    forensics_collect_enable(1);
    forensics_collect_reset();
    char *nd = forensics_collect_ndjson();
    CHECK(nd != NULL && nd[0] == '\0');
    free(nd);
    char *js = forensics_collect_json();
    CHECK(js != NULL && strcmp(js, "[]") == 0);
    free(js);
    forensics_collect_enable(0);
}

/* B-P1-4：report 三输出同路径拒绝（打开任何文件前） */
static void test_report_same_path(void)
{
    char *same = spath("same.txt");
    char *same2 = str_fmt("%s/./same.txt", g_sandbox);
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.output = same;
    o.json_output = same2;
    o.force = 1;
    FILE *tmp = tmpfile();
    CHECK(forensics_run_report(&o, tmp) == -1);
    struct stat st;
    CHECK(stat(same, &st) != 0); /* 未创建/未覆盖 */
    if (tmp) fclose(tmp);
    free(same); free(same2);
}

/* B-P2-4/7/8/10：forensics/guesser 子解析器 */
static int fr_rc(char **argv, int argc)
{
    FILE *tmp = tmpfile();
    int rc = forensics_cmd(argc, argv, tmp ? tmp : stdout);
    if (tmp) fclose(tmp);
    return rc;
}
static int gr_rc(char **argv, int argc)
{
    FILE *tmp = tmpfile();
    int rc = guesser_cmd(argc, argv, tmp ? tmp : stdout);
    if (tmp) fclose(tmp);
    return rc;
}
static void test_subparsers(void)
{
    { char *a[] = {"users", "--limit", "99999999999999999999"};
      CHECK(fr_rc(a, 3) == 2); }                    /* 溢出 */
    { char *a[] = {"users", "--limit"};
      CHECK(fr_rc(a, 2) == 2); }                    /* 缺值明示 */
    { char *a[] = {"users", "--limit", "--json"};
      CHECK(fr_rc(a, 3) == 2); }                    /* 不吞已知选项 */
    { char *a[] = {"users", "--output", "x"};
      CHECK(fr_rc(a, 3) == 2); }                    /* 不适用选项 */
    { char *a[] = {"users", "extra"};
      CHECK(fr_rc(a, 2) == 2); }                    /* 多余位置参数 */
    { char *a[] = {"autorun", "extra", "--bogus"};
      CHECK(fr_rc(a, 3) == 2); }
    { char *a[] = {"timeline", "--cluster-min", "9999999999"};
      CHECK(fr_rc(a, 3) == 2); }                    /* 强转溢出 */
    { char *a[] = {"timeline", "--cluster-min", "5"};
      CHECK(fr_rc(a, 3) == 2); }                    /* 缺 --cluster */
    { char *a[] = {"users", "--time-budget", "inf"};
      CHECK(fr_rc(a, 3) == 2); }
    { char *a[] = {"users", "--time-budget=1e999"};
      CHECK(fr_rc(a, 2) == 2); }
    { char *a[] = {"search", "--path", ""};
      CHECK(fr_rc(a, 3) == 2); }                    /* 空值 */
    { char *a[] = {"search", "kw", "extra"};
      CHECK(fr_rc(a, 3) == 2); }
    { char *a[] = {"decode", "--file", "x", "pos"};
      CHECK(fr_rc(a, 4) == 2); }
    { char *a[] = {"report", "--json"};
      CHECK(fr_rc(a, 2) == 2); }                    /* report 用 json-output */
    /* guesser */
    { char *a[] = {"--limit", "0"};
      CHECK(gr_rc(a, 2) == 2); }
    { char *a[] = {"--limit", "999"};
      CHECK(gr_rc(a, 2) == 2); }                    /* 不静默钳 20 */
    { char *a[] = {"--limit", "99999999999999999999"};
      CHECK(gr_rc(a, 2) == 2); }
    { char *a[] = {"--limit"};
      CHECK(gr_rc(a, 1) == 2); }
    { char *a[] = {"--time-budget", "inf"};
      CHECK(gr_rc(a, 2) == 2); }
    { char *a[] = {"--pattern", ""};
      CHECK(gr_rc(a, 2) == 2); }
    { char *a[] = {"--bogus"};
      CHECK(gr_rc(a, 1) == 2); }
    { char *a[] = {"extra"};
      CHECK(gr_rc(a, 1) == 2); }
    { char *a[] = {"--help", "--bogus"};
      CHECK(gr_rc(a, 2) == 2); }                    /* help 不吞错误 */
    { char *a[] = {"--limit=3", "--help"};
      CHECK(gr_rc(a, 2) == 0); }                    /* --opt=value */
}

/* B-P1-5/B-P2-4：guesser/forensics --json 单文档（含预算字段） */
static void test_json_modes(void)
{
    /* 进程内热运行空根可在 1ms 内跑完，预算未耗尽是正确结果；
     * 铺足够文件确保 timeline 遍历越过 1ms deadline。 */
    { char *md = spath("many"); mkdir_p(md, 0755); free(md); }
    for (int i = 0; i < 3000; i++) {
        char rel[64];
        snprintf(rel, sizeof(rel), "many/f%04d.txt", i);
        wfile(rel, "x\n");
    }
    FILE *tmp = tmpfile();
    CHECK(tmp != NULL);
    if (!tmp) return;
    char *a[] = {"--json", "--time-budget", "0.001",
                 "--pattern", "unauthorized_user"};
    CHECK(guesser_cmd(5, a, tmp) == 0);
    rewind(tmp);
    char buf[8192] = "";
    size_t r = fread(buf, 1, sizeof(buf) - 1, tmp);
    buf[r] = '\0';
    fclose(tmp);
    CHECK(buf[0] == '{');
    CHECK(contains_bytes(buf, "\"budget_exceeded\":true"));
    /* JSON 后无纯文本尾注：末尾应为 }\n */
    size_t n = strlen(buf);
    CHECK(n >= 2 && buf[n - 2] == '}' && buf[n - 1] == '\n');

    tmp = tmpfile();
    CHECK(tmp != NULL);
    if (!tmp) return;
    char *b[] = {"decode", "--json", "aGVsbG8="};
    CHECK(forensics_cmd(3, b, tmp) == 0);
    rewind(tmp);
    memset(buf, 0, sizeof(buf));
    r = fread(buf, 1, sizeof(buf) - 1, tmp);
    buf[r] = '\0';
    fclose(tmp);
    CHECK(contains_bytes(buf, "\"subcommand\":\"decode\""));
    CHECK(contains_bytes(buf, "\"entries\":["));
}

void run_fix20261212o_b_selftests(void)
{
    char tmpl[] = "/tmp/ccs-o-b-XXXXXX";
    if (!mkdtemp(tmpl)) { g_fail++; printf("FAIL o_b mkdtemp\n"); return; }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    const char *old_root = getenv("CCS_AUDIT_ROOT");
    char *old_copy = old_root ? xstrdup(old_root) : NULL;
    setenv("CCS_AUDIT_ROOT", g_sandbox, 1);

    test_sanitize();
    test_ui();
    test_diff();
    test_ops();
    test_ndjson_empty();
    test_report_same_path();
    test_subparsers();
    test_json_modes();

    if (old_copy) { setenv("CCS_AUDIT_ROOT", old_copy, 1); free(old_copy); }
    else unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    printf("fix20261212o_b: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
}
#else
void run_fix20261212o_b_selftests(void) { g_skip++; }
#endif
