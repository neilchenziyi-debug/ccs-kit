/* selftest_fix20261206d_json.c — 审查第三份 H2（malformed JSON 越界读）回归自检
 *（审查报告 docs/review-v3-deep3-2026-12-06.md §二 H2，分片 D）。
 *
 * 覆盖（全部走真实触发路径 fix_firefox_policies：fake root 沙箱内放
 * policies.json，注册表按 id 取 firefox_policies 项，scan → fix+commit
 * → 复读文件；static 的 json_* 辅助按树内既有模式不直接调用）：
 *   M 组 malformed 输入（旧代码越界读 / 崩溃，新代码安全失败、文件原样）：
 *     - 无 '{'（H2 原触发：纯文本、JSON 数组、孤 '}'）；
 *     - 空串、只有空白；
 *     - 未闭合括号（孤 '{'、缺根 '}'、嵌套缺 '}'）；
 *     - 未闭合字符串；
 *     - "policies" 只在嵌套对象里以标量值出现（审计新发现：旧代码把
 *       json_match_brace 的 -1 cast 成 SIZE_MAX 后 memchr 越界读）。
 *   V 组有效输入对照（修复后仍能正常合并，且不破坏原文）：
 *     - 空 policies 对象、已有其他键；
 *     - 键名出现在字符串值里（标量值 / 对象值）：旧代码误认字符串内
 *       的键——标量值时走 SIZE_MAX memchr 越界读，对象值时把插入点
 *       写进字符串字面量、破坏原文；新代码跳过字符串字面量，原文
 *       保留、顶层 policies 正常创建；
 *     - 已有 PopupBlocking（fix 应无动作、文件原样）。
 *
 * 夹具写两份（firefox 与 firefox-esr 变体路径内容相同）：宿主机是否装
 * firefox-esr 会改变哪一变体 active，断言按“至少一个变体被处理、每个
 * 文件要么原样要么被正确修复”写，不依赖宿主机包状态。
 * 约定与 tests/selftest_m6_bake.c 一致：mkdtemp 沙箱 + 自有计数器；
 * 全部文件操作只发生在沙箱内，不碰仓库根与 /etc。Linux-only 组。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"

static int g_pass = 0, g_fail = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }
static char *vpath(const char *abs) { return str_fmt("%s%s", g_vroot, abs); }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261206d_json: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
}

static void vwfile(const char *abs, const char *content)
{
    char *p = vpath(abs);
    wfile(p, content);
    free(p);
}

/* 读文件全文（不存在返回 NULL，调用方 free）。 */
static char *vread(const char *abs)
{
    char *p = vpath(abs);
    FILE *f = fopen(p, "rb");
    char *buf = NULL;
    long n = 0;
    free(p);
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

static void set_cfg(const char *text)
{
    char *p = spath("cfg-d-json.conf");
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_fix20261206d_json: cfg_load failed\n"); exit(1); }
    spath_release(p);
}

static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("linux", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}

static int scan_has_status(const struct check_item *it, int status, const char *needle)
{
    struct findings f = {0};
    it->scan(&f);
    int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle)) found = 1;
    findings_free(&f);
    return found;
}

/* 跑一次 fix：返回 it->fix 的 rc；rc==0 时 commit 必须成功才算数。 */
static int run_ff_fix(const struct check_item *it)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *rd = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(rd, it->id, 0);
    if (!t) { txn_round_end(rd); return -1; }
    int rc = it->fix(t);
    if (rc == 0 && txn_commit(t) != 0) rc = -2;
    txn_free(t);
    txn_round_end(rd);
    return rc;
}

static const char *FF_PATH = "/etc/firefox/policies/policies.json";
static const char *FF_ESR_PATH = "/etc/firefox-esr/policies/policies.json";

/* 两变体写同一夹具内容。 */
static void write_both(const char *content)
{
    vwfile(FF_PATH, content);
    vwfile(FF_ESR_PATH, content);
}

static int file_contains(const char *abs, const char *needle)
{
    char *c = vread(abs);
    int found = c && strstr(c, needle) != NULL;
    free(c);
    return found;
}

static int file_unchanged(const char *abs, const char *orig)
{
    char *c = vread(abs);
    int same = c && strcmp(c, orig) == 0;
    free(c);
    return same;
}

/* M 组：malformed 输入——fix 必须安全失败（rc==2，不排队）、两文件原样。 */
static void test_malformed_case(const struct check_item *it, const char *content)
{
    write_both(content);
    CHECK(scan_has_status(it, F_WARN, "缺少 PopupBlocking"));
    CHECK(run_ff_fix(it) == 2);
    CHECK(file_unchanged(FF_PATH, content));
    CHECK(file_unchanged(FF_ESR_PATH, content));
}

static void test_malformed(const struct check_item *it)
{
    /* H2 原触发：内容不含 '{' 且缺 PopupBlocking */
    test_malformed_case(it, "this is not json at all\n");
    test_malformed_case(it, "[1, 2, 3]\n");
    test_malformed_case(it, "}\n");
    /* 空串、只有空白 */
    test_malformed_case(it, "");
    test_malformed_case(it, "   \n\t  ");
    /* 未闭合括号 */
    test_malformed_case(it, "{");
    test_malformed_case(it, "{\"policies\": {");
    test_malformed_case(it, "{\"policies\": \"x\", \"other\": 1");
    test_malformed_case(it, "{\"policies\": {\"a\": {\"b\": 1}}");
    /* 未闭合字符串 */
    test_malformed_case(it, "{\"policies\": {\"a\": \"unterminated}");
    /* 审计新发现：policies 只在嵌套对象里以标量值出现。旧代码重找后
     * json_match_brace(s, vs)==-1 被 cast 成 SIZE_MAX，memchr 越界读。 */
    test_malformed_case(it, "{\"a\": {\"policies\": true}, \"b\": 1}");
}

/* V 组：有效输入——fix 必须成功合并；每个文件要么原样（变体 inactive），
 * 要么被正确修复；至少一个变体被修复；复扫 PASS。 */
static void test_valid(const struct check_item *it)
{
    /* 空 policies 对象 */
    write_both("{\"policies\": {}}");
    CHECK(scan_has_status(it, F_WARN, "缺少 PopupBlocking"));
    CHECK(run_ff_fix(it) == 0);
    CHECK(file_contains(FF_PATH, "\"PopupBlocking\":{\"Default\":true}") ||
          file_contains(FF_ESR_PATH, "\"PopupBlocking\":{\"Default\":true}"));
    CHECK(file_contains(FF_PATH, ",\"DisableTelemetry\":true") ||
          file_contains(FF_ESR_PATH, ",\"DisableTelemetry\":true"));
    CHECK(file_unchanged(FF_PATH, "{\"policies\": {}}") ||
          file_contains(FF_PATH, "\"PopupBlocking\":{\"Default\":true}"));
    CHECK(file_unchanged(FF_ESR_PATH, "{\"policies\": {}}") ||
          file_contains(FF_ESR_PATH, "\"PopupBlocking\":{\"Default\":true}"));
    CHECK(scan_has_status(it, F_PASS, "已部署含 PopupBlocking 的策略"));

    /* 已有其他键：原文保留、键追加 */
    write_both("{\"policies\": {\"Homepage\": \"https://example.com\"}}");
    CHECK(scan_has_status(it, F_WARN, "缺少 PopupBlocking"));
    CHECK(run_ff_fix(it) == 0);
    CHECK(file_contains(FF_PATH, "\"Homepage\": \"https://example.com\",\"PopupBlocking\":{\"Default\":true}") ||
          file_contains(FF_ESR_PATH, "\"Homepage\": \"https://example.com\",\"PopupBlocking\":{\"Default\":true}"));
    CHECK(file_contains(FF_PATH, ",\"DisableTelemetry\":true") ||
          file_contains(FF_ESR_PATH, ",\"DisableTelemetry\":true"));
    CHECK(file_unchanged(FF_PATH, "{\"policies\": {\"Homepage\": \"https://example.com\"}}") ||
          file_contains(FF_PATH, "\"Homepage\": \"https://example.com\",\"PopupBlocking\""));
    CHECK(file_unchanged(FF_ESR_PATH, "{\"policies\": {\"Homepage\": \"https://example.com\"}}") ||
          file_contains(FF_ESR_PATH, "\"Homepage\": \"https://example.com\",\"PopupBlocking\""));
    CHECK(scan_has_status(it, F_PASS, "已部署含 PopupBlocking 的策略"));

    /* 键名出现在字符串值里（标量值）：字符串原文必须保留，顶层
     * policies 正常创建。旧代码在此走 SIZE_MAX memchr 越界读。 */
    write_both("{\"note\": \"\\\"policies\\\": true\", \"other\": 1}");
    CHECK(scan_has_status(it, F_WARN, "缺少 PopupBlocking"));
    CHECK(run_ff_fix(it) == 0);
    CHECK(file_contains(FF_PATH, "\"note\": \"\\\"policies\\\": true\"") ||
          file_contains(FF_ESR_PATH, "\"note\": \"\\\"policies\\\": true\""));
    CHECK(file_contains(FF_PATH, "\"policies\":{\"PopupBlocking\":{\"Default\":true},\"DisableTelemetry\":true}") ||
          file_contains(FF_ESR_PATH, "\"policies\":{\"PopupBlocking\":{\"Default\":true},\"DisableTelemetry\":true}"));
    CHECK(file_unchanged(FF_PATH, "{\"note\": \"\\\"policies\\\": true\", \"other\": 1}") ||
          (file_contains(FF_PATH, "\"note\": \"\\\"policies\\\": true\"") &&
           file_contains(FF_PATH, "\"policies\":{\"PopupBlocking\"")));
    CHECK(file_unchanged(FF_ESR_PATH, "{\"note\": \"\\\"policies\\\": true\", \"other\": 1}") ||
          (file_contains(FF_ESR_PATH, "\"note\": \"\\\"policies\\\": true\"") &&
           file_contains(FF_ESR_PATH, "\"policies\":{\"PopupBlocking\"")));
    CHECK(scan_has_status(it, F_PASS, "已部署含 PopupBlocking 的策略"));

    /* 键名出现在字符串值里（对象值）：旧代码把插入点写进字符串字面
     * 量、破坏原文；新代码原文保留、顶层 policies 正常创建。 */
    write_both("{\"note\": \"\\\"policies\\\": {\\\"x\\\": 1}\", \"other\": 2}");
    CHECK(scan_has_status(it, F_WARN, "缺少 PopupBlocking"));
    CHECK(run_ff_fix(it) == 0);
    CHECK(file_contains(FF_PATH, "\"note\": \"\\\"policies\\\": {\\\"x\\\": 1}\"") ||
          file_contains(FF_ESR_PATH, "\"note\": \"\\\"policies\\\": {\\\"x\\\": 1}\""));
    CHECK(file_contains(FF_PATH, "\"policies\":{\"PopupBlocking\":{\"Default\":true},\"DisableTelemetry\":true}") ||
          file_contains(FF_ESR_PATH, "\"policies\":{\"PopupBlocking\":{\"Default\":true},\"DisableTelemetry\":true}"));
    CHECK(file_unchanged(FF_PATH, "{\"note\": \"\\\"policies\\\": {\\\"x\\\": 1}\", \"other\": 2}") ||
          (file_contains(FF_PATH, "\"note\": \"\\\"policies\\\": {\\\"x\\\": 1}\"") &&
           file_contains(FF_PATH, "\"policies\":{\"PopupBlocking\"")));
    CHECK(file_unchanged(FF_ESR_PATH, "{\"note\": \"\\\"policies\\\": {\\\"x\\\": 1}\", \"other\": 2}") ||
          (file_contains(FF_ESR_PATH, "\"note\": \"\\\"policies\\\": {\\\"x\\\": 1}\"") &&
           file_contains(FF_ESR_PATH, "\"policies\":{\"PopupBlocking\"")));
    CHECK(scan_has_status(it, F_PASS, "已部署含 PopupBlocking 的策略"));

    /* 已有 PopupBlocking：fix 无动作、文件原样 */
    write_both("{\"policies\": {\"PopupBlocking\": {\"Default\": false}}}");
    CHECK(scan_has_status(it, F_PASS, "已部署含 PopupBlocking 的策略"));
    CHECK(run_ff_fix(it) == 2);
    CHECK(file_unchanged(FF_PATH, "{\"policies\": {\"PopupBlocking\": {\"Default\": false}}}"));
    CHECK(file_unchanged(FF_ESR_PATH, "{\"policies\": {\"PopupBlocking\": {\"Default\": false}}}"));
}

static void setup_vroot(void)
{
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    /* 中性基线配置：firefox_policy_json 不设置，走 DEF 缺省；其余键
     * 不依赖进程残留。 */
    set_cfg("[core]\n"
            "destructive = false\n"
            "quarantine_enabled = true\n"
            "[linux.apps]\n"
            "apps_compare_homes = true\n");
}

int fix20261206d_json_selftest_failures(void) { return g_fail; }
int fix20261206d_json_selftest_skips(void) { return 0; }

void run_fix20261206d_json_selftests(void)
{
    char tmpl[] = "/tmp/ccs-selftest-d-json-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261206d_json: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = stderr;

    setup_vroot();
    const struct check_item *it = find_item("firefox_policies");
    CHECK(it != NULL);
    if (it) {
        test_malformed(it);
        test_valid(it);
    }

    printf("selftest_fix20261206d_json: %d/%d PASS\n", g_pass, g_pass + g_fail);
    unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    if (g_devnull != stderr) fclose(g_devnull);
}
