/* selftest_fix20261210k_a6a9.c — deep8 A6/A7/A8/A9（分片 E）回归自检
 *（审查报告 docs/review-v3-deep8-2026-12-10.md §一）。
 *
 * 覆盖（Linux-only 组；沙箱 /tmp mkdtemp + CCS_AUDIT_ROOT 假根，
 * 约定与 tests/selftest_fix20261209j_f8.c 一致，自有计数器）：
 *  - A6：显式选择其他平台检查不再空跑成功。单元层断言
 *    ccs_cli_id_platform() 的归属判定（Windows/BSD/Linux/未知）
 *    与“全局已知但本机表无此 id”（registry_find 为 NULL）；
 *    端到端行为（scan --only win_defender_status --json 不再输出
 *    空数组、退出不再为 0）由 repro 脚本对建成二进制实测，
 *    见本分片 SUMMARY.md。
 *  - A7：Windows hosts 判定只看注释剥离后的 IP/主机名字段，按域名
 *    边界判定。分别验证：匹配的真实映射、仅注释命中、同一行多个
 *    别名、子域名、形似域名、注释里的豁免不豁免真实映射、IPv6、
 *    裸主机名（无 IP 字段）。判定函数级验证（Linux 侧），未在
 *    Windows 改写 hosts。
 *  - A8：取证搜索显式起点不可访问应失败（非零返回 + 明确报错，
 *    不是“共 0 处匹配”）；子树不可读 / 命中深度或文件数上限时标
 *    为部分结果，分别报告原因与计数。保留 F8 行为：超大/二进制/
 *    打不开的单文件只跳过本文件、继续遍历（f8 组另行覆盖）。
 *  - A9：diff-scan 拒绝损坏 JSON：对象内尾逗号、数组尾逗号、
 *    非法转义、非法 \u、字符串内原始控制字符一律走退出码 2；
 *    合法转义（含 \uXXXX 与代理对）仍接受。与 python json
 *    交叉验证的样本清单见本分片 SUMMARY.md。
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
#include "../src/core/registry.h"
#include "../src/diff.h"
#include "../src/vendor/windows/checks.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int fix20261210k_a6a9_selftest_failures(void) { return g_fail; }
int fix20261210k_a6a9_selftest_skips(void) { return g_skip; }

extern int ccs_cli_id_known(const char *id);
extern const char *ccs_cli_id_platform(const char *id);

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261210k_a6a9: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

typedef int (*fr_fn)(const struct forensics_opts *, FILE *);

static char *capture(fr_fn fn, struct forensics_opts *o, int *rc_out)
{
    FILE *tmp = tmpfile();
    if (!tmp) { fprintf(stderr, "selftest_fix20261210k_a6a9: tmpfile failed\n"); exit(1); }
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

/* ---- A6：全局已知 vs 本机可执行 ---- */

static void test_a6_id_platform(void)
{
    /* Windows 检查：全局已知，本机（Linux）表里没有。 */
    CHECK(ccs_cli_id_known("win_defender_status") == 1);
    const char *p = ccs_cli_id_platform("win_defender_status");
    CHECK(p && strcmp(p, "windows") == 0);
    CHECK(registry_find("win_defender_status") == NULL);
    /* BSD 检查：同理。 */
    CHECK(ccs_cli_id_known("bsd_sysctl") == 1);
    p = ccs_cli_id_platform("bsd_sysctl");
    CHECK(p && strcmp(p, "bsd") == 0);
    CHECK(registry_find("bsd_sysctl") == NULL);
    /* Linux 检查：归属 linux，且本机可执行。 */
    CHECK(ccs_cli_id_known("users") == 1);
    p = ccs_cli_id_platform("users");
    CHECK(p && strcmp(p, "linux") == 0);
    CHECK(registry_find("users") != NULL);
    /* 未知 id / 空输入：无归属平台。 */
    CHECK(ccs_cli_id_platform("no-such-check-id") == NULL);
    CHECK(ccs_cli_id_platform("") == NULL);
    CHECK(ccs_cli_id_platform(NULL) == NULL);
}

/* ---- A7：hosts 判定只看剥离注释后的主机名字段 ---- */

static void test_a7_hosts_comment(void)
{
    char *allow_ms[] = { "microsoft.com" };
    char *allow_example[] = { "example.com" };
    char *allow_empty[] = { "" };

    /* 匹配的真实映射仍判劫持。 */
    CHECK(win_hosts_is_hijack("127.0.0.1 microsoft.com", NULL, 0) == 1);
    CHECK(win_hosts_is_hijack("127.0.0.1\tmicrosoft.com", NULL, 0) == 1);
    CHECK(win_hosts_is_hijack("127.0.0.1 MICROSOFT.COM", NULL, 0) == 1);
    /* 仅注释提到微软域名：打印机映射 + 文档说明，不判劫持。 */
    CHECK(win_hosts_is_hijack("10.0.0.5 printer.local # see microsoft.com docs", NULL, 0) == 0);
    CHECK(win_hosts_is_hijack("10.0.0.5 printer.local # microsoft.com", NULL, 0) == 0);
    CHECK(win_hosts_is_hijack("# 127.0.0.1 microsoft.com", NULL, 0) == 0);
    /* 同一行多个别名：任一主机名命中即劫持；全不命中即不劫持。 */
    CHECK(win_hosts_is_hijack("127.0.0.1 printer.local microsoft.com", NULL, 0) == 1);
    CHECK(win_hosts_is_hijack("127.0.0.1 printer.local intranet.local # microsoft.com", NULL, 0) == 0);
    CHECK(win_hosts_is_hijack("127.0.0.1 login.microsoft.com", NULL, 0) == 1); /* 子域名命中 */
    /* 域名边界：形似但不是该域名，不判劫持。 */
    CHECK(win_hosts_is_hijack("127.0.0.1 fakemicrosoft.com", NULL, 0) == 0);
    CHECK(win_hosts_is_hijack("127.0.0.1 microsoft.com.evil.com", NULL, 0) == 0);
    /* 豁免只看主机名字段：注释里的豁免条目不能豁免真实映射。 */
    CHECK(win_hosts_is_hijack("127.0.0.1 microsoft.com # allowed: example.com", allow_example, 1) == 1);
    /* 真实映射落在豁免清单内（含子域名）时不判劫持。 */
    CHECK(win_hosts_is_hijack("127.0.0.1 microsoft.com", allow_ms, 1) == 0);
    CHECK(win_hosts_is_hijack("127.0.0.1 login.microsoft.com", allow_ms, 1) == 0);
    CHECK(win_hosts_is_hijack("127.0.0.1 MICROSOFT.COM", allow_ms, 1) == 0);
    CHECK(win_hosts_is_hijack("127.0.0.1 microsoft.com", allow_empty, 1) == 1);
    /* IPv6 映射、无 IP 字段的裸主机名、空行/纯注释。 */
    CHECK(win_hosts_is_hijack("::1 microsoft.com", NULL, 0) == 1);
    CHECK(win_hosts_is_hijack("microsoft.com", NULL, 0) == 0);
    CHECK(win_hosts_is_hijack("127.0.0.1", NULL, 0) == 0);
    CHECK(win_hosts_is_hijack("", NULL, 0) == 0);
    CHECK(win_hosts_is_hijack(NULL, NULL, 0) == 0);
}

/* ---- A8：显式起点不可访问 / 部分结果 ---- */

/* 以 nobody(65534) 子进程跑 search：root 下权限位拦不住 fopen/opendir，
 * 降权后才能构造“目录不可读”夹具（约定与 f8 U 组一致）。 */
static char *run_search_as_nobody(const char *path, const char *keyword)
{
    int pipefd[2];
    if (pipe(pipefd) != 0) return NULL;
    pid_t pid = fork();
    if (pid < 0) { close(pipefd[0]); close(pipefd[1]); return NULL; }
    if (pid == 0) {
        close(pipefd[0]);
        FILE *f = fdopen(pipefd[1], "w");
        if (!f) _exit(2);
        if (setgid(65534) != 0 || setuid(65534) != 0) _exit(1);
        struct forensics_opts o;
        memset(&o, 0, sizeof(o));
        o.path = (char *)path;
        o.keyword = (char *)keyword;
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
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { free(sb.buf); return NULL; }
    return sb.buf ? sb.buf : xstrdup("");
}

static void test_a8_missing_explicit_root(void)
{
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/does-not-exist";
    o.keyword = "needle";
    int rc = 0;
    char *out = capture(forensics_run_search, &o, &rc);
    CHECK(rc == -1);
    CHECK(contains(out, "不可访问"));
    CHECK(contains(out, "/does-not-exist"));
    CHECK(!contains(out, "共 0 处匹配"));
    free(out);

    memset(&o, 0, sizeof(o));
    o.path = "/no/such/dir";
    o.keyword = "needle";
    out = capture(forensics_run_search, &o, &rc);
    CHECK(rc == -1);
    CHECK(contains(out, "不可访问"));
    CHECK(!contains(out, "共 0 处匹配"));
    free(out);
}

static void test_a8_explicit_single_file(void)
{
    /* 显式起点是单个文件时仍正常搜索（预检不得把单文件根当错误）。 */
    char *f = spath("single.txt");
    wfile(f, "needle in a file\nplain\n");
    spath_release(f);
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/single.txt";
    o.keyword = "needle";
    int rc = 0;
    char *out = capture(forensics_run_search, &o, &rc);
    CHECK(rc == 1);
    CHECK(contains(out, "共 1 处匹配"));
    CHECK(!contains(out, "部分结果"));
    free(out);
}

static void test_a8_unreadable_subdir_partial(void)
{
    /* /partial/ok.txt 可读含 needle；/partial/locked/ 不可遍历，
     * 内有含 needle 的 secret.txt。nobody 跑：应得 1 处匹配，且
     * 汇总标“部分结果”并报告不可读目录计数；锁文件内容不出现。 */
    char *ok = spath("partial/ok.txt");
    wfile(ok, "needle here\n");
    spath_release(ok);
    char *secret = spath("partial/locked/secret.txt");
    wfile(secret, "needle secret line\n");
    spath_release(secret);
    char *d = str_fmt("%s/partial/locked", g_sandbox);
    if (chmod(d, 0000) != 0) {
        SKIP("chmod 000 失败，无法构造不可读目录夹具");
        free(d);
        return;
    }
    free(d);
    char *pd = str_fmt("%s/partial", g_sandbox);
    chmod(pd, 0755);
    free(pd);
    chmod(g_sandbox, 0755);
    char *out = NULL;
    if (geteuid() != 0) {
        struct forensics_opts o;
        memset(&o, 0, sizeof(o));
        o.path = "/partial";
        o.keyword = "needle";
        int rc = 0;
        out = capture(forensics_run_search, &o, &rc);
        CHECK(rc == 1);
    } else {
        out = run_search_as_nobody("/partial", "needle");
        if (!out) {
            SKIP("降权子进程未能跑完 search，未断言");
            return;
        }
        CHECK(contains(out, "共 1 处匹配"));
    }
    CHECK(contains(out, "部分结果"));
    CHECK(contains(out, "不可读目录 1 个"));
    CHECK(!contains(out, "secret.txt:"));
    CHECK(!contains(out, "needle secret"));
    free(out);
}

static void test_a8_depth_limit_partial(void)
{
    /* 13 层嵌套目录（FR_MAX_DEPTH=12）：d1 内放 1 个可达的 needle
     * 文件，最深层 d13 内放 1 个不可达的；应得 1 处匹配，且汇总
     * 标“部分结果”并报告因深度上限跳过的子目录数。 */
    char *shallow = spath("deep/d1/shallow.txt");
    wfile(shallow, "needle shallow\n");
    spath_release(shallow);
    char *deepf = spath("deep/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/d13/deep.txt");
    wfile(deepf, "needle deep\n");
    spath_release(deepf);
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/deep";
    o.keyword = "needle";
    int rc = 0;
    char *out = capture(forensics_run_search, &o, &rc);
    CHECK(rc == 1);
    CHECK(contains(out, "共 1 处匹配"));
    CHECK(contains(out, "部分结果"));
    CHECK(contains(out, "深度上限跳过 1 个子目录"));
    CHECK(!contains(out, "deep.txt:"));
    free(out);
}

static void test_a8_file_count_limit_partial(void)
{
    /* 20010 个不含关键字的小文件（FR_MAX_FILES=20000）：walk 应在
     * 20000 个文件处停下，汇总标“部分结果”并报告文件数上限。 */
    char *dir = str_fmt("%s/many", g_sandbox);
    mkdir_p(dir, 0755);
    free(dir);
    for (int i = 0; i < 20010; i++) {
        char *rel = str_fmt("many/f%05d.txt", i);
        char *p = spath(rel);
        FILE *f = fopen(p, "wb");
        if (!f) { fprintf(stderr, "selftest_fix20261210k_a6a9: cannot write %s\n", p); exit(1); }
        fputs("plain line\n", f);
        fclose(f);
        spath_release(p);
        free(rel);
    }
    struct forensics_opts o;
    memset(&o, 0, sizeof(o));
    o.path = "/many";
    o.keyword = "needle";
    int rc = 0;
    char *out = capture(forensics_run_search, &o, &rc);
    CHECK(rc == 0);
    CHECK(contains(out, "已扫文件 20000"));
    CHECK(contains(out, "部分结果"));
    CHECK(contains(out, "文件数上限"));
    free(out);
}

/* ---- A9：diff-scan 拒绝损坏 JSON ---- */

static void test_a9_diff_strict_json(void)
{
    char *a = spath("a9-a.json"), *b = spath("a9-b.json");
    wfile(a, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"x\"}, "
             "{\"id\": \"users\", \"sev\": \"PASS\", \"msg\": \"ok\"}]\n");
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"x\"}, "
             "{\"id\": \"users\", \"sev\": \"PASS\", \"msg\": \"ok\"}]\n");
    FILE *nul = fopen("/dev/null", "w");
    CHECK(diff_scan_files(a, b, nul) == 0); /* 合法且一致 */
    /* 对象内尾逗号（审查实证形态）：非法，必须走 2。 */
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"x\",}, "
             "{\"id\": \"users\", \"sev\": \"PASS\", \"msg\": \"ok\"}]\n");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 数组尾逗号：非法，必须走 2。 */
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"x\"}, "
             "{\"id\": \"users\", \"sev\": \"PASS\", \"msg\": \"ok\"},]\n");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 非法转义 \x：非法，必须走 2。 */
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"bad \\x escape\"}]\n");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 非法 \u（非十六进制）：非法，必须走 2。 */
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"a\\uzzzz\"}]\n");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 字符串内原始控制字符（0x01、制表符）：非法，必须走 2。 */
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"a\x01" "b\"}]\n");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"a\tb\"}]\n");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 未闭合字符串 / 数组后多余内容：非法，必须走 2。 */
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"x}]\n");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"x\"}] garbage\n");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 合法转义仍接受：\" \\ \/ \n \t \b \f \uXXXX 与代理对。 */
    wfile(b, "[{\"id\": \"sysctl\", \"sev\": \"FAIL\", \"msg\": \"a\\\"b\\\\c\\/d\\ne\\tf\\bg\\fh\\u4e2d\\ud83d\\ude00\"}, "
             "{\"id\": \"users\", \"sev\": \"PASS\", \"msg\": \"ok\"}]\n");
    /* deep11 建议 5：同 id 同状态但 msg 明细变化计差异（rc=1），
     * 合法转义本身仍被解析接受（不是损坏 JSON 的 rc=2）。 */
    CHECK(diff_scan_files(a, b, nul) == 1);
    if (nul) fclose(nul);
    spath_release(a); spath_release(b);
}

void run_fix20261210k_a6a9_selftests(void)
{
    char tmpl[] = "/tmp/fix20261210k-a6a9-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261210k_a6a9: mkdtemp failed\n");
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

    test_a6_id_platform();
    test_a7_hosts_comment();
    test_a8_missing_explicit_root();
    test_a8_explicit_single_file();
    test_a8_unreadable_subdir_partial();
    test_a8_depth_limit_partial();
    test_a8_file_count_limit_partial();
    test_a9_diff_strict_json();

    if (had_old_root) setenv("CCS_AUDIT_ROOT", old_root, 1);
    else unsetenv("CCS_AUDIT_ROOT");
    rm_rf(g_sandbox);
    printf("selftest_fix20261210k_a6a9: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
}
