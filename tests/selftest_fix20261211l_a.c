/* selftest_fix20261211l_a.c — deep9 分片 A（CLI/核心语义）回归自检
 *（审查 docs/review-v3-deep9-2026-12-10.md + 用户第二份审查
 * user-review2-2026-12-11.md 的 U3/U5）。
 *
 * 覆盖（Linux-only 组，runtime；沙箱 mkdtemp + 子进程探针 + 组件直测）：
 *  - P1-1：fix/auto --only 跨平台 id 不再静默空跑退出 0（全部不适用
 *    退出 2 并逐条列 id/归属平台；混合 scope 整轮退出 2）。
 *  - P1-2/P2-1/P2-2：“解析了但不用”处置表——--platform 仅
 *    list-checks、--show-config 在 fix/auto 生效、--all-safe 在
 *    auto 生效、pack/undo 专属选项给错子命令报错等，逐项子进程断言。
 *  - P2-3/P2-39/U5/疑似 4：diff-scan 拒绝未知/小写 sev、重复键
 *    （id/sev/msg/未知键）、空 id、\u0000、原始 NUL、非法 UTF-8
 *    （0xff/过长）、孤立代理项；[] 空报告合法（0 项语义）；
 *    合法代理对/中文 UTF-8/DISABLED/未知单键仍接受。
 *  - P2-4：selftest 不支持平台零断言返回专用非零码 2 +
 *    NOT-APPLICABLE 总行（注入 OS_OTHER 后直调 runner，捕获 stdout）。
 *  - P2-5：registry 合并表动态扩容无截断（容量 >= 项数、Linux 表
 *    逐项可 registry_find）。
 *  - P2-7：ops_ff/ops_recent 不存在目录报错非零（组件 + 子进程），
 *    存在目录对照组仍成功。
 *  - P2-32：TMPDIR=/tmp 不再自相矛盾警告；不可信 TMPDIR 对照仍警告。
 *  - P2-47：fix --dry-run 计划段带 [id] 标题、明示不写日志且不建
 *    空日志文件、目标文件不变（custom 检查夹具）。
 *  - U3：Windows hosts 豁免按具体主机名判定（用户实测用例
 *    printer+microsoft.com），fix 改写只移除劫持名保留合法映射。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>
#include <dirent.h>

#include "selftest.h"
#include "../src/util.h"
#include "../src/diff.h"
#include "../src/ops.h"
#include "../src/core/registry.h"
#include "../src/engine/engine.h"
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

int fix20261211l_a_selftest_failures(void) { return g_fail; }
int fix20261211l_a_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel)
{
    char *p = str_fmt("%s/%s", g_sandbox, rel);
    spath_register(p);
    return p;
}

static void wfile_n(const char *path, const char *content, size_t n)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_fix20261211l_a: cannot write %s\n", path); exit(1); }
    if (n) fwrite(content, 1, n, f);
    fclose(f);
}

static void wfile(const char *path, const char *content)
{
    wfile_n(path, content, strlen(content));
}

static char *rfile(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    char *buf = xmalloc((size_t)n + 1);
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf); fclose(f); return NULL;
    }
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static int file_contains(const char *path, const char *needle)
{
    char *c = rfile(path);
    int found = c && strstr(c, needle) != NULL;
    free(c);
    return found;
}

#ifdef __COSMOPOLITAN__
extern const char *GetProgramExecutableName(void);
#endif

static int self_exe(char *buf, size_t cap)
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

/* 在沙箱 cwd 跑子命令，stdout/stderr 落文件，返回退出码。 */
static int run_cli(const char *self, const char *args,
                   const char *out, const char *err)
{
    char *cmd = str_fmt("cd '%s' && '%s' %s >'%s' 2>'%s'",
                        g_sandbox, self, args, out, err);
    int rc = system(cmd);
    free(cmd);
    if (rc == -1 || !WIFEXITED(rc)) return -1;
    return WEXITSTATUS(rc);
}

static int cli_case(const char *self, const char *args, int want_rc,
                    const char *out_needle, const char *err_needle)
{
    char *out = spath("cli-out.txt");
    char *err = spath("cli-err.txt");
    int rc = run_cli(self, args, out, err);
    int ok = rc == want_rc;
    if (out_needle) ok = ok && file_contains(out, out_needle);
    if (err_needle) ok = ok && file_contains(err, err_needle);
    if (!ok)
        printf("  cli_case 失败：%s rc=%d（期望 %d）\n", args, rc, want_rc);
    spath_release(out);
    spath_release(err);
    return ok;
}

/* ---- P1-1 / P1-2 / P2-1 / P2-2 / P2-7 / P2-32：子进程 CLI ---- */

static void test_cli_semantics(void)
{
    char self[PATH_MAX];
    if (self_exe(self, sizeof(self)) != 0) { SKIP("取自身二进制路径失败"); return; }

    /* P1-1：全部不适用不空跑 */
    CHECK(cli_case(self, "fix --only win_defender_status --dry-run --yes",
                   2, NULL, "本平台不适用"));
    CHECK(cli_case(self, "auto --only win_defender_status --dry-run --yes",
                   2, NULL, "win_defender_status"));
    /* P1-1：混合 scope 整轮退出 2，本机项照常处理 */
    CHECK(cli_case(self, "fix --only users,win_defender_status --dry-run --yes",
                   2, "users", "本平台不适用"));
    CHECK(cli_case(self, "auto --only users,win_defender_status --dry-run --yes",
                   2, "auto：初扫完成", "本平台不适用"));
    /* 对照：纯本机 scope；users WARN 被跳过 dry-run 退出 3
     * （deep21 P2-1 与 scan 同口径，旧口径 0） */
    CHECK(cli_case(self, "fix --only users --dry-run --yes", 3, NULL, NULL));

    /* P1-2：--platform 仅 list-checks */
    CHECK(cli_case(self, "scan --platform windows --only users --json",
                   2, NULL, "--platform"));
    CHECK(cli_case(self, "fix --platform windows --only users --dry-run --yes",
                   2, NULL, "--platform"));
    CHECK(cli_case(self, "auto --platform windows --dry-run --yes",
                   2, NULL, "--platform"));
    CHECK(cli_case(self, "list-checks --platform linux", 0, "users", NULL));

    /* P2-1：--show-config 在 fix/auto 生效（打印生效配置） */
    CHECK(cli_case(self, "fix --show-config --only users --dry-run --yes",
                   3, "selected_profile", NULL));
    /* deep22 P2-1：auto dry-run WARN 剩余与 fix/scan 同口径 rc=3
     * （旧期望 0 即审查报告指出的不一致） */
    CHECK(cli_case(self, "auto --show-config --only users --dry-run --yes",
                   3, "selected_profile", NULL));

    /* P2-2：给错子命令的专属选项报错，不静默忽略 */
    CHECK(cli_case(self, "scan --validate-only --only users --json",
                   2, NULL, "--validate-only"));
    CHECK(cli_case(self, "scan --bake-marker --only users --json",
                   2, NULL, "--bake-marker"));
    CHECK(cli_case(self, "scan --allow-incomplete-artifact --only users --json",
                   2, NULL, "--allow-incomplete-artifact"));
    CHECK(cli_case(self, "scan --undo-allow-unregistered --only users --json",
                   2, NULL, "--undo-allow-unregistered"));
    CHECK(cli_case(self, "scan --all-safe --only users --json",
                   2, NULL, "--all-safe"));
    CHECK(cli_case(self, "scan --dry-run --only users --json",
                   2, NULL, "--dry-run"));
    CHECK(cli_case(self, "fix --json --only users --dry-run --yes",
                   2, NULL, "--json"));
    CHECK(cli_case(self, "list-checks --only users", 2, NULL, "--only"));
    CHECK(cli_case(self, "pack --platform linux no-such.conf",
                   2, NULL, "--platform"));
    CHECK(cli_case(self, "diff-scan --json a.json b.json", 2, NULL, "--json"));
    CHECK(cli_case(self, "ff --yes pattern", 2, NULL, "--yes"));
    CHECK(cli_case(self, "selftest --json", 2, NULL, "--json"));
    CHECK(cli_case(self, "undo --platform linux /tmp", 2, NULL, "--platform"));
    /* 缺值选项明确报错 */
    CHECK(cli_case(self, "scan --only", 2, NULL, "需要一个参数值"));
    /* 位置参数多余报错 */
    CHECK(cli_case(self, "ff a b c", 2, NULL, "ff：用法"));
    CHECK(cli_case(self, "user a b", 2, NULL, "user：用法"));

    /* P2-7：不存在目录非零 + 报错；存在目录对照成功 */
    CHECK(cli_case(self, "ff foo /nonexistent-ccs-dir-xyz",
                   1, NULL, "目录不可访问"));
    CHECK(cli_case(self, "recent 24 /nonexistent-ccs-dir-xyz",
                   1, NULL, "目录不可访问"));
    CHECK(cli_case(self, "ff cli-out .", 0, "共", NULL));
    CHECK(cli_case(self, "recent 24 .", 0, "共", NULL));

    /* P2-32：TMPDIR=/tmp 无自相矛盾警告；不可信 TMPDIR 对照仍警告 */
    {
        char *out = spath("tmpdir-out.txt");
        char *err = spath("tmpdir-err.txt");
        char *cmd = str_fmt("TMPDIR=/tmp '%s' --version >'%s' 2>'%s'",
                            self, out, err);
        int rc = system(cmd);
        free(cmd);
        CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 0);
        CHECK(!file_contains(err, "警告"));
        cmd = str_fmt("TMPDIR=/nonexistent-ccs-tmpdir '%s' --version >'%s' 2>'%s'",
                      self, out, err);
        rc = system(cmd);
        free(cmd);
        CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 0);
        CHECK(file_contains(err, "警告"));
        spath_release(out);
        spath_release(err);
    }
}

/* ---- P2-47 + P2-2(auto --all-safe)：custom 夹具 dry-run ---- */

static void test_dry_run_plan(void)
{
    char self[PATH_MAX];
    if (self_exe(self, sizeof(self)) != 0) { SKIP("取自身二进制路径失败"); return; }
    char *target = spath("banner-target.txt");
    wfile(target, "nothing here\n");
    char *custom = spath("custom.txt");
    char *line = str_fmt("zz_banner|file_contains|path=%s;text=hello|append_line\n",
                         target);
    wfile(custom, line);
    free(line);
    chmod(custom, 0600);

    char *out = spath("dry-out.txt");
    char *err = spath("dry-err.txt");
    char *args = str_fmt("fix --custom-checks '%s' --only zz_banner --dry-run --yes",
                         custom);
    int rc = run_cli(self, args, out, err);
    free(args);
    CHECK(rc == 0);
    CHECK(file_contains(out, "[zz_banner] dry-run 计划"));
    CHECK(file_contains(out, "[dry-run] FS_APPEND"));
    CHECK(file_contains(out, "dry-run 不写日志"));
    /* 目标不变（dry-run 无副作用） */
    CHECK(file_contains(target, "nothing here"));
    CHECK(!file_contains(target, "hello"));
    /* 不建空 fix 日志文件 */
    {
        char *od = spath("ccs-audit-out");
        DIR *d = opendir(od);
        int log_files = 0;
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL)
                if (strncmp(de->d_name, "fix-", 4) == 0 &&
                    strstr(de->d_name, ".log")) log_files++;
            closedir(d);
        }
        CHECK(log_files == 0);
        spath_release(od);
    }

    /* auto --all-safe：med 风险 custom 项被跳过并注明（不再全量修）；
     * B-P1-3（deep11）：FAIL 被跳过计未完成，退出 2（旧期望 0）。 */
    args = str_fmt("auto --custom-checks '%s' --only zz_banner --dry-run --yes --all-safe",
                   custom);
    rc = run_cli(self, args, out, err);
    free(args);
    CHECK(rc == 2);
    CHECK(file_contains(out, "--all-safe 仅低风险项"));
    /* auto 无 --all-safe 对照：计划段带 [id] 标题 */
    args = str_fmt("auto --custom-checks '%s' --only zz_banner --dry-run --yes",
                   custom);
    rc = run_cli(self, args, out, err);
    free(args);
    CHECK(rc == 0);
    CHECK(file_contains(out, "[zz_banner] dry-run 计划"));

    spath_release(target);
    spath_release(custom);
    spath_release(out);
    spath_release(err);
}

/* ---- P2-3 / P2-39 / U5 / 疑似 4：diff-scan 契约 ---- */

static void test_diff_contract(void)
{
    char *a = spath("diff-a.json");
    char *b = spath("diff-b.json");
    FILE *nul = fopen("/dev/null", "w");
    wfile(a, "[{\"id\":\"x\",\"sev\":\"PASS\",\"msg\":\"m\"}]");

    /* 未知 sev / 小写 sev（疑似 4：大小写敏感）拒绝 */
    wfile(b, "[{\"id\":\"x\",\"sev\":\"BOGUS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\":\"x\",\"sev\":\"fail\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 重复键：id / sev / msg / 未知键一律拒绝 */
    wfile(b, "[{\"id\":\"x\",\"sev\":\"FAIL\",\"sev\":\"PASS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\":\"x\",\"id\":\"y\",\"sev\":\"FAIL\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\":\"x\",\"sev\":\"FAIL\",\"msg\":\"a\",\"msg\":\"b\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\":\"x\",\"sev\":\"FAIL\",\"msg\":\"m\",\"zz\":\"1\",\"zz\":\"2\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 空 id 拒绝；未知单键接受（前向兼容） */
    wfile(b, "[{\"id\":\"\",\"sev\":\"PASS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\":\"x\",\"sev\":\"PASS\",\"msg\":\"m\",\"zz\":\"1\"}]");
    CHECK(diff_scan_files(a, b, nul) == 0);
    /* DISABLED 是合法 sev */
    wfile(b, "[{\"id\":\"x\",\"sev\":\"DISABLED\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 1);

    /* [] 空报告合法：与 [] 未变 0，与非空按新增/消失 1 */
    wfile(b, "[]");
    CHECK(diff_scan_files(b, b, nul) == 0);
    CHECK(diff_scan_files(b, a, nul) == 1);
    CHECK(diff_scan_files(a, b, nul) == 1);
    wfile(b, "[ ]\n");
    CHECK(diff_scan_files(b, b, nul) == 0);

    /* U5：\u0000 截断身份拒绝（a\u0000x 不再与 a 同 id） */
    wfile(b, "[{\"id\":\"a\\u0000x\",\"sev\":\"PASS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    /* 原始 NUL 字节（含尾随隐藏内容）拒绝 */
    {
        const char raw[] = "[{\"id\":\"x\",\"sev\":\"PASS\",\"msg\":\"m\"}]\0garbage";
        wfile_n(b, raw, sizeof(raw) - 1);
        CHECK(diff_scan_files(a, b, nul) == 2);
    }
    /* U5：非法 UTF-8（0xff、过长编码、截断序列）拒绝 */
    {
        const char raw[] = "[{\"id\":\"x\xff\",\"sev\":\"PASS\",\"msg\":\"m\"}]";
        wfile_n(b, raw, sizeof(raw) - 1);
        CHECK(diff_scan_files(a, b, nul) == 2);
        const char raw2[] = "[{\"id\":\"x\xc0\xaf\",\"sev\":\"PASS\",\"msg\":\"m\"}]";
        wfile_n(b, raw2, sizeof(raw2) - 1);
        CHECK(diff_scan_files(a, b, nul) == 2);
        const char raw3[] = "[{\"id\":\"x\xe4\xb8\",\"sev\":\"PASS\",\"msg\":\"m\"}]";
        wfile_n(b, raw3, sizeof(raw3) - 1);
        CHECK(diff_scan_files(a, b, nul) == 2);
        /* UTF-8 编码的代理项（ED A0 80）拒绝 */
        const char raw4[] = "[{\"id\":\"x\xed\xa0\x80\",\"sev\":\"PASS\",\"msg\":\"m\"}]";
        wfile_n(b, raw4, sizeof(raw4) - 1);
        CHECK(diff_scan_files(a, b, nul) == 2);
    }
    /* 合法中文 UTF-8 id 接受且身份一致 */
    wfile(b, "[{\"id\":\"\xe4\xb8\xad\xe6\x96\x87\",\"sev\":\"PASS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(b, b, nul) == 0);

    /* P2-39：孤立代理项（高/低）拒绝；合法代理对接受 */
    wfile(b, "[{\"id\":\"\\ud800\",\"sev\":\"PASS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\":\"\\udc00\",\"sev\":\"PASS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\":\"\\ud800\\u0041\",\"sev\":\"PASS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(a, b, nul) == 2);
    wfile(b, "[{\"id\":\"\\ud83d\\ude00\",\"sev\":\"PASS\",\"msg\":\"m\"}]");
    CHECK(diff_scan_files(b, b, nul) == 0);

    if (nul) fclose(nul);
    spath_release(a);
    spath_release(b);
}

/* ---- U3：Windows hosts 按名豁免 ---- */

static void test_hosts_per_name(void)
{
    char *allow_printer[] = { "printer" };
    char *allow_ms[] = { "microsoft.com" };
    char *allow_both[] = { "printer", "microsoft.com" };

    /* 用户实测用例：合法别名 printer 不能整行豁免 microsoft.com */
    CHECK(win_hosts_is_hijack("127.0.0.1 printer microsoft.com",
                              allow_printer, 1) == 1);
    /* 被豁免的正是劫持名本身时不判劫持（含子域名） */
    CHECK(win_hosts_is_hijack("127.0.0.1 printer microsoft.com",
                              allow_ms, 1) == 0);
    CHECK(win_hosts_is_hijack("127.0.0.1 login.microsoft.com",
                              allow_ms, 1) == 0);
    CHECK(win_hosts_is_hijack("127.0.0.1 printer microsoft.com",
                              allow_both, 2) == 0);
    /* 一个 watchlist 名被豁免、另一个未豁免：仍劫持 */
    CHECK(win_hosts_is_hijack("127.0.0.1 login.microsoft.com avast.com",
                              allow_ms, 1) == 1);
    /* 豁免条目是子域名时不覆盖父域名 */
    {
        char *allow_sub[] = { "login.microsoft.com" };
        CHECK(win_hosts_is_hijack("127.0.0.1 microsoft.com",
                                  allow_sub, 1) == 1);
    }

    /* fix 改写：混合行只移除劫持名，保留合法映射与注释 */
    char *rw = win_hosts_rewrite_line(
        "127.0.0.1 printer microsoft.com # office", allow_printer, 1);
    CHECK(rw && strcmp(rw, "127.0.0.1 printer # office") == 0);
    free(rw);
    rw = win_hosts_rewrite_line(
        "127.0.0.1 login.microsoft.com avast.com", allow_ms, 1);
    CHECK(rw && strcmp(rw, "127.0.0.1 login.microsoft.com") == 0);
    free(rw);
    /* 整行皆未豁免劫持：返回空串（整行删除） */
    rw = win_hosts_rewrite_line("127.0.0.1 microsoft.com", NULL, 0);
    CHECK(rw && strcmp(rw, "") == 0);
    free(rw);
    /* 无劫持/全豁免：NULL 原样保留 */
    CHECK(win_hosts_rewrite_line("127.0.0.1 printer", allow_printer, 1) == NULL);
    CHECK(win_hosts_rewrite_line("127.0.0.1 microsoft.com", allow_ms, 1) == NULL);
    CHECK(win_hosts_rewrite_line(NULL, NULL, 0) == NULL);
}

/* ---- P2-5：registry 无截断；P2-7 组件级；P2-4 runner ---- */

static void test_registry_no_truncation(void)
{
    int n = 0;
    const struct check_item *all = registry_all(&n);
    CHECK(all != NULL && n > 0);
    CHECK(registry_all_capacity() >= n);
    int ln = 0;
    /* 变量名避开宿主 gcc 预定义宏 linux（win32 语法门禁实证）。 */
    const struct check_item *linux_items = registry_platform_all("linux", &ln);
    CHECK(ln > 0 && n >= ln);
    int missing = 0;
    for (int i = 0; i < ln; i++)
        if (!registry_find(linux_items[i].id)) missing++;
    CHECK(missing == 0);
    int wn = 0;
    (void)registry_platform_all("windows", &wn);
    CHECK(wn > 0);
}

static void test_ops_missing_dir(void)
{
    CHECK(ops_ff("foo", "/nonexistent-ccs-dir-xyz") == 1);
    CHECK(ops_recent("24", "/nonexistent-ccs-dir-xyz") == 1);
    CHECK(ops_ff("foo", g_sandbox) == 0);
    CHECK(ops_recent("24", g_sandbox) == 0);
}

static void test_selftest_unsupported_rc(void)
{
#ifdef CCS_SELFTEST_BUILD
    /* 注入 OS_OTHER 直调 runner：零断言必须返回专用非零码，
     * stdout 捕获后断言 NOT-APPLICABLE 总行（不污染全量输出的
     * SKIP-GROUP 计数）。 */
    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    FILE *tmp = tmpfile();
    if (saved < 0 || !tmp) {
        SKIP("stdout 捕获不可用");
        if (saved >= 0) close(saved);
        if (tmp) fclose(tmp);
        return;
    }
    eng_probe_inject_os(OS_OTHER);
    dup2(fileno(tmp), STDOUT_FILENO);
    int rc = run_selftests_mode(CCS_ST_MODE_ALL);
    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);
    eng_probe_inject_clear();
    eng_probe_refresh();
    CHECK(rc == CCS_ST_RC_NOT_APPLICABLE);
    CHECK(rc != 0);
    rewind(tmp);
    char buf[1024] = "";
    size_t r = fread(buf, 1, sizeof(buf) - 1, tmp);
    buf[r] = '\0';
    fclose(tmp);
    CHECK(strstr(buf, "NOT-APPLICABLE") != NULL);
    CHECK(strstr(buf, "断言 0") != NULL);
    CHECK(eng_probe()->os == OS_LINUX);
#else
    SKIP("无 CCS_SELFTEST_BUILD 注入点");
#endif
}

void run_fix20261211l_a_selftests(void)
{
    char tmpl[] = "/tmp/fix20261211l-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_fix20261211l_a: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    test_cli_semantics();
    test_dry_run_plan();
    test_diff_contract();
    test_hosts_per_name();
    test_registry_no_truncation();
    test_ops_missing_dir();
    test_selftest_unsupported_rc();

    rm_rf(g_sandbox);
    printf("selftest_fix20261211l_a: PASS %d FAIL %d SKIP %d\n",
           g_pass, g_fail, g_skip);
}
