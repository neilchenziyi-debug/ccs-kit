/* selftest_win11_c.c — v3 cp-win11 全补 B 片自检（设计 §3.7）。
 * 暴露 void run_win11_c_selftests(void)（由 tests/selftest.c 的
 * run_selftests 接入，协调员中央接线）与
 * int win11_c_selftest_failures(void)。
 *
 * 覆盖 src/vendor/windows/checks_win_c.c 的 2 项批 C 检查：
 *   win_scenario_baseline / win_proxy_hosts_policy
 *
 *   1. 元数据：2 个 id（注册表顺序，即 checks_win_c.c 表顺序）、
 *      group/risk 与设计一致、scan/fix 非空、id 不重复；
 *      win_scenario_baseline 难度 BASE（缺省即 BASE，协调员接线后仍为 BASE）。
 *      注意：本文件不把注册表总数/模板启用数写死为常量——
 *      registry.c / win11.conf / cp-win11.conf 的接线由协调员中央完成，
 *      win_proxy_hosts_policy 的 MID 难度登记（check_difficulty.c）
 *      同样由协调员接线，本文件不断言它（未登记时缺省为 BASE）。
 *   2. 纯解析器正/反用例（reg SZ、netsh 代理输出、DNS 行、hosts 行、
 *      代理值解析——含 proto= 段、裸地址、括号 IPv6、scheme URL）。
 *   3. 纯判定辅助（代理白名单、PAC 白名单、hosts 劫持观察名单、
 *      proxy+hosts 联动两种形态、DNS 异常、verdict 阶梯、
 *      基线汇总 verdict——永不 FAIL）。
 *   4. 场景输入：win_a_scenario_list 读 [scenario] / EV（基线 7 键）。
 *   5. Linux 宿主 scan/fix 门控：2 项 scan 返回 F_UNSUPPORTED、
 *      fix 返回 2（直接调用验证；非 Linux 宿主时本组计 SKIP）。
 *   6. 行为断言（fake 文本 + dry-run txn）：代理+hosts 联动链
 *      （IE Server / PAC / WinHTTP 三面）、白名单放行、未声明代理
 *      只 WARN、DNS 只作佐证不升级 FAIL、fix 动词语义
 *      （reg add ProxyEnable=0 / reg delete / netsh reset，
 *      无 hosts 写、无 DNS 改）。
 *      限制：scan/fix 的 Windows 真机语义在 Linux 宿主上无法执行——本组
 *      断言的是各检查在 Linux 宿主上的门控行为、纯解析器决定的判定语义、
 *      配置回落与 txn 动词语义；真机 scan/fix 行为须 M7 在 Windows 上复核。
 *   7. 接线：Makefile（M1_TEST_SRC 增本文件）、tests/selftest.c 接入、
 *      registry.c / check_difficulty.c / cp_categories.c /
 *      win11.conf / cp-win11.conf 均由协调员中央完成，不在本片。
 *
 * 仅 POSIX 构建编入（见 Makefile M1_TEST_SRC 与 tests/selftest.c 的
 * _WIN32 守卫）；运行目录为工作树根（与既有 selftest 相同假设）。
 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/check_difficulty.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/windows/checks_win_a.h"
#include "../src/vendor/windows/checks_win_c.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

#define SKIP(reason) do { \
    g_skip++; printf("SKIP %s:%d (%s)\n", __func__, __LINE__, reason); \
} while (0)

int win11_c_selftest_failures(void) { return g_fail; }
int win11_c_selftest_skips(void) { return g_skip; }

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_win11_c: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* 2 项批 C id（注册表顺序，即 checks_win_c.c 表顺序）。 */
static const char *const WIN_C_IDS[2] = {
    "win_scenario_baseline", "win_proxy_hosts_policy",
};

/* ---- 1. 元数据 ---- */

static void test_metadata(void)
{
    CHECK(windows_win_c_checks_count == 2);
    CHECK(strcmp(windows_win_c_checks[0].id, "win_scenario_baseline") == 0);
    CHECK(strcmp(windows_win_c_checks[1].id, "win_proxy_hosts_policy") == 0);
    CHECK(strcmp(windows_win_c_checks[0].id, windows_win_c_checks[1].id) != 0);
    for (int i = 0; i < 2; i++) {
        CHECK(windows_win_c_checks[i].scan != NULL);
        CHECK(windows_win_c_checks[i].fix != NULL);
        CHECK(windows_win_c_checks[i].name != NULL &&
              windows_win_c_checks[i].name[0] != '\0');
        CHECK(windows_win_c_checks[i].group != NULL);
    }
    CHECK(strcmp(windows_win_c_checks[0].group, "system") == 0);
    CHECK(windows_win_c_checks[0].risk == RISK_LOW);
    CHECK(strcmp(windows_win_c_checks[1].group, "network") == 0);
    CHECK(windows_win_c_checks[1].risk == RISK_MED);
    /* 基线汇总为只读汇总，难度 BASE（缺省即 BASE）。 */
    CHECK(check_difficulty("win_scenario_baseline") == DIFF_BASE);
    /* win_proxy_hosts_policy 为 MID，由协调员在 check_difficulty.c
     * 登记；未登记时缺省 BASE，本文件不断言 MID。 */
    CHECK(win_c_baseline_keys_n == 7);
    CHECK(strcmp(win_c_baseline_keys[0], "authorized_users") == 0);
    CHECK(strcmp(win_c_baseline_keys[1], "admins") == 0);
    CHECK(strcmp(win_c_baseline_keys[2], "required_services") == 0);
    CHECK(strcmp(win_c_baseline_keys[3], "required_software") == 0);
    CHECK(strcmp(win_c_baseline_keys[4], "required_shares") == 0);
    CHECK(strcmp(win_c_baseline_keys[5], "rdp_requirement") == 0);
    CHECK(strcmp(win_c_baseline_keys[6], "prohibited_items") == 0);
}

/* ---- 2. 纯解析器 ---- */

static void test_parser_reg_sz(void)
{
    char out[1024];
    const char *text =
        "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\n"
        "    ProxyEnable    REG_DWORD    0x1\n"
        "    ProxyServer    REG_SZ    127.0.0.1:8080\n"
        "    ProxyOverride    REG_SZ    <local>\n"
        "    AutoConfigURL    REG_SZ    http://pac.corp.local/proxy.pac\n";
    CHECK(win_c_parse_reg_sz(text, "ProxyServer", out, sizeof(out)) == 0);
    CHECK(strcmp(out, "127.0.0.1:8080") == 0);
    CHECK(win_c_parse_reg_sz(text, "AutoConfigURL", out, sizeof(out)) == 0);
    CHECK(strcmp(out, "http://pac.corp.local/proxy.pac") == 0);
    CHECK(win_c_parse_reg_sz(text, "ProxyOverride", out, sizeof(out)) == 0);
    CHECK(strcmp(out, "<local>") == 0);
    /* 大小写不敏感的键名。 */
    CHECK(win_c_parse_reg_sz(text, "proxyserver", out, sizeof(out)) == 0);
    /* DWORD 类型不取为 SZ。 */
    CHECK(win_c_parse_reg_sz(text, "ProxyEnable", out, sizeof(out)) == -1);
    /* 缺失的键、空文本、NULL。 */
    CHECK(win_c_parse_reg_sz(text, "NoSuchValue", out, sizeof(out)) == -1);
    CHECK(win_c_parse_reg_sz("", "ProxyServer", out, sizeof(out)) == -1);
    CHECK(win_c_parse_reg_sz(NULL, "ProxyServer", out, sizeof(out)) == -1);
    CHECK(win_c_parse_reg_sz(text, NULL, out, sizeof(out)) == -1);
    CHECK(win_c_parse_reg_sz(text, "ProxyServer", NULL, sizeof(out)) == -1);
    /* 含 ';' 与 '=' 的多段代理值取整行。 */
    const char *multi =
        "    ProxyServer    REG_SZ    http=proxy.corp.local:8080;https=proxy.corp.local:8080\n";
    CHECK(win_c_parse_reg_sz(multi, "ProxyServer", out, sizeof(out)) == 0);
    CHECK(strcmp(out, "http=proxy.corp.local:8080;https=proxy.corp.local:8080") == 0);
    /* REG_EXPAND_SZ 同样接受。 */
    const char *exp =
        "    ProxyServer    REG_EXPAND_SZ    %PROXY_HOST%:8080\n";
    CHECK(win_c_parse_reg_sz(exp, "ProxyServer", out, sizeof(out)) == 0);
    CHECK(strcmp(out, "%PROXY_HOST%:8080") == 0);
}

static void test_parser_netsh(void)
{
    char server[1024], bypass[1024];
    const char *direct =
        "Current WinHTTP proxy settings:\n"
        "\n"
        "    Direct access (no proxy server).\n";
    CHECK(win_c_parse_netsh_proxy(direct, server, sizeof(server),
                                  bypass, sizeof(bypass)) == 0);
    CHECK(server[0] == '\0' && bypass[0] == '\0');
    const char *proxy =
        "Current WinHTTP proxy settings:\n"
        "\n"
        "    Proxy Server(s) :  127.0.0.1:8080\n"
        "    Bypass List     :  <local>\n";
    CHECK(win_c_parse_netsh_proxy(proxy, server, sizeof(server),
                                  bypass, sizeof(bypass)) == 1);
    CHECK(strcmp(server, "127.0.0.1:8080") == 0);
    CHECK(strcmp(bypass, "<local>") == 0);
    /* 无 Bypass 行时 bypass 置空串，仍返回 1。 */
    const char *proxy_nobypass =
        "Current WinHTTP proxy settings:\n"
        "    Proxy Server(s) :  10.9.8.7:3128\n";
    CHECK(win_c_parse_netsh_proxy(proxy_nobypass, server, sizeof(server),
                                  bypass, sizeof(bypass)) == 1);
    CHECK(strcmp(server, "10.9.8.7:3128") == 0);
    CHECK(bypass[0] == '\0');
    /* 输出 NULL/垃圾无法解析。 */
    CHECK(win_c_parse_netsh_proxy(NULL, server, sizeof(server),
                                  bypass, sizeof(bypass)) == -1);
    CHECK(win_c_parse_netsh_proxy("garbage\n", server, sizeof(server),
                                  bypass, sizeof(bypass)) == -1);
    /* server_out/bypass_out 为 NULL 时跳过对应输出，不崩。 */
    CHECK(win_c_parse_netsh_proxy(proxy, NULL, 0, NULL, 0) == 1);
}

static void test_parser_dns(void)
{
    const char *text =
        "DNS=8.8.8.8\n"
        "DNS=192.168.1.1\n"
        "DNS=127.0.0.1\n"
        "OTHER=ignored\n";
    char **ips = NULL;
    int n = win_c_parse_dns_servers(text, &ips);
    CHECK(n == 3);
    if (n == 3) {
        CHECK(strcmp(ips[0], "8.8.8.8") == 0);
        CHECK(strcmp(ips[1], "192.168.1.1") == 0);
        CHECK(strcmp(ips[2], "127.0.0.1") == 0);
    }
    for (int i = 0; i < n; i++) free(ips[i]);
    free(ips);
    CHECK(win_c_parse_dns_servers("", NULL) == 0);
    CHECK(win_c_parse_dns_servers(NULL, NULL) == 0);
    CHECK(win_c_parse_dns_servers("no dns lines\n", NULL) == 0);
}

static void test_parser_hosts_rows(void)
{
    const char *text =
        "# Copyright (c) 1993-2009 Microsoft Corp.\n"
        "\n"
        "127.0.0.1 localhost\n"
        "10.0.0.9 proxy.evil.local # hijacked proxy name\n"
        "93.184.216.34 microsoft.com update.microsoft.com\n"
        "not-an-ip example.com\n"
        "192.168.1.1 router.local\n";
    struct win_c_hosts_row *rows = NULL;
    int n = 0;
    int rc = win_c_parse_hosts_rows(text, &rows, &n);
    CHECK(rc == 5 && n == 5);
    if (n == 5) {
        CHECK(strcmp(rows[0].ip, "127.0.0.1") == 0);
        CHECK(strcmp(rows[0].host, "localhost") == 0);
        CHECK(strcmp(rows[1].ip, "10.0.0.9") == 0);
        CHECK(strcmp(rows[1].host, "proxy.evil.local") == 0);
        /* 行内注释已截断，line 不含注释。 */
        CHECK(contains(rows[1].line, "proxy.evil.local"));
        CHECK(!contains(rows[1].line, "hijacked"));
        /* 一行多主机名拆成多行记录。 */
        CHECK(strcmp(rows[2].ip, "93.184.216.34") == 0);
        CHECK(strcmp(rows[2].host, "microsoft.com") == 0);
        CHECK(strcmp(rows[3].host, "update.microsoft.com") == 0);
        /* 首 token 非 IP 的行跳过。 */
        CHECK(strcmp(rows[4].ip, "192.168.1.1") == 0);
        CHECK(strcmp(rows[4].host, "router.local") == 0);
    }
    win_c_free_hosts_rows(rows, n);
    /* 空文本/纯注释 → 0 行。 */
    CHECK(win_c_parse_hosts_rows("", NULL, NULL) == 0);
    CHECK(win_c_parse_hosts_rows("# only a comment\n\n", NULL, NULL) == 0);
    CHECK(win_c_parse_hosts_rows(NULL, NULL, NULL) == 0);
    /* IPv6 行。 */
    struct win_c_hosts_row *v6 = NULL;
    int n6 = 0;
    CHECK(win_c_parse_hosts_rows("::1 localhost ip6-localhost\n", &v6, &n6) == 2);
    if (n6 == 2) {
        CHECK(strcmp(v6[0].ip, "::1") == 0);
        CHECK(strcmp(v6[1].host, "ip6-localhost") == 0);
    }
    win_c_free_hosts_rows(v6, n6);
}

static void test_parser_proxy_entries(void)
{
    struct win_c_proxy_entry *e = NULL;
    int n = 0;
    CHECK(win_c_parse_proxy_entries("127.0.0.1:8080", &e, &n) == 1);
    if (n == 1) {
        CHECK(strcmp(e[0].host, "127.0.0.1") == 0);
        CHECK(e[0].port == 8080);
        CHECK(e[0].proto[0] == '\0');
    }
    win_c_free_proxy_entries(e, n); e = NULL; n = 0;
    /* 裸主机名（无端口）。 */
    CHECK(win_c_parse_proxy_entries("proxy.corp.local", &e, &n) == 1);
    if (n == 1) {
        CHECK(strcmp(e[0].host, "proxy.corp.local") == 0);
        CHECK(e[0].port == -1);
    }
    win_c_free_proxy_entries(e, n); e = NULL; n = 0;
    /* proto= 多段。 */
    CHECK(win_c_parse_proxy_entries(
              "http=proxy.corp.local:8080;https=proxy.corp.local:8080",
              &e, &n) == 2);
    if (n == 2) {
        CHECK(strcmp(e[0].proto, "http") == 0);
        CHECK(strcmp(e[0].host, "proxy.corp.local") == 0);
        CHECK(e[0].port == 8080);
        CHECK(strcmp(e[1].proto, "https") == 0);
    }
    win_c_free_proxy_entries(e, n); e = NULL; n = 0;
    /* 括号 IPv6。 */
    CHECK(win_c_parse_proxy_entries("[::1]:8080", &e, &n) == 1);
    if (n == 1) {
        CHECK(strcmp(e[0].host, "::1") == 0);
        CHECK(e[0].port == 8080);
    }
    win_c_free_proxy_entries(e, n); e = NULL; n = 0;
    /* scheme URL（PAC 形态）：host 取到 '/' 为止。 */
    CHECK(win_c_parse_proxy_entries("http://pac.evil.local/proxy.pac", &e, &n) == 1);
    if (n == 1) {
        CHECK(strcmp(e[0].proto, "http") == 0);
        CHECK(strcmp(e[0].host, "pac.evil.local") == 0);
        CHECK(e[0].port == -1);
    }
    win_c_free_proxy_entries(e, n); e = NULL; n = 0;
    /* 空串/NULL/纯分号 → 0。 */
    CHECK(win_c_parse_proxy_entries("", NULL, NULL) == 0);
    CHECK(win_c_parse_proxy_entries(NULL, NULL, NULL) == 0);
    CHECK(win_c_parse_proxy_entries(";;;", NULL, NULL) == 0);
}

/* ---- 3. 纯判定辅助 ---- */

static void test_proxy_allowed(void)
{
    /* 全文相等。 */
    CHECK(win_c_proxy_allowed("127.0.0.1:8080", "127.0.0.1:8080") == 1);
    /* host 相等（白名单只写主机名）。 */
    CHECK(win_c_proxy_allowed("proxy.corp.local:8080", "proxy.corp.local") == 1);
    /* host:port 相等。 */
    CHECK(win_c_proxy_allowed("proxy.corp.local:8080", "proxy.corp.local:8080") == 1);
    /* proto=host:port 段相等；dc：每段都须命中，一段命中不豁免整串。 */
    CHECK(win_c_proxy_allowed("http=proxy.corp.local:8080;https=proxy.corp.local:8080",
                              "http=proxy.corp.local:8080") == 0);
    CHECK(win_c_proxy_allowed("http=proxy.corp.local:8080;https=proxy.corp.local:8080",
                              "http=proxy.corp.local:8080, https=proxy.corp.local:8080") == 1);
    CHECK(win_c_proxy_allowed("http=proxy.corp.local:8080;https=evil.local:8080",
                              "proxy.corp.local") == 0);
    /* 大小写不敏感。 */
    CHECK(win_c_proxy_allowed("Proxy.Corp.Local:8080", "proxy.corp.local") == 1);
    /* 多 token 清单。 */
    CHECK(win_c_proxy_allowed("proxy.corp.local:8080",
                              "other.local:3128, proxy.corp.local") == 1);
    /* 不匹配：端口不同、主机不同。 */
    CHECK(win_c_proxy_allowed("proxy.corp.local:8080", "proxy.corp.local:3128") == 0);
    CHECK(win_c_proxy_allowed("proxy.evil.local:8080", "proxy.corp.local") == 0);
    CHECK(win_c_proxy_allowed("proxy.corp.local:8080", "other.local") == 0);
    /* NULL/空。 */
    CHECK(win_c_proxy_allowed(NULL, "proxy.corp.local") == 0);
    CHECK(win_c_proxy_allowed("proxy.corp.local:8080", NULL) == 0);
    CHECK(win_c_proxy_allowed("proxy.corp.local:8080", "") == 0);
}

static void test_pac_allowed(void)
{
    CHECK(win_c_pac_allowed("http://pac.corp.local/proxy.pac",
                            "pac.corp.local") == 1);
    CHECK(win_c_pac_allowed("http://pac.corp.local/proxy.pac",
                            "http://pac.corp.local/proxy.pac") == 1);
    /* dc：host:port token 端口须全等，URL 无显式端口不放行 */
    CHECK(win_c_pac_allowed("http://pac.corp.local/proxy.pac",
                            "pac.corp.local:8080") == 0);
    CHECK(win_c_pac_allowed("http://pac.corp.local:8080/proxy.pac",
                            "pac.corp.local:8080") == 1);
    CHECK(win_c_pac_allowed("https://pac.corp.local/proxy.pac",
                            "http://pac.corp.local/proxy.pac") == 0);
    CHECK(win_c_pac_allowed("http://PAC.CORP.LOCAL/proxy.pac",
                            "pac.corp.local") == 1);
    CHECK(win_c_pac_allowed("http://pac.evil.local/proxy.pac",
                            "pac.corp.local") == 0);
    CHECK(win_c_pac_allowed(NULL, "pac.corp.local") == 0);
    CHECK(win_c_pac_allowed("http://pac.corp.local/proxy.pac", NULL) == 0);
}

static void test_hosts_hijack(void)
{
    CHECK(win_c_hosts_row_hijack("microsoft.com") == 1);
    CHECK(win_c_hosts_row_hijack("update.microsoft.com") == 1);
    CHECK(win_c_hosts_row_hijack("windowsupdate.com") == 1);
    CHECK(win_c_hosts_row_hijack("avast.com") == 1);
    CHECK(win_c_hosts_row_hijack("MICROSOFT.COM") == 1);
    CHECK(win_c_hosts_row_hijack("example.com") == 0);
    CHECK(win_c_hosts_row_hijack("proxy.corp.local") == 0);
    CHECK(win_c_hosts_row_hijack("localhost") == 0);
    CHECK(win_c_hosts_row_hijack(NULL) == 0);
    CHECK(win_c_hosts_row_hijack("") == 0);
}

static struct win_c_hosts_row *mk_hosts(const char *text, int *n_out)
{
    struct win_c_hosts_row *rows = NULL;
    int n = 0;
    win_c_parse_hosts_rows(text, &rows, &n);
    if (n_out) *n_out = n;
    return rows;
}

static void test_proxy_hosts_linked(void)
{
    char *link = NULL;
    /* (a) 代理名本身被 hosts 重定向。 */
    struct win_c_hosts_row *r1 = NULL;
    int n1 = 0;
    r1 = mk_hosts("10.0.0.9 proxy.evil.local\n", &n1);
    CHECK(win_c_proxy_hosts_linked("proxy.evil.local:8080", r1, n1, &link) == 1);
    CHECK(link != NULL && contains(link, "proxy.evil.local"));
    free(link); link = NULL;
    /* 大小写不敏感。 */
    CHECK(win_c_proxy_hosts_linked("PROXY.EVIL.LOCAL:8080", r1, n1, NULL) == 1);
    win_c_free_hosts_rows(r1, n1);
    /* (b) 知名域名被重定向到代理 IP。 */
    struct win_c_hosts_row *r2 = NULL;
    int n2 = 0;
    r2 = mk_hosts("10.9.8.7 microsoft.com\n", &n2);
    CHECK(win_c_proxy_hosts_linked("10.9.8.7:3128", r2, n2, &link) == 1);
    CHECK(link != NULL && contains(link, "microsoft.com"));
    free(link); link = NULL;
    win_c_free_hosts_rows(r2, n2);
    /* 不联动：hosts 行与代理无关（留给 win_hosts_hijack，本项不判）。 */
    struct win_c_hosts_row *r3 = NULL;
    int n3 = 0;
    r3 = mk_hosts("93.184.216.34 microsoft.com\n", &n3);
    CHECK(win_c_proxy_hosts_linked("proxy.evil.local:8080", r3, n3, &link) == 0);
    CHECK(link == NULL);
    win_c_free_hosts_rows(r3, n3);
    /* 不联动：观察名单行指向别处 IP，与代理 IP 不同。 */
    struct win_c_hosts_row *r4 = NULL;
    int n4 = 0;
    r4 = mk_hosts("93.184.216.34 microsoft.com\n", &n4);
    CHECK(win_c_proxy_hosts_linked("10.9.8.7:3128", r4, n4, NULL) == 0);
    win_c_free_hosts_rows(r4, n4);
    /* 不联动：代理主机名在 hosts 里但大小写/拼写不同。 */
    struct win_c_hosts_row *r5 = NULL;
    int n5 = 0;
    r5 = mk_hosts("10.0.0.9 proxy.other.local\n", &n5);
    CHECK(win_c_proxy_hosts_linked("proxy.evil.local:8080", r5, n5, NULL) == 0);
    win_c_free_hosts_rows(r5, n5);
    /* 空输入。 */
    CHECK(win_c_proxy_hosts_linked(NULL, r5, n5, NULL) == 0);
    CHECK(win_c_proxy_hosts_linked("proxy.evil.local:8080", NULL, 0, NULL) == 0);
}

static void test_dns_anomalous(void)
{
    CHECK(win_c_dns_anomalous("127.0.0.1", NULL) == 1);
    CHECK(win_c_dns_anomalous("127.0.0.53", NULL) == 1);
    CHECK(win_c_dns_anomalous("192.168.1.1", NULL) == 1);
    CHECK(win_c_dns_anomalous("10.0.0.5", NULL) == 1);
    CHECK(win_c_dns_anomalous("172.16.0.1", NULL) == 1);
    CHECK(win_c_dns_anomalous("172.31.255.254", NULL) == 1);
    CHECK(win_c_dns_anomalous("169.254.1.1", NULL) == 1);
    /* 白名单内放行（含私网）。 */
    CHECK(win_c_dns_anomalous("192.168.1.1", "192.168.1.1") == 0);
    CHECK(win_c_dns_anomalous("127.0.0.1", "127.0.0.1, 8.8.8.8") == 0);
    /* 公网知名解析器放行。 */
    CHECK(win_c_dns_anomalous("8.8.8.8", NULL) == 0);
    CHECK(win_c_dns_anomalous("1.1.1.1", NULL) == 0);
    CHECK(win_c_dns_anomalous("9.9.9.9", NULL) == 0);
    CHECK(win_c_dns_anomalous("208.67.222.222", NULL) == 0);
    CHECK(win_c_dns_anomalous("2001:4860:4860::8888", NULL) == 0);
    /* 未声明的其余公网地址算异常（仅作联动佐证）。 */
    CHECK(win_c_dns_anomalous("203.0.113.1", NULL) == 1);
    CHECK(win_c_dns_anomalous("172.32.0.1", NULL) == 1);
    /* IPv6 环回/链路本地/唯一本地。 */
    CHECK(win_c_dns_anomalous("::1", NULL) == 1);
    CHECK(win_c_dns_anomalous("fe80::1", NULL) == 1);
    CHECK(win_c_dns_anomalous("fd00::1", NULL) == 1);
    /* 未知不作异常认定。 */
    CHECK(win_c_dns_anomalous(NULL, NULL) == 0);
    CHECK(win_c_dns_anomalous("", NULL) == 0);
}

static void test_proxy_verdict(void)
{
    CHECK(win_c_proxy_verdict(0, 0, 0, 0) == F_PASS); /* 未启用 */
    CHECK(win_c_proxy_verdict(0, 0, 1, 1) == F_PASS); /* 未启用，联动亦 PASS */
    CHECK(win_c_proxy_verdict(1, 1, 0, 0) == F_PASS); /* 已声明 */
    CHECK(win_c_proxy_verdict(1, 1, 1, 1) == F_PASS); /* 已声明，联动亦 PASS */
    CHECK(win_c_proxy_verdict(1, 0, 1, 0) == F_FAIL); /* 联动确认 */
    CHECK(win_c_proxy_verdict(1, 0, 1, 1) == F_FAIL); /* 联动确认 + DNS 佐证 */
    CHECK(win_c_proxy_verdict(1, 0, 0, 0) == F_WARN); /* 未声明，无联动 */
    CHECK(win_c_proxy_verdict(1, 0, 0, 1) == F_WARN); /* DNS 佐证不升级 FAIL */
}

static void test_baseline_verdict(void)
{
    int missing = -1;
    long all_declared[7] = {3, 2, 4, 1, 2, 1, 5};
    CHECK(win_c_baseline_verdict(all_declared, 7, &missing) == F_PASS);
    CHECK(missing == 0);
    long one_missing[7] = {3, -1, 4, 1, 2, 1, 5};
    CHECK(win_c_baseline_verdict(one_missing, 7, &missing) == F_WARN);
    CHECK(missing == 1);
    long all_missing[7] = {-1, -1, -1, -1, -1, -1, -1};
    CHECK(win_c_baseline_verdict(all_missing, 7, &missing) == F_WARN);
    CHECK(missing == 7);
    /* 永不 FAIL。 */
    CHECK(win_c_baseline_verdict(all_missing, 7, NULL) != F_FAIL);
    CHECK(win_c_baseline_verdict(NULL, 0, &missing) == F_PASS);
    CHECK(missing == 0);
}

/* ---- 4. 场景输入（deep23 [scenario] 覆盖 EV） ---- */

static void test_scenario_list_baseline(void)
{
    cfg_reset();
    /* 未声明时返回 NULL（scan 侧按 TIP 处理，不误判 FAIL）。 */
    CHECK(win_a_scenario_list("win_scenario_baseline", "authorized_users") == NULL);
    CHECK(win_a_scenario_list("win_scenario_baseline", "rdp_requirement") == NULL);
    CHECK(win_a_scenario_list("win_scenario_baseline", "prohibited_items") == NULL);

    char *p = spath("scen-c.conf");
    wfile(p,
          "[scenario]\n"
          "authorized_users = Alice Chen, Bob\n"
          "admins = Alice Chen\n"
          "required_services = Spooler, Dhcp\n"
          "required_software = 7-Zip\n"
          "required_shares = ShareDocs\n"
          "rdp_requirement = disabled\n"
          "prohibited_items = Games\n");
    CHECK(cfg_load(p) == 0);
    spath_release(p);
    char *l = win_a_scenario_list("win_scenario_baseline", "authorized_users");
    CHECK(l != NULL && strcmp(l, "Alice Chen,Bob") == 0);
    free(l);
    l = win_a_scenario_list("win_scenario_baseline", "rdp_requirement");
    CHECK(l != NULL && strcmp(l, "disabled") == 0);
    free(l);
    l = win_a_scenario_list("win_scenario_baseline", "prohibited_items");
    CHECK(l != NULL && strcmp(l, "Games") == 0);
    free(l);

    /* deep23：[scenario] 覆盖 EV，未声明才回落 EV。 */
    cfg_set_sourced("profile.effective",
                    "checks.win_scenario_baseline.expected_values.authorized_users",
                    "Carol", CFG_SRC_CLI);
    l = win_a_scenario_list("win_scenario_baseline", "authorized_users");
    CHECK(l != NULL && strcmp(l, "Alice Chen,Bob") == 0);
    free(l);
    cfg_set_sourced("profile.effective",
                    "checks.win_scenario_baseline.expected_values.authorized_users",
                    "", CFG_SRC_CLI);
    l = win_a_scenario_list("win_scenario_baseline", "authorized_users");
    CHECK(l != NULL && strcmp(l, "Alice Chen,Bob") == 0);
    free(l);
    cfg_reset();
}

/* ---- 5. Linux 宿主 scan/fix 门控 ---- */

static struct txn *mk_dry_txn(const char *item, struct txn_round **round_out)
{
    char *bd = spath("bk");
    FILE *devnull = fopen("/dev/null", "w");
    struct txn_round *r = txn_round_begin(bd, devnull ? devnull : stderr);
    spath_release(bd);
    struct txn *t = txn_new(r, item, 1);
    if (round_out) *round_out = r;
    return t;
}

static void test_linux_gate(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，门控断言不适用");
        return;
    }
    for (int i = 0; i < 2; i++) {
        const struct check_item *it = &windows_win_c_checks[i];
        CHECK(strcmp(it->id, WIN_C_IDS[i]) == 0);
        /* scan：恰一条 F_UNSUPPORTED，不伪造 PASS/FAIL。 */
        struct findings f = {0};
        CHECK(it->scan(&f) == 0);
        CHECK(findings_status(&f) == F_UNSUPPORTED);
        CHECK(f.n == 1);
        if (f.n == 1) {
            CHECK(f.v[0].status == F_UNSUPPORTED);
            CHECK(contains(f.v[0].detail, "非 Windows 宿主"));
        }
        findings_free(&f);
        /* fix：dry-run txn 下返回 2（跳过），零动作排队。 */
        struct txn_round *r = NULL;
        struct txn *t = mk_dry_txn(WIN_C_IDS[i], &r);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            CHECK(txn_commit(t) == 0);
            txn_free(t);
        }
        if (r) txn_round_end(r);
    }
}

/* ---- 6. 行为断言（fake 文本 + dry-run txn） ---- */

static void test_behavior_proxy_chain(void)
{
    /* IE Server 面：fake reg 输出 + fake hosts（含代理名劫持行）→ FAIL。 */
    char server[1024];
    const char *reg_text =
        "    ProxyEnable    REG_DWORD    0x1\n"
        "    ProxyServer    REG_SZ    proxy.evil.local:8080\n";
    CHECK(win_c_parse_reg_sz(reg_text, "ProxyServer", server, sizeof(server)) == 0);
    CHECK(strcmp(server, "proxy.evil.local:8080") == 0);
    struct win_c_hosts_row *rows = NULL;
    int n = 0;
    win_c_parse_hosts_rows("10.0.0.9 proxy.evil.local\n", &rows, &n);
    CHECK(n == 1);
    char *link = NULL;
    CHECK(win_c_proxy_hosts_linked(server, rows, n, &link) == 1);
    CHECK(link != NULL && contains(link, "proxy.evil.local"));
    free(link); link = NULL;
    CHECK(win_c_proxy_verdict(1, 0, 1, 0) == F_FAIL);
    win_c_free_hosts_rows(rows, n); rows = NULL; n = 0;

    /* 同一代理值在白名单内 → PASS（联动亦放行，fix 绝不动）。 */
    CHECK(win_c_proxy_allowed(server, "proxy.evil.local:8080") == 1);
    CHECK(win_c_proxy_verdict(1, 1, 1, 1) == F_PASS);

    /* 同一代理值，hosts 无对应行 → WARN（不升级 FAIL）。 */
    win_c_parse_hosts_rows("93.184.216.34 microsoft.com\n", &rows, &n);
    CHECK(win_c_proxy_hosts_linked(server, rows, n, NULL) == 0);
    CHECK(win_c_proxy_verdict(1, 0, 0, 0) == F_WARN);
    /* 单独的 hosts 劫持行（microsoft.com）不与代理关联：
     * 本项联动判定为 0，不重复判 FAIL——留给 win_hosts_hijack。 */
    CHECK(win_c_proxy_hosts_linked(server, rows, n, NULL) == 0);
    win_c_free_hosts_rows(rows, n); rows = NULL; n = 0;

    /* PAC 面：PAC host 被 hosts 重定向 → FAIL。 */
    char pac[1024];
    const char *pac_reg =
        "    AutoConfigURL    REG_SZ    http://pac.evil.local/proxy.pac\n";
    CHECK(win_c_parse_reg_sz(pac_reg, "AutoConfigURL", pac, sizeof(pac)) == 0);
    win_c_parse_hosts_rows("10.0.0.9 pac.evil.local\n", &rows, &n);
    CHECK(win_c_proxy_hosts_linked(pac, rows, n, &link) == 1);
    free(link); link = NULL;
    CHECK(win_c_proxy_verdict(1, 0, 1, 0) == F_FAIL);
    win_c_free_hosts_rows(rows, n); rows = NULL; n = 0;
    /* PAC 白名单放行。 */
    CHECK(win_c_pac_allowed(pac, "pac.evil.local") == 1);

    /* WinHTTP 面：netsh 输出 + 观察名单行指向代理 IP → FAIL（形态 b）。 */
    char wserver[1024], wbypass[1024];
    const char *netsh_text =
        "Current WinHTTP proxy settings:\n"
        "    Proxy Server(s) :  10.9.8.7:3128\n"
        "    Bypass List     :  <local>\n";
    CHECK(win_c_parse_netsh_proxy(netsh_text, wserver, sizeof(wserver),
                                  wbypass, sizeof(wbypass)) == 1);
    CHECK(strcmp(wserver, "10.9.8.7:3128") == 0);
    win_c_parse_hosts_rows("10.9.8.7 microsoft.com\n", &rows, &n);
    CHECK(win_c_proxy_hosts_linked(wserver, rows, n, &link) == 1);
    CHECK(link != NULL && contains(link, "microsoft.com"));
    free(link); link = NULL;
    CHECK(win_c_proxy_verdict(1, 0, 1, 0) == F_FAIL);
    win_c_free_hosts_rows(rows, n); rows = NULL; n = 0;

    /* DNS 佐证：代理未声明、hosts 无联动、DNS 为环回 → 仍 WARN，不升 FAIL。 */
    CHECK(win_c_dns_anomalous("127.0.0.1", NULL) == 1);
    CHECK(win_c_proxy_verdict(1, 0, 0, 1) == F_WARN);
    /* DNS 正常（8.8.8.8）不作佐证。 */
    CHECK(win_c_dns_anomalous("8.8.8.8", NULL) == 0);
}

static void test_behavior_txn_verbs(void)
{
    if (eng_probe()->os != OS_LINUX) {
        SKIP("非 Linux 宿主，txn 动词 dry-run 断言不适用");
        return;
    }
    struct txn_round *r = NULL;
    struct txn *t = mk_dry_txn("win_proxy_hosts_policy", &r);
    CHECK(t != NULL);
    if (!t) { if (r) txn_round_end(r); return; }
    /* fix 的动词表（与 fix_win_proxy_hosts_policy 排队形态一致）：
     * reg add 写 ProxyEnable=0、reg delete 删 ProxyServer、
     * netsh winhttp reset proxy。无 FS 写、无 quarantine——
     * 本项绝不写 hosts 文件、绝不改 DNS。 */
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.onfail = (unsigned char)ONFAIL_ABORT;
    const char *av_add[11];
    av_add[0] = "reg.exe"; av_add[1] = "add";
    av_add[2] = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    av_add[3] = "/v"; av_add[4] = "ProxyEnable"; av_add[5] = "/t";
    av_add[6] = "REG_DWORD"; av_add[7] = "/d"; av_add[8] = "0";
    av_add[9] = "/f"; av_add[10] = NULL;
    st.argv = av_add;
    CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
    const char *av_del[8];
    av_del[0] = "reg.exe"; av_del[1] = "delete";
    av_del[2] = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    av_del[3] = "/v"; av_del[4] = "ProxyServer"; av_del[5] = "/f"; av_del[6] = NULL;
    st.argv = av_del;
    CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
    const char *av_netsh[5];
    av_netsh[0] = "netsh.exe"; av_netsh[1] = "winhttp"; av_netsh[2] = "reset";
    av_netsh[3] = "proxy"; av_netsh[4] = NULL;
    st.argv = av_netsh;
    CHECK(txn_queue_run_steps(t, &st, 1, 1) == 0);
    CHECK(txn_action_count(t) == 3);
    CHECK(txn_commit(t) == 0);
    txn_free(t);
    if (r) txn_round_end(r);
}

void run_win11_c_selftests(void)
{
    char tmpl[] = "/tmp/win11-c-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_win11_c: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);

    test_metadata();
    test_parser_reg_sz();
    test_parser_netsh();
    test_parser_dns();
    test_parser_hosts_rows();
    test_parser_proxy_entries();
    test_proxy_allowed();
    test_pac_allowed();
    test_hosts_hijack();
    test_proxy_hosts_linked();
    test_dns_anomalous();
    test_proxy_verdict();
    test_baseline_verdict();
    test_scenario_list_baseline();
    test_linux_gate();
    test_behavior_proxy_chain();
    test_behavior_txn_verbs();

    cfg_reset();
    printf("selftest_win11_c: PASS %d FAIL %d SKIP %d\n", g_pass, g_fail, g_skip);
    rm_rf(g_sandbox);
}
