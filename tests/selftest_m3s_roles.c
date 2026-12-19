/* selftest_m3s_roles.c — v3 M3S-B Windows Server 角色检查自检。
 * 暴露 void run_m3s_roles_selftests(void)（由协调员接进
 * tests/selftest.c 的 run_selftests）与 int m3s_roles_selftest_failures(void)。
 *
 * 覆盖（设计 §3.8 / §3.2.1 / §3.14 / §5.5）：
 * - 角色→服务映射表（5 角色全量 + 未知角色 + 大小写）与按名匹配
 *   （"DN" 不命中 "DNS"）；
 * - 事实缓存（facts_collect_cached）：首次采集、二次命中同一指针、
 *   inject 注入 fake 事实、release 后重新采集、NULL 注入无操作；
 * - win_server_role_baseline：事实缺失 → F_UNSUPPORTED；角色已安装/
 *   未安装/场景未声明三态；EV 优先于 [scenario]；fix 恒返回 2；
 * - win_server_role_services：fake systemctl + fake sc.exe 状态驱动
 *   （全活 PASS、停用 FAIL、fix dry-run 只含 ENABLE/START 且 dry
 *   commit 成功、干净时 fix 返回 2、无映射角色 INFO 跳过）；
 * - win_dangerous_services 豁免：角色必需服务不 FAIL（INFO 说明）、
 *   非角色危险服务仍 FAIL、prohibited 角色不豁免、required 优先于
 *   prohibited、fix 同样跳过豁免服务；
 * - win_server_role_hardening：audit-only（fix 恒返回 2）、Linux 宿主
 *   上各面探查失败只 WARN 不 FAIL、WMI/事件日志/ACL 缺口只报警定义形态；
 *   纯解析器变异用例（sc qc 路径、系统路径判定、IIS 名单、WMI 三元组、
 *   事件日志列出、icacls 过宽授权——正例与反例互换即翻转 verdict）；
 * - 难度与 CP 类别（hardening DEEP、其余 BASE；baseline Miscellaneous、
 *   services Insecure services、hardening Malware）；
 * - 真实模板：windows-server 启用全集 78 项（deep12 B-P1-2）、win11 为
 *   共享 20 项 + M4-A 批 A 8 项 + M5-A 批 B 8 项 + 全补 23 项 = 59 项（不含角色项）、cp-winsrv EV 4 条与 override 3 条、
 *   注册表唯一守卫与 fix 序。
 *
 * 事实注入走 facts_cached_inject()（fake 事实，不碰真实采集）；服务
 * 状态走 PATH 上的 fake systemctl / fake sc.exe（仿 M2 的 fake
 * systemctl 模式），用后恢复 PATH。运行目录为工作树根（与既有
 * selftest 相同假设），模板目录可用 CCS_AUDIT_PROFILES_DIR 覆盖。
 * 仅 POSIX 构建编入（见 Makefile M1_TEST_SRC 与 tests/selftest.c 的
 * _WIN32 守卫）。 */
#include <stdio.h>
#include "selftest.h" /* spath_register/spath_release/spath_free_all */
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/check_difficulty.h"
#include "../src/core/cp_categories.h"
#include "../src/core/facts.h"
#include "../src/core/profile.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;

#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

int m3s_roles_selftest_failures(void) { return g_fail; }
int m3s_roles_selftest_skips(void) { return g_skip; }

static char g_sandbox[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_cfgseq = 0, g_bkseq = 0;
static char g_old_path[4096];

static const char *m3s_roles_profiles_dir(void)
{
    const char *d = getenv("CCS_AUDIT_PROFILES_DIR");
    return (d && *d) ? d : "configs/profiles";
}

static char *spath(const char *rel) { char *p = str_fmt("%s/%s", g_sandbox, rel); spath_register(p); return p; }

static void wfile(const char *path, const char *content)
{
    char *dir = xstrdup(path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = '\0'; mkdir_p(dir, 0755); }
    free(dir);
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "selftest_m3s_roles: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644); /* deep17 umask 无关 */
}

static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_m3s_roles: cfg_load failed\n"); exit(1); }
    spath_release(p);
}

static const struct check_item *find_item(const char *id)
{
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    for (int i = 0; i < n; i++)
        if (strcmp(all[i].id, id) == 0) return &all[i];
    return NULL;
}

static int scan_status(const struct check_item *it)
{
    struct findings f = {0};
    it->scan(&f);
    int s = findings_status(&f);
    findings_free(&f);
    return s;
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

static int scan_count_status(const struct check_item *it, int status)
{
    struct findings f = {0};
    it->scan(&f);
    int c = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status) c++;
    findings_free(&f);
    return c;
}

static struct txn *mk_txn(const char *item, int dry, struct txn_round **round_out)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, item, dry);
    if (round_out) *round_out = r;
    return t;
}

/* ---- 事实注入 ---- */

static void inject_roles(const char *roles, const char *features)
{
    struct fact_set *fs = facts_new_empty();
    facts_put(fs, "os.name", "Windows");
    facts_put(fs, "windows.product_type", "Server");
    if (roles) facts_put(fs, "windows.roles", roles);
    if (features) facts_put(fs, "windows.features", features);
    facts_cached_inject(fs);
}

static void release_facts(void) { facts_cached_release(); }

/* ---- fake systemctl + fake sc.exe（PATH 桩） ---- */

static void install_fakes(void)
{
    char *bindir = spath("bin");
    mkdir_p(bindir, 0755);
    char *sc = spath("bin/systemctl");
    wfile(sc,
        "#!/bin/sh\n"
        "# fake systemctl（selftest_m3s_roles 专用）：按 $CCS_FAKE_SYSTEMCTL_STATE\n"
        "# 回答 is-enabled/is-active；未列出的单元按不存在处理（exit 4，\n"
        "# eng_service 映射为 -1/不可判定），不透传真实 systemctl——\n"
        "# 避免宿主 systemd 版本差异导致用例不确定。\n"
        "verb=\"$1\"\n"
        "unit=\"$3\"\n"
        "state=\"$CCS_FAKE_SYSTEMCTL_STATE\"\n"
        "if [ -f \"$state\" ]; then\n"
        "  line=$(grep \"^$unit \" \"$state\" 2>/dev/null | head -n 1)\n"
        "  if [ -n \"$line\" ]; then\n"
        "    en=$(echo \"$line\" | awk '{print $2}')\n"
        "    ac=$(echo \"$line\" | awk '{print $3}')\n"
        "    if [ \"$verb\" = \"is-enabled\" ]; then\n"
        "      if [ \"$en\" = \"enabled\" ]; then echo enabled; exit 0; else echo disabled; exit 1; fi\n"
        "    fi\n"
        "    if [ \"$verb\" = \"is-active\" ]; then\n"
        "      if [ \"$ac\" = \"active\" ]; then echo active; exit 0; else echo inactive; exit 3; fi\n"
        "    fi\n"
        "  fi\n"
        "fi\n"
        "exit 4\n");
    chmod(sc, 0755);
    spath_release(sc);
    char *scexe = spath("bin/sc.exe");
    wfile(scexe,
        "#!/bin/sh\n"
        "# fake sc.exe（selftest_m3s_roles 专用）：query/qc 按 $CCS_FAKE_SC_STATE\n"
        "# 回答存在性；qc 另给一条 System32 下的 svchost 模板路径。\n"
        "state=\"$CCS_FAKE_SC_STATE\"\n"
        "svc=\"$2\"\n"
        "if [ \"$1\" = \"query\" ] || [ \"$1\" = \"qc\" ]; then\n"
        "  if [ -f \"$state\" ] && grep -q \"^$svc \" \"$state\" 2>/dev/null; then\n"
        "    if [ \"$1\" = \"qc\" ]; then\n"
        "      echo \"SERVICE_NAME: $svc\"\n"
        "      echo \"        BINARY_PATH_NAME       : C:\\\\Windows\\\\system32\\\\svchost.exe -k test\"\n"
        "    fi\n"
        "    exit 0\n"
        "  else\n"
        "    exit 1060\n"
        "  fi\n"
        "fi\n"
        "exit 1060\n");
    chmod(scexe, 0755);
    spath_release(scexe);
    const char *old = getenv("PATH");
    snprintf(g_old_path, sizeof(g_old_path), "%s", old ? old : "/usr/bin:/bin");
    char *np = str_fmt("%s:%s", bindir, g_old_path);
    setenv("PATH", np, 1);
    free(np);
    spath_release(bindir);
    /* P1-18：同 m2_shared——桩在 PATH 期间注入 SVC_SYSTEMD，
     * 无 systemd 环境不再假 FAIL。 */
    eng_probe_inject_svc(SVC_SYSTEMD);
}

static void remove_fakes(void)
{
    setenv("PATH", g_old_path, 1);
    unsetenv("CCS_FAKE_SYSTEMCTL_STATE");
    unsetenv("CCS_FAKE_SC_STATE");
    eng_probe_inject_clear();
}

static void set_svc_state(const char *text)
{
    char *p = spath("svcstate.txt");
    wfile(p, text);
    setenv("CCS_FAKE_SYSTEMCTL_STATE", p, 1);
    setenv("CCS_FAKE_SC_STATE", p, 1);
    spath_release(p);
}

/* ================= 1. 角色→服务映射表 ================= */

static void test_role_mapping(void)
{
    int n = -1;
    const char *const *svcs;

    svcs = win_server_role_services("DNS", &n);
    CHECK(svcs != NULL && n == 1 && strcmp(svcs[0], "DNS") == 0);
    svcs = win_server_role_services("DHCP", &n);
    CHECK(svcs != NULL && n == 1 && strcmp(svcs[0], "DHCPServer") == 0);
    svcs = win_server_role_services("Web-Server", &n);
    CHECK(svcs != NULL && n == 2 && strcmp(svcs[0], "W3SVC") == 0 &&
          strcmp(svcs[1], "WAS") == 0);
    svcs = win_server_role_services("FS-FileServer", &n);
    CHECK(svcs != NULL && n == 1 && strcmp(svcs[0], "LanmanServer") == 0);
    /* deep10 D-42：AD 不假设 DNS 必装；Print-Server 已有映射 */
    svcs = win_server_role_services("AD-Domain-Services", &n);
    CHECK(svcs != NULL && n == 5 && strcmp(svcs[0], "NTDS") == 0 &&
          strcmp(svcs[1], "KDC") == 0 && strcmp(svcs[2], "Netlogon") == 0 &&
          strcmp(svcs[3], "DFSR") == 0 &&
          strcmp(svcs[4], "KDSSVC") == 0); /* deep43 A-P2-10 补 KDSSVC */
    svcs = win_server_role_services("Print-Server", &n);
    CHECK(svcs != NULL && n == 1 && strcmp(svcs[0], "Spooler") == 0);
    svcs = win_server_role_services("No-Such-Role", &n);
    CHECK(svcs == NULL && n == 0);
    svcs = win_server_role_services(NULL, &n);
    CHECK(svcs == NULL && n == 0);
    svcs = win_server_role_services("DNS", NULL);
    CHECK(svcs != NULL && strcmp(svcs[0], "DNS") == 0);
    /* 角色名大小写不敏感 */
    svcs = win_server_role_services("dns", &n);
    CHECK(svcs != NULL && n == 1 && strcmp(svcs[0], "DNS") == 0);
    svcs = win_server_role_services("web-server", &n);
    CHECK(svcs != NULL && n == 2);

    /* 按名匹配：子串不等于命中 */
    CHECK(win_server_role_installed("DNS,DHCP,Web-Server", "DNS") == 1);
    CHECK(win_server_role_installed("DNS,DHCP,Web-Server", "DHCP") == 1);
    CHECK(win_server_role_installed("DNS,DHCP,Web-Server", "DN") == 0);
    CHECK(win_server_role_installed("DNS,DHCP,Web-Server", "AD-Domain-Services") == 0);
    CHECK(win_server_role_installed("dns", "DNS") == 1);
    CHECK(win_server_role_installed(NULL, "DNS") == 0);
    CHECK(win_server_role_installed("", "DNS") == 0);
    CHECK(win_server_role_installed("DNS DHCP", "DHCP") == 1); /* 空白分隔亦可 */
}

/* ================= 2. 事实缓存语义 ================= */

static void test_facts_cache(void)
{
    release_facts();
    /* 首次采集与二次命中：同一指针，不重新采集 */
    struct fact_set *a = facts_collect_cached();
    CHECK(a != NULL);
    struct fact_set *b = facts_collect_cached();
    CHECK(b == a);
    /* Linux 宿主：真实采集无 windows.* 键（诚实缺席） */
    if (eng_probe()->os != OS_WINDOWS) {
        CHECK(fact_get(a, "windows.roles") == NULL);
        CHECK(fact_get(a, "windows.features") == NULL);
        CHECK(fact_get(a, "os.name") != NULL);
    } else {
        g_skip += 3;
        printf("SKIP %s (Windows host: facts are real)\n", __func__);
    }
    /* inject：注入后返回注入的指针，不再重新采集 */
    struct fact_set *fake = facts_new_empty();
    facts_put(fake, "windows.roles", "DNS,DHCP");
    facts_put(fake, "windows.features", "DNS,DHCP");
    facts_cached_inject(fake);
    CHECK(facts_collect_cached() == fake);
    CHECK(fact_get(facts_collect_cached(), "windows.roles") != NULL &&
          strcmp(fact_get(facts_collect_cached(), "windows.roles"),
                 "DNS,DHCP") == 0);
    /* NULL 注入无操作 */
    facts_cached_inject(NULL);
    CHECK(facts_collect_cached() == fake);
    /* release：释放后下一次采集为新指针（重新探测） */
    facts_cached_release();
    struct fact_set *c = facts_collect_cached();
    CHECK(c != NULL && c != fake);
    CHECK(fact_get(c, "windows.roles") == NULL ||
          strcmp(fact_get(c, "windows.roles"), "DNS,DHCP") != 0);
    facts_cached_release();
    /* 二次 release 安全 */
    facts_cached_release();
    CHECK(facts_collect_cached() != NULL);
    facts_cached_release();
}

/* ================= 3. win_server_role_baseline ================= */

static void test_role_baseline(void)
{
    const struct check_item *it = find_item("win_server_role_baseline");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->id, "win_server_role_baseline") == 0);
    CHECK(strcmp(it->group, "system") == 0);
    CHECK(it->risk == RISK_MED);
    CHECK(it->scan != NULL && it->fix != NULL);
    CHECK(check_difficulty("win_server_role_baseline") == DIFF_BASE);
    CHECK(strcmp(cp_category_of("win_server_role_baseline"),
                "Miscellaneous") == 0);

    /* 事实缺失 → F_UNSUPPORTED（Linux 宿主真实事实无 windows.*） */
    cfg_reset();
    release_facts();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(scan_has_status(it, F_UNSUPPORTED, "角色事实缺失"));
    CHECK(it->fix(NULL) == 2);

    /* 未声明场景 → PASS/INFO，不误判 */
    inject_roles("DNS,DHCP", "DNS,DHCP,Web-Static-Content");
    set_cfg("[scenario]\nauthorized_users = alice\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "已安装服务器角色：DNS,DHCP"));
    CHECK(scan_has_status(it, F_PASS, "已安装服务器功能：DNS,DHCP,Web-Static-Content"));
    CHECK(scan_has_status(it, F_PASS, "INFO：未声明场景角色基线"));

    /* 必需角色三态：已安装 PASS、未安装 FAIL */
    set_cfg("[scenario]\nrequired_roles = DNS AD-Domain-Services\nprohibited_roles =\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_PASS, "场景必需角色 DNS 已安装"));
    CHECK(scan_has_status(it, F_FAIL, "场景必需角色 AD-Domain-Services 未安装"));

    /* 禁止角色：已安装 FAIL、未安装 PASS */
    set_cfg("[scenario]\nrequired_roles =\nprohibited_roles = DHCP Telnet-Server\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "禁止角色 DHCP 已安装"));
    CHECK(scan_has_status(it, F_PASS, "禁止角色 Telnet-Server 未安装"));

    /* deep27 B-P1-4：[scenario] 覆盖 EV——EV 要求 Web-Server
     * 但当轮只声明已安装的 DNS，按 scenario 判定 PASS */
    set_cfg("[scenario]\nrequired_roles = DNS\nprohibited_roles =\n"
            "[profile.effective]\n"
            "checks.win_server_role_baseline.expected_values.required_roles = Web-Server\n");
    CHECK(scan_has_status(it, F_PASS, "场景必需角色 DNS 已安装"));
    CHECK(scan_has_status(it, F_FAIL, "场景必需角色 Web-Server 未安装") == 0);

    /* features 补位：FS-FileServer 只在 features 里出现，仍算已安装。
     * （先 cfg_reset：上一用例的 [profile.effective] EV 仍在合并配置里，
     * 会优先于 [scenario] 生效。） */
    cfg_reset();
    inject_roles("DNS", "DNS,FS-FileServer");
    set_cfg("[scenario]\nrequired_roles = FS-FileServer\nprohibited_roles =\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "场景必需角色 FS-FileServer 已安装"));

    /* deep19 P2-19 audit-only fix 语义：不用 txn（NULL 安全），
     * 无 FAIL/MANUAL 返回 0；有 FAIL 返回 2。事实缺失
     * （F_UNSUPPORTED）返回 2 见上。 */
    CHECK(it->fix(NULL) == 0);
    set_cfg("[scenario]\nrequired_roles =\nprohibited_roles = DNS\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(it->fix(NULL) == 2);
    release_facts();
    cfg_reset();
}

/* ================= 4. win_server_role_services ================= */

static void test_role_services(void)
{
    const struct check_item *it = find_item("win_server_role_services");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->id, "win_server_role_services") == 0);
    CHECK(strcmp(it->group, "services") == 0);
    CHECK(it->risk == RISK_HIGH);
    CHECK(it->scan != NULL && it->fix != NULL);
    CHECK(check_difficulty("win_server_role_services") == DIFF_BASE);
    CHECK(strcmp(cp_category_of("win_server_role_services"),
                "Insecure services") == 0);

    /* 事实缺失 → F_UNSUPPORTED，fix 返回 2 */
    cfg_reset();
    release_facts();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(it->fix(NULL) == 2);

    if (eng_probe()->os != OS_LINUX) {
        g_skip += 12;
        printf("SKIP %s (fake systemctl/sc.exe 只在 Linux 宿主上有效)\n", __func__);
        return;
    }
    install_fakes();
    inject_roles("DNS,DHCP,Web-Server,AD-Domain-Services,FS-FileServer",
                 "DNS,DHCP,Web-Server,AD-Domain-Services,FS-FileServer");

    /* 全活 → PASS；DNS 只验一次（DNS 角色与 AD DS 共享） */
    set_svc_state("DNS enabled active\n"
                  "DHCPServer enabled active\n"
                  "W3SVC enabled active\n"
                  "WAS enabled active\n"
                  "LanmanServer enabled active\n"
                  "NTDS enabled active\n"
                  "KDC enabled active\n"
                  "Netlogon enabled active\n"
                  "DFSR enabled active\n"
                  "KDSSVC enabled active\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "角色 DNS 必需服务 DNS：已启用、正在运行"));
    CHECK(scan_has_status(it, F_PASS, "角色 Web-Server 必需服务 W3SVC：已启用、正在运行"));
    CHECK(scan_has_status(it, F_PASS, "角色 AD-Domain-Services 必需服务 NTDS：已启用、正在运行"));
    CHECK(scan_count_status(it, F_PASS) == 10); /* 10 个去重后服务（deep43 补 KDSSVC） */
    {
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn(it->id, 1, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 2);
            CHECK(txn_action_count(t) == 0);
            txn_free(t);
        }
        txn_round_end(rd);
    }

    /* 停用 → FAIL；fix dry-run 只排队 ENABLE/START，dry commit 成功 */
    set_svc_state("DNS disabled inactive\n"
                  "DHCPServer enabled active\n"
                  "W3SVC enabled active\n"
                  "WAS enabled active\n"
                  "LanmanServer enabled active\n"
                  "NTDS enabled active\n"
                  "KDC enabled active\n"
                  "Netlogon enabled active\n"
                  "DFSR enabled active\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "角色 DNS 必需服务 DNS 未启用或未安装"));
    CHECK(scan_has_status(it, F_PASS, "角色 DHCP 必需服务 DHCPServer：已启用、正在运行"));
    {
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn(it->id, 1, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 0);
            CHECK(txn_action_count(t) == 2); /* ENABLE DNS + START DNS */
            CHECK(txn_commit(t) == 0);
            txn_free(t);
        }
        txn_round_end(rd);
    }

    /* 已启用但未运行 → FAIL 未运行；fix 只排队 START */
    set_svc_state("DNS enabled inactive\n"
                  "DHCPServer enabled active\n"
                  "W3SVC enabled active\n"
                  "WAS enabled active\n"
                  "LanmanServer enabled active\n"
                  "NTDS enabled active\n"
                  "KDC enabled active\n"
                  "Netlogon enabled active\n"
                  "DFSR enabled active\n");
    CHECK(scan_status(it) == F_FAIL);
    CHECK(scan_has_status(it, F_FAIL, "角色 DNS 必需服务 DNS 已启用但未运行"));
    {
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn(it->id, 1, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 0);
            CHECK(txn_action_count(t) == 1); /* 仅 START DNS */
            CHECK(txn_commit(t) == 0);
            txn_free(t);
        }
        txn_round_end(rd);
    }

    /* 未在状态文件中的服务：fake systemctl 透传真实 systemctl——本机无
     * 此单元时 rc=4 → eng_service 返回 -1 → WARN 不可判定，不误判 FAIL。
     * （systemd 缺失的宿主同样 -1，走同一分支。） */
    set_svc_state("DNS enabled active\n");
    CHECK(scan_has_status(it, F_WARN, "无法判定"));

    /* 无映射角色 INFO 跳过，不影响总体（Print-Server 自 deep10 D-42
     * 起已有 Spooler 映射，改用无映射角色名） */
    inject_roles("DNS,No-Such-Role", "DNS,No-Such-Role");
    set_svc_state("DNS enabled active\n");
    CHECK(scan_status(it) == F_PASS);
    CHECK(scan_has_status(it, F_PASS, "无内置服务映射"));
    CHECK(scan_has_status(it, F_PASS, "No-Such-Role"));

    remove_fakes();
    release_facts();
    cfg_reset();
}

/* ================= 5. win_dangerous_services 豁免 ================= */

static void test_danger_exemption(void)
{
    const struct check_item *it = find_item("win_dangerous_services");
    CHECK(it != NULL);
    if (!it) return;

    if (eng_probe()->os != OS_LINUX) {
        g_skip += 10;
        printf("SKIP %s (fake systemctl 只在 Linux 宿主上有效)\n", __func__);
        return;
    }
    install_fakes();
    cfg_reset();
    set_cfg("[windows.services]\n"
            "deny_services = DNS RemoteRegistry\n"
            "business_allowlist =\n"
            "[scenario]\nauthorized_users = alice\n");
    set_svc_state("DNS enabled active\nRemoteRegistry enabled active\n");

    /* 角色必需服务豁免（INFO），非角色危险服务仍 FAIL */
    inject_roles("DNS", "DNS");
    CHECK(scan_status(it) == F_FAIL); /* RemoteRegistry 仍 FAIL */
    CHECK(scan_has_status(it, F_PASS, "豁免危险服务判定"));
    CHECK(scan_has_status(it, F_PASS, "已安装角色 DNS 的必需服务"));
    CHECK(scan_has_status(it, F_FAIL, "危险服务 RemoteRegistry"));
    CHECK(scan_has_status(it, F_FAIL, "危险服务 DNS") == 0);
    /* fix 同样跳过豁免服务：只对 RemoteRegistry 排队 STOP/DISABLE/MASK */
    {
        struct txn_round *rd = NULL;
        struct txn *t = mk_txn(it->id, 1, &rd);
        CHECK(t != NULL);
        if (t) {
            CHECK(it->fix(t) == 0);
            CHECK(txn_action_count(t) == 3);
            CHECK(txn_commit(t) == 0);
            txn_free(t);
        }
        txn_round_end(rd);
    }

    /* 对照：角色未安装 → 不豁免，照常 FAIL */
    inject_roles("DHCP", "DHCP");
    CHECK(scan_has_status(it, F_FAIL, "危险服务 DNS"));
    CHECK(scan_has_status(it, F_PASS, "豁免危险服务判定") == 0);

    /* prohibited 角色不豁免 */
    inject_roles("DNS", "DNS");
    set_cfg("[scenario]\nprohibited_roles = DNS\n");
    CHECK(scan_has_status(it, F_FAIL, "危险服务 DNS"));

    /* required 优先于 prohibited：同列 required 与 prohibited 时仍豁免 */
    set_cfg("[scenario]\nrequired_roles = DNS\nprohibited_roles = DNS\n");
    CHECK(scan_has_status(it, F_PASS, "豁免危险服务判定"));
    CHECK(scan_has_status(it, F_FAIL, "危险服务 DNS") == 0);

    /* 业务白名单仍优先（既有语义不回归）：DNS 进白名单后同样豁免，
     * 但文案为白名单分支 */
    set_cfg("[windows.services]\n"
            "deny_services = DNS RemoteRegistry\n"
            "business_allowlist = DNS\n"
            "[scenario]\nrequired_roles =\nprohibited_roles =\n");
    CHECK(scan_has_status(it, F_PASS, "服务 DNS 在业务白名单内，豁免"));

    remove_fakes();
    release_facts();
    cfg_reset();
}

/* ================= 6. win_server_role_hardening ================= */

static void test_hardening_parsers(void)
{
    char buf[1024];
    char grant[256];

    /* sc qc：带参数、带引号、无 BINARY_PATH_NAME 三态 */
    CHECK(win_server_parse_sc_qc_path(
              "SERVICE_NAME: DNS\n"
              "        BINARY_PATH_NAME       : C:\\Windows\\system32\\dns.exe\n",
              buf, sizeof(buf)) == 0 &&
          strcmp(buf, "C:\\Windows\\system32\\dns.exe") == 0);
    CHECK(win_server_parse_sc_qc_path(
              "        BINARY_PATH_NAME       : C:\\Windows\\system32\\svchost.exe -k DHCPServer\n",
              buf, sizeof(buf)) == 0 &&
          strcmp(buf, "C:\\Windows\\system32\\svchost.exe") == 0);
    CHECK(win_server_parse_sc_qc_path(
              "        BINARY_PATH_NAME       : \"C:\\Program Files\\App\\svc.exe\" -arg\n",
              buf, sizeof(buf)) == 0 &&
          strcmp(buf, "C:\\Program Files\\App\\svc.exe") == 0);
    CHECK(win_server_parse_sc_qc_path("SERVICE_NAME: DNS\n", buf, sizeof(buf)) == -1);
    CHECK(win_server_parse_sc_qc_path(NULL, buf, sizeof(buf)) == -1);

    /* 系统路径判定：System32/SysWOW64/Program Files 为真，其余为假 */
    CHECK(win_server_path_is_system("C:\\Windows\\System32\\dns.exe", "C:\\Windows") == 1);
    CHECK(win_server_path_is_system("c:\\windows\\system32\\svchost.exe", NULL) == 1);
    CHECK(win_server_path_is_system("C:\\Windows\\SysWOW64\\x.exe", "C:\\Windows") == 1);
    CHECK(win_server_path_is_system("C:\\Program Files\\App\\svc.exe", NULL) == 1);
    CHECK(win_server_path_is_system("C:\\Program Files (x86)\\App\\svc.exe", NULL) == 1);
    CHECK(win_server_path_is_system("%SystemRoot%\\System32\\x.exe", NULL) == 1);
    CHECK(win_server_path_is_system("C:\\Temp\\evil.exe", "C:\\Windows") == 0);
    CHECK(win_server_path_is_system("D:\\evil.exe", "C:\\Windows") == 0);
    CHECK(win_server_path_is_system("C:\\Windows\\evil.exe", "C:\\Windows") == 0);
    CHECK(win_server_path_is_system(NULL, NULL) == 0);
    /* 变异：System32 改 Temp 即翻转 verdict */
    CHECK(win_server_path_is_system("C:\\Windows\\System32\\dns.exe", "C:\\Windows") == 1);
    CHECK(win_server_path_is_system("C:\\Temp\\dns.exe", "C:\\Windows") == 0);

    /* 仅逗号分隔的清单匹配：条目可含空格（IIS 站点名）；空白分隔的
     * csv_has 会把 "Default Web Site" 拆散而误判，此处是回归锁 */
    CHECK(win_server_list_has("Default Web Site", "Default Web Site") == 1);
    CHECK(win_server_list_has("Default Web Site,My Site", "My Site") == 1);
    CHECK(win_server_list_has("Default Web Site,My Site", "Default Web Site") == 1);
    CHECK(win_server_list_has("Default Web Site", "Default") == 0);
    CHECK(win_server_list_has("Default Web Site", "Web Site") == 0);
    CHECK(win_server_list_has("DefaultAppPool,Other Pool", "Other Pool") == 1);
    CHECK(win_server_list_has("DefaultAppPool", "DefaultAppPool") == 1);
    CHECK(win_server_list_has(NULL, "x") == 0);
    CHECK(win_server_list_has("", "x") == 0);
    CHECK(win_server_list_has("default web site", "Default Web Site") == 1);

    /* IIS 名单：SITE/POOL 前缀区分，空行与无关行跳过 */
    {
        char **names = NULL;
        int n = win_server_parse_iis_names(
            "SITE=Default Web Site|STATE=Started\r\n"
            "SITE=Evil Site|STATE=Started\r\n"
            "POOL=DefaultAppPool|STATE=Started\r\n", "SITE", &names);
        CHECK(n == 2);
        CHECK(names && strcmp(names[0], "Default Web Site") == 0 &&
              strcmp(names[1], "Evil Site") == 0);
        for (int i = 0; i < n; i++) free(names[i]);
        free(names);
        n = win_server_parse_iis_names(
            "SITE=Default Web Site|STATE=Started\r\n"
            "POOL=DefaultAppPool|STATE=Started\r\n", "POOL", &names);
        CHECK(n == 1);
        CHECK(names && strcmp(names[0], "DefaultAppPool") == 0);
        for (int i = 0; i < n; i++) free(names[i]);
        free(names);
        n = win_server_parse_iis_names("", "SITE", &names);
        CHECK(n == 0 && names == NULL);
    }

    /* WMI：绑定计数 + 可疑消费者判定；变异命令行即翻转 */
    {
        int nb = -1, ns = -1;
        char bad[512];
        CHECK(win_server_parse_wmi(
                  "BIND=//./root/subscription:__EventFilter.Name=\"F1\"=>//./root/subscription:CommandLineEventConsumer.Name=\"C1\"\n"
                  "CONSUMER=CommandLineEventConsumer|CMD=powershell -enc aGVsbG8=\n",
                  &nb, &ns, bad, sizeof(bad)) == 0);
        CHECK(nb == 1 && ns == 1 && bad[0] != '\0');
        CHECK(win_server_parse_wmi(
                  "BIND=//./root/subscription:__EventFilter.Name=\"F1\"=>//./root/subscription:CommandLineEventConsumer.Name=\"C1\"\n"
                  "CONSUMER=CommandLineEventConsumer|CMD=C:\\Windows\\System32\\wbem\\unsecapp.exe\n",
                  &nb, &ns, bad, sizeof(bad)) == 0);
        CHECK(nb == 1 && ns == 0);
        CHECK(win_server_parse_wmi("", &nb, &ns, bad, sizeof(bad)) == 0);
        CHECK(nb == 0 && ns == 0);
        CHECK(win_server_parse_wmi(NULL, &nb, &ns, bad, sizeof(bad)) == -1);
        /* 变异：powershell 改 notepad → 不再可疑 */
        CHECK(win_server_parse_wmi(
                  "CONSUMER=CommandLineEventConsumer|CMD=notepad.exe\n",
                  &nb, &ns, bad, sizeof(bad)) == 0);
        CHECK(ns == 0);
    }

    /* 事件日志列出：精确行匹配、大小写不敏感 */
    CHECK(win_server_log_listed("System\nSecurity\nDNS Server\n", "DNS Server") == 1);
    CHECK(win_server_log_listed("System\nSecurity\nDNS Server\n", "Directory Service") == 0);
    CHECK(win_server_log_listed("dns server\n", "DNS Server") == 1);
    CHECK(win_server_log_listed("", "DNS Server") == 0);

    /* icacls：只有 (F)/(M) 授给宽主体才算过宽 */
    CHECK(win_server_parse_icacls_wide(
              "C:\\Windows\\System32\\dns NT AUTHORITY\\SYSTEM:(F)\n"
              "                         Everyone:(F)\n",
              grant, sizeof(grant)) == 1);
    CHECK(win_server_parse_icacls_wide(
              "C:\\Windows\\System32\\dns BUILTIN\\Users:(RX)\n"
              "                         BUILTIN\\Administrators:(F)\n",
              grant, sizeof(grant)) == 0);
    CHECK(win_server_parse_icacls_wide(
              "C:\\Windows\\NTDS NT AUTHORITY\\Authenticated Users:(M)\n",
              grant, sizeof(grant)) == 1);
    CHECK(win_server_parse_icacls_wide(
              "C:\\Windows\\NTDS NT AUTHORITY\\SYSTEM:(F)\n",
              grant, sizeof(grant)) == 0);
    /* 变异：(F) 改 (RX) 即翻转 */
    CHECK(win_server_parse_icacls_wide("Everyone:(RX)\n", grant, sizeof(grant)) == 0);
    CHECK(win_server_parse_icacls_wide("Everyone:(F)\n", grant, sizeof(grant)) == 1);
}

static void test_role_hardening(void)
{
    const struct check_item *it = find_item("win_server_role_hardening");
    CHECK(it != NULL);
    if (!it) return;
    CHECK(strcmp(it->id, "win_server_role_hardening") == 0);
    CHECK(strcmp(it->group, "security") == 0);
    CHECK(it->risk == RISK_HIGH);
    CHECK(it->scan != NULL && it->fix != NULL);
    CHECK(check_difficulty("win_server_role_hardening") == DIFF_DEEP);
    CHECK(strcmp(cp_category_of("win_server_role_hardening"), "Malware") == 0);

    /* 事实缺失 → F_UNSUPPORTED，fix 恒返回 2 */
    cfg_reset();
    release_facts();
    CHECK(scan_status(it) == F_UNSUPPORTED);
    CHECK(it->fix(NULL) == 2);

    /* Linux 宿主 + fake 角色：PS/sc/wevtutil/icacls 均缺失，各面只 WARN
     * 不 FAIL（定义形态的报警）；总体 WARN；fix 恒返回 2。 */
    inject_roles("DNS,Web-Server", "DNS,Web-Server");
    CHECK(scan_status(it) == F_WARN);
    CHECK(scan_count_status(it, F_FAIL) == 0);
    CHECK(scan_has_status(it, F_WARN, "无法枚举 IIS 站点"));
    CHECK(scan_has_status(it, F_WARN, "无法枚举 IIS 应用池"));
    CHECK(scan_has_status(it, F_WARN, "无法查询服务"));
    CHECK(scan_has_status(it, F_WARN, "无法查询 WMI 事件订阅"));
    CHECK(scan_has_status(it, F_WARN, "无法列出事件日志"));
    CHECK(scan_has_status(it, F_WARN, "无法确定系统目录"));
    CHECK(it->fix(NULL) == 2);

    /* 无 Web-Server 时 IIS 面不适用（INFO），其余面仍审计 */
    inject_roles("DNS", "DNS");
    CHECK(scan_has_status(it, F_PASS, "未安装 Web-Server 角色，IIS 站点/应用池面不适用"));
    CHECK(scan_has_status(it, F_WARN, "无法查询 WMI 事件订阅"));

    test_hardening_parsers();
    release_facts();
    cfg_reset();
}

/* ================= 7. 真实模板 ================= */

static int load_server_templates(void)
{
    char path[PATH_MAX];
    cfg_reset();
    snprintf(path, sizeof(path), "%s/win11.conf", m3s_roles_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/windows-server.conf",
             m3s_roles_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    snprintf(path, sizeof(path), "%s/cp-winsrv.conf", m3s_roles_profiles_dir());
    if (cfg_load(path) != 0) return 0;
    if (profile_build_candidates() != 0) return 0;
    return 1;
}

static int profile_has_enabled(const struct profile *pr, const char *id)
{
    for (int i = 0; i < pr->n_enabled; i++)
        if (strcmp(pr->enabled[i], id) == 0) return 1;
    return 0;
}

static const char *profile_ev(const struct profile *pr, const char *check,
                              const char *key)
{
    for (int i = 0; i < pr->n_ev; i++)
        if (strcmp(pr->ev_check[i], check) == 0 &&
            strcmp(pr->ev_key[i], key) == 0)
            return pr->ev_val[i];
    return NULL;
}

static const char *profile_ov(const struct profile *pr, const char *check)
{
    for (int i = 0; i < pr->n_ov; i++)
        if (strcmp(pr->ov_check[i], check) == 0) return pr->ov_val[i];
    return NULL;
}

static void test_templates(void)
{
    CHECK(load_server_templates());
    const struct profile *base = profile_find("windows-server");
    const struct profile *cp = profile_find("cp-winsrv");
    const struct profile *w11 = profile_find("win11");
    CHECK(base != NULL && cp != NULL && w11 != NULL);
    if (!base || !cp || !w11) return;

    /* 注册表：Windows 合并表 78 项（共享 20 + 角色 3 + M4-A 批 A 8 + M5-A 批 B 8，B2 新增 win_required_software + 全补 23） */
    int n = 0;
    const struct check_item *all = registry_platform_all("windows", &n);
    CHECK(n == 79);
    CHECK(find_item("win_server_role_baseline") != NULL);
    CHECK(find_item("win_server_role_services") != NULL);
    CHECK(find_item("win_server_role_hardening") != NULL);
    CHECK(registry_builtin_id_exists("win_server_role_baseline") == 1);
    CHECK(registry_builtin_id_exists("win_server_role_services") == 1);
    CHECK(registry_builtin_id_exists("win_server_role_hardening") == 1);
    CHECK(registry_check_unique_ids() == 0);

    /* windows-server：启用全集 78 项（deep12 B-P1-2，含批 A/B/全补） */
    static const char *const win_a_only[] = {
        "win_forensics_files", "win_media_files", "win_group_membership",
        "win_account_password_state", "win_required_services",
        "win_startup_folder", "win_screen_lock", "win_optional_features",
    };
    /* M5-A 批 B 7 项同样只进 win11，不进 windows-server；win_required_software 自 deep9 P2-41 起进 windows-server。 */
    static const char *const win_b_only[] = {
        "win_installed_apps", "win_service_baseline", "win_process_listeners",
        "win_windows_update_scan", "win_file_acl", "win_firewall_rules",
        "win_browser_policies",
    };
    /* 全补 23 项同样只进 win11，不进 windows-server。 */
    static const char *const win_full_only[] = {
        "win_scenario_baseline", "win_proxy_hosts_policy",
        "wdigest", "anon_access", "remote_registry", "autoplay",
        "smartscreen", "remote_assist", "ps_logging", "print_hardening",
        "firewall_logging", "eventlog_retention", "interactive_logon",
        "smb_signing", "lsass_ppl", "vbs_credguard", "asr_rules",
        "bitlocker_status", "user_rights", "winrm_hardening",
        "defender_hardening", "win_wmi_persistence", "win_ifeo_hijack",
    };
    CHECK(base->n_enabled == n - 3); /* deep15 P0-3 */
    for (int i = 0; i < n; i++) {
        int is_win_a = 0, is_win_b = 0, is_full = 0;
        for (size_t j = 0; j < sizeof(win_a_only) / sizeof(win_a_only[0]); j++)
            if (strcmp(all[i].id, win_a_only[j]) == 0) is_win_a = 1;
        for (size_t j = 0; j < sizeof(win_b_only) / sizeof(win_b_only[0]); j++)
            if (strcmp(all[i].id, win_b_only[j]) == 0) is_win_b = 1;
        for (size_t j = 0; j < sizeof(win_full_only) / sizeof(win_full_only[0]); j++)
            if (strcmp(all[i].id, win_full_only[j]) == 0) is_full = 1;
        (void)is_win_a; (void)is_win_b; (void)is_full;
        if (strcmp(all[i].id, "win_cis_baseline") == 0 ||
            strcmp(all[i].id, "win_audit_policy") == 0 ||
            strcmp(all[i].id, "user_rights") == 0)
            CHECK(!profile_has_enabled(base, all[i].id));
        else
            CHECK(profile_has_enabled(base, all[i].id));
    }
    CHECK(profile_has_enabled(base, "win_server_role_baseline"));
    CHECK(profile_has_enabled(base, "win_server_role_services"));
    CHECK(profile_has_enabled(base, "win_server_role_hardening"));
    CHECK(base->n_ev == 0); /* 底座不写 EV */
    CHECK(profile_chain_len(base) == 1);
    CHECK(base->fix_tier && strcmp(base->fix_tier, "base") == 0);

    /* win11：共享 20 项 + 批 A 8 项 + 批 B 8 项 + 全补 23 项 = 59 项，不含角色项（设计 §3.7） */
    CHECK(w11->n_enabled == n - 19);
    for (int i = 0; i < n; i++) {
        int is_role = strncmp(all[i].id, "win_server_", 11) == 0;
        if (is_role)
            CHECK(!profile_has_enabled(w11, all[i].id));
        else
            CHECK(profile_has_enabled(w11, all[i].id));
    }

    /* cp-winsrv：启用集与底座一致；EV 11 条（角色 4 + scenario 七槽）；
     * override 17 条（角色 3 + deep12 B-P1-2 镜像 cp-win11 的 14 条） */
    CHECK(cp->n_enabled == base->n_enabled);
    for (int i = 0; i < base->n_enabled; i++)
        CHECK(profile_has_enabled(cp, base->enabled[i]));
    CHECK(cp->n_ev == 19); /* deep14 +8 EV (cp-winsrv) */
    CHECK(profile_ev(cp, "win_server_role_baseline", "required_roles") != NULL);
    CHECK(profile_ev(cp, "win_server_role_baseline", "prohibited_roles") != NULL);
    /* 模板出厂值留空 = 未声明（空值与未设置等价） */
    CHECK(profile_ev(cp, "win_server_role_baseline", "required_roles")[0] == '\0');
    CHECK(profile_ev(cp, "win_server_role_baseline", "prohibited_roles")[0] == '\0');
    const char *sites = profile_ev(cp, "win_server_role_hardening", "allowed_iis_sites");
    const char *pools = profile_ev(cp, "win_server_role_hardening", "allowed_app_pools");
    CHECK(sites && strcmp(sites, "Default Web Site") == 0);
    CHECK(pools && strcmp(pools, "DefaultAppPool") == 0);
    CHECK(cp->n_ov == 22); /* deep16 -2 rights overrides */
    CHECK(profile_ov(cp, "win_server_role_baseline") &&
          strcmp(profile_ov(cp, "win_server_role_baseline"), "audit-only") == 0);
    CHECK(profile_ov(cp, "win_server_role_services") &&
          strcmp(profile_ov(cp, "win_server_role_services"), "cp-core") == 0);
    CHECK(profile_ov(cp, "win_server_role_hardening") &&
          strcmp(profile_ov(cp, "win_server_role_hardening"), "audit-only") == 0);

    /* fix 序：角色服务在服务组、加固在日志组、基线在系统余项组 */
    int s_idx = registry_fix_order_index("win_server_role_services");
    int h_idx = registry_fix_order_index("win_server_role_hardening");
    int b_idx = registry_fix_order_index("win_server_role_baseline");
    CHECK(s_idx < 1000 && h_idx < 1000 && b_idx < 1000);
    CHECK(s_idx < h_idx);
    CHECK(s_idx < registry_fix_order_index("win_auto_update"));
}

/* ---- 入口 ---- */

void run_m3s_roles_selftests(void)
{
    char tmpl[] = "/tmp/ccs-selftest-roles-XXXXXX";
    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "selftest_m3s_roles: mkdtemp failed\n");
        g_fail++;
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    g_devnull = fopen("/dev/null", "w");
    if (!g_devnull) g_devnull = stderr;

    g_pass = 0; g_fail = 0; g_skip = 0;
    test_role_mapping();
    test_facts_cache();
    test_role_baseline();
    test_role_services();
    test_danger_exemption();
    test_role_hardening();
    test_templates();
    cfg_reset();
    release_facts();
    if (g_devnull != stderr) fclose(g_devnull);
    printf("m3s_roles selftest: %d PASS, %d FAIL, %d SKIP\n",
           g_pass, g_fail, g_skip);
    rm_rf(g_sandbox);
}
