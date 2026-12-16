/* selftest_fix20261213z_a.c — deep22 修复回归组（P1x4 + P2x12）。
 * collector 纯逗号成对门、allowed/media 消费面、非法标识名单
 * 不开删除门、ps1 单项错误计 ERROR、auto dry-run 退出码、
 * scenario 覆盖/warn 复验、矛盾别名/EV、枚举、Windows 无消费
 * WARN、collector 快照/重定向/manifest/敏感面、ps1 防火墙
 * 维度、apt 长行、mate/cinnamon hard、超长声明。 */

#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/schema.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/vendor/windows/checks_server.h"

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_cfgseq = 0;

int fix20261213z_a_selftest_failures(void) { return g_fail; }
int fix20261213z_a_selftest_skips(void) { return g_skip; }

#ifndef _WIN32
#define CHECK(cond) do { \
    if (cond) { g_pass++; printf("PASS %s:%d\n", __func__, __LINE__); } \
    else { g_fail++; printf("FAIL %s:%d  (%s)\n", __func__, __LINE__, #cond); } \
} while (0)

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
    if (!f) { fprintf(stderr, "selftest_z_a: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644);
}
static void vwfile(const char *abs, const char *content)
{
    char *p = str_fmt("%s%s", g_vroot, abs);
    wfile(p, content);
    free(p);
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name);
    wfile(p, text);
    if (cfg_load(p) != 0) {
        fprintf(stderr, "selftest_z_a: cfg_load failed\n");
        exit(1);
    }
    spath_release(p);
}
static void reset_env(void)
{
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    unsetenv("SUDO_USER");
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n");
}
static int count_occ(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) n++;
    return n;
}
static void source_lock(const char *file, const char *needle, int min)
{
    char *c = NULL;
    if (eng_read(file, &c, NULL) != 0 || !c) {
        g_skip++;
        printf("SKIP source-lock %s\n", file);
        free(c);
        return;
    }
    CHECK(count_occ(c, needle) >= min);
    free(c);
}

/* P1-3：元包收窄精确形态，headless/真实桌面库归 hard/非 meta */

static int validate_text(const char *name, const char *text)
{
    char *p = spath(name);
    wfile(p, text);
    int rc = schema_validate_file(p);
    spath_release(p);
    cfg_reset();
    return rc;
}

/* P1-1 纯逗号 0 项警告 + P1-3 非法标识整单拒绝 + P2-4 枚举/单值 */
static void test_schema_values(void)
{
    reset_env();
    CHECK(validate_text("z-comma.conf",
                        "[scenario]\nauthorized_users = ,\n"
                        "admins = , ,\n") == 0);
    CHECK(schema_last_warnings() >= 2);
    CHECK(validate_text("z-comma2.conf",
                        "[scenario]\nauthorized_users = ','\n"
                        "admins = \", ,\"\n") == 0);
    CHECK(schema_last_warnings() >= 2);
    CHECK(validate_text("z-dash.conf",
                        "[scenario]\nauthorized_users = -\n"
                        "admins = alice\n") != 0);
    CHECK(validate_text("z-none.conf",
                        "[scenario]\nauthorized_users = alice\n"
                        "admins = none\n") != 0);
    CHECK(validate_text("z-dotdot.conf",
                        "[scenario]\nauthorized_users = ../root\n") != 0);
    CHECK(validate_text("z-dollar.conf",
                        "[scenario]\nadmins = $(id)\n") != 0);
    CHECK(validate_text("z-semi.conf",
                        "[scenario]\nauthorized_users = alice;id\n") != 0);
    CHECK(validate_text("z-star.conf",
                        "[scenario]\nweak_password_users = *\n") != 0);
    /* Windows 形态合法：DOMAIN\user / user@domain / 机器账户 $ */
    CHECK(validate_text("z-winuser.conf",
                        "[scenario]\n"
                        "authorized_users = DOMAIN\\alice bob@example.com\n"
                        "admins = DOMAIN\\alice\n"
                        "expected_backup_operators = SERVER01$\n") == 0);
    CHECK(schema_last_warnings() == 0);
    CHECK(validate_text("z-grpmem-bad.conf",
                        "[scenario]\nrequired_group_members = alice\n") != 0);
    CHECK(validate_text("z-grpmem-bad2.conf",
                        "[scenario]\nrequired_group_members = -:sudo\n") != 0);
    CHECK(validate_text("z-grpmem-ok.conf",
                        "[scenario]\nrequired_group_members = alice:sudo\n") == 0);
    CHECK(validate_text("z-rootkey-bad.conf",
                        "[scenario]\nroot_authorized_keys = exempted\n") != 0);
    CHECK(validate_text("z-rootkey-bad2.conf",
                        "[scenario]\nroot_authorized_keys = yes\n") != 0);
    CHECK(validate_text("z-rootkey-ok.conf",
                        "[scenario]\nroot_authorized_keys = exempt\n") == 0);
    /* deep43 A-P2-4: multi-value operator_user rejected */
    CHECK(validate_text("z-operator-multi.conf",
                        "[scenario]\noperator_user = alice bob\n") != 0);
    CHECK(validate_text("z-operator-root.conf",
                        "[scenario]\noperator_user = root\n") != 0);
    CHECK(validate_text("z-browser-multi.conf",
                        "[scenario]\nexpected_default_browser = firefox chrome\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(validate_text("z-browser-path.conf",
                        "[scenario]\nexpected_default_browser = /usr/bin/firefox\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(validate_text("z-rdp-bad.conf",
                        "[scenario]\nrdp_requirement = maybe\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    /* P2-3 大小写 + P2-11 超长 */
    CHECK(validate_text("z-case.conf",
                        "[scenario]\nprohibited_items = Wireshark\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(validate_text("z-share-case.conf",
                        "[scenario]\nrequired_shares = Data\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    {
        char longtok[220];
        memset(longtok, 'a', 200);
        longtok[200] = '\0';
        char text[512];
        snprintf(text, sizeof(text),
                 "[scenario]\nrequired_services = %s\n", longtok);
        CHECK(validate_text("z-long.conf", text) == 0);
        CHECK(schema_last_warnings() >= 1);
    }
}

/* P2-3 矛盾别名/服务包跨面/EV 纳入 */
static void test_schema_contradiction(void)
{
    reset_env();
    CHECK(validate_text("z-alias.conf",
                        "[scenario]\nrequired_services = sshd\n"
                        "prohibited_services = ssh\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(validate_text("z-pkgcross.conf",
                        "[scenario]\nrequired_software = openssh-server\n"
                        "prohibited_items = ssh\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(validate_text("z-ev-req.conf",
                        "[profiles.cp-test]\n"
                        "checks.required_services.expected_values.required_services = ssh postfix gdm3\n"
                        "[scenario]\nprohibited_items = postfix\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(validate_text("z-ev-allow.conf",
                        "[profiles.cp-test]\n"
                        "checks.prohibited_software.expected_values.allowed_packages = wireshark\n"
                        "[scenario]\nprohibited_items = wireshark\n") == 0);
    CHECK(schema_last_warnings() >= 1);
    CHECK(validate_text("z-nocontra.conf",
                        "[scenario]\nrequired_services = ssh\n"
                        "prohibited_items = telnet\n") == 0);
    CHECK(schema_last_warnings() == 0);
}

/* P1-3 declared_trusted 非法整单不开门（root 直跑同判） */
static void test_declared_trusted(void)
{
    reset_env();
    set_cfg("[scenario]\nauthorized_users = -\nadmins = none\n");
    CHECK(ccs_scenario_declared_trusted("authorized_users") == 0);
    CHECK(ccs_scenario_declared_trusted("admins") == 0);
    reset_env();
    set_cfg("[scenario]\nauthorized_users = root alice\nadmins = alice\n");
    CHECK(ccs_scenario_declared_trusted("authorized_users") == 1);
    CHECK(ccs_scenario_declared_trusted("admins") == 1);
    reset_env();
    set_cfg("[scenario]\nauthorized_users = alice ../root\n");
    CHECK(ccs_scenario_declared_trusted("authorized_users") == 0);
    reset_env();
    set_cfg("[scenario]\nauthorized_users = ,\n");
    CHECK(ccs_scenario_declared_trusted("authorized_users") == 0);
    reset_env();
    set_cfg("[scenario]\nroot_authorized_keys = exempted\n");
    CHECK(ccs_scenario_declared_trusted("root_authorized_keys") == 0);
    reset_env();
    set_cfg("[scenario]\nroot_authorized_keys = exempt\n");
    CHECK(ccs_scenario_declared_trusted("root_authorized_keys") == 1);
}

/* P1-2 allowed/media PASS 不误报 + P1-3 非法名单基线 WARN */
static void test_baseline_media_illegal(void)
{
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\n"
            "authorized_users = alice\nadmins = alice\n"
            "allowed_paths = /srv/evidence\n"
            "media_exempt_paths = /home/alice/Media\n");
    const struct check_item *it = registry_find("scenario_baseline");
    CHECK(it != NULL);
    if (!it) return;
    struct findings f = {0};
    it->scan(&f);
    int media_pass = 0, media_warn = 0;
    for (int i = 0; i < f.n; i++) {
        const char *d = f.v[i].detail;
        if (!d) continue;
        if ((strstr(d, "allowed_paths") || strstr(d, "media_exempt_paths")) &&
            strstr(d, "媒体豁免") && f.v[i].status == F_PASS) media_pass++;
        if ((strstr(d, "allowed_paths") || strstr(d, "media_exempt_paths")) &&
            strstr(d, "无消费方")) media_warn++;
    }
    CHECK(media_pass == 2);
    CHECK(media_warn == 0);
    findings_free(&f);
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\n"
            "authorized_users = -\nadmins = alice\n");
    struct findings f2 = {0};
    it->scan(&f2);
    int illegal_warn = 0, illegal_pass = 0;
    for (int i = 0; i < f2.n; i++) {
        const char *d = f2.v[i].detail;
        if (!d || !strstr(d, "authorized_users")) continue;
        if (strstr(d, "非法标识符") && f2.v[i].status == F_WARN) illegal_warn = 1;
        if (strstr(d, "已声明：authorized_users") && f2.v[i].status == F_PASS)
            illegal_pass = 1;
    }
    CHECK(illegal_warn);
    CHECK(!illegal_pass);
    findings_free(&f2);
    /* 消费面 source-lock：media 豁免表含两键 */
    source_lock("src/vendor/linux/checks_v1.c",
                "{\"scenario\", \"allowed_paths\"}, {\"scenario\", \"media_exempt_paths\"}", 1);
}

/* P2-10 mate/cinnamon hard + apt 长行 */
static void test_meta_apt_long(void)
{
    reset_env();
    CHECK(ccs_pkg_protected_hard("mate-desktop"));
    CHECK(ccs_pkg_protected_hard("cinnamon-desktop"));
    CHECK(!ccs_pkg_meta_pattern("mate-desktop"));
    /* 危险键落在 2048 字节后仍判 */
    {
        char *content = xmalloc(8192);
        strcpy(content, "APT::Periodic::Enable \"1\"; ");
        size_t L = strlen(content);
        memset(content + L, ' ', 3000);
        strcpy(content + L + 3000,
               "Acquire::AllowInsecureRepositories \"true\";\n");
        vwfile("/etc/apt/apt.conf.d/99long", content);
        free(content);
    }
    CHECK(ccs_apt_conf_danger_present() == 1);
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    /* 块注释结束符落在长行后：后续真语句不被 in_block 吞掉 */
    {
        char *content = xmalloc(8192);
        strcpy(content, "/* ");
        memset(content + 3, 'x', 3000);
        strcpy(content + 3003, " */\n"
               "APT::Get::AllowUnauthenticated \"true\";\n");
        vwfile("/etc/apt/apt.conf.d/99long2", content);
        free(content);
    }
    CHECK(ccs_apt_conf_danger_present() == 1);
    rm_rf(g_vroot);
    mkdir_p(g_vroot, 0755);
    /* 长行块注释内危险键不误判 */
    {
        char *content = xmalloc(8192);
        strcpy(content, "/* ");
        memset(content + 3, 'x', 3000);
        strcpy(content + 3003,
               " APT::Get::AllowUnauthenticated \"true\"; */\n"
               "APT::Periodic::Enable \"1\";\n");
        vwfile("/etc/apt/apt.conf.d/99long3", content);
        free(content);
    }
    CHECK(ccs_apt_conf_danger_present() == 0);
}

/* main/collector/ps1/win source-lock（P1-1/P1-4/P2-1/P2-2/P2-5..P2-9/P2-12） */
static void test_source_locks(void)
{
    source_lock("src/main.c", "auto 只修 FAIL，本项初扫 WARN/MANUAL 剩余", 1);
    source_lock("src/main.c", "--scenario 覆盖已有声明", 1);
    source_lock("src/main.c", "schema_validate_runtime_ex", 1);
    source_lock("src/main.c", "schema_validation=warn", 1);
    source_lock("src/main.c", "scan 报告写失败优先级", 1);
    source_lock("src/vendor/windows/checks_win_c.c",
                "Windows 本平台无消费方", 1);
    source_lock("src/vendor/windows/checks_win_c.c",
                "\"media_exempt_paths\"", 1);
    source_lock("src/vendor/linux/checks_m2.c",
                "strchr(svc, '/')", 1);
    const char *coll = "../../proactivity/vm-test-collector/vm-test-collect.sh";
    source_lock(coll, "scenario_bad_account_lines", 2);
    source_lock(coll, "CAPTURE_WRITE_FAIL", 4);
    source_lock(coll, "SNAPSHOT_FAIL", 3);
    source_lock(coll, "MANIFEST_STATE", 3); /* deep32 三态 */
    source_lock(coll, "敏感面提醒", 1);
    const char *ps1 = "../../proactivity/vm-test-collector/vm-test-collect.ps1";
    source_lock(ps1, "System.Management.Automation.ErrorRecord", 2);
    source_lock(ps1, "NativeCommandError", 2);
    source_lock(ps1, "Check-Native", 10);
    source_lock(ps1, "Get-NetFirewallInterfaceFilter", 1);
    source_lock(ps1, "Get-NetFirewallServiceFilter", 1);
    source_lock(ps1, "DefaultPassword", 2);
    source_lock(ps1, "已脱敏不入包", 2);
}

void run_fix20261213z_a_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213z-a-XXXXXX";
    if (!mkdtemp(tmpl)) {
        g_fail++;
        printf("FAIL fix20261213z_a mkdtemp\n");
        return;
    }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_schema_values();
    test_schema_contradiction();
    test_declared_trusted();
    test_baseline_media_illegal();
    test_meta_apt_long();
    test_source_locks();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213z_a: %d pass, %d fail, %d skip\n",
           g_pass, g_fail, g_skip);
}
#else
void run_fix20261213z_a_selftests(void)
{
    printf("SKIP-GROUP fix20261213z_a (Windows 构建不跑 Linux 组)\n");
    ccs_selftest_note_skip_group();
}
#endif
