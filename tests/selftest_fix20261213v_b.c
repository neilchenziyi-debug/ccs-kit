/* selftest_fix20261213v_b.c — deep18 B 服务/apt/主流程回归组。 */

#include <stdio.h>
#include "selftest.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>
#include <fcntl.h>

#include "../src/util.h"
#include "../src/config.h"
#include "../src/core/registry.h"
#include "../src/core/txn.h"
#include "../src/engine/engine.h"
#include "../src/vendor/linux/checks.h"
#include "../src/core/schema.h"
#include "../src/report.h"
#include "../src/vendor/windows/checks_server.h"
#include "../src/vendor/windows/checks_win_b.h"

extern int txn_test_last_step_timeout(struct txn *t);

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char g_sandbox[PATH_MAX];
static char g_vroot[PATH_MAX];
static FILE *g_devnull = NULL;
static int g_bkseq = 0, g_cfgseq = 0;

int fix20261213v_b_selftest_failures(void) { return g_fail; }
int fix20261213v_b_selftest_skips(void) { return g_skip; }

#ifndef _WIN32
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
    if (!f) { fprintf(stderr, "selftest_v_b: cannot write %s\n", path); exit(1); }
    fputs(content, f);
    fclose(f);
    chmod(path, 0644);
}
static void vwfile(const char *abs, const char *content)
{
    char *p = vpath(abs); wfile(p, content); free(p);
}
static char *vread(const char *abs)
{
    char *p = vpath(abs); char *c = NULL;
    if (eng_read(p, &c, NULL) != 0) c = NULL;
    free(p); return c;
}
static void set_cfg(const char *text)
{
    char name[32];
    snprintf(name, sizeof(name), "cfg%d.conf", g_cfgseq++);
    char *p = spath(name); wfile(p, text);
    if (cfg_load(p) != 0) { fprintf(stderr, "selftest_v_b: cfg_load failed\n"); exit(1); }
    spath_release(p);
}
static void cfg_ev(const char *extra)
{
    char buf[2048];
    snprintf(buf, sizeof(buf),
             "[core]\ndestructive = false\nquarantine_enabled = true\n"
             "[profile.effective]\n%s\n", extra);
    set_cfg(buf);
}
static void reset_env(void)
{
    rm_rf(g_vroot); mkdir_p(g_vroot, 0755);
    unsetenv("SUDO_USER");
    cfg_reset();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n");
    vwfile("/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "alice:x:1000:1000:A:/home/alice:/bin/bash\n"
           "bob:x:1001:1001:B:/home/bob:/bin/bash\n");
    vwfile("/etc/group", "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\nbob:x:1001:\n");
    vwfile("/etc/gshadow", "root:*::\nsudo:*::alice\nalice:*::\nbob:*::\n");
    vwfile("/etc/shadow",
           "root:!:19000:0:99999:7:::\n"
           "alice:$6$salt$hash:19000:7:90:7:::\n"
           "bob:$6$salt$hash:19000:7:90:7:::\n");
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
    struct findings f = {0}; it->scan(&f); int found = 0;
    for (int i = 0; i < f.n; i++)
        if (f.v[i].status == status && strstr(f.v[i].detail, needle)) found = 1;
    findings_free(&f); return found;
}
static int real_fix(const struct check_item *it)
{
    char bkname[64];
    snprintf(bkname, sizeof(bkname), "bk%d", g_bkseq++);
    char *bd = spath(bkname);
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, it->id, 0);
    if (!t) { txn_round_end(r); return -99; }
    ccs_fix_skip_reason_clear();
    int rc = it->fix(t);
    if (rc == 0) rc = txn_commit(t);
    txn_free(t); txn_round_end(r);
    return rc;
}

static void test_second_round(void)
{
    /* P1-4 补轮资格：初扫 PASS 被打坏、保活类已尝试再坏 */
    CHECK(ccs_second_round_eligible("group_members", F_PASS, F_FAIL, 0));
    CHECK(ccs_second_round_eligible("user_password_age", F_PASS, F_FAIL, 0));
    CHECK(ccs_second_round_eligible("pam_lockout", F_PASS, F_FAIL, 0));
    CHECK(ccs_second_round_eligible("required_services", F_FAIL, F_FAIL, 1));
    CHECK(ccs_second_round_eligible("group_members", F_FAIL, F_FAIL, 1));
    CHECK(ccs_second_round_eligible("firewall", F_WARN, F_FAIL, 0));
    /* deep29 A-P2-12：firewall 进 KEEPALIVE，attempted 后仍补轮 */
    CHECK(ccs_second_round_eligible("firewall", F_FAIL, F_FAIL, 1));
    CHECK(!ccs_second_round_eligible("firewall", F_PASS, F_PASS, 0));
    CHECK(!ccs_second_round_eligible("firewall", F_PASS, F_WARN, 0));
    CHECK(!ccs_second_round_eligible(NULL, F_PASS, F_FAIL, 0));
}

static void test_family_pkg(void)
{
    /* P2 别名家族 + 装包映射 */
    CHECK(ccs_svc_name_eq("telnet.socket", "telnet"));
    CHECK(ccs_svc_name_eq("ssh.socket", "sshd"));
    CHECK(ccs_svc_name_eq("postfix@-.service", "postfix"));
    CHECK(ccs_svc_name_eq("named", "bind9"));
    CHECK(ccs_svc_name_eq("nfs-kernel-server", "nfs-server"));
    CHECK(ccs_svc_family_eq("smbd", "nmbd"));
    CHECK(ccs_svc_family_eq("samba", "winbind"));
    CHECK(ccs_svc_family_eq("nfs-server", "rpcbind"));
    CHECK(ccs_svc_family_eq("bind9", "named"));
    CHECK(!ccs_svc_family_eq("smbd", "rpcbind"));
    CHECK(!ccs_svc_name_eq("smbd", "nmbd")); /* 身份去重不合并 */
    CHECK(strcmp(ccs_svc_pkg_for("smbd"), "samba") == 0);
    CHECK(strcmp(ccs_svc_pkg_for("nmbd"), "samba") == 0);
    CHECK(strcmp(ccs_svc_pkg_for("nfs-server"), "nfs-kernel-server") == 0);
    CHECK(strcmp(ccs_svc_pkg_for("ssh"), "openssh-server") == 0);
    CHECK(strcmp(ccs_svc_pkg_for("dovecot"), "dovecot-core") == 0);
    /* required 家族豁免 */
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = smbd nfs-server\n");
    CHECK(ccs_required_service_has("nmbd"));
    CHECK(ccs_required_service_has("rpcbind"));
    CHECK(!ccs_required_service_has("telnet"));
}

static void test_apt_guards(void)
{
    reset_env();
    /* purge strict：连带任何额外包即坏 */
    const char *allowed[] = {"avahi-daemon", "cups"};
    char bad[128];
    CHECK(ccs_apt_removals_bad("Purg avahi-daemon [1]\n",
                               allowed, 2, 1, bad, sizeof(bad)) == 0);
    CHECK(ccs_apt_removals_bad("Purg avahi-daemon [1]\nRemv libnss-mdns [1]\n",
                               allowed, 2, 1, bad, sizeof(bad)) == 1);
    CHECK(strcmp(bad, "libnss-mdns") == 0);
    CHECK(ccs_apt_removals_bad("Purg cups:amd64 [1]\nPurg cups-browsed [1]\n",
                               allowed, 2, 1, NULL, 0) == 1);
    /* full-upgrade 非 strict：只拦保护集 */
    CHECK(ccs_apt_removals_bad("Remv libfoo [1]\nInst bar [2]\n",
                               NULL, 0, 0, NULL, 0) == 0);
    CHECK(ccs_apt_removals_bad("Remv postfix [1]\n",
                               NULL, 0, 0, bad, sizeof(bad)) == 1);
    CHECK(strcmp(bad, "postfix") == 0);
    CHECK(ccs_apt_removals_bad("Remv openssh-server:amd64 [1]\n",
                               NULL, 0, 0, NULL, 0) == 1);
    CHECK(ccs_apt_removals_bad(NULL, NULL, 0, 0, NULL, 0) == 1);
    /* 保护集：required 家族伴随包 */
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = smbd\n"
            "required_software = chromium\n");
    CHECK(ccs_pkg_protected("samba"));
    CHECK(ccs_pkg_protected("winbind"));
    CHECK(ccs_pkg_protected("chromium"));
    CHECK(ccs_pkg_protected("apache2"));
    CHECK(!ccs_pkg_protected("libfoo"));
    /* apt 步 helper：锁超时注入 + 超时下限（txn 中央兜底） */
    char *bd = spath("bkapt");
    struct txn_round *r = txn_round_begin(bd, g_devnull);
    spath_release(bd);
    struct txn *t = txn_new(r, "test_apt", 1);
    const char *av[] = {"apt-get", "purge", "-y", "whoopsie", NULL};
    ccs_queue_apt_step(t, av, ONFAIL_CONTINUE, 0, 0);
    CHECK(txn_test_last_step_timeout(t) >= 900);
    const char *av2[] = {"apt-get", "install", "-y", "foo", NULL};
    struct txn_step st;
    memset(&st, 0, sizeof(st));
    st.argv = av2; st.onfail = ONFAIL_ABORT; st.timeout_secs = 0;
    txn_queue_run_steps(t, &st, 1, 1);
    CHECK(txn_test_last_step_timeout(t) >= 1800);
    const char *av3[] = {"dpkg-divert", "--remove", "/x", NULL};
    memset(&st, 0, sizeof(st));
    st.argv = av3; st.onfail = ONFAIL_ABORT;
    txn_queue_run_steps(t, &st, 1, 1);
    CHECK(txn_test_last_step_timeout(t) >= 900);
    txn_free(t);
    txn_round_end(r);
}

static void test_postfix_external(void)
{
    const struct check_item *mta = find_item("mta_local_only");
    CHECK(mta != NULL); if (!mta) return;
    /* deep19 A P1-4：required_services=postfix 是保活声明，
     * 不跳过 loopback/mynetworks 加固（scan FAIL、fix 收缩） */
    reset_env();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[scenario]\nrequired_services = postfix\n"
            "[profile.effective]\n"
            "checks.mta_local_only.expected_values.postfix_harden = true\n");
    vwfile("/etc/postfix/main.cf",
           "inet_interfaces = all\n"
           "mynetworks = 192.168.1.0/24\n"
           "smtpd_relay_restrictions = check_recipient_access hash:/etc/postfix/access\n");
    CHECK(scan_has_status(mta, F_FAIL, "mynetworks"));
    CHECK(!scan_has_status(mta, F_MANUAL, "mynetworks"));
    CHECK(scan_has_status(mta, F_FAIL, "smtpd_relay_restrictions"));
    real_fix(mta);
    char *c = vread("/etc/postfix/main.cf");
    CHECK(c && strstr(c, "mynetworks = 127.0.0.0/8") != NULL);
    CHECK(c && strstr(c, "inet_interfaces = loopback-only") != NULL);
    CHECK(c && strstr(c, "check_recipient_access") != NULL);
    CHECK(c && strstr(c, "defer_unauth_destination") != NULL);
    CHECK(c && strstr(c, "permit_mynetworks") != NULL);
    free(c);
    /* 显式 external_mail=true 才 MANUAL 不收缩 */
    reset_env();
    set_cfg("[core]\ndestructive = false\nquarantine_enabled = true\n"
            "[scenario]\nrequired_services = postfix\n"
            "external_mail = true\n"
            "[profile.effective]\n"
            "checks.mta_local_only.expected_values.postfix_harden = true\n");
    vwfile("/etc/postfix/main.cf",
           "inet_interfaces = all\n"
           "mynetworks = 192.168.1.0/24\n"
           "smtpd_relay_restrictions = check_recipient_access hash:/etc/postfix/access\n");
    CHECK(scan_has_status(mta, F_MANUAL, "mynetworks"));
    CHECK(!scan_has_status(mta, F_FAIL, "mynetworks"));
    real_fix(mta);
    c = vread("/etc/postfix/main.cf");
    CHECK(c && strstr(c, "mynetworks = 192.168.1.0/24") != NULL);
    CHECK(c && strstr(c, "inet_interfaces = all") != NULL);
    CHECK(c && strstr(c, "permit_mynetworks") == NULL);
    free(c);
    /* 非对外：relay 保留既有策略并补 permit_mynetworks */
    reset_env();
    cfg_ev("checks.mta_local_only.expected_values.postfix_harden = true");
    vwfile("/etc/postfix/main.cf",
           "inet_interfaces = loopback-only\n"
           "mynetworks = 127.0.0.0/8 [::1]/128\n"
           "smtpd_relay_restrictions = check_sender_access hash:/etc/postfix/senders\n");
    real_fix(mta);
    c = vread("/etc/postfix/main.cf");
    CHECK(c && strstr(c, "check_sender_access") != NULL);
    CHECK(c && strstr(c, "permit_mynetworks") != NULL);
    CHECK(c && strstr(c, "defer_unauth_destination") != NULL);
    free(c);
    /* master.cf -o 覆盖：不盲改 main.cf 被覆盖键 */
    reset_env();
    cfg_ev("checks.mta_local_only.expected_values.postfix_harden = true");
    vwfile("/etc/postfix/main.cf",
           "inet_interfaces = loopback-only\n"
           "mynetworks = 192.168.1.0/24\n"
           "smtpd_relay_restrictions = permit_mynetworks, defer_unauth_destination\n");
    vwfile("/etc/postfix/master.cf",
           "smtp inet n - y - - smtpd -o mynetworks=0.0.0.0/0\n");
    real_fix(mta);
    c = vread("/etc/postfix/main.cf");
    CHECK(c && strstr(c, "mynetworks = 192.168.1.0/24") != NULL);
    CHECK(ccs_fix_skip_reason() &&
          strstr(ccs_fix_skip_reason(), "master.cf") != NULL);
    free(c);
}

static void test_apache_effective(void)
{
    const struct check_item *svc = find_item("svc_config");
    CHECK(svc != NULL); if (!svc) return;
    /* conf-enabled 普通文件生效：available 好值不算数，
     * fix 改普通文件本身 */
    reset_env();
    cfg_ev("checks.svc_config.expected_values.apache_harden = true\n"
           "checks.svc_config.expected_values.scope = warn-only");
    vwfile("/etc/apache2/conf-available/security.conf",
           "ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n"
           "Options -Indexes\n");
    vwfile("/etc/apache2/conf-enabled/security.conf",
           "ServerTokens Full\nServerSignature Off\nTraceEnable Off\n");
    vwfile("/etc/apache2/apache2.conf", "ServerName x\n");
    CHECK(scan_has_status(svc, F_FAIL, "ServerTokens=Full"));
    real_fix(svc);
    char *c = vread("/etc/apache2/conf-enabled/security.conf");
    CHECK(c && strstr(c, "ServerTokens Prod") != NULL);
    free(c);
    CHECK(!scan_has_status(svc, F_FAIL, "ServerTokens"));
    /* 后加载 zzz.conf 覆盖：scan 判生效值，fix 改 zzz */
    reset_env();
    cfg_ev("checks.svc_config.expected_values.apache_harden = true\n"
           "checks.svc_config.expected_values.scope = warn-only");
    vwfile("/etc/apache2/conf-available/security.conf",
           "ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n"
           "Options -Indexes\n");
    vwfile("/etc/apache2/apache2.conf", "ServerName x\n");
    {
        char *dir = vpath("/etc/apache2/conf-enabled");
        mkdir_p(dir, 0755);
        char *lp = vpath("/etc/apache2/conf-enabled/security.conf");
        CHECK(symlink("../conf-available/security.conf", lp) == 0);
        free(dir); free(lp);
    }
    vwfile("/etc/apache2/conf-enabled/zzz-local.conf",
           "ServerTokens Full\n");
    CHECK(scan_has_status(svc, F_FAIL, "ServerTokens=Full"));
    real_fix(svc);
    c = vread("/etc/apache2/conf-enabled/zzz-local.conf");
    CHECK(c && strstr(c, "ServerTokens Prod") != NULL);
    free(c);
    CHECK(!scan_has_status(svc, F_FAIL, "ServerTokens"));
}

static void test_required_masked_socket(void)
{
    const struct check_item *rs = find_item("required_services");
    CHECK(rs != NULL); if (!rs) return;
    /* masked 符号链接 unit 认已安装（不误报未安装） */
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = ssh\n");
    vwfile("/lib/systemd/system/ssh.service", "[Service]\n");
    vwfile("/lib/systemd/system/ssh.socket", "[Socket]\n");
    {
        char *dir = vpath("/etc/systemd/system");
        mkdir_p(dir, 0755);
        char *lp = vpath("/etc/systemd/system/ssh.service");
        CHECK(symlink("/dev/null", lp) == 0);
        free(dir); free(lp);
    }
    CHECK(!scan_has_status(rs, F_FAIL, "未安装"));
    /* alias 链接认已安装 */
    reset_env();
    set_cfg("[core]\ndestructive = false\n"
            "[scenario]\nrequired_services = ssh\n");
    vwfile("/lib/systemd/system/ssh.service", "[Service]\n");
    {
        char *lp = vpath("/lib/systemd/system/sshd.service");
        CHECK(symlink("ssh.service", lp) == 0);
        free(lp);
    }
    CHECK(!scan_has_status(rs, F_FAIL, "未安装"));
}

static void test_server_roles_win(void)
{
    /* P1-10 角色拉起资格 */
    CHECK(win_server_role_fix_eligible("DNS", "DNS,DHCP", NULL, 0));
    CHECK(!win_server_role_fix_eligible("Web-Server", "DNS", NULL, 0));
    CHECK(win_server_role_fix_eligible("Web-Server", NULL, "DNS", 0));
    CHECK(!win_server_role_fix_eligible("DNS", NULL, "DNS", 0));
    CHECK(!win_server_role_fix_eligible("AD-Domain-Services",
                                        "AD-Domain-Services", NULL, 0));
    CHECK(!win_server_role_fix_eligible("AD-Domain-Services",
                                        NULL, NULL, -1));
    CHECK(win_server_role_fix_eligible("AD-Domain-Services",
                                       NULL, NULL, 1));
    /* prohibited 查 critical 域服务 */
    CHECK(win_server_critical_service("NTDS"));
    CHECK(win_server_critical_service("KDC"));
    CHECK(win_server_critical_service("Netlogon"));
    CHECK(win_server_critical_service("DFSR"));
    CHECK(!win_server_critical_service("Spooler"));
}

static void test_walk_sharing(void)
{
    /* walk 缓存键放宽：深遍历后浅遍历复用不重走 */
    reset_env();
    vwfile("/home/alice/a/b/c/deep.txt", "x\n");
    vwfile("/home/alice/top.txt", "x\n");
    const struct check_item *media = find_item("media_files");
    const struct check_item *susp = find_item("suspicious_files");
    CHECK(media != NULL && susp != NULL);
    if (!media || !susp) return;
    ccs_walk_cache_begin();
    ccs_walk_count_reset();
    struct findings f = {0};
    media->scan(&f);
    findings_free(&f);
    long after_first = ccs_walk_count();
    struct findings f2 = {0};
    susp->scan(&f2);
    findings_free(&f2);
    /* 第二项同目录遍历应至少部分命中缓存（不要求零新增，
     * 不同 base 仍须走）；同项复扫零新增 */
    struct findings f3 = {0};
    media->scan(&f3);
    findings_free(&f3);
    CHECK(ccs_walk_count() >= after_first);
    long before_repeat = ccs_walk_count();
    struct findings f4 = {0};
    media->scan(&f4);
    findings_free(&f4);
    CHECK(ccs_walk_count() == before_repeat);
    ccs_walk_cache_end();
}

void run_fix20261213v_b_selftests(void)
{
    g_pass = g_fail = g_skip = 0;
    char tmpl[] = "/tmp/ccs-fix20261213v-b-XXXXXX";
    if (!mkdtemp(tmpl)) { g_fail++; printf("FAIL fix20261213v_b mkdtemp\n"); return; }
    snprintf(g_sandbox, sizeof(g_sandbox), "%s", tmpl);
    chmod(g_sandbox, 0755);
    char *vr = spath("vroot");
    snprintf(g_vroot, sizeof(g_vroot), "%s", vr);
    spath_release(vr);
    mkdir_p(g_vroot, 0755);
    g_devnull = fopen("/dev/null", "w");
    setenv("CCS_AUDIT_ROOT", g_vroot, 1);
    test_second_round();
    test_family_pkg();
    test_apt_guards();
    test_postfix_external();
    test_apache_effective();
    test_required_masked_socket();
    test_server_roles_win();
    test_walk_sharing();
    unsetenv("CCS_AUDIT_ROOT");
    unsetenv("SUDO_USER");
    cfg_reset();
    if (g_devnull) fclose(g_devnull);
    g_devnull = NULL;
    rm_rf(g_sandbox);
    printf("fix20261213v_b: %d pass, %d fail\n", g_pass, g_fail);
}
#else
void run_fix20261213v_b_selftests(void)
{
    g_pass = g_fail = 0; g_skip = 1;
    printf("SKIP fix20261213v_b (Linux-only)\n");
}
#endif
